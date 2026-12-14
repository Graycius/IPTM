def legacy_init_v320(c):
    c.execute("CREATE TABLE IF NOT EXISTS legacy_review_v320(id INTEGER PRIMARY KEY,account INTEGER NOT NULL,folder TEXT NOT NULL,validity INTEGER NOT NULL,uid INTEGER NOT NULL,reviewed INTEGER NOT NULL)")
def legacy_stamp_v320(q):
    return C.hashlib.sha256(C.json.dumps([q[k] for k in ('id','account','folder','validity','uid','state')],separators=(',',':')).encode()).hexdigest()
def legacy_review_v320(ident,stamp):
    C.manual_guard()
    with C.LOCK,C.db() as c:
        c.execute('BEGIN IMMEDIATE')
        C.manual_guard()
        q=c.execute("SELECT * FROM quarantine WHERE id=? AND state='Ripristinato · UID non noto'",(ident,)).fetchone()
        if not q or not C.hmac.compare_digest(C.legacy_stamp_v320(q),stamp):
            raise ValueError('Messaggio cambiato: ricaricare Diagnostica')
        c.execute('INSERT OR IGNORE INTO legacy_review_v320 VALUES(?,?,?,?,?,?)',(ident,q['account'],q['folder'],q['validity'],q['uid'],int(C.time.time())))
        C.event(c,q['account'],q['uid'],None,'Storico UID ignoto: verifica dichiarata nel client; destinazione non certificata')
    return 'Verifica manuale registrata. Nessun MOVE, apprendimento, associazione UID o cambio filtro.'
def legacy_panel_v320(live=False):
    with C.db() as c:
        base=" FROM quarantine q JOIN accounts a ON a.id=q.account LEFT JOIN quarantine_metadata m ON m.id=q.id LEFT JOIN legacy_review_v320 r ON r.id=q.id AND r.account=q.account AND r.folder=q.folder AND r.validity=q.validity AND r.uid=q.uid WHERE q.state='Ripristinato · UID non noto'"
        total=c.execute('SELECT COUNT(*)'+base).fetchone()[0]
        rows=c.execute('SELECT q.*,a.label,m.title,m.sender'+base+' AND r.id IS NULL ORDER BY q.id LIMIT 20').fetchall()
        remaining=c.execute('SELECT COUNT(*)'+base+' AND r.id IS NULL').fetchone()[0]
    body='<section><h2>Ripristini storici con UID ignoto</h2><p>Registrati: '+str(total)+' · Da controllare nel client: '+str(remaining)+'. La verifica manuale non certifica un UID di destinazione e non modifica il filtro. Nessuna ricerca per oggetto autorizza uno spostamento.</p>'
    for q in rows:
        try:title=C.decrypt(q['title']);sender=C.decrypt(q['sender'])
        except Exception:title=sender=''
        body+='<p><strong>'+C.e(q['label'])+'</strong> · '+C.e(q['folder'])+' · UID origine '+C.e(q['uid'])+' · '+C.e(title or 'Oggetto non disponibile')+' · '+C.e(sender or 'Mittente non disponibile')+'</p>'
        if not live:
            body+='<form method="post" action="/diagnostics">'+C.csrf()+'<input type="hidden" name="id" value="'+str(q['id'])+'"><input type="hidden" name="intent" value="'+C.legacy_stamp_v320(q)+'"><label><input type="checkbox" name="confirm" value="1" required> Ho controllato il messaggio nel client; registro soltanto la verifica manuale.</label>'+C.btn('legacy-review','Registra verifica')+'</form>'
    return body+'</section>'
