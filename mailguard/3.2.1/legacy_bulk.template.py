def legacy_review_many_v321(items):
    C.manual_guard()
    if not 1<=len(items)<=100 or len({i for i,_ in items})!=len(items):
        raise ValueError('Selezionare da 1 a 100 messaggi distinti')
    with C.LOCK,C.db() as c:
        c.execute('BEGIN IMMEDIATE')
        C.manual_guard()
        rows=[]
        for ident,stamp in items:
            if type(ident) is not int or not 1<=ident<=2**63-1 or not isinstance(stamp,str) or not C.re.fullmatch('[0-9a-f]{64}',stamp):
                raise ValueError('Identita non valida')
            q=c.execute("SELECT * FROM quarantine WHERE id=? AND state='Ripristinato · UID non noto'",(ident,)).fetchone()
            if not q or not C.hmac.compare_digest(C.legacy_stamp_v320(q),stamp):
                raise ValueError('Messaggio cambiato: ricaricare Diagnostica')
            rows.append(q)
        count=0
        for q in rows:
            cur=c.execute('INSERT OR IGNORE INTO legacy_review_v320 VALUES(?,?,?,?,?,?)',(q['id'],q['account'],q['folder'],q['validity'],q['uid'],int(C.time.time())))
            if cur.rowcount:
                C.event(c,q['account'],q['uid'],None,'Storico UID ignoto: verifica dichiarata nel client; destinazione non certificata')
                count+=1
        return count
def legacy_bulk_action_v321(d):
    if d.get('confirm')!=['1']:
        raise ValueError('Conferma richiesta')
    items=[]
    for key,value in d.items():
        if key in ('csrf','action','confirm'):continue
        if not C.re.fullmatch(r'legacy_[1-9][0-9]{0,18}',key) or not isinstance(value,list) or len(value)!=1:
            raise ValueError('Selezione non valida')
        items.append((int(key[7:]),value[0]))
    return str(C.legacy_review_many_v321(items))+' verifiche manuali registrate. Nessun MOVE, apprendimento, associazione UID o cambio filtro.'
def legacy_panel_v320(live=False):
    with C.db() as c:
        base=" FROM quarantine q JOIN accounts a ON a.id=q.account LEFT JOIN quarantine_metadata m ON m.id=q.id LEFT JOIN legacy_review_v320 r ON r.id=q.id AND r.account=q.account AND r.folder=q.folder AND r.validity=q.validity AND r.uid=q.uid WHERE q.state='Ripristinato · UID non noto'"
        total=c.execute('SELECT COUNT(*)'+base).fetchone()[0]
        rows=c.execute('SELECT q.*,a.label,m.title,m.sender'+base+' AND r.id IS NULL ORDER BY q.id LIMIT 100').fetchall()
        remaining=c.execute('SELECT COUNT(*)'+base+' AND r.id IS NULL').fetchone()[0]
    body='<section><h2>Ripristini storici con UID ignoto</h2><p>Registrati: '+str(total)+' · Da controllare nel client: '+str(remaining)+' · Verificati: '+str(total-remaining)+'.</p><p class="muted tiny">La conferma registra soltanto il controllo nel client; non certifica un UID di destinazione e non modifica il filtro.</p>'
    if not rows:return body+'<p>Nessun messaggio da verificare.</p></section>'
    if not live:
        body+='<form id="legacybulk" method="post" action="/diagnostics">'+C.csrf()
        body+='<div class="qbulk"><label><input id="legacyall" type="checkbox"> Seleziona tutti i messaggi visualizzati</label> <span id="legacycount" role="status" aria-live="polite">0 / '+str(len(rows))+' selezionati</span></div>'
    body+='<div class="scroll" role="region" aria-label="Ripristini storici" tabindex="0"><table class="qtable"><thead><tr>'+('' if live else '<th scope="col">Seleziona</th>')+'<th scope="col">Casella</th><th scope="col">Mittente</th><th scope="col">Oggetto</th><th scope="col">Cartella origine</th><th scope="col">UIDVALIDITY / UID</th></tr></thead><tbody>'
    for q in rows:
        try:title=C.decrypt(q['title'])
        except Exception:title=''
        try:sender=C.decrypt(q['sender'])
        except Exception:sender=''
        selection='' if live else '<td><input type="checkbox" name="legacy_'+str(q['id'])+'" value="'+C.legacy_stamp_v320(q)+'" aria-label="Seleziona UID '+C.e(q['uid'])+'"></td>'
        body+='<tr>'+selection+'<td>'+C.e(q['label'])+'</td><td>'+C.e(sender or 'Non disponibile')+'</td><td class="qsubject">'+C.e(title or 'Oggetto non disponibile')+'</td><td>'+C.e(q['folder'])+'</td><td>'+C.e(q['validity'])+' / '+C.e(q['uid'])+'</td></tr>'
    body+='</tbody></table></div>'
    if remaining>len(rows):body+='<p>Visualizzati '+str(len(rows))+' di '+str(remaining)+' da controllare. I successivi compariranno dopo la registrazione delle verifiche.</p>'
    if not live:
        body+='<label><input type="checkbox" name="confirm" value="1" required> Ho verificato nel client tutti i messaggi selezionati.</label>'+C.btn('legacy-review-bulk','Registra verifiche selezionate')+'</form>'
        body+='<script>'+C.LEGACY_SCRIPT_V321+'</script>'
    return body+'</section>'
