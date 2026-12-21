ABSENT_V323 = 'UID non presente nella cartella originale'
STALE_V323 = 'Non presente (sincronizzato)'
def reference_search_v323(client, validity, uids):
    if not uids or len(uids)>50 or len(set(uids))!=len(uids) or any(type(uid) is not int or not 1<=uid<=4294967295 for uid in uids):
        raise ValueError('Identita UID non valida')
    if C.response_int(client,'UIDVALIDITY')!=validity:
        raise ValueError('UIDVALIDITY cambiata')
    data=C.ok(client.uid('SEARCH',None,'UID',','.join(map(str,uids))))
    if len(data)!=1 or not isinstance(data[0],bytes) or len(data[0])>550:
        raise ValueError('Risposta SEARCH non valida')
    tokens=data[0].split()
    if any(not C.re.fullmatch(rb'[1-9][0-9]{0,9}',x) for x in tokens):
        raise ValueError('Risposta SEARCH non valida')
    present=set(map(int,tokens))
    if len(tokens)!=len(present) or not present.issubset(set(uids)):
        raise ValueError('Risposta SEARCH non valida')
    if C.response_int(client,'UIDVALIDITY')!=validity:
        raise ValueError('UIDVALIDITY cambiata')
    return present

def mark_absent_v323(c,a,folder,validity,uids):
    fresh=c.execute('SELECT rev,host,username,auth,folder FROM accounts WHERE id=?',(a['id'],)).fetchone()
    if not fresh or list(fresh)!=[a[k] for k in ('rev','host','username','auth','folder')] or C.queue_blocked_v319(c,a['id']):
        return 0
    count=0
    for uid in uids:
        if c.execute('SELECT 1 FROM learn_intent WHERE account=? AND folder=? AND validity=? AND uid=?',(a['id'],folder,validity,uid)).fetchone() or c.execute('SELECT 1 FROM professional_learn_uncertain WHERE account=? AND folder=? AND validity=? AND uid=?',(a['id'],folder,validity,uid)).fetchone():
            continue
        cur=c.execute("UPDATE quarantine SET state=? WHERE account=? AND folder=? AND validity=? AND uid=? AND state IN ('INBOX','Disponibile')",(C.STALE_V323,a['id'],folder,validity,uid))
        count+=cur.rowcount
    if count:C.event(c,a['id'],None,None,'Riferimenti locali: '+str(count)+' UID assenti confermati via IMAP, nessuna modifica alla posta')
    return count

def checked_fetch_v323(client,data,a,folder,validity,uid):
    try:
        C.check_uid(data,uid)
    except ValueError:
        # A malformed FETCH is not evidence that a message has disappeared.
        # Only a successful exact UID SEARCH under unchanged UIDVALIDITY is.
        if C.reference_search_v323(client,validity,[uid]):
            raise
        with C.db() as c:
            c.execute('BEGIN IMMEDIATE')
            C.mark_absent_v323(c,a,folder,validity,[uid])
        raise ValueError(C.ABSENT_V323) from None

def reference_init_v323(c):
    c.execute("CREATE TABLE IF NOT EXISTS reference_sweep_v323(account INTEGER PRIMARY KEY, rev INTEGER NOT NULL, cursor INTEGER NOT NULL, next_try INTEGER NOT NULL)")
    c.execute("DELETE FROM reference_sweep_v323 WHERE account NOT IN (SELECT id FROM accounts)")

def reference_sweep_v323(aid, forced=False):
    if C.maintenance() or (C.STATE/'update-request.json').exists() or not C.memory_available():
        return 'Verifica rinviata: manutenzione o risorse insufficienti'
    # A single read-only SELECT and bounded SEARCH per cycle. The account lease
    # excludes concurrent local MOVE, training and scan operations.
    with C.ACCOUNT_LEASES.hold(C.account_key(aid)):
        with C.db() as c:
            a=c.execute('SELECT * FROM accounts WHERE id=?',(aid,)).fetchone()
            if not a or C.restricted_account(a) or C.queue_blocked_v319(c,aid):
                return 'Casella non disponibile o con operazioni incerte'
            if not forced and not a['enabled']:
                return 'Casella in pausa'
            now=int(C.time.time())
            old=c.execute('SELECT rev,cursor,next_try FROM reference_sweep_v323 WHERE account=?',(aid,)).fetchone()
            cursor=old['cursor'] if old and old['rev']==a['rev'] else 0
            if not forced and old and old['next_try']>now:
                return 'Verifica non ancora prevista'
            rows=c.execute("SELECT id,folder,validity,uid FROM quarantine WHERE account=? AND id>? AND state IN ('INBOX','Disponibile') ORDER BY id LIMIT 50",(aid,cursor)).fetchall()
            if not rows and cursor:
                cursor=0
                rows=c.execute("SELECT id,folder,validity,uid FROM quarantine WHERE account=? AND state IN ('INBOX','Disponibile') ORDER BY id LIMIT 50",(aid,)).fetchall()
            # Reserve next attempt before remote access, including on failure.
            c.execute('INSERT OR REPLACE INTO reference_sweep_v323 VALUES(?,?,?,?)',(aid,a['rev'],cursor,now+600))
        if not rows:
            return 'Nessun riferimento disponibile da controllare'
        folder,validity=rows[0]['folder'],rows[0]['validity']
        group=[]
        for row in rows:
            if row['folder']!=folder or row['validity']!=validity:break
            group.append(row)
        with C.mailbox(a) as client:
            C.ok(client.select(C.quote(folder),readonly=True))
            if C.response_int(client,'UIDVALIDITY')!=validity:
                # A changed namespace is not proof of absence of a particular message.
                present=None
            else:
                present=C.reference_search_v323(client,validity,[q['uid'] for q in group])
        with C.db() as c:
            c.execute('BEGIN IMMEDIATE')
            fresh=c.execute('SELECT rev FROM accounts WHERE id=?',(aid,)).fetchone()
            if not fresh or fresh[0]!=a['rev'] or C.queue_blocked_v319(c,aid) or C.maintenance():
                return 'Configurazione cambiata: nessun riferimento modificato'
            count=C.mark_absent_v323(c,a,folder,validity,[q['uid'] for q in group if q['uid'] not in present]) if present is not None else 0
            c.execute('UPDATE reference_sweep_v323 SET cursor=? WHERE account=? AND rev=?',(group[-1]['id'],aid,a['rev']))
        if present is None:return 'UIDVALIDITY cambiata: riferimenti conservati per verifica manuale'
        return 'Riferimenti controllati: '+str(len(group))+'; UID assenti confermati: '+str(count)+'. Nessuna modifica alla posta.'

def reference_periodic_v323(aid):
    try:C.reference_sweep_v323(aid)
    except (C.AccountBusy,C.imaplib.IMAP4.error,OSError,RuntimeError,ValueError,C.sqlite3.Error) as exc:
        C.LOG.info('Verifica riferimenti casella %s: %s',aid,type(exc).__name__)

def reference_panel_v323(live=False):
    with C.db() as c:
        rows=c.execute("SELECT a.id,a.label,COUNT(q.id) AS total FROM accounts a LEFT JOIN quarantine q ON q.account=a.id AND q.state IN ('INBOX','Disponibile') GROUP BY a.id ORDER BY a.id").fetchall()
        absent=c.execute('SELECT COUNT(*) FROM quarantine WHERE state=?',(C.STALE_V323,)).fetchone()[0]
    body='<section><h2>Riferimenti IMAP locali</h2><p>Non presenti nella cartella originale: '+str(absent)+'. Lo storico viene conservato. Verifica automatica a gruppi di massimo 50 UID, ogni 10 minuti per casella attiva. Nessun MOVE o apprendimento.</p>'
    if not live and rows:
        body+='<form method="post" action="/diagnostics">'+C.csrf()+'<label>Casella<select name="id">'
        for a in rows:body+='<option value="'+str(a['id'])+'">'+C.e(a['label'])+' · '+str(a['total'])+' riferimenti</option>'
        body+='</select></label>'+C.btn('check-local-refs','Verifica prossimi riferimenti')+'</form><p class="muted">Disponibile anche con filtro in pausa; ripetere per il gruppo successivo. Nessuna eliminazione di email.</p>'
    return body+'</section>'

def historical_unknown_v323(c):
    return tuple(c.execute("""SELECT COUNT(*),COUNT(CASE WHEN NOT EXISTS(SELECT 1 FROM legacy_review_v320 r WHERE r.id=q.id AND r.account=q.account AND r.folder=q.folder AND r.validity=q.validity AND r.uid=q.uid) THEN 1 END) FROM quarantine q WHERE q.state='Ripristinato · UID non noto'""").fetchone())

def absent_history_v323(c,rows):
    result={}
    for r in rows:
        if r['state']!='Da verificare' or not (r['result'] or '').startswith('Operazione non completata (UID FETCH incoerente)'):
            continue
        try:k,p=C.recovery_key_v319(r)
        except (ValueError,TypeError,KeyError,IndexError):continue
        if p.get('action') not in ('learn-spam','learn-ham'):continue
        if c.execute('SELECT 1 FROM quarantine WHERE account=? AND folder=? AND validity=? AND uid=? AND state=?',(*k,C.STALE_V323)).fetchone():
            result[r['id']]=True
    return result
