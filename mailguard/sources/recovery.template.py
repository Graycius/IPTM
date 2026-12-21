PREFLIGHT_V319 = 'Operazione non completata (Esiste uno spostamento incerto nella casella; verifica dal client); verifica stato e identità. Nessuna ripetizione di azioni incerte.'

def queue_blocked_v319(c, aid):
    return bool(C.batch_uncertain_v318(c, aid) or c.execute("SELECT 1 FROM restore_batch_v318 WHERE account=? AND phase='review'", (aid,)).fetchone())

def recovery_init_v319(c):
    c.execute("CREATE TABLE IF NOT EXISTS recovery_v319(original INTEGER PRIMARY KEY,replacement INTEGER NOT NULL,created INTEGER NOT NULL,action TEXT NOT NULL)")

def recovery_stats_v319(c):
    waiting=c.execute("SELECT COUNT(*) FROM manual_tasks WHERE state='In attesa' AND NOT ("+C.QUEUE_ALLOWED_V319+")").fetchone()[0]
    eligible=c.execute("SELECT COUNT(*) FROM manual_tasks t WHERE t.state='Da verificare' AND t.result=? AND NOT EXISTS(SELECT 1 FROM recovery_v319 r WHERE r.original=t.id)",(C.PREFLIGHT_V319,)).fetchone()[0]
    return waiting,eligible,c.execute('SELECT COUNT(*) FROM recovery_v319').fetchone()[0]

def recovery_history_v319(c, rows):
    ids=[r['id'] for r in rows]
    if not ids:return {}
    return {r[0]:r[1] for r in c.execute('SELECT original,replacement FROM recovery_v319 WHERE original IN ('+','.join('?' for _ in ids)+')',ids)}

def recovery_key_v319(row):
    p=C.json.loads(row['payload'])
    if row['kind']=='quarantine':
        ident,aid,folder,validity,uid=p['identity']
        if type(ident) is not int or ident<=0:raise ValueError('Identita')
    elif row['kind'] in ('training','retry'):
        aid,folder,validity,uid=(p[k] for k in ('account','folder','validity','uid'))
    else:raise ValueError('Tipo')
    if type(aid) is not int or not 1<=aid<=2**63-1 or not isinstance(folder,str) or not folder or type(validity) is not int or not 1<=validity<=4294967295 or type(uid) is not int or not 1<=uid<=4294967295:
        raise ValueError('Identita')
    return (aid,folder,validity,uid),p

def recovery_plan_v319(c):
    rows=c.execute('SELECT id,batch,kind,payload,state,result FROM manual_tasks ORDER BY id LIMIT 20001').fetchall()
    if len(rows)>20000:raise ValueError('Registro troppo grande per recupero automatico')
    history={}
    for r in rows:
        try:k,p=C.recovery_key_v319(r)
        except (ValueError,TypeError,KeyError,IndexError):
            if r['state']!='Annullato':raise ValueError('Registro con identita non valida: verifica necessaria')
            continue
        history.setdefault(k,[]).append((r,p))
    mapped={r[0] for r in c.execute('SELECT original FROM recovery_v319')}
    selected=[]
    for k, entries in history.items():
        candidates=[(r,p) for r,p in entries if r['state']=='Da verificare' and r['result']==C.PREFLIGHT_V319 and r['id'] not in mapped and r['kind']=='quarantine' and p.get('action') in ('restore','restore-ham')]
        if not candidates:continue
        if any(r['state']!='Annullato' and (r['state']!='Da verificare' or r['result']!=C.PREFLIGHT_V319 or r['id'] in mapped or r['kind']!='quarantine') for r,p in entries):continue
        r,p=candidates[0]
        if any(x.get('action')!=p['action'] or x.get('identity')!=p['identity'] or x.get('account_identity')!=p.get('account_identity') for rr,x in entries if rr['state']!='Annullato'):continue
        aid,folder,validity,uid=k
        if C.queue_blocked_v319(c,aid):continue
        q=c.execute('SELECT * FROM quarantine WHERE id=?',(p['identity'][0],)).fetchone()
        a=c.execute('SELECT * FROM accounts WHERE id=?',(aid,)).fetchone()
        if not q or not a or not a['enabled'] or C.restricted_account(a):continue
        if [q[x] for x in ('id','account','folder','validity','uid')]!=p['identity'] or q['state']!='Disponibile' or q['folder']!=a['folder']:continue
        if [a[x] for x in ('host','username','auth','folder')]!=p.get('account_identity'):continue
        learned=c.execute('SELECT classification FROM manual_learning WHERE account=? AND folder=? AND validity=? AND uid=?',k).fetchone()
        action=p['action']
        if q['trained'] not in (None,'ham') or (learned and learned[0]!='ham'):continue
        if action=='restore-ham' and (q['trained']=='ham' or learned):
            if not learned or learned[0]!='ham':continue
            action='restore'
        selected.append((k,[rr['id'] for rr,_ in candidates],dict(p,action=action,revision=a['rev'])))
    selected.sort(key=lambda x:(x[0][0],x[0][1],x[0][2],x[2]['action'],x[1][0]))
    return selected[:200]

def recovery_enqueue_v319():
    C.manual_guard()
    with C.db() as c:
        c.execute('BEGIN IMMEDIATE')
        C.manual_guard()
        if not C.manual_paused(c):raise ValueError('Mettere in pausa la coda prima del recupero')
        if c.execute("SELECT 1 FROM manual_tasks WHERE state='In corso' LIMIT 1").fetchone() or c.execute("SELECT 1 FROM restore_batch_v318 WHERE phase='active' LIMIT 1").fetchone():
            raise ValueError('Attendere la fine del blocco in corso')
        selected=C.recovery_plan_v319(c)
        batches={}
        for k,oldids,p in selected:
            group=(k[0],k[1],k[2],p['action'])
            batch,n=batches.get(group,(None,50))
            if n>=50:batch,n=C.secrets.token_hex(12),0
            batches[group]=(batch,n+1)
            cur=c.execute("INSERT INTO manual_tasks(batch,kind,payload,state) VALUES(?,'quarantine',?,'In attesa')",(batch,C.json.dumps(p,separators=(',',':'))))
            for old in oldids:c.execute('INSERT INTO recovery_v319 VALUES(?,?,?,?)',(old,cur.lastrowid,int(C.time.time()),p['action']))
        return len(selected)
