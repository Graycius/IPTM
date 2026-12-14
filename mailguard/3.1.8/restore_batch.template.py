# Restore blocks: only a manual worker may own a suspended account.
# This template is rendered into both native runtime implementations.
BATCH_V318 = C.contextvars.ContextVar('restore_batch_v318', default=None)
BATCH_LOCK_V318 = C.threading.Lock()
BATCH_STATUS_V318 = 'Ripristino lotto: filtro sospeso'
BATCH_REVIEW_V318 = 'Ripristino lotto: verifica necessaria'
BATCH_LIMIT_V318 = 5
BATCH_SECONDS_V318 = 120

def batch_init_v318():
    with C.db() as c:
        c.execute("""CREATE TABLE IF NOT EXISTS restore_batch_v318(
            account INTEGER PRIMARY KEY, token TEXT NOT NULL, batch TEXT NOT NULL,
            original_enabled INTEGER NOT NULL, original_active INTEGER NOT NULL,
            rev INTEGER NOT NULL, phase TEXT NOT NULL CHECK(phase IN ('active','review')),
            started INTEGER NOT NULL, target INTEGER NOT NULL, done INTEGER NOT NULL DEFAULT 0,
            task INTEGER, verified INTEGER NOT NULL DEFAULT 0, reason TEXT NOT NULL DEFAULT '')""")
        c.execute("DELETE FROM restore_batch_v318 WHERE account NOT IN (SELECT id FROM accounts)")
        c.execute("UPDATE restore_batch_v318 SET phase='review',reason='Servizio riavviato durante il lotto: verificare gli esiti' WHERE phase='active'")
        c.execute("UPDATE accounts SET status=? WHERE enabled=0 AND active=0 AND EXISTS (SELECT 1 FROM restore_batch_v318 b WHERE b.account=accounts.id AND b.rev=accounts.rev)", (C.BATCH_REVIEW_V318,))

def batch_uncertain_v318(c, aid):
    return bool(c.execute('SELECT 1 FROM move_intent WHERE account=?', (aid,)).fetchone()
        or c.execute("SELECT 1 FROM quarantine WHERE account=? AND state='Esito da verificare' LIMIT 1", (aid,)).fetchone()
        or c.execute('SELECT 1 FROM learn_intent WHERE account=? LIMIT 1', (aid,)).fetchone()
        or c.execute('SELECT 1 FROM professional_learn_uncertain WHERE account=? AND acknowledged=0 LIMIT 1', (aid,)).fetchone())

def batch_guarded_v318(c, aid):
    if not c.execute("SELECT 1 FROM sqlite_master WHERE type='table' AND name='restore_batch_v318'").fetchone():
        return False
    row = c.execute('SELECT token,phase FROM restore_batch_v318 WHERE account=?', (aid,)).fetchone()
    if not row:
        return False
    own = C.BATCH_V318.get()
    return not (own and own[0] == aid and own[1] == row['token'] and row['phase'] == 'active')

def batch_guard_v318(c, a):
    own = C.BATCH_V318.get()
    if not own:
        return False
    b = c.execute("SELECT * FROM restore_batch_v318 WHERE account=? AND token=? AND phase='active'", own[:2]).fetchone()
    fresh = c.execute('SELECT * FROM accounts WHERE id=?', (a['id'],)).fetchone()
    if (not b or not fresh or own[0] != a['id'] or b['task'] != own[2]
        or fresh['rev'] != b['rev'] or a['rev'] != b['rev']
        or fresh['enabled'] != 0 or fresh['active'] != 0
        or fresh['status'] != C.BATCH_STATUS_V318
        or not C.professional_policy(c, a['id'])['resume_restore']
        or C.restricted_account(fresh)):
        raise ValueError('Lotto ripristino: stato casella modificato')
    return True

def batch_mark_v318(c, aid):
    own = C.BATCH_V318.get()
    if not own or own[0] != aid:
        raise ValueError('Identita lotto non valida')
    if c.execute("UPDATE restore_batch_v318 SET verified=1,done=done+1 WHERE account=? AND token=? AND task=? AND phase='active' AND verified=0", own).rowcount != 1:
        raise ValueError('Registro lotto non coerente')

def batch_review_v318(c, aid, token, reason):
    c.execute("UPDATE restore_batch_v318 SET phase='review',reason=? WHERE account=? AND token=?", (reason, aid, token))
    c.execute("UPDATE accounts SET status=? WHERE id=? AND enabled=0 AND active=0 AND rev=(SELECT rev FROM restore_batch_v318 WHERE account=? AND token=?)", (C.BATCH_REVIEW_V318, aid, aid, token))

def batch_finish_v318(aid, token, clean):
    with C.LOCK, C.db() as c:
        c.execute('BEGIN IMMEDIATE')
        b = c.execute('SELECT * FROM restore_batch_v318 WHERE account=? AND token=?', (aid, token)).fetchone()
        a = c.execute('SELECT * FROM accounts WHERE id=?', (aid,)).fetchone()
        if not b:
            return False
        if not a:
            c.execute('DELETE FROM restore_batch_v318 WHERE account=? AND token=?', (aid, token))
            return False
        safe = (clean and b['phase']=='active' and a['rev']==b['rev']
                and a['enabled']==0 and a['active']==0 and a['status']==C.BATCH_STATUS_V318
                and C.professional_policy(c, aid)['resume_restore']
                and not C.restricted_account(a) and not C.batch_uncertain_v318(c, aid))
        if not safe:
            C.batch_review_v318(c, aid, token, 'Lotto interrotto o protezione non confermata: verificare dal client')
            return False
        # The task result and exception have already been committed individually.
        if c.execute("UPDATE accounts SET enabled=?,active=?,status='Ripristino lotto verificato: filtro precedente ripristinato' WHERE id=? AND rev=? AND enabled=0 AND active=0", (b['original_enabled'], b['original_active'], aid, b['rev'])).rowcount != 1:
            C.batch_review_v318(c, aid, token, 'Stato casella cambiato')
            return False
        c.execute('DELETE FROM restore_batch_v318 WHERE account=? AND token=?', (aid, token))
        C.event(c, aid, None, None, 'Ripristino lotto verificato: '+str(b['done'])+' messaggi')
        C.WAKE.set()
        return True

def batch_release_v318(aid):
    # Explicit administrator confirmation, not automatic recovery.
    with C.ACCOUNT_LEASES.hold(C.account_key(aid)), C.LOCK, C.db() as c:
        c.execute('BEGIN IMMEDIATE')
        if not c.execute("SELECT 1 FROM restore_batch_v318 WHERE account=? AND phase='review'", (aid,)).fetchone():
            raise ValueError('Nessun lotto da verificare')
        if C.batch_uncertain_v318(c, aid):
            raise ValueError('Risolvere prima gli intenti incerti in Diagnostica')
        c.execute("UPDATE accounts SET enabled=0,active=0,rev=rev+1,status='Lotto verificato manualmente: filtro in pausa' WHERE id=?", (aid,))
        c.execute("DELETE FROM restore_batch_v318 WHERE account=? AND phase='review'", (aid,))
        C.event(c, aid, None, None, 'Revisione manuale lotto: filtro lasciato in pausa')
        C.WAKE.set()

def batch_group_v318(rows):
    if not rows:
        return []
    group = []
    first = None
    for row in rows:
        try:
            p = C.json.loads(row['payload'])
            ident, aid, folder, validity, uid = p['identity']
            if row['kind'] != 'quarantine' or p['action'] not in ('restore','restore-ham') or type(aid) is not int or aid <= 0 or type(ident) is not int or ident <= 0:
                break
            key = (row['batch'], aid, p['action'], p['account_identity'], folder, validity)
        except (ValueError,TypeError,KeyError,IndexError):
            break
        if first is None:
            first = key
        if first != key:
            break
        group.append((row['id'], p))
        if len(group) >= C.BATCH_LIMIT_V318:
            break
    return group if len(group)>=2 else []

def batch_begin_v318(group):
    p = group[0][1]
    aid = p['identity'][1]
    with C.LOCK, C.db() as c:
        c.execute('BEGIN IMMEDIATE')
        if C.manual_paused(c) or C.maintenance() or (C.STATE/'update-request.json').exists():
            return None
        a = c.execute('SELECT * FROM accounts WHERE id=?', (aid,)).fetchone()
        if (not a or not a['enabled'] or C.restricted_account(a)
            or not C.professional_policy(c, aid)['resume_restore']
            or C.move_blocked(c, aid) or C.batch_uncertain_v318(c, aid)
            or [a[k] for k in ('host','username','auth','folder')] != p['account_identity']):
            return None
        first = c.execute("SELECT batch FROM manual_tasks WHERE id=? AND state='In attesa'", (group[0][0],)).fetchone()
        if not first:
            return None
        token = C.secrets.token_hex(16)
        rev = a['rev']+1
        c.execute("INSERT INTO restore_batch_v318(account,token,batch,original_enabled,original_active,rev,phase,started,target) VALUES(?,?,?,?,?,?,'active',?,?)",
                  (aid, token, first['batch'], a['enabled'], a['active'], rev, int(C.time.time()), len(group)))
        if c.execute('UPDATE accounts SET enabled=0,active=0,rev=?,status=? WHERE id=? AND rev=?', (rev,C.BATCH_STATUS_V318,aid,a['rev'])).rowcount!=1:
            raise ValueError('Casella cambiata prima del lotto')
        return token

def batch_run_v318(group, aid, token):
    clean = True
    started = C.time.monotonic()
    worked = False
    try:
        for task, p in group:
            if (C.time.monotonic()-started >= C.BATCH_SECONDS_V318 or C.maintenance()
                or (C.STATE/'update-request.json').exists() or not C.memory_available()):
                break
            with C.LOCK, C.db() as c:
                c.execute('BEGIN IMMEDIATE')
                if C.manual_paused(c):
                    break
                a = c.execute('SELECT * FROM accounts WHERE id=?', (aid,)).fetchone()
                b = c.execute("SELECT * FROM restore_batch_v318 WHERE account=? AND token=? AND phase='active'", (aid,token)).fetchone()
                if (not a or not b or a['rev']!=b['rev'] or a['enabled']!=0 or a['active']!=0
                    or a['status']!=C.BATCH_STATUS_V318 or C.batch_uncertain_v318(c, aid)):
                    clean=False
                    break
                row = c.execute("SELECT state,payload FROM manual_tasks WHERE id=?", (task,)).fetchone()
                if not row or row['state']!='In attesa' or C.json.loads(row['payload'])!=p:
                    break
                c.execute("UPDATE restore_batch_v318 SET task=?,verified=0 WHERE account=? AND token=?", (task,aid,token))
            marker = C.BATCH_V318.set((aid,token,task))
            try:
                did = C.manual_step_one_v318()
                worked = worked or did
            finally:
                C.BATCH_V318.reset(marker)
            with C.db() as c:
                b = c.execute('SELECT phase,verified FROM restore_batch_v318 WHERE account=? AND token=?', (aid,token)).fetchone()
                row = c.execute('SELECT state FROM manual_tasks WHERE id=?', (task,)).fetchone()
                if did and b and b['phase']=='active' and b['verified']==1 and row and row['state']=='Completato':
                    continue
                # A pause/cancel before claiming this task causes no mutation.
                if not did and b and b['phase']=='active' and b['verified']==0 and row and row['state'] in ('In attesa','Annullato') and not C.batch_uncertain_v318(c,aid):
                    break
                clean=False
                break
        return worked
    except BaseException:
        clean=False
        raise
    finally:
        C.batch_finish_v318(aid,token,clean)

def manual_step():
    if not C.BATCH_LOCK_V318.acquire(False):
        return False
    try:
        if C.maintenance() or (C.STATE/'update-request.json').exists() or not C.memory_available():
            return False
        with C.db() as c:
            if C.manual_paused(c):
                return False
            rows = c.execute(C.MANUAL_PENDING_V318+' ORDER BY id LIMIT 5', (int(C.time.time()),)).fetchall()
        group = C.batch_group_v318(rows)
        if group:
            aid=group[0][1]['identity'][1]
            lease=C.ACCOUNT_LEASES.hold(C.account_key(aid))
            try:
                lease.__enter__()
            except C.AccountBusy:
                return C.manual_step_one_v318()
            try:
                token=C.batch_begin_v318(group)
                if token:
                    return C.batch_run_v318(group,aid,token)
            finally:
                lease.__exit__(None,None,None)
        return C.manual_step_one_v318()
    finally:
        C.BATCH_LOCK_V318.release()
