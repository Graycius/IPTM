#!/usr/bin/env python3
"""Materialize MailGuard 4.4.6 from published 4.4.5, without changing IPTM."""
import hashlib,json,pathlib,re,zipfile
ROOT=pathlib.Path(__file__).resolve().parents[1]
old=ROOT/'mailguard/4.4.5';new=ROOT/'mailguard/4.4.6'
def replace(s,a,b):
    if s.count(a)!=1:raise ValueError('Template drift: '+a[:120])
    return s.replace(a,b)
if new.exists():
    assert (new/'build_446.py').is_file()
    raise SystemExit(0)
for p in sorted(old.rglob('*')):
    if not p.is_file() or p.suffix not in ('.py','.sh','.md') or p.name.startswith('AGGIORNA_'):continue
    dest=new/str(p.relative_to(old)).replace('_445.py','_446.py')
    dest.parent.mkdir(parents=True,exist_ok=True)
    s=p.read_text()
    if p.name=='test_spam_445.py':s=s.replace("'version':'4.4.6'","'version':'4.4.7'")
    s=s.replace('4.4.5','4.4.6').replace('_445.py','_446.py').replace('register_445','register_446').replace('known445.json','known446.json').replace('ACCESSIBILITY_445.json','ACCESSIBILITY_446.json')
    s=re.sub(r'\b(test_[a-z_]+|build|install)_445\b',r'\1_446',s)
    dest.write_text(s)
with zipfile.ZipFile(old/'MailGuard_Rspamd_4.4.5_UPDATE_SSH.zip') as z:
    m=json.loads(z.read('manifest.json'));assert m['version']=='4.4.5'
    h=tuple(hashlib.sha256(z.read(k)).hexdigest() for k in ('mailguard.py','mailguard_modules316.zip'))
    assert h==tuple(m['sha256'][k] for k in ('mailguard.py','mailguard_modules316.zip'))
p=new/'backup_admin.py';s=p.read_text()
s=replace(s,"PATTERN=re.compile(",f"KNOWN['4.4.5']={h!r}\nPATTERN=re.compile(")
s=s.replace("'4.4.4') and target=='4.4.6'","'4.4.4','4.4.5') and target=='4.4.6'").replace("'4.4.4') and enabled==0","'4.4.4','4.4.5') and enabled==0")
p.write_text(s)
p=new/'install_446.py';p.write_text(p.read_text().replace('4.4.4/4.4.6.','4.4.4/4.4.5/4.4.6.'))
p=new/'test_deployment_446.py';s=p.read_text()
s=replace(s,"prev444,new=[payload(p) for p in sys.argv[1:]]","prev444,prev445,new=[payload(p) for p in sys.argv[1:]]")
s=replace(s,"package=Path(sys.argv[21]).resolve()","package=Path(sys.argv[22]).resolve()")
s=replace(s,"'4.4.4':prev444,'4.4.6':new","'4.4.4':prev444,'4.4.5':prev445,'4.4.6':new")
s=replace(s,"('4.4.4',prev444)]:","('4.4.4',prev444),('4.4.5',prev445)]:")
p.write_text(s)
src=new/'src/mailguard_modules316'
p=src/'u19_training.py';s=p.read_text()
s=replace(s,"            _mg_context316.recovery_init_v319(c)",'''            c.execute("""CREATE TABLE IF NOT EXISTS restore_resume_v446(
                account INTEGER PRIMARY KEY, rev INTEGER NOT NULL,
                original_active INTEGER NOT NULL CHECK(original_active IN (0,1)),
                batch TEXT NOT NULL, first_task INTEGER NOT NULL,
                safe_active INTEGER NOT NULL CHECK(safe_active IN (0,1)))""")
            c.execute("""CREATE TRIGGER IF NOT EXISTS mg_restore_resume_delete_v446
                AFTER DELETE ON accounts BEGIN DELETE FROM restore_resume_v446 WHERE account=OLD.id; END""")
            c.execute("""CREATE TRIGGER IF NOT EXISTS mg_restore_resume_rev_v446
                AFTER UPDATE OF rev ON accounts WHEN NEW.rev!=OLD.rev
                BEGIN DELETE FROM restore_resume_v446 WHERE account=OLD.id; END""")
            _mg_context316.recovery_init_v319(c)''')
# Keep the original suspension controller separate from the deferred resumption.
s=replace(s,"            if (not a or (not a['enabled'] and a['active']) or _mg_context316.restricted_account(a)","            if (not a or c.execute('SELECT 1 FROM restore_resume_v446 WHERE account=?',(aid,)).fetchone() or (not a['enabled'] and a['active']) or _mg_context316.restricted_account(a)")
p.write_text(s)
p=src/'u17_quarantine.py';s=p.read_text()
s=replace(s,"                        else:\n                            c.execute(\"UPDATE accounts SET enabled=0,active=0,rev=rev+1,status='Ripristino quarantena: filtro sospeso' WHERE id=?\", (a['id'],))",'''                        else:
                            # Recovery owns the suspension, so a verified residual
                            # restore must not invalidate its original mode ticket.
                            ticket=c.execute("SELECT 1 FROM restore_resume_v446 WHERE account=? AND rev=?",(a['id'],a['rev'])).fetchone()
                            if ticket:
                                c.execute("UPDATE accounts SET enabled=0,active=0,status='Ripristino recuperato: filtro sospeso fino a fine coda' WHERE id=? AND rev=?",(a['id'],a['rev']))
                            else:
                                c.execute("UPDATE accounts SET enabled=0,active=0,rev=rev+1,status='Ripristino quarantena: filtro sospeso' WHERE id=?", (a['id'],))''')
s=replace(s,"                        if dest and protection and resume and (not _mg_context316.move_blocked(c, a['id']))",'''                        if ticket:
                            if not dest or not protection:
                                c.execute("UPDATE restore_resume_v446 SET safe_active=0 WHERE account=? AND rev=?",(a['id'],a['rev']))
                            c.execute("UPDATE accounts SET status='Recupero completamento coda: ripresa filtro programmata' WHERE id=? AND rev=? AND enabled=0 AND active=0",(a['id'],a['rev']))
                            return 'Ripristino registrato; ripresa filtro al termine della coda dopo verifica.'
                        if dest and protection and resume and (not _mg_context316.move_blocked(c, a['id']))''')
p.write_text(s)
p=src/'u22_reconciliation.py';s=p.read_text()
anchor='    def recovery_account_v438(aid):'
s=replace(s,anchor,'''    def resume_recovered_filter_v446(c, aid):
        """One transaction, under account lease/global lock: restore only consented mode."""
        t=c.execute('SELECT * FROM restore_resume_v446 WHERE account=?',(aid,)).fetchone()
        if not t:return False
        a=c.execute('SELECT * FROM accounts WHERE id=?',(aid,)).fetchone()
        if (not a or a['rev']!=t['rev'] or a['enabled'] or a['active']
            or _mg_context316.restricted_account(a)
            or not _mg_context316.professional_policy(c,aid)['resume_restore']):
            c.execute('DELETE FROM restore_resume_v446 WHERE account=?',(aid,))
            return False
        if _mg_context316.manual_paused(c) or _mg_context316.maintenance() or (_mg_context316.STATE/'update-request.json').exists():return False
        if _mg_context316.batch_uncertain_v318(c,aid) or c.execute('SELECT 1 FROM restore_batch_v318 WHERE account=?',(aid,)).fetchone():return False
        if c.execute("""SELECT 1 FROM manual_tasks WHERE state IN ('In attesa','In corso','Differito')
             AND CASE WHEN json_valid(payload) THEN CASE WHEN kind='quarantine' THEN json_extract(payload,'$.identity[1]') ELSE json_extract(payload,'$.account') END END=? LIMIT 1""",(aid,)).fetchone():return False
        scope=c.execute('SELECT inbox FROM scan_choices WHERE account=?',(aid,)).fetchone()
        if scope is not None and not scope[0] and not c.execute('SELECT 1 FROM scan_folders WHERE account=?',(aid,)).fetchone():
            c.execute('DELETE FROM restore_resume_v446 WHERE account=?',(aid,));return False
        # A failed restore or unknown destination in this recovered work is
        # not authorization to move mail automatically. Resume scanning in
        # simulation instead; acknowledged Bayes-only uncertainty is isolated.
        unsafe=c.execute("""SELECT 1 FROM manual_tasks t LEFT JOIN quarantine q
            ON q.id=CASE WHEN json_valid(t.payload) THEN json_extract(t.payload,'$.identity[0]') END
            WHERE t.kind='quarantine' AND (t.batch=? OR t.id>=?)
            AND CASE WHEN json_valid(t.payload) THEN json_extract(t.payload,'$.identity[1]')=? AND json_extract(t.payload,'$.action') IN ('restore','restore-ham') ELSE 0 END
            AND t.state!='Annullato' AND (t.state!='Completato' OR q.id IS NULL OR q.state NOT IN ('Ripristinato','Ripristinato · riconciliato')) LIMIT 1""",(t['batch'],t['first_task'],aid)).fetchone()
        active=int(bool(t['original_active'] and t['safe_active'] and not unsafe and (scope is None or scope[0])))
        status='Recupero automatico: scansione ripresa in modalità attiva' if active else 'Recupero automatico: scansione ripresa in simulazione'
        if c.execute('UPDATE accounts SET enabled=1,active=?,status=? WHERE id=? AND rev=? AND enabled=0 AND active=0',(active,status,aid,t['rev'])).rowcount!=1:return False
        c.execute('DELETE FROM restore_resume_v446 WHERE account=?',(aid,))
        _mg_context316.admin_event(c,'restore_filter_auto_resume',aid)
        _mg_context316.event(c,aid,None,None,status)
        _mg_context316.WAKE.set()
        return True
    _mg_context316.resume_recovered_filter_v446=resume_recovered_filter_v446

'''+anchor)
s=replace(s,"        Never reactivate an account, repeat a mutation or discard evidence.","        Resume only previously enabled, consented accounts after residual work; never repeat uncertain mutations.")
s=replace(s,"                        if not a or not b or a['enabled'] or a['active'] or a['rev']!=b['rev'] or _mg_context316.restricted_account(a) or _mg_context316.batch_uncertain_v318(c,aid):return bool(rows)","                        if not b:return _mg_context316.resume_recovered_filter_v446(c,aid) or bool(rows)\n                        if not a or a['enabled'] or a['active'] or a['rev']!=b['rev'] or _mg_context316.restricted_account(a) or _mg_context316.batch_uncertain_v318(c,aid):return bool(rows)")
s=replace(s,'''                        # Release only the controller. Failed tasks stay failed,
                        # pending tasks retain their authorization and the filter
                        # stays paused. No assertion about unproved messages.
                        c.execute("DELETE FROM restore_batch_v318 WHERE account=? AND token=? AND phase='review'",(aid,b['token']))
                        c.execute("UPDATE accounts SET status='Lotto interrotto isolato: coda residua disponibile; filtro in pausa' WHERE id=? AND rev=?",(aid,a['rev']))''','''                        # Persist original mode before releasing the controller.
                        # Revision trigger cancels the ticket on explicit changes.
                        resume=bool(b['original_enabled']==1 and b['original_active'] in (0,1) and _mg_context316.professional_policy(c,aid)['resume_restore'])
                        if resume:
                            first=c.execute("SELECT COALESCE(MIN(id),(SELECT COALESCE(MAX(id),0)+1 FROM manual_tasks)) FROM manual_tasks WHERE state IN ('In attesa','In corso','Differito') AND CASE WHEN json_valid(payload) THEN CASE WHEN kind='quarantine' THEN json_extract(payload,'$.identity[1]') ELSE json_extract(payload,'$.account') END END=?",(aid,)).fetchone()[0]
                            safe=int(b['task'] is None or b['verified']==1)
                            c.execute('INSERT OR IGNORE INTO restore_resume_v446 VALUES(?,?,?,?,?,?)',(aid,a['rev'],b['original_active'],b['batch'],first,safe))
                        c.execute("DELETE FROM restore_batch_v318 WHERE account=? AND token=? AND phase='review'",(aid,b['token']))
                        c.execute("UPDATE accounts SET status=? WHERE id=? AND rev=?",('Lotto recuperato: filtro riprende automaticamente a fine coda' if resume else 'Lotto interrotto isolato: coda residua disponibile; filtro in pausa',aid,a['rev']))
                        if resume:_mg_context316.resume_recovered_filter_v446(c,aid)''')
s=replace(s,"                OR EXISTS(SELECT 1 FROM move_intent mi WHERE mi.account=a.id)\n                ORDER BY","                OR EXISTS(SELECT 1 FROM move_intent mi WHERE mi.account=a.id)\n                OR EXISTS(SELECT 1 FROM restore_resume_v446 r WHERE r.account=a.id)\n                ORDER BY")
p.write_text(s)
# Preserve original test scenario (no automatic resumption consent) and add a real runtime fixture.
p=new/'test_spam_446.py';s=p.read_text()
anchor="    # A true MOVE uncertainty must not be blindly closed even if review exists."
s=replace(s,anchor,'''    # Explicitly opted-in recovered filter: persist original mode during residual work.
    with m.db() as c:
        c.execute("INSERT OR REPLACE INTO professional_policy(account,phishing,malware,require_av,resume_restore) VALUES(1,NULL,0,0,1)")
        c.execute("INSERT INTO restore_batch_v318(account,token,batch,original_enabled,original_active,rev,phase,started,target,done) VALUES(1,'resume-token','resume-batch',1,1,?,'review',12345,2,1)",(rev,))
        c.execute("DELETE FROM manual_tasks")
    m.manual_enqueue('training',[dict(p,uid=805,rev=rev,action='learn-ham')])
    require(m.recovery_account_v438(1),'release interrupted controller with resume ticket')
    require(account()['enabled']==0 and len(sql('SELECT * FROM restore_resume_v446'))==1,'remain paused until queue drained')
    learned=[];m.train_one=lambda p:learned.append(p['uid']) or 'synthetic learning scheduler'
    require(m.manual_step() and learned==[805],'residual learning runs')
    m.train_one=original_train
    m.recovery_tick_v438()
    require(account()['enabled']==1 and account()['active']==1 and account()['rev']==rev,'resume original active mode without resetting cursor or revision')
    require(not sql('SELECT * FROM restore_resume_v446'),'ticket consumed')
    # Preserve simulation and explicit manual pause; revision changes cancel ticket.
    with m.db() as c:
        c.execute("UPDATE accounts SET enabled=0,active=0 WHERE id=1")
        c.execute("INSERT INTO restore_resume_v446 VALUES(1,?,0,'resume-batch',999999,1)",(rev,))
    require(m.recovery_account_v438(1) and account()['enabled']==1 and account()['active']==0,'simulation restored')
    with m.db() as c:
        c.execute("UPDATE accounts SET enabled=0,active=0 WHERE id=1")
        c.execute("INSERT INTO restore_resume_v446 VALUES(1,?,1,'resume-batch',999999,1)",(rev,))
        c.execute("UPDATE accounts SET rev=rev+1 WHERE id=1")
    require(not sql('SELECT * FROM restore_resume_v446') and not account()['enabled'],'explicit pause invalidates ticket')
    rev=account()['rev']
'''+anchor)
# Make baseline test explicitly not opted in.
s=replace(s,"    # The fixture mocks Fernet, so supply a test-only HMAC key.","    with m.db() as c:c.execute('UPDATE professional_policy SET resume_restore=0 WHERE account=1')\n    # The fixture mocks Fernet, so supply a test-only HMAC key.")
p.write_text(s)
(new/'README.md').write_text('# MailGuard 4.4.6 — ripresa del filtro dopo recupero automatico\n\nIl recupero ogni 60 secondi conserva in SQLite la modalità precedente quando la ripresa dopo ripristino era autorizzata. La coda residua viene completata senza ripetere operazioni incerte; solo dopo si riabilita INBOX. Pausa manuale, cambio configurazione e incertezza MOVE impediscono la ripresa non autorizzata. In caso di protezione o ripristino non confermati riprende in simulazione. La modalità originaria dei lotti già eliminati dalle versioni precedenti non può essere ricostruita: riattivare una volta dalla dashboard dopo la verifica della coda. Nessuna modifica IPTM o riaddestramento.\n')
for p in new.rglob('*.py'):compile(p.read_bytes(),str(p),'exec')
