#!/usr/bin/env python3
"""Materialize MailGuard 4.4.8 from published 4.4.7, without changing IPTM."""
import hashlib,json,pathlib,re,zipfile
ROOT=pathlib.Path(__file__).resolve().parents[1]
old=ROOT/'mailguard/4.4.7';new=ROOT/'mailguard/4.4.8'
def replace(s,a,b):
    if s.count(a)!=1:raise ValueError('Template drift: '+a[:120])
    return s.replace(a,b)
if new.exists():
    assert (new/'build_448.py').is_file()
    raise SystemExit(0)
for p in sorted(old.rglob('*')):
    if not p.is_file() or p.suffix not in ('.py','.sh','.md') or p.name.startswith('AGGIORNA_'):continue
    dest=new/str(p.relative_to(old)).replace('_447.py','_448.py')
    dest.parent.mkdir(parents=True,exist_ok=True)
    s=p.read_text()
    if p.name=='test_spam_447.py':s=s.replace("'version':'4.4.8'","'version':'4.4.9'")
    s=s.replace('4.4.7','4.4.8').replace('_447.py','_448.py').replace('register_447','register_448').replace('known447.json','known448.json').replace('ACCESSIBILITY_447.json','ACCESSIBILITY_448.json')
    s=re.sub(r'\b(test_[a-z_]+|build|install)_447\b',r'\1_448',s)
    dest.write_text(s)
with zipfile.ZipFile(old/'MailGuard_Rspamd_4.4.7_UPDATE_SSH.zip') as z:
    m=json.loads(z.read('manifest.json'));assert m['version']=='4.4.7'
    h=tuple(hashlib.sha256(z.read(k)).hexdigest() for k in ('mailguard.py','mailguard_modules316.zip'))
    assert h==tuple(m['sha256'][k] for k in ('mailguard.py','mailguard_modules316.zip'))
p=new/'backup_admin.py';s=p.read_text()
s=replace(s,"PATTERN=re.compile(",f"KNOWN['4.4.7']={h!r}\nPATTERN=re.compile(")
s=s.replace("'4.4.6') and target=='4.4.8'","'4.4.6','4.4.7') and target=='4.4.8'").replace("'4.4.6') and enabled==0","'4.4.6','4.4.7') and enabled==0")
p.write_text(s)
p=new/'install_448.py';p.write_text(p.read_text().replace('4.4.6/4.4.8.','4.4.6/4.4.7/4.4.8.'))
p=new/'test_deployment_448.py';s=p.read_text()
s=replace(s,"prev446,new=[payload(p) for p in sys.argv[1:]]","prev446,prev447,new=[payload(p) for p in sys.argv[1:]]")
s=replace(s,"package=Path(sys.argv[23]).resolve()","package=Path(sys.argv[24]).resolve()")
s=replace(s,"'4.4.6':prev446,'4.4.8':new","'4.4.6':prev446,'4.4.7':prev447,'4.4.8':new")
s=replace(s,"('4.4.6',prev446)]:","('4.4.6',prev446),('4.4.7',prev447)]:")
p.write_text(s)


src=new/'src/mailguard_modules316'
p=src/'u22_reconciliation.py';s=p.read_text()
a=s.index('        # A failed restore or unknown destination in this recovered work')
b=s.index("        status='Recupero automatico:",a)
s=s[:a]+'''        # Original mode is authorization, not a confidence score about
        # training. Isolated Bayes failures or failed non-mutating tasks must
        # never silently change it. A genuine unresolved MOVE was already
        # rejected above. An accepted restore without identified destination
        # and without confirmed protection needs additional verification.
        active=int(t['original_active'])
        if active and scope is not None and not scope[0]:
            c.execute("UPDATE accounts SET status='Ripresa modalità attiva sospesa: INBOX non selezionata' WHERE id=? AND rev=?",(aid,t['rev']))
            return False
        if active and not t['safe_active']:
            unresolved=c.execute("""SELECT 1 FROM manual_tasks t JOIN quarantine q
                ON q.id=CASE WHEN json_valid(t.payload) THEN json_extract(t.payload,'$.identity[0]') END
                WHERE t.kind='quarantine' AND q.account=? AND (t.batch=? OR t.id>=?)
                AND CASE WHEN json_valid(t.payload) THEN json_extract(t.payload,'$.identity[1]')=? AND json_extract(t.payload,'$.action') IN ('restore','restore-ham') ELSE 0 END
                AND q.state='Ripristinato · UID non noto' LIMIT 1""",(aid,t['batch'],t['first_task'],aid)).fetchone()
            if unresolved:
                c.execute("UPDATE accounts SET status='Ripresa modalità attiva sospesa: verificare UID del messaggio ripristinato in Diagnostica' WHERE id=? AND rev=?",(aid,t['rev']))
                return False
'''+s[b:]
p.write_text(s)
# If the destination UID is known, the durable UID exception is sufficient
# for preserving active mode. If an unknown destination is also unprotected,
# keep the original intent available for read-only reconciliation instead of
# discarding the evidence. Never repeat the remote mutation.
p=src/'u17_quarantine.py';s=p.read_text()
s=replace(s,"                        c.execute('DELETE FROM move_intent WHERE account=?', (a['id'],))\n                        _mg_context316.event(c, a['id'], q['uid'], q['score'], 'Ripristino quarantena confermato' if dest else 'Ripristino quarantena: UID destinazione non noto')",'''                        unresolved_restore=bool((batch318 or ticket) and not dest and not protection)
                        if unresolved_restore:
                            c.execute("UPDATE quarantine SET state='Esito da verificare' WHERE id=?",(ident,))
                        else:
                            c.execute('DELETE FROM move_intent WHERE account=?', (a['id'],))
                        _mg_context316.event(c, a['id'], q['uid'], q['score'], 'Ripristino quarantena confermato' if dest else 'Ripristino quarantena: UID destinazione non noto')''')
# ticket is only evaluated in the non-batch branch; short circuit above is intentional.
s=replace(s,"                            if not dest or not protection:\n                                c.execute(\"UPDATE restore_resume_v446 SET safe_active=0 WHERE account=? AND rev=?\",(a['id'],a['rev']))","                            if unresolved_restore:\n                                c.execute(\"UPDATE restore_resume_v446 SET safe_active=0 WHERE account=? AND rev=?\",(a['id'],a['rev']))")
p.write_text(s)
p=new/'test_spam_448.py';s=p.read_text()
anchor="    # Preserve simulation and explicit manual pause; revision changes cancel ticket."
s=replace(s,anchor,'''    # Interrupted work is not a request to change the filter mode.
    # An unverified controller step with no outstanding remote mutation
    # must restore the original active mode, even with safe_active=0.
    with m.db() as c:
        c.execute("UPDATE accounts SET enabled=0,active=0 WHERE id=1")
        c.execute("INSERT INTO restore_resume_v446 VALUES(1,?,1,'isolated-learning',999999,0)",(rev,))
        cursor=c.execute('SELECT cursor,validity FROM accounts WHERE id=1').fetchone()
    require(m.recovery_account_v438(1) and account()['enabled']==1 and account()['active']==1,'isolated interruption restores real mode, never simulation')
    require(tuple(sql('SELECT cursor,validity FROM accounts WHERE id=1')[0])==tuple(cursor),'preserve scan position')
    with m.db() as c:
        c.execute("UPDATE accounts SET enabled=0,active=0 WHERE id=1")
        c.execute("INSERT INTO restore_resume_v446 VALUES(1,?,1,'pending-move',999999,0)",(rev,))
        c.execute("INSERT INTO move_intent VALUES(1,'Spam',17,999999,'restore',12345)")
    real_probe=m.reconcile_move;m.reconcile_move=lambda *a:'Evidenza insufficiente'
    require(not m.recovery_account_v438(1) and not account()['enabled'],'uncertain MOVE retains active mode ticket without enabling scan')
    require(sql('SELECT original_active FROM restore_resume_v446')[0][0]==1,'original mode retained')
    m.reconcile_move=real_probe
    with m.db() as c:c.execute('DELETE FROM move_intent WHERE account=1')
    require(m.recovery_account_v438(1) and account()['active']==1,'real mode resumes after intent resolved')
'''+anchor)
p.write_text(s)
(new/'README.md').write_text('# MailGuard 4.4.8 — ripresa nella modalità originaria\n\nLa ripresa automatica dopo addestramento recuperato usa esattamente il modo autorizzato nel registro persistente: attiva (analisi e MOVE reali) o simulazione. Un apprendimento isolato o un task non confermato non trasforma più la modalità attiva in simulazione. Gli intenti MOVE realmente incerti continuano a bloccare la ripresa; una richiesta di ripresa conserva il modo originale fino alla riconciliazione. Un ripristino senza UID e senza protezione conserva l’intento per verifica in sola lettura. La pausa volontaria, la revoca del consenso, la revisione e le restrizioni della casella restano vincolanti. Nessun azzeramento cursore. Se una vecchia versione ha già consumato il registro della modalità originaria, non è possibile dedurlo automaticamente: selezionare una volta Attiva dal cursore attuale. Nessuna modifica IPTM.\n')
for p in new.rglob('*.py'):compile(p.read_bytes(),str(p),'exec')
