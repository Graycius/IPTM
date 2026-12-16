#!/usr/bin/env python3
"""Materialize MailGuard 4.4.10 without modifying previous releases."""
import hashlib,json,pathlib,re,zipfile,subprocess
ROOT=pathlib.Path(__file__).resolve().parents[1]
old=ROOT/'mailguard/4.4.9';new=ROOT/'mailguard/4.4.10'
def once(s,a,b):
    if s.count(a)!=1:raise ValueError('Template drift: '+a[:120])
    return s.replace(a,b)
if new.exists():
    raise SystemExit('Refuse to overwrite candidate')
# Verify the published 4.4.9 runtime before copying. Test-only changes are allowed.
with zipfile.ZipFile(old/'MailGuard_Rspamd_4.4.9_UPDATE_SSH.zip') as z:
    m=json.loads(z.read('manifest.json'))
    assert m['version']=='4.4.9'
    h=tuple(hashlib.sha256(z.read(k)).hexdigest() for k in ('mailguard.py','mailguard_modules316.zip'))
    assert h==tuple(m['sha256'][k] for k in ('mailguard.py','mailguard_modules316.zip'))
    import io
    with zipfile.ZipFile(io.BytesIO(z.read('mailguard_modules316.zip'))) as mods:
        for p in (old/'src/mailguard_modules316').glob('*.py'):
            assert p.read_bytes()==mods.read('mailguard_modules316/'+p.name),p
for p in sorted(old.rglob('*')):
    if not p.is_file() or p.suffix not in ('.py','.sh','.md'):continue
    dest=new/str(p.relative_to(old)).replace('_449.py','_4410.py').replace('AGGIORNA_4.4.9.sh','AGGIORNA_4.4.10.sh')
    dest.parent.mkdir(parents=True,exist_ok=True)
    s=p.read_text()
    if p.name=='test_spam_449.py':s=s.replace("'version':'4.4.10'","'version':'4.4.11'")
    s=s.replace('4.4.9','4.4.10').replace('_449.py','_4410.py').replace('register_449','register_4410').replace('known449.json','known4410.json').replace('ACCESSIBILITY_449.json','ACCESSIBILITY_4410.json')
    s=re.sub(r'\b(test_[a-z_]+|build|install)_449\b',r'\1_4410',s)
    dest.write_text(s)
p=new/'backup_admin.py';s=p.read_text()
s=once(s,"PATTERN=re.compile(",f"KNOWN['4.4.9']={h!r}\nPATTERN=re.compile(")
s=s.replace("'4.4.8') and target=='4.4.10'","'4.4.8','4.4.9') and target=='4.4.10'").replace("'4.4.8') and enabled==0","'4.4.8','4.4.9') and enabled==0")
p.write_text(s)
p=new/'install_4410.py';p.write_text(p.read_text().replace('4.4.8/4.4.10.','4.4.8/4.4.9/4.4.10.'))
p=new/'test_deployment_4410.py';s=p.read_text()
s=once(s,"prev448,new=[payload(p) for p in sys.argv[1:]]","prev448,prev449,new=[payload(p) for p in sys.argv[1:]]")
s=once(s,"package=Path(sys.argv[25]).resolve()","package=Path(sys.argv[26]).resolve()")
s=once(s,"'4.4.8':prev448,'4.4.10':new","'4.4.8':prev448,'4.4.9':prev449,'4.4.10':new")
s=once(s,"('4.4.8',prev448)]:","('4.4.8',prev448),('4.4.9',prev449)]:")
p.write_text(s)
src=new/'src/mailguard_modules316'
p=src/'u11_scheduler.py';s=p.read_text()
s=once(s,"def bind(_mg_context316):\n",'''def bind(_mg_context316):
    # The scheduler publishes only the account ID of the first eligible queued
    # operation. Reading this scalar is safe between committed messages.
    _mg_context316.MANUAL_PRIORITY_ACCOUNT_V4410 = None

    def manual_account_v4410(row):
        if not row:return None
        try:
            p=_mg_context316.json.loads(row['payload'])
            aid=p['identity'][1] if row['kind']=='quarantine' else p['account']
            return aid if type(aid) is int and aid>0 else None
        except (ValueError,TypeError,KeyError,IndexError):
            return None
    _mg_context316.manual_account_v4410=manual_account_v4410

    def manual_priority_v4410(aid):
        # Never interrupt an explicit manual retry or the currently executing
        # operation; only the background observation may yield.
        return _mg_context316.SCAN_CONTEXT.get() and _mg_context316.MANUAL_PRIORITY_ACCOUNT_V4410==aid
    _mg_context316.manual_priority_v4410=manual_priority_v4410
''')
s=once(s,"            if _mg_context316.retry_allowed(a):\n","            if _mg_context316.manual_priority_v4410(a['id']):return\n            if _mg_context316.retry_allowed(a):\n")
s=once(s,"                    _mg_context316.scan(a)\n","                    _mg_context316.scan(a)\n                if _mg_context316.manual_priority_v4410(a['id']):return\n")
s=once(s,"                        _mg_context316.scan(fresh, av_retry=True)\n","                        _mg_context316.scan(fresh, av_retry=True)\n                if _mg_context316.manual_priority_v4410(a['id']):return\n")
s=once(s,"                    _mg_context316.perf_add(extra_deferred=1)\n","                    _mg_context316.perf_add(extra_deferred=1)\n                if _mg_context316.manual_priority_v4410(a['id']):return\n")
# Publish priority before scheduling any new scan. Clear it when paused,
# even if an old task is still being drained.
s=once(s,"                if not paused:\n                    with _mg_context316.IDLE_DIRTY_LOCK:",
"""                _mg_context316.MANUAL_PRIORITY_ACCOUNT_V4410 = None if paused else _mg_context316.manual_account_v4410(manual_row)
                if not paused:
                    with _mg_context316.IDLE_DIRTY_LOCK:""")
a=s.index("                    reserved = None\n")
b=s.index("                    if manual_future is None",a)
s=s[:a]+"                    reserved = _mg_context316.MANUAL_PRIORITY_ACCOUNT_V4410\n"+s[b:]
s=once(s,"                    elif manual_row and manual_turn and (manual_future is None):","                    elif manual_row and manual_turn and (manual_future is None) and _mg_context316.memory_available():")
# Avoid stale reservations after a scheduler failure.
s=once(s,"            except Exception as exc:\n                _mg_context316.LOG.error('Worker: %s', type(exc).__name__)","            except Exception as exc:\n                _mg_context316.MANUAL_PRIORITY_ACCOUNT_V4410=None\n                _mg_context316.LOG.error('Worker: %s', type(exc).__name__)")
p.write_text(s)
for name,indent,check in [('u09_scan_inbox.py','            ','0 if uid in prepared else index'),('u10_scan_extra.py','                ','index')]:
    p=src/name;s=p.read_text()
    s=once(s,indent+"if batch and (not _mg_context316.slice_allowed(deadline, 0)):",
           indent+"if _mg_context316.manual_priority_v4410(a['id']) or (batch and not _mg_context316.slice_allowed(deadline, 0)):")
    s=once(s,indent+"    if not _mg_context316.slice_allowed(deadline, "+check+"):",
           indent+"    if _mg_context316.manual_priority_v4410(a['id']) or not _mg_context316.slice_allowed(deadline, "+check+"):")
    p.write_text(s)
# Preserve existing SQLite names and protection rules. Only safe message
# boundaries are changed; the transaction containing MOVE is not touched.
p=new/'test_runtime_4410.py';s=p.read_text()
s=once(s,"    reset(7,action='restore-ham')",'''    # Priority is account-specific and only affects automatic observation.
    check(m.manual_account_v4410({'kind':'quarantine','payload':'{"identity":[7,1]}'})==1,'quarantine priority identity')
    check(m.manual_account_v4410({'kind':'training','payload':'{"account":2}'})==2,'training priority identity')
    for raw in ('{}','null','{"account":true}','{"account":-1}','{"account":"1"}'):
        check(m.manual_account_v4410({'kind':'training','payload':raw}) is None,'malformed priority rejected')
    m.MANUAL_PRIORITY_ACCOUNT_V4410=1
    check(not m.manual_priority_v4410(1),'manual execution unaffected')
    token=m.SCAN_CONTEXT.set(True)
    try:
        check(m.manual_priority_v4410(1) and not m.manual_priority_v4410(2),'background yield only for queued account')
        m.MANUAL_PRIORITY_ACCOUNT_V4410=None
        check(not m.manual_priority_v4410(1),'cleared priority releases scanner')
    finally:m.SCAN_CONTEXT.reset(token)
    reset(7,action='restore-ham')''')
p.write_text(s)
(new/'README.md').write_text('# MailGuard 4.4.10 — priorità operazioni e continuità\n\nLa scansione automatica cede il turno alla prima operazione manuale idonea della stessa casella prima del prossimo messaggio, senza interrompere un MOVE, un apprendimento o una transazione in corso. Le altre caselle proseguono. Nessun nuovo retry di mutazioni incerte; pausa, revisione, UIDVALIDITY, veti AI e protezione degli account istituzionali invariati. Nessuna migrazione distruttiva, nessun riaddestramento obbligatorio. L’apprendimento nativo continua dai feedback confermati. Le modalità già autorizzate e i cursori restano persistenti; non viene aggiunta un’attivazione automatica dopo boot. Le prestazioni effettive dipendono da IMAP, Rspamd e risorse del gateway. Collaudo fisico richiesto.\n')
for p in new.rglob('*.py'):compile(p.read_bytes(),str(p),'exec')
