#!/usr/bin/env python3
"""Materialize paired 7.0.31/4.4.4 candidates from pinned, audited sources."""
import hashlib,json,pathlib,re,zipfile
ROOT=pathlib.Path(__file__).resolve().parents[1]
def sha(b):return hashlib.sha256(b).hexdigest()
def replace(s,old,new):
    if s.count(old)!=1:raise ValueError('Template drift: '+old[:100])
    return s.replace(old,new)
mfile=ROOT/'native-manifest.json'
m=json.loads(mfile.read_bytes())
assert m['version'] in ('7.0.30','7.0.31') and len(m['sha256'])==129
for name,digest in m['sha256'].items():assert sha((ROOT/name).read_bytes())==digest,name
if m['version']=='7.0.30':
    for name in m['sha256']:
        if name.endswith(('.py','.php','.js','.css','.md','.txt')) or name=='runtime/iptm-helper':
            p=ROOT/name;raw=p.read_bytes()
            p.write_bytes(re.sub(rb'(?<![0-9.])7\.0\.30(?![0-9])',b'7.0.31',raw))
    p=ROOT/'CHANGELOG.md'
    p.write_text('## 7.0.31 — Genietto Core\n\n- Broker consultivo MailGuard, nessuna modifica al provider selezionato, modello temporaneo e lock comune.\n\n'+p.read_text())
    m['version']='7.0.31';m['sha256']={n:sha((ROOT/n).read_bytes()) for n in m['sha256']}
    mfile.write_text(json.dumps(m,indent=2,sort_keys=True)+'\n')
for old,new in (('installer/build_setup_7030.py','installer/build_setup_7031.py'),('security/build_native_7030.py','security/build_native_7031.py')):
    s=(ROOT/old).read_text().replace('7.0.30','7.0.31').replace('build_setup_7030','build_setup_7031')
    (ROOT/new).write_text(s)
old=ROOT/'mailguard/4.4.3';new=ROOT/'mailguard/4.4.4'
if new.exists():
    # A previous materialization must not be overwritten.
    assert (new/'build_444.py').is_file()
else:
    for p in sorted(old.rglob('*')):
        if not p.is_file() or p.suffix not in ('.py','.sh','.md'):continue
        rel=str(p.relative_to(old)).replace('_443.py','_444.py')
        dst=new/rel;dst.parent.mkdir(parents=True,exist_ok=True)
        s=p.read_text().replace('4.4.3','4.4.4').replace('_443.py','_444.py').replace('register_443','register_444').replace('known443.json','known444.json').replace('ACCESSIBILITY_443.json','ACCESSIBILITY_444.json')
        s=re.sub(r'\b(test_[a-z_]+|build|install)_443\b',r'\1_444',s)
        dst.write_text(s)
    with zipfile.ZipFile(old/'MailGuard_Rspamd_4.4.3_UPDATE_SSH.zip') as z:
        old_manifest=json.loads(z.read('manifest.json'))
        assert old_manifest['version']=='4.4.3'
        hashes=tuple(sha(z.read(k)) for k in ('mailguard.py','mailguard_modules316.zip'))
        assert hashes==('315b4cffac0f7d162464e207f2c677ec86b31fa9e6a1f9d4061c0e66de3cb9ad','626689a387236956ceed5df14b3540a856680f6ee82aa3c391e6c3114fdc24b1')
    p=new/'backup_admin.py';s=p.read_text()
    s=replace(s,"PATTERN=re.compile(",f"KNOWN['4.4.3']={hashes!r}\nPATTERN=re.compile(")
    s=s.replace("'4.4.2') and target=='4.4.4'","'4.4.2','4.4.3') and target=='4.4.4'").replace("'4.4.2') and enabled==0","'4.4.2','4.4.3') and enabled==0")
    s=replace(s,"LOCK_PATH=Path('/run/lock/iptm-mailguard-retention.lock')","LOCK_PATH=Path('/run/lock/iptm-mailguard-retention.lock')\nSHARED_LOCK_PATH=Path('/run/iptm-software-update.lock')")
    s=replace(s,"@contextlib.contextmanager\ndef admin_lock():",'''@contextlib.contextmanager
def shared_update_lock():
    # Same root-owned flock inode and nonblocking convention as IPTM.
    parent=SHARED_LOCK_PATH.parent
    dfd=os.open(parent,os.O_RDONLY|os.O_DIRECTORY|os.O_NOFOLLOW|os.O_CLOEXEC)
    fd=None
    try:
        p=os.fstat(dfd)
        need(p.st_uid==0 and not p.st_mode&0o022,'Directory lock condiviso non sicura')
        fd=os.open(SHARED_LOCK_PATH.name,os.O_CREAT|os.O_RDWR|os.O_NOFOLLOW|os.O_NONBLOCK|os.O_CLOEXEC,0o600,dir_fd=dfd)
        def checked():
            st=os.fstat(fd);entry=os.stat(SHARED_LOCK_PATH.name,dir_fd=dfd,follow_symlinks=False)
            need(stat.S_ISREG(st.st_mode) and st.st_uid==0 and st.st_nlink==1 and not st.st_mode&0o077 and (st.st_dev,st.st_ino)==(entry.st_dev,entry.st_ino),'Lock condiviso non sicuro')
        checked();fcntl.flock(fd,fcntl.LOCK_EX|fcntl.LOCK_NB);checked()
        yield
    finally:
        if fd is not None:os.close(fd)
        os.close(dfd)

@contextlib.contextmanager
def admin_lock(shared=True):''')
    s=replace(s,"        fcntl.flock(fd,fcntl.LOCK_EX|fcntl.LOCK_NB)\n        yield\n    finally:os.close(fd)","        fcntl.flock(fd,fcntl.LOCK_EX|fcntl.LOCK_NB)\n        with shared_update_lock() if shared else contextlib.nullcontext():yield\n    finally:os.close(fd)")
    start=s.index('def advisor_model(req):');end=s.index('def advisor_worker():')
    s=s[:start]+'''def advisor_broker(req):
    # IPTM owns credentials, model selection, timeouts and update lock.
    # No legacy direct-port fallback, even if an older IPTM is installed.
    import subprocess
    try:
        st=ADVISOR_HELPER.lstat()
        need(stat.S_ISREG(st.st_mode) and st.st_uid==0 and st.st_nlink==1 and not st.st_mode&0o022,'Helper IPTM non sicuro')
        r=subprocess.run([str(ADVISOR_HELPER),'advisor','mailguard-diagnose'],input=json.dumps(req,separators=(',',':')).encode(),stdout=subprocess.PIPE,stderr=subprocess.DEVNULL,timeout=65)
        if r.returncode or len(r.stdout)>32768:return None
        d=json.loads(r.stdout)
        if not isinstance(d,dict) or d.get('ok') is not True or d.get('state')!='ready':return None
        answer=d.get('answer')
        return answer if isinstance(answer,str) and 0<len(answer)<=4000 else None
    except (OSError,ValueError,TypeError,RuntimeError,subprocess.SubprocessError):return None

'''+s[end:]
    s=replace(s,"    import full_update\n    with admin_lock():\n        if full_update.pending() or any(p.exists()","    import full_update\n    # IPTM acquires the shared lock itself: do not acquire it twice.\n    with admin_lock(shared=False):\n        if full_update.pending() or any(p.exists()")
    s=replace(s,"                model=advisor_model(req)\n                if model:\n                    answer=advisor_infer(*model,d)\n                    status.update(state='ready',answer=answer)","                answer=advisor_broker(req)\n                if answer:status.update(state='ready',answer=answer)")
    p.write_text(s)
    p=new/'test_deployment_444.py';s=p.read_text()
    s=replace(s,"prev442,new=[payload(p) for p in sys.argv[1:]]","prev442,prev443,new=[payload(p) for p in sys.argv[1:]]")
    s=replace(s,"package=Path(sys.argv[19]).resolve()","package=Path(sys.argv[20]).resolve()")
    s=replace(s,"a.LOCK_PATH=root/'admin.lock'","a.LOCK_PATH=root/'admin.lock';a.SHARED_LOCK_PATH=root/'shared.lock'")
    s=replace(s,"'4.4.2':prev442,'4.4.4':new","'4.4.2':prev442,'4.4.3':prev443,'4.4.4':new")
    s=replace(s,"('4.4.2',prev442)]:","('4.4.2',prev442),('4.4.3',prev443)]:")
    start=s.index('        # A remembered model');end=s.index('        live(old)',start)
    s=s[:start]+'''        # Shared maintenance gate excludes concurrent IPTM update.
        def competing():
            with a.shared_update_lock():pass
        with a.shared_update_lock():reject(competing)
        key='b'*64
        with patch.object(a,'take_request',return_value=req),patch.object(a,'advisor_ram',return_value=1024),patch.object(a,'advisor_broker',return_value='Risultato sintetico') as infer,patch('full_update.pending',return_value=False):
            a.advisor_worker()
            out=m.UPDATE/'advisor-result-v441.json'
            check(json.loads(out.read_text())['state']=='ready','broker publishes status')
            check(key not in out.read_text() and (out.stat().st_mode&0o777)==0o644,'no secret in published status')
            check(infer.call_count==1 and infer.call_args.args==(req,),'validated aggregate only')
            a.advisor_worker()
            check(infer.call_count==1,'root rate limit')
            out.unlink()
'''+s[end:]
    p.write_text(s)
    p=new/'install_444.py';p.write_text(p.read_text().replace('4.4.2/4.4.4.','4.4.2/4.4.3/4.4.4.'))
    # Keep the positive official-update test strictly newer than the running version.
    # Preserve the negative same-version test unchanged.
    p=new/'test_spam_444.py';s=p.read_text()
    s=replace(s,"'version':'4.4.4','confirm':'1','csrf':session['csrf']})[0]==200,'official update request'","'version':'4.4.5','confirm':'1','csrf':session['csrf']})[0]==200,'official update request'")
    s=replace(s,"{'action':'official430','version':'4.4.4'},'only fixed version in request'","{'action':'official430','version':'4.4.5'},'only fixed version in request'")
    p.write_text(s)
    p=new/'test_full_update_444.py';s=p.read_text()
    s=replace(s,"admin.LOCK_PATH=root/'lock';","admin.LOCK_PATH=root/'lock';admin.SHARED_LOCK_PATH=root/'shared.lock';")
    p.write_text(s)
    p=new/'README.md'
    p.write_text('# MailGuard 4.4.4 — Genietto Core (candidato)\n\nAggiornamento dalla 4.4.3 senza migrazione del classificatore o del DB. La seconda opinione usa esclusivamente il broker IPTM 7.0.31; con IPTM precedente resta nativa. Nessuna lettura della chiave llama.cpp, nessuna configurazione IPTM sovrascritta, nessun accesso diretto al runtime. Gli aggiornamenti e rollback usano anche il lock software condiviso. I limiti e i veti della 4.4.3 restano intatti. Pacchetti candidati, non distribuire prima dei test congiunti.\n\nDocumentazione delle funzioni precedenti: ../4.4.3/README.md.\n')
for p in new.rglob('*.py'):compile(p.read_bytes(),str(p),'exec')

# Embed the same canonical pure core into the two independently signed/
# manifest-verified runtime containers. This preserves the 129-member IPTM
# archive contract and MailGuard's 24-module ABI, including independent rollback.
canonical=(ROOT/'genietto/core.py').read_text().rstrip()+'\n'
begin='# BEGIN GENIETTO CORE — generated, do not edit\n'
end='# END GENIETTO CORE\n'
def embed(p,anchor,transform):
    source=p.read_text()
    if begin in source:
        a,b=source.split(begin,1);_,c=b.split(end,1)
        p.write_text(a+begin+canonical+end+c)
    else:
        source=transform(source)
        p.write_text(replace(source,anchor,begin+canonical+end+'\n'+anchor))

def network_adapter(s):
    start=s.index('    def track(name, value):',s.index('def native_sample('))
    stop=s.index("    mem=metrics.get('available_mb')",start)
    s=s[:start]+'''    def track(name,value):
        genietto_track(signals.setdefault(name,{'valid':0,'hits':0,'streak':0,'longest':0}),value)
    def learn(name,value,floor):
        if value is None:return None
        return genietto_baseline(base.setdefault(name,{'n':0,'mean':0.,'variance':0.,'held':0}),value,floor)
'''+s[stop:]
    start=s.index("        delta=n-v['mean']",s.index('def native_device_sample'))
    stop=s.index('\n\n\ndef native_extra_recommendations',start)
    s=s[:start]+'''        if genietto_baseline(v,n,5,upper_only=True,variance_key='var',held_key=None):
            v['streak']+=1;v['peak']=max(v['peak'],v['streak'])
        else:v['streak']=0'''+s[stop:]
    start=s.index("        if not all(type(v) is int",s.index('def native_correlations'))
    stop=s.index('        result.append(dict(signal=key',start)
    s=s[:start]+'''        confidence=genietto_evidence_level(row,min_streak)
        if confidence is None:return
'''+s[stop:]
    return s

def mail_adapter(s):
    start=s.index('            nearby=set()',s.index('    def learned_campaign_v442'))
    stop=s.index('        except (ValueError,TypeError,OSError,LookupError,',start)
    return s[:start]+'''            return genietto_neighbors(rows,counts,sketch,digest,_mg_context316.CAMPAIGN_TTL)
'''+s[stop:]

network=ROOT/'extensions/operator_insights.py'
mail=new/'src/mailguard_modules316/u06_scoring.py'
embed(network,'def native_sample(report, metrics, flow=None, backlog=None):',network_adapter)
embed(mail,'def bind(_mg_context316):',mail_adapter)
m['sha256']['extensions/operator_insights.py']=sha(network.read_bytes())
mfile.write_text(json.dumps(m,indent=2,sort_keys=True)+'\n')
for p in (network,mail):
    compile(p.read_bytes(),str(p),'exec')
    assert p.read_text().split(begin,1)[1].split(end,1)[0]==canonical
