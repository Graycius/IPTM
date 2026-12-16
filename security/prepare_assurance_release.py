#!/usr/bin/env python3
"""Materialize new versions from audited candidate; preserve published sources."""
import hashlib,json,pathlib,re,subprocess,zipfile
ROOT=pathlib.Path(__file__).resolve().parents[1]
BASE='fe6b7b13f25f1887b2ecadea66a0390f011e9236'
def sha(b):return hashlib.sha256(b).hexdigest()
def replace(s,old,new):
    if s.count(old)!=1:raise ValueError('Template drift: '+old[:100])
    return s.replace(old,new)
mfile=ROOT/'native-manifest.json'
m=json.loads(mfile.read_bytes())
assert m['version'] in ('7.0.31','7.0.32') and len(m['sha256'])==129
for name,digest in m['sha256'].items():assert sha((ROOT/name).read_bytes())==digest,name
if m['version']=='7.0.32':
    assert (ROOT/'mailguard/4.4.5/build_445.py').is_file()
    raise SystemExit(0)
old=ROOT/'mailguard/4.4.4';new=ROOT/'mailguard/4.4.5'
assert not new.exists()
# Copy only audited textual sources, never stale ZIPs or generated reports.
for p in sorted(old.rglob('*')):
    if not p.is_file() or p.suffix not in ('.py','.sh','.md'):continue
    dst=new/str(p.relative_to(old)).replace('_444.py','_445.py')
    dst.parent.mkdir(parents=True,exist_ok=True)
    s=p.read_text()
    if p.name=='test_spam_444.py':
        s=s.replace("'version':'4.4.5'","'version':'4.4.6'")
    s=s.replace('4.4.4','4.4.5').replace('_444.py','_445.py').replace('register_444','register_445').replace('known444.json','known445.json').replace('ACCESSIBILITY_444.json','ACCESSIBILITY_445.json')
    s=re.sub(r'\b(test_[a-z_]+|build|install)_444\b',r'\1_445',s)
    dst.write_text(s)
with zipfile.ZipFile(old/'MailGuard_Rspamd_4.4.4_UPDATE_SSH.zip') as z:
    manifest=json.loads(z.read('manifest.json'))
    assert manifest['version']=='4.4.4'
    hashes=tuple(sha(z.read(k)) for k in ('mailguard.py','mailguard_modules316.zip'))
    assert hashes==tuple(manifest['sha256'][k] for k in ('mailguard.py','mailguard_modules316.zip'))
p=new/'backup_admin.py';s=p.read_text()
s=replace(s,"PATTERN=re.compile(",f"KNOWN['4.4.4']={hashes!r}\nPATTERN=re.compile(")
s=s.replace("'4.4.3') and target=='4.4.5'","'4.4.3','4.4.4') and target=='4.4.5'").replace("'4.4.3') and enabled==0","'4.4.3','4.4.4') and enabled==0")
p.write_text(s)
p=new/'test_deployment_445.py';s=p.read_text()
s=replace(s,"prev443,new=[payload(p) for p in sys.argv[1:]]","prev443,prev444,new=[payload(p) for p in sys.argv[1:]]")
s=replace(s,"package=Path(sys.argv[20]).resolve()","package=Path(sys.argv[21]).resolve()")
s=replace(s,"'4.4.3':prev443,'4.4.5':new","'4.4.3':prev443,'4.4.4':prev444,'4.4.5':new")
s=replace(s,"('4.4.3',prev443)]:","('4.4.3',prev443),('4.4.4',prev444)]:")
p.write_text(s)
p=new/'install_445.py';p.write_text(p.read_text().replace('4.4.3/4.4.5.','4.4.3/4.4.4/4.4.5.'))
(new/'README.md').write_text('# MailGuard 4.4.5 — Genietto Core 1.0.1, system assurance\n\nAggiornamento diretto dalla 4.4.4, senza migrazione del DB o riaddestramento. Validazione rigorosa delle evidenze, risposta broker limitata in byte. Mantiene Rspamd e tutti i veti antispam. Per il broker aggiornare IPTM a 7.0.32. Prerelease, collaudo fisico richiesto.\n')
# Restore the original 4.4.4 source tree byte for byte.
subprocess.run(['git','restore','--source='+BASE,'--worktree','--','mailguard/4.4.4'],cwd=ROOT,check=True)
subprocess.run(['git','diff','--exit-code',BASE,'--','mailguard/4.4.4'],cwd=ROOT,check=True)
for name in m['sha256']:
    if name.endswith(('.py','.php','.js','.css','.md','.txt')) or name=='runtime/iptm-helper':
        p=ROOT/name;raw=p.read_bytes()
        p.write_bytes(re.sub(rb'(?<![0-9.])7\.0\.31(?![0-9])',b'7.0.32',raw))
for p in (ROOT/'genietto/core.py',ROOT/'extensions/operator_insights.py',new/'src/mailguard_modules316/u06_scoring.py'):
    s=p.read_text();p.write_text(replace(s,"GENIETTO_CORE_VERSION='1.0.0'","GENIETTO_CORE_VERSION='1.0.1'"))
p=ROOT/'CHANGELOG.md'
p.write_text('## 7.0.32 — Genietto Core 1.0.1, system assurance\n\n- Recupero avvio temporaneo, blocco con aggiornamento pendente, confine root e validazione rigorosa delle evidenze.\n\n'+p.read_text())
m['version']='7.0.32';m['sha256']={n:sha((ROOT/n).read_bytes()) for n in m['sha256']}
mfile.write_text(json.dumps(m,indent=2,sort_keys=True)+'\n')
for oldname,newname in (('installer/build_setup_7031.py','installer/build_setup_7032.py'),('security/build_native_7031.py','security/build_native_7032.py')):
    s=(ROOT/oldname).read_text().replace('7.0.31','7.0.32').replace('build_setup_7031','build_setup_7032').replace('v7.0.29:extensions/','v7.0.31:extensions/')
    (ROOT/newname).write_text(s)
for name in ('security/test_genietto_common.py','security/audit_current_inventory.py'):
    p=ROOT/name;p.write_text(p.read_text().replace('4.4.4','4.4.5').replace("=='7.0.31'","=='7.0.32'"))
for p in new.rglob('*.py'):compile(p.read_bytes(),str(p),'exec')
