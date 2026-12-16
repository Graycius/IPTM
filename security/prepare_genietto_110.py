#!/usr/bin/env python3
"""Build a paired candidate from the current verified runtimes; never rewrite history."""
import hashlib,io,json,pathlib,re,zipfile
ROOT=pathlib.Path(__file__).resolve().parents[1]
def sha(b):return hashlib.sha256(b).hexdigest()
def once(s,a,b):
    if s.count(a)!=1:raise ValueError('Template drift: '+a[:120])
    return s.replace(a,b)
mf=ROOT/'native-manifest.json';m=json.loads(mf.read_bytes())
assert m['version']=='7.0.33' and len(m['sha256'])==129
for name,h in m['sha256'].items():assert sha((ROOT/name).read_bytes())==h,name
old=ROOT/'mailguard/4.4.10';new=ROOT/'mailguard/4.4.11'
assert not new.exists()
with zipfile.ZipFile(old/'MailGuard_Rspamd_4.4.10_UPDATE_SSH.zip') as z:
    manifest=json.loads(z.read('manifest.json'));assert manifest['version']=='4.4.10'
    h=tuple(sha(z.read(k)) for k in ('mailguard.py','mailguard_modules316.zip'))
    assert h==tuple(manifest['sha256'][k] for k in ('mailguard.py','mailguard_modules316.zip'))
    with zipfile.ZipFile(io.BytesIO(z.read('mailguard_modules316.zip'))) as mods:
        for p in (old/'src/mailguard_modules316').glob('*.py'):
            assert p.read_bytes()==mods.read('mailguard_modules316/'+p.name),p
for p in sorted(old.rglob('*')):
    if not p.is_file() or p.suffix not in ('.py','.sh','.md'):continue
    dest=new/str(p.relative_to(old)).replace('_4410.py','_4411.py').replace('AGGIORNA_4.4.10.sh','AGGIORNA_4.4.11.sh')
    dest.parent.mkdir(parents=True,exist_ok=True)
    s=p.read_text()
    if p.name=='test_spam_4410.py':s=s.replace("'version':'4.4.11'","'version':'4.4.12'")
    s=s.replace('4.4.10','4.4.11').replace('_4410.py','_4411.py').replace('register_4410','register_4411').replace('known4410.json','known4411.json').replace('ACCESSIBILITY_4410.json','ACCESSIBILITY_4411.json')
    s=re.sub(r'\b(test_[a-z_]+|build|install)_4410\b',r'\1_4411',s)
    if p.name=='AGGIORNA_4.4.10.sh':s=once(s,'4[.]4[.]10','4[.]4[.]11')
    dest.write_text(s)
p=new/'backup_admin.py';s=p.read_text()
s=once(s,"PATTERN=re.compile(",f"KNOWN['4.4.10']={h!r}\nPATTERN=re.compile(")
s=s.replace("'4.4.9') and target=='4.4.11'","'4.4.9','4.4.10') and target=='4.4.11'").replace("'4.4.9') and enabled==0","'4.4.9','4.4.10') and enabled==0")
p.write_text(s)
p=new/'install_4411.py';p.write_text(p.read_text().replace('4.4.9/4.4.11.','4.4.9/4.4.10/4.4.11.'))
p=new/'test_deployment_4411.py';s=p.read_text()
s=once(s,"prev449,new=[payload(p) for p in sys.argv[1:]]","prev449,prev4410,new=[payload(p) for p in sys.argv[1:]]")
s=once(s,"package=Path(sys.argv[26]).resolve()","package=Path(sys.argv[27]).resolve()")
s=once(s,"'4.4.9':prev449,'4.4.11':new","'4.4.9':prev449,'4.4.10':prev4410,'4.4.11':new")
s=once(s,"('4.4.9',prev449)]:","('4.4.9',prev449),('4.4.10',prev4410)]:")
p.write_text(s)
# The canonical shared code is embedded in the two versioned runtime archives.
canonical=ROOT/'genietto/core.py';previous=canonical.read_text().rstrip()+'\n'
candidate=(ROOT/'security/genietto_110_candidate.py').read_text().rstrip()+'\n'
assert "GENIETTO_CORE_VERSION='1.0.1'" in previous and "GENIETTO_CORE_VERSION='1.1.0'" in candidate
compile(candidate,'genietto/core.py','exec')
for p in (ROOT/'extensions/operator_insights.py',new/'src/mailguard_modules316/u06_scoring.py'):
    s=p.read_text()
    s=once(s,'# BEGIN GENIETTO CORE — generated, do not edit\n'+previous+'# END GENIETTO CORE\n',
             '# BEGIN GENIETTO CORE — generated, do not edit\n'+candidate+'# END GENIETTO CORE\n')
    p.write_text(s)
canonical.write_text(candidate)
p=new/'src/mailguard_modules316/u06_scoring.py'
p.write_text(once(p.read_text(),'return genietto_neighbors(rows,counts,sketch,digest,_mg_context316.CAMPAIGN_TTL)',
                  'return genietto_neighbors(rows,counts,sketch,digest,_mg_context316.CAMPAIGN_TTL,now=int(_mg_context316.time.time()))'))
# Recurring signals remain advisory and retain the original technical confidence.
p=ROOT/'extensions/operator_insights.py';s=p.read_text()
s=once(s,"'comparison':native_compare_sessions(memory_rows,r),",
"""'priority':{k:genietto_history_priority(v['sessions'],v['observed'],v['useful'],v['not_useful']) for k,v in native_memory_summary([x for x in memory_rows if x['token']!=token]).items()},'comparison':native_compare_sessions(memory_rows,r),""")
s=once(s,"if doc.get('schema')!=1 or not isinstance(doc.get('sessions'),list):return []",
         "if not isinstance(doc,dict) or doc.get('schema')!=1 or not isinstance(doc.get('sessions'),list):return []")
p.write_text(s)
p=ROOT/'modules/32_diagnostics_pages.php';s=p.read_text()
anchor="        if(!$memoryBusy&&$memoryToken!==''&&in_array($signal,"
assert s.count(anchor)==1
s=s.replace(anchor,"        if(($memory['priority'][$signal]??false)===true)echo '<p><strong>Priorità di verifica:</strong> evidenza ricorrente nelle sessioni memorizzate. Nessuna modifica automatica.</p>';\n"+anchor)
p.write_text(s)
for name in m['sha256']:
    if name!='CHANGELOG.md' and (name.endswith(('.py','.php','.js','.css','.md','.txt')) or name=='runtime/iptm-helper'):
        p=ROOT/name;p.write_bytes(re.sub(rb'(?<![0-9.])7\.0\.33(?![0-9])',b'7.0.34',p.read_bytes()))
p=ROOT/'CHANGELOG.md';p.write_text('## 7.0.34 — Genietto Core 1.1.0\n\n- Priorità consultiva delle evidenze ricorrenti, solo da memoria locale già salvata. Confidenza, firewall, QoS e DNS invariati.\n- Validazione conservativa del nucleo comune; nessuna azione automatica nuova.\n\n'+p.read_text())
m['version']='7.0.34';m['sha256']={name:sha((ROOT/name).read_bytes()) for name in m['sha256']}
mf.write_text(json.dumps(m,indent=2,sort_keys=True)+'\n')
for oldname,newname in (('installer/build_setup_7033.py','installer/build_setup_7034.py'),('security/build_native_7033.py','security/build_native_7034.py')):
    s=(ROOT/oldname).read_text().replace('7.0.33','7.0.34').replace('build_setup_7033','build_setup_7034').replace('v7.0.32:extensions/','v7.0.33:extensions/')
    (ROOT/newname).write_text(s)
p=ROOT/'security/test_genietto_common.py';p.write_text(p.read_text().replace('mailguard/4.4.5/','mailguard/4.4.11/'))
(new/'README.md').write_text('# MailGuard 4.4.11 — Genietto Core 1.1.0\n\nLa valutazione di campagne supervisionate conta soltanto evidenze distinte per firma e digest, rifiuta conflitti tra etichette e campioni fuori validità, mantiene il veto ham anche per digest identico. Nessuna auto-etichettatura; Rspamd e tutti i veti, il budget e il consenso rimangono invariati. Aggiornamento dalla 4.4.10 senza modificare schema o addestramento. Prerelease candidata; collaudo fisico richiesto.\n')
for p in new.rglob('*.py'):compile(p.read_bytes(),str(p),'exec')
