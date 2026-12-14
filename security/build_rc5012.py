#!/usr/bin/env python3
"""Build RC50.12 from the exact tracked RC50.11 manifest and reviewed fixes."""
import base64, hashlib, io, json, os, pathlib, re, shutil, stat, subprocess, sys, tempfile, zipfile
P=pathlib.Path
ROOT=P(__file__).resolve().parents[1]
OLD='6.99.50.11'; NEW='6.99.50.12'
TAG='v7.0.0-RC50.12'
RELEASES=ROOT/'releases'
NATIVE='IPTM_RC50.12_UPDATE_DA_RC50.11.zip'
SETUP='IPTM_7.0.0_RC50.12_SETUP_COMPLETO.zip'
SOURCE='IPTM_7.0.0_RC50.12_SORGENTI.zip'
RELAY='IPTM_IOT_DISCOVERY_1.0.2.run'
RELAYZIP='IPTM_IOT_DISCOVERY_1.0.2.zip'
MGUPDATE='MailGuard_Rspamd_3.2.4_UPDATE_SSH.zip'
MGSOURCE='MailGuard_Rspamd_3.2.4_SOURCE.zip'
MGCOMPLETE='MailGuard_Rspamd_3.2.4_AGGIORNAMENTO_COMPLETO.zip'
SUMS='IPTM_RC50.12_SHA256SUMS.txt'
ASSETS=(NATIVE,SETUP,SOURCE,RELAY,RELAYZIP,MGUPDATE,MGSOURCE,MGCOMPLETE)
def sha(b): return hashlib.sha256(b).hexdigest()
def require(ok,msg):
    if not ok: raise RuntimeError(msg)
def read(p):return (ROOT/p).read_bytes()
def write(p,b):
    if isinstance(b,str):b=b.encode()
    path=ROOT/p;path.parent.mkdir(parents=True,exist_ok=True);path.write_bytes(b)
def run(*a,**kw):subprocess.run(a,check=True,**kw)
def manifest(data,version=None):
    v={'sha256':{k:sha(b) for k,b in sorted(data.items())}}
    if version:v.update(format='iptm-native',schema=1,version=version)
    return (json.dumps(v,indent=2,sort_keys=True)+'\n').encode()
def zipbytes(data):
    out=io.BytesIO()
    with zipfile.ZipFile(out,'w',zipfile.ZIP_DEFLATED,compresslevel=9) as z:
        for name,b in sorted(data.items()):
            path=P(name)
            require(not path.is_absolute() and '..' not in path.parts,'Invalid archive path')
            i=zipfile.ZipInfo(name,(2026,12,14,0,0,0));i.create_system=3
            mode=0o755 if name.endswith(('.sh','.run')) or name.endswith('/iptm-helper') else 0o644
            i.external_attr=(stat.S_IFREG|mode)<<16;i.compress_type=zipfile.ZIP_DEFLATED
            z.writestr(i,b,compresslevel=9)
    with zipfile.ZipFile(io.BytesIO(out.getvalue())) as z:
        require(z.testzip() is None and set(z.namelist())==set(data),'ZIP integrity')
    return out.getvalue()
def validate_zip(raw,man):
    with zipfile.ZipFile(io.BytesIO(raw)) as z:
        m=json.loads(z.read(man))
        require(len(z.namelist())==len(set(z.namelist())) and set(z.namelist())==set(m['sha256'])|{man},'Manifest inventory')
        require(z.testzip() is None,'ZIP CRC')
        for p,h in m['sha256'].items():require(sha(z.read(p))==h,p)
        return m
def native():
    original=json.loads(read('native-manifest.json'))
    require(original['version']==OLD,'Expected pristine RC50.11 manifest')
    approved={'extensions/pihole_credentials.py','extensions/root_privileges.py'}
    data={}
    changed=[]
    for p,h in original['sha256'].items():
        b=read(p)
        if sha(b)!=h:
            require(p in approved,'Unexpected source change '+p)
            changed.append(p)
        if p=='CHANGELOG.md':
            b=('## 7.0.0 RC50.12 (6.99.50.12) — 2026-12-14\n\n'
               '- Security: explicit public IPC for Pi-hole and sudoers reports.\n'
               '- Optional discovery 1.0.2 with specific destination sockets.\n'
               '- MailGuard 3.2.4 update distributed separately; no automatic installation.\n'
               '- HTTP, firewall policy, WireGuard and dependency versions unchanged.\n\n').encode()+b
        elif OLD.encode() in b:
            # The prior release version is used for runtime paths and health markers.
            b=b.replace(OLD.encode(),NEW.encode()).replace(b'RC50.11',b'RC50.12')
        data[p]=b
        if b!=read(p):write(p,b)
    require(set(changed)==approved,'Expected both reviewed IPC changes')
    require(("APP_VERSION = '"+NEW+"'").encode() in data['loader/iptables-manager.php'],'loader version')
    require(("const APP_VERSION = '"+NEW+"'").encode() in data['modules/00_bootstrap.php'],'bootstrap version')
    data['native-manifest.json']=manifest(data,NEW)
    write('native-manifest.json',data['native-manifest.json'])
    raw=zipbytes(data)
    validate_zip(raw,'native-manifest.json')
    write('releases/'+NATIVE,raw)
    return data,raw
def relay():
    files={p:read('discovery/src/'+p) for p in ('relay.py','install.py','iptm-iot-discovery.service')}
    sh="#!/bin/bash\nset -euo pipefail\numask 077\nwork=$(mktemp -d)\ntrap 'rm -rf -- \"$work\"' EXIT\n"
    for p,b in files.items():
        enc=base64.b64encode(b).decode()
        sh+='base64 -d > "$work/'+p+'" <<\'IPTM_PAYLOAD\'\n'+'\n'.join(enc[i:i+76] for i in range(0,len(enc),76))+'\nIPTM_PAYLOAD\n'
        sh+="printf '%s  %s\\n' '"+sha(b)+"' \"$work/"+p+"\" | sha256sum -c -\n"
    sh+="""if [[ ${1:-} == --verify-only ]]; then
  /usr/bin/python3 -I -B - "$work" <<'PYVERIFY'
import pathlib,sys
for f in pathlib.Path(sys.argv[1]).glob('*.py'): compile(f.read_bytes(),str(f),'exec')
print('Payload e sintassi Python verificati; nessuna modifica.')
PYVERIFY
  exit 0
fi
exec /usr/bin/python3 -I -B "$work/install.py" "$@"
"""
    # Do not exec: the trap must remove the private extracted files.
    sh=sh.replace('exec /usr/bin/python3','/usr/bin/python3')
    files['tests/test_relay.py']=read('discovery/tests/test_relay.py')
    files[RELAY]=sh.encode()
    write('discovery/'+RELAY,sh);os.chmod(ROOT/'discovery'/RELAY,0o755)
    write('releases/'+RELAY,sh)
    payload={('src/'+p if p in ('relay.py','install.py','iptm-iot-discovery.service') else p):b for p,b in files.items()}
    payload['SHA256SUMS.txt']=(''.join(f'{sha(b)}  {p}\n' for p,b in sorted(payload.items()))).encode()
    write('releases/'+RELAYZIP,zipbytes(payload))
    write('discovery/SHA256SUMS_1.0.2.txt',f'{sha(sh.encode())}  {RELAY}\n')
    run('bash','-n',str(RELEASES/RELAY))
    run('bash',str(RELEASES/RELAY),'--verify-only')
def mailguard():
    with tempfile.TemporaryDirectory(prefix='mg324-release-') as d:
        out=P(d)
        run(sys.executable,str(ROOT/'mailguard/3.2.4/install_324.py'),'--build-only','--base-package',str(ROOT/'mailguard/3.1.7/MailGuard_Rspamd_3.1.7_UPDATE_SSH.zip'),'--out',d)
        for p in (MGUPDATE,MGSOURCE):
            write('releases/'+p,(out/p).read_bytes())
            write('mailguard/3.2.4/'+p,(out/p).read_bytes())
        payload={p:(out/p).read_bytes() for p in (MGUPDATE,MGSOURCE,'SHA256SUMS.txt')}
        for p in ('INSTALLA.sh','install_324.py','README.md','test_runtime_324.py','test_deployment_324.py'):
            payload[p]=read('mailguard/3.2.4/'+p)
        payload['BASE_317.zip']=read('mailguard/3.1.7/MailGuard_Rspamd_3.1.7_UPDATE_SSH.zip')
        payload['CODEQL-REMEDIATION.md']=read('security/CODEQL-REMEDIATION.md')
        write('releases/'+MGCOMPLETE,zipbytes(payload))
def setup(data,raw):
    digest=sha(raw)
    for p in ('installer/setup/install.py','installer/setup/test_setup.py','installer/LEGGIMI.txt'):
        b=read(p).decode().replace(OLD,NEW).replace('RC50.11','RC50.12')
        if p.endswith('/install.py'):
            b,n=re.subn(r"(?m)^SHA='[0-9a-f]{64}'$",f"SHA='{digest}'",b)
            require(n==1,'setup digest anchor')
        write(p,b)
    write('installer/setup/native.zip',raw)
    run('bash',str(ROOT/'installer/install.sh'),'--verify-only')
    result=subprocess.run([sys.executable,'-B',str(ROOT/'installer/setup/test_setup.py')],stdout=subprocess.PIPE,stderr=subprocess.STDOUT,check=True)
    write('installer/setup/TEST_SETUP.log',result.stdout)
    print(result.stdout.decode(),flush=True)
    package={p.removeprefix('installer/'):read(p) for p in ('installer/install.sh','installer/uninstall.sh','installer/LEGGIMI.txt','installer/setup/install.py','installer/setup/iptm-update-rescue.py','installer/setup/test_setup.py','installer/setup/TEST_SETUP.log','installer/setup/native.zip')}
    package.update({'sorgenti/'+p:b for p,b in data.items()})
    package['add-on/'+RELAY]=read('releases/'+RELAY)
    package['add-on/'+MGCOMPLETE]=read('releases/'+MGCOMPLETE)
    package['add-on/LEGGIMI.txt']=b'Add-on opzionali, NON installati automaticamente. MailGuard: aggiornamento di una installazione esistente, non prima installazione. Discovery: leggere il README e verificare firewall e peer prima di installare.\n'
    package['SETUP_SHA256.json']=manifest(package)
    built=zipbytes(package);validate_zip(built,'SETUP_SHA256.json')
    write('releases/'+SETUP,built)
    # Include complete native sources and add-on source distributions.
    sources=dict(data)
    for p in ('installer/install.sh','installer/uninstall.sh','installer/LEGGIMI.txt','installer/setup/install.py','installer/setup/test_setup.py','installer/setup/iptm-update-rescue.py','installer/setup/TEST_SETUP.log','security/CODEQL-REMEDIATION.md','security/test_codeql_fixes.py','security/build_rc5012.py','discovery/src/relay.py','discovery/src/install.py','discovery/src/iptm-iot-discovery.service','discovery/tests/test_relay.py'):
        sources[p]=read(p)
    for p in ('mailguard/source/mailguard.py','mailguard/source/update_worker.py','mailguard/source/migrate.py','mailguard/source/rspamd_password.py','mailguard/3.2.4/install_324.py','mailguard/3.2.4/test_runtime_324.py','mailguard/3.2.4/test_deployment_324.py','mailguard/3.2.4/README.md','mailguard/3.2.4/INSTALLA.sh'):
        sources[p]=read(p)
    sources['mailguard/3.2.4/'+MGSOURCE]=read('releases/'+MGSOURCE)
    sources['SOURCE_SHA256.json']=manifest(sources)
    rawsrc=zipbytes(sources);validate_zip(rawsrc,'SOURCE_SHA256.json');write('releases/'+SOURCE,rawsrc)
def docs():
    # Keep historical README material, replace the download block and update instructions.
    text=read('README.md').decode()
    start=text.index('## Download — 7.0.0 RC50.11');end=text.index('![Architettura]',start)
    links=[('Installer completo per host pulito',SETUP),('Aggiornamento nativo da RC50.11',NATIVE),('Sorgenti e add-on',SOURCE),('Relay IoT Discovery 1.0.2',RELAY),('Relay IoT Discovery 1.0.2 ZIP',RELAYZIP),('MailGuard 3.2.4 aggiornamento completo',MGCOMPLETE),('MailGuard 3.2.4 runtime SSH',MGUPDATE),('Impronte SHA-256',SUMS)]
    block='## Download — 7.0.0 RC50.12 (6.99.50.12)\n\nRelease candidata: remediation CodeQL. MailGuard e relay sono add-on separati, non attivati automaticamente.\n\n| Pacchetto | Download |\n|---|---|\n'
    for title,p in links:block+=f'| {title} | [Download](https://github.com/Graycius/IPTM/releases/download/{TAG}/{p}) |\n'
    block+=f'\n[Release](https://github.com/Graycius/IPTM/releases/tag/{TAG}) · [Rapporto sicurezza](security/CODEQL-REMEDIATION.md)\n\n'
    text=text[:start]+block+text[end:]
    text=text.replace('IPTM_7.0.0_RC50.11_SETUP_COMPLETO.zip',SETUP).replace('IPTM_RC50.11_SHA256SUMS.txt',SUMS)
    text=text.replace('## Aggiornamento da RC50.10','## Aggiornamento da RC50.11').replace('installata 6.99.50.10','installata 6.99.50.11')
    text=text.replace('IPTM_RC50.11_UPDATE_DA_RC50.10.zip',NATIVE).replace('d16df5051a1ee4ed93fe5cbbf2d3ab3ee5409bb2262c8783332355457d412481',sha(read('releases/'+NATIVE)))
    text=text.replace('## Relay IoT Discovery 1.0.1 —','## Relay IoT Discovery 1.0.2 —').replace('IPTM_IOT_DISCOVERY_1.0.1.run',RELAY).replace('releases/download/v7.0.0-RC50.11/'+RELAY,'releases/download/'+TAG+'/'+RELAY)
    text=text.replace('706ee501edfbaa117dc138b7f7cde6e3ed1a4624b9fef3a210d50d5fec1ac9b5',sha(read('releases/'+RELAY)))
    text=text.replace('Il wildcard bind è necessario per multicast, ma vincolato e verificato sul dispositivo WireGuard.','Socket distinti per IP WireGuard, multicast e broadcast; vincolo kernel di interfaccia verificato prima del bind.')
    text=text.replace('Se è già installato il relay 1.0.0','Se è già installato il relay 1.0.0 o 1.0.1').replace('prima di installare 1.0.1','prima di installare 1.0.2')
    write('README.md',text)
def main():
    data,raw=native()
    relay();mailguard()
    run(sys.executable,'-B',str(ROOT/'security/test_codeql_fixes.py'))
    run(sys.executable,'-B',str(ROOT/'discovery/tests/test_relay.py'))
    for p in data:
        if p.endswith('.php'):run('php','-l',str(ROOT/p),stdout=subprocess.DEVNULL)
        elif p.endswith('.py'):compile(read(p),p,'exec')
        elif p=='runtime/iptm-helper':run('bash','-n',str(ROOT/p))
    setup(data,raw)
    docs()
    write('releases/'+SUMS,''.join(f'{sha(read("releases/"+p))}  {p}\n' for p in ASSETS))
    for p in ASSETS:print(p,sha(read('releases/'+p)),flush=True)
if __name__=='__main__':main()
