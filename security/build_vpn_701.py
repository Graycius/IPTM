#!/usr/bin/env python3
"""Build a narrowly scoped 7.0.1 update and standalone setup from 7.0.0."""
import json, pathlib, re, subprocess, sys
import build_rc5012 as b

OLD='7.0.0'
NEW='7.0.1'
BASE='61ba00b3afaf6c2a1a96d19df8948484c058082d'
NATIVE='IPTM_7.0.1_UPDATE_DA_7.0.0.zip'
SETUP='IPTM_7.0.1_SETUP_COMPLETO.zip'
SOURCE='IPTM_7.0.1_SORGENTI.zip'
SUMS='IPTM_7.0.1_SHA256SUMS.txt'
APPROVED={'modules/03_rule_generation.php','modules/28_system_monitoring.php','assets/forms.js'}
ROOT=b.ROOT

def main():
    original=json.loads(b.read('native-manifest.json'))
    b.require(original['version']==OLD,'Expected 7.0.0 base manifest')
    data={}; changed=set()
    for path,digest in original['sha256'].items():
        base=subprocess.check_output(['git','show',BASE+':'+path],cwd=ROOT)
        b.require(b.sha(base)==digest,'Base manifest mismatch: '+path)
        raw=b.read(path)
        if b.sha(raw)!=digest:
            b.require(path in APPROVED,'Unexpected modified source: '+path)
            changed.add(path)
        if path=='CHANGELOG.md':
            raw=('# IPTM 7.0.1 — servizi locali dei peer VPN, 2026-12-15\n\n'
                 '- Espone le scelte locali esplicite e segnala le porte assenti dal profilo.\n'
                 '- Nessun ampliamento automatico dei permessi o modifica delle regole in esercizio.\n'
                 '- Candidato al collaudo operativo; vedere docs/releases/7.0.1.md.\n\n').encode()+raw
        else:
            raw=re.sub(rb'(?<![0-9.])7\.0\.0(?![0-9.]|-RC)',NEW.encode(),raw)
        data[path]=raw
        if raw!=b.read(path):b.write(path,raw)
    b.require(changed==APPROVED,'Expected exactly reviewed VPN changes')
    b.require(b"APP_VERSION = '7.0.1'" in data['loader/iptables-manager.php'],'loader version')
    b.require(b"const APP_VERSION = '7.0.1'" in data['modules/00_bootstrap.php'],'bootstrap version')
    for path in data:
        if path.endswith('.php'):b.run('php','-l',str(ROOT/path),stdout=subprocess.DEVNULL)
        elif path.endswith('.js'):b.run('node','--check',str(ROOT/path))
        elif path.endswith('.py'):compile(data[path],path,'exec')
        elif path=='runtime/iptm-helper':b.run('bash','-n',str(ROOT/path))
    b.run('php',str(ROOT/'security/test_vpn_local_701.php'))
    b.run(sys.executable,'-B',str(ROOT/'security/test_codeql_fixes.py'))
    b.run(sys.executable,'-B',str(ROOT/'security/test_host_resources.py'))
    data['native-manifest.json']=b.manifest(data,NEW)
    b.write('native-manifest.json',data['native-manifest.json'])
    native=b.zipbytes(data);b.validate_zip(native,'native-manifest.json')
    b.write('releases/'+NATIVE,native)
    for path in ('installer/setup/install.py','installer/setup/test_setup.py','installer/LEGGIMI.txt'):
        raw=re.sub(r'(?<![0-9.])7\.0\.0(?![0-9.]|-RC)',NEW,b.read(path).decode())
        if path.endswith('/install.py'):
            raw,n=re.subn(r"(?m)^SHA='[0-9a-f]{64}'$",f"SHA='{b.sha(native)}'",raw)
            b.require(n==1,'setup digest anchor')
        b.write(path,raw)
    b.write('installer/setup/native.zip',native)
    b.run('bash',str(ROOT/'installer/install.sh'),'--verify-only')
    result=subprocess.run([sys.executable,'-B',str(ROOT/'installer/setup/test_setup.py')],stdout=subprocess.PIPE,stderr=subprocess.STDOUT,check=True)
    b.write('installer/setup/TEST_SETUP.log',result.stdout)
    print(result.stdout.decode(),flush=True)
    paths=('installer/install.sh','installer/uninstall.sh','installer/LEGGIMI.txt','installer/setup/install.py','installer/setup/iptm-update-rescue.py','installer/setup/test_setup.py','installer/setup/TEST_SETUP.log','installer/setup/native.zip')
    package={p.removeprefix('installer/'):b.read(p) for p in paths}
    package.update({'sorgenti/'+p:raw for p,raw in data.items()})
    package['docs/RELEASE-GATE.md']=b.read('docs/releases/7.0.1.md')
    package['SETUP_SHA256.json']=b.manifest(package)
    setup=b.zipbytes(package);b.validate_zip(setup,'SETUP_SHA256.json');b.write('releases/'+SETUP,setup)
    sources=dict(data)
    for p in (*paths,'security/build_vpn_701.py','security/build_rc5012.py','security/test_vpn_local_701.php','security/test_codeql_fixes.py','security/test_host_resources.py','docs/releases/7.0.1.md'):
        sources[p]=b.read(p)
    sources['SOURCE_SHA256.json']=b.manifest(sources)
    source=b.zipbytes(sources);b.validate_zip(source,'SOURCE_SHA256.json');b.write('releases/'+SOURCE,source)
    b.write('releases/'+SUMS,''.join(f'{b.sha(b.read("releases/"+p))}  {p}\n' for p in (NATIVE,SETUP,SOURCE)))
    for p in (NATIVE,SETUP,SOURCE):print(p,b.sha(b.read('releases/'+p)),flush=True)

if __name__=='__main__':main()
