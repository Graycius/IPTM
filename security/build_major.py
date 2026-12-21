#!/usr/bin/env python3
"""Build the 7.0.0 / 4.0.0 candidate from reviewed RC50.12 sources."""
import hashlib, json, pathlib, re, subprocess, sys, tempfile, zipfile
import build_rc5012 as previous
P=pathlib.Path
ROOT=P(__file__).resolve().parents[1]
OLD='6.99.50.12'
NEW='7.0.0'
TAG='v7.0.0'
NATIVE='IPTM_7.0.0_UPDATE_DA_RC50.12.zip'
SETUP='IPTM_7.0.0_SETUP_COMPLETO.zip'
SOURCE='IPTM_7.0.0_SORGENTI.zip'
MGUPDATE='MailGuard_Rspamd_4.0.0_UPDATE_SSH.zip'
MGSOURCE='MailGuard_Rspamd_4.0.0_SOURCE.zip'
MGCOMPLETE='MailGuard_Rspamd_4.0.0_AGGIORNAMENTO_COMPLETO.zip'
RELAY=previous.RELAY;RELAYZIP=previous.RELAYZIP
SUMS='IPTM_7.0.0_SHA256SUMS.txt'
ASSETS=(NATIVE,SETUP,SOURCE,MGUPDATE,MGSOURCE,MGCOMPLETE,RELAY,RELAYZIP)
read=previous.read;write=previous.write;sha=previous.sha;require=previous.require
manifest=previous.manifest;zipbytes=previous.zipbytes;validate_zip=previous.validate_zip
run=previous.run
def release(p):return read('releases/'+p)
def native():
    original=json.loads(read('native-manifest.json'))
    require(original['version']==OLD,'Expected pristine RC50.12 native manifest')
    approved={'extensions/compat6_readiness.py'}
    data={};changed=set()
    for path,h in original['sha256'].items():
        b=read(path)
        if sha(b)!=h:
            require(path in approved,'Unexpected source change '+path)
            changed.add(path)
        if path=='CHANGELOG.md':
            b=('## 7.0.0 — candidato al collaudo operativo, 2026-12-14\n\n'
               '- Consolida RC50.12 e le relative correzioni di sicurezza.\n'
               '- Integrità di rete e servizi: stato MailGuard, Rspamd, Redis dedicato, Discovery e pressione host PSI.\n'
               '- MailGuard 4.0.0: riduzione adattiva di nuovi lotti sotto contesa CPU o I/O.\n'
               '- Nessun cambio automatico alla policy firewall, LDAP, dipendenze o HTTP.\n'
               '- Versione numerica finale; pubblicazione prerelease fino al collaudo operativo.\n\n').encode()+b
        elif OLD.encode() in b:
            b=b.replace(OLD.encode(),NEW.encode())
        data[path]=b
        if b!=read(path):write(path,b)
    require(changed==approved,'Expected exactly reviewed readiness changes')
    require(("APP_VERSION = '"+NEW+"'").encode() in data['loader/iptables-manager.php'],'loader version')
    require(("const APP_VERSION = '"+NEW+"'").encode() in data['modules/00_bootstrap.php'],'bootstrap version')
    data['native-manifest.json']=manifest(data,NEW)
    write('native-manifest.json',data['native-manifest.json'])
    raw=zipbytes(data);validate_zip(raw,'native-manifest.json')
    write('releases/'+NATIVE,raw)
    return data,raw
def mailguard():
    with tempfile.TemporaryDirectory(prefix='mg400-release-') as d:
        out=P(d)
        base=ROOT/'mailguard/3.1.7/MailGuard_Rspamd_3.1.7_UPDATE_SSH.zip'
        run(sys.executable,str(ROOT/'mailguard/4.0.0/install_400.py'),'--build-only','--base-package',str(base),'--out',d)
        run(sys.executable,str(ROOT/'mailguard/4.0.0/test_runtime_400.py'),'--package',str(out/MGUPDATE))
        run(sys.executable,str(ROOT/'mailguard/4.0.0/test_deployment_400.py'),str(base))
        for p in (MGUPDATE,MGSOURCE):
            write('releases/'+p,(out/p).read_bytes());write('mailguard/4.0.0/'+p,(out/p).read_bytes())
        payload={p:(out/p).read_bytes() for p in (MGUPDATE,MGSOURCE,'SHA256SUMS.txt')}
        for p in ('INSTALLA.sh','install_400.py','README.md','test_runtime_400.py','test_deployment_400.py','resource.template.py'):
            payload[p]=read('mailguard/4.0.0/'+p)
        payload['BASE_317.zip']=base.read_bytes()
        payload['CODEQL-REMEDIATION.md']=read('security/CODEQL-REMEDIATION.md')
        payload['PACKAGE_SHA256.json']=manifest(payload)
        raw=zipbytes(payload);validate_zip(raw,'PACKAGE_SHA256.json')
        write('releases/'+MGCOMPLETE,raw)
def setup(data,raw):
    digest=sha(raw)
    for p in ('installer/setup/install.py','installer/setup/test_setup.py','installer/LEGGIMI.txt'):
        b=read(p).decode().replace('IPTM_7.0.0_RC50.12_SETUP_COMPLETO.zip',SETUP).replace('7.0.0 RC50.12 (6.99.50.12)','7.0.0 (candidato)').replace(OLD,NEW).replace('RC50.12','7.0.0')
        if p.endswith('/install.py'):
            b,n=re.subn(r"(?m)^SHA='[0-9a-f]{64}'$",f"SHA='{digest}'",b)
            require(n==1,'setup digest anchor')
        write(p,b)
    write('installer/setup/native.zip',raw)
    run('bash',str(ROOT/'installer/install.sh'),'--verify-only')
    result=subprocess.run([sys.executable,'-B',str(ROOT/'installer/setup/test_setup.py')],stdout=subprocess.PIPE,stderr=subprocess.STDOUT,check=True)
    write('installer/setup/TEST_SETUP.log',result.stdout);print(result.stdout.decode(),flush=True)
    package={p.removeprefix('installer/'):read(p) for p in ('installer/install.sh','installer/uninstall.sh','installer/LEGGIMI.txt','installer/setup/install.py','installer/setup/iptm-update-rescue.py','installer/setup/test_setup.py','installer/setup/TEST_SETUP.log','installer/setup/native.zip')}
    package.update({'sorgenti/'+p:b for p,b in data.items()})
    package['add-on/'+RELAY]=release(RELAY)
    package['add-on/'+MGCOMPLETE]=release(MGCOMPLETE)
    package['add-on/LEGGIMI.txt']=b'Add-on opzionali, non installati automaticamente. MailGuard: aggiornamento per installazione esistente, non prima installazione. Discovery: leggere il README e verificare firewall e peer prima di installare.\n'
    package['docs/RELEASE-GATE.md']=read('docs/releases/7.0.0.md')
    package['SETUP_SHA256.json']=manifest(package)
    built=zipbytes(package);validate_zip(built,'SETUP_SHA256.json');write('releases/'+SETUP,built)
    sources=dict(data)
    for p in ('installer/install.sh','installer/uninstall.sh','installer/LEGGIMI.txt','installer/setup/install.py','installer/setup/test_setup.py','installer/setup/iptm-update-rescue.py','installer/setup/TEST_SETUP.log','security/CODEQL-REMEDIATION.md','security/test_codeql_fixes.py','security/build_rc5012.py','security/build_major.py','security/test_host_resources.py','docs/releases/7.0.0.md','discovery/src/relay.py','discovery/src/install.py','discovery/src/iptm-iot-discovery.service','discovery/tests/test_relay.py'):
        sources[p]=read(p)
    for p in ('mailguard/source/mailguard.py','mailguard/source/update_worker.py','mailguard/source/migrate.py','mailguard/source/rspamd_password.py','mailguard/4.0.0/install_400.py','mailguard/4.0.0/test_runtime_400.py','mailguard/4.0.0/test_deployment_400.py','mailguard/4.0.0/README.md','mailguard/4.0.0/INSTALLA.sh','mailguard/4.0.0/resource.template.py'):
        sources[p]=read(p)
    sources['mailguard/4.0.0/'+MGSOURCE]=release(MGSOURCE)
    sources['SOURCE_SHA256.json']=manifest(sources)
    rawsrc=zipbytes(sources);validate_zip(rawsrc,'SOURCE_SHA256.json');write('releases/'+SOURCE,rawsrc)
def docs():
    text=read('README.md').decode()
    start=text.index('## Download — 7.0.0 RC50.12');end=text.index('![Architettura]',start)
    links=[('Installer completo IPTM per host pulito',SETUP),('Aggiornamento nativo da RC50.12',NATIVE),('Sorgenti e add-on',SOURCE),('MailGuard 4.0.0 aggiornamento completo',MGCOMPLETE),('MailGuard 4.0.0 runtime SSH',MGUPDATE),('Relay IoT Discovery 1.0.2',RELAY),('Relay IoT Discovery ZIP',RELAYZIP),('Impronte SHA-256',SUMS)]
    block='## Download — IPTM 7.0.0 / MailGuard 4.0.0\n\nVersioni numeriche finali, pubblicate come candidate al collaudo operativo. Add-on separati, non attivati automaticamente. [Perimetro e criteri per il rilascio stabile](docs/releases/7.0.0.md).\n\n| Pacchetto | Download |\n|---|---|\n'
    for title,p in links:block+=f'| {title} | [Download](https://github.com/Graycius/IPTM/releases/download/{TAG}/{p}) |\n'
    block+=f'\n[Release](https://github.com/Graycius/IPTM/releases/tag/{TAG}) · [Rapporto sicurezza](security/CODEQL-REMEDIATION.md)\n\n'
    text=text[:start]+block+text[end:]
    text=text.replace('IPTM_7.0.0_RC50.12_SETUP_COMPLETO.zip',SETUP).replace('IPTM_RC50.12_SHA256SUMS.txt',SUMS)
    text=text.replace('## Aggiornamento da RC50.11','## Aggiornamento da RC50.12').replace('installata 6.99.50.11','installata 6.99.50.12')
    text=text.replace('IPTM_RC50.12_UPDATE_DA_RC50.11.zip',NATIVE).replace('c9edcc2cd2eb42cbe33ccdff69e89665f44cadf34ca281184fc3f7870854ec6b',sha(release(NATIVE)))
    text=text.replace('releases/download/v7.0.0-RC50.12/'+RELAY,'releases/download/'+TAG+'/'+RELAY)
    a='## Novità e sicurezza\n'
    text=text.replace(a,a+'\n- Integrità di rete e servizi: rilevazione delle unità MailGuard, Rspamd, Redis dedicato e Discovery; RAM, swap e PSI CPU/memoria/I/O. Nessuna modifica ai servizi.\n- MailGuard 4.0.0 limita le nuove scansioni in caso di contesa CPU o I/O, senza interrompere mutazioni IMAP già avviate.\n',1)
    text+='\n\n### MailGuard 4.0.0 — consolidamento candidato\n\n[Installer SSH, pacchetti e documentazione](mailguard/4.0.0/README.md). Cumulativo fino alla 3.2.4, preserva le protezioni e aggiunge il profilo risorse. Non è un setup MailGuard autonomo da zero.\n'
    write('README.md',text)
def main():
    global ROOT,read,write
    import argparse
    parser=argparse.ArgumentParser(description=__doc__)
    parser.add_argument('--source-root',type=P,default=ROOT,
                        help='albero sorgente storico 7.0.0/RC50.12 (default: root del repository)')
    a=parser.parse_args()
    ROOT=a.source_root.resolve()
    previous.ROOT=ROOT
    read=previous.read;write=previous.write
    missing=[p for p in ('native-manifest.json','releases/'+RELAY,'releases/'+MGCOMPLETE,
                        'mailguard/3.1.7/MailGuard_Rspamd_3.1.7_UPDATE_SSH.zip',
                        'mailguard/4.0.0/install_400.py',
                        'mailguard/4.0.0/test_runtime_400.py',
                        'mailguard/4.0.0/test_deployment_400.py',
                        'installer/setup/install.py','docs/releases/7.0.0.md')
             if not (ROOT/p).exists()]
    if missing:raise SystemExit('Source root storico incompleto; manca: '+', '.join(missing)
                               +'\nUsare un albero 7.0.0/RC50.12 che includa mailguard/3.1.7 e mailguard/4.0.0.')
    data,raw=native()
    mailguard()
    # Discovery 1.0.2 is unchanged: verify its released self-contained installer.
    run('bash',str(ROOT/'releases'/RELAY),'--verify-only')
    run(sys.executable,'-B',str(ROOT/'security/test_codeql_fixes.py'))
    run(sys.executable,'-B',str(ROOT/'security/test_host_resources.py'))
    run(sys.executable,'-B',str(ROOT/'discovery/tests/test_relay.py'))
    for p in data:
        if p.endswith('.php'):run('php','-l',str(ROOT/p),stdout=subprocess.DEVNULL)
        elif p.endswith('.py'):compile(read(p),p,'exec')
        elif p=='runtime/iptm-helper':run('bash','-n',str(ROOT/p))
    setup(data,raw);docs()
    write('releases/'+SUMS,''.join(f'{sha(release(p))}  {p}\n' for p in ASSETS))
    for p in ASSETS:print(p,sha(release(p)),flush=True)
if __name__=='__main__':main()
