#!/usr/bin/python3 -IB
"""Aggiorna o riallinea soltanto IPTM su DietPi. Non sostituisce a mano il loader."""
import os
from pathlib import Path
import re
import stat
import subprocess
import sys
import tempfile
import time
import json
import zipfile
from urllib.parse import urlsplit

ROOT = Path('/usr/local/lib/iptables-manager')
RELEASES = ROOT/'web/releases'
HELPER = Path('/usr/local/sbin/iptm-helper')
WEB = Path('/var/www/iptables-manager.php')
PENDING = Path('/var/lib/iptm-update-recovery/pending.json')
ZIP = 'https://github.com/Graycius/IPTM/releases/download/v7.1.5/IPTM_7.1.5_UPDATE_ATOM_N450.zip'
TARGET = '7.1.5'
OLD = ('7.1.2','7.1.3','7.1.4')
SUPPORTED = (*OLD,TARGET)
BUILD = '20261219.1.iptm-7.1.5'
ENV = {'PATH':'/usr/local/sbin:/usr/local/bin:/usr/sbin:/usr/bin:/sbin:/bin','HOME':'/root','LC_ALL':'C.UTF-8'}


def need(ok,reason):
    if not ok:
        raise RuntimeError(reason)


def protected(p):
    for folder in reversed(p.parents):
        m=folder.lstat()
        need(stat.S_ISDIR(m.st_mode) and not m.st_uid and not m.st_mode&0o022,'Directory non protetta: '+str(folder))
    m=p.lstat()
    need(stat.S_ISREG(m.st_mode) and not m.st_uid and not m.st_mode&0o022,'File non protetto: '+str(p))


def output(*args):
    return subprocess.check_output(args,env=ENV,stderr=subprocess.DEVNULL,timeout=12,text=True).strip()


def versions():
    protected(WEB)
    protected(HELPER)
    web=WEB.read_text()
    found=re.findall(r"define\('IPTM_RELEASE_DIR',\s*'([^']+)'\)",web)
    need(len(found)==1 and found[0] in [str(RELEASES/v) for v in SUPPORTED],'Percorso o versione del loader inattesi')
    folder=Path(found[0])
    boot=folder/'modules/00_bootstrap.php'
    protected(boot)
    src=boot.read_text()
    app=re.findall(r"^const APP_VERSION\s*=\s*'([^']+)'",src,re.M)
    build=re.findall(r"^const APP_BUILD\s*=\s*'([^']+)'",src,re.M)
    need(app==[folder.name] and len(build)==1 and ('IPTM_HEALTH '+folder.name) in web,'Loader e moduli sul disco discordanti')
    helper=output(str(HELPER),'version')
    need(helper in SUPPORTED,'Versione helper inattesa')
    if app[0]==TARGET:
        need(build==[BUILD],'Build 7.1.5 diversa da quella ufficiale')
    print('Disco: applicazione',app[0],'· build',build[0],'· helper',helper,flush=True)
    return app[0],helper


def endpoint():
    path=ROOT/'health-url'
    if os.path.lexists(path):
        protected(path)
        url=path.read_text().strip()
        p=urlsplit(url)
        need(p.scheme=='http' and p.hostname in ('127.0.0.1','::1') and not p.username and
             not p.password and not p.query and not p.fragment and p.path.endswith('/iptables-manager.php'),
             'Indirizzo locale IPTM non riconosciuto')
        return url
    return 'http://127.0.0.1/iptables-manager.php'


def served(url):
    try:
        answer=output('/usr/bin/curl','-qfsS','--noproxy','*','--proto','=http','--max-time','3',
                      '--max-filesize','256',url+'?iptm_health=1')
        for v in SUPPORTED:
            if answer=='IPTM_HEALTH '+v:
                return v
    except (OSError,subprocess.SubprocessError,UnicodeError):
        pass
    return 'non rilevata'


def php_unit():
    units=output('/usr/bin/systemctl','list-units','--type=service','--state=running',
                 '--plain','--no-legend','--no-pager','php*-fpm.service')
    candidates=[l.split()[0] for l in units.splitlines() if l.strip() and
                re.fullmatch(r'php[0-9]+\.[0-9]+-fpm\.service',l.split()[0])]
    if len(candidates)==1:
        return candidates[0]
    if not candidates:
        for proc in Path('/proc').glob('[0-9]*/comm'):
            try:
                if proc.read_text().strip().startswith('php-cgi') and '/lighttpd.service' in (proc.parent/'cgroup').read_text():
                    return 'lighttpd.service'
            except OSError:
                continue
    return None


OBSERVER = 'iptm-advisor.service'
REPORT = Path('/var/lib/iptm-advisor/report.json')
SYSTEMCTL = '/usr/bin/systemctl'


def observer_active():
    result=subprocess.run([SYSTEMCTL,'show',OBSERVER,'--property=ActiveState,LoadState,Transient'],
                          env=ENV,capture_output=True,text=True,timeout=8)
    props=dict(line.split('=',1) for line in result.stdout.splitlines() if '=' in line)
    state=props.get('ActiveState')
    if state in ('inactive','failed') and (result.returncode==0 or props.get('LoadState')=='not-found'):
        return False
    need(result.returncode==0 and state=='active' and props.get('Transient')=='yes',
         'Stato osservatore Advisor non stabile o unità non temporanea. Nessun arresto automatico.')
    return True


def checkpoint():
    protected(REPORT)
    with REPORT.open('rb') as stream:
        raw=stream.read(262145)
    need(len(raw)<=262144,'Rapporto Advisor fuori limite')
    data=json.loads(raw)
    need(isinstance(data,dict),'Rapporto Advisor non valido')
    if data.get('status') not in ('running','queued','interrupted'):
        return None
    hours,elapsed=data.get('hours'),data.get('observed_seconds')
    need(data.get('resume_schema')==1 and type(hours)==int and hours in (1,3,6,12,24,48,72,168)
         and type(elapsed)==int and 0<=elapsed<hours*3600 and type(data.get('started'))==int,
         'Osservazione senza punto di ripresa compatibile. Attendi che termini.')
    return data['started'],data.get('boot_id')


def resume_observer(session):
    need(not os.path.lexists(PENDING),'Transazione IPTM pendente. Ripresa rinviata.')
    if observer_active():
        return
    if checkpoint()!=session:
        print('Osservazione terminata o cambiata. Nessuna nuova sessione avviata.',flush=True)
        return
    # The observer is a transient systemd-run unit. Only the helper can
    # relaunch it with the original constraints and remaining observation time.
    subprocess.run([str(HELPER),'advisor','resume'],input='{"confirm":true}\n',
                   env=ENV,text=True,timeout=40,check=True)
    time.sleep(1)
    if observer_active():
        print('Advisor ripreso dal punto salvato.',flush=True)
    else:
        need(checkpoint()!=session,'Ripresa Advisor non confermata.')


def run_update(args,folder):
    if not observer_active():
        subprocess.run(args,cwd=folder,env=ENV,check=True)
        return True
    session=checkpoint()
    need(session is not None,'Osservazione in chiusura. Riprova fra qualche secondo.')
    print('Pausa temporanea del solo osservatore Advisor.',flush=True)
    restored=True
    try:
        # "advisor stop" permanently closes the report and revokes boot consent.
        subprocess.run([SYSTEMCTL,'stop',OBSERVER],env=ENV,check=True,timeout=110)
        need(not observer_active(),'Advisor ancora attivo')
        subprocess.run(args,cwd=folder,env=ENV,check=True)
    finally:
        try:
            resume_observer(session)
        except (OSError,ValueError,RuntimeError,subprocess.SubprocessError) as exc:
            restored=False
            print('Ripresa Advisor non confermata.',exc,
                  'Controlla Advisor → Riprendi analisi interrotta dopo la chiusura della transazione.',
                  file=sys.stderr)
    return restored


def install(app,helper):
    updater=RELEASES/app/'extensions/native_update.py'
    protected(updater)
    protected(updater.with_name('command_transport.py'))
    with tempfile.TemporaryDirectory(prefix='iptm-715-',dir='/var/tmp') as folder:
        archive=Path(folder)/'iptm.zip'
        print('Scarico lo ZIP ufficiale IPTM 7.1.5.',flush=True)
        subprocess.run(['/usr/bin/curl','-qfSL','--proto','=https','--proto-redir','=https',
                        '--max-filesize','8388608','--retry','3','--max-time','300','-o',str(archive),ZIP],
                       env=ENV,check=True)
        need(versions()==(app,helper) and not os.path.lexists(PENDING),'Stato cambiato durante il download')
        with zipfile.ZipFile(archive) as z:
            meta=z.getinfo('native-manifest.json')
            need(meta.file_size<=900000 and json.loads(z.read(meta))['version']==TARGET,'Pacchetto IPTM inatteso')
        args=['/usr/bin/python3','-EsB',str(updater),str(WEB),str(archive)]
        return run_update(args,folder)


def main():
    need(os.geteuid()==0 and len(sys.argv)==1,'Esegui da root senza argomenti')
    os.umask(0o077)
    need(not os.path.lexists(PENDING),'Transazione IPTM pendente. Nessun file modificato.')
    app,helper=versions()
    url=endpoint()
    restored=True
    if (app,helper)!=(TARGET,TARGET):
        restored=install(app,helper)
        need(versions()==(TARGET,TARGET),'Aggiornamento incompleto')
    need(not os.path.lexists(PENDING),'Transazione IPTM ancora pendente')
    subprocess.run([str(HELPER),'driver-check'],env=ENV,check=True)
    live=served(url)
    print('IPTM via HTTP locale:',live,flush=True)
    if live in OLD:
        unit=php_unit()
        if unit:
            print('Ricarico',unit,flush=True)
            subprocess.run(['/usr/bin/systemctl','reload',unit],check=True,env=ENV,timeout=40)
            for _ in range(6):
                time.sleep(1)
                live=served(url)
                if live==TARGET:
                    break
            print('IPTM via HTTP dopo la ricarica:',live)
        else:
            print('Servizio PHP non identificato in modo univoco. Nessuna ricarica.')
    if live in OLD:
        raise RuntimeError('Il server mostra ancora la '+live+'. Controllare il percorso web effettivo e la cache PHP.')
    print('Salvataggio IPSet per il prossimo avvio',flush=True)
    saved=subprocess.run([str(HELPER),'ipset-persist'],env=ENV)
    need(saved.returncode==0,'IPTM 7.1.5 installato. Salvataggio IPSet non riuscito. Controlla le liste richieste prima del riavvio.')
    if live!=TARGET:
        print('File e helper allineati. Versione del pannello da confermare nel browser.')
        return 2
    print('IPTM 7.1.5 allineato su disco, helper e HTTP locale.')
    return 0 if restored else 3


if __name__=='__main__':
    try:
        sys.exit(main())
    except (OSError,ValueError,RuntimeError,KeyError,zipfile.BadZipFile,subprocess.SubprocessError) as e:
        print('IPTM:',e,file=sys.stderr)
        sys.exit(1)
