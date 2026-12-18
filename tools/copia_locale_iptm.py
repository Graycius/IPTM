#!/usr/bin/python3 -IB
"""One-off encrypted IPTM configuration backup. No installation or network.
Run as root, with --crea or --verifica /root/iptm-config-....json.gpg.
The decrypted document uses the installed host_config_backup format.
It is a selected configuration snapshot, never a system image.
"""
import base64
import getpass
import hmac
import json
import os
from pathlib import Path
import re
import resource
import secrets
import stat
import subprocess
import sys
import tempfile
import time
import warnings

HOME = Path('/root')
RELEASES = Path('/usr/local/lib/iptables-manager/web/releases')
HELPER = Path('/usr/local/sbin/iptm-helper')
GPG = '/usr/bin/gpg'
PATTERN = r'iptm-config-[0-9]{8}T[0-9]{6}Z-[a-f0-9]{12}\.json\.gpg'
MIB = 1024*1024


class Stop(Exception):
    pass


def need(ok,message):
    if not ok:
        raise Stop(message)


def trusted(path,folder=False):
    for p in reversed(path.parents):
        m=p.lstat()
        need(stat.S_ISDIR(m.st_mode) and not m.st_uid and not m.st_mode&0o022,'percorso non protetto')
    m=path.lstat()
    right_type=stat.S_ISDIR(m.st_mode) if folder else stat.S_ISREG(m.st_mode) and m.st_nlink==1
    need(right_type and not m.st_uid and not m.st_mode&0o022,'oggetto non protetto')
    return m


def version():
    trusted(HELPER)
    with HELPER.open('rb') as f:
        m=re.search(rb'^# iptm-helper v(7\.1\.[23])\s',f.read(1024),re.M)
    need(m,'versione helper non prevista')
    return m[1].decode()


def load_modules(v):
    ext=RELEASES/v/'extensions'
    trusted(ext,True)
    for name in ('host_config_backup','portable_backup','command_transport','operator_insights'):
        trusted(ext/(name+'.py'))
    sys.path.append(str(ext))
    import command_transport as io
    import host_config_backup as host
    return host,io


def phrase(label):
    with warnings.catch_warnings():
        warnings.simplefilter('error',getpass.GetPassWarning)
        try:
            with open('/dev/tty','rb',buffering=0) as tty:
                need(os.isatty(tty.fileno()),'terminale interattivo richiesto')
            result=getpass.getpass(label).encode()
        except (getpass.GetPassWarning,OSError,EOFError):
            raise Stop('terminale interattivo con input nascosto richiesto') from None
    need(16<=len(result.decode().strip()) and len(result)<=512 and
         not any(c in result for c in (0,10,13)),'usa una frase di almeno 16 caratteri')
    return result


def crypt(data,key,decrypt=False):
    with tempfile.TemporaryDirectory(dir='/run',prefix='iptm-gpg-') as tmp:
        rd,wr=os.pipe()
        try:
            with os.fdopen(wr,'wb') as out:
                out.write(key+b'\n')
            args=[GPG,'--no-options','--homedir',tmp,'--no-autostart','--no-tty',
                  '--batch','--pinentry-mode','loopback','--passphrase-fd',str(rd),
                  '--no-symkey-cache','--output','-']
            if decrypt:
                args+=['--max-output',str(12*MIB),'--decrypt']
            else:
                args+=['--cipher-algo','AES256','--s2k-mode','3','--s2k-count','65011712',
                       '--compress-algo','none','--symmetric']
            r=subprocess.run(args,input=data,pass_fds=(rd,),capture_output=True,timeout=75,
                             env={'HOME':tmp,'GNUPGHOME':tmp,'PATH':'/usr/bin:/bin','LC_ALL':'C'})
        finally:
            os.close(rd)
        need(r.returncode==0 and 0<len(r.stdout)<=14*MIB,
             'decifratura fallita, controllare la frase o la copia' if decrypt else 'cifratura non riuscita')
        return r.stdout


def inspect(raw,host):
    meta=host.inspect(raw)
    doc=json.loads(raw)
    exported=json.loads(base64.b64decode(doc['portable']['base64'],validate=True))
    payload=exported['payload']
    need(exported['format']=='iptm.config.v2' and exported['version']==meta['version'] and
         isinstance(payload['settings'],(dict,list)) and isinstance(payload['draft_rules'],str) and
         'COMMIT' in payload['draft_rules'] and isinstance(payload['draft6_rules'],str) and
         (not payload['draft6_rules'] or 'COMMIT' in payload['draft6_rules']),
         'esportazione della configurazione non leggibile')
    rows=meta['files']
    return {'versione_copia':meta['version'],'configurazione_v2':True,
            'bozza_ipv6_non_vuota':bool(payload['draft6_rules']),
            'file_host_inclusi':sum(r['status']=='included' for r in rows),
            'file_host_assenti':sum(r['status']=='missing' for r in rows),
            'file_host_esclusi':sum(r['status']=='refused' for r in rows),
            'ripristino_sul_sistema_eseguito':False}


def run(args,out):
    need(os.geteuid()==0 and sys.flags.isolated and sys.flags.dont_write_bytecode,
         'usa /usr/bin/python3 -I -B da root')
    create=args==['--crea']
    need(create or len(args)==2 and args[0]=='--verifica','usa --crea oppure --verifica FILE')
    need(os.access(GPG,os.X_OK),'gpg assente, nessun pacchetto installato')
    trusted(HOME,True)
    v=version()
    host,io=load_modules(v)
    raw=None
    if create:
        need(os.access('/usr/bin/php',os.X_OK),'PHP CLI assente')
        need(not os.path.lexists('/var/lib/iptm-update-recovery/pending.json'),'aggiornamento in corso')
        need(os.statvfs(HOME).f_bavail*os.statvfs(HOME).f_frsize>=32*MIB,'spazio insufficiente')
        dest=HOME/('iptm-config-'+time.strftime('%Y%m%dT%H%M%SZ',time.gmtime())+'-'+secrets.token_hex(6)+'.json.gpg')
        out['fase']='frase segreta'
        key=phrase('Nuova frase per la copia, almeno 16 caratteri (input nascosto) > ')
        need(hmac.compare_digest(key,phrase('Ripeti la frase > ')),'le due frasi sono diverse')
        out['fase']='esportazione IPTM'
        raw=host.build(v)
        inspect(raw,host)
        need(version()==v and not os.path.lexists('/var/lib/iptm-update-recovery/pending.json'),
             'aggiornamento concorrente, riprovare')
        out['fase']='cifratura'
        encrypted=crypt(raw,key)
        out['fase']='salvataggio esclusivo'
        io.durable_replace(dest,encrypted,mode=0o600,create_only=True)
    else:
        dest=Path(args[1])
        need(dest.parent==HOME and re.fullmatch(PATTERN,dest.name),'specifica una copia creata in /root')
        key=phrase('Frase della copia (input nascosto) > ')
    out['archivio']=str(dest)
    out['fase']='rilettura del file cifrato'
    before=trusted(dest)
    need(stat.S_IMODE(before.st_mode)==0o600 and 0<before.st_size<=host.MAX_CIPHER,'permessi o dimensione inattesi')
    stored=host.protected_read(dest,0,host.MAX_CIPHER,{0},private=True)
    if create:
        need(hmac.compare_digest(stored,encrypted),'rilettura diversa dal contenuto salvato')
        del encrypted
    out['fase']='decifratura e confronto'
    clear=crypt(stored,key,True)
    if create:
        need(hmac.compare_digest(clear,raw),'differenza dopo la decifratura')
        del raw
    info=inspect(clear,host)
    after=trusted(dest)
    need((before.st_dev,before.st_ino,before.st_ctime_ns)==(after.st_dev,after.st_ino,after.st_ctime_ns),
         'file cambiato durante la prova')
    out.update(info,decifratura_verificata=True,fase='conclusa',
               esito='configurazione selezionata decifrata e verificata',
               ambito='IPTM e file host selezionati. Restano esclusi immagine disco e backup MailGuard.')


if __name__=='__main__':
    os.umask(0o077)
    resource.setrlimit(resource.RLIMIT_CORE,(0,0))
    out={'fase':'prerequisiti','esito':'prova non conclusa'}
    try:
        run(sys.argv[1:],out)
    except Stop as exc:
        out['motivo']=str(exc)
    except KeyboardInterrupt:
        out['motivo']='annullato'
    except Exception as exc:
        out['tipo']=type(exc).__name__
        if isinstance(exc,BlockingIOError):
            out['motivo']='configurazione occupata'
        if isinstance(exc,ValueError) and str(exc) in ('settings not saved','transaction pending',
              'unprotected request lock','unprotected web directory','invalid IPv4 snapshot',
              'file metadata','portable encoding failed','no host configuration','host configuration changed'):
            out['indicatore']=str(exc)
    print(json.dumps(out,ensure_ascii=False,indent=2))
    sys.exit(0 if out.get('decifratura_verificata') else 1)
