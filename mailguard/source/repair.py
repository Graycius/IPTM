#!/usr/bin/python3
"""MailGuard 2.8.4 repair and password helper. No package removal, no changes to shared Redis or firewall."""
import base64, contextlib, fcntl, hashlib, json, os, re, stat, subprocess, sys, tempfile, time
from pathlib import Path
APP=Path('/opt/iptm-mailguard'); ROOT=Path('/var/lib/iptm-mailguard-update'); STATE=Path('/var/lib/iptm-mailguard')
SYSTEM=Path('/etc/systemd/system'); RSP='iptm-rspamd.service'; RED='iptm-rspamd-redis.service'; MAIN='iptm-mailguard.service'; WEB='iptm-mailguard-web.service'
OLD='058f860812ca0815218be43f3e807de1dcfa628c60b888f9de175780e64253cb'
OLDER='0fedd6e682b02c86497ef4911c096918db5a4d36307fc9aecdf912999bc44d3d'
CTL=Path('/usr/local/sbin/mailguardctl')
HELPER=Path('/usr/local/sbin/mailguard-rspamd-password')
OLD_CTL='c4f8a20457d475670c75a900959a1ff572b727051b758cdd1c39d53dd3bad8c8'
NEW_CTL=b'#!/bin/bash\nset -euo pipefail\ncase ${1:-status} in\n status) systemctl status iptm-rspamd.service iptm-rspamd-redis.service iptm-mailguard.service iptm-mailguard-web.service iptm-mailguard-update.timer iptm-mailguard-backup.timer iptm-mailguard-cert.timer --no-pager ;;\n logs) journalctl -u iptm-mailguard.service -n 100 --no-pager ;;\n password) [[ $EUID -eq 0 ]] || exit 1; if [[ -f /etc/iptm-mailguard/access.txt ]]; then cat /etc/iptm-mailguard/access.txt; else echo "Password personalizzata: usare mailguardctl change-password per cambiarla."; fi ;;\n stop) systemctl disable --now iptm-mailguard-update.timer iptm-mailguard-backup.timer iptm-mailguard-cert.timer; systemctl stop iptm-mailguard-update.service iptm-mailguard-backup.service iptm-mailguard-cert.service; systemctl disable --now iptm-mailguard-web.service iptm-mailguard.service iptm-rspamd.service iptm-rspamd-redis.service ;;\n start) systemctl enable --now iptm-rspamd-redis.service iptm-rspamd.service iptm-mailguard.service iptm-mailguard-web.service iptm-mailguard-update.timer iptm-mailguard-backup.timer iptm-mailguard-cert.timer ;;\n rules) rspamadm configtest ;;\n rspamd-password) [[ $EUID -eq 0 ]] || exit 1; cat /etc/iptm-mailguard/rspamd-password ;;\n rspamd-change-password) [[ $EUID -eq 0 ]] || exit 1; exec /usr/bin/python3 -I -B /usr/local/sbin/mailguard-rspamd-password ;;\n certificate) [[ $EUID -eq 0 ]] || exit 1; test -f /etc/iptm-mailguard/web-ca.crt; echo \'CA: /etc/iptm-mailguard/web-ca.crt\'; openssl x509 -in /etc/iptm-mailguard/web-ca.crt -noout -fingerprint -sha256 ;;\n reset-2fa) [[ $EUID -eq 0 ]] || exit 1; systemctl stop iptm-mailguard-web.service iptm-mailguard.service; runuser -u iptm-mailguard -- /usr/bin/python3 -c "import sqlite3; c=sqlite3.connect(\'/var/lib/iptm-mailguard/mailguard.sqlite3\'); c.execute(\\"DELETE FROM security WHERE key IN (\'totp\',\'last_counter\')\\"); c.commit()"; systemctl start iptm-mailguard.service iptm-mailguard-web.service; echo \'Secondo fattore azzerato: accedere immediatamente e configurarlo di nuovo.\' ;;\n change-password) [[ $EUID -eq 0 ]] || exit 1; /usr/bin/python3 - <<\'PYPW\'\nimport getpass,hashlib,secrets,os,grp,json,tempfile\nfrom pathlib import Path\np=getpass.getpass(\'Nuova password (minimo 14 caratteri): \')\nif not 14<=len(p)<=256 or p!=getpass.getpass(\'Ripetere password: \'): raise SystemExit(\'Password non valida o diversa\')\nsalt=secrets.token_bytes(16); root=Path(\'/etc/iptm-mailguard\')\nfd,name=tempfile.mkstemp(dir=root)\nwith os.fdopen(fd,\'w\') as f:\n json.dump({\'salt\':salt.hex(),\'hash\':hashlib.scrypt(p.encode(),salt=salt,n=16384,r=8,p=1).hex()},f); f.flush(); os.fsync(f.fileno()); os.fchown(f.fileno(),0,grp.getgrnam(\'iptm-mailguard\').gr_gid); os.fchmod(f.fileno(),0o640)\nos.replace(name,root/\'admin.json\'); (root/\'access.txt\').unlink(missing_ok=True)\nPYPW\n systemctl restart iptm-mailguard.service; systemctl restart iptm-mailguard-web.service ;;\n backup) [[ $EUID -eq 0 ]] || exit 1; systemctl start iptm-mailguard-backup.service; journalctl -u iptm-mailguard-backup.service -n 8 --no-pager ;;\n renew-certificate) [[ $EUID -eq 0 ]] || exit 1; systemctl start iptm-mailguard-cert.service ;;\n update-status) [[ $EUID -eq 0 ]] || exit 1; cat /var/lib/iptm-mailguard-update/status.json ;;\n uninstall) [[ $EUID -eq 0 ]] || exit 1; systemctl disable --now iptm-rspamd.service iptm-rspamd-redis.service; rm -f /etc/systemd/system/iptm-rspamd.service /etc/systemd/system/iptm-rspamd-redis.service /etc/systemd/system/iptm-mailguard.service.d/99-rspamd-migration.conf; systemctl disable --now iptm-mailguard-web.service iptm-mailguard.service iptm-mailguard-rules.timer iptm-mailguard-update.timer iptm-mailguard-backup.timer iptm-mailguard-cert.timer 2>/dev/null || true; systemctl stop iptm-mailguard-update.service iptm-mailguard-rules.service iptm-mailguard-backup.service iptm-mailguard-cert.service 2>/dev/null || true; rm -f /etc/systemd/system/iptm-mailguard{,-rules,-web,-update,-backup,-cert}.service /etc/systemd/system/iptm-mailguard-{rules,update,backup,cert}.timer; systemctl daemon-reload; rm -f /opt/iptm-mailguard/mailguard.py /opt/iptm-mailguard/README.txt /opt/iptm-mailguard/update_worker.py /opt/iptm-mailguard/update_format.py /opt/iptm-mailguard/publisher.pub /opt/iptm-mailguard/renew_cert.py /opt/iptm-mailguard/scheduled_backup.py /usr/local/sbin/mailguardctl /usr/local/sbin/mailguard-rspamd-password; echo \'Servizio rimosso. Configurazioni, database e pacchetti Debian conservati.\' ;;\n *) echo \'Uso: mailguardctl {status|logs|password|start|stop|rules|rspamd-password|rspamd-change-password|certificate|reset-2fa|change-password|backup|renew-certificate|update-status|uninstall}\'; exit 2 ;;\nesac\n'
HELPER_CODE=b'#!/usr/bin/python3\n"""Root-only password rotation for the dedicated MailGuard Rspamd instance."""\nimport contextlib, fcntl, getpass, hmac, http.client, json, os, re, secrets, signal, socket, ssl, stat, subprocess, sys, tempfile, time, warnings\nfrom pathlib import Path\n\nCFG=Path(\'/etc/iptm-mailguard\')\nCONTROL=Path(\'/etc/rspamd/override.d/worker-controller.inc\')\nPASSWORD=CFG/\'rspamd-password\'\nROOT=Path(\'/var/lib/iptm-mailguard-update\')\nSTATE=Path(\'/var/lib/iptm-mailguard\')\nMAIN=\'iptm-mailguard.service\'\nWEB=\'iptm-mailguard-web.service\'\nRSP=\'iptm-rspamd.service\'\nHASH=r\'\\$[A-Za-z0-9$./=+_-]{20,300}\'\n\ndef secure_dir(p):\n    s=p.lstat()\n    if not stat.S_ISDIR(s.st_mode) or s.st_uid or s.st_mode&0o022:\n        raise RuntimeError(\'Directory non protetta: \'+str(p))\n\ndef read_file(p):\n    secure_dir(p.parent); s=p.lstat()\n    if not stat.S_ISREG(s.st_mode) or s.st_uid or s.st_mode&0o022 or s.st_nlink!=1:\n        raise RuntimeError(\'File non protetto: \'+str(p))\n    return p.read_bytes(),stat.S_IMODE(s.st_mode),s.st_gid\n\ndef atomic(p,data,mode,gid):\n    secure_dir(p.parent)\n    fd,name=tempfile.mkstemp(prefix=\'.rspamd-auth-\',dir=p.parent)\n    try:\n        with os.fdopen(fd,\'wb\') as f:\n            os.fchown(f.fileno(),0,gid); os.fchmod(f.fileno(),mode)\n            f.write(data); f.flush(); os.fsync(f.fileno())\n        os.replace(name,p)\n        d=os.open(p.parent,os.O_RDONLY|os.O_DIRECTORY|os.O_NOFOLLOW)\n        try: os.fsync(d)\n        finally: os.close(d)\n    finally:\n        if os.path.lexists(name): os.unlink(name)\n\ndef lock(p):\n    fd=os.open(p,os.O_CREAT|os.O_RDWR|os.O_NOFOLLOW|os.O_CLOEXEC,0o600)\n    try:\n        s=os.fstat(fd)\n        if s.st_uid or s.st_mode&0o022 or not stat.S_ISREG(s.st_mode) or s.st_nlink!=1: raise RuntimeError(\'Lock non protetto\')\n        fcntl.flock(fd,fcntl.LOCK_EX|fcntl.LOCK_NB)\n        return fd\n    except BaseException: os.close(fd); raise\n\ndef rewrite_controller(raw,new_hash):\n    if not re.fullmatch(HASH,new_hash): raise ValueError(\'Hash Rspamd non riconosciuto\')\n    text=raw.decode(\'utf-8\')\n    # Only the dedicated controller, never the default/system Rspamd service.\n    if \'/run/iptm-rspamd/controller.sock\' not in text or \'127.0.0.1:11335\' not in text or not re.search(r\'(?m)^\\s*secure_ip\\s*=\\s*"192\\.0\\.2\\.1"\\s*;\',text):\n        raise ValueError(\'Configurazione controller dedicata non riconosciuta\')\n    for key in (\'password\',\'enable_password\'):\n        pattern=r\'(?m)^([ \\t]*\'+key+r\'[ \\t]*=[ \\t]*)"(\'+HASH+r\')"([ \\t]*;[ \\t]*)$\'\n        text,n=re.subn(pattern,lambda m:m[1]+\'"\'+new_hash+\'"\'+m[3],text)\n        if n!=1: raise ValueError(\'Direttiva controller ambigua: \'+key)\n    return text.encode(\'utf-8\')\n\ndef native_hash():\n    # Native prompt on the terminal; no plaintext in argv, shell history, env or logs.\n    if not os.isatty(0): raise RuntimeError(\'Eseguire da una sessione SSH interattiva con terminale\')\n    print(\'Digita la nuova password nel prompt nativo di Rspamd (anche se non compare il testo del prompt).\',flush=True)\n    proc=subprocess.run([\'/usr/bin/rspamadm\',\'pw\'],stdout=subprocess.PIPE,timeout=240,check=True)\n    hashes=re.findall(rb\'(?m)(?:^|[ \\t])(\\$[A-Za-z0-9$./=+_-]{20,300})(?=[ \\t\\r\\n]|$)\',proc.stdout)\n    if len(hashes)!=1: raise RuntimeError(\'Hash nativo Rspamd non riconosciuto; configurazione invariata\')\n    with warnings.catch_warnings():\n        warnings.simplefilter(\'error\',getpass.GetPassWarning)\n        p=getpass.getpass(\'Ripeti la STESSA password per sincronizzare MailGuard: \')\n    # Printable ASCII is interoperable with HTTP Password headers and avoids CRLF.\n    if not 14<=len(p)<=128 or not p.isascii() or any(not 33<=ord(c)<=126 for c in p): raise ValueError(\'Usare 14\xe2\x80\x93128 caratteri ASCII stampabili, senza spazi\')\n    return p,hashes[0].decode(\'ascii\')\n\ndef system(*args):\n    subprocess.run([\'/usr/bin/systemctl\',*args],check=True,timeout=100,stdin=subprocess.DEVNULL)\n\ndef configtest():\n    result=subprocess.run([\'/usr/bin/rspamadm\',\'configtest\'],stdout=subprocess.PIPE,stderr=subprocess.PIPE,timeout=120)\n    if result.returncode: raise RuntimeError(\'configtest Rspamd fallito; nessuna password stampata\')\n\ndef active(name):\n    return subprocess.run([\'/usr/bin/systemctl\',\'is-active\',\'--quiet\',name],timeout=10).returncode==0\n\ndef controller(password=None,unix=False,proxy=False):\n    headers={\'Connection\':\'close\'}\n    if password is not None: headers[\'Password\']=password\n    if proxy:\n        cfg=json.loads(read_file(CFG/\'web.json\')[0]); host=cfg[\'hosts\'][0].rsplit(\':\',1)[0]\n        if not host or any(ord(x)<33 or ord(x)>126 for x in host): raise ValueError(\'Host proxy non valido\')\n        headers[\'Host\']=host+\':11334\'\n        ctx=ssl.create_default_context(cafile=str(CFG/\'web-ca.crt\') if cfg.get(\'local_ca\') else None) if cfg.get(\'scheme\')==\'https\' else None\n        with socket.create_connection((\'127.0.0.1\',11334),timeout=10) as raw:\n            with (ctx.wrap_socket(raw,server_hostname=host) if ctx else contextlib.nullcontext(raw)) as sock:\n                request=\'GET /stat HTTP/1.1\\r\\n\'+\'\'.join(k+\': \'+v+\'\\r\\n\' for k,v in headers.items())+\'\\r\\n\'\n                sock.sendall(request.encode(\'ascii\')); response=http.client.HTTPResponse(sock); response.begin()\n                return response.status,response.read(1048577)\n    class UnixHTTP(http.client.HTTPConnection):\n        def connect(self):\n            self.sock=socket.socket(socket.AF_UNIX,socket.SOCK_STREAM); self.sock.settimeout(self.timeout); self.sock.connect(\'/run/iptm-rspamd/controller.sock\')\n    conn=UnixHTTP(\'localhost\',timeout=10) if unix else http.client.HTTPConnection(\'127.0.0.1\',11335,timeout=10)\n    with contextlib.closing(conn) as c:\n        c.request(\'GET\',\'/stat\',headers=headers); r=c.getresponse(); return r.status,r.read(1048577)\n\ndef verify_new(p,old,proxy=False):\n    # Browser and loopback TCP must require authentication. The Unix socket is\n    # restricted by filesystem ACLs and may have different local trust semantics.\n    for invalid in (None,old):\n        code,_=controller(invalid,proxy=proxy)\n        if code not in (401,403): raise RuntimeError(\'Controller non protetto o vecchia password ancora valida\')\n    for flag in ((False,True) if not proxy else (False,)):\n        code,body=controller(p,unix=flag,proxy=proxy)\n        if code!=200 or len(body)>1048576 or not isinstance(json.loads(body),dict): raise RuntimeError(\'Nuova password rifiutata dal controller\')\n\ndef ready(p,old,proxy=False):\n    deadline=time.monotonic()+35\n    while True:\n        try: verify_new(p,old,proxy); return\n        except (OSError,http.client.HTTPException):\n            if time.monotonic()>=deadline: raise RuntimeError(\'Controller non raggiungibile\')\n            time.sleep(1)\n\ndef rotate():\n    if os.geteuid()!=0: raise RuntimeError(\'Eseguire da root\')\n    for p in (Path(\'/etc\'),CFG,Path(\'/etc/rspamd\'),CONTROL.parent,Path(\'/var/lib\'),ROOT,Path(\'/run\')): secure_dir(p)\n    locks=[]; saved={}; stopped=[]; changed=False; committed=False\n    try:\n        for p in (Path(\'/run/iptm-mailguard-install.lock\'),ROOT/\'lock\'): locks.append(lock(p))\n        if any(os.path.lexists(p) for p in (ROOT/\'pending.json\',ROOT/\'maintenance\',STATE/\'update-request.json\')): raise RuntimeError(\'Aggiornamento pendente: nessuna modifica\')\n        saved={p:read_file(p) for p in (CONTROL,PASSWORD)}\n        if saved[PASSWORD][1]!=0o640: raise RuntimeError(\'Permessi password inattesi: richiesto 0640\')\n        old=saved[PASSWORD][0].decode(\'ascii\').strip()\n        p,digest=native_hash()\n        if hmac.compare_digest(p,old): raise ValueError(\'La nuova password deve essere diversa da quella precedente\')\n        new=rewrite_controller(saved[CONTROL][0],digest)\n        if not active(RSP): raise RuntimeError(\'Rspamd dedicato non attivo: ripristina il servizio prima di cambiare password\')\n        # Stop just the connector and its dedicated proxy. Do not touch shared Redis or firewall.\n        for name in (WEB,MAIN):\n            if active(name):\n                system(\'stop\',name); stopped.append(name)\n        changed=True\n        atomic(CONTROL,new,*saved[CONTROL][1:]); atomic(PASSWORD,(p+\'\\n\').encode(\'ascii\'),*saved[PASSWORD][1:])\n        configtest(); system(\'restart\',RSP); ready(p,old)\n        for name in reversed(stopped): system(\'start\',name)\n        if WEB in stopped: ready(p,old,proxy=True)\n        committed=True\n        print(\'Password Rspamd aggiornata e verificata. Usa la nuova password anche nella WebUI; accedi di nuovo.\')\n    finally:\n        if not committed:\n            if changed:\n                # Restore both credential sources on failure, then restart the dedicated services.\n                for name in stopped:\n                    with contextlib.suppress(Exception): system(\'stop\',name)\n                for path,attrs in saved.items(): atomic(path,*attrs)\n                try: configtest(); system(\'restart\',RSP)\n                except Exception: print(\'ATTENZIONE: configurazione precedente ripristinata; controllare iptm-rspamd.service.\',file=sys.stderr)\n            for name in reversed(stopped):\n                with contextlib.suppress(Exception): system(\'start\',name)\n        for fd in reversed(locks): os.close(fd)\n\nif __name__==\'__main__\':\n    def interrupted(*args): raise KeyboardInterrupt\n    signal.signal(signal.SIGTERM,interrupted)\n    try: rotate()\n    except (Exception,KeyboardInterrupt) as exc:\n        # Never print external exceptions potentially containing passwords.\n        message=str(exc) if type(exc) in (ValueError,RuntimeError) else type(exc).__name__\n        print(\'ERRORE cambio password: \'+message,file=sys.stderr); sys.exit(1)\n'
TRUSTED={'update_worker.py':'81e54255b3ca1b72162276c5da399c99e2fe6f382b8849085e54e74fe74f0a9f','update_format.py':'9cb250c96f3e8e5322c956f6d3234d1446f05fa9cdbacb3c9ec4b7b7547b1d36'}

def sha(data): return hashlib.sha256(data).hexdigest()
def secure_dir(p):
    s=p.lstat()
    if not stat.S_ISDIR(s.st_mode) or s.st_uid or s.st_mode&0o022: raise RuntimeError('Directory non protetta: '+str(p))
def safe_read(p):
    secure_dir(p.parent); s=p.lstat()
    if not stat.S_ISREG(s.st_mode) or s.st_uid or s.st_mode&0o022 or s.st_nlink!=1: raise RuntimeError('File non protetto: '+str(p))
    return p.read_bytes(),stat.S_IMODE(s.st_mode),s.st_gid

def atomic(p,data,mode,gid):
    secure_dir(p.parent)
    fd,tmp=tempfile.mkstemp(prefix='.mg283-',dir=p.parent)
    try:
        with os.fdopen(fd,'wb') as f:
            os.fchmod(f.fileno(),mode); os.fchown(f.fileno(),0,gid); f.write(data); f.flush(); os.fsync(f.fileno())
        os.replace(tmp,p)
        d=os.open(p.parent,os.O_RDONLY|os.O_DIRECTORY|os.O_NOFOLLOW)
        try: os.fsync(d)
        finally: os.close(d)
    finally:
        if os.path.lexists(tmp): os.unlink(tmp)

def replace_once(text,old,new):
    if new in text: return text
    if text.count(old)!=1: raise RuntimeError('Configurazione diversa dalla migrazione 2.8.2: '+old.splitlines()[0])
    return text.replace(old,new,1)

def unit_text(text,kind):
    if kind=='main':
        expected='[Unit]\nRequires=iptm-rspamd.service\nAfter=iptm-rspamd.service\n[Service]\nSupplementaryGroups=iptm-rspamd-io\n'
        changed='[Unit]\nWants=iptm-rspamd.service\nAfter=iptm-rspamd.service\nStartLimitIntervalSec=0\n[Service]\nSupplementaryGroups=iptm-rspamd-io\nRestart=always\nRestartSec=10s\n'
        if text not in (expected,changed): raise RuntimeError('Drop-in MailGuard personalizzato: non sovrascrivo')
        return changed
    if kind=='rsp':
        if 'Description=Rspamd dedicato a MailGuard IMAP' not in text: raise RuntimeError('Unit Rspamd non riconosciuta')
        text=replace_once(text,'Requires=iptm-rspamd-redis.service\nAfter=iptm-rspamd-redis.service\n','Wants=iptm-rspamd-redis.service network-online.target\nAfter=iptm-rspamd-redis.service network-online.target\n')
        # Type=simple orders process launch, not socket readiness. Verify Redis
        # as the actual Rspamd service user before launching the daemon.
        if 'ExecStartPre=' not in text:
            line="ExecStartPre=/bin/sh -c 'i=0; while [ $$i -lt 30 ]; do /usr/bin/redis-cli -s /run/iptm-rspamd-redis/redis.sock ping 2>/dev/null | /bin/grep -qx PONG && exit 0; i=$$((i+1)); /bin/sleep 1; done; exit 1'\n"
            if text.count('ExecStart=')!=1: raise RuntimeError('ExecStart Rspamd non riconosciuto')
            text=text.replace('ExecStart=',line+'ExecStart=',1)
        elif '/run/iptm-rspamd-redis/redis.sock ping' not in text: raise RuntimeError('ExecStartPre personalizzato: non sovrascrivo')
    else:
        if 'Description=Redis dedicato a MailGuard Rspamd' not in text: raise RuntimeError('Unit Redis non riconosciuta')
    text=replace_once(text,'[Unit]\n','[Unit]\nStartLimitIntervalSec=0\n')
    return replace_once(text,'Restart=on-failure\n','Restart=always\n')

def options_text(text):
    text=replace_once(text,'task_timeout = 20s;','task_timeout = 60s;')
    if re.search(r'(?m)^\s*soft_reject_on_timeout\s*=',text):
        if not re.search(r'(?m)^\s*soft_reject_on_timeout\s*=\s*true\s*;',text): raise RuntimeError('Impostazione timeout personalizzata: non sovrascrivo')
    else: text=text.rstrip()+'\nsoft_reject_on_timeout = true;\n'
    return text

def actions_text(text):
    # Greylisting is SMTP delivery policy; messages here already exist via IMAP.
    if re.search(r'(?m)^\s*greylist\s*=',text):
        if len(re.findall(r'(?m)^\s*greylist\s*=',text))!=1: raise RuntimeError('Azioni greylist ambigue')
        text,n=re.subn(r'(?m)^(\s*)greylist\s*=\s*[^;\r\n]+;',r'\1greylist = null;',text)
        if n!=1: raise RuntimeError('Azione greylist non riconosciuta')
        return text
    return text.rstrip()+'\n# MailGuard IMAP: no SMTP greylisting action\ngreylist = null;\n'

def sc(*args,check=True): return subprocess.run(['/usr/bin/systemctl',*args],check=check,timeout=100)
def lock(p):
    fd=os.open(p,os.O_CREAT|os.O_RDWR|os.O_NOFOLLOW|os.O_CLOEXEC,0o600); s=os.fstat(fd)
    if not stat.S_ISREG(s.st_mode) or s.st_uid or s.st_mode&0o022 or s.st_nlink!=1: os.close(fd); raise RuntimeError('Lock non protetto')
    try: fcntl.flock(fd,fcntl.LOCK_EX|fcntl.LOCK_NB)
    except BaseException: os.close(fd); raise
    return fd

def diagnostics():
    for cmd in (['/usr/bin/systemctl','show',RED,RSP,MAIN,WEB,'-p','ActiveState','-p','SubState','-p','NRestarts','-p','Result'],['/usr/bin/journalctl','-u',RED,'-u',RSP,'-u',MAIN,'--since','-5min','-n','60','--no-pager']):
        try: subprocess.run(cmd,check=False,timeout=15)
        except Exception: pass

PROBE='''import contextlib,http.client,json,math,socket
class U(http.client.HTTPConnection):
 def connect(self):
  self.sock=socket.socket(socket.AF_UNIX,socket.SOCK_STREAM); self.sock.settimeout(self.timeout); self.sock.connect('/run/iptm-rspamd/scan.sock')
with contextlib.closing(U('localhost',timeout=75)) as c:
 c.request('POST','/checkv2',body=b'From: probe@example.invalid\\r\\nTo: local@example.invalid\\r\\nSubject: MailGuard synthetic readiness test\\r\\n\\r\\nLocal synthetic message.\\r\\n',headers={'Content-Type':'application/octet-stream','Connection':'close'})
 r=c.getresponse(); raw=r.read(1048577)
 if r.status!=200 or len(raw)>1048576: raise RuntimeError('HTTP '+str(r.status))
 v=json.loads(raw); score=v.get('score'); action=v.get('action')
 if isinstance(score,bool) or not isinstance(score,(int,float)) or not math.isfinite(score) or not isinstance(v.get('symbols'),dict) or v.get('is_skipped') or action in ('soft reject','greylist'): raise RuntimeError('Analisi sintetica incompleta')
 print('Rspamd: risposta di scansione completa; socket accessibile dal servizio.')
'''

def main(zip_path):
    if os.geteuid()!=0: raise RuntimeError('Eseguire da root')
    for p in (Path('/opt'),APP,Path('/var/lib'),ROOT,SYSTEM,Path('/etc/rspamd'),Path('/etc/rspamd/local.d'),Path('/etc/rspamd/override.d'),Path('/run')): secure_dir(p)
    # Never import application code as root. Verify only the fixed-function updater.
    for name,digest in TRUSTED.items():
        if sha(safe_read(APP/name)[0])!=digest: raise RuntimeError('Updater non riconosciuto: '+name)
    sys.path.insert(0,str(APP))
    import update_worker as w
    from update_format import parse
    raw=Path(zip_path).read_bytes(); new,code=parse(raw,sha(raw),'2.8.3')
    if new!='2.8.4': raise RuntimeError('Versione fix inattesa')
    installed=safe_read(APP/'mailguard.py')[0]
    if sha(installed) not in (OLDER,OLD,sha(code)): raise RuntimeError('Installazione non riconosciuta: richiesto MailGuard Rspamd 2.8.2, 2.8.3 o 2.8.4 identica')
    locks=[]; saved={}; edited=False; marker=False
    try:
        for p in (Path('/run/iptm-mailguard-install.lock'),ROOT/'lock'): locks.append(lock(p))
        if any(os.path.lexists(p) for p in (w.PENDING,w.MARKER,STATE/'update-request.json')): raise RuntimeError('Aggiornamento pendente: nessuna modifica')
        changes={SYSTEM/RED:lambda s:unit_text(s,'redis'),SYSTEM/RSP:lambda s:unit_text(s,'rsp'),SYSTEM/(MAIN+'.d')/'99-rspamd-migration.conf':lambda s:unit_text(s,'main'),Path('/etc/rspamd/override.d/options.inc'):options_text,Path('/etc/rspamd/local.d/actions.conf'):actions_text}
        proposed={}
        for p,transform in changes.items():
            secure_dir(p.parent)
            if os.path.lexists(p): data,mode,gid=safe_read(p); saved[p]=(data,mode,gid)
            elif p.name=='actions.conf': data,mode,gid=b'',0o644,0; saved[p]=None
            else: raise RuntimeError('Configurazione dedicata mancante: '+str(p))
            out=transform(data.decode('utf-8')).encode('utf-8')
            if out!=data: proposed[p]=(out,mode,gid)
        # Install only the fixed root helper and the exact existing control script.
        secure_dir(Path('/usr/local')); secure_dir(CTL.parent)
        saved[CTL]=safe_read(CTL)
        if sha(saved[CTL][0]) not in (OLD_CTL,sha(NEW_CTL)): raise RuntimeError('mailguardctl personalizzato: nessuna sovrascrittura')
        if saved[CTL][0]!=NEW_CTL: proposed[CTL]=(NEW_CTL,*saved[CTL][1:])
        if os.path.lexists(HELPER):
            saved[HELPER]=safe_read(HELPER)
            if saved[HELPER][0]!=HELPER_CODE: raise RuntimeError('Helper password non riconosciuto')
        else: saved[HELPER]=None; proposed[HELPER]=(HELPER_CODE,0o750,0)
        w.atomic(w.MARKER,b'1',0o644); marker=True
        for p,attrs in proposed.items():
            edited=True; atomic(p,*attrs)
        subprocess.run(['/usr/bin/rspamadm','configtest'],check=True,timeout=120)
        sc('daemon-reload'); sc('start',RED); sc('restart',RSP)
        # Test after readiness, under the same uid and supplemental socket group.
        deadline=time.monotonic()+180; last=None
        while time.monotonic()<deadline:
            try:
                pong=subprocess.run(['/usr/bin/redis-cli','-s','/run/iptm-rspamd-redis/redis.sock','ping'],check=True,timeout=5,stdout=subprocess.PIPE).stdout.strip()
                if pong!=b'PONG': raise OSError('Redis dedicato non pronto')
                subprocess.run(['/usr/sbin/runuser','-u','iptm-mailguard','-g','iptm-mailguard','-G','iptm-rspamd-io','--','/usr/bin/python3','-I','-B','-c',PROBE],check=True,timeout=85)
                break
            except (subprocess.SubprocessError,OSError) as exc:
                last=exc; time.sleep(3)
        else: raise RuntimeError('Motore ancora non pronto dopo correzione') from last
        sc('enable',RED,RSP,MAIN,WEB)
        if sha(installed) in (OLDER,OLD):
            w.process({'action':'install','zip':base64.b64encode(raw).decode(),'sha256':sha(raw)})
        else:
            sc('restart',MAIN); sc('restart',WEB); w.healthy(new)
        if w.MARKER.exists() and not w.PENDING.exists(): w.remove(w.MARKER)
        marker=False; edited=False
        print('MailGuard Rspamd 2.8.4: aggiornamento completato. Password: mailguardctl rspamd-change-password. Nessun reset automatico delle scansioni.')
    except BaseException:
        diagnostics()
        if edited:
            for p,attrs in reversed(list(saved.items())):
                if attrs is None: p.unlink(missing_ok=True)
                else: atomic(p,*attrs)
            sc('daemon-reload',check=False); sc('start',RED,check=False); sc('restart',RSP,check=False)
        if marker and w.MARKER.exists() and not w.PENDING.exists(): w.remove(w.MARKER)
        raise
    finally:
        for fd in reversed(locks): os.close(fd)
if __name__=='__main__':
    try: main(sys.argv[1])
    except Exception as exc: print('ERRORE FIX: '+str(exc),file=sys.stderr); sys.exit(1)
