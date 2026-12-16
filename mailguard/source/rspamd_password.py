#!/usr/bin/python3
"""Root-only password rotation for the dedicated MailGuard Rspamd instance."""
import contextlib, fcntl, getpass, hmac, http.client, json, os, re, secrets, signal, socket, ssl, stat, subprocess, sys, tempfile, time, warnings
from pathlib import Path

CFG=Path('/etc/iptm-mailguard')
CONTROL=Path('/etc/rspamd/override.d/worker-controller.inc')
PASSWORD=CFG/'rspamd-password'
ROOT=Path('/var/lib/iptm-mailguard-update')
STATE=Path('/var/lib/iptm-mailguard')
MAIN='iptm-mailguard.service'
WEB='iptm-mailguard-web.service'
RSP='iptm-rspamd.service'
HASH=r'\$[A-Za-z0-9$./=+_-]{20,300}'

def secure_dir(p):
    s=p.lstat()
    if not stat.S_ISDIR(s.st_mode) or s.st_uid or s.st_mode&0o022:
        raise RuntimeError('Directory non protetta: '+str(p))

def read_file(p):
    secure_dir(p.parent); s=p.lstat()
    if not stat.S_ISREG(s.st_mode) or s.st_uid or s.st_mode&0o022 or s.st_nlink!=1:
        raise RuntimeError('File non protetto: '+str(p))
    return p.read_bytes(),stat.S_IMODE(s.st_mode),s.st_gid

def atomic(p,data,mode,gid):
    secure_dir(p.parent)
    fd,name=tempfile.mkstemp(prefix='.rspamd-auth-',dir=p.parent)
    try:
        with os.fdopen(fd,'wb') as f:
            os.fchown(f.fileno(),0,gid); os.fchmod(f.fileno(),mode)
            f.write(data); f.flush(); os.fsync(f.fileno())
        os.replace(name,p)
        d=os.open(p.parent,os.O_RDONLY|os.O_DIRECTORY|os.O_NOFOLLOW)
        try: os.fsync(d)
        finally: os.close(d)
    finally:
        if os.path.lexists(name): os.unlink(name)

def lock(p):
    fd=os.open(p,os.O_CREAT|os.O_RDWR|os.O_NOFOLLOW|os.O_CLOEXEC,0o600)
    try:
        s=os.fstat(fd)
        if s.st_uid or s.st_mode&0o022 or not stat.S_ISREG(s.st_mode) or s.st_nlink!=1: raise RuntimeError('Lock non protetto')
        fcntl.flock(fd,fcntl.LOCK_EX|fcntl.LOCK_NB)
        return fd
    except BaseException: os.close(fd); raise

def rewrite_controller(raw,new_hash):
    if not re.fullmatch(HASH,new_hash): raise ValueError('Hash Rspamd non riconosciuto')
    text=raw.decode('utf-8')
    # Only the dedicated controller, never the default/system Rspamd service.
    if '/run/iptm-rspamd/controller.sock' not in text or '127.0.0.1:11335' not in text or not re.search(r'(?m)^\s*secure_ip\s*=\s*"192\.0\.2\.1"\s*;',text):
        raise ValueError('Configurazione controller dedicata non riconosciuta')
    for key in ('password','enable_password'):
        pattern=r'(?m)^([ \t]*'+key+r'[ \t]*=[ \t]*)"('+HASH+r')"([ \t]*;[ \t]*)$'
        text,n=re.subn(pattern,lambda m:m[1]+'"'+new_hash+'"'+m[3],text)
        if n!=1: raise ValueError('Direttiva controller ambigua: '+key)
    return text.encode('utf-8')

def native_hash():
    # Native prompt on the terminal; no plaintext in argv, shell history, env or logs.
    if not os.isatty(0): raise RuntimeError('Eseguire da una sessione SSH interattiva con terminale')
    print('Digita la nuova password nel prompt nativo di Rspamd (anche se non compare il testo del prompt).',flush=True)
    proc=subprocess.run(['/usr/bin/rspamadm','pw'],stdout=subprocess.PIPE,timeout=240,check=True)
    hashes=re.findall(rb'(?m)(?:^|[ \t])(\$[A-Za-z0-9$./=+_-]{20,300})(?=[ \t\r\n]|$)',proc.stdout)
    if len(hashes)!=1: raise RuntimeError('Hash nativo Rspamd non riconosciuto; configurazione invariata')
    with warnings.catch_warnings():
        warnings.simplefilter('error',getpass.GetPassWarning)
        p=getpass.getpass('Ripeti la STESSA password per sincronizzare MailGuard: ')
    # Printable ASCII is interoperable with HTTP Password headers and avoids CRLF.
    if not 14<=len(p)<=128 or not p.isascii() or any(not 33<=ord(c)<=126 for c in p): raise ValueError('Usare 14–128 caratteri ASCII stampabili, senza spazi')
    return p,hashes[0].decode('ascii')

def system(*args):
    subprocess.run(['/usr/bin/systemctl',*args],check=True,timeout=100,stdin=subprocess.DEVNULL)

def configtest():
    result=subprocess.run(['/usr/bin/rspamadm','configtest'],stdout=subprocess.PIPE,stderr=subprocess.PIPE,timeout=120)
    if result.returncode: raise RuntimeError('configtest Rspamd fallito; nessuna password stampata')

def active(name):
    return subprocess.run(['/usr/bin/systemctl','is-active','--quiet',name],timeout=10).returncode==0

def controller(password=None,unix=False,proxy=False):
    headers={'Connection':'close'}
    if password is not None: headers['Password']=password
    if proxy:
        cfg=json.loads(read_file(CFG/'web.json')[0]); host=cfg['hosts'][0].rsplit(':',1)[0]
        if not host or any(ord(x)<33 or ord(x)>126 for x in host): raise ValueError('Host proxy non valido')
        headers['Host']=host+':11334'
        ctx=None
        if cfg.get('scheme')=='https':
            ctx=ssl.SSLContext(ssl.PROTOCOL_TLS_CLIENT)
            ctx.minimum_version = ssl.TLSVersion.TLSv1_2
            ctx.verify_mode=ssl.CERT_REQUIRED
            ctx.check_hostname=True
            cafile=str(CFG/'web-ca.crt') if cfg.get('local_ca') else None
            if cafile is not None: ctx.load_verify_locations(cafile=cafile)
            else: ctx.load_default_certs(ssl.Purpose.SERVER_AUTH)
        with socket.create_connection(('127.0.0.1',11334),timeout=10) as raw:
            with (ctx.wrap_socket(raw,server_hostname=host) if ctx else contextlib.nullcontext(raw)) as sock:
                request='GET /stat HTTP/1.1\r\n'+''.join(k+': '+v+'\r\n' for k,v in headers.items())+'\r\n'
                sock.sendall(request.encode('ascii')); response=http.client.HTTPResponse(sock); response.begin()
                return response.status,response.read(1048577)
    class UnixHTTP(http.client.HTTPConnection):
        def connect(self):
            self.sock=socket.socket(socket.AF_UNIX,socket.SOCK_STREAM); self.sock.settimeout(self.timeout); self.sock.connect('/run/iptm-rspamd/controller.sock')
    conn=UnixHTTP('localhost',timeout=10) if unix else http.client.HTTPConnection('127.0.0.1',11335,timeout=10)
    with contextlib.closing(conn) as c:
        c.request('GET','/stat',headers=headers); r=c.getresponse(); return r.status,r.read(1048577)

def verify_new(p,old,proxy=False):
    # Browser and loopback TCP must require authentication. The Unix socket is
    # restricted by filesystem ACLs and may have different local trust semantics.
    for invalid in (None,old):
        code,_=controller(invalid,proxy=proxy)
        if code not in (401,403): raise RuntimeError('Controller non protetto o vecchia password ancora valida')
    for flag in ((False,True) if not proxy else (False,)):
        code,body=controller(p,unix=flag,proxy=proxy)
        if code!=200 or len(body)>1048576 or not isinstance(json.loads(body),dict): raise RuntimeError('Nuova password rifiutata dal controller')

def ready(p,old,proxy=False):
    deadline=time.monotonic()+35
    while True:
        try: verify_new(p,old,proxy); return
        except (OSError,http.client.HTTPException):
            if time.monotonic()>=deadline: raise RuntimeError('Controller non raggiungibile')
            time.sleep(1)

def rotate():
    if os.geteuid()!=0: raise RuntimeError('Eseguire da root')
    for p in (Path('/etc'),CFG,Path('/etc/rspamd'),CONTROL.parent,Path('/var/lib'),ROOT,Path('/run')): secure_dir(p)
    locks=[]; saved={}; stopped=[]; changed=False; committed=False
    try:
        for p in (Path('/run/iptm-mailguard-install.lock'),ROOT/'lock'): locks.append(lock(p))
        if any(os.path.lexists(p) for p in (ROOT/'pending.json',ROOT/'maintenance',STATE/'update-request.json')): raise RuntimeError('Aggiornamento pendente: nessuna modifica')
        saved={p:read_file(p) for p in (CONTROL,PASSWORD)}
        if saved[PASSWORD][1]!=0o640: raise RuntimeError('Permessi password inattesi: richiesto 0640')
        old=saved[PASSWORD][0].decode('ascii').strip()
        p,digest=native_hash()
        if hmac.compare_digest(p,old): raise ValueError('La nuova password deve essere diversa da quella precedente')
        new=rewrite_controller(saved[CONTROL][0],digest)
        if not active(RSP): raise RuntimeError('Rspamd dedicato non attivo: ripristina il servizio prima di cambiare password')
        # Stop just the connector and its dedicated proxy. Do not touch shared Redis or firewall.
        for name in (WEB,MAIN):
            if active(name):
                system('stop',name); stopped.append(name)
        changed=True
        atomic(CONTROL,new,*saved[CONTROL][1:]); atomic(PASSWORD,(p+'\n').encode('ascii'),*saved[PASSWORD][1:])
        configtest(); system('restart',RSP); ready(p,old)
        for name in reversed(stopped): system('start',name)
        if WEB in stopped: ready(p,old,proxy=True)
        committed=True
        print('Password Rspamd aggiornata e verificata. Usa la nuova password anche nella WebUI; accedi di nuovo.')
    finally:
        if not committed:
            if changed:
                # Restore both credential sources on failure, then restart the dedicated services.
                for name in stopped:
                    with contextlib.suppress(Exception): system('stop',name)
                for path,attrs in saved.items(): atomic(path,*attrs)
                try: configtest(); system('restart',RSP)
                except Exception: print('ATTENZIONE: configurazione precedente ripristinata; controllare iptm-rspamd.service.',file=sys.stderr)
            for name in reversed(stopped):
                with contextlib.suppress(Exception): system('start',name)
        for fd in reversed(locks): os.close(fd)

if __name__=='__main__':
    def interrupted(*args): raise KeyboardInterrupt
    signal.signal(signal.SIGTERM,interrupted)
    try: rotate()
    except (Exception,KeyboardInterrupt) as exc:
        # Never print external exceptions potentially containing passwords.
        message=str(exc) if type(exc) in (ValueError,RuntimeError) else type(exc).__name__
        print('ERRORE cambio password: '+message,file=sys.stderr); sys.exit(1)
