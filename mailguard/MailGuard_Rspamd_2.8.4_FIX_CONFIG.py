#!/usr/bin/python3
"""System configuration hotfix for the dedicated MailGuard Rspamd 2.8.4."""
import contextlib, fcntl, hashlib, http.client, json, math, os, re, signal, socket, stat, subprocess, sys, tempfile, time
from pathlib import Path

SYSTEM = Path('/etc/systemd/system')
CFG = Path('/etc/rspamd')
ROOT = Path('/var/lib/iptm-mailguard-update')
APP = Path('/opt/iptm-mailguard/mailguard.py')
RSP, RED, MAIN, WEB = ('iptm-rspamd.service', 'iptm-rspamd-redis.service', 'iptm-mailguard.service', 'iptm-mailguard-web.service')
UNITS = (RED, RSP, MAIN, WEB)
READY = Path('/usr/local/sbin/mailguard-rspamd-ready')
LUA = b'''-- MailGuard dedicated IMAP scanner: no trusted SMTP envelope.
-- Keep the genuine module symbols registered for ARC and phishing dependencies.
local function no_smtp_context(task) return false end
rspamd_config:add_condition('SPF_CHECK', no_smtp_context)
rspamd_config:add_condition('DMARC_CHECK', no_smtp_context)
rspamd_config:add_condition('ARC_SIGNED', no_smtp_context)
-- SPF/DMARC-dependent allowlist rules may also emit inverse blacklist results.
-- Disable their callbacks, retaining the DKIM-only allowlist and ARC verification.
for _, symbol in ipairs({'WHITELIST_SPF', 'WHITELIST_SPF_DKIM', 'WHITELIST_DMARC'}) do
  rspamd_config:add_condition(symbol, no_smtp_context)
end
rspamd_config:register_symbol({
  name = 'MAILGUARD_IMAP_CONTEXT', type = 'normal', score = 0.0,
  callback = function(task)
    task:insert_result('MAILGUARD_IMAP_CONTEXT', 1.0)
  end
})
'''
READY_CODE = b'''#!/usr/bin/python3
import socket, time
paths = ('/run/iptm-rspamd/scan.sock', '/run/iptm-rspamd/controller.sock')
end = time.monotonic() + 85
while time.monotonic() < end:
    try:
        for path in paths:
            with socket.socket(socket.AF_UNIX, socket.SOCK_STREAM) as s:
                s.settimeout(1); s.connect(path)
        print('MailGuard: socket Rspamd pronti.'); break
    except OSError:
        time.sleep(1)
else:
    raise SystemExit('MailGuard: socket Rspamd non disponibili entro 85 secondi')
'''
PROBE = r'''import contextlib,http.client,json,math,socket
class U(http.client.HTTPConnection):
 def connect(self):
  self.sock=socket.socket(socket.AF_UNIX,socket.SOCK_STREAM); self.sock.settimeout(self.timeout); self.sock.connect('/run/iptm-rspamd/scan.sock')
with contextlib.closing(U('localhost',timeout=75)) as c:
 c.request('POST','/checkv2',body=b'From: probe@example.invalid\r\nTo: local@example.invalid\r\nSubject: MailGuard IMAP readiness test\r\n\r\nLocal synthetic message.\r\n',headers={'Content-Type':'application/octet-stream','Connection':'close'})
 r=c.getresponse(); raw=r.read(1048577)
 if r.status!=200 or len(raw)>1048576: raise RuntimeError('HTTP '+str(r.status))
 v=json.loads(raw); s=v.get('score'); sy=v.get('symbols')
 if isinstance(s,bool) or not isinstance(s,(int,float)) or not math.isfinite(s) or not isinstance(sy,dict) or v.get('is_skipped') or v.get('action') in ('soft reject','greylist'): raise RuntimeError('Analisi incompleta')
 if 'MAILGUARD_IMAP_CONTEXT' not in sy: raise RuntimeError('Policy IMAP Lua non caricata')
 if any(k.startswith(('R_SPF_','DMARC_','ARC_SIGNED','WHITELIST_SPF','WHITELIST_DMARC','BLACKLIST_SPF','BLACKLIST_DMARC')) for k in sy): raise RuntimeError('Simbolo SMTP inatteso nella scansione IMAP')
 print('Rspamd: scansione completa; policy IMAP verificata.')
'''

def secure_dir(p):
    s=p.lstat()
    if not stat.S_ISDIR(s.st_mode) or s.st_uid or s.st_mode&0o022:
        raise RuntimeError('Directory non protetta: '+str(p))

def read(p):
    secure_dir(p.parent); s=p.lstat()
    if not stat.S_ISREG(s.st_mode) or s.st_uid or s.st_mode&0o022 or s.st_nlink!=1:
        raise RuntimeError('File non protetto: '+str(p))
    return p.read_bytes(),stat.S_IMODE(s.st_mode),s.st_gid

def atomic(p,data,mode,gid):
    secure_dir(p.parent); fd,tmp=tempfile.mkstemp(prefix='.mg-config-',dir=p.parent)
    try:
        with os.fdopen(fd,'wb') as f:
            os.fchown(f.fileno(),0,gid); os.fchmod(f.fileno(),mode); f.write(data); f.flush(); os.fsync(f.fileno())
        os.replace(tmp,p)
        d=os.open(p.parent,os.O_RDONLY|os.O_DIRECTORY|os.O_NOFOLLOW)
        try: os.fsync(d)
        finally: os.close(d)
    finally:
        if os.path.lexists(tmp): os.unlink(tmp)

def run(*args,check=True,timeout=125):
    return subprocess.run(args,check=check,timeout=timeout,stdout=subprocess.PIPE,stderr=subprocess.STDOUT,text=True)

def sc(*args,check=True):
    return run('/usr/bin/systemctl',*args,check=check)

def active(name): return sc('is-active','--quiet',name,check=False).returncode==0

def prop(unit,key): return sc('show',unit,'-p',key,'--value').stdout.strip()

def lock(p):
    fd=os.open(p,os.O_CREAT|os.O_RDWR|os.O_NOFOLLOW|os.O_CLOEXEC,0o600)
    try:
        s=os.fstat(fd)
        if not stat.S_ISREG(s.st_mode) or s.st_uid or s.st_mode&0o022 or s.st_nlink!=1: raise RuntimeError('Lock non protetto')
        fcntl.flock(fd,fcntl.LOCK_EX|fcntl.LOCK_NB); return fd
    except BaseException: os.close(fd); raise

def plan_module(old):
    if old not in (b'enabled = false;\n',b'enabled = true;\n'):
        raise RuntimeError('Configurazione SPF/DMARC personalizzata: non sovrascrivo')
    return b'enabled = true;\n'

def dropin(unit):
    s=b'[Service]\nNice=0\n'
    if unit==RSP: s+=b'TimeoutStartSec=120s\nExecStartPost=/usr/bin/python3 -I -B /usr/local/sbin/mailguard-rspamd-ready\n'
    return s

def configtest():
    r=run('/usr/bin/rspamadm','configtest',check=False)
    print(r.stdout.strip(),flush=True)
    if r.returncode or re.search(r'cannot register delayed (?:dependency|condition)|unknown worker attribute',r.stdout,re.I):
        raise RuntimeError('Configurazione Rspamd non valida o dipendenze ancora mancanti')

def probe():
    if run('/usr/bin/redis-cli','-s','/run/iptm-rspamd-redis/redis.sock','ping',timeout=10).stdout.strip()!='PONG': raise RuntimeError('Redis dedicato non pronto')
    r=run('/usr/sbin/runuser','-u','iptm-mailguard','-g','iptm-mailguard','-G','iptm-rspamd-io','--','/usr/bin/python3','-I','-B','-c',PROBE,check=False,timeout=85)
    if r.returncode: raise RuntimeError('Collaudo Rspamd fallito: '+r.stdout.strip()[-1000:])
    print(r.stdout.strip(),flush=True)

def health():
    deadline=time.monotonic()+30
    while time.monotonic()<deadline:
        try:
            with contextlib.closing(http.client.HTTPConnection('127.0.0.1',8787,timeout=2)) as c:
                c.request('GET','/health-local',headers={'Host':'127.0.0.1:8787'})
                r=c.getresponse()
                if r.status==200 and r.read(128)==b'MAILGUARD 2.8.4': return
        except (OSError,http.client.HTTPException): pass
        time.sleep(1)
    raise RuntimeError('Backend MailGuard non pronto')

def main():
    if os.geteuid()!=0: raise RuntimeError('Eseguire da root')
    for p in (Path('/etc'),SYSTEM,CFG,CFG/'override.d',Path('/usr/local'),READY.parent,Path('/var/lib'),ROOT,Path('/opt'),APP.parent,Path('/run')): secure_dir(p)
    if hashlib.sha256(read(APP)[0]).hexdigest()!='f36e27f719369494f065f59fffa2e667a8d6a071ef7f4feb8dc64fc5e5014bfe': raise RuntimeError('Richiesto MailGuard Rspamd 2.8.4 originale')
    if active('rspamd.service') or sc('is-enabled','rspamd.service',check=False).stdout.strip()!='masked': raise RuntimeError('Istanza Rspamd Debian non isolata: nessuna modifica')
    for u in UNITS:
        if prop(u,'FragmentPath')!=str(SYSTEM/u): raise RuntimeError('Unit non dedicata: '+u)
        read(SYSTEM/u)
    if b'Description=Rspamd dedicato a MailGuard IMAP' not in read(SYSTEM/RSP)[0] or b'Description=Redis dedicato a MailGuard Rspamd' not in read(SYSTEM/RED)[0]: raise RuntimeError('Servizi dedicati non riconosciuti')
    locks=[]; saved={}; planned={}; created=[]; stopped=False; applied=False; before={}
    try:
        for p in (Path('/run/iptm-mailguard-install.lock'),ROOT/'lock'): locks.append(lock(p))
        if any(os.path.lexists(p) for p in (ROOT/'pending.json',ROOT/'maintenance',Path('/var/lib/iptm-mailguard/update-request.json'))): raise RuntimeError('Aggiornamento pendente: nessuna modifica')
        before={u:active(u) for u in UNITS}
        def add(p,data,mode=0o644):
            if not p.parent.exists(): secure_dir(p.parent.parent); p.parent.mkdir(mode=0o755); created.append(p.parent)
            secure_dir(p.parent)
            if os.path.lexists(p):
                saved[p]=read(p)
                if saved[p][0]!=data: raise RuntimeError('File personalizzato: '+str(p))
            else: saved[p]=None; planned[p]=(data,mode,0)
        for name in ('spf','dmarc'):
            p=CFG/'override.d'/(name+'.conf'); attrs=read(p); saved[p]=attrs; out=plan_module(attrs[0]); planned[p]=(out,*attrs[1:])
        # Keep the packaged whitelist. The Lua conditions disable only the SPF/DMARC callbacks.
        if os.path.lexists(CFG/'override.d/whitelist.conf'):
            raise RuntimeError('Whitelist Rspamd personalizzata: non sovrascrivo')
        add(CFG/'lua.local.d/99-mailguard-imap.lua',LUA)
        add(READY,READY_CODE,0o755)
        for u in UNITS: add(SYSTEM/(u+'.d')/'zz-mailguard-neutral-priority.conf',dropin(u))
        # Validate on disk before interrupting the existing services.
        applied=True
        for p,attrs in planned.items(): atomic(p,*attrs)
        configtest(); sc('daemon-reload')
        # Stop only MailGuard's dedicated stack. Other Redis, Exim4 and firewall units are untouched.
        stopped=True; sc('stop',WEB,MAIN); sc('stop',RSP,RED)
        for u in UNITS:
            if prop(u,'Nice')!='0': raise RuntimeError('Priorita ancora sovrascritta: '+u)
        sc('start',RED); sc('start',RSP)
        deadline=time.monotonic()+180
        while True:
            try: probe(); break
            except (RuntimeError,subprocess.SubprocessError,OSError) as exc:
                if time.monotonic()>=deadline: raise RuntimeError('Collaudo motore fallito: '+str(exc)) from exc
                print('Attesa motore: '+str(exc)[:240],flush=True); time.sleep(3)
        sc('start',MAIN); sc('start',WEB)
        health()
        for u in UNITS:
            if not active(u): raise RuntimeError('Servizio non attivo: '+u)
        sc('enable',*UNITS)
        applied=False; stopped=False
        for u in UNITS:
            print(u+': '+sc('show',u,'-p','ActiveState','-p','Nice','-p','CPUQuotaPerSecUSec','-p','MemoryMax').stdout.strip().replace('\n','; '))
        print('FIX CONFIG completato. MailGuard 2.8.4; nessun reset delle scansioni.')
    except BaseException:
        if stopped:
            sc('stop',WEB,MAIN,RSP,RED,check=False)
        if applied:
            for p,attrs in reversed(list(saved.items())):
                if attrs is None: p.unlink(missing_ok=True)
                else: atomic(p,*attrs)
            sc('daemon-reload',check=False)
        for d in reversed(created):
            with contextlib.suppress(OSError): d.rmdir()
        if stopped:
            for u in UNITS:
                if before[u]: sc('start',u,check=False)
        raise
    finally:
        for fd in reversed(locks): os.close(fd)

if __name__=='__main__':
    def interrupted(*args): raise KeyboardInterrupt('Interrotto: ripristino configurazione')
    signal.signal(signal.SIGTERM,interrupted)
    try: main()
    except (Exception,KeyboardInterrupt) as e:
        print('ERRORE FIX: '+str(e),file=sys.stderr); sys.exit(1)
