#!/usr/bin/python3
"""Root-owned fixed-function updater. Never executes code from ZIP as root."""
import base64, contextlib, fcntl, grp, http.client, json, os, pwd, re, stat, subprocess, sys, tempfile, time, socket, ssl
from pathlib import Path
from update_format import parse, code_version, digest, MAX_ZIP, version
APP=Path('/opt/iptm-mailguard/mailguard.py')
STATE=Path('/var/lib/iptm-mailguard')
ROOT=Path('/var/lib/iptm-mailguard-update')
PENDING=ROOT/'pending.json'; BACKUP=ROOT/'previous.py'; MARKER=ROOT/'maintenance'; STATUS=ROOT/'status.json'; JOURNAL=ROOT/'rollback.py'; ROOT_GUARD=ROOT/'root-upgrade-301.json'
USER='iptm-mailguard'

def atomic(path,data,mode=0o600,gid=0):
    fd,name=tempfile.mkstemp(prefix='.tmp-',dir=path.parent)
    try:
        with os.fdopen(fd,'wb') as f:
            os.fchmod(f.fileno(),mode); os.fchown(f.fileno(),0,gid); f.write(data); f.flush(); os.fsync(f.fileno())
        os.replace(name,path); syncdir(path.parent)
    finally:
        with contextlib.suppress(FileNotFoundError): os.unlink(name)
def syncdir(path):
    fd=os.open(path,os.O_RDONLY|os.O_DIRECTORY|os.O_NOFOLLOW)
    try: os.fsync(fd)
    finally: os.close(fd)
def remove(path):
    path.unlink(missing_ok=True); syncdir(path.parent)
def status(message): atomic(STATUS,json.dumps({'message':message,'time':time.strftime('%Y-%m-%d %H:%M:%S UTC',time.gmtime())}).encode(),0o640,grp.getgrnam(USER).gr_gid)
def run(*args): subprocess.run(args,check=True,timeout=45,stdin=subprocess.DEVNULL)
def restart():
    run('/usr/bin/systemctl','restart','iptm-mailguard.service'); run('/usr/bin/systemctl','restart','iptm-mailguard-web.service')
def healthy(v):
    for _ in range(15):
        try:
            with contextlib.closing(http.client.HTTPConnection('127.0.0.1',8787,timeout=2)) as c:
                c.request('GET','/health-local',headers={'Host':'127.0.0.1:8787'}); r=c.getresponse()
                if r.status==200 and r.read(128)==('MAILGUARD '+v).encode(): break
        except (OSError,http.client.HTTPException): pass
        time.sleep(1)
    else: raise RuntimeError('Health check backend fallito')
    cfg=json.loads(root_file(Path('/etc/iptm-mailguard/web.json')))
    host=cfg['hosts'][0]; name=host.rsplit(':',1)[0]; port=cfg['port']
    tls=cfg.get('scheme','https')=='https'
    ctx=None
    if tls:
        ctx=ssl.SSLContext(ssl.PROTOCOL_TLS_CLIENT)
        ctx.minimum_version = ssl.TLSVersion.TLSv1_2
        ctx.verify_mode=ssl.CERT_REQUIRED
        ctx.check_hostname=True
        cafile='/etc/iptm-mailguard/web-ca.crt' if cfg['local_ca'] else None
        if cafile is not None: ctx.load_verify_locations(cafile=cafile)
        else: ctx.load_default_certs(ssl.Purpose.SERVER_AUTH)
    for _ in range(10):
        try:
            with socket.create_connection(('127.0.0.1',port),timeout=3) as raw:
                with (ctx.wrap_socket(raw,server_hostname=name) if tls else contextlib.nullcontext(raw)) as sock:
                    sock.sendall(('GET / HTTP/1.1\r\nHost: '+host+'\r\nConnection: close\r\n\r\n').encode())
                    r=http.client.HTTPResponse(sock); r.begin(); body=r.read(65536)
                    if r.status==200 and b'Accedi al pannello' in body and (not tls or 'Secure' in (r.getheader('Set-Cookie') or '')): return
        except (OSError,http.client.HTTPException): pass
        time.sleep(1)
    raise RuntimeError('Health check HTTPS fallito')
def root_file(path):
    s=path.lstat()
    if not stat.S_ISREG(s.st_mode) or s.st_uid or s.st_mode&0o022 or s.st_nlink!=1: raise RuntimeError('File root non protetto')
    return path.read_bytes()
def recover(hold_marker=False):
    if not PENDING.exists():
        if MARKER.exists() and not hold_marker: remove(MARKER)
        return
    atomic(MARKER,b'1',0o644)
    data=json.loads(root_file(PENDING)); old=root_file(JOURNAL)
    if digest(old)!=data['old_sha'] or code_version(old)!=data['old']: raise RuntimeError('Backup transazione non valido')
    atomic(APP,old,0o644); restart(); healthy(data['old']); remove(PENDING)
    if not hold_marker: remove(MARKER)
    try: status('Rollback eseguito: '+data['old'])
    except Exception: print('Stato rollback non aggiornato',file=sys.stderr)
    try: refresh_releases(data['old'])
    except Exception: print('Inventario rollback non aggiornato',file=sys.stderr)
def request():
    # Pin a bounded descriptor, never follow attacker-controlled links or execute its contents.
    uid=pwd.getpwnam(USER).pw_uid
    d=os.open(STATE,os.O_RDONLY|os.O_DIRECTORY|os.O_NOFOLLOW)
    try:
        st=os.fstat(d)
        if st.st_uid!=uid or st.st_mode&0o077: raise RuntimeError('Directory richieste non privata')
        try: fd=os.open('update-request.json',os.O_RDONLY|os.O_NOFOLLOW|os.O_NONBLOCK,dir_fd=d)
        except FileNotFoundError: return None
        try:
            st=os.fstat(fd)
            if not stat.S_ISREG(st.st_mode) or st.st_uid!=uid or st.st_nlink!=1 or st.st_mode&0o077 or not 1<=st.st_size<=400000: raise ValueError('Richiesta non valida')
            with os.fdopen(fd,'rb',closefd=False) as f: raw=f.read(400001)
            end=os.fstat(fd)
            if len(raw)!=st.st_size or (end.st_mtime_ns,end.st_ctime_ns)!=(st.st_mtime_ns,st.st_ctime_ns): raise ValueError('Richiesta modificata')
        finally:
            os.close(fd); os.unlink('update-request.json',dir_fd=d)
        return json.loads(raw)
    finally: os.close(d)
def process(req,hold_marker=False):
    old=root_file(APP); current=code_version(old)
    if not isinstance(req,dict): raise ValueError('Richiesta non valida')
    if req.get('action')=='rollback' and set(req) in ({'action'},{'action','version'}):
        if 'version' in req:
            target=req['version']; version(target)
            code=root_file(ROOT/('release-'+target+'.py')); new=code_version(code)
            if new!=target: raise ValueError('Versione backup incoerente')
        else: code=root_file(BACKUP); new=code_version(code)
        if version(new)<(2,8,2): raise ValueError('Rollback verso SpamAssassin non consentito')
        if new==current: raise ValueError('Nessuna versione precedente')
    elif set(req)=={'action','zip','sha256'} and req['action']=='install':
        raw=base64.b64decode(req['zip'],validate=True)
        new,code=parse(raw,req['sha256'],current)
    else: raise ValueError('Richiesta non valida')
    if Path('/etc/iptm-mailguard/bayes-per-account-v292').exists() and version(new)<(2,9,2):
        raise ValueError('Rollback precedente alla separazione Bayes non consentito')
    # Only the single unprivileged application file may change. The updater, units,
    # privileges, proxy, credentials, database schema and config are out of scope.
    atomic(JOURNAL,old); atomic(MARKER,b'1',0o644)
    atomic(PENDING,json.dumps({'old':current,'old_sha':digest(old),'new':new}).encode())
    try:
        status('Installazione '+new+' in corso'); atomic(APP,code,0o644); restart(); healthy(new)
        atomic(BACKUP,old); atomic(ROOT/('release-'+current+'.py'),old); record_history(current,new)
        remove(PENDING)  # Durable commit point; do not roll back root config after this.
    except Exception:
        recover(hold_marker=hold_marker); raise
    if not hold_marker:
        remove(MARKER)
    try: status('Versione '+new+' installata. Accedere nuovamente.')
    except Exception: print('Stato aggiornamento non registrato',file=sys.stderr)
    try: refresh_releases(new)
    except Exception: print('Inventario rollback non aggiornato',file=sys.stderr)

def refresh_releases(current):
    found=[]
    for p in ROOT.glob('release-*.py'):
        v=p.name[8:-3]
        try:
            version(v)
            if code_version(root_file(p))!=v: continue
            found.append((p.stat().st_mtime_ns,v,p))
        except (ValueError,OSError,RuntimeError,SyntaxError): continue
    found.sort(reverse=True)
    # Active code is already available separately; keep five distinct previous versions.
    for _,v,p in found:
        if v==current: remove(p)
    found=[x for x in found if x[1]!=current]
    for _,v,p in found[5:]: remove(p)
    out=json.dumps([v for _,v,p in found[:5]]).encode()
    index=ROOT/'releases.json'
    if not index.exists() or root_file(index)!=out: atomic(index,out,0o640,grp.getgrnam(USER).gr_gid)

def record_history(current,new):
    p=ROOT/'history.json'
    try: history=json.loads(root_file(p))
    except FileNotFoundError: history=[]
    if not isinstance(history,list): raise ValueError('Storico non valido')
    history=([current] if not history else history)+[new]
    atomic(p,json.dumps(history[-20:]).encode(),0o640,grp.getgrnam(USER).gr_gid)

def main():
    if os.geteuid()!=0: raise RuntimeError('Root richiesto')
    for path in (ROOT,APP.parent):
        s=path.lstat()
        if not stat.S_ISDIR(s.st_mode) or s.st_uid or s.st_mode&0o022: raise RuntimeError('Directory root non protetta')
    with open(ROOT/'lock','a') as lock:
        fcntl.flock(lock,fcntl.LOCK_EX|fcntl.LOCK_NB)
        if os.path.lexists(ROOT_GUARD):
            root_file(ROOT_GUARD); atomic(MARKER,b'1',0o644)
            print('Aggiornamento SSH interrotto: rieseguire lo stesso installer per il recupero.',file=sys.stderr); return
        if PENDING.exists() or MARKER.exists(): recover(); return
        try:
            # Establish maintenance before consuming the request, closing the gap
            # in which an IMAP MOVE could begin after the queue is removed.
            if not (STATE/'update-request.json').exists(): return
            atomic(MARKER,b'1',0o644)
            req=request()
            if req is not None: process(req)
            if not PENDING.exists(): remove(MARKER)
        except Exception as exc:
            # Keep durable recovery journal if recovery itself failed.
            if not PENDING.exists() and MARKER.exists(): remove(MARKER)
            status(('Ripristino pendente' if PENDING.exists() else 'Aggiornamento rifiutato o ripristinato')+' ('+type(exc).__name__+'). Consultare journalctl -u iptm-mailguard-update.')
            print('MailGuard update:',type(exc).__name__,file=sys.stderr); raise SystemExit(1)
if __name__=='__main__': main()
