#!/usr/bin/python3
"""MailGuard dedicated watchdog. Never touches system Redis/Rspamd or deliberately stopped units."""
import contextlib, fcntl, http.client, json, os, re, socket, stat, subprocess, tempfile, time
from pathlib import Path
ROOT=Path('/var/lib/iptm-mailguard-update'); STATE=Path('/var/lib/iptm-mailguard'); RUN=Path('/run/iptm-mailguard-watchdog')
RED='iptm-rspamd-redis.service'; RSP='iptm-rspamd.service'; MAIN='iptm-mailguard.service'; WEB='iptm-mailguard-web.service'
UNITS=(RED,RSP,MAIN,WEB)

def command(*args,timeout=10):
    return subprocess.run(args,stdout=subprocess.PIPE,stderr=subprocess.DEVNULL,timeout=timeout,check=False,text=True)
def system(*args,timeout=10): return command('/usr/bin/systemctl',*args,timeout=timeout)
def enabled(u): return system('is-enabled',u).stdout.strip()=='enabled'
def state_of(u): return system('is-active',u).stdout.strip()
def active(u): return state_of(u)=='active'
def unit_expected(u): return system('show',u,'-p','FragmentPath','--value').stdout.strip()=='/etc/systemd/system/'+u

def paused():
    return any(os.path.lexists(p) for p in (ROOT/'maintenance',ROOT/'pending.json',STATE/'update-request.json'))

def redis_ok():
    try: return command('/usr/bin/redis-cli','-s','/run/iptm-rspamd-redis/redis.sock','ping',timeout=5).stdout.strip()=='PONG'
    except (OSError,subprocess.SubprocessError): return False

def socket_ok(path):
    try:
        with socket.socket(socket.AF_UNIX,socket.SOCK_STREAM) as s: s.settimeout(3);s.connect(path)
        return True
    except OSError: return False

def backend_ok():
    try:
        with contextlib.closing(http.client.HTTPConnection('127.0.0.1',8787,timeout=4)) as c:
            c.request('GET','/health-local',headers={'Host':'127.0.0.1:8787'});r=c.getresponse()
            return r.status==200 and bool(re.fullmatch(rb'MAILGUARD [0-9]+\.[0-9]+\.[0-9]+',r.read(128)))
    except (OSError,http.client.HTTPException): return False

def scan_ok():
    # Run a fixed synthetic scan as the actual bridge user. No real mail or credentials.
    src="""import contextlib,http.client,json,math,socket
class U(http.client.HTTPConnection):
 def connect(self):
  self.sock=socket.socket(socket.AF_UNIX,socket.SOCK_STREAM);self.sock.settimeout(self.timeout);self.sock.connect('/run/iptm-rspamd/scan.sock')
with contextlib.closing(U('localhost',timeout=75)) as c:
 c.request('POST','/checkv2',body=b'From: probe@example.invalid\\r\\nTo: local@example.invalid\\r\\nSubject: MailGuard watchdog\\r\\n\\r\\nLocal readiness probe.\\r\\n',headers={'Content-Type':'application/octet-stream','Connection':'close','Flags':'no_log'})
 r=c.getresponse();data=r.read(1048577);v=json.loads(data);score=v.get('score')
 if r.status!=200 or len(data)>1048576 or isinstance(score,bool) or not isinstance(score,(float,int)) or not math.isfinite(score) or not isinstance(v.get('symbols'),dict) or v.get('is_skipped') or v.get('action') in ('soft reject','greylist'):raise SystemExit(1)
"""
    try: return command('/usr/sbin/runuser','-u','iptm-mailguard','-g','iptm-mailguard','-G','iptm-rspamd-io','--','/usr/bin/python3','-I','-B','-c',src,timeout=85).returncode==0
    except (OSError,subprocess.SubprocessError): return False

def failures():
    # Inactive (manually stopped) services are never automatically re-enabled or started.
    if not all(enabled(u) and unit_expected(u) for u in UNITS): return None
    states={u:state_of(u) for u in UNITS}
    if any(v not in ('active','failed') for v in states.values()): return None
    for unit in UNITS:
        if states[unit]=='failed': return unit
    if not redis_ok(): return RED
    if not socket_ok('/run/iptm-rspamd/scan.sock') or not socket_ok('/run/iptm-rspamd/controller.sock') or not scan_ok(): return RSP
    if not backend_ok(): return MAIN
    return ''

def decision(prev,failed,now):
    # Two consecutive failures and a 15 minute cooldown. Never loop on a provider failure.
    count=(prev.get('count',0)+1) if failed and prev.get('failed')==failed else int(bool(failed))
    last=prev.get('last_restart',-900)
    go=bool(failed and count>=2 and now-last>=900)
    return {'failed':failed,'count':0 if go else count,'last_restart':now if go else last},go

def repair(failed):
    if paused() or not all(enabled(u) and state_of(u) in ('active','failed') and unit_expected(u) for u in UNITS): return
    if failed==RED:
        units=[RED,RSP]
    elif failed==RSP: units=[RSP]
    elif failed in (MAIN,WEB): units=[failed]
    else: return
    # No reset-failed, no broad service restarts, no Redis FLUSH or data changes.
    for unit in units:
        if paused(): return
        result=system('restart',unit,timeout=130)
        if result.returncode: raise RuntimeError('Riavvio non riuscito: '+unit)
    print('Watchdog: riavvio controllato '+', '.join(units),flush=True)

def main():
    if os.geteuid()!=0: raise RuntimeError('Root richiesto')
    # Share both locks with the official installer and updater; never race a migration.
    with contextlib.ExitStack() as stack:
        for p in (Path('/run/iptm-mailguard-install.lock'),ROOT/'lock'):
            fd=os.open(p,os.O_CREAT|os.O_RDWR|os.O_NOFOLLOW|os.O_CLOEXEC,0o600);stack.callback(os.close,fd)
            s=os.fstat(fd)
            if not stat.S_ISREG(s.st_mode) or s.st_uid or s.st_nlink!=1 or s.st_mode&0o022: raise RuntimeError('Lock non protetto')
            try: fcntl.flock(fd,fcntl.LOCK_EX|fcntl.LOCK_NB)
            except BlockingIOError: return
        if paused(): return
        RUN.mkdir(mode=0o700,exist_ok=True); st=RUN.lstat()
        if not stat.S_ISDIR(st.st_mode) or st.st_uid or st.st_mode&0o077: raise RuntimeError('Stato watchdog non protetto')
        p=RUN/'state.json'
        try: prev=json.loads(p.read_text())
        except (OSError,ValueError): prev={}
        failure=failures()
        if failure is None: return
        state,go=decision(prev,failure,time.monotonic())
        with tempfile.NamedTemporaryFile(mode='w',dir=RUN,delete=False) as f:
            json.dump(state,f);f.flush();os.fsync(f.fileno());name=f.name
        os.replace(name,p)
        if failure: print('Watchdog: verifica non riuscita '+failure+'; consecutivi '+str(state['count']),flush=True)
        if go: repair(failure)
if __name__=='__main__': main()
