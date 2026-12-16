#!/usr/bin/python3
"""Root migration, dedicated local Rspamd/Redis; no firewall or provider changes."""
import ipaddress, contextlib, math, fcntl, grp, hashlib, http.client, json, os, pwd, re, secrets, shutil, socket, ssl, stat, subprocess, sys, tempfile, time
from pathlib import Path
APP=Path('/opt/iptm-mailguard'); CFG=Path('/etc/iptm-mailguard'); STATE=Path('/var/lib/iptm-mailguard'); UPDATE=Path('/var/lib/iptm-mailguard-update')
SYSTEM=Path('/etc/systemd/system'); BROOT=Path('/var/backups/iptm-mailguard-rspamd'); DB=STATE/'mailguard.sqlite3'
BASE={'592d3c52a4c0d10ffba3eb5f3ce6322636f790d868181533e8c1ae1c9544cf03','f67a626d05d9b3712786688639d09cc72c7d8d98b3052702939ec50cc637f9c5','145a8a1533cbcf0df4bfa7fec4f89e741f94f68099fa1d7a7583a9cef1867be0'}
MAIN='iptm-mailguard.service'; WEB='iptm-mailguard-web.service'; RSP='iptm-rspamd.service'; RED='iptm-rspamd-redis.service'; RULES='iptm-mailguard-rules.timer'; NEWGROUP='iptm-rspamd-io'
TIMERS=['iptm-mailguard-'+x+'.timer' for x in ('update','backup','cert','rules')]; OLD=[MAIN,WEB,*TIMERS]; WORKERS=['iptm-mailguard-'+x+'.service' for x in ('update','backup','cert','rules')]
SOURCE=Path(__file__).parent
DROP=SYSTEM/(MAIN+'.d')/'99-rspamd-migration.conf'; NEWCFG=Path('/etc/iptm-rspamd-redis.conf'); PW=CFG/'rspamd-password'
PROBE=b'From: migration@example.invalid\r\nTo: local@example.invalid\r\nSubject: Rspamd local migration test\r\nMessage-ID: <migration-test@example.invalid>\r\nMIME-Version: 1.0\r\nContent-Type: text/plain; charset=utf-8\r\n\r\nA local synthetic test message. No real email data.\r\n'

def die(msg): raise RuntimeError(msg)
def run(*args,check=True,capture=False,timeout=60,**kw):
    return subprocess.run([str(x) for x in args],check=check,timeout=timeout,stdout=subprocess.PIPE if capture else kw.pop('stdout',None),stderr=subprocess.PIPE if capture else kw.pop('stderr',None),**kw)
def sc(*args,check=True): return run('/usr/bin/systemctl',*args,check=check,timeout=90)
def get(*args): return run(*args,capture=True).stdout.decode(errors='replace').strip()
def active(unit): return sc('is-active','--quiet',unit,check=False).returncode==0
def enabled(unit): return sc('is-enabled','--quiet',unit,check=False).returncode==0
def exists(p): return os.path.lexists(p)
def secure_dir(p,uid=0,private=False):
    st=p.lstat()
    if not stat.S_ISDIR(st.st_mode) or st.st_uid!=uid or st.st_mode&0o022 or (private and st.st_mode&0o077): die('Directory non protetta: '+str(p))
def root_read(p):
    st=p.lstat()
    if not stat.S_ISREG(st.st_mode) or st.st_uid or st.st_mode&0o022 or st.st_nlink!=1: die('File non protetto: '+str(p))
    return p.read_bytes()
def atomic(p,data,mode=0o600,uid=0,gid=0):
    if isinstance(data,str): data=data.encode()
    fd,tmp=tempfile.mkstemp(prefix='.migration-',dir=p.parent)
    try:
        with os.fdopen(fd,'wb') as f:
            os.fchmod(f.fileno(),mode); os.fchown(f.fileno(),uid,gid); f.write(data); f.flush(); os.fsync(f.fileno())
        os.replace(tmp,p)
        d=os.open(p.parent,os.O_RDONLY|os.O_DIRECTORY|os.O_NOFOLLOW); os.fsync(d); os.close(d)
    finally:
        if exists(tmp): os.unlink(tmp)
def write_new(p,data,mode=0o644,gid=0):
    if exists(p): die('File preesistente, non sovrascrivo: '+str(p))
    secure_dir(p.parent); atomic(p,data,mode,gid=gid)
def apt_installed(name):
    p=run('/usr/bin/dpkg-query','-W','-f=${db:Status-Status}',name,check=False,capture=True)
    return p.returncode==0 and p.stdout.strip()==b'installed'
def as_user(code,*args,extra_group=False,stdout=None):
    cmd=['/usr/sbin/runuser','-u','iptm-mailguard']
    if extra_group: cmd+=['-g','iptm-mailguard','-G',NEWGROUP]
    return run(*cmd,'--','/usr/bin/python3','-I','-B','-c',code,*args,stdout=stdout,timeout=120)
def lock(p):
    fd=os.open(p,os.O_CREAT|os.O_RDWR|os.O_CLOEXEC|os.O_NOFOLLOW,0o600); s=os.fstat(fd)
    if not stat.S_ISREG(s.st_mode) or s.st_uid or s.st_mode&0o022 or s.st_nlink!=1: die('Lock non protetto')
    fcntl.flock(fd,fcntl.LOCK_EX|fcntl.LOCK_NB); return fd

def pending():
    return any(exists(p) for p in (UPDATE/'pending.json',UPDATE/'maintenance',STATE/'update-request.json'))
def probe_http(path,endpoint,body=None,password=None):
    class Unix(http.client.HTTPConnection):
        def connect(self):
            self.sock=socket.socket(socket.AF_UNIX,socket.SOCK_STREAM); self.sock.settimeout(self.timeout); self.sock.connect(str(path))
    with contextlib.closing(Unix('localhost',timeout=45)) as c:
        headers={'Connection':'close'}
        if password: headers['Password']=password
        if body is not None: headers['Content-Type']='application/octet-stream'
        c.request('POST' if body is not None else 'GET',endpoint,body=body,headers=headers)
        r=c.getresponse(); data=r.read(1024*1024+1)
        if r.status!=200 or len(data)>1024*1024: die('HTTP Rspamd non valido: '+str(r.status))
        return data

def retry_manifest():
    # Only reuse a package installed by our own failed transaction, not arbitrary instances.
    if not exists(BROOT/'latest'): return None
    secure_dir(BROOT,private=True)
    name=root_read(BROOT/'latest').decode().strip()
    if not re.fullmatch(r'migration-[0-9]+',name): die('Identificatore precedente non valido')
    b=BROOT/name; secure_dir(b,private=True)
    m=json.loads(root_read(b/'manifest.json'))
    if m.get('phase')!='rolled-back': die('Migrazione precedente non conclusa: verificare '+str(b))
    if m.get('db_changed'): die('Migrazione precedente oltre il collaudo: verifica manuale necessaria')
    if any(exists(Path(x)) for x in m.get('created',[])): die('Residui di configurazione attivi: non sovrascrivo')
    if not apt_installed('rspamd') or not apt_installed('redis-server'): die('Pacchetti del tentativo precedente non completi')
    mask=SYSTEM/'rspamd.service'
    if not mask.is_symlink() or os.readlink(mask)!='/dev/null' or active('rspamd.service') or active(RSP) or active(RED): die('Rspamd preesistente non isolato')
    # Refuse local customizations, including package-owned conffiles modified since install.
    packaged={str(Path(x)) for x in get('/usr/bin/dpkg-query','-L','rspamd').splitlines() if x.startswith('/')}
    for folder in (Path('/etc/rspamd/local.d'),Path('/etc/rspamd/override.d')):
        secure_dir(folder)
        for path in folder.rglob('*'):
            if str(path) not in packaged: die('Configurazione Rspamd non appartenente al pacchetto: '+str(path))
    verification=run('/usr/bin/dpkg','-V','rspamd',capture=True,check=False,timeout=60)
    if verification.returncode or verification.stdout.strip(): die('Pacchetto Rspamd modificato: non lo riutilizzo automaticamente')
    return b

def install_packages(retry=None):
    if retry is not None:
        print('Ripresa verificata: riutilizzo Rspamd e Redis già installati; nessuna modifica APT.',flush=True)
        run(shutil.which('rspamd') or '/usr/bin/rspamd','--version',timeout=20)
        run(shutil.which('redis-server') or '/usr/bin/redis-server','--version',timeout=20)
        return
    # Never install over an existing Rspamd configuration/instance.
    if apt_installed('rspamd') or exists(Path('/etc/rspamd')) or exists(SYSTEM/'rspamd.service') or active('rspamd.service'): die('Rspamd preesistente: migrazione automatica rifiutata')
    redis_existing=apt_installed('redis-server')
    if not redis_existing and (exists(SYSTEM/'redis-server.service') or exists(SYSTEM/'redis.service') or active('redis-server.service')): die('Redis personalizzato preesistente')
    print('Installazione pacchetti Debian; nessun repository aggiuntivo.',flush=True)
    run('/usr/bin/apt-get','update',timeout=900)
    env={**os.environ,'DEBIAN_FRONTEND':'noninteractive','LC_ALL':'C'}
    sim=run('/usr/bin/apt-get','-s','--no-install-recommends','--no-upgrade','install','rspamd','redis-server',capture=True,env=env,timeout=120).stdout.decode()
    if re.search(r'^Remv |^Inst \S+ \[',sim,re.M): die('APT richiede rimozioni o aggiornamenti di pacchetti esistenti: nessuna migrazione')
    sc('mask','rspamd.service')
    if not redis_existing: sc('mask','redis-server.service','redis.service')
    run('/usr/bin/apt-get','-y','--no-install-recommends','--no-upgrade','install','rspamd','redis-server',timeout=1800,env=env)
    if active('rspamd.service') or (not redis_existing and active('redis-server.service')): die('Servizio di pacchetto avviato inaspettatamente')
    run(shutil.which('rspamd') or '/usr/bin/rspamd','--version',timeout=20)
    run(shutil.which('redis-server') or '/usr/bin/redis-server','--version',timeout=20)

SNAPSHOT='''import sqlite3,tempfile,shutil,sys,os
with tempfile.TemporaryDirectory() as td:
 p=td+'/db'; src=sqlite3.connect('file:/var/lib/iptm-mailguard/mailguard.sqlite3?mode=ro',uri=True); dst=sqlite3.connect(p); src.backup(dst); assert dst.execute('PRAGMA quick_check').fetchone()==('ok',); dst.close(); src.close()
 with open(p,'rb') as f: shutil.copyfileobj(f,sys.stdout.buffer)
'''
VALIDATE='''import sqlite3,sys
from pathlib import Path
from cryptography.fernet import Fernet
c=sqlite3.connect('file:/var/lib/iptm-mailguard/mailguard.sqlite3?mode=ro',uri=True); f=Fernet(Path('/etc/iptm-mailguard/credentials.key').read_bytes().strip())
assert c.execute('PRAGMA quick_check').fetchone()==('ok',)
for a in c.execute('SELECT secret,client_secret FROM accounts'):
 for x in a:
  if x:
   assert x.startswith('enc:v1:'); f.decrypt(x[7:].encode())
print('Caselle e credenziali cifrate verificate:',c.execute('SELECT count(*) FROM accounts').fetchone()[0])
'''
MIGRATE='''import sqlite3
c=sqlite3.connect('/var/lib/iptm-mailguard/mailguard.sqlite3'); c.execute('PRAGMA busy_timeout=10000')
with c:
 c.execute("INSERT OR IGNORE INTO restore_exceptions SELECT account,validity,uid FROM manual_learning WHERE classification='ham' AND folder='INBOX'")
 c.execute("INSERT OR IGNORE INTO restore_exceptions SELECT account,validity,uid FROM quarantine WHERE trained='ham' AND folder='INBOX'")
 c.execute("INSERT INTO events(account,uid,score,action) SELECT account,uid,NULL,'Apprendimento precedente non trasferibile a Rspamd' FROM learn_intent")
 c.execute('DELETE FROM manual_learning'); c.execute('UPDATE quarantine SET trained=NULL WHERE trained IS NOT NULL'); c.execute('DELETE FROM learn_intent')
 c.execute("UPDATE accounts SET active=0,online=1,rev=rev+1,status='Migrazione Rspamd: simulazione (progressi conservati)' WHERE enabled=1")
 c.execute("UPDATE accounts SET active=0,online=1 WHERE enabled=0")
 c.execute("UPDATE accounts SET enabled=0,active=0,online=0,rev=rev+1,status='Casella istituzionale sospesa: richiede motore separato' WHERE id IN (SELECT account FROM institutional_accounts)")
 c.execute("DELETE FROM account_retry")
 c.execute("INSERT OR REPLACE INTO engine_settings VALUES('persistent','0')")
 c.execute("UPDATE manual_tasks SET state='Annullato',result='Migrazione motore: ripresentare la selezione' WHERE state='In attesa'")
 c.execute("UPDATE manual_tasks SET state='Da verificare',result='Migrazione motore: operazione interrotta; nessuna ripetizione' WHERE state='In corso'")
assert c.execute('PRAGMA quick_check').fetchone()==('ok',); c.close()
'''

def save_backup(b,original):
    b.mkdir(mode=0o700); (b/'files').mkdir(mode=0o700)
    manifest={'active':original['active'],'enabled':original['enabled'],'files':{},'created':[],'phase':'prepared'}
    # Only root-owned files in known directories are copied, never arbitrary symlinks.
    paths=[Path('/usr/local/sbin/mailguardctl'),APP/'mailguard.py',APP/'scheduled_backup.py',APP/'update_worker.py',APP/'update_format.py',APP/'README.txt',CFG/'credentials.key',CFG/'admin.json',CFG/'web.json',SYSTEM/('iptm-mailguard-rules.timer'),SYSTEM/('iptm-mailguard-rules.service'),CFG/'lighttpd.conf',*[SYSTEM/x for x in (MAIN,WEB,*WORKERS[:-1])]]
    paths += [p for p in UPDATE.iterdir() if re.fullmatch(r'release-[0-9.]+\.py|previous\.py|rollback\.py|history\.json|releases\.json|status\.json',p.name)]
    for p in paths:
        if not exists(p): continue
        data=root_read(p); st=p.stat(); name=str(len(manifest['files'])); atomic(b/'files'/name,data)
        manifest['files'][str(p)]={'name':name,'mode':stat.S_IMODE(st.st_mode),'gid':st.st_gid,'sha256':hashlib.sha256(data).hexdigest()}
    atomic(b/'manifest.json',json.dumps(manifest,sort_keys=True)); return manifest

def save_manifest(b,m): atomic(b/'manifest.json',json.dumps(m,sort_keys=True))
def managed_new(b,m,p,data,mode=0o644,gid=0):
    if exists(p): die('File preesistente: '+str(p))
    m['created'].append(str(p)); save_manifest(b,m); write_new(p,data,mode,gid)

def preflight_web():
    cfg=json.loads(root_read(CFG/'web.json'))
    if cfg.get('scheme') not in ('http','https') or cfg.get('port') in (11334,11335): die('Configurazione web non compatibile')
    # The existing dedicated Lighttpd has an explicit LAN/VPN allow-list.
    nets=cfg.get('nets',[])
    if not nets or not all(ipaddress.ip_network(n).version==4 and any(ipaddress.ip_network(n).subnet_of(ipaddress.ip_network(p)) for p in ('10.0.0.0/8','172.16.0.0/12','192.168.0.0/16')) for n in nets): die('ACL LAN/VPN non valida')
    conf=root_read(CFG/'lighttpd.conf').decode()
    if '$HTTP["remoteip"]' not in conf or 'url.access-deny' not in conf or '127.0.0.1' not in conf: die('ACL Lighttpd assente: non espongo Rspamd')
    # Probe every assigned IPv4 address without a wildcard socket. Hold all
    # probes simultaneously; a wildcard listener already running conflicts.
    interfaces=json.loads(get('/usr/sbin/ip','-j','-4','address','show'))
    addresses={str(ipaddress.IPv4Address(x['local'])) for item in interfaces for x in item.get('addr_info',[]) if x.get('family')=='inet'}
    addresses.add('127.0.0.1')
    if len(addresses)>256 or '0.0.0.0' in addresses: die('Indirizzi locali non validi')
    with contextlib.ExitStack() as stack:
        for port in (11334,11335):
            for address in sorted(addresses):
                sock=stack.enter_context(socket.socket(socket.AF_INET,socket.SOCK_STREAM))
                try: sock.bind((address,port))
                except OSError: die('Porta già utilizzata o indirizzo non disponibile: '+str(port))
    return cfg

def configure_native_web():
    cfg=json.loads(root_read(CFG/'web.json'))
    p=CFG/'lighttpd.conf'; raw=root_read(p).decode()
    # Existing global source ACL applies to the additional listener. Keep original endpoint and scheme.
    suffix='\n# MailGuard Rspamd native WebUI\n$SERVER["socket"] == "0.0.0.0:11334" {\n  proxy.server = ( "" => ( ( "host" => "127.0.0.1", "port" => 11335 ) ) )\n  server.max-request-size = 25600\n'
    if cfg['scheme']=='https': suffix+='  ssl.engine = "enable"\n'
    acl=['127.0.0.1/32',*cfg['nets']]
    for i,net in enumerate(acl): suffix+='  '*(i+1)+'$HTTP["remoteip"] != "'+str(ipaddress.ip_network(net))+'" {\n'
    suffix+='  '*(len(acl)+1)+'url.access-deny = ( "" )\n'
    for i in reversed(range(len(acl))): suffix+='  '*(i+1)+'}\n'
    # Older controller releases may understand file/shared-memory protocol headers.
    for header in ('File','Path','Shm','Shm-Offset','Shm-Length'):
        suffix+='  $REQUEST_HEADER["'+header+'"] =~ ".+" { url.access-deny = ( "" ) }\n'
    suffix+='}\n'
    st=p.stat(); atomic(p,raw+suffix,stat.S_IMODE(st.st_mode),gid=st.st_gid)

def remove_project_limits():
    for name in (MAIN,WEB,*WORKERS[:-1]):
        p=SYSTEM/name
        raw=root_read(p).decode(); st=p.stat()
        new=re.sub(r'(?m)^\s*(?:CPUQuota|CPUWeight|MemoryHigh|MemoryMax|MemoryLow|MemoryMin|TasksMax|Nice|IOWeight|IOSchedulingPriority|IOSchedulingClass|OOMScoreAdjust)\s*=.*\n','',raw)
        atomic(p,new,stat.S_IMODE(st.st_mode),gid=st.st_gid)

def controller_status(password=None,forwarded=None,real_ip=None):
    with contextlib.closing(http.client.HTTPConnection('127.0.0.1',11335,timeout=10)) as c:
        h={'Connection':'close'}
        if password: h['Password']=password
        if forwarded: h['X-Forwarded-For']=forwarded
        if real_ip: h['X-Real-IP']=real_ip
        c.request('GET','/stat',headers=h); r=c.getresponse(); data=r.read(1024*1024+1)
        return r.status,data

def verify_controller(password):
    for token in (None,'invalid-'+secrets.token_hex(16)):
        status,data=controller_status(token)
        if status not in (401,403): die('Controller TCP non protetto: '+str(status))
    status,data=controller_status(password)
    if status!=200 or not isinstance(json.loads(data),dict): die('Autenticazione controller TCP fallita')
    for spoof in ('127.0.0.1','192.0.2.1'):
        status,_=controller_status(forwarded=spoof)
        if status not in (401,403): die('Controller TCP: autenticazione aggirabile mediante header inoltrato')
        status,_=controller_status(real_ip=spoof)
        if status not in (401,403): die('Controller TCP: autenticazione aggirabile mediante X-Real-IP')

def webui_healthy(verbose=False):
    cfg=json.loads(root_read(CFG/'web.json')); host=cfg['hosts'][0].rsplit(':',1)[0]; tls=cfg['scheme']=='https'
    ctx=None
    if tls:
        ctx=ssl.SSLContext(ssl.PROTOCOL_TLS_CLIENT)
        ctx.minimum_version = ssl.TLSVersion.TLSv1_2
        ctx.verify_mode=ssl.CERT_REQUIRED
        ctx.check_hostname=True
        cafile=str(CFG/'web-ca.crt') if cfg.get('local_ca') else None
        if cafile is not None: ctx.load_verify_locations(cafile=cafile)
        else: ctx.load_default_certs(ssl.Purpose.SERVER_AUTH)
    try:
        password=root_read(PW).decode().strip()
        checks=[('/',None,(200,),''),('/stat',None,(401,403),''),('/stat',password,(200,),'')]
        checks.extend(('/stat',password,(403,),h+': invalid\r\n') for h in ('File','Path','Shm','Shm-Offset','Shm-Length','fIlE','sHm'))
        for endpoint,pw,expected,extra in checks:
            with socket.create_connection(('127.0.0.1',11334),timeout=5) as raw:
                with (ctx.wrap_socket(raw,server_hostname=host) if tls else contextlib.nullcontext(raw)) as sock:
                    header='GET '+endpoint+' HTTP/1.1\r\nHost: '+host+':11334\r\nConnection: close\r\n'+('Password: '+pw+'\r\n' if pw else '')+extra+'\r\n'
                    sock.sendall(header.encode()); r=http.client.HTTPResponse(sock); r.begin(); body=r.read(1024*1024+1)
                    if r.status not in expected or (endpoint=='/' and b'rspamd' not in body.lower()):
                        if verbose: print(f'WebUI proxy: endpoint {endpoint}, HTTP {r.status}, atteso {expected}, test header {extra.split(":",1)[0] or "ordinario"}',file=sys.stderr)
                        return False
        return True
    except (OSError,http.client.HTTPException) as exc:
        if verbose: print('WebUI proxy: '+type(exc).__name__+': '+str(exc),file=sys.stderr)
        return False

def planned_removals(output):
    return {m.group(1).split(':')[0] for m in re.finditer(r'^(?:Remv|Purg) (\S+)',output,re.M)}

def cleanup_old_packages():
    # We cannot prove that arbitrary scripts do not call a manually installed binary.
    # Never remove a running daemon or packages required by another installed package.
    allow={'spamassassin','spamc','sa-compile'}
    candidates={x for x in allow if apt_installed(x)}
    if not candidates: return
    if any(active(x) or enabled(x) for x in ('spamd.service','spamassassin.service')) or active('spamassassin-maint.service'):
        print('Pulizia APT saltata: servizio SpamAssassin in uso o manutenzione attiva.'); return
    if any(run('/usr/bin/pgrep','-x',x,check=False,capture=True).returncode==0 for x in ('spamd','spamassassin','spamc','sa-learn')):
        print('Pulizia APT saltata: processi antispam precedenti attivi.'); return
    for folder in ('/etc/postfix','/etc/exim4','/etc/amavis','/etc/mail','/etc/dovecot'):
        for path in Path(folder).rglob('*'):
            try:
                if path.is_file() and not path.is_symlink() and path.stat().st_size<=1024*1024 and re.search(rb'(?i)spamassassin|spamd|spamc|sa-learn',path.read_bytes()):
                    print('Pulizia APT saltata: riferimento antispam in '+str(path)); return
            except OSError: print('Pulizia APT saltata: configurazione non leggibile.'); return
    env={**os.environ,'LC_ALL':'C','DEBIAN_FRONTEND':'noninteractive'}
    sim=run('/usr/bin/apt-get','-s','--no-auto-remove','purge',*sorted(candidates),capture=True,check=False,env=env,timeout=120)
    output=sim.stdout.decode(errors='replace'); planned=planned_removals(output)
    if sim.returncode or not planned or not planned<=candidates or re.search(r'^Inst ',output,re.M):
        print('Pulizia APT saltata: dipendenze esterne o piano ambiguo.'); return
    # APT cannot detect custom scripts, cron or integrations. Ask only for this uncertain set.
    print('Pacchetti candidati (nessuna dipendenza aggiuntiva nel piano APT): '+', '.join(sorted(planned)),flush=True)
    print('Impossibile escludere utilizzi da script locali o servizi personalizzati.',flush=True)
    try:
        with open('/dev/tty','r+') as tty:
            tty.write('Confermi la rimozione definitiva dei soli pacchetti elencati? [s/N] '); tty.flush(); answer=tty.readline().strip().lower()
    except OSError: answer=''
    if answer not in ('s','si','sì','yes'): print('Pacchetti dubbi conservati.'); return
    sim2=run('/usr/bin/apt-get','-s','--no-auto-remove','purge',*sorted(planned),capture=True,check=False,env=env,timeout=120)
    if sim2.returncode or planned_removals(sim2.stdout.decode())!=planned or re.search(r'^Inst ',sim2.stdout.decode(),re.M): print('Piano APT cambiato: nessuna rimozione.'); return
    result=run('/usr/bin/apt-get','-y','--no-auto-remove','purge',*sorted(planned),check=False,env=env,timeout=900)
    if result.returncode: print('APT non ha completato la pulizia; verificare dpkg. La migrazione resta attiva.')
    else: print('Pulizia APT completata. Nessun autoremove globale.')

def configure_rspamd(b,m,retry=None):
    try: grp.getgrnam(NEWGROUP)
    except KeyError: run('/usr/sbin/groupadd','--system',NEWGROUP)
    else:
        group=grp.getgrnam(NEWGROUP)
        if retry is None or group.gr_mem or any(u.pw_gid==group.gr_gid for u in pwd.getpwall()): die('Gruppo Rspamd preesistente non riconosciuto')
        print('Riutilizzo gruppo dedicato del tentativo precedente.',flush=True)
    data=Path('/var/lib/iptm-rspamd-redis')
    if exists(data):
        if retry is None: die('Stato Redis dedicato preesistente')
        secure_dir(data,pwd.getpwnam('redis').pw_uid)
        if data.stat().st_gid!=grp.getgrnam(NEWGROUP).gr_gid: die('Gruppo stato Redis non valido')
    ruser=next((x for x in ('_rspamd','rspamd') if user_exists(x)),None)
    if not ruser or not user_exists('redis'): die('Utenti di servizio Debian mancanti')
    rgrp=grp.getgrgid(pwd.getpwnam(ruser).pw_gid).gr_name
    gid=grp.getgrnam('iptm-mailguard').gr_gid; password=secrets.token_urlsafe(32)
    ph=get(shutil.which('rspamadm') or '/usr/bin/rspamadm','pw','-p',password)
    if not re.fullmatch(r'\$[A-Za-z0-9$./=+_-]{20,300}',ph): die('Hash password Rspamd inatteso')
    managed_new(b,m,PW,password+'\n',0o640,gid)
    o=Path('/etc/rspamd/override.d'); secure_dir(o)
    # 3.12.1 has no allow_file_and_shm_inputs option. The reverse proxy blocks these headers.
    # Explicit group ownership is required for the unprivileged bridge.
    managed_new(b,m,o/'worker-normal.inc',f'bind_socket = "/run/iptm-rspamd/scan.sock mode=0660 owner={ruser} group={NEWGROUP}";\n')
    managed_new(b,m,o/'worker-controller.inc',f'bind_socket = "/run/iptm-rspamd/controller.sock mode=0660 owner={ruser} group={NEWGROUP}";\nbind_socket = "127.0.0.1:11335";\nsecure_ip = "192.0.2.1";\npassword = "{ph}";\nenable_password = "{ph}";\n')
    for name in ('proxy','fuzzy'): managed_new(b,m,o/('worker-'+name+'.inc'),'enabled = false;\ncount = 0;\n')
    managed_new(b,m,o/'options.inc','task_timeout = 20s;\nmax_message = 25mb;\ngtube_patterns = "reject";\n')
    managed_new(b,m,o/'redis.conf','servers = "/run/iptm-rspamd-redis/redis.sock";\n')
    # local.d merges with the packaged classifier rather than replacing statfiles.
    local=Path('/etc/rspamd/local.d'); secure_dir(local)
    managed_new(b,m,local/'rbl.conf','enabled = true;\n')
    managed_new(b,m,local/'classifier-bayes.conf','backend = "redis";\nautolearn = false;\n')
    for name in ('greylist','ratelimit','spf','dmarc','url_redirector','external_relay'):
        # Do not infer missing SMTP envelope or visit URLs found in email.
        managed_new(b,m,o/(name+'.conf'),'enabled = false;\n')
    managed_new(b,m,NEWCFG,'''port 0
protected-mode yes
unixsocket /run/iptm-rspamd-redis/redis.sock
unixsocketperm 660
daemonize no
supervised no
dir /var/lib/iptm-rspamd-redis
dbfilename dump.rdb
appendonly yes
appendfsync everysec
save 300 10
maxmemory-policy noeviction
logfile ""
''',0o640,grp.getgrnam(NEWGROUP).gr_gid)
    redisbin=shutil.which('redis-server') or '/usr/bin/redis-server'; rspbin=shutil.which('rspamd') or '/usr/bin/rspamd'
    managed_new(b,m,SYSTEM/RED,f'''[Unit]
Description=Redis dedicato a MailGuard Rspamd
[Service]
Type=simple
User=redis
Group={NEWGROUP}
RuntimeDirectory=iptm-rspamd-redis
RuntimeDirectoryMode=0750
StateDirectory=iptm-rspamd-redis
StateDirectoryMode=0750
ExecStart={redisbin} {NEWCFG}
Restart=on-failure
RestartSec=5s
PrivateNetwork=yes
NoNewPrivileges=yes
ProtectSystem=full
ProtectHome=yes
PrivateTmp=yes
[Install]
WantedBy=multi-user.target
''')
    managed_new(b,m,SYSTEM/RSP,f'''[Unit]
Description=Rspamd dedicato a MailGuard IMAP
Requires={RED}
After={RED}
[Service]
Type=simple
User={ruser}
Group={NEWGROUP}
SupplementaryGroups={rgrp}
RuntimeDirectory=iptm-rspamd
RuntimeDirectoryMode=0750
ExecStart={rspbin} -f -c /etc/rspamd/rspamd.conf -p /run/iptm-rspamd/rspamd.pid
Restart=on-failure
RestartSec=10s
NoNewPrivileges=yes
ProtectSystem=full
ProtectHome=yes
PrivateTmp=yes
[Install]
WantedBy=multi-user.target
''')
    if not DROP.parent.exists(): DROP.parent.mkdir(mode=0o755)
    managed_new(b,m,DROP,f'''[Unit]
Requires={RSP}
After={RSP}
[Service]
SupplementaryGroups={NEWGROUP}
''')
    remove_project_limits()
    configure_native_web()
    sc('daemon-reload'); run(shutil.which('rspamadm') or '/usr/bin/rspamadm','configtest',timeout=120)
    run('/usr/sbin/lighttpd','-tt','-f',str(CFG/'lighttpd.conf'),timeout=30)
    stage='avvio Redis'; deadline=time.monotonic()+240; last=None
    try:
        sc('start',RED); stage='avvio Rspamd'; sc('start',RSP)
        while time.monotonic()<deadline:
            try:
                stage='stato Redis e Rspamd'
                if not active(RED) or not active(RSP): die('Servizio Rspamd/Redis non attivo')
                stage='PING Redis'
                if get('/usr/bin/redis-cli','-s','/run/iptm-rspamd-redis/redis.sock','ping')!='PONG': die('Redis non risponde')
                stage='scansione sintetica Rspamd'
                result=json.loads(probe_http('/run/iptm-rspamd/scan.sock','/checkv2',PROBE))
                score=result.get('score')
                if isinstance(score,bool) or not isinstance(score,(int,float)) or not math.isfinite(score) or not isinstance(result.get('symbols'),dict) or result.get('is_skipped'): die('Punteggio Rspamd non valido')
                stage='rilevamento GTUBE'
                spam=PROBE+b'\r\nXJS*C4JDBQADN1.NSBN3*2IDNEN*GTUBE-STANDARD-ANTI-UBE-TEST-EMAIL*C.34X\r\n'
                spam_result=json.loads(probe_http('/run/iptm-rspamd/scan.sock','/checkv2',spam))
                if spam_result.get('action')!='reject' and (not isinstance(spam_result.get('score'),(int,float)) or spam_result['score']<15): die('Test GTUBE non riconosciuto')
                stage='interfaccia nativa Rspamd'
                ui=probe_http('/run/iptm-rspamd/controller.sock','/',password=password)
                if b'rspamd' not in ui.lower(): die('WebUI nativa non trovata')
                stage='autenticazione controller TCP'
                verify_controller(password)
                print('Rspamd: scansione sintetica e WebUI OK; Redis PING OK.',flush=True)
                return
            except (OSError,ValueError,RuntimeError,http.client.HTTPException,subprocess.CalledProcessError,subprocess.TimeoutExpired) as exc:
                detail=f'{stage}: {type(exc).__name__}: {exc}'
                if detail!=last: print('Collaudo in corso: '+detail,flush=True); last=detail
                time.sleep(2)
        die('Collaudo fallito: '+(last or stage))
    except BaseException:
        print('Collaudo interrotto: '+(last or stage),file=sys.stderr,flush=True)
        raise

def migration_diagnostics(stage,last=None):
    # Keep useful runtime evidence BEFORE stopping services; no configuration dumps or passwords.
    print('=== DIAGNOSTICA MIGRAZIONE: '+stage+' ===',file=sys.stderr,flush=True)
    if last: print(last,file=sys.stderr,flush=True)
    for cmd in (['/usr/bin/systemctl','show',RSP,RED,'-p','ActiveState','-p','SubState','-p','Result','-p','ExecMainCode','-p','ExecMainStatus'],['/usr/bin/journalctl','-u',RSP,'-u',RED,'--since','-10min','-n','80','--no-pager']):
        try: run(*cmd,check=False,timeout=15)
        except Exception as exc: print('Diagnostica non disponibile: '+type(exc).__name__,file=sys.stderr)
    try:
        path=Path('/var/log/rspamd/rspamd.log'); st=path.lstat()
        if stat.S_ISREG(st.st_mode):
            with path.open('rb') as f:
                f.seek(max(0,st.st_size-16384)); lines=f.read(16384).decode(errors='replace').splitlines()[-40:]
            print('=== LOG RSPAMD ===',file=sys.stderr); print('\n'.join(lines),file=sys.stderr)
    except OSError: pass

def user_exists(name):
    try: pwd.getpwnam(name); return True
    except KeyError: return False

def restore(b,m):
    print('Ripristino del software originale; nessuna operazione IMAP automatica durante il ripristino.',flush=True)
    for u in TIMERS+[WEB,MAIN,RSP,RED]: sc('stop',u,check=False)
    for u in (RSP,RED): sc('disable',u,check=False)
    for p in reversed(m['created']): Path(p).unlink(missing_ok=True)
    for name,info in m['files'].items():
        p=Path(name); data=root_read(b/'files'/info['name'])
        if hashlib.sha256(data).hexdigest()!=info['sha256']: die('Backup alterato: '+name)
        atomic(p,data,info['mode'],gid=info['gid'])
    if m.get('db_changed'):
        u=pwd.getpwnam('iptm-mailguard'); snap=root_read(b/'mailguard.sqlite3')
        for suffix in ('-wal','-shm'): Path(str(DB)+suffix).unlink(missing_ok=True)
        atomic(DB,snap,0o600,u.pw_uid,u.pw_gid)
    for name in ('releases.json','status.json'):
        p=UPDATE/name
        if str(p) not in m['files']: p.unlink(missing_ok=True)
    (UPDATE/'maintenance').unlink(missing_ok=True)
    sc('daemon-reload')
    for u in OLD:
        if m['enabled'][u]: sc('enable',u,check=False)
        else: sc('disable',u,check=False)
    for u in OLD:
        if m['active'][u]: sc('start',u,check=False)
    failed=[u for u in OLD if m['active'][u] and not active(u)]
    m['phase']='rollback-incomplete' if failed else 'rolled-back'; save_manifest(b,m)
    if failed: die('Ripristino incompleto: '+', '.join(failed)+'; backup '+str(b))
    print('Ripristino eseguito. Pacchetti Debian eventualmente installati restano inattivi; nessuna rimozione di pacchetti condivisi.',flush=True)

def web_healthy():
    cfg=json.loads(root_read(CFG/'web.json')); host=cfg['hosts'][0]; name=host.rsplit(':',1)[0]; port=cfg['port']
    tls=cfg.get('scheme','https')=='https'
    ctx=None
    if tls:
        ctx=ssl.SSLContext(ssl.PROTOCOL_TLS_CLIENT)
        ctx.minimum_version = ssl.TLSVersion.TLSv1_2
        ctx.verify_mode=ssl.CERT_REQUIRED
        ctx.check_hostname=True
        cafile=str(CFG/'web-ca.crt') if cfg.get('local_ca') else None
        if cafile is not None: ctx.load_verify_locations(cafile=cafile)
        else: ctx.load_default_certs(ssl.Purpose.SERVER_AUTH)
    try:
        with socket.create_connection(('127.0.0.1',port),timeout=3) as raw:
            with (ctx.wrap_socket(raw,server_hostname=name) if tls else contextlib.nullcontext(raw)) as sock:
                sock.sendall(('GET / HTTP/1.1\r\nHost: '+host+'\r\nConnection: close\r\n\r\n').encode()); r=http.client.HTTPResponse(sock); r.begin(); body=r.read(65536)
                return r.status==200 and b'Accedi al pannello' in body
    except (OSError,http.client.HTTPException): return False

def migrate():
    if os.geteuid()!=0: die('Eseguire da root')
    if 'VERSION_CODENAME=trixie' not in Path('/etc/os-release').read_text(): die('Richiesto Debian trixie')
    
    if hashlib.sha256(root_read(APP/'mailguard.py')).hexdigest() not in BASE: die('Versione originale non riconosciuta: supportate 2.7.2, 2.7.3, 2.7.4 ufficiali')
    u=pwd.getpwnam('iptm-mailguard')
    for p in (APP,CFG,UPDATE,SYSTEM): secure_dir(p)
    secure_dir(STATE,u.pw_uid,True)
    if not DB.is_file() or DB.is_symlink(): die('Database non valido')
    if pending(): die('Aggiornamento Native Update pendente: completarlo prima')
    if shutil.disk_usage('/var').free<512*1024**2: die('Spazio insufficiente per installazione e backup')
    if exists(BROOT): secure_dir(BROOT,private=True)
    else: BROOT.mkdir(mode=0o700)
    if exists(DROP) or exists(PW) or exists(NEWCFG) or exists(SYSTEM/RSP) or exists(SYSTEM/RED): die('Migrazione o installazione Rspamd preesistente')
    preflight_web()
    as_user(VALIDATE)
    locks=[lock(Path('/run/iptm-mailguard-install.lock'))]
    retry=retry_manifest()
    install_packages(retry)
    # Freeze scheduling, then take the coordination locks without interrupting an active transaction.
    original={'active':{u:active(u) for u in OLD},'enabled':{u:enabled(u) for u in OLD}}
    b=None; m=None; transaction=False
    try:
        for t in TIMERS: sc('stop',t)
        for _ in range(60):
            if not any(active(w) for w in WORKERS): break
            time.sleep(1)
        else: die('Worker ancora in esecuzione: riprovare dopo il completamento')
        locks.extend([lock(UPDATE/'coord.lock'),lock(UPDATE/'lock')])
        if pending(): die('Nuova richiesta Native Update: nessuna migrazione')
        if hashlib.sha256(root_read(APP/'mailguard.py')).hexdigest() not in BASE: die('Versione cambiata durante installazione APT')
        b=BROOT/('migration-'+str(time.time_ns())); m=save_backup(b,original)
        atomic(BROOT/'latest',b.name+'\n')
        atomic(UPDATE/'maintenance','1',0o644); transaction=True
        sc('disable',*TIMERS,MAIN,WEB)
        sc('stop',WEB); sc('stop',MAIN)
        with (b/'mailguard.sqlite3').open('wb') as f: as_user(SNAPSHOT,stdout=f); f.flush(); os.fsync(f.fileno())
        if (b/'mailguard.sqlite3').stat().st_size<4096: die('Snapshot database incompleto')
        configure_rspamd(b,m,retry)
        # Replace only after the actual backend has passed its smoke test.
        new=root_read(SOURCE/'mailguard.py'); compile(new,'mailguard.py','exec')
        atomic(APP/'mailguard.py',new,0o644)
        atomic(APP/'scheduled_backup.py',root_read(SOURCE/'scheduled_backup.py'),0o644)
        atomic(APP/'update_worker.py',root_read(SOURCE/'update_worker.py'),0o644)
        atomic(APP/'update_format.py',root_read(SOURCE/'update_format.py'),0o644)
        atomic(APP/'README.txt',root_read(SOURCE/'README.txt'),0o644)
        atomic(Path('/usr/local/sbin/mailguardctl'),root_read(SOURCE/'mailguardctl'),0o755)
        m['db_changed']=True; save_manifest(b,m); as_user(MIGRATE); as_user(VALIDATE)
        # Archive obsolete native rollback versions: never offer an incompatible engine downgrade.
        for name in m['files']:
            p=Path(name)
            if p.parent==UPDATE: p.unlink(missing_ok=True)
        atomic(UPDATE/'releases.json','[]',0o640,gid=u.pw_gid)
        atomic(UPDATE/'status.json',json.dumps({'message':'Migrazione Rspamd 2.8.2 completata','time':time.strftime('%Y-%m-%d %H:%M:%S UTC',time.gmtime())}),0o640,gid=u.pw_gid)
        # Test Python bridge under the exact runtime user and socket supplementary group.
        as_user("import sys; sys.path.insert(0,'/opt/iptm-mailguard'); import mailguard as m; print('Punteggio ponte:',m.score_message("+repr(PROBE)+"))",extra_group=True)
        # Overrides explicitly installed by the administrator remain under system control.
        sc('start',MAIN); sc('start',WEB)
        for _ in range(25):
            try:
                with contextlib.closing(http.client.HTTPConnection('127.0.0.1',8787,timeout=2)) as c:
                    c.request('GET','/health-local',headers={'Host':'127.0.0.1:8787'}); r=c.getresponse()
                    if r.status==200 and r.read(128)==b'MAILGUARD 2.8.2' and active(WEB) and web_healthy() and webui_healthy(): break
            except (OSError,http.client.HTTPException): pass
            time.sleep(1)
        else:
            print('Connettore IMAP attivo:',active(MAIN),'Lighttpd attivo:',active(WEB),'login locale:',web_healthy(),file=sys.stderr,flush=True)
            webui_healthy(verbose=True)
            die('Health check connettore IMAP o WebUI fallito')
        sc('enable',RED,RSP,MAIN,WEB)
        sc('disable',RULES,check=False)
        for name in ('iptm-mailguard-rules.timer','iptm-mailguard-rules.service'): (SYSTEM/name).unlink(missing_ok=True)
        sc('daemon-reload')
        # Do not let a stale request bypass the migration transaction.
        if exists(STATE/'update-request.json'): die('Richiesta update inattesa durante manutenzione')
        m['phase']='committed'; save_manifest(b,m)
        for fd in locks[1:]: os.close(fd)
        locks=locks[:1]
        finish(b,m)
        print('MIGRAZIONE COMPLETATA: MailGuard Rspamd 2.8.2; account in simulazione o in pausa.',flush=True)
        print('Console IMAP: porta 8443 (schema e credenziali invariati). WebUI Rspamd: porta 11334, stesso schema e ACL LAN/VPN.',flush=True)
        print('Password WebUI Rspamd: '+root_read(PW).decode().strip(),flush=True)
        for unit in (MAIN,WEB,RSP,RED): sc('show',unit,'-p','CPUQuotaPerSecUSec','-p','MemoryMax','-p','MemoryHigh','-p','Nice',check=False)
        try: cleanup_old_packages()
        except Exception as exc: print("Pulizia APT non completata: "+type(exc).__name__,file=sys.stderr)
        try:
            as_user("from pathlib import Path; import shutil; p=Path('/var/lib/iptm-mailguard/.spamassassin'); p.unlink() if p.is_symlink() or p.is_file() else shutil.rmtree(p) if p.is_dir() else None")
        except Exception as exc: print('Dati Bayes precedenti non rimossi: '+type(exc).__name__,file=sys.stderr)
        # No downgrade archive is retained after successful migration. Existing user backups are untouched.
        shutil.rmtree(b); (BROOT/'latest').unlink(missing_ok=True)
        if retry is not None and retry != b: shutil.rmtree(retry)
    except BaseException:
        if transaction and m['phase'] not in ('committed','completed'):
            migration_diagnostics('prima del ripristino')
            restore(b,m)
        elif transaction: print('Migrazione confermata; eseguire il programma con --recover per completare i timer.',file=sys.stderr)
        else:
            for t in TIMERS:
                if original['active'][t]: sc('start',t,check=False)
        raise
    finally:
        for fd in locks: os.close(fd)

def finish(b,m):
    (UPDATE/'maintenance').unlink(missing_ok=True)
    for t in TIMERS[:-1]:
        if m['enabled'][t]: sc('enable',t)
        if m['active'][t]: sc('start',t)
    m['phase']='completed'; save_manifest(b,m)

def recover():
    if os.geteuid()!=0: die('Eseguire da root')
    secure_dir(BROOT,private=True)
    name=root_read(BROOT/'latest').decode().strip()
    if not re.fullmatch(r'migration-[0-9]+',name): die('Identificatore backup non valido')
    b=BROOT/name; secure_dir(b,private=True); m=json.loads(root_read(b/'manifest.json'))
    if m['phase'] in ('completed','rolled-back'): die('Nessuna migrazione pendente: non sovrascrivo dati successivi')
    with contextlib.ExitStack() as stack:
        fd=lock(Path('/run/iptm-mailguard-install.lock')); stack.callback(os.close,fd)
        for t in TIMERS: sc('stop',t,check=False)
        if m['phase']=='committed': finish(b,m); return
        for name in ('coord.lock','lock'):
            fd=lock(UPDATE/name); stack.callback(os.close,fd)
        restore(b,m)

if __name__=='__main__':
    os.umask(0o077)
    try:
        if sys.argv[1:]==['--recover']: recover()
        elif not sys.argv[1:]: migrate()
        else: die('Uso: MIGRA.run [--recover]')
    except Exception as exc:
        print('ERRORE MIGRAZIONE:',str(exc),file=sys.stderr); sys.exit(1)
