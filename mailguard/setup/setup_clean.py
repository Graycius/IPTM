#!/usr/bin/env python3
"""Fresh MailGuard 4.4.17 install; never migrate or modify an existing instance."""
import argparse, contextlib, fcntl, grp, hashlib, http.client, ipaddress, json, os, pathlib, pwd, re, secrets, shutil, socket, stat, subprocess, sys, tempfile, time, zipfile
P=pathlib.Path
HERE=P(__file__).resolve().parent
VERSION='4.4.17'
PACKAGE='MailGuard_Rspamd_4.4.17_UPDATE_SSH.zip'
RUNTIME_SHA='2c20b0b2398862eb9302a419d7fa9f7cc8229741adc0bf534a04fc7a53fc962e'
APP=P('/opt/iptm-mailguard')
CFG=P('/etc/iptm-mailguard')
STATE=P('/var/lib/iptm-mailguard')
UPDATE=P('/var/lib/iptm-mailguard-update')
ADMIN=P('/usr/local/lib/iptm-mailguard-backup')
SYSTEM=P('/etc/systemd/system')
RSP=P('/etc/rspamd')
REDIS=P('/etc/iptm-rspamd-redis.conf')
IO='iptm-rspamd-io'
USER='iptm-mailguard'
UNITS=('iptm-rspamd-redis.service','iptm-rspamd.service','iptm-mailguard.service','iptm-mailguard-web.service','iptm-mailguard-update.service','iptm-mailguard-update.timer','iptm-mailguard-backup.service','iptm-mailguard-backup.timer')
PACKAGES=('rspamd','redis-server','lighttpd','python3-cryptography','ca-certificates','iproute2','curl','util-linux')
FILES={'SETUP_SHA256.json','setup_clean.py','INSTALLA.sh','README.md',PACKAGE,'backup_admin.py','install_401.py','full_update.py','update_worker.py','update_format.py','scheduled_backup.py','imap-policy.lua','rspamd-probe.py'}
RFC1918=tuple(ipaddress.IPv4Network(x) for x in ('10.0.0.0/8','172.16.0.0/12','192.168.0.0/16'))
def need(ok,msg):
    if not ok:raise RuntimeError(msg)
def sha(b):return hashlib.sha256(b).hexdigest()
def ordinary(p,limit=8*1024*1024):
    st=p.lstat()
    need(stat.S_ISREG(st.st_mode) and st.st_nlink==1 and 0<st.st_size<=limit,'File non regolare: '+p.name)
    with p.open('rb') as f:
        data=f.read(limit+1);after=os.fstat(f.fileno())
    need(len(data)==st.st_size and (st.st_dev,st.st_ino,st.st_ctime_ns,st.st_mtime_ns)==(after.st_dev,after.st_ino,after.st_ctime_ns,after.st_mtime_ns),'File modificato: '+p.name)
    return data
def verify(root):
    need({p.name for p in root.iterdir()}==FILES,'Inventario setup non valido; estrarre in una cartella nuova')
    manifest=json.loads(ordinary(root/'SETUP_SHA256.json',16384))
    need(set(manifest)==FILES-{'SETUP_SHA256.json'},'Manifest setup incompleto')
    data={n:ordinary(root/n) for n in manifest}
    need(all(sha(b)==manifest[n] for n,b in data.items()),'Impronta setup non valida')
    need(sha(data[PACKAGE])==RUNTIME_SHA,'Runtime 4.4.17 non corrispondente al candidato verificato')
    import io
    with zipfile.ZipFile(io.BytesIO(data[PACKAGE])) as z:
        need(len(z.infolist())==3 and set(z.namelist())=={'manifest.json','mailguard.py','mailguard_modules316.zip'} and all(i.file_size<2*1024*1024 and not i.is_dir() for i in z.infolist()) and z.testzip() is None,'Runtime ZIP non valido')
        m=json.loads(z.read('manifest.json'))
        payload={k:z.read(k) for k in ('mailguard.py','mailguard_modules316.zip')}
        need(m['version']==VERSION and m['sha256']=={k:sha(v) for k,v in payload.items()},'Manifest runtime non valido')
        compile(payload['mailguard.py'],'mailguard.py','exec')
    for n,b in data.items():
        if n.endswith('.py'):compile(b,n,'exec')
    return data,payload
def network(bind,allow,port):
    b=ipaddress.IPv4Address(bind)
    need(b==ipaddress.IPv4Address('127.0.0.1') or any(b in n for n in RFC1918),'Bind deve essere loopback o IPv4 RFC1918')
    need(1024<=port<=65535 and port not in (8787,11334,11335),'Porta non valida o riservata')
    nets=[ipaddress.IPv4Network('127.0.0.1/32')]
    for x in allow:
        n=ipaddress.IPv4Network(x,strict=True)
        need(any(n.subnet_of(a) for a in RFC1918),'ACL deve essere interamente privata')
        if n not in nets:nets.append(n)
    need(len(nets)<=9 and (b.is_loopback or len(nets)>1),'Bind LAN richiede --allow esplicito (massimo 8 reti)')
    return str(b),[str(n) for n in nets]
def run(*a,timeout=120,capture=False,check=True,env=None):
    return subprocess.run([str(x) for x in a],check=check,timeout=timeout,stdout=subprocess.PIPE if capture else None,stderr=subprocess.PIPE if capture else None,text=True,env=env)
def output(*a,timeout=120):return run(*a,timeout=timeout,capture=True).stdout.strip()
def active(u):return run('systemctl','is-active','--quiet',u,check=False).returncode==0
def absent(p):return not os.path.lexists(p)
def preflight(bind,port,ui):
    need(os.geteuid()==0,'Eseguire da root')
    osrel=dict(line.split('=',1) for line in P('/etc/os-release').read_text().splitlines() if '=' in line)
    need(osrel.get('ID','').strip('"')=='debian' and osrel.get('VERSION_ID','').strip('"')=='13' and os.uname().machine=='x86_64','Setup solo Debian 13 / DietPi Trixie amd64')
    need(P('/run/systemd/system').is_dir(),'systemd attivo richiesto')
    for p in (APP,CFG,STATE,UPDATE,ADMIN,REDIS,RSP,P('/var/lib/iptm-rspamd-redis'),P('/usr/local/sbin/mailguard-backup'),P('/usr/local/sbin/mailguardctl'),P('/var/backups/iptm-mailguard'),*(SYSTEM/u for u in UNITS)):
        need(absent(p),'Installazione/configurazione preesistente: '+str(p)+'; non sovrascrivo')
    for name in (USER,IO):
        try:pwd.getpwnam(name)
        except KeyError:pass
        else:raise RuntimeError('Utente preesistente: '+name)
        try:grp.getgrnam(name)
        except KeyError:pass
        else:raise RuntimeError('Gruppo preesistente: '+name)
    need(not active('rspamd.service') and run('dpkg-query','-W','-f=${db:Status-Status}','rspamd',capture=True,check=False).stdout.strip()!='installed','Rspamd preesistente: non modifico')
    ips={a.get('local') for d in json.loads(output('ip','-j','addr','show')) for a in d.get('addr_info',[])}
    need(bind in ips,'Indirizzo bind non assegnato al sistema')
    ports=[('127.0.0.1',8787),('127.0.0.1',11335),('127.0.0.1',port),(bind,port)]
    if ui:ports.extend([('127.0.0.1',11334),(bind,11334)])
    for host,p in set(ports):
        with socket.socket() as s:s.bind((host,p))
def installed(name):
    return run('dpkg-query','-W','-f=${db:Status-Status}',name,capture=True,check=False).stdout.strip()=='installed'
def install_deps():
    # APT may install dependencies, but cannot remove/upgrade existing
    # packages or start default shared services on our behalf.
    existing={name:installed(name) for name in ('redis-server','lighttpd')}
    env={**os.environ,'DEBIAN_FRONTEND':'noninteractive','LC_ALL':'C'}
    run('apt-get','update',timeout=900,env=env)
    plan=run('apt-get','-s','--no-install-recommends','--no-upgrade','install',*PACKAGES,capture=True,env=env,timeout=180).stdout
    need(not re.search(r'(?m)^(?:Remv|Purg) |^Inst \S+ \[',plan),'APT richiede rimozioni o upgrade: installazione sospesa')
    guard=P('/usr/sbin/policy-rc.d')
    ours=False
    if absent(guard):
        fd=os.open(guard,os.O_WRONLY|os.O_CREAT|os.O_EXCL|os.O_NOFOLLOW,0o755)
        with os.fdopen(fd,'wb') as f:f.write(b'#!/bin/sh\nexit 101\n')
        ours=True
    else:
        st=guard.lstat()
        need(stat.S_ISREG(st.st_mode) and st.st_uid==0 and not st.st_mode&0o022 and st.st_nlink==1,'policy-rc.d non sicuro')
        for service in ('rspamd','redis-server','lighttpd'):
            need(run(guard,service,'start',check=False,capture=True).returncode==101,'policy-rc.d esistente non blocca avvio automatico; non sovrascrivo')
    try:
        run('apt-get','-y','--no-install-recommends','--no-upgrade','install',*PACKAGES,timeout=1800,env=env)
    finally:
        if ours and guard.read_bytes()==b'#!/bin/sh\nexit 101\n':guard.unlink()
    need(not active('rspamd.service'),'Rspamd standard avviato: sospeso')
    # Preserve pre-existing shared Redis and lighttpd instances, their
    # configuration and enablement. Only prevent the new Rspamd default unit.
    run('systemctl','disable','rspamd.service')
    for name,present in existing.items():
        if not present:
            need(not active(name+'.service'),'Servizio predefinito inatteso: '+name)
            run('systemctl','disable',name+'.service')
def put(p,b,mode=0o644,uid=0,gid=0):
    if isinstance(b,str):b=b.encode()
    fd=os.open(p,os.O_WRONLY|os.O_CREAT|os.O_EXCL|os.O_NOFOLLOW,mode)
    with os.fdopen(fd,'wb') as f:
        os.fchown(f.fileno(),uid,gid);os.fchmod(f.fileno(),mode);f.write(b);f.flush();os.fsync(f.fileno())
def mkdir(p,mode,uid=0,gid=0):
    p.mkdir(mode=mode);os.chown(p,uid,gid);os.chmod(p,mode)
def password_hash(password):
    # rspamadm's interactive prompt reads /dev/tty. Supply via a private PTY,
    # never argv, environment, temporary files or logged output.
    import pty,select,errno
    pid,fd=pty.fork()
    if pid==0:
        os.execv('/usr/bin/rspamadm',['rspamadm','pw'])
    raw=b'';sent=0;deadline=time.monotonic()+15
    try:
        while time.monotonic()<deadline:
            if select.select([fd],[],[],.2)[0]:
                try:b=os.read(fd,4096)
                except OSError as e:
                    if e.errno==errno.EIO:break
                    raise
                if not b:break
                raw+=b
            # A quiet build may display no prompt; write after tty echo is off.
            import termios
            if sent<2 and not termios.tcgetattr(fd)[3]&termios.ECHO:
                if sent==0 or re.search(rb'(?i)(repeat|confirm|again|reenter|enter passphrase again)',raw):
                    os.write(fd,password.encode()+b'\n');sent+=1
            if len(raw)>8192:raise RuntimeError('Output rspamadm inatteso')
        else:raise RuntimeError('Timeout generazione hash Rspamd')
        _,status=os.waitpid(pid,0);pid=None
        need(os.WIFEXITED(status) and os.WEXITSTATUS(status)==0,'Generazione hash Rspamd fallita')
        match=re.findall(rb'\$[A-Za-z0-9$./=+_-]{20,300}',raw)
        need(len(match)==1,'Hash Rspamd inatteso')
        return match[0].decode()
    finally:
        os.close(fd)
        if pid is not None:
            with contextlib.suppress(ProcessLookupError):os.kill(pid,9)
            with contextlib.suppress(ChildProcessError):os.waitpid(pid,0)
def unit(desc,service,dependencies='',install=True):
    return '[Unit]\nDescription='+desc+'\n'+dependencies+'\n[Service]\n'+service+('\n[Install]\nWantedBy=multi-user.target\n' if install else '\n')
HARD='NoNewPrivileges=yes\nProtectSystem=full\nProtectHome=yes\nPrivateTmp=yes\n'
def proxy_config(bind,nets,port,ui):
    def listener(host,p,target,block):
        s='$SERVER["socket"] == "'+host+':'+str(p)+'" {\n'
        s+='  proxy.server = ( "" => ( ( "host" => "127.0.0.1", "port" => '+str(target)+' ) ) )\n'
        for i,n in enumerate(nets):s+='  '*(i+1)+'$HTTP["remoteip"] != "'+n+'" {\n'
        s+='  '*(len(nets)+1)+'url.access-deny = ( "" )\n'
        for i in reversed(range(len(nets))):s+='  '*(i+1)+'}\n'
        for h in block:s+='  $REQUEST_HEADER["'+h+'"] =~ ".+" { url.access-deny = ( "" ) }\n'
        return s+'}\n'
    s='server.modules = ( "mod_access", "mod_proxy" )\nserver.document-root = "/opt/iptm-mailguard/web-empty"\nserver.bind = "127.0.0.1"\nserver.port = '+str(port)+'\nserver.pid-file = "/run/iptm-mailguard-web/lighttpd.pid"\nserver.max-request-size = 25600\n'
    # Base loopback socket uses the same ACL; explicit socket for LAN.
    for host in sorted({'127.0.0.1',bind}):
        s+=listener(host,port,8787,())
        if ui:s+=listener(host,11334,11335,('File','Path','Shm','Shm-Offset','Shm-Length','X-Forwarded-For','X-Real-IP'))
    return s
def httpget(port,path,host=None,headers=None):
    h=dict(headers or {})
    if host:h['Host']=host
    with contextlib.closing(http.client.HTTPConnection('127.0.0.1',port,timeout=10)) as c:
        c.request('GET',path,headers=h);r=c.getresponse();return r.status,r.read(1048577)
def configure(data,payload,bind,nets,port,ui):
    from cryptography.fernet import Fernet
    run('groupadd','--system',IO);run('useradd','--system','--user-group','--home-dir',STATE,'--no-create-home','--shell','/usr/sbin/nologin',USER)
    u=pwd.getpwnam(USER);g=grp.getgrnam(IO).gr_gid
    ruser=next((x for x in ('_rspamd','rspamd') if run('id','-u',x,capture=True,check=False).returncode==0),None)
    need(ruser is not None,'Utente Rspamd assente')
    rg=grp.getgrgid(pwd.getpwnam(ruser).pw_gid).gr_name
    # Root-owned files; writable state only for the application.
    mkdir(APP,0o755);mkdir(APP/'web-empty',0o755);mkdir(CFG,0o750,0,u.pw_gid)
    mkdir(STATE,0o700,u.pw_uid,u.pw_gid);mkdir(UPDATE,0o755)
    for n,b in payload.items():put(APP/n,b)
    for n in ('update_worker.py','update_format.py','scheduled_backup.py','rspamd-probe.py'):put(APP/n,data[n])
    pw=secrets.token_urlsafe(24);salt=secrets.token_bytes(16);rp=secrets.token_urlsafe(32)
    # Write credentials once; access.txt is root only and never in logs.
    put(CFG/'admin.json',json.dumps({'salt':salt.hex(),'hash':hashlib.scrypt(pw.encode(),salt=salt,n=16384,r=8,p=1).hex()}),0o640,0,u.pw_gid)
    put(CFG/'credentials.key',Fernet.generate_key()+b'\n',0o640,0,u.pw_gid)
    put(CFG/'rspamd-password',rp+'\n',0o640,0,u.pw_gid)
    put(CFG/'access.txt','Utente: admin\nPassword: '+pw+'\n',0o600)
    hosts=[h+':'+str(port) for h in sorted({'127.0.0.1',bind})]
    put(CFG/'web.json',json.dumps({'scheme':'http','port':port,'hosts':hosts,'nets':nets,'local_ca':False}),0o640,0,u.pw_gid)
    put(CFG/'lighttpd.conf',proxy_config(bind,nets,port,ui))
    # Rspamd package must be fresh. No existing override is replaced.
    ph=password_hash(rp)
    o=RSP/'override.d';l=RSP/'local.d'
    put(o/'worker-normal.inc',f'bind_socket = "/run/iptm-rspamd/scan.sock mode=0660 owner={ruser} group={IO}";\ncount = 1;\n')
    put(o/'worker-controller.inc',f'bind_socket = "/run/iptm-rspamd/controller.sock mode=0660 owner={ruser} group={IO}";\nbind_socket = "127.0.0.1:11335";\nsecure_ip = "192.0.2.1";\npassword = "{ph}";\nenable_password = "{ph}";\ncount = 1;\n',0o640,0,g)
    for n in ('proxy','fuzzy'):put(o/('worker-'+n+'.inc'),'enabled = false;\ncount = 0;\n')
    put(o/'options.inc','task_timeout = 20s;\nmax_message = 25mb;\ngtube_patterns = "reject";\n')
    put(o/'redis.conf','servers = "/run/iptm-rspamd-redis/redis.sock";\n')
    put(l/'classifier-bayes.conf','backend = "redis";\nautolearn = false;\n')
    for n in ('greylist','ratelimit','url_redirector','external_relay'):put(o/(n+'.conf'),'enabled = false;\n')
    lua=RSP/'lua.local.d';lua.mkdir(exist_ok=True)
    put(lua/'99-mailguard-imap.lua',data['imap-policy.lua'])
    put(REDIS,'port 0\nprotected-mode yes\nunixsocket /run/iptm-rspamd-redis/redis.sock\nunixsocketperm 660\ndaemonize no\nsupervised no\ndir /var/lib/iptm-rspamd-redis\ndbfilename dump.rdb\nappendonly yes\nappendfsync everysec\nsave 300 10\nmaxmemory-policy noeviction\nlogfile ""\n',0o640,0,g)
    services={
        UNITS[0]:unit('Redis dedicato MailGuard','Type=simple\nUser=redis\nGroup='+IO+'\nRuntimeDirectory=iptm-rspamd-redis\nRuntimeDirectoryMode=0750\nStateDirectory=iptm-rspamd-redis\nStateDirectoryMode=0750\nExecStart=/usr/bin/redis-server '+str(REDIS)+'\nRestart=on-failure\nRestartSec=5\nPrivateNetwork=yes\n'+HARD),
        UNITS[1]:unit('Rspamd dedicato MailGuard','Type=simple\nUser='+ruser+'\nGroup='+IO+'\nSupplementaryGroups='+rg+'\nRuntimeDirectory=iptm-rspamd\nRuntimeDirectoryMode=0750\nExecStart=/usr/bin/rspamd -f -c /etc/rspamd/rspamd.conf -p /run/iptm-rspamd/rspamd.pid\nRestart=on-failure\nRestartSec=10\n'+HARD,'Requires='+UNITS[0]+'\nAfter='+UNITS[0]),
        UNITS[2]:unit('MailGuard IMAP','Type=simple\nUser='+USER+'\nGroup='+USER+'\nSupplementaryGroups='+IO+'\nWorkingDirectory='+str(APP)+'\nExecStart=/usr/bin/python3 -B '+str(APP/'mailguard.py')+'\nRestart=on-failure\nRestartSec=5\nUMask=0077\n'+HARD,'Requires='+UNITS[1]+'\nAfter=network-online.target '+UNITS[1]),
        UNITS[3]:unit('MailGuard Web','Type=simple\nUser=www-data\nGroup=www-data\nRuntimeDirectory=iptm-mailguard-web\nExecStart=/usr/sbin/lighttpd -D -f '+str(CFG/'lighttpd.conf')+'\nRestart=on-failure\nRestartSec=5\n'+HARD,'Requires='+UNITS[2]+'\nAfter='+UNITS[2]),
        UNITS[4]:unit('MailGuard aggiornamento ufficiale','Type=oneshot\nExecStart=/usr/bin/python3 -I -B '+str(APP/'update_worker.py')+'\nUMask=0077\nTimeoutStartSec=900',install=False),
        UNITS[5]:'[Unit]\nDescription=Verifica richieste MailGuard\n[Timer]\nOnBootSec=60s\nOnUnitInactiveSec=60s\nAccuracySec=5s\nUnit='+UNITS[4]+'\n[Install]\nWantedBy=timers.target\n',
        UNITS[6]:unit('MailGuard backup dati','Type=oneshot\nExecStart=/usr/bin/python3 -I -B '+str(APP/'scheduled_backup.py')+'\nUMask=0077\nTimeoutStartSec=1800',install=False),
        UNITS[7]:'[Unit]\nDescription=Backup giornaliero MailGuard\n[Timer]\nOnCalendar=daily\nPersistent=true\nRandomizedDelaySec=300\nUnit='+UNITS[6]+'\n[Install]\nWantedBy=timers.target\n'}
    # Web daemon must be able to read its own config but not credentials.
    # Place public proxy config outside the private credentials directory.
    put(APP/'lighttpd.conf',proxy_config(bind,nets,port,ui),0o640,0,grp.getgrnam('www-data').gr_gid)
    services[UNITS[3]]=services[UNITS[3]].replace(str(CFG/'lighttpd.conf'),str(APP/'lighttpd.conf'))
    for n,s in services.items():put(SYSTEM/n,s)
    # Existing verified root administration tooling, no legacy migration.
    import backup_admin as admin
    admin.register_4417(payload);admin.install_tools();admin.persist_registry()
    admin.atomic_private(ADMIN/'staged.zip',data[PACKAGE])
    put(P('/usr/local/sbin/mailguardctl'),'#!/bin/sh\ncase "${1:-status}" in\nstatus) exec systemctl status iptm-mailguard.service iptm-mailguard-web.service iptm-rspamd.service iptm-rspamd-redis.service --no-pager;;\nlogs) exec journalctl -u iptm-mailguard.service -n 100 --no-pager;;\npassword) [ "$(id -u)" = 0 ] || exit 1; exec cat /etc/iptm-mailguard/access.txt;;\nbackup) [ "$(id -u)" = 0 ] || exit 1; exec systemctl start iptm-mailguard-backup.service;;\n*) echo "Uso: mailguardctl {status|logs|password|backup}"; exit 2;;\nesac\n',0o755)
    run('systemctl','daemon-reload')
    run('setpriv','--reuid',ruser,'--regid',IO,'--groups',rg,'--','rspamadm','configtest',timeout=120)
    run('runuser','-u','www-data','--','lighttpd','-tt','-f',APP/'lighttpd.conf')
    run('systemctl','start',UNITS[0],UNITS[1])
    for _ in range(60):
        if all(P('/run/iptm-rspamd/'+n+'.sock').is_socket() for n in ('scan','controller')):break
        time.sleep(2)
    else:raise RuntimeError('Socket Rspamd non disponibili')
    need(output('redis-cli','-s','/run/iptm-rspamd-redis/redis.sock','ping')=='PONG','Redis dedicato non risponde')
    run('runuser','-u',USER,'--','/usr/bin/python3','-B',APP/'mailguard.py','--init')
    # Test Rspamd using the service's actual supplementary socket group.
    run('setpriv','--reuid',str(u.pw_uid),'--regid',str(u.pw_gid),'--groups',str(g),'--','/usr/bin/python3','-B',APP/'rspamd-probe.py',timeout=120)
    need(httpget(11335,'/stat')[0] in (401,403),'Controller TCP senza autenticazione')
    need(httpget(11335,'/stat',headers={'Password':rp})[0]==200,'Controller non autentica')
    for h in ('X-Forwarded-For','X-Real-IP'):
        for ip in ('127.0.0.1','192.0.2.1'):need(httpget(11335,'/stat',headers={h:ip})[0] in (401,403),'Controller aggirabile mediante header')
    run('systemctl','start',UNITS[2],UNITS[3])
    need(admin.m.wait_health(VERSION),'MailGuard o proxy non sani')
    need(httpget(port,'/',host='invalid.example')[0]==403,'Host non autorizzato accettato')
    if ui:
        need(httpget(11334,'/stat')[0] in (401,403),'Proxy Rspamd senza password')
        need(httpget(11334,'/stat',headers={'Password':rp})[0]==200,'Proxy Rspamd non sano')
        for h in ('File','Path','Shm','Shm-Offset','Shm-Length','fIlE','sHm'):
            need(httpget(11334,'/stat',headers={'Password':rp,h:'invalid'})[0]==403,'Header Rspamd pericoloso non bloccato')
    admin.publish_index('Installazione iniziale verificata.')
    run('systemctl','enable',*UNITS[:4],UNITS[5],UNITS[7])
    run('systemctl','start',UNITS[5],UNITS[7])
    print('MailGuard '+VERSION+' installato: http://'+bind+':'+str(port))
    print('Credenziali iniziali: sudo mailguardctl password (non condividere).')
def main():
    os.umask(0o077)
    p=argparse.ArgumentParser(description=__doc__);mode=p.add_mutually_exclusive_group(required=True);mode.add_argument('--verify-only',action='store_true');mode.add_argument('--apply',action='store_true')
    p.add_argument('--bind',default='127.0.0.1');p.add_argument('--allow',action='append',default=[]);p.add_argument('--port',type=int,default=8443);p.add_argument('--rspamd-ui',action='store_true')
    a=p.parse_args();bind,nets=network(a.bind,a.allow,a.port);data,payload=verify(HERE)
    if a.verify_only:print('Setup e runtime candidato verificati; nessuna modifica.');return
    # Do not import root administration code from a user-writable directory:
    # copy the already validated bytes to a private, root-owned staging area.
    preflight(bind,a.port,a.rspamd_ui)
    with tempfile.TemporaryDirectory(prefix='mailguard-clean-',dir='/root') as td:
        private=P(td)
        for n,b in data.items():put(private/n,b,0o600)
        sys.path.insert(0,str(private))
        import backup_admin as admin
        with admin.admin_lock():
            preflight(bind,a.port,a.rspamd_ui)
            install_deps()
            # Disable only units introduced by this attempt on error. Keep
            # files, state and logs for recovery; do not delete user data or
            # autoremove APT packages. A rerun refuses partial installations.
            try:configure(data,payload,bind,nets,a.port,a.rspamd_ui)
            except BaseException:
                for u in reversed(UNITS):
                    if (SYSTEM/u).is_file():
                        run('systemctl','disable','--now',u,check=False,timeout=120)
                print('Installazione interrotta; servizi MailGuard fermati. Configurazioni e diagnostica conservate; non forzare una seconda installazione.',file=sys.stderr)
                raise
if __name__=='__main__':
    try:main()
    except (Exception,KeyboardInterrupt) as e:
        # CalledProcessError can contain arguments; do not dump secrets.
        print('ERRORE: '+(str(e) if isinstance(e,(RuntimeError,ValueError)) else type(e).__name__),file=sys.stderr);sys.exit(1)
