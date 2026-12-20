#!/usr/bin/python3
"""Clean installation of IPTM 7.0.0. No firewall apply, no qdisc writes."""
import argparse, fcntl, hashlib, io, ipaddress, json, os, pathlib, pwd, re, secrets, shutil, socket, stat, subprocess, sys, tempfile, time, urllib.request, zipfile
P=pathlib.Path
BASE=P(__file__).resolve().parent
VERSION='7.0.0'
SHA='1c2ae7194e3886b798ed724dfcf64b9b038be0d3ed63d41401e73896ff60e4b5'
ROOT=P('/usr/local/lib/iptables-manager'); RELEASE=ROOT/'web/releases'/VERSION
WEB=P('/var/www/iptm'); DATA=P('/var/lib/iptables-manager'); STATE=P('/var/lib/iptm-update-recovery'); INSTALL=P('/var/lib/iptm-install')
SITE=P('/etc/apache2/sites-available/iptm.conf'); ENABLED=P('/etc/apache2/sites-enabled/iptm.conf'); SUDO=P('/etc/sudoers.d/iptm'); RECOVER=ROOT/'iptm-update-rescue.py'
UNIT=P('/etc/systemd/system/iptm-update-recover.service'); DROP=P('/etc/systemd/system/apache2.service.d/iptm-recovery.conf')
QUNIT=P('/etc/systemd/system/iptm-qos-watchdog.service'); GUARD=P('/etc/systemd/system/iptm-guard.service')
NUNIT=P('/etc/systemd/system/iptm-notification.service'); NTIMER=NUNIT.with_suffix('.timer')
RETUNIT=P('/etc/systemd/system/iptm-retention.service'); RETTIMER=RETUNIT.with_suffix('.timer'); RETLOG=P('/etc/logrotate.d/iptm')
GENIETTO_UNIT=P('/etc/systemd/system/iptm-genietto.service'); GENIETTO_TIMER=GENIETTO_UNIT.with_suffix('.timer')
PACKAGES=('apache2','libapache2-mod-php','php-cli','php-curl','php-mbstring','php-xml','python3','sudo','iptables','ipset','iproute2','conntrack','curl','ca-certificates','procps','kmod','util-linux','iputils-ping','dnsutils','ethtool','tcpdump','netcat-openbsd','rsync','unzip','gnupg')
PRIVATE=tuple(ipaddress.ip_network(x) for x in ('10.0.0.0/8','172.16.0.0/12','192.168.0.0/16','100.64.0.0/10','127.0.0.0/8'))
RUNTIME={'runtime/iptm-helper':P('/usr/local/sbin/iptm-helper'),**{'runtime/'+n:ROOT/n for n in ('iptm-maintenance.py','iptm-traffic-av.py','iptm-security.py','iptm-iot-warden.py','iptm-dns-bundle.py','iptm-crowdsec-audit.py')}}
CONF=P('/etc/iptables-manager.web.json'); HCONF=P('/etc/iptables-manager.conf'); DDIR=P('/etc/iptables-manager.d'); VAR=P('/var/lib/iptm'); QSTATE=P('/var/lib/iptm-qos-engine')
HELPER=RUNTIME['runtime/iptm-helper']; CREATED=[]
LIGHT=P('/etc/iptm-lighttpd')
LUNIT=P('/etc/systemd/system/iptm-lighttpd.service')

def use_lighttpd():
    # Isolate PHP, its sudo grant and its configuration from other vhosts.
    global SITE,ENABLED,DROP
    SITE=LIGHT/'lighttpd.conf'
    ENABLED=LUNIT
    DROP=P('/etc/systemd/system/iptm-lighttpd.service.d/iptm-recovery.conf')

def lighttpd_config(bind,port):
    listen='' if bind=='127.0.0.1' else f'$SERVER["socket"] == "{bind}:{port}" {{ }}\n'
    return f'''# Dedicated IPTM lighttpd; no include of the system-wide sites.
server.modules = ( "mod_access", "mod_cgi" )
server.document-root = "/var/www/iptm"
server.username = "iptm-web"
server.groupname = "iptm-web"
server.bind = "127.0.0.1"
server.port = {port}
server.pid-file = "/run/iptm-lighttpd/server.pid"
server.max-request-size = 12288
server.max-read-idle = 120
server.max-write-idle = 1500
index-file.names = ( "iptables-manager.php" )
cgi.assign = ( ".php" => "/etc/iptm-lighttpd/php-cgi" )
static-file.exclude-extensions = ( ".php" )
{listen}include "/etc/iptm-lighttpd/conf-enabled/*.conf"
'''.encode()


def lighttpd_files(bind,port):
    mkdir(LIGHT);mkdir(LIGHT/'conf-available');mkdir(LIGHT/'conf-enabled')
    put(LIGHT/'conf-enabled/00-iptm.conf',b'# IPTM local includes\n')
    put(LIGHT/'php-cgi',b'''#!/bin/sh
exec /usr/bin/php-cgi -d upload_max_filesize=8M -d post_max_size=12M -d max_execution_time=1500 -d max_input_time=120 -d memory_limit=256M -d session.save_path=/var/lib/iptables-manager/sessions -d display_errors=Off -d log_errors=On
''',0o755)
    put(SITE,lighttpd_config(bind,port))
    put(LUNIT,b'''[Unit]
Description=IPTM isolated lighttpd
After=network-online.target
Wants=network-online.target
[Service]
Type=simple
RuntimeDirectory=iptm-lighttpd
ExecStartPre=/usr/sbin/lighttpd -tt -f /etc/iptm-lighttpd/lighttpd.conf
ExecStart=/usr/sbin/lighttpd -D -f /etc/iptm-lighttpd/lighttpd.conf
ExecReload=/bin/kill -USR1 $MAINPID
Restart=on-failure
RestartSec=3
[Install]
WantedBy=multi-user.target
''')
    run(['lighttpd','-tt','-f',SITE])

def run(args,timeout=60,check=True,**kw):
    p=subprocess.run([str(x) for x in args],timeout=timeout,check=False,**kw)
    if check and p.returncode: raise RuntimeError(f'Comando fallito ({p.returncode}): {args[0]} {args[1] if len(args)>1 else ""}')
    return p

def out(args,timeout=30): return run(args,timeout,stdout=subprocess.PIPE,stderr=subprocess.PIPE).stdout

def protected(p):
    for q in reversed([p,*p.parents]):
        s=q.lstat()
        if not stat.S_ISDIR(s.st_mode) or s.st_uid or s.st_mode&0o022: raise ValueError(f'Directory non protetta: {q} (UID {s.st_uid}, modo {stat.S_IMODE(s.st_mode):04o}; atteso root, non scrivibile da gruppo/altri). Nessuna correzione automatica.')

def syncdir(p):
    fd=os.open(p,os.O_RDONLY|os.O_DIRECTORY|os.O_NOFOLLOW)
    try: os.fsync(fd)
    finally: os.close(fd)

def mkdir(p,mode=0o755,uid=0,gid=0):
    if os.path.lexists(p): protected(p); return
    if not p.parent.exists(): mkdir(p.parent)
    if mode not in (0o700,0o750,0o755) or uid and mode!=0o700:
        raise ValueError('Permessi directory di setup non ammessi')
    protected(p.parent)
    p.mkdir(mode=0o700)
    CREATED.append(('dir',p))
    fd=os.open(p,os.O_RDONLY|os.O_DIRECTORY|os.O_NOFOLLOW)
    try:
        os.fchown(fd,uid,gid)
        os.fchmod(fd,mode)
        os.fsync(fd)
    finally:os.close(fd)
    syncdir(p.parent)

def put(p,raw,mode=0o644,uid=0,gid=0,web_parent=False):
    if not p.parent.exists(): mkdir(p.parent)
    if not web_parent: protected(p.parent)
    else:
        protected(p.parent.parent)
        s=p.parent.lstat()
        if not stat.S_ISDIR(s.st_mode) or s.st_uid!=uid or stat.S_IMODE(s.st_mode)!=0o700: raise ValueError('Directory web privata non verificata')
    if mode not in (0o440,0o600,0o644,0o755) or (web_parent or uid) and mode!=0o600:
        raise ValueError('Permessi file di setup non ammessi')
    fd=os.open(p,os.O_WRONLY|os.O_CREAT|os.O_EXCL|os.O_NOFOLLOW,0o600)
    CREATED.append(('file',p))
    with os.fdopen(fd,'wb') as f:
        f.write(raw); f.flush()
        os.fchown(f.fileno(),uid,gid); os.fchmod(f.fileno(),mode); os.fsync(f.fileno())
    syncdir(p.parent)

def networks(bind,allows):
    b=ipaddress.IPv4Address(bind)
    if not any(b in n for n in PRIVATE) or b.is_multicast or b.is_unspecified: raise ValueError('Bind: usare loopback o IPv4 privata/CGNAT esplicita')
    nets=[ipaddress.ip_network('127.0.0.0/8')]
    for text in allows:
        n=ipaddress.IPv4Network(text,strict=True)
        if not any(n.subnet_of(p) for p in PRIVATE): raise ValueError('Rete di gestione non privata: '+text)
        if n not in nets:nets.append(n)
    if len(nets)>64: raise ValueError('Troppe reti')
    if not b.is_loopback and len(nets)==1: raise ValueError('Bind LAN richiede almeno un --allow esplicito')
    if b.is_loopback and b!=ipaddress.IPv4Address('127.0.0.1'): raise ValueError('Usare 127.0.0.1 come loopback')
    return str(b),[str(n) for n in nets]

def vhost(bind,port,nets):
    hosts=['127.0.0.1']+([bind] if bind!='127.0.0.1' else [])
    listen='\n'.join(f'Listen {h}:{port}' for h in hosts)
    addresses=' '.join(f'{h}:{port}' for h in hosts)
    return f'''# IPTM managed clean setup. No reverse proxy.
{listen}
<VirtualHost {addresses}>
    ServerName iptm.local
    DocumentRoot /var/www/iptm
    DirectoryIndex iptables-manager.php
    <Directory /var/www/iptm>
        Options -Indexes -Includes -ExecCGI -FollowSymLinks
        AllowOverride None
        Require ip {' '.join(nets)}
        php_admin_value upload_max_filesize 8M
        php_admin_value post_max_size 12M
        php_admin_value max_execution_time 1500
        php_admin_value max_input_time 120
        php_admin_value memory_limit 256M
        php_admin_value session.save_path /var/lib/iptables-manager/sessions
        php_admin_flag display_errors Off
        php_admin_flag log_errors On
    </Directory>
    ErrorLog ${{APACHE_LOG_DIR}}/iptm-error.log
    CustomLog ${{APACHE_LOG_DIR}}/iptm-access.log combined
</VirtualHost>
'''.encode()

def verified_archive():
    fd=os.open(BASE/'native.zip',os.O_RDONLY|os.O_NOFOLLOW|os.O_NONBLOCK)
    with os.fdopen(fd,'rb') as f:
        s=os.fstat(f.fileno())
        if not stat.S_ISREG(s.st_mode) or s.st_size>2*1024*1024: raise ValueError('Archivio nativo non regolare')
        raw=f.read(2*1024*1024+1)
    if hashlib.sha256(raw).hexdigest()!=SHA: raise ValueError('SHA-256 archivio nativo non valido')
    # The exact release digest is pinned before extracting/importing code.
    return raw

def package(raw,stage):
    archive=stage/'native.zip'; archive.write_bytes(raw)
    with zipfile.ZipFile(io.BytesIO(raw)) as z:
        for n in ('native_update.py','command_transport.py'):
            (stage/n).write_bytes(z.read('extensions/'+n))
    sys.path.insert(0,str(stage)); import native_update as nu
    version,data=nu.parse_package(archive,SHA)
    if version!=VERSION: raise ValueError('Versione inattesa')
    return nu,data

def platform_check():
    if os.geteuid()!=0 or sys.version_info<(3,11): raise RuntimeError('Root e Python 3.11+ richiesti')
    if os.uname().machine!='x86_64': raise RuntimeError('Architettura supportata da questo installer: x86_64')
    if P('/proc/1/comm').read_text().strip()!='systemd': raise RuntimeError('Sistema avviato con systemd richiesto')
    osrel=dict(line.split('=',1) for line in P('/etc/os-release').read_text().splitlines() if '=' in line)
    if osrel.get('ID','').strip('"')!='debian' or osrel.get('VERSION_ID','').strip('"') not in ('12','13'): raise RuntimeError('Supportati Debian 12/13 e DietPi basato su queste versioni')

def check_ancestors():
    # Fail before APT or any install write. Never silently chown shared system paths.
    for dest in (ROOT, WEB, DATA, STATE, INSTALL, HELPER, CONF, HCONF, DDIR, VAR, QSTATE, SITE, ENABLED, SUDO, UNIT, DROP, QUNIT, GUARD, NUNIT, NTIMER, GENIETTO_UNIT, GENIETTO_TIMER, P('/etc/iptables/rules.v4')):
        p=dest.parent
        while not os.path.lexists(p): p=p.parent
        protected(p)

def no_existing():
    candidates=[ROOT,WEB,DATA,STATE,INSTALL,HELPER,CONF,HCONF,DDIR,VAR,QSTATE,SITE,ENABLED,SUDO,UNIT,DROP,QUNIT,GUARD,NUNIT,NTIMER,RETUNIT,RETTIMER,RETLOG,GENIETTO_UNIT,GENIETTO_TIMER]
    for p in candidates:
        if os.path.lexists(p): raise RuntimeError('Installazione non pulita: '+str(p)+'; non sovrascrivo')
    if SITE.parent==LIGHT:
        if os.path.lexists(LIGHT):raise RuntimeError('Directory della istanza lighttpd IPTM già presente')
        try:pwd.getpwnam('iptm-web')
        except KeyError:return
        raise RuntimeError('Account iptm-web preesistente: verifica manuale richiesta')
    # www-data is privileged by the existing IPTM helper design; do not share
    # it with another application/vhost or pre-existing reverse proxy.
    sites=P('/etc/apache2/sites-enabled')
    if sites.exists() and any(p.name!='000-default.conf' for p in sites.iterdir()):raise RuntimeError('Altri virtual host Apache presenti: usare un host IPTM dedicato')
    for p in (P('/etc/apache2/mods-enabled/remoteip.load'), P('/etc/apache2/mods-enabled/remoteip.conf')):
        if os.path.lexists(p):raise RuntimeError('mod_remoteip presente: usare un host IPTM dedicato senza proxy')
    html=P('/var/www/html')
    if html.exists() and any(p.name!='index.html' for p in html.iterdir()):raise RuntimeError('Web root già utilizzata: host dedicato richiesto')
    for service in ('nginx.service','lighttpd.service','caddy.service'):
        if run(['systemctl','is-active','--quiet',service],check=False).returncode==0:raise RuntimeError('Server web già attivo: '+service)

def save_rules(family):
    name='iptables' if family==4 else 'ip6tables'; p=P(f'/etc/iptables/rules.v{family}')
    if os.path.lexists(p):
        protected(p.parent); st=p.lstat()
        if not stat.S_ISREG(st.st_mode) or st.st_uid or st.st_mode&0o022 or st.st_nlink!=1 or st.st_size>8*1024*1024: raise ValueError('Regole preesistenti non protette o eccessive')
        raw=p.read_bytes()
    else:
        raw=out([name+'-save'],20)
        if not raw.strip():raw=out([name+'-save','-t','filter'],20)
    if not raw.strip() or len(raw)>8*1024*1024 or b'COMMIT' not in raw: raise ValueError('Snapshot regole non verificabile IPv'+str(family))
    run([name+'-restore','--test'],30,input=raw,stdout=subprocess.DEVNULL)
    if not os.path.lexists(p):put(p,raw,0o600)

def check_port(bind,port):
    hosts={'127.0.0.1',bind}
    for h in hosts:
        with socket.socket(socket.AF_INET,socket.SOCK_STREAM) as s:s.bind((h,port))

def check_data_health(url):
    class NoRedirect(urllib.request.HTTPRedirectHandler):
        def redirect_request(self,*args,**kwargs): return None
    opener=urllib.request.build_opener(urllib.request.ProxyHandler({}),NoRedirect())
    with opener.open(url,timeout=15) as resp:
        b=resp.read(256*1024)
        if resp.status!=200 or b'Prima configurazione' not in b or b'name=token' not in b:raise RuntimeError('Pagina setup non verificata')

def install(a,nu,data,raw):
    bind,nets=networks(a.bind,a.allow)
    light=SITE.parent==LIGHT
    username='iptm-web' if light else 'www-data'
    tls=getattr(a,'https',False)
    if not 1024<=a.port<=65535: raise ValueError('Porta HTTP: 1024–65535 (predefinita 8080)')
    check_ancestors(); no_existing(); check_port(bind,a.port)
    if tls:
        if not light or not hasattr(nu,'tls_preview'):raise ValueError('--https richiede un setup lighttpd compatibile')
        params=nu.tls_parameters({'bind':bind,'port':a.https_port,'hostname':a.https_name or bind,'web':str(WEB/'iptables-manager.php')})
        if a.https_port==a.port:raise ValueError('Porte HTTP e HTTPS distinte richieste')
        with socket.socket() as test:test.bind((bind,a.https_port))
    packages=PACKAGES
    if light:
        packages=('lighttpd','php-cgi',*PACKAGES[2:])
        if tls:packages+=('lighttpd-mod-openssl',)
    packages=(*packages,'python3-apt','openssl')
    if not a.no_apt:
        env=dict(os.environ,DEBIAN_FRONTEND='noninteractive')
        run(['apt-get','update'],900,env=env);run(['apt-get','install','-y','--no-install-recommends','--no-remove','--no-upgrade',*packages],1800,env=env)
    check_ancestors(); no_existing(); check_port(bind,a.port)
    web_tools=('lighttpd','php-cgi','useradd') if light else ('apache2ctl','a2ensite','a2dissite')
    if not all(shutil.which(x) for x in ('php',*web_tools,'visudo','sudo','iptables-save','iptables-restore','ip6tables-save','ip6tables-restore','ip','tc','ipset','systemctl','runuser','flock')):raise RuntimeError('Dipendenze essenziali mancanti')
    run(['php','-r','exit(PHP_VERSION_ID>=80100 && extension_loaded("curl") && extension_loaded("mbstring") && function_exists("proc_open") ? 0 : 1);'])
    if not light:
        mods=out(['apache2ctl','-M']).decode(errors='replace')
        if 'php_module' not in mods or 'mpm_prefork_module' not in mods:raise RuntimeError('Apache mod_php / mpm_prefork richiesti; non converto installazioni esistenti')
    if bind!='127.0.0.1':
        links=json.loads(out(['ip','-j','-4','addr','show']))
        if not any(a.get('local')==bind for l in links for a in l.get('addr_info',[])):raise RuntimeError('Indirizzo bind non assegnato al sistema')
    with tempfile.TemporaryDirectory(prefix='iptm-lint-') as name:
        for k,b in data.items():
            p=P(name)/k; p.parent.mkdir(parents=True,exist_ok=True); p.write_bytes(b)
            if k.endswith('.php'):run(['php','-l',p],15,stdout=subprocess.DEVNULL)
            elif k.endswith('.py'):compile(b,k,'exec')
            elif k=='runtime/iptm-helper':run(['bash','-n',p],15)
    if light:
        run(['useradd','--system','--user-group','--no-create-home','--home-dir','/nonexistent','--shell','/usr/sbin/nologin',username])
    w=pwd.getpwnam(username); mkdir(INSTALL,0o700)
    # The installed release manifest covers the immutable web tree, as expected
    # by native_update.py and the helper's modules-deploy operation.
    mkdir(RELEASE); mkdir(WEB,0o750 if light else 0o755,gid=w.pw_gid if light else 0)
    mkdir(STATE,0o700); mkdir(DDIR); mkdir(VAR,0o700); mkdir(QSTATE,0o700)
    mkdir(DATA,0o700,w.pw_uid,w.pw_gid)
    for n in ('sessions','update','backups'):
        p=DATA/n; p.mkdir(mode=0o700); CREATED.append(('dir',p));os.chown(p,w.pw_uid,w.pw_gid)
    for k,b in data.items():
        if k.startswith(nu.WEB_GROUPS): put(RELEASE/k,b)
    hashes={k:hashlib.sha256(v).hexdigest() for k,v in data.items() if k.startswith(nu.WEB_GROUPS)}
    put(RELEASE/'native-manifest.json',json.dumps({'version':VERSION,'sha256':hashes},sort_keys=True).encode())
    for k,dest in RUNTIME.items():put(dest,data[k],0o755 if dest==HELPER else 0o644)
    put(WEB/'iptables-manager.php',data['loader/iptables-manager.php'])
    put(ROOT/'packages'/f'{VERSION}.zip',raw,0o600);os.chmod(ROOT/'packages',0o700)
    atom=BASE/'suricata-atom-amd64.deb'
    if atom.is_file() and not atom.is_symlink() and atom.stat().st_size==5071956:
        content=atom.read_bytes()
        if hashlib.sha256(content).hexdigest()!='de46a6f0eab4efccd420ef574bc042e03a0204de3ed160d6c9404e5262eeae41':
            raise ValueError('Pacchetto opzionale Atom3 modificato')
        put(ROOT/'suricata-atom/dist'/atom.name,content,0o600)
    put(RECOVER,(BASE/'iptm-update-rescue.py').read_bytes(),0o755)
    put(CONF,(json.dumps({'ALLOWED_NETS':nets,'ALLOWED_NETS6':['::1/128'],'MIN_PW':14,'ROLLBACK_SECS':120},indent=2)+'\n').encode())
    put(HCONF,b'# IPTM clean setup: optional integrations disabled until configured.\n')
    save_rules(4)
    if P('/proc/sys/net/ipv6/conf/all/disable_ipv6').exists() and P('/proc/sys/net/ipv6/conf/all/disable_ipv6').read_text().strip()=='0':save_rules(6)
    # Seed a 256-bit one-time code before exposing the UI.
    put(DATA/'setup-token.txt',(secrets.token_hex(32)+'\n').encode(),0o600,w.pw_uid,w.pw_gid,True)
    put(SUDO,f'# IPTM helper only; dedicated {username} account required.\n{username} ALL=(root) NOPASSWD: /usr/local/sbin/iptm-helper\n'.encode(),0o440)
    run(['visudo','-cf',SUDO]);run(['visudo','-c'])
    web_service='iptm-lighttpd.service' if light else 'apache2.service'
    put(UNIT,f'''[Unit]\nDescription=IPTM independent software-update recovery\nAfter=local-fs.target\nBefore={web_service}\nConditionPathExists=/var/lib/iptm-update-recovery/pending.json\n[Service]\nType=oneshot\nUMask=0077\nExecStart=/usr/bin/flock -w 90 /run/iptm-software-update.lock /usr/bin/python3 -I -B /usr/local/lib/iptables-manager/iptm-update-rescue.py update-recovery recover --state /var/lib/iptm-update-recovery\nTimeoutStartSec=180\n[Install]\nWantedBy=multi-user.target\n'''.encode())
    put(DROP,b'[Unit]\nRequires=iptm-update-recover.service\nAfter=iptm-update-recover.service\n')
    put(QUNIT,f'''[Unit]\nDescription=IPTM QoS independent rollback watchdog\nAfter=network.target\n[Service]\nType=simple\nExecStart=/usr/bin/python3 -B {RELEASE}/extensions/qos_engine.py watchdog\nRestart=always\nRestartSec=2\nNoNewPrivileges=true\n[Install]\nWantedBy=multi-user.target\n'''.encode())
    url=f'http://127.0.0.1:{a.port}/iptables-manager.php'
    put(ROOT/'health-url',(url+'\n').encode())
    if light:lighttpd_files(bind,a.port)
    else:put(SITE,vhost(bind,a.port,nets))
    run(['systemctl','daemon-reload']);run(['systemctl','enable',UNIT.name]);run(['systemctl','enable','--now',QUNIT.name])
    run(['systemctl','is-active','--quiet',QUNIT.name]);run(['systemctl','is-enabled','--quiet',QUNIT.name]);run([HELPER,'driver-check'],90);run([HELPER,'ping'],90)
    if not nu.release_matches(RELEASE,data,VERSION):raise RuntimeError('Release pubblicata non integra')
    if out(['runuser','-u',username,'--','sudo','-n',HELPER,'version']).strip()!=VERSION.encode():raise RuntimeError('Sudo helper non verificato')
    nu.cli_loader_health(WEB/'iptables-manager.php',VERSION)
    if light:
        run(['systemctl','enable','--now',web_service])
        for attempt in range(20):
            try:
                with socket.create_connection(('127.0.0.1',a.port),timeout=1):break
            except OSError:time.sleep(.2)
    else:
        run(['a2ensite','iptm']);run(['apache2ctl','configtest']);run(['systemctl','enable','apache2.service']);run(['systemctl','start','apache2.service']);run(['systemctl','reload','apache2.service'])
    nu.check_http_health(url,VERSION,data);check_data_health(url)
    # Install only the notification queue after HTTP health; no webhook is configured.
    put(NUNIT, notification_service().replace(b'www-data',username.encode()))
    put(NTIMER, notification_timer())
    run(['systemctl','daemon-reload']);run(['systemctl','enable','--now',NTIMER.name]);run(['systemctl','is-enabled','--quiet',NTIMER.name]);run(['systemctl','is-active','--quiet',NTIMER.name])
    # Genietto ricorrente: verifica periodica senza modificare stato firewall o caselle.
    put(GENIETTO_UNIT, genietto_service().replace(b'www-data',username.encode()))
    put(GENIETTO_TIMER, genietto_timer())
    run(['systemctl','daemon-reload']);run(['systemctl','enable','--now',GENIETTO_TIMER.name]);run(['systemctl','is-enabled','--quiet',GENIETTO_TIMER.name]);run(['systemctl','is-active','--quiet',GENIETTO_TIMER.name])
    # Explicit opt-in; installation never applies firewall rules now.
    if a.enable_firewall_boot:run([HELPER,'ensure-units']);run(['systemctl','is-enabled','--quiet',GUARD.name])
    put(INSTALL/'installed.json',(json.dumps({'version':VERSION,'web_service':web_service,'bind':bind,'port':a.port,'allowed_nets':nets,'native_sha256':SHA,'firewall_boot_opt_in':a.enable_firewall_boot,'notification_timer':NTIMER.name,'genietto_timer':GENIETTO_TIMER.name},indent=2)+'\n').encode(),0o600)
    print(f'IPTM {VERSION} installato: http://{bind}:{a.port}/iptables-manager.php')
    if tls:
        try:
            with nu.software_lock():
                nu.check_dir(nu.TLS_STATE,create=True)
                plan=nu.tls_preview(params)
                nu.shared_transport().durable_json(nu.TLS_STATE/'plan.json',plan)
                result=nu.tls_apply(plan['sha256'])
                print(f'HTTPS: https://{bind}:{a.https_port}/iptables-manager.php · SHA-256 certificato: '+result['fingerprint'])
        except (OSError,ValueError,nu.UpdateError,subprocess.SubprocessError) as exc:
            print('HTTPS opzionale non attivo: '+str(exc)+'. Riprovare dal pannello HTTP locale.',file=sys.stderr)
    print('Codice di primo accesso: sudo cat /var/lib/iptables-manager/setup-token.txt')
    if bind=='127.0.0.1':print('Da un client: ssh -L 8080:127.0.0.1:'+str(a.port)+' UTENTE@IP_DIETPI e aprire http://127.0.0.1:8080/iptables-manager.php')

def notification_service():
    return (f'[Unit]\nDescription=IPTM managed notification queue\nAfter=network-online.target\n[Service]\nType=oneshot\nUser=www-data\nGroup=www-data\nExecStart=/usr/bin/python3 -I -B {RELEASE}/extensions/notification_worker.py drain {DATA}\nTimeoutStartSec=65\nUMask=0077\nNoNewPrivileges=true\nPrivateTmp=true\nProtectSystem=strict\nProtectHome=true\nReadWritePaths={DATA}\nRestrictAddressFamilies=AF_UNIX AF_INET AF_INET6\nCapabilityBoundingSet=\n').encode()

def notification_timer():
    return b'[Unit]\nDescription=IPTM managed notification queue\n[Timer]\nOnBootSec=45s\nOnUnitInactiveSec=60s\nUnit=iptm-notification.service\n[Install]\nWantedBy=timers.target\n'

def genietto_service():
    return (b'[Unit]\nDescription=IPTM Genietto verifica ricorrente\nAfter=network-online.target\n[Service]\nType=oneshot\nUser=www-data\nGroup=www-data\nExecStart=/usr/bin/python3 -I -B ' + str(RELEASE).encode() + b'/extensions/genietto_check.py\nTimeoutStartSec=120\nUMask=0077\nNoNewPrivileges=true\nPrivateTmp=true\nProtectSystem=strict\nProtectHome=true\nReadWritePaths=' + str(DATA).encode() + b'\nRestrictAddressFamilies=AF_UNIX AF_INET AF_INET6\nCapabilityBoundingSet=\n')

def genietto_timer():
    return b'[Unit]\nDescription=IPTM Genietto verifica ricorrente\n[Timer]\nOnBootSec=60s\nOnUnitInactiveSec=900s\nUnit=iptm-genietto.service\n[Install]\nWantedBy=timers.target\n'

def safe_failure():
    # Do not destroy state or overwrite pre-existing rules. Close access first.
    if SITE.parent==LIGHT and ('file',LUNIT) in CREATED:
        run(['systemctl','disable','--now',LUNIT.name],check=False)
    elif SITE.parent!=LIGHT and ('file',SITE) in CREATED:
        run(['a2dissite','iptm'],check=False);run(['systemctl','reload','apache2.service'],check=False)
    if ('file',NTIMER) in CREATED:
        run(['systemctl','disable','--now',NTIMER.name],check=False)
        run(['systemctl','stop',NUNIT.name],check=False)
    if ('file',GENIETTO_TIMER) in CREATED:
        run(['systemctl','disable','--now',GENIETTO_TIMER.name],check=False)
        run(['systemctl','stop',GENIETTO_UNIT.name],check=False)
    # Keep recovery workers available if any operational state has appeared.
    if ('file',QUNIT) in CREATED and not any(os.path.lexists(QSTATE/n) for n in ('active.json','unshaped-calibration.json')):
        run(['systemctl','disable','--now',QUNIT.name],check=False)
    if ('file',UNIT) in CREATED and not os.path.lexists(STATE/'pending.json'):
        run(['systemctl','disable',UNIT.name],check=False)
    if os.path.lexists(SUDO) and ('file',SUDO) in CREATED:SUDO.unlink();syncdir(SUDO.parent)
    # Keep partial files and evidence; automatic recursive removal could erase
    # state written by another process or remove a working firewall snapshot.
    print('Installazione incompleta: accesso IPTM disabilitato ove possibile. File e snapshot conservati. Controllare journalctl e non rieseguire alla cieca.',file=sys.stderr)

def main():
    ap=argparse.ArgumentParser(description='Prima installazione IPTM 7.0.0, Debian 12/13 amd64')
    ap.add_argument('--bind',default='127.0.0.1');ap.add_argument('--allow',action='append',default=[]);ap.add_argument('--port',type=int,default=8080)
    ap.add_argument('--web-server',choices=['apache','lighttpd'],default='apache')
    ap.add_argument('--https',action='store_true',help='Abilita HTTPS aggiuntivo per lighttpd; conserva HTTP')
    ap.add_argument('--https-port',type=int,default=443);ap.add_argument('--https-name')
    ap.add_argument('--no-apt',action='store_true');ap.add_argument('--enable-firewall-boot',action='store_true');ap.add_argument('--verify-only',action='store_true');a=ap.parse_args()
    if a.web_server=='lighttpd':use_lighttpd()
    if a.https and a.web_server!='lighttpd':ap.error('--https richiede --web-server lighttpd')
    networks(a.bind,a.allow)
    if not 1024<=a.port<=65535:ap.error('porta non valida')
    raw=verified_archive()
    with tempfile.TemporaryDirectory(prefix='iptm-install-') as name:
        stage=P(name);nu,data=package(raw,stage)
        if a.verify_only:print(f'OK: {VERSION}, {len(data)} file verificati, nessuna modifica al sistema');return
        platform_check()
        lock=os.open('/run/iptm-clean-install.lock',os.O_RDWR|os.O_CREAT|os.O_NOFOLLOW|os.O_NONBLOCK,0o600)
        try:
            st=os.fstat(lock)
            if not stat.S_ISREG(st.st_mode) or st.st_uid or st.st_nlink!=1 or st.st_mode&0o077:raise RuntimeError('Lock non protetto')
            fcntl.flock(lock,fcntl.LOCK_EX|fcntl.LOCK_NB)
            try:install(a,nu,data,raw)
            except BaseException:
                if CREATED:
                    try:safe_failure()
                    except Exception as e:print('Disattivazione incompleta: '+str(e),file=sys.stderr)
                raise
        finally:os.close(lock)
if __name__=='__main__':
    try:main()
    except (OSError,ValueError,RuntimeError,subprocess.TimeoutExpired) as e:raise SystemExit('IPTM setup: '+str(e))
