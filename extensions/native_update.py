#!/usr/bin/env python3
"""IPTM native modular updater.

The web entrypoint dispatches only to this verified root worker for native
archives. No shell installer, tar extraction or arbitrary paths. Manifest SHA256
checks integrity, not publisher identity. The dashboard transfers a bounded ZIP
over stdin; an expected SHA-256 can be supplied by the operator.
"""
from __future__ import annotations
import hashlib,json,os,pathlib,re,shutil,stat,subprocess,sys,tempfile,zipfile,tokenize,time,contextlib,io
import http.client,ipaddress,socket,ssl
from command_transport import strict_json_loads as strict_loads, read_regular


def canonical_json(value):
    return json.dumps(value,sort_keys=True,separators=(',',':')).encode('ascii')

VERSION_RX=re.compile(r'(?:0|[1-9][0-9]{0,4})(?:\.(?:0|[1-9][0-9]{0,4})){1,3}\Z')
PATH_RX=re.compile(r'(?:modules/[0-9]{2}_[a-z0-9_]+\.php|actions/[a-z_]+\.php|assets/[a-z]+\.(?:css|js)|extensions/[a-z0-9_]+\.py|runtime/iptm-[a-z-]+(?:\.py)?|loader/iptables-manager\.php|CHANGELOG\.md|extensions/llama_server\.bin|extensions/llama_notices\.txt)\Z')
ROOT=pathlib.Path('/usr/local/lib/iptables-manager')
RELEASE_BASE=ROOT/'web/releases'
HELPER=pathlib.Path('/usr/local/sbin/iptm-helper')
RECOVERY=ROOT/'iptm-update-rescue.py'
STATE=pathlib.Path('/var/lib/iptm-update-recovery')
RUNTIME={
  'runtime/iptm-helper':HELPER,
  'runtime/iptm-maintenance.py':ROOT/'iptm-maintenance.py',
  'runtime/iptm-traffic-av.py':ROOT/'iptm-traffic-av.py',
  'runtime/iptm-security.py':ROOT/'iptm-security.py',
  'runtime/iptm-iot-warden.py':ROOT/'iptm-iot-warden.py',
  'runtime/iptm-dns-bundle.py':ROOT/'iptm-dns-bundle.py',
  'runtime/iptm-crowdsec-audit.py':ROOT/'iptm-crowdsec-audit.py'
}
REQUIRED=set(RUNTIME)|{'loader/iptables-manager.php','CHANGELOG.md'}

# Separate transport and unpacking budgets: legacy web upload accepts 8 MiB.
WEB_ARCHIVE_LIMIT = 8 * 1024 * 1024
LOCAL_ARCHIVE_LIMIT = 18 * 1024 * 1024
EXPANDED_LIMIT = 18 * 1024 * 1024
BUNDLED_RUNTIME = "extensions/llama_server.bin"
BUNDLED_NOTICES = "extensions/llama_notices.txt"
BUNDLED_MAX = 32 * 1024 * 1024

def member_limit(name):
    return BUNDLED_MAX if name == BUNDLED_RUNTIME else 900000
DISK_RESERVE = 16 * 1024 * 1024

class UpdateError(Exception):pass

def preflight_storage(web, data, archive_size):
    """Estimate peak additional space per filesystem before staging.

    This is a conservative budget, not a reservation against other writers.
    """
    budgets = {}
    def add(path, amount):
        path = pathlib.Path(path)
        while not path.exists():
            if path == path.parent: raise UpdateError('Filesystem aggiornamento non disponibile')
            path = path.parent
        device = path.stat().st_dev
        prior = budgets.get(device, (path, 0))
        budgets[device] = (prior[0], prior[1] + amount)
    add(RELEASE_BASE, 2 * sum(len(v) + 4096 for v in data.values()))
    add(ROOT / 'packages', archive_size + 4096)
    for name, dest in {**RUNTIME, 'loader/iptables-manager.php': web}.items():
        old = dest.stat().st_size if dest.exists() else 0
        add(dest.parent, len(data[name]) + 4096)
        add(STATE, old + 4096)
    for path, needed in budgets.values():
        if shutil.disk_usage(path).free < needed + DISK_RESERVE:
            raise UpdateError('Spazio insufficiente per aggiornamento e recovery: ' + str(path))


def check_dir(path,create=False):
    if path.is_symlink():raise UpdateError('Directory simbolica non autorizzata')
    if create and not path.exists():
        path.mkdir(mode=0o755,parents=True)
        path.chmod(0o755)
    if not path.is_dir():raise UpdateError('Directory richiesta non disponibile')
    st=path.stat()
    if st.st_uid!=0 or st.st_mode & 0o022:raise UpdateError('Directory non protetta da root: '+str(path))


def shared_transport():
    import importlib.util
    module=pathlib.Path(__file__).resolve().with_name('command_transport.py')
    cached=getattr(shared_transport,'_module',None)
    if cached is None:
        spec=importlib.util.spec_from_file_location('_iptm_native_transport',module)
        cached=importlib.util.module_from_spec(spec);spec.loader.exec_module(cached)
        shared_transport._module=cached
    return cached

@contextlib.contextmanager
def software_lock(path=None):
    path=pathlib.Path(path or '/run/iptm-software-update.lock')
    check_dir(path.parent)
    try:fd=shared_transport().acquire_domain_lock(path,nonblocking=True)
    except (BlockingIOError,ValueError) as exc:raise UpdateError('Lock software occupato o non protetto') from exc
    try:yield
    finally:os.close(fd)


def read_verified_archive(path,sha):
    if sha is not None and not re.fullmatch(r'[a-f0-9]{64}',sha):raise UpdateError('SHA-256 non valido')
    # Hash and parse the same bounded immutable snapshot. Never reopen a
    # pathname after verification (upload replacement / concurrent rename).
    fd=os.open(path,os.O_RDONLY|os.O_NOFOLLOW|os.O_NONBLOCK|os.O_CLOEXEC)
    try:
        meta=os.fstat(fd)
        if not stat.S_ISREG(meta.st_mode) or meta.st_nlink!=1 or not 1<=meta.st_size<=LOCAL_ARCHIVE_LIMIT:
            raise UpdateError('Archivio non regolare o dimensione eccessiva')
        with os.fdopen(fd,'rb',closefd=False) as f:archive=f.read(LOCAL_ARCHIVE_LIMIT+1)
        end=os.fstat(fd)
        if len(archive)!=meta.st_size or (meta.st_mtime_ns,meta.st_ctime_ns,meta.st_nlink)!=(end.st_mtime_ns,end.st_ctime_ns,end.st_nlink):
            raise UpdateError('Archivio modificato durante la lettura')
    finally:os.close(fd)
    if len(archive)>LOCAL_ARCHIVE_LIMIT or (sha is not None and hashlib.sha256(archive).hexdigest()!=sha):
        raise UpdateError('Hash archivio differente o dimensione eccessiva')
    return archive


def pin_web_upload(source, destination, sha):
    """Copy the exact authorised web ZIP, never follow or unlink a web path.

    This is called by self-update with a generated name and a root-private
    mktemp directory. The old cp command could follow a replaced ancestor or
    block on a FIFO and could consume unlimited disk before checking size.
    """
    import pwd

    if os.geteuid() != 0:
        raise UpdateError('Copia aggiornamento richiede root')
    source, destination = pathlib.Path(source), pathlib.Path(destination)
    if (not source.is_absolute() or '..' in source.parts or source.parent.name != 'update' or
            not re.fullmatch(r'package-[a-f0-9]{32}\.zip', source.name) or
            not destination.is_absolute() or '..' in destination.parts or destination.name != 'package.zip' or
            not isinstance(sha, str) or not re.fullmatch(r'[a-f0-9]{64}', sha)):
        raise UpdateError('Percorsi copia aggiornamento non validi')
    check_dir(destination.parent)
    if destination.parent.stat().st_mode & 0o077:
        raise UpdateError('Directory copia aggiornamento non privata')
    uid = pwd.getpwnam(web_user()).pw_uid
    data = read_regular(source, owner=uid, private=True, limit=WEB_ARCHIVE_LIMIT, parent_owners={uid,0})
    if hashlib.sha256(data).hexdigest() != sha:
        raise UpdateError('SHA-256 del pacchetto diverso da quello autorizzato')
    shared_transport().durable_replace(destination, data, mode=0o600, create_only=True)


def receive_web_archive(stream, length):
    if not isinstance(length,str) or not re.fullmatch(r'[1-9][0-9]{2,6}',length) or int(length)>WEB_ARCHIVE_LIMIT:
        raise UpdateError('Dimensione ZIP non valida')
    raw=stream.read(int(length)+1)
    if len(raw)!=int(length) or not raw.startswith(b'PK\x03\x04'):
        raise UpdateError('Trasferimento ZIP incompleto o non valido')
    return raw

def parse_package(path,sha):
    return parse_archive(read_verified_archive(path,sha))

def parse_archive(archive):
    with zipfile.ZipFile(io.BytesIO(archive),'r') as z:
        infos=z.infolist()
        names=[x.filename for x in infos]
        extras = {BUNDLED_RUNTIME, BUNDLED_NOTICES}.intersection(names)
        if extras and extras != {BUNDLED_RUNTIME, BUNDLED_NOTICES}:raise UpdateError("Runtime Atom o licenze mancanti")
        if len(names)>128+len(extras) or len(names)<len(REQUIRED)+1 or len(set(names))!=len(names):raise UpdateError('Membri ZIP mancanti o duplicati')
        if 'native-manifest.json' not in names:raise UpdateError('Archivio non native')
        total=0; ordinary=0
        for info in infos:
            name=info.filename
            if info.orig_filename != name or info.compress_type not in (zipfile.ZIP_STORED,zipfile.ZIP_DEFLATED):
                raise UpdateError('Nome o compressione ZIP non supportati')
            if (name!='native-manifest.json' and not PATH_RX.fullmatch(name)) or info.is_dir() or info.flag_bits&1:
                raise UpdateError('Percorso archivio non consentito: '+name)
            if (info.external_attr>>16)&0o170000 not in (0,stat.S_IFREG):
                raise UpdateError('File non regolare nello ZIP')
            if info.file_size>member_limit(name) or info.file_size<1:raise UpdateError('Dimensione membro non valida')
            total+=info.file_size
            if name not in extras:ordinary+=info.file_size
            if ordinary>EXPANDED_LIMIT or total>EXPANDED_LIMIT+sum(member_limit(n) for n in extras):raise UpdateError('Archivio espanso eccessivo')
        if z.testzip() is not None:raise UpdateError('CRC archivio non valido')
        manifest=strict_loads(z.read('native-manifest.json'))
        if not isinstance(manifest,dict) or set(manifest)!= {'format','schema','version','sha256'} or manifest['format']!='iptm-native' or (type(manifest['schema']) is not int or manifest['schema']!=1) or not isinstance(manifest['sha256'],dict):
            raise UpdateError('Manifest native non valido')
        version=manifest['version']
        if not isinstance(version,str) or not VERSION_RX.fullmatch(version):raise UpdateError('Versione nativa non valida')
        digests=manifest['sha256']
        if set(digests)!=set(names)-{'native-manifest.json'} or not REQUIRED.issubset(digests) or len([k for k in digests if k.startswith('modules/')])!=43 or not any(k.startswith('actions/') for k in digests):
            raise UpdateError('Manifest dei moduli incompleto')
        data={}
        for name,expected in digests.items():
            if not isinstance(expected,str) or not re.fullmatch(r'[a-f0-9]{64}',expected):raise UpdateError('Digest membro non valido')
            content=z.read(name)
            if hashlib.sha256(content).hexdigest()!=expected:raise UpdateError('Hash non valido: '+name)
            data[name]=content
        if extras:
            if tuple(map(int,version.split('.'))) < (7,0,13):raise UpdateError('Release non abilitata al runtime incorporato')
            binary=data[BUNDLED_RUNTIME]
            if len(binary)<64 or binary[:6]!=b'\x7fELF\x02\x01' or binary[18:20]!=b'\x3e\x00' or binary[16:18] not in (b'\x02\x00',b'\x03\x00'):
                raise UpdateError('Runtime Atom ELF amd64 non valido')
            try:data[BUNDLED_NOTICES].decode('utf-8')
            except UnicodeError:raise UpdateError('Licenze runtime non valide') from None
        loader=data['loader/iptables-manager.php'].decode('utf-8')
        helper=data['runtime/iptm-helper'].decode('utf-8')
        required_modules=set(re.findall(r'modules/[0-9]{2}_[a-z0-9_]+\.php',loader))
        if required_modules!={k for k in data if k.startswith('modules/')}: raise UpdateError('Moduli diversi dal loader')
        if tuple(map(int,version.split('.'))) >= (5,38,0):
            actions=set(re.findall(r'actions/[a-z_]+\.php',loader))
            if actions!={k for k in data if k.startswith('actions/')}:raise UpdateError('Controller diversi dal loader')
        if ("APP_VERSION = '"+version+"'" not in loader or
            not re.search(r'(?m)^# iptm-helper v'+re.escape(version)+r'(?:\s|$)',helper)):raise UpdateError('Versioni incoerenti in loader/helper')
        bootstrap=data.get('modules/00_bootstrap.php',b'').decode('utf-8')
        if not re.search(r"(?m)^const APP_VERSION = '"+re.escape(version)+r"';\s*$",bootstrap):raise UpdateError('Versione applicazione incoerente')
        if tuple(map(int,version.split('.'))) >= (6,0,22):
            app_build=re.search(r"(?m)^const APP_BUILD = '([^']+)';\s*$",bootstrap)
            helper_build=re.search(r'(?m)^# iptm-helper v[^ ]+ \(build ([^ )]+)\)',helper)
            if not app_build or not helper_build or app_build.group(1)!=helper_build.group(1):raise UpdateError('Build applicazione/helper incoerente')
            if not all(name in data for name in ('assets/app.css','extensions/native_update.py','extensions/command_transport.py')):raise UpdateError('Componenti essenziali assenti')
        if '/web/releases/'+version not in loader:raise UpdateError('Loader native non punta alla propria release')
        return version,data


def run_check(cmd,timeout=40):
    result=subprocess.run(cmd,stdin=subprocess.DEVNULL,stdout=subprocess.PIPE,stderr=subprocess.PIPE,timeout=timeout)
    if result.returncode:
        raise UpdateError('Verifica non superata: '+pathlib.Path(cmd[0]).name+' ('+str(result.returncode)+')')


def validate_python_source(path):
    """Compile Python without writing orphan __pycache__ into the staged release.

    A former subprocess call to `python -m py_compile` left compiled files in
    staged extensions which were then moved into the immutable release without
    being covered by its manifest.
    """
    try:
        with tokenize.open(path) as source:
            compile(source.read(), str(path), 'exec', dont_inherit=True)
    except (SyntaxError, UnicodeError, OSError) as exc:
        raise UpdateError('Sintassi Python non valida: '+path.name+' ('+type(exc).__name__+')') from exc


def put_file(path,content,mode):
    check_dir(path.parent)
    shared_transport().durable_replace(path,content,mode=mode)


LIGHTTPD_SITE = pathlib.Path('/etc/iptm-lighttpd/lighttpd.conf')
TLS_STATE = pathlib.Path('/var/lib/iptm-https')
TLS_DROPIN = '95-iptm-https.conf'
TLS_UNIT = pathlib.Path('/etc/systemd/system/iptm-https.service')
TLS_CGI = b'''#!/bin/sh
exec /usr/bin/php-cgi -d upload_max_filesize=8M -d post_max_size=12M -d max_execution_time=1500 -d max_input_time=120 -d memory_limit=256M -d display_errors=Off -d log_errors=On
'''


def web_user():
    return 'iptm-web' if LIGHTTPD_SITE.is_file() else 'www-data'


def lighttpd_layout():
    if LIGHTTPD_SITE.is_file():
        return LIGHTTPD_SITE, 'iptm-lighttpd.service'
    return pathlib.Path('/etc/lighttpd/lighttpd.conf'), 'lighttpd.service'


def managed_unit(path, template):
    """Return whether the exact managed unit exists; reject overrides and aliases."""
    check_dir(path.parent)
    props = subprocess.run(['systemctl','show',path.name,'--all','-p','FragmentPath','-p','DropInPaths',
                            '-p','LoadState'],capture_output=True,timeout=10,text=True)
    actual = dict(line.split('=',1) for line in props.stdout.splitlines() if '=' in line)
    if props.returncode and not (props.returncode==4 and actual.get('LoadState')=='not-found'):
        raise UpdateError('Impossibile verificare l’unità: '+path.name)
    if (actual.get('DropInPaths')!='' or actual.get('FragmentPath') not in ('',str(path))
            or actual.get('LoadState') not in ('loaded','not-found')
            or os.path.lexists(path.with_name(path.name+'.d'))):
        raise UpdateError('Unità personalizzata: verificare '+path.name)
    if os.path.lexists(path):
        if template is None or read_regular(path,owner=0,limit=16384)!=template:
            raise UpdateError('Conservo l’unità esistente: '+path.name)
        return True
    if actual['LoadState']!='not-found':
        raise UpdateError('Unità in conflitto: '+path.name)
    return False


def tls_parameters(opts):
    allowed = {'hostname','bind','port','mode','cert_path','key_path','web'}
    if type(opts) is not dict or set(opts)-allowed:
        raise UpdateError('Parametri HTTPS non validi')
    addr = ipaddress.IPv4Address(str(opts.get('bind','127.0.0.1')))
    nets = ('127.0.0.1/32','10.0.0.0/8','192.168.0.0/16','172.16.0.0/12','100.64.0.0/10')
    if not any(addr in ipaddress.ip_network(n) for n in nets):
        raise UpdateError('HTTPS richiede un indirizzo IPv4 di gestione esplicito')
    host = opts.get('hostname','')
    port = opts.get('port',443)
    if (type(host) is not str or len(host)>253 or not all(
            re.fullmatch(r'[A-Za-z0-9](?:[A-Za-z0-9-]{0,61}[A-Za-z0-9])?',label) for label in host.split('.'))):
        raise UpdateError('Nome del certificato non valido')
    if type(port) is not int or (port!=443 and not 1024<=port<=65535):
        raise UpdateError('Porta HTTPS non valida')
    web = opts.get('web','')
    if type(web) is not str or not re.fullmatch(r'/var/www/(?:[a-zA-Z0-9_-]+/)*iptables-manager\.php',web):
        raise UpdateError('Percorso del pannello non supportato')
    mode = opts.get('mode','self-signed')
    if mode not in ('self-signed','existing-cert'):
        raise UpdateError('Modalità del certificato non valida')
    params = dict(hostname=host, bind=str(addr), port=port, mode=mode, web=web)
    if mode=='existing-cert':
        for field,folder in (('cert_path','certs'),('key_path','private')):
            value = opts.get(field,'')
            if type(value) is not str or not re.fullmatch(r'/etc/ssl/'+folder+r'/[A-Za-z0-9_-][A-Za-z0-9._-]{0,180}',value):
                raise UpdateError('Usare un file regolare in /etc/ssl/'+folder+'/')
            params[field] = value
    return params


def tls_handler(main, parsed):
    if main==LIGHTTPD_SITE:
        wrapper=main.parent/'php-cgi'
        if not read_regular(wrapper,owner=0,limit=4096) or not os.access(wrapper,os.X_OK):
            raise UpdateError('Wrapper PHP dedicato mancante')
        return 'cgi',str(wrapper)
    # Reuse only an unambiguous Debian PHP-FPM socket already used by lighttpd.
    # Do not import arbitrary vhost directives or an administrator's shell commands.
    sockets=set(re.findall(rb'"((?:/var)?/run/php/php(?:[0-9]+\.[0-9]+)?-fpm\.sock)"',parsed))
    if b'mod_fastcgi' in parsed and sockets:
        paths={pathlib.Path(name.decode()).resolve(strict=True) for name in sockets}
        if len(paths)!=1:
            raise UpdateError('Più pool PHP-FPM: configurazione manuale richiesta')
        path=paths.pop()
        if (not re.fullmatch(r'/run/php/php[0-9]+\.[0-9]+-fpm\.sock',str(path))
                or not stat.S_ISSOCK(path.lstat().st_mode)):
            raise UpdateError('Socket PHP-FPM non riconosciuto')
        return 'fastcgi',str(path)
    if not os.access('/usr/bin/php-cgi',os.X_OK):
        raise UpdateError('Serve php-cgi oppure un socket PHP-FPM Debian riconoscibile')
    return 'cgi',str(TLS_STATE/'php-cgi')


def tls_snippet(params, cert, key, handler):
    module,endpoint=handler
    php=(f'cgi.assign = ( ".php" => "{endpoint}" )' if module=='cgi' else
         f'fastcgi.server = ( ".php" => (( "socket" => "{endpoint}", "broken-scriptfilename" => "enable" )) )')
    # A separate process can read a root-only key at startup, without reloading
    # the existing unprivileged HTTP process or inheriting unrelated virtual hosts.
    return f'''# IPTM HTTPS {params['bind']}:{params['port']}
server.modules = ( "mod_access", "mod_openssl", "mod_{module}" )
server.document-root = "{pathlib.Path(params['web']).parent}"
server.username = "{web_user()}"
server.groupname = "{web_user()}"
server.bind = "{params['bind']}"
server.port = {params['port']}
server.max-request-size = 12288
server.max-read-idle = 120
server.max-write-idle = 1500
server.follow-symlink = "disable"
static-file.exclude-extensions = ( ".php" )
{php}
ssl.engine = "enable"
ssl.pemfile = "{cert}"
ssl.privkey = "{key}"
ssl.openssl.ssl-conf-cmd = ( "MinProtocol" => "TLSv1.2" )
$HTTP["url"] != "/iptables-manager.php" {{
    url.access-deny = ( "" )
}}
'''


def tls_unit(config):
    return f'''[Unit]
Description=IPTM isolated HTTPS
After=network-online.target iptm-update-recover.service
Wants=network-online.target
[Service]
Type=simple
ExecStartPre=/usr/sbin/lighttpd -tt -f {config}
ExecStart=/usr/sbin/lighttpd -D -f {config}
Restart=on-failure
RestartSec=5
[Install]
WantedBy=multi-user.target
'''.encode()


def tls_systemctl(*args):
    return subprocess.run(['systemctl',*args],capture_output=True,timeout=30,check=True)


def tls_status():
    main, service = lighttpd_layout()
    installed = main.is_file() and bool(shutil.which('lighttpd'))
    active = False
    if installed:
        active = subprocess.run(['systemctl','is-active','--quiet',service],
                                capture_output=True,timeout=5).returncode == 0
    pending = shared_transport().read_private_json(TLS_STATE/'active.json',limit=16384)
    return {'ok':True, 'lighttpd_installed':installed, 'lighttpd_active':active,
            'service':service, 'config':str(main),
            'mod_openssl_available':pathlib.Path('/usr/lib/lighttpd/mod_openssl.so').is_file(),
            'iptm_https_enabled':bool(pending) and TLS_UNIT.is_file() and subprocess.run(
                ['systemctl','is-active','--quiet',TLS_UNIT.name],capture_output=True,timeout=5).returncode==0,
            'backups':[pending['backup_id']] if pending else [],
            'bind':pending['params']['bind'] if pending else None,
            'port':pending['params']['port'] if pending else None}


def tls_test(main, service):
    if subprocess.run(['lighttpd','-tt','-f',str(main)], capture_output=True, timeout=20).returncode:
        raise UpdateError('Verifica lighttpd -tt fallita; controlla journalctl -u '+service)


def tls_config_snapshot(main):
    # -p includes the PID of the config test itself. Fix its working directory
    # and remove only this volatile integer, retaining all expanded directives.
    output = subprocess.run(['lighttpd','-p','-f',str(main)],capture_output=True,timeout=15,
                            check=True,cwd='/').stdout
    return re.sub(rb'(?m)^([ \t]*var\.PID[ \t]*=[ \t]*)[0-9]+([ \t]*)$',rb'\g<1>0\2',output)


def tls_preview(options, stamp=None, token=None):
    p = tls_parameters(options)
    main, service = lighttpd_layout()
    for directory in (main.parent,pathlib.Path(p['web']).parent):
        check_dir(directory)
    if os.path.lexists(TLS_STATE/'active.json') or managed_unit(TLS_UNIT,None):
        raise UpdateError('Configurazione HTTPS esistente: nessuna sovrascrittura. Verificare lo stato o ripristinare il backup.')
    loader = read_regular(pathlib.Path(p['web']),owner=0,limit=900000)
    version = re.search(rb"APP_VERSION\s*=\s*'([0-9.]+)'",loader)
    if not version or not VERSION_RX.fullmatch(version[1].decode()) or b'IPTM_RELEASE_DIR' not in loader:
        raise UpdateError('Entrypoint IPTM non riconosciuto')
    asset = RELEASE_BASE/version[1].decode()/'assets/app.css'
    css_digest = hashlib.sha256(read_regular(asset,owner=0,limit=1048576)).hexdigest()
    status = tls_status()
    if not status['lighttpd_active'] or not status['mod_openssl_available']:
        raise UpdateError('Servono lighttpd attivo e il pacchetto lighttpd-mod-openssl')
    tls_test(main,service)
    parsed = tls_config_snapshot(main)
    handler = tls_handler(main,parsed)
    if handler[1]==str(TLS_STATE/'php-cgi') and os.path.lexists(TLS_STATE/'php-cgi'):
        if read_regular(TLS_STATE/'php-cgi',owner=0,limit=4096)!=TLS_CGI:
            raise UpdateError('Wrapper HTTPS personalizzato: verifica manuale richiesta')
    with socket.socket() as test:
        test.bind((p['bind'],p['port']))
    token = token or time.strftime('%Y%m%d-%H%M%S',time.gmtime())+'-'+os.urandom(3).hex()
    folder = TLS_STATE/'backups'/token
    cert,key = folder/'cert.pem',folder/'key.pem'
    cert_digest = ''
    if p['mode']=='existing-cert':
        cert,key = pathlib.Path(p['cert_path']),pathlib.Path(p['key_path'])
        check_dir(cert.parent)
        # Debian's /etc/ssl/private may be group-traversable, never group-writable.
        check_dir(key.parent)
        cert_digest = hashlib.sha256(read_regular(cert,owner=0,limit=131072)).hexdigest()
        read_regular(key,owner=0,private=True,limit=32768)
    plan = {'created_at':int(time.time()) if stamp is None else stamp, 'backup_id':token,
            'params':p,'service':service,'config':str(main),'dropin':str(folder/TLS_DROPIN),
            'main_sha256':hashlib.sha256(parsed).hexdigest(),'cert_sha256':cert_digest,'asset_sha256':css_digest,
            'php':handler[1],'snippet':tls_snippet(p,cert,key,handler)}
    plan['sha256'] = hashlib.sha256(json.dumps(plan,sort_keys=True,separators=(',',':')).encode('ascii')).hexdigest()
    return plan


def tls_keypair(folder, params):
    cert, key = folder/'cert.pem', folder/'key.pem'
    name = params['hostname']
    sans = 'IP:'+params['bind']
    if name != params['bind']:
        try:
            ipaddress.ip_address(name)
        except ValueError:
            sans += ',DNS:'+name
        else:
            raise UpdateError('Un CN numerico deve coincidere con il bind')
    subprocess.run(['openssl','req','-x509','-newkey','ec','-pkeyopt','ec_paramgen_curve:prime256v1',
                    '-nodes','-days','365','-subj','/CN='+name,'-addext','subjectAltName='+sans,
                    '-keyout',str(key),'-out',str(cert)],stdin=subprocess.DEVNULL,
                   capture_output=True,timeout=30,check=True)
    key.chmod(0o600)
    cert.chmod(0o644)


def tls_probe(plan):
    p = plan['params']
    cert = pathlib.Path(p['cert_path']) if 'cert_path' in p else TLS_STATE/'backups'/plan['backup_id']/'cert.pem'
    ctx = ssl.create_default_context(cafile=str(cert))
    ctx.minimum_version = ssl.TLSVersion.TLSv1_2
    ctx.verify_flags |= ssl.VERIFY_X509_PARTIAL_CHAIN
    for attempt in range(8):
        try:
            with socket.create_connection((p['bind'],p['port']),timeout=2) as raw:
                with ctx.wrap_socket(raw,server_hostname=p['hostname']) as tls:
                    fingerprint=hashlib.sha256(tls.getpeercert(binary_form=True)).hexdigest()
                    tls.sendall(('GET /iptables-manager.php?iptm_asset=app.css HTTP/1.1\r\nHost: '+
                                 p['hostname']+'\r\nConnection: close\r\nAccept-Encoding: identity\r\n\r\n').encode('ascii'))
                    with http.client.HTTPResponse(tls) as response:
                        response.begin()
                        if response.status!=200 or hashlib.sha256(response.read(1048577)).hexdigest()!=plan['asset_sha256']:
                            raise UpdateError('Verifica del gestore PHP su HTTPS fallita')
                    return fingerprint
        except (ConnectionError,TimeoutError):
            if attempt==7:raise
            time.sleep(0.25)


def tls_restore(token):
    transport = shared_transport()
    pending = TLS_STATE/'active.json'
    plan = transport.read_private_json(pending,limit=16384)
    if not plan or token!=plan['backup_id'] or not re.fullmatch('[0-9]{8}-[0-9]{6}-[a-f0-9]{6}',token):
        raise UpdateError('Backup HTTPS non attivo')
    config = TLS_STATE/'backups'/token/TLS_DROPIN
    if str(config)!=plan['dropin'] or read_regular(config,owner=0,limit=8192)!=plan['snippet'].encode():
        raise UpdateError('Configurazione modificata esternamente: richiesta verifica manuale')
    if managed_unit(TLS_UNIT,tls_unit(config)):
        tls_systemctl('disable','--now',TLS_UNIT.name)
        transport.durable_unlink(TLS_UNIT)
        tls_systemctl('daemon-reload')
    transport.durable_unlink(pending)
    return {'ok':True,'rolled_back_to':token}


def tls_apply(digest):
    transport = shared_transport()
    plan = transport.read_private_json(TLS_STATE/'plan.json',limit=16384)
    if (not plan or plan['sha256']!=digest or not 0<=time.time()-plan['created_at']<=900 or
            tls_preview(plan['params'],plan['created_at'],plan['backup_id'])!=plan):
        raise UpdateError('Anteprima HTTPS cambiata o scaduta')
    token, p = plan['backup_id'], plan['params']
    folder = TLS_STATE/'backups'/token
    check_dir(folder.parent,create=True)
    folder.mkdir(mode=0o700)
    put_file(folder/'before.json',canonical_json({'unit':None,'plan':plan}),0o600)
    if p['mode']=='self-signed':
        tls_keypair(folder,p)
    if plan['php']==str(TLS_STATE/'php-cgi') and not os.path.lexists(TLS_STATE/'php-cgi'):
        transport.durable_replace(TLS_STATE/'php-cgi',TLS_CGI,mode=0o755,create_only=True)
    config=folder/TLS_DROPIN
    transport.durable_replace(config,plan['snippet'].encode(),mode=0o600,create_only=True)
    tls_test(config,TLS_UNIT.name)
    transport.durable_unlink(TLS_STATE/'plan.json')
    transport.durable_replace(TLS_STATE/'active.json',canonical_json(plan),create_only=True)
    try:
        transport.durable_replace(TLS_UNIT,tls_unit(config),mode=0o644,create_only=True)
        tls_systemctl('daemon-reload')
        if not managed_unit(TLS_UNIT,tls_unit(config)):
            raise UpdateError('Unità HTTPS non caricata')
        tls_systemctl('start',TLS_UNIT.name)
        fingerprint = tls_probe(plan)
        tls_systemctl('is-active','--quiet',TLS_UNIT.name)
        tls_systemctl('enable',TLS_UNIT.name)
    except Exception as exc:
        try:tls_restore(token)
        except Exception as failed:
            raise UpdateError('Rollback HTTPS incompleto: controlla '+token+' e '+TLS_UNIT.name) from failed
        raise UpdateError('HTTPS annullato, configurazione ripristinata: '+str(exc)[:160]) from exc
    return {'ok':True, 'backup_id':token,'bind':p['bind'],'port':p['port'],'fingerprint':fingerprint}


def lighttpd_command(args):
    if args==['status']:return tls_status()
    with software_lock():
        check_dir(TLS_STATE,create=True)
        if args==['plan']:
            data = sys.stdin.buffer.read(8193)
            if len(data)>8192:raise UpdateError('Opzioni HTTPS troppo grandi')
            plan = tls_preview(strict_loads(data))
            shared_transport().durable_json(TLS_STATE/'plan.json',plan)
            return {'ok':True,'plan':plan}
        if len(args)==2 and args[0]=='apply' and re.fullmatch('[a-f0-9]{64}',args[1]):
            return tls_apply(args[1])
        if len(args)==2 and args[0]=='rollback' and re.fullmatch('[0-9]{8}-[0-9]{6}-[a-f0-9]{6}',args[1]):
            return tls_restore(args[1])
    raise UpdateError('Operazione HTTPS non valida')


def checked_recovery(args):
    if not RECOVERY.is_file() or RECOVERY.is_symlink() or RECOVERY.stat().st_uid!=0 or RECOVERY.stat().st_mode&0o022:
        raise UpdateError('Recovery agent root non disponibile; aggiornamento non iniziato')
    run_check(['/usr/bin/python3',str(RECOVERY),'update-recovery',*args],timeout=90)


def verified_confirmed_qos(profile):
    """Read-only preflight: never stop an existing confirmed shaper during staging."""
    old=profile.get('version')
    if not isinstance(old,str) or not VERSION_RX.fullmatch(old):return False
    engine=RELEASE_BASE/old/'extensions/qos_engine.py'
    unit=pathlib.Path('/etc/systemd/system/iptm-qos-watchdog.service')
    if not engine.is_file() or engine.is_symlink() or engine.stat().st_uid:return False
    if not unit.is_file() or unit.is_symlink() or f'/web/releases/{old}/extensions/qos_engine.py watchdog' not in unit.read_text():return False
    try:
        check=subprocess.run(['/usr/bin/python3','-B',str(engine),'status'],
                             capture_output=True,text=True,timeout=20)
        if check.returncode:return False
        data=strict_loads(check.stdout)
        if data.get('state')!='confirmed' or data.get('verified') is not True or data.get('interface')!=profile.get('interface'):return False
        adaptive=pathlib.Path('/var/lib/iptm-qos-engine/adaptive.json')
        if adaptive.exists():
            if adaptive.is_symlink() or not adaptive.is_file() or adaptive.stat().st_uid or adaptive.stat().st_mode&0o077:return False
            if strict_loads(read_regular(adaptive,owner=0,private=True,limit=1024*1024)).get('trial') is not None:return False
        return True
    except (OSError,ValueError,subprocess.TimeoutExpired):return False

def web_configuration():
    config=pathlib.Path('/etc/iptables-manager.web.json')
    data_dir='/var/lib/iptables-manager'
    raw=None
    if config.exists() or config.is_symlink():
        if config.is_symlink() or not config.is_file() or config.stat().st_uid!=0 or config.stat().st_mode&0o022:
            raise UpdateError('Configurazione web non protetta')
        try:

            raw=read_regular(config,owner=0,limit=65536)
            cfg=strict_loads(raw)
        except (OSError,ValueError) as exc: raise UpdateError('Configurazione web non valida') from exc
        if not isinstance(cfg,dict): raise UpdateError('Configurazione web non valida')
        data_dir=cfg.get('DATA_DIR',data_dir)
        if not isinstance(data_dir,str) or not re.fullmatch(r'/[A-Za-z0-9._/-]{1,200}',data_dir) or '..' in pathlib.Path(data_dir).parts:
            raise UpdateError('DATA_DIR non valida')
    return pathlib.Path(data_dir), hashlib.sha256(raw).digest() if raw is not None else None


def configuration_snapshot(data_dir: pathlib.Path) -> dict[str, bytes | None]:
    """Keep only digests in memory; no credentials or user data in recovery logs."""
    files = {
        'settings.json': 2097152, 'settings-v6.json': 2097152, 'settings.state': 64,
        'users.json': 2097152, 'auth.json': 2097152,
        'draft.rules': 4194304, 'draft6.rules': 4194304,
    }
    if not data_dir.is_dir() or data_dir.is_symlink():
        raise UpdateError('Directory dati IPTM non disponibile')
    journal = data_dir / 'configuration-stage.journal'
    if os.path.lexists(journal):
        raise UpdateError('Recuperare la transazione di configurazione prima di aggiornare')
    result = {}
    for name, limit in files.items():
        try:
            raw = read_regular(data_dir / name, limit=limit, allow_empty=name.endswith('.rules'))
            if name.endswith('.json') and not isinstance(strict_loads(raw), dict):
                raise ValueError('Oggetto JSON richiesto')
            result[name] = hashlib.sha256(raw).digest()
        except FileNotFoundError:
            result[name] = None
        except (OSError, ValueError) as exc:
            raise UpdateError('Archivio IPTM non verificabile: ' + name) from exc
    if os.path.lexists(journal):
        raise UpdateError('Transazione di configurazione in corso')
    return result


def verify_configuration(data_dir: pathlib.Path, before: dict[str, bytes | None]) -> None:
    after = configuration_snapshot(data_dir)
    for name, digest in before.items():
        if digest != after[name]:
            raise UpdateError('Configurazione cambiata durante l’aggiornamento: ' + name)


def preflight_network_transactions(target_version):
    """Reject unsafe upgrades BEFORE swapping the loader/helper or watchdog.

    Confirmed CAKE is owned by a specific immutable engine version. Migrating
    the watchdog while its kernel topology is live would orphan its rollback.
    """
    data_dir, _ = web_configuration()
    for pending_path in (pathlib.Path(data_dir)/'pending.json',pathlib.Path('/var/lib/iptm/ipv6-control/pending.json')):
        if pending_path.exists() or pending_path.is_symlink():
            raise UpdateError('Transazione firewall/IPv6 pendente: '+str(pending_path))
    # DNS Guard uses a fixed BACKUP path independently of web DATA_DIR.
    for dns_pending in {pathlib.Path(data_dir)/'backups/dns-guard/pending.json', pathlib.Path('/var/lib/iptables-manager/backups/dns-guard/pending.json')}:
        if dns_pending.exists() or dns_pending.is_symlink():
            raise UpdateError('Transazione DNSCrypt pendente: confermare o ripristinare prima dell’aggiornamento')
    dns_backups=pathlib.Path(data_dir)/'backups'
    if dns_backups.is_dir():
        for folder in dns_backups.glob('dns-import-*'):
            journal=folder/'restore-journal.json'
            if not journal.exists() and not journal.is_symlink():continue
            try:state=shared_transport().read_private_json(journal,limit=1024*1024)
            except (OSError,ValueError) as exc:raise UpdateError('Journal import DNS non verificabile: '+str(journal)) from exc
            if not state or state.get('state') not in ('completed','recovered'):
                raise UpdateError('Import DNS incompleto: recuperare prima dell’aggiornamento')
    candidates = (
        '/var/lib/iptm-qos-engine/unshaped-calibration.json',
        '/var/lib/iptm-qos-engine/active.json',
        '/var/lib/iptm-sqm-uplink/state.json',
        '/var/lib/iptm-sqm-reconcile/state.json',
        '/var/lib/iptm-nm-editor/trial.json',
        '/var/lib/iptm-network-runtime/transaction.json',
    )
    for raw in candidates:
        p=pathlib.Path(raw)
        if not p.exists() and not p.is_symlink(): continue
        if p.is_symlink() or not p.is_file() or p.stat().st_uid!=0 or p.stat().st_mode & 0o077:
            raise UpdateError('Journal rete non protetto: '+raw)
        try:

            doc=strict_loads(read_regular(p,owner=0,private=True,limit=1024*1024))
        except (OSError,ValueError,UnicodeError) as _cause256:raise UpdateError('Journal rete non valido: '+raw) from _cause256
        if not isinstance(doc,dict):raise UpdateError('Journal rete non valido: '+raw)
        if raw.endswith('/unshaped-calibration.json') and doc.get('state')=='pending':
            raise UpdateError('Calibrazione senza shaping in corso: attendere il ripristino CAKE')
        if journal_blocks_update(doc,target_version,raw):
            raise UpdateError('Transazione rete non migrabile in sicurezza ('+raw+'). Non cancellare qdisc o journal.')

def journal_blocks_update(doc,target_version,raw):
    # A reinstall of the same version is also unsafe during a trial or rollback.
    if not isinstance(doc,dict):return True
    states=[doc[k] for k in ('state','status') if k in doc]
    # Only recognised terminal states are eligible. Conflicting state/status,
    # missing fields, new or malformed journal formats require manual recovery.
    if not states or any(type(v) is not str for v in states) or len(set(states))!=1:return True
    state=states[0]
    if state=='confirmed':
        if doc.get('version')==target_version:return False
        return not (raw.endswith('/iptm-qos-engine/active.json') and doc.get('state')=='confirmed' and verified_confirmed_qos(doc))
    return state not in ('rolled-back','restored','completed','recovered','cancelled')

def quarantine_failed_release(release, web, *, state=STATE, base=RELEASE_BASE):
    """Preserve a failed tree outside releases only after verified recovery.

    Never move an active tree, a symlink, a pending transaction or a tree
    referred to by systemd. Caller must have completed rollback successfully.
    """
    if (state/'pending.json').exists() or (state/'pending.json').is_symlink():
        return 'pending-update'
    if release.is_symlink() or not release.is_dir() or release.parent!=base:
        return 'unsafe-release'
    if not VERSION_RX.fullmatch(release.name):return 'invalid-version'
    try:
        if f'/web/releases/{release.name}/' in web.read_text():return 'loader-references-release'
        for parent in (pathlib.Path('/etc/systemd/system'), pathlib.Path('/etc/cron.d')):
            if not parent.exists():continue
            for f in parent.rglob('*'):
                if not f.is_file() or f.is_symlink() or f.stat().st_size>1048576:continue
                if f'/web/releases/{release.name}/' in f.read_text(errors='replace'):
                    return 'service-references-release'
        check_dir(release)
        # No deletion, preserve exact tree for forensic recovery.
        destination=base/('.failed-'+release.name+'-'+str(time.time_ns()))
        os.replace(release,destination)
        return str(destination)
    except (OSError, UnicodeError, UpdateError) as exc:
        return 'quarantine-skipped: '+str(exc)


WEB_GROUPS = ('modules/', 'actions/', 'assets/', 'extensions/')

def release_matches(root, data, version):
    try:
        check_dir(root)
        if root.stat().st_mode & 0o005 != 0o005: return False
        expected = {k: hashlib.sha256(v).hexdigest() for k,v in data.items() if k.startswith(WEB_GROUPS)}
        manifest = root/'native-manifest.json'
        if manifest.is_symlink() or strict_loads(manifest.read_text()) != {'version':version,'sha256':expected}: return False
        actual = set()
        for path in root.rglob('*'):
            st = path.lstat()
            if path.is_symlink() or st.st_uid != 0 or st.st_mode & 0o022: return False
            if path.is_dir():
                if st.st_mode & 0o005 != 0o005: return False
                continue
            if not path.is_file() or st.st_mode & 0o004 == 0: return False
            actual.add(path.relative_to(root).as_posix())
        if actual != set(expected)|{'native-manifest.json'}: return False
        return all(hashlib.sha256((root/k).read_bytes()).hexdigest()==v for k,v in expected.items())
    except (OSError, ValueError, UpdateError):
        return False

def sync_release_directory(path):
    """Durably publish directory entries, without following symbolic links."""
    fd=shared_transport().open_directory(path)
    try:
        st=os.fstat(fd)
        if st.st_uid!=0 or st.st_mode&0o022:raise UpdateError('Directory release non protetta: '+str(path))
        os.fsync(fd)
    finally:os.close(fd)


def sync_release_tree(root):
    """Fsync regular immutable files and then directories bottom-up.

    Hash validation alone does not ensure the new release survives a power cut.
    Caller holds the software lock and has verified the release manifest.
    """
    check_dir(root)
    dirs=[root]
    for path in root.rglob('*'):
        st=path.lstat()
        if path.is_symlink() or st.st_uid!=0 or st.st_mode&0o022:
            raise UpdateError('Albero release non protetto: '+str(path))
        if stat.S_ISDIR(st.st_mode):dirs.append(path);continue
        if not stat.S_ISREG(st.st_mode) or st.st_nlink!=1:raise UpdateError('File release non regolare: '+str(path))
        fd=os.open(path,os.O_RDONLY|os.O_NOFOLLOW|os.O_NONBLOCK|os.O_CLOEXEC)
        try:
            actual=os.fstat(fd)
            if (actual.st_dev,actual.st_ino,actual.st_ctime_ns)!=(st.st_dev,st.st_ino,st.st_ctime_ns):raise UpdateError('File release cambiato: '+str(path))
            os.fsync(fd)
        finally:os.close(fd)
    for path in sorted(dirs,key=lambda p:len(p.parts),reverse=True):sync_release_directory(path)


def exchange_release(a, b):
    # Linux renameat2 RENAME_EXCHANGE: no missing active directory window.
    import ctypes
    libc=ctypes.CDLL(None,use_errno=True)
    rename=getattr(libc,'renameat2',None)
    if rename is None: raise UpdateError('Scambio atomico non supportato: release precedente conservata')
    rename.argtypes=[ctypes.c_int,ctypes.c_char_p,ctypes.c_int,ctypes.c_char_p,ctypes.c_uint]
    rename.restype=ctypes.c_int
    if rename(-100,os.fsencode(a),-100,os.fsencode(b),2):
        raise OSError(ctypes.get_errno(),'Scambio atomico release fallito')


def check_http_health(url, version, data):
    """Check the real HTTP worker and every shipped public asset, without redirects."""
    import urllib.request, urllib.parse
    q=urllib.parse.urlsplit(url)
    if q.scheme!='http' or q.hostname not in ('127.0.0.1','::1') or q.username or q.password or q.query or q.fragment or not q.path.endswith('/iptables-manager.php'):
        raise UpdateError('URL health HTTP loopback non valida')
    class NoRedirect(urllib.request.HTTPRedirectHandler):
        def redirect_request(self,*a,**k): return None
    opener=urllib.request.build_opener(urllib.request.ProxyHandler({}),NoRedirect())
    with opener.open(url+'?iptm_health=1',timeout=15) as response:
        if response.status!=200 or response.read(256)!=('IPTM_HEALTH '+version).encode():
            raise UpdateError('Health HTTP fallito')
    for name,content in data.items():
        if not name.startswith('assets/') or not name.endswith(('.css','.js')): continue
        with opener.open(url+'?iptm_asset='+urllib.parse.quote(name.split('/')[1]),timeout=15) as response:
            if response.status!=200 or response.read(len(content)+1)!=content:
                raise UpdateError('Asset HTTP non corrispondente: '+name)


def cli_loader_health(web, version):
    """Read-only fallback for installations without a configured HTTP URL.

    Exercises the actual loader as the panel user, without bootstrapping the app or
    touching network state. It is not a PHP-FPM/HTTP health test.
    """
    web=pathlib.Path(web)
    if not web.is_absolute() or '..' in web.parts or web.name!='iptables-manager.php' or web.is_symlink() or not web.is_file():
        raise UpdateError('Loader health non valido')
    if web.stat().st_uid!=0 or web.stat().st_mode&0o022:
        raise UpdateError('Loader health non protetto')
    code='$_GET=["iptm_health"=>"1"];$_SERVER["REMOTE_ADDR"]="127.0.0.1";require $argv[1];'
    result=subprocess.run(['runuser','-u',web_user(),'--','php','-r',code,'--',str(web)],capture_output=True,timeout=20)
    if result.returncode or result.stdout!=('IPTM_HEALTH '+version).encode():
        raise UpdateError('Loader non utilizzabile da '+web_user()+': '+result.stderr.decode(errors='replace')[-300:])
    return 'php-cli-'+web_user()


def legacy_journal_web(state=STATE):
    """Recognize both original v1 and FULL journal layouts, never trust an upload."""
    state=pathlib.Path(state);check_dir(state)
    if state.stat().st_mode&0o077:raise UpdateError('Journal non privato')
    marker=state/'pending.json'
    if marker.is_symlink() or not marker.is_file() or marker.stat().st_uid or marker.stat().st_mode&0o077 or marker.stat().st_size>16*1024*1024:
        raise UpdateError('Journal aggiornamento non protetto')
    obj=strict_loads(marker.read_text())
    if not isinstance(obj,dict):raise UpdateError('Journal non valido')
    if obj.get('format')=='iptm.update.v1' and obj.get('phase')=='pending':
        rows=obj.get('files')
        if not isinstance(rows,list):raise UpdateError('Journal v1 non valido')
        candidates=[row.get('target') for row in rows if isinstance(row,dict) and isinstance(row.get('target'),str) and pathlib.Path(row['target']).name=='iptables-manager.php']
    elif isinstance(obj.get('web'),str) and isinstance(obj.get('files'),dict) and obj['web'] in obj['files']:
        candidates=[obj['web']]
    else:raise UpdateError('Formato journal aggiornamento non riconosciuto')
    if len(candidates)!=1:raise UpdateError('Loader nel journal non univoco')
    web=pathlib.Path(candidates[0])
    if not web.is_absolute() or '..' in web.parts or web.name!='iptables-manager.php' or web.is_symlink():
        raise UpdateError('Loader nel journal non valido')
    check_dir(web.parent)
    return web


def health_for_upgrade(web, version, data, health=None):
    health=pathlib.Path(health or ROOT/'health-url')
    if health.exists() or health.is_symlink():
        if health.is_symlink() or not health.is_file() or health.stat().st_uid or health.stat().st_mode&0o022:
            raise UpdateError('Health URL non protetta')
        check_http_health(health.read_text().strip(),version,data)
        return 'http'
    return cli_loader_health(web,version)


def legacy_precommit_health(version):
    web=legacy_journal_web()
    root=RELEASE_BASE/version
    check_dir(root)
    manifest=root/'native-manifest.json'
    if manifest.is_symlink() or not manifest.is_file() or manifest.stat().st_uid or manifest.stat().st_mode&0o022:
        raise UpdateError('Manifest release non protetto')
    meta=strict_loads(manifest.read_text())
    if meta.get('version')!=version or not isinstance(meta.get('sha256'),dict):raise UpdateError('Manifest release non valido')
    data={}
    for name,digest in meta['sha256'].items():
        if not name.startswith('assets/'):continue
        if not PATH_RX.fullmatch(name):raise UpdateError('Asset non valido')
        p=root/name
        if p.is_symlink() or not p.is_file():raise UpdateError('Asset assente')
        content=p.read_bytes()
        if hashlib.sha256(content).hexdigest()!=digest:raise UpdateError('Asset corrotto')
        data[name]=content
    mode=health_for_upgrade(web,version,data)
    try:
        previous=previous_from_journal(web,STATE)
        if previous:
            put_file(STATE/'release-cleanup-context.json',json.dumps({'current':version,'previous':previous}).encode(),0o600)
    except (OSError,ValueError,UpdateError,TypeError,KeyError):
        pass # no cleanup if exact old endpoint cannot be identified
    return mode


def previous_from_journal(web,state):
    import base64
    j=strict_loads((state/'pending.json').read_text())
    if j.get('format')=='iptm.update.v1':
        rows=[r for r in j['files'] if r.get('target')==str(web) and r.get('present') is True]
        if len(rows)!=1:return None
        row=rows[0];name=row['backup']
        if not re.fullmatch(r'[0-9]{2}\.bak',name):return None
        src=state/'snapshot'/name
        if src.is_symlink() or not src.is_file() or src.stat().st_uid or src.stat().st_size>8*1024*1024:return None
        data=src.read_bytes()
        if hashlib.sha256(data).hexdigest()!=row['sha256']:return None
    else:
        entry=j['files'].get(str(web))
        if not isinstance(entry,list) or len(entry)!=2:return None
        data=base64.b64decode(entry[1],validate=True)
    match=re.search(rb"APP_VERSION\s*=\s*'([0-9.]+)'",data)
    version=match.group(1).decode() if match else None
    return version if version and VERSION_RX.fullmatch(version) else None


def repair_release_modes(root, data, version):
    """Repair only an exact root-owned release; never follow links or alter data."""
    check_dir(root)
    expected={k:hashlib.sha256(v).hexdigest() for k,v in data.items() if k.startswith(WEB_GROUPS)}
    manifest=root/'native-manifest.json'
    if manifest.is_symlink() or not manifest.is_file() or strict_loads(manifest.read_text())!={'version':version,'sha256':expected}: return False
    paths=list(root.rglob('*')); actual=set()
    for p in paths:
        st=p.lstat()
        if p.is_symlink() or st.st_uid!=0 or st.st_mode&0o022: return False
        if p.is_dir(): continue
        if not p.is_file(): return False
        actual.add(p.relative_to(root).as_posix())
    if actual!=set(expected)|{'native-manifest.json'}: return False
    if any(hashlib.sha256((root/k).read_bytes()).hexdigest()!=v for k,v in expected.items()): return False
    for p in [root,*paths]: p.chmod(0o755 if p.is_dir() else 0o644)
    return release_matches(root,data,version)


def migrate(web,archive,sha,force):
    with software_lock():
        return _migrate(web,archive,sha,force)

def preflight_advisor():
    # Browser upload uses multiple independent HTTP requests; no worker unit
    # exists between chunks. Shared software lock prevents a new upload during update.
    upload_dir=pathlib.Path('/var/lib/iptm-advisor-download')
    if os.path.lexists(upload_dir):
        check_dir(upload_dir)
        if any(os.path.lexists(upload_dir/name) for name in ('browser.json','browser.gguf.part')):
            raise UpdateError('Annullare il caricamento GGUF incompleto nella pagina Advisor prima di aggiornare o ripristinare')
    for name in ('iptm-advisor','iptm-advisor-ai','iptm-advisor-llama','iptm-advisor-download'):
        r=subprocess.run(['/usr/bin/systemctl','show',name+'.service','--property=ActiveState,LoadState'],stdout=subprocess.PIPE,stderr=subprocess.DEVNULL,text=True,timeout=5)
        values=dict(line.split('=',1) for line in r.stdout.splitlines() if '=' in line)
        if values.get('ActiveState') not in ('inactive','failed') or (r.returncode and values.get('LoadState')!='not-found'):
            raise UpdateError('Arrestare tutte le attività Advisor prima di aggiornare o ripristinare ('+name+')')

def _migrate(web,archive,sha,force,*,expected_version=None):
    if os.geteuid()!=0:raise UpdateError('Aggiornamento consentito solo a root')
    web=pathlib.Path(web)
    if not web.is_absolute() or not str(web).startswith('/var/www/') or '..' in web.parts or web.name!='iptables-manager.php' or web.is_symlink():
        raise UpdateError('Percorso PHP non autorizzato')
    check_dir(ROOT)
    check_dir(RELEASE_BASE.parent)
    check_dir(RELEASE_BASE)
    check_dir(HELPER.parent)
    check_dir(web.parent)  # must succeed before staging or modifying root workers
    if not web.is_file() or web.stat().st_uid!=0:raise UpdateError('Entrypoint PHP non protetto')
    # Parse, install and cache the same immutable bytes, including for CLI updates.
    snapshot=archive if type(archive) is bytes and sha is None else read_verified_archive(archive,sha)
    version,data=parse_archive(snapshot)
    if expected_version is not None and version != expected_version:
        raise UpdateError('Versione interna diversa da quella del feed')
    old_match=re.search(rb"APP_VERSION\s*=\s*'([0-9.]+)'",web.read_bytes())
    if not old_match:raise UpdateError('Versione installata sconosciuta')
    current=old_match.group(1).decode()
    if not VERSION_RX.fullmatch(current):raise UpdateError('Versione installata malformata')
    current_order=tuple(map(int,current.split('.')))
    candidate_order=tuple(map(int,version.split('.')))
    # Same version and lower versions require an explicit force flag so an
    # accidental upload cannot roll the appliance back or no-op silently.
    if expected_version is not None and candidate_order<=current_order:
        raise UpdateError('Il feed può installare solo una versione successiva')
    if candidate_order<current_order and force!='force':
        raise UpdateError(
            'Downgrade verso '+version+' richiede la conferma force '
            '(dalla versione installata '+current+'). '
            'Verifica backup e regole attive prima di procedere.'
        )
    if force!='force' and candidate_order==current_order and release_matches(RELEASE_BASE/version,data,version) and all(dest.is_file() and not dest.is_symlink() and dest.read_bytes()==data[name] for name,dest in RUNTIME.items()) and web.read_bytes()==data['loader/iptables-manager.php']:
        raise UpdateError('Versione già installata; force consente reinstallazione o conferma di downgrade')
    if (STATE/'pending.json').exists() or (STATE/'pending.json').is_symlink():
        raise UpdateError('Journal aggiornamento precedente ancora pendente')
    if not shutil.which('php') or not shutil.which('bash'):raise UpdateError('Validatori PHP/Bash non disponibili')
    preflight_network_transactions(version)
    data_dir, web_config_digest = web_configuration()
    configuration_before = configuration_snapshot(data_dir)
    preflight_advisor()
    if not pathlib.Path('/etc/systemd/system/iptm-update-recover.service').is_file():
        raise UpdateError('Unità recovery update non presente')
    preflight_storage(web, data, len(snapshot))
    with tempfile.TemporaryDirectory(prefix='.native-stage-',dir=RELEASE_BASE) as stage_str:
        stage=pathlib.Path(stage_str)
        for name,content in data.items():
            local=stage/name;local.parent.mkdir(parents=True,exist_ok=True)
            local.write_bytes(content);local.chmod(0o755 if name=='runtime/iptm-helper' else 0o644)
        for path in stage.rglob('*.php'):run_check(['php','-l',str(path)])
        for path in stage.rglob('*.py'):validate_python_source(path)
        run_check(['bash','-n',str(stage/'runtime/iptm-helper')])
        # Do not mutate live network during software staging. Legacy retirement is separate.
        new_root=RELEASE_BASE/version
        if new_root.is_symlink():
            raise UpdateError('Release target è un symlink: intervento manuale richiesto')
        if new_root.exists():
            check_dir(new_root)
            if version==current and not release_matches(new_root,data,version):
                raise UpdateError('Riparazione release attiva: usare installatore console')
            if release_matches(new_root,data,version) and force!='force' and candidate_order!=current_order:
                raise UpdateError('Release già presente e integra: usa force per reinstallare')
        # Assemble and validate before exposing any path to the loader.
        candidate=stage/'publish'
        candidate.mkdir(mode=0o755)
        for group in ('modules','actions','assets','extensions'):
            os.replace(stage/group,candidate/group)
        (candidate/'native-manifest.json').write_text(json.dumps({'version':version,'sha256':{
            k:hashlib.sha256(v).hexdigest() for k,v in data.items() if k.startswith(WEB_GROUPS)}},sort_keys=True))
        candidate.chmod(0o755)
        for entry in candidate.rglob("*"):
            entry.chmod(0o755 if entry.is_dir() else 0o644)
        if not release_matches(candidate,data,version): raise UpdateError('Staging release non integro')
        sync_release_tree(candidate)
        sync_release_directory(stage)
        backup_started=False
        preserved=None
        published=False
        created_release=False
        commit_started=False
        cache_status={'ok':False,'detail':'Archivio non ancora registrato'}
        try:
            try:
                checked_recovery(['stage','--state',str(STATE),'--web',str(web)])
                backup_started=True
                if new_root.exists() and release_matches(new_root,data,version):
                    pass
                elif new_root.exists():
                    # Retain the old directory outside the temporary staging tree.
                    preserved=RELEASE_BASE/('.previous-'+version+'-'+str(time.time_ns()))
                    os.replace(candidate,preserved)
                    exchange_release(preserved,new_root)
                else:
                    os.replace(candidate,new_root)
                    created_release=True
                published=True
                # The rename/exchange must be durable before any loader or helper
                # can reference the newly published directory. Also flush existing
                # verified trees reused by a forced retry.
                sync_release_tree(new_root)
                sync_release_directory(RELEASE_BASE)
                sync_release_directory(stage)
                for name,dest in RUNTIME.items():put_file(dest,data[name],0o755 if dest==HELPER else 0o644)
                put_file(web,data['loader/iptables-manager.php'],0o644)
                # Smoke test the helper, and verify its version and deployed files.
                check= subprocess.run([str(HELPER),'version'],capture_output=True,text=True,timeout=15)
                if check.returncode or (check.stdout.splitlines() or [''])[0].strip()!=version:
                    raise UpdateError('Versione helper post installazione incoerente')
                check=subprocess.run([str(HELPER),'ping'],capture_output=True,text=True,timeout=90)
                if check.returncode or (check.stdout.splitlines() or [''])[0].strip()!='ok':
                    raise UpdateError('Verifica post-installazione fallita: '+((check.stderr or check.stdout or 'nessuna diagnostica')[-900:]).strip())
                # The newly installed helper repairs modes and tests real web-user access.
                run_check([str(HELPER),'modules-deploy'],timeout=40)
                user_check=subprocess.run(['runuser','-u',web_user(),'--','sudo','-n',str(HELPER),'version'],capture_output=True,text=True,timeout=15)
                if user_check.returncode or user_check.stdout.strip()!=version:
                    raise UpdateError('Helper non utilizzabile da '+web_user()+' tramite sudo')
                if not release_matches(new_root,data,version):
                    raise UpdateError("Release pubblicata non leggibile o non integra")
                if web.read_bytes()!=data['loader/iptables-manager.php']:
                    raise UpdateError('Loader PHP non corrisponde al pacchetto')
                for name,dest in RUNTIME.items():
                    if hashlib.sha256(dest.read_bytes()).hexdigest()!=hashlib.sha256(data[name]).hexdigest():
                        raise UpdateError('File root modificato durante aggiornamento: '+name)
                health_mode='not-supported'
                if b'iptm_health' in data['loader/iptables-manager.php']:
                    health_mode=health_for_upgrade(web,version,data)
                cache=ROOT/'packages'
                check_dir(cache,create=True); cache.chmod(0o700)
                # Pin the exact bytes before committing, but do not advertise
                # an uncommitted candidate as a known local rollback archive.
                cache_bytes=snapshot
                if web_configuration() != (data_dir, web_config_digest):
                    raise UpdateError('Configurazione web cambiata durante l’aggiornamento')
                verify_configuration(data_dir, configuration_before)
                commit_started=True
                checked_recovery(['commit','--state',str(STATE)])
                try:
                    put_file(cache/(version+'.zip'),cache_bytes,0o600)
                    cache_status={'ok':True,'detail':'Archivio rollback registrato'}
                except (OSError,ValueError,UpdateError) as exc:
                    # The loader is already committed. A cache failure is not
                    # grounds for recovery; keep any previous complete archive.
                    cache_status={'ok':False,'detail':str(exc)[:300]}
                    print('IPTM CACHE WARNING: '+cache_status['detail'],file=sys.stderr,flush=True)
                finally:
                    del cache_bytes
            except BaseException:
                # A failed commit command can have removed its journal before
                # reporting a late error (e.g. directory fsync / cleanup). In
                # that case recovery cannot establish the previous version.
                # Never exchange/quarantine a release the new loader may use.
                if commit_started and not os.path.lexists(STATE/'pending.json'):
                    print('IPTM COMMIT UNCERTAIN: journal assente; release pubblicata conservata, verificare loader e helper prima di riprovare',file=sys.stderr,flush=True)
                    raise
                recovered=False
                if backup_started:
                    try:
                        checked_recovery(['recover','--state',str(STATE)])
                        recovered=True
                    except Exception as recovery_error:
                        print('IPTM RECOVERY FAILED: '+str(recovery_error),file=sys.stderr,flush=True)
                else:
                    recovered=True  # no root worker or loader was replaced
                if recovered and published and preserved is not None:
                    exchange_release(preserved,new_root)
                    sync_release_directory(RELEASE_BASE)
                if recovered and created_release and preserved is None:
                    result=quarantine_failed_release(new_root,web)
                    print('IPTM failed release: '+result,file=sys.stderr,flush=True)
                raise
        except BaseException:
            # Preserve trees where recovery is uncertain, never delete blindly.
            raise
    # Post-commit ownership handoff must NEVER be part of the smoke test:
    # the previous updater may still need to restore its runtime files.
    migration={'state':'pending','detail':'post-installazione non ancora verificata'}
    post=RELEASE_BASE/version/'extensions/postinstall.py'
    if post.is_file() and not post.is_symlink():
        try:
            r=subprocess.run(['/usr/bin/python3','-B',str(post),'ensure'],capture_output=True,text=True,timeout=100)
            if not r.returncode:
                detail=strict_loads(r.stdout)
                migration={'state': 'completed-with-warnings' if detail.get('warnings') else 'completed','detail':detail}
            else:
                migration={'state':'pending','detail':(r.stderr or r.stdout)[-600:]}
        except (OSError,ValueError,subprocess.TimeoutExpired) as e:
            migration={'state':'pending','detail':str(e)[:300]}
    # Cleanup is independent of the QoS handoff: an unrelated QoS warning must
    # never prevent safe retirement of fully verified dormant software artifacts.
    post_cleanup=migration.get('detail',{}).get('cleanup') if isinstance(migration.get('detail'),dict) else None
    if not post_cleanup:
        worker=RELEASE_BASE/version/'extensions/upgrade_cleanup.py'
        if worker.is_file() and not worker.is_symlink():
            try:
                result=subprocess.run(['/usr/bin/python3','-B',str(worker),'apply'],
                                      capture_output=True,text=True,timeout=45)
                post_cleanup=strict_loads(result.stdout) if result.returncode==0 else {
                    'ok':False,'error':(result.stderr or result.stdout)[-400:]}
            except (OSError,ValueError,subprocess.TimeoutExpired) as exc:
                post_cleanup={'ok':False,'error':str(exc)[:220]}
    # Never delete a release still referenced by a fallback watchdog.
    try:
        cleanup=prune_old_releases(version,current)
    except (OSError, ValueError, UpdateError, subprocess.TimeoutExpired) as exc:
        cleanup={'ok':False,'error':str(exc)[:300],'state':'pending'}
    return {'ok':True,'version':version,'previous':current,'format':'iptm-native',
            'restore':'journal-committed','health_mode':health_mode,'postinstall':migration,
            'cleanup':post_cleanup,'release_cleanup':cleanup,'rollback_cache':cache_status}



def scan_reference_sources(locations, inspect, *, proc=pathlib.Path('/proc')):
    """Bounded inventory of static paths and live processes. Never execute files."""
    count=0
    def inspect_file(f):
        nonlocal count
        count+=1
        if count>30000:raise UpdateError('Inventario riferimenti troppo esteso')
        if f.is_symlink():
            inspect(os.fsencode(os.readlink(f)),f)
            inspect(os.fsencode(f.resolve()),f)
            # Read linked unit/script content if it is a regular file.
            if not f.is_file():return
        if not f.is_file():return
        if f.stat().st_size>8*1024*1024:raise UpdateError('Riferimento troppo grande: '+str(f))
        inspect(f.read_bytes(),f)
    for location in locations:
        if location.is_symlink():inspect_file(location)
        elif location.is_dir():
            for f in location.rglob('*'):
                if f.is_file() or f.is_symlink():inspect_file(f)
        elif location.exists():inspect_file(location)
    if proc is not None:
        for process in proc.iterdir():
            if not process.name.isdigit():continue
            try:
                inspect((process/'cmdline').read_bytes(),f'PID {process.name}: cmdline')
                for name in ('cwd','exe','root'):
                    try:inspect(os.fsencode(os.readlink(process/name)),f'PID {process.name}: {name}')
                    except FileNotFoundError:pass
                for descriptor in (process/'fd').iterdir():
                    try:inspect(os.fsencode(os.readlink(descriptor)),f'PID {process.name}: fd')
                    except FileNotFoundError:pass
                # A loaded immutable release may still be referenced by a process.
                maps=process/'maps'
                with maps.open('rb') as stream:
                    for line in stream:inspect(line,f'PID {process.name}: maps')
            except (FileNotFoundError,ProcessLookupError):continue


def release_reference_versions(locations, *, proc=pathlib.Path('/proc'), evidence=None):
    """Conservative inventory, including transient systemd units."""
    rx=re.compile(rb'/web/releases/([0-9]+(?:\.[0-9]+){1,3})(?=/|[\s\x00\'\"]|$)')
    found=set()
    def inspect(content, source):
        versions={m.decode() for m in rx.findall(content)}
        found.update(versions)
        if evidence is not None:
            for v in versions:
                entries=evidence.setdefault(v,set())
                if len(entries)<32:entries.add(str(source))
    scan_reference_sources(locations,inspect,proc=proc)
    return found


def verified_retired_tree(item):
    check_dir(item)
    man=item/'native-manifest.json'
    if man.is_symlink() or not man.is_file() or man.stat().st_uid or man.stat().st_mode&0o022 or man.stat().st_size>256*1024:
        return False
    metadata=strict_loads(man.read_text())
    if not isinstance(metadata,dict):return False
    hashes=metadata.get('sha256')
    if metadata.get('version')!=item.name or not isinstance(hashes,dict) or not hashes:return False
    if any(not isinstance(n,str) or not PATH_RX.fullmatch(n) or not n.startswith(WEB_GROUPS) or not isinstance(d,str) or not re.fullmatch(r'[a-f0-9]{64}',d) for n,d in hashes.items()):return False
    entries=list(item.rglob('*'))
    if any(f.is_symlink() or f.stat().st_uid or f.stat().st_mode&0o022 or (not f.is_file() and not f.is_dir()) or (f.is_file() and f.stat().st_nlink!=1) for f in entries):return False
    actual={str(f.relative_to(item)) for f in entries if f.is_file()}
    if actual != set(hashes)|{'native-manifest.json'}:return False
    # Do not delete unknown empty directories either.
    expected_dirs={str(p) for n in hashes for p in pathlib.PurePosixPath(n).parents if str(p)!='.'}
    if {str(f.relative_to(item)) for f in entries if f.is_dir()}!=expected_dirs:return False
    if len([n for n in hashes if n.startswith('modules/')])!=43:return False
    return all((item/n).stat().st_size<=member_limit(n) and hashlib.sha256((item/n).read_bytes()).hexdigest()==d for n,d in hashes.items())


def release_locations():
    locations=[pathlib.Path(x) for x in ('/etc/systemd/system','/run/systemd/system','/run/systemd/transient','/run/systemd/generator','/run/systemd/generator.early','/run/systemd/generator.late','/run/systemd/system.control','/etc/systemd/system.control','/usr/lib/systemd/system','/lib/systemd/system','/etc/cron.d','/etc/cron.daily','/etc/cron.hourly','/etc/cron.weekly','/etc/cron.monthly','/etc/crontab','/etc/rc.local','/etc/init.d','/etc/network','/etc/iptables-manager.conf','/etc/iptables-manager.d','/var/spool/cron/crontabs','/etc/lighttpd','/etc/php','/etc/nginx','/etc/apache2','/usr/local/sbin','/var/lib/iptm-qos-engine/active.json','/var/lib/iptm-qos-engine/handoff.json','/var/lib/iptm-sqm-uplink/state.json','/var/lib/iptm-sqm-reconcile/state.json')]
    # Include all configured loader copies, without scanning unrelated web assets.
    locations.extend(pathlib.Path('/var/www').rglob('iptables-manager.php'))
    locations.extend(RUNTIME.values())
    return locations

def prune_old_releases(current, previous, *, base=RELEASE_BASE, keep=3, cache=None,
                       locations=None, proc=pathlib.Path('/proc'), check_transactions=True, dry_run=False, include_archives=True, extra_protected=()):
    """Post-commit only: retain current, immediate rollback, newest three and all references.

    Remove only manifest-verified version trees and validated private native archives.
    Preserve unknown/modified trees, quarantines, future versions and user backups.
    """
    report={'deleted':[], 'archives_deleted':[], 'preserved':[], 'archives_preserved':[], 'errors':[], 'keep':keep,'preview':dry_run,'candidates':[],'reasons':{}}
    try:
        check_dir(base)
        if not VERSION_RX.fullmatch(current) or (previous and not VERSION_RX.fullmatch(previous)):raise UpdateError('Versione pulizia non valida')
        if (STATE/'pending.json').exists() or (STATE/'pending.json').is_symlink():return dict(report,reason='pending-update')
        if check_transactions:preflight_network_transactions(current)
        if not verified_retired_tree(base/current):raise UpdateError('Release corrente non verificabile: pulizia sospesa')
        if locations is None:locations=release_locations()
        referenced=release_reference_versions(locations,proc=proc)
        key=lambda v:tuple(map(int,v.split('.')))
        items=[x for x in base.iterdir() if VERSION_RX.fullmatch(x.name)]
        versions=sorted([x.name for x in items if x.is_dir() and not x.is_symlink() and key(x.name)<=key(current)],key=key,reverse=True)
        protected={current,previous}|set(versions[:max(3,int(keep))])|referenced|set(extra_protected)
        cache=pathlib.Path(cache or ROOT/'packages')
        archives=[]
        if include_archives and (cache.exists() or cache.is_symlink()):
            check_dir(cache)
            if cache.stat().st_mode&0o077:raise UpdateError('Archivio rollback non privato')
            archives=[x for x in cache.iterdir() if x.suffix=='.zip' and VERSION_RX.fullmatch(x.stem)]
        archive_versions=sorted([x.stem for x in archives if key(x.stem)<=key(current)],key=key,reverse=True)
        archive_protected=protected|set(archive_versions[:max(3,int(keep))])|{'5.30.29'}
        for item in sorted(items,key=lambda x:key(x.name),reverse=True):
            if item.name in protected or key(item.name)>key(current):
                report['preserved'].append(item.name);report['reasons'][item.name]='attiva, recente, ripristino, riferimento o futura';continue
            try:
                if not verified_retired_tree(item):report['preserved'].append(item.name);report['reasons'][item.name]='integrità o formato non verificabile';continue
                if check_transactions:preflight_network_transactions(current)
                if item.name in release_reference_versions(locations,proc=proc):report['preserved'].append(item.name);continue
                report['candidates'].append(item.name)
                if not dry_run:
                    # Do not recursively remove a version tree containing a
                    # mount or bind mount, even if its manifest matches.
                    forced_tree_fingerprint(item)
                    shutil.rmtree(item);report['deleted'].append(item.name)
            except (OSError,ValueError,TypeError,UpdateError) as exc:
                report['preserved'].append(item.name);report['errors'].append(item.name+': '+str(exc))
        for archive in archives:
            version=archive.stem
            if version in archive_protected or version in report['preserved'] or key(version)>key(current):report['archives_preserved'].append(version);continue
            try:
                if archive.is_symlink() or not archive.is_file() or archive.stat().st_uid or archive.stat().st_mode&0o077 or archive.stat().st_nlink!=1 or archive.stat().st_size>LOCAL_ARCHIVE_LIMIT:
                    report['archives_preserved'].append(version);continue
                digest=cached_archive_digest(archive)
                if parse_package(archive,digest)[0]!=version:report['archives_preserved'].append(version);continue
                if check_transactions:preflight_network_transactions(current)
                if version in release_reference_versions(locations,proc=proc):report['archives_preserved'].append(version);continue
                if cached_archive_digest(archive)!=digest:raise UpdateError('Archivio cambiato')
                if not dry_run:
                    archive.unlink();report['archives_deleted'].append(version)
            except (OSError,ValueError,TypeError,UpdateError,zipfile.BadZipFile) as exc:
                report['archives_preserved'].append(version);report['errors'].append(version+': '+str(exc))
        report['unknown_preserved']=[x.name for x in base.iterdir() if not VERSION_RX.fullmatch(x.name)]
    except (OSError,ValueError,TypeError,UpdateError) as exc:report['errors'].append(str(exc))
    return report

def cleanup_after_legacy_commit(version):
    marker=STATE/'release-cleanup-context.json'
    try:
        with software_lock():
            if (STATE/'pending.json').exists() or not marker.is_file() or marker.is_symlink() or marker.stat().st_uid or marker.stat().st_mode&0o077:
                return {'reason':'missing-or-pending-context'}
            context=strict_loads(marker.read_text())
            if context.get('current')!=version:return {'reason':'context-version-mismatch'}
            check=subprocess.run([str(HELPER),'version'],capture_output=True,text=True,timeout=15)
            if check.returncode or check.stdout.strip()!=version:return {'reason':'helper-version-mismatch'}
            report=prune_old_releases(version,context['previous'])
            # Context is retained on error for diagnostics; no blind retry.
            if not report.get('errors') and not report.get('reason'):marker.unlink(missing_ok=True)
            return report
    except (OSError,ValueError,TypeError,KeyError,UpdateError,subprocess.TimeoutExpired) as exc:
        return {'reason':'deferred','detail':str(exc)[:300]}


def cached_archive_digest(path):
    """Private, bounded, no-follow snapshot; do not read an untrusted cache unbounded."""
    return hashlib.sha256(read_regular(path,owner=0,private=True,
        limit=LOCAL_ARCHIVE_LIMIT,parent_owners={0})).hexdigest()


def list_local_releases(*, base=RELEASE_BASE, limit=3, cache=None):
    """Advertise only complete, verified, locally restorable Native archives."""
    cache=pathlib.Path(cache or ROOT/'packages')
    found=[]
    try:
        check_dir(cache)
        if cache.stat().st_mode&0o077:return []
        for item in cache.glob('*.zip'):
            if not VERSION_RX.fullmatch(item.stem) or item.is_symlink() or not item.is_file():continue
            st=item.stat()
            if st.st_uid or st.st_mode&0o077 or st.st_nlink!=1 or not 1<=st.st_size<=LOCAL_ARCHIVE_LIMIT:continue
            try:
                digest=cached_archive_digest(item)
                if parse_package(item,digest)[0]==item.stem:found.append(item.stem)
            except (OSError,ValueError,UpdateError,zipfile.BadZipFile):continue
    except (OSError,UpdateError):return []
    found.sort(key=lambda v:tuple(map(int,v.split('.'))),reverse=True)
    return found[:max(1,int(limit))]


def pack_local_release(version, dest_zip, *, base=RELEASE_BASE):
    """Build a native-format zip from an immutable on-disk release tree."""
    if not VERSION_RX.fullmatch(version):
        raise UpdateError('Versione non valida')
    root=base/version
    check_dir(root)
    man=root/'native-manifest.json'
    if man.is_symlink() or not man.is_file():
        raise UpdateError('Manifest release assente')
    metadata=strict_loads(man.read_text())
    if metadata.get('version')!=version or not isinstance(metadata.get('sha256'), dict):
        raise UpdateError('Manifest release non valido')
    hashes=metadata['sha256']
    if not hashes:
        raise UpdateError('Manifest vuoto')
    # Verify integrity before packaging.
    for name, digest in hashes.items():
        if '..' in name or name.startswith('/'):
            raise UpdateError('Path non sicuro nel manifest')
        f=root/name
        if f.is_symlink() or not f.is_file() or f.stat().st_uid!=0:
            raise UpdateError('File release non integro: '+name)
        if hashlib.sha256(f.read_bytes()).hexdigest()!=digest:
            raise UpdateError('Hash non corrispondente: '+name)
    dest=pathlib.Path(dest_zip)
    if dest.exists():
        raise UpdateError('ZIP destinazione già presente')
    with zipfile.ZipFile(dest, 'w', compression=zipfile.ZIP_DEFLATED) as zf:
        zf.write(man, 'native-manifest.json')
        for name in sorted(hashes):
            zf.write(root/name, name)
    return hashlib.sha256(dest.read_bytes()).hexdigest()


def list_local_release_details(*, base=RELEASE_BASE, limit=3, cache=None):
    """Return metadata for verified local rollback archives."""
    cache=pathlib.Path(cache or ROOT/'packages')
    found=[]
    try:
        check_dir(cache)
        if cache.stat().st_mode&0o077:return []
        for item in cache.glob('*.zip'):
            if not VERSION_RX.fullmatch(item.stem) or item.is_symlink() or not item.is_file():continue
            st=item.stat()
            if st.st_uid or st.st_mode&0o077 or st.st_nlink!=1 or not 1<=st.st_size<=LOCAL_ARCHIVE_LIMIT:continue
            try:
                raw=read_regular(item,owner=0,private=True,limit=LOCAL_ARCHIVE_LIMIT,parent_owners={0})
                digest=hashlib.sha256(raw).hexdigest()
                ver,_=parse_archive(raw)
                if ver!=item.stem:continue
                found.append({'version':item.stem,'sha256':digest,'bytes':len(raw)})
            except (OSError,ValueError,UpdateError,zipfile.BadZipFile):continue
    except (OSError,UpdateError):return []
    found.sort(key=lambda r:tuple(map(int,r['version'].split('.'))),reverse=True)
    return found[:max(1,int(limit))]


def rollback_local_release(web, version, force='force'):
    """Reinstall an on-disk release (downgrade/switch) via the normal migrate path."""
    if force!='force':
        raise UpdateError('Il ripristino da release locale richiede force')
    if not isinstance(version,str) or not VERSION_RX.fullmatch(version):
        raise UpdateError('Versione rollback non valida')
    archive=ROOT/'packages'/(version+'.zip')
    try:
        sha=cached_archive_digest(archive)
        if parse_package(archive,sha)[0]!=version:
            raise UpdateError('Versione interna archivio rollback incoerente')
    except (OSError,ValueError,zipfile.BadZipFile) as exc:
        raise UpdateError('Archivio completo non disponibile o non valido: usare lo ZIP originale da console') from exc
    return migrate(pathlib.Path(web),archive,sha,'force')


def forced_tree_fingerprint(path):
    """Recognize safe root-owned version directories even with missing manifests.
    No symlinks, hardlinks, special files, mounts or unbounded reads are accepted.
    """
    check_dir(path)
    root=path.lstat();digest=hashlib.sha256();count=0;size=0
    def identity(st):return (st.st_dev,st.st_ino,st.st_mode,st.st_uid,st.st_gid,st.st_nlink,st.st_size,st.st_mtime_ns,st.st_ctime_ns)
    # mountinfo includes bind mounts on the same device, unlike ismount alone.
    mountpoints=set()
    for line in pathlib.Path('/proc/self/mountinfo').read_text().splitlines():
        raw=line.split()[4]
        mountpoints.add(re.sub(r'\\([0-7]{3})',lambda m:chr(int(m.group(1),8)),raw))
    if os.path.ismount(path) or str(path.resolve()) in mountpoints:raise UpdateError('Release montata')
    import itertools
    entries=list(itertools.islice(path.rglob('*'),4096))
    if len(entries)>=4096:raise UpdateError('Troppi elementi nella release')
    for item in [path,*sorted(entries)]:
        count+=1
        if count>4096:raise UpdateError('Troppi elementi nella release')
        st=item.lstat()
        if st.st_uid or st.st_mode&0o022 or st.st_dev!=root.st_dev or os.path.ismount(item) or str(item.absolute()) in mountpoints:
            raise UpdateError('Elemento non protetto o montato')
        digest.update(json.dumps([str(item.relative_to(path)),st.st_mode,st.st_uid,st.st_gid,st.st_dev,st.st_ino,st.st_size,st.st_mtime_ns,st.st_ctime_ns],ensure_ascii=True).encode()+b'\n')
        if stat.S_ISDIR(st.st_mode):continue
        if not stat.S_ISREG(st.st_mode) or st.st_nlink!=1:raise UpdateError('Link o file speciale')
        size+=st.st_size
        if size>64*1024*1024:raise UpdateError('Release troppo grande per verifica')
        fd=os.open(item,os.O_RDONLY|os.O_NOFOLLOW|os.O_NONBLOCK)
        with os.fdopen(fd,'rb') as stream:
            opened=os.fstat(stream.fileno())
            if identity(opened)!=identity(st):raise UpdateError('Elemento cambiato')
            data=stream.read(st.st_size+1)
            if len(data)!=st.st_size or identity(os.fstat(stream.fileno()))!=identity(opened):raise UpdateError('Elemento cambiato durante lettura')
        digest.update(hashlib.sha256(data).digest())
    return digest.hexdigest(),size


def selected_release_plan(current, previous=None, *, base=RELEASE_BASE, locations=None, proc=pathlib.Path('/proc'), archives=(), check_transactions=True):
    if not VERSION_RX.fullmatch(current) or (previous and not VERSION_RX.fullmatch(previous)):raise UpdateError('Versione non valida')
    check_dir(base)
    if (STATE/'pending.json').exists() or (STATE/'pending.json').is_symlink():raise UpdateError('Aggiornamento pendente')
    if check_transactions:preflight_network_transactions(current)
    if not verified_retired_tree(base/current):raise UpdateError('Release attiva non verificabile')
    locations=release_locations() if locations is None else locations
    evidence={}
    refs=release_reference_versions(locations,proc=proc,evidence=evidence)
    key=lambda v:tuple(map(int,v.split('.')))
    rows=[]
    for item in sorted(base.iterdir(),key=lambda p:p.name):
        name=item.name
        if not VERSION_RX.fullmatch(name):continue
        row={'version':name,'allowed':False,'reason':'','bytes':0}
        if name==current:row['reason']='Release attiva'
        elif name in refs:
            row['reason']='Referenziata da servizio o processo'
            row['references']=sorted(evidence.get(name,()))
        elif key(name)>key(current) and name not in archives and not any(key(v)<key(current) for v in archives):row['reason']='Release superiore: nessuno ZIP di ripristino verificato disponibile'
        elif key(name)==key(current):row['reason']='Release equivalente'
        elif name==previous and name not in archives:row['reason']='Ripristino precedente senza ZIP verificato'
        else:
            try:
                fingerprint,size=forced_tree_fingerprint(item)
                try:verified=verified_retired_tree(item)
                except (OSError,ValueError,TypeError,UpdateError):verified=False
                # Explicit selection may remove a safe, unreferenced stale tree,
                # even if incomplete, when another verified rollback ZIP exists.
                if key(name)>key(current) and not verified and not any(key(v)<key(current) for v in archives):
                    row['reason']='Release superiore non integra: manca una copia alternativa verificata';continue
                row.update(allowed=True,reason='Integra' if verified else 'Incompleta o modificata: rimozione forzata',fingerprint=fingerprint,bytes=size,archive=name in archives)
                if key(name)>key(current) and name not in archives:row['reason']+=' · rollback alternativo verificato conservato'
            except (OSError,ValueError,TypeError,UpdateError) as exc:row['reason']=str(exc)
        rows.append(row)
    # If previous is unknown and no rollback archive exists, preserve newest old safe tree.
    if not previous and not any(key(v)<key(current) for v in archives):
        eligible=[row for row in rows if row['allowed'] and row['reason']=='Integra'] or [row for row in rows if row['allowed']]
        if eligible:
            row=max(eligible,key=lambda r:key(r['version']));row.update(allowed=False,reason='Ultima copia di recupero locale')
    payload={'current':current,'previous':previous,'rows':rows}
    payload['sha256']=hashlib.sha256(json.dumps(payload,sort_keys=True,separators=(',',':')).encode()).hexdigest()
    return payload


def remove_selected_releases(current,previous,expected,versions,**opts):
    if not isinstance(expected,str) or not re.fullmatch(r'[a-f0-9]{64}',expected) or not 1<=len(versions)<=100 or len(set(versions))!=len(versions) or any(not VERSION_RX.fullmatch(v) for v in versions):
        raise UpdateError('Selezione o digest non validi')
    plan=selected_release_plan(current,previous,**opts)
    if plan['sha256']!=expected:raise UpdateError('Inventario cambiato: ricalcolare anteprima')
    allowed={r['version']:r for r in plan['rows'] if r['allowed']}
    if not set(versions)<=allowed.keys():raise UpdateError('Selezione contiene release protette')
    base=opts.get('base',RELEASE_BASE);locations=opts.get('locations');proc=opts.get('proc',pathlib.Path('/proc'))
    locations=release_locations() if locations is None else locations
    report={'deleted':[],'errors':[],'quarantined':[]}
    for version in versions:
        item=base/version;quarantine=None
        try:
            if (STATE/'pending.json').exists() or (STATE/'pending.json').is_symlink():raise UpdateError('Aggiornamento pendente')
            if opts.get('check_transactions',True):preflight_network_transactions(current)
            if version in release_reference_versions(locations,proc=proc):raise UpdateError('Nuovo riferimento attivo')
            if forced_tree_fingerprint(item)[0]!=allowed[version]['fingerprint']:raise UpdateError('Release cambiata')
            # Move out of the executable release path first. On interruption the
            # quarantine is intentionally excluded from automatic retention.
            quarantine=pathlib.Path(tempfile.mkdtemp(prefix='.retired-',dir=base))
            os.rename(item,quarantine/version)
            if version in release_reference_versions(locations,proc=proc):
                os.rename(quarantine/version,item);quarantine.rmdir();quarantine=None
                raise UpdateError('Riferimento apparso durante la rimozione')
            shutil.rmtree(quarantine/version);quarantine.rmdir();report['deleted'].append(version)
        except (OSError,ValueError,TypeError,UpdateError) as exc:
            report['errors'].append(version+': '+str(exc))
            if quarantine is not None and quarantine.exists():
                if not (quarantine/version).exists():quarantine.rmdir()
                else:report['quarantined'].append(quarantine.name+'/'+version)
            break
    return report


# Only exact generated oneshot units may be rebound. Active recovery owners,
# custom units, drop-ins, cron and processes require their own migration path.
GUARD_TEMPLATE = ('[Unit]\nDescription=IPTM {description}\n{ordering}'
                  '[Service]\nType=oneshot\nExecStart=/usr/bin/python3 -B {script} {operation}\n{install}')
GUARD_MIGRATIONS={
    'iptm-dns-boot-recover.service': ('dns_tls_guard.py','recover-boot','DNSCrypt unconfirmed change boot recovery','After=local-fs.target\nBefore=dnscrypt-proxy.service\n','[Install]\nWantedBy=multi-user.target\n','iptables-manager/backups/dns-guard/pending.json'),
    'iptm-fabric-boot-recover.service': ('fabric_runtime.py','boot-recover','Fabric boot trial recovery','DefaultDependencies=no\nAfter=local-fs.target\nBefore=network-pre.target\nWants=network-pre.target\n','[Install]\nWantedBy=sysinit.target\n','iptm-fabric-runtime/fabric-trial.json'),
    'iptm-alias-boot-recover.service': ('network_alias_trial.py','boot-recover','Alias trial boot recovery','DefaultDependencies=no\nAfter=local-fs.target\nBefore=network-pre.target\nWants=network-pre.target\n','[Install]\nWantedBy=sysinit.target\n','iptm-alias-trial/state.json'),
    'iptm-network-runtime.service': ('network_runtime.py','boot-recover','network transaction boot recovery','After=local-fs.target network-online.target\nWants=network-online.target\nAfter=pihole-FTL.service\n','[Install]\nWantedBy=multi-user.target\n','iptm-network-runtime/transaction.json'),
    'iptm-network-wan-health.service': ('network_runtime.py','health-check','WAN health and route selection','After=network-online.target iptm-network-runtime.service\n','','iptm-network-runtime/transaction.json'),
    'iptm-sqm-uplink-recover.service': ('sqm_uplink.py','boot-recover','SQM uplink boot recovery','After=network-online.target\n','[Install]\nWantedBy=multi-user.target\n','iptm-sqm-uplink/state.json'),
    'iptm-sqm-reconcile-recover.service': ('sqm_uplink.py','reconcile boot-recover','SQM reconcile recovery','After=local-fs.target\n','[Install]\nWantedBy=multi-user.target\n','iptm-sqm-reconcile/state.json'),
    'iptm-qos-adaptive.service': ('qos_engine.py','adaptive-tick','QoS adaptive RTT controller','After=network-online.target\n','[Install]\nWantedBy=multi-user.target\n','iptm-qos-engine/adaptive.json'),
    'iptm-qos-auto-calibration.service': ('qos_engine.py','auto-tick','QoS hourly independent calibration','After=network-online.target\n','[Install]\nWantedBy=multi-user.target\n','iptm-qos-engine/auto-calibration.json'),
    'iptm-qos-policy-restore.service': ('qos_policy.py','restore-boot','QoS DSCP boot restore','Wants=network-online.target\nAfter=network-online.target netfilter-persistent.service iptm-guard.service\n','[Install]\nWantedBy=multi-user.target\n','iptm-qos-policy/active.json'),
}

QOS_COMPANION_NAMES = frozenset(('iptm-qos-adaptive.service','iptm-qos-auto-calibration.service','iptm-qos-policy-restore.service'))


def guard_unit_bytes(name, script):
    module,operation,description,ordering,install,_state=GUARD_MIGRATIONS[name]
    if name in QOS_COMPANION_NAMES:
        install='NoNewPrivileges=true\n'+install
    return GUARD_TEMPLATE.format(description=description,ordering=ordering,script=str(script),operation=operation,install=install).encode()


def matches_guard_unit(name, script, raw):
    expected=guard_unit_bytes(name,script)
    if raw==expected:return True
    if name=='iptm-qos-policy-restore.service':
        # The only accepted older variant predates firewall ordering.
        return raw==expected.replace(
            b'After=network-online.target netfilter-persistent.service iptm-guard.service\n',
            b'After=network-online.target\n',1)
    return (name=='iptm-dns-boot-recover.service' and
            dns_unit_signature(raw)==dns_unit_signature(expected))


def guard_state_paths(name,state_root):
    state=GUARD_MIGRATIONS[name][-1]
    paths=[state_root/state]
    if name in QOS_COMPANION_NAMES:
        # The dormant path must not take ownership of an existing topology or
        # calibration. The verified QoS handoff is a separate transaction.
        paths += [state_root/('iptm-qos-engine/'+n) for n in ('active.json','calibration.json','unshaped-calibration.json','handoff.json')]
    return paths


def dns_unit_signature(raw):
    """Recognize only the generated DNS boot unit, including older formatting.

    No additional directives, duplicated keys, continuations, substitutions or
    alternate executables are accepted. The canonical unit is published on migration.
    """
    try:text=raw.decode('ascii')
    except UnicodeError:return None
    result=[];section=None;seen=set()
    for line in text.splitlines():
        if line.rstrip().endswith('\\') or any(ord(c)<32 and c!='\t' for c in line):return None
        line=line.strip()
        if not line or line.startswith(('#',';')):continue
        if line in ('[Unit]','[Service]','[Install]'):
            if line in seen:return None
            section=line;seen.add(line);result.append(line);continue
        if section is None or '=' not in line:return None
        key,value=map(str.strip,line.split('=',1))
        if (section,key) in seen:return None
        seen.add((section,key))
        value=' '.join(value.split())
        if key=='ExecStart' and section=='[Service]':
            value=re.sub(r'^/usr/bin/python3 -B ', '/usr/bin/python3 ',value)
        result.append((section,key,value))
    return result


def guard_state_reason(name,state_root,qos_state_check=None):
    if name in QOS_COMPANION_NAMES and qos_state_check is not None:
        return qos_state_check(name)
    if any(x.exists() or x.is_symlink() for x in guard_state_paths(name,state_root)):
        if name in QOS_COMPANION_NAMES:
            return 'Stato QoS persistente presente: adozione protetta tramite postinstall, senza cancellazione'
        return 'Stato di recupero presente: migrazione da verificare separatamente'
    return None


def guard_migration_plan(current, *, base=RELEASE_BASE, unit_dir=pathlib.Path('/etc/systemd/system'), state_root=pathlib.Path('/var/lib'), run=None, only=None, qos_state_check=None):
    if run is None:run=shared_transport().capture
    if not VERSION_RX.fullmatch(current) or not verified_retired_tree(base/current):raise UpdateError('Release di destinazione non verificabile')
    check_dir(unit_dir)
    rows=[]
    for name,(module,operation,description,ordering,install,state) in GUARD_MIGRATIONS.items():
        if only is not None and name!=only:continue
        path=unit_dir/name
        if not path.exists() and not path.is_symlink():continue
        row={'unit':name,'allowed':False,'reason':'Unità non riconosciuta o personalizzata'}
        rows.append(row)
        try:
            st=path.lstat()
            if not stat.S_ISREG(st.st_mode) or st.st_uid or st.st_mode&0o022 or st.st_nlink!=1 or st.st_size>16384:continue
            raw=path.read_bytes()
            match=re.search(rb'/web/releases/([0-9]+(?:\.[0-9]+){1,3})/',raw)
            if not match:continue
            old=match[1].decode();row['from']=old
            if old==current:row['reason']='Già migrata';continue
            old_script=str(base/old/'extensions'/module)
            if not matches_guard_unit(name,old_script,raw):
                row['reason']='Contenuto unità diverso dal modello IPTM (direttive o ExecStart non riconosciuti)';continue
            reason=guard_state_reason(name,state_root,qos_state_check)
            if reason:row['reason']=reason;continue
            if not (base/current/'extensions'/module).is_file():row['reason']='Driver destinazione mancante';continue
            query=run(['systemctl','show',name,'--all','--property=ActiveState,SubState,Job,FragmentPath,DropInPaths,NeedDaemonReload,ExecStart','--no-pager'],timeout=10,stdout_limit=65536,stderr_limit=16384)
            props=dict(line.split('=',1) for line in query.stdout.splitlines() if '=' in line)
            checks=((query.returncode==0,'systemctl show fallito'),(props.get('FragmentPath')==str(path),'FragmentPath diverso'),(props.get('DropInPaths')=='','DropInPaths presente o non restituito'),(props.get('NeedDaemonReload')=='no','daemon-reload necessario o stato non disponibile'),(props.get('ActiveState')=='inactive','ActiveState='+str(props.get('ActiveState','non disponibile'))),(props.get('SubState')=='dead','SubState='+str(props.get('SubState','non disponibile'))),(props.get('Job') in ('','0'),'Job attivo o non restituito'),(old_script in props.get('ExecStart',''),'ExecStart caricato diverso'))
            failures=[reason for ok,reason in checks if not ok]
            if failures:
                row['reason']='; '.join(failures);continue
            backward=tuple(map(int,old.split('.')))>tuple(map(int,current.split('.')))
            row.update(allowed=True,reason='Rollback: unità IPTM inattiva migrabile' if backward else 'Unità IPTM inattiva migrabile',sha256=hashlib.sha256(raw).hexdigest(),mode=stat.S_IMODE(st.st_mode),gid=st.st_gid)
        except (OSError,ValueError,TypeError,UpdateError,subprocess.TimeoutExpired) as exc:row['reason']='Verifica non riuscita: '+str(exc)[:180]
    result={'current':current,'rows':rows}
    result['sha256']=hashlib.sha256(json.dumps(result,sort_keys=True,separators=(',',':')).encode()).hexdigest()
    return result


def migrate_guard_units(current,expected, *, base=RELEASE_BASE, unit_dir=pathlib.Path('/etc/systemd/system'), state_root=pathlib.Path('/var/lib'), backup_dir=None, run=None, only=None, qos_state_check=None):
    if run is None:run=shared_transport().capture
    options=dict(base=base,unit_dir=unit_dir,state_root=state_root,run=run,qos_state_check=qos_state_check)
    plan=guard_migration_plan(current,only=only,**options)
    if plan['sha256']!=expected:raise UpdateError('Inventario unità cambiato: ricalcolare anteprima')
    report={'migrated':[],'errors':[],'deferred':[r for r in plan['rows'] if not r['allowed']]}
    rows=[r for r in plan['rows'] if r['allowed']]
    if not rows:return report
    store=pathlib.Path(backup_dir or STATE/'unit-migrations')
    store.mkdir(mode=0o700,exist_ok=True);check_dir(store)
    if store.stat().st_mode&0o077:raise UpdateError('Backup unità non privato')
    snapshot=pathlib.Path(tempfile.mkdtemp(prefix='migration-',dir=store));report['backup']=str(snapshot)
    for row in rows:
        name=row['unit'];path=unit_dir/name;published=False
        try:
            # Check each unit immediately before replacing; recovery state takes precedence.
            fresh=next(r for r in guard_migration_plan(current,only=name,**options)['rows'] if r['unit']==name)
            if fresh!=row:raise UpdateError('Unità cambiata durante la migrazione')
            original=path.read_bytes()
            if hashlib.sha256(original).hexdigest()!=row['sha256']:raise UpdateError('Contenuto unità cambiato')
            transport=shared_transport()
            transport.durable_replace(snapshot/name,original,mode=0o600,create_only=True)
            transport.durable_replace(snapshot/(name+'.json'),json.dumps(row,sort_keys=True).encode(),mode=0o600,create_only=True)
            new=guard_unit_bytes(name,base/current/'extensions'/GUARD_MIGRATIONS[name][0])
            published=True
            transport.durable_replace(path,new,mode=row['mode'],group=row['gid'])
            state=GUARD_MIGRATIONS[name][-1]
            reason=guard_state_reason(name,state_root,qos_state_check)
            if reason:raise UpdateError(reason)
            reload=run(['systemctl','daemon-reload'],timeout=20,stdout_limit=65536,stderr_limit=16384)
            if reload.returncode:raise UpdateError('daemon-reload fallito')
            verify=run(['systemctl','show',name,'--all','--property=ExecStart,FragmentPath,DropInPaths,NeedDaemonReload,ActiveState,SubState,Job','--no-pager'],timeout=10,stdout_limit=65536,stderr_limit=16384)
            props=dict(line.split('=',1) for line in verify.stdout.splitlines() if '=' in line)
            target=str(base/current/'extensions'/GUARD_MIGRATIONS[name][0])
            if verify.returncode or props.get('FragmentPath')!=str(path) or props.get('DropInPaths')!='' or props.get('NeedDaemonReload')!='no' or target not in props.get('ExecStart',''):raise UpdateError('Nuovo riferimento systemd non verificato')
            if name in QOS_COMPANION_NAMES and qos_state_check is not None and (props.get('ActiveState')!='inactive' or props.get('SubState')!='dead' or props.get('Job') not in ('','0')):raise UpdateError('Unità QoS non più inattiva dopo reload')
            if name in QOS_COMPANION_NAMES and qos_state_check is not None:
                reason=guard_state_reason(name,state_root,qos_state_check)
                if reason:raise UpdateError(reason)
            report['migrated'].append(name)
        except (OSError,ValueError,TypeError,UpdateError,subprocess.TimeoutExpired,StopIteration) as exc:
            report['errors'].append(name+': '+str(exc))
            if published:
                try:
                    live=shared_transport().read_regular(path,owner=0,limit=16384)
                    if live!=new and live!=original:raise UpdateError('Unità cambiata da altro agente: backup conservato')
                    if live!=original:shared_transport().durable_replace(path,original,mode=row['mode'],group=row['gid'])
                    if run(['systemctl','daemon-reload'],timeout=20,stdout_limit=65536,stderr_limit=16384).returncode:raise UpdateError('daemon-reload rollback fallito') from exc
                except (OSError,ValueError,UpdateError,subprocess.TimeoutExpired) as rollback:report['errors'].append('Ripristino non verificato: '+str(rollback))
            break
    return report


BACKUP_HELPER_RX = re.compile(r'iptm-helper\.bak-[0-9]{8}-[0-9]{6}\Z')

def read_legacy_helper_backup(path):
    transport=shared_transport()
    dfd=transport.open_directory(path.parent)
    try:
        st_dir=os.fstat(dfd)
        if st_dir.st_uid or st_dir.st_mode & 0o022:raise UpdateError('Directory backup non protetta')
        fd=os.open(path.name,os.O_RDONLY|os.O_NOFOLLOW|os.O_NONBLOCK|os.O_CLOEXEC,dir_fd=dfd)
        with os.fdopen(fd,'rb') as stream:
            st=os.fstat(stream.fileno())
            if not stat.S_ISREG(st.st_mode) or st.st_uid or st.st_nlink!=1 or st.st_mode&0o7022 or st.st_size>8*1024*1024:
                raise UpdateError('Backup non regolare o non protetto')
            raw=stream.read(8*1024*1024+1)
            after=os.fstat(stream.fileno())
            identity=lambda x:(x.st_dev,x.st_ino,x.st_size,x.st_mtime_ns,x.st_ctime_ns,x.st_mode,x.st_gid,x.st_nlink)
            if len(raw)!=st.st_size or identity(st)!=identity(after):raise UpdateError('Backup modificato durante la lettura')
            header=re.search(rb'(?m)^# iptm-helper v([0-9]+(?:\.[0-9]+){1,3})(?:[ \t]|$)',raw[:4096])
            if not header or not raw.startswith(b'#!'):raise UpdateError('Intestazione IPTM non riconosciuta')
            return raw, {'version':header[1].decode(),'sha256':hashlib.sha256(raw).hexdigest(),'mode':stat.S_IMODE(st.st_mode),'gid':st.st_gid,'bytes':len(raw),'identity':list(identity(st))}
    finally:os.close(dfd)


def legacy_helper_plan(current, *, folder=pathlib.Path('/usr/local/sbin'), locations=None, proc=pathlib.Path('/proc')):
    """Archive only precisely named older helper copies; no live helper changes."""
    check_dir(folder)
    if not VERSION_RX.fullmatch(current):raise UpdateError('Versione non valida')
    candidates=[]
    for path in sorted(folder.iterdir()):
        if not BACKUP_HELPER_RX.fullmatch(path.name):continue
        row={'file':str(path),'allowed':False,'reason':'Backup non verificato'}
        candidates.append(row)
        if len(candidates)>256:raise UpdateError('Troppi backup helper: bonifica sospesa')
        try:
            raw,meta=read_legacy_helper_backup(path)
            row.update(meta)
            if tuple(map(int,meta['version'].split('.')))>=tuple(map(int,current.split('.'))):
                row['reason']='Backup della versione corrente o futura';continue
            row.update(allowed=True,reason='Copia helper precedente archiviabile')
        except (OSError,ValueError,UpdateError) as exc:row['reason']=str(exc)[:200]
    eligible=[r for r in candidates if r['allowed']]
    if eligible:
        roots=list(release_locations() if locations is None else locations)
        # The backup's own content does not establish use of its filename.
        # Match basename as well as absolute path, to catch relative invocation.
        tokens={r['file']:os.fsencode(pathlib.Path(r['file']).name) for r in eligible}
        refs={p:set() for p in tokens}
        def inspect(content,source):
            for name,token in tokens.items():
                if str(source)!=name and token in content and len(refs[name])<32:refs[name].add(str(source))
        scan_reference_sources(roots,inspect,proc=proc)
        for row in eligible:
            if refs[row['file']]:row.update(allowed=False,reason='Backup richiamato da servizio, script o processo',references=sorted(refs[row['file']]))
    payload={'current':current,'rows':candidates}
    payload['sha256']=hashlib.sha256(json.dumps(payload,sort_keys=True,separators=(',',':')).encode()).hexdigest()
    return payload


def archive_legacy_helpers(current, expected, *, folder=pathlib.Path('/usr/local/sbin'), locations=None, proc=pathlib.Path('/proc'), store=None):
    opts=dict(folder=folder,locations=locations,proc=proc)
    plan=legacy_helper_plan(current,**opts)
    if plan['sha256']!=expected:raise UpdateError('Inventario backup cambiato: ricalcolare anteprima')
    report={'archived':[],'errors':[],'deferred':[r for r in plan['rows'] if not r['allowed']]}
    selected=[r for r in plan['rows'] if r['allowed']]
    if not selected:return report
    store=pathlib.Path(store or STATE/'legacy-helper-archive')
    check_dir(store.parent)
    store.mkdir(mode=0o700,exist_ok=True);check_dir(store)
    if store.stat().st_mode&0o077:raise UpdateError('Archivio backup non privato')
    snapshot=pathlib.Path(tempfile.mkdtemp(prefix='archive-',dir=store))
    # Make the snapshot directory durable before removing any original.
    dfd=shared_transport().open_directory(store)
    try:os.fsync(dfd)
    finally:os.close(dfd)
    report['backup']=str(snapshot)
    transport=shared_transport()
    for row in selected:
        path=pathlib.Path(row['file'])
        try:
            fresh=next((r for r in legacy_helper_plan(current,**opts)['rows'] if r['file']==row['file']),None)
            if fresh!=row:raise UpdateError('Backup o riferimenti cambiati')
            raw,meta=read_legacy_helper_backup(path)
            if any(row[k]!=v for k,v in meta.items()):raise UpdateError('Backup modificato')
            transport.durable_replace(snapshot/path.name,raw,mode=0o600,create_only=True)
            transport.durable_replace(snapshot/(path.name+'.json'),json.dumps(row,sort_keys=True).encode(),mode=0o600,create_only=True)
            # A reference appearing during snapshot creation prevents unlink.
            fresh=next((r for r in legacy_helper_plan(current,**opts)['rows'] if r['file']==row['file']),None)
            if fresh!=row:raise UpdateError('Nuovo riferimento o modifica durante archiviazione')
            transport.durable_unlink(path)
            report['archived'].append(str(path))
        except (OSError,ValueError,UpdateError) as exc:
            report['errors'].append(str(path)+': '+str(exc));break
    return report


def combined_migration_plan(current, guard, observers):
    plan={'current':current,'rows':guard['rows']+observers['rows'],'guard_sha256':guard['sha256'],'observer_sha256':observers['sha256']}
    plan['sha256']=hashlib.sha256(json.dumps(plan,sort_keys=True,separators=(',',':')).encode()).hexdigest()
    return plan


def manual_release_cleanup(mode, expected=None, versions=()):
    if os.geteuid()!=0:raise UpdateError('Root richiesto')
    if mode not in ('preview','apply','select-preview','select-apply','migrate-preview','migrate-apply','archive-preview','archive-apply'):raise UpdateError('Modalità non valida')
    with software_lock():
        current=subprocess.check_output([str(HELPER),'version'],text=True,timeout=10).strip()
        if not VERSION_RX.fullmatch(current) or pathlib.Path(__file__).resolve().parents[1].name!=current:
            raise UpdateError('Versione helper/release incoerente')
        # Keep all locally restorable archive versions as additional protection.
        # The immediately previous tree is also preserved if recorded by the legacy bridge.
        previous=None
        marker=STATE/'release-cleanup-context.json'
        if marker.exists() or marker.is_symlink():
            context=shared_transport().read_private_json(marker,limit=16384)
            if context.get('current')==current and isinstance(context.get('previous'),str):previous=context['previous']
        if mode in ('archive-preview','archive-apply'):
            if (STATE/'pending.json').exists() or (STATE/'pending.json').is_symlink():raise UpdateError('Aggiornamento pendente')
            preflight_network_transactions(current)
            if mode=='archive-preview':return legacy_helper_plan(current)
            if not isinstance(expected,str) or not re.fullmatch(r'[a-f0-9]{64}',expected):raise UpdateError('Digest archivio non valido')
            return archive_legacy_helpers(current,expected)
        if mode in ('migrate-preview','migrate-apply'):
            if (STATE/'pending.json').exists() or (STATE/'pending.json').is_symlink():raise UpdateError('Aggiornamento pendente')
            preflight_network_transactions(current)
            if mode=='migrate-apply' and (not isinstance(expected,str) or not re.fullmatch(r'[a-f0-9]{64}',expected)):raise UpdateError('Digest migrazione non valido')
            # Preserve the global -> domain lock ordering of DNS apply. Never
            # wait for the watchdog or restart a service during unit migration.
            try:fd=shared_transport().acquire_domain_lock(pathlib.Path('/run/lock/iptm-dns-guard.lock'),nonblocking=True)
            except (OSError,ValueError) as exc:raise UpdateError('DNS Guard occupato o lock non protetto: riprovare dopo il recupero') from exc
            try:
                preflight_network_transactions(current)
                from postinstall import qos_companion_checks,observer_data
                from observation_units import observer_maintenance_plan,migrate_observer_units
                release=RELEASE_BASE/current
                data=observer_data()
                with qos_companion_checks() as check:
                    guard=guard_migration_plan(current,qos_state_check=check)
                    observers=observer_maintenance_plan(release,data)
                    plan=combined_migration_plan(current,guard,observers)
                    if mode=='migrate-preview':return plan
                    if plan['sha256']!=expected:raise UpdateError('Inventario cambiato: ricalcolare anteprima')
                    result=migrate_guard_units(current,guard['sha256'],qos_state_check=check)
                if result['errors']:return result
                # The recovery/QoS locks are no longer held while pausing observers.
            finally:os.close(fd)
            preflight_network_transactions(current)
            try:
                observed=migrate_observer_units(release,data,observers['sha256'])
                for key in ('migrated','errors','deferred'):result[key].extend(observed[key])
                result['restarted']=observed.get('restarted',[])
                if observed.get('backup'):result['observer_backup']=observed['backup']
            except (OSError,ValueError,TypeError,subprocess.TimeoutExpired) as exc:result['errors'].append('Migrazione osservatori: '+str(exc)[:300])
            return result
        archives=list_local_releases(limit=1000)
        if mode=='select-preview':return selected_release_plan(current,previous,archives=archives)
        if mode=='select-apply':return remove_selected_releases(current,previous,expected,versions,archives=archives)
        return prune_old_releases(current,previous,dry_run=mode=='preview',include_archives=False,extra_protected=archives)


def main():
    if sys.argv[1:2] == ['lighttpd-https']:
        if os.geteuid()!=0:raise UpdateError('Root richiesto')
        try:
            result = lighttpd_command(sys.argv[2:])
        except (UpdateError,ValueError,OSError,KeyError,subprocess.SubprocessError,zipfile.BadZipFile) as exc:
            print(json.dumps({'ok':False,'error':str(exc)[:320]},ensure_ascii=False))
            raise SystemExit(1)
        print(json.dumps(result,ensure_ascii=False))
        return
    if len(sys.argv) in (5,6) and sys.argv[1]=='web-upload':
        web,length,force=sys.argv[2:5]
        digest=sys.argv[5] if len(sys.argv)==6 else None
        if digest=='-':digest=None
        if os.geteuid()!=0 or force not in ('-','force') or (digest is not None and not re.fullmatch(r'[a-f0-9]{64}',digest)):
            raise UpdateError('Operazione web non valida')
        raw=receive_web_archive(sys.stdin.buffer,length)
        result=migrate(pathlib.Path(web),raw,digest,force)
        print('versione '+result['previous']+' -> '+result['version']+' [NATIVE]')
        print(json.dumps(result))
        return
    if len(sys.argv)==5 and sys.argv[1]=='pin-upload':
        pin_web_upload(*sys.argv[2:]);return
    if len(sys.argv)>=3 and sys.argv[1]=='release-cleanup':
        mode=sys.argv[2]
        if len(sys.argv)==3 and mode in ('preview','apply','select-preview','migrate-preview','archive-preview'):result=manual_release_cleanup(mode)
        elif len(sys.argv)==4 and mode in ('migrate-apply','archive-apply'):result=manual_release_cleanup(mode,sys.argv[3])
        elif len(sys.argv)>=5 and mode=='select-apply':result=manual_release_cleanup(mode,sys.argv[3],sys.argv[4:])
        else:raise UpdateError('Argomenti pulizia non validi')
        print(json.dumps(result,ensure_ascii=False));return
    if len(sys.argv)==3 and sys.argv[1]=='legacy-precommit-health' and VERSION_RX.fullmatch(sys.argv[2]):
        if os.geteuid()!=0:raise UpdateError('Root richiesto')
        print(legacy_precommit_health(sys.argv[2]));return
    if sys.argv[1:] == ['list-releases']:
        details = list_local_release_details()
        print(json.dumps({'ok': True, 'releases': [row['version'] for row in details], 'details': details}))
        return
    if len(sys.argv) in (4,5) and sys.argv[1] == 'rollback':
        # native-update rollback WEB VERSION [-]
        if len(sys.argv) == 5 and sys.argv[4] != '-':
            raise UpdateError('Flag rollback non valido')
        result = rollback_local_release(sys.argv[2], sys.argv[3], 'force')
        print('versione '+result['previous']+' -> '+result['version']+' [NATIVE-ROLLBACK]')
        print(json.dumps(result))
        return
    if len(sys.argv) not in (3,4,5):raise UpdateError('Uso: native-update WEB ZIP [SHA256] [force|-]')
    web,archive=map(pathlib.Path,sys.argv[1:3])
    extra=list(sys.argv[3:])
    if len(extra)==2 and extra[-1]=='-':
        extra.pop()
    digest=None;force='-'
    if len(extra)==2:digest,force=extra
    elif len(extra)==1:
        if extra[0] in ('force','-'):force=extra[0]
        else:digest=extra[0]
    elif len(extra)>2:
        raise UpdateError('Argomenti aggiornamento non validi')
    if force not in ('force','-'):raise UpdateError('Flag aggiornamento non valido')
    if digest in ('','-'):digest=None
    result=migrate(web,archive,digest,force)
    print('versione '+result['previous']+' -> '+result['version']+' [NATIVE]')
    print(json.dumps(result))

if __name__=='__main__':
    try:main()
    except (UpdateError, OSError, ValueError, KeyError, zipfile.BadZipFile, json.JSONDecodeError, subprocess.TimeoutExpired) as exc:
        print('IPTM native update rifiutato: '+str(exc),file=sys.stderr);sys.exit(1)
