"""Runs only inside a disposable Debian 13 CI container, never on a gateway."""
import hashlib
import os
from pathlib import Path
import shutil
import ssl
import subprocess
import sys
import time
import urllib.error
import urllib.request
from unittest.mock import patch

if not Path('/.dockerenv').exists() or Path.cwd()!=Path('/src') or os.geteuid()!=0:
    raise SystemExit('Requires the disposable trixie test container')
sys.path[:0] = ['/src/installer/setup','/src/extensions']
import install
import native_update as nu
import security_stack as su


def check(condition, message):
    if not condition:raise RuntimeError(message)


def get(url, context=None):
    with urllib.request.urlopen(url,timeout=4,context=context) as response:
        return response.read(512)


def start(site, port):
    process = subprocess.Popen(['lighttpd','-D','-f',str(site)])
    for _ in range(40):
        if process.poll() is not None:raise RuntimeError('lighttpd stopped')
        try:
            data=get('http://127.0.0.1:'+str(port)+'/iptables-manager.php')
        except urllib.error.URLError:
            time.sleep(.1)
            continue
        check(data==b'panel','PHP handler failed: '+repr(data))
        return process
    process.terminate()
    raise RuntimeError('HTTP not ready')


def exercise(web,site,port,tls_port,backend):
    default = Path('/etc/lighttpd/lighttpd.conf').read_bytes()
    before = site.read_bytes()
    current = start(site,port)
    https=None
    active=False
    def control(action,*args):
        nonlocal https,active
        if action=='daemon-reload':return
        check(args[-1]==nu.TLS_UNIT.name,'attempt to modify another service')
        if action=='start':
            unit=nu.TLS_UNIT.read_text()
            if shutil.which('systemd-analyze'):
                subprocess.run(['systemd-analyze','verify',str(nu.TLS_UNIT)],check=True)
            command=next(row.split('=',1)[1] for row in unit.splitlines() if row.startswith('ExecStart='))
            https=subprocess.Popen(command.split())
        elif action=='disable':
            active=False
            if https is not None:
                https.terminate()
                https.wait(timeout=10)
                https=None
        elif action=='enable':active=True
        else:check(action=='is-active' and https.poll() is None,'unexpected systemd operation')
    def owned(path,template):
        check(path==nu.TLS_UNIT,'unexpected unit')
        if not path.exists():return False
        check(template and path.read_bytes()==template,'unit drift')
        return True

    try:
        nu.check_dir(nu.TLS_STATE,create=True)
        params = dict(web=str(web),bind='127.0.0.1',port=tls_port,hostname='localhost')
        base='https://127.0.0.1:'+str(tls_port)
        status = {'lighttpd_active':True,'mod_openssl_available':True}
        with patch.object(nu,'tls_status',return_value=status),patch.object(nu,'tls_systemctl',control),patch.object(nu,'managed_unit',owned):
            preview=nu.tls_preview(params)
            check(backend in preview['snippet'],'unexpected PHP backend')
            nu.shared_transport().durable_json(nu.TLS_STATE/'plan.json',preview)
            result=nu.tls_apply(preview['sha256'])
            check(active and current.poll() is None,'HTTP process impacted')
            cert=nu.TLS_STATE/'backups'/result['backup_id']/'cert.pem'
            ctx=ssl.create_default_context(cafile=str(cert))
            check(get(base+'/iptables-manager.php',ctx)==b'panel','TLS failed')
            check(get('http://127.0.0.1:'+str(port)+'/other.php')==b'other','HTTP not preserved')
            try:get(base+'/other.php',ctx)
            except urllib.error.HTTPError as error:check(error.code==403,'unexpected access status')
            else:raise RuntimeError('Unrelated app exposed over TLS')
            nu.tls_restore(result['backup_id'])
            check(not active and not nu.TLS_UNIT.exists(),'unit not rolled back')
            check(get('http://127.0.0.1:'+str(port)+'/iptables-manager.php')==b'panel','HTTP rollback failed')
            check(before==site.read_bytes() and default==Path('/etc/lighttpd/lighttpd.conf').read_bytes(),'main config changed')
            preview=nu.tls_preview(params)
            nu.shared_transport().durable_json(nu.TLS_STATE/'plan.json',preview)
            with patch.object(nu,'tls_probe',side_effect=nu.UpdateError('simulated PHP failure')):
                try:nu.tls_apply(preview['sha256'])
                except nu.UpdateError as error:check('ripristinata' in str(error),'failed automatic rollback')
                else:raise RuntimeError('invalid health accepted')
            check(not nu.TLS_UNIT.exists() and not (nu.TLS_STATE/'active.json').exists(),'failed activation left active state')
            print('PASS: HTTP +',backend,'isolated TLS, access scope, manual and automatic rollback')
    finally:
        if https is not None:
            https.terminate()
            https.wait(timeout=10)
        current.terminate()
        current.wait(timeout=10)


def lab():
    install.use_lighttpd()
    subprocess.run(['useradd','--system','--user-group','--no-create-home','iptm-web'],check=True)
    Path('/run/iptm-lighttpd').mkdir()
    install.WEB.mkdir(parents=True)
    web = install.WEB/'iptables-manager.php'
    web.write_text("<?php /* APP_VERSION = '7.1.5'; IPTM_RELEASE_DIR */ echo isset($_GET['iptm_asset']) ? 'style' : 'panel';")
    css=nu.RELEASE_BASE/'7.1.5/assets/app.css'
    css.parent.mkdir(parents=True)
    css.write_bytes(b'style')
    (install.WEB/'other.php').write_text("<?php echo 'other';")
    install.lighttpd_files('127.0.0.1',18080)
    exercise(web,install.SITE,18080,18443,'mod_cgi')
    Path('/run/php').mkdir(exist_ok=True)
    fpm=subprocess.Popen(['php-fpm8.4','-F'])
    try:
        for _ in range(50):
            if Path('/run/php/php8.4-fpm.sock').is_socket():break
            time.sleep(.1)
        site=Path('/etc/lighttpd/existing.conf')
        site.write_text('''server.modules = ( "mod_access", "mod_fastcgi" )
server.document-root = "/var/www/iptm"
server.username = "www-data"
server.groupname = "www-data"
server.bind = "127.0.0.1"
server.port = 18081
fastcgi.server = ( ".php" => (( "socket" => "/run/php/php8.4-fpm.sock" )) )
''')
        with patch.object(nu,'LIGHTTPD_SITE',Path('/etc/no-dedicated-iptm')),patch.object(
                nu,'lighttpd_layout',return_value=(site,'lighttpd.service')):
            exercise(web,site,18081,18444,'mod_fastcgi')
    finally:
        fpm.terminate()
        fpm.wait(timeout=10)
    su.safe_dir()
    su.SU_INSTALL.mkdir(mode=0o700)
    data=(Path('suricata-atom/dist')/su.ATOM_DEB).read_bytes()
    check(hashlib.sha256(data).hexdigest()==su.ATOM_SHA,'Atom3 drift')
    for source in ('debian','custom'):
        version,pkg=su.su_target(source,data if source=='custom' else None)
        print('APT simulation only:',source,version,len(su.su_simulate(pkg,version,False)))
    check(su.su_inventory()[0]=='absent','APT preview mutated the container')


if __name__=='__main__':lab()
