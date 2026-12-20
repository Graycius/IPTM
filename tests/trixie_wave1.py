"""Runs only inside a disposable Debian 13 CI container, never on a gateway."""
import hashlib
import os
from pathlib import Path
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


def start():
    process = subprocess.Popen(['lighttpd','-D','-f',str(install.SITE)])
    for _ in range(40):
        if process.poll() is not None:raise RuntimeError('lighttpd stopped')
        try:
            data=get('http://127.0.0.1:18080/iptables-manager.php')
        except urllib.error.URLError:
            time.sleep(.1)
            continue
        check(data==b'panel','PHP handler failed: '+repr(data))
        return process
    process.terminate()
    raise RuntimeError('HTTP not ready')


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
    default = Path('/etc/lighttpd/lighttpd.conf').read_bytes()
    before = install.SITE.read_bytes()
    current = start()
    real_test = nu.tls_test

    def test(main, service, *, reload=False):
        nonlocal current
        real_test(main,service)
        if reload:
            current.terminate()
            current.wait(timeout=10)
            current=start()

    try:
        nu.check_dir(nu.TLS_STATE,create=True)
        params = dict(web=str(web),bind='127.0.0.1',port=18443,hostname='localhost')
        status = {'lighttpd_active':True,'mod_openssl_available':True}
        with patch.object(nu,'tls_status',return_value=status),patch.object(nu,'tls_test',test):
            preview=nu.tls_preview(params)
            nu.shared_transport().durable_json(nu.TLS_STATE/'plan.json',preview)
            result=nu.tls_apply(preview['sha256'])
            cert=nu.TLS_STATE/'backups'/result['backup_id']/'cert.pem'
            ctx=ssl.create_default_context(cafile=str(cert))
            check(get('https://127.0.0.1:18443/iptables-manager.php',ctx)==b'panel','TLS failed')
            check(get('http://127.0.0.1:18080/other.php')==b'other','HTTP not preserved')
            try:get('https://127.0.0.1:18443/other.php',ctx)
            except urllib.error.HTTPError as error:check(error.code==403,'unexpected access status')
            else:raise RuntimeError('Unrelated app exposed over TLS')
            nu.tls_restore(result['backup_id'])
            check(get('http://127.0.0.1:18080/iptables-manager.php')==b'panel','HTTP rollback failed')
            check(before==install.SITE.read_bytes() and default==Path('/etc/lighttpd/lighttpd.conf').read_bytes(),'main config changed')
            check(not (install.LIGHT/'conf-enabled'/nu.TLS_DROPIN).is_symlink(),'link not rolled back')
            print('PASS: HTTP + PHP CGI, isolated TLS, access scope, rollback')
    finally:
        current.terminate()
        current.wait(timeout=10)
    su.safe_dir()
    su.SU_INSTALL.mkdir(mode=0o700)
    data=(Path('suricata-atom/dist')/su.ATOM_DEB).read_bytes()
    check(hashlib.sha256(data).hexdigest()==su.ATOM_SHA,'Atom3 drift')
    for source in ('debian','custom'):
        version,pkg=su.su_target(source,data if source=='custom' else None)
        print('APT simulation only:',source,version,len(su.su_simulate(pkg,version,False)))
    check(su.su_inventory()[0]=='absent','APT preview mutated the container')


if __name__=='__main__':lab()
