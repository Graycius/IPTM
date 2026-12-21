#!/usr/bin/env python3
"""Verified cumulative MailGuard 4.1.1 installer for exact 4.0.1/2/3/4.1.0/4.1.1."""
import argparse, io, json, os, signal, sys, tempfile, zipfile, stat
from pathlib import Path
import backup_admin as admin
import build_411 as builder
HERE=Path(__file__).resolve().parent
m=admin.m
TIMER='iptm-mailguard-update.timer'
UNIT='iptm-mailguard-update.service'
def prepare(base,package):
    admin.need(base.stat().st_size<2*1024*1024 and package.stat().st_size<2*1024*1024,'Dimensione pacchetto non valida')
    runtime,source=builder.build(base.read_bytes())
    admin.need(package.read_bytes()==runtime,'Pacchetto diverso dalla build riproducibile')
    with zipfile.ZipFile(io.BytesIO(runtime)) as z:m.EXPECTED=json.loads(z.read('manifest.json'))
    m.VERSION='4.1.1';m.PACKAGE_SHA=builder.sha(runtime)
    with tempfile.TemporaryDirectory(prefix='mg410-') as td:payload=m.verify(package,Path(td))
    admin.register_411(payload)
    return payload
def worker_file():
    path=m.APP.parent/'update_worker.py'
    st=path.lstat()
    admin.need(stat.S_ISREG(st.st_mode) and st.st_uid==0 and not st.st_mode&0o022 and st.st_nlink==1 and st.st_size<256*1024,'Updater non regolare')
    old=path.read_bytes()
    admin.need(b'update_worker' in m.cmd('systemctl','show',UNIT,'-p','ExecStart','--value').encode(),'Unità updater non riconosciuta')
    admin.need(b'def main(' in old or b'backup_admin.py' in old,'Updater non riconosciuto')
    return path,old,st
def apply(payload,package):
    with admin.admin_lock():
        version,_,_=admin.current_payload()
        admin.need(not m.conflict() and not (m.UPDATE/'maintenance').exists() and not (m.STATE/'maintenance-v317').exists(),'Manutenzione concorrente')
        path,old,meta=worker_file()
        timer_on=m.active(TIMER)
        # No legacy updater may remove or overwrite maintenance while deployment is in progress.
        if timer_on:m.cmd('systemctl','stop',TIMER)
        changed=False
        try:
            if m.active(UNIT):m.cmd('systemctl','stop',UNIT)
            admin.need(not m.conflict() and not (m.UPDATE/'maintenance').exists() and not (m.STATE/'maintenance-v317').exists(),'Manutenzione concorrente')
            admin.install_tools()
            admin.persist_registry()
            admin.atomic_private(admin.INSTALL_DIR/'staged.zip',package.read_bytes())
            old_backup=admin.INSTALL_DIR/'previous-update-worker.py'
            if not old_backup.exists():admin.atomic_private(old_backup,old)
            m.atom(path,(HERE/'update_worker.py').read_bytes(),meta)
            changed=True
            try:admin.deploy(version,payload)
            except BaseException:
                # Restore old root worker only if previous runtime is still intact and no unresolved maintenance remains.
                if not (m.UPDATE/'maintenance').exists() and not (m.STATE/'maintenance-v317').exists():
                    try:
                        if admin.current_payload()[0]==version:m.atom(path,old,meta);changed=False
                    except Exception:pass
                raise
            print('MailGuard 4.1.1: Spam e addestramento; Impostazioni e strumenti → Aggiornamenti.',flush=True)
        finally:
            if timer_on and not (m.UPDATE/'maintenance').exists() and not (m.STATE/'maintenance-v317').exists():m.cmd('systemctl','start',TIMER)
def main():
    p=argparse.ArgumentParser(description=__doc__)
    modes=p.add_mutually_exclusive_group(required=True);modes.add_argument('--apply',action='store_true');modes.add_argument('--verify-only',action='store_true')
    p.add_argument('--base-package',type=Path,default=HERE/'BASE_410.zip')
    p.add_argument('--package',type=Path,default=HERE/'MailGuard_Rspamd_4.1.1_UPDATE_SSH.zip')
    a=p.parse_args();payload=prepare(a.base_package,a.package)
    if a.verify_only:print('Pacchetto 4.1.1 verificato; nessuna modifica.');return
    apply(payload,a.package)
if __name__=='__main__':
    os.umask(0o077)
    signal.signal(signal.SIGTERM,lambda *_: (_ for _ in ()).throw(KeyboardInterrupt()))
    try:main()
    except (Exception,KeyboardInterrupt) as e:raise SystemExit('ERRORE: '+str(e))
