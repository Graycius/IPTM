#!/usr/bin/env python3
"""Unified 4.0.3 update from 4.0.1/4.0.2 or install retention on 4.0.3."""
import argparse, io, json, os, signal, sys, tempfile, zipfile
from pathlib import Path
import backup_admin as admin
HERE=Path(__file__).resolve().parent
sys.path.insert(0,str(HERE if (HERE/'build_403.py').is_file() else HERE.parent))
import build_403 as builder
m=admin.m
def prepare(base,package):
    admin.need(base.stat().st_size<2*1024*1024 and package.stat().st_size<2*1024*1024,'Dimensione pacchetto non valida')
    runtime,source=builder.build(base.read_bytes())
    admin.need(package.read_bytes()==runtime,'Pacchetto diverso dalla build riproducibile')
    with zipfile.ZipFile(io.BytesIO(runtime)) as z:m.EXPECTED=json.loads(z.read('manifest.json'))
    m.VERSION='4.0.3';m.PACKAGE_SHA=builder.sha(runtime)
    with tempfile.TemporaryDirectory(prefix='mg403-retention-') as td:payload=m.verify(package,Path(td))
    admin.need(admin.known_payload(payload[m.APP.name],payload[m.MOD.name])=='4.0.3','Runtime target inatteso')
    return payload
def main():
    p=argparse.ArgumentParser(description=__doc__)
    modes=p.add_mutually_exclusive_group(required=True);modes.add_argument('--apply',action='store_true');modes.add_argument('--verify-only',action='store_true')
    p.add_argument('--base-package',type=Path,default=HERE/'BASE_402.zip')
    p.add_argument('--package',type=Path,default=HERE/'MailGuard_Rspamd_4.0.3_UPDATE_SSH.zip')
    a=p.parse_args();payload=prepare(a.base_package,a.package)
    if a.verify_only:print('Pacchetto 4.0.3 verificato; nessuna modifica.');return
    with admin.admin_lock():
        version,_,_=admin.current_payload()
        admin.need(not m.conflict() and not (m.UPDATE/'maintenance').exists() and not (m.STATE/'maintenance-v317').exists(),'Manutenzione concorrente')
        admin.install_tools()
        admin.deploy(version,payload)
        print('Gestione copie: mailguard-backup lista | pulisci | rollback NUMERO --conferma',flush=True)
if __name__=='__main__':
    os.umask(0o077)
    signal.signal(signal.SIGTERM,lambda *_: (_ for _ in ()).throw(KeyboardInterrupt()))
    try:main()
    except (Exception,KeyboardInterrupt) as e:raise SystemExit('ERRORE: '+str(e))
