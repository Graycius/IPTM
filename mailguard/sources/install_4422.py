#!/usr/bin/env python3
"""Verified cumulative MailGuard 4.4.22 installer for exact 4.0.1/2/3/4.1.0/4.1.1/4.2.0/4.3.0/4.3.1/4.3.2/4.3.3/4.3.4/4.3.5/4.3.6/4.3.7/4.3.8/4.4.0/4.4.1/4.4.2/4.4.3/4.4.4/4.4.5/4.4.6/4.4.7/4.4.8/4.4.9/4.4.10/4.4.11/4.4.12/4.4.13/4.4.14/4.4.15/4.4.17/4.4.18/4.4.19/4.4.20 runtimes."""
import argparse, io, json, os, signal, subprocess, sys, tempfile, time, zipfile, stat
from pathlib import Path
import backup_admin as admin
import build_4422 as builder
import full_update
HERE=Path(__file__).resolve().parent
m=admin.m
TIMER='iptm-mailguard-update.timer'
UNIT='iptm-mailguard-update.service'
def prepare(source_root,package):
    admin.need(package.stat().st_size<2*1024*1024,'Dimensione pacchetto non valida')
    runtime,_=builder.build(source_root)
    admin.need(package.read_bytes()==runtime,'Pacchetto diverso dalla build nativa riproducibile')
    outer=m.readzip(runtime,{'manifest.json','mailguard.py','mailguard_modules316.zip'},2*1024*1024)
    manifest=json.loads(outer['manifest.json'])
    admin.need(manifest['version']==builder.VERSION,'Manifest incompatibile')
    modules=m.readzip(outer['mailguard_modules316.zip'],{builder.PREFIX+n for n in builder.NAMES}|{builder.PREFIX+"genietto_core/"+n for n in builder.CORE_FILES},512*1024)
    for k,v in manifest['sha256'].items():admin.need(builder.sha(outer[k])==v,'Digest non valido')
    compile(outer['mailguard.py'],'mailguard.py','exec')
    for k,v in modules.items():compile(v,k,'exec')
    with tempfile.TemporaryDirectory(prefix='mg443-') as td:
        # The 4.0.1 regression harness extracts individual functions into a
        # synthetic context. Supply the new pagination dependencies there;
        # the full native regression independently exercises their real code.
        import inspect
        source = inspect.getsource(m.regression)
        marker = "stubs.update(recovery_stats_v319="
        admin.need(source.count(marker)==1,'Harness di regressione non riconosciuto')
        source = source.replace(marker, "stubs.update(page_size=lambda session,query,key:100,page_size_select=lambda size:'')\n        " + marker)
        # Extend only the synthetic in-memory operations-page schema; historical installer stays immutable.
        anchor = 'CREATE TABLE quarantine(state TEXT);'
        admin.need(source.count(anchor)==1,'Schema harness non riconosciuto')
        source = source.replace(anchor,anchor+' CREATE TABLE operation_archive_v449(task INTEGER PRIMARY KEY,archived INTEGER NOT NULL);')
        namespace = dict(vars(m))
        exec(compile(source,'<native compatibility regression>','exec'),namespace)
        n=namespace['regression']([v.decode('utf-8') for v in modules.values()],Path(td),'native')
        print('Native source compile, CRC and synthetic checks:',n,flush=True)
    payload={k:outer[k] for k in ('mailguard.py','mailguard_modules316.zip')}
    admin.register_4422(payload)
    return payload
def worker_file():
    path=m.APP.parent/'update_worker.py'
    st=path.lstat()
    admin.need(stat.S_ISREG(st.st_mode) and st.st_uid==0 and not st.st_mode&0o022 and st.st_nlink==1 and st.st_size<256*1024,'Updater non regolare')
    old=path.read_bytes()
    admin.need(b'update_worker' in m.cmd('systemctl','show',UNIT,'-p','ExecStart','--value').encode(),'Unità updater non riconosciuta')
    admin.need(b'def main(' in old or b'backup_admin.py' in old,'Updater non riconosciuto')
    return path,old,st
def snapshot_admin(worker):
    # Preserve all root components that this installer may replace, not user data.
    root=admin.INSTALL_DIR
    root.mkdir(mode=0o700,parents=True,exist_ok=True);admin.private(root,True)
    txn=root/'admin-txn420'
    admin.need(not txn.exists() and not txn.is_symlink(),'Transazione amministrativa precedente incompleta: verifica da SSH')
    targets=[worker,admin.LAUNCHER,*[root/n for n in ('backup_admin.py','install_401.py','known4411.json','staged.zip','previous-update-worker.py','full_update.py')]]
    entries=[]
    for p in targets:
        if p.exists() or p.is_symlink():
            st=p.lstat()
            admin.need(stat.S_ISREG(st.st_mode) and st.st_uid==0 and st.st_nlink==1 and not st.st_mode&0o022 and st.st_size<4*1024*1024,'Componente amministrativo non sicuro')
            entries.append((p,p.read_bytes(),st))
        else:entries.append((p,None,None))
    txn.mkdir(mode=0o700)
    for i,(p,data,st) in enumerate(entries):
        if data is not None:m.save_private(txn/str(i),data)
    m.save_private(txn/'metadata.json',json.dumps([{'path':str(p),'file':str(i) if data is not None else None,'mode':stat.S_IMODE(st.st_mode) if st else None,'uid':st.st_uid if st else None,'gid':st.st_gid if st else None,'sha256':admin.hash_bytes(data) if data is not None else None} for i,(p,data,st) in enumerate(entries)]).encode())
    for directory in (txn,root):
        fd=os.open(directory,os.O_DIRECTORY)
        try:os.fsync(fd)
        finally:os.close(fd)
    return txn,entries
def finish_admin(txn,entries,restore=False):
    if restore:
        for p,data,st in reversed(entries):
            if data is not None:m.atom(p,data,st)
            elif p.exists() or p.is_symlink():
                x=p.lstat()
                admin.need(stat.S_ISREG(x.st_mode) and x.st_uid==0 and x.st_nlink==1,'Componente cambiato durante ripristino')
                p.unlink()
    # Inventory is private and fixed, never recursively delete an unknown path.
    expected={'metadata.json'}|{str(i) for i,(_,data,_) in enumerate(entries) if data is not None}
    admin.need({p.name for p in txn.iterdir()}==expected,'Inventario transazione cambiato')
    for n in expected:admin.private(txn/n);(txn/n).unlink()
    txn.rmdir()
    fd=os.open(txn.parent,os.O_DIRECTORY)
    try:os.fsync(fd)
    finally:os.close(fd)
def resume_timer():
    # A transient systemd failure after committing the runtime is not a
    # reason to replay the installer. Restore the original timer state.
    for attempt in range(3):
        try:
            m.cmd('systemctl','start',TIMER,timeout=15)
            if m.active(TIMER):return
        except (OSError,RuntimeError,subprocess.TimeoutExpired):pass
        if attempt<2:time.sleep(1)
    raise RuntimeError('Timer aggiornamenti non riattivato: verifica systemctl da SSH')

def apply(payload,package):
    with admin.admin_lock(wait_seconds=45):
        full_update.allow_install(builder.VERSION)
        version,_,_=admin.current_payload()
        admin.need(not m.conflict() and not (m.UPDATE/'maintenance').exists() and not (m.STATE/'maintenance-v317').exists(),'Manutenzione concorrente')
        path,old,meta=worker_file()
        timer_on=m.active(TIMER)
        # Do not stop a running root updater mid-mutation; refuse instead.
        admin.need(not m.active(UNIT),'Updater già in corso')
        txn=None;safe=True
        try:
            if timer_on:m.cmd('systemctl','stop',TIMER)
            admin.need(not m.active(UNIT) and not m.conflict() and not (m.UPDATE/'maintenance').exists() and not (m.STATE/'maintenance-v317').exists(),'Manutenzione concorrente')
            admin.check_journal()
            admin.check_requests()
            txn,entries=snapshot_admin(path)
            admin.install_tools()
            admin.persist_registry()
            admin.atomic_private(admin.INSTALL_DIR/'staged.zip',package.read_bytes())
            old_backup=admin.INSTALL_DIR/'previous-update-worker.py'
            if not old_backup.exists():admin.atomic_private(old_backup,old)
            m.atom(path,(HERE/'update_worker.py').read_bytes(),meta)
            admin.deploy(version,payload)
            finish_admin(txn,entries);txn=None
            print('MailGuard 4.4.22: Spam e addestramento; Impostazioni e strumenti → Aggiornamenti.',flush=True)
        except BaseException:
            if txn is not None:
                try:
                    safe=not (m.UPDATE/'maintenance').exists() and not (m.STATE/'maintenance-v317').exists() and admin.current_payload()[0]==version
                    if safe:finish_admin(txn,entries,restore=True);txn=None
                except BaseException:safe=False
            if not safe:print('ATTENZIONE: transazione amministrativa conservata; verificare da SSH',flush=True)
            raise
        finally:
            if timer_on and safe and txn is None and not (m.UPDATE/'maintenance').exists() and not (m.STATE/'maintenance-v317').exists():
                primary=sys.exc_info()[0]
                try:resume_timer()
                except Exception:
                    if primary is None:raise
                    print('ATTENZIONE: timer aggiornamenti non riattivato; verifica da SSH',file=sys.stderr,flush=True)
def main():
    p=argparse.ArgumentParser(description=__doc__)
    modes=p.add_mutually_exclusive_group(required=True);modes.add_argument('--apply',action='store_true');modes.add_argument('--verify-only',action='store_true')
    p.add_argument('--source-root',type=Path,default=HERE/'src')
    p.add_argument('--package',type=Path,default=HERE/'MailGuard_Rspamd_4.4.22_UPDATE_SSH.zip')
    a=p.parse_args();payload=prepare(a.source_root,a.package)
    if a.verify_only:print('Pacchetto 4.4.22 verificato; nessuna modifica.');return
    apply(payload,a.package)
if __name__=='__main__':
    os.umask(0o077)
    signal.signal(signal.SIGTERM,lambda *_: (_ for _ in ()).throw(KeyboardInterrupt()))
    try:main()
    except (Exception,KeyboardInterrupt) as e:raise SystemExit('ERRORE: '+str(e))
