#!/usr/bin/env python3
"""Real filesystem/SQLite retention; coordinated deployment with simulated systemd."""
import json, os, sqlite3, sys, tempfile, zipfile
from pathlib import Path
from unittest.mock import patch
import backup_admin as a
m=a.m
def check(v,msg):
    if not v:raise AssertionError(msg)
def reject(fn):
    try:fn()
    except RuntimeError:return
    raise AssertionError('Expected rejection')
def payload(path):
    with zipfile.ZipFile(path) as z:return {k:z.read(k) for k in ('mailguard.py','mailguard_modules316.zip')}
def main():
    old,mid,new=[payload(p) for p in sys.argv[1:]]
    check(os.geteuid()==0,'test root required for ownership validation')
    with tempfile.TemporaryDirectory(prefix='mg403-retention-test-') as td:
        root=Path(td);m.APP=root/'app'/'mailguard.py';m.APP.parent.mkdir()
        m.MOD=m.APP.with_name('mailguard_modules316.zip')
        m.STATE=root/'state';m.STATE.mkdir()
        m.UPDATE=root/'update';m.UPDATE.mkdir()
        m.DB=m.STATE/'mailguard.sqlite3'
        m.WEB=root/'web.json';m.WEB.write_text('{}')
        m.BACKUP_GUARD=root/'backup.guard'
        m.BACKUP_ROOT=root/'backups';m.BACKUP_ROOT.mkdir(mode=0o700)
        a.LOCK_PATH=root/'admin.lock'
        a.INSTALL_DIR=root/'tools';a.LAUNCHER=root/'mailguard-backup'
        running={m.CORE:True,m.PROXY:True,m.WATCHDOG_TIMER:True,m.WATCHDOG_SERVICE:False}
        fail=set()
        def active(unit):return running.get(unit,False)
        def command(*args,**kwargs):
            if args[:2]==('systemctl','show'):
                if args[4]=='LoadState':return 'loaded'
                if args[4]=='MainPID':return str(os.getpid())
            if args[:2]==('systemctl','stop'):running[args[2]]=False;return ''
            if args[:2]==('systemctl','start'):running[args[2]]=True;return ''
            raise RuntimeError('Unexpected command '+repr(args))
        def stop():running[m.CORE]=running[m.PROXY]=False
        def start():running[m.CORE]=running[m.PROXY]=True
        versions={'4.0.1':old,'4.0.2':mid,'4.0.3':new}
        def health(v):
            expected=versions[v]
            return v not in fail and running[m.CORE] and running[m.PROXY] and m.APP.read_bytes()==expected[m.APP.name] and m.MOD.read_bytes()==expected[m.MOD.name]
        def live(p):
            for target in (m.APP,m.MOD):target.write_bytes(p[target.name])
        live(old)
        with sqlite3.connect(m.DB) as c:
            c.executescript("CREATE TABLE accounts(enabled INTEGER,active INTEGER); INSERT INTO accounts VALUES(0,0); CREATE TABLE manual_tasks(id INTEGER,state TEXT); CREATE TABLE move_intent(account INTEGER); CREATE TABLE learn_intent(account INTEGER,fingerprint TEXT); CREATE TABLE professional_learn_uncertain(account INTEGER,fingerprint TEXT,acknowledged INTEGER); CREATE TABLE restore_batch_v318(account INTEGER); CREATE TABLE retained(value TEXT); INSERT INTO retained VALUES('current');")
        def copy(num,p):
            d=m.BACKUP_ROOT/f'mailguard-pre-403-202001{num:02d}-000000-000000';d.mkdir(mode=0o700)
            for k,v in p.items():m.save_private(d/k,v)
            m.backup_db(d/'mailguard.sqlite3')
            m.save_private(d/'metadata.json',json.dumps({str(target):{'sha256':a.hash_bytes(p[target.name])} for target in (m.APP,m.MOD)}).encode())
            return d
        copies=[copy(i,p) for i,p in enumerate((old,mid,old,mid,old),1)]
        unrelated=m.BACKUP_ROOT/'normal-user-backup';unrelated.mkdir()
        bad=m.BACKUP_ROOT/'mailguard-pre-403-20200106-000000-000000';bad.mkdir(mode=0o700)
        symlink=m.BACKUP_ROOT/'mailguard-pre-403-20200107-000000-000000';symlink.symlink_to(unrelated,target_is_directory=True)
        with patch.object(m,'active',active),patch.object(m,'cmd',command),patch.object(m,'stop_both',stop),patch.object(m,'start_both',start),patch.object(m,'wait_health',health):
            check(len(a.inventory()[0])==5,'five recognized copies')
            (m.UPDATE/'maintenance').touch()
            reject(a.prune);check(all(p.exists() for p in copies),'maintenance must preserve every backup')
            (m.UPDATE/'maintenance').unlink()
            # Failed update may create a recovery backup but must not remove any older copy.
            fail.add('4.0.3');reject(lambda:a.deploy('4.0.1',new))
            check(all(p.exists() for p in copies) and health('4.0.1'),'failed update retention')
            fail.clear()
            a.deploy('4.0.1',new)
            check(health('4.0.3') and len(a.inventory()[0])==3,'successful upgrade retains three')
            check(unrelated.exists() and bad.exists() and symlink.is_symlink(),'unrelated and invalid copies untouched')
            check(not copies[0].exists(),'oldest copy removed')
            # Keep current state, not the database stored in the chosen backup.
            with sqlite3.connect(m.DB) as c:
                c.execute("UPDATE retained SET value='after upgrade'")
                c.execute('UPDATE accounts SET enabled=1')
            reject(lambda:a.rollback(1,True))
            with sqlite3.connect(m.DB) as c:
                c.execute('UPDATE accounts SET enabled=0')
                c.execute("INSERT INTO manual_tasks VALUES(1,'In attesa')")
            reject(lambda:a.rollback(1,True))
            with sqlite3.connect(m.DB) as c:c.execute('DELETE FROM manual_tasks')
            reject(lambda:a.rollback(1,False))
            check(health('4.0.3'),'preflight rejection did not change runtime')
            a.rollback(1,True)
            check(health('4.0.1'),'rollback to official 4.0.1')
            with sqlite3.connect(m.DB) as c:
                check(c.execute('SELECT value FROM retained').fetchone()==('after upgrade',),'live DB not rewound')
                check(c.execute('SELECT enabled,active FROM accounts').fetchone()==(0,0),'caselles paused')
            check(len(a.inventory()[0])==3,'retention after rollback')
            reject(lambda:a.rollback(4,True))
            # An independently corrupted retained DB must prevent all cleanup.
            extra=copy(8,mid)
            before=len(a.inventory()[0])
            latest=a.inventory()[0][0][1]/'mailguard.sqlite3'
            with latest.open('r+b') as f:f.seek(100);f.write(b'\x00'*128)
            try:a.prune()
            except (RuntimeError,sqlite3.DatabaseError):pass
            else:raise AssertionError('Corrupt retained DB was accepted')
            check(len(a.inventory()[0])==before and extra.exists(),'no deletion when retained backup corrupt')
    print('Retention: successful/failed upgrades, three copies, symlink/foreign protection, maintenance exclusion, guarded rollback, DB preservation and corruption refusal passed',flush=True)
if __name__=='__main__':main()
