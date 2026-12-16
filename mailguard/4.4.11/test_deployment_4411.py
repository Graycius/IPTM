#!/usr/bin/env python3
"""Actual filesystem, SQLite and root bridge; only systemd and provider network simulated."""
import json, os, sqlite3, sys, tempfile, zipfile, types
from pathlib import Path
from unittest.mock import patch
import backup_admin as a
import install_4411 as installer
m=a.m
def check(v,msg):
    if not v:raise AssertionError(msg)
def reject(fn):
    try:fn()
    except (RuntimeError,ValueError,OSError):return
    raise AssertionError('Expected rejection')
def payload(path):
    with zipfile.ZipFile(path) as z:return {k:z.read(k) for k in ('mailguard.py','mailguard_modules316.zip')}
def main():
    old,mid,last,prior,previous,base,native,prev431,prev432,prev433,prev434,prev435,prev436,prev437,prev438,prev440,prev441,prev442,prev443,prev444,prev445,prev446,prev447,prev448,prev449,prev4410,new=[payload(p) for p in sys.argv[1:]]
    package=Path(sys.argv[27]).resolve()
    check(os.geteuid()==0,'test root required')
    a.register_4411(new)
    with tempfile.TemporaryDirectory(prefix='mg410-test-') as td:
        root=Path(td);m.APP=root/'app'/'mailguard.py';m.APP.parent.mkdir()
        m.MOD=m.APP.with_name('mailguard_modules316.zip')
        m.STATE=root/'state';m.STATE.mkdir(mode=0o700)
        m.UPDATE=root/'update';m.UPDATE.mkdir(mode=0o755)
        m.DB=m.STATE/'mailguard.sqlite3'
        m.WEB=root/'web.json';m.WEB.write_text('{}')
        m.BACKUP_GUARD=root/'backup.guard'
        m.BACKUP_ROOT=root/'backups';m.BACKUP_ROOT.mkdir(mode=0o700)
        a.LOCK_PATH=root/'admin.lock';a.SHARED_LOCK_PATH=root/'shared.lock'
        a.INSTALL_DIR=root/'tools';a.LAUNCHER=root/'mailguard-backup'
        a.INSTALL_DIR.mkdir(mode=0o700)
        a.persist_registry();a.atomic_private(a.INSTALL_DIR/'staged.zip',package.read_bytes())
        running={m.CORE:True,m.PROXY:True,m.WATCHDOG_TIMER:True,m.WATCHDOG_SERVICE:False,installer.TIMER:True,installer.UNIT:False}
        fail=set()
        def active(unit):return running.get(unit,False)
        def command(*args,**kwargs):
            if args[:2]==('systemctl','show'):
                if args[4]=='LoadState':return 'loaded'
                if args[4]=='MainPID':return str(os.getpid())
                if args[4]=='ExecStart':return 'python3 /opt/iptm-mailguard/update_worker.py'
            if args[:2]==('systemctl','stop'):running[args[2]]=False;return ''
            if args[:2]==('systemctl','start'):running[args[2]]=True;return ''
            raise RuntimeError('Unexpected command '+repr(args))
        def stop():running[m.CORE]=running[m.PROXY]=False
        def start():running[m.CORE]=running[m.PROXY]=True
        versions={'4.0.1':old,'4.0.2':mid,'4.0.3':last,'4.1.0':prior,'4.1.1':previous,'4.2.0':base,'4.3.0':native,'4.3.1':prev431,'4.3.2':prev432,'4.3.3':prev433,'4.3.4':prev434,'4.3.5':prev435,'4.3.6':prev436,'4.3.7':prev437,'4.3.8':prev438,'4.4.0':prev440,'4.4.1':prev441,'4.4.2':prev442,'4.4.3':prev443,'4.4.4':prev444,'4.4.5':prev445,'4.4.6':prev446,'4.4.7':prev447,'4.4.8':prev448,'4.4.9':prev449,'4.4.10':prev4410,'4.4.11':new}
        def health(v):
            expected=versions[v]
            return v not in fail and running[m.CORE] and running[m.PROXY] and m.APP.read_bytes()==expected[m.APP.name] and m.MOD.read_bytes()==expected[m.MOD.name]
        def live(p):
            for target in (m.APP,m.MOD):target.write_bytes(p[target.name])
        # Root broker rejects URLs, prompts and arbitrary keys. Key is never
        # written to the web-readable result. Simulate only backend transport.
        now=int(a.time.time())
        data={k:0 for k in a.ADVISOR_NUMBERS};data.update({k:False for k in a.ADVISOR_FLAGS});data['worker_healthy']=True
        req={'created':now,'start':True,'data':data}
        check(a.advisor_validate(req,now)==data,'strict broker request')
        reject(lambda:a.advisor_validate(dict(req,url='http://attacker.invalid'),now))
        reject(lambda:a.advisor_validate(dict(req,data=dict(data,prompt='arbitrary')),now))
        reject(lambda:a.advisor_validate(dict(req,created=now-901),now))
        reject(lambda:a.advisor_validate(dict(req,data=dict(data,pending=True)),now))
        # Shared maintenance gate excludes concurrent IPTM update.
        def competing():
            with a.shared_update_lock():pass
        with a.shared_update_lock():reject(competing)
        key='b'*64
        with patch.object(a,'take_request',return_value=req),patch.object(a,'advisor_ram',return_value=1024),patch.object(a,'advisor_broker',return_value='Risultato sintetico') as infer,patch('full_update.pending',return_value=False):
            a.advisor_worker()
            out=m.UPDATE/'advisor-result-v441.json'
            check(json.loads(out.read_text())['state']=='ready','broker publishes status')
            check(key not in out.read_text() and (out.stat().st_mode&0o777)==0o644,'no secret in published status')
            check(infer.call_count==1 and infer.call_args.args==(req,),'validated aggregate only')
            a.advisor_worker()
            check(infer.call_count==1,'root rate limit')
            out.unlink()
        live(old)
        with sqlite3.connect(m.DB) as c:
            c.executescript("CREATE TABLE accounts(id INTEGER PRIMARY KEY,rev INTEGER,enabled INTEGER,active INTEGER); INSERT INTO accounts VALUES(1,10,0,0); CREATE TABLE manual_tasks(id INTEGER,state TEXT); CREATE TABLE move_intent(account INTEGER PRIMARY KEY,folder TEXT,validity INTEGER,uid INTEGER,kind TEXT,created INTEGER); CREATE TABLE professional_move_evidence(account INTEGER PRIMARY KEY,stamp INTEGER,target TEXT,target_validity INTEGER,floor INTEGER,size INTEGER,fingerprint TEXT); CREATE TABLE quarantine(id INTEGER PRIMARY KEY,account INTEGER,folder TEXT,validity INTEGER,uid INTEGER,state TEXT); CREATE TABLE learn_intent(fingerprint TEXT PRIMARY KEY,account INTEGER,folder TEXT,validity INTEGER,uid INTEGER,classification TEXT,created INTEGER); CREATE TABLE professional_learn_uncertain(account INTEGER,fingerprint TEXT,acknowledged INTEGER); CREATE TABLE restore_batch_v318(account INTEGER); CREATE TABLE retained(value TEXT); INSERT INTO retained VALUES('current');")
        def copy(num,p):
            d=m.BACKUP_ROOT/f'mailguard-pre-403-202001{num:02d}-000000-000000';d.mkdir(mode=0o700)
            for k,v in p.items():m.save_private(d/k,v)
            m.backup_db(d/'mailguard.sqlite3')
            m.save_private(d/'metadata.json',json.dumps({str(target):{'sha256':a.hash_bytes(p[target.name])} for target in (m.APP,m.MOD)}).encode())
            return d
        copies=[copy(i,p) for i,p in enumerate((old,mid,old,last,old),1)]
        unrelated=m.BACKUP_ROOT/'normal-user-backup';unrelated.mkdir()
        bad=m.BACKUP_ROOT/'mailguard-pre-403-20200106-000000-000000';bad.mkdir(mode=0o700)
        symlink=m.BACKUP_ROOT/'mailguard-pre-403-20200107-000000-000000';symlink.symlink_to(unrelated,target_is_directory=True)
        worker=m.APP.parent/'update_worker.py';worker.write_text('def main(): pass\n')
        worker.chmod(0o644)
        with patch.object(m,'active',active),patch.object(m,'cmd',command),patch.object(m,'stop_both',stop),patch.object(m,'start_both',start),patch.object(m,'wait_health',health),patch.object(a.pwd,'getpwnam',return_value=types.SimpleNamespace(pw_uid=0)):
            check(len(a.inventory()[0])==5,'five recognized copies')
            (m.UPDATE/'maintenance').touch()
            reject(a.prune);check(all(p.exists() for p in copies),'maintenance must preserve every backup')
            (m.UPDATE/'maintenance').unlink()
            # Actual installer with mocked systemd, fixed worker and root files.
            fail.add('4.4.11');reject(lambda:installer.apply(new,package))
            check(all(p.exists() for p in copies) and health('4.0.1'),'failed upgrade preserves original backups')
            check(worker.read_text()=='def main(): pass\n','legacy updater restored on failure')
            fail.clear()
            installer.apply(new,package)
            check(health('4.4.11') and len(a.inventory()[0])==3,'direct 4.0.1 upgrade and retention')
            check(b'backup_admin.py' in worker.read_bytes() and running[installer.TIMER],'fixed worker installed and timer restored')
            check(unrelated.exists() and bad.exists() and symlink.is_symlink(),'foreign or invalid copies untouched')
            check(not copies[0].exists(),'oldest removed')
            check(a.LAUNCHER.is_file() and (a.INSTALL_DIR/'known4411.json').is_file(),'persistent root tooling')
            # All three official versions can update without intermediate install.
            for v,p in [('4.0.2',mid),('4.0.3',last),('4.1.0',prior),('4.1.1',previous),('4.2.0',base),('4.3.0',native),('4.3.1',prev431),('4.3.2',prev432),('4.3.3',prev433),('4.3.4',prev434),('4.3.5',prev435),('4.3.6',prev436),('4.3.7',prev437),('4.3.8',prev438),('4.4.0',prev440),('4.4.1',prev441),('4.4.2',prev442),('4.4.3',prev443),('4.4.4',prev444),('4.4.5',prev445),('4.4.6',prev446),('4.4.7',prev447),('4.4.8',prev448),('4.4.9',prev449),('4.4.10',prev4410)]:
                live(p);installer.apply(new,package);check(health('4.4.11'),v+' direct upgrade')
            # Existing durable trash intent: no remote action and no DB rewind.
            live(prev432)
            with sqlite3.connect(m.DB) as c:
                c.execute("INSERT INTO move_intent VALUES(1,'Spam',17,101,'trash',12345)")
                c.execute("INSERT INTO professional_move_evidence VALUES(1,12345,'Trash',19,201,100,?)",('a'*64,))
                c.execute("INSERT INTO quarantine VALUES(1,1,'Spam',17,101,'Esito da verificare')")
            before=a.preserved_trash_intents('4.3.2','4.4.11')
            check(len(before)==1,'trash intent eligible')
            reject(lambda:a.preserved_trash_intents('4.3.2','4.4.11',True))
            with sqlite3.connect(m.DB) as c:c.execute('UPDATE accounts SET enabled=1')
            reject(lambda:installer.apply(new,package))
            check(health('4.3.2'),'active account rejected')
            with sqlite3.connect(m.DB) as c:
                c.execute('UPDATE accounts SET enabled=0')
                c.execute('UPDATE professional_move_evidence SET stamp=12346')
            reject(lambda:installer.apply(new,package))
            check(health('4.3.2'),'mismatched evidence rejected')
            with sqlite3.connect(m.DB) as c:c.execute('UPDATE professional_move_evidence SET stamp=12345')
            installer.apply(new,package)
            check(health('4.4.11') and a.preserved_trash_intents('4.3.2','4.4.11')==before,'intent, evidence and account unchanged through upgrade')
            with sqlite3.connect(m.DB) as c:
                c.execute('DELETE FROM move_intent')
                c.execute('DELETE FROM professional_move_evidence')
                c.execute('DELETE FROM quarantine')
            live(prev437)
            with sqlite3.connect(m.DB) as c:
                c.execute("INSERT INTO learn_intent VALUES(?,1,'Spam',17,801,'ham',12345)",('b'*64,))
            before=a.preserved_trash_intents('4.3.7','4.4.11')
            check(len(before)==1,'learning evidence eligible')
            reject(lambda:a.preserved_trash_intents('4.3.7','4.4.11',True))
            installer.apply(new,package)
            check(health('4.4.11') and a.preserved_trash_intents('4.3.7','4.4.11')==before,'learning evidence preserved through upgrade')
            with sqlite3.connect(m.DB) as c:c.execute('DELETE FROM learn_intent')
            index=json.loads((m.UPDATE/'backup-index-v410.json').read_text())
            check(index['version']=='4.4.11' and len(index['copies'])==3 and index['ignored']==2,'shared web inventory')
            ident=index['copies'][0]['id'];target=index['copies'][0]['version']
            with sqlite3.connect(m.DB) as c:
                c.execute("UPDATE retained SET value='after upgrade'")
                c.execute('UPDATE accounts SET enabled=1')
            reject(lambda:a.dispatch({'action':'rollback410','copy':ident}))
            reject(lambda:a.dispatch({'action':'rollback410','copy':'../../etc/passwd'}))
            reject(lambda:a.dispatch({'action':'install','zip':'fake','sha256':'fake'}))
            with sqlite3.connect(m.DB) as c:
                c.execute('UPDATE accounts SET enabled=0')
                c.execute("INSERT INTO manual_tasks VALUES(1,'In attesa')")
            reject(lambda:a.dispatch({'action':'rollback410','copy':ident}))
            with sqlite3.connect(m.DB) as c:c.execute('DELETE FROM manual_tasks')
            check(health('4.4.11'),'preflight rejection safe')
            # Root worker consumes actual unprivileged request format, checks identity, executes allowlisted rollback.
            req=m.STATE/'update-request.json'
            req.write_bytes(b'x'*2048);req.chmod(0o600)
            reject(a.worker);check(not req.exists(),'oversized legacy request consumed safely')
            req.symlink_to(m.DB)
            reject(a.worker);check(not req.is_symlink() and m.DB.is_file(),'symlink rejected without modifying target')
            req.write_text(json.dumps({'action':'rollback410','copy':ident}));req.chmod(0o600)
            a.worker()
            check(not req.exists() and health(target),'web-worker rollback complete')
            with sqlite3.connect(m.DB) as c:
                check(c.execute('SELECT value FROM retained').fetchone()==('after upgrade',),'live DB not rewound')
                check(c.execute('SELECT enabled,active FROM accounts').fetchone()==(0,0),'caselles paused')
            check(len(a.inventory()[0])==3,'retention after rollback')
            reject(lambda:a.rollback(4,True))
            # Restore known staged official runtime from the same root worker, no arbitrary ZIP.
            req.write_text(json.dumps({'action':'install410'}));req.chmod(0o600);a.worker()
            check(health('4.4.11'),'staged reinstall')
            req.write_text(json.dumps({'action':'prune410'}));req.chmod(0o600);a.worker()
            check(not req.exists() and len(a.inventory()[0])==3,'web cleanup shared inventory')
            check(len({row[2] for row in a.inventory()[0]})==3,'three distinct versions')
            running[m.CORE]=False;running[m.PROXY]=False
            target=a.choose_copies(a.inventory()[0],'4.4.11')[0][0][2]
            a.rollback(1,True)
            check(health(target),'rollback even when motor and proxy initially stopped')
            a.dispatch({'action':'install410'})
            check(health('4.4.11'),'staged reinstall after emergency rollback')
            check(json.loads(a.operation_file().read_text())['phase']=='complete','persistent deployment journal')
            a.atomic_private(a.INSTALL_DIR/'request420.json',b'{"phase":"claimed"}')
            req.write_text(json.dumps({'action':'prune410'}));req.chmod(0o600)
            reject(a.worker);check(req.exists(),'interrupted request not replayed')
            req.unlink();a.atomic_private(a.INSTALL_DIR/'request420.json',b'{"phase":"complete"}')
            # An independently corrupted retained DB must prevent all cleanup.
            extra=copy(8,mid);before=len(a.inventory()[0])
            latest=a.inventory()[0][0][1]/'mailguard.sqlite3'
            with latest.open('r+b') as f:f.seek(100);f.write(b'\x00'*128)
            try:a.prune()
            except (RuntimeError,sqlite3.DatabaseError):pass
            else:raise AssertionError('Corrupt retained DB accepted')
            check(len(a.inventory()[0])==before and extra.exists(),'no deletion when retained backup corrupt')
    print('Deployment: 4.0.1/2/3 direct, failed update recovery, root worker, web rollback, staged reinstall, retention and DB protection passed',flush=True)
if __name__=='__main__':main()
