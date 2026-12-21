#!/usr/bin/env python3
"""Installer fault injection with real files and SQLite; systemd and network simulated."""
import contextlib,io,json,os,sqlite3,sys,tempfile,zipfile
from pathlib import Path
from unittest.mock import patch
import install_322 as m

def main():
    base=Path(sys.argv[1]).read_bytes()
    with tempfile.TemporaryDirectory(prefix='mg322-deployment-') as td:
        root=Path(td)
        m.APP=root/'app'/'mailguard.py';m.APP.parent.mkdir()
        m.MOD=m.APP.with_name('mailguard_modules316.zip')
        m.STATE=root/'state';m.STATE.mkdir()
        m.UPDATE=root/'update';m.UPDATE.mkdir()
        m.DB=m.STATE/'mailguard.sqlite3'
        m.WEB=root/'web.json';m.WEB.write_text('{}')
        m.BACKUP_GUARD=root/'backup.guard'
        m.BACKUP_ROOT=root/'backups';m.BACKUP_ROOT.mkdir()
        current,source,m.EXPECTED=m.build_322(base,m.LOGIC_318)
        m.PACKAGE_SHA=m.sha(current)
        v=m.VERSION;m.VERSION='3.2.1'
        old,_,manifest=m.build_321(base,m.LOGIC_318)
        m.VERSION=v
        def extract(raw):
            with zipfile.ZipFile(io.BytesIO(raw)) as z:return {k:z.read(k) for k in ('mailguard.py','mailguard_modules316.zip')}
        old=extract(old);new=extract(current)
        running={m.CORE:True,m.PROXY:True,m.WATCHDOG_TIMER:True,m.WATCHDOG_SERVICE:False}
        fail=set()
        calls=[]
        def active(unit):return running.get(unit,False)
        def command(*args,**kwargs):
            calls.append(args)
            if args[:2]==('systemctl','show'):
                if args[4]=='LoadState':return 'loaded'
                if args[4]=='MainPID':return str(os.getpid())
            if args[:2]==('systemctl','stop'):
                running[args[2]]=False;return ''
            if args[:2]==('systemctl','start'):
                running[args[2]]=True;return ''
            raise RuntimeError('Unexpected command '+repr(args))
        def stop():
            running[m.CORE]=running[m.PROXY]=False
        def start():
            running[m.CORE]=running[m.PROXY]=True
        def health(ver):
            expected=new if ver=='3.2.2' else old
            return ver not in fail and running[m.CORE] and running[m.PROXY] and m.APP.read_bytes()==expected['mailguard.py'] and m.MOD.read_bytes()==expected['mailguard_modules316.zip']
        def reset():
            for p in (m.UPDATE/'maintenance',m.STATE/'maintenance-v317',m.DB):
                p.unlink(missing_ok=True)
            m.APP.write_bytes(old['mailguard.py']);m.MOD.write_bytes(old['mailguard_modules316.zip'])
            with sqlite3.connect(m.DB) as c:
                c.executescript("CREATE TABLE manual_tasks(id INTEGER,state TEXT); CREATE TABLE move_intent(account INTEGER); CREATE TABLE learn_intent(account INTEGER,fingerprint TEXT); CREATE TABLE professional_learn_uncertain(account INTEGER,fingerprint TEXT,acknowledged INTEGER); CREATE TABLE retained(value TEXT); INSERT INTO retained VALUES('preserve'); INSERT INTO learn_intent VALUES(1,'old'); INSERT INTO professional_learn_uncertain VALUES(1,'old',123);")
            running.update({m.CORE:True,m.PROXY:True,m.WATCHDOG_TIMER:True})
            fail.clear();calls.clear()
        def verify_state(expected,markers=False):
            m.require(m.APP.read_bytes()==expected['mailguard.py'] and m.MOD.read_bytes()==expected['mailguard_modules316.zip'],'runtime bytes')
            m.require((m.UPDATE/'maintenance').exists()==markers and (m.STATE/'maintenance-v317').exists()==markers,'maintenance markers')
            with sqlite3.connect(m.DB) as c:
                m.require(c.execute('SELECT value FROM retained').fetchone()==('preserve',),'database retained')
                m.require(c.execute('SELECT COUNT(*) FROM learn_intent').fetchone()==(1,),'archived intent retained')
        def reject():
            try:m.apply(new)
            except RuntimeError:return
            raise RuntimeError('expected update rejection')
        with patch.object(m.os,'geteuid',return_value=0),patch.object(m,'active',active),patch.object(m,'cmd',command),patch.object(m,'stop_both',stop),patch.object(m,'start_both',start),patch.object(m,'wait_health',health):
            reset()
            m.require(m.snapshot()==([],0,0),'archived intent must not block installation')
            m.apply(new);verify_state(new)
            m.require(running[m.WATCHDOG_TIMER],'watchdog restored')
            m.require(any((p/'mailguard.sqlite3').exists() for p in m.BACKUP_ROOT.iterdir()),'backup exists')
            m.apply(new);verify_state(new)
            reset();fail.add('3.2.2');reject();verify_state(old)
            m.require(running[m.CORE] and running[m.PROXY] and running[m.WATCHDOG_TIMER],'rollback services restored')
            reset();fail.update(('3.2.2','3.2.1'));reject();verify_state(old,True)
            m.require(not running[m.WATCHDOG_TIMER],'watchdog remains paused when rollback unhealthy')
            reset();(m.UPDATE/'maintenance').touch();reject()
            m.require(m.APP.read_bytes()==old['mailguard.py'] and (m.UPDATE/'maintenance').exists(),'concurrent maintenance untouched')
            reset();m.APP.write_bytes(b'VERSION = "3.2.1"\n');reject()
            m.require(m.APP.read_bytes()==b'VERSION = "3.2.1"\n','modified base refused')
        print('Deployment: 6 simulated installation/rollback scenarios passed',flush=True)
if __name__=='__main__':main()
