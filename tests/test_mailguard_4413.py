#!/usr/bin/env python3
"""Exercise the candidate's real runtime against temporary SQLite and loopback HTTP only."""
import argparse
import concurrent.futures
import contextlib
import http.client
import importlib.util
import json
import os
import secrets
import sys
import tempfile
import threading
import time
import types
import urllib.parse
import zipfile
from pathlib import Path
from unittest.mock import patch


def require(value, message):
    if not value:
        raise AssertionError(message)


def run(package, expected_version='4.4.13'):
    with tempfile.TemporaryDirectory(prefix='mg4413-regression-') as td:
        root = Path(td)
        with zipfile.ZipFile(package) as z:
            require(json.loads(z.read('manifest.json'))['version'] == expected_version, 'version')
            for name in ('mailguard.py', 'mailguard_modules316.zip'):
                (root / name).write_bytes(z.read(name))
        # Unrelated package updates are disabled in this fixture. No external calls.
        update = types.ModuleType('update_format')
        update.parse = lambda *a: require(False, 'unexpected updater call')
        update.MAX_ZIP = 262144
        update.version = lambda v: tuple(map(int, v.split('.')))
        sys.modules['update_format'] = update
        paths = {k: str(root / n) for k, n in {'MAILGUARD_STATE': 'state', 'MAILGUARD_UPDATE_ROOT': 'update', 'MAILGUARD_WEB': 'web.json', 'MAILGUARD_CONFIG': 'admin.json', 'MAILGUARD_KEY': 'key'}.items()}
        with patch.dict(os.environ, paths):
            spec = importlib.util.spec_from_file_location('mg4413_test', root / 'mailguard.py')
            m = importlib.util.module_from_spec(spec)
            sys.modules[spec.name] = m
            spec.loader.exec_module(m)
        m.BACKUP_GUARD = root / 'backup.guard'
        m.cipher = lambda: object()
        m.encrypt = lambda value: 'enc:v1:' + value
        m.decrypt = lambda value: value.removeprefix('enc:v1:')
        m.av_mode = lambda: 'off'
        m.bayes_isolated = lambda: False
        m.campaign_identity = lambda a: '%064x' % a['id']
        m.init()
        now = int(time.time())
        with m.db() as c:
            for aid in (1, 2):
                c.execute('INSERT INTO accounts(id,label,host,username,auth,secret,client_id,client_secret,folder,threshold,online,history,enabled,active,rev) VALUES(?,?,?,?,?,?,?,?,?,?,?,?,?,?,?)', (aid, 'Fixture', 'imap.example.org', str(aid), 'password', '', '', '', 'Spam', 8, 1, 1, 1, 1, 10))
            a = dict(c.execute('SELECT * FROM accounts WHERE id=1').fetchone())
            identity = m.campaign_identity(a)
            for i in range(10):
                c.execute('INSERT INTO campaign_v292 VALUES(?,?,?,?,?,?)', (1, identity, '%064x' % (i+1), '%016x' % i, 'ham', now-1))
                c.execute('INSERT INTO campaign_v292 VALUES(?,?,?,?,?,?)', (1, identity, '%064x' % (i+101), '%016x' % (i+100), 'spam', now-1))
            c.execute('INSERT INTO campaign_v292 VALUES(?,?,?,?,?,?)', (1, identity, 'f'*64, 'f'*16, 'spam', now+3600))
        if expected_version in ('4.4.21','4.4.22'):
            from qa_timings import measure_scheduler
            measure_scheduler(m)
        def rows():
            with m.db() as c:
                c.execute('PRAGMA query_only=ON')
                c.execute('BEGIN')
                return {r['id']: r for r in m.learning_rows_v447(c)}
        r = rows()
        require(r[1]['ham']==10 and r[1]['spam']==10 and r[2]['spam']==0, 'future campaign excluded; account isolation')
        with m.db() as c:
            c.execute('INSERT INTO learn_intent VALUES(?,?,?,?,?,?,?)', ('a'*64, 1, 'INBOX', 1, 1, 'ham', now))
        require(rows()[1]['blocked'] and not rows()[2]['blocked'], 'pending learning scoped to account')
        with patch.object(m,'cached_campaign_sketch_v443',side_effect=AssertionError('blocked classifier must abstain before sketch')):
            require(m.learned_campaign_v442(a,b'fixture') is None, 'uncertain learning abstains')
        with m.db() as c:
            c.execute('DELETE FROM learn_intent WHERE account=1')
            c.execute('INSERT INTO campaign_v292 VALUES(?,?,?,?,?,?)', (1, identity, 'e'*64, '0000000000000000', 'spam', now-1))
        require(rows()[1]['conflicts']==1, 'conflicting labels counted')
        with patch.object(m,'cached_campaign_sketch_v443',side_effect=AssertionError('conflict must abstain before sketch')):
            require(m.learned_campaign_v442(a,b'fixture') is None, 'conflict abstains')
        with m.db() as c:
            c.execute('INSERT INTO institutional_accounts VALUES(1)')
        r=rows()
        require(r[1]['restricted'] and r[1]['budget']==0 and not r[2]['restricted'], 'institutional restrictions isolated')
        with patch.object(m,'feedback_identity',return_value=('0'*64,'sender-fixture')):
            with m.db() as c:
                for i in range(3):
                    c.execute('INSERT INTO professional_feedback VALUES(?,?,?,?,?)', (2,str(i),'sender-fixture','spam',now+3600))
            require(m.sender_feedback_signals({'id':2},b'fixture')==[], 'future sender feedback excluded')
        print('PASS: SQLite learning scope, pending intents, label conflicts, institutional restrictions and future timestamps')
        # Verify the exact session transition under contention; no IMAP or Rspamd.
        handler=object.__new__(m.Handler)
        sid, session=m.new_session('login')
        gate=threading.Barrier(2)
        def consume():
            gate.wait(timeout=5)
            return handler.replace_session(sid,'ok',session)
        with concurrent.futures.ThreadPoolExecutor(max_workers=2) as pool:
            results=list(pool.map(lambda _:consume(),range(2)))
        require(sum(x[0] is not None for x in results)==1 and sid not in m.SESSIONS, 'single atomic session replacement')
        sid, session=m.new_session('login')
        session['expires']=time.monotonic()-1
        require(handler.replace_session(sid,'ok',session)==(None,None), 'expired session rejected')
        sid, session=m.new_session('login')
        require(handler.replace_session(sid,'ok',dict(session))==(None,None), 'different identity rejected')
        print('PASS: atomic session replacement, expiration and exact object identity')
        # Real HTTP requests on an ephemeral loopback socket with a synchronized password check.
        server=m.Server(('127.0.0.1',0),m.Handler)
        host='127.0.0.1:'+str(server.server_port)
        server.web={'scheme':'http','hosts':[host]}
        server.cfg={}
        worker=threading.Thread(target=server.serve_forever,daemon=True)
        worker.start()
        try:
            sid, session=m.new_session('login')
            gate=threading.Barrier(2)
            def verified(_password,_cfg):
                gate.wait(timeout=5)
                return True
            def login():
                conn=http.client.HTTPConnection('127.0.0.1',server.server_port,timeout=10)
                data=urllib.parse.urlencode({'username':'admin','password':secrets.token_urlsafe(16),'csrf':session['csrf']})
                try:
                    conn.request('POST','/login',body=data,headers={'Host':host,'Origin':'http://'+host,'Cookie':'mailguard-http='+sid,'Content-Type':'application/x-www-form-urlencoded'})
                    response=conn.getresponse();response.read();return response.status
                finally:conn.close()
            with patch.object(m,'verify_password',side_effect=verified), concurrent.futures.ThreadPoolExecutor(max_workers=2) as pool:
                codes=list(pool.map(lambda _:login(),range(2)))
            require(sorted(codes)==[303,403],('concurrent HTTP responses',codes))
            require(sid not in m.SESSIONS,'HTTP consumes old session')
        finally:
            server.shutdown();server.server_close();worker.join(timeout=5)
        print('PASS: concurrent real HTTP login (one redirect, one rejection), HTTP preserved')


if __name__ == '__main__':
    parser=argparse.ArgumentParser(description=__doc__)
    parser.add_argument('--package',type=Path,required=True)
    parser.add_argument('--expected-version',choices=('4.4.13','4.4.14','4.4.15','4.4.16','4.4.17','4.4.18','4.4.19', '4.4.20','4.4.21','4.4.22'),default='4.4.13')
    args=parser.parse_args();run(args.package,args.expected_version)
