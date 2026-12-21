"""MailGuard panel state transitions, using the real handler and in-memory SQLite."""
import base64
import contextvars
import hashlib
import hmac
import http.cookies
import http.server
import json
import re
import runpy
import secrets
import sqlite3
import struct
import tempfile
import threading
import time
import unittest
import urllib.parse
from email.message import Message
from pathlib import Path
from types import SimpleNamespace

MODULES = Path(__file__).resolve().parents[1] / 'mailguard/4.4.16/src/mailguard_modules316'


class PanelTest(unittest.TestCase):
    def setUp(self):
        tmp = tempfile.TemporaryDirectory()
        self.addCleanup(tmp.cleanup)
        store = sqlite3.connect(':memory:')
        self.addCleanup(store.close)
        store.executescript('CREATE TABLE security(key TEXT PRIMARY KEY,value TEXT);'
                            'CREATE TABLE auth_attempts_v310(token,peer,session,created);')
        # Model the storage boundary with a random opaque reference, no real keys.
        vault = {}
        def seal(value):
            ref = secrets.token_hex(16)
            vault[ref] = value
            return ref
        self.clock = SimpleNamespace(time=lambda: self.now, monotonic=time.monotonic)
        self.now = 1800000000
        self.m = m = SimpleNamespace(
            base64=base64, hashlib=hashlib, hmac=hmac, http=http, json=json,
            re=re, secrets=secrets, sqlite3=sqlite3, struct=struct, time=self.clock,
            urllib=urllib, AUTH_LOCK=threading.RLock(), SESSIONS={}, db=lambda: store,
            encrypt=seal, decrypt=vault.__getitem__, e=str, CSS='', csrf=lambda: '',
            CSRF=contextvars.ContextVar('csrf'), REQUEST_HOST_V317=contextvars.ContextVar('host'),
            BaseHTTPRequestHandler=http.server.BaseHTTPRequestHandler,
            ThreadingHTTPServer=http.server.ThreadingHTTPServer,
            BACKUP_GUARD=Path(tmp.name)/'backup', WEB=Path(tmp.name)/'web',
            parse_form=lambda raw, limit: urllib.parse.parse_qs(raw.decode(), max_num_fields=limit))
        for module in ('u13_accounts', 'u14_security_updates', 'u15_http'):
            runpy.run_path(str(MODULES/(module+'.py')))['bind'](m)
        self.password = secrets.token_urlsafe(24)
        m.verify_password = lambda value, cfg: value == self.password
        self.h = object.__new__(m.Handler)
        self.h.server = SimpleNamespace(web={'hosts':['panel.test'], 'scheme':'https'}, cfg={})
        self.h.client_address = ('127.0.0.1', 1234)
        self.sid, _ = m.new_session('login')

    def post(self, path, **fields):
        h = self.h
        fields.setdefault('csrf', self.m.SESSIONS[self.sid]['csrf'])
        raw = urllib.parse.urlencode(fields).encode()
        h.path = path
        h.headers = Message()
        scheme = h.server.web['scheme']
        h.headers['Host'] = 'panel.test'
        h.headers['Origin'] = scheme+'://panel.test'
        h.headers['Cookie'] = ('__Host-mailguard=' if scheme=='https' else 'mailguard-http=')+self.sid
        h.headers['Content-Type'] = 'application/x-www-form-urlencoded'
        h.headers['Content-Length'] = str(len(raw))
        h.read_request_body = lambda n: raw[:n]
        replies = []
        h.reply = lambda status, body=b'', location=None, cookie=None: replies.append((status, location, cookie))
        h.do_POST()
        self.assertEqual(len(replies), 1)
        status, location, cookie = replies[0]
        if cookie:
            self.assertTrue(self.sid not in self.m.SESSIONS and cookie != self.sid)
            self.sid = cookie
        return status, location

    def login(self):
        return self.post('/login', username='admin', password=self.password)

    def test_lifecycle(self):
        m = self.m
        self.assertEqual(self.login(), (303,'/'))
        self.assertEqual(self.post('/security', action='enroll', password=self.password, csrf='')[0], 403)
        self.assertEqual(self.post('/security', action='enroll', password=self.password), (303,'/otp'))
        self.assertFalse(m.panel_totp_enabled())
        candidate = m.SESSIONS[self.sid]['candidate']
        other, _ = m.new_session('ok')
        code = m.totp(candidate, self.now//30)
        self.assertEqual(self.post('/otp', code=code), (303,'/security'))
        self.assertNotIn(other,m.SESSIONS)
        self.assertTrue(m.panel_totp_enabled())
        self.assertFalse(any(row[0]==candidate for row in m.db().execute('SELECT value FROM security')))
        self.sid, _ = m.new_session('login')
        self.assertEqual(self.login(), (303,'/otp'))
        self.assertEqual(self.post('/updates')[0], 403)
        self.assertEqual(self.post('/otp', code=code)[0], 401)
        self.now += 60
        code = m.totp(candidate, self.now//30)
        self.assertEqual(self.post('/otp', code=code), (303,'/'))
        self.assertEqual(self.post('/security', action='disable', password=self.password, code=code)[0],401)
        self.now += 60
        code = m.totp(candidate, self.now//30)
        self.assertEqual(self.post('/security', action='disable', password=secrets.token_urlsafe(), code=code)[0],403)
        self.assertTrue(m.panel_totp_enabled())
        self.assertEqual(self.post('/security', action='disable', password=self.password, code=code),(303,'/'))
        self.assertFalse(m.panel_totp_enabled())
        self.assertEqual(m.SESSIONS[self.sid]['stage'],'login')
        self.assertEqual(self.login(),(303,'/'))

    def test_limits_and_transport(self):
        self.h.server.web['scheme']='http'
        self.assertEqual(self.login(),(303,'/'))
        self.assertEqual(self.post('/security',action='enroll',password=self.password)[0],403)
        self.assertFalse(self.m.panel_totp_enabled())
        self.sid, _ = self.m.new_session('otp')
        for _ in range(8):
            self.assertEqual(self.post('/otp',code='bad')[0],401)
        self.assertEqual(self.post('/otp',code='bad')[0],429)

    def test_expired_enrollment_does_not_activate(self):
        self.login()
        self.post('/security',action='enroll',password=self.password)
        session = self.m.SESSIONS[self.sid]
        session['expires'] = time.monotonic()-1
        self.assertEqual(self.post('/otp',code=self.m.totp(session['candidate'],self.now//30))[0],403)
        self.assertFalse(self.m.panel_totp_enabled())


if __name__ == '__main__':
    unittest.main()
