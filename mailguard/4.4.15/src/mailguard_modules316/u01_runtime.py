def bind(_mg_context316):
    import urllib.error, contextvars, struct, io, http.cookies, ipaddress, tempfile, email, email.policy, email.parser, zipfile
    _mg_context316.urllib = urllib
    _mg_context316.contextvars = contextvars
    _mg_context316.struct = struct
    _mg_context316.io = io
    _mg_context316.http = http
    _mg_context316.ipaddress = ipaddress
    _mg_context316.tempfile = tempfile
    _mg_context316.email = email
    _mg_context316.email = email
    _mg_context316.email = email
    _mg_context316.zipfile = zipfile
    from cryptography.fernet import Fernet
    _mg_context316.Fernet = Fernet
    from update_format import parse as parse_update, MAX_ZIP, version as update_version
    _mg_context316.parse_update = parse_update
    _mg_context316.MAX_ZIP = MAX_ZIP
    _mg_context316.update_version = update_version
    _mg_context316.VERSION = '4.4.15'
    import csv, shutil, errno, functools
    _mg_context316.csv = csv
    _mg_context316.shutil = shutil
    _mg_context316.errno = errno
    _mg_context316.functools = functools
    from http import HTTPStatus
    _mg_context316.HTTPStatus = HTTPStatus
    import array, bisect, collections, math, selectors, sys, concurrent.futures, unicodedata, socket, stat, pwd
    _mg_context316.array = array
    _mg_context316.bisect = bisect
    _mg_context316.collections = collections
    _mg_context316.math = math
    _mg_context316.selectors = selectors
    _mg_context316.sys = sys
    _mg_context316.concurrent = concurrent
    _mg_context316.unicodedata = unicodedata
    _mg_context316.socket = socket
    _mg_context316.stat = stat
    _mg_context316.pwd = pwd
    from email.utils import getaddresses
    _mg_context316.getaddresses = getaddresses
    from html.parser import HTMLParser
    _mg_context316.HTMLParser = HTMLParser
    import argparse, base64, contextlib, hashlib, hmac, html, imaplib, json, logging, os, re, secrets, sqlite3, ssl, subprocess, threading, time, urllib.parse, urllib.request
    _mg_context316.argparse = argparse
    _mg_context316.base64 = base64
    _mg_context316.contextlib = contextlib
    _mg_context316.hashlib = hashlib
    _mg_context316.hmac = hmac
    _mg_context316.html = html
    _mg_context316.imaplib = imaplib
    _mg_context316.json = json
    _mg_context316.logging = logging
    _mg_context316.os = os
    _mg_context316.re = re
    _mg_context316.secrets = secrets
    _mg_context316.sqlite3 = sqlite3
    _mg_context316.ssl = ssl
    _mg_context316.subprocess = subprocess
    _mg_context316.threading = threading
    _mg_context316.time = time
    _mg_context316.urllib = urllib
    _mg_context316.urllib = urllib
    from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
    _mg_context316.BaseHTTPRequestHandler = BaseHTTPRequestHandler
    _mg_context316.ThreadingHTTPServer = ThreadingHTTPServer
    from pathlib import Path
    _mg_context316.Path = Path
    _mg_context316.STATE = _mg_context316.Path(_mg_context316.os.environ.get('MAILGUARD_STATE', '/var/lib/iptm-mailguard'))
    _mg_context316.CONFIG = _mg_context316.Path(_mg_context316.os.environ.get('MAILGUARD_CONFIG', '/etc/iptm-mailguard/admin.json'))
    _mg_context316.PORT = 8787
    _mg_context316.KEY = _mg_context316.Path(_mg_context316.os.environ.get('MAILGUARD_KEY', '/etc/iptm-mailguard/credentials.key'))
    _mg_context316.UPDATE_ROOT = _mg_context316.Path(_mg_context316.os.environ.get('MAILGUARD_UPDATE_ROOT', '/var/lib/iptm-mailguard-update'))
    _mg_context316.BACKUP_GUARD = _mg_context316.Path('/run/iptm-mailguard-backup-v311.json')
    _mg_context316.MAX_ACCOUNTS = 32

    class PolicyBarrier:
        """Writer-priority reentrant policy barrier. Account leases protect same-mailbox state.
    Shared holders may commit independent account intents, then release SQLite before
    IMAP MOVE. Global policy changes and Bayes learning take the exclusive side.
    No read-to-write upgrade: callers must leave the shared section first.
    """

        def __init__(self):
            self.cv = _mg_context316.threading.Condition()
            self.readers = {}
            self.writer = None
            self.depth = 0
            self.waiting = 0

        def acquire(self, blocking=True):
            owner = _mg_context316.threading.get_ident()
            with self.cv:
                if self.writer == owner:
                    self.depth += 1
                    return True
                if owner in self.readers:
                    raise RuntimeError('Upgrade lock politica non consentito')
                if not blocking and (self.writer is not None or self.readers or self.waiting):
                    return False
                self.waiting += 1
                try:
                    self.cv.wait_for(lambda: self.writer is None and (not self.readers))
                    self.writer = owner
                    self.depth = 1
                    return True
                finally:
                    self.waiting -= 1
                    self.cv.notify_all()

        def release(self):
            with self.cv:
                if self.writer != _mg_context316.threading.get_ident():
                    raise RuntimeError('Lock politica non posseduto')
                self.depth -= 1
                if not self.depth:
                    self.writer = None
                    self.cv.notify_all()

        def __enter__(self):
            self.acquire()
            return self

        def __exit__(self, *exc):
            self.release()

        @_mg_context316.contextlib.contextmanager
        def shared(self):
            owner = _mg_context316.threading.get_ident()
            with self.cv:
                self.cv.wait_for(lambda: self.writer == owner or owner in self.readers or (self.writer is None and (not self.waiting)))
                self.readers[owner] = self.readers.get(owner, 0) + 1
            try:
                yield
            finally:
                with self.cv:
                    self.readers[owner] -= 1
                    if not self.readers[owner]:
                        del self.readers[owner]
                    self.cv.notify_all()
    _mg_context316.PolicyBarrier = PolicyBarrier

    class AccountBusy(ValueError):
        """No operation started; retry is safe only when raised by lease acquisition."""
    _mg_context316.AccountBusy = AccountBusy

    class AccountLeases:
        """Non-blocking reentrant account leases. Registry entries exist only while owned.
    Acquire before database/global locks; never wait while holding another lock.
    Dedicated IDLE sockets are notification-only and excluded from command leases.
    """

        def __init__(self, backup_pending=lambda: False, max_keys=None):
            self.guard = _mg_context316.threading.Lock()
            self.owners = {}
            self.backup_pending = backup_pending
            self.max_keys = max_keys

        @_mg_context316.contextlib.contextmanager
        def hold(self, key):
            owner = _mg_context316.threading.get_ident()
            with self.guard:
                old = self.owners.get(key)
                if old and old[0] != owner:
                    raise _mg_context316.AccountBusy('Casella occupata: riprovare al termine del ciclo IMAP')
                if not old and (self.backup_pending() or (self.max_keys is not None and len(self.owners)>=self.max_keys)):
                    raise _mg_context316.AccountBusy('Backup coordinato in corso')
                self.owners[key] = (owner, old[1] + 1 if old else 1)
            try:
                yield
            finally:
                with self.guard:
                    current = self.owners[key]
                    if current[1] == 1:
                        del self.owners[key]
                    else:
                        self.owners[key] = (owner, current[1] - 1)

        def idle(self):
            with self.guard:
                return not self.owners
    _mg_context316.AccountLeases = AccountLeases

    def browse_seconds(maximum):
        end=_mg_context316.BROWSE_DEADLINE.get()
        if end is None:return maximum
        remaining=end-_mg_context316.time.monotonic()
        if remaining<=0:raise TimeoutError('Scadenza consultazione IMAP')
        return min(maximum,remaining)

    @_mg_context316.contextlib.contextmanager
    def interactive_policy():
        if not _mg_context316.LOCK.acquire(False):
            raise _mg_context316.AccountBusy('Operazione protetta in corso: nessuna modifica eseguita; riprova')
        try:yield
        finally:_mg_context316.LOCK.release()
    _mg_context316.browse_seconds=browse_seconds
    _mg_context316.interactive_policy=interactive_policy

    def account_key(a):
        if isinstance(a, int):
            return (str(_mg_context316.STATE), a)
        try:
            aid = a['id']
        except (KeyError, IndexError):
            return (str(_mg_context316.STATE), 'provisional', a['host'].lower(), a['username'])
        return (str(_mg_context316.STATE), int(aid))
    _mg_context316.account_key = account_key

    def serialized_account(key, background=False):

        def decorate(fn):

            @_mg_context316.functools.wraps(fn)
            def wrapped(*args, **kwargs):
                lease = _mg_context316.ACCOUNT_LEASES.hold(_mg_context316.account_key(key(*args, **kwargs)))
                try:
                    lease.__enter__()
                except _mg_context316.AccountBusy:
                    if background:
                        return None
                    raise
                try:
                    return fn(*args, **kwargs)
                finally:
                    lease.__exit__(None, None, None)
            return wrapped
        return decorate
    _mg_context316.serialized_account = serialized_account

    def quarantine_account(ident):
        with _mg_context316.db() as c:
            row = c.execute('SELECT account FROM quarantine WHERE id=?', (ident,)).fetchone()
        if not row:
            raise ValueError('Messaggio non disponibile')
        return row[0]
    _mg_context316.quarantine_account = quarantine_account

    class SocketDeadline:
        """Absolute I/O budget. Abort the socket, not an unrelated future command."""

        def __init__(self, sock, seconds):
            self.sock = sock
            self.expired = False
            self.timer = _mg_context316.threading.Timer(seconds, self.abort)
            self.timer.daemon = True

        def abort(self):
            self.expired = True
            with _mg_context316.contextlib.suppress(OSError):
                self.sock.shutdown(_mg_context316.socket.SHUT_RDWR)

        def __enter__(self):
            self.timer.start()
            return self

        def __exit__(self, *exc):
            self.timer.cancel()
            self.timer.join()
            if self.expired:
                raise TimeoutError('Scadenza operazione di rete')
    _mg_context316.SocketDeadline = SocketDeadline

    class EngineGate:
        """Concurrent read-only scans, exclusive learning with writer priority."""

        def __init__(self):
            self.cv = _mg_context316.threading.Condition()
            self.readers = 0
            self.writer = False
            self.waiting = 0

        @_mg_context316.contextlib.contextmanager
        def scan(self):
            start = _mg_context316.time.monotonic()
            with self.cv:
                self.cv.wait_for(lambda: not self.writer and (not self.waiting))
                self.readers += 1
            _mg_context316.perf_add(engine_wait_count=1, engine_wait_seconds=_mg_context316.time.monotonic() - start)
            try:
                yield
            finally:
                with self.cv:
                    self.readers -= 1
                    self.cv.notify_all()

        @_mg_context316.contextlib.contextmanager
        def learn(self):
            with self.cv:
                self.waiting += 1
                try:
                    self.cv.wait_for(lambda: not self.writer and (not self.readers))
                    self.writer = True
                finally:
                    self.waiting -= 1
            try:
                yield
            finally:
                with self.cv:
                    self.writer = False
                    self.cv.notify_all()
    _mg_context316.EngineGate = EngineGate

    def request_shape(headers, command, target):
        if not target.startswith('/') or target.startswith('//') or any((ord(x) < 33 or ord(x) == 127 for x in target)):
            return 403
        if headers.defects:
            # BaseHTTPRequestHandler parses only the headers. The email parser
            # then reports a missing multipart body before it can be read.
            # Accept only this exact pair, and validate the body separately.
            expected=(_mg_context316.email.errors.StartBoundaryNotFoundDefect,
                      _mg_context316.email.errors.MultipartInvariantViolationDefect)
            if not (command=='POST' and target in ('/updates','/analyzer')
                    and headers.get_content_type()=='multipart/form-data' and headers.get_boundary()
                    and tuple(map(type,headers.defects))==expected):
                return 400
        for name in ('Content-Length', 'Content-Type', 'Transfer-Encoding', 'Expect'):
            if len(headers.get_all(name, [])) > 1:
                return 400
        if any(('\r' in v or '\n' in v for _, v in headers.raw_items())):
            return 400
        if headers.get_all('Transfer-Encoding', []) or headers.get_all('Expect', []):
            return 400
        if command != 'POST' and headers.get('Content-Length', '0') != '0':
            return 400
        return None
    _mg_context316.request_shape = request_shape

    def parse_form(body,max_fields=64):
        text = body.decode('utf-8', 'strict')
        if _mg_context316.re.search('%(?![0-9A-Fa-f]{2})', text):
            raise ValueError('Codifica modulo non valida')
        return _mg_context316.urllib.parse.parse_qs(text, keep_blank_values=True, max_num_fields=max_fields, strict_parsing=True, errors='strict')
    _mg_context316.parse_form = parse_form
    _mg_context316.LOCK = _mg_context316.PolicyBarrier()
    _mg_context316.ACCOUNT_LEASES = _mg_context316.AccountLeases(lambda: _mg_context316.BACKUP_GUARD.exists())
    _mg_context316.TOKEN_REFRESH_LEASES = _mg_context316.AccountLeases(lambda: _mg_context316.BACKUP_GUARD.exists())
    _mg_context316.BROWSE_LEASES = _mg_context316.AccountLeases(lambda: _mg_context316.BACKUP_GUARD.exists(), max_keys=2)
    _mg_context316.BROWSE_CONTEXT = _mg_context316.contextvars.ContextVar('browse_readonly_411', default=False)
    _mg_context316.BROWSE_DEADLINE = _mg_context316.contextvars.ContextVar('browse_deadline_420', default=None)
    _mg_context316.ENGINE_GATE = _mg_context316.EngineGate()
    _mg_context316.CSRF = _mg_context316.contextvars.ContextVar('csrf', default='')
    _mg_context316.WEB = _mg_context316.Path(_mg_context316.os.environ.get('MAILGUARD_WEB', '/etc/iptm-mailguard/web.json'))
    _mg_context316.AUTH_LOCK = _mg_context316.threading.RLock()
    _mg_context316.SESSIONS = {}
    _mg_context316.REQUEST_HOST_V317 = _mg_context316.contextvars.ContextVar('mg_request_host_v317', default='')
    _mg_context316.MANUAL_RESTORE_ID_V317 = _mg_context316.contextvars.ContextVar('mg_restore_id_v317', default=0)
    _mg_context316.FAILURES = []
    _mg_context316.TLS = _mg_context316.ssl.create_default_context()
    _mg_context316.MAX_BYTES = 25 * 1024 * 1024
    _mg_context316.BATCH = 5
    _mg_context316.MAX_BATCH = 24
    _mg_context316.SLICE_SECONDS = 40
    _mg_context316.BUSY_DELAY = 1
    _mg_context316.REQUEST_HOST = _mg_context316.contextvars.ContextVar('request_host', default=None)
    _mg_context316.MANUAL_MUTATION = _mg_context316.contextvars.ContextVar('manual_mutation', default=True)
    _mg_context316.MANUAL_POOL = _mg_context316.contextvars.ContextVar('manual_pool', default=False)
    _mg_context316.ROUND_PRIORITY = {}
    _mg_context316.ROUND_PRIORITY_LOCK = _mg_context316.threading.Lock()
    _mg_context316.PERF_LOCK = _mg_context316.threading.Lock()
    _mg_context316.PERF = {'engine_count': 0, 'engine_seconds': 0.0, 'metadata_batches': 0, 'metadata_saved': 0, 'metadata_fallbacks': 0, 'uid_cache_hits': 0, 'token_cache_hits': 0, 'persistent_count': 0, 'persistent_fallbacks': 0, 'imap_reused': 0, 'imap_opened': 0, 'duplicate_scores': 0, 'messages_done': 0, 'memory_pauses': 0, 'av_count': 0, 'av_seconds': 0.0, 'classic_confirmations': 0, 'engine_disagreements': 0, 'imap_body_count': 0, 'imap_body_seconds': 0.0, 'imap_body_batches': 0, 'imap_body_saved': 0, 'extra_deferred': 0, 'manual_seconds': 0.0, 'manual_count': 0, 'engine_wait_count': 0, 'engine_wait_seconds': 0.0, 'db_open_count': 0, 'db_open_seconds': 0.0}

    def perf_add(**values):
        with _mg_context316.PERF_LOCK:
            for k, v in values.items():
                _mg_context316.PERF[k] += v
    _mg_context316.perf_add = perf_add

    def available_kib():
        try:
            m = _mg_context316.re.search('^MemAvailable:\\s+(\\d+) kB', _mg_context316.Path('/proc/meminfo').read_text(), _mg_context316.re.M)
            return int(m.group(1)) if m else 0
        except OSError:
            return 0
    _mg_context316.available_kib = available_kib










    def restore_status_v320(enabled,active,block=False):
        return ('Ripristino lotto verificato' if block else 'Ripristino verificato')+(': filtro gia in pausa, resta in pausa' if not enabled else ': simulazione ripristinata' if not active else ': filtro attivo ripristinato')

    _mg_context316.restore_status_v320 = restore_status_v320

    def batch_limit():
        return _mg_context316.MAX_BATCH
    _mg_context316.batch_limit = batch_limit

    def slice_allowed(deadline, processed):
        return not _mg_context316.maintenance() and _mg_context316.memory_available() and (processed == 0 or _mg_context316.time.monotonic() < deadline)
    _mg_context316.slice_allowed = slice_allowed
    _mg_context316.SEARCH_MAX = 50000
    _mg_context316.SEARCH_PROBES = 8
    _mg_context316.WAKE = _mg_context316.threading.Event()
    _mg_context316.SCAN_NOW_LOCK = _mg_context316.threading.Lock()
    _mg_context316.SCAN_NOW = set()

    def request_scan(aid):
        with _mg_context316.SCAN_NOW_LOCK:
            _mg_context316.SCAN_NOW.add(aid)
    _mg_context316.request_scan = request_scan

    def consume_scan_requests():
        with _mg_context316.SCAN_NOW_LOCK:
            requests = set(_mg_context316.SCAN_NOW)
            _mg_context316.SCAN_NOW.clear()
            return requests
    _mg_context316.consume_scan_requests = consume_scan_requests
    _mg_context316.SCAN_CONTEXT = _mg_context316.contextvars.ContextVar('scan_context', default=False)
    _mg_context316.SCORE_CACHE = _mg_context316.collections.OrderedDict()
    _mg_context316.SCORE_CACHE_LOCK = _mg_context316.threading.Lock()
    _mg_context316.CACHE_TTL = 600
    _mg_context316.CACHE_MAX = 4000
    _mg_context316.ACCOUNT_WORKERS = 2
    _mg_context316.SCAN_TIMES = _mg_context316.collections.OrderedDict()
    _mg_context316.SCAN_TIMES_LOCK = _mg_context316.threading.Lock()
    _mg_context316.ROUND_HEALTH_LOCK = _mg_context316.threading.Lock()
    _mg_context316.ROUND_HEALTH = {}

    def worker_is_healthy(now=None):
        now = _mg_context316.time.monotonic() if now is None else now
        with _mg_context316.ROUND_HEALTH_LOCK:
            return now - _mg_context316.WORKER_TICK < 1800 and (not _mg_context316.MANUAL_JOB_STARTED or now - _mg_context316.MANUAL_JOB_STARTED < 1800) and all((now - stamp < 1800 for stamp in _mg_context316.ROUND_HEALTH.values()))
    _mg_context316.worker_is_healthy = worker_is_healthy

    def note_progress(aid, folder, amount):
        if not amount:
            return
        _mg_context316.perf_add(messages_done=amount)
        now = _mg_context316.time.monotonic()
        with _mg_context316.ROUND_HEALTH_LOCK:
            if aid in _mg_context316.ROUND_HEALTH:
                _mg_context316.ROUND_HEALTH[aid] = now
        with _mg_context316.SCAN_TIMES_LOCK:
            key = (str(_mg_context316.STATE), aid, folder)
            q = _mg_context316.SCAN_TIMES.setdefault(key, _mg_context316.collections.deque(maxlen=512))
            q.append((now, amount))
            _mg_context316.SCAN_TIMES.move_to_end(key)
            while q and now - q[0][0] > 600:
                q.popleft()
            while len(_mg_context316.SCAN_TIMES) > 128:
                _mg_context316.SCAN_TIMES.popitem(last=False)
    _mg_context316.note_progress = note_progress

    def scan_rate(aid, folder):
        now = _mg_context316.time.monotonic()
        with _mg_context316.SCAN_TIMES_LOCK:
            q = _mg_context316.SCAN_TIMES.get((str(_mg_context316.STATE), aid, folder), ())
            recent = [(t, n) for t, n in q if now - t <= 600]
        if len(recent) < 2 or now - recent[0][0] < 30 or now - recent[-1][0] > 120:
            return None
        return 60 * sum((n for _, n in recent[1:])) / max(1, now - recent[0][0])
    _mg_context316.scan_rate = scan_rate
    _mg_context316.LOG = _mg_context316.logging.getLogger('mailguard')
    _mg_context316.PROVIDERS = {'google': ('imap.gmail.com', 'https://oauth2.googleapis.com/token'), 'microsoft': ('outlook.office365.com', 'https://login.microsoftonline.com/common/oauth2/v2.0/token')}
