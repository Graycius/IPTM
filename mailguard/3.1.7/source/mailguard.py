#!/usr/bin/env python3
import sys as _mg_sys, hashlib as _mg_hash
from pathlib import Path as _mg_Path
VERSION = "3.1.7"
_mg_package=_mg_Path(__file__).with_name('mailguard_modules316.zip')
if _mg_package.exists():
    if _mg_hash.sha256(_mg_package.read_bytes()).hexdigest() != 'fdf06941557fe096f9d35d78ece2afaf6efc71046fc1f4c288c02fd390099142':
        raise RuntimeError('Pacchetto runtime non integro')
    _mg_sys.path.insert(0,str(_mg_package))
    try:
        import mailguard_modules316 as _mg_modules
        if _mg_modules.ABI!=316:raise RuntimeError('ABI runtime non coerente')
        _mg_modules.bind(_mg_sys.modules[__name__])
    finally:
        _mg_sys.path.remove(str(_mg_package))
else:
    import urllib.error, contextvars, struct, io, http.cookies, ipaddress, tempfile, email, email.policy, email.parser, zipfile
    from cryptography.fernet import Fernet
    from update_format import parse as parse_update, MAX_ZIP, version as update_version
    VERSION = '3.1.7'
    import csv, shutil, errno, functools
    from http import HTTPStatus
    import array, bisect, collections, math, selectors, sys, concurrent.futures, unicodedata, socket, stat, pwd
    from email.utils import getaddresses
    from html.parser import HTMLParser
    import argparse, base64, contextlib, hashlib, hmac, html, imaplib, json, logging, os, re, secrets, sqlite3, ssl, subprocess, threading, time, urllib.parse, urllib.request
    from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
    from pathlib import Path
    STATE = Path(os.environ.get('MAILGUARD_STATE', '/var/lib/iptm-mailguard'))
    CONFIG = Path(os.environ.get('MAILGUARD_CONFIG', '/etc/iptm-mailguard/admin.json'))
    PORT = 8787
    KEY = Path(os.environ.get('MAILGUARD_KEY', '/etc/iptm-mailguard/credentials.key'))
    UPDATE_ROOT = Path(os.environ.get('MAILGUARD_UPDATE_ROOT', '/var/lib/iptm-mailguard-update'))
    BACKUP_GUARD = Path('/run/iptm-mailguard-backup-v311.json')
    MAX_ACCOUNTS = 32

    class PolicyBarrier:
        """Writer-priority reentrant policy barrier. Account leases protect same-mailbox state.
    Shared holders may commit independent account intents, then release SQLite before
    IMAP MOVE. Global policy changes and Bayes learning take the exclusive side.
    No read-to-write upgrade: callers must leave the shared section first.
    """

        def __init__(self):
            self.cv = threading.Condition()
            self.readers = {}
            self.writer = None
            self.depth = 0
            self.waiting = 0

        def acquire(self, blocking=True):
            owner = threading.get_ident()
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
                if self.writer != threading.get_ident():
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

        @contextlib.contextmanager
        def shared(self):
            owner = threading.get_ident()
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

    class AccountBusy(ValueError):
        """No operation started; retry is safe only when raised by lease acquisition."""

    class AccountLeases:
        """Non-blocking reentrant account leases. Registry entries exist only while owned.
    Acquire before database/global locks; never wait while holding another lock.
    Dedicated IDLE sockets are notification-only and excluded from command leases.
    """

        def __init__(self, backup_pending=lambda: False):
            self.guard = threading.Lock()
            self.owners = {}
            self.backup_pending = backup_pending

        @contextlib.contextmanager
        def hold(self, key):
            owner = threading.get_ident()
            with self.guard:
                old = self.owners.get(key)
                if old and old[0] != owner:
                    raise AccountBusy('Casella occupata: riprovare al termine del ciclo IMAP')
                if not old and self.backup_pending():
                    raise AccountBusy('Backup coordinato in corso')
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

    def account_key(a):
        if isinstance(a, int):
            return (str(STATE), a)
        try:
            aid = a['id']
        except (KeyError, IndexError):
            return (str(STATE), 'provisional', a['host'].lower(), a['username'])
        return (str(STATE), int(aid))

    def serialized_account(key, background=False):

        def decorate(fn):

            @functools.wraps(fn)
            def wrapped(*args, **kwargs):
                lease = ACCOUNT_LEASES.hold(account_key(key(*args, **kwargs)))
                try:
                    lease.__enter__()
                except AccountBusy:
                    if background:
                        return None
                    raise
                try:
                    return fn(*args, **kwargs)
                finally:
                    lease.__exit__(None, None, None)
            return wrapped
        return decorate

    def quarantine_account(ident):
        with db() as c:
            row = c.execute('SELECT account FROM quarantine WHERE id=?', (ident,)).fetchone()
        if not row:
            raise ValueError('Messaggio non disponibile')
        return row[0]

    class SocketDeadline:
        """Absolute I/O budget. Abort the socket, not an unrelated future command."""

        def __init__(self, sock, seconds):
            self.sock = sock
            self.expired = False
            self.timer = threading.Timer(seconds, self.abort)
            self.timer.daemon = True

        def abort(self):
            self.expired = True
            with contextlib.suppress(OSError):
                self.sock.shutdown(socket.SHUT_RDWR)

        def __enter__(self):
            self.timer.start()
            return self

        def __exit__(self, *exc):
            self.timer.cancel()
            self.timer.join()
            if self.expired:
                raise TimeoutError('Scadenza operazione di rete')

    class EngineGate:
        """Concurrent read-only scans, exclusive learning with writer priority."""

        def __init__(self):
            self.cv = threading.Condition()
            self.readers = 0
            self.writer = False
            self.waiting = 0

        @contextlib.contextmanager
        def scan(self):
            start = time.monotonic()
            with self.cv:
                self.cv.wait_for(lambda: not self.writer and (not self.waiting))
                self.readers += 1
            perf_add(engine_wait_count=1, engine_wait_seconds=time.monotonic() - start)
            try:
                yield
            finally:
                with self.cv:
                    self.readers -= 1
                    self.cv.notify_all()

        @contextlib.contextmanager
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

    def request_shape(headers, command, target):
        if not target.startswith('/') or target.startswith('//') or any((ord(x) < 33 or ord(x) == 127 for x in target)):
            return 403
        if headers.defects:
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

    def parse_form(body):
        text = body.decode('utf-8', 'strict')
        if re.search('%(?![0-9A-Fa-f]{2})', text):
            raise ValueError('Codifica modulo non valida')
        return urllib.parse.parse_qs(text, keep_blank_values=True, max_num_fields=64, strict_parsing=True, errors='strict')
    LOCK = PolicyBarrier()
    ACCOUNT_LEASES = AccountLeases(lambda: BACKUP_GUARD.exists())
    TOKEN_REFRESH_LEASES = AccountLeases(lambda: BACKUP_GUARD.exists())
    ENGINE_GATE = EngineGate()
    CSRF = contextvars.ContextVar('csrf', default='')
    WEB = Path(os.environ.get('MAILGUARD_WEB', '/etc/iptm-mailguard/web.json'))
    AUTH_LOCK = threading.RLock()
    SESSIONS = {}
    REQUEST_HOST_V317 = contextvars.ContextVar('mg_request_host_v317', default='')
    MANUAL_RESTORE_ID_V317 = contextvars.ContextVar('mg_restore_id_v317', default=0)
    FAILURES = []
    TLS = ssl.create_default_context()
    MAX_BYTES = 25 * 1024 * 1024
    BATCH = 5
    MAX_BATCH = 64
    SLICE_SECONDS = 40
    BUSY_DELAY = 1
    REQUEST_HOST = contextvars.ContextVar('request_host', default=None)
    MANUAL_MUTATION = contextvars.ContextVar('manual_mutation', default=True)
    MANUAL_POOL = contextvars.ContextVar('manual_pool', default=False)
    ROUND_PRIORITY = {}
    ROUND_PRIORITY_LOCK = threading.Lock()
    PERF_LOCK = threading.Lock()
    PERF = {'engine_count': 0, 'engine_seconds': 0.0, 'metadata_batches': 0, 'metadata_saved': 0, 'metadata_fallbacks': 0, 'uid_cache_hits': 0, 'token_cache_hits': 0, 'persistent_count': 0, 'persistent_fallbacks': 0, 'imap_reused': 0, 'imap_opened': 0, 'duplicate_scores': 0, 'messages_done': 0, 'memory_pauses': 0, 'av_count': 0, 'av_seconds': 0.0, 'classic_confirmations': 0, 'engine_disagreements': 0, 'imap_body_count': 0, 'imap_body_seconds': 0.0, 'imap_body_batches': 0, 'imap_body_saved': 0, 'extra_deferred': 0, 'manual_seconds': 0.0, 'manual_count': 0, 'engine_wait_count': 0, 'engine_wait_seconds': 0.0, 'db_open_count': 0, 'db_open_seconds': 0.0}

    def perf_add(**values):
        with PERF_LOCK:
            for k, v in values.items():
                PERF[k] += v

    def available_kib():
        try:
            m = re.search('^MemAvailable:\\s+(\\d+) kB', Path('/proc/meminfo').read_text(), re.M)
            return int(m.group(1)) if m else 0
        except OSError:
            return 0

    def batch_limit():
        return MAX_BATCH

    def slice_allowed(deadline, processed):
        return not maintenance() and memory_available() and (processed == 0 or time.monotonic() < deadline)
    SEARCH_MAX = 50000
    SEARCH_PROBES = 8
    WAKE = threading.Event()
    SCAN_NOW_LOCK = threading.Lock()
    SCAN_NOW = set()

    def request_scan(aid):
        with SCAN_NOW_LOCK:
            SCAN_NOW.add(aid)

    def consume_scan_requests():
        with SCAN_NOW_LOCK:
            requests = set(SCAN_NOW)
            SCAN_NOW.clear()
            return requests
    SCAN_CONTEXT = contextvars.ContextVar('scan_context', default=False)
    SCORE_CACHE = collections.OrderedDict()
    SCORE_CACHE_LOCK = threading.Lock()
    CACHE_TTL = 600
    CACHE_MAX = 4000
    ACCOUNT_WORKERS = 4
    SCAN_TIMES = collections.OrderedDict()
    SCAN_TIMES_LOCK = threading.Lock()
    ROUND_HEALTH_LOCK = threading.Lock()
    ROUND_HEALTH = {}

    def worker_is_healthy(now=None):
        now = time.monotonic() if now is None else now
        with ROUND_HEALTH_LOCK:
            return now - WORKER_TICK < 1800 and (not MANUAL_JOB_STARTED or now - MANUAL_JOB_STARTED < 1800) and all((now - stamp < 1800 for stamp in ROUND_HEALTH.values()))

    def note_progress(aid, folder, amount):
        if not amount:
            return
        perf_add(messages_done=amount)
        now = time.monotonic()
        with ROUND_HEALTH_LOCK:
            if aid in ROUND_HEALTH:
                ROUND_HEALTH[aid] = now
        with SCAN_TIMES_LOCK:
            key = (str(STATE), aid, folder)
            q = SCAN_TIMES.setdefault(key, collections.deque(maxlen=512))
            q.append((now, amount))
            SCAN_TIMES.move_to_end(key)
            while q and now - q[0][0] > 600:
                q.popleft()
            while len(SCAN_TIMES) > 128:
                SCAN_TIMES.popitem(last=False)

    def scan_rate(aid, folder):
        now = time.monotonic()
        with SCAN_TIMES_LOCK:
            q = SCAN_TIMES.get((str(STATE), aid, folder), ())
            recent = [(t, n) for t, n in q if now - t <= 600]
        if len(recent) < 2 or now - recent[0][0] < 30 or now - recent[-1][0] > 120:
            return None
        return 60 * sum((n for _, n in recent[1:])) / max(1, now - recent[0][0])
    LOG = logging.getLogger('mailguard')
    PROVIDERS = {'google': ('imap.gmail.com', 'https://oauth2.googleapis.com/token'), 'microsoft': ('outlook.office365.com', 'https://login.microsoftonline.com/common/oauth2/v2.0/token')}

    @contextlib.contextmanager
    def db():
        start = time.monotonic()
        with contextlib.closing(sqlite3.connect(STATE / 'mailguard.sqlite3', timeout=10)) as c:
            perf_add(db_open_count=1, db_open_seconds=time.monotonic() - start)
            c.row_factory = sqlite3.Row
            c.execute('PRAGMA secure_delete=ON')
            with c:
                yield c

    def cipher():
        return Fernet(KEY.read_bytes().strip())

    def encrypt(value):
        if not value:
            return ''
        return 'enc:v1:' + cipher().encrypt(value.encode()).decode()

    def decrypt(value):
        if not value:
            return ''
        if not value.startswith('enc:v1:'):
            raise ValueError('Credenziale non migrata')
        return cipher().decrypt(value[7:].encode()).decode()

    def migrate_secrets():
        with db() as c:
            if c.execute("SELECT 1 FROM security WHERE key='encrypted_v1'").fetchone():
                cipher()
                return
            for row in c.execute('SELECT id,secret,client_secret FROM accounts').fetchall():
                c.execute('UPDATE accounts SET secret=?,client_secret=? WHERE id=?', (encrypt(row['secret']), encrypt(row['client_secret']), row['id']))
            row = c.execute("SELECT value FROM security WHERE key='totp'").fetchone()
            if row:
                c.execute("UPDATE security SET value=? WHERE key='totp'", (encrypt(row[0]),))
            c.execute("INSERT INTO security VALUES('encrypted_v1','1')")
        with db() as c:
            c.execute('PRAGMA wal_checkpoint(TRUNCATE)')
        with contextlib.closing(sqlite3.connect(STATE / 'mailguard.sqlite3')) as c:
            c.execute('VACUUM')
            c.execute('PRAGMA wal_checkpoint(TRUNCATE)')

    def init():
        os.umask(63)
        STATE.mkdir(mode=448, parents=True, exist_ok=True)
        with db() as c:
            c.executescript("PRAGMA journal_mode=WAL; PRAGMA secure_delete=ON;\n        CREATE TABLE IF NOT EXISTS accounts(id INTEGER PRIMARY KEY AUTOINCREMENT, label TEXT NOT NULL, host TEXT NOT NULL, username TEXT NOT NULL, auth TEXT NOT NULL, secret TEXT NOT NULL, client_id TEXT NOT NULL, client_secret TEXT NOT NULL, folder TEXT NOT NULL, threshold REAL NOT NULL, online INTEGER NOT NULL, history INTEGER NOT NULL, enabled INTEGER NOT NULL DEFAULT 1, active INTEGER NOT NULL DEFAULT 0, rev INTEGER NOT NULL DEFAULT 0, validity INTEGER, cursor INTEGER, status TEXT NOT NULL DEFAULT 'In attesa', UNIQUE(host,username));\n        CREATE TABLE IF NOT EXISTS security(key TEXT PRIMARY KEY, value TEXT NOT NULL);\n        CREATE TABLE IF NOT EXISTS scan_failures(account INTEGER, validity INTEGER, uid INTEGER, attempts INTEGER NOT NULL, PRIMARY KEY(account,validity,uid));\n        CREATE TABLE IF NOT EXISTS auth_attempts(created INTEGER NOT NULL);\n        CREATE TABLE IF NOT EXISTS auth_attempts_v310(token TEXT PRIMARY KEY,peer TEXT NOT NULL,session TEXT NOT NULL,created INTEGER NOT NULL);\n        CREATE INDEX IF NOT EXISTS mg_auth_v310_time ON auth_attempts_v310(created);\n        CREATE TABLE IF NOT EXISTS av_retry_v310(account INTEGER NOT NULL,validity INTEGER NOT NULL,uid INTEGER NOT NULL,rev INTEGER NOT NULL,attempts INTEGER NOT NULL,next_try INTEGER NOT NULL,PRIMARY KEY(account,validity,uid));\n        CREATE INDEX IF NOT EXISTS mg_av_retry_due ON av_retry_v310(account,rev,next_try);\n        CREATE TRIGGER IF NOT EXISTS mg_av_retry_delete AFTER DELETE ON accounts BEGIN DELETE FROM av_retry_v310 WHERE account=OLD.id; END;\n        CREATE TABLE IF NOT EXISTS account_retry(account INTEGER PRIMARY KEY, rev INTEGER NOT NULL, failures INTEGER NOT NULL, next_try INTEGER NOT NULL);\n        CREATE TABLE IF NOT EXISTS quarantine(id INTEGER PRIMARY KEY, account INTEGER NOT NULL, folder TEXT NOT NULL, validity INTEGER NOT NULL, uid INTEGER NOT NULL, score REAL, created TEXT DEFAULT CURRENT_TIMESTAMP, state TEXT NOT NULL DEFAULT 'Disponibile', trained TEXT, UNIQUE(account,folder,validity,uid));\n        CREATE TABLE IF NOT EXISTS quarantine_metadata(id INTEGER PRIMARY KEY, title TEXT NOT NULL, sender TEXT NOT NULL);\n        CREATE TABLE IF NOT EXISTS restore_exceptions(account INTEGER, validity INTEGER, uid INTEGER, PRIMARY KEY(account,validity,uid));\n        CREATE TABLE IF NOT EXISTS scan_choices(account INTEGER PRIMARY KEY, inbox INTEGER NOT NULL DEFAULT 1);\n        CREATE TABLE IF NOT EXISTS scan_folders(account INTEGER NOT NULL, folder TEXT NOT NULL, validity INTEGER, cursor INTEGER, history INTEGER NOT NULL, checked INTEGER NOT NULL DEFAULT 0, suspect INTEGER NOT NULL DEFAULT 0, partial INTEGER NOT NULL DEFAULT 0, errors INTEGER NOT NULL DEFAULT 0, last_scan INTEGER NOT NULL DEFAULT 0, status TEXT NOT NULL DEFAULT 'In attesa', PRIMARY KEY(account,folder));\n        CREATE TABLE IF NOT EXISTS scan_progress(account INTEGER NOT NULL, folder TEXT NOT NULL, total INTEGER, pending INTEGER, updated INTEGER NOT NULL DEFAULT 0, checked INTEGER NOT NULL DEFAULT 0, suspect INTEGER NOT NULL DEFAULT 0, partial INTEGER NOT NULL DEFAULT 0, errors INTEGER NOT NULL DEFAULT 0, PRIMARY KEY(account,folder));\n        CREATE TABLE IF NOT EXISTS folder_failures(account INTEGER, folder TEXT, validity INTEGER, uid INTEGER, attempts INTEGER NOT NULL, PRIMARY KEY(account,folder,validity,uid));\n        CREATE TABLE IF NOT EXISTS filter_policy(account INTEGER PRIMARY KEY, mode TEXT NOT NULL, rules TEXT NOT NULL);\n        CREATE TABLE IF NOT EXISTS message_analysis(id INTEGER PRIMARY KEY, base REAL NOT NULL, adjustment REAL NOT NULL, details TEXT NOT NULL);\n        CREATE INDEX IF NOT EXISTS mg_inbox_retention ON quarantine(id) WHERE folder='INBOX';\n        CREATE TRIGGER IF NOT EXISTS mg_analysis_delete AFTER DELETE ON quarantine BEGIN DELETE FROM message_analysis WHERE id=OLD.id; END;\n        CREATE TRIGGER IF NOT EXISTS mg_policy_delete AFTER DELETE ON accounts BEGIN DELETE FROM filter_policy WHERE account=OLD.id; END;\n        CREATE TABLE IF NOT EXISTS institutional_accounts(account INTEGER PRIMARY KEY);\n        CREATE TRIGGER IF NOT EXISTS mg_institution_delete AFTER DELETE ON accounts BEGIN DELETE FROM institutional_accounts WHERE account=OLD.id; END;\n        CREATE TABLE IF NOT EXISTS manual_tasks(id INTEGER PRIMARY KEY AUTOINCREMENT,batch TEXT NOT NULL,kind TEXT NOT NULL,payload TEXT NOT NULL,state TEXT NOT NULL DEFAULT 'In attesa',result TEXT,created TEXT DEFAULT CURRENT_TIMESTAMP);\n        CREATE INDEX IF NOT EXISTS mg_manual_pending ON manual_tasks(state,id);\n        CREATE TABLE IF NOT EXISTS manual_retry_v315(task INTEGER PRIMARY KEY,attempts INTEGER NOT NULL,next_try INTEGER NOT NULL);\n        CREATE TRIGGER IF NOT EXISTS mg_manual_retry_delete AFTER DELETE ON manual_tasks BEGIN DELETE FROM manual_retry_v315 WHERE task=OLD.id; END;\n        CREATE TABLE IF NOT EXISTS manual_learning(account INTEGER NOT NULL,folder TEXT NOT NULL,validity INTEGER NOT NULL,uid INTEGER NOT NULL,classification TEXT NOT NULL,fingerprint TEXT NOT NULL,PRIMARY KEY(account,folder,validity,uid));\n        CREATE INDEX IF NOT EXISTS mg_manual_fingerprint ON manual_learning(fingerprint);\n        CREATE TRIGGER IF NOT EXISTS mg_manual_delete AFTER DELETE ON accounts BEGIN DELETE FROM manual_learning WHERE account=OLD.id; END;\n        CREATE TABLE IF NOT EXISTS failed_messages(account INTEGER NOT NULL,folder TEXT NOT NULL,validity INTEGER NOT NULL,uid INTEGER NOT NULL,created INTEGER NOT NULL,state TEXT NOT NULL DEFAULT 'Da riesaminare',PRIMARY KEY(account,folder,validity,uid));\n        CREATE TRIGGER IF NOT EXISTS mg_failed_delete AFTER DELETE ON accounts BEGIN DELETE FROM failed_messages WHERE account=OLD.id; END;\n        CREATE TABLE IF NOT EXISTS engine_settings(key TEXT PRIMARY KEY,value TEXT NOT NULL);\n        CREATE TABLE IF NOT EXISTS score_cache_v290(account INTEGER NOT NULL, rev INTEGER NOT NULL, fingerprint TEXT NOT NULL, epoch INTEGER NOT NULL, expires INTEGER NOT NULL, score REAL NOT NULL, details TEXT NOT NULL, PRIMARY KEY(account,rev,fingerprint,epoch));\n        CREATE INDEX IF NOT EXISTS mg_score_cache_expiry ON score_cache_v290(expires);\n        CREATE TRIGGER IF NOT EXISTS mg_metadata_delete_v290 AFTER DELETE ON quarantine BEGIN DELETE FROM quarantine_metadata WHERE id=OLD.id; END;\n        CREATE TRIGGER IF NOT EXISTS mg_cache_account_delete AFTER DELETE ON accounts BEGIN DELETE FROM score_cache_v290 WHERE account=OLD.id; END;\n        CREATE TABLE IF NOT EXISTS junk_sync_v290(account INTEGER PRIMARY KEY, rev INTEGER NOT NULL, folder TEXT NOT NULL, validity INTEGER, upper_uid INTEGER, cursor INTEGER NOT NULL DEFAULT 0, seen INTEGER NOT NULL DEFAULT 0, total INTEGER, state TEXT NOT NULL DEFAULT 'In attesa', next_try INTEGER NOT NULL DEFAULT 0, updated INTEGER NOT NULL DEFAULT 0, generation TEXT NOT NULL);\n        CREATE TABLE IF NOT EXISTS junk_seen_v290(account INTEGER NOT NULL, generation TEXT NOT NULL, uid INTEGER NOT NULL, PRIMARY KEY(account,generation,uid));\n        CREATE TRIGGER IF NOT EXISTS mg_sync_account_delete AFTER DELETE ON accounts BEGIN DELETE FROM junk_sync_v290 WHERE account=OLD.id; DELETE FROM junk_seen_v290 WHERE account=OLD.id; END;\n        INSERT OR IGNORE INTO engine_settings VALUES('score_epoch_v290','0');\n        CREATE TABLE IF NOT EXISTS inbox_lanes_v291(account INTEGER PRIMARY KEY, validity INTEGER NOT NULL, boundary INTEGER NOT NULL, recent INTEGER NOT NULL, prefer_recent INTEGER NOT NULL DEFAULT 1);\n        CREATE TRIGGER IF NOT EXISTS mg_lane_delete_v291 AFTER DELETE ON accounts BEGIN DELETE FROM inbox_lanes_v291 WHERE account=OLD.id; END;\n        CREATE TRIGGER IF NOT EXISTS mg_lane_reset_v291 AFTER UPDATE OF rev ON accounts WHEN NEW.rev!=OLD.rev BEGIN DELETE FROM inbox_lanes_v291 WHERE account=NEW.id; END;\n        CREATE TABLE IF NOT EXISTS campaign_v292(account INTEGER NOT NULL, identity TEXT NOT NULL, digest TEXT NOT NULL, sketch TEXT NOT NULL, classification TEXT NOT NULL CHECK(classification IN ('ham','spam')), created INTEGER NOT NULL, PRIMARY KEY(account,identity,digest));\n        CREATE INDEX IF NOT EXISTS mg_campaign_v292_recent ON campaign_v292(account,identity,created);\n        CREATE TRIGGER IF NOT EXISTS mg_campaign_v292_delete AFTER DELETE ON accounts BEGIN DELETE FROM campaign_v292 WHERE account=OLD.id; END;\n        CREATE TABLE IF NOT EXISTS professional_policy(account INTEGER PRIMARY KEY, phishing REAL, malware INTEGER NOT NULL DEFAULT 0, require_av INTEGER NOT NULL DEFAULT 0, resume_restore INTEGER NOT NULL DEFAULT 0);\n        CREATE TABLE IF NOT EXISTS whitelist_av_off_v310(account INTEGER PRIMARY KEY);\n        CREATE TRIGGER IF NOT EXISTS mg_whitelist_av_off_delete AFTER DELETE ON accounts BEGIN DELETE FROM whitelist_av_off_v310 WHERE account=OLD.id; END;\n        CREATE TABLE IF NOT EXISTS professional_protected(account INTEGER NOT NULL, fingerprint TEXT NOT NULL, created INTEGER NOT NULL, PRIMARY KEY(account,fingerprint));\n        CREATE TABLE IF NOT EXISTS professional_scan(account INTEGER PRIMARY KEY, requested INTEGER NOT NULL, rev INTEGER NOT NULL);\n        CREATE TABLE IF NOT EXISTS professional_lists(id INTEGER PRIMARY KEY, account INTEGER NOT NULL, kind TEXT NOT NULL CHECK(kind IN ('trusted','blocked')), value TEXT NOT NULL, fingerprint TEXT NOT NULL, expires INTEGER NOT NULL, UNIQUE(account,kind,fingerprint));\n        CREATE TABLE IF NOT EXISTS operational_lists(account INTEGER NOT NULL, rule INTEGER NOT NULL, PRIMARY KEY(account,rule));\n        CREATE TRIGGER IF NOT EXISTS mg_operational_delete AFTER DELETE ON professional_lists BEGIN DELETE FROM operational_lists WHERE rule=OLD.id AND account=OLD.account; END;\n        CREATE INDEX IF NOT EXISTS mg_pro_list_exp ON professional_lists(account,expires);\n        CREATE TABLE IF NOT EXISTS professional_move_evidence(account INTEGER PRIMARY KEY, stamp INTEGER NOT NULL, target TEXT NOT NULL, target_validity INTEGER NOT NULL, floor INTEGER NOT NULL, size INTEGER NOT NULL, fingerprint TEXT NOT NULL);\n        CREATE TABLE IF NOT EXISTS professional_feedback(account INTEGER NOT NULL, fingerprint TEXT NOT NULL, sender TEXT NOT NULL, classification TEXT NOT NULL, updated INTEGER NOT NULL, PRIMARY KEY(account,fingerprint));\n        CREATE INDEX IF NOT EXISTS mg_pro_feedback_sender ON professional_feedback(account,sender);\n        CREATE TRIGGER IF NOT EXISTS mg_pro_feedback_delete AFTER DELETE ON accounts BEGIN DELETE FROM professional_feedback WHERE account=OLD.id; DELETE FROM professional_move_evidence WHERE account=OLD.id; END;\n        CREATE TABLE IF NOT EXISTS professional_audit(id INTEGER PRIMARY KEY, created TEXT DEFAULT CURRENT_TIMESTAMP, operation TEXT NOT NULL, account INTEGER);\n        CREATE TRIGGER IF NOT EXISTS mg_pro_delete AFTER DELETE ON accounts BEGIN DELETE FROM professional_policy WHERE account=OLD.id; DELETE FROM professional_protected WHERE account=OLD.id; DELETE FROM professional_scan WHERE account=OLD.id; DELETE FROM professional_lists WHERE account=OLD.id; END;\n        CREATE TABLE IF NOT EXISTS events(id INTEGER PRIMARY KEY, account INTEGER, created TEXT DEFAULT CURRENT_TIMESTAMP, uid INTEGER, score REAL, action TEXT);\n        CREATE TABLE IF NOT EXISTS move_statistics(account INTEGER PRIMARY KEY,automatic INTEGER NOT NULL DEFAULT 0,manual INTEGER NOT NULL DEFAULT 0,unknown_uid INTEGER NOT NULL DEFAULT 0);\n        CREATE TRIGGER IF NOT EXISTS mg_move_stats_delete AFTER DELETE ON accounts BEGIN DELETE FROM move_statistics WHERE account=OLD.id; END;\n        CREATE TABLE IF NOT EXISTS move_intent(account INTEGER PRIMARY KEY,folder TEXT NOT NULL,validity INTEGER NOT NULL,uid INTEGER NOT NULL,kind TEXT NOT NULL,created INTEGER NOT NULL);\n        CREATE TRIGGER IF NOT EXISTS mg_pro_evidence_delete AFTER DELETE ON move_intent BEGIN DELETE FROM professional_move_evidence WHERE account=OLD.account; END;\n        CREATE TABLE IF NOT EXISTS learn_intent(fingerprint TEXT PRIMARY KEY,account INTEGER NOT NULL,folder TEXT NOT NULL,validity INTEGER NOT NULL,uid INTEGER NOT NULL,classification TEXT NOT NULL,created INTEGER NOT NULL);\n        CREATE TABLE IF NOT EXISTS professional_learn_uncertain(fingerprint TEXT NOT NULL,account INTEGER NOT NULL,folder TEXT NOT NULL,validity INTEGER NOT NULL,uid INTEGER NOT NULL,classification TEXT NOT NULL,created INTEGER NOT NULL,acknowledged INTEGER NOT NULL,PRIMARY KEY(account,fingerprint));\n        CREATE INDEX IF NOT EXISTS mg_learn_uncertain_uid ON professional_learn_uncertain(account,folder,validity,uid);\n        CREATE TRIGGER IF NOT EXISTS mg_learn_uncertain_delete AFTER DELETE ON accounts BEGIN DELETE FROM professional_learn_uncertain WHERE account=OLD.id; END;\n        CREATE TRIGGER IF NOT EXISTS mg_intent_account_delete AFTER DELETE ON accounts BEGIN DELETE FROM move_intent WHERE account=OLD.id; DELETE FROM learn_intent WHERE account=OLD.id; END;\n        CREATE INDEX IF NOT EXISTS mg_failed_order ON failed_messages(created,account,folder,validity,uid);\n        CREATE INDEX IF NOT EXISTS mg_events_account ON events(account,id);\n        CREATE INDEX IF NOT EXISTS mg_quarantine_account_state ON quarantine(account,state,id);\n        ")
            if 'refresh_requested' not in {r[1] for r in c.execute('PRAGMA table_info(junk_sync_v290)')}:
                c.execute('ALTER TABLE junk_sync_v290 ADD COLUMN refresh_requested INTEGER NOT NULL DEFAULT 0')
            if 'last_success' not in {r[1] for r in c.execute('PRAGMA table_info(scan_progress)')}:
                c.execute('ALTER TABLE scan_progress ADD COLUMN last_success INTEGER')
        migrate_secrets()
        with db() as c:
            if not c.execute("SELECT 1 FROM engine_settings WHERE key='recovery_v308'").fetchone():
                c.execute("DELETE FROM account_retry WHERE account IN (SELECT id FROM accounts WHERE enabled=1 AND status LIKE 'Errore: gaierror%')")
                c.execute("UPDATE accounts SET status='Errore DNS precedente · recovery automatico in attesa' WHERE enabled=1 AND status LIKE 'Errore: gaierror%'")
                c.execute("INSERT INTO engine_settings VALUES('recovery_v308','1')")
        with db() as c:
            c.execute('DELETE FROM score_cache_v290 WHERE expires<=?', (int(time.time()),))
            c.execute('DELETE FROM professional_scan WHERE account NOT IN (SELECT id FROM accounts)')
            if not c.execute("SELECT 1 FROM engine_settings WHERE key='professional_score_v301'").fetchone():
                c.execute('DELETE FROM score_cache_v290')
                if c.execute("SELECT 1 FROM engine_settings WHERE key='bayes_mode_v292'").fetchone():
                    c.execute("UPDATE engine_settings SET value=CAST(CAST(value AS INTEGER)+1 AS TEXT) WHERE key='score_epoch_v290'")
                c.execute("INSERT INTO engine_settings VALUES('professional_score_v301','1')")
            if not c.execute("SELECT 1 FROM engine_settings WHERE key='strict_rspamd_v310'").fetchone():
                c.execute('DELETE FROM score_cache_v290')
                c.execute("INSERT INTO engine_settings VALUES('strict_rspamd_v310','1')")
            mode = av_mode()
            prior_av = c.execute("SELECT value FROM engine_settings WHERE key='antivirus_mode_v306'").fetchone()
            if not prior_av or prior_av[0] != mode:
                c.execute('DELETE FROM score_cache_v290')
                if prior_av:
                    c.execute("UPDATE engine_settings SET value=CAST(CAST(value AS INTEGER)+1 AS TEXT) WHERE key='score_epoch_v290'")
                c.execute("INSERT OR REPLACE INTO engine_settings VALUES('antivirus_mode_v306',?)", (mode,))
            epoch_mode = 'isolated' if bayes_isolated() else 'shared'
            prior = c.execute("SELECT value FROM engine_settings WHERE key='bayes_mode_v292'").fetchone()
            if not prior or prior[0] != epoch_mode:
                c.execute('DELETE FROM score_cache_v290')
                if prior or epoch_mode == 'isolated':
                    c.execute("UPDATE engine_settings SET value=CAST(CAST(value AS INTEGER)+1 AS TEXT) WHERE key='score_epoch_v290'")
                c.execute("INSERT OR REPLACE INTO engine_settings VALUES('bayes_mode_v292',?)", (epoch_mode,))
        with db() as c:
            c.execute("INSERT OR IGNORE INTO move_intent SELECT account,folder,validity,uid,'restore',CAST(strftime('%s','now') AS INTEGER) FROM quarantine WHERE state='Esito da verificare' ORDER BY id")
            c.execute("INSERT OR IGNORE INTO move_intent SELECT a.id,'INBOX',COALESCE(a.validity,0),e.uid,'scan',CAST(strftime('%s','now') AS INTEGER) FROM accounts a JOIN events e ON e.account=a.id WHERE e.action='Tentativo MOVE' AND e.uid IS NOT NULL AND e.id=(SELECT MAX(id) FROM events WHERE account=a.id)")
            c.execute("UPDATE accounts SET enabled=0,active=0,rev=rev+1,status='Esito MOVE incerto: verificare dal client e confermare in Diagnostica' WHERE id IN (SELECT account FROM move_intent) AND (enabled!=0 OR active!=0)")
        with db() as c:
            for a in c.execute('SELECT id,username,host FROM accounts').fetchall():
                if institution(a['username']) or institution(a['host']):
                    c.execute('INSERT OR IGNORE INTO institutional_accounts VALUES(?)', (a['id'],))
            c.execute("UPDATE accounts SET online=0,enabled=0,active=0,status='Casella istituzionale sospesa: richiede motore separato' WHERE id IN (SELECT account FROM institutional_accounts)")
            c.execute("UPDATE manual_tasks SET state='Da verificare',result='Interrotto dal riavvio: verificare dal client; nessuna ripetizione automatica' WHERE state='In corso'")
            c.execute("DELETE FROM account_retry WHERE account IN (SELECT id FROM accounts WHERE status LIKE 'Errore: RspamdUnavailable%' OR status LIKE 'Errore motore Rspamd:%')")
        with db() as c:
            c.execute("UPDATE accounts SET enabled=0,active=0,rev=rev+1,status='Esito MOVE incerto: verificare la casella prima di riprendere' WHERE enabled=1 AND EXISTS (SELECT 1 FROM events e WHERE e.account=accounts.id AND e.action='Tentativo MOVE' AND e.id=(SELECT MAX(id) FROM events WHERE account=e.account))")

    def count_move(c, aid, manual, dest):
        c.execute('INSERT INTO move_statistics(account,automatic,manual,unknown_uid) VALUES(?,?,?,?) ON CONFLICT(account) DO UPDATE SET automatic=automatic+excluded.automatic,manual=manual+excluded.manual,unknown_uid=unknown_uid+excluded.unknown_uid', (aid, int(not manual), int(manual), int(dest is None)))
        if dest is None:
            a = c.execute('SELECT rev,folder FROM accounts WHERE id=?', (aid,)).fetchone()
            if a and a['folder'].upper() != 'INBOX':
                existing = c.execute('SELECT 1 FROM junk_sync_v290 WHERE account=?', (aid,)).fetchone()
                c.execute('INSERT OR IGNORE INTO junk_sync_v290(account,rev,folder,generation) VALUES(?,?,?,?)', (aid, a['rev'], a['folder'], secrets.token_hex(16)))
                c.execute("UPDATE junk_sync_v290 SET next_try=MIN(next_try,?) WHERE account=? AND state='Completata'", (int(time.time()), aid))
                if existing:
                    c.execute("UPDATE junk_sync_v290 SET refresh_requested=1 WHERE account=? AND state!='Completata'", (aid,))
                WAKE.set()

    def move_blocked(c, aid):
        return bool(c.execute('SELECT 1 FROM move_intent WHERE account=?', (aid,)).fetchone() or c.execute("SELECT 1 FROM quarantine WHERE account=? AND state='Esito da verificare' LIMIT 1", (aid,)).fetchone())

    def begin_move(c, aid, folder, validity, uid, kind):
        if move_blocked(c, aid):
            raise ValueError('Spostamento precedente da verificare in Diagnostica')
        c.execute('INSERT INTO move_intent VALUES(?,?,?,?,?,?)', (aid, folder, validity, uid, kind, time.time_ns()))
        c.execute("UPDATE accounts SET active=0,enabled=0,status='Esito MOVE da verificare' WHERE id=?", (aid,))

    def event(c, account, uid, score, action):
        c.execute('INSERT INTO events(account,uid,score,action) VALUES(?,?,?,?)', (account, uid, score, action))
        c.execute('DELETE FROM events WHERE id <= (SELECT COALESCE(MAX(id),0)-? FROM events)', (retention_limit(c),))

    def status(a, message):
        with db() as c:
            c.execute('UPDATE accounts SET status=? WHERE id=? AND rev=?', (message, a['id'], a['rev']))

    def backoff(a):
        with LOCK.shared(), db() as c:
            if not current(c, a):
                return
            prev = c.execute('SELECT failures FROM account_retry WHERE account=? AND rev=?', (a['id'], a['rev'])).fetchone()
            count = min(8, (prev[0] if prev else 0) + 1)
            c.execute('INSERT OR REPLACE INTO account_retry VALUES(?,?,?,?)', (a['id'], a['rev'], count, int(time.time()) + min(900, 30 * 2 ** count)))

    class IMAPAuthError(Exception):
        """Authentication explicitly rejected; never log the provider response."""

    def recovery_kind(exc):
        if isinstance(exc, urllib.error.HTTPError):
            if exc.code in (400, 401, 403):
                return ('OAuth rifiutato', 300, 900)
            if exc.code == 429 or 500 <= exc.code < 600:
                return ('OAuth temporaneamente indisponibile', 60, 300)
            return None
        if isinstance(exc, urllib.error.URLError):
            exc = exc.reason
        if isinstance(exc, socket.gaierror):
            if exc.errno == socket.EAI_AGAIN:
                return ('DNS temporaneamente indisponibile', 10, 120)
            return ('DNS: nome non risolto', 30, 300)
        if isinstance(exc, ssl.SSLCertVerificationError):
            return ('TLS: certificato non verificabile', 300, 900)
        if isinstance(exc, IMAPAuthError):
            return ('Autenticazione IMAP rifiutata', 300, 900)
        if isinstance(exc, ssl.SSLError):
            return ('TLS: connessione interrotta o non valida', 30, 300)
        if isinstance(exc, (TimeoutError, ConnectionError, imaplib.IMAP4.abort, EOFError)):
            return ('Connessione IMAP interrotta o timeout', 10, 120)
        if isinstance(exc, OSError) and exc.errno in (errno.ENETUNREACH, errno.ETIMEDOUT, errno.ECONNREFUSED, errno.EHOSTUNREACH, errno.ECONNRESET, errno.EPIPE, errno.ENETDOWN):
            return ('Rete o server IMAP indisponibile', 10, 120)
        return None

    def recovery_backoff(a, exc, folder=None):
        kind = recovery_kind(exc)
        if kind is None:
            return False
        label, base, cap = kind
        with LOCK.shared(), db() as c:
            row = current(c, a)
            if not row or move_blocked(c, a['id']):
                return True
            prev = c.execute('SELECT failures FROM account_retry WHERE account=? AND rev=?', (a['id'], a['rev'])).fetchone()
            count = min(8, (prev[0] if prev else 0) + 1)
            delay = min(cap, base * 2 ** (count - 1))
            now = int(time.time())
            msg = f'Errore {label} · recovery automatico: livello {count}/8, attesa {delay} s'
            c.execute('INSERT OR REPLACE INTO account_retry VALUES(?,?,?,?)', (a['id'], a['rev'], count, now + delay))
            c.execute('UPDATE accounts SET status=? WHERE id=? AND rev=?', (msg, a['id'], a['rev']))
            if folder is not None:
                c.execute('UPDATE scan_folders SET status=? WHERE account=? AND folder=?', (msg, a['id'], folder))
        LOG.warning('Recovery casella %s: %s', a['id'], label)
        return True

    def retry_allowed(a):
        with db() as c:
            row = c.execute('SELECT next_try FROM account_retry WHERE account=? AND rev=?', (a['id'], a['rev'])).fetchone()
            return not row or row[0] <= int(time.time())

    def clean_headers(raw):
        boundary = re.search(b'\\r?\\n\\r?\\n', raw)
        if not boundary:
            raise ValueError('Messaggio senza separatore MIME')
        head, sep, body = (raw[:boundary.start()], boundary[0], raw[boundary.end():])
        head = re.sub(b'(?im)^X-Spam-[^:\\r\\n]+:[^\\r\\n]*(?:\\r?\\n[ \\t][^\\r\\n]*)*(?:\\r?\\n|$)', b'', head)
        return head.rstrip(b'\r\n') + sep + body

    def score_message(raw, online=False):
        SCORE_ENGINE.set('rspamd')
        SCORE_SYMBOLS.set(())
        SCORE_ACTION.set('')
        DKIM_DOMAINS.set(())
        with ENGINE_GATE.scan():
            start = time.monotonic()
            try:
                if NO_SHARED_BAYES.get():
                    raise ValueError('Casella istituzionale: motore Rspamd condiviso non autorizzato')
                cleaned = raw
                try:
                    value = rspamd_request('scan', '/checkv2', cleaned)
                except RspamdIncomplete:
                    raise
                except Exception as exc:
                    reason = 'HTTP ' + str(exc.status) if isinstance(exc, RspamdHTTPError) else 'timeout' if isinstance(exc, TimeoutError) else 'socket ' + str(exc.errno) if isinstance(exc, OSError) and isinstance(exc.errno, int) else type(exc).__name__
                    raise RspamdUnavailable(reason) from exc
                if not isinstance(value, dict):
                    raise RspamdUnavailable('risposta JSON non valida')
                if value.get('is_skipped') or value.get('action') in ('soft reject', 'greylist'):
                    raise RspamdIncomplete('risposta temporanea o analisi incompleta')
                score = value.get('score')
                symbols = value.get('symbols')
                if isinstance(score, bool) or not isinstance(score, (int, float)) or (not math.isfinite(score)) or (abs(score) > 10000) or (not isinstance(symbols, dict)):
                    raise RspamdUnavailable('risposta JSON non valida')
                action = value.get('action')
                if action not in ('no action', 'add header', 'rewrite subject', 'reject', 'quarantine', 'discard') or any((not isinstance(k, str) or not isinstance(v, dict) for k, v in symbols.items())) or ('is_skipped' in value and (not isinstance(value['is_skipped'], bool))):
                    raise RspamdUnavailable('risposta JSON non valida')
                SCORE_ACTION.set(action)
                valid_symbols = [k for k in symbols if isinstance(k, str) and re.fullmatch('[A-Za-z0-9_]{1,64}', k)]
                valid_symbols.sort(key=lambda k: (not k.startswith(('PHISHING', 'MALWARE', 'VIRUS', 'CLAM', 'R_DKIM_REJECT', 'BAYES_', 'FUZZY_')), k))
                SCORE_SYMBOLS.set(tuple(valid_symbols[:40]))
                dkim = symbols.get('R_DKIM_ALLOW', {})
                options = dkim.get('options', []) if isinstance(dkim, dict) else []
                domains = set()
                if isinstance(options, list):
                    for opt in options[:64]:
                        if not isinstance(opt, str):
                            continue
                        match = re.fullmatch('([^:]+):s=[A-Za-z0-9._-]{1,253}', opt)
                        if match:
                            try:
                                domains.add(normalized_domain(match[1]))
                            except ValueError:
                                pass
                DKIM_DOMAINS.set(tuple(sorted(domains)))
                perf_add(persistent_count=1)
                return float(score)
            finally:
                perf_add(engine_count=1, engine_seconds=time.monotonic() - start)

    class RspamdUnavailable(Exception):
        pass

    class RspamdIncomplete(ValueError):
        pass

    class RspamdHTTPError(Exception):

        def __init__(self, status):
            self.status = int(status)

    def engine_backoff(a, exc, folder=None):
        reason = str(exc) if isinstance(exc, RspamdUnavailable) else 'motore non disponibile'
        if not re.fullmatch('[A-Za-z0-9 _-]{1,80}', reason):
            reason = 'errore motore'
        msg = 'Errore motore Rspamd: ' + reason + ' · ripresa automatica'
        with LOCK.shared(), db() as c:
            if not current(c, a):
                return
            prev = c.execute('SELECT failures FROM account_retry WHERE account=? AND rev=?', (a['id'], a['rev'])).fetchone()
            count = min(4, (prev[0] if prev else 0) + 1)
            c.execute('INSERT OR REPLACE INTO account_retry VALUES(?,?,?,?)', (a['id'], a['rev'], count, int(time.time()) + min(120, 10 * 2 ** count)))
            c.execute('UPDATE accounts SET status=? WHERE id=?', (msg, a['id']))
            if folder is not None:
                c.execute('UPDATE scan_folders SET status=? WHERE account=? AND folder=?', (msg, a['id'], folder))
        LOG.warning('Rspamd: account %s: %s', a['id'], reason)

    def rspamd_request(worker, path, raw):
        import http.client, socket
        if worker not in ('scan', 'controller') or len(raw) > MAX_BYTES:
            raise ValueError('Richiesta Rspamd non valida')

        class UnixHTTP(http.client.HTTPConnection):

            def connect(self):
                self.sock = socket.socket(socket.AF_UNIX, socket.SOCK_STREAM)
                self.sock.settimeout(self.timeout)
                self.sock.connect('/run/iptm-rspamd/' + worker + '.sock')
        headers = {'Content-Type': 'application/octet-stream', 'Connection': 'close'}
        identity = BAYES_ID.get()
        if identity is not None:
            if not re.fullmatch('[a-f0-9]{64}', identity):
                raise ValueError('Identita Bayes non valida')
            headers['X-MailGuard-Account'] = identity
        if worker == 'controller':
            headers['Password'] = Path('/etc/iptm-mailguard/rspamd-password').read_text().strip()
        with contextlib.closing(UnixHTTP('localhost', timeout=75)) as c:
            c.connect()
            with SocketDeadline(c.sock, 90):
                c.request('POST', path, body=raw, headers=headers)
                r = c.getresponse()
                data = r.read(1024 * 1024 + 1)
            if r.status != 200:
                if worker == 'scan' and r.status in (400, 413, 422):
                    raise RspamdIncomplete('messaggio non accettato dal motore')
                raise RspamdHTTPError(r.status)
            if len(data) > 1024 * 1024:
                raise ValueError('Risposta Rspamd troppo grande')
            value = json.loads(data)
            if not isinstance(value, dict) or value.get('error'):
                raise ValueError('Risposta Rspamd non valida')
            return value
    SCORE_SYMBOLS = contextvars.ContextVar('score_symbols', default=())
    SCORE_ENGINE = contextvars.ContextVar('score_engine', default='rspamd')
    SCORE_ACTION = contextvars.ContextVar('score_action', default='')
    ACTIVE_CHECKS = collections.OrderedDict()
    ACTIVE_CHECKS_LOCK = threading.Lock()
    SIGNALS = {'LINK_MISMATCH': ('Indirizzo visibile diverso dalla destinazione', 1.5), 'LINK_IP': ('Collegamento diretto a un indirizzo IP', 0.75), 'LINK_USERINFO': ('URL con credenziali / separatore @', 1.0), 'LINK_IDN': ('Dominio internazionale / punycode', 0.5), 'HTML_PASSWORD': ('Campo password in un modulo HTML', 2.0), 'ATTACH_EXEC': ('Allegato eseguibile o script', 2.5), 'ATTACH_DOUBLE': ('Doppia estensione con eseguibile finale', 1.0), 'ATTACH_MACRO': ('Documento compatibile con macro', 0.5), 'REPLY_DIFF': ('Dominio Reply-To diverso dal mittente', 0.5), 'LOOKALIKE_PROTECTED': ('Dominio simile a un dominio protetto configurato', 1.25), 'DECEPTIVE_SUBDOMAIN': ('Dominio protetto imitato come sottodominio di un altro dominio', 1.5), 'BIDI_CONTROL': ('Controlli bidirezionali insoliti nel nome mittente o allegato', 0.75), 'BEC_INDICATOR': ('Possibile frode amministrativa: richiesta finanziaria con anomalie del mittente', 0.75), 'LIST_UNSUBSCRIBE': ('Header List-Unsubscribe presente: possibile messaggio di lista, non garanzia di legittimità', 0.0), 'PROTECTED_NAME': ('Dominio protetto nel nome visualizzato ma non nel mittente', 1.5), 'EXPLICIT_BLOCK': ('Blacklist operativa: mittente dichiarato in lista', 0.0), 'EXPLICIT_TRUST': ('Whitelist operativa: dominio mittente con DKIM verificato', 0.0), 'LOCAL_BLOCK': ('Mittente o dominio nella lista di rischio locale', 3.0), 'LOCAL_TRUST': ('Mittente in lista di fiducia (indirizzo dichiarato, non verificato)', 0.0), 'CAMPAIGN_MATCH': ('Contenuto simile a una campagna spam già segnalata nella stessa casella', 0.0), 'CLAMAV_FOUND': ('Motore antivirus locale: minaccia rilevata', 0.0), 'CLAMAV_ERROR': ('Antivirus locale disponibile ma analisi non confermata', 0.0), 'CLAMAV_HEURISTIC': ('Antivirus: avviso euristico o limite di scansione, non malware confermato', 0.0), 'SENDER_PRIOR_SPAM': ('Mittente dichiarato associato a precedenti segnalazioni spam manuali', 0.0), 'SENDER_PRIOR_HAM': ('Mittente dichiarato associato a precedenti segnalazioni non spam manuali', 0.0), 'ARCHIVE_EXEC': ('Archivio ZIP con voce eseguibile o script', 0.0), 'ARCHIVE_ENCRYPTED': ('Archivio ZIP protetto: contenuto non verificabile', 0.0), 'ARCHIVE_RISK': ('Archivio ZIP con nomi o struttura sospetti', 0.0), 'ARCHIVE_UNCHECKED': ('Archivio non esaminato integralmente', 0.0), 'QR_LINK': ('QR con indirizzo web rilevato localmente', 0.0), 'QR_RISK': ('QR con URL contenente segnali di rischio', 0.0), 'INCOMPLETE': ('Analisi euristica limitata o incompleta', 0.0)}
    EXEC_EXT = {'exe', 'scr', 'com', 'bat', 'cmd', 'ps1', 'vbs', 'vbe', 'js', 'jse', 'wsf', 'hta', 'msi', 'lnk', 'reg', 'pif', 'cpl', 'jar', 'sh', 'app', 'apk'}
    DOC_EXT = {'pdf', 'doc', 'docx', 'xls', 'xlsx', 'ppt', 'pptx', 'jpg', 'jpeg', 'png', 'txt', 'zip'}
    MACRO_EXT = {'docm', 'dotm', 'xlsm', 'xltm', 'xlam', 'pptm', 'potm', 'ppam'}

    def normalized_domain(value):
        if not isinstance(value, str) or len(value) > 253 or (not value):
            raise ValueError('Dominio non valido')
        try:
            value = value.rstrip('.').encode('idna').decode('ascii').lower()
        except UnicodeError:
            raise ValueError('Dominio non valido') from None
        if not re.fullmatch('(?=.{1,253}$)(?:[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?\\.)+[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?', value):
            raise ValueError('Dominio non valido')
        return value

    def normalized_sender(value):
        value = value.strip()
        if '@' not in value:
            return normalized_domain(value)
        if value.count('@') != 1:
            raise ValueError('Indirizzo non valido')
        local, domain = value.rsplit('@', 1)
        if not re.fullmatch("[A-Za-z0-9.!#$%&'*+/=?^_`{|}~-]{1,64}", local) or local.startswith('.') or local.endswith('.') or ('..' in local):
            raise ValueError('Indirizzo non valido')
        return local.lower() + '@' + normalized_domain(domain)

    def policy_rules(text, domains_only=False):
        if len(text) > 4000:
            raise ValueError('Lista troppo lunga')
        result = []
        for value in text.splitlines():
            value = value.strip()
            if not value:
                continue
            value = normalized_domain(value) if domains_only else normalized_sender(value)
            if value not in result:
                result.append(value)
            if len(result) > 50:
                raise ValueError('Massimo 50 voci per lista')
        return result

    def local_policy(c, aid, include_temporary=True):
        row = c.execute('SELECT mode,rules FROM filter_policy WHERE account=?', (aid,)).fetchone()
        rules = {'mode': 'observe', 'trusted': [], 'blocked': [], 'protected': []} if not row else {'mode': row['mode'], **json.loads(decrypt(row['rules']))}
        for item in c.execute('SELECT kind,value FROM professional_lists WHERE account=? AND expires>? ORDER BY id', (aid, int(time.time()))) if include_temporary else ():
            value = decrypt(item['value'])
            rules[item['kind']] = list(dict.fromkeys(rules[item['kind']] + [value]))
        return rules

    def explicit_list_matches(c, aid, raw, dkim_domains):
        rows = c.execute('SELECT p.kind,p.value FROM professional_lists p JOIN operational_lists o ON o.account=p.account AND o.rule=p.id WHERE p.account=? AND p.expires>?', (aid, int(time.time()))).fetchall()
        if not rows:
            return []
        try:
            msg = email.message_from_bytes(raw, policy=email.policy.default)
            if len(msg.get_all('From', [])) != 1 or msg.defects or getattr(msg['From'], 'defects', ()):
                return []
            _, addr, domain = address_parts(msg, 'From')
        except (ValueError, TypeError):
            return []
        if not addr:
            return []
        matches = {r['kind'] for r in rows if decrypt(r['value']) in (addr, domain)}
        if 'blocked' in matches:
            return ['EXPLICIT_BLOCK']
        if 'trusted' in matches and domain in dkim_domains and (not any((re.search('(?:^|;)\\s*l\\s*=', str(h), re.I) for h in msg.get_all('DKIM-Signature', [])))):
            return ['EXPLICIT_TRUST']
        return []

    def related_domain(a, b):
        return bool(a and b and (a == b or a.endswith('.' + b) or b.endswith('.' + a)))

    def address_parts(msg, name):
        try:
            values = getaddresses([str(x) for x in msg.get_all(name, [])[:4]])
            if len(values) != 1:
                return ('', '', '')
            display, addr = values[0]
            addr = normalized_sender(addr)
            if '@' not in addr:
                return ('', '', '')
            return (display[:300], addr, addr.rsplit('@', 1)[1])
        except (ValueError, TypeError, UnicodeError):
            return ('', '', '')

    def host_of(value):
        try:
            if len(value) > 2048 or any((ord(x) < 32 for x in value)):
                return ('', False)
            u = urllib.parse.urlsplit(value.strip())
            if u.scheme.lower() not in ('http', 'https') or not u.hostname:
                return ('', False)
            try:
                return (str(ipaddress.ip_address(u.hostname)), bool(u.username is not None))
            except ValueError:
                return (normalized_domain(u.hostname), bool(u.username is not None))
        except (ValueError, UnicodeError):
            return ('', False)
    BIDI_CONTROLS = frozenset('\u202a\u202b\u202c\u202d\u202e\u2066\u2067\u2068\u2069')
    CONFUSABLES = str.maketrans({'а': 'a', 'е': 'e', 'о': 'o', 'р': 'p', 'с': 'c', 'у': 'y', 'х': 'x', 'і': 'i', 'ј': 'j', 'ѕ': 's', 'ԁ': 'd', 'һ': 'h', 'ӏ': 'l', 'α': 'a', 'ο': 'o', 'ρ': 'p', 'ι': 'i', 'ν': 'v', 'κ': 'k', 'χ': 'x', 'ε': 'e', 'τ': 't'})

    def domain_skeleton(label):
        try:
            decoded = label.encode('ascii').decode('idna')
        except (UnicodeError, ValueError):
            decoded = label
        return unicodedata.normalize('NFKC', decoded).casefold().translate(CONFUSABLES)

    def one_edit(a, b):
        if a == b or abs(len(a) - len(b)) > 1:
            return False
        if len(a) == len(b):
            diff = [i for i, (x, y) in enumerate(zip(a, b)) if x != y]
            return len(diff) == 1 or (len(diff) == 2 and diff[1] == diff[0] + 1 and (a[diff[0]] == b[diff[1]]) and (a[diff[1]] == b[diff[0]]))
        if len(a) > len(b):
            a, b = (b, a)
        i = 0
        while i < len(a) and a[i] == b[i]:
            i += 1
        return a[i:] == b[i + 1:]

    def protected_domain_signals(host, protected):
        if not host:
            return set()
        result = set()
        hp = host.split('.')
        for dom in protected:
            if related_domain(host, dom):
                continue
            dp = dom.split('.')
            if '.' + dom + '.' in '.' + host + '.':
                result.add('DECEPTIVE_SUBDOMAIN')
                continue
            if len(hp) < len(dp) or len(dp) < 2 or hp[-len(dp) + 1:] != dp[1:]:
                continue
            candidate = hp[-len(dp)]
            wanted = dp[0]
            a, b = (domain_skeleton(candidate), domain_skeleton(wanted))
            if candidate != wanted and len(b) >= 4 and (a == b or one_edit(a, b)):
                result.add('LOOKALIKE_PROTECTED')
        return result

    class LocalHTML(HTMLParser):

        def __init__(self, signals, protected=()):
            super().__init__(convert_charrefs=True)
            self.signals = signals
            self.protected = protected
            self.links = 0
            self.anchor = None
            self.caption = ''

        def link(self, value):
            self.links += 1
            if self.links > 100:
                self.signals.add('INCOMPLETE')
                return ''
            host, user = host_of(value)
            if host:
                self.signals.update(protected_domain_signals(host, self.protected))
                if user:
                    self.signals.add('LINK_USERINFO')
                if any((part.startswith('xn--') for part in host.split('.'))):
                    self.signals.add('LINK_IDN')
                try:
                    ipaddress.ip_address(host)
                    self.signals.add('LINK_IP')
                except ValueError:
                    pass
            return host

        def handle_starttag(self, tag, attrs):
            if tag == 'a':
                self.finish_anchor()
                self.anchor = self.link(dict(attrs).get('href') or '')
                self.caption = ''
            elif tag == 'input' and (dict(attrs).get('type') or '').lower() == 'password':
                self.signals.add('HTML_PASSWORD')

        def handle_data(self, data):
            if self.anchor:
                self.caption = (self.caption + data)[:2048]

        def handle_endtag(self, tag):
            if tag == 'a':
                self.finish_anchor()

        def finish_anchor(self):
            if self.anchor:
                for m in list(re.finditer('https?://[^\\s<>\\"\']+', self.caption, re.I))[:4]:
                    shown, _ = host_of(m.group(0).rstrip('.,;)'))
                    if shown and (not related_domain(shown, self.anchor)):
                        self.signals.add('LINK_MISMATCH')
            self.anchor = None
            self.caption = ''

    def inspect_local(raw, policy):
        found = set()
        if policy['mode'] == 'off':
            return []
        try:
            if len(raw) > MAX_BYTES:
                return ['INCOMPLETE']
            msg = email.message_from_bytes(raw, policy=email.policy.default)
            display, addr, domain = address_parts(msg, 'From')
            _, _, reply = address_parts(msg, 'Reply-To')
            if domain and reply and (not related_domain(domain, reply)):
                found.add('REPLY_DIFF')
            if any((ch in BIDI_CONTROLS for ch in display)):
                found.add('BIDI_CONTROL')
            found.update(protected_domain_signals(domain, policy['protected']))
            found.update(protected_domain_signals(reply, policy['protected']))
            if msg.get('List-Unsubscribe'):
                found.add('LIST_UNSUBSCRIBE')
            if addr:
                if addr in policy['blocked'] or domain in policy['blocked']:
                    found.add('LOCAL_BLOCK')
                if addr in policy['trusted'] or domain in policy['trusted']:
                    found.add('LOCAL_TRUST')
                for d in policy['protected']:
                    if re.search('(?<![a-z0-9.-])' + re.escape(d) + '(?![a-z0-9.-])', display.casefold()) and (not related_domain(d, domain)):
                        found.add('PROTECTED_NAME')
            budget = 65536
            qr_budget = 2
            parser = LocalHTML(found, policy['protected'])
            subject = str(msg.get('Subject', ''))[:1024]
            if found & {'REPLY_DIFF', 'PROTECTED_NAME', 'LOOKALIKE_PROTECTED', 'DECEPTIVE_SUBDOMAIN'} and re.search('\\b(?:bonific[oi]|pagament[oi]|fattur[ae]|iban|bank details|wire transfer|invoice|payment|stipendio|coordinate bancarie)\\b', subject, re.I):
                found.add('BEC_INDICATOR')
            for i, part in enumerate(msg.walk()):
                if i >= 100:
                    found.add('INCOMPLETE')
                    break
                name = (part.get_filename() or '')[:300].lower().rstrip(' .')
                if any((ch in BIDI_CONTROLS for ch in name)):
                    found.add('BIDI_CONTROL')
                extensions = name.rsplit('.', 2)
                if len(extensions) > 1 and extensions[-1] in EXEC_EXT:
                    found.add('ATTACH_EXEC')
                    if len(extensions) == 3 and extensions[-2] in DOC_EXT:
                        found.add('ATTACH_DOUBLE')
                if len(extensions) > 1 and extensions[-1] in MACRO_EXT:
                    found.add('ATTACH_MACRO')
                if name and (name.endswith('.zip') or part.get_content_type() == 'application/zip'):
                    found.update(archive_findings(part.get_payload(decode=True) or b''))
                if qr_budget and name.endswith(('.png', '.jpg', '.jpeg')) and (part.get_content_type() in ('image/png', 'image/jpeg')):
                    qr_budget -= 1
                    found.update(qr_findings(part.get_payload(decode=True) or b'', part.get_content_type(), policy['protected']))
                if part.get_content_type() not in ('text/html', 'text/plain') or part.get_content_disposition() == 'attachment':
                    continue
                if budget <= 0:
                    found.add('INCOMPLETE')
                    continue
                payload = part.get_payload(decode=True) or b''
                if len(payload) > budget:
                    found.add('INCOMPLETE')
                text = payload[:budget].decode(part.get_content_charset() or 'utf-8', errors='replace')
                budget -= min(len(payload), budget)
                if part.get_content_type() == 'text/html':
                    parser.feed(text)
                    parser.finish_anchor()
                else:
                    for match in re.finditer('https?://[^\\s<>\\"\']+', text, re.I):
                        if parser.links >= 100:
                            found.add('INCOMPLETE')
                            break
                        parser.link(match.group(0).rstrip('.,;)'))
            parser.close()
            parser.finish_anchor()
        except (ValueError, TypeError, LookupError, UnicodeError, RecursionError):
            found.add('INCOMPLETE')
        return sorted(found)

    def restricted_account(a):
        info = dict(a)
        if institution(info.get('username', '')) or institution(info.get('host', '')):
            return True
        with db() as c:
            return bool(c.execute('SELECT 1 FROM institutional_accounts WHERE account=?', (a['id'],)).fetchone())

    def partial_score(raw, a):
        marker = NO_SHARED_BAYES.set(restricted_account(a))
        fast = FAST_ALLOWED.set(SCAN_CONTEXT.get() or not bool(dict(a).get('active', 0)))
        try:
            with bayes_context(a):
                return score_message(raw, False)
        finally:
            NO_SHARED_BAYES.reset(marker)
            FAST_ALLOWED.reset(fast)

    def score_epoch():
        with db() as c:
            row = c.execute("SELECT value FROM engine_settings WHERE key='score_epoch_v290'").fetchone()
        return int(row[0]) if row else 0

    def persistent_cache_key(raw, a):
        return hmac.new(KEY.read_bytes().strip(), b'score-v307\x00' + raw, hashlib.sha256).hexdigest()

    def cache_read(a, fingerprint, epoch):
        with db() as c:
            row = c.execute('SELECT score,details FROM score_cache_v290 WHERE account=? AND rev=? AND fingerprint=? AND epoch=? AND expires>?', (a['id'], a['rev'], fingerprint, epoch, int(time.time()))).fetchone()
        if row:
            value = json.loads(row['details'])
            score = row['score']
            if math.isfinite(score) and isinstance(value, dict) and (value.get('engine') == 'rspamd'):
                return (score, value)
        return None

    def cache_write(a, fingerprint, epoch, result):
        score, details = result
        if not isinstance(details, dict) or details.get('engine') != 'rspamd' or (not math.isfinite(score)) or (details.get('antivirus') in ('error', 'busy', 'timeout', 'unavailable', 'absent')):
            return
        now = int(time.time())
        with db() as c:
            row = c.execute("SELECT value FROM engine_settings WHERE key='score_epoch_v290'").fetchone()
            if not row or int(row[0]) != epoch:
                return
            c.execute('INSERT OR REPLACE INTO score_cache_v290 VALUES(?,?,?,?,?,?,?)', (a['id'], a['rev'], fingerprint, epoch, now + CACHE_TTL, score, json.dumps(details, separators=(',', ':'))))

    def cache_maintenance():
        with db() as c:
            c.execute('DELETE FROM score_cache_v290 WHERE expires<=?', (int(time.time()),))
            c.execute('DELETE FROM score_cache_v290 WHERE rowid IN (SELECT rowid FROM score_cache_v290 ORDER BY expires DESC LIMIT -1 OFFSET ?)', (CACHE_MAX,))

    def evaluate_message(raw, a):
        key = None
        epoch = None
        fingerprint = None
        if SCAN_CONTEXT.get() and (not a['active']) and (not restricted_account(a)) and (not clamav_present()) and (not temporary_rules_present(a['id'])):
            try:
                epoch = score_epoch()
                fingerprint = persistent_cache_key(raw, a)
            except (sqlite3.Error, OSError, ValueError):
                pass
            if epoch is None or fingerprint is None:
                return evaluate_uncached(raw, a)
            key = (str(STATE), a['id'], a['rev'], epoch, hashlib.sha256(raw).digest())
            with SCORE_CACHE_LOCK:
                entry = SCORE_CACHE.get(key)
                if entry and time.monotonic() - entry[0] < 120:
                    SCORE_CACHE.move_to_end(key)
                    perf_add(duplicate_scores=1)
                    return entry[1]
                SCORE_CACHE.pop(key, None)
            if fingerprint is not None:
                try:
                    hit = cache_read(a, fingerprint, epoch)
                    if hit is not None and score_epoch() == epoch:
                        perf_add(duplicate_scores=1)
                        return hit
                except (sqlite3.Error, OSError, ValueError, TypeError):
                    pass
        result = evaluate_uncached(raw, a)
        if key is not None:
            try:
                unchanged = epoch is None or score_epoch() == epoch
            except (sqlite3.Error, ValueError):
                unchanged = False
            if unchanged:
                with SCORE_CACHE_LOCK:
                    SCORE_CACHE[key] = (time.monotonic(), result)
                    SCORE_CACHE.move_to_end(key)
                    while len(SCORE_CACHE) > 1024:
                        SCORE_CACHE.popitem(last=False)
                if fingerprint is not None:
                    try:
                        cache_write(a, fingerprint, epoch, result)
                    except (sqlite3.Error, OSError, ValueError, TypeError):
                        pass
        return result
    CAMPAIGN_TTL = 90 * 86400
    CAMPAIGN_MAX = 1000
    CLAMD_PATH = Path('/run/clamav/clamd.ctl')
    CLAMD_CONF = Path('/etc/clamav/clamd.conf')
    CLAMD_HINT = Path('/etc/iptm-mailguard/clamav-socket-v303')
    CLAMSCAN = Path('/usr/bin/clamscan')
    CLAMSCAN_OPT = Path('/etc/iptm-mailguard/clamscan-opt-in-v304')
    AV_MODE = Path('/etc/iptm-mailguard/antivirus-mode-v306')
    AV_WEB_KEY = 'antivirus_web_v309'
    AV_CHOICES = (('off', 'Disattivato'), ('light', 'ClamAV leggero (clamscan)'), ('daemon', 'ClamAV demone locale (clamd)'))

    def root_av_config():
        try:
            fd = os.open(AV_MODE, os.O_RDONLY | os.O_NOFOLLOW | os.O_CLOEXEC | os.O_NONBLOCK)
            with os.fdopen(fd, 'rb') as f:
                st = os.fstat(f.fileno())
                if not stat.S_ISREG(st.st_mode) or st.st_uid != 0 or st.st_mode & 18 or (st.st_nlink != 1) or (st.st_size > 16):
                    return ('off', 'invalid')
                raw = f.read(17)
            mode = {b'light\n': 'light', b'daemon\n': 'daemon', b'off\n': 'off'}.get(raw)
            if mode is None:
                return ('off', 'invalid')
            return (mode, hashlib.sha256(raw + str((st.st_dev, st.st_ino, st.st_mtime_ns)).encode()).hexdigest())
        except FileNotFoundError:
            return ('off', 'missing')
        except OSError:
            return ('off', 'invalid')

    def av_mode_from(c, seed):
        mode, stamp = seed
        if stamp == 'invalid':
            return 'off'
        row = c.execute('SELECT value FROM engine_settings WHERE key=?', (AV_WEB_KEY,)).fetchone()
        if row:
            try:
                val = json.loads(row[0])
                if isinstance(val, dict) and val.get('seed') == stamp and (val.get('mode') in ('off', 'light', 'daemon')):
                    return val['mode']
            except (ValueError, TypeError):
                pass
        return mode

    def av_mode():
        seed = root_av_config()
        if not (STATE / 'mailguard.sqlite3').exists():
            return seed[0]
        with db() as c:
            return av_mode_from(c, seed)

    def clamscan_installed():
        try:
            f = CLAMSCAN.stat()
            return stat.S_ISREG(f.st_mode) and f.st_uid == 0 and (not f.st_mode & 18) and os.access(CLAMSCAN, os.X_OK)
        except OSError:
            return False

    def clamscan_enabled():
        return av_mode() == 'light'

    def clamscan_local(raw):
        if not clamscan_installed():
            return 'error' if clamscan_enabled() else 'absent'
        if not clamscan_enabled():
            return 'absent'
        if not 0 < len(raw) <= MAX_BYTES:
            return 'error'
        import fcntl
        fd = None
        try:
            fd = os.open(STATE / 'clamscan-v304.lock', os.O_CREAT | os.O_RDWR | os.O_NOFOLLOW | os.O_CLOEXEC, 384)
            st = os.fstat(fd)
            if not stat.S_ISREG(st.st_mode) or st.st_uid != os.geteuid() or st.st_nlink != 1:
                return 'error'
            fcntl.flock(fd, fcntl.LOCK_EX | fcntl.LOCK_NB)
            r = subprocess.run([str(CLAMSCAN), '--stdout', '--no-summary', '--scan-mail=yes', '--alert-exceeds-max=yes', '--max-filesize=25M', '--max-scansize=100M', '--max-scantime=60000', '-'], input=raw, stdout=subprocess.PIPE, stderr=subprocess.PIPE, timeout=120, env={'PATH': '/usr/bin:/bin', 'LANG': 'C', 'LC_ALL': 'C'})
            if len(r.stdout) > 8192 or len(r.stderr) > 8192 or r.stderr.strip() or re.search(b'(?im)^(?:LibClamAV )?(?:ERROR|WARNING)[: ]', r.stdout):
                return 'error'
            lines = r.stdout.strip().splitlines()
            if r.returncode == 0 and lines == [b'stdin: OK']:
                return 'clean'
            if r.returncode == 1 and len(lines) == 1 and lines[0].startswith(b'stdin: ') and lines[0].endswith(b' FOUND'):
                return clamav_verdict(b'stream: ' + lines[0][7:] + b'\x00')
            return 'error'
        except BlockingIOError:
            return 'busy'
        except subprocess.TimeoutExpired:
            return 'timeout'
        except (OSError, ValueError, subprocess.SubprocessError):
            return 'error'
        finally:
            if fd is not None:
                os.close(fd)
    AV_BATCH = contextvars.ContextVar('av_batch_v311', default=None)
    AV_BATCH_COUNT = 4
    AV_BATCH_BYTES = 16 * 1024 * 1024

    def clamscan_batch(messages):
        """Run one clamscan for several fully fetched messages; fail closed per batch."""
        result = {uid: 'error' for uid in messages}
        if not 2 <= len(messages) <= AV_BATCH_COUNT or sum(map(len, messages.values())) > AV_BATCH_BYTES or (not all((0 < len(x) <= MAX_BYTES for x in messages.values()))):
            return result
        if av_mode() != 'light' or not clamscan_installed():
            return result
        import fcntl
        fd = None
        try:
            fd = os.open(STATE / 'clamscan-v304.lock', os.O_CREAT | os.O_RDWR | os.O_NOFOLLOW | os.O_CLOEXEC, 384)
            st = os.fstat(fd)
            if not stat.S_ISREG(st.st_mode) or st.st_uid != os.geteuid() or st.st_nlink != 1:
                return result
            fcntl.flock(fd, fcntl.LOCK_EX | fcntl.LOCK_NB)
            with tempfile.TemporaryDirectory(prefix='.av-batch-', dir=STATE) as folder:
                paths = {}
                for i, (uid, raw) in enumerate(messages.items()):
                    path = Path(folder) / f'{i}.eml'
                    path.write_bytes(raw)
                    path.chmod(384)
                    paths[os.fsencode(path)] = uid
                args = [str(CLAMSCAN), '--stdout', '--no-summary', '--scan-mail=yes', '--alert-exceeds-max=yes', '--max-filesize=25M', '--max-scansize=100M', '--max-scantime=60000', *map(os.fsdecode, paths)]
                r = subprocess.run(args, stdout=subprocess.PIPE, stderr=subprocess.PIPE, timeout=240, env={'PATH': '/usr/bin:/bin', 'LANG': 'C', 'LC_ALL': 'C'})
                if r.returncode not in (0, 1) or len(r.stdout) > 32768 or len(r.stderr) > 8192 or r.stderr.strip():
                    return result
                verdicts = {}
                for line in r.stdout.strip().splitlines():
                    path, sep, value = line.partition(b': ')
                    if not sep or path not in paths or paths[path] in verdicts:
                        return result
                    verdict = 'clean' if value == b'OK' else clamav_verdict(b'stream: ' + value + b'\x00') if value.endswith(b' FOUND') else 'error'
                    if verdict not in ('clean', 'found', 'heuristic'):
                        return result
                    verdicts[paths[path]] = verdict
                if set(verdicts) != set(result) or (r.returncode == 0) != all((v == 'clean' for v in verdicts.values())):
                    return result
                return verdicts
        except BlockingIOError:
            return dict.fromkeys(messages, 'busy')
        except subprocess.TimeoutExpired:
            return dict.fromkeys(messages, 'timeout')
        except (OSError, ValueError, subprocess.SubprocessError):
            return result
        finally:
            if fd is not None:
                os.close(fd)

    def prepare_av_batch(client, a, uid, raw, batch, index, sizes):
        if av_mode() != 'light' or restricted_account(a) or len(raw) > AV_BATCH_BYTES:
            return ({}, None)
        if len(batch) <= index + 1:
            return ({}, None)
        epoch = score_epoch()
        messages = {uid: raw}
        total = len(raw)
        for next_uid in batch[index + 1:index + AV_BATCH_COUNT]:
            if maintenance():
                break
            size = sizes.get(next_uid)
            if type(size) is not int or not 0 < size <= MAX_BYTES or total + size > AV_BATCH_BYTES:
                break
            try:
                next_raw = fetch_full_message(client, next_uid, size)
            except (ValueError, RuntimeError):
                break
            if len(next_raw) != size:
                break
            messages[next_uid] = next_raw
            total += size
        if len(messages) < 2:
            return ({}, None)
        start = time.monotonic()
        results = clamscan_batch(messages)
        perf_add(av_seconds=time.monotonic() - start)
        return ({i: (data, results[i], epoch) for i, data in messages.items()}, epoch)
    PERMANENT_LIST = 253402300799
    DKIM_DOMAINS = contextvars.ContextVar('dkim_domains', default=())

    def clamav_paths():
        paths = [CLAMD_PATH]
        try:
            hint = CLAMD_HINT.lstat()
            if stat.S_ISREG(hint.st_mode) and hint.st_uid == 0 and (not hint.st_mode & 18):
                value = CLAMD_HINT.read_text().strip()
                if re.fullmatch('/[^\\s]+', value):
                    paths.insert(0, Path(value))
        except OSError:
            pass
        try:
            text = CLAMD_CONF.read_text()[:65536]
            for line in text.splitlines():
                match = re.fullmatch('\\s*LocalSocket\\s+(/[^\\s#]+)\\s*(?:#.*)?', line)
                if match:
                    path = Path(match[1])
                    paths.insert(0, path)
        except OSError:
            pass
        if CLAMD_PATH == Path('/run/clamav/clamd.ctl'):
            paths.extend((Path(x) for x in ('/run/clamav/clamd.sock', '/run/clamav/clamd.socket', '/run/clamd.scan/clamd.sock', '/run/clamd/clamd.sock')))
        return list(dict.fromkeys(paths))

    def clamd_ping(path, deadline=None):
        deadline = time.monotonic() + 2 if deadline is None else deadline
        with socket.socket(socket.AF_UNIX, socket.SOCK_STREAM) as conn:

            def remaining():
                left = deadline - time.monotonic()
                if left <= 0:
                    raise TimeoutError('PING clamd')
                conn.settimeout(min(2, left))
            remaining()
            conn.connect(str(path))
            remaining()
            conn.sendall(b'zPING\x00')
            out = bytearray()
            while len(out) < 64 and b'\x00' not in out:
                remaining()
                chunk = conn.recv(64)
                if not chunk:
                    break
                out.extend(chunk)
            return out == b'PONG\x00'

    def clamav_socket():
        allowed = {0}
        try:
            allowed.add(pwd.getpwnam('clamav').pw_uid)
        except KeyError:
            pass
        denied = False
        unreachable = False
        deadline = time.monotonic() + 5
        for candidate in clamav_paths():
            try:
                path = candidate.parent.resolve(strict=True) / candidate.name
                info = path.lstat()
                if not stat.S_ISSOCK(info.st_mode) or info.st_uid not in allowed:
                    raise PermissionError('Socket non verificato')
                for parent in path.parents:
                    st = parent.stat()
                    if not stat.S_ISDIR(st.st_mode) or st.st_uid not in allowed or st.st_mode & 2:
                        raise PermissionError('Directory socket non verificata')
                if clamd_ping(path, min(deadline, time.monotonic() + 2)):
                    return path
                unreachable = True
            except FileNotFoundError:
                continue
            except PermissionError:
                denied = True
            except OSError:
                unreachable = True
            if time.monotonic() >= deadline:
                break
        if denied:
            raise PermissionError('Nessun socket sicuro raggiungibile')
        if unreachable:
            raise ConnectionError('Nessun socket clamd risponde')
        raise FileNotFoundError('Socket clamd assente')

    def clamav_present():
        return av_mode() != 'off'
    BAYES_MARKER = Path('/etc/iptm-mailguard/bayes-per-account-v292')
    BAYES_ID = contextvars.ContextVar('bayes_identity', default=None)

    def bayes_isolated():
        try:
            return BAYES_MARKER.read_text().strip() == 'v292'
        except OSError:
            return False

    @contextlib.contextmanager
    def bayes_context(a):
        identity = campaign_identity(a) if bayes_isolated() else None
        tok = BAYES_ID.set(identity)
        try:
            yield
        finally:
            BAYES_ID.reset(tok)

    def campaign_identity(a):
        info = dict(a)
        return hmac.new(KEY.read_bytes().strip(), json.dumps([info['id'], info['host'], info['username']], separators=(',', ':')).encode(), hashlib.sha256).hexdigest()

    def campaign_sketch(raw, a):
        msg = email.message_from_bytes(raw, policy=email.policy.default)
        pieces = []
        budget = 32768
        for index, part in enumerate(msg.walk()):
            if index >= 100 or budget <= 0:
                break
            if part.get_content_type() != 'text/plain' or part.get_content_disposition() == 'attachment':
                continue
            payload = (part.get_payload(decode=True) or b'')[:budget]
            budget -= len(payload)
            pieces.append(payload.decode(part.get_content_charset() or 'utf-8', errors='replace'))
        words = re.findall('[^\\W_]{3,}', unicodedata.normalize('NFKC', ' '.join(pieces)).casefold(), re.UNICODE)[:2048]
        if len(words) < 40:
            return None
        shingles = set((' '.join(words[i:i + 3]) for i in range(len(words) - 2)))
        if len(shingles) < 30:
            return None
        identity = campaign_identity(a)
        key = bytes.fromhex(identity)
        sums = [0] * 64
        for item in shingles:
            h = int.from_bytes(hashlib.blake2b(item.encode(), key=key, digest_size=8).digest(), 'big')
            for bit in range(64):
                sums[bit] += 1 if h >> bit & 1 else -1
        sketch = sum((1 << bit for bit, value in enumerate(sums) if value > 0))
        digest = hmac.new(key, raw, hashlib.sha256).hexdigest()
        return (identity, digest, sketch)

    def campaign_record(c, a, signature, classification):
        if signature is None:
            return
        identity, digest, sketch = signature
        now = int(time.time())
        c.execute('INSERT OR REPLACE INTO campaign_v292 VALUES(?,?,?,?,?,?)', (a['id'], identity, digest, f'{sketch:016x}', classification, now))
        c.execute('DELETE FROM campaign_v292 WHERE account=? AND (identity!=? OR created<?)', (a['id'], identity, now - CAMPAIGN_TTL))
        c.execute('DELETE FROM campaign_v292 WHERE rowid IN (SELECT rowid FROM campaign_v292 WHERE account=? ORDER BY created DESC,rowid DESC LIMIT -1 OFFSET ?)', (a['id'], CAMPAIGN_MAX))

    def campaign_match(a, raw):
        try:
            with db() as c:
                if not c.execute('SELECT 1 FROM campaign_v292 WHERE account=? AND created>=? LIMIT 1', (a['id'], int(time.time()) - CAMPAIGN_TTL)).fetchone():
                    return False
            signature = campaign_sketch(raw, a)
            if signature is None:
                return False
            identity, _, sketch = signature
            with db() as c:
                rows = c.execute('SELECT sketch,classification FROM campaign_v292 WHERE account=? AND identity=? AND created>=? ORDER BY created DESC LIMIT ?', (a['id'], identity, int(time.time()) - CAMPAIGN_TTL, CAMPAIGN_MAX)).fetchall()
            spam = False
            for row in rows:
                if (int(row['sketch'], 16) ^ sketch).bit_count() <= 3:
                    if row['classification'] == 'ham':
                        return False
                    spam = True
            return spam
        except (ValueError, TypeError, OSError, LookupError, sqlite3.Error):
            return False

    def clamav_verdict(answer):
        if answer == b'stream: OK\x00':
            return 'clean'
        match = re.fullmatch(b'stream: ([^\\r\\n\\x00]{1,2048}) FOUND\\x00', answer)
        if not match:
            return 'error'
        if match[1].lower().startswith(b'heuristics.'):
            return 'heuristic'
        return 'found'

    def clamav_local(raw):
        mode = av_mode()
        if mode == 'off':
            return 'disabled'
        if mode == 'light':
            batch = AV_BATCH.get()
            if batch is not None and batch[0] == hashlib.sha256(raw).digest() and (batch[2] == score_epoch()):
                return batch[1]
            return clamscan_local(raw)
        try:
            path = clamav_socket()
        except FileNotFoundError:
            return 'error'
        except OSError:
            return 'error'
        try:
            if not 0 < len(raw) <= MAX_BYTES:
                return 'error'
            with socket.socket(socket.AF_UNIX, socket.SOCK_STREAM) as conn:
                deadline = time.monotonic() + 120

                def remaining():
                    t = deadline - time.monotonic()
                    if t <= 0:
                        raise TimeoutError('Scadenza ClamAV')
                    conn.settimeout(min(15, t))
                remaining()
                conn.connect(str(path))
                remaining()
                conn.sendall(b'zINSTREAM\x00')
                for i in range(0, len(raw), 65536):
                    chunk = raw[i:i + 65536]
                    remaining()
                    conn.sendall(struct.pack('!I', len(chunk)) + chunk)
                remaining()
                conn.sendall(b'\x00' * 4)
                answer = bytearray()
                while b'\x00' not in answer and len(answer) < 4096:
                    remaining()
                    block = conn.recv(1024)
                    if not block:
                        break
                    answer.extend(block)
                if not answer.endswith(b'\x00') or answer.count(b'\x00') != 1:
                    return 'error'
                return clamav_verdict(bytes(answer))
            return 'error'
        except (OSError, KeyError, ValueError):
            return 'error'

    def classify_result(score, threshold, details):
        signals = set(details.get('signals', []))
        symbols = set(details.get('symbols', []))
        if signals & {'CLAMAV_FOUND', 'CLAMAV_HEURISTIC'}:
            return 'Allegato a rischio'
        if signals & {'HTML_PASSWORD', 'PROTECTED_NAME', 'LINK_MISMATCH', 'LOOKALIKE_PROTECTED', 'DECEPTIVE_SUBDOMAIN', 'BEC_INDICATOR'} or any((x.startswith('PHISHING') for x in symbols)):
            return 'Sospetto phishing'
        if signals & {'ATTACH_EXEC', 'ATTACH_DOUBLE', 'ATTACH_MACRO', 'ARCHIVE_EXEC', 'ARCHIVE_ENCRYPTED', 'ARCHIVE_RISK'}:
            return 'Allegato a rischio'
        if score >= threshold:
            return 'Spam sospetto'
        if 'LIST_UNSUBSCRIBE' in signals or symbols & {'MAILLIST', 'BULK', 'NEWSLETTER', 'LIST_UNSUB'}:
            return 'Possibile newsletter'
        return 'Sotto soglia'

    def adaptive_bonus(base, signals, symbols):
        """Bounded local evidence fusion; never treat an engine symbol as a second score.
    SMTP SPF/DMARC are deliberately excluded in IMAP context. No network lookups.
    """
        sig = set(signals)
        sym = set(symbols)
        if 'INCOMPLETE' in sig or 'EXPLICIT_TRUST' in sig or 'SENDER_PRIOR_HAM' in sig or ('BAYES_HAM' in sym) or ('FUZZY_WHITE' in sym):
            return (0.0, [])
        groups = {}
        if sig & {'PROTECTED_NAME', 'LOOKALIKE_PROTECTED', 'DECEPTIVE_SUBDOMAIN', 'BEC_INDICATOR'}:
            groups['Impersonificazione'] = 1.5
        if sig & {'LINK_MISMATCH', 'HTML_PASSWORD', 'QR_RISK'}:
            groups['Link o modulo sospetto'] = 2.0 if 'HTML_PASSWORD' in sig else 1.5
        elif sig & {'LINK_IP', 'LINK_USERINFO', 'LINK_IDN'} and len(sig & {'LINK_IP', 'LINK_USERINFO', 'LINK_IDN'}) >= 2:
            groups['Link o modulo sospetto'] = 0.75
        if sig & {'ATTACH_DOUBLE', 'ATTACH_EXEC', 'ARCHIVE_EXEC', 'ARCHIVE_RISK'}:
            groups['Allegato a rischio'] = 2.0 if 'ATTACH_DOUBLE' in sig else 1.5
        if 'LOCAL_BLOCK' in sig:
            groups['Lista di rischio locale'] = 2.0
        engine_support = base >= 2 and ('BAYES_SPAM' in sym or 'FUZZY_DENIED' in sym or 'PHISHING' in sym)
        if 'CAMPAIGN_MATCH' in sig and ('SENDER_PRIOR_SPAM' in sig and base >= 1.5 or engine_support or bool(groups)):
            groups['Campagna spam segnalata'] = 2.0
        if base < 1.5 or (len(groups) < 2 and (not (groups and engine_support))):
            return (0.0, [])
        return (min(4.0, sum(groups.values())), list(groups))

    def evaluate_uncached(raw, a):
        reset = SCORE_SYMBOLS.set(())
        dkim_reset = DKIM_DOMAINS.set(())
        marker = SCORE_ENGINE.set('rspamd')
        action_marker = SCORE_ACTION.set('')
        active = bool(dict(a).get('active', 0))
        fast = FAST_ALLOWED.set(not active or (SCAN_CONTEXT.get() and fast_engine_mode() == '2'))
        restricted = NO_SHARED_BAYES.set(restricted_account(a))
        try:
            info = dict(a)
            online = bool(a['online'])
            if online:
                with db() as c:
                    online = not (institution(info.get('username', '')) or institution(info.get('host', '')) or c.execute('SELECT 1 FROM institutional_accounts WHERE account=?', (a['id'],)).fetchone())
            with bayes_context(a):
                base = score_message(raw, online)
            symbols = SCORE_SYMBOLS.get()
            engine = SCORE_ENGINE.get()
            with db() as c:
                policy = local_policy(c, a['id'])
                explicit = explicit_list_matches(c, a['id'], raw, DKIM_DOMAINS.get())
            found = list(inspect_local(raw, dict(policy, mode='observe') if 'EXPLICIT_TRUST' in explicit and policy['mode'] == 'off' else policy))
            found.extend(explicit)
            av = 'not-checked'
            if not NO_SHARED_BAYES.get():
                if campaign_match(a, raw):
                    found.append('CAMPAIGN_MATCH')
                found.extend(sender_feedback_signals(a, raw))
                av_start = time.monotonic()
                try:
                    av = clamav_local(raw)
                except (OSError, ValueError, subprocess.SubprocessError):
                    av = 'error'
                finally:
                    if av != 'disabled':
                        perf_add(av_count=1, av_seconds=time.monotonic() - av_start)
                if av == 'found':
                    found.append('CLAMAV_FOUND')
                elif av in ('error', 'busy', 'timeout', 'unavailable', 'absent'):
                    found.append('CLAMAV_ERROR')
                elif av == 'heuristic':
                    found.append('CLAMAV_HEURISTIC')
            found = sorted(set(found))
            potential = min(4.0, sum((SIGNALS[x][1] for x in found))) if 'INCOMPLETE' not in found else 0.0
            adaptive, evidence = adaptive_bonus(base, found, symbols) if policy['mode'] == 'adaptive' and engine == 'rspamd' else (0.0, [])
            delta = potential if policy['mode'] == 'enhanced' else adaptive
            if policy['mode'] == 'adaptive':
                potential = adaptive
            score = round(base + delta, 3)
            details = {'base': base, 'potential': potential, 'adjustment': delta, 'signals': found, 'symbols': list(symbols), 'mode': policy['mode'], 'engine': engine, 'engine_action': SCORE_ACTION.get(), 'antivirus': av}
            if evidence:
                details['adaptive_evidence'] = evidence
            details['category'] = classify_result(score, info.get('threshold', 8), details)
            return (score, details)
        finally:
            DKIM_DOMAINS.reset(dkim_reset)
            SCORE_SYMBOLS.reset(reset)
            SCORE_ENGINE.reset(marker)
            SCORE_ACTION.reset(action_marker)
            FAST_ALLOWED.reset(fast)
            NO_SHARED_BAYES.reset(restricted)
    TOKEN_LOCK = threading.Lock()
    TOKEN_CACHE = collections.OrderedDict()

    def token_key(a):
        return (str(STATE), a['id'], a['rev'], a['auth'], hashlib.sha256(json.dumps([a['client_id'], a['client_secret'], a['secret'], a['username']]).encode()).digest())

    def token(a):
        key = token_key(a)

        def cached():
            with TOKEN_LOCK:
                entry = TOKEN_CACHE.get(key)
                if entry and time.monotonic() < entry[0]:
                    TOKEN_CACHE.move_to_end(key)
                    perf_add(token_cache_hits=1)
                    return entry[1]
                TOKEN_CACHE.pop(key, None)
        access = cached()
        if access is not None:
            return access
        with TOKEN_REFRESH_LEASES.hold(account_key(a)):
            with LOCK.shared(), db() as c:
                fresh = c.execute('SELECT rev,secret FROM accounts WHERE id=?', (a['id'],)).fetchone()
                if not fresh or fresh['rev'] != a['rev']:
                    raise ValueError('Casella cambiata prima del rinnovo OAuth')
                a = dict(a, secret=decrypt(fresh['secret']))
                key = token_key(a)
            access = cached()
            return access if access is not None else refresh_access_token(a, key)

    def invalidate_token(a):
        with TOKEN_LOCK:
            for key in list(TOKEN_CACHE):
                if key[:2] == (str(STATE), a['id']):
                    TOKEN_CACHE.pop(key, None)

    def bounded_http_body(response, limit, seconds):
        """Bound the response body and its absolute read duration, never accept a truncated JSON."""
        deadline = time.monotonic() + seconds
        data = bytearray()
        while True:
            if time.monotonic() >= deadline:
                raise TimeoutError('Scadenza risposta HTTP')
            chunk = response.read1(min(8192, limit + 1 - len(data)))
            if not chunk:
                return bytes(data)
            data.extend(chunk)
            if len(data) > limit:
                raise ValueError('Risposta HTTP oltre limite')

    def refresh_access_token(a, key):
        endpoint = PROVIDERS[a['auth']][1]
        data = {'grant_type': 'refresh_token', 'refresh_token': a['secret'], 'client_id': a['client_id']}
        if a['client_secret']:
            data['client_secret'] = a['client_secret']
        req = urllib.request.Request(endpoint, data=urllib.parse.urlencode(data).encode(), headers={'Content-Type': 'application/x-www-form-urlencoded'})

        class NoRedirect(urllib.request.HTTPRedirectHandler):

            def redirect_request(self, *args, **kwargs):
                return None
        opener = urllib.request.build_opener(NoRedirect(), urllib.request.HTTPSHandler(context=TLS), urllib.request.ProxyHandler({}))
        with opener.open(req, timeout=25) as r:
            response = json.loads(bounded_http_body(r, 65536, 25))
        access = response['access_token']
        if not isinstance(access, str) or not access or len(access) > 16384 or any((ord(x) < 32 or ord(x) == 127 for x in access)):
            raise ValueError('Token non valido')
        if response.get('refresh_token') and response['refresh_token'] != a['secret']:
            if not isinstance(response['refresh_token'], str) or len(response['refresh_token']) > 8192 or any((ord(x) < 32 or ord(x) == 127 for x in response['refresh_token'])):
                raise ValueError('Refresh token non valido')
        with LOCK.shared(), db() as c:
            fresh = c.execute('SELECT rev,secret FROM accounts WHERE id=?', (a['id'],)).fetchone()
            if not fresh or fresh['rev'] != a['rev'] or decrypt(fresh['secret']) != a['secret']:
                raise ValueError('Credenziali cambiate durante il rinnovo OAuth')
            if response.get('refresh_token') and response['refresh_token'] != a['secret']:
                c.execute('UPDATE accounts SET secret=? WHERE id=? AND rev=?', (encrypt(response['refresh_token']), a['id'], a['rev']))
        expires = response.get('expires_in', 0)
        if type(expires) is int and expires > 90:
            until = time.monotonic() + min(600, expires - 60)
            with TOKEN_LOCK:
                TOKEN_CACHE[key] = (until, access)
                if response.get('refresh_token') and response['refresh_token'] != a['secret']:
                    TOKEN_CACHE[token_key(dict(a, secret=response['refresh_token']))] = (until, access)
                while len(TOKEN_CACHE) > MAX_ACCOUNTS:
                    TOKEN_CACHE.popitem(last=False)
        return access

    def quote(s):
        return '"' + s.replace('\\', '\\\\').replace('"', '\\"') + '"'

    def ok(result):
        if result[0] != 'OK':
            raise RuntimeError('Comando IMAP rifiutato')
        return result[1]

    def maintenance():
        return (STATE / 'maintenance-v317').exists() or BACKUP_GUARD.exists() or (UPDATE_ROOT / 'maintenance').exists() or (UPDATE_ROOT / 'pending.json').exists()

    def current(c, a):
        return c.execute('SELECT * FROM accounts WHERE id=? AND rev=? AND enabled=1', (a['id'], a['rev'])).fetchone()

    def response_int(client, key):
        typ, data = client.response(key)
        if not data or not data[0] or (not re.fullmatch(b'[0-9]+', data[0])):
            raise ValueError('Metadati IMAP mancanti')
        n = int(data[0])
        if n < 1:
            raise ValueError('Metadati IMAP non validi')
        return n

    class BoundedIMAP(imaplib.IMAP4_SSL):
        COMMAND_SECONDS = 90

        def _connect(self):
            with SocketDeadline(self.sock, self.COMMAND_SECONDS):
                return super()._connect()

        def _clear_budget(self):
            budget = getattr(self, '_command_budget', None)
            self._command_budget = None
            if budget is not None:
                budget.__exit__(None, None, None)

        def _command(self, name, *args):
            self._clear_budget()
            self._command_budget = SocketDeadline(self.sock, IDLE_SECONDS + 30 if name == 'IDLE' else self.COMMAND_SECONDS)
            self._command_budget.__enter__()
            try:
                return super()._command(name, *args)
            except BaseException:
                self._clear_budget()
                raise

        def _command_complete(self, name, tag):
            try:
                return super()._command_complete(name, tag)
            finally:
                self._clear_budget()

        def shutdown(self):
            try:
                self._clear_budget()
            finally:
                super().shutdown()

        def read(self, size):
            if size < 0 or size > MAX_BYTES + 4096:
                raise ValueError('Risposta IMAP oltre limite')
            return super().read(size)

    def check_uid(meta, uid):
        parts = [item[0] if isinstance(item, tuple) else item for item in meta]
        matches = [int(m.group(1)) for item in parts if isinstance(item, bytes) for m in re.finditer(b'\\bUID\\s+(\\d+)\\b', item)]
        if matches != [uid]:
            raise ValueError('UID FETCH incoerente')

    def selected_count(result):
        data = ok(result)
        if len(data) != 1 or not isinstance(data[0], bytes) or (not re.fullmatch(b'[0-9]{1,10}', data[0])):
            raise ValueError('Numero messaggi IMAP non valido')
        return int(data[0])

    def find_uids(client, cursor, upper, total):
        if not 0 <= cursor <= 4294967295 or not 0 <= upper <= 4294967295:
            raise ValueError('UID IMAP fuori intervallo')
        if cursor >= upper:
            return ([], cursor, 0)
        start = cursor + 1
        span = 5000
        for _ in range(SEARCH_PROBES):
            end = upper if total <= SEARCH_MAX else min(upper, start + span - 1)
            result = ok(client.uid('SEARCH', None, 'UID', f'{start}:{end}', 'UNDELETED'))
            if len(result) != 1 or (result[0] is not None and (not isinstance(result[0], bytes))):
                raise ValueError('Risposta SEARCH non valida')
            raw = result[0] or b''
            if len(raw) > 600000:
                raise ValueError('Risposta SEARCH oltre limite')
            tokens = raw.split()
            if len(tokens) > SEARCH_MAX or any((not x.isdigit() or len(x) > 10 or (not start <= int(x) <= end) for x in tokens)):
                raise ValueError('Risposta SEARCH non valida')
            uids = sorted(set(map(int, tokens)))
            if uids or end == upper:
                return (uids, end, len(uids) if end == upper else None)
            start = end + 1
            span = min(SEARCH_MAX, span * 4)
        return ([], end, None)
    UID_CACHE = collections.OrderedDict()
    UID_CACHE_LOCK = threading.Lock()

    def scan_search(client, a, folder, validity, cursor, upper, total, readonly):
        if not readonly:
            return find_uids(client, cursor, upper, total)
        key = (str(STATE), a['id'], a['rev'], a['host'], a['username'], folder, validity)
        with UID_CACHE_LOCK:
            v = UID_CACHE.get(key)
            if v:
                stamp, start, end, items = v
                if time.monotonic() - stamp < 600 and start <= cursor < end <= upper:
                    i = bisect.bisect_right(items, cursor)
                    if i < len(items):
                        UID_CACHE.move_to_end(key)
                        perf_add(uid_cache_hits=1)
                        return (list(items[i:i + MAX_BATCH + 1]), end, len(items) - i if end == upper else None)
                UID_CACHE.pop(key, None)
        items, end, pending = find_uids(client, cursor, upper, total)
        if len(items) > MAX_BATCH:
            with UID_CACHE_LOCK:
                UID_CACHE[key] = (time.monotonic(), cursor, end, array.array('I', items))
                UID_CACHE.move_to_end(key)
                while len(UID_CACHE) > 8:
                    UID_CACHE.popitem(last=False)
        return (items[:MAX_BATCH + 1], end, pending)

    def invalidate_search(a, folder, validity):
        with UID_CACHE_LOCK:
            UID_CACHE.pop((str(STATE), a['id'], a['rev'], a['host'], a['username'], folder, validity), None)

    def batch_sizes(client, uids):
        if len(uids) < 2:
            return {}
        if len(uids) > MAX_BATCH or len(set(uids)) != len(uids) or any((type(u) is not int or not 1 <= u <= 4294967295 for u in uids)):
            raise ValueError('Lotto UID non valido')
        try:
            rows = ok(client.uid('FETCH', ','.join(map(str, uids)), '(UID RFC822.SIZE)'))
            if len(rows) != len(uids):
                raise ValueError('Risposta metadati incompleta')
            out = {}
            for row in rows:
                if not isinstance(row, bytes) or len(row) > 160:
                    raise ValueError('Metadati non validi')
                match = re.fullmatch(b'\\d+ \\((?:UID (\\d+) RFC822\\.SIZE (\\d+)|RFC822\\.SIZE (\\d+) UID (\\d+))\\)', row, re.I)
                if not match:
                    raise ValueError('Metadati non riconosciuti')
                uid, size = (int(match[1]), int(match[2])) if match[1] else (int(match[4]), int(match[3]))
                if uid not in uids or uid in out or (not 0 <= size <= 4294967295):
                    raise ValueError('Metadati UID incoerenti')
                out[uid] = size
            perf_add(metadata_batches=1, metadata_saved=-1)
            return out
        except imaplib.IMAP4.abort:
            raise
        except (ValueError, RuntimeError, imaplib.IMAP4.error):
            perf_add(metadata_fallbacks=1)
            return {}

    def gmail_metadata(client, a, uids):
        if str(a['host']).lower() != 'imap.gmail.com' or not uids:
            return {}
        if len(uids) > MAX_BATCH or len(set(uids)) != len(uids) or any((type(u) is not int or not 1 <= u <= 4294967295 for u in uids)):
            raise ValueError('Lotto UID non valido')
        try:
            caps = b' '.join(ok(client.capability())).upper().split()
            if b'X-GM-EXT-1' not in caps:
                return {}
            rows = ok(client.uid('FETCH', ','.join(map(str, uids)), '(UID RFC822.SIZE X-GM-MSGID)'))
            if len(rows) != len(uids):
                raise ValueError('Metadati Gmail incompleti')
            out = {}
            for row in rows:
                if not isinstance(row, bytes) or len(row) > 256:
                    raise ValueError('Metadati Gmail non validi')
                match = re.fullmatch(b'[0-9]+ \\(([^()]*)\\)', row)
                if not match:
                    raise ValueError('Metadati Gmail non riconosciuti')
                tokens = match[1].upper().split()
                if len(tokens) != 6:
                    raise ValueError('Metadati Gmail non riconosciuti')
                values = {}
                for k, v in zip(tokens[::2], tokens[1::2]):
                    if k in values or not v.isdigit() or len(v) > 20:
                        raise ValueError('Metadati Gmail non validi')
                    values[k] = int(v)
                if set(values) != {b'UID', b'RFC822.SIZE', b'X-GM-MSGID'}:
                    raise ValueError('Metadati Gmail non riconosciuti')
                uid, size, identity = (values[k] for k in (b'UID', b'RFC822.SIZE', b'X-GM-MSGID'))
                if uid not in uids or uid in out or (not 0 <= size <= 4294967295) or (not 0 < identity < 2 ** 64):
                    raise ValueError('Metadati Gmail incoerenti')
                out[uid] = (size, identity)
            perf_add(metadata_batches=1, metadata_saved=-1)
            return out
        except imaplib.IMAP4.abort:
            raise
        except (ValueError, RuntimeError, TypeError, imaplib.IMAP4.error):
            perf_add(metadata_fallbacks=1)
            return {}

    def gmail_cache_lookup(a, metadata, size):
        if not metadata or metadata[0] != size or size > MAX_BYTES or a['active'] or restricted_account(a) or clamav_present() or temporary_rules_present(a['id']):
            return (None, None, None)
        try:
            epoch = score_epoch()
            key = hmac.new(KEY.read_bytes().strip(), ('gmail-id-v307:' + str(metadata[1]) + ':' + str(size)).encode(), hashlib.sha256).hexdigest()
            hit = cache_read(a, key, epoch)
            if hit is not None and score_epoch() != epoch:
                return (None, None, None)
            return (key, epoch, hit)
        except (sqlite3.Error, OSError, ValueError, TypeError):
            return (None, None, None)

    def gmail_cache_store(a, key, epoch, result):
        if key is None:
            return
        try:
            if score_epoch() == epoch:
                cache_write(a, key, epoch, result)
        except (sqlite3.Error, OSError, ValueError, TypeError):
            pass

    def message_size(client, uid, sizes):
        if uid in sizes:
            perf_add(metadata_saved=1)
            return sizes[uid]
        meta = ok(client.uid('FETCH', str(uid), '(UID RFC822.SIZE)'))
        check_uid(meta, uid)
        values = [int(m.group(1)) for item in meta if isinstance(item, bytes) for m in re.finditer(b'RFC822\\.SIZE\\s+(\\d+)', item)]
        if len(values) != 1 or not 0 <= values[0] <= 4294967295:
            raise ValueError('Dimensione messaggio non verificabile')
        return values[0]

    def fetch_batch_bodies(client, uids, sizes):
        if len(uids) < 2 or len(uids) > 4 or len(set(uids)) != len(uids) or any((type(uid) is not int or not 1 <= uid <= 4294967295 or (not 0 < sizes.get(uid, 0) <= 1048576) for uid in uids)):
            return {}
        start = time.monotonic()
        try:
            cap = max((sizes[uid] for uid in uids)) + 1
            parts = ok(client.uid('FETCH', ','.join(map(str, uids)), f'(UID BODY.PEEK[]<0.{cap}>)'))
            out = {}
            for part in parts:
                if isinstance(part, bytes) and part == b')':
                    continue
                if not isinstance(part, tuple) or len(part) != 2 or (not all((isinstance(x, bytes) for x in part))):
                    return {}
                head, body = part
                match = re.fullmatch(b'\\d+ \\(UID (\\d+) BODY\\[\\]<0> \\{(\\d+)\\}', head, re.I)
                if not match:
                    return {}
                uid, length = map(int, match.groups())
                if uid not in uids or uid in out or length != len(body) or (length != sizes[uid]):
                    return {}
                out[uid] = body
            if set(out) != set(uids):
                return {}
            perf_add(imap_body_batches=1, imap_body_saved=len(out) - 1)
            return out
        except imaplib.IMAP4.abort:
            raise
        except (ValueError, RuntimeError, imaplib.IMAP4.error):
            return {}
        finally:
            perf_add(imap_body_count=1, imap_body_seconds=time.monotonic() - start)

    def fetch_full_message(client, uid, size):
        start = time.monotonic()
        try:
            return fetch_full_message_single(client, uid, size)
        finally:
            perf_add(imap_body_count=1, imap_body_seconds=time.monotonic() - start)

    def fetch_full_message_single(client, uid, size):
        parts = ok(client.uid('FETCH', str(uid), f'(UID BODY.PEEK[]<0.{MAX_BYTES + 1}>)'))
        check_uid(parts, uid)
        for item in parts:
            if isinstance(item, tuple) and isinstance(item[0], bytes):
                offset = re.search(b'BODY\\[\\]<(\\d+)>', item[0], re.I)
                if offset and int(offset[1]) != 0:
                    raise ValueError('Offset FETCH incoerente')
        chunks = [p[1] for p in parts if isinstance(p, tuple) and isinstance(p[1], bytes)]
        if len(chunks) != 1 or not 0 < len(chunks[0]) <= MAX_BYTES:
            raise ValueError('Messaggio incompleto')
        raw = chunks[0]
        if len(raw) != size:
            fresh = message_size(client, uid, {})
            if fresh != len(raw):
                raise ValueError('Dimensione FETCH diversa da RFC822.SIZE')
        return raw
    ANALYSIS_REASONS = {'Messaggio incompleto', 'Header incompleto', 'Header troncato', 'UID FETCH incoerente', 'Dimensione messaggio non verificabile', 'Dimensione FETCH diversa da RFC822.SIZE', 'Offset FETCH incoerente', 'Comando IMAP rifiutato', 'Metadati IMAP mancanti', 'Metadati IMAP non validi', 'risposta temporanea o analisi incompleta', 'messaggio non accettato dal motore'}

    def analysis_reason(exc):
        if isinstance(exc, RspamdIncomplete):
            return 'Rspamd: ' + (str(exc) if str(exc) in ANALYSIS_REASONS else 'analisi incompleta')
        if type(exc) in (ValueError, RuntimeError) and str(exc) in ANALYSIS_REASONS:
            return str(exc)
        if isinstance(exc, subprocess.TimeoutExpired):
            return 'Timeout componente locale'
        if isinstance(exc, subprocess.SubprocessError):
            return 'Errore componente locale'
        return 'Errore interno ' + type(exc).__name__

    def progress_snapshot(c, aid, folder, total, pending=None):
        c.execute('INSERT INTO scan_progress(account,folder,total,pending,updated) VALUES(?,?,?,?,?) ON CONFLICT(account,folder) DO UPDATE SET total=excluded.total,pending=excluded.pending,updated=excluded.updated', (aid, folder, total, pending, int(time.time())))

    def progress_done(c, aid, folder, checked=0, suspect=0, partial=0, errors=0):
        if SCAN_CONTEXT.get():
            note_progress(aid, folder, checked + partial)
        c.execute('UPDATE scan_progress SET checked=checked+?,suspect=suspect+?,partial=partial+?,errors=errors+?,pending=CASE WHEN pending IS NULL THEN NULL ELSE MAX(0,pending-1) END,updated=?,last_success=CASE WHEN ?>0 THEN ? ELSE last_success END WHERE account=? AND folder=?', (checked, suspect, partial, errors, int(time.time()), checked + partial, int(time.time()), aid, folder))

    class JunkDestinationError(ValueError):
        pass

    def special_junk(client):
        names = set()
        for row in ok(client.list()):
            if not isinstance(row, bytes):
                continue
            m = re.fullmatch(b'\\(([^)]*)\\) (?:(?:"(?:[^"\\\\]|\\\\.)*")|NIL) (.+)', row)
            if not m:
                continue
            flags = set(m[1].upper().split())
            if b'\\JUNK' not in flags or flags & {b'\\NOSELECT', b'\\NONEXISTENT'}:
                continue
            raw = m[2]
            if raw.startswith(b'"') and raw.endswith(b'"'):
                raw = re.sub(b'\\\\(["\\\\])', b'\\1', raw[1:-1])
            try:
                name = raw.decode('ascii')
            except UnicodeError:
                continue
            if name and len(name) <= 200 and (name.upper() != 'INBOX') and all((32 <= ord(x) < 127 for x in name)):
                names.add(name)
        if len(names) > 1:
            raise JunkDestinationError('Il server indica più cartelle spam: verifica nel client')
        return next(iter(names), None)

    def verify_junk(client, a):
        folder = a['folder']
        if not folder or folder.upper() == 'INBOX':
            raise JunkDestinationError('Destinazione spam non valida')
        detected = special_junk(client)
        if detected and detected != folder:
            raise JunkDestinationError('Cartella spam del provider diversa da quella configurata: usa Rileva cartella spam')
        try:
            ok(client.select(quote(folder), readonly=True))
            return response_int(client, 'UIDVALIDITY')
        except (RuntimeError, ValueError, imaplib.IMAP4.error) as exc:
            raise JunkDestinationError('Cartella spam non accessibile: usa Rileva cartella spam') from exc

    @serialized_account(lambda d, *args, **kwargs: int(field(d, 'id', 20)), background=False)
    def discover_account_junk(d):
        manual_guard()
        aid = int(field(d, 'id', 20))
        rev = field(d, 'revision', 20)
        if d.get('confirm') != ['1']:
            raise ValueError('Conferma richiesta: la verifica può cambiare la destinazione e sospendere gli spostamenti')
        with LOCK, db() as c:
            a = c.execute('SELECT * FROM accounts WHERE id=?', (aid,)).fetchone()
            if not a or str(a['rev']) != rev:
                raise ValueError('Casella modificata: ricarica la dashboard')
            if move_blocked(c, aid):
                raise ValueError('Spostamento incerto: verifica prima in Diagnostica')
        with mailbox(a) as client:
            provider = 'google' if a['host'].lower() == 'imap.gmail.com' else a['auth']
            folder = special_junk(client) or discover_junk(client, provider)
            if folder.upper() == 'INBOX':
                raise ValueError('Destinazione spam non valida')
            ok(client.select(quote(folder), readonly=True))
            response_int(client, 'UIDVALIDITY')
            supports_move = b'MOVE' in b' '.join(ok(client.capability())).upper().split()
        manual_guard()
        with LOCK, db() as c:
            c.execute('BEGIN IMMEDIATE')
            if maintenance() or move_blocked(c, aid):
                raise ValueError('Casella o manutenzione cambiata')
            if not c.execute('SELECT 1 FROM accounts WHERE id=? AND rev=?', (aid, a['rev'])).fetchone():
                raise ValueError('Casella modificata')
            if a['folder'] != folder:
                c.execute("UPDATE accounts SET folder=?,active=0,rev=rev+1,status='Destinazione spam aggiornata: verifica in simulazione' WHERE id=?", (folder, aid))
                c.execute('DELETE FROM account_retry WHERE account=?', (aid,))
                c.execute('DELETE FROM scan_folders WHERE account=? AND folder=?', (aid, folder))
            event(c, aid, None, None, 'Cartella spam verificata · ' + ('MOVE supportato' if supports_move else 'MOVE non supportato'))
        WAKE.set()
        return 'Cartella spam verificata: ' + folder + '. ' + ('Il server supporta MOVE.' if supports_move else 'Il server non supporta MOVE: nessuno spostamento automatico.') + (' Destinazione aggiornata; filtro in simulazione.' if folder != a['folder'] else '')

    def inbox_lane(c, row, validity, upper):
        """Split historical backlog at a fixed UIDNEXT boundary, interleave new mail.
    accounts.cursor always means a contiguous processed prefix, even on rollback.
    This method must run in the same transaction as the account/revision check.
    """
        aid = row['id']
        cursor = row['cursor']
        lane = c.execute('SELECT * FROM inbox_lanes_v291 WHERE account=?', (aid,)).fetchone()
        if lane and (lane['validity'] != validity or lane['boundary'] < cursor or lane['recent'] > upper):
            c.execute('DELETE FROM inbox_lanes_v291 WHERE account=?', (aid,))
            lane = None
        if lane and cursor == lane['boundary']:
            cursor = lane['recent']
            c.execute('UPDATE accounts SET cursor=? WHERE id=?', (cursor, aid))
            c.execute('DELETE FROM inbox_lanes_v291 WHERE account=?', (aid,))
            lane = None
        if not lane and row['history'] and (cursor < upper):
            c.execute('INSERT INTO inbox_lanes_v291(account,validity,boundary,recent) VALUES(?,?,?,?)', (aid, validity, upper, upper))
            lane = c.execute('SELECT * FROM inbox_lanes_v291 WHERE account=?', (aid,)).fetchone()
        if not lane:
            return ('history', cursor, upper, False)
        if lane['recent'] < upper and lane['prefer_recent']:
            c.execute('UPDATE inbox_lanes_v291 SET prefer_recent=0 WHERE account=?', (aid,))
            return ('recent', lane['recent'], upper, True)
        c.execute('UPDATE inbox_lanes_v291 SET prefer_recent=1 WHERE account=?', (aid,))
        return ('history', cursor, lane['boundary'], lane['boundary'] != upper)

    def inbox_advance(c, aid, lane, uid, upper, final=False):
        """Commit each analysed UID with its counter. Merge lanes only after the prefix is complete."""
        state = c.execute('SELECT * FROM inbox_lanes_v291 WHERE account=?', (aid,)).fetchone()
        if lane == 'recent':
            if not state or not state['recent'] <= uid <= upper:
                raise ValueError('Checkpoint recente non valido')
            c.execute('UPDATE inbox_lanes_v291 SET recent=? WHERE account=?', (uid, aid))
        else:
            if state and uid > state['boundary']:
                raise ValueError('Checkpoint storico non valido')
            c.execute('UPDATE accounts SET cursor=? WHERE id=?', (uid, aid))
            if state and uid == state['boundary']:
                c.execute('UPDATE accounts SET cursor=? WHERE id=?', (state['recent'], aid))
                c.execute('DELETE FROM inbox_lanes_v291 WHERE account=?', (aid,))
        cursor = c.execute('SELECT cursor FROM accounts WHERE id=?', (aid,)).fetchone()[0]
        complete = cursor >= upper
        msg = 'INBOX · scansione in pari' if complete else 'INBOX · analisi in corso (nuova posta)' if lane == 'recent' else 'INBOX · ricerca in corso' if final else 'INBOX · analisi in corso (storico)'
        c.execute('UPDATE accounts SET status=? WHERE id=?', (msg, aid))
        if complete:
            c.execute("UPDATE scan_progress SET pending=0 WHERE account=? AND folder='INBOX'", (aid,))

    def av_retry_needed(details, policy):
        if not isinstance(details, dict):
            return False
        av = details.get('antivirus')
        return av in ('error', 'absent', 'busy', 'timeout', 'unavailable') or (av == 'disabled' and bool(policy.get('require_av')))

    def defer_av(c, a, validity, uid):
        aid = a['id']
        rev = a['rev']
        now = int(time.time())
        prev = c.execute('SELECT attempts FROM av_retry_v310 WHERE account=? AND validity=? AND uid=? AND rev=?', (aid, validity, uid, rev)).fetchone()
        count = min(10, (prev[0] if prev else 0) + 1)
        c.execute('INSERT OR REPLACE INTO av_retry_v310 VALUES(?,?,?,?,?,?)', (aid, validity, uid, rev, count, now + min(900, 30 * 2 ** (count - 1))))
        record_failure(c, aid, 'INBOX', validity, uid)
        c.execute("UPDATE failed_messages SET state='Antivirus non completato: riesame automatico' WHERE account=? AND folder='INBOX' AND validity=? AND uid=?", (aid, validity, uid))

    def due_av_retry(a):
        if av_mode() == 'off':
            return False
        with db() as c:
            return bool(c.execute('SELECT 1 FROM av_retry_v310 WHERE account=? AND rev=? AND next_try<=? LIMIT 1', (a['id'], a['rev'], int(time.time()))).fetchone())

    @serialized_account(lambda a, *args, **kwargs: a, background=True)
    def scan(a, av_retry=False):
        if restricted_account(a):
            status(a, 'Sospesa: casella istituzionale non autorizzata al motore condiviso')
            return
        if not inbox_enabled(a['id']):
            return
        client = None
        lease = None
        error = (None, None, None)
        try:
            lease = authenticated_mailbox(a)
            client = lease.__enter__()
            caps = b' '.join(ok(client.capability())).upper().split()
            junk_floor = None
            if a['active']:
                if maintenance():
                    return
                if b'MOVE' not in caps:
                    raise JunkDestinationError('Il server IMAP non supporta MOVE: usare simulazione o il client di posta')
                junk_validity = verify_junk(client, a)
                junk_floor = optional_uidnext(client)
            total = selected_count(client.select('INBOX', readonly=not bool(a['active'])))
            validity = response_int(client, 'UIDVALIDITY')
            upper = response_int(client, 'UIDNEXT') - 1
            with LOCK.shared(), db() as c:
                row = current(c, a)
                if not row:
                    return
                if (row['active'] or av_retry) and move_blocked(c, a['id']):
                    c.execute("UPDATE accounts SET active=0,enabled=0,rev=rev+1,status='Esito MOVE da verificare in Diagnostica' WHERE id=?", (a['id'],))
                    return
                if row['validity'] is not None and row['validity'] != validity:
                    c.execute("UPDATE accounts SET enabled=0,active=0,rev=rev+1,status='UIDVALIDITY cambiata: verificare e riattivare con nuova scansione' WHERE id=?", (a['id'],))
                    return
                cursor = row['cursor']
                if cursor is None:
                    cursor = 0 if row['history'] else upper
                    c.execute('UPDATE accounts SET validity=?,cursor=? WHERE id=?', (validity, cursor, a['id']))
                    row = dict(row, cursor=cursor)
                if av_retry:
                    lane, target, split = ('retry', upper, False)
                    deferred = c.execute('SELECT uid FROM av_retry_v310 WHERE account=? AND validity=? AND rev=? AND next_try<=? ORDER BY next_try,uid LIMIT 1', (a['id'], validity, a['rev'], int(time.time()))).fetchone()
                    if not deferred:
                        return
                    retry_uid = deferred[0]
                    c.execute('UPDATE av_retry_v310 SET next_try=? WHERE account=? AND validity=? AND uid=?', (int(time.time()) + 120, a['id'], validity, retry_uid))
                else:
                    lane, cursor, target, split = inbox_lane(c, row, validity, upper)
            if av_retry and (not exact_uid_search(client, retry_uid, retry_uid, 1)):
                with LOCK.shared(), db() as c:
                    if current(c, a) and (not maintenance()):
                        c.execute('DELETE FROM av_retry_v310 WHERE account=? AND validity=? AND uid=?', (a['id'], validity, retry_uid))
                        c.execute("DELETE FROM failed_messages WHERE account=? AND folder='INBOX' AND validity=? AND uid=?", (a['id'], validity, retry_uid))
                        event(c, a['id'], retry_uid, None, 'Riesame antivirus: UID non più presente in INBOX (nessun MOVE)')
                return
            with LOCK.shared(), db() as c:
                if not current(c, a):
                    return
                progress_snapshot(c, a['id'], 'INBOX', total)
            if not av_retry and cursor >= upper:
                with LOCK.shared(), db() as c:
                    if current(c, a):
                        progress_snapshot(c, a['id'], 'INBOX', total, 0)
                        c.execute('DELETE FROM account_retry WHERE account=? AND rev=?', (a['id'], a['rev']))
                status(a, 'INBOX · in pari: nessun nuovo UID da analizzare')
                return
            if av_retry:
                uids, end, pending = ([retry_uid], retry_uid, None)
            else:
                uids, end, pending = scan_search(client, a, 'INBOX', validity, cursor, target, total, not bool(a['active']))
            with LOCK.shared(), db() as c:
                if not current(c, a) or maintenance():
                    return
                if not av_retry:
                    progress_snapshot(c, a['id'], 'INBOX', total, None if split else pending)
                c.execute('UPDATE accounts SET status=? WHERE id=?', (('INBOX · riesame antivirus in corso' if av_retry else 'INBOX · analisi in corso (nuova posta)' if lane == 'recent' else 'INBOX · analisi in corso (storico)') if uids else 'INBOX · ricerca in corso', a['id']))
            limit = batch_limit()
            batch = uids[:limit]
            deadline = time.monotonic() + SLICE_SECONDS
            if batch and (not slice_allowed(deadline, 0)):
                return
            gm = gmail_metadata(client, a, batch)
            sizes = {uid: meta[0] for uid, meta in gm.items()} if gm else batch_sizes(client, batch)
            prepared = {}
            prefetched = {}
            batch_fetch_supported = True
            for index, uid in enumerate(batch):
                if not slice_allowed(deadline, 0 if uid in prepared else index):
                    return
                with db() as c:
                    if not current(c, a):
                        return
                try:
                    size = message_size(client, uid, sizes)
                    score = None
                    preview = b''
                    details = None
                    verdict_epoch = None
                    action = 'Saltato: dimensione oltre 25 MiB'
                    if size <= MAX_BYTES:
                        item = prepared.pop(uid, None)
                        if item and (item[2] != score_epoch() or av_mode() != 'light' or len(item[0]) != size):
                            item = None
                        if not item and (not prefetched) and (not av_retry) and batch_fetch_supported and (av_mode() != 'light'):
                            group = []
                            for candidate in batch[index:index + 4]:
                                if not 0 < sizes.get(candidate, 0) <= 1048576:
                                    break
                                group.append(candidate)
                            if len(group) > 1:
                                prefetched = fetch_batch_bodies(client, group, sizes)
                                if not prefetched:
                                    batch_fetch_supported = False
                        preview = item[0] if item else prefetched.pop(uid, None)
                        if preview is None or len(preview) != size:
                            preview = fetch_full_message(client, uid, size)
                        if not item and (not av_retry) and (not prepared):
                            prepared, _ = prepare_av_batch(client, a, uid, preview, batch, index, sizes)
                            item = prepared.pop(uid, None)
                        gkey, gepoch, _ = gmail_cache_lookup(dict(a, active=0), gm.get(uid), len(preview))
                        verdict_epoch = score_epoch()
                        marker = AV_BATCH.set((hashlib.sha256(preview).digest(), item[1], item[2]) if item else None)
                        try:
                            score, details = evaluate_message(preview, a)
                        finally:
                            AV_BATCH.reset(marker)
                        if len(preview) == size:
                            gmail_cache_store(a, gkey, gepoch, (score, details))
                        action = 'Legittimo' if score < a['threshold'] else 'Spam rilevato (simulazione)'
                    if size > MAX_BYTES:
                        parts = ok(client.uid('FETCH', str(uid), '(UID BODY.PEEK[HEADER]<0.65536>)'))
                        check_uid(parts, uid)
                        chunks = [p[1] for p in parts if isinstance(p, tuple) and isinstance(p[1], bytes)]
                        if len(chunks) != 1 or not 0 < len(chunks[0]) < 65536:
                            raise ValueError('Header incompleto')
                        header = chunks[0]
                        if not header.endswith((b'\r\n\r\n', b'\n\n')):
                            raise ValueError('Header troncato')
                        partial = partial_score(header + b'\r\n', a)
                        action = 'Analisi parziale: sospetto (nessun MOVE)' if partial >= a['threshold'] else 'Analisi parziale: nessun MOVE'
                except (ValueError, RuntimeError, subprocess.SubprocessError) as exc:
                    if av_retry:
                        with LOCK.shared(), db() as c:
                            if current(c, a):
                                defer_av(c, a, validity, uid)
                        return
                    invalidate_search(a, 'INBOX', validity)
                    with LOCK.shared(), db() as c:
                        if not current(c, a):
                            return
                        c.execute('INSERT INTO scan_failures VALUES(?,?,?,1) ON CONFLICT(account,validity,uid) DO UPDATE SET attempts=attempts+1', (a['id'], validity, uid))
                        attempts = c.execute('SELECT attempts FROM scan_failures WHERE account=? AND validity=? AND uid=?', (a['id'], validity, uid)).fetchone()[0]
                        reason = analysis_reason(exc)
                        LOG.warning('Analisi account %s INBOX UID %s tentativo %s/3: %s', a['id'], uid, attempts, reason)
                        if attempts < 3:
                            msg = f'INBOX · errore analisi: UID {uid}, tentativo {attempts}/3 fallito · {reason} · ripresa automatica'
                            c.execute('UPDATE accounts SET status=? WHERE id=?', (msg, a['id']))
                            return
                        record_failure(c, a['id'], 'INBOX', validity, uid)
                        c.execute("UPDATE failed_messages SET state=? WHERE account=? AND folder='INBOX' AND validity=? AND uid=?", ('Da riesaminare: ' + reason, a['id'], validity, uid))
                        progress_done(c, a['id'], 'INBOX', errors=1)
                        event(c, a['id'], uid, None, 'Analisi fallita 3 volte: ' + reason + ' · messaggio lasciato in INBOX')
                        inbox_advance(c, a['id'], lane, uid, upper)
                        c.execute('DELETE FROM scan_failures WHERE account=? AND validity=? AND uid=?', (a['id'], validity, uid))
                    continue
                with LOCK.shared(), db() as c:
                    c.execute('BEGIN IMMEDIATE')
                    row = current(c, a)
                    if not row:
                        return
                    if maintenance():
                        return
                    if score is not None:
                        epoch_row = c.execute("SELECT value FROM engine_settings WHERE key='score_epoch_v290'").fetchone()
                        if not epoch_row or int(epoch_row[0]) != verdict_epoch:
                            c.execute("UPDATE accounts SET status='INBOX · analisi in corso: modello modificato, nuovo tentativo' WHERE id=?", (a['id'],))
                            return
                    restored = c.execute('SELECT 1 FROM restore_exceptions WHERE account=? AND validity=? AND uid=?', (a['id'], validity, uid)).fetchone()
                    if not restored and preview:
                        restored = exact_protected(c, row, preview)
                    candidate = False
                    policy = professional_policy(c, a['id'])
                    if score is not None:
                        candidate, reason = policy_decision(row, score, details, policy, bool(restored))
                        if details is not None:
                            details = dict(details, decision='move' if candidate else 'keep', decision_reason=reason)
                        action = 'Spam rilevato (simulazione)' if candidate else 'Sotto soglia' if score < row['threshold'] and reason == 'Sotto soglia di politica' else 'Sospetto: ' + reason
                    if restored:
                        action = 'Ripristinato: escluso dallo spostamento'
                    if candidate and row['active']:
                        begin_move(c, a['id'], 'INBOX', validity, uid, 'scan')
                        save_move_evidence(c, a, row['folder'], junk_validity, junk_floor, preview)
                        event(c, a['id'], uid, score, 'Tentativo MOVE')
                        c.commit()
                        try:
                            client.response('COPYUID')
                            ok(client.uid('MOVE', str(uid), quote(row['folder'])))
                            dest = copyuid(client, uid)
                            if dest and dest[0] != junk_validity:
                                dest = None
                            if dest:
                                remember_sample(c, a['id'], row['folder'], dest[0], dest[1], score, preview, 'Disponibile', details)
                            else:
                                event(c, a['id'], uid, score, 'MOVE accettato senza COPYUID: sincronizzare spam dal provider')
                            c.execute("UPDATE quarantine SET state='Spostato' WHERE account=? AND folder='INBOX' AND validity=? AND uid=? AND state='INBOX'", (a['id'], validity, uid))
                        except Exception:
                            c.execute("UPDATE accounts SET active=0,enabled=0,rev=rev+1,status='Esito MOVE incerto: verificare la casella prima di riprendere' WHERE id=?", (a['id'],))
                            c.commit()
                            error = sys.exc_info()
                            return
                        count_move(c, a['id'], False, dest)
                        c.execute('DELETE FROM move_intent WHERE account=?', (a['id'],))
                        c.execute('UPDATE accounts SET enabled=1,active=1 WHERE id=?', (a['id'],))
                        action = 'MOVE accettato dal server'
                    if score is not None and action != 'MOVE accettato dal server':
                        remember_sample(c, a['id'], 'INBOX', validity, uid, score, preview, 'INBOX', details)
                    event(c, a['id'], uid, score, action)
                    if action == 'MOVE accettato dal server' and av_retry_needed(details, policy):
                        event(c, a['id'], uid, score, 'Antivirus non completato: MOVE autorizzato dalla politica antispam indipendente')
                    deferred = action != 'MOVE accettato dal server' and (av_retry_needed(details, policy) or (av_retry and score is None))
                    if deferred:
                        defer_av(c, row, validity, uid)
                    else:
                        c.execute('DELETE FROM av_retry_v310 WHERE account=? AND validity=? AND uid=?', (a['id'], validity, uid))
                        c.execute('DELETE FROM failed_messages WHERE account=? AND folder=? AND validity=? AND uid=?', (a['id'], 'INBOX', validity, uid))
                    if not av_retry:
                        progress_done(c, a['id'], 'INBOX', checked=int(score is not None), suspect=int(candidate or (score is not None and score >= row['threshold']) or (score is None and action.startswith('Analisi parziale: sospetto'))), partial=int(score is None))
                    c.execute('DELETE FROM scan_failures WHERE account=? AND validity=? AND uid=?', (a['id'], validity, uid))
                    c.execute('DELETE FROM account_retry WHERE account=? AND rev=?', (a['id'], a['rev']))
                    if not av_retry:
                        inbox_advance(c, a['id'], lane, uid, upper)
            if not av_retry and len(uids) <= limit:
                with LOCK.shared(), db() as c:
                    if current(c, a):
                        merged = c.execute('SELECT cursor FROM accounts WHERE id=?', (a['id'],)).fetchone()[0]
                        if lane == 'history' and merged > end:
                            pass
                        else:
                            inbox_advance(c, a['id'], lane, end, upper, final=True)
                        c.execute('DELETE FROM account_retry WHERE account=? AND rev=?', (a['id'], a['rev']))
        except JunkDestinationError as exc:
            status(a, str(exc))
            backoff(a)
        except RspamdUnavailable as exc:
            engine_backoff(a, exc)
        except Exception as exc:
            error = sys.exc_info()
            if not recovery_backoff(a, exc):
                status(a, 'Errore: ' + type(exc).__name__ + ' · verificare connessione, credenziali, cartella e log')
                LOG.warning('Account %s: %s', a['id'], type(exc).__name__)
                backoff(a)
        finally:
            if client and lease:
                with contextlib.suppress(Exception):
                    lease.__exit__(*error)

    def memory_available():
        try:
            with open('/proc/meminfo',encoding='ascii') as f:
                for line in f:
                    if line.startswith('MemAvailable:'):
                        return int(line.split()[1]) >= 131072
        except (OSError,ValueError,IndexError):
            pass
        return False

    def inbox_enabled(account):
        with db() as c:
            row = c.execute('SELECT inbox FROM scan_choices WHERE account=?', (account,)).fetchone()
            return row is None or bool(row[0])

    def folder_inventory(client, destination):
        result = []
        excluded = {b'\\NOSELECT', b'\\NONEXISTENT', b'\\JUNK', b'\\TRASH', b'\\SENT', b'\\DRAFTS'}
        for row in ok(client.list()):
            if not isinstance(row, bytes):
                continue
            m = re.fullmatch(b'\\(([^)]*)\\) (?:(?:"(?:[^"\\\\]|\\\\.)*")|NIL) (.+)', row)
            if not m:
                continue
            flags = set(m[1].upper().split())
            raw = m[2]
            if raw.startswith(b'"') and raw.endswith(b'"'):
                raw = re.sub(b'\\\\(["\\\\])', b'\\1', raw[1:-1])
            elif b' ' in raw or raw.startswith(b'{'):
                continue
            try:
                name = raw.decode('ascii')
            except UnicodeError:
                continue
            if not 0 < len(name) <= 200 or any((ord(x) < 32 or ord(x) == 127 for x in name)):
                continue
            if name.upper() == 'INBOX':
                name = 'INBOX'
            if name == destination or flags & excluded or (name != 'INBOX' and name.casefold().split('/')[-1] in {'spam', 'junk', 'junk email', 'trash', 'cestino', 'sent', 'sent mail', 'sent items', 'posta inviata', 'posta eliminata', 'deleted items', 'deleted messages', 'posta cancellata', 'drafts', 'bozze', 'posta indesiderata', 'indesiderata'}):
                continue
            if name not in result:
                result.append(name)
            if len(result) > 150:
                raise ValueError('Troppe cartelle: inventario non completo; ridurre le cartelle IMAP visibili.')
        if 'INBOX' not in result:
            ok(client.select('INBOX', readonly=True))
            result.insert(0, 'INBOX')
        return sorted(result, key=lambda n: (n != 'INBOX', n.casefold(), n))

    @serialized_account(lambda a, *args, **kwargs: a, background=True)
    def scan_extra(a):
        if restricted_account(a):
            status(a, 'Sospesa: casella istituzionale non autorizzata al motore condiviso')
            return
        with db() as c:
            f = c.execute("SELECT * FROM scan_folders WHERE account=? AND status NOT LIKE 'UIDVALIDITY cambiata:%' AND (status NOT LIKE 'Errore connessione/cartella:%' OR last_scan<=?) ORDER BY last_scan,folder LIMIT 1", (a['id'], int(time.time()) - 60)).fetchone()
        if not f or maintenance():
            return
        name = f['folder']
        aid = a['id']
        now = int(time.time())
        if name == a['folder']:
            return

        def valid(c):
            return current(c, a) and c.execute('SELECT 1 FROM scan_folders WHERE account=? AND folder=?', (aid, name)).fetchone()
        with LOCK.shared(), db() as c:
            if not valid(c):
                return
            c.execute('UPDATE scan_folders SET last_scan=?,status=? WHERE account=? AND folder=?', (now, 'Connessione', aid, name))
        try:
            with mailbox(a) as client:
                total = selected_count(client.select(quote(name), readonly=True))
                validity = response_int(client, 'UIDVALIDITY')
                upper = response_int(client, 'UIDNEXT') - 1
                with LOCK.shared(), db() as c:
                    if not valid(c):
                        return
                    f = c.execute('SELECT * FROM scan_folders WHERE account=? AND folder=?', (aid, name)).fetchone()
                    if f['validity'] is not None and f['validity'] != validity:
                        c.execute("UPDATE scan_folders SET status='UIDVALIDITY cambiata: nuova scansione necessaria' WHERE account=? AND folder=?", (aid, name))
                        return
                    cursor = f['cursor']
                    if cursor is None:
                        cursor = 0 if f['history'] else upper
                        c.execute('UPDATE scan_folders SET validity=?,cursor=? WHERE account=? AND folder=?', (validity, cursor, aid, name))
                with LOCK.shared(), db() as c:
                    if not valid(c):
                        return
                    progress_snapshot(c, aid, name, total)
                if cursor >= upper:
                    with LOCK.shared(), db() as c:
                        if valid(c):
                            progress_snapshot(c, aid, name, total, 0)
                            c.execute("UPDATE scan_folders SET status='In pari · nessun nuovo UID' WHERE account=? AND folder=?", (aid, name))
                            c.execute('DELETE FROM account_retry WHERE account=? AND rev=?', (aid, a['rev']))
                            c.execute("UPDATE accounts SET status='Cartella aggiuntiva in pari' WHERE id=? AND (status LIKE 'Errore motore Rspamd:%' OR status LIKE 'Errore % · recovery automatico:%')", (aid,))
                    return
                uids, end, pending = scan_search(client, a, name, validity, cursor, upper, total, True)
                with LOCK.shared(), db() as c:
                    if not valid(c) or maintenance():
                        return
                    progress_snapshot(c, aid, name, total, pending)
                    c.execute('UPDATE scan_folders SET status=? WHERE account=? AND folder=?', ('Analisi in corso' if uids else 'Ricerca in corso', aid, name))
                limit = batch_limit()
                batch = uids[:limit]
                deadline = time.monotonic() + SLICE_SECONDS
                if batch and (not slice_allowed(deadline, 0)):
                    return
                gm = gmail_metadata(client, a, batch)
                sizes = {uid: meta[0] for uid, meta in gm.items()} if gm else batch_sizes(client, batch)
                for index, uid in enumerate(batch):
                    if not slice_allowed(deadline, index):
                        return
                    with LOCK.shared(), db() as c:
                        if not valid(c) or maintenance():
                            return
                    try:
                        size = message_size(client, uid, sizes)
                        partial = size > MAX_BYTES
                        details = None
                        analysis_account = dict(a, active=0)
                        gkey, gepoch, hit = gmail_cache_lookup(analysis_account, gm.get(uid), size)
                        if hit is not None:
                            score, details = hit
                            perf_add(duplicate_scores=1)
                        elif partial:
                            parts = ok(client.uid('FETCH', str(uid), '(UID BODY.PEEK[HEADER]<0.65536>)'))
                            check_uid(parts, uid)
                            chunks = [x[1] for x in parts if isinstance(x, tuple) and isinstance(x[1], bytes)]
                            if len(chunks) != 1:
                                raise ValueError('Messaggio incompleto')
                            raw = chunks[0]
                            if not 0 < len(raw) < 65536 or not raw.endswith((b'\r\n\r\n', b'\n\n')):
                                raise ValueError('Header incompleto')
                            score = partial_score(raw + b'\r\n', analysis_account)
                        else:
                            raw = fetch_full_message(client, uid, size)
                            result = evaluate_message(raw, analysis_account)
                            score, details = result
                            if len(raw) == size:
                                gmail_cache_store(analysis_account, gkey, gepoch, result)
                    except (ValueError, RuntimeError, subprocess.SubprocessError) as exc:
                        invalidate_search(a, name, validity)
                        with LOCK.shared(), db() as c:
                            if not valid(c):
                                return
                            c.execute('INSERT INTO folder_failures VALUES(?,?,?,?,1) ON CONFLICT(account,folder,validity,uid) DO UPDATE SET attempts=attempts+1', (aid, name, validity, uid))
                            attempts = c.execute('SELECT attempts FROM folder_failures WHERE account=? AND folder=? AND validity=? AND uid=?', (aid, name, validity, uid)).fetchone()[0]
                            reason = analysis_reason(exc)
                            LOG.warning('Analisi account %s cartella aggiuntiva UID %s tentativo %s/3: %s', aid, uid, attempts, reason)
                            if attempts < 3:
                                c.execute('UPDATE scan_folders SET status=? WHERE account=? AND folder=?', (f'Errore analisi: UID {uid}, tentativo {attempts}/3 fallito · {reason} · ripresa automatica', aid, name))
                                return
                            c.execute("UPDATE scan_folders SET errors=errors+1,cursor=?,status='Messaggio non analizzato dopo 3 tentativi' WHERE account=? AND folder=?", (uid, aid, name))
                            record_failure(c, aid, name, validity, uid)
                            c.execute('UPDATE failed_messages SET state=? WHERE account=? AND folder=? AND validity=? AND uid=?', ('Da riesaminare: ' + reason, aid, name, validity, uid))
                            progress_done(c, aid, name, errors=1)
                            event(c, aid, uid, None, 'Cartella ' + name + ' · analisi fallita dopo 3 tentativi: ' + reason)
                            c.execute('DELETE FROM folder_failures WHERE account=? AND folder=? AND validity=? AND uid=?', (aid, name, validity, uid))
                        continue
                    with LOCK.shared(), db() as c:
                        if not valid(c) or maintenance():
                            return
                        c.execute("UPDATE scan_folders SET cursor=?,checked=checked+?,suspect=suspect+?,partial=partial+?,status='Analisi in corso' WHERE account=? AND folder=?", (uid, int(not partial), int(score >= a['threshold']), int(partial), aid, name))
                        progress_done(c, aid, name, checked=int(not partial), suspect=int(score >= a['threshold']), partial=int(partial))
                        c.execute('DELETE FROM account_retry WHERE account=? AND rev=?', (aid, a['rev']))
                        c.execute("UPDATE accounts SET status='Analisi cartella aggiuntiva in corso' WHERE id=? AND (status LIKE 'Errore motore Rspamd:%' OR status LIKE 'Errore % · recovery automatico:%')", (aid,))
                        event(c, aid, uid, score, 'Cartella ' + name + ' · ' + ('Analisi parziale' if partial else 'Sospetto' if score >= a['threshold'] else 'Legittimo') + (' (cache Gmail, sola lettura)' if hit is not None else ' (sola lettura)'))
                        if av_retry_needed(details, professional_policy(c, aid)):
                            record_failure(c, aid, name, validity, uid)
                            c.execute("UPDATE failed_messages SET state='Antivirus non completato: riesame manuale in sola lettura' WHERE account=? AND folder=? AND validity=? AND uid=?", (aid, name, validity, uid))
                        else:
                            c.execute('DELETE FROM failed_messages WHERE account=? AND folder=? AND validity=? AND uid=?', (aid, name, validity, uid))
                        c.execute('DELETE FROM folder_failures WHERE account=? AND folder=? AND validity=? AND uid=?', (aid, name, validity, uid))
                if len(uids) <= limit:
                    with LOCK.shared(), db() as c:
                        if valid(c):
                            c.execute('UPDATE scan_folders SET cursor=?,status=? WHERE account=? AND folder=?', (end, 'In pari' if end == upper else 'Ricerca in corso', aid, name))
                            c.execute('DELETE FROM account_retry WHERE account=? AND rev=?', (aid, a['rev']))
                            c.execute("UPDATE accounts SET status='Cartella aggiuntiva: connessione ripristinata' WHERE id=? AND status LIKE 'Errore % · recovery automatico:%'", (aid,))
        except RspamdUnavailable as exc:
            engine_backoff(a, exc, name)
        except Exception as exc:
            if not recovery_backoff(a, exc, name):
                with LOCK.shared(), db() as c:
                    if valid(c):
                        c.execute('UPDATE scan_folders SET status=? WHERE account=? AND folder=?', ('Errore connessione/cartella: ' + type(exc).__name__, aid, name))

    def inbox_due(a):
        if 'in pari' not in a['status'].lower():
            return True
        with db() as c:
            r = c.execute("SELECT updated,pending FROM scan_progress WHERE account=? AND folder='INBOX'", (a['id'],)).fetchone()
        return not r or r['pending'] != 0 or time.time() - r['updated'] >= 30

    @serialized_account(lambda a, *args, **kwargs: a, background=True)
    def account_round(a, force_scan=False):
        if maintenance() or (STATE / 'update-request.json').exists():
            return
        marker = SCAN_CONTEXT.set(True)
        with ROUND_HEALTH_LOCK:
            ROUND_HEALTH[a['id']] = time.monotonic()
        try:
            with db() as c:
                queued = c.execute('SELECT requested FROM professional_scan WHERE account=? AND rev=?', (a['id'], a['rev'])).fetchone()
            if retry_allowed(a):
                if inbox_enabled(a['id']) and (inbox_due(a) or force_scan or queued or WAKE.is_set()):
                    scan(a)
                if retry_allowed(a) and inbox_enabled(a['id']) and due_av_retry(a):
                    with db() as c:
                        fresh = current(c, a)
                    if fresh:
                        scan(fresh, av_retry=True)
                with db() as c:
                    fresh = current(c, a)
                backlog = bool(fresh and inbox_enabled(a['id']) and ('in pari' not in fresh['status'].casefold()))
                with ROUND_PRIORITY_LOCK:
                    key = (str(STATE), a['id'], a['rev'])
                    count = ROUND_PRIORITY.get(key, 0) + 1
                    if len(ROUND_PRIORITY) >= 256:
                        ROUND_PRIORITY.clear()
                    ROUND_PRIORITY[key] = count
                auxiliary_due = not backlog or count % 4 == 0
                if retry_allowed(a) and fresh and auxiliary_due:
                    scan_extra(fresh)
                elif backlog:
                    perf_add(extra_deferred=1)
                if auxiliary_due and (not maintenance()) and retry_allowed(a):
                    junk_sync_step(a['id'])
            if queued and (not maintenance()) and (not (STATE / 'update-request.json').exists()) and retry_allowed(a):
                with db() as c:
                    fresh = current(c, a)
                    if fresh and 'errore' not in fresh['status'].casefold():
                        c.execute('DELETE FROM professional_scan WHERE account=? AND rev=? AND requested=?', (a['id'], a['rev'], queued[0]))
        finally:
            with ROUND_HEALTH_LOCK:
                ROUND_HEALTH.pop(a['id'], None)
            SCAN_CONTEXT.reset(marker)

    def run_account_rounds(executor, accounts, force_scan):
        futures = {executor.submit(account_round, a, force_scan): a['id'] for a in accounts}
        for future in concurrent.futures.as_completed(futures):
            try:
                future.result()
            except Exception as exc:
                LOG.warning('Ciclo casella %s: %s', futures[future], type(exc).__name__)

    def account_delay(aid):
        now = int(time.time())
        with db() as c:
            a = c.execute('SELECT enabled,rev,status FROM accounts WHERE id=?', (aid,)).fetchone()
            if not a or not a['enabled']:
                return 30
            retry = c.execute('SELECT next_try FROM account_retry WHERE account=? AND rev=?', (aid, a['rev'])).fetchone()
            sync = c.execute('SELECT next_try FROM junk_sync_v290 WHERE account=?', (aid,)).fetchone()
            if retry and retry[0] > now:
                return max(1, min(30, retry[0] - now))
            busy = any((v in a['status'].lower() for v in ('ricerca in corso', 'analisi in corso', 'errore analisi')))
            busy = busy or c.execute("SELECT 1 FROM scan_folders WHERE account=? AND (status IN ('Ricerca in corso','Analisi in corso','In attesa','Connessione') OR status LIKE 'Errore analisi:%') LIMIT 1", (aid,)).fetchone()
            if busy or (sync and sync[0] <= now):
                return BUSY_DELAY
            return max(1, min(30, sync[0] - now)) if sync else 30

    def dispatch_due(executor, accounts, pending, due, force, now):
        slots = max(0, ACCOUNT_WORKERS - len(pending))
        ordered = sorted((a for a in accounts if a['id'] not in pending and due.get(a['id'], 0) <= now), key=lambda a: (due.get(a['id'], 0), a['id']))
        for a in ordered[:slots]:
            aid = a['id']
            pending[aid] = executor.submit(account_round, a, aid in force)
            force.discard(aid)
        return min(slots, len(ordered))
    IDLE_SECONDS = 120
    IDLE_WORKERS = 4
    IDLE_DIRTY = set()
    IDLE_DIRTY_LOCK = threading.Lock()

    def idle_notification(client):
        caps = ok(client.capability())
        if not any((isinstance(x, bytes) and b'IDLE' in x.upper().split() for x in caps)):
            return 'unsupported'
        ok(client.select(quote('INBOX'), readonly=True))
        if hasattr(client, 'idle'):
            with client.idle(duration=IDLE_SECONDS) as responses:
                for name, data in responses:
                    if name in ('EXISTS', 'RECENT', 'EXPUNGE', 'BYE'):
                        return 'changed'
            return 'timeout'
        tag = b'MG' + secrets.token_hex(8).encode('ascii')
        try:
            client.sock.settimeout(IDLE_SECONDS)
            client.send(tag + b' IDLE\r\n')
            line = client.readline()
            if not line:
                return 'closed'
            if not line.startswith(b'+'):
                return 'unsupported'
            deadline = time.monotonic() + IDLE_SECONDS
            changed = False
            while time.monotonic() < deadline:
                client.sock.settimeout(max(0.1, deadline - time.monotonic()))
                line = client.readline()
                if not line or line.startswith(b'* BYE'):
                    return 'closed'
                if re.fullmatch(b'\\* [0-9]+ (?:EXISTS|RECENT|EXPUNGE)\\r?\\n', line):
                    changed = True
                    break
                if not line.startswith(b'* ') or re.search(b'\\{[0-9]+\\+?\\}\\r?\\n$', line):
                    return 'closed'
            client.sock.settimeout(5)
            client.send(b'DONE\r\n')
            for _ in range(32):
                line = client.readline()
                if line.startswith(tag + b' OK'):
                    return 'changed' if changed else 'timeout'
                if not line or line.startswith(tag + b' ') or line.startswith(b'* BYE') or re.search(b'\\{[0-9]+\\+?\\}\\r?\\n$', line):
                    return 'closed'
            return 'closed'
        except (TimeoutError, socket.timeout):
            return 'timeout'
        except (OSError, imaplib.IMAP4.error):
            return 'error'
        finally:
            with contextlib.suppress(Exception):
                client.shutdown()
            with contextlib.suppress(Exception):
                client.sock.close()

    def idle_watch(a):
        if maintenance() or not retry_allowed(a) or restricted_account(a) or (not inbox_enabled(a['id'])):
            return 'skip'
        try:
            with authenticated_mailbox(a, dedicated_idle=True) as client:
                result = idle_notification(client)
            if result == 'changed':
                with IDLE_DIRTY_LOCK:
                    IDLE_DIRTY.add((a['id'], a['rev']))
            return result
        except (OSError, ValueError, RuntimeError, imaplib.IMAP4.error):
            return 'error'

    def idle_schedule(executor, accounts, pending, due, now):
        for key, job in list(pending.items()):
            if not job.done():
                continue
            pending.pop(key)
            try:
                result = job.result()
            except Exception:
                result = 'error'
            due[key] = now + (1 if result in ('changed', 'timeout') else 300)
        keys = {(a['id'], a['rev']) for a in accounts}
        for key in list(due):
            if key not in keys:
                due.pop(key, None)
        for a in sorted(accounts, key=lambda a: (due.get((a['id'], a['rev']), 0), a['id'])):
            key = (a['id'], a['rev'])
            if len(pending) >= IDLE_WORKERS:
                break
            if key in pending or due.get(key, 0) > now or 'in pari' not in a['status'].lower():
                continue
            if any((other[0] == a['id'] for other in pending)):
                continue
            pending[key] = executor.submit(idle_watch, a)

    def new_scan_requests(rows, seen):
        current = {r[0]: (r[1], r[2]) for r in rows}
        changed = {aid for aid, token in current.items() if seen.get(aid) != token}
        seen.clear()
        seen.update(current)
        return changed
    WORKER_TICK = time.monotonic()
    MANUAL_JOB_STARTED = 0.0

    def worker():
        global WORKER_TICK, MANUAL_JOB_STARTED
        pending = {}
        due = {}
        force = set()
        sweep = 0
        manual_turn = True
        wake = True
        seen_requests = {}
        executor = concurrent.futures.ThreadPoolExecutor(max_workers=ACCOUNT_WORKERS, thread_name_prefix='mg-imap')
        idle_executor = concurrent.futures.ThreadPoolExecutor(max_workers=IDLE_WORKERS, thread_name_prefix='mg-idle')
        idle_pending = {}
        idle_due = {}
        manual_executor = concurrent.futures.ThreadPoolExecutor(max_workers=1, thread_name_prefix='mg-manual')
        manual_future = None
        while True:
            try:
                now = time.monotonic()
                WORKER_TICK = now
                if manual_future is not None and manual_future.done():
                    try:
                        manual_future.result()
                    except Exception as exc:
                        LOG.warning('Coda manuale: %s', type(exc).__name__)
                    manual_future = None
                    MANUAL_JOB_STARTED = 0.0
                    manual_turn = True
                for aid, future in list(pending.items()):
                    if not future.done():
                        continue
                    pending.pop(aid)
                    try:
                        future.result()
                    except Exception as exc:
                        LOG.warning('Ciclo casella %s: %s', aid, type(exc).__name__)
                    due[aid] = now + (0 if aid in force else account_delay(aid))
                if now - sweep > 60:
                    cache_maintenance()
                    professional_maintenance()
                    sweep = now
                with db() as c:
                    accounts = c.execute('SELECT * FROM accounts WHERE enabled=1 ORDER BY id').fetchall()
                    manual_row = None if manual_paused(c) else c.execute("SELECT kind,payload FROM manual_tasks WHERE state='In attesa' AND NOT EXISTS(SELECT 1 FROM manual_retry_v315 r WHERE r.task=manual_tasks.id AND r.next_try>?) ORDER BY id LIMIT 1", (int(time.time()),)).fetchone()
                    pool_accounts = list(accounts)
                    if manual_row:
                        try:
                            mp317 = json.loads(manual_row['payload'])
                            ma317 = int(mp317['identity'][1] if manual_row['kind'] == 'quarantine' else mp317['account'])
                            if not any(a['id'] == ma317 for a in accounts):
                                extra317 = c.execute('SELECT * FROM accounts WHERE id=?', (ma317,)).fetchone()
                                if extra317:
                                    pool_accounts.append(extra317)
                        except (ValueError, TypeError, KeyError, IndexError):
                            pass
                    queued_ids = new_scan_requests(c.execute('SELECT p.account,p.rev,p.requested FROM professional_scan p JOIN accounts a ON a.id=p.account AND a.rev=p.rev WHERE a.enabled=1 AND NOT EXISTS(SELECT 1 FROM account_retry r WHERE r.account=a.id AND r.rev=a.rev AND r.next_try>?)', (int(time.time()),)), seen_requests)
                ids = {a['id'] for a in accounts}
                if wake:
                    force.update(ids)
                    for aid in ids:
                        due[aid] = min(due.get(aid, now), now)
                for aid in (consume_scan_requests() | queued_ids) & ids:
                    force.add(aid)
                    due[aid] = now
                force.intersection_update(ids)
                for aid in list(due):
                    if aid not in ids and aid not in pending:
                        due.pop(aid, None)
                paused = maintenance() or (STATE / 'update-request.json').exists()
                prune_scan_pool({scan_pool_key(a) for a in pool_accounts}, force=paused)
                if not paused:
                    with IDLE_DIRTY_LOCK:
                        dirty = set(IDLE_DIRTY)
                        IDLE_DIRTY.clear()
                    for a in accounts:
                        if (a['id'], a['rev']) in dirty:
                            force.add(a['id'])
                            due[a['id']] = now
                    idle_schedule(idle_executor, accounts, idle_pending, idle_due, now)
                    reserved = None
                    if manual_row:
                        try:
                            p = json.loads(manual_row['payload'])
                            reserved = int(p['identity'][1] if manual_row['kind'] == 'quarantine' else p['account'])
                        except (ValueError, TypeError, KeyError, IndexError):
                            pass
                    if manual_row and manual_turn and (manual_future is None):
                        MANUAL_JOB_STARTED = now
                        manual_future = manual_executor.submit(manual_step)
                        manual_turn = False
                    elif manual_future is None:
                        manual_turn = True
                    dispatch_due(executor, [a for a in accounts if a['id'] != reserved], pending, due, force, now)
            except Exception as exc:
                LOG.error('Worker: %s', type(exc).__name__)
            wake = WAKE.wait(1 if pending or manual_future is not None else 3)
            WAKE.clear()

    def e(s):
        return html.escape(str(s), quote=True)

    def csrf():
        return f'<input type="hidden" name="csrf" value="{CSRF.get()}">'

    def btn(action, label):
        return f'<button name="action" value="{action}">{e(label)}</button>'
    CSS = '*{box-sizing:border-box}html{scroll-behavior:smooth}body{margin:0;font:15px/1.6 system-ui,-apple-system,sans-serif;background:#f1f5f9;color:#14263d}header{background:#102944;color:white;border-bottom:3px solid #21b8a6}.nav{max-width:1120px;margin:auto;padding:16px 24px;display:flex;align-items:center;justify-content:space-between;gap:12px;flex-wrap:wrap}.brand{display:flex;align-items:center;gap:12px;font-size:21px;font-weight:750;line-height:1.15}.brand small{display:block;color:#a8c8dd;font-size:11px;letter-spacing:1.2px;margin-top:5px}.mark{background:#21b8a6;color:#102944;border-radius:12px;padding:8px 13px;font-size:24px}nav{display:flex;gap:18px;flex-wrap:wrap}nav a{color:white;text-decoration:none;font-weight:650}nav a:hover{text-decoration:underline}main{max-width:1120px;margin:auto;padding:26px 24px}.hero{background:linear-gradient(120deg,#153f65,#075d67);color:white;padding:28px 32px;border-radius:19px;display:flex;align-items:center;justify-content:space-between;gap:16px;flex-wrap:wrap}.hero h1{font-size:clamp(28px,5vw,39px);line-height:1.15;margin:7px 0}.hero p{margin:0;color:#d4edf3}.eyebrow{font-size:11px;font-weight:750;letter-spacing:2px;color:#8ce7dc}.pill{display:inline-block;background:#e1f6ef;color:#075b50;border-radius:99px;padding:6px 12px;font-size:12px;font-weight:750}.metrics{display:grid;grid-template-columns:repeat(auto-fit,minmax(140px,1fr));gap:12px;margin:18px 0 0}.metric,section{background:white;border:1px solid #dce5ed;border-radius:15px;box-shadow:0 3px 14px #14324b09}.metric{padding:16px 19px}.metric span{display:block;color:#52667c;font-size:13px;font-weight:650}.metric strong{display:block;color:#123c61;font-size:31px;line-height:1.3}.tiny{font-size:12px}section{padding:24px;margin:18px 0;scroll-margin-top:12px}h1,h2,h3{line-height:1.25}h2{font-size:22px;margin:0 0 12px}h3{margin:0;font-size:18px}.account-title{display:flex;justify-content:space-between;align-items:center;gap:8px;flex-wrap:wrap}article{padding:15px;background:#f7fafc;border:1px solid #dde7ef;border-radius:12px;margin:10px 0}article p{overflow-wrap:anywhere}hr{display:none}label{display:block;margin:10px 0;font-weight:600}input:not([type=checkbox]),select{display:block;width:100%;margin-top:5px;border:1px solid #9aabba;border-radius:8px;padding:12px;font:inherit;background:white;color:#14263d}input[type=checkbox]{width:17px;height:17px;vertical-align:middle;accent-color:#076b68}button{border:0;border-radius:8px;background:#075d75;color:white;font:inherit;font-weight:700;padding:10px 15px;margin:4px 5px 4px 0;cursor:pointer}button:hover{background:#123d60}.btn{display:inline-block;border-radius:8px;background:#075d75;color:white;font:inherit;font-weight:700;padding:10px 15px;text-decoration:none}.btn:hover{background:#123d60}button[value=delete]{background:#9e2838}button[value=simulate],button[value=pause],button[value=rescan]{background:#e2ebf3;color:#193e5e}button:focus-visible,input:focus-visible,select:focus-visible,a:focus-visible{outline:3px solid #bd7900;outline-offset:3px}table{width:100%;border-collapse:collapse;font-size:13px}th,td{text-align:left;padding:11px;border-bottom:1px solid #dce5ed;overflow-wrap:anywhere}th{background:#eef4f8;color:#28445d}.scroll{overflow:auto}.muted{color:#4d6177}.warning{background:#fff3d4;color:#754800;padding:12px;border-left:4px solid #b3790b;border-radius:7px}.fields{display:grid;grid-template-columns:repeat(auto-fit,minmax(240px,1fr));gap:0 18px}.step{color:#075d75;font-weight:750;font-size:13px;text-transform:uppercase;letter-spacing:1px}footer{color:#52667c;text-align:center;padding:18px;font-size:12px}.login{width:100%;max-width:475px;margin:clamp(8px,6vh,60px) auto;padding:clamp(18px,4vw,32px);min-width:0;overflow-wrap:anywhere}.login input:not([type=hidden]){min-width:0;min-height:44px}.login .brand{flex-wrap:wrap}.login button{min-height:46px}.login .qr{max-width:100%;height:auto;aspect-ratio:1}.login h1{font-size:30px}.login button{width:100%;margin-top:12px}.secret{display:block;font:16px monospace;overflow-wrap:anywhere;background:#eef4f8;padding:12px;border-radius:8px}.qr{display:block;width:200px;height:200px;margin:14px auto}.login a{color:#075d75}@media(max-width:600px){main{padding:14px}.nav{padding:14px}.hero,section{padding:19px}.fields{grid-template-columns:1fr}nav{gap:12px;font-size:13px}.metrics{grid-template-columns:repeat(2,1fr)}article button{width:100%}}'
    CSS += ' nav a{padding:5px 0}main{overflow-wrap:anywhere}input[type=hidden]{display:none!important}.scroll{max-width:100%}.toolbar a.btn{color:white}button,.btn{min-height:44px}input[type=checkbox]{min-width:20px;min-height:20px}table td:first-child label{margin:0} @media(max-width:600px){.hero h1{font-size:28px}.metric strong{font-size:24px}.row-actions{gap:8px}table{min-width:480px}}'
    CSS += '\n:root{color-scheme:light}body{overflow-wrap:anywhere}button,.btn{min-height:44px}input[type=hidden]{display:none!important}input[type=checkbox]{width:20px;height:20px}textarea:focus-visible,summary:focus-visible{outline:3px solid #9a6200;outline-offset:3px}a.btn,.toolbar a.btn{color:white}a.btn:visited{color:white}nav a{padding:5px 2px;min-height:44px;display:inline-flex;align-items:center}main,article,section,.metric{min-width:0}table th{font-weight:700}pre{max-width:100%;overflow:auto}@media(prefers-reduced-motion:reduce){html{scroll-behavior:auto}*{transition:none!important}}@media(max-width:360px){.metrics{grid-template-columns:1fr}section{padding:14px}.hero{padding:18px}}'
    CSS += '\n.scan-scroll{max-width:100%;overflow-x:auto;overscroll-behavior-x:contain}.scan-table{min-width:920px;table-layout:auto}.scan-table th,.scan-table td{overflow-wrap:normal;word-break:normal;vertical-align:top}.scan-table th:first-child,.scan-table td:first-child{min-width:150px;overflow-wrap:anywhere}.scan-table th:nth-child(8),.scan-table td:nth-child(8){min-width:220px;overflow-wrap:anywhere}.scan-table th:nth-child(9),.scan-table td:nth-child(9){min-width:165px}.scan-scroll:focus-visible{outline:3px solid #9a6200;outline-offset:3px}@media(max-width:600px){.scan-scroll{padding-bottom:8px}.scan-scroll .scan-table{min-width:0;display:block;width:100%}.scan-table thead{position:absolute;width:1px;height:1px;overflow:hidden;clip-path:inset(50%);white-space:nowrap}.scan-table tbody{display:block}.scan-table tr{display:grid;grid-template-columns:repeat(2,minmax(0,1fr));gap:0 12px;border:1px solid #dce5ed;border-radius:10px;padding:10px;margin:10px 0;background:white}.scan-table td,.scan-table td:nth-child(8),.scan-table td:nth-child(9),.scan-table td:first-child{min-width:0;overflow-wrap:anywhere;padding:8px 0}.scan-table td:before{content:attr(data-label);display:block;font-weight:700;color:#28445d;font-size:12px}.scan-table td:first-child,.scan-table td:nth-child(8),.scan-table td:nth-child(9){grid-column:1/-1}.scan-table td:last-child{border:0}}'
    CSS += '\nbutton:focus-visible,a:focus-visible,summary:focus-visible{outline:3px solid #d97706;outline-offset:3px}article form button,.toolbar .btn{margin:4px 4px 4px 0}.account-title{gap:12px;flex-wrap:wrap}@media(max-width:600px){article form button{width:100%;margin:4px 0}article p .btn{display:block;width:100%;margin:6px 0;text-align:center}.qdetails{overflow-wrap:anywhere}}'
    CSS += '\n/* 2.9.3: shared console design, responsive and self-contained. */\n:root{--ink:#172b42;--muted:#4e6479;--line:#d8e2eb;--accent:#087b78;--nav:#102d45;--soft:#eef4f7}\nbody{background:#edf3f7;color:var(--ink);font-size:15px;line-height:1.55}header{background:var(--nav);border-bottom:0}.nav{max-width:1440px;padding:14px 28px;display:block}.brand{font-size:20px;letter-spacing:-.3px}.brand small{letter-spacing:1px;color:#b8d5e0}.mark{background:#b4eee4;color:#123b48;padding:6px 11px}.brand a{color:inherit;text-decoration:none}.nav-top{display:flex;justify-content:space-between;align-items:center;gap:12px}.nav-top form{margin:0}.nav-top button{background:transparent;border:1px solid #8da7b7;color:#fff;padding:6px 13px;margin:0}.nav nav{display:flex;gap:5px 8px;margin-top:12px;flex-wrap:wrap}.nav nav a{padding:9px 13px;border-radius:8px;line-height:1.25;color:#e3edf3;font-size:14px}.nav nav a[aria-current=page]{background:#d7f0eb;color:#153a48;text-decoration:none}.nav nav a:hover{background:#35556b;text-decoration:none}.nav nav a[aria-current=page]:hover{background:#d7f0eb}.skip{position:absolute;left:8px;top:-100px;background:#fff;color:#123b48;padding:12px;z-index:10}.skip:focus{top:8px}main{max-width:1440px;padding:24px 28px}.hero{background:#fff;color:var(--ink);border:1px solid var(--line);border-radius:16px;padding:24px;box-shadow:none}.hero h1{font-size:clamp(26px,4vw,36px);letter-spacing:-.8px}.hero p{color:var(--muted);max-width:70ch}.hero .eyebrow{color:#08665f;letter-spacing:1.3px}.hero .btn{white-space:normal}.metrics{gap:10px;margin:14px 0;grid-template-columns:repeat(auto-fit,minmax(150px,1fr))}.metric{padding:15px;border-radius:12px;box-shadow:none}.metric span{font-size:12px;color:var(--muted)}.metric strong{font-size:29px;font-variant-numeric:tabular-nums;letter-spacing:-.5px}.metric a{color:var(--ink);font-size:12px;display:inline-block;margin-top:5px}.metric a:focus-visible{outline:3px solid #9a6200}.metric small{display:block;color:var(--muted);font-size:12px}.status-strip{display:grid;grid-template-columns:repeat(auto-fit,minmax(160px,1fr));gap:10px;margin:16px 0}.status-strip a{color:#23455f;background:#fff;border:1px solid var(--line);padding:12px 14px;border-radius:10px;text-decoration:none;font-weight:650}.status-strip a:hover{text-decoration:underline}.status-strip strong{display:block;font-size:21px;color:#123c61}.status-strip .needs-action{border-left:4px solid #a86a09}.section-head{display:flex;justify-content:space-between;align-items:center;gap:8px;flex-wrap:wrap}.section-head h2{margin:0}section{border-radius:14px;box-shadow:none;padding:22px}article{background:#fff;border-radius:12px;padding:16px;border:1px solid var(--line)}.account-title h3{font-size:19px;letter-spacing:-.2px}.state{display:inline-block;padding:4px 10px;border-radius:7px;background:#e8eef5;color:#26435b;font-weight:700;font-size:12px}.state-good{background:#dff3ea;color:#075941}.state-warn{background:#fff0d3;color:#704600}.state-muted{background:#edf1f4;color:#425b70}.account-facts{display:grid;grid-template-columns:repeat(auto-fit,minmax(160px,1fr));gap:8px;margin:12px 0}.account-facts div{background:#f0f5f8;border-radius:8px;padding:10px;overflow-wrap:anywhere}.account-facts span{display:block;font-size:12px;color:var(--muted)}.account-facts strong{font-size:14px}.account-status{padding:10px 12px;border-left:3px solid #7b99ae;background:#f1f5f8;margin:10px 0}.account-status.needs-action{border-color:#b7791f;background:#fff6e2}details{margin-top:10px}summary{cursor:pointer;font-weight:700;color:#245069;padding:9px 0}details[open]>summary{margin-bottom:5px}form.action-panel{border-top:1px solid var(--line);padding-top:12px}.toolbar{display:flex;align-items:center;gap:8px;flex-wrap:wrap}.btn,button{background:#075d75;line-height:1.35;border-radius:8px}.btn.secondary,button[value=simulate],button[value=pause],button[value=rescan],button[value=detect_junk],button[value=learn-ham],button[value=sync-stop]{background:#e5edf3;color:#1b405b}.btn.secondary:visited{color:#1b405b}.btn.secondary:hover{background:#d4e4ee;color:#15364d}button[value=delete],button[value=cancel]{background:#942c3c;color:white}button[value=activate_history],button[value=report-spam],button[value=restore-ham]{background:#075d75}table th{font-size:12px;letter-spacing:.15px}table td{font-variant-numeric:tabular-nums}table tbody tr:nth-child(even){background:#f8fafc}.scroll{border:1px solid var(--line);border-radius:9px}.scroll:focus-visible{outline:3px solid #9a6200;outline-offset:3px}.scan-table{min-width:920px}.filter-form{display:grid;grid-template-columns:repeat(auto-fit,minmax(175px,1fr));gap:12px;align-items:end}.filter-form label{margin:0}.filter-form button{margin:0}.empty-state{border:1px dashed #b6c8d7;border-radius:10px;padding:18px;color:var(--muted)}.pager{display:flex;align-items:center;justify-content:space-between;gap:8px;flex-wrap:wrap;margin-top:16px}.console-heading h1{font-size:clamp(26px,4vw,35px);letter-spacing:-.7px}.console-heading .muted{max-width:85ch}.qcard .row-actions{border-top:1px solid var(--line);padding-top:8px}.qcard .qdetails{margin:5px 0}.login{margin-top:clamp(12px,8vh,85px);border:1px solid var(--line);box-shadow:0 6px 30px #17314b10}.login h1{letter-spacing:-.5px}.login .brand{color:#123c61}\n@media(max-width:600px){main{padding:14px 12px}.nav{padding:12px}.nav nav{gap:4px;display:grid;grid-template-columns:repeat(2,minmax(0,1fr))}.nav nav a{font-size:13px;padding:8px 10px;min-height:44px}.hero,section{padding:16px}.metrics{grid-template-columns:repeat(2,minmax(0,1fr))}.metric{padding:12px}.metric strong{font-size:25px}.status-strip{grid-template-columns:repeat(2,minmax(0,1fr))}.status-strip a{padding:10px}.account-facts{grid-template-columns:repeat(2,minmax(0,1fr))}.account-facts div{padding:8px}.filter-form{grid-template-columns:1fr}.scan-table{min-width:0}.toolbar .btn{flex:1;text-align:center}.nav-top button{min-width:72px}article{padding:12px}.row-actions button{width:100%}.pager .btn{min-width:100px}}\n@media(max-width:350px){.status-strip,.account-facts{grid-template-columns:1fr}.nav nav a{font-size:12px}}\n'
    CSS += '\n@media(prefers-reduced-motion:reduce){html{scroll-behavior:auto}*,*::before,*::after{animation-duration:0.01ms!important;transition-duration:0.01ms!important}} input:focus-visible,select:focus-visible,textarea:focus-visible{outline:3px solid #925300;outline-offset:2px}.scroll{overscroll-behavior-inline:contain}\n.nav-more{margin:0;position:relative}.nav-more summary{padding:10px 12px;color:#e3edf3;font-size:14px;min-height:44px;border-radius:8px}.nav-more[open]>summary{margin:0;background:#35556b}.nav-extra{display:flex;flex-wrap:wrap;gap:4px;padding-top:5px}.nav-more[open]{flex-basis:100%}.pager a.btn.secondary,.toolbar a.btn.secondary{color:#1b405b}.pager{color:var(--ink)}.settings-panel{max-width:860px}.settings-panel form{max-width:680px}.settings-panel hr{display:block;border:0;border-top:1px solid var(--line);margin:24px 0}.wizard-panel .brand{display:none}@media(max-width:600px){.nav-more{grid-column:1/-1}.nav-more summary{font-size:13px}.nav-extra{display:grid;grid-template-columns:repeat(2,minmax(0,1fr))}.nav-top .brand small{font-size:10px}.nav-top button{min-width:60px}.settings-panel{padding:14px}}'

    def console_nav(current='/'):
        primary = (('/', 'Panoramica'), ('/professional', 'Professional'), ('/#accounts', 'Caselle'), ('/quarantine', 'Quarantena'), ('/training', 'Addestramento'), ('/activity', 'Attività'), ('/operations', 'Operazioni'), ('/diagnostics', 'Diagnostica'))
        advanced = (('/policies', 'Politiche'), ('/antivirus', 'Antivirus'), ('/threats', 'Minacce'), ('/reports', 'Report'), ('/maintenance', 'Manutenzione'), ('/notifications', 'Notifiche'), ('/analyzer', 'Analizzatore EML'), ('/optimization', 'Filtri'), ('/updates', 'Aggiornamenti'), ('/wizard', 'Nuova casella'), ('/oauth', 'OAuth2'), ('/security', 'Sicurezza'))

        def links(items):
            return ''.join(('<a href="' + url + '"' + (' aria-current="page"' if url == current else '') + '>' + label + '</a>' for url, label in items))
        nav = links(primary) + '<details class="nav-more"' + (' open' if any((current == url for url, _ in advanced)) else '') + '><summary>Impostazioni e strumenti</summary><div class="nav-extra">' + links(advanced) + '</div></details>'
        return '<a class="skip" href="#main">Salta al contenuto</a><header><div class="nav"><div class="nav-top"><div class="brand"><span class="mark" aria-hidden="true">✓</span><div><a href="/">MailGuard</a><small>SECURITY CENTER · ' + e(VERSION) + '</small></div></div><form method="post" action="/logout">' + csrf() + '<button>Esci</button></form></div><nav aria-label="Navigazione principale">' + nav + '</nav></div></header>'

    def indicator(label, value, url, attention=False):
        return '<a href="' + e(url) + '"' + (' class="needs-action"' if attention and value else '') + '><strong>' + e(value) + '</strong>' + e(label) + '</a>'

    def dashboard_attention(c):
        errors = c.execute('SELECT COUNT(*) FROM failed_messages').fetchone()[0]
        moves = c.execute('SELECT COUNT(*) FROM move_intent').fetchone()[0]
        learns = c.execute('SELECT COUNT(*) FROM learn_intent li WHERE NOT EXISTS (SELECT 1 FROM professional_learn_uncertain u WHERE u.account=li.account AND u.fingerprint=li.fingerprint)').fetchone()[0]
        jobs = c.execute("SELECT COUNT(*) FROM manual_tasks WHERE state IN ('In attesa','In corso')").fetchone()[0]
        suspect = c.execute("SELECT COUNT(*) FROM quarantine q JOIN accounts a ON a.id=q.account JOIN message_analysis ma ON ma.id=q.id WHERE q.folder='INBOX' AND q.state='INBOX' AND (q.score>=a.threshold OR CASE WHEN json_valid(ma.details) THEN json_extract(ma.details,'$.decision') END='move') AND CASE WHEN json_valid(ma.details) THEN json_extract(ma.details,'$.engine') END='rspamd'").fetchone()[0]
        return (errors, moves, learns, jobs, suspect)

    def attention_panel(counts):
        errors, moves, learns, jobs, suspect = counts
        return '<div class="section-head"><h2>Da controllare</h2><a href="/diagnostics">Apri diagnostica</a></div><div class="status-strip">' + indicator('Sospetti INBOX registrati', suspect, '/quarantine?kind=suspect', True) + indicator('Analisi da riesaminare', errors, '/diagnostics', True) + indicator('Spostamenti incerti', moves, '/diagnostics', True) + indicator('Apprendimenti incerti', learns, '/diagnostics', True) + indicator('Operazioni in coda o in corso', jobs, '/operations') + '</div>'

    def rspamd_ui_link():
        try:
            cfg = json.loads(WEB.read_text())
            authority = REQUEST_HOST_V317.get()
            scheme = cfg['scheme']
            if scheme not in ('http', 'https') or authority not in cfg['hosts']:
                return ''
            parsed = urllib.parse.urlsplit('//' + authority)
            host = parsed.hostname
            if not host or parsed.username or parsed.password or parsed.path or parsed.query or parsed.fragment:
                return ''
            if ':' in host:
                host = '[' + str(ipaddress.IPv6Address(host)) + ']'
            elif not re.fullmatch(r'[A-Za-z0-9][A-Za-z0-9.-]{0,252}', host):
                return ''
            return '<a class="btn" href="' + e(scheme + '://' + host + ':11334/') + '" rel="noreferrer">Apri WebUI Rspamd</a>'
        except (OSError, ValueError, TypeError, KeyError, IndexError):
            return ''
    STAT_FIELDS = {'scanned': 'Scansioni Rspamd', 'spam_count': 'Spam secondo Rspamd', 'ham_count': 'Non spam secondo Rspamd', 'learned': 'Apprendimenti Rspamd'}

    def native_stats():
        import http.client, socket

        class ControllerHTTP(http.client.HTTPConnection):

            def connect(self):
                self.sock = socket.socket(socket.AF_UNIX, socket.SOCK_STREAM)
                self.sock.settimeout(self.timeout)
                self.sock.connect('/run/iptm-rspamd/controller.sock')
        try:
            password = Path('/etc/iptm-mailguard/rspamd-password').read_text().strip()
            with contextlib.closing(ControllerHTTP('localhost', timeout=2)) as c:
                c.request('GET', '/stat', headers={'Password': password, 'Connection': 'close'})
                r = c.getresponse()
                raw = r.read(1048577)
                if r.status != 200 or len(raw) > 1048576:
                    return None
                v = json.loads(raw)
            if not isinstance(v, dict) or v.get('error'):
                return None
            values = {k: v[k] for k in STAT_FIELDS if type(v.get(k)) is int and 0 <= v[k] <= 2 ** 63 - 1}
            return values if values else None
        except (OSError, ValueError, TypeError, http.client.HTTPException):
            return None

    def native_stats_panel():
        values = native_stats()
        if values is None:
            return '<p class="warning" role="status">Statistiche controller non disponibili. Verifica Rspamd e la credenziale esistente; nessun contatore inventato.</p>'
        return '<div class="metrics">' + ''.join(('<div class="metric"><span>' + e(STAT_FIELDS[k]) + '</span><strong>' + e(n) + '</strong></div>' for k, n in values.items())) + '</div><p class="muted tiny">Contatori nativi del motore, non equivalenti ai messaggi unici né agli spostamenti IMAP di MailGuard.</p>'

    def performance_panel():
        with PERF_LOCK:
            p = dict(PERF)
        avg = '{:.2f} s'.format(p['engine_seconds'] / p['engine_count']) if p['engine_count'] else '—'
        return '<section><h2>Prestazioni scansione</h2><p class="muted">Fino a quattro caselle elaborate contemporaneamente; scansioni Rspamd concorrenti, apprendimento del connettore esclusivo. Lotto di 64 messaggi, pausa 1 s se in arretrato. Il budget per cartella è 40 s tra messaggi; un comando già in corso può superarlo. Nessuna soglia minima di RAM imposta da MailGuard.</p><div class="metrics">' + ''.join(('<div class="metric"><span>' + e(k) + '</span><strong>' + e(v) + '</strong></div>' for k, v in [('Lotto attuale', batch_limit()), ('Tentativi motore', p['engine_count']), ('Tempo medio motore', avg), ('Attesa media lock motore', f"{p['engine_wait_seconds'] / p['engine_wait_count']:.2f} s" if p['engine_wait_count'] else '—'), ('Apertura media SQLite', f"{p['db_open_seconds'] / p['db_open_count'] * 1000:.1f} ms" if p['db_open_count'] else '—'), ('Tempo medio FETCH IMAP', f"{p['imap_body_seconds'] / p['imap_body_count']:.2f} s" if p['imap_body_count'] else '—'), ('FETCH in lotti', p['imap_body_batches']), ('FETCH risparmiati', p['imap_body_saved']), ('Turni cartelle rinviati', p['extra_deferred']), ('Tempo medio operazioni manuali', f"{p['manual_seconds'] / p['manual_count']:.2f} s" if p['manual_count'] else '—'), ('Verifiche antivirus', p['av_count']), ('Tempo medio antivirus', f"{p['av_seconds'] / p['av_count']:.2f} s" if p['av_count'] else '—'), ('Richieste IMAP risparmiate (stima netta)', p['metadata_saved']), ('Fallback metadati', p['metadata_fallbacks']), ('Ricerche UID riutilizzate', p['uid_cache_hits']), ('Token OAuth riutilizzati', p['token_cache_hits']), ('Analisi Rspamd', p['persistent_count']), ('Sessioni IMAP aperte', p['imap_opened']), ('Sessioni IMAP riutilizzate', p['imap_reused']), ('Analisi duplicate evitate', p['duplicate_scores']), ('Email elaborate dal riavvio', p['messages_done']), ('Sospensioni memoria (contatore storico)', p['memory_pauses'])])) + '</div><p class="muted tiny">Telemetria dal riavvio del servizio. Il tempo motore include elaborazione Rspamd, non rete IMAP o scritture SQLite. CPU e RAM sono gestite dal sistema; il pacchetto SSH rimuove le quote locali dei servizi dedicati. I limiti dei cgroup superiori restano in vigore. INBOX prioritaria: una scansione aggiuntiva ogni quattro cicli in arretrato. Cache Gmail dei risultati identici per sola lettura (10 minuti); non autorizza MOVE. Invalidata dal training eseguito tramite MailGuard. Modifiche dalla WebUI nativa possono riflettersi con ritardo entro la scadenza.</p></section>'

    def page(message='', session=None):
        with db() as c:
            accounts = c.execute('SELECT id,label,host,username,auth,folder,threshold,online,enabled,active,cursor,status,rev FROM accounts ORDER BY id').fetchall()
            folder_counts = {a['id']: c.execute('SELECT * FROM scan_folders WHERE account=? ORDER BY folder', (a['id'],)).fetchall() for a in accounts}
            progress = {a['id']: {r['folder']: r for r in c.execute('SELECT * FROM scan_progress WHERE account=?', (a['id'],)).fetchall()} for a in accounts}
            moves = {r['account']: r for r in c.execute('SELECT * FROM move_statistics')}
            attention = dashboard_attention(c)
            events = c.execute("SELECT events.*,COALESCE(accounts.label,'Account rimosso') AS label FROM events LEFT JOIN accounts ON accounts.id=events.account ORDER BY events.id DESC LIMIT 15").fetchall()
        out = ['<!doctype html><html lang="it"><head><meta charset="utf-8"><meta name="viewport" content="width=device-width,initial-scale=1"><title>Panoramica · MailGuard</title><style>' + CSS + '</style></head><body>' + console_nav('/') + '<main id="main" tabindex="-1"><div class="hero"><div><span class="eyebrow">PROTEZIONE DELLA POSTA</span><h1>Panoramica sicurezza</h1><p>Controlla lo stato delle caselle, le email sospette e gli spostamenti effettivamente confermati dal provider.</p></div><div class="toolbar"><a class="btn" href="/wizard">Aggiungi casella</a><a class="btn secondary" href="/">Aggiorna</a></div></div>']
        out.append('<div class="metrics">' + ''.join((f'<div class="metric"><span>{label}</span><strong>{value}</strong></div>' for label, value in [('Caselle', len(accounts)), ('Filtro attivo', sum((a['active'] and a['enabled'] for a in accounts))), ('In simulazione', sum((a['enabled'] and (not a['active']) for a in accounts))), ('Analisi complete*', sum(((progress[a['id']].get('INBOX') or {'checked': 0})['checked'] + sum((f['checked'] for f in folder_counts[a['id']])) for a in accounts))), ('Sospetti*', sum(((progress[a['id']].get('INBOX') or {'suspect': 0})['suspect'] + sum((f['suspect'] for f in folder_counts[a['id']])) for a in accounts)))])) + '</div><p class="muted tiny">* Conteggi delle scansioni correnti per cartella; la stessa email Gmail può appartenere a più etichette. INBOX: contatori persistenti a partire dalla 2.3.1 o dall’ultima nuova scansione.</p>')
        if message:
            out.append('<p role="alert" class="warning">' + e(message) + '</p>')
        out.append('<div class="metrics"><div class="metric"><span>Spam spostato automaticamente (dalla 2.8.4)</span><strong>' + str(sum((r['automatic'] for r in moves.values()))) + '</strong></div><div class="metric"><span>Spam spostato manualmente (dalla 2.8.4)</span><strong>' + str(sum((r['manual'] for r in moves.values()))) + '</strong></div></div>')
        out.append(attention_panel(attention))
        out.append('<div class="toolbar"><a class="btn" href="/professional">Centro Professional</a><a class="btn secondary" href="/notifications">Notifiche</a><a class="btn secondary" href="/policies">Politiche per casella</a><a class="btn secondary" href="/antivirus">Antivirus</a></div>')
        out.append('<section id="accounts"><h2>Caselle configurate</h2><p class="muted">Scegli le cartelle da controllare per ogni account. Solo INBOX può spostare spam automaticamente; le cartelle aggiuntive sono analizzate in sola lettura (anche con filtro attivo). Per i sospetti già analizzati in simulazione usa il riesame attivo o le azioni manuali in Quarantena. Il totale presente è rilevato dal server IMAP; le email ancora da analizzare sono mostrate quando l’intervallo è stato cercato completamente. I totali non sono una somma di email uniche. Nuova posta INBOX prioritaria alternata allo storico; quando le due code sono in corso il residuo esatto può non essere disponibile.</p>' + ('<p class="warning">Aggiornamento software in corso: scansione sospesa.</p>' if maintenance() else '') + '<p><a class="btn" href="/">Aggiorna contatori</a> <span class="muted tiny">Analizza adesso anticipa il prossimo ciclo, senza interrompere la scansione in corso.</span></p>')
        if not accounts:
            out.append('<p>Nessuna casella configurata. Usa Aggiungi casella per iniziare.</p>')
        if accounts and session is not None:
            nonce = secrets.token_urlsafe(24)
            session['account_view'] = {'nonce': nonce, 'expires': time.monotonic() + 900, 'rows': {a['id']: a['rev'] for a in accounts}}
            out.append('<details><summary>Azioni multiple sulle caselle</summary><form id="bulka" method="post" action="/accounts/bulk">' + csrf() + '<input type="hidden" name="nonce" value="' + e(nonce) + '"><h3>Azioni multiple sulle caselle</h3><label><input type="checkbox" name="all" value="1"> Tutte le caselle mostrate</label><label><input type="checkbox" name="confirm" value="1" required> Confermo l’azione</label>' + btn('scan_now', 'Analizza adesso') + btn('pause', 'Metti in pausa') + btn('resume', 'Riprendi in simulazione') + btn('rescan', 'Riesamina lo storico') + '</form></details>')
        for a in accounts:
            if session is not None:
                out.append('<label><input type="checkbox" form="bulka" name="item_' + str(a['id']) + '" value="1"> Seleziona ' + e(a['label']) + '</label>')
            state = 'Pausa' if not a['enabled'] else 'Attivo INBOX' if a['active'] and inbox_enabled(a['id']) else 'Simulazione'
            state_class = 'state-muted' if not a['enabled'] else 'state-good' if state == 'Attivo INBOX' else 'state-warn'
            moved = moves.get(a['id'], {'automatic': 0, 'manual': 0, 'unknown_uid': 0})
            movement = f"""<p class="muted">MOVE accettati dal server dalla 2.8.4: automatici <strong>{moved['automatic']}</strong> · manuali <strong>{moved['manual']}</strong> · UID destinazione non noto {moved['unknown_uid']}. <a href="/quarantine?kind=suspect&amp;account={a['id']}">Sospetti ancora in INBOX</a></p>"""
            out.append(f'''<article><div class="account-title"><h3>{e(a['label'])}</h3><span class="state {state_class}">{e(state)}</span></div><p class="muted">{e(a['username'])} · {e(a['host'])}</p><div class="account-facts"><div><span>Cartella spam</span><strong>{e(a['folder'])}</strong></div><div><span>Soglia spam</span><strong>{e(a['threshold'])}</strong></div><div><span>Modalità</span><strong>{e(state)}</strong></div></div><p class="account-status {('needs-action' if any((w in a['status'].lower() for w in ('errore', 'incerto', 'sospesa'))) else '')}" role="status">{e(a['status'])}</p>{movement}{folder_summary(a, folder_counts[a['id']], {}, progress[a['id']])}<p><a class="btn" href="/folders?id={a['id']}">Scegli cartelle da controllare</a> <a class="btn" href="/training?id={a['id']}">Sfoglia e addestra</a></p><form class="action-panel" method="post">{csrf()}<input type="hidden" name="id" value="{a['id']}"><input type="hidden" name="revision" value="{a['rev']}">{(btn('scan_now', 'Analizza adesso') if a['enabled'] else '')}{(btn('recover', 'Riprova connessione ora') if a['enabled'] and 'recovery automatico:' in a['status'] else '')}{(btn('pause', 'Metti in pausa') if a['enabled'] else btn('resume', 'Riprendi in simulazione'))}{(btn('simulate', 'Solo simulazione') if a['active'] else '')}<details><summary>Attiva lo spostamento spam · altre azioni</summary><p class="muted tiny">La simulazione non sposta. Attiva dal cursore attuale conserva l’avanzamento; Riesamina INBOX riparte dall’inizio della posta in arrivo e sposta solo i messaggi completi sopra soglia. Rileva cartella verifica la destinazione senza spostare.</p><label><input type="checkbox" name="confirm" value="1"> Confermo l’azione scelta (attivazione, riesame, rilevamento cartella o rimozione)</label>{(btn('activate', 'Attiva dal cursore attuale') if not a['active'] else '')}{btn('activate_history', 'Riesamina INBOX e sposta lo spam')}{btn('detect_junk', 'Rileva cartella spam del provider')}{btn('rescan', 'Nuova scansione in simulazione')}{btn('delete', 'Rimuovi account')}</details></form><details><summary>Aggiorna password o refresh token</summary><form method="post">{csrf()}<input type="hidden" name="id" value="{a['id']}"><input type="hidden" name="revision" value="{a['rev']}"><label>Nuova credenziale<input type="password" name="secret" maxlength="8192" required autocomplete="new-password"></label>{btn('credentials', 'Salva e torna in simulazione')}</form></details></article><hr>''')
        out.append('</section><section id="add"><h2>Aggiungi una casella</h2><p>Configurazione guidata in quattro passaggi. Inserisci il tuo indirizzo: MailGuard propone i parametri, verifica l’accesso e ti fa scegliere le cartelle prima della simulazione.</p><p><a class="btn" href="/wizard">Avvia configurazione guidata</a></p></section>')
        out.append('<section id="activity"><div class="section-head"><h2>Ultime attività</h2><a class="btn secondary" href="/activity">Apri registro e filtri</a></div><div class="scroll" tabindex="0" role="region" aria-label="Dati tabellari scorrevoli"><table><thead><tr><th>UTC</th><th>Account</th><th>UID</th><th>Score</th><th>Esito</th></tr></thead><tbody>')
        for r in events:
            out.append('<tr>' + ''.join(('<td>' + e(r[k] if r[k] is not None else '—') + '</td>' for k in ('created', 'label', 'uid', 'score', 'action'))) + '</tr>')
        out.append('</tbody></table></div><p class="muted">Nessun corpo delle email conservato. Mittente e oggetto dei campioni sono cifrati. Per ripristinare un messaggio tracciabile, usa Quarantena. Gli altri si recuperano dal client di posta. Non esporre questa interfaccia sulla WAN.</p></section><section><h2>Motore e prestazioni</h2><p>Statistiche, stato del motore, cache, risorse e recupero degli errori sono disponibili in Diagnostica.</p><div class="toolbar"><a class="btn" href="/diagnostics">Diagnostica</a> ' + rspamd_ui_link() + '</div></section><footer>MailGuard · Elaborazione locale · Nessun corpo email archiviato</footer></main></body></html>')
        return ''.join(out).encode()

    def field(d, key, limit=254, required=True):
        values = d.get(key, [''])
        if len(values) != 1:
            raise ValueError('Campo duplicato: ' + key)
        v = values[0]
        if len(v) > limit or (required and (not v.strip())) or any((ord(x) < 32 or ord(x) == 127 for x in v)):
            raise ValueError('Campo non valido: ' + key)
        return v

    def mutate(d, require_revision=False):
        action = field(d, 'action', 20)
        with LOCK, db() as c:
            if action == 'add':
                if c.execute('SELECT COUNT(*) FROM accounts').fetchone()[0] >= MAX_ACCOUNTS:
                    raise ValueError('Limite caselle raggiunto')
                label = field(d, 'label', 80)
                username = field(d, 'username')
                auth = field(d, 'auth', 20)
                secret = field(d, 'secret', 8192)
                if auth not in ('password', 'google', 'microsoft'):
                    raise ValueError('Autenticazione non valida')
                host = field(d, 'host', 253, False) if auth == 'password' else PROVIDERS[auth][0]
                if auth == 'password' and (not host):
                    domain = username.rsplit('@', 1)[-1].lower()
                    host = {'gmail.com': 'imap.gmail.com', 'googlemail.com': 'imap.gmail.com', 'yahoo.com': 'imap.mail.yahoo.com', 'yahoo.it': 'imap.mail.yahoo.com', 'outlook.com': 'outlook.office365.com', 'hotmail.com': 'outlook.office365.com', 'live.com': 'outlook.office365.com'}.get(domain, '')
                    if not host:
                        raise ValueError('Indicare il server IMAP del provider')
                host = host.lower().rstrip('.')
                if not re.fullmatch('(?=.{1,253}$)(?:[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?\\.)+[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?', host):
                    raise ValueError('Server IMAP non valido')
                cid = field(d, 'client_id', 512, auth != 'password')
                cs = field(d, 'client_secret', 1024, False)
                folder = field(d, 'folder', 200)
                if not folder.isascii() or folder.upper() == 'INBOX':
                    raise ValueError('Cartella spam non valida: usare nome IMAP ASCII (modified UTF-7 se necessario), diverso da INBOX')
                threshold = float(field(d, 'threshold', 8))
                if not 5 <= threshold <= 20:
                    raise ValueError('Soglia non valida')
                if 'pec' in host.split('.') or 'pec' in username.lower().split('@')[-1].split('.'):
                    raise ValueError('PEC esclusa per prudenza')
                c.execute('INSERT INTO accounts(label,host,username,auth,secret,client_id,client_secret,folder,threshold,online,history) VALUES(?,?,?,?,?,?,?,?,?,?,?)', (label, host, username, auth, encrypt(secret), cid, encrypt(cs), folder, threshold, 1, int('history' in d)))
                c.execute('INSERT INTO filter_policy(account,mode,rules) SELECT id,?,? FROM accounts WHERE host=? AND username=?', ('adaptive', encrypt(json.dumps({'trusted': [], 'blocked': [], 'protected': []})), host, username))
                if d.get('institutional') == ['1'] or institution(username) or institution(host):
                    c.execute('INSERT OR IGNORE INTO institutional_accounts(account) SELECT id FROM accounts WHERE host=? AND username=?', (host, username))
                    c.execute('UPDATE accounts SET online=0 WHERE host=? AND username=?', (host, username))
                if d.get('choose_folders') == ['1']:
                    c.execute("UPDATE accounts SET enabled=0,status='Scegliere cartelle prima della scansione' WHERE host=? AND username=?", (host, username))
                    c.execute('INSERT INTO scan_choices(account,inbox) SELECT id,0 FROM accounts WHERE host=? AND username=?', (host, username))
                return
            i = int(field(d, 'id', 20))
            row = c.execute('SELECT rev FROM accounts WHERE id=?', (i,)).fetchone() if 1 <= i <= 2 ** 63 - 1 else None
            if not row:
                raise ValueError('Casella non trovata')
            if require_revision and field(d, 'revision', 20) != str(row['rev']):
                raise ValueError('Casella modificata: ricarica la dashboard')
            if action == 'recover':
                if maintenance() or (STATE / 'update-request.json').exists():
                    raise ValueError('Aggiornamento in corso')
                a = c.execute('SELECT * FROM accounts WHERE id=? AND enabled=1', (i,)).fetchone()
                if not a or restricted_account(a) or move_blocked(c, i):
                    raise ValueError('Casella in pausa o operazione MOVE da verificare')
                pending = c.execute('SELECT next_try FROM account_retry WHERE account=? AND rev=?', (i, row['rev'])).fetchone()
                if not pending or pending[0] <= int(time.time()):
                    raise ValueError('Nessuna attesa di recovery: usa Analizza adesso')
                c.execute('UPDATE account_retry SET next_try=? WHERE account=? AND rev=?', (int(time.time()), i, row['rev']))
                c.execute('INSERT OR REPLACE INTO professional_scan VALUES(?,?,?)', (i, time.time_ns(), row['rev']))
                request_scan(i)
                return
            if action == 'scan_now':
                if not c.execute('SELECT 1 FROM accounts WHERE id=? AND enabled=1', (i,)).fetchone():
                    raise ValueError('Casella in pausa o assente')
                c.execute('INSERT OR REPLACE INTO professional_scan VALUES(?,?,?)', (i, time.time_ns(), row['rev']))
                request_scan(i)
                return
            if action in ('activate', 'activate_history', 'rescan', 'delete') and d.get('confirm') != ['1']:
                raise ValueError('Selezionare la conferma esplicita')
            if action in ('resume', 'rescan', 'activate', 'activate_history'):
                a = c.execute('SELECT username,host FROM accounts WHERE id=?', (i,)).fetchone()
                if a and (institution(a['username']) or institution(a['host']) or c.execute('SELECT 1 FROM institutional_accounts WHERE account=?', (i,)).fetchone()):
                    raise ValueError('Casella istituzionale: richiede motore separato')
                scope = c.execute('SELECT inbox FROM scan_choices WHERE account=?', (i,)).fetchone()
                if scope is not None and (not scope[0]) and (not c.execute('SELECT 1 FROM scan_folders WHERE account=?', (i,)).fetchone()):
                    raise ValueError('Scegli prima le cartelle da controllare.')
            if action in ('activate', 'activate_history'):
                if move_blocked(c, i):
                    raise ValueError('Verifica lo spostamento precedente in Diagnostica prima di riattivare il filtro')
                scope = c.execute('SELECT inbox FROM scan_choices WHERE account=?', (i,)).fetchone()
                if scope is not None and (not scope[0]):
                    raise ValueError('Seleziona INBOX per attivare lo spostamento; le altre cartelle sono in sola analisi.')
            if action == 'credentials':
                secret = field(d, 'secret', 8192)
                row = c.execute('SELECT auth FROM accounts WHERE id=?', (i,)).fetchone()
                if not row:
                    raise ValueError('Casella non trovata')
                c.execute("UPDATE accounts SET secret=?,active=0,enabled=1,rev=rev+1,status='Credenziali aggiornate: simulazione' WHERE id=?", (encrypt(secret), i))
                c.execute('DELETE FROM account_retry WHERE account=?', (i,))
                return
            if action == 'delete':
                if move_blocked(c, i) or c.execute('SELECT 1 FROM learn_intent li WHERE li.account=? AND NOT EXISTS (SELECT 1 FROM professional_learn_uncertain u WHERE u.account=li.account AND u.fingerprint=li.fingerprint)', (i,)).fetchone():
                    raise ValueError('Operazione incerta: risolvere in Diagnostica prima di rimuovere la casella')
                if c.execute("SELECT 1 FROM manual_tasks WHERE state IN ('In attesa','In corso') LIMIT 1").fetchone():
                    raise ValueError('Operazioni multiple in corso: completarle o annullare le attese prima di rimuovere la casella')
                with UID_CACHE_LOCK:
                    for key in list(UID_CACHE):
                        if key[:2] == (str(STATE), i):
                            UID_CACHE.pop(key, None)
                with TOKEN_LOCK:
                    for key in list(TOKEN_CACHE):
                        if key[:2] == (str(STATE), i):
                            TOKEN_CACHE.pop(key, None)
            if action == 'delete':
                c.execute('DELETE FROM scan_progress WHERE account=?', (i,))
                c.execute('DELETE FROM scan_choices WHERE account=?', (i,))
                c.execute('DELETE FROM scan_folders WHERE account=?', (i,))
                c.execute('DELETE FROM folder_failures WHERE account=?', (i,))
                c.execute('DELETE FROM quarantine_metadata WHERE id IN (SELECT id FROM quarantine WHERE account=?)', (i,))
                c.execute('DELETE FROM restore_exceptions WHERE account=?', (i,))
                c.execute('DELETE FROM quarantine WHERE account=?', (i,))
                c.execute('DELETE FROM accounts WHERE id=?', (i,))
                c.execute('DELETE FROM events WHERE account=?', (i,))
                c.execute('DELETE FROM scan_failures WHERE account=?', (i,))
                c.execute('DELETE FROM account_retry WHERE account=?', (i,))
                return
            changes = {'pause': 'enabled=0,active=0', 'resume': 'enabled=1,active=0', 'simulate': 'active=0', 'activate': 'enabled=1,active=1', 'activate_history': 'enabled=1,active=1,history=1,cursor=CASE WHEN validity IS NULL THEN NULL ELSE 0 END', 'rescan': 'enabled=1,active=0,history=1,validity=NULL,cursor=NULL'}
            if action not in changes:
                raise ValueError('Operazione non valida')
            c.execute('DELETE FROM account_retry WHERE account=?', (i,))
            if action == 'activate_history':
                c.execute('DELETE FROM scan_failures WHERE account=?', (i,))
                c.execute("DELETE FROM scan_progress WHERE account=? AND folder='INBOX'", (i,))
                event(c, i, None, None, 'Riesame INBOX in modalità attiva richiesto dall’amministratore')
            if action == 'rescan':
                c.execute('DELETE FROM scan_failures WHERE account=?', (i,))
                c.execute("DELETE FROM scan_progress WHERE account=? AND folder='INBOX'", (i,))
            if action == 'rescan':
                c.execute('DELETE FROM scan_progress WHERE account=?', (i,))
                c.execute('DELETE FROM folder_failures WHERE account=?', (i,))
                c.execute("UPDATE scan_folders SET validity=NULL,cursor=NULL,history=1,checked=0,suspect=0,partial=0,errors=0,last_scan=0,status='In attesa' WHERE account=?", (i,))
            c.execute('UPDATE accounts SET ' + changes[action] + ",rev=rev+1,status='In attesa' WHERE id=?", (i,))
            WAKE.set()

    def folder_summary(a, folders, counts, progress=None):
        progress = progress or {}

        def amounts(name):
            r = progress.get(name)
            if not r:
                return ('—', '—')
            return (r['total'] if r['total'] is not None else '—', r['pending'] if r['pending'] is not None else 'Da stimare')

        def speed(name):
            rate = scan_rate(a['id'], name)
            r = progress.get(name)
            if not r:
                return '—'
            age = max(0, int(time.time() - r['updated']))
            last = r['last_success'] if 'last_success' in r.keys() else None
            suffix = ' · ultima analisi: ' + (time.strftime('%d/%m %H:%M:%S', time.localtime(last)) if last else 'non registrata') + ' · stato ' + str(age) + ' s fa'
            if r['pending'] not in (0, None) and last and (time.time() - last > 300):
                suffix += ' · nessun completamento recente'
            state = a['status'] if name == 'INBOX' else next((f['status'] for f in folders if f['folder'] == name), '')
            if 'errore analisi:' in state.lower():
                return 'Nuovo tentativo automatico' + suffix
            if 'errore' in state.lower() or 'in attesa' in state.lower():
                return 'Sospesa / in attesa' + suffix
            if r['pending'] == 0:
                return 'In pari' + suffix
            if rate is None:
                return 'Non stimabile' + suffix
            result = f'{rate:.1f} email/min'
            if r['pending'] is not None and rate > 0:
                minutes = r['pending'] / rate
                result += f' · circa {minutes / 60:.1f} h' if minutes >= 60 else f' · circa {minutes:.0f} min'
            return result + suffix
        inbox = inbox_enabled(a['id'])
        columns = ('Cartella sorgente', 'Presenti (IMAP)', 'Da analizzare*', 'Analisi complete', 'Sospetti rilevati', 'Parziali', 'Errori definitivi', 'Stato', 'Velocità / tempo residuo*')

        def row_html(vals):
            return '<tr role="row">' + ''.join(('<td role="cell" data-label="' + e(label) + '">' + e(v) + '</td>' for label, v in zip(columns, vals))) + '</tr>'
        body = '<div class="scroll scan-scroll" role="region" aria-label="Avanzamento scansione per cartella" tabindex="0"><table class="scan-table" role="table"><thead role="rowgroup"><tr role="row">' + ''.join(('<th role="columnheader" scope="col">' + e(x) + '</th>' for x in columns)) + '</tr></thead><tbody role="rowgroup">'
        if inbox:
            r = progress.get('INBOX')
            vals = ('INBOX', *amounts('INBOX'), r['checked'] if r else 0, r['suspect'] if r else 0, r['partial'] if r else 0, r['errors'] if r else 0, a['status'] + ' · ultimo UID registrato: ' + str(a['cursor'] if a['cursor'] is not None else '—'), speed('INBOX'))
            body += row_html(vals)
        for f in folders:
            vals = (f['folder'] + ' (sola analisi)', *amounts(f['folder']), f['checked'], f['suspect'], f['partial'], f['errors'], f['status'] + ' · ultimo UID registrato: ' + str(f['cursor'] if f['cursor'] is not None else '—') + (' · ' + time.strftime('%d/%m %H:%M', time.localtime(f['last_scan'])) if f['last_scan'] else ''), speed(f['folder']))
            body += row_html(vals)
        return body + '</tbody></table></div><p class="muted tiny">* UID ancora da elaborare nell’ultima ricerca completa; non include nuovi arrivi successivi. — = non rilevato.</p>'

    def folders_page(session, aid):
        with db() as c:
            a = c.execute('SELECT * FROM accounts WHERE id=?', (aid,)).fetchone()
            selected = {r[0] for r in c.execute('SELECT folder FROM scan_folders WHERE account=?', (aid,))}
        if not a:
            raise ValueError('Casella non trovata')
        manual_guard()
        with ACCOUNT_LEASES.hold(account_key(a)):
            with mailbox(a) as client:
                choices = folder_inventory(client, a['folder'])
        if inbox_enabled(aid) or a['status'] == 'Scegliere cartelle prima della scansione':
            selected.add('INBOX')
        session['folder_selection'] = {'id': aid, 'rev': a['rev'], 'choices': choices, 'expires': time.monotonic() + 900, 'nonce': secrets.token_urlsafe(20)}
        f = session['folder_selection']
        body = '<p><strong>' + e(a['label']) + '</strong> · Destinazione spam: ' + e(a['folder']) + '</p><p>Seleziona fino a 16 cartelle. INBOX è la sola cartella abilitabile allo spostamento automatico; le altre sono controllate in sola lettura. Spam, cestino, inviata e bozze riconosciute sono escluse. Puoi controllare anche Tutti i messaggi e Archivio se esposti dal provider; le etichette Gmail e le viste aggregate possono sovrapporsi, quindi i conteggi non rappresentano email uniche.</p><form method="post" action="/folders">' + csrf() + '<input type="hidden" name="nonce" value="' + e(f['nonce']) + '">'
        for i, name in enumerate(choices):
            body += '<label><input type="checkbox" name="folder_' + str(i) + '" value="1"' + (' checked' if name in selected else '') + '> ' + e(name) + '</label>'
        if len(choices) <= 16:
            body += '<label><input type="checkbox" name="all_folders" value="1"> Tutte le cartelle disponibili sopra (massimo 16)</label>'
        if selected - set(choices):
            body += '<p class="warning">Cartelle non più disponibili: ' + e(', '.join(sorted(selected - set(choices)))) + '. Il salvataggio le rimuove dalla scansione.</p>'
        body += '<label><input type="checkbox" name="history" value="1"' + (' checked' if a['status'] == 'Scegliere cartelle prima della scansione' and a['history'] else '') + '> Riesamina anche i messaggi già presenti (azzera i progressi delle cartelle selezionate)</label><p>Il salvataggio riporta la casella in simulazione. Se non selezioni lo storico, le nuove cartelle iniziano dai nuovi messaggi; i progressi esistenti sono conservati.</p>' + btn('save', 'Salva cartelle e avvia simulazione') + '</form><p><a href="/">Annulla / Dashboard</a></p>'
        return console_page('Cartelle da controllare', 'Seleziona le sorgenti della scansione per questa casella.', '<section>' + body + '</section>')

    def folders_save(session, d):
        f = session.get('folder_selection')
        if not f or f['expires'] < time.monotonic() or field(d, 'nonce', 128) != f['nonce'] or (field(d, 'action', 20) != 'save'):
            raise ValueError('Selezione scaduta: riapri Cartelle')
        names = []
        for k, v in d.items():
            if k.startswith('folder_'):
                idx = k[7:]
                if not idx.isdigit() or int(idx) >= len(f['choices']) or v != ['1']:
                    raise ValueError('Cartella non valida')
                names.append(f['choices'][int(idx)])
            elif k not in ('csrf', 'nonce', 'action', 'history', 'all_folders'):
                raise ValueError('Campo non valido')
        if 'all_folders' in d and d['all_folders'] != ['1']:
            raise ValueError('Selezione non valida')
        if d.get('all_folders') == ['1']:
            names = list(f['choices'])
        if not 1 <= len(set(names)) == len(names) <= 16:
            raise ValueError('Seleziona da 1 a 16 cartelle')
        history = d.get('history') == ['1']
        aid = f['id']
        with LOCK, db() as c:
            if maintenance() or (STATE / 'update-request.json').exists():
                raise ValueError('Aggiornamento in corso')
            a = c.execute('SELECT * FROM accounts WHERE id=? AND rev=?', (aid, f['rev'])).fetchone()
            if not a or a['folder'] in names:
                raise ValueError('Configurazione cambiata: riapri Cartelle')
            before = c.execute('SELECT inbox FROM scan_choices WHERE account=?', (aid,)).fetchone()
            was_inbox = before is None or bool(before[0])
            c.execute('INSERT OR REPLACE INTO scan_choices VALUES(?,?)', (aid, int('INBOX' in names)))
            for row in c.execute('SELECT folder FROM scan_folders WHERE account=?', (aid,)).fetchall():
                if row[0] not in names or history:
                    c.execute('DELETE FROM scan_progress WHERE account=? AND folder=?', (aid, row[0]))
                    c.execute('DELETE FROM scan_folders WHERE account=? AND folder=?', (aid, row[0]))
                    c.execute('DELETE FROM folder_failures WHERE account=? AND folder=?', (aid, row[0]))
            for name in names:
                if name != 'INBOX':
                    c.execute('INSERT OR IGNORE INTO scan_folders(account,folder,history) VALUES(?,?,?)', (aid, name, int(history)))
            if 'INBOX' not in names:
                c.execute("DELETE FROM scan_progress WHERE account=? AND folder='INBOX'", (aid,))
            if history or not was_inbox:
                c.execute("DELETE FROM scan_progress WHERE account=? AND folder='INBOX'", (aid,))
                c.execute('UPDATE accounts SET validity=NULL,cursor=NULL,history=? WHERE id=?', (int(history), aid))
                c.execute('DELETE FROM scan_failures WHERE account=?', (aid,))
            c.execute("UPDATE accounts SET enabled=1,active=0,rev=rev+1,status='Cartelle salvate · simulazione' WHERE id=?", (aid,))
            c.execute('DELETE FROM account_retry WHERE account=?', (aid,))
        session.pop('folder_selection', None)
        WAKE.set()

    def verify_password(password, cfg):
        return hmac.compare_digest(hashlib.scrypt(password.encode(), salt=bytes.fromhex(cfg['salt']), n=16384, r=8, p=1).hex(), cfg['hash'])

    def totp(secret, counter):
        raw = base64.b32decode(secret, casefold=True)
        digest = hmac.new(raw, struct.pack('>Q', counter), hashlib.sha1).digest()
        offset = digest[-1] & 15
        return f"{(struct.unpack('>I', digest[offset:offset + 4])[0] & 2147483647) % 1000000:06d}"

    def security_value(c, key):
        row = c.execute('SELECT value FROM security WHERE key=?', (key,)).fetchone()
        return (decrypt(row[0]) if key == 'totp' else row[0]) if row else None

    def verify_totp(code, candidate=None, now=None):
        if not re.fullmatch('[0-9]{6}', code):
            return False
        with AUTH_LOCK, db() as c:
            secret = security_value(c, 'totp')
            if candidate is not None and secret is not None:
                return False
            secret = secret or candidate
            if not secret:
                return False
            last = int(security_value(c, 'last_counter') or '-1')
            counter = int((time.time() if now is None else now) // 30)
            for step in (counter, counter - 1, counter + 1):
                if step > last and hmac.compare_digest(totp(secret, step), code):
                    c.execute('INSERT OR REPLACE INTO security VALUES(?,?)', ('totp', encrypt(secret)))
                    c.execute('INSERT OR REPLACE INTO security VALUES(?,?)', ('last_counter', str(step)))
                    return True
        return False

    def update_page(message=''):
        try:
            report = json.loads((UPDATE_ROOT / 'status.json').read_text())
            info = e(report.get('time', '')) + ' · ' + e(report.get('message', ''))
        except (OSError, ValueError):
            info = 'Nessun aggiornamento registrato.'
        if maintenance() or (STATE / 'update-request.json').exists():
            info = 'Aggiornamento in attesa o in corso. Ricaricare la pagina.'
        form = '<p>Versione installata: <strong>' + e(VERSION) + '</strong></p><p class="warning">Carica esclusivamente ZIP da una fonte fidata. Firma facoltativa; il controllo strutturale e il manifest restano automatici. Un pacchetto non firmato può contenere codice non attendibile.</p><p role="status">' + info + '</p><form method="post" action="/updates" enctype="multipart/form-data">' + csrf() + '<label>Pacchetto ZIP<input type="file" name="package" accept=".zip,application/zip" required></label><label>SHA-256 atteso (da fonte fidata)<input name="sha256" maxlength="64" pattern="[0-9a-fA-F]{64}"></label><label class="check"><input type="checkbox" name="trust" value="1"> Autorizzo senza hash atteso (solo fonte fidata)</label><button name="action" value="install">Installa aggiornamento</button></form><hr><h2>Ripristino versioni</h2><p>Rollback precedenti alla 3.0.9 non disponibili: non rispettano la scelta antivirus web. Ripristina solo il software, non il database o i messaggi remoti. I backup dati giornalieri sono separati (mailguardctl backup). Conservate fino a cinque copie software.</p>'
        if bayes_isolated():
            form += '<p>Le versioni precedenti alla separazione Bayes 2.9.2 non sono ripristinabili dalla UI.</p>'
        try:
            versions = json.loads((UPDATE_ROOT / 'releases.json').read_text())
            for v in versions:
                update_version(v)
                if update_version(v) < (3, 0, 9):
                    continue
                form += '<form method="post" action="/updates">' + csrf() + '<input type="hidden" name="version" value="' + e(v) + '"><button name="action" value="rollback">Ripristina ' + e(v) + '</button></form>'
        except (OSError, ValueError, TypeError):
            pass
        form += '<p><a href="/">Torna alla dashboard</a></p>'
        return console_page('Aggiornamenti software', 'Installa un pacchetto nativo o consulta le versioni precedenti.', '<section class="settings-panel">' + form + '</section>', message)

    def multipart(headers, raw):
        content_type = headers.get('Content-Type', '')
        if '\r' in content_type or '\n' in content_type or len(content_type) > 300:
            raise ValueError('Content-Type non valido')
        msg = email.message_from_bytes(('Content-Type: ' + content_type + '\r\nMIME-Version: 1.0\r\n\r\n').encode() + raw, policy=email.policy.default)
        if not msg.is_multipart() or msg.defects:
            raise ValueError('Modulo non valido')
        fields = {}
        package = None
        for part in msg.iter_parts():
            name = part.get_param('name', header='content-disposition')
            if name not in ('csrf', 'sha256', 'trust', 'code', 'action', 'package') or name in fields or (name == 'package' and package is not None) or part.is_multipart() or part.defects:
                raise ValueError('Campo non valido')
            value = part.get_payload(decode=True)
            if name == 'package':
                if not isinstance(value, bytes) or not 1 <= len(value) <= MAX_ZIP:
                    raise ValueError('Dimensione ZIP non valida')
                package = value
            else:
                if len(value) > 256:
                    raise ValueError('Campo troppo lungo')
                fields[name] = [value.decode('utf-8')]
        return (fields, package)

    def enqueue_update(d, package):
        action = field(d, 'action', 20)
        with AUTH_LOCK:
            target = STATE / 'update-request.json'
            if target.exists() or maintenance():
                raise ValueError('Aggiornamento già in corso')
            if action == 'install':
                if package is None:
                    raise ValueError('ZIP mancante')
                sha = hashlib.sha256(package).hexdigest()
                expected = field(d, 'sha256', 64, False).lower()
                if expected and expected != sha:
                    raise ValueError('SHA-256 non corrispondente')
                if not expected and d.get('trust') != ['1']:
                    raise ValueError('Inserisci SHA-256 atteso o conferma la fonte fidata')
                try:
                    parse_update(package, sha, VERSION)
                except (ValueError, zipfile.BadZipFile, SyntaxError, UnicodeError, RuntimeError) as exc:
                    raise ValueError('ZIP o manifest non valido: ' + type(exc).__name__) from None
                request = {'action': 'install', 'zip': base64.b64encode(package).decode(), 'sha256': sha}
            elif action == 'rollback' and package is None:
                v = field(d, 'version', 20, False)
                if not v or update_version(v) < (3, 0, 9):
                    raise ValueError('Rollback precedente alla 3.0.9 non compatibile con antivirus web')
                if bayes_isolated() and (not v or update_version(v) < (2, 9, 2)):
                    raise ValueError('Rollback precedente alla separazione Bayes non consentito')
                request = {'action': 'rollback', **({'version': v} if v else {})}
            else:
                raise ValueError('Azione non valida')
            fd, name = tempfile.mkstemp(prefix='.upload-', dir=STATE)
            try:
                with os.fdopen(fd, 'w') as f:
                    json.dump(request, f)
                    f.flush()
                    os.fsync(f.fileno())
                os.replace(name, target)
                dfd = os.open(STATE, os.O_RDONLY | os.O_DIRECTORY)
                try:
                    os.fsync(dfd)
                finally:
                    os.close(dfd)
            finally:
                with contextlib.suppress(FileNotFoundError):
                    os.unlink(name)

    def new_session(stage):
        now = time.monotonic()
        sid = secrets.token_urlsafe(32)
        with AUTH_LOCK:
            for key, v in list(SESSIONS.items()):
                if v['expires'] <= now or now - v['seen'] > 1800:
                    SESSIONS.pop(key, None)
            same = [k for k, v in SESSIONS.items() if (v['stage'] == 'ok') == (stage == 'ok')]
            if len(same) >= 128:
                SESSIONS.pop(min(same, key=lambda k: SESSIONS[k]['seen']))
            SESSIONS[sid] = {'stage': stage, 'csrf': secrets.token_urlsafe(32), 'expires': now + (28800 if stage == 'ok' else 600), 'seen': now}
            return (sid, SESSIONS[sid])

    def auth_page(title, body, message=''):
        return ('<!doctype html><html lang="it"><head><meta charset="utf-8"><meta name="viewport" content="width=device-width,initial-scale=1"><title>' + e(title) + ' · MailGuard</title><style>' + CSS + '</style></head><body><main><section class="login"><div class="brand"><span class="mark">✓</span><div>MailGuard<small style="color:#52667c">IPTM · ACCESSO PROTETTO</small></div></div><h1>' + e(title) + '</h1>' + ('<p role="alert" class="warning">' + e(message) + '</p>' if message else '') + body + '</section></main></body></html>').encode()

    def login_page(message=''):
        try:
            if json.loads(WEB.read_text()).get('scheme') == 'http':
                message = (message + ' · ' if message else '') + 'HTTP non cifrato: utilizzare solo una rete amministrativa fidata o WireGuard.'
        except (OSError, ValueError):
            pass
        return auth_page('Accedi al pannello', '<p>Amministra la protezione delle tue caselle.</p><form method="post" action="/login">' + csrf() + '<label>Utente<input name="username" value="admin" autocomplete="username" required></label><label>Password<input name="password" type="password" autocomplete="current-password" maxlength="256" required></label><button>Accedi</button></form>', message)

    def otp_page(session, message=''):
        body = ''
        if session['stage'] == 'enroll':
            secret = session['candidate']
            uri = 'otpauth://totp/IPTM%20MailGuard:admin?secret=' + secret + '&issuer=IPTM%20MailGuard&digits=6&period=30'
            try:
                import qrcode, qrcode.image.svg
                img = qrcode.make(uri, image_factory=qrcode.image.svg.SvgPathImage)
                buf = io.BytesIO()
                img.save(buf)
                body = '<img class="qr" alt="QR per configurare il secondo fattore" src="data:image/svg+xml;base64,' + base64.b64encode(buf.getvalue()).decode() + '">'
            except ImportError:
                pass
            body = '<p>Scansiona il QR con la tua app Authenticator, oppure inserisci manualmente questa chiave (TOTP, 6 cifre, 30 secondi).</p>' + body + '<code class="secret">' + e(secret) + '</code><p>Conferma con un codice per completare l’attivazione.</p>'
        else:
            body = '<p>Inserisci il codice temporaneo generato dalla tua app Authenticator.</p>'
        return auth_page('Configura il secondo fattore' if session['stage'] == 'enroll' else 'Verifica a due fattori', body + '<form method="post" action="/otp">' + csrf() + '<label>Codice a 6 cifre<input name="code" inputmode="numeric" autocomplete="one-time-code" pattern="[0-9]{6}" maxlength="6" required></label><button>Verifica</button></form>', message)

    def safe_location_v324(value):
        if not isinstance(value,str) or not 1<=len(value)<=2048 or not value.isascii():
            raise ValueError('Destinazione HTTP non valida')
        if any(ord(ch)<33 or ord(ch)==127 or ch in '\\#' for ch in value):
            raise ValueError('Destinazione HTTP non valida')
        path,sep,query=value.partition('?')
        if path not in ('/','/folders','/optimization','/operations','/policies','/maintenance','/analyzer','/notifications','/antivirus','/diagnostics','/quarantine'):
            raise ValueError('Destinazione HTTP non valida')
        # Re-encode the query rather than putting raw request text in a header.
        return path+('?' + urllib.parse.urlencode(urllib.parse.parse_qsl(query,keep_blank_values=True,max_num_fields=16)) if sep else '')

    def safe_session_cookie_v324(value):
        if not isinstance(value,str) or len(value)>256 or any(ch not in 'ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789-_' for ch in value):
            raise ValueError('Cookie non valido')
        return value

    class Handler(BaseHTTPRequestHandler):
        server_version = 'MailGuard'
        sys_version = ''
        protocol_version = 'HTTP/1.0'

        def setup(self):
            super().setup()
            self.connection.settimeout(10)

        def log_message(self, *args):
            pass

        def handle_one_request(self):
            try:
                with SocketDeadline(self.connection, 15):
                    self.raw_requestline = self.rfile.readline(65537)
                    if len(self.raw_requestline) > 65536:
                        self.requestline = self.request_version = self.command = ''
                        self.send_error(HTTPStatus.REQUEST_URI_TOO_LONG)
                        return
                    if not self.raw_requestline:
                        self.close_connection = True
                        return
                    if not self.parse_request():
                        return
                    tokens = self.raw_requestline.decode('iso-8859-1').split()
                    if len(tokens) != 3:
                        self.reply(400, b'Richiesta non valida')
                        return
                    invalid = request_shape(self.headers, self.command, tokens[1])
                    if invalid:
                        self.reply(invalid, b'Framing o destinazione non valida')
                        return
                method = getattr(self, 'do_' + self.command, None)
                if method is None:
                    self.send_error(HTTPStatus.NOT_IMPLEMENTED)
                    return
                marker = REQUEST_HOST.set(self.headers.get('Host', '').lower() if self.valid_host() else None)
                try:
                    method()
                    self.wfile.flush()
                finally:
                    REQUEST_HOST.reset(marker)
            except (TimeoutError, ConnectionError):
                self.close_connection = True

        def read_request_body(self, n):
            with SocketDeadline(self.connection, 60):
                return self.rfile.read(n)

        def reply(self, code, body=b'', location=None, cookie=None):
            if location is not None: location = safe_location_v324(location)
            if cookie is not None: cookie = safe_session_cookie_v324(cookie)
            self.send_response(code)
            if location:
                self.send_header('Location', urllib.parse.quote(location, safe='/?=&%+').replace('\r','').replace('\n',''))
            if cookie is not None:
                secure = self.server.web.get('scheme', 'https') == 'https'
                self.send_header('Set-Cookie', ('__Host-mailguard=' if secure else 'mailguard-http=') + cookie.replace('\r','').replace('\n','') + '; Path=/; ' + ('Secure; ' if secure else '') + 'HttpOnly; SameSite=Lax' + ('; Max-Age=0' if not cookie else ''))
            for k, v in {'Content-Type': 'text/html; charset=utf-8', 'Cache-Control': 'no-store', 'X-Content-Type-Options': 'nosniff', 'X-Frame-Options': 'DENY', 'Referrer-Policy': 'same-origin', 'Content-Security-Policy': "default-src 'none'; img-src data:; style-src 'unsafe-inline'; script-src 'sha256-QzjGcEYpNb51eEB1vFJMMuOHpsh8HHxbVQ+ZQHR38R0='; form-action 'self'; base-uri 'none'; frame-ancestors 'none'", 'Content-Length': str(len(body))}.items():
                self.send_header(k, v)
            self.end_headers()
            self.wfile.write(body)

        def csv_reply(self, body):
            self.send_response(200)
            for k, v in {'Content-Type': 'text/csv; charset=utf-8', 'Content-Disposition': 'attachment; filename=mailguard-report.csv', 'Cache-Control': 'no-store', 'X-Content-Type-Options': 'nosniff', 'X-Frame-Options': 'DENY', 'Content-Security-Policy': "default-src 'none'; frame-ancestors 'none'", 'Referrer-Policy': 'same-origin', 'Content-Length': str(len(body))}.items():
                self.send_header(k, v)
            self.end_headers()
            self.wfile.write(body)

        def valid_host(self):
            if not self.path.startswith('/') or self.path.startswith('//'):
                return False
            return len(self.headers.get_all('Host', [])) == 1 and self.headers.get('Host', '').lower() in self.server.web['hosts']

        def valid_origin(self):
            if not self.valid_host():
                return False
            for name in ('Host', 'Origin', 'Referer', 'Sec-Fetch-Site'):
                if len(self.headers.get_all(name, [])) > 1:
                    return False
            expected = self.server.web.get('scheme', 'https') + '://' + self.headers['Host'].lower()
            origin = self.headers.get('Origin')
            site = self.headers.get('Sec-Fetch-Site')
            if site is not None and site != 'same-origin':
                return False
            if origin not in (None, 'null') and origin != expected:
                return False
            referer = self.headers.get('Referer')
            if referer is not None:
                try:
                    url = urllib.parse.urlsplit(referer)
                    if url.username or url.password or url.scheme + '://' + url.netloc.lower() != expected:
                        return False
                except ValueError:
                    return False
            return True

        def session(self):
            try:
                name = '__Host-mailguard' if self.server.web.get('scheme', 'https') == 'https' else 'mailguard-http'
                headers = self.headers.get_all('Cookie', [])
                if len(headers) != 1 or len(re.findall('(?:^|;)[ \\t]*' + re.escape(name) + '=', headers[0])) != 1:
                    return (None, None)
                cookies = http.cookies.SimpleCookie(headers[0])
                sid = cookies[name].value
            except (KeyError, http.cookies.CookieError):
                return (None, None)
            now = time.monotonic()
            with AUTH_LOCK:
                s = SESSIONS.get(sid)
                if not s or s['expires'] <= now or now - s['seen'] > 1800:
                    SESSIONS.pop(sid, None)
                    return (None, None)
                s['seen'] = now
                CSRF.set(s['csrf'])
                return (sid, s)

        def replace_session(self, old, stage):
            with AUTH_LOCK:
                SESSIONS.pop(old, None)
                sid, s = new_session(stage)
                CSRF.set(s['csrf'])
                return (sid, s)

        def limited(self, sid):
            peer = str(self.client_address[0])
            wall = int(time.time())
            token = secrets.token_hex(16)
            key = hashlib.sha256(sid.encode()).hexdigest()
            with AUTH_LOCK, db() as c:
                c.execute('DELETE FROM auth_attempts_v310 WHERE created<? OR created>?', (wall - 60, wall + 60))
                if c.execute('SELECT COUNT(*) FROM auth_attempts_v310 WHERE session=?', (key,)).fetchone()[0] >= 8:
                    return None
                if c.execute('SELECT COUNT(*) FROM auth_attempts_v310 WHERE peer=?', (peer,)).fetchone()[0] >= 48:
                    return None
                if c.execute('SELECT COUNT(*) FROM auth_attempts_v310').fetchone()[0] >= 96:
                    return None
                c.execute('INSERT INTO auth_attempts_v310 VALUES(?,?,?,?)', (token, peer, key, wall))
                return token

        def do_GET(self):
            if self.path == '/health-backup-local' and self.headers.get_all('Host', []) == ['127.0.0.1:8787'] and (self.client_address[0] == '127.0.0.1'):
                acquired = LOCK.acquire(False) if BACKUP_GUARD.exists() and ACCOUNT_LEASES.idle() and TOKEN_REFRESH_LEASES.idle() else False
                if acquired:
                    LOCK.release()
                self.reply(200 if acquired else 503, b'BACKUP READY' if acquired else b'BACKUP BUSY')
                return
            if self.path == '/health-worker-local' and self.headers.get_all('Host', []) == ['127.0.0.1:8787'] and (self.client_address[0] == '127.0.0.1'):
                alive = worker_is_healthy()
                self.reply(200 if alive else 503, b'WORKER OK' if alive else b'WORKER STALE')
                return
            if self.path == '/health-local' and self.headers.get_all('Host', []) == ['127.0.0.1:8787'] and (self.client_address[0] == '127.0.0.1'):
                self.reply(200, ('MAILGUARD ' + VERSION).encode())
                return
            if not self.valid_host():
                self.reply(403, b'Host non consentito')
                return
            REQUEST_HOST_V317.set(self.headers.get('Host','').lower())
            sid, s = self.session()
            if not s:
                sid, s = new_session('login')
                CSRF.set(s['csrf'])
                self.reply(200, login_page(), cookie=sid)
                return
            if s['stage'] != 'ok':
                if s['stage'] != 'login':
                    sid, s = self.replace_session(sid, 'login')
                    self.reply(200, login_page(), cookie=sid)
                    return
                self.reply(200, login_page())
                return
            if self.path.partition('?')[0] in PROFESSIONAL_ROUTES:
                try:
                    path = self.path.partition('?')[0]
                    query = urllib.parse.parse_qs(urllib.parse.urlsplit(self.path).query, max_num_fields=4)
                    if path == '/reports.csv':
                        self.csv_reply(report_csv(query))
                        return
                    self.reply(200, professional_route(path, query, s.pop('professional_notice', '')))
                    return
                except (ValueError, TypeError, sqlite3.Error):
                    self.reply(400, console_page('Richiesta non valida', 'Verifica i filtri.', '<p><a href="/professional">Centro Professional</a></p>'))
                    return
            if self.path == '/':
                self.reply(200, page(s.pop('accounts_notice', ''), session=s))
                return
            if self.path.partition('?')[0] == '/wizard':
                self.reply(200, wizard_screen(s))
                return
            if self.path.partition('?')[0] == '/folders':
                try:
                    query = urllib.parse.parse_qs(urllib.parse.urlsplit(self.path).query, max_num_fields=2)
                    self.reply(200, folders_page(s, int(field(query, 'id', 20))))
                except AccountBusy:
                    self.reply(409, console_page('Casella occupata', 'Il ciclo IMAP della casella è in corso. Riprova tra poco.', '<p><a href="/">Dashboard</a></p>'))
                except Exception:
                    self.reply(400, auth_page('Cartelle', '<p>Impossibile leggere le cartelle IMAP. Controlla la connessione o riprova.</p><p><a href="/">Dashboard</a></p>'))
                return
            if self.path.partition('?')[0] == '/training/preview':
                try:
                    self.reply(200, training_preview(s, urllib.parse.parse_qs(urllib.parse.urlsplit(self.path).query, max_num_fields=1)))
                except Exception:
                    self.reply(400, console_page('Anteprima', 'Messaggio non disponibile o identità cambiata.', '<p><a href="/training">Riapri casella</a></p>'))
                return
            if self.path.partition('?')[0] == '/training':
                try:
                    self.reply(200, training_page(s, urllib.parse.parse_qs(urllib.parse.urlsplit(self.path).query, max_num_fields=3)))
                except AccountBusy:
                    self.reply(409, console_page('Casella occupata', 'Il ciclo IMAP della casella è in corso. Riprova tra poco.', '<p><a href="/training">Riapri casella</a></p>'))
                except Exception:
                    self.reply(400, console_page('Addestramento', 'Impossibile leggere la casella. Verifica IMAP, memoria e autorizzazioni.', '<p><a href="/training">Riprova</a></p>'))
                return
            if self.path.partition('?')[0] == '/diagnostics':
                try:
                    q = urllib.parse.parse_qs(urllib.parse.urlsplit(self.path).query, max_num_fields=2)
                    self.reply(200, diagnostics_page(q.get('live') == ['1'], diagnostic_page_number(q)))
                except (ValueError, TypeError):
                    self.reply(400, console_page('Diagnostica', 'Pagina non valida.', '<p><a href="/diagnostics">Riprova</a></p>'))
                return
            if self.path.partition('?')[0] in ('/activity', '/operations'):
                try:
                    q = urllib.parse.parse_qs(urllib.parse.urlsplit(self.path).query, max_num_fields=4)
                    self.reply(200, activity_page(q) if self.path.partition('?')[0] == '/activity' else operations_page(query=q))
                except (ValueError, TypeError):
                    self.reply(400, console_page('Filtro non valido', 'Riapri la pagina e controlla i filtri.', '<p><a href="/activity">Registro attività</a> · <a href="/operations">Operazioni</a></p>'))
                return
            if self.path == '/updates':
                self.reply(200, update_page())
                return
            if self.path.partition('?')[0] == '/optimization':
                self.reply(200, optimization_page(s.pop('optimization_notice', '')))
                return
            if self.path == '/quarantine' or self.path.startswith('/quarantine?'):
                try:
                    self.reply(200, quarantine_page(s.pop('quarantine_notice', ''), query=urllib.parse.parse_qs(urllib.parse.urlsplit(self.path).query, max_num_fields=7), session=s))
                except ValueError:
                    self.reply(400, quarantine_page('Filtro non valido'))
                return
            if self.path == '/oauth':
                self.reply(200, oauth_page(self.server.web, self.headers['Host']))
                return
            if self.path.startswith('/oauth/callback?'):
                try:
                    with OAUTH_LOCK:
                        ident = oauth_callback(s, urllib.parse.parse_qs(urllib.parse.urlsplit(self.path).query, max_num_fields=12))
                    self.reply(303, location='/folders?id=' + str(ident) if ident else '/')
                except Exception:
                    self.reply(400, oauth_page(self.server.web, self.headers['Host'], 'Autorizzazione non completata. Verificare client, consenso e URL di ritorno.'))
                return
            if self.path == '/security':
                self.reply(200, console_page('Sicurezza', 'Accesso amministrativo e sessioni.', '<section class="settings-panel"><p>Accesso amministrativo con nome utente e password. Il secondo fattore del pannello è disattivato; i provider di posta possono ancora richiederlo.</p><p>Sessione con scadenza dopo 30 minuti di inattività o 8 ore. Usa HTTP soltanto su una rete amministrativa fidata o tramite WireGuard.</p><p><a href="/">Torna alla dashboard</a></p><form method="post" action="/logout">' + csrf() + '<button>Esci in sicurezza</button></form></section>'))
                return
            self.reply(404)

        def do_POST(self):
            if self.headers.get('Transfer-Encoding') or len(self.headers.get_all('Content-Length', [])) != 1:
                self.reply(400, b'Framing non valido')
                return
            if not self.valid_origin():
                self.reply(403, auth_page('Richiesta non consentita', '<p>Apri nuovamente il pannello dal suo indirizzo originale.</p><p><a href="/">Torna all’accesso</a></p>'))
                return
            REQUEST_HOST_V317.set(self.headers.get('Host','').lower())
            sid, s = self.session()
            if not s:
                self.reply(403, b'Sessione scaduta: ricaricare la pagina')
                return
            try:
                length = self.headers.get('Content-Length', '')
                if not re.fullmatch('[0-9]{1,9}', length):
                    raise ValueError('Lunghezza non valida')
                n = int(length)
                package = None
                if self.path == '/analyzer' and s['stage'] == 'ok' and (self.headers.get_content_type() == 'multipart/form-data'):
                    if not 0 < n <= MAX_EML + 8192:
                        raise ValueError('EML troppo grande')
                    body = self.read_request_body(n)
                    if len(body) != n:
                        raise ValueError('Richiesta incompleta')
                    d, package = eml_form(self.headers, body)
                elif self.path == '/updates' and s['stage'] == 'ok' and (self.headers.get_content_type() == 'multipart/form-data'):
                    if not 0 < n <= MAX_ZIP + 16384:
                        raise ValueError('Richiesta troppo grande')
                    body = self.read_request_body(n)
                    if len(body) != n:
                        raise ValueError('Richiesta incompleta')
                    d, package = multipart(self.headers, body)
                else:
                    if not 0 < n <= 32768 or self.headers.get_content_type() != 'application/x-www-form-urlencoded':
                        raise ValueError('Richiesta non valida')
                    body = self.read_request_body(n)
                    if len(body) != n:
                        raise ValueError('Richiesta incompleta')
                    d = parse_form(body)
                if any((len(v) != 1 for v in d.values())):
                    raise ValueError('Campi duplicati')
                if not hmac.compare_digest(d.get('csrf', [''])[0].encode('utf-8'), s['csrf'].encode('ascii')):
                    self.reply(403, b'Sessione non valida')
                    return
                if self.path == '/login' and s['stage'] == 'login':
                    attempt = self.limited(sid)
                    if attempt is None:
                        self.reply(429, login_page('Troppi tentativi. Riprova tra un minuto.'))
                        return
                    if field(d, 'username', 80) != 'admin' or not verify_password(field(d, 'password', 256), self.server.cfg):
                        self.reply(401, login_page('Credenziali non valide.'))
                        return
                    with AUTH_LOCK, db() as c:
                        c.execute('DELETE FROM auth_attempts_v310 WHERE token=?', (attempt,))
                    sid, s = self.replace_session(sid, 'ok')
                    self.reply(303, location='/', cookie=sid)
                    return
                if s['stage'] != 'ok':
                    self.reply(403, b'Autenticazione richiesta')
                    return
                if BACKUP_GUARD.exists() and self.path != '/logout':
                    self.reply(503, b'Backup coordinato in corso: riprovare al termine')
                    return
                if self.path in ('/policies', '/maintenance', '/analyzer', '/notifications', '/antivirus'):
                    if self.path == '/analyzer':
                        self.reply(200, analyzer_result(d, package))
                        return
                    s['professional_notice'] = professional_action(self.path, d)
                    self.reply(303, location=self.path)
                    return
                if self.path == '/folders':
                    folders_save(s, d)
                    self.reply(303, location='/')
                    return
                if self.path == '/wizard':
                    if maintenance() or (STATE / 'update-request.json').exists():
                        raise ValueError('Aggiornamento in corso')
                    if not WIZARD_LOCK.acquire(False):
                        raise ValueError('Configurazione in corso, riprova.')
                    try:
                        result = wizard_action(s, d, self.server.web, self.headers['Host'])
                    finally:
                        WIZARD_LOCK.release()
                    self.reply(200, result)
                    return
                if self.path == '/oauth':
                    if maintenance():
                        raise ValueError('Aggiornamento in corso')
                    with OAUTH_LOCK:
                        result = oauth_action(s, d, self.server.web, self.headers['Host'])
                    self.reply(200, result)
                    return
                if self.path == '/optimization':
                    optimization_save(d, require_revision=True)
                    s['optimization_notice'] = 'Configurazione salvata. Gli spostamenti automatici sono sospesi per la casella modificata.'
                    self.reply(303, location='/optimization')
                    return
                if self.path == '/accounts/bulk':
                    s['accounts_notice'] = accounts_bulk(s, d)
                    self.reply(303, location='/')
                    return
                if self.path == '/training':
                    training_submit(s, d)
                    self.reply(303, location='/operations')
                    return
                if self.path == '/quarantine/bulk':
                    target = s.get('quarantine_view', {}).get('return_url', '/quarantine')
                    quarantine_bulk(s, d)
                    self.reply(303, location=target)
                    return
                if self.path == '/diagnostics':
                    result = diagnostic_action(d)
                    if d.get('action') == ['reconcile-move']:
                        s['professional_notice'] = result
                        self.reply(303, location='/notifications')
                        return
                    self.reply(303, location='/diagnostics')
                    return
                if self.path == '/operations':
                    action = field(d, 'action', 20)
                    if action in ('pause', 'resume'):
                        if maintenance() or (STATE / 'update-request.json').exists():
                            raise ValueError('Aggiornamento in corso')
                        with db() as c:
                            c.execute("INSERT OR REPLACE INTO engine_settings VALUES('manual_paused_v317',?)", ('1' if action == 'pause' else '0',))
                        self.reply(303, location='/operations')
                        return
                    if field(d, 'action', 20) != 'cancel' or d.get('confirm') != ['1']:
                        raise ValueError('Conferma richiesta')
                    with LOCK, db() as c:
                        c.execute("UPDATE manual_tasks SET state='Annullato',result='Annullato dall’amministratore' WHERE state='In attesa'")
                    self.reply(303, location='/operations')
                    return
                if self.path == '/quarantine':
                    with db() as c:
                        if c.execute("SELECT 1 FROM manual_tasks WHERE state IN ('In attesa','In corso') LIMIT 1").fetchone():
                            raise ValueError('Lotto in corso: verifica Operazioni')
                    result = quarantine_action(d, require_identity=True)
                    with db() as c:
                        admin_event(c, 'quarantine_' + field(d, 'action', 20), None)
                    s['quarantine_notice'] = result
                    self.reply(303, location='/quarantine?kind=all')
                    return
                if self.path == '/updates':
                    enqueue_update(d, package)
                    self.reply(200, update_page('Richiesta acquisita. Il servizio si riavvierà dopo la verifica.'))
                    return
                if self.path == '/logout':
                    with AUTH_LOCK:
                        SESSIONS.pop(sid, None)
                    self.reply(303, location='/', cookie='')
                    return
                if self.path != '/':
                    self.reply(404)
                    return
                if maintenance() or (STATE / 'update-request.json').exists():
                    raise ValueError('Aggiornamento in corso')
                if d.get('action') == ['add']:
                    raise ValueError('Usa il wizard per aggiungere una casella.')
                if d.get('action') == ['detect_junk']:
                    s['accounts_notice'] = discover_account_junk(d)
                    self.reply(303, location='/')
                    return
                mutate(d, require_revision=True)
                with db() as c:
                    admin_event(c, 'account_' + field(d, 'action', 20), safe_aid(d))
                self.reply(303, location='/')
            except (ValueError, sqlite3.IntegrityError) as exc:
                msg = 'Operazione rifiutata. ' + ('Formato dati non valido.' if isinstance(exc, (UnicodeError, json.JSONDecodeError)) else str(exc) if isinstance(exc, ValueError) else 'Account già presente o dati non validi.')
                self.reply(400, (update_page(msg) if self.path == '/updates' else console_page('Operazione non completata', 'Riapri la pagina e ripeti la selezione.', '<p><a href="/">Dashboard</a> · <a href="/training">Addestramento</a> · <a href="/quarantine">Quarantena</a> · <a href="/operations">Operazioni</a></p>', msg) if self.path in ('/training', '/quarantine/bulk', '/operations', '/accounts/bulk', '/diagnostics') else quarantine_page(msg) if self.path == '/quarantine' else optimization_page(msg) if self.path == '/optimization' else console_page('Operazione non completata', 'Controlla i dati e riprova.', '<p><a href="/professional">Centro Professional</a></p>', msg) if self.path in PROFESSIONAL_ROUTES else wizard_screen(s, msg) if self.path == '/wizard' else oauth_page(self.server.web, self.headers['Host'], msg) if self.path == '/oauth' else page(msg)) if s['stage'] == 'ok' else auth_page('Richiesta non valida', '<p><a href="/">Riprova</a></p>', msg))
            except Exception:
                if self.path == '/quarantine' and s['stage'] == 'ok':
                    self.reply(400, quarantine_page('Operazione non completata. Verifica lo stato e l’apprendimento eventualmente già registrato; se lo spostamento è incerto controlla il client di posta.', {'kind': ['all']}))
                else:
                    self.reply(500, b'Errore interno')

    class Server(ThreadingHTTPServer):
        daemon_threads = True
        request_queue_size = 8

        def __init__(self, *args, **kwargs):
            self.slots = threading.BoundedSemaphore(4)
            super().__init__(*args, **kwargs)

        def process_request(self, request, address):
            if not self.slots.acquire(False):
                self.shutdown_request(request)
                return
            try:
                super().process_request(request, address)
            except BaseException:
                self.slots.release()
                raise

        def process_request_thread(self, *args):
            try:
                super().process_request_thread(*args)
            finally:
                self.slots.release()

    def copyuid(client, source):
        try:
            _, values = client.response('COPYUID')
            if not isinstance(values, (list, tuple)):
                return None
            found = set()
            for v in values:
                if v is None:
                    continue
                if not isinstance(v, bytes):
                    return None
                m = re.fullmatch(rb'([1-9][0-9]{0,9}) +([1-9][0-9]{0,9})(?::([1-9][0-9]{0,9}))? +([1-9][0-9]{0,9})(?::([1-9][0-9]{0,9}))?', v.strip())
                if not m:
                    return None
                a,b,c,d,e = [int(x) if x else None for x in m.groups()]
                if b != source or c not in (None,b) or e not in (None,d) or any(x is not None and x > 4294967295 for x in (a,b,c,d,e)):
                    return None
                found.add((a,d))
            return next(iter(found)) if len(found)==1 else None
        except (AttributeError, TypeError, ValueError):
            return None

    def mg316_gmail_id(client, uid):
        try:
            data = ok(client.uid('FETCH', str(uid), '(UID X-GM-MSGID)'))
            check_uid(data, uid)
            ids = [int(m.group(1)) for item in data if isinstance(item, bytes) for m in re.finditer(rb'\bX-GM-MSGID\s+([0-9]{1,20})\b', item, re.I)]
            return ids[0] if len(ids)==1 and 0<ids[0]<2**64 else None
        except imaplib.IMAP4.abort:
            raise
        except (ValueError, RuntimeError, imaplib.IMAP4.error):
            return None

    def mg316_gmail_destination(client, msgid, target_validity):
        if not msgid:
            return None
        try:
            ok(client.select('INBOX', readonly=True))
            if response_int(client,'UIDVALIDITY') != target_validity:
                return None
            data = ok(client.uid('SEARCH',None,'X-GM-MSGID',str(msgid)))
            if len(data)!=1 or not isinstance(data[0],bytes) or not re.fullmatch(rb'[1-9][0-9]{0,9}',data[0].strip()):
                return None
            uid=int(data[0])
            if not 0<uid<=4294967295 or mg316_gmail_id(client,uid)!=msgid:
                return None
            return (target_validity,uid)
        except (ValueError, RuntimeError, OSError, imaplib.IMAP4.error):
            return None
    SCAN_POOL = collections.OrderedDict()
    SCAN_POOL_LOCK = threading.Lock()
    POOL_IDLE = 120
    POOL_AGE = 900
    POOL_MAX = 8

    def close_scan_connection(client):
        try:
            client.shutdown()
        except Exception:
            with contextlib.suppress(Exception):
                client.logout()

    def prune_scan_pool(enabled=None, force=False):
        now = time.monotonic()
        closed = []
        with SCAN_POOL_LOCK:
            for key, (client, created, used) in list(SCAN_POOL.items()):
                if force or (enabled is not None and key not in enabled) or now - used > POOL_IDLE or (now - created > POOL_AGE):
                    SCAN_POOL.pop(key, None)
                    closed.append(client)
        for client in closed:
            close_scan_connection(client)

    def restore_pool_key_v317(before, fresh, qstate, uncertain):
        if uncertain or not fresh or qstate != 'Ripristinato':
            return None
        if fresh['rev'] != before['rev'] + 1 or fresh['status'] not in ('Ripristino verificato: filtro precedente ripristinato', 'Ripristino quarantena: filtro sospeso'):
            return None
        if (fresh['enabled'], fresh['active']) not in ((before['enabled'], before['active']), (0, 0)):
            return None
        allowed = {'rev','status','enabled','active'}
        if set(before) != set(fresh.keys()) or any(before[k] != fresh[k] for k in before if k not in allowed):
            return None
        return scan_pool_key(fresh)

    def scan_pool_key(a):
        return (str(STATE), a['id'], a['rev'], a['host'], a['username'], a['auth'])

    def mailbox(a, access=None):
        return authenticated_mailbox(a, access)

    @contextlib.contextmanager
    def authenticated_mailbox(a, access=None, dedicated_idle=False):
        lease = contextlib.nullcontext() if dedicated_idle else ACCOUNT_LEASES.hold(account_key(a))
        with lease, _authenticated_mailbox(a, access, dedicated_idle) as client:
            yield client

    @contextlib.contextmanager
    def _authenticated_mailbox(a, access=None, dedicated_idle=False):
        pooled = (SCAN_CONTEXT.get() or MANUAL_POOL.get()) and access is None and (not dedicated_idle)
        restore_id = MANUAL_RESTORE_ID_V317.get()
        restore_before = dict(a) if pooled and restore_id else None
        key = scan_pool_key(a) if pooled else None
        client = None
        created = time.monotonic()
        reusable = False
        if pooled:
            prune_scan_pool()
            with SCAN_POOL_LOCK:
                entry = SCAN_POOL.pop(key, None)
            if entry:
                client, created, _ = entry
                perf_add(imap_reused=1)
        try:
            if client is None:
                a = dict(a)
                a['secret'] = decrypt(a['secret'])
                a['client_secret'] = decrypt(a['client_secret'])
                if a['auth'] != 'password' and access is None:
                    access = token(a)
                client = BoundedIMAP(a['host'], 993, ssl_context=TLS, timeout=25)
                if a['auth'] == 'password':
                    try:
                        ok(client.login(quote(a['username']), a['secret']))
                    except imaplib.IMAP4.abort:
                        raise
                    except (imaplib.IMAP4.error, RuntimeError) as exc:
                        raise IMAPAuthError() from exc
                else:
                    data = ('user=' + a['username'] + '\x01auth=Bearer ' + access + '\x01\x01').encode()
                    sent = False

                    def cb(_):
                        nonlocal sent
                        if sent:
                            return b''
                        sent = True
                        return data
                    try:
                        ok(client.authenticate('XOAUTH2', cb))
                    except imaplib.IMAP4.abort:
                        invalidate_token(a)
                        raise
                    except (imaplib.IMAP4.error, RuntimeError) as exc:
                        invalidate_token(a)
                        raise IMAPAuthError() from exc
                    except Exception:
                        invalidate_token(a)
                        raise
                if pooled:
                    perf_add(imap_opened=1)
            yield client
            reusable = True
        finally:
            if client is not None:
                if pooled:
                    if reusable and restore_before is not None:
                        try:
                            with db() as db317:
                                fresh = db317.execute('SELECT * FROM accounts WHERE id=?', (restore_before['id'],)).fetchone()
                                q317 = db317.execute('SELECT state FROM quarantine WHERE id=? AND account=?', (restore_id, restore_before['id'])).fetchone()
                                uncertain = move_blocked(db317, restore_before['id']) or bool(db317.execute('SELECT 1 FROM learn_intent WHERE account=? LIMIT 1', (restore_before['id'],)).fetchone()) or bool(db317.execute('SELECT 1 FROM professional_learn_uncertain WHERE account=? LIMIT 1', (restore_before['id'],)).fetchone())
                            new_key = restore_pool_key_v317(restore_before, fresh, q317[0] if q317 else None, uncertain)
                            if new_key is None:
                                reusable = False
                            else:
                                key = new_key
                        except (ValueError, KeyError, TypeError, sqlite3.Error):
                            reusable = False
                    if reusable and (not maintenance()) and (time.monotonic() - created < POOL_AGE):
                        closed = []
                        with SCAN_POOL_LOCK:
                            prior = SCAN_POOL.pop(key, None)
                            if prior:
                                closed.append(prior[0])
                            SCAN_POOL[key] = (client, created, time.monotonic())
                            while len(SCAN_POOL) > POOL_MAX:
                                _, entry = SCAN_POOL.popitem(last=False)
                                closed.append(entry[0])
                        for old in closed:
                            close_scan_connection(old)
                    else:
                        close_scan_connection(client)
                elif dedicated_idle:
                    with contextlib.suppress(Exception):
                        client.shutdown()
                    with contextlib.suppress(Exception):
                        client.sock.close()
                else:
                    with contextlib.suppress(Exception):
                        client.logout()

    def remember_sample(c, account, folder, validity, uid, score, raw, state, details=None):
        c.execute('INSERT OR IGNORE INTO quarantine(account,folder,validity,uid,score,state) VALUES(?,?,?,?,?,?)', (account, folder, validity, uid, score, state))
        ident = c.execute('SELECT id FROM quarantine WHERE account=? AND folder=? AND validity=? AND uid=?', (account, folder, validity, uid)).fetchone()[0]
        if score is not None:
            c.execute('UPDATE quarantine SET score=? WHERE id=? AND state=?', (score, ident, state))
        try:
            msg = email.parser.BytesHeaderParser(policy=email.policy.default).parsebytes(raw)
            title = str(msg.get('Subject', ''))[:300]
            sender = str(msg.get('From', ''))[:300]
            c.execute('INSERT OR IGNORE INTO quarantine_metadata VALUES(?,?,?)', (ident, encrypt(title), encrypt(sender)))
        except (ValueError, TypeError, UnicodeError):
            pass
        if details is not None and c.execute('SELECT state FROM quarantine WHERE id=?', (ident,)).fetchone()[0] == state:
            c.execute('INSERT OR REPLACE INTO message_analysis VALUES(?,?,?,?)', (ident, details['base'], details['adjustment'], json.dumps(details, separators=(',', ':'))))
        if folder != 'INBOX':
            return
        criteria = "account=? AND folder='INBOX' AND state='INBOX' AND trained IS NULL AND (score IS NULL OR score<(SELECT threshold FROM accounts WHERE id=?)) AND NOT EXISTS (SELECT 1 FROM message_analysis ma WHERE ma.id=quarantine.id AND CASE WHEN json_valid(ma.details) THEN json_extract(ma.details,'$.decision') END='move')"
        cutoff = c.execute('SELECT id FROM quarantine WHERE ' + criteria + ' ORDER BY id DESC LIMIT 1 OFFSET 999', (account, account)).fetchone()
        if cutoff:
            c.execute('DELETE FROM quarantine_metadata WHERE id IN (SELECT id FROM quarantine WHERE ' + criteria + ' AND id<?)', (account, account, cutoff[0]))
            c.execute('DELETE FROM quarantine WHERE ' + criteria + ' AND id<?', (account, account, cutoff[0]))
    CONSOLE_ROUTES = {'Quarantena e ripristino': '/quarantine', 'Addestramento antispam': '/training', 'Anteprima messaggio': '/training', 'Operazioni multiple': '/operations', 'Diagnostica e prestazioni': '/diagnostics', 'Registro attività': '/activity', 'Ottimizzazione antispam': '/optimization', 'Cartelle da controllare': '/#accounts', 'Aggiornamenti software': '/updates', 'Collegamento OAuth2': '/oauth', 'Sicurezza': '/security', 'Aggiungi una casella': '/wizard'}

    def console_page(title, description, body, message=''):
        style = CSS + '.console-heading{margin:0 0 16px}.console-heading h1{margin:4px 0}.console-heading p{margin:0}.toolbar{display:flex;flex-wrap:wrap;gap:8px;align-items:center}.toolbar a{color:#075d75}.state{display:inline-block;padding:3px 9px;border-radius:20px;background:#e6edf4;color:#23455f;font-weight:650;font-size:12px}.state-warn{background:#fff0d3;color:#704600}.state-good{background:#dff4e9;color:#095b48}.row-actions{display:flex;flex-wrap:wrap;align-items:center;gap:6px}.row-actions button{margin:0}.row-actions label{margin:6px 0;flex-basis:100%}.qcard{background:white}.qcard h3{overflow-wrap:anywhere}.qcard .muted{margin:6px 0}.qcard form{margin-top:12px}.profile{display:grid;grid-template-columns:repeat(auto-fit,minmax(180px,1fr));gap:10px}.profile div{border:1px solid #dce5ed;border-radius:10px;padding:12px}.bar{height:8px;border-radius:5px;background:#e1eaf1;overflow:hidden}.bar span{display:block;height:100%;background:#087e83}.subnav a{display:inline-block;padding:7px 10px}.filter-form{display:grid;grid-template-columns:repeat(auto-fit,minmax(170px,1fr));gap:8px;align-items:end}textarea{box-sizing:border-box;width:100%;padding:10px;border:1px solid #c5d3df;border-radius:8px;font:inherit;resize:vertical;min-height:84px}.filter-form label{margin:0}.filter-form button{margin:0}.qtable{width:100%;min-width:880px;font-size:13px;line-height:1.35}.qtable th,.qtable td{padding:6px 8px;vertical-align:top}.qtable .qsubject{width:35%;max-width:380px;overflow-wrap:anywhere}.qsubject span,.qsubject strong{display:-webkit-box;-webkit-box-orient:vertical;-webkit-line-clamp:2;overflow:hidden}.qline{display:block}.qtable input[type=checkbox],.qbulk input[type=checkbox]{width:19px;height:19px;vertical-align:middle}.qtable .qdetails{margin:0 0 3px}.qtable .qdetails p{margin:4px 0}.qtable .row-actions{display:block}.qbulk{padding:8px 0}.qbulk label{display:inline-flex;align-items:center;margin:4px 12px 4px 0;gap:6px}.qbulk .toolbar{margin-top:6px}.qdetails{margin-top:8px}.qdetails summary{cursor:pointer;color:#075d75;font-weight:650}@media(max-width:600px){.row-actions button{width:100%}.filter-form{grid-template-columns:1fr}}'
        return ('<!doctype html><html lang="it"><head><meta charset="utf-8"><meta name="viewport" content="width=device-width,initial-scale=1"><title>' + e(title) + ' · MailGuard</title><style>' + style + '</style></head><body>' + console_nav(CONSOLE_ROUTES.get(title, '')) + '<main id="main" tabindex="-1"><div class="console-heading"><div class="step">Protezione posta</div><h1>' + e(title) + '</h1><p class="muted">' + e(description) + '</p></div>' + ('<p role="status" class="warning">' + e(message) + '</p>' if message else '') + body + '</main><footer>MailGuard · ' + e(VERSION) + '</footer></body></html>').encode()
    PROFILES = {'cautious': 12.0, 'balanced': 8.0, 'sensitive': 5.0}

    def optimization_page(message=''):
        with db() as c:
            accounts = c.execute('SELECT id,label,threshold,online,enabled,active,rev FROM accounts ORDER BY id').fetchall()
            samples = {a['id']: c.execute("SELECT q.score,q.trained,q.state FROM quarantine q JOIN message_analysis ma ON ma.id=q.id WHERE q.account=? AND q.folder='INBOX' AND q.state='INBOX' AND q.score IS NOT NULL AND CASE WHEN json_valid(ma.details) THEN json_extract(ma.details,'$.engine') END='rspamd' ORDER BY q.id DESC LIMIT 1000", (a['id'],)).fetchall() for a in accounts}
            feedback = {a['id']: c.execute("SELECT COUNT(CASE WHEN trained='spam' THEN 1 END),COUNT(CASE WHEN trained='ham' THEN 1 END),COUNT(CASE WHEN state LIKE 'Ripristinato%' THEN 1 END) FROM quarantine WHERE account=?", (a['id'],)).fetchone() for a in accounts}
        body = '<section><h2>Scegli il livello di protezione</h2><p>Rspamd assegna un punteggio a ogni messaggio. Più bassa è la soglia, più sensibile è il filtro. I profili non cambiano le regole del firewall né eliminano messaggi.</p><div class="profile"><div><strong>Prudente · 12</strong><p>Riduce il rischio di falsi positivi.</p></div><div><strong>Bilanciato · 8</strong><p>Impostazione consigliata per iniziare.</p></div><div><strong>Sensibile · 5</strong><p>Più rilevamenti, da provare in simulazione.</p></div></div><p class="muted">Reputazione DNS attiva con i resolver del sistema; le liste possono richiedere condizioni di accesso del fornitore. Le analisi parziali e le cartelle aggiuntive non spostano mai messaggi.</p></section>'
        if not accounts:
            body += '<section><p>Nessuna casella configurata.</p><a class="btn" href="/wizard">Aggiungi casella</a></section>'
        for a in accounts:
            aid = a['id']
            rows = samples[aid]
            n = len(rows)
            trained_spam, trained_ham, restored = feedback[aid]
            body += '<section><div class="account-title"><h2>' + e(a['label']) + '</h2><span class="state">' + ('Filtro attivo' if a['active'] and a['enabled'] else 'Simulazione' if a['enabled'] else 'In pausa') + '</span></div><p>Soglia attuale: <strong>' + e(a['threshold']) + '</strong> · Analisi ' + ('online' if a['online'] else 'locale') + '</p><div class="metrics">' + ''.join(('<div class="metric"><span>' + e(label) + '</span><strong>' + str(value) + '</strong></div>' for label, value in [('Campioni INBOX', n), ('Addestrati spam', trained_spam), ('Addestrati non spam', trained_ham), ('Ripristinati', restored)])) + '</div><h3 style="margin-top:18px">Confronto sui campioni Rspamd (esclusi i punteggi storici)</h3>'
            if n:
                for label, t in [('Prudente', 12), ('Bilanciato', 8), ('Sensibile', 5)]:
                    k = sum((r['score'] >= t for r in rows))
                    ham = sum((r['trained'] == 'ham' and r['score'] >= t for r in rows))
                    body += '<p>' + label + ' (' + str(t) + ') · ' + str(k) + '/' + str(n) + ' sospetti · ' + str(ham) + ' campioni marcati non spam sopra soglia</p><div class="bar" aria-hidden="true"><span style="width:' + str(round(k * 100 / n)) + '%"></span></div>'
            else:
                body += '<p class="muted">Dati insufficienti: avvia una scansione in simulazione.</p>'
            body += '<p class="muted tiny">Stima sui più recenti 1.000 campioni INBOX ancora registrati; non è una misura di precisione, né una previsione sui messaggi futuri. L’apprendimento è separato per casella se è stato applicato l’aggiornamento SSH.</p><form method="post" action="/optimization">' + csrf() + '<input type="hidden" name="id" value="' + str(aid) + '"><input type="hidden" name="revision" value="' + str(a['rev']) + '"><div class="fields"><label>Profilo<select name="profile"><option value="custom">Personalizzato / mantieni soglia</option><option value="cautious">Prudente (12)</option><option value="balanced">Bilanciato (8)</option><option value="sensitive">Sensibile (5)</option></select></label><label>Soglia personalizzata<input name="threshold" type="number" min="5" max="20" step="0.5" value="' + e(a['threshold']) + '" required></label></div><p class="muted">Reputazione DNS attiva per le caselle non istituzionali. Nessun collegamento trovato nei messaggi viene visitato dal connettore.</p><label><input type="checkbox" name="rescan" value="1"> Riesamina anche la posta già presente nelle cartelle selezionate</label><label><input type="checkbox" name="confirm" value="1" required> Confermo il salvataggio e la modalità selezionata</label><label><input type="checkbox" name="keep_active" value="1"> Mantieni la modalità attiva già autorizzata (senza riesame)</label>' + btn('save', 'Salva configurazione') + '</form><p><a href="/quarantine?kind=inbox&amp;account=' + str(aid) + '">Valuta e addestra i campioni INBOX</a> · <a href="/training?id=' + str(aid) + '">Sfoglia la casella e addestra</a></p></section>'
        body += advanced_panel(accounts)
        return console_page('Ottimizzazione antispam', 'Calibra la sensibilità in base ai risultati reali delle tue caselle.', body, message)

    def analysis_details(raw):
        if not raw:
            return '<p class="muted tiny">Motivazioni non registrate: campione precedente o importato.</p>'
        try:
            d = json.loads(raw)
            if not isinstance(d, dict):
                raise ValueError('Dati non validi')
            names = [SIGNALS[x][0] for x in d.get('signals', []) if isinstance(x, str) and x in SIGNALS]
            if not isinstance(d.get('symbols'), list):
                raise ValueError('Dati non validi')
        except (ValueError, TypeError):
            return '<p class="muted tiny">Motivazioni non disponibili.</p>'
        return '<details class="qdetails"><summary>Perché questo punteggio?</summary><p>Motore ' + e('Rspamd' if d.get('engine') == 'rspamd' else 'storico') + ' · ' + e(d.get('base', '—')) + ' · contributo locale ' + e(d.get('adjustment', '—')) + ' · modalità ' + e(d.get('mode', '—')) + ' · azione Rspamd ' + e(d.get('engine_action') or 'non registrata') + ' (informativa)</p><p><strong>Categoria:</strong> ' + e(d.get('category', 'Non classificato')) + '</p><p><strong>Politica:</strong> ' + e(d.get('decision_reason', 'non registrata')) + ' · Antivirus: ' + e(d.get('antivirus', 'non registrato')) + '</p><p>' + e(' · '.join(names) or 'Nessun segnale locale rilevato') + '</p><p class="muted">Riscontri adattivi: ' + e(' · '.join((str(x) for x in d.get('adaptive_evidence', []) if isinstance(x, str))) or 'nessuno registrato') + '</p><p class="muted">Regole del motore: ' + e(', '.join((str(x) for x in d['symbols'])) or 'non disponibili') + '</p><p class="muted tiny">I segnali sono euristici, non prove di phishing o malware.</p></details>'

    def advanced_panel(accounts):
        out = '<section><h2>Protezione multilivello</h2><p>Analisi locale di link, intestazioni e nomi degli allegati. Non vengono aperti i link né eseguiti gli allegati. La lista fidata è informativa, non autorizza automaticamente un mittente: l’indirizzo From può essere contraffatto.</p><p class="muted">La modalità osservazione non cambia il punteggio Rspamd. La modalità adattiva (consigliata) richiede riscontri distinti, usa le campagne già segnalate e aggiunge al massimo 4 punti. La combinata conserva il comportamento precedente. Nessuna modifica automatica delle politiche esistenti. Le cartelle aggiuntive restano in sola lettura.</p></section>'
        for a in accounts:
            with db() as c:
                policy = local_policy(c, a['id'], include_temporary=False)
                rows = c.execute("SELECT ma.details FROM message_analysis ma JOIN quarantine q ON q.id=ma.id WHERE q.account=? AND CASE WHEN json_valid(ma.details) THEN json_extract(ma.details,'$.engine') END='rspamd' ORDER BY q.id DESC LIMIT 1000", (a['id'],)).fetchall()
            counts = {}
            compared = extra = 0
            for row in rows:
                detail = json.loads(row[0])
                for sig in detail.get('signals', []):
                    counts[sig] = counts.get(sig, 0) + 1
                if detail.get('mode') not in ('off', 'adaptive') and 'INCOMPLETE' not in detail.get('signals', []) and ('potential' in detail):
                    compared += 1
                    extra += int(detail['base'] < a['threshold'] <= detail['base'] + detail['potential'])
            summary = ' · '.join((e(SIGNALS[k][0]) + ': ' + str(v) for k, v in sorted(counts.items(), key=lambda x: -x[1])[:8] if k in SIGNALS)) or 'Nessun segnale registrato'
            out += '<section><h3>' + e(a['label']) + ' · regole avanzate</h3><p class="muted">Ultimi ' + str(len(rows)) + ' campioni: ' + summary + '</p><p>Confronto storico della modalità combinata alla soglia attuale: ' + str(extra) + ' su ' + str(compared) + ' campioni passerebbero da sotto soglia a sospetti aggiungendo i segnali locali registrati. Non è una misura dei falsi positivi.</p><form method="post" action="/optimization">' + csrf() + '<input type="hidden" name="id" value="' + str(a['id']) + '"><input type="hidden" name="revision" value="' + str(a['rev']) + '"><label>Modalità<select name="mode">' + ''.join(('<option value="' + v + '"' + (' selected' if v == policy['mode'] else '') + '>' + label + '</option>' for v, label in [('observe', 'Osservazione (solo motivazioni)'), ('enhanced', 'Combinata (punteggio locale + Rspamd)'), ('adaptive', 'Adattiva (consigliata: segnali correlati e campagne)'), ('off', 'Solo Rspamd')])) + '</select></label>'
            for key, label in [('blocked', 'Mittenti e domini a rischio'), ('trusted', 'Mittenti e domini fidati (segnalazione)'), ('protected', 'Domini da proteggere da impersonificazione nel nome')]:
                out += '<label>' + label + '<textarea name="' + key + '" rows="3" maxlength="4000" placeholder="esempio.it">' + e('\n'.join(policy[key])) + '</textarea></label>'
            out += '<p class="muted tiny">Una voce per riga, massimo 50 per lista. Solo corrispondenze esatte; nessun wildcard. I domini protetti sono controllati nel nome visualizzato, non con una verifica DNS.</p><label><input type="checkbox" name="confirm" value="1" required> Confermo il salvataggio; senza l’opzione seguente avvio il riesame in simulazione</label><label><input type="checkbox" name="keep_active" value="1"> Mantieni modalità e cursori (senza riesame storico)</label>' + btn('advanced', 'Salva protezione multilivello') + '</form></section>'
        return out

    def advanced_save(d, require_revision=False):
        if maintenance() or (STATE / 'update-request.json').exists():
            raise ValueError('Aggiornamento in corso')
        if d.get('confirm') != ['1']:
            raise ValueError('Conferma richiesta')
        aid = int(field(d, 'id', 20))
        mode = field(d, 'mode', 16)
        if not 1 <= aid <= 2 ** 63 - 1 or mode not in ('off', 'observe', 'enhanced', 'adaptive'):
            raise ValueError('Configurazione non valida')
        rules = {}
        for key in ('trusted', 'blocked', 'protected'):
            values = d.get(key, [''])
            if len(values) != 1 or any((ord(ch) < 32 and ch not in '\r\n' or ord(ch) == 127 for ch in values[0])):
                raise ValueError('Lista non valida')
            rules[key] = policy_rules(values[0], key == 'protected')
        if set(rules['trusted']) & set(rules['blocked']):
            raise ValueError('Una voce non può essere in entrambe le liste')
        with LOCK, db() as c:
            if maintenance() or (STATE / 'update-request.json').exists():
                raise ValueError('Aggiornamento in corso')
            a = c.execute('SELECT * FROM accounts WHERE id=?', (aid,)).fetchone()
            if not a:
                raise ValueError('Casella non trovata')
            if require_revision and field(d, 'revision', 20) != str(a['rev']):
                raise ValueError('Casella modificata: ricarica la pagina')
            keep = bool(checkbox_value(d, 'keep_active'))
            if keep and (move_blocked(c, aid) or restricted_account(a)):
                raise ValueError('Casella non autorizzata o MOVE incerto')
            c.execute('INSERT OR REPLACE INTO filter_policy VALUES(?,?,?)', (aid, mode, encrypt(json.dumps(rules))))
            if keep:
                policy_update(c, a, True)
                event(c, aid, None, None, 'Protezione multilivello aggiornata: modalità precedente conservata, nessun riesame storico')
            else:
                c.execute("UPDATE accounts SET active=0,rev=rev+1,history=1,validity=NULL,cursor=NULL,status='Protezione modificata: nuova simulazione' WHERE id=?", (aid,))
                for table in ('account_retry', 'scan_failures', 'scan_progress', 'folder_failures'):
                    c.execute('DELETE FROM ' + table + ' WHERE account=?', (aid,))
                c.execute("UPDATE scan_folders SET validity=NULL,cursor=NULL,history=1,checked=0,suspect=0,partial=0,errors=0,last_scan=0,status='In attesa' WHERE account=?", (aid,))
                event(c, aid, None, None, 'Protezione multilivello aggiornata: simulazione')
        WAKE.set()

    def optimization_save(d, require_revision=False):
        if d.get('action') == ['advanced']:
            return advanced_save(d, require_revision)
        if maintenance() or (STATE / 'update-request.json').exists():
            raise ValueError('Aggiornamento in corso')
        if field(d, 'action', 20) != 'save' or d.get('confirm') != ['1']:
            raise ValueError('Conferma richiesta')
        aid = int(field(d, 'id', 20))
        profile = field(d, 'profile', 20)
        if not 1 <= aid <= 2 ** 63 - 1:
            raise ValueError('Casella non valida')
        if profile == 'custom':
            raw = field(d, 'threshold', 8)
            if not re.fullmatch('(?:[5-9]|1[0-9]|20)(?:\\.[05])?', raw):
                raise ValueError('Soglia: da 5 a 20, incrementi di 0,5')
            threshold = float(raw)
        elif profile in PROFILES:
            threshold = PROFILES[profile]
        else:
            raise ValueError('Profilo non valido')
        if not 5 <= threshold <= 20:
            raise ValueError('Soglia non valida')
        for key in ('online', 'rescan', 'keep_active'):
            if key in d and d[key] != ['1']:
                raise ValueError('Opzione non valida')
        with LOCK, db() as c:
            if maintenance() or (STATE / 'update-request.json').exists():
                raise ValueError('Aggiornamento in corso')
            a = c.execute('SELECT * FROM accounts WHERE id=?', (aid,)).fetchone()
            if not a:
                raise ValueError('Casella non trovata')
            if require_revision and field(d, 'revision', 20) != str(a['rev']):
                raise ValueError('Casella modificata: ricarica la pagina')
            if d.get('online') == ['1'] and (institution(a['username']) or institution(a['host']) or c.execute('SELECT 1 FROM institutional_accounts WHERE account=?', (aid,)).fetchone()):
                raise ValueError('Casella istituzionale: test di rete disabilitati')
            keep = bool(checkbox_value(d, 'keep_active'))
            if keep and (move_blocked(c, aid) or restricted_account(a)):
                raise ValueError('Casella non autorizzata o MOVE incerto')
            c.execute('UPDATE accounts SET threshold=?,online=?,active=?,rev=rev+1,status=? WHERE id=?', (threshold, int(not (institution(a['username']) or institution(a['host']) or c.execute('SELECT 1 FROM institutional_accounts WHERE account=?', (aid,)).fetchone())), int(keep and a['active'] and a['enabled']), 'Configurazione aggiornata: modalità attiva conservata' if keep and a['active'] and a['enabled'] else 'Configurazione aggiornata: simulazione' if a['enabled'] else 'Configurazione aggiornata: in pausa', aid))
            c.execute('DELETE FROM account_retry WHERE account=?', (aid,))
            if d.get('rescan') == ['1']:
                if keep:
                    raise ValueError('Per riesaminare in modalità attiva usa il comando dedicato INBOX')
                c.execute('UPDATE accounts SET history=1,validity=NULL,cursor=NULL WHERE id=?', (aid,))
                c.execute('DELETE FROM scan_failures WHERE account=?', (aid,))
                c.execute('DELETE FROM scan_progress WHERE account=?', (aid,))
                c.execute('DELETE FROM folder_failures WHERE account=?', (aid,))
                c.execute("UPDATE scan_folders SET validity=NULL,cursor=NULL,history=1,checked=0,suspect=0,partial=0,errors=0,last_scan=0,status='In attesa' WHERE account=?", (aid,))
            event(c, aid, None, None, 'Configurazione antispam aggiornata: simulazione')
        WAKE.set()

    def quarantine_identity(row):
        raw = json.dumps([row[k] for k in ('id', 'account', 'folder', 'validity', 'uid')], separators=(',', ':'), ensure_ascii=True).encode()
        return hmac.new(CSRF.get().encode(), raw, hashlib.sha256).hexdigest()

    def quarantine_page(message='', query=None, session=None):
        query = query or {}
        kind = field(query, 'kind', 16, False) or 'spam'
        page_no = int(field(query, 'page', 8, False) or '1')
        account = field(query, 'account', 20, False)
        state = field(query, 'state', 20, False) or 'all'
        search = field(query, 'q', 100, False).strip().casefold()
        category = field(query, 'category', 40, False)
        categories = ['Sospetto phishing', 'Allegato a rischio', 'Spam sospetto', 'Possibile newsletter', 'Sotto soglia']
        if category and category not in categories:
            raise ValueError('Categoria non valida')
        if kind not in ('spam', 'inbox', 'suspect', 'all') or state not in ('all', 'available', 'restored', 'uncertain', 'trained', 'untrained') or (not 1 <= page_no <= 10000) or (account and (not account.isascii() or not account.isdigit() or (not 1 <= int(account) <= 2 ** 63 - 1))):
            raise ValueError('Filtro non valido')
        clauses = []
        args = []
        if kind == 'spam':
            clauses.append("q.folder!='INBOX'")
        elif kind == 'inbox':
            clauses.append("q.folder='INBOX' AND q.state='INBOX'")
        elif kind == 'suspect':
            clauses.append("q.folder='INBOX' AND q.state='INBOX' AND (q.score>=a.threshold OR CASE WHEN json_valid(ma.details) THEN json_extract(ma.details,'$.decision') END='move') AND CASE WHEN json_valid(ma.details) THEN json_extract(ma.details,'$.engine') END='rspamd'")
        if account:
            clauses.append('q.account=?')
            args.append(int(account))
        if category:
            clauses.append("CASE WHEN json_valid(ma.details) THEN json_extract(ma.details,'$.category') END=?")
            args.append(category)
        states = {'available': "q.state='Disponibile'", 'restored': "q.state LIKE 'Ripristinato%'", 'uncertain': "q.state='Esito da verificare'", 'trained': 'q.trained IS NOT NULL', 'untrained': 'q.trained IS NULL'}
        if state in states:
            clauses.append(states[state])
        where = ' WHERE ' + ' AND '.join(clauses) if clauses else ''
        base = ' FROM quarantine q JOIN accounts a ON a.id=q.account LEFT JOIN quarantine_metadata m ON m.id=q.id LEFT JOIN message_analysis ma ON ma.id=q.id '
        with db() as c:
            accounts = c.execute('SELECT id,label FROM accounts ORDER BY label,id').fetchall()
            totals = c.execute("SELECT COUNT(CASE WHEN q.state='Disponibile' THEN 1 END),COUNT(CASE WHEN q.state LIKE 'Ripristinato%' THEN 1 END),COUNT(CASE WHEN q.state='Esito da verificare' THEN 1 END),COUNT(CASE WHEN q.trained IS NOT NULL THEN 1 END)" + base + (' WHERE q.account=?' if account else ''), [int(account)] if account else []).fetchone()
            count = c.execute('SELECT COUNT(*)' + base + where, args).fetchone()[0]
            select = 'SELECT q.*,a.label,a.threshold,a.rev AS account_rev,m.title,m.sender,ma.details' + base + where + ' ORDER BY q.id DESC '
            rows = [] if search else c.execute(select + 'LIMIT 51 OFFSET ?', args + [(page_no - 1) * 50]).fetchall()
            pending = manual_pending(c)
            queued_count, queued_batches = c.execute("SELECT COUNT(*),COUNT(DISTINCT batch) FROM manual_tasks WHERE state IN ('In attesa','In corso')").fetchone()
            sync_rows = c.execute('SELECT j.*,a.label FROM junk_sync_v290 j JOIN accounts a ON a.id=j.account ORDER BY a.label').fetchall()
        try:
            metadata_cipher = cipher()
        except (OSError, ValueError):
            metadata_cipher = None

        def metadata(r):

            def safe(value):
                try:
                    if metadata_cipher is None or not value or (not value.startswith('enc:v1:')):
                        return ''
                    return metadata_cipher.decrypt(value[7:].encode()).decode()
                except Exception:
                    return ''
            return (safe(r['title']), safe(r['sender']))
        if search:
            found = 0
            rows = []
            offset = (page_no - 1) * 50
            with db() as c:
                for r in c.execute(select, args):
                    if search in ' '.join((*metadata(r), r['label'], r['folder'], str(r['uid']))).casefold():
                        if offset <= found < offset + 51:
                            rows.append(r)
                        found += 1
                        if len(rows) >= 51:
                            break
        else:
            found = count

        def options(items, selected):
            return ''.join(('<option value="' + e(v) + '"' + (' selected' if v == selected else '') + '>' + e(label) + '</option>' for v, label in items))
        body = '<div class="toolbar"><a class="btn secondary" href="/quarantine">Spam del provider</a><a class="btn secondary" href="/quarantine?kind=suspect">Sospetti INBOX</a><a class="btn secondary" href="/quarantine?kind=all&amp;state=uncertain">Esiti incerti</a><a class="btn secondary" href="/quarantine?kind=all&amp;state=restored">Ripristinati</a></div><div class="metrics">' + ''.join(('<div class="metric"><span>' + label + '</span><strong>' + str(value) + '</strong></div>' for label, value in zip(('Da verificare / ripristinabili', 'Ripristinati', 'Esito incerto', 'Addestrati'), totals))) + '</div><section><details><summary>Filtri e ricerca</summary><form method="get" action="/quarantine" class="filter-form"><label>Casella<select name="account">' + options([('', 'Tutte')] + [(str(a['id']), a['label']) for a in accounts], account) + '</select></label><label>Vista<select name="kind">' + options([('spam', 'Quarantena'), ('suspect', 'Sospetti INBOX Rspamd (politica e soglia)'), ('inbox', 'Campioni INBOX'), ('all', 'Tutti i campioni')], kind) + '</select></label><label>Stato<select name="state">' + options([('all', 'Tutti'), ('available', 'Disponibile'), ('restored', 'Ripristinato'), ('uncertain', 'Esito incerto'), ('trained', 'Addestrato'), ('untrained', 'Non addestrato')], state) + '</select></label><label>Categoria<select name="category">' + options([('', 'Tutte')] + [(x, x) for x in categories], category) + '</select></label><label>Cerca mittente, oggetto o UID<input name="q" maxlength="100" value="' + e(field(query, 'q', 100, False)) + '"></label><button>Filtra</button></form><p class="muted tiny">' + ('Almeno ' if search and len(rows) > 50 else '') + str(found) + ' risultati' + (' nel registro corrispondente ai filtri' if search else '') + '. La quarantena contiene messaggi tracciati da MailGuard e quelli importati su richiesta. Gli UID possono scadere. La sincronizzazione riflette gli UID non marcati come eliminati osservati durante il ciclo; una nuova modifica remota può renderla obsoleta. I sospetti INBOX sono distinti dai MOVE confermati. Apri la vista Sospetti INBOX per spostarli manualmente; la soglia è quella corrente e la classificazione può risalire a una scansione precedente.</p><p><a href="/quarantine">Azzera filtri</a> · <a href="/optimization">Ottimizza sensibilità</a></p></details></section><section id="qmessages"><h2>Messaggi</h2><p class="muted">Il ripristino sposta in INBOX e mette in pausa il filtro della casella, salvo ripresa verificata se abilitata nella politica. L’addestramento non sposta messaggi. L’azione esplicita Sposta nello spam sposta da INBOX anche in simulazione; non modifica le impostazioni del filtro. Nessuna cancellazione definitiva. Corpo e allegati non vengono conservati.</p>'
        if accounts:
            body += '<details><summary>Sincronizzazione spam del provider</summary><form method="post" action="/quarantine" class="filter-form">' + csrf() + '<label>Cartella spam del provider<select name="id" required>' + options([(str(a['id']), a['label']) for a in accounts], account) + '</select></label>' + btn('sync', 'Importa ultimi 20 messaggi') + btn('sync-full', 'Sincronizza tutto (poi ogni 6 ore)') + btn('sync-stop', 'Disattiva sincronizzazione periodica') + '</form><p class="muted tiny">Sincronizzazione in sola lettura. Non modifica email o etichette; non è una scansione antispam. La sincronizzazione completa riprende dopo il riavvio.</p>'
            for j in sync_rows:
                body += '<p role="status"><strong>' + e(j['label']) + '</strong> · ' + e(j['state']) + ' · ' + e(j['seen']) + ' messaggi rilevati / ' + e(j['total'] if j['total'] is not None else '—') + ' iniziali · ' + ('in pausa o prossimo tentativo: ' + e(time.strftime('%d/%m %H:%M', time.localtime(j['next_try']))) if j['next_try'] > time.time() else 'in attesa di un ciclo') + '</p>'
            body += '</details>'
        if not rows:
            body += '<p>Nessun messaggio corrispondente. Seleziona un’altra vista o avvia una simulazione.</p>'

        def link(n, label):
            return '<a class="btn" href="/quarantine?' + e(urllib.parse.urlencode({'kind': kind, 'account': account, 'state': state, 'category': category, 'q': field(query, 'q', 100, False), 'page': n})) + '">' + label + '</a>'
        body += '<div class="toolbar">' + (link(page_no - 1, 'Precedente') if page_no > 1 else '') + '<span>Pagina ' + str(page_no) + '</span>' + (link(page_no + 1, 'Successiva') if len(rows) > 50 else '') + '<a href="/quarantine?state=untrained&amp;kind=' + e(kind) + '&amp;account=' + e(account) + '">Solo non addestrate</a></div>'
        eligible = {}
        nonce = ''
        if session is not None:
            nonce = secrets.token_urlsafe(24)
            eligible = {r['id']: [r[k] for k in ('id', 'account', 'folder', 'validity', 'uid')] for r in rows[:50] if r['state'] in ('Disponibile', 'INBOX') and (r['account'], r['folder'], r['validity'], r['uid']) not in pending}
            return_url = '/quarantine?' + urllib.parse.urlencode({'kind': kind, 'account': account, 'state': state, 'category': category, 'q': field(query, 'q', 100, False), 'page': page_no})
            session['quarantine_view'] = {'nonce': nonce, 'expires': time.monotonic() + 900, 'rows': eligible, 'revisions': {r['account']: r['account_rev'] for r in rows[:50]}, 'return_url': return_url}
        body += '<p role="status">' + e(queued_batches) + ' lotti · ' + e(queued_count) + ' operazioni in attesa o in corso · <a href="/operations">Esiti dei lotti</a></p>'
        if eligible:
            body += '<form id="bulkq" method="post" action="/quarantine/bulk">' + csrf() + '<input type="hidden" name="nonce" value="' + e(nonce) + '"><div class="qbulk"><label><input id="qall" type="checkbox" name="all" value="1"> Seleziona tutti (pagina)</label><span id="qcount" aria-live="polite">0 / ' + str(len(eligible)) + ' selezionati</span><label><input type="checkbox" name="confirm" value="1" required> Confermo l’azione</label><div class="toolbar">' + btn('learn-spam', 'Impara spam') + btn('learn-ham', 'Impara non spam') + btn('move-spam', 'Sposta nello spam') + btn('report-spam', 'Impara e sposta') + btn('restore', 'Ripristina') + btn('restore-ham', 'Ripristina e impara') + '</div></div></form>'
        if rows:
            body += '<div class="scroll" tabindex="0" role="region" aria-label="Messaggi quarantena"><table class="qtable"><thead><tr><th scope="col">Sel.</th><th scope="col">Oggetto / mittente</th><th scope="col">Casella / data UTC</th><th scope="col">Score / soglia</th><th scope="col">Stato / apprendimento</th><th scope="col">Dettagli</th></tr></thead><tbody>'
        for r in rows[:50]:
            title, sender = metadata(r)
            status = r['state']
            cls = 'state-good' if status.startswith('Ripristinato') else 'state-warn' if status == 'Esito da verificare' else ''
            queued = pending.get((r['account'], r['folder'], r['validity'], r['uid']))
            body += '<tr><td>' + ('<input type="checkbox" form="bulkq" name="item_' + str(r['id']) + '" value="1" aria-label="Seleziona messaggio ' + e(r['id']) + '">' if r['id'] in eligible else '—') + '</td><td class="qsubject"><strong title="' + e(title or '(Oggetto non disponibile)') + '">' + e(title or '(Oggetto non disponibile)') + '</strong><span class="muted" title="' + e(sender or 'Mittente non disponibile') + '">' + e(sender or 'Mittente non disponibile') + '</span></td><td>' + e(r['label']) + '<span class="muted qline">' + e(r['created']) + '</span></td><td>' + e(r['score'] if r['score'] is not None else '—') + ' / ' + e(r['threshold']) + '</td><td><span class="state ' + cls + '">' + e(status) + '</span><span class="qline">' + e({'spam': 'Spam', 'ham': 'Non spam'}.get(r['trained'], 'Non classificato')) + '</span>'
            if queued:
                body += '<a class="qline" href="/operations?batch=' + e(queued[0]) + '">' + e(queued[1]) + '</a>'
            body += '</td><td><details class="qdetails"><summary>Dettagli IMAP</summary><p>' + e(r['folder']) + ' · UID ' + e(r['uid']) + ' · UIDVALIDITY ' + e(r['validity']) + '</p></details>' + analysis_details(r['details'])
            if status in ('Disponibile', 'INBOX') and (not queued):
                body += '<details class="qdetails"><summary>Azioni singole</summary><p class="tiny muted">Se la coda è occupata, usa le azioni multiple anche per un solo messaggio.</p><form class="row-actions" method="post" action="/quarantine">' + csrf() + '<input type="hidden" name="id" value="' + e(r['id']) + '"><input type="hidden" name="identity" value="' + quarantine_identity(r) + '"><input type="hidden" name="revision" value="' + e(r['account_rev']) + '"><label><input type="checkbox" name="confirm" value="1" required> Confermo l’azione su questo messaggio</label>'
                if not r['trained']:
                    body += btn('learn-spam', 'Impara spam') + btn('learn-ham', 'Impara non spam')
                elif r['trained'] == 'spam':
                    body += btn('correct-ham', 'Correggi in non spam')
                elif r['trained'] == 'ham':
                    body += btn('correct-spam', 'Correggi in spam')
                if status == 'INBOX':
                    body += btn('move-spam', 'Sposta nello spam del provider')
                    if r['trained'] != 'ham':
                        body += btn('report-spam', 'Impara spam e sposta')
                if status == 'Disponibile':
                    body += btn('restore', 'Ripristina in INBOX')
                    if not r['trained']:
                        body += btn('restore-ham', 'Ripristina e impara non spam')
                body += '</form></details>'
            elif status == 'Esito da verificare':
                body += '<p class="warning">Verifica nel client; nessuna ripetizione automatica.</p>'
            body += '</td></tr>'
        if rows:
            body += '</tbody></table></div>'
        if eligible:
            body += "<script>(()=>{const m=document.getElementById('qall');if(!m)return;const a=[...document.querySelectorAll('input[form=bulkq][name^=item_]')],n=document.getElementById('qcount');function sync(){const k=a.filter(x=>x.checked).length;m.checked=k===a.length&&a.length>0;m.indeterminate=k>0&&k<a.length;n.textContent=k+' / '+a.length+' selezionati';}m.addEventListener('change',()=>{a.forEach(x=>x.checked=m.checked);sync();});a.forEach(x=>x.addEventListener('change',sync));sync();})();</script>"
        body += '<div class="toolbar">' + (link(page_no - 1, 'Precedente') if page_no > 1 else '') + '<span>Pagina ' + str(page_no) + '</span>' + (link(page_no + 1, 'Successiva') if len(rows) > 50 else '') + '</div></section>'
        return console_page('Quarantena e ripristino', 'Controlla i risultati, sposta manualmente i falsi negativi nello spam, recupera i falsi positivi e addestra il filtro.', body, message)

    @serialized_account(lambda aid, *args, **kwargs: aid, background=False)
    def sync_quarantine(aid):
        if not 1 <= aid <= 2 ** 63 - 1:
            raise ValueError('Casella non valida')
        if maintenance() or (STATE / 'update-request.json').exists():
            raise ValueError('Aggiornamento in corso')
        if not memory_available():
            raise ValueError('Risorse temporaneamente non disponibili, riprovare')
        with db() as c:
            a = c.execute('SELECT * FROM accounts WHERE id=?', (aid,)).fetchone()
        if not a or a['folder'].upper() == 'INBOX':
            raise ValueError('Cartella spam non valida')
        with mailbox(a) as client:
            total = selected_count(client.select(quote(a['folder']), readonly=True))
            validity = response_int(client, 'UIDVALIDITY')
            if not total:
                return 0
            first = max(1, total - 19)
            rows = ok(client.fetch(f'{first}:{total}', '(UID BODY.PEEK[HEADER.FIELDS (FROM SUBJECT)]<0.8192>)'))
            samples = {}
            sequences = set()
            used = 0
            for row in rows:
                if isinstance(row, bytes) and row.strip() == b')':
                    continue
                if not isinstance(row, tuple) or len(row) != 2 or (not isinstance(row[0], bytes)) or (not isinstance(row[1], bytes)):
                    raise ValueError('Risposta IMAP non interpretabile')
                meta, raw = row
                uids = re.findall(b'\\bUID\\s+(\\d+)\\b', meta)
                seq = re.match(b'^(\\d+)\\s+\\(', meta)
                if not seq or len(uids) != 1 or (not 1 <= int(uids[0]) <= 4294967295) or (not first <= int(seq[1]) <= total) or (int(seq[1]) in sequences) or (int(uids[0]) in samples) or (len(raw) > 8192):
                    raise ValueError('Identità messaggio non verificabile')
                uid = int(uids[0])
                sequences.add(int(seq[1]))
                used += len(raw)
                if len(samples) >= 20 or used > 20 * 8192:
                    raise ValueError('Risposta IMAP oltre limite')
                samples[uid] = raw if raw.endswith((b'\r\n\r\n', b'\n\n')) else b''
        with LOCK, db() as c:
            if maintenance() or (STATE / 'update-request.json').exists():
                raise ValueError('Aggiornamento in corso')
            fresh = c.execute('SELECT rev,folder FROM accounts WHERE id=?', (aid,)).fetchone()
            if not fresh or fresh['rev'] != a['rev'] or fresh['folder'] != a['folder']:
                raise ValueError('Casella modificata: ripeti la sincronizzazione')
            for uid, raw in sorted(samples.items()):
                remember_sample(c, aid, a['folder'], validity, uid, None, raw, 'Disponibile')
            event(c, aid, None, None, 'Sincronizzazione cartella spam in sola lettura: ' + str(len(samples)))
        return len(samples)

    def queue_junk_sync(aid):
        with LOCK, db() as c:
            a = c.execute('SELECT * FROM accounts WHERE id=?', (aid,)).fetchone()
            if not a or not a['enabled'] or a['folder'].upper() == 'INBOX' or restricted_account(a):
                raise ValueError('Casella non disponibile per la sincronizzazione automatica')
            c.execute('DELETE FROM junk_seen_v290 WHERE account=?', (aid,))
            c.execute('INSERT OR REPLACE INTO junk_sync_v290(account,rev,folder,generation) VALUES(?,?,?,?)', (aid, a['rev'], a['folder'], secrets.token_hex(16)))
        WAKE.set()

    def junk_headers(client, uids):
        if not uids:
            return {}
        if len(uids) > 64:
            raise ValueError('Lotto non valido')
        wanted = set(uids)
        result = {}
        rows = ok(client.uid('FETCH', ','.join(map(str, uids)), '(UID BODY.PEEK[HEADER.FIELDS (FROM SUBJECT)]<0.8192>)'))
        for row in rows:
            if row is None or (isinstance(row, bytes) and row.strip() == b')'):
                continue
            if not isinstance(row, tuple) or len(row) != 2 or (not isinstance(row[0], bytes)) or (not isinstance(row[1], bytes)):
                raise ValueError('Risposta IMAP non interpretabile')
            meta, raw = row
            ids = re.findall(b'\\bUID\\s+(\\d+)\\b', meta)
            if len(ids) != 1 or int(ids[0]) not in wanted or int(ids[0]) in result or (len(raw) > 8192):
                raise ValueError('Identità messaggio non verificabile')
            result[int(ids[0])] = raw if raw.endswith((b'\r\n\r\n', b'\n\n')) else b''
        return result

    @serialized_account(lambda aid, *args, **kwargs: aid, background=True)
    def junk_sync_step(aid):
        if maintenance() or (STATE / 'update-request.json').exists():
            return
        now = int(time.time())
        with db() as c:
            j = c.execute('SELECT * FROM junk_sync_v290 WHERE account=? AND next_try<=?', (aid, now)).fetchone()
            a = c.execute('SELECT * FROM accounts WHERE id=? AND enabled=1', (aid,)).fetchone()
        if not j or not a:
            return
        if restricted_account(a):
            return
        if j['rev'] != a['rev'] or j['folder'] != a['folder'] or j['state'] == 'Completata':
            with LOCK.shared(), db() as c:
                current_job = c.execute('SELECT generation FROM junk_sync_v290 WHERE account=?', (aid,)).fetchone()
                if not current(c, a) or not current_job or current_job[0] != j['generation']:
                    return
                c.execute('DELETE FROM junk_seen_v290 WHERE account=?', (aid,))
                c.execute('INSERT OR REPLACE INTO junk_sync_v290(account,rev,folder,generation) VALUES(?,?,?,?)', (aid, a['rev'], a['folder'], secrets.token_hex(16)))
                j = c.execute('SELECT * FROM junk_sync_v290 WHERE account=?', (aid,)).fetchone()
        gen = j['generation']
        search_account = dict(a, rev=gen)
        try:
            with mailbox(a) as client:
                verify_junk(client, a)
                total = selected_count(client.select(quote(a['folder']), readonly=True))
                validity = response_int(client, 'UIDVALIDITY')
                upper = response_int(client, 'UIDNEXT') - 1
                if j['validity'] is not None and j['validity'] != validity:
                    observed = 'Errore: UIDVALIDITY cambiata a ' + str(validity)
                    with LOCK.shared(), db() as c:
                        fresh = c.execute('SELECT generation,state FROM junk_sync_v290 WHERE account=?', (aid,)).fetchone()
                        if not current(c, a) or not fresh or fresh['generation'] != gen:
                            return
                        if fresh['state'] != observed:
                            c.execute('UPDATE junk_sync_v290 SET state=?,next_try=?,updated=? WHERE account=? AND generation=?', (observed, now + 60, now, aid, gen))
                            return
                        c.execute('DELETE FROM junk_seen_v290 WHERE account=?', (aid,))
                        c.execute('INSERT OR REPLACE INTO junk_sync_v290(account,rev,folder,generation) VALUES(?,?,?,?)', (aid, a['rev'], a['folder'], secrets.token_hex(16)))
                        event(c, aid, None, None, 'Cartella spam: nuova UIDVALIDITY verificata; sincronizzazione in sola lettura riavviata')
                    invalidate_search(search_account, a['folder'], j['validity'])
                    return
                target = upper if j['upper_uid'] is None else j['upper_uid']
                if upper < target:
                    raise ValueError('UIDNEXT inatteso')
                cursor = j['cursor']
                if cursor < target:
                    items, end, _ = scan_search(client, search_account, a['folder'], validity, cursor, target, max(total, j['total'] or 0), True)
                    batch = items[:64]
                    headers = junk_headers(client, batch)
                    missing = set(batch) - set(headers)
                    if missing:
                        for uid in missing:
                            replies = ok(client.uid('SEARCH', None, 'UID', str(uid), 'UNDELETED'))
                            if replies != [b''] and replies != [None]:
                                raise ValueError('FETCH incompleto: nuovo tentativo')
                    next_cursor = batch[-1] if len(items) > 64 else end
                else:
                    headers = {}
                    next_cursor = target
            if maintenance() or (STATE / 'update-request.json').exists():
                return
            with LOCK.shared(), db() as c:
                fresh = c.execute('SELECT generation,refresh_requested FROM junk_sync_v290 WHERE account=?', (aid,)).fetchone()
                if not current(c, a) or not fresh or fresh[0] != gen:
                    return
                for uid, raw in headers.items():
                    c.execute("UPDATE quarantine SET state='Disponibile' WHERE account=? AND folder=? AND validity=? AND uid=? AND state='Non presente (sincronizzato)'", (aid, a['folder'], validity, uid))
                    remember_sample(c, aid, a['folder'], validity, uid, None, raw, 'Disponibile')
                    c.execute('INSERT OR IGNORE INTO junk_seen_v290 VALUES(?,?,?)', (aid, gen, uid))
                seen = c.execute('SELECT COUNT(*) FROM junk_seen_v290 WHERE account=? AND generation=?', (aid, gen)).fetchone()[0]
                complete = next_cursor >= target
                if complete:
                    invalidate_search(search_account, a['folder'], validity)
                    c.execute("UPDATE quarantine SET state='Identità IMAP superata' WHERE account=? AND folder=? AND validity!=? AND state='Disponibile'", (aid, a['folder'], validity))
                    c.execute("UPDATE quarantine SET state='Non presente (sincronizzato)' WHERE account=? AND folder=? AND validity=? AND uid<=? AND state='Disponibile' AND NOT EXISTS (SELECT 1 FROM junk_seen_v290 z WHERE z.account=? AND z.generation=? AND z.uid=quarantine.uid)", (aid, a['folder'], validity, target, aid, gen))
                    c.execute('DELETE FROM junk_seen_v290 WHERE account=? AND generation=?', (aid, gen))
                c.execute('UPDATE junk_sync_v290 SET validity=?,upper_uid=?,cursor=?,seen=?,total=?,state=?,next_try=?,updated=?,refresh_requested=? WHERE account=? AND generation=?', (validity, target, next_cursor, seen, total if j['total'] is None else j['total'], 'Completata' if complete else 'In corso', now + 21600 if complete and (not fresh['refresh_requested']) else now, now, 0 if complete else fresh['refresh_requested'], aid, gen))
        except Exception as exc:
            if j['validity'] is not None:
                invalidate_search(search_account, a['folder'], j['validity'])
            with LOCK.shared(), db() as c:
                c.execute('UPDATE junk_sync_v290 SET state=?,next_try=?,updated=? WHERE account=? AND generation=?', ('Errore: ' + type(exc).__name__, now + 60, now, aid, gen))
            recovery_backoff(a, exc)
            LOG.warning('Sincronizzazione spam account %s: %s', aid, type(exc).__name__)

    @serialized_account(lambda ident, *args, **kwargs: quarantine_account(ident), background=False)
    def move_selected_spam(ident, identity=None, revision=None):
        manual_guard()
        with LOCK.shared():
            with db() as c:
                q = c.execute('SELECT * FROM quarantine WHERE id=?', (ident,)).fetchone()
                if not q or q['folder'] != 'INBOX' or q['state'] != 'INBOX':
                    raise ValueError('Seleziona un messaggio ancora in INBOX')
                if identity is not None and (not hmac.compare_digest(identity, quarantine_identity(q))):
                    raise ValueError('Messaggio cambiato')
                a = c.execute('SELECT * FROM accounts WHERE id=?', (q['account'],)).fetchone()
                if not a or restricted_account(a) or move_blocked(c, a['id']):
                    raise ValueError('Casella non autorizzata o spostamento precedente da verificare')
                if revision is not None and revision != str(a['rev']):
                    raise ValueError('Casella modificata: ricarica la quarantena')
                if q['trained'] == 'ham' or c.execute('SELECT 1 FROM restore_exceptions WHERE account=? AND validity=? AND uid=?', (a['id'], q['validity'], q['uid'])).fetchone():
                    raise ValueError('Messaggio protetto come non spam: rivedere dal client')
            with mailbox(a) as client:
                if b'MOVE' not in b' '.join(ok(client.capability())).upper().split():
                    raise ValueError('Server senza MOVE')
                dest_validity = verify_junk(client, a)
                dest_floor = optional_uidnext(client)
                ok(client.select('INBOX', readonly=False))
                if response_int(client, 'UIDVALIDITY') != q['validity']:
                    raise ValueError('UIDVALIDITY cambiata')
                parts = ok(client.uid('FETCH', str(q['uid']), '(UID BODY.PEEK[HEADER]<0.65536>)'))
                check_uid(parts, q['uid'])
                chunks = [x[1] for x in parts if isinstance(x, tuple) and isinstance(x[1], bytes)]
                if len(chunks) != 1 or not 0 < len(chunks[0]) < 65536 or (not chunks[0].endswith((b'\r\n\r\n', b'\n\n'))):
                    raise ValueError('Intestazione non verificabile')
                manual_guard()
                with db() as c:
                    has_protected = bool(c.execute('SELECT 1 FROM professional_protected WHERE account=? LIMIT 1', (a['id'],)).fetchone())
                full = None
                if has_protected or dest_floor is not None:
                    try:
                        full = fetch_full_verified(client, q['uid'])
                    except imaplib.IMAP4.abort:
                        raise
                    except (ValueError, RuntimeError, imaplib.IMAP4.error):
                        if has_protected:
                            raise
                    if has_protected:
                        with db() as c:
                            if exact_protected(c, a, full):
                                raise ValueError('Messaggio protetto per impronta: rivedere la classificazione')
                with db() as c:
                    begin_move(c, a['id'], 'INBOX', q['validity'], q['uid'], 'manual-spam')
                    save_move_evidence(c, a, a['folder'], dest_validity, dest_floor, full)
                    c.execute("UPDATE quarantine SET state='Esito da verificare' WHERE id=?", (ident,))
                    event(c, a['id'], q['uid'], q['score'], 'Tentativo MOVE manuale')
                try:
                    client.response('COPYUID')
                    ok(client.uid('MOVE', str(q['uid']), quote(a['folder'])))
                    dest = copyuid(client, q['uid'])
                    if dest and dest[0] != dest_validity:
                        dest = None
                    with db() as c:
                        if dest:
                            remember_sample(c, a['id'], a['folder'], dest[0], dest[1], q['score'], chunks[0], 'Disponibile')
                            target = c.execute('SELECT id FROM quarantine WHERE account=? AND folder=? AND validity=? AND uid=?', (a['id'], a['folder'], dest[0], dest[1])).fetchone()[0]
                            source = c.execute('SELECT base,adjustment,details FROM message_analysis WHERE id=?', (ident,)).fetchone()
                            if source:
                                c.execute('INSERT OR IGNORE INTO message_analysis VALUES(?,?,?,?)', (target, *source))
                            if q['trained']:
                                c.execute('UPDATE quarantine SET trained=COALESCE(trained,?) WHERE id=?', (q['trained'], target))
                        c.execute("UPDATE quarantine SET state='Spostato' WHERE id=?", (ident,))
                        count_move(c, a['id'], True, dest)
                        c.execute('DELETE FROM move_intent WHERE account=?', (a['id'],))
                        c.execute('UPDATE accounts SET enabled=?,active=?,status=? WHERE id=?', (a['enabled'], a['active'], a['status'], a['id']))
                        event(c, a['id'], q['uid'], q['score'], 'MOVE manuale accettato dal server' if dest else 'MOVE manuale accettato senza COPYUID')
                except BaseException:
                    with db() as c:
                        c.execute("UPDATE accounts SET active=0,enabled=0,rev=rev+1,status='Esito MOVE incerto: verificare la casella' WHERE id=?", (a['id'],))
                    raise
        return 'Messaggio spostato nello spam del provider.' if dest else 'MOVE accettato; UID di destinazione non noto. Sincronizza lo spam del provider.'

    @serialized_account(lambda d, *args, **kwargs: int(field(d, 'id', 20)) if field(d, 'action', 20) in ('sync', 'sync-full', 'sync-stop') else quarantine_account(int(field(d, 'id', 20))))
    def quarantine_action(d, require_identity=False):
        action = field(d, 'action', 20)
        ident = int(field(d, 'id', 20))
        if not 1 <= ident <= 2 ** 63 - 1:
            raise ValueError('Identificativo non valido')
        if action == 'sync':
            return 'Sincronizzazione completata: ' + str(sync_quarantine(ident)) + ' messaggi rilevati.'
        if action == 'sync-full':
            queue_junk_sync(ident)
            return 'Sincronizzazione completa accodata; avanza in background. Vedi stato in Quarantena.'
        if action == 'sync-stop':
            with LOCK, db() as c:
                c.execute('DELETE FROM junk_sync_v290 WHERE account=?', (ident,))
                c.execute('DELETE FROM junk_seen_v290 WHERE account=?', (ident,))
            return 'Sincronizzazione periodica disattivata.'
        if action in ('correct-ham', 'correct-spam'):
            if d.get('confirm') != ['1']:
                raise ValueError('Conferma richiesta')
            return correct_learning(ident, action[8:], field(d, 'identity', 64) if require_identity else None, field(d, 'revision', 20) if require_identity else None)
        if action not in ('restore', 'restore-ham', 'learn-spam', 'learn-ham', 'move-spam', 'report-spam') or d.get('confirm') != ['1']:
            raise ValueError('Conferma richiesta')
        if action == 'move-spam':
            return move_selected_spam(ident, field(d, 'identity', 64) if require_identity else None, field(d, 'revision', 20) if require_identity else None)
        if action == 'report-spam':
            with LOCK:
                with db() as c:
                    q = c.execute('SELECT * FROM quarantine WHERE id=?', (ident,)).fetchone()
                    if not q or q['folder'] != 'INBOX' or q['state'] != 'INBOX':
                        raise ValueError('Seleziona un messaggio INBOX')
                    if require_identity and (not hmac.compare_digest(field(d, 'identity', 64), quarantine_identity(q))):
                        raise ValueError('Messaggio cambiato')
                    a = c.execute('SELECT rev FROM accounts WHERE id=?', (q['account'],)).fetchone()
                    if not a:
                        raise ValueError('Casella non disponibile')
                    if require_identity and field(d, 'revision', 20) != str(a['rev']):
                        raise ValueError('Casella modificata: ricarica la quarantena')
                return train_and_report(dict(account=q['account'], rev=a['rev'], folder=q['folder'], validity=q['validity'], uid=q['uid'], action='report-spam'))
        restore = action in ('restore', 'restore-ham')
        learn = action != 'restore'
        if maintenance() or (STATE / 'update-request.json').exists():
            raise ValueError('Aggiornamento in corso')
        if not memory_available():
            raise ValueError('Risorse temporaneamente non disponibili, riprovare')
        with LOCK if learn else LOCK.shared():
            with db() as c:
                q = c.execute('SELECT * FROM quarantine WHERE id=?', (ident,)).fetchone()
                if not q or q['state'] not in ('Disponibile', 'INBOX') or (restore and (q['state'] != 'Disponibile' or q['folder'].upper() == 'INBOX')):
                    raise ValueError('Messaggio non disponibile')
                if require_identity and (not hmac.compare_digest(field(d, 'identity', 64), quarantine_identity(q))):
                    raise ValueError('Messaggio cambiato: ricarica la quarantena')
                a = c.execute('SELECT * FROM accounts WHERE id=?', (q['account'],)).fetchone()
                if not a:
                    raise ValueError('Casella non disponibile')
                if require_identity and field(d, 'revision', 20) != str(a['rev']):
                    raise ValueError('Casella modificata: ricarica la quarantena')
                if restore and q['folder'] != a['folder']:
                    raise ValueError('La cartella spam configurata è cambiata')
                if restore and move_blocked(c, a['id']):
                    raise ValueError('Spostamento precedente da verificare in Diagnostica')
                if learn and q['trained']:
                    raise ValueError('Messaggio già classificato: per recuperarlo usa Solo ripristino')
                if learn and restricted_account(a):
                    raise ValueError('Training istituzionale sospeso: usa Solo ripristino')
            with mailbox(a) as client:
                caps = b' '.join(ok(client.capability())).upper().split() if restore else ()
                if restore and b'MOVE' not in caps:
                    raise ValueError('MOVE non supportato')
                if restore:
                    ok(client.select('INBOX', readonly=True))
                    target_validity = response_int(client, 'UIDVALIDITY')
                    target_floor = optional_uidnext(client)
                    verify_junk(client, a)
                ok(client.select(quote(q['folder']), readonly=not restore))
                if response_int(client, 'UIDVALIDITY') != q['validity']:
                    raise ValueError('Identità della cartella cambiata: recuperare dal client di posta')
                meta = ok(client.uid('FETCH', str(q['uid']), '(UID RFC822.SIZE)'))
                check_uid(meta, q['uid'])
                sizes = [int(x[1]) for item in meta if isinstance(item, bytes) for x in re.finditer(b'RFC822\\.SIZE\\s+(\\d+)', item)]
                if len(sizes) != 1:
                    raise ValueError('Messaggio non identificabile')
                if maintenance() or (STATE / 'update-request.json').exists():
                    raise ValueError('Aggiornamento in corso')
                gm_id = mg316_gmail_id(client, q['uid']) if restore and b'X-GM-EXT-1' in caps else None
                full = None
                if learn:
                    if sizes[0] > MAX_BYTES:
                        raise ValueError('Messaggio troppo grande per addestramento: usa il solo ripristino')
                    parts = ok(client.uid('FETCH', str(q['uid']), f'(UID BODY.PEEK[]<0.{MAX_BYTES + 1}>)'))
                    check_uid(parts, q['uid'])
                    chunks = [p[1] for p in parts if isinstance(p, tuple) and isinstance(p[1], bytes)]
                    if len(chunks) != 1 or len(chunks[0]) != sizes[0]:
                        raise ValueError('Messaggio incompleto')
                    full = chunks[0]
                    mode = '--spam' if action == 'learn-spam' else '--ham'
                    learned = record_learning(a, q['folder'], q['validity'], q['uid'], clean_headers(chunks[0]), mode[2:])
                    with db() as c:
                        c.execute('UPDATE quarantine SET trained=? WHERE id=?', (mode[2:], ident))
                        if mode == '--ham' and q['folder'].upper() == 'INBOX':
                            c.execute('INSERT OR IGNORE INTO restore_exceptions VALUES(?,?,?)', (a['id'], q['validity'], q['uid']))
                        event(c, a['id'], q['uid'], q['score'], 'Apprendimento locale: ' + mode[2:])
                if restore:
                    if full is None and sizes[0] <= MAX_BYTES:
                        try:
                            full = fetch_full_verified(client, q['uid'], sizes[0])
                        except imaplib.IMAP4.abort:
                            raise
                        except (ValueError, RuntimeError, imaplib.IMAP4.error):
                            full = None
                    if maintenance() or (STATE / 'update-request.json').exists():
                        raise ValueError('Aggiornamento in corso: eventuale apprendimento già registrato; ripeti solo il ripristino')
                    with db() as c:
                        protection = protect_exact(c, a, full) if full is not None else False
                        resume = bool(professional_policy(c, a['id'])['resume_restore'])
                        begin_move(c, a['id'], q['folder'], q['validity'], q['uid'], 'restore')
                        save_move_evidence(c, a, 'INBOX', target_validity, target_floor, full)
                        c.execute("UPDATE quarantine SET state='Esito da verificare' WHERE id=?", (ident,))
                        c.execute("UPDATE accounts SET enabled=0,active=0,rev=rev+1,status='Ripristino quarantena: filtro sospeso' WHERE id=?", (a['id'],))
                    client.response('COPYUID')
                    ok(client.uid('MOVE', str(q['uid']), 'INBOX'))
                    dest = copyuid(client, q['uid'])
                    if dest and dest[0] != target_validity:
                        dest = None
                    if dest is None and gm_id is not None:
                        dest = mg316_gmail_destination(client, gm_id, target_validity)
                    with db() as c:
                        if dest:
                            c.execute('INSERT OR IGNORE INTO restore_exceptions VALUES(?,?,?)', (a['id'], dest[0], dest[1]))
                        c.execute('UPDATE quarantine SET state=? WHERE id=?', ('Ripristinato' if dest else 'Ripristinato · UID non noto', ident))
                        c.execute('DELETE FROM move_intent WHERE account=?', (a['id'],))
                        event(c, a['id'], q['uid'], q['score'], 'Ripristino quarantena confermato' if dest else 'Ripristino quarantena: UID destinazione non noto')
                        if dest and protection and resume and (not move_blocked(c, a['id'])) and (not restricted_account(a)):
                            c.execute("UPDATE accounts SET enabled=?,active=?,status='Ripristino verificato: filtro precedente ripristinato' WHERE id=?", (a['enabled'], a['active'], a['id']))
                            event(c, a['id'], dest[1], None, 'Ripresa filtro dopo ripristino verificato')
                            return 'Ripristino confermato e protezione salvata; stato precedente del filtro ripristinato.'
                    return 'Ripristino completato' + (' e apprendimento non spam registrato' if learn else '') + '. Filtro della casella in pausa.' if dest else 'MOVE accettato, UID di destinazione non noto. Controlla INBOX prima di riattivare il filtro.'
        return 'Apprendimento registrato. Nessun messaggio spostato.'
    OAUTH_LOCK = threading.Lock()
    OAUTH_AUTH = {'google': 'https://accounts.google.com/o/oauth2/v2/auth', 'microsoft': 'https://login.microsoftonline.com/common/oauth2/v2.0/authorize'}
    OAUTH_SCOPE = {'google': 'https://mail.google.com/', 'microsoft': 'https://outlook.office.com/IMAP.AccessAsUser.All offline_access'}

    def oauth_post(url, data):

        class NoRedirect(urllib.request.HTTPRedirectHandler):

            def redirect_request(self, *args, **kwargs):
                return None
        opener = urllib.request.build_opener(NoRedirect(), urllib.request.HTTPSHandler(context=TLS), urllib.request.ProxyHandler({}))
        req = urllib.request.Request(url, data=urllib.parse.urlencode(data).encode(), headers={'Content-Type': 'application/x-www-form-urlencoded'})
        try:
            with opener.open(req, timeout=20) as r:
                result = json.loads(bounded_http_body(r, 65536, 20))
        except urllib.error.HTTPError as ex:
            if ex.code not in (400, 401):
                raise ValueError('Provider OAuth non disponibile') from None
            result = json.loads(bounded_http_body(ex, 65536, 20))
        if not isinstance(result, dict):
            raise ValueError('Risposta OAuth non valida')
        return result

    def oauth_page(web, host, message=''):
        redirect = web.get('scheme', 'https') + '://' + host.lower() + '/oauth/callback'
        body = '<p>Collega una casella senza incollare token. Prima registra un’app sul portale del provider. Non inserire mai la password Google o Microsoft in MailGuard.</p><p><a href="https://console.cloud.google.com/apis/credentials">Google Cloud: client Web OAuth</a> · <a href="https://entra.microsoft.com/">Microsoft Entra: registrazioni applicazioni</a></p><p>Google: abilita Gmail e autorizza questo URL HTTPS esatto (dominio ammesso dal provider): <code>' + e(redirect) + '</code>. Google non accetta un IP LAN come callback. Microsoft: per il codice dispositivo abilita i flussi client pubblico, account supportati e permesso delegato IMAP.AccessAsUser.All.</p><form method="post" action="/oauth">' + csrf() + '<label>Provider<select name="provider"><option value="microsoft">Microsoft — codice dispositivo</option><option value="google">Google — consenso browser</option></select></label><label>Indirizzo email<input name="username" type="email" required maxlength="254"></label><label>Nome casella<input name="label" required maxlength="80"></label><label>Client ID<input name="client_id" required maxlength="512"></label><label>Client secret (Google Web)<input name="client_secret" type="password" maxlength="1024" autocomplete="new-password"></label><label>Cartella spam (AUTO per rilevamento)<input name="folder" value="AUTO" required maxlength="200"></label>' + btn('start', 'Collega casella') + '</form><p><a href="/">Dashboard</a></p>'
        return console_page('Collegamento OAuth2', 'Collega la casella tramite autorizzazione del provider.', '<section class="settings-panel">' + body + '</section>', message)

    def discover_junk(client, provider):
        for row in ok(client.list()):
            if not isinstance(row, bytes):
                continue
            m = re.fullmatch(b'\\(([^)]*)\\) (?:"[^"\\\\]*"|NIL) (.+)', row)
            if not m or b'\\JUNK' not in m[1].upper().split():
                continue
            name = m[2]
            if name.startswith(b'"') and name.endswith(b'"'):
                name = re.sub(b'\\\\(["\\\\])', b'\\1', name[1:-1])
            try:
                folder = name.decode('ascii')
            except UnicodeError:
                continue
            if folder and len(folder) <= 200 and (folder.upper() != 'INBOX') and all((32 <= ord(x) < 127 for x in folder)):
                return folder
        for folder in ('[Gmail]/Spam', '[Google Mail]/Spam', 'Spam') if provider == 'google' else ('Junk', 'Junk Email', 'Spam', 'Posta indesiderata', 'Indesiderata'):
            try:
                ok(client.select(quote(folder), readonly=True))
                return folder
            except RuntimeError:
                pass
        raise ValueError('Cartella spam non rilevata: indicare il nome esatto')

    def save_oauth(flow, result):
        if result.get('error'):
            raise ValueError('Consenso rifiutato o scaduto')
        refresh = result.get('refresh_token')
        access = result.get('access_token')
        for value, limit in ((refresh, 8192), (access, 16384)):
            if not isinstance(value, str) or not 1 <= len(value) <= limit or any((ord(x) < 32 or ord(x) == 127 for x in value)):
                raise ValueError('Token non valido o consenso offline assente')
        d = {k: [flow[k]] for k in ('label', 'username', 'client_id', 'client_secret', 'folder')}
        d.update(action=['add'], auth=[flow['provider']], secret=[refresh], threshold=['8'])
        if flow.get('history', True):
            d['history'] = ['1']
        a = {'auth': flow['provider'], 'host': PROVIDERS[flow['provider']][0], 'username': flow['username'], 'secret': encrypt(refresh), 'client_secret': encrypt(flow['client_secret'])}
        with mailbox(a, access) as client:
            ok(client.select('INBOX', readonly=True))
            folder = flow['folder']
            if folder.upper() == 'AUTO':
                folder = discover_junk(client, flow['provider'])
            ok(client.select(quote(folder), readonly=True))
            d['folder'] = [folder]
        with LOCK, db() as c:
            existing = c.execute('SELECT id,auth,folder FROM accounts WHERE host=? AND username=?', (a['host'], a['username'])).fetchone()
            if existing and flow.get('wizard_new'):
                raise ValueError('Casella già configurata: usa Ricollega OAuth2.')
            if existing:
                c.execute("UPDATE accounts SET auth=?,secret=?,client_id=?,client_secret=?,folder=?,active=0,enabled=1,rev=rev+1,status='OAuth rinnovato: simulazione' WHERE id=?", (flow['provider'], encrypt(refresh), flow['client_id'], encrypt(flow['client_secret']), folder, existing['id']))
                c.execute('DELETE FROM account_retry WHERE account=?', (existing['id'],))
                return
        d['choose_folders'] = ['1']
        mutate(d)

    def valid_email_address_v324(value):
        # The original grammar accepts exactly one @, non-empty sides and no
        # whitespace. Bound the total length and scan once; no backtracking.
        return (isinstance(value,str) and 3<=len(value)<=254 and value.count('@')==1
                and not value.startswith('@') and not value.endswith('@')
                and not any(ch.isspace() or ord(ch)<32 or ord(ch)==127 for ch in value))

    def oauth_action(session, d, web, host):
        action = field(d, 'action', 20)
        if action == 'start':
            provider = field(d, 'provider', 20)
            if provider not in OAUTH_SCOPE:
                raise ValueError('Provider non valido')
            f = {k: field(d, k, n, k != 'client_secret') for k, n in [('label', 80), ('username', 254), ('client_id', 512), ('client_secret', 1024), ('folder', 200)]}
            if not f['folder'].isascii() or f['folder'].upper() == 'INBOX':
                raise ValueError('Cartella non valida')
            if not valid_email_address_v324(f['username']):
                raise ValueError('Indirizzo non valido')
            f.update(provider=provider, expires=time.monotonic() + 600)
            if provider == 'microsoft':
                if f['client_secret']:
                    raise ValueError('Per codice dispositivo Microsoft lasciare vuoto il client secret')
                r = oauth_post('https://login.microsoftonline.com/common/oauth2/v2.0/devicecode', {'client_id': f['client_id'], 'scope': OAUTH_SCOPE[provider]})
                if r.get('error') or r.get('verification_uri') not in ('https://microsoft.com/devicelogin', 'https://www.microsoft.com/devicelogin', 'https://aka.ms/devicelogin'):
                    raise ValueError('Avvio Microsoft rifiutato')
                dc = r.get('device_code')
                uc = r.get('user_code')
                interval = int(r.get('interval', 5))
                if not isinstance(dc, str) or not 1 <= len(dc) <= 4096 or (not isinstance(uc, str)) or (not 1 <= len(uc) <= 32):
                    raise ValueError('Risposta dispositivo non valida')
                f.update(device_code=dc, interval=max(5, min(interval, 60)), next=time.monotonic() + max(5, interval), expires=time.monotonic() + min(900, int(r['expires_in'])), user_code=uc, verification_uri=r['verification_uri'])
                session['oauth'] = f
                return device_page(f)
            if web.get('scheme', 'https') != 'https' or not f['client_secret']:
                raise ValueError('Google richiede HTTPS e client Web con secret')
            hostname = host.rsplit(':', 1)[0]
            try:
                ipaddress.ip_address(hostname)
            except ValueError:
                pass
            else:
                raise ValueError('Google non accetta callback su IP LAN; configurare nome DNS HTTPS valido')
            f.update(state=secrets.token_urlsafe(32), verifier=secrets.token_urlsafe(64), redirect='https://' + host.lower() + '/oauth/callback')
            session['oauth'] = f
            challenge = base64.urlsafe_b64encode(hashlib.sha256(f['verifier'].encode()).digest()).decode().rstrip('=')
            url = OAUTH_AUTH[provider] + '?' + urllib.parse.urlencode({'client_id': f['client_id'], 'redirect_uri': f['redirect'], 'response_type': 'code', 'scope': OAUTH_SCOPE[provider], 'state': f['state'], 'code_challenge': challenge, 'code_challenge_method': 'S256', 'access_type': 'offline', 'prompt': 'consent', 'login_hint': f['username']})
            return auth_page('Consenso Google', '<p>Completa il consenso sul sito Google, poi tornerai automaticamente qui.</p><p><a href="' + e(url) + '">Apri Google e autorizza</a></p>')
        f = session.get('oauth')
        if action != 'poll' or not f or f['provider'] != 'microsoft' or (f['expires'] <= time.monotonic()):
            raise ValueError('Richiesta scaduta')
        if time.monotonic() < f['next']:
            return device_page(f, 'Attendere qualche secondo prima di riprovare.')
        f['next'] = time.monotonic() + f['interval']
        r = oauth_post(PROVIDERS['microsoft'][1], {'grant_type': 'urn:ietf:params:oauth:grant-type:device_code', 'client_id': f['client_id'], 'device_code': f['device_code']})
        if r.get('error') in ('authorization_pending', 'slow_down'):
            if r['error'] == 'slow_down':
                f['interval'] += 5
                f['next'] = time.monotonic() + f['interval']
            return device_page(f, 'Consenso non ancora ricevuto.')
        session.pop('oauth', None)
        save_oauth(f, r)
        with db() as c:
            ident = c.execute('SELECT id FROM accounts WHERE host=? AND username=?', (PROVIDERS[f['provider']][0], f['username'])).fetchone()
        return auth_page('Casella collegata', '<p>Autorizzazione e connessione IMAP verificate. Scegli le cartelle da controllare.</p>' + ('<p><a class="btn" href="/folders?id=' + str(ident[0]) + '">Scegli cartelle</a></p>' if ident else '') + '<p><a href="/">Dashboard</a></p>')

    def device_page(f, message=''):
        return auth_page('Autorizza Microsoft', '<p>Apri il sito Microsoft e inserisci il codice <strong>' + e(f['user_code']) + '</strong>. Completa l’eventuale secondo fattore.</p><p><a target="_blank" rel="noopener noreferrer" href="' + e(f['verification_uri']) + '">Apri Microsoft</a></p><form method="post" action="/oauth">' + csrf() + btn('poll', 'Ho autorizzato: verifica') + '</form>', message)

    def oauth_callback(session, query):
        f = session.pop('oauth', None)
        if not f or f['provider'] != 'google' or f['expires'] <= time.monotonic() or (not hmac.compare_digest(field(query, 'state', 128), f['state'])):
            raise ValueError('Consenso non valido')
        result = oauth_post(PROVIDERS['google'][1], {'grant_type': 'authorization_code', 'code': field(query, 'code', 4096), 'client_id': f['client_id'], 'client_secret': f['client_secret'], 'redirect_uri': f['redirect'], 'code_verifier': f['verifier']})
        save_oauth(f, result)
        with db() as c:
            ident = c.execute('SELECT id FROM accounts WHERE host=? AND username=?', (PROVIDERS[f['provider']][0], f['username'])).fetchone()
        return ident[0] if ident else None
    WIZARD_LOCK = threading.Lock()
    ISPDB = 'https://autoconfig.thunderbird.net/v1.1/'
    WIZARD_PROFILES = {'libero.it': ('Libero Mail', 'imapmail.libero.it', ('password',)), 'virgilio.it': ('Virgilio Mail', 'in.virgilio.it', ('password',)), 'tiscali.it': ('Tiscali Mail', 'imap.tiscali.it', ('password',)), 'gmail.com': ('Gmail', 'imap.gmail.com', ('google', 'password')), 'googlemail.com': ('Gmail', 'imap.gmail.com', ('google', 'password')), 'outlook.com': ('Outlook', 'outlook.office365.com', ('microsoft',)), 'hotmail.com': ('Hotmail', 'outlook.office365.com', ('microsoft',)), 'hotmail.it': ('Hotmail', 'outlook.office365.com', ('microsoft',)), 'live.com': ('Microsoft', 'outlook.office365.com', ('microsoft',)), 'live.it': ('Microsoft', 'outlook.office365.com', ('microsoft',)), 'msn.com': ('Microsoft', 'outlook.office365.com', ('microsoft',)), 'yahoo.com': ('Yahoo', 'imap.mail.yahoo.com', ('password',)), 'yahoo.it': ('Yahoo', 'imap.mail.yahoo.com', ('password',)), 'icloud.com': ('iCloud', 'imap.mail.me.com', ('password',)), 'me.com': ('iCloud', 'imap.mail.me.com', ('password',)), 'mac.com': ('iCloud', 'imap.mail.me.com', ('password',))}
    AUTH_NAMES = {'password': 'Password / password per applicazioni', 'google': 'OAuth2 Google', 'microsoft': 'OAuth2 Microsoft'}

    def wizard_host(value):
        value = value.strip().lower().rstrip('.')
        if not re.fullmatch('(?=.{1,253}$)(?:[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?\\.)+[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?', value):
            raise ValueError('Indica un nome DNS valido per il server IMAP.')
        try:
            ipaddress.ip_address(value)
        except ValueError:
            pass
        else:
            raise ValueError('Usa il nome DNS del server, non un indirizzo IP.')
        if 'pec' in value.split('.'):
            raise ValueError('Le caselle PEC sono escluse per prudenza.')
        return value

    def wizard_address(value):
        if not value.isascii() or not valid_email_address_v324(value):
            raise ValueError('Indirizzo email non valido.')
        local, domain = value.rsplit('@', 1)
        return local + '@' + wizard_host(domain)

    def ispdb_parse(raw, address):
        import xml.etree.ElementTree as ET
        if len(raw) > 65536:
            raise ValueError('Configurazione troppo grande.')
        text = raw.decode('utf-8-sig')
        if '\x00' in text or re.search('<!\\s*(?:DOCTYPE|ENTITY)', text, re.I):
            raise ValueError('XML non consentito.')
        root = ET.fromstring(text)
        if root.tag != 'clientConfig':
            return []
        local, domain = address.rsplit('@', 1)
        results = []
        for node in root.findall('./emailProvider/incomingServer')[:12]:
            if node.get('type') != 'imap' or node.findtext('port', '').strip() != '993' or node.findtext('socketType', '').strip().upper() != 'SSL':
                continue
            try:
                host = wizard_host(node.findtext('hostname', '').strip())
            except ValueError:
                continue
            user = node.findtext('username', '%EMAILADDRESS%').strip()
            for k, v in (('%EMAILADDRESS%', address), ('%EMAILLOCALPART%', local), ('%EMAILDOMAIN%', domain)):
                user = user.replace(k, v)
            if not user or len(user) > 254 or (not user.isascii()) or ('%' in user) or any((ord(x) < 32 or ord(x) == 127 for x in user)):
                continue
            for method in node.findall('authentication'):
                value = (method.text or '').strip().lower()
                auth = {'imap.gmail.com': 'google', 'outlook.office365.com': 'microsoft'}.get(host) if value == 'oauth2' else 'password' if value == 'password-cleartext' else None
                if not auth or (auth == 'password' and host == 'outlook.office365.com'):
                    continue
                item = {'host': host, 'username': user, 'auth': auth, 'source': 'Thunderbird ISPDB', 'name': domain}
                if item not in results:
                    results.append(item)
        return results[:8]

    def wizard_discover(address):
        domain = address.rsplit('@', 1)[1]
        if institution(address):
            return []
        if domain in WIZARD_PROFILES:
            name, host, methods = WIZARD_PROFILES[domain]
            return [{'host': host, 'username': address, 'auth': auth, 'source': 'Profilo integrato', 'name': name} for auth in methods]

        class NoRedirect(urllib.request.HTTPRedirectHandler):

            def redirect_request(self, *a, **kw):
                return None
        opener = urllib.request.build_opener(NoRedirect(), urllib.request.HTTPSHandler(context=TLS), urllib.request.ProxyHandler({}))
        req = urllib.request.Request(ISPDB + urllib.parse.quote(domain, safe=''), headers={'User-Agent': 'IPTM-MailGuard/' + VERSION, 'Accept': 'application/xml, text/xml'})
        try:
            with opener.open(req, timeout=8) as response:
                raw = bounded_http_body(response, 65536, 8)
            return ispdb_parse(raw, address)
        except Exception:
            return []

    def wizard_state(session):
        f = session.get('wizard')
        if f and f['expires'] > time.monotonic():
            return f
        session.pop('wizard', None)
        return None

    def wizard_screen(session, message='', manual=False):
        f = wizard_state(session)
        step = f['step'] if f else 1
        names = ('Indirizzo', 'Configurazione', 'Accesso', 'Fine')
        progress = '<ol class="wizard-steps">' + ''.join(('<li' + (' aria-current="step" class="current"' if i == step else '') + '>' + str(i) + '. ' + e(name) + '</li>' for i, name in enumerate(names, 1))) + '</ol>'
        start = '<form method="post" action="/wizard">' + csrf()
        if not f:
            body = '<p>Inserisci il tuo indirizzo. Cercheremo i parametri IMAP in automatico. Solo il dominio viene comunicato al database pubblico Thunderbird; nessuna password.</p>' + start + '<label>Indirizzo email<input name="address" type="email" maxlength="254" required autocomplete="email" placeholder="nome@esempio.it"></label><label>Nome casella (facoltativo)<input name="label" maxlength="80" placeholder="Posta personale"></label>' + btn('discover', 'Trova configurazione') + '</form>'
        elif step == 2:
            body = '<p><strong>' + e(f['address']) + '</strong></p>' + ('<p class="warning">Casella istituzionale: configura soltanto con autorizzazione dell’amministrazione e i parametri IMAP ufficiali. Scansione sospesa: richiede un motore separato. Nessuna ricerca pubblica del dominio. Test antispam di rete e apprendimento Bayes condiviso disattivati. Non utilizzare un gateway personale non autorizzato.</p>' if institution(f['address']) else '')
            if f['choices'] and (not (manual or f.get('manual'))):
                body += '<p>Controlla la configurazione proposta prima di inserire la credenziale.</p>' + start
                for i, c in enumerate(f['choices']):
                    body += '<article><label><input type="radio" name="choice" value="' + str(i) + '"' + (' checked' if i == 0 else '') + '> ' + e(c['name']) + ' · ' + e(AUTH_NAMES[c['auth']]) + '</label><p class="muted">' + e(c['host']) + ' · IMAP 993 · SSL/TLS<br>Utente: ' + e(c['username']) + '<br>Fonte: ' + e(c['source']) + '</p></article>'
                body += btn('select', 'Continua') + '</form>' + start + btn('manual', 'Configurazione manuale') + '</form>'
            else:
                body += '<p>Inserisci i dati ufficiali del provider. Sono supportati IMAP 993 con SSL/TLS e OAuth2 Google/Microsoft. Non usare POP o SMTP.</p>' + start + '<label>Server IMAP<input name="host" required maxlength="253" placeholder="imap.' + e(f['address'].rsplit('@', 1)[1]) + '"></label><label>Nome utente IMAP<input name="username" required maxlength="254" value="' + e(f['address']) + '"></label><label>Autenticazione<select name="auth"><option value="password">Password / password per app</option><option value="google">OAuth2 Google</option><option value="microsoft">OAuth2 Microsoft</option></select></label>' + btn('manual-select', 'Continua') + '</form>'
        elif step == 3:
            c = f['config']
            auth = c['auth']
            body = '<article><strong>' + e(f['address']) + '</strong><p>' + e(c['host']) + ' · IMAP 993 · SSL/TLS<br>' + e(c['username']) + ' · ' + e(AUTH_NAMES[auth]) + '</p></article>' + start
            if auth == 'password':
                if c['host'] == 'imap.gmail.com':
                    body += '<p>Per Gmail con verifica in due passaggi, crea una <a href="https://myaccount.google.com/apppasswords">password per app</a>, se disponibile.</p>'
                elif c['host'] == 'imap.mail.yahoo.com':
                    body += '<p>Per Yahoo usa una password per applicazioni creata nelle impostazioni di sicurezza del tuo account.</p>'
                elif c['host'] == 'imap.mail.me.com':
                    body += '<p>Per iCloud usa una password specifica per app generata nelle impostazioni del tuo Apple Account.</p>'
                body += '<p>Usa la password della casella o una password specifica per applicazioni, se richiesta dal provider. Verifica che il server sopra sia quello ufficiale.</p><label>Password<input name="secret" type="password" required maxlength="8192" autocomplete="new-password"></label>'
            else:
                body += '<p>Accedi sul sito ufficiale del provider; MailGuard non chiede la password del tuo account. È necessario un client OAuth registrato.</p>'
                if auth == 'google':
                    body += '<p>Configura un <a href="https://console.cloud.google.com/apis/credentials">client Web Google</a> con callback HTTPS e dominio ammesso. In HTTP questa modalità non è disponibile; usa una password per app se consentita.</p>'
                else:
                    body += '<p>Registra un client pubblico in <a href="https://entra.microsoft.com/">Microsoft Entra</a> con permesso delegato IMAP.AccessAsUser.All e flusso codice dispositivo.</p>'
                body += '<label>Client ID<input name="client_id" required maxlength="512" autocomplete="off"></label>'
                if auth == 'google':
                    body += '<label>Client secret<input name="client_secret" type="password" required maxlength="1024" autocomplete="new-password"></label>'
            if institution(f['address']):
                body += '<label><input type="checkbox" name="institution_ok" value="1" required> Confermo di essere autorizzato a collegare questa casella a questo server e al filtro locale.</label>'
            body += '<details><summary>Impostazioni avanzate (facoltative)</summary><label>Cartella spam<input name="folder" value="AUTO" maxlength="200" required></label><p class="tiny muted">AUTO rileva una cartella esistente, senza crearne una nuova.</p></details><label><input type="checkbox" name="history" value="1" checked> Analizza anche la posta già presente</label>' + btn('connect', 'Verifica e aggiungi' if auth == 'password' else 'Autorizza la casella') + '</form>'
        else:
            body = '<p class="pill">Connessione verificata</p><p><strong>' + e(f['address']) + '</strong> è stata aggiunta. Scegli le cartelle prima di iniziare la simulazione.</p><p>Destinazione spam: <strong>' + e(f['folder']) + '</strong></p><p>' + ('Il server supporta MOVE. Potrai attivare il filtro dalla dashboard dopo aver verificato i risultati.' if f['move'] else 'Il server non supporta MOVE: usa soltanto la simulazione.') + '</p><p>Nessun messaggio è stato modificato durante la configurazione.</p><p><a href="/">Vai alla dashboard</a></p>'
        if f and step == 4 and f.get('account_id'):
            body += '<p><a class="btn" href="/folders?id=' + str(f['account_id']) + '">Scegli cartelle da controllare</a></p>'
        if f:
            body += start + (btn('back', 'Indietro') if step in (2, 3) else '') + btn('reset', 'Aggiungi un’altra casella' if step == 4 else 'Annulla') + '</form>'
        body += '<p><a href="/">Torna alla dashboard</a></p>'
        result = console_page('Aggiungi una casella', 'Configurazione guidata in quattro passaggi.', '<section class="login wizard-panel">' + progress + body + '</section>', message).decode()
        extra = ' .wizard-panel{max-width:760px;margin:12px auto}.login{max-width:760px}.wizard-steps{display:grid;grid-template-columns:repeat(4,minmax(0,1fr));gap:6px;list-style:none;padding:0;margin:20px 0}.wizard-steps li{border-top:4px solid #d5e0e9;padding:8px 0;font-size:12px;color:#4d6177;overflow-wrap:anywhere}.wizard-steps li.current{border-color:#168b80;color:#075d75;font-weight:750}.login input[type=radio]{display:inline;width:18px;min-height:0;margin:0 6px 0 0;vertical-align:middle}.login article label{margin:0}.login details{margin:16px 0}.login a{overflow-wrap:anywhere}'
        return result.replace('</style>', extra + '</style>', 1).encode()

    def wizard_password(f, password, folder, history):
        cfg = f['config']
        a = {'auth': 'password', 'host': cfg['host'], 'username': cfg['username'], 'secret': encrypt(password), 'client_secret': ''}
        with db() as c:
            if c.execute('SELECT 1 FROM accounts WHERE host=? AND username=?', (a['host'], a['username'])).fetchone():
                raise ValueError('Casella già configurata.')
            if c.execute('SELECT COUNT(*) FROM accounts').fetchone()[0] >= MAX_ACCOUNTS:
                raise ValueError('Limite caselle raggiunto.')
        try:
            with mailbox(a) as client:
                ok(client.select('INBOX', readonly=True))
                if folder.upper() == 'AUTO':
                    folder = discover_junk(client, 'google' if cfg['host'] == 'imap.gmail.com' else 'password')
                ok(client.select(quote(folder), readonly=True))
                caps = b' '.join(ok(client.capability())).upper().split()
        except (imaplib.IMAP4.error, OSError, RuntimeError, ValueError) as exc:
            if isinstance(exc, ValueError) and str(exc) == 'Cartella spam non rilevata: indicare il nome esatto':
                raise ValueError(str(exc)) from None
            raise ValueError('Connessione non riuscita. Controlla server, password per app, accesso IMAP e nome della cartella spam.') from None
        if maintenance() or (STATE / 'update-request.json').exists():
            raise ValueError('Aggiornamento in corso; riprova dopo il riavvio.')
        d = {k: [v] for k, v in dict(action='add', label=f['label'], username=cfg['username'], auth='password', host=cfg['host'], secret=password, folder=folder, threshold='8').items()}
        if history:
            d['history'] = ['1']
        d['choose_folders'] = ['1']
        if institution(f['address']):
            d['institutional'] = ['1']
        mutate(d)
        with LOCK, db() as c:
            ident = c.execute('SELECT id FROM accounts WHERE host=? AND username=?', (a['host'], a['username'])).fetchone()[0]
        f.update(step=4, folder=folder, move=b'MOVE' in caps, account_id=ident)

    def wizard_action(session, d, web, host):
        action = field(d, 'action', 20)
        f = wizard_state(session)
        if action == 'reset':
            session.pop('wizard', None)
            return wizard_screen(session)
        if action == 'discover':
            address = wizard_address(field(d, 'address'))
            label = field(d, 'label', 80, False).strip() or address[:80]
            choices = wizard_discover(address)
            if web.get('scheme', 'https') == 'http':
                choices.sort(key=lambda c: c['auth'] == 'google')
            session['wizard'] = {'address': address, 'label': label, 'step': 2, 'choices': choices, 'expires': time.monotonic() + 900}
            return wizard_screen(session)
        if not f:
            raise ValueError('Procedura scaduta: ricomincia dal tuo indirizzo email.')
        if action == 'back':
            if f['step'] == 3:
                f['step'] = 2
                f.pop('config', None)
            elif f['step'] == 2:
                session.pop('wizard', None)
            return wizard_screen(session)
        if action == 'manual' and f['step'] == 2:
            f['manual'] = True
            return wizard_screen(session, manual=True)
        if action in ('select', 'manual-select') and f['step'] == 2:
            if action == 'select':
                idx = field(d, 'choice', 2)
                if not idx.isdigit() or int(idx) >= len(f['choices']):
                    raise ValueError('Configurazione non valida.')
                cfg = dict(f['choices'][int(idx)])
            else:
                auth = field(d, 'auth', 20)
                server = wizard_host(field(d, 'host', 253))
                username = field(d, 'username')
                if auth not in AUTH_NAMES:
                    raise ValueError('Autenticazione non valida.')
                if auth != 'password' and (server != PROVIDERS[auth][0] or username != f['address']):
                    raise ValueError('OAuth2 richiede il server ufficiale e l’indirizzo email completo.')
                if auth == 'password' and server == 'outlook.office365.com':
                    raise ValueError('Usa OAuth2 per Microsoft Outlook.')
                cfg = dict(host=server, username=username, auth=auth, source='Manuale', name=f['address'])
            f.update(step=3, config=cfg)
            return wizard_screen(session)
        if action == 'connect' and f['step'] == 3:
            if institution(f['address']) and d.get('institution_ok') != ['1']:
                raise ValueError('Autorizzazione istituzionale richiesta')
            folder = field(d, 'folder', 200, False) or 'AUTO'
            history = d.get('history') == ['1']
            if not folder.isascii() or folder.upper() == 'INBOX':
                raise ValueError('Indica una cartella spam IMAP valida, diversa da INBOX.')
            cfg = f['config']
            if cfg['auth'] == 'password':
                wizard_password(f, field(d, 'secret', 8192), folder, history)
                return wizard_screen(session)
            od = {k: [v] for k, v in dict(action='start', provider=cfg['auth'], username=cfg['username'], label=f['label'], client_id=field(d, 'client_id', 512), client_secret=field(d, 'client_secret', 1024, False), folder=folder).items()}
            if not OAUTH_LOCK.acquire(False):
                raise ValueError('Autorizzazione in corso, riprova.')
            try:
                result = oauth_action(session, od, web, host)
                session['oauth']['wizard_new'] = True
                session['oauth']['history'] = history
            except (OSError, RuntimeError, imaplib.IMAP4.error):
                raise ValueError('Provider OAuth non raggiungibile. Riprova e verifica il Client ID.') from None
            finally:
                OAUTH_LOCK.release()
            session.pop('wizard', None)
            return result
        raise ValueError('Passaggio non valido: torna alla configurazione.')
    MANUAL_LIMIT = 20
    MANUAL_LOCK = threading.Lock()

    def institution(value):
        domain = value.rsplit('@', 1)[-1].lower().rstrip('.')
        return any((domain == x or domain.endswith('.' + x) for x in ('interno.gov.it', 'interno.it')))

    def manual_guard():
        if maintenance() or (STATE / 'update-request.json').exists():
            raise ValueError('Aggiornamento in corso')
        if not memory_available():
            raise ValueError('Risorse temporaneamente non disponibili, riprovare')

    def training_folders(client, destination):
        result = []
        for row in ok(client.list()):
            if not isinstance(row, bytes):
                continue
            m = re.fullmatch(b'\\(([^)]*)\\) (?:(?:"(?:[^"\\\\]|\\\\.)*")|NIL) (.+)', row)
            if not m or set(m[1].upper().split()) & {b'\\NOSELECT', b'\\NONEXISTENT'}:
                continue
            raw = m[2]
            if raw.startswith(b'"') and raw.endswith(b'"'):
                raw = re.sub(b'\\\\(["\\\\])', b'\\1', raw[1:-1])
            elif b' ' in raw or raw.startswith(b'{'):
                continue
            try:
                name = raw.decode('ascii')
            except UnicodeError:
                continue
            if not 0 < len(name) <= 200 or any((ord(x) < 32 or ord(x) == 127 for x in name)):
                continue
            if name.upper() == 'INBOX':
                name = 'INBOX'
            if name not in result:
                result.append(name)
            if len(result) > 150:
                raise ValueError('Troppe cartelle IMAP visibili')
        if 'INBOX' not in result:
            ok(client.select('INBOX', readonly=True))
            result.insert(0, 'INBOX')
        return sorted(result, key=lambda x: (x != 'INBOX', x != destination, x.casefold(), x))

    def browse_headers(client, folder, page):
        total = selected_count(client.select(quote(folder), readonly=True))
        validity = response_int(client, 'UIDVALIDITY')
        last = total - (page - 1) * MANUAL_LIMIT
        if last <= 0:
            return (total, validity, [])
        first = max(1, last - MANUAL_LIMIT + 1)
        rows = ok(client.fetch(f'{first}:{last}', '(UID RFC822.SIZE BODY.PEEK[HEADER.FIELDS (FROM SUBJECT DATE)]<0.8192>)'))
        result = []
        uids = set()
        seqs = set()
        for part in rows:
            if isinstance(part, bytes) and part.strip() == b')':
                continue
            if not isinstance(part, tuple) or len(part) != 2 or (not all((isinstance(x, bytes) for x in part))):
                raise ValueError('Risposta IMAP non interpretabile')
            meta, raw = part
            uid = re.findall(b'\\bUID\\s+(\\d+)\\b', meta)
            size = re.findall(b'\\bRFC822\\.SIZE\\s+(\\d+)\\b', meta)
            seq = re.match(b'^(\\d+)\\s+\\(', meta)
            if len(uid) != 1 or len(size) != 1 or (not seq):
                raise ValueError('Metadati IMAP non validi')
            u = int(uid[0])
            n = int(seq[1])
            z = int(size[0])
            if not 1 <= u <= 4294967295 or not first <= n <= last or u in uids or (n in seqs) or (len(raw) > 8192) or (z < 0) or (len(result) >= MANUAL_LIMIT):
                raise ValueError('Identità IMAP non valida')
            uids.add(u)
            seqs.add(n)
            msg = email.parser.BytesHeaderParser(policy=email.policy.default).parsebytes(raw) if raw.endswith((b'\r\n\r\n', b'\n\n')) else {}
            result.append((n, u, z, str(msg.get('Subject', ''))[:300], str(msg.get('From', ''))[:300], str(msg.get('Date', ''))[:100]))
        return (total, validity, sorted(result, reverse=True))

    def training_page(session, query=None, message=''):
        query = query or {}
        aid = int(field(query, 'id', 20, False) or '0')
        folder = field(query, 'folder', 200, False)
        page_no = int(field(query, 'page', 8, False) or '1')
        if not 0 <= aid <= 2 ** 63 - 1 or not 1 <= page_no <= 1000000:
            raise ValueError('Selezione non valida')
        with db() as c:
            accounts = c.execute('SELECT id,label,username FROM accounts ORDER BY label,id').fetchall()
            a = c.execute('SELECT * FROM accounts WHERE id=?', (aid,)).fetchone() if aid else None
        session.pop('training_view', None)
        body = '<section><h2>Sfoglia la casella</h2><p>Legge le cartelle direttamente dal provider, anche quando il filtro è in pausa. La sola consultazione non segna come letto e non sposta messaggi. In INBOX, Segnala spam addestra e sposta esplicitamente nello spam del provider. Addestramento Bayes per casella quando è attivo il namespace dedicato; disabilitato per le caselle istituzionali.</p><form method="get" action="/training" class="filter-form"><label>Casella<select name="id" required><option value="">Seleziona</option>' + ''.join(('<option value="' + e(r['id']) + '"' + (' selected' if aid == r['id'] else '') + '>' + e(r['label']) + ' · ' + e(r['username']) + '</option>' for r in accounts)) + '</select></label><button>Apri casella</button></form><p><a href="/operations">Esiti delle operazioni multiple</a></p>'
        if aid and (not a):
            raise ValueError('Casella non disponibile')
        if not a:
            return console_page('Addestramento antispam', 'Classifica direttamente i messaggi della tua posta.', body + '</section>', message)
        manual_guard()
        with ACCOUNT_LEASES.hold(account_key(a)):
            with mailbox(a) as client:
                folders = training_folders(client, a['folder'])
                folder = folder or 'INBOX'
                if folder not in folders:
                    raise ValueError('Cartella non disponibile')
                total, validity, rows = browse_headers(client, folder, page_no)
        body += '<form method="get" action="/training" class="filter-form"><input type="hidden" name="id" value="' + e(aid) + '"><label>Cartella<select name="folder">' + ''.join(('<option value="' + e(f) + '"' + (' selected' if f == folder else '') + '>' + e(f) + '</option>' for f in folders)) + '</select></label><button>Sfoglia</button></form></section><section><h2>Messaggi · ' + e(folder) + '</h2><p>' + e(total) + ' presenti · pagina ' + e(page_no) + ' · massimo 20 per pagina</p>'
        nonce = secrets.token_urlsafe(24)
        eligible = []
        restricted = restricted_account(a)
        if restricted:
            body += '<p class="warning">Casella istituzionale: addestramento disabilitato; sola consultazione.</p>'
        with db() as c:
            trained = {r[0]: r[1] for r in c.execute('SELECT uid,trained FROM quarantine WHERE account=? AND folder=? AND validity=? AND trained IS NOT NULL', (aid, folder, validity))}
            trained.update({r[0]: r[1] for r in c.execute('SELECT uid,classification FROM manual_learning WHERE account=? AND folder=? AND validity=?', (aid, folder, validity))})
        body += '<form method="post" action="/training">' + csrf() + '<input type="hidden" name="nonce" value="' + e(nonce) + '"><div class="scroll" tabindex="0" role="region" aria-label="Dati tabellari scorrevoli"><table><thead><tr><th>Seleziona</th><th>Oggetto e mittente</th><th>Data</th><th>Dimensione / esito</th></tr></thead><tbody>'
        for _, uid, size, title, sender, date in rows:
            enabled = not restricted and 0 < size <= MAX_BYTES and (uid not in trained)
            if enabled:
                eligible.append(uid)
            body += '<tr><td>' + ('<label><input type="checkbox" name="item_' + str(uid) + '" value="1" aria-label="Seleziona UID ' + str(uid) + '"></label>' if enabled else '—') + '</td><td><strong>' + e(title or '(Oggetto non disponibile)') + '</strong><br>' + e(sender or 'Mittente non disponibile') + (' <a href="/training/preview?uid=' + str(uid) + '">Anteprima testo</a>' if 0 < size <= MAX_BYTES else '') + '</td><td>' + e(date) + '</td><td>' + e(round(size / 1024, 1)) + ' KiB<br>' + e(trained.get(uid, 'Da classificare' if enabled else 'Non addestrabile')) + '</td></tr>'
        body += '</tbody></table></div>'
        session['training_view'] = {'nonce': nonce, 'expires': time.monotonic() + 900, 'account': aid, 'rev': a['rev'], 'folder': folder, 'validity': validity, 'uids': eligible, 'visible': [r[1] for r in rows], 'page': page_no}
        if eligible:
            body += '<label><input type="checkbox" name="all" value="1"> Tutti i messaggi addestrabili di questa pagina</label><label><input type="checkbox" name="confirm" value="1" required> Confermo l’azione scelta sui messaggi selezionati</label>' + btn('learn-spam', 'Impara spam') + btn('learn-ham', 'Impara non spam') + (btn('report-spam', 'Segnala spam: impara e sposta nel provider') if folder == 'INBOX' else '')
        else:
            body += '<p>Nessun messaggio addestrabile in questa pagina.</p>'

        def nav(p, label):
            return '<a class="btn" href="/training?' + e(urllib.parse.urlencode({'id': aid, 'folder': folder, 'page': p})) + '">' + label + '</a>'
        body += '</form><div class="toolbar">' + (nav(page_no - 1, 'Più recenti') if page_no > 1 else '') + (nav(page_no + 1, 'Più vecchi') if total > page_no * MANUAL_LIMIT else '') + '</div><p class="tiny muted">La paginazione segue la numerazione corrente IMAP; durante nuove consegne può cambiare. L’azione verifica UIDVALIDITY e UID reali. I messaggi oltre 25 MiB sono esclusi.</p></section>'
        return console_page('Addestramento antispam', 'Classifica direttamente i messaggi della tua posta.', body, message)

    def training_preview(session, query):
        f = session.get('training_view')
        uid = int(field(query, 'uid', 10))
        if not f or f['expires'] < time.monotonic() or uid not in f['visible']:
            raise ValueError('Pagina scaduta')
        manual_guard()
        with db() as c:
            a = c.execute('SELECT * FROM accounts WHERE id=? AND rev=?', (f['account'], f['rev'])).fetchone()
        if not a:
            raise ValueError('Casella modificata')
        with ACCOUNT_LEASES.hold(account_key(a)):
            with mailbox(a) as client:
                ok(client.select(quote(f['folder']), readonly=True))
                if response_int(client, 'UIDVALIDITY') != f['validity']:
                    raise ValueError('UIDVALIDITY cambiata')
                meta = ok(client.uid('FETCH', str(uid), '(UID RFC822.SIZE)'))
                check_uid(meta, uid)
                sizes = [int(x) for part in meta if isinstance(part, bytes) for x in re.findall(b'RFC822\\.SIZE\\s+(\\d+)', part)]
                if len(sizes) != 1 or not 0 < sizes[0] <= MAX_BYTES:
                    raise ValueError('Dimensione oltre limite')
                parts = ok(client.uid('FETCH', str(uid), f'(UID BODY.PEEK[]<0.{MAX_BYTES + 1}>)'))
                check_uid(parts, uid)
                chunks = [part[1] for part in parts if isinstance(part, tuple) and len(part) == 2 and isinstance(part[1], bytes)]
                if len(chunks) != 1 or len(chunks[0]) != sizes[0]:
                    raise ValueError('Messaggio incompleto')
            msg = email.parser.BytesParser(policy=email.policy.default).parsebytes(chunks[0])
            text = ''
            for part in msg.walk():
                if part.get_content_type() == 'text/plain' and part.get_content_disposition() != 'attachment':
                    try:
                        candidate = part.get_content()
                        if isinstance(candidate, str):
                            text = candidate[:4000]
                            break
                    except (ValueError, TypeError, LookupError, UnicodeError):
                        continue
        back = '/training?' + urllib.parse.urlencode({'id': f['account'], 'folder': f['folder'], 'page': f['page']})
        body = '<section><p><a class="btn" href="' + e(back) + '">Torna alla cartella</a></p><h2>' + e(str(msg.get('Subject', ''))[:300] or '(Oggetto non disponibile)') + '</h2><p>' + e(str(msg.get('From', ''))[:300]) + '</p><p class="muted">Solo testo semplice, massimo 4.000 caratteri. Nessun link attivo, contenuto remoto o allegato aperto; nessuna modifica al messaggio.</p><pre style="white-space:pre-wrap;overflow-wrap:anywhere;font:inherit">' + e(text or 'Anteprima testuale non disponibile.') + '</pre></section>'
        return console_page('Anteprima messaggio', 'Lettura temporanea in sola lettura.', body)

    def selected_items(d, allowed, prefix='item_'):
        selected = []
        for key, value in d.items():
            if key.startswith(prefix):
                suffix = key[len(prefix):]
                if not suffix.isascii() or not suffix.isdigit() or value != ['1'] or (int(suffix) not in allowed):
                    raise ValueError('Selezione non valida: ricarica la pagina')
                selected.append(int(suffix))
            elif key not in ('csrf', 'nonce', 'action', 'confirm', 'all'):
                raise ValueError('Campo inatteso')
        if 'all' in d and d['all'] != ['1']:
            raise ValueError('Selezione non valida')
        if d.get('all') == ['1']:
            selected = list(allowed)
        if not selected or len(selected) > 50 or len(set(selected)) != len(selected) or (d.get('confirm') != ['1']):
            raise ValueError('Seleziona e conferma i messaggi')
        return selected

    def accounts_bulk(session, d):
        f = session.get('account_view')
        action = field(d, 'action', 20)
        if not f or f['expires'] < time.monotonic() or field(d, 'nonce', 128) != f['nonce'] or (action not in ('pause', 'resume', 'rescan', 'scan_now')):
            raise ValueError('Pagina scaduta o azione non valida')
        ids = selected_items(d, f['rows'])
        success = 0
        failed = 0
        if maintenance() or (STATE / 'update-request.json').exists():
            raise ValueError('Aggiornamento in corso')
        with LOCK:
            for aid in ids:
                with db() as c:
                    fresh = c.execute('SELECT rev FROM accounts WHERE id=?', (aid,)).fetchone()
                if not fresh or fresh[0] != f['rows'][aid]:
                    failed += 1
                    continue
                try:
                    mutate({'action': [action], 'id': [str(aid)], 'confirm': ['1']})
                    success += 1
                except (ValueError, sqlite3.Error):
                    failed += 1
        session.pop('account_view', None)
        return 'Azioni sulle caselle: ' + str(success) + ' completate, ' + str(failed) + ' non eseguite. Verifica gli stati delle singole caselle.'

    def manual_identity(kind, p):
        if kind == 'quarantine':
            _, aid, folder, validity, uid = p['identity']
        else:
            aid, folder, validity, uid = (p[k] for k in ('account', 'folder', 'validity', 'uid'))
        return (int(aid), folder, int(validity), int(uid))

    def manual_pending(c):
        result = {}
        for r in c.execute("SELECT batch,kind,payload,state FROM manual_tasks WHERE state IN ('In attesa','In corso') ORDER BY id"):
            try:
                result[manual_identity(r['kind'], json.loads(r['payload']))] = (r['batch'], r['state'])
            except (ValueError, TypeError, KeyError, IndexError):
                continue
        return result

    def manual_enqueue(kind, items, stats=None):
        manual_guard()
        if kind not in ('training', 'quarantine', 'retry') or not 1 <= len(items) <= 50:
            raise ValueError('Lotto non valido')
        batch = secrets.token_hex(12)
        accepted = []
        skipped = 0
        incompatible = 0
        existing = None
        with db() as c:
            c.execute('BEGIN IMMEDIATE')
            manual_guard()
            pending = manual_pending(c)
            for item in items:
                ident = manual_identity(kind, item)
                if ident in pending:
                    skipped += 1
                    existing = pending[ident][0]
                    continue
                aid = ident[0]
                a = c.execute('SELECT host,username,auth,folder,rev FROM accounts WHERE id=?', (aid,)).fetchone()
                if not a:
                    raise ValueError('Casella non disponibile')
                if kind == 'quarantine':
                    if list(a)[:4] != item['account_identity'] or a['rev'] != item['revision']:
                        raise ValueError('Casella modificata: ricarica la quarantena')
                    q = c.execute('SELECT id,account,folder,validity,uid,state,trained FROM quarantine WHERE id=?', (item['identity'][0],)).fetchone()
                    if not q or list(q)[:5] != item['identity'] or q['state'] not in ('Disponibile', 'INBOX'):
                        raise ValueError('Messaggio cambiato: ricarica la quarantena')
                    action = item['action']
                    if action in ('learn-spam', 'learn-ham', 'restore-ham') and q['trained'] is not None or (action in ('restore', 'restore-ham') and (q['state'] != 'Disponibile' or q['folder'] != a['folder'])) or (action in ('move-spam', 'report-spam') and (q['state'] != 'INBOX' or q['folder'] != 'INBOX' or q['trained'] == 'ham')):
                        incompatible += 1
                        continue
                    if action != 'restore' and (institution(a['username']) or institution(a['host']) or c.execute('SELECT 1 FROM institutional_accounts WHERE account=?', (aid,)).fetchone()):
                        incompatible += 1
                        continue
                accepted.append(item)
                pending[ident] = (batch, 'In attesa')
            c.execute("DELETE FROM manual_tasks WHERE state IN ('Completato','Annullato') AND id NOT IN (SELECT id FROM manual_tasks WHERE state IN ('Completato','Annullato') ORDER BY id DESC LIMIT 500)")
            c.executemany('INSERT INTO manual_tasks(batch,kind,payload) VALUES(?,?,?)', [(batch, 'training' if kind == 'retry' else kind, json.dumps(i, separators=(',', ':'))) for i in accepted])
        if stats is not None:
            stats.update(added=len(accepted), skipped=skipped, incompatible=incompatible)
        WAKE.set()
        return batch if accepted else existing

    def training_submit(session, d):
        f = session.get('training_view')
        action = field(d, 'action', 20)
        if not f or f['expires'] < time.monotonic() or field(d, 'nonce', 128) != f['nonce'] or (action not in ('learn-spam', 'learn-ham', 'report-spam')):
            raise ValueError('Pagina scaduta: riapri la casella')
        if action == 'report-spam' and f['folder'] != 'INBOX':
            raise ValueError('Segnalazione con spostamento disponibile soltanto da INBOX')
        ids = selected_items(d, f['uids'])
        with db() as c:
            if not c.execute('SELECT 1 FROM accounts WHERE id=? AND rev=?', (f['account'], f['rev'])).fetchone():
                raise ValueError('Casella modificata: riapri la pagina')
        batch = manual_enqueue('training', [dict(account=f['account'], rev=f['rev'], folder=f['folder'], validity=f['validity'], uid=uid, action=action) for uid in ids])
        session.pop('training_view', None)
        return batch

    def learn_local(raw, classification):
        if classification not in ('spam', 'ham'):
            raise ValueError('Classificazione non valida')
        with ENGINE_GATE.learn():
            with SCORE_CACHE_LOCK:
                SCORE_CACHE.clear()
            with db() as c:
                c.execute("UPDATE engine_settings SET value=CAST(CAST(value AS INTEGER)+1 AS TEXT) WHERE key='score_epoch_v290'")
                c.execute('DELETE FROM score_cache_v290')
            result = rspamd_request('controller', '/learnspam' if classification == 'spam' else '/learnham', raw)
            if result.get('success') is not True:
                raise ValueError('Rspamd non ha confermato l’apprendimento')
            return 1

    @serialized_account(lambda p, *args, **kwargs: p['account'], background=False)
    def train_and_report(p):
        manual_guard()
        if p['folder'] != 'INBOX':
            raise ValueError('Segnalazione disponibile solo da INBOX')
        with LOCK:
            with db() as c:
                a = c.execute('SELECT * FROM accounts WHERE id=? AND rev=?', (p['account'], p['rev'])).fetchone()
                if not a or restricted_account(a) or move_blocked(c, p['account']):
                    raise ValueError('Casella non autorizzata o operazione incerta')
                if c.execute('SELECT 1 FROM restore_exceptions WHERE account=? AND validity=? AND uid=?', (p['account'], p['validity'], p['uid'])).fetchone():
                    raise ValueError('Messaggio protetto come non spam')
            with mailbox(a) as client:
                if b'MOVE' not in b' '.join(ok(client.capability())).upper().split():
                    raise ValueError('MOVE non supportato')
                verify_junk(client, a)
            train_one(dict(p, action='learn-spam'))
            with db() as c:
                row = c.execute('SELECT id FROM quarantine WHERE account=? AND folder=? AND validity=? AND uid=?', (p['account'], p['folder'], p['validity'], p['uid'])).fetchone()
                if not row:
                    c.execute("INSERT INTO quarantine(account,folder,validity,uid,state,trained) VALUES(?,?,?,?,'INBOX','spam')", (p['account'], p['folder'], p['validity'], p['uid']))
                    ident = c.execute('SELECT last_insert_rowid()').fetchone()[0]
                else:
                    ident = row[0]
            return move_selected_spam(ident) + ' Addestramento spam registrato.'

    @serialized_account(lambda p, *args, **kwargs: p['account'], background=False)
    def train_one(p):
        manual_guard()
        aid = p['account']
        folder = p['folder']
        validity = p['validity']
        uid = p['uid']
        classification = {'learn-spam': 'spam', 'learn-ham': 'ham'}[p['action']]
        with LOCK:
            with db() as c:
                a = c.execute('SELECT * FROM accounts WHERE id=? AND rev=?', (aid, p['rev'])).fetchone()
                if not a or restricted_account(a):
                    raise ValueError('Casella cambiata')
                previous = c.execute('SELECT classification FROM manual_learning WHERE account=? AND folder=? AND validity=? AND uid=?', (aid, folder, validity, uid)).fetchone() or c.execute('SELECT trained FROM quarantine WHERE account=? AND folder=? AND validity=? AND uid=? AND trained IS NOT NULL', (aid, folder, validity, uid)).fetchone()
                if previous:
                    if previous[0] != classification:
                        raise ValueError('Classificazione precedente diversa; nessuna modifica')
                    return 'Già classificato; ignorato'
        with mailbox(a) as client:
            ok(client.select(quote(folder), readonly=True))
            if response_int(client, 'UIDVALIDITY') != validity:
                raise ValueError('UIDVALIDITY cambiata')
            meta = ok(client.uid('FETCH', str(uid), '(UID RFC822.SIZE)'))
            check_uid(meta, uid)
            sizes = [int(x) for part in meta if isinstance(part, bytes) for x in re.findall(b'RFC822\\.SIZE\\s+(\\d+)', part)]
            if len(sizes) != 1 or not 0 < sizes[0] <= MAX_BYTES:
                raise ValueError('Dimensione non valida o oltre limite')
            parts = ok(client.uid('FETCH', str(uid), f'(UID BODY.PEEK[]<0.{MAX_BYTES + 1}>)'))
            check_uid(parts, uid)
            chunks = [part[1] for part in parts if isinstance(part, tuple) and len(part) == 2 and isinstance(part[1], bytes)]
            if len(chunks) != 1 or len(chunks[0]) != sizes[0]:
                raise ValueError('Messaggio incompleto')
            raw = clean_headers(chunks[0])
        with LOCK:
            manual_guard()
            with db() as c:
                fresh = c.execute('SELECT * FROM accounts WHERE id=? AND rev=?', (aid, p['rev'])).fetchone()
                if not fresh or restricted_account(fresh):
                    raise ValueError('Casella cambiata')
                if p.get('quarantine_id') is not None:
                    sample = c.execute('SELECT * FROM quarantine WHERE id=?', (p['quarantine_id'],)).fetchone()
                    if not sample or [sample[k] for k in ('account', 'folder', 'validity', 'uid')] != [aid, folder, validity, uid] or sample['state'] not in ('Disponibile', 'INBOX') or sample['trained']:
                        raise ValueError('Messaggio cambiato')
            learned = record_learning(fresh, folder, validity, uid, raw, classification)
            if folder == 'INBOX':
                with db() as c:
                    remember_sample(c, aid, folder, validity, uid, None, raw, 'INBOX')
                    c.execute('UPDATE quarantine SET trained=COALESCE(trained,?) WHERE account=? AND folder=? AND validity=? AND uid=?', (classification, aid, folder, validity, uid))
            return 'Già classificato da altra cartella' if learned is None else 'Apprendimento registrato; nessuno spostamento' if learned else 'Motore: messaggio esaminato, nessun nuovo token; nessuno spostamento'

    def record_learning(a, folder, validity, uid, raw, classification):
        MANUAL_MUTATION.set(True)
        with LOCK:
            return record_learning_locked(a, folder, validity, uid, raw, classification)

    def protect_ham_feedback(c, a, folder, validity, uid, raw):
        protect_exact(c, a, raw)
        if folder.upper() == 'INBOX':
            c.execute('INSERT OR IGNORE INTO restore_exceptions VALUES(?,?,?)', (a['id'], validity, uid))

    def learning_uncertain(c, aid, fingerprint, folder, validity, uid):
        return bool(c.execute('SELECT 1 FROM professional_learn_uncertain WHERE fingerprint=? OR (account=? AND folder=? AND validity=? AND uid=?) LIMIT 1', (fingerprint, aid, folder, validity, uid)).fetchone())

    def record_learning_locked(a, folder, validity, uid, raw, classification):
        if classification not in ('spam', 'ham'):
            raise ValueError('Classificazione non valida')
        if restricted_account(a):
            raise ValueError('Addestramento istituzionale sospeso: richiede un database Bayes separato')
        aid = a['id']
        legacy_fp = hmac.new(KEY.read_bytes().strip(), raw, hashlib.sha256).hexdigest()
        isolated = bayes_isolated()
        fingerprint = hmac.new(bytes.fromhex(campaign_identity(a)), raw, hashlib.sha256).hexdigest() if isolated else legacy_fp
        with db() as c:
            if classification == 'spam' and exact_protected(c, a, raw):
                raise ValueError('Messaggio protetto: usa la correzione esplicita di apprendimento')
            if c.execute('SELECT 1 FROM learn_intent li WHERE (li.account=? AND NOT EXISTS (SELECT 1 FROM professional_learn_uncertain u WHERE u.account=li.account AND u.fingerprint=li.fingerprint)) OR li.fingerprint=? OR li.fingerprint=? LIMIT 1', (aid, fingerprint, legacy_fp)).fetchone() or learning_uncertain(c, aid, fingerprint, folder, validity, uid) or learning_uncertain(c, aid, legacy_fp, folder, validity, uid):
                raise ValueError('Apprendimento precedente incerto: verifica Diagnostica; nessuna ripetizione automatica')
            identity = c.execute('SELECT classification FROM manual_learning WHERE account=? AND folder=? AND validity=? AND uid=?', (aid, folder, validity, uid)).fetchone()
            if identity:
                if identity[0] != classification:
                    raise ValueError('Classificazione precedente diversa; nessuna modifica')
                if classification == 'ham':
                    protect_ham_feedback(c, a, folder, validity, uid, raw)
                return None
            if c.execute('SELECT 1 FROM manual_learning WHERE fingerprint=? AND classification!=? LIMIT 1', (fingerprint, classification)).fetchone():
                raise ValueError('Messaggio già classificato diversamente; verifica la scelta')
            previous = c.execute('SELECT classification FROM manual_learning WHERE fingerprint=? LIMIT 1', (fingerprint,)).fetchone()
            legacy = c.execute('SELECT trained FROM quarantine WHERE account=? AND folder=? AND validity=? AND uid=? AND trained IS NOT NULL', (aid, folder, validity, uid)).fetchone()
        if previous and previous[0] != classification or (legacy and legacy[0] != classification):
            raise ValueError('Messaggio già classificato diversamente; verifica la scelta')
        learned = None
        if not previous and (not legacy):
            with db() as c:
                if c.execute('SELECT 1 FROM learn_intent WHERE fingerprint=? OR (account=? AND (fingerprint=? OR (folder=? AND validity=? AND uid=?)))', (fingerprint, aid, legacy_fp, folder, validity, uid)).fetchone():
                    raise ValueError('Apprendimento precedente incerto: nessuna ripetizione automatica')
                c.execute('INSERT INTO learn_intent VALUES(?,?,?,?,?,?,?)', (fingerprint, aid, folder, validity, uid, classification, int(time.time())))
                if classification == 'ham':
                    protect_ham_feedback(c, a, folder, validity, uid, raw)
            with bayes_context(a):
                learned = learn_local(raw, classification)
        try:
            campaign = campaign_sketch(raw, a)
        except (ValueError, TypeError, OSError, LookupError):
            campaign = None
        with db() as c:
            campaign_record(c, a, campaign, classification)
            feedback_record(c, a, raw, classification)
            c.execute('INSERT INTO manual_learning(account,folder,validity,uid,classification,fingerprint) VALUES(?,?,?,?,?,?)', (aid, folder, validity, uid, classification, fingerprint))
            c.execute('UPDATE quarantine SET trained=? WHERE account=? AND folder=? AND validity=? AND uid=? AND trained IS NULL', (classification, aid, folder, validity, uid))
            if classification == 'ham':
                protect_ham_feedback(c, a, folder, validity, uid, raw)
            c.execute('DELETE FROM learn_intent WHERE fingerprint=?', (fingerprint,))
            event(c, aid, uid, None, 'Addestramento manuale: ' + classification)
        return learned

    def quarantine_bulk(session, d):
        f = session.get('quarantine_view')
        action = field(d, 'action', 20)
        if not f or f['expires'] < time.monotonic() or field(d, 'nonce', 128) != f['nonce'] or (action not in ('restore', 'restore-ham', 'learn-spam', 'learn-ham', 'move-spam', 'report-spam')):
            raise ValueError('Pagina scaduta: riapri la quarantena')
        ids = selected_items(d, f['rows'])
        items = []
        with db() as c:
            for ident in ids:
                q = c.execute('SELECT * FROM quarantine WHERE id=?', (ident,)).fetchone()
                if not q or list((q[k] for k in ('id', 'account', 'folder', 'validity', 'uid'))) != f['rows'][ident]:
                    raise ValueError('Messaggio cambiato: ricarica la quarantena')
                a = c.execute('SELECT host,username,auth,folder,rev FROM accounts WHERE id=?', (q['account'],)).fetchone()
                if not a:
                    raise ValueError('Casella non disponibile')
                if f.get('revisions', {}).get(q['account']) != a['rev']:
                    raise ValueError('Casella modificata: ricarica la quarantena')
                items.append(dict(identity=f['rows'][ident], action=action, account_identity=list(a)[:4], revision=a['rev']))
        stats = {}
        batch = manual_enqueue('quarantine', items, stats)
        session['quarantine_notice'] = str(stats['added']) + ' messaggi accodati; ' + str(stats['skipped']) + ' già in coda (non duplicati); ' + str(stats['incompatible']) + ' non compatibili con l’azione.' + (' Lotto ' + batch[:8] + '.' if batch else '')
        session.pop('quarantine_view', None)
        return batch

    @serialized_account(lambda p, *args, **kwargs: p['identity'][1], background=False)
    def quarantine_task(p):
        ident, aid, folder, validity, uid = p['identity']
        action = p['action']
        if action in ('learn-spam', 'learn-ham'):
            with LOCK.shared(), db() as c:
                q = c.execute('SELECT * FROM quarantine WHERE id=?', (ident,)).fetchone()
                a = c.execute('SELECT * FROM accounts WHERE id=?', (aid,)).fetchone()
                if not q or [q[k] for k in ('id', 'account', 'folder', 'validity', 'uid')] != p['identity'] or q['state'] not in ('Disponibile', 'INBOX') or q['trained']:
                    raise ValueError('Messaggio cambiato')
                if not a or [a[k] for k in ('host', 'username', 'auth', 'folder')] != p['account_identity']:
                    raise ValueError('Configurazione casella cambiata')
                if restricted_account(a):
                    raise ValueError('Training istituzionale sospeso: usa Solo ripristino')
                revision = a['rev']
            return train_one(dict(account=aid, rev=revision, folder=folder, validity=validity, uid=uid, action=action, quarantine_id=ident))
        with LOCK.shared() if action in ('move-spam', 'restore') else LOCK:
            with db() as c:
                q = c.execute('SELECT * FROM quarantine WHERE id=?', (ident,)).fetchone()
                if not q or [q[k] for k in ('id', 'account', 'folder', 'validity', 'uid')] != p['identity']:
                    raise ValueError('Messaggio cambiato')
                a = c.execute('SELECT host,username,auth,folder FROM accounts WHERE id=?', (aid,)).fetchone()
                if not a or list(a) != p['account_identity']:
                    raise ValueError('Configurazione casella cambiata')
                if action in ('move-spam', 'report-spam') and (not c.execute('SELECT 1 FROM accounts WHERE id=? AND rev=?', (aid, p.get('revision'))).fetchone()):
                    raise ValueError('Configurazione casella cambiata')
                if action.startswith('restore') and c.execute("SELECT 1 FROM quarantine WHERE account=? AND state='Esito da verificare' LIMIT 1", (aid,)).fetchone():
                    raise ValueError('Esiste uno spostamento incerto nella casella; verifica dal client')
            return quarantine_action({'action': [action], 'id': [str(ident)], 'confirm': ['1']})

    def manual_paused(c):
        row = c.execute("SELECT value FROM engine_settings WHERE key='manual_paused_v317'").fetchone()
        return bool(row and row[0] == '1')

    def manual_step():
        if not MANUAL_LOCK.acquire(False):
            return False
        try:
            if maintenance() or (STATE / 'update-request.json').exists() or (not memory_available()):
                return False
            with db() as c:
                if manual_paused(c):
                    return False
                rows = c.execute("SELECT * FROM manual_tasks WHERE state='In attesa' AND NOT EXISTS(SELECT 1 FROM manual_retry_v315 r WHERE r.task=manual_tasks.id AND r.next_try>?) ORDER BY id LIMIT 50", (int(time.time()),)).fetchall()
            for row in rows:
                try:
                    p = json.loads(row['payload'])
                    aid = int(p['identity'][1] if row['kind'] == 'quarantine' else p['account'])
                    if aid <= 0:
                        raise ValueError('Identità non valida')
                except (ValueError, TypeError, KeyError, IndexError):
                    with LOCK.shared(), db() as c:
                        c.execute("UPDATE manual_tasks SET state='Da verificare',result='Identità operazione non valida' WHERE id=? AND state='In attesa'", (row['id'],))
                    continue
                lease = ACCOUNT_LEASES.hold(account_key(aid))
                try:
                    lease.__enter__()
                except AccountBusy:
                    continue
                try:
                    with LOCK.shared(), db() as c:
                        c.execute('BEGIN IMMEDIATE')
                        if manual_paused(c) or maintenance() or (STATE / 'update-request.json').exists():
                            return False
                        if c.execute("UPDATE manual_tasks SET state='In corso' WHERE id=? AND state='In attesa'", (row['id'],)).rowcount != 1:
                            continue
                    started = time.monotonic()
                    marker = MANUAL_MUTATION.set(not (row['kind'] in ('quarantine', 'training') and p.get('action') in ('learn-spam', 'learn-ham')))
                    restore_id = p['identity'][0] if row['kind'] == 'quarantine' and p.get('action') in ('restore', 'restore-ham') and type(p['identity'][0]) is int and p['identity'][0] > 0 else 0
                    restore_marker = MANUAL_RESTORE_ID_V317.set(restore_id)
                    pool_marker = MANUAL_POOL.set(not MANUAL_MUTATION.get() or bool(restore_id))
                    retry_kind = None
                    try:
                        result = retry_one(p) if row['kind'] == 'retry' or (row['kind'] == 'training' and p.get('action') == 'retry') else (train_and_report(p) if p.get('action') == 'report-spam' else train_one(p)) if row['kind'] == 'training' else quarantine_task(p)
                        state = 'Completato'
                    except Exception as exc:
                        state = 'Da verificare'
                        reason = recovery_kind(exc)
                        safe_messages = {'Messaggio non disponibile', 'Messaggio già classificato: per recuperarlo usa Solo ripristino', 'Apprendimento precedente incerto: verifica Diagnostica; nessuna ripetizione automatica', 'Apprendimento precedente incerto: nessuna ripetizione automatica', 'Rspamd non ha confermato l’apprendimento', 'Classificazione precedente diversa; nessuna modifica', 'Casella cambiata', 'Messaggio cambiato', 'Configurazione casella cambiata', 'UIDVALIDITY cambiata', 'Identità della cartella cambiata: recuperare dal client di posta', 'Messaggio incompleto', 'Dimensione non valida o oltre limite', 'Esiste uno spostamento incerto nella casella; verifica dal client'}
                        safe_messages.update({'Messaggio non identificabile','Dimensione messaggio non verificabile','Dimensione FETCH diversa da RFC822.SIZE','UID FETCH incoerente','Offset FETCH incoerente','Identità o contenuto non confermati','Messaggio troppo grande per addestramento: usa il solo ripristino','Messaggio senza separatore MIME','Metadati IMAP mancanti','Metadati IMAP non validi','MOVE non supportato','Spostamento precedente da verificare in Diagnostica','Risorse temporaneamente non disponibili, riprovare','Risposta IMAP oltre limite','La cartella spam configurata è cambiata','Aggiornamento in corso'})
                        label = reason[0] if reason else str(exc) if isinstance(exc, ValueError) and str(exc) in safe_messages else type(exc).__name__
                        result = 'Operazione non completata (' + label + '); verifica stato e identità. Nessuna ripetizione di azioni incerte.'
                        if not MANUAL_MUTATION.get() and reason and (reason[0] in ('DNS temporaneamente indisponibile', 'DNS: nome non risolto', 'Connessione IMAP interrotta o timeout', 'Rete o server IMAP indisponibile', 'OAuth temporaneamente indisponibile')):
                            retry_kind = reason
                    finally:
                        MANUAL_POOL.reset(pool_marker)
                        MANUAL_RESTORE_ID_V317.reset(restore_marker)
                        MANUAL_MUTATION.reset(marker)
                    perf_add(manual_count=1, manual_seconds=time.monotonic() - started)
                    LOG.info('Coda manuale: task=%s stato=%s durata=%.2fs', row['id'], state, time.monotonic()-started)
                    with LOCK.shared(), db() as c:
                        if retry_kind:
                            old = c.execute('SELECT attempts FROM manual_retry_v315 WHERE task=?', (row['id'],)).fetchone()
                            attempts = (old[0] if old else 0) + 1
                            if attempts <= 5:
                                delay = min(retry_kind[2], retry_kind[1] * 2 ** (attempts - 1))
                                state = 'In attesa'
                                result = f'Preflight {retry_kind[0]}: nuovo tentativo {attempts}/5 fra {delay} s. Nessun apprendimento eseguito.'
                                c.execute('INSERT OR REPLACE INTO manual_retry_v315 VALUES(?,?,?)', (row['id'], attempts, int(time.time()) + delay))
                        if state != 'In attesa':
                            c.execute('DELETE FROM manual_retry_v315 WHERE task=?', (row['id'],))
                        c.execute('UPDATE manual_tasks SET state=?,result=? WHERE id=?', (state, result, row['id']))
                    return True
                finally:
                    lease.__exit__(None, None, None)
            return False
        finally:
            MANUAL_LOCK.release()
    EVENT_VIEWS = {'all': 'Tutte', 'moves': 'Spostamenti', 'suspects': 'Sospetti', 'errors': 'Errori / esiti incerti', 'learning': 'Apprendimento'}
    EVENT_PREDICATES = {'moves': "(instr(lower(ev.action),'move')>0 OR instr(lower(ev.action),'ripristino')>0)", 'suspects': "instr(lower(ev.action),'sospetto')>0", 'errors': "(instr(lower(ev.action),'errore')>0 OR instr(lower(ev.action),'fallit')>0 OR instr(lower(ev.action),'incerto')>0 OR instr(lower(ev.action),'parziale')>0 OR instr(lower(ev.action),'senza copyuid')>0)", 'learning': "(instr(lower(ev.action),'apprendimento')>0 OR instr(lower(ev.action),'addestramento')>0)"}

    def select_options(items, selected):
        return ''.join(('<option value="' + e(value) + '"' + (' selected' if value == selected else '') + '>' + e(label) + '</option>' for value, label in items))

    def view_page_number(query):
        value = field(query, 'page', 6, False) or '1'
        if not value.isascii() or not value.isdigit() or (not 1 <= int(value) <= 10000):
            raise ValueError('Pagina non valida')
        return int(value)

    def pager(path, params, page_no, total, size=50):

        def link(n, label):
            return '<a class="btn secondary" href="' + e(path + '?' + urllib.parse.urlencode(dict(params, page=n))) + '">' + label + '</a>'
        pages = max(1, (total + size - 1) // size)
        return '<nav class="pager" aria-label="Paginazione">' + (link(page_no - 1, 'Precedente') if page_no > 1 else '<span></span>') + '<span>Pagina ' + e(page_no) + ' / ' + e(pages) + ' · ' + e(total) + ' record</span>' + (link(page_no + 1, 'Successiva') if page_no < pages else '<span></span>') + '</nav>'

    def activity_page(query=None):
        query = query or {}
        page_no = view_page_number(query)
        kind = field(query, 'kind', 16, False) or 'all'
        account = field(query, 'account', 20, False)
        search = field(query, 'q', 100, False).strip()
        if kind not in EVENT_VIEWS or (account and (not account.isascii() or not account.isdigit() or (not 1 <= int(account) <= 2 ** 63 - 1))):
            raise ValueError('Filtro non valido')
        clauses = []
        args = []
        if kind != 'all':
            clauses.append(EVENT_PREDICATES[kind])
        if account:
            clauses.append('ev.account=?')
            args.append(int(account))
        if search:
            clauses.append("instr(lower(COALESCE(ev.action,'')||' '||COALESCE(a.label,'')||' '||COALESCE(CAST(ev.uid AS TEXT),'')),lower(?))>0")
            args.append(search)
        base = ' FROM events ev LEFT JOIN accounts a ON a.id=ev.account' + (' WHERE ' + ' AND '.join(clauses) if clauses else '')
        with db() as c:
            accounts = c.execute('SELECT id,label FROM accounts ORDER BY label,id').fetchall()
            count = c.execute('SELECT COUNT(*)' + base, args).fetchone()[0]
            page_no = min(page_no, max(1, (count + 49) // 50))
            rows = c.execute("SELECT ev.*,COALESCE(a.label,'Account rimosso') AS label" + base + ' ORDER BY ev.id DESC LIMIT 50 OFFSET ?', args + [(page_no - 1) * 50]).fetchall()
        body = '<section><h2>Filtra attività</h2><form class="filter-form" method="get" action="/activity"><label>Casella<select name="account">' + select_options([('', 'Tutte')] + [(str(a['id']), a['label']) for a in accounts], account) + '</select></label><label>Tipo<select name="kind">' + select_options(list(EVENT_VIEWS.items()), kind) + '</select></label><label>Cerca esito, casella o UID<input name="q" maxlength="100" value="' + e(search) + '"></label><button>Filtra</button></form><p><a href="/activity">Azzera filtri</a></p><p class="muted tiny">Registro locale con conservazione configurabile in Manutenzione, non uno storico completo delle email. Gli esiti MOVE rappresentano la risposta IMAP; gli eventi di tentativo non sono spostamenti confermati.</p></section><section><h2>Risultati</h2>'
        if rows:
            body += '<div class="scroll" tabindex="0" role="region" aria-label="Registro attività"><table><thead><tr><th scope="col">Data UTC</th><th scope="col">Casella</th><th scope="col">UID</th><th scope="col">Score</th><th scope="col">Esito</th></tr></thead><tbody>'
            for r in rows:
                body += '<tr>' + ''.join(('<td>' + e(r[k] if r[k] is not None else '—') + '</td>' for k in ('created', 'label', 'uid', 'score', 'action'))) + '</tr>'
            body += '</tbody></table></div>'
        else:
            body += '<p class="empty-state">Nessun evento corrispondente.</p>'
        return console_page('Registro attività', 'Consulta e filtra gli eventi registrati senza accedere al corpo delle email.', body + pager('/activity', {'account': account, 'kind': kind, 'q': search}, page_no, count) + '</section>')
    OP_STATES = ('In attesa', 'In corso', 'Completato', 'Da verificare', 'Annullato')

    def operations_page(message='', query=None):
        query = query or {}
        page_no = view_page_number(query)
        state = field(query, 'state', 30, False)
        batch = field(query, 'batch', 64, False)
        if state and state not in OP_STATES:
            raise ValueError('Stato non valido')
        clauses = []
        args = []
        if state:
            clauses.append('state=?')
            args.append(state)
        if batch:
            clauses.append('instr(batch,?)=1')
            args.append(batch)
        where = ' WHERE ' + ' AND '.join(clauses) if clauses else ''
        with db() as c:
            counts = {r[0]: r[1] for r in c.execute('SELECT state,COUNT(*) FROM manual_tasks GROUP BY state')}
            paused = manual_paused(c)
            unknown_uid = c.execute("SELECT COUNT(*) FROM quarantine WHERE state='Ripristinato · UID non noto'").fetchone()[0]
            count = c.execute('SELECT COUNT(*) FROM manual_tasks' + where, args).fetchone()[0]
            page_no = min(page_no, max(1, (count + 49) // 50))
            rows = c.execute('SELECT id,batch,kind,payload,state,result,created FROM manual_tasks' + where + ' ORDER BY id DESC LIMIT 50 OFFSET ?', args + [(page_no - 1) * 50]).fetchall()
            labels = {r['id']: r['label'] for r in c.execute('SELECT id,label FROM accounts')}
        body = '<div class="status-strip">' + ''.join((indicator(k, counts.get(k, 0), '/operations?' + urllib.parse.urlencode({'state': k}), k == 'Da verificare') for k in OP_STATES)) + '</div><section><h2>Filtra operazioni</h2><form method="get" action="/operations" class="filter-form"><label>Stato<select name="state">' + select_options([('', 'Tutti')] + [(k, k) for k in OP_STATES], state) + '</select></label><label>ID lotto (anche prefisso)<input name="batch" maxlength="64" value="' + e(batch) + '"></label><button>Filtra</button></form><p><a href="/operations">Azzera filtri</a> · <a href="/training">Addestramento</a> · <a href="/quarantine">Quarantena</a></p></section><section><h2>Esiti delle operazioni</h2><p class="muted">Se il servizio si arresta durante un’azione, questa non viene ripetuta automaticamente. Verifica gli esiti incerti nel client di posta.</p>'
        total = sum(counts.values())
        finished = sum(counts.get(k, 0) for k in ('Completato', 'Da verificare', 'Annullato'))
        with PERF_LOCK:
            perf = dict(PERF)
        seconds = perf.get('manual_seconds', 0)
        rate = 60 * perf.get('manual_count', 0) / seconds if seconds > 0 else None
        body += '<p role="status"><strong>Coda manuale: ' + ('in pausa' if paused else 'attiva') + '</strong> · Esiti registrati: ' + str(finished) + ' / ' + str(total) + '</p><progress aria-label="Avanzamento operazioni" value="' + str(finished) + '" max="' + str(max(1,total)) + '"></progress>'
        if rate is not None:
            body += '<p>Velocità durante elaborazione: ' + format(rate, '.2f') + ' operazioni/min (da avvio servizio).</p>'
        body += '<form method="post" action="/operations">' + csrf() + btn('resume' if paused else 'pause', 'Riprendi coda' if paused else 'Metti in pausa la coda') + '</form><p class="muted">La pausa non interrompe un messaggio già preso in carico e non sospende la scansione automatica.</p>'
        if unknown_uid:
            body += '<p class="warning">Ripristini precedenti con UID non noto: ' + str(unknown_uid) + '. Controllare INBOX e Diagnostica; non ripetere automaticamente MOVE o apprendimento.</p>'
        if counts.get('In attesa', 0):
            body += '<details><summary>Annulla le operazioni in attesa</summary><form method="post" action="/operations">' + csrf() + '<label><input type="checkbox" name="confirm" value="1" required> Confermo: annulla tutte le azioni ancora in attesa, non quelle in corso</label>' + btn('cancel', 'Annulla attese') + '</form></details>'
        if rows:
            body += '<div class="scroll" tabindex="0" role="region" aria-label="Registro operazioni"><table><thead><tr><th scope="col">Data UTC / lotto</th><th scope="col">Casella / cartella / azione / UID</th><th scope="col">Stato</th><th scope="col">Esito</th></tr></thead><tbody>'
            for r in rows:
                try:
                    p = json.loads(r['payload'])
                    uid = p.get('uid') if r['kind'] in ('training', 'retry') else p['identity'][-1]
                    aid = p['account'] if r['kind'] in ('training', 'retry') else p['identity'][1]
                    folder = p['folder'] if r['kind'] in ('training', 'retry') else p['identity'][2]
                    action = p['action']
                    label = labels.get(aid, 'Casella ' + str(aid))
                except (TypeError, KeyError, IndexError, ValueError):
                    uid = '—'
                    folder = '—'
                    action = 'Dati operazione non validi'
                    label = '—'
                cls = 'state-good' if r['state'] == 'Completato' else 'state-warn' if r['state'] == 'Da verificare' else 'state-muted'
                body += '<tr><td>' + e(r['created']) + '<br><a href="/operations?' + e(urllib.parse.urlencode({'batch': r['batch']})) + '">' + e(r['batch'][:8]) + '</a></td><td>' + e(label) + ' · ' + e(folder) + '<br>' + e(action) + ' · UID ' + e(uid) + '</td><td><span class="state ' + cls + '">' + e(r['state']) + '</span></td><td>' + e(r['result'] or '—') + '</td></tr>'
            body += '</tbody></table></div>'
        else:
            body += '<p class="empty-state">Nessuna operazione corrispondente.</p>'
        return console_page('Operazioni multiple', 'Avanzamento, esiti e recupero delle operazioni per messaggio.', body + pager('/operations', {'state': state, 'batch': batch}, page_no, count) + '</section>', message)
    FAST_ALLOWED = contextvars.ContextVar('fast_allowed', default=False)
    NO_SHARED_BAYES = contextvars.ContextVar('no_shared_bayes', default=False)

    def fast_engine_mode():
        return '0'

    def fast_engine_enabled():
        return fast_engine_mode() in ('1', '2')

    def cgroup_usage():
        try:
            rel = next((x[3:] for x in Path('/proc/self/cgroup').read_text().splitlines() if x.startswith('0::')))
            root = Path('/sys/fs/cgroup') / rel.lstrip('/')
            current_bytes = int((root / 'memory.current').read_text())
            limit = (root / 'memory.max').read_text().strip()
            return (current_bytes, int(limit) if limit != 'max' else None)
        except (OSError, ValueError, StopIteration):
            return (None, None)

    def cgroup_cpu():
        try:
            rel = next((x[3:] for x in Path('/proc/self/cgroup').read_text().splitlines() if x.startswith('0::')))
            root = Path('/sys/fs/cgroup') / rel.lstrip('/')
            quota, period = (root / 'cpu.max').read_text().split()
            stats = dict((line.split() for line in (root / 'cpu.stat').read_text().splitlines()))
            return ('senza quota locale' if quota == 'max' else f'{100 * int(quota) / int(period):.0f}% di un core', int(stats.get('nr_throttled', 0)), int(stats.get('throttled_usec', 0)) / 1000000.0)
        except (OSError, ValueError, ZeroDivisionError, StopIteration):
            return ('non rilevabile', None, None)

    def record_failure(c, aid, folder, validity, uid):
        c.execute("INSERT OR REPLACE INTO failed_messages VALUES(?,?,?,?,?,'Da riesaminare')", (aid, folder, validity, uid, int(time.time())))

    @serialized_account(lambda p, *args, **kwargs: p['account'], background=False)
    def retry_one(p):
        manual_guard()
        aid = p['account']
        folder = p['folder']
        validity = p['validity']
        uid = p['uid']
        with LOCK:
            with db() as c:
                a = c.execute('SELECT * FROM accounts WHERE id=? AND rev=?', (aid, p['rev'])).fetchone()
                failed = c.execute('SELECT 1 FROM failed_messages WHERE account=? AND folder=? AND validity=? AND uid=?', (aid, folder, validity, uid)).fetchone()
            if not a or not failed:
                raise ValueError('Identità non più disponibile')
            with mailbox(a) as client:
                ok(client.select(quote(folder), readonly=True))
                if response_int(client, 'UIDVALIDITY') != validity:
                    raise ValueError('UIDVALIDITY cambiata')
                size = message_size(client, uid, {})
                if size > MAX_BYTES:
                    raise ValueError('Messaggio oltre limite analisi completa')
                parts = ok(client.uid('FETCH', str(uid), f'(UID BODY.PEEK[]<0.{MAX_BYTES + 1}>)'))
                check_uid(parts, uid)
                chunks = [x[1] for x in parts if isinstance(x, tuple) and isinstance(x[1], bytes)]
                if len(chunks) != 1 or len(chunks[0]) != size:
                    raise ValueError('Messaggio incompleto')
                manual_guard()
                score, details = evaluate_message(chunks[0], dict(a, active=0))
                with db() as c:
                    if av_retry_needed(details, professional_policy(c, aid)):
                        if folder == 'INBOX':
                            defer_av(c, a, validity, uid)
                        return 'Antivirus non completato; riesame ancora pendente.'
                    pending_av = folder == 'INBOX' and c.execute('SELECT 1 FROM av_retry_v310 WHERE account=? AND validity=? AND uid=?', (aid, validity, uid)).fetchone()
                    if pending_av and a['active'] and (av_mode() != 'off') and current(c, a):
                        c.execute('UPDATE av_retry_v310 SET rev=?,next_try=0 WHERE account=? AND validity=? AND uid=?', (a['rev'], aid, validity, uid))
                        return 'Riesame in sola lettura riuscito; accodato al filtro automatico attivo.'
                    if folder == 'INBOX':
                        c.execute('DELETE FROM av_retry_v310 WHERE account=? AND validity=? AND uid=?', (aid, validity, uid))
                    c.execute('DELETE FROM failed_messages WHERE account=? AND folder=? AND validity=? AND uid=?', (aid, folder, validity, uid))
                    event(c, aid, uid, score, 'Riesame errore · ' + folder + ' · sola lettura')
                    if folder == 'INBOX':
                        remember_sample(c, aid, folder, validity, uid, score, chunks[0], 'INBOX', details)
                return 'Riesame completato; punteggio ' + str(score) + '; nessuno spostamento'

    def diagnostic_action(d):
        if maintenance() or (STATE / 'update-request.json').exists():
            raise ValueError('Aggiornamento in corso')
        action = field(d, 'action', 20)
        if action == 'reconcile-move':
            if d.get('confirm') != ['1']:
                raise ValueError('Conferma richiesta')
            return reconcile_move(int(field(d, 'id', 20)), field(d, 'intent', 64))
        if action == 'ack-learn':
            if d.get('confirm') != ['1']:
                raise ValueError('Conferma richiesta')
            aid = int(field(d, 'id', 20))
            stamp = field(d, 'intent', 64)
            with LOCK, db() as c:
                row = next((r for r in c.execute('SELECT li.* FROM learn_intent li WHERE li.account=? AND NOT EXISTS (SELECT 1 FROM professional_learn_uncertain u WHERE u.account=li.account AND u.fingerprint=li.fingerprint)', (aid,)) if hmac.compare_digest(intent_key(r), stamp)), None)
                if not row:
                    raise ValueError('Apprendimento cambiato: ricarica Diagnostica')
                c.execute('INSERT OR IGNORE INTO professional_learn_uncertain VALUES(?,?,?,?,?,?,?,?)', (*tuple(row), int(time.time())))
                admin_event(c, 'learn_uncertain_ack', aid)
                event(c, aid, row['uid'], None, 'Apprendimento incerto archiviato: nessuna ripetizione')
            return 'Incertezza archiviata; il messaggio resta escluso da nuove operazioni Bayes. Nessun addestramento eseguito.'
        if action == 'ack-move':
            if d.get('confirm') != ['1']:
                raise ValueError('Conferma richiesta')
            aid = int(field(d, 'id', 20))
            stamp = field(d, 'intent', 64)
            with LOCK, db() as c:
                row = c.execute('SELECT * FROM move_intent WHERE account=?', (aid,)).fetchone()
                if not row or not hmac.compare_digest(intent_key(row), stamp):
                    raise ValueError('Esito cambiato: ricarica Diagnostica')
                c.execute('DELETE FROM move_intent WHERE account=?', (aid,))
                c.execute("UPDATE quarantine SET state='Esito verificato manualmente' WHERE account=? AND folder=? AND validity=? AND uid=? AND state='Esito da verificare'", (aid, row['folder'], row['validity'], row['uid']))
                next_row = c.execute("SELECT folder,validity,uid FROM quarantine WHERE account=? AND state='Esito da verificare' ORDER BY id LIMIT 1", (aid,)).fetchone()
                if next_row:
                    c.execute('INSERT INTO move_intent VALUES(?,?,?,?,?,?)', (aid, next_row['folder'], next_row['validity'], next_row['uid'], 'restore', time.time_ns()))
                c.execute("UPDATE accounts SET enabled=0,active=0,rev=rev+1,status='Verifica manuale registrata; riprendere in simulazione' WHERE id=?", (aid,))
                event(c, aid, row['uid'], None, 'Esito MOVE verificato manualmente; nessuna azione remota')
            return
        if action == 'retry':
            if d.get('confirm') != ['1']:
                raise ValueError('Conferma richiesta')
            page = diagnostic_page_number(d)
            with db() as c:
                rows = c.execute('SELECT f.*,a.rev FROM failed_messages f JOIN accounts a ON a.id=f.account ORDER BY f.created,f.account,f.folder,f.validity,f.uid LIMIT 20 OFFSET ?', ((page - 1) * 20,)).fetchall()
            if d.get('selected') == ['1']:
                chosen = {k[5:] for k, v in d.items() if k.startswith('item_') and v == ['1']}
                rows = [r for r in rows if retry_key(r) in chosen]
            if not rows:
                raise ValueError('Nessun errore selezionato')
            manual_enqueue('retry', [dict(account=r['account'], folder=r['folder'], validity=r['validity'], uid=r['uid'], rev=r['rev'], action='retry') for r in rows])
            return
        raise ValueError('Operazione non valida')

    def retry_key(r):
        return hashlib.sha256(json.dumps([r['account'], r['folder'], r['validity'], r['uid']], ensure_ascii=True, separators=(',', ':')).encode()).hexdigest()[:32]

    def diagnostic_page_number(q):
        n = q.get('page', ['1'])
        if len(n) != 1 or not re.fullmatch('[1-9][0-9]{0,5}', n[0]):
            raise ValueError('Pagina non valida')
        return int(n[0])

    def intent_key(row):
        return hmac.new(CSRF.get().encode(), json.dumps(list(row), separators=(',', ':')).encode(), hashlib.sha256).hexdigest()

    def diagnostics_page(live=False, page=1):
        used, limit = cgroup_usage()
        quota, throttled, throttle_seconds = cgroup_cpu()
        with db() as c:
            rows = c.execute('SELECT f.*,a.label FROM failed_messages f JOIN accounts a ON a.id=f.account ORDER BY f.created,f.account,f.folder,f.validity,f.uid LIMIT 20 OFFSET ?', ((page - 1) * 20,)).fetchall()
            total = c.execute('SELECT count(*) FROM failed_messages').fetchone()[0]
            accounts = c.execute('SELECT a.label,a.status,a.enabled,a.active,r.failures,r.next_try FROM accounts a LEFT JOIN account_retry r ON r.account=a.id AND r.rev=a.rev ORDER BY a.id').fetchall()
            restricted = c.execute('SELECT count(*) FROM institutional_accounts').fetchone()[0]
            intents = c.execute('SELECT * FROM move_intent ORDER BY account').fetchall()
            evidence_accounts = {r[0] for r in c.execute('SELECT account FROM professional_move_evidence')}
            uncertain_learn = c.execute('SELECT li.* FROM learn_intent li WHERE NOT EXISTS (SELECT 1 FROM professional_learn_uncertain u WHERE u.account=li.account AND u.fingerprint=li.fingerprint) ORDER BY li.created LIMIT 50').fetchall()
            archived_learn = c.execute('SELECT COUNT(*) FROM professional_learn_uncertain').fetchone()[0]
            learn_total = c.execute('SELECT count(*) FROM learn_intent li WHERE NOT EXISTS (SELECT 1 FROM professional_learn_uncertain u WHERE u.account=li.account AND u.fingerprint=li.fingerprint)').fetchone()[0]
            cached = c.execute('SELECT count(*) FROM score_cache_v290 WHERE expires>?', (int(time.time()),)).fetchone()[0]
            sync_jobs = c.execute('SELECT COUNT(*) FROM junk_sync_v290').fetchone()[0]
            campaigns = c.execute('SELECT COUNT(*) FROM campaign_v292 WHERE created>=?', (int(time.time()) - CAMPAIGN_TTL,)).fetchone()[0]
        body = performance_panel() + '<section><h2>Stato risorse</h2><p>Quota CPU del servizio controllata da systemd. Il pannello non modifica direttamente i privilegi di sistema.</p><p>RAM disponibile: ' + e(available_kib() // 1024) + ' MiB. Cgroup: ' + e(f'{used // 1024 ** 2} MiB / ' + (str(limit // 1024 ** 2) + ' MiB' if limit is not None else 'nessuna quota locale') if used is not None else 'non rilevabile') + '.</p><p>Quota CPU: ' + e(quota) + ' · periodi limitati: ' + e(throttled if throttled is not None else '—') + ' · tempo cumulativo di throttling: ' + e(f'{throttle_seconds:.1f} s' if throttle_seconds is not None else '—') + '.</p><p><a class="btn" href="/diagnostics' + ('' if live else '?live=1') + '">' + ('Ferma aggiornamento automatico' if live else 'Aggiornamento automatico (15 s)') + '</a></p>'
        body += '<h3>Recovery automatico connessioni</h3><p>Ripresa dalla posizione salvata; nessun cambio DNS o credenziali, nessuna ripetizione di MOVE incerti. I retry usano attese progressive. I conteggi precedenti restano disponibili.</p>'
        for a in accounts:
            body += '<p><strong>' + e(a['label']) + '</strong> · ' + e(a['status']) + (' · prossimo tentativo tra ' + e(max(0, a['next_try'] - int(time.time()))) + ' s' if a['enabled'] and a['next_try'] is not None else '') + '</p>'
        body += '</section><section><h2>Operazioni da verificare</h2><p>Gli spostamenti incerti non vengono ripetuti. Controlla il client di posta prima di confermare. La conferma non sposta messaggi e lascia la casella in pausa.</p>'
        if not intents:
            body += '<p>Nessuno spostamento incerto registrato.</p>'
        for r in intents:
            body += '<p>Casella ' + e(r['account']) + ' · ' + e(r['folder']) + ' · UID ' + e(r['uid']) + ' / validità ' + e(r['validity']) + '</p>'
            if not live:
                hidden = csrf() + '<input type="hidden" name="id" value="' + e(r['account']) + '"><input type="hidden" name="intent" value="' + intent_key(r) + '">'
                if r['account'] in evidence_accounts:
                    body += '<form method="post" action="/diagnostics">' + hidden + '<label><input type="checkbox" name="confirm" value="1" required> Verifica sorgente e destinazione in sola lettura</label>' + btn('reconcile-move', 'Verifica esito tramite IMAP') + '</form>'
                body += '<form method="post" action="/diagnostics">' + hidden + '<label><input type="checkbox" name="confirm" value="1" required> Ho verificato la casella nel client; accetto di chiudere la segnalazione locale</label>' + btn('ack-move', 'Registra verifica manuale') + '</form>'
        body += '<h3>Apprendimenti incerti: ' + e(learn_total) + '</h3><p>Non ripetuti automaticamente. Il registro conserva l’impronta, non il testo. Verificare il database Bayes prima di qualsiasi correzione.</p>'
        for r in uncertain_learn:
            body += '<p>Casella ' + e(r['account']) + ' · ' + e(r['folder']) + ' · UID ' + e(r['uid']) + ' / validità ' + e(r['validity']) + ' · ' + e(r['classification']) + '</p>'
            if not live:
                body += '<form method="post" action="/diagnostics">' + csrf() + '<input type="hidden" name="id" value="' + e(r['account']) + '"><input type="hidden" name="intent" value="' + intent_key(r) + '"><label><input type="checkbox" name="confirm" value="1" required> Archivia l’incertezza senza ripetere l’apprendimento; il messaggio non sarà riaddestrato</label>' + btn('ack-learn', 'Archivia esito incerto') + '</form>'
        body += '<p>Apprendimenti incerti archiviati e protetti da ripetizione: ' + e(archived_learn) + '. Le altre email potranno essere addestrate dopo la presa visione.</p>'
        body += '</section><section><h2>Cache e sincronizzazione</h2><p>Risultati non scaduti in cache: ' + e(cached) + ' · caselle con sincronizzazione spam attivata: ' + e(sync_jobs) + '. La cache persistente è usata soltanto per analisi in sola lettura; Gmail può riutilizzare i risultati tra etichette con identità X-GM-MSGID verificata.</p><p><a href="/quarantine">Stato della sincronizzazione</a></p></section><section><h2>Rspamd — motore nativo</h2><p>Motore Rspamd persistente e controlli reputazionali DNS attivi. WebUI ufficiale sulla porta 11334, con lo stesso schema HTTP/HTTPS del pannello e password dedicata. Le caselle istituzionali restano escluse dal motore condiviso.</p>' + rspamd_ui_link()
        body += native_stats_panel()
        body += '<p>' + e(av_component_status()) + '</p>'
        body += '<p>Componenti opzionali: installazione esplicita da SSH come root. ClamAV disattivato per default. <code>--av-light</code> (solo clamscan + freshclam); <code>--av-daemon</code> (solo clamd + clamdscan); <code>--av-off</code> (disattiva la scansione MailGuard senza fermare il demone condiviso); <code>--qr</code> (zbarimg). Nessuna installazione automatica dalla UI. <a href="/antivirus">Configura antivirus dal web</a>.</p>'
        body += '<p>Bayes: ' + ('namespace distinto per account; apprendimento condiviso precedente conservato ma non applicato' if bayes_isolated() else 'modello precedente condiviso; installare il pacchetto SSH per isolamento') + '.</p>'
        body += '<p>IMAP IDLE: notifica in sola lettura ove supportata, con polling di riserva. Campagne locali apprese: ' + e(campaigns) + '. Antivirus ClamAV: ' + e(av_health()) + '. Le euristiche restano segnali. Le politiche che richiedono antivirus pulito e le eccezioni whitelist che richiedono tale esito non vengono aggirate quando ClamAV è spento.</p>'
        body += '</section><section><h2>Messaggi non elaborati (' + e(total) + ')</h2><p>Gli errori definitivi sono conteggiati dopo tre tentativi; i tentativi in corso sono indicati nello stato della cartella. Registrati dalla 2.7.1; lo storico precedente non è ricostruibile. Riesame in sola lettura, senza arretrare il cursore, senza spostare o addestrare. Primi 20 per operazione.</p>'
        if rows:
            if not live:
                body += '<form id="retryform" method="post" action="/diagnostics">' + csrf() + '<input type="hidden" name="page" value="' + e(page) + '"><label><input type="checkbox" name="confirm" value="1" required> Confermo il riesame in sola lettura</label><label><input type="checkbox" name="selected" value="1" checked> Solo elementi selezionati (deseleziona per tutta la pagina)</label>' + btn('retry', 'Riesamina errori') + '</form>'
            body += '<div class="scroll" tabindex="0" role="region" aria-label="Dati tabellari scorrevoli"><table><thead><tr>' + ('' if live else '<th>Seleziona</th>') + '<th>Casella</th><th>Cartella</th><th>UIDVALIDITY / UID</th><th>Motivo</th></tr></thead><tbody>'
            for r in rows:
                selection = '' if live else '<td><input type="checkbox" form="retryform" name="item_' + retry_key(r) + '" value="1" aria-label="Seleziona UID ' + e(r['uid']) + '"></td>'
                body += '<tr>' + selection + '<td>' + e(r['label']) + '</td><td>' + e(r['folder']) + '</td><td>' + e(r['validity']) + ' / ' + e(r['uid']) + '</td><td>' + e(r['state']) + '</td></tr>'
            body += '</tbody></table></div>'
        body += '<p>Pagina ' + e(page) + ' · ' + e(total) + ' record. '
        if page > 1:
            body += '<a class="btn" href="/diagnostics?page=' + e(page - 1) + ('&amp;live=1' if live else '') + '">Precedente</a> '
        if total > page * 20:
            body += '<a class="btn" href="/diagnostics?page=' + e(page + 1) + ('&amp;live=1' if live else '') + '">Successiva</a>'
        body += '</p>'
        body += '<p><a href="/operations">Esito operazioni</a></p></section>'
        result = console_page('Diagnostica e prestazioni', 'Stato del servizio, motore e recupero errori.', body)
        return result.replace(b'</head>', b'<meta http-equiv="refresh" content="15"></head>', 1) if live else result
    PROFESSIONAL_ROUTES = {'/professional', '/policies', '/threats', '/reports', '/reports.csv', '/maintenance', '/notifications', '/analyzer', '/antivirus'}
    MAX_EML = 256 * 1024
    CONSOLE_ROUTES.update({'Security Center Professional': '/professional', 'Politiche per casella': '/policies', 'Threat Intelligence': '/threats', 'Report e statistiche': '/reports', 'Manutenzione e salute': '/maintenance', 'Centro notifiche': '/notifications', 'Analizzatore EML': '/analyzer'})
    CSS += '\n.pro-grid{display:grid;grid-template-columns:repeat(auto-fit,minmax(min(240px,100%),1fr));gap:14px}.pro-tile{display:flex;flex-direction:column;gap:6px;border:1px solid var(--line);border-radius:12px;background:white;padding:18px;text-decoration:none;color:var(--ink)}.pro-tile strong{font-size:18px;color:#075d75}.pro-tile:hover{border-color:#087b78;box-shadow:0 2px 6px #123c6110}.pro-tile span{color:var(--muted);font-size:14px}.pro-kicker{font-size:12px;letter-spacing:1px;font-weight:700;color:#08665f;text-transform:uppercase}.pro-table th,.pro-table td{white-space:normal;overflow-wrap:anywhere;vertical-align:top}.pro-form{display:grid;gap:12px;max-width:760px}.pro-form label{margin:0}.pro-form input[type=checkbox]{width:auto;margin-right:8px}.pro-form .check{display:flex;align-items:flex-start;gap:6px}.pro-form .check input{margin-top:5px}.pro-form button{justify-self:start;min-height:44px}.pro-notice{border-left:4px solid #b7791f;background:#fff6e2;padding:12px 16px;border-radius:6px;margin:10px 0}.pro-good{border-color:#16704f;background:#e8f5ed}.pro-actions{display:flex;flex-wrap:wrap;gap:8px;align-items:center}.pro-actions form{margin:0}.pro-actions button{margin:0}.pro-value{font-variant-numeric:tabular-nums;font-weight:700;font-size:23px}.pro-help{color:var(--muted);font-size:13px}.pro-page{max-width:100%;overflow-wrap:anywhere}.pro-page input,.pro-page select{max-width:100%}.pro-list{padding-left:22px}.pro-list li{margin:6px 0}.pro-form textarea{min-height:120px}.pro-grid .pro-tile:focus-visible{outline:3px solid #a86a09;outline-offset:3px}@media(max-width:600px){.pro-form button{width:100%;justify-self:stretch}.pro-actions .btn{flex:1}.pro-actions form{width:100%}.pro-actions form button{width:100%}.pro-tile{padding:14px}.pro-grid{gap:10px}}\n'

    def safe_aid(d):
        v = d.get('id', [''])[0]
        return int(v) if re.fullmatch('[0-9]{1,18}', v) and int(v) > 0 else None

    def retention_limit(c):
        row = c.execute("SELECT value FROM engine_settings WHERE key='professional_retention'").fetchone()
        try:
            return max(2000, min(100000, int(row[0]))) if row else 10000
        except (ValueError, TypeError):
            return 10000

    def admin_event(c, operation, aid=None):
        if not re.fullmatch('[a-z0-9_-]{1,64}', operation):
            raise ValueError('Evento non valido')
        c.execute('INSERT INTO professional_audit(operation,account) VALUES(?,?)', (operation, aid))
        c.execute('DELETE FROM professional_audit WHERE id <= (SELECT COALESCE(MAX(id),0)-? FROM professional_audit)', (retention_limit(c),))

    def professional_maintenance():
        with db() as c:
            c.execute('DELETE FROM professional_scan WHERE NOT EXISTS(SELECT 1 FROM accounts a WHERE a.id=professional_scan.account AND a.rev=professional_scan.rev)')
            c.execute('DELETE FROM professional_lists WHERE expires<?', (int(time.time()) - 30 * 86400,))
            c.execute('DELETE FROM auth_attempts_v310 WHERE created<?', (int(time.time()) - 60,))
            n = retention_limit(c)
            for table in ('events', 'professional_audit'):
                c.execute('DELETE FROM ' + table + ' WHERE id <= (SELECT COALESCE(MAX(id),0)-? FROM ' + table + ')', (n,))

    def professional_policy(c, aid):
        row = c.execute('SELECT phishing,malware,require_av,resume_restore FROM professional_policy WHERE account=?', (aid,)).fetchone()
        result = dict(row) if row else {'phishing': None, 'malware': 0, 'require_av': 0, 'resume_restore': 0}
        result['trust_off'] = bool(c.execute('SELECT 1 FROM whitelist_av_off_v310 WHERE account=?', (aid,)).fetchone())
        return result

    def policy_decision(a, score, details, policy, protected=False):
        if protected:
            return (False, 'Falso positivo protetto')
        if not isinstance(details, dict) or details.get('engine') != 'rspamd' or isinstance(score, bool) or (not isinstance(score, (int, float))) or (not math.isfinite(score)):
            return (False, 'Analisi non confermata')
        signals = set(details.get('signals', []))
        symbols = set(details.get('symbols', []))
        if policy['malware'] and details.get('antivirus') == 'found' and ('CLAMAV_FOUND' in signals):
            return (True, 'Malware confermato da antivirus')
        if policy['require_av'] and details.get('antivirus') != 'clean':
            return (False, 'Antivirus disattivato ma obbligatorio per la casella' if details.get('antivirus') == 'disabled' else 'Antivirus non ha confermato esito pulito')
        if 'EXPLICIT_BLOCK' in signals:
            return (True, 'Blacklist operativa')
        threshold = float(a['threshold'])
        if policy['phishing'] is not None and 'INCOMPLETE' not in signals and (any((k.startswith('PHISHING') for k in symbols)) or ('HTML_PASSWORD' in signals and bool(signals & {'LINK_MISMATCH', 'LOOKALIKE_PROTECTED', 'DECEPTIVE_SUBDOMAIN', 'QR_RISK'}))):
            threshold = float(policy['phishing'])
        if 'EXPLICIT_TRUST' in signals and (details.get('antivirus') == 'clean' or (details.get('antivirus') == 'disabled' and policy.get('trust_off') and (not policy['require_av']))) and (not signals - {'EXPLICIT_TRUST', 'LOCAL_TRUST', 'LIST_UNSUBSCRIBE', 'SENDER_PRIOR_HAM'}) and (not any((k.startswith(('PHISHING', 'MALWARE', 'VIRUS', 'CLAM', 'R_DKIM_REJECT')) for k in symbols))) and (details.get('engine_action') not in ('reject', 'quarantine', 'discard')) and (score < max(threshold + 5, 10)):
            return (False, 'Whitelist DKIM verificata e antivirus pulito' if details.get('antivirus') == 'clean' else 'Whitelist DKIM verificata (AV spento, consenso esplicito)')
        if score >= threshold:
            if details.get('mode') == 'adaptive' and details.get('adaptive_evidence') and (details.get('base', score) < threshold):
                return (True, 'Soglia superata con riscontri adattivi')
            return (True, 'Soglia di politica superata')
        return (False, 'Sotto soglia di politica')

    def content_fingerprint(a, raw):
        if not raw or len(raw) > MAX_BYTES:
            return None
        try:
            return hmac.new(bytes.fromhex(campaign_identity(a)), b'protected-v300\x00' + clean_headers(raw), hashlib.sha256).hexdigest()
        except (ValueError, OSError, TypeError):
            return None

    def protect_exact(c, a, raw):
        fp = content_fingerprint(a, raw)
        if not fp:
            return False
        c.execute('INSERT OR IGNORE INTO professional_protected VALUES(?,?,?)', (a['id'], fp, int(time.time())))
        return True

    def exact_protected(c, a, raw):
        if not c.execute('SELECT 1 FROM professional_protected WHERE account=? LIMIT 1', (a['id'],)).fetchone():
            return False
        fp = content_fingerprint(a, raw)
        return bool(fp and c.execute('SELECT 1 FROM professional_protected WHERE account=? AND fingerprint=?', (a['id'], fp)).fetchone())

    def temporary_rules_present(aid):
        try:
            with db() as c:
                return bool(c.execute('SELECT 1 FROM professional_lists WHERE account=? AND expires>? LIMIT 1', (aid, int(time.time()))).fetchone())
        except sqlite3.Error:
            return True

    def fetch_full_verified(client, uid, size=None):
        if size is None:
            size = message_size(client, uid, {})
        if not 0 < size <= MAX_BYTES:
            raise ValueError('Messaggio oltre limite analisi completa')
        parts = ok(client.uid('FETCH', str(uid), f'(UID BODY.PEEK[]<0.{MAX_BYTES + 1}>)'))
        check_uid(parts, uid)
        chunks = [x[1] for x in parts if isinstance(x, tuple) and len(x) == 2 and isinstance(x[1], bytes)]
        if len(chunks) != 1 or len(chunks[0]) != size:
            raise ValueError('Identità o contenuto non confermati')
        return chunks[0]

    @serialized_account(lambda ident, *args, **kwargs: quarantine_account(ident), background=False)
    def correct_learning(ident, classification, identity=None, revision=None):
        """Explicit supervised reclassification. Never edit Redis token counts directly."""
        manual_guard()
        if classification not in ('ham', 'spam'):
            raise ValueError('Classe non valida')
        if not bayes_isolated():
            raise ValueError('Correzione disponibile solo con Bayes per casella attivo')
        with LOCK:
            with db() as c:
                q = c.execute('SELECT * FROM quarantine WHERE id=?', (ident,)).fetchone()
                if not q or q['state'] not in ('INBOX', 'Disponibile') or q['trained'] not in ('ham', 'spam') or (q['trained'] == classification):
                    raise ValueError('Classificazione precedente non disponibile')
                a = c.execute('SELECT * FROM accounts WHERE id=?', (q['account'],)).fetchone()
                if not a or restricted_account(a) or move_blocked(c, a['id']):
                    raise ValueError('Casella non autorizzata o esito incerto')
                if identity is not None and (not hmac.compare_digest(identity, quarantine_identity(q))):
                    raise ValueError('Identità cambiata')
                if revision is not None and revision != str(a['rev']):
                    raise ValueError('Casella modificata')
                if c.execute('SELECT 1 FROM learn_intent li WHERE li.account=? AND NOT EXISTS (SELECT 1 FROM professional_learn_uncertain u WHERE u.account=li.account AND u.fingerprint=li.fingerprint)', (a['id'],)).fetchone():
                    raise ValueError('Apprendimento incerto da verificare')
            with mailbox(a) as client:
                ok(client.select(quote(q['folder']), readonly=True))
                if response_int(client, 'UIDVALIDITY') != q['validity']:
                    raise ValueError('UIDVALIDITY cambiata')
                raw = clean_headers(fetch_full_verified(client, q['uid']))
            fp = hmac.new(bytes.fromhex(campaign_identity(a)), raw, hashlib.sha256).hexdigest()
            with db() as c:
                previous = c.execute('SELECT * FROM manual_learning WHERE account=? AND fingerprint=?', (a['id'], fp)).fetchall()
                if not previous or any((r['classification'] != q['trained'] for r in previous)):
                    raise ValueError('Modello precedente non attribuibile con certezza al namespace corrente; usa il ripristino senza addestramento')
                if learning_uncertain(c, a['id'], fp, q['folder'], q['validity'], q['uid']):
                    raise ValueError('Apprendimento incerto già registrato; non ripeterlo')
                if classification == 'ham':
                    protect_ham_feedback(c, a, q['folder'], q['validity'], q['uid'], raw)
                c.execute('INSERT INTO learn_intent VALUES(?,?,?,?,?,?,?)', (fp, a['id'], q['folder'], q['validity'], q['uid'], classification, int(time.time())))
                event(c, a['id'], q['uid'], None, 'Richiesta correzione Bayes: ' + classification)
            with bayes_context(a):
                learn_local(raw, classification)
            try:
                sketch = campaign_sketch(raw, a)
            except (ValueError, TypeError, OSError, LookupError):
                sketch = None
            with db() as c:
                campaign_record(c, a, sketch, classification)
                feedback_record(c, a, raw, classification)
                c.execute('UPDATE manual_learning SET classification=? WHERE account=? AND fingerprint=?', (classification, a['id'], fp))
                c.execute('INSERT OR REPLACE INTO manual_learning VALUES(?,?,?,?,?,?)', (a['id'], q['folder'], q['validity'], q['uid'], classification, fp))
                for old in [*previous, q]:
                    c.execute('UPDATE quarantine SET trained=? WHERE account=? AND folder=? AND validity=? AND uid=?', (classification, a['id'], old['folder'], old['validity'], old['uid']))
                    if classification == 'ham' and old['folder'].upper() == 'INBOX':
                        c.execute('INSERT OR IGNORE INTO restore_exceptions VALUES(?,?,?)', (a['id'], old['validity'], old['uid']))
                if classification == 'spam':
                    protected = content_fingerprint(a, raw)
                    if protected:
                        c.execute('DELETE FROM professional_protected WHERE account=? AND fingerprint=?', (a['id'], protected))
                c.execute('DELETE FROM learn_intent WHERE fingerprint=?', (fp,))
                admin_event(c, 'correct_' + classification, a['id'])
                event(c, a['id'], q['uid'], None, 'Nuova classe Bayes confermata: ' + classification)
            return 'Nuova classe confermata dal motore. Nessuno spostamento. Le precedenti eccezioni UID rimangono protette.'

    def archive_findings(raw):
        if not raw or len(raw) > 5 * 1024 * 1024:
            return {'ARCHIVE_UNCHECKED'}
        result = set()
        try:
            with zipfile.ZipFile(io.BytesIO(raw)) as z:
                items = z.infolist()
                if len(items) > 1000:
                    return {'ARCHIVE_UNCHECKED', 'ARCHIVE_RISK'}
                names = set()
                total = 0
                for info in items:
                    name = info.filename.replace('\\', '/')
                    total += info.file_size
                    if info.flag_bits & 1:
                        result.add('ARCHIVE_ENCRYPTED')
                    if name.startswith('/') or re.match('^[A-Za-z]:', name) or '..' in name.split('/') or (name.casefold() in names) or stat.S_ISLNK(info.external_attr >> 16):
                        result.add('ARCHIVE_RISK')
                    names.add(name.casefold())
                    if name.rstrip(' .').rsplit('.', 1)[-1].lower() in EXEC_EXT:
                        result.add('ARCHIVE_EXEC')
                    if info.file_size > 50 * 1024 * 1024 or info.file_size > 1000 * max(1, info.compress_size):
                        result.add('ARCHIVE_RISK')
                    if name.lower().endswith(('.zip', '.rar', '.7z', '.tar', '.gz')):
                        result.add('ARCHIVE_UNCHECKED')
                if total > 250 * 1024 * 1024:
                    result.add('ARCHIVE_RISK')
        except (ValueError, OSError, RuntimeError, zipfile.BadZipFile, NotImplementedError, OverflowError):
            result.add('ARCHIVE_UNCHECKED')
        return result

    def image_dimensions(raw, mime):
        if mime == 'image/png' and len(raw) >= 24 and raw.startswith(b'\x89PNG\r\n\x1a\n') and (raw[12:16] == b'IHDR'):
            return struct.unpack('!II', raw[16:24])
        if mime == 'image/jpeg' and raw.startswith(b'\xff\xd8'):
            i = 2
            while i + 4 <= len(raw):
                if raw[i] != 255:
                    break
                while i < len(raw) and raw[i] == 255:
                    i += 1
                if i >= len(raw):
                    break
                marker = raw[i]
                i += 1
                if marker in (217, 218):
                    break
                if marker in (1, *range(208, 216)):
                    continue
                if i + 2 > len(raw):
                    break
                n = int.from_bytes(raw[i:i + 2], 'big')
                if n < 2 or i + n > len(raw):
                    break
                if marker in (192, 193, 194, 195, 197, 198, 199, 201, 202, 203, 205, 206, 207) and n >= 8:
                    return (int.from_bytes(raw[i + 5:i + 7], 'big'), int.from_bytes(raw[i + 3:i + 5], 'big'))
                i += n
        return (0, 0)
    QR_DECODER = Path('/usr/bin/zbarimg')

    def qr_findings(raw, mime, protected):
        if not QR_DECODER.is_file() or not 0 < len(raw) <= 2 * 1024 * 1024:
            return set()
        w, h = image_dimensions(raw, mime)
        if not 0 < w <= 4096 or not 0 < h <= 4096 or w * h > 4000000:
            return set()
        try:
            with tempfile.TemporaryDirectory(prefix='.qr-', dir=STATE) as td:
                p = Path(td) / ('image.png' if mime == 'image/png' else 'image.jpg')
                p.write_bytes(raw)
                proc = subprocess.run([str(QR_DECODER), '--quiet', '--raw', '-Sdisable', '-Sqrcode.enable', str(p)], stdout=subprocess.PIPE, stderr=subprocess.DEVNULL, timeout=4, check=False)
            if proc.returncode or len(proc.stdout) > 65536:
                return set()
            result = set()
            for value in proc.stdout.decode('utf-8', 'replace').splitlines()[:32]:
                if not re.match('^https?://', value, re.I):
                    continue
                result.add('QR_LINK')
                found = set()
                parser = LocalHTML(found, protected)
                parser.link(value[:2048])
                if found & {'LINK_IP', 'LINK_USERINFO', 'LINK_IDN', 'LOOKALIKE_PROTECTED', 'DECEPTIVE_SUBDOMAIN'}:
                    result.add('QR_RISK')
            return result
        except (OSError, ValueError, subprocess.SubprocessError):
            return set()

    def av_component_status():
        paths = (('clamscan', CLAMSCAN), ('freshclam', Path('/usr/bin/freshclam')), ('clamd', Path('/usr/sbin/clamd')), ('clamdscan', Path('/usr/bin/clamdscan')), ('zbarimg', QR_DECODER))
        parts = [name + ': ' + ('presente' if path.is_file() and os.access(path, os.X_OK) else 'non rilevato') for name, path in paths]
        mtimes = []
        for name in ('daily.cvd', 'daily.cld'):
            try:
                mtimes.append((Path('/var/lib/clamav') / name).stat().st_mtime)
            except OSError:
                pass
        age = max(0, int((time.time() - max(mtimes)) / 3600)) if mtimes else None
        parts.append('firme daily nel percorso standard: ' + ('file presente, ultima modifica ' + str(age) + ' ore fa' + (' · verificare freshclam' if age > 48 else '') + ' (versione caricata non certificata)' if age is not None else 'non rilevate (verificare freshclam o percorso personalizzato)'))
        return ' · '.join(parts)

    def av_health():
        mode = av_mode()
        if mode == 'off':
            return 'Disattivato · componenti installati conservati'
        if mode == 'light':
            return 'ClamAV clamscan abilitato; nessuna soglia RAM applicativa.' if clamscan_installed() else 'ClamAV clamscan richiesto ma eseguibile mancante o non sicuro'
        return av_daemon_health()

    def av_daemon_health():
        try:
            path = clamav_socket()
            with socket.socket(socket.AF_UNIX, socket.SOCK_STREAM) as conn:
                conn.settimeout(2)
                conn.connect(str(path))
                conn.sendall(b'zPING\x00')
                out = bytearray()
                while len(out) < 64 and b'\x00' not in out:
                    b = conn.recv(64)
                    if not b:
                        break
                    out.extend(b)
                return 'Raggiungibile (PING) · ' + str(path) if out == b'PONG\x00' else 'Risposta non confermata'
        except FileNotFoundError:
            return 'ClamAV demone richiesto ma socket non disponibile'
        except PermissionError:
            return 'Accesso negato o socket non sicuro: verificare permessi del servizio MailGuard'
        except (OSError, KeyError):
            return 'Daemon non raggiungibile: verificare stato clamav-daemon'

    def pro_account(c, d):
        aid = safe_aid(d)
        if aid is None:
            raise ValueError('Casella non valida')
        a = c.execute('SELECT * FROM accounts WHERE id=?', (aid,)).fetchone()
        if not a:
            raise ValueError('Casella non disponibile')
        return a

    def pro_revision(a, d):
        if field(d, 'revision', 20) != str(a['rev']):
            raise ValueError('Configurazione cambiata: ricarica la pagina')

    def checkbox_value(d, name):
        if name not in d:
            return 0
        if d[name] != ['1']:
            raise ValueError('Opzione non valida')
        return 1

    def policy_update(c, a, keep_active=False):
        c.execute('UPDATE accounts SET active=?,rev=rev+1,status=? WHERE id=?', (int(bool(a['active'] and a['enabled'] and keep_active)), 'Politica modificata: modalità attiva conservata' if keep_active and a['active'] and a['enabled'] else 'Politica modificata: simulazione (se abilitata)', a['id']))
        c.execute('UPDATE av_retry_v310 SET rev=?,next_try=0 WHERE account=? AND rev=?', (a['rev'] + 1, a['id'], a['rev']))
        c.execute('DELETE FROM account_retry WHERE account=?', (a['id'],))
        c.execute('DELETE FROM score_cache_v290 WHERE account=?', (a['id'],))

    def av_settings_save(d):
        if maintenance() or (STATE / 'update-request.json').exists():
            raise ValueError('Aggiornamento in corso')
        if field(d, 'action', 24) != 'av-save' or d.get('confirm') != ['1']:
            raise ValueError('Conferma richiesta')
        mode = field(d, 'mode', 10)
        previous = field(d, 'previous', 10)
        if mode not in ('off', 'light', 'daemon') or previous not in ('off', 'light', 'daemon'):
            raise ValueError('Modalità antivirus non valida')
        if mode == 'light' and (not clamscan_installed()):
            raise ValueError('clamscan assente o non sicuro: installare il componente da SSH')
        if mode == 'daemon' and (not av_daemon_health().startswith('Raggiungibile (PING)')):
            raise ValueError('clamd non raggiungibile dal servizio web: verificare daemon e permessi da SSH')
        with LOCK, db() as c:
            c.execute('BEGIN IMMEDIATE')
            if maintenance() or (STATE / 'update-request.json').exists():
                raise ValueError('Aggiornamento in corso')
            seed = root_av_config()
            if seed[1] == 'invalid' and mode != 'off':
                raise ValueError('Configurazione antivirus di sistema non valida')
            if av_mode_from(c, seed) != previous:
                raise ValueError('Modalità modificata: ricarica la pagina')
            if previous == mode:
                return 'Modalità antivirus invariata.'
            c.execute('INSERT OR REPLACE INTO engine_settings VALUES(?,?)', (AV_WEB_KEY, json.dumps({'seed': seed[1], 'mode': mode}, separators=(',', ':'))))
            c.execute("INSERT OR REPLACE INTO engine_settings VALUES('antivirus_mode_v306',?)", (mode,))
            c.execute("UPDATE engine_settings SET value=CAST(CAST(value AS INTEGER)+1 AS TEXT) WHERE key='score_epoch_v290'")
            c.execute('DELETE FROM score_cache_v290')
            admin_event(c, 'antivirus_mode_' + mode)
        with SCORE_CACHE_LOCK:
            SCORE_CACHE.clear()
        return 'Modalità antivirus salvata. Vale dalle prossime analisi; le operazioni già autorizzate possono terminare. Nessuna scansione storica azzerata.'

    def antivirus_page(message=''):
        mode = av_mode()
        daemon = av_daemon_health()
        light = clamscan_installed()
        with db() as c:
            required = c.execute('SELECT COUNT(*) FROM professional_policy p JOIN accounts a ON p.account=a.id WHERE p.require_av=1 AND a.enabled=1').fetchone()[0]
            waiting = c.execute('SELECT COUNT(*) FROM av_retry_v310').fetchone()[0]
            stale = c.execute('SELECT COUNT(*) FROM av_retry_v310 r JOIN accounts a ON a.id=r.account WHERE a.rev!=r.rev OR (a.validity IS NOT NULL AND a.validity!=r.validity)').fetchone()[0]
        body = '<section><h2>Modalità antivirus MailGuard</h2><p><strong>Modalità corrente: ' + e(dict(AV_CHOICES)[mode]) + '</strong></p><p>' + e(daemon if mode == 'daemon' else av_health()) + '</p><p>' + e(av_component_status()) + '</p><p>Scanner leggero: ' + ('eseguibile disponibile' if light else 'non disponibile') + ' · Demone: ' + e(daemon) + '</p>'
        body += '<p role="status">Controlli antivirus INBOX in coda: ' + e(waiting) + ' · ' + e(stale) + ' richiedono verifica manuale dopo modifica casella. Con motore spento la coda resta sospesa. I riesami rispettano UIDVALIDITY e revisione.</p>'
        if required:
            body += '<p class="warning">' + e(required) + ' caselle abilitate richiedono un esito antivirus pulito. Se ClamAV è spento o non disponibile, gli spostamenti che richiedono tale esito restano bloccati.</p>'
        body += '<form method="post" action="/antivirus" class="pro-form">' + csrf() + '<input type="hidden" name="previous" value="' + e(mode) + '"><label>Motore antivirus<select name="mode">' + select_options(AV_CHOICES, mode) + '</select></label><p>Clamscan carica le firme per ogni invocazione (fino a quattro messaggi INBOX per lotto); clamd usa più RAM ma resta residente. Disattivare non ferma i servizi condivisi. Il cambio vale dalle prossime analisi; le operazioni già autorizzate possono terminare. Nessun riesame storico automatico.</p><label class="check"><input type="checkbox" name="confirm" value="1" required><span>Confermo la modalità antivirus per tutte le caselle autorizzate</span></label>' + btn('av-save', 'Salva modalità antivirus') + '</form><p>Componenti mancanti o permessi del demone: utilizzare l’installer SSH. Il pannello non installa pacchetti e non avvia o arresta servizi. Il PING non certifica la freschezza delle firme.</p><p><a href="/policies">Politiche per casella</a> · <a href="/diagnostics">Diagnostica</a></p></section>'
        return console_page('Antivirus', 'Attiva o disattiva la scansione locale senza riavviare MailGuard.', body, message)

    def professional_action(path, d):
        if path == '/antivirus':
            return av_settings_save(d)
        manual_guard()
        action = field(d, 'action', 24)
        if path == '/maintenance' and action == 'quick-check':
            with db() as c:
                result = c.execute('PRAGMA quick_check(1)').fetchone()
                admin_event(c, 'quick_check')
            return 'SQLite: controllo rapido superato.' if result and result[0] == 'ok' else 'SQLite: problema rilevato; consultare la diagnostica prima di modificare i dati.'
        with LOCK, db() as c:
            if path == '/maintenance' and action == 'retention':
                n = int(field(d, 'count', 8))
                if not 2000 <= n <= 100000 or d.get('confirm') != ['1']:
                    raise ValueError('Conferma e valore tra 2000 e 100000 richiesti')
                c.execute("INSERT OR REPLACE INTO engine_settings VALUES('professional_retention',?)", (str(n),))
                admin_event(c, 'retention')
                return 'Conservazione salvata; il registro sarà compattato al prossimo ciclo. Nessun messaggio eliminato.'
            if path == '/notifications' and action == 'ack-view':
                c.execute("INSERT OR REPLACE INTO engine_settings VALUES('professional_notice_seen',?)", (str(int(time.time())),))
                admin_event(c, 'notifications_seen')
                return 'Presa visione registrata; le condizioni irrisolte rimangono visibili.'
            if path != '/policies':
                raise ValueError('Operazione non valida')
            a = pro_account(c, d)
            pro_revision(a, d)
            if restricted_account(a) or move_blocked(c, a['id']):
                raise ValueError('Casella non autorizzata o spostamento incerto')
            if action == 'save-policy':
                if d.get('confirm') != ['1']:
                    raise ValueError('Conferma richiesta')
                v = field(d, 'phishing', 16, False)
                ph = float(v) if v else None
                if ph is not None and (not math.isfinite(ph) or not 0 <= ph <= 100):
                    raise ValueError('Soglia phishing non valida')
                c.execute('INSERT OR REPLACE INTO professional_policy VALUES(?,?,?,?,?)', (a['id'], ph, checkbox_value(d, 'malware'), checkbox_value(d, 'require_av'), checkbox_value(d, 'resume_restore')))
                if checkbox_value(d, 'trust_off'):
                    c.execute('INSERT OR IGNORE INTO whitelist_av_off_v310 VALUES(?)', (a['id'],))
                else:
                    c.execute('DELETE FROM whitelist_av_off_v310 WHERE account=?', (a['id'],))
                keep = bool(checkbox_value(d, 'keep_active'))
                policy_update(c, a, keep)
                admin_event(c, 'policy_save', a['id'])
                return 'Politica salvata. Modalità attiva conservata se già attiva.' if keep else 'Politica salvata. Se la casella è abilitata, rimane in simulazione fino a esplicita riattivazione.'
            if action == 'add-list':
                kind = field(d, 'kind', 10)
                days = int(field(d, 'days', 3))
                value = normalized_sender(field(d, 'value', 254))
                if kind not in ('trusted', 'blocked') or not (days == 0 or 1 <= days <= 365):
                    raise ValueError('Lista o durata non valida')
                fp = hmac.new(bytes.fromhex(campaign_identity(a)), value.encode(), hashlib.sha256).hexdigest()
                if c.execute('SELECT COUNT(*) FROM professional_lists WHERE account=? AND expires>?', (a['id'], int(time.time()))).fetchone()[0] >= 100 and (not c.execute('SELECT 1 FROM professional_lists WHERE account=? AND kind=? AND fingerprint=?', (a['id'], kind, fp)).fetchone()):
                    raise ValueError('Massimo 100 voci temporanee attive')
                c.execute('INSERT INTO professional_lists(account,kind,value,fingerprint,expires) VALUES(?,?,?,?,?) ON CONFLICT(account,kind,fingerprint) DO UPDATE SET value=excluded.value,expires=excluded.expires', (a['id'], kind, encrypt(value), fp, PERMANENT_LIST if days == 0 else int(time.time()) + days * 86400))
                if d.get('operational') == ['1']:
                    c.execute('INSERT OR IGNORE INTO operational_lists SELECT account,id FROM professional_lists WHERE account=? AND kind=? AND fingerprint=?', (a['id'], kind, fp))
                else:
                    c.execute('DELETE FROM operational_lists WHERE account=? AND rule IN (SELECT id FROM professional_lists WHERE account=? AND kind=? AND fingerprint=?)', (a['id'], a['id'], kind, fp))
                keep = bool(checkbox_value(d, 'keep_active'))
                policy_update(c, a, keep)
                admin_event(c, 'temporary_rule_add', a['id'])
                return 'Regola salvata; modalità precedente conservata.' if keep else 'Regola salvata; filtro in simulazione se abilitato.'
            if action == 'delete-list':
                rid = int(field(d, 'rule', 20))
                cur = c.execute('DELETE FROM professional_lists WHERE id=? AND account=?', (rid, a['id']))
                if cur.rowcount != 1:
                    raise ValueError('Regola non presente')
                keep = bool(checkbox_value(d, 'keep_active'))
                policy_update(c, a, keep)
                admin_event(c, 'temporary_rule_delete', a['id'])
                return 'Regola rimossa; modalità precedente conservata.' if keep else 'Regola rimossa; filtro in simulazione se abilitato.'
            raise ValueError('Operazione non valida')

    def pro_hidden(a):
        return csrf() + '<input type="hidden" name="id" value="' + e(a['id']) + '"><input type="hidden" name="revision" value="' + e(a['rev']) + '">'

    def pro_check(name, label, value):
        return '<label class="check"><input type="checkbox" name="' + name + '" value="1"' + (' checked' if value else '') + '><span>' + e(label) + '</span></label>'

    def policies_page(message=''):
        with db() as c:
            accounts = c.execute('SELECT * FROM accounts ORDER BY id').fetchall()
            configs = {a['id']: professional_policy(c, a['id']) for a in accounts}
            rules = c.execute('SELECT p.*, EXISTS(SELECT 1 FROM operational_lists o WHERE o.account=p.account AND o.rule=p.id) operational FROM professional_lists p ORDER BY account,expires,id').fetchall()
        body = '<section class="pro-page"><h2>Azioni configurabili, mai implicite</h2><p>Le soglie spam esistenti non cambiano. Le nuove soglie sono facoltative. Le liste operative valgono anche con euristiche disattivate. Blacklist: spostamento secondo le protezioni della casella. Whitelist: DKIM del dominio esatto, nessun segnale di rischio e ClamAV pulito; con AV spento è disponibile un consenso separato per casella. Non esclude la scansione. Le regole precedenti restano indicative finché non vengono salvate come operative. Una modifica sospende il MOVE automatico; riesamina i risultati prima della riattivazione.</p></section>'
        for a in accounts:
            cfg = configs[a['id']]
            body += '<section class="pro-page"><div class="section-head"><h2>' + e(a['label']) + '</h2><span class="state">' + ('Attiva' if a['active'] and a['enabled'] else 'Simulazione' if a['enabled'] else 'Pausa') + '</span></div><p>Soglia spam corrente: <strong>' + e(a['threshold']) + '</strong> · <a href="/optimization">Modifica soglia base e filtri</a></p>'
            if restricted_account(a):
                body += '<p class="warning">Casella istituzionale sospesa: necessario isolamento autorizzato.</p></section>'
                continue
            if av_mode() == 'off':
                body += '<p class="warning">' + ('Whitelist con AV spento autorizzata; restano i controlli DKIM e phishing.' if cfg['trust_off'] and (not cfg['require_av']) else 'Whitelist: con AV spento non prevale sul verdetto spam.') + ' Le blacklist restano operative secondo le politiche.</p>'
            if cfg['require_av'] and av_mode() == 'off':
                body += '<p class="warning"><strong>Spostamenti automatici bloccati:</strong> ClamAV è spento ma questa politica esige un esito pulito. Modifica consapevolmente la politica oppure abilita il motore.</p>'
            body += '<form class="pro-form" method="post" action="/policies">' + pro_hidden(a) + '<label>Soglia phishing (vuota = soglia spam)<input name="phishing" type="number" step="0.1" min="0" max="100" value="' + e(cfg['phishing'] if cfg['phishing'] is not None else '') + '"></label>' + pro_check('malware', 'Sposta malware confermato da ClamAV anche sotto soglia spam', cfg['malware']) + pro_check('require_av', 'Richiedi esito ClamAV pulito prima di altri spostamenti automatici', cfg['require_av']) + pro_check('trust_off', 'Consenti whitelist DKIM verificata anche con AV spento (non vale se AV obbligatorio; non esclude phishing o malware)', cfg['trust_off']) + pro_check('resume_restore', 'Riprendi stato precedente dopo un ripristino con COPYUID verificato e impronta protetta', cfg['resume_restore']) + pro_check('keep_active', 'Mantieni spostamenti attivi se già autorizzati (senza riesame storico)', False) + '<label class="check"><input name="confirm" value="1" type="checkbox" required><span>Confermo il salvataggio e la modalità selezionata</span></label>' + btn('save-policy', 'Salva politica') + '</form><details open><summary>Whitelist e blacklist</summary><form method="post" class="pro-form" action="/policies">' + pro_hidden(a) + '<label>Tipo<select name="kind"><option value="blocked">Blacklist — blocca</option><option value="trusted">Whitelist — mittente fidato</option></select></label><label>Indirizzo o dominio esatto<input name="value" required maxlength="254"></label><label>Giorni di validità (0 = permanente)<input name="days" type="number" min="0" max="365" value="0" required></label><label class="check"><input type="checkbox" name="operational" value="1" checked> Regola operativa</label><label class="check"><input type="checkbox" name="keep_active" value="1"> Mantieni spostamenti già autorizzati</label>' + btn('add-list', 'Aggiungi o aggiorna regola') + '</form>'
            for rule in rules:
                if rule['account'] != a['id']:
                    continue
                body += '<article><p><strong>' + e(decrypt(rule['value'])) + '</strong> · ' + e('Whitelist' if rule['kind'] == 'trusted' else 'Blacklist') + ' · ' + ('Operativa' if rule['operational'] else 'Indicativa') + ' · ' + ('Permanente' if rule['expires'] == PERMANENT_LIST else e(time.strftime('%d/%m/%Y %H:%M', time.localtime(rule['expires'])))) + (' (scaduta)' if rule['expires'] <= time.time() else '') + '</p><form method="post" action="/policies">' + pro_hidden(a) + '<input type="hidden" name="rule" value="' + e(rule['id']) + '"><label class="check"><input type="checkbox" name="keep_active" value="1"> Mantieni spostamenti già autorizzati</label>' + btn('delete-list', 'Rimuovi') + '</form></article>'
            body += '</details></section>'
        if not accounts:
            body += '<section class="empty-state">Nessuna casella. <a href="/wizard">Configura una casella</a>.</section>'
        return console_page('Politiche per casella', 'Separazione delle soglie, protezione dei ripristini e regole con scadenza.', body, message)

    def report_window(query):
        days = field(query, 'days', 3, False) or '7'
        if days not in ('1', '7', '30'):
            raise ValueError('Intervallo non valido')
        aid = field(query, 'account', 20, False)
        if aid and (not re.fullmatch('[1-9][0-9]{0,17}', aid)):
            raise ValueError('Casella non valida')
        since = time.strftime('%Y-%m-%d %H:%M:%S', time.gmtime(time.time() - int(days) * 86400))
        return (days, aid, since)

    def report_data(query):
        days, aid, since = report_window(query)
        where = 'ev.created>=?' + (' AND ev.account=?' if aid else '')
        params = [since] + ([int(aid)] if aid else [])
        with db() as c:
            rows = c.execute("SELECT substr(ev.created,1,10) day,ev.account,COALESCE(a.label,'Account rimosso') label,COUNT(*) events,SUM(CASE WHEN ev.action IN ('MOVE accettato dal server','MOVE manuale accettato dal server','MOVE manuale accettato senza COPYUID') THEN 1 ELSE 0 END) moves,SUM(CASE WHEN instr(lower(ev.action),'sospetto')>0 OR ev.action LIKE 'Spam rilevato%' THEN 1 ELSE 0 END) suspects,SUM(CASE WHEN instr(lower(ev.action),'errore')>0 OR instr(lower(ev.action),'fallit')>0 THEN 1 ELSE 0 END) errors,SUM(CASE WHEN ev.action='Esito MOVE riconciliato tramite IMAP (non ripetuto)' THEN 1 ELSE 0 END) reconciled FROM events ev LEFT JOIN accounts a ON a.id=ev.account WHERE " + where + ' GROUP BY day,ev.account ORDER BY day DESC,ev.account', params).fetchall()
            accounts = c.execute('SELECT id,label FROM accounts ORDER BY id').fetchall()
            oldest = c.execute('SELECT MIN(created) FROM events').fetchone()[0]
        return (days, aid, rows, accounts, oldest)

    def csv_safe(value):
        text = str(value if value is not None else '')
        return "'" + text if text.lstrip().startswith(('=', '+', '-', '@')) or text.startswith(('\t', '\r', '\n')) else text

    def report_csv(query):
        _, _, rows, _, _ = report_data(query)
        out = io.StringIO(newline='')
        w = csv.writer(out, delimiter=';', lineterminator='\r\n')
        w.writerow(['Giorno UTC', 'ID casella', 'Casella', 'Eventi', 'MOVE accettati', 'Sospetti registrati', 'Errori registrati', 'Esiti riconciliati'])
        for r in rows:
            w.writerow([csv_safe(r[k]) for k in ('day', 'account', 'label', 'events', 'moves', 'suspects', 'errors', 'reconciled')])
        return ('\ufeff' + out.getvalue()).encode('utf-8')

    def reports_page(query):
        days, aid, rows, accounts, oldest = report_data(query)
        body = '<section class="pro-page"><form class="filter-form" method="get" action="/reports"><label>Periodo<select name="days">' + select_options([('1', '24 ore'), ('7', '7 giorni'), ('30', '30 giorni')], days) + '</select></label><label>Casella<select name="account">' + select_options([('', 'Tutte')] + [(str(a['id']), a['label']) for a in accounts], aid) + '</select></label><button>Calcola</button></form><p class="muted">Primo evento disponibile: ' + e(oldest or 'nessuno') + ' UTC. I conteggi derivano dal registro conservato, non dalle email uniche; il registro può non coprire tutto il periodo.</p><div class="pro-actions"><a class="btn" href="/reports.csv?' + e(urllib.parse.urlencode({'days': days, 'account': aid})) + '">Esporta CSV</a></div></section><div class="metrics">'
        for key, label in [('events', 'Eventi'), ('moves', 'MOVE accettati'), ('suspects', 'Sospetti registrati'), ('errors', 'Errori registrati'), ('reconciled', 'Esiti riconciliati')]:
            body += '<div class="metric"><span>' + label + '</span><strong>' + str(sum((r[key] or 0 for r in rows))) + '</strong></div>'
        body += '</div><section><h2>Andamento giornaliero</h2>'
        if rows:
            body += '<div class="scroll" tabindex="0"><table class="pro-table"><thead><tr>' + ''.join(('<th scope="col">' + x + '</th>' for x in ('Giorno UTC', 'Casella', 'Eventi', 'MOVE', 'Sospetti', 'Errori', 'Riconciliati'))) + '</tr></thead><tbody>'
            for r in rows:
                body += '<tr>' + ''.join(('<td>' + e(r[k]) + '</td>' for k in ('day', 'label', 'events', 'moves', 'suspects', 'errors', 'reconciled'))) + '</tr>'
            body += '</tbody></table></div>'
        else:
            body += '<p class="empty-state">Nessun evento nel periodo.</p>'
        return console_page('Report e statistiche', 'Riepiloghi verificabili, filtrabili e scaricabili.', body + '</section>')

    def notifications_page(message=''):
        with db() as c:
            counts = dashboard_attention(c)
            rows = c.execute('SELECT id,label,status,enabled FROM accounts ORDER BY id').fetchall()
            last = c.execute("SELECT value FROM engine_settings WHERE key='professional_notice_seen'").fetchone()
            outstanding = c.execute('SELECT COUNT(*) FROM professional_scan').fetchone()[0]
        body = '<section><h2>Condizioni aperte</h2>' + attention_panel(counts) + '<p class="muted">Richieste di scansione persistenti: ' + str(outstanding) + '. Le notifiche sono interne al pannello, non vengono spedite via email.</p>'
        for a in rows:
            if not a['enabled'] or any((k in a['status'].casefold() for k in ('errore', 'incert', 'sospes', 'non autorizz', 'non supporta'))):
                body += '<div class="pro-notice"><strong>' + e(a['label']) + '</strong><p>' + e(a['status']) + '</p><a href="/#accounts">Gestisci casella</a></div>'
        if last:
            body += '<p>Ultima presa visione: ' + e(time.strftime('%d/%m/%Y %H:%M', time.localtime(int(last[0])))) + '</p>'
        body += '<form method="post" action="/notifications">' + csrf() + btn('ack-view', 'Registra presa visione') + '</form></section>'
        return console_page('Centro notifiche', 'I problemi rimangono visibili finché non vengono risolti.', body, message)

    def threats_page(query):
        with db() as c:
            cats = c.execute("SELECT CASE WHEN json_valid(details) THEN json_extract(details,'$.category') END category,COUNT(*) n FROM message_analysis GROUP BY category ORDER BY n DESC").fetchall()
            signs = collections.Counter({r[0]: r[1] for r in c.execute("SELECT j.value,COUNT(DISTINCT ma.id) FROM message_analysis ma JOIN json_each(CASE WHEN json_valid(ma.details) THEN ma.details ELSE '{}' END,'$.signals') j WHERE j.type='text' GROUP BY j.value") if r[0] in SIGNALS})
            learned = c.execute('SELECT a.label,m.classification,COUNT(DISTINCT m.fingerprint) n FROM manual_learning m JOIN accounts a ON a.id=m.account GROUP BY a.id,m.classification ORDER BY a.id,m.classification').fetchall()
            protected = c.execute('SELECT COUNT(*) FROM professional_protected').fetchone()[0]
        body = '<section><h2>Copertura delle minacce</h2><div class="pro-grid"><div class="pro-tile"><strong>Antivirus locale</strong><span>' + e(av_health()) + '</span><span>Il PING non certifica la freschezza delle firme.</span><a href="/antivirus">Configura antivirus</a></div><div class="pro-tile"><strong>QR phishing</strong><span>' + ('Decoder locale disponibile' if QR_DECODER.is_file() else 'Decoder zbarimg non disponibile') + '</span><span>Solo allegati PNG/JPEG entro i limiti di analisi; nessun URL visitato.</span></div><div class="pro-tile"><strong>Falsi positivi protetti</strong><span class="pro-value">' + str(protected) + '</span><span>Impronte esatte, separate per account.</span></div></div></section><section><h2>Categorie dei campioni conservati</h2>'
        for r in cats:
            label = r['category'] or 'Non classificato'
            body += '<p><strong>' + e(label) + '</strong> · ' + e(r['n']) + '</p>'
        if not cats:
            body += '<p>Nessun campione analizzato.</p>'
        body += '</section><section><h2>Segnali osservati</h2><p class="muted">Più segnali possono appartenere alla stessa email. Non sono conferme autonome di malware.</p>'
        for signal, n in signs.most_common(30):
            body += '<p>' + e(SIGNALS[signal][0]) + ' · <strong>' + str(n) + '</strong></p>'
        if not signs:
            body += '<p>Nessun segnale conservato.</p>'
        body += '</section><section><h2>Apprendimento registrato per casella</h2><p>Conteggio di impronte nel registro locale, non numero di token Bayes né misura di precisione. <a href="/training">Apri addestramento</a></p>'
        for r in learned:
            body += '<p>' + e(r['label']) + ' · ' + e(r['classification']) + ' · ' + str(r['n']) + '</p>'
        return console_page('Threat Intelligence', 'Segnali, copertura locale, categorie e apprendimento.', body + '</section>')

    def maintenance_page(message=''):
        with db() as c:
            limit = retention_limit(c)
            events = c.execute('SELECT COUNT(*) FROM events').fetchone()[0]
            logs = c.execute('SELECT * FROM professional_audit ORDER BY id DESC LIMIT 50').fetchall()
            pending = c.execute('SELECT COUNT(*) FROM professional_scan').fetchone()[0]
        disk = shutil.disk_usage(STATE)

        def file_size(name):
            try:
                return (STATE / name).stat().st_size
            except OSError:
                return 0
        db_usage = file_size('mailguard.sqlite3') + file_size('mailguard.sqlite3-wal')
        body = '<section><h2>Stato applicativo</h2><p>SQLite + WAL: ' + e(round(db_usage / 1024 ** 2, 1)) + ' MiB. Le impronte di protezione e gli intenti incerti non vengono eliminati automaticamente.</p><div class="metrics"><div class="metric"><span>Spazio libero filesystem</span><strong>' + e(round(disk.free / 1024 ** 3, 2)) + ' GiB</strong></div><div class="metric"><span>Eventi conservati</span><strong>' + str(events) + '</strong></div><div class="metric"><span>Scansioni richieste</span><strong>' + str(pending) + '</strong></div></div>' + native_stats_panel() + '<p>Backup root, watchdog, stato servizi e controllo ripartenza sono gestiti dall’installer SSH. <a href="/diagnostics">Diagnostica</a> · <a href="/updates">Aggiornamenti</a></p><form method="post" action="/maintenance">' + csrf() + btn('quick-check', 'Controlla integrità SQLite') + '</form></section><section><h2>Conservazione dei registri</h2><form method="post" class="pro-form" action="/maintenance">' + csrf() + '<label>Numero massimo di eventi e operazioni amministrative<input type="number" min="2000" max="100000" name="count" value="' + str(limit) + '" required></label><label class="check"><input type="checkbox" name="confirm" value="1" required><span>Confermo la possibile eliminazione delle righe più vecchie dei registri, non dei messaggi o delle eccezioni</span></label>' + btn('retention', 'Salva conservazione') + '</form></section><section><h2>Ultime operazioni amministrative registrate</h2>'
        if logs:
            body += '<div class="scroll" tabindex="0"><table><thead><tr><th>UTC</th><th>Operazione</th><th>Casella ID</th></tr></thead><tbody>'
            for r in logs:
                body += '<tr>' + ''.join(('<td>' + e(r[k] if r[k] is not None else '—') + '</td>' for k in ('created', 'operation', 'account'))) + '</tr>'
            body += '</tbody></table></div>'
        else:
            body += '<p>Nessuna operazione registrata dalla 3.0.0.</p>'
        return console_page('Manutenzione e salute', 'Controlli non distruttivi, conservazione e registro amministrativo.', body + '</section>', message)

    def eml_form(headers, raw):
        boundary = headers.get_boundary()
        if not isinstance(boundary, str) or not re.fullmatch('[A-Za-z0-9_+./:=? -]{1,70}', boundary) or boundary.endswith(' '):
            raise ValueError('Boundary non valido')
        marker = b'--' + boundary.encode('ascii')
        if not raw.startswith(marker + b'\r\n') or not raw.endswith((b'\r\n' + marker + b'--\r\n', b'\r\n' + marker + b'--')):
            raise ValueError('Modulo EML incompleto')
        parts = raw[len(marker) + 2:].split(b'\r\n' + marker)
        tail = parts.pop()
        if tail not in (b'--', b'--\r\n') or len(parts) != 3:
            raise ValueError('Inventario modulo non valido')
        fields = {}
        eml = None
        for i, part in enumerate(parts):
            if i:
                if not part.startswith(b'\r\n'):
                    raise ValueError('Delimitatore non valido')
                part = part[2:]
            head, sep, value = part.partition(b'\r\n\r\n')
            if not sep or len(head) > 2048:
                raise ValueError('Header modulo non valido')
            parsed = email.parser.BytesHeaderParser(policy=email.policy.default).parsebytes(head + b'\r\n\r\n')
            if parsed.defects or len(parsed.get_all('Content-Disposition', [])) != 1 or parsed.get_content_disposition() != 'form-data' or parsed.get('Content-Transfer-Encoding'):
                raise ValueError('Modulo non valido')
            name = parsed.get_param('name', header='content-disposition')
            if name == 'eml' and eml is None:
                if not 0 < len(value) <= MAX_EML:
                    raise ValueError('EML non valido')
                eml = value
            elif name in ('csrf', 'id') and name not in fields and (len(value) <= 256):
                fields[name] = [value.decode('utf-8')]
            else:
                raise ValueError('Campo EML non valido')
        if set(fields) != {'csrf', 'id'} or eml is None:
            raise ValueError('Modulo incompleto')
        return (fields, eml)

    def analyzer_page(result=None):
        with db() as c:
            accounts = c.execute('SELECT * FROM accounts ORDER BY id').fetchall()
        choices = [(str(a['id']), a['label']) for a in accounts if not restricted_account(a)]
        body = '<section><p><a href="/antivirus">Configura antivirus</a></p><h2>Analisi di un file EML</h2><p>Analisi manuale in sola lettura (massimo 256 KiB). Nessuna email viene inviata, spostata o appresa. I normali controlli reputazionali DNS del motore restano attivi. Non caricare messaggi istituzionali.</p>'
        if choices:
            body += '<form method="post" enctype="multipart/form-data" action="/analyzer" class="pro-form">' + csrf() + '<label>Profilo di analisi<select name="id">' + select_options(choices, choices[0][0]) + '</select></label><label>File EML<input type="file" name="eml" accept=".eml,message/rfc822" required></label><button>Analizza senza spostare</button></form>'
        else:
            body += '<p>Nessuna casella autorizzata al motore.</p>'
        body += '</section>'
        if result:
            score, details, decision, reason = result
            body += '<section><h2>Risultato</h2><div class="metrics"><div class="metric"><span>Punteggio</span><strong>' + e(score) + '</strong></div><div class="metric"><span>Categoria</span><strong style="font-size:19px">' + e(details.get('category', 'Non classificato')) + '</strong></div></div><p><strong>Simulazione politica:</strong> ' + ('Spostamento candidato' if decision else 'Nessuno spostamento') + ' · ' + e(reason) + '</p><p>Antivirus: ' + e(details.get('antivirus', 'non confermato')) + '</p>' + analysis_details(json.dumps(details)) + '</section>'
        return console_page('Analizzatore EML', 'Prova le regole senza modificare le caselle.', body)

    def analyzer_result(d, raw):
        manual_guard()
        if raw is None or not 0 < len(raw) <= MAX_EML or (not re.search(b'\\r?\\n\\r?\\n', raw)):
            raise ValueError('File EML non valido')
        with db() as c:
            a = pro_account(c, d)
            policy = professional_policy(c, a['id'])
        if restricted_account(a):
            raise ValueError('Casella non autorizzata')
        score, details = evaluate_uncached(raw, a)
        with db() as c:
            protected = exact_protected(c, a, raw)
            admin_event(c, 'eml_analyze', a['id'])
        decision, reason = policy_decision(a, score, details, policy, protected)
        return analyzer_page((score, details, decision, reason))

    def professional_home():
        tiles = (('01', 'Security Center', 'Panoramica caselle, stato e anomalie', '/'), ('02', 'Threat Intelligence', 'Segnali phishing, malware, archivi e QR', '/threats'), ('03', 'Motore delle politiche', 'Soglie per minaccia, liste con scadenza', '/policies'), ('04', 'Quarantena avanzata', 'Spam del provider, ripristini e falsi positivi', '/quarantine'), ('05', 'Antivirus e allegati', 'Attiva o disattiva scanner locale, stato e componenti', '/antivirus'), ('06', 'Apprendimento adattivo', 'Classi Bayes, addestramento e correzioni', '/training'), ('07', 'Report e notifiche', 'Andamento giornaliero, export e condizioni aperte', '/reports'), ('08', 'Manutenzione automatica', 'Integrità, diagnostica e conservazione', '/maintenance'))
        body = '<section><div class="section-head"><div><div class="pro-kicker">MailGuard Professional</div><h2>Otto aree operative</h2></div><a class="btn secondary" href="/notifications">Centro notifiche</a></div><div class="pro-grid">'
        for num, title, desc, url in tiles:
            body += '<a class="pro-tile" href="' + url + '"><span class="pro-kicker">' + num + '</span><strong>' + title + '</strong><span>' + desc + '</span></a>'
        body += '</div></section>'
        return console_page('Security Center Professional', 'Console IMAP post-consegna: protezione, apprendimento, operazioni e salute in un unico ambiente.', body)

    def professional_route(path, query, message=''):
        if path == '/professional':
            return professional_home()
        if path == '/policies':
            return policies_page(message)
        if path == '/threats':
            return threats_page(query)
        if path == '/reports':
            return reports_page(query)
        if path == '/maintenance':
            return maintenance_page(message)
        if path == '/notifications':
            return notifications_page(message)
        if path == '/analyzer':
            return analyzer_page()
        if path == '/antivirus':
            return antivirus_page(message)
        raise ValueError('Pagina non valida')

    def optional_uidnext(client):
        try:
            uid = response_int(client, 'UIDNEXT')
            return uid if uid <= 4294967295 else None
        except (ValueError, RuntimeError, TypeError, KeyError, AttributeError):
            return None

    def move_fingerprint(a, raw):
        if not raw or len(raw) > MAX_BYTES:
            return None
        return hmac.new(bytes.fromhex(campaign_identity(a)), b'move-v300\x00' + raw, hashlib.sha256).hexdigest()

    def save_move_evidence(c, a, target, validity, floor, raw):
        if not raw or floor is None or (not 1 <= floor <= 4294967295) or (not 1 <= validity <= 4294967295):
            return
        fingerprint = move_fingerprint(a, raw)
        if fingerprint is None:
            return
        intent = c.execute('SELECT created FROM move_intent WHERE account=?', (a['id'],)).fetchone()
        if not intent:
            raise RuntimeError('Intento MOVE mancante')
        c.execute('INSERT OR REPLACE INTO professional_move_evidence VALUES(?,?,?,?,?,?,?)', (a['id'], intent[0], target, validity, floor, len(raw), fingerprint))

    def exact_uid_search(client, first, last, limit):
        if not 1 <= first <= last <= 4294967295:
            raise ValueError('Intervallo UID non valido')
        result = ok(client.uid('SEARCH', None, 'UID', str(first) if first == last else f'{first}:{last}'))
        if len(result) != 1 or not isinstance(result[0], bytes) or len(result[0]) > 600000:
            raise ValueError('SEARCH non verificabile')
        parts = result[0].split()
        if len(parts) > limit or any((not re.fullmatch(b'[0-9]{1,10}', x) or not first <= int(x) <= last for x in parts)) or len(set(parts)) != len(parts):
            raise ValueError('Intervallo troppo ampio o incoerente')
        return [int(x) for x in parts]

    @serialized_account(lambda aid, *args, **kwargs: aid, background=False)
    def reconcile_move(aid, stamp):
        manual_guard()
        with LOCK, db() as c:
            a = c.execute('SELECT * FROM accounts WHERE id=?', (aid,)).fetchone()
            intent = c.execute('SELECT * FROM move_intent WHERE account=?', (aid,)).fetchone()
            evidence = c.execute('SELECT * FROM professional_move_evidence WHERE account=?', (aid,)).fetchone()
            if not a or not intent or (not hmac.compare_digest(intent_key(intent), stamp)):
                raise ValueError('Intento cambiato')
            if not evidence or evidence['stamp'] != intent['created']:
                return 'Evidenza insufficiente: verifica manualmente nel client. Nessun MOVE ripetuto.'
            if restricted_account(a):
                raise ValueError('Casella istituzionale non autorizzata')
            expected = 'INBOX' if intent['kind'] == 'restore' else a['folder']
            if evidence['target'] != expected or intent['folder'].upper() == expected.upper():
                raise ValueError('Destinazione modificata')
        with mailbox(a) as client:
            ok(client.select(quote(intent['folder']), readonly=True))
            if response_int(client, 'UIDVALIDITY') != intent['validity']:
                return 'UIDVALIDITY sorgente cambiata: esito non dimostrabile.'
            if exact_uid_search(client, intent['uid'], intent['uid'], 1):
                return 'Sorgente ancora presente: nessuna chiusura automatica. Controlla il client.'
            if expected != 'INBOX':
                if verify_junk(client, a) != evidence['target_validity']:
                    return 'UIDVALIDITY destinazione cambiata: esito non dimostrabile.'
            else:
                ok(client.select('INBOX', readonly=True))
                if response_int(client, 'UIDVALIDITY') != evidence['target_validity']:
                    return 'UIDVALIDITY destinazione cambiata: esito non dimostrabile.'
            ceiling = response_int(client, 'UIDNEXT') - 1
            first = evidence['floor']
            if ceiling < first:
                return 'Nessun nuovo UID nella destinazione: esito ancora incerto.'
            if ceiling - first > 50000:
                return 'Intervallo troppo ampio per una verifica prudente: controlla il client.'
            try:
                uids = exact_uid_search(client, first, ceiling, 128)
            except ValueError:
                return 'Troppi candidati o risposta SEARCH non valida: esito ancora incerto.'
            matches = []
            budget = 50 * 1024 * 1024
            for uid in uids:
                size = message_size(client, uid, {})
                if size != evidence['size']:
                    continue
                if size > budget:
                    return 'Verifica non completabile senza leggere troppi dati: esito ancora incerto.'
                raw = fetch_full_verified(client, uid, size)
                budget -= size
                if hmac.compare_digest(move_fingerprint(a, raw) or '', evidence['fingerprint']):
                    matches.append((uid, raw))
                if len(matches) > 1:
                    return 'Più copie identiche: esito non univoco. Nessuna modifica remota.'
            if len(matches) != 1:
                return 'Nessuna copia esatta verificata: esito ancora incerto.'
            dest, raw = matches[0]
            ok(client.select(quote(intent['folder']), readonly=True))
            if response_int(client, 'UIDVALIDITY') != intent['validity'] or exact_uid_search(client, intent['uid'], intent['uid'], 1):
                return 'Sorgente cambiata durante la verifica: esito ancora incerto.'
        with LOCK, db() as c:
            c.execute('BEGIN IMMEDIATE')
            manual_guard()
            fresh_evidence = c.execute('SELECT * FROM professional_move_evidence WHERE account=?', (aid,)).fetchone()
            if not fresh_evidence or tuple(fresh_evidence) != tuple(evidence):
                raise ValueError('Evidenza cambiata')
            current_intent = c.execute('SELECT * FROM move_intent WHERE account=?', (aid,)).fetchone()
            fresh = c.execute('SELECT rev FROM accounts WHERE id=?', (aid,)).fetchone()
            if not current_intent or not fresh or fresh['rev'] != a['rev'] or (not hmac.compare_digest(intent_key(current_intent), stamp)):
                raise ValueError('Operazione cambiata')
            if intent['kind'] == 'restore':
                protect_exact(c, a, raw)
                c.execute('INSERT OR IGNORE INTO restore_exceptions VALUES(?,?,?)', (aid, evidence['target_validity'], dest))
                c.execute("UPDATE quarantine SET state='Ripristinato · riconciliato' WHERE account=? AND folder=? AND validity=? AND uid=?", (aid, intent['folder'], intent['validity'], intent['uid']))
            else:
                source = c.execute('SELECT score,trained,id FROM quarantine WHERE account=? AND folder=? AND validity=? AND uid=?', (aid, intent['folder'], intent['validity'], intent['uid'])).fetchone()
                remember_sample(c, aid, expected, evidence['target_validity'], dest, source['score'] if source else None, raw, 'Disponibile')
                if source:
                    target = c.execute('SELECT id FROM quarantine WHERE account=? AND folder=? AND validity=? AND uid=?', (aid, expected, evidence['target_validity'], dest)).fetchone()[0]
                    c.execute('UPDATE quarantine SET trained=COALESCE(trained,?) WHERE id=?', (source['trained'], target))
                    c.execute('INSERT OR IGNORE INTO message_analysis SELECT ?,base,adjustment,details FROM message_analysis WHERE id=?', (target, source['id']))
                c.execute("UPDATE quarantine SET state='Spostato · riconciliato' WHERE account=? AND folder=? AND validity=? AND uid=?", (aid, intent['folder'], intent['validity'], intent['uid']))
            c.execute('DELETE FROM move_intent WHERE account=?', (aid,))
            next_row = c.execute("SELECT folder,validity,uid FROM quarantine WHERE account=? AND state='Esito da verificare' ORDER BY id LIMIT 1", (aid,)).fetchone()
            if next_row:
                c.execute('INSERT INTO move_intent VALUES(?,?,?,?,?,?)', (aid, next_row['folder'], next_row['validity'], next_row['uid'], 'restore', time.time_ns()))
            c.execute("UPDATE accounts SET active=0,enabled=0,rev=rev+1,status='Esito riconciliato in sola lettura; riprendere in simulazione' WHERE id=?", (aid,))
            event(c, aid, intent['uid'], None, 'Esito MOVE riconciliato tramite IMAP (non ripetuto)')
            admin_event(c, 'move_reconcile', aid)
        return 'Esito riconciliato: sorgente assente e una copia esatta nella destinazione. Nessun MOVE ripetuto. Casella in pausa.'

    def feedback_identity(a, raw):
        try:
            msg = email.parser.BytesHeaderParser(policy=email.policy.default).parsebytes(raw)
            _, addr, _ = address_parts(msg, 'From')
            if not addr:
                return None
            key = bytes.fromhex(campaign_identity(a))
            sender = hmac.new(key, b'sender-v300\x00' + addr.encode(), hashlib.sha256).hexdigest()
            fingerprint = content_fingerprint(a, raw)
            return (fingerprint, sender) if fingerprint else None
        except (OSError, ValueError, TypeError, UnicodeError):
            return None

    def feedback_record(c, a, raw, classification):
        identity = feedback_identity(a, raw)
        if identity and classification in ('ham', 'spam'):
            c.execute('INSERT OR REPLACE INTO professional_feedback VALUES(?,?,?,?,?)', (a['id'], *identity, classification, int(time.time())))

    def sender_feedback_signals(a, raw):
        try:
            with db() as c:
                if not c.execute('SELECT 1 FROM professional_feedback WHERE account=? LIMIT 1', (a['id'],)).fetchone():
                    return []
            identity = feedback_identity(a, raw)
            if not identity:
                return []
            with db() as c:
                counts = dict(c.execute('SELECT classification,COUNT(*) FROM professional_feedback WHERE account=? AND sender=? AND updated>=? GROUP BY classification', (a['id'], identity[1], int(time.time()) - 90 * 86400)))
            if counts.get('spam', 0) >= 3 and (not counts.get('ham', 0)):
                return ['SENDER_PRIOR_SPAM']
            if counts.get('ham', 0) >= 3 and (not counts.get('spam', 0)):
                return ['SENDER_PRIOR_HAM']
        except (sqlite3.Error, ValueError, TypeError, OSError):
            pass
        return []

    def main():
        logging.basicConfig(level=logging.INFO, format='%(levelname)s %(message)s')
        parser = argparse.ArgumentParser()
        parser.add_argument('--init', action='store_true')
        args = parser.parse_args()
        init()
        if args.init:
            return
        cfg = json.loads(CONFIG.read_text())
        server = Server(('127.0.0.1', PORT), Handler)
        server.cfg = cfg
        server.web = json.loads(WEB.read_text())
        threading.Thread(target=worker, daemon=True).start()
        LOG.info('MailGuard pronto su loopback:%s', PORT)
        server.serve_forever()
if __name__ == "__main__": main()
