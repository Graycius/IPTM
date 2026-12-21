def bind(_mg_context316):

    @_mg_context316.contextlib.contextmanager
    def db():
        start = _mg_context316.time.monotonic()
        with _mg_context316.contextlib.closing(_mg_context316.sqlite3.connect(_mg_context316.STATE / 'mailguard.sqlite3', timeout=10)) as c:
            _mg_context316.perf_add(db_open_count=1, db_open_seconds=_mg_context316.time.monotonic() - start)
            c.row_factory = _mg_context316.sqlite3.Row
            c.execute('PRAGMA secure_delete=ON')
            with c:
                yield c
    _mg_context316.db = db

    def cipher():
        return _mg_context316.Fernet(_mg_context316.KEY.read_bytes().strip())
    _mg_context316.cipher = cipher

    def encrypt(value):
        if not value:
            return ''
        return 'enc:v1:' + _mg_context316.cipher().encrypt(value.encode()).decode()
    _mg_context316.encrypt = encrypt

    def decrypt(value):
        if not value:
            return ''
        if not value.startswith('enc:v1:'):
            raise ValueError('Credenziale non migrata')
        return _mg_context316.cipher().decrypt(value[7:].encode()).decode()
    _mg_context316.decrypt = decrypt

    def migrate_secrets():
        with _mg_context316.db() as c:
            if c.execute("SELECT 1 FROM security WHERE key='encrypted_v1'").fetchone():
                _mg_context316.cipher()
                return
            for row in c.execute('SELECT id,secret,client_secret FROM accounts').fetchall():
                c.execute('UPDATE accounts SET secret=?,client_secret=? WHERE id=?', (_mg_context316.encrypt(row['secret']), _mg_context316.encrypt(row['client_secret']), row['id']))
            row = c.execute("SELECT value FROM security WHERE key='totp'").fetchone()
            if row:
                c.execute("UPDATE security SET value=? WHERE key='totp'", (_mg_context316.encrypt(row[0]),))
            c.execute("INSERT INTO security VALUES('encrypted_v1','1')")
        with _mg_context316.db() as c:
            c.execute('PRAGMA wal_checkpoint(TRUNCATE)')
        with _mg_context316.contextlib.closing(_mg_context316.sqlite3.connect(_mg_context316.STATE / 'mailguard.sqlite3')) as c:
            c.execute('VACUUM')
            c.execute('PRAGMA wal_checkpoint(TRUNCATE)')
    _mg_context316.migrate_secrets = migrate_secrets

    def init():
        _mg_context316.os.umask(63)
        _mg_context316.STATE.mkdir(mode=448, parents=True, exist_ok=True)
        with _mg_context316.db() as c:
            c.executescript("PRAGMA journal_mode=WAL; PRAGMA secure_delete=ON;\n        CREATE TABLE IF NOT EXISTS accounts(id INTEGER PRIMARY KEY AUTOINCREMENT, label TEXT NOT NULL, host TEXT NOT NULL, username TEXT NOT NULL, auth TEXT NOT NULL, secret TEXT NOT NULL, client_id TEXT NOT NULL, client_secret TEXT NOT NULL, folder TEXT NOT NULL, threshold REAL NOT NULL, online INTEGER NOT NULL, history INTEGER NOT NULL, enabled INTEGER NOT NULL DEFAULT 1, active INTEGER NOT NULL DEFAULT 0, rev INTEGER NOT NULL DEFAULT 0, validity INTEGER, cursor INTEGER, status TEXT NOT NULL DEFAULT 'In attesa', UNIQUE(host,username));\n        CREATE TABLE IF NOT EXISTS security(key TEXT PRIMARY KEY, value TEXT NOT NULL);\n        CREATE TABLE IF NOT EXISTS scan_failures(account INTEGER, validity INTEGER, uid INTEGER, attempts INTEGER NOT NULL, PRIMARY KEY(account,validity,uid));\n        CREATE TABLE IF NOT EXISTS auth_attempts(created INTEGER NOT NULL);\n        CREATE TABLE IF NOT EXISTS auth_attempts_v310(token TEXT PRIMARY KEY,peer TEXT NOT NULL,session TEXT NOT NULL,created INTEGER NOT NULL);\n        CREATE INDEX IF NOT EXISTS mg_auth_v310_time ON auth_attempts_v310(created);\n        CREATE TABLE IF NOT EXISTS av_retry_v310(account INTEGER NOT NULL,validity INTEGER NOT NULL,uid INTEGER NOT NULL,rev INTEGER NOT NULL,attempts INTEGER NOT NULL,next_try INTEGER NOT NULL,PRIMARY KEY(account,validity,uid));\n        CREATE INDEX IF NOT EXISTS mg_av_retry_due ON av_retry_v310(account,rev,next_try);\n        CREATE TRIGGER IF NOT EXISTS mg_av_retry_delete AFTER DELETE ON accounts BEGIN DELETE FROM av_retry_v310 WHERE account=OLD.id; END;\n        CREATE TABLE IF NOT EXISTS account_retry(account INTEGER PRIMARY KEY, rev INTEGER NOT NULL, failures INTEGER NOT NULL, next_try INTEGER NOT NULL);\n        CREATE TABLE IF NOT EXISTS quarantine(id INTEGER PRIMARY KEY, account INTEGER NOT NULL, folder TEXT NOT NULL, validity INTEGER NOT NULL, uid INTEGER NOT NULL, score REAL, created TEXT DEFAULT CURRENT_TIMESTAMP, state TEXT NOT NULL DEFAULT 'Disponibile', trained TEXT, UNIQUE(account,folder,validity,uid));\n        CREATE TABLE IF NOT EXISTS quarantine_metadata(id INTEGER PRIMARY KEY, title TEXT NOT NULL, sender TEXT NOT NULL);\n        CREATE TABLE IF NOT EXISTS restore_exceptions(account INTEGER, validity INTEGER, uid INTEGER, PRIMARY KEY(account,validity,uid));\n        CREATE TABLE IF NOT EXISTS scan_choices(account INTEGER PRIMARY KEY, inbox INTEGER NOT NULL DEFAULT 1);\n        CREATE TABLE IF NOT EXISTS scan_folders(account INTEGER NOT NULL, folder TEXT NOT NULL, validity INTEGER, cursor INTEGER, history INTEGER NOT NULL, checked INTEGER NOT NULL DEFAULT 0, suspect INTEGER NOT NULL DEFAULT 0, partial INTEGER NOT NULL DEFAULT 0, errors INTEGER NOT NULL DEFAULT 0, last_scan INTEGER NOT NULL DEFAULT 0, status TEXT NOT NULL DEFAULT 'In attesa', PRIMARY KEY(account,folder));\n        CREATE TABLE IF NOT EXISTS scan_progress(account INTEGER NOT NULL, folder TEXT NOT NULL, total INTEGER, pending INTEGER, updated INTEGER NOT NULL DEFAULT 0, checked INTEGER NOT NULL DEFAULT 0, suspect INTEGER NOT NULL DEFAULT 0, partial INTEGER NOT NULL DEFAULT 0, errors INTEGER NOT NULL DEFAULT 0, PRIMARY KEY(account,folder));\n        CREATE TABLE IF NOT EXISTS folder_failures(account INTEGER, folder TEXT, validity INTEGER, uid INTEGER, attempts INTEGER NOT NULL, PRIMARY KEY(account,folder,validity,uid));\n        CREATE TABLE IF NOT EXISTS filter_policy(account INTEGER PRIMARY KEY, mode TEXT NOT NULL, rules TEXT NOT NULL);\n        CREATE TABLE IF NOT EXISTS message_analysis(id INTEGER PRIMARY KEY, base REAL NOT NULL, adjustment REAL NOT NULL, details TEXT NOT NULL);\n        CREATE INDEX IF NOT EXISTS mg_inbox_retention ON quarantine(id) WHERE folder='INBOX';\n        CREATE TRIGGER IF NOT EXISTS mg_analysis_delete AFTER DELETE ON quarantine BEGIN DELETE FROM message_analysis WHERE id=OLD.id; END;\n        CREATE TRIGGER IF NOT EXISTS mg_policy_delete AFTER DELETE ON accounts BEGIN DELETE FROM filter_policy WHERE account=OLD.id; END;\n        CREATE TABLE IF NOT EXISTS institutional_accounts(account INTEGER PRIMARY KEY);\n        CREATE TRIGGER IF NOT EXISTS mg_institution_delete AFTER DELETE ON accounts BEGIN DELETE FROM institutional_accounts WHERE account=OLD.id; END;\n        CREATE TABLE IF NOT EXISTS manual_tasks(id INTEGER PRIMARY KEY AUTOINCREMENT,batch TEXT NOT NULL,kind TEXT NOT NULL,payload TEXT NOT NULL,state TEXT NOT NULL DEFAULT 'In attesa',result TEXT,created TEXT DEFAULT CURRENT_TIMESTAMP);\n        CREATE INDEX IF NOT EXISTS mg_manual_pending ON manual_tasks(state,id);\n        CREATE TABLE IF NOT EXISTS manual_retry_v315(task INTEGER PRIMARY KEY,attempts INTEGER NOT NULL,next_try INTEGER NOT NULL);\n        CREATE TRIGGER IF NOT EXISTS mg_manual_retry_delete AFTER DELETE ON manual_tasks BEGIN DELETE FROM manual_retry_v315 WHERE task=OLD.id; END;\n        CREATE TABLE IF NOT EXISTS manual_learning(account INTEGER NOT NULL,folder TEXT NOT NULL,validity INTEGER NOT NULL,uid INTEGER NOT NULL,classification TEXT NOT NULL,fingerprint TEXT NOT NULL,PRIMARY KEY(account,folder,validity,uid));\n        CREATE INDEX IF NOT EXISTS mg_manual_fingerprint ON manual_learning(fingerprint);\n        CREATE TRIGGER IF NOT EXISTS mg_manual_delete AFTER DELETE ON accounts BEGIN DELETE FROM manual_learning WHERE account=OLD.id; END;\n        CREATE TABLE IF NOT EXISTS failed_messages(account INTEGER NOT NULL,folder TEXT NOT NULL,validity INTEGER NOT NULL,uid INTEGER NOT NULL,created INTEGER NOT NULL,state TEXT NOT NULL DEFAULT 'Da riesaminare',PRIMARY KEY(account,folder,validity,uid));\n        CREATE TRIGGER IF NOT EXISTS mg_failed_delete AFTER DELETE ON accounts BEGIN DELETE FROM failed_messages WHERE account=OLD.id; END;\n        CREATE TABLE IF NOT EXISTS engine_settings(key TEXT PRIMARY KEY,value TEXT NOT NULL);\n        CREATE TABLE IF NOT EXISTS score_cache_v290(account INTEGER NOT NULL, rev INTEGER NOT NULL, fingerprint TEXT NOT NULL, epoch INTEGER NOT NULL, expires INTEGER NOT NULL, score REAL NOT NULL, details TEXT NOT NULL, PRIMARY KEY(account,rev,fingerprint,epoch));\n        CREATE INDEX IF NOT EXISTS mg_score_cache_expiry ON score_cache_v290(expires);\n        CREATE TRIGGER IF NOT EXISTS mg_metadata_delete_v290 AFTER DELETE ON quarantine BEGIN DELETE FROM quarantine_metadata WHERE id=OLD.id; END;\n        CREATE TRIGGER IF NOT EXISTS mg_cache_account_delete AFTER DELETE ON accounts BEGIN DELETE FROM score_cache_v290 WHERE account=OLD.id; END;\n        CREATE TABLE IF NOT EXISTS junk_sync_v290(account INTEGER PRIMARY KEY, rev INTEGER NOT NULL, folder TEXT NOT NULL, validity INTEGER, upper_uid INTEGER, cursor INTEGER NOT NULL DEFAULT 0, seen INTEGER NOT NULL DEFAULT 0, total INTEGER, state TEXT NOT NULL DEFAULT 'In attesa', next_try INTEGER NOT NULL DEFAULT 0, updated INTEGER NOT NULL DEFAULT 0, generation TEXT NOT NULL);\n        CREATE TABLE IF NOT EXISTS junk_seen_v290(account INTEGER NOT NULL, generation TEXT NOT NULL, uid INTEGER NOT NULL, PRIMARY KEY(account,generation,uid));\n        CREATE TRIGGER IF NOT EXISTS mg_sync_account_delete AFTER DELETE ON accounts BEGIN DELETE FROM junk_sync_v290 WHERE account=OLD.id; DELETE FROM junk_seen_v290 WHERE account=OLD.id; END;\n        INSERT OR IGNORE INTO engine_settings VALUES('score_epoch_v290','0');\n        CREATE TABLE IF NOT EXISTS inbox_lanes_v291(account INTEGER PRIMARY KEY, validity INTEGER NOT NULL, boundary INTEGER NOT NULL, recent INTEGER NOT NULL, prefer_recent INTEGER NOT NULL DEFAULT 1);\n        CREATE TRIGGER IF NOT EXISTS mg_lane_delete_v291 AFTER DELETE ON accounts BEGIN DELETE FROM inbox_lanes_v291 WHERE account=OLD.id; END;\n        CREATE TRIGGER IF NOT EXISTS mg_lane_reset_v291 AFTER UPDATE OF rev ON accounts WHEN NEW.rev!=OLD.rev BEGIN DELETE FROM inbox_lanes_v291 WHERE account=NEW.id; END;\n        CREATE TABLE IF NOT EXISTS campaign_v292(account INTEGER NOT NULL, identity TEXT NOT NULL, digest TEXT NOT NULL, sketch TEXT NOT NULL, classification TEXT NOT NULL CHECK(classification IN ('ham','spam')), created INTEGER NOT NULL, PRIMARY KEY(account,identity,digest));\n        CREATE INDEX IF NOT EXISTS mg_campaign_v292_recent ON campaign_v292(account,identity,created);\n        CREATE TRIGGER IF NOT EXISTS mg_campaign_v292_delete AFTER DELETE ON accounts BEGIN DELETE FROM campaign_v292 WHERE account=OLD.id; END;\n        CREATE TABLE IF NOT EXISTS professional_policy(account INTEGER PRIMARY KEY, phishing REAL, malware INTEGER NOT NULL DEFAULT 0, require_av INTEGER NOT NULL DEFAULT 0, resume_restore INTEGER NOT NULL DEFAULT 0);\n        CREATE TABLE IF NOT EXISTS whitelist_av_off_v310(account INTEGER PRIMARY KEY);\n        CREATE TRIGGER IF NOT EXISTS mg_whitelist_av_off_delete AFTER DELETE ON accounts BEGIN DELETE FROM whitelist_av_off_v310 WHERE account=OLD.id; END;\n        CREATE TABLE IF NOT EXISTS professional_protected(account INTEGER NOT NULL, fingerprint TEXT NOT NULL, created INTEGER NOT NULL, PRIMARY KEY(account,fingerprint));\n        CREATE TABLE IF NOT EXISTS professional_scan(account INTEGER PRIMARY KEY, requested INTEGER NOT NULL, rev INTEGER NOT NULL);\n        CREATE TABLE IF NOT EXISTS professional_lists(id INTEGER PRIMARY KEY, account INTEGER NOT NULL, kind TEXT NOT NULL CHECK(kind IN ('trusted','blocked')), value TEXT NOT NULL, fingerprint TEXT NOT NULL, expires INTEGER NOT NULL, UNIQUE(account,kind,fingerprint));\n        CREATE TABLE IF NOT EXISTS operational_lists(account INTEGER NOT NULL, rule INTEGER NOT NULL, PRIMARY KEY(account,rule));\n        CREATE TRIGGER IF NOT EXISTS mg_operational_delete AFTER DELETE ON professional_lists BEGIN DELETE FROM operational_lists WHERE rule=OLD.id AND account=OLD.account; END;\n        CREATE INDEX IF NOT EXISTS mg_pro_list_exp ON professional_lists(account,expires);\n        CREATE TABLE IF NOT EXISTS professional_move_evidence(account INTEGER PRIMARY KEY, stamp INTEGER NOT NULL, target TEXT NOT NULL, target_validity INTEGER NOT NULL, floor INTEGER NOT NULL, size INTEGER NOT NULL, fingerprint TEXT NOT NULL);\n        CREATE TABLE IF NOT EXISTS professional_feedback(account INTEGER NOT NULL, fingerprint TEXT NOT NULL, sender TEXT NOT NULL, classification TEXT NOT NULL, updated INTEGER NOT NULL, PRIMARY KEY(account,fingerprint));\n        CREATE INDEX IF NOT EXISTS mg_pro_feedback_sender ON professional_feedback(account,sender);\n        CREATE TRIGGER IF NOT EXISTS mg_pro_feedback_delete AFTER DELETE ON accounts BEGIN DELETE FROM professional_feedback WHERE account=OLD.id; DELETE FROM professional_move_evidence WHERE account=OLD.id; END;\n        CREATE TABLE IF NOT EXISTS professional_audit(id INTEGER PRIMARY KEY, created TEXT DEFAULT CURRENT_TIMESTAMP, operation TEXT NOT NULL, account INTEGER);\n        CREATE TRIGGER IF NOT EXISTS mg_pro_delete AFTER DELETE ON accounts BEGIN DELETE FROM professional_policy WHERE account=OLD.id; DELETE FROM professional_protected WHERE account=OLD.id; DELETE FROM professional_scan WHERE account=OLD.id; DELETE FROM professional_lists WHERE account=OLD.id; END;\n        CREATE TABLE IF NOT EXISTS events(id INTEGER PRIMARY KEY, account INTEGER, created TEXT DEFAULT CURRENT_TIMESTAMP, uid INTEGER, score REAL, action TEXT);\n        CREATE TABLE IF NOT EXISTS move_statistics(account INTEGER PRIMARY KEY,automatic INTEGER NOT NULL DEFAULT 0,manual INTEGER NOT NULL DEFAULT 0,unknown_uid INTEGER NOT NULL DEFAULT 0);\n        CREATE TRIGGER IF NOT EXISTS mg_move_stats_delete AFTER DELETE ON accounts BEGIN DELETE FROM move_statistics WHERE account=OLD.id; END;\n        CREATE TABLE IF NOT EXISTS move_intent(account INTEGER PRIMARY KEY,folder TEXT NOT NULL,validity INTEGER NOT NULL,uid INTEGER NOT NULL,kind TEXT NOT NULL,created INTEGER NOT NULL);\n        CREATE TRIGGER IF NOT EXISTS mg_pro_evidence_delete AFTER DELETE ON move_intent BEGIN DELETE FROM professional_move_evidence WHERE account=OLD.account; END;\n        CREATE TABLE IF NOT EXISTS learn_intent(fingerprint TEXT PRIMARY KEY,account INTEGER NOT NULL,folder TEXT NOT NULL,validity INTEGER NOT NULL,uid INTEGER NOT NULL,classification TEXT NOT NULL,created INTEGER NOT NULL);\n        CREATE TABLE IF NOT EXISTS professional_learn_uncertain(fingerprint TEXT NOT NULL,account INTEGER NOT NULL,folder TEXT NOT NULL,validity INTEGER NOT NULL,uid INTEGER NOT NULL,classification TEXT NOT NULL,created INTEGER NOT NULL,acknowledged INTEGER NOT NULL,PRIMARY KEY(account,fingerprint));\n        CREATE INDEX IF NOT EXISTS mg_learn_uncertain_uid ON professional_learn_uncertain(account,folder,validity,uid);\n        CREATE TRIGGER IF NOT EXISTS mg_learn_uncertain_delete AFTER DELETE ON accounts BEGIN DELETE FROM professional_learn_uncertain WHERE account=OLD.id; END;\n        CREATE TRIGGER IF NOT EXISTS mg_intent_account_delete AFTER DELETE ON accounts BEGIN DELETE FROM move_intent WHERE account=OLD.id; DELETE FROM learn_intent WHERE account=OLD.id; END;\n        CREATE INDEX IF NOT EXISTS mg_failed_order ON failed_messages(created,account,folder,validity,uid);\n        CREATE INDEX IF NOT EXISTS mg_events_account ON events(account,id);\n        CREATE INDEX IF NOT EXISTS mg_quarantine_account_state ON quarantine(account,state,id);\n        ")
            if 'refresh_requested' not in {r[1] for r in c.execute('PRAGMA table_info(junk_sync_v290)')}:
                c.execute('ALTER TABLE junk_sync_v290 ADD COLUMN refresh_requested INTEGER NOT NULL DEFAULT 0')
            if 'last_success' not in {r[1] for r in c.execute('PRAGMA table_info(scan_progress)')}:
                c.execute('ALTER TABLE scan_progress ADD COLUMN last_success INTEGER')
        with _mg_context316.db() as c:
            c.execute("CREATE TABLE IF NOT EXISTS trash_batch_v436(account INTEGER NOT NULL,stamp INTEGER NOT NULL,task INTEGER PRIMARY KEY,folder TEXT NOT NULL,validity INTEGER NOT NULL,uid INTEGER NOT NULL,gm_id TEXT NOT NULL,target TEXT NOT NULL,target_validity INTEGER NOT NULL,floor INTEGER NOT NULL,rev INTEGER NOT NULL,identity TEXT NOT NULL,UNIQUE(account,stamp,uid))")
            c.execute("CREATE INDEX IF NOT EXISTS mg_trash_batch_v436_account ON trash_batch_v436(account,stamp)")
        _mg_context316.migrate_secrets()
        with _mg_context316.db() as c:
            if not c.execute("SELECT 1 FROM engine_settings WHERE key='recovery_v308'").fetchone():
                c.execute("DELETE FROM account_retry WHERE account IN (SELECT id FROM accounts WHERE enabled=1 AND status LIKE 'Errore: gaierror%')")
                c.execute("UPDATE accounts SET status='Errore DNS precedente · recovery automatico in attesa' WHERE enabled=1 AND status LIKE 'Errore: gaierror%'")
                c.execute("INSERT INTO engine_settings VALUES('recovery_v308','1')")
        with _mg_context316.db() as c:
            c.execute('DELETE FROM score_cache_v290 WHERE expires<=?', (int(_mg_context316.time.time()),))
            c.execute('DELETE FROM professional_scan WHERE account NOT IN (SELECT id FROM accounts)')
            if not c.execute("SELECT 1 FROM engine_settings WHERE key='professional_score_v301'").fetchone():
                c.execute('DELETE FROM score_cache_v290')
                if c.execute("SELECT 1 FROM engine_settings WHERE key='bayes_mode_v292'").fetchone():
                    c.execute("UPDATE engine_settings SET value=CAST(CAST(value AS INTEGER)+1 AS TEXT) WHERE key='score_epoch_v290'")
                c.execute("INSERT INTO engine_settings VALUES('professional_score_v301','1')")
            if not c.execute("SELECT 1 FROM engine_settings WHERE key='strict_rspamd_v310'").fetchone():
                c.execute('DELETE FROM score_cache_v290')
                c.execute("INSERT INTO engine_settings VALUES('strict_rspamd_v310','1')")
            mode = _mg_context316.av_mode()
            prior_av = c.execute("SELECT value FROM engine_settings WHERE key='antivirus_mode_v306'").fetchone()
            if not prior_av or prior_av[0] != mode:
                c.execute('DELETE FROM score_cache_v290')
                if prior_av:
                    c.execute("UPDATE engine_settings SET value=CAST(CAST(value AS INTEGER)+1 AS TEXT) WHERE key='score_epoch_v290'")
                c.execute("INSERT OR REPLACE INTO engine_settings VALUES('antivirus_mode_v306',?)", (mode,))
            epoch_mode = 'isolated' if _mg_context316.bayes_isolated() else 'shared'
            prior = c.execute("SELECT value FROM engine_settings WHERE key='bayes_mode_v292'").fetchone()
            if not prior or prior[0] != epoch_mode:
                c.execute('DELETE FROM score_cache_v290')
                if prior or epoch_mode == 'isolated':
                    c.execute("UPDATE engine_settings SET value=CAST(CAST(value AS INTEGER)+1 AS TEXT) WHERE key='score_epoch_v290'")
                c.execute("INSERT OR REPLACE INTO engine_settings VALUES('bayes_mode_v292',?)", (epoch_mode,))
        with _mg_context316.db() as c:
            c.execute("INSERT OR IGNORE INTO move_intent SELECT account,folder,validity,uid,'restore',CAST(strftime('%s','now') AS INTEGER) FROM quarantine WHERE state='Esito da verificare' ORDER BY id")
            c.execute("INSERT OR IGNORE INTO move_intent SELECT a.id,'INBOX',COALESCE(a.validity,0),e.uid,'scan',CAST(strftime('%s','now') AS INTEGER) FROM accounts a JOIN events e ON e.account=a.id WHERE (e.action='Tentativo MOVE' OR e.action LIKE 'Tentativo MOVE: %') AND e.uid IS NOT NULL AND e.id=(SELECT MAX(id) FROM events WHERE account=a.id)")
            c.execute("UPDATE accounts SET enabled=0,active=0,rev=rev+1,status='Esito MOVE incerto: verificare dal client e confermare in Diagnostica' WHERE id IN (SELECT account FROM move_intent) AND (enabled!=0 OR active!=0)")
        with _mg_context316.db() as c:
            for a in c.execute('SELECT id,username,host FROM accounts').fetchall():
                if _mg_context316.institution(a['username']) or _mg_context316.institution(a['host']):
                    c.execute('INSERT OR IGNORE INTO institutional_accounts VALUES(?)', (a['id'],))
            c.execute("UPDATE accounts SET online=0,enabled=0,active=0,status='Casella istituzionale sospesa: richiede motore separato' WHERE id IN (SELECT account FROM institutional_accounts)")
            c.execute("UPDATE manual_tasks SET state='Da verificare',result='Interrotto dal riavvio: verificare dal client; nessuna ripetizione automatica' WHERE state='In corso'")
            c.execute("DELETE FROM account_retry WHERE account IN (SELECT id FROM accounts WHERE status LIKE 'Errore: RspamdUnavailable%' OR status LIKE 'Errore motore Rspamd:%')")
        with _mg_context316.db() as c:
            c.execute("UPDATE accounts SET enabled=0,active=0,rev=rev+1,status='Esito MOVE incerto: verificare la casella prima di riprendere' WHERE enabled=1 AND EXISTS (SELECT 1 FROM events e WHERE e.account=accounts.id AND (e.action='Tentativo MOVE' OR e.action LIKE 'Tentativo MOVE: %') AND e.id=(SELECT MAX(id) FROM events WHERE account=e.account))")
        _mg_context316.batch_init_v318()
        with _mg_context316.db() as c:
            _mg_context316.reference_init_v323(c)
        with _mg_context316.db() as c:
            c.execute("CREATE TABLE IF NOT EXISTS treated_lists_v449(account INTEGER NOT NULL,folder TEXT NOT NULL,validity INTEGER NOT NULL,uid INTEGER NOT NULL,created INTEGER NOT NULL,PRIMARY KEY(account,folder,validity,uid))")
            c.execute("CREATE TRIGGER IF NOT EXISTS mg_treated_delete_v449 AFTER DELETE ON accounts BEGIN DELETE FROM treated_lists_v449 WHERE account=OLD.id; END")
            c.execute("CREATE TABLE IF NOT EXISTS operation_archive_v449(task INTEGER PRIMARY KEY,archived INTEGER NOT NULL)")
            c.execute("CREATE TRIGGER IF NOT EXISTS mg_operation_archive_delete_v449 AFTER DELETE ON manual_tasks BEGIN DELETE FROM operation_archive_v449 WHERE task=OLD.id; END")
            c.execute("CREATE TABLE IF NOT EXISTS learning_history_v447(account INTEGER NOT NULL,identity TEXT NOT NULL,day INTEGER NOT NULL,ham INTEGER NOT NULL,spam INTEGER NOT NULL,PRIMARY KEY(account,identity,day))")
            c.execute("CREATE TRIGGER IF NOT EXISTS mg_learning_history_delete_v447 AFTER DELETE ON accounts BEGIN DELETE FROM learning_history_v447 WHERE account=OLD.id; END")
            c.execute("CREATE TABLE IF NOT EXISTS ai_move_budget_v443(account INTEGER NOT NULL,day INTEGER NOT NULL,attempts INTEGER NOT NULL CHECK(attempts BETWEEN 1 AND 25),PRIMARY KEY(account,day))")
            c.execute('CREATE INDEX IF NOT EXISTS mg_learn_pending_account_v322 ON learn_intent(account,fingerprint)')
            c.execute('CREATE INDEX IF NOT EXISTS mg_recovery_replacement_v322 ON recovery_v319(replacement)')
            c.execute("CREATE INDEX IF NOT EXISTS mg_pending_account_v403 ON manual_tasks(CASE WHEN json_valid(payload) THEN CASE WHEN kind='quarantine' THEN json_extract(payload,'$.identity[1]') ELSE json_extract(payload,'$.account') END END,state,id) WHERE state IN ('In attesa','In corso')")
    _mg_context316.init = init

    def count_move(c, aid, manual, dest):
        c.execute('INSERT INTO move_statistics(account,automatic,manual,unknown_uid) VALUES(?,?,?,?) ON CONFLICT(account) DO UPDATE SET automatic=automatic+excluded.automatic,manual=manual+excluded.manual,unknown_uid=unknown_uid+excluded.unknown_uid', (aid, int(not manual), int(manual), int(dest is None)))
        if dest is None:
            a = c.execute('SELECT rev,folder FROM accounts WHERE id=?', (aid,)).fetchone()
            if a and a['folder'].upper() != 'INBOX':
                existing = c.execute('SELECT 1 FROM junk_sync_v290 WHERE account=?', (aid,)).fetchone()
                c.execute('INSERT OR IGNORE INTO junk_sync_v290(account,rev,folder,generation) VALUES(?,?,?,?)', (aid, a['rev'], a['folder'], _mg_context316.secrets.token_hex(16)))
                c.execute("UPDATE junk_sync_v290 SET next_try=MIN(next_try,?) WHERE account=? AND state='Completata'", (int(_mg_context316.time.time()), aid))
                if existing:
                    c.execute("UPDATE junk_sync_v290 SET refresh_requested=1 WHERE account=? AND state!='Completata'", (aid,))
                _mg_context316.WAKE.set()
    _mg_context316.count_move = count_move

    def learning_blocked_v322(c,aid):
        return bool(c.execute('SELECT 1 FROM learn_intent li WHERE li.account=? AND NOT EXISTS(SELECT 1 FROM professional_learn_uncertain u WHERE u.account=li.account AND u.fingerprint=li.fingerprint AND u.acknowledged>0) LIMIT 1',(aid,)).fetchone() or c.execute('SELECT 1 FROM professional_learn_uncertain WHERE account=? AND acknowledged<=0 LIMIT 1',(aid,)).fetchone())

    _mg_context316.learning_blocked_v322 = learning_blocked_v322

    def move_blocked(c, aid):
        return bool(c.execute('SELECT 1 FROM move_intent WHERE account=?', (aid,)).fetchone() or c.execute("SELECT 1 FROM quarantine WHERE account=? AND state='Esito da verificare' LIMIT 1", (aid,)).fetchone()) or _mg_context316.batch_guarded_v318(c, aid) or _mg_context316.learning_blocked_v322(c, aid)
    _mg_context316.move_blocked = move_blocked

    def begin_move(c, aid, folder, validity, uid, kind):
        if _mg_context316.move_blocked(c, aid):
            raise ValueError('Spostamento precedente da verificare in Diagnostica')
        c.execute('INSERT INTO move_intent VALUES(?,?,?,?,?,?)', (aid, folder, validity, uid, kind, _mg_context316.time.time_ns()))
        c.execute("UPDATE accounts SET active=0,enabled=0,status='Esito MOVE da verificare' WHERE id=?", (aid,))
    _mg_context316.begin_move = begin_move

    def event(c, account, uid, score, action):
        c.execute('INSERT INTO events(account,uid,score,action) VALUES(?,?,?,?)', (account, uid, score, action))
        c.execute('DELETE FROM events WHERE id <= (SELECT COALESCE(MAX(id),0)-? FROM events)', (_mg_context316.retention_limit(c),))
    _mg_context316.event = event

    def status(a, message):
        with _mg_context316.db() as c:
            c.execute('UPDATE accounts SET status=? WHERE id=? AND rev=?', (message, a['id'], a['rev']))
    _mg_context316.status = status

    def backoff(a):
        with _mg_context316.LOCK.shared(), _mg_context316.db() as c:
            if not _mg_context316.current(c, a):
                return
            prev = c.execute('SELECT failures FROM account_retry WHERE account=? AND rev=?', (a['id'], a['rev'])).fetchone()
            count = min(8, (prev[0] if prev else 0) + 1)
            c.execute('INSERT OR REPLACE INTO account_retry VALUES(?,?,?,?)', (a['id'], a['rev'], count, int(_mg_context316.time.time()) + min(900, 30 * 2 ** count)))
    _mg_context316.backoff = backoff

    class IMAPAuthError(Exception):
        """Authentication explicitly rejected; never log the provider response."""
    _mg_context316.IMAPAuthError = IMAPAuthError

    def recovery_kind(exc):
        if isinstance(exc, _mg_context316.urllib.error.HTTPError):
            if exc.code in (400, 401, 403):
                return ('OAuth rifiutato', 300, 900)
            if exc.code == 429 or 500 <= exc.code < 600:
                return ('OAuth temporaneamente indisponibile', 60, 300)
            return None
        if isinstance(exc, _mg_context316.urllib.error.URLError):
            exc = exc.reason
        if isinstance(exc, _mg_context316.socket.gaierror):
            if exc.errno == _mg_context316.socket.EAI_AGAIN:
                return ('DNS temporaneamente indisponibile', 10, 120)
            return ('DNS: nome non risolto', 30, 300)
        if isinstance(exc, _mg_context316.ssl.SSLCertVerificationError):
            return ('TLS: certificato non verificabile', 300, 900)
        if isinstance(exc, _mg_context316.IMAPAuthError):
            return ('Autenticazione IMAP rifiutata', 300, 900)
        if isinstance(exc, _mg_context316.ssl.SSLError):
            return ('TLS: connessione interrotta o non valida', 30, 300)
        if isinstance(exc, (TimeoutError, ConnectionError, _mg_context316.imaplib.IMAP4.abort, EOFError)):
            return ('Connessione IMAP interrotta o timeout', 10, 120)
        if isinstance(exc, OSError) and exc.errno in (_mg_context316.errno.ENETUNREACH, _mg_context316.errno.ETIMEDOUT, _mg_context316.errno.ECONNREFUSED, _mg_context316.errno.EHOSTUNREACH, _mg_context316.errno.ECONNRESET, _mg_context316.errno.EPIPE, _mg_context316.errno.ENETDOWN):
            return ('Rete o server IMAP indisponibile', 10, 120)
        return None
    _mg_context316.recovery_kind = recovery_kind

    def recovery_backoff(a, exc, folder=None):
        kind = _mg_context316.recovery_kind(exc)
        if kind is None:
            return False
        label, base, cap = kind
        with _mg_context316.LOCK.shared(), _mg_context316.db() as c:
            row = _mg_context316.current(c, a)
            if not row or _mg_context316.move_blocked(c, a['id']):
                return True
            prev = c.execute('SELECT failures FROM account_retry WHERE account=? AND rev=?', (a['id'], a['rev'])).fetchone()
            count = min(8, (prev[0] if prev else 0) + 1)
            delay = min(cap, base * 2 ** (count - 1))
            now = int(_mg_context316.time.time())
            msg = f'Errore {label} · recovery automatico: livello {count}/8, attesa {delay} s'
            c.execute('INSERT OR REPLACE INTO account_retry VALUES(?,?,?,?)', (a['id'], a['rev'], count, now + delay))
            c.execute('UPDATE accounts SET status=? WHERE id=? AND rev=?', (msg, a['id'], a['rev']))
            if folder is not None:
                c.execute('UPDATE scan_folders SET status=? WHERE account=? AND folder=?', (msg, a['id'], folder))
        _mg_context316.LOG.warning('Recovery casella %s: %s', a['id'], label)
        return True
    _mg_context316.recovery_backoff = recovery_backoff

    def retry_allowed(a):
        with _mg_context316.db() as c:
            row = c.execute('SELECT next_try FROM account_retry WHERE account=? AND rev=?', (a['id'], a['rev'])).fetchone()
            return not row or row[0] <= int(_mg_context316.time.time())
    _mg_context316.retry_allowed = retry_allowed
