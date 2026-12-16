def bind(_mg_context316):

    def clean_headers(raw):
        boundary = _mg_context316.re.search(b'\\r?\\n\\r?\\n', raw)
        if not boundary:
            raise ValueError('Messaggio senza separatore MIME')
        head, sep, body = (raw[:boundary.start()], boundary[0], raw[boundary.end():])
        head = _mg_context316.re.sub(b'(?im)^X-Spam-[^:\\r\\n]+:[^\\r\\n]*(?:\\r?\\n[ \\t][^\\r\\n]*)*(?:\\r?\\n|$)', b'', head)
        return head.rstrip(b'\r\n') + sep + body
    _mg_context316.clean_headers = clean_headers

    def score_message(raw, online=False):
        _mg_context316.SCORE_ENGINE.set('rspamd')
        _mg_context316.SCORE_SYMBOLS.set(())
        _mg_context316.SCORE_ACTION.set('')
        _mg_context316.DKIM_DOMAINS.set(())
        with _mg_context316.ENGINE_GATE.scan():
            start = _mg_context316.time.monotonic()
            try:
                if _mg_context316.NO_SHARED_BAYES.get():
                    raise ValueError('Casella istituzionale: motore Rspamd condiviso non autorizzato')
                cleaned = raw
                try:
                    value = _mg_context316.rspamd_request('scan', '/checkv2', cleaned)
                except _mg_context316.RspamdIncomplete:
                    raise
                except Exception as exc:
                    reason = 'HTTP ' + str(exc.status) if isinstance(exc, _mg_context316.RspamdHTTPError) else 'timeout' if isinstance(exc, TimeoutError) else 'socket ' + str(exc.errno) if isinstance(exc, OSError) and isinstance(exc.errno, int) else type(exc).__name__
                    raise _mg_context316.RspamdUnavailable(reason) from exc
                if not isinstance(value, dict):
                    raise _mg_context316.RspamdUnavailable('risposta JSON non valida')
                if value.get('is_skipped') or value.get('action') in ('soft reject', 'greylist'):
                    raise _mg_context316.RspamdIncomplete('risposta temporanea o analisi incompleta')
                score = value.get('score')
                symbols = value.get('symbols')
                if isinstance(score, bool) or not isinstance(score, (int, float)) or (not _mg_context316.math.isfinite(score)) or (abs(score) > 10000) or (not isinstance(symbols, dict)):
                    raise _mg_context316.RspamdUnavailable('risposta JSON non valida')
                action = value.get('action')
                if action not in ('no action', 'add header', 'rewrite subject', 'reject', 'quarantine', 'discard') or any((not isinstance(k, str) or not isinstance(v, dict) for k, v in symbols.items())) or ('is_skipped' in value and (not isinstance(value['is_skipped'], bool))):
                    raise _mg_context316.RspamdUnavailable('risposta JSON non valida')
                _mg_context316.SCORE_ACTION.set(action)
                valid_symbols = [k for k in symbols if isinstance(k, str) and _mg_context316.re.fullmatch('[A-Za-z0-9_]{1,64}', k)]
                valid_symbols.sort(key=lambda k: (not k.startswith(('PHISHING', 'MALWARE', 'VIRUS', 'CLAM', 'R_DKIM_REJECT', 'BAYES_', 'FUZZY_')), k))
                _mg_context316.SCORE_SYMBOLS.set(tuple(valid_symbols[:40]))
                dkim = symbols.get('R_DKIM_ALLOW', {})
                options = dkim.get('options', []) if isinstance(dkim, dict) else []
                domains = set()
                if isinstance(options, list):
                    for opt in options[:64]:
                        if not isinstance(opt, str):
                            continue
                        match = _mg_context316.re.fullmatch('([^:]+):s=[A-Za-z0-9._-]{1,253}', opt)
                        if match:
                            try:
                                domains.add(_mg_context316.normalized_domain(match[1]))
                            except ValueError:
                                pass
                _mg_context316.DKIM_DOMAINS.set(tuple(sorted(domains)))
                _mg_context316.perf_add(persistent_count=1)
                return float(score)
            finally:
                _mg_context316.perf_add(engine_count=1, engine_seconds=_mg_context316.time.monotonic() - start)
    _mg_context316.score_message = score_message

    class RspamdUnavailable(Exception):
        pass
    _mg_context316.RspamdUnavailable = RspamdUnavailable

    class RspamdIncomplete(ValueError):
        pass
    _mg_context316.RspamdIncomplete = RspamdIncomplete

    class RspamdHTTPError(Exception):

        def __init__(self, status):
            self.status = int(status)
    _mg_context316.RspamdHTTPError = RspamdHTTPError

    def engine_backoff(a, exc, folder=None):
        reason = str(exc) if isinstance(exc, _mg_context316.RspamdUnavailable) else 'motore non disponibile'
        if not _mg_context316.re.fullmatch('[A-Za-z0-9 _-]{1,80}', reason):
            reason = 'errore motore'
        msg = 'Errore motore Rspamd: ' + reason + ' · ripresa automatica'
        with _mg_context316.LOCK.shared(), _mg_context316.db() as c:
            if not _mg_context316.current(c, a):
                return
            prev = c.execute('SELECT failures FROM account_retry WHERE account=? AND rev=?', (a['id'], a['rev'])).fetchone()
            count = min(4, (prev[0] if prev else 0) + 1)
            c.execute('INSERT OR REPLACE INTO account_retry VALUES(?,?,?,?)', (a['id'], a['rev'], count, int(_mg_context316.time.time()) + min(120, 10 * 2 ** count)))
            c.execute('UPDATE accounts SET status=? WHERE id=?', (msg, a['id']))
            if folder is not None:
                c.execute('UPDATE scan_folders SET status=? WHERE account=? AND folder=?', (msg, a['id'], folder))
        _mg_context316.LOG.warning('Rspamd: account %s: %s', a['id'], reason)
    _mg_context316.engine_backoff = engine_backoff

    def rspamd_request(worker, path, raw):
        import http.client, socket
        if worker not in ('scan', 'controller') or len(raw) > _mg_context316.MAX_BYTES:
            raise ValueError('Richiesta Rspamd non valida')

        class UnixHTTP(http.client.HTTPConnection):

            def connect(self):
                self.sock = socket.socket(socket.AF_UNIX, socket.SOCK_STREAM)
                self.sock.settimeout(self.timeout)
                self.sock.connect('/run/iptm-rspamd/' + worker + '.sock')
        headers = {'Content-Type': 'application/octet-stream', 'Connection': 'close'}
        identity = _mg_context316.BAYES_ID.get()
        if identity is not None:
            if not _mg_context316.re.fullmatch('[a-f0-9]{64}', identity):
                raise ValueError('Identita Bayes non valida')
            headers['X-MailGuard-Account'] = identity
        if worker == 'controller':
            headers['Password'] = _mg_context316.Path('/etc/iptm-mailguard/rspamd-password').read_text().strip()
        with _mg_context316.contextlib.closing(UnixHTTP('localhost', timeout=75)) as c:
            c.connect()
            with _mg_context316.SocketDeadline(c.sock, 90):
                c.request('POST', path, body=raw, headers=headers)
                r = c.getresponse()
                data = r.read(1024 * 1024 + 1)
            if r.status != 200:
                if worker == 'scan' and r.status in (400, 413, 422):
                    raise _mg_context316.RspamdIncomplete('messaggio non accettato dal motore')
                raise _mg_context316.RspamdHTTPError(r.status)
            if len(data) > 1024 * 1024:
                raise ValueError('Risposta Rspamd troppo grande')
            value = _mg_context316.json.loads(data)
            if not isinstance(value, dict) or value.get('error'):
                raise ValueError('Risposta Rspamd non valida')
            return value
    _mg_context316.rspamd_request = rspamd_request
    _mg_context316.SCORE_SYMBOLS = _mg_context316.contextvars.ContextVar('score_symbols', default=())
    _mg_context316.SCORE_ENGINE = _mg_context316.contextvars.ContextVar('score_engine', default='rspamd')
    _mg_context316.SCORE_ACTION = _mg_context316.contextvars.ContextVar('score_action', default='')
    _mg_context316.ACTIVE_CHECKS = _mg_context316.collections.OrderedDict()
    _mg_context316.ACTIVE_CHECKS_LOCK = _mg_context316.threading.Lock()
    _mg_context316.SIGNALS = {'LINK_MISMATCH': ('Indirizzo visibile diverso dalla destinazione', 1.5), 'LINK_IP': ('Collegamento diretto a un indirizzo IP', 0.75), 'LINK_USERINFO': ('URL con credenziali / separatore @', 1.0), 'LINK_IDN': ('Dominio internazionale / punycode', 0.5), 'HTML_PASSWORD': ('Campo password in un modulo HTML', 2.0), 'ATTACH_EXEC': ('Allegato eseguibile o script', 2.5), 'ATTACH_DOUBLE': ('Doppia estensione con eseguibile finale', 1.0), 'ATTACH_MACRO': ('Documento compatibile con macro', 0.5), 'REPLY_DIFF': ('Dominio Reply-To diverso dal mittente', 0.5), 'LOOKALIKE_PROTECTED': ('Dominio simile a un dominio protetto configurato', 1.25), 'DECEPTIVE_SUBDOMAIN': ('Dominio protetto imitato come sottodominio di un altro dominio', 1.5), 'BIDI_CONTROL': ('Controlli bidirezionali insoliti nel nome mittente o allegato', 0.75), 'BEC_INDICATOR': ('Possibile frode amministrativa: richiesta finanziaria con anomalie del mittente', 0.75), 'LIST_UNSUBSCRIBE': ('Header List-Unsubscribe presente: possibile messaggio di lista, non garanzia di legittimità', 0.0), 'PROTECTED_NAME': ('Dominio protetto nel nome visualizzato ma non nel mittente', 1.5), 'EXPLICIT_BLOCK': ('Blacklist operativa: mittente dichiarato in lista', 0.0), 'EXPLICIT_TRUST': ('Whitelist operativa: dominio mittente con DKIM verificato', 0.0), 'LOCAL_BLOCK': ('Mittente o dominio nella lista di rischio locale', 3.0), 'LOCAL_TRUST': ('Mittente in lista di fiducia (indirizzo dichiarato, non verificato)', 0.0), 'CAMPAIGN_MATCH': ('Contenuto simile a una campagna spam già segnalata nella stessa casella', 0.0), 'CLAMAV_FOUND': ('Motore antivirus locale: minaccia rilevata', 0.0), 'CLAMAV_ERROR': ('Antivirus locale disponibile ma analisi non confermata', 0.0), 'CLAMAV_HEURISTIC': ('Antivirus: avviso euristico o limite di scansione, non malware confermato', 0.0), 'SENDER_PRIOR_SPAM': ('Mittente dichiarato associato a precedenti segnalazioni spam manuali', 0.0), 'SENDER_PRIOR_HAM': ('Mittente dichiarato associato a precedenti segnalazioni non spam manuali', 0.0), 'ARCHIVE_EXEC': ('Archivio ZIP con voce eseguibile o script', 0.0), 'ARCHIVE_ENCRYPTED': ('Archivio ZIP protetto: contenuto non verificabile', 0.0), 'ARCHIVE_RISK': ('Archivio ZIP con nomi o struttura sospetti', 0.0), 'ARCHIVE_UNCHECKED': ('Archivio non esaminato integralmente', 0.0), 'QR_LINK': ('QR con indirizzo web rilevato localmente', 0.0), 'QR_RISK': ('QR con URL contenente segnali di rischio', 0.0), 'INCOMPLETE': ('Analisi euristica limitata o incompleta', 0.0)}
    _mg_context316.EXEC_EXT = {'exe', 'scr', 'com', 'bat', 'cmd', 'ps1', 'vbs', 'vbe', 'js', 'jse', 'wsf', 'hta', 'msi', 'lnk', 'reg', 'pif', 'cpl', 'jar', 'sh', 'app', 'apk'}
    _mg_context316.DOC_EXT = {'pdf', 'doc', 'docx', 'xls', 'xlsx', 'ppt', 'pptx', 'jpg', 'jpeg', 'png', 'txt', 'zip'}
    _mg_context316.MACRO_EXT = {'docm', 'dotm', 'xlsm', 'xltm', 'xlam', 'pptm', 'potm', 'ppam'}
