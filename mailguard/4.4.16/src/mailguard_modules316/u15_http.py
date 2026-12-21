def bind(_mg_context316):

    def safe_location_v324(value):
        if not isinstance(value,str) or not 1<=len(value)<=2048 or not value.isascii():
            raise ValueError('Destinazione HTTP non valida')
        if any(ord(ch)<33 or ord(ch)==127 or ch in '\\#' for ch in value):
            raise ValueError('Destinazione HTTP non valida')
        path,sep,query=value.partition('?')
        if path not in ('/','/folders','/optimization','/operations','/policies','/maintenance','/analyzer','/notifications','/antivirus','/diagnostics','/advisor','/quarantine','/training','/updates','/professional','/threats','/reports','/oauth','/security','/otp','/wizard','/activity'):
            raise ValueError('Destinazione HTTP non valida')
        # Re-encode the query rather than putting raw request text in a header.
        return path+('?' + _mg_context316.urllib.parse.urlencode(_mg_context316.urllib.parse.parse_qsl(query,keep_blank_values=True,max_num_fields=16)) if sep else '')

    def safe_session_cookie_v324(value):
        if not isinstance(value,str) or len(value)>256 or any(ch not in 'ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789-_' for ch in value):
            raise ValueError('Cookie non valido')
        return value

    _mg_context316.safe_location_v324 = safe_location_v324
    _mg_context316.safe_session_cookie_v324 = safe_session_cookie_v324

    class Handler(_mg_context316.BaseHTTPRequestHandler):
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
                with _mg_context316.SocketDeadline(self.connection, 15):
                    self.raw_requestline = self.rfile.readline(65537)
                    if len(self.raw_requestline) > 65536:
                        self.requestline = self.request_version = self.command = ''
                        self.send_error(_mg_context316.HTTPStatus.REQUEST_URI_TOO_LONG)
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
                    invalid = _mg_context316.request_shape(self.headers, self.command, tokens[1])
                    if invalid:
                        self.reply(invalid, b'Framing o destinazione non valida')
                        return
                method = getattr(self, 'do_' + self.command, None)
                if method is None:
                    self.send_error(_mg_context316.HTTPStatus.NOT_IMPLEMENTED)
                    return
                marker = _mg_context316.REQUEST_HOST.set(self.headers.get('Host', '').lower() if self.valid_host() else None)
                try:
                    method()
                    self.wfile.flush()
                finally:
                    _mg_context316.REQUEST_HOST.reset(marker)
            except (TimeoutError, ConnectionError):
                self.close_connection = True

        def read_request_body(self, n):
            with _mg_context316.SocketDeadline(self.connection, 60):
                return self.rfile.read(n)

        def reply(self, code, body=b'', location=None, cookie=None):
            if location is not None: location = _mg_context316.safe_location_v324(location)
            if cookie is not None: cookie = _mg_context316.safe_session_cookie_v324(cookie)
            self.send_response(code)
            if location:
                self.send_header('Location', _mg_context316.urllib.parse.quote(location, safe='/?=&%+'))
            if cookie is not None:
                secure = self.server.web.get('scheme', 'https') == 'https'
                self.send_header('Set-Cookie', ('__Host-mailguard=' if secure else 'mailguard-http=') + cookie + '; Path=/; ' + ('Secure; ' if secure else '') + 'HttpOnly; SameSite=Lax' + ('; Max-Age=0' if not cookie else ''))
            training_hash=_mg_context316.base64.b64encode(_mg_context316.hashlib.sha256(_mg_context316.TRAINING_SCRIPT430.encode()).digest()).decode('ascii')
            for k, v in {'Content-Type': 'text/html; charset=utf-8', 'Cache-Control': 'no-store', 'X-Content-Type-Options': 'nosniff', 'X-Frame-Options': 'DENY', 'Referrer-Policy': 'same-origin', 'Permissions-Policy':'camera=(), microphone=(), geolocation=(), payment=()', 'Content-Security-Policy': "default-src 'none'; img-src data:; style-src 'unsafe-inline'; script-src 'sha256-QzjGcEYpNb51eEB1vFJMMuOHpsh8HHxbVQ+ZQHR38R0=' 'sha256-pgMqqvcsm8tj/FiDB117VY63ugJsHL2cUFotu2CWeJU=' 'sha256-"+training_hash+"'; form-action 'self'; base-uri 'none'; frame-ancestors 'none'", 'Content-Length': str(len(body))}.items():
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
            if origin is not None and origin != expected:
                return False
            referer = self.headers.get('Referer')
            if referer is not None:
                try:
                    url = _mg_context316.urllib.parse.urlsplit(referer)
                    if url.username or url.password or url.scheme + '://' + url.netloc.lower() != expected:
                        return False
                except ValueError:
                    return False
            return True

        def session(self):
            try:
                name = '__Host-mailguard' if self.server.web.get('scheme', 'https') == 'https' else 'mailguard-http'
                headers = self.headers.get_all('Cookie', [])
                if len(headers) != 1 or len(_mg_context316.re.findall('(?:^|;)[ \\t]*' + _mg_context316.re.escape(name) + '=', headers[0])) != 1:
                    return (None, None)
                cookies = _mg_context316.http.cookies.SimpleCookie(headers[0])
                sid = cookies[name].value
            except (KeyError, _mg_context316.http.cookies.CookieError):
                return (None, None)
            now = _mg_context316.time.monotonic()
            with _mg_context316.AUTH_LOCK:
                s = _mg_context316.SESSIONS.get(sid)
                if not s or s['expires'] <= now or now - s['seen'] > 1800:
                    _mg_context316.SESSIONS.pop(sid, None)
                    return (None, None)
                s['seen'] = now
                _mg_context316.CSRF.set(s['csrf'])
                return (sid, s)

        def session_current(self, sid, expected):
            # Call under AUTH_LOCK. A consumed or expired session may not
            # authorize a new request after a slow body or password check.
            now = _mg_context316.time.monotonic()
            current = _mg_context316.SESSIONS.get(sid)
            return (current is expected and current is not None
                    and current['expires'] > now and now - current['seen'] <= 1800)

        def replace_session(self, old, stage, expected):
            with _mg_context316.AUTH_LOCK:
                if not self.session_current(old, expected):
                    return None, None
                _mg_context316.SESSIONS.pop(old, None)
                sid, s = _mg_context316.new_session(stage)
                _mg_context316.CSRF.set(s['csrf'])
                return (sid, s)

        def limited(self, sid):
            peer = str(self.client_address[0])
            wall = int(_mg_context316.time.time())
            token = _mg_context316.secrets.token_hex(16)
            key = _mg_context316.hashlib.sha256(sid.encode()).hexdigest()
            with _mg_context316.AUTH_LOCK, _mg_context316.db() as c:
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
                acquired = _mg_context316.LOCK.acquire(False) if _mg_context316.BACKUP_GUARD.exists() and _mg_context316.ACCOUNT_LEASES.idle() and _mg_context316.TOKEN_REFRESH_LEASES.idle() and _mg_context316.BROWSE_LEASES.idle() else False
                if acquired:
                    _mg_context316.LOCK.release()
                self.reply(200 if acquired else 503, b'BACKUP READY' if acquired else b'BACKUP BUSY')
                return
            if self.path == '/health-worker-local' and self.headers.get_all('Host', []) == ['127.0.0.1:8787'] and (self.client_address[0] == '127.0.0.1'):
                alive = _mg_context316.worker_is_healthy()
                self.reply(200 if alive else 503, b'WORKER OK' if alive else b'WORKER STALE')
                return
            if self.path == '/health-local' and self.headers.get_all('Host', []) == ['127.0.0.1:8787'] and (self.client_address[0] == '127.0.0.1'):
                self.reply(200, ('MAILGUARD ' + _mg_context316.VERSION).encode())
                return
            if not self.valid_host():
                self.reply(403, b'Host non consentito')
                return
            _mg_context316.REQUEST_HOST_V317.set(self.headers.get('Host','').lower())
            sid, s = self.session()
            if not s:
                sid, s = _mg_context316.new_session('login')
                _mg_context316.CSRF.set(s['csrf'])
                self.reply(200, _mg_context316.login_page(), cookie=sid)
                return
            if s['stage'] in ('otp','enroll') and self.path == '/otp':
                self.reply(200, _mg_context316.otp_page(s))
                return
            if s['stage'] != 'ok':
                if s['stage'] != 'login':
                    sid, s = self.replace_session(sid, 'login', s)
                    if s is None:
                        self.reply(403, b'Sessione scaduta: ricaricare la pagina')
                        return
                    self.reply(200, _mg_context316.login_page(), cookie=sid)
                    return
                self.reply(200, _mg_context316.login_page())
                return
            if self.path.partition('?')[0] in _mg_context316.PROFESSIONAL_ROUTES:
                try:
                    path = self.path.partition('?')[0]
                    query = _mg_context316.urllib.parse.parse_qs(_mg_context316.urllib.parse.urlsplit(self.path).query, max_num_fields=4)
                    if path == '/reports.csv':
                        self.csv_reply(_mg_context316.report_csv(query))
                        return
                    self.reply(200, _mg_context316.professional_route(path, query, s.pop('professional_notice', ''), session=s))
                    return
                except (ValueError, TypeError, _mg_context316.sqlite3.Error):
                    self.reply(400, _mg_context316.console_page('Richiesta non valida', 'Verifica i filtri.', '<p><a href="/professional">Centro Professional</a></p>'))
                    return
            if self.path == '/':
                self.reply(200, _mg_context316.page(s.pop('accounts_notice', ''), session=s))
                return
            if self.path.partition('?')[0] == '/wizard':
                self.reply(200, _mg_context316.wizard_screen(s))
                return
            if self.path.partition('?')[0] == '/folders':
                try:
                    query = _mg_context316.urllib.parse.parse_qs(_mg_context316.urllib.parse.urlsplit(self.path).query, max_num_fields=2)
                    self.reply(200, _mg_context316.folders_page(s, int(_mg_context316.field(query, 'id', 20))))
                except _mg_context316.AccountBusy:
                    self.reply(409, _mg_context316.console_page('Casella occupata', 'Consultazione già in corso, rinnovo OAuth o backup coordinato. Riprova dalla stessa pagina.', '<p><a href="/">Dashboard</a></p>'))
                except Exception:
                    self.reply(400, _mg_context316.auth_page('Cartelle', '<p>Impossibile leggere le cartelle IMAP. Controlla la connessione o riprova.</p><p><a href="/">Dashboard</a></p>'))
                return
            if self.path.partition('?')[0] == '/training/preview':
                try:
                    self.reply(200, _mg_context316.training_preview(s, _mg_context316.urllib.parse.parse_qs(_mg_context316.urllib.parse.urlsplit(self.path).query, max_num_fields=2)))
                except Exception:
                    self.reply(400, _mg_context316.console_page('Anteprima', 'Messaggio non disponibile o identità cambiata.', '<p><a href="/training">Riapri casella</a></p>'))
                return
            if self.path.partition('?')[0] == '/training':
                try:
                    self.reply(200, _mg_context316.training_page(s, _mg_context316.urllib.parse.parse_qs(_mg_context316.urllib.parse.urlsplit(self.path).query, max_num_fields=7)))
                except _mg_context316.AccountBusy:
                    self.reply(409, _mg_context316.console_page('Consultazione temporaneamente occupata', 'Consultazione della stessa casella, due letture già attive, rinnovo OAuth o backup. Se disponibili, vengono mostrati i dati in cache.', '<p><a href="'+_mg_context316.e(self.path)+'">Riprova la stessa cartella</a></p>'))
                except Exception as exc:
                    safe410 = {'Cartella Spam configurata non disponibile: rileva nuovamente la cartella dalla Panoramica','Cartella non disponibile','Aggiornamento in corso','Risorse temporaneamente non disponibili, riprovare','UIDVALIDITY cambiata','Troppi risultati o UID non validi: restringi la ricerca','Risposta SEARCH oltre limite','Troppe cartelle IMAP visibili'}
                    message410 = str(exc) if isinstance(exc,ValueError) and str(exc) in safe410 else 'Impossibile leggere la casella. Controlla IMAP, credenziali e memoria; riprova.'
                    self.reply(400, _mg_context316.console_page('Spam e addestramento', message410, '<p><a href="/training">Scegli casella</a> · <a href="/#accounts">Configurazione caselle</a></p>'))
                return
            if self.path == '/advisor':
                self.reply(200,_mg_context316.advisor_page_v440(s.pop('advisor_notice','')))
                return
            if self.path.partition('?')[0] == '/diagnostics':
                try:
                    q = _mg_context316.urllib.parse.parse_qs(_mg_context316.urllib.parse.urlsplit(self.path).query, max_num_fields=5)
                    self.reply(200, _mg_context316.diagnostics_page(q.get('live') == ['1'], _mg_context316.diagnostic_page_number(q), s.pop('diagnostics_notice',''), query=q, session=s))
                except (ValueError, TypeError):
                    self.reply(400, _mg_context316.console_page('Diagnostica', 'Pagina non valida.', '<p><a href="/diagnostics">Riprova</a></p>'))
                return
            if self.path.partition('?')[0] in ('/activity', '/operations'):
                try:
                    q = _mg_context316.urllib.parse.parse_qs(_mg_context316.urllib.parse.urlsplit(self.path).query, max_num_fields=5)
                    self.reply(200, _mg_context316.activity_page(q, session=s) if self.path.partition('?')[0] == '/activity' else _mg_context316.operations_page(s.pop('operations_notice449',''),query=q, session=s))
                except (ValueError, TypeError):
                    self.reply(400, _mg_context316.console_page('Filtro non valido', 'Riapri la pagina e controlla i filtri.', '<p><a href="/activity">Registro attività</a> · <a href="/operations">Operazioni</a></p>'))
                return
            if self.path == '/updates':
                self.reply(200, _mg_context316.update_page())
                return
            if self.path.partition('?')[0] == '/optimization':
                self.reply(200, _mg_context316.optimization_page(s.pop('optimization_notice', '')))
                return
            if self.path == '/quarantine' or self.path.startswith('/quarantine?'):
                try:
                    self.reply(200, _mg_context316.quarantine_page(s.pop('quarantine_notice', ''), query=_mg_context316.urllib.parse.parse_qs(_mg_context316.urllib.parse.urlsplit(self.path).query, max_num_fields=8), session=s))
                except ValueError:
                    self.reply(400, _mg_context316.quarantine_page('Filtro non valido'))
                return
            if self.path == '/oauth':
                self.reply(200, _mg_context316.oauth_page(self.server.web, self.headers['Host']))
                return
            if self.path.startswith('/oauth/callback?'):
                try:
                    with _mg_context316.OAUTH_LOCK:
                        ident = _mg_context316.oauth_callback(s, _mg_context316.urllib.parse.parse_qs(_mg_context316.urllib.parse.urlsplit(self.path).query, max_num_fields=12))
                    self.reply(303, location='/folders?id=' + str(ident) if ident else '/')
                except Exception:
                    self.reply(400, _mg_context316.oauth_page(self.server.web, self.headers['Host'], 'Autorizzazione non completata. Verificare client, consenso e URL di ritorno.'))
                return
            if self.path == '/security':
                self.reply(200, _mg_context316.panel_security(self.server.web.get('scheme','https')=='https'))
                return
            self.reply(404)

        def do_POST(self):
            if self.headers.get('Transfer-Encoding') or len(self.headers.get_all('Content-Length', [])) != 1:
                self.reply(400, b'Framing non valido')
                return
            if not self.valid_origin():
                self.reply(403, _mg_context316.auth_page('Richiesta non consentita', '<p>Apri nuovamente il pannello dal suo indirizzo originale.</p><p><a href="/">Torna all’accesso</a></p>'))
                return
            _mg_context316.REQUEST_HOST_V317.set(self.headers.get('Host','').lower())
            sid, s = self.session()
            if not s:
                self.reply(403, b'Sessione scaduta: ricaricare la pagina')
                return
            try:
                length = self.headers.get('Content-Length', '')
                if not _mg_context316.re.fullmatch('[0-9]{1,9}', length):
                    raise ValueError('Lunghezza non valida')
                n = int(length)
                package = None
                if self.path == '/analyzer' and s['stage'] == 'ok' and (self.headers.get_content_type() == 'multipart/form-data'):
                    if not 0 < n <= _mg_context316.MAX_EML + 8192:
                        raise ValueError('EML troppo grande')
                    body = self.read_request_body(n)
                    if len(body) != n:
                        raise ValueError('Richiesta incompleta')
                    d, package = _mg_context316.eml_form(self.headers, body)
                elif self.path == '/updates' and s['stage'] == 'ok' and (self.headers.get_content_type() == 'multipart/form-data'):
                    if not 0 < n <= _mg_context316.MAX_FULL_UPLOAD + 16384:
                        raise ValueError('Richiesta troppo grande')
                    body = self.read_request_body(n)
                    if len(body) != n:
                        raise ValueError('Richiesta incompleta')
                    d, package = _mg_context316.multipart(self.headers, body)
                else:
                    if not 0 < n <= 32768 or self.headers.get_content_type() != 'application/x-www-form-urlencoded':
                        raise ValueError('Richiesta non valida')
                    body = self.read_request_body(n)
                    if len(body) != n:
                        raise ValueError('Richiesta incompleta')
                    d = _mg_context316.parse_form(body,103 if self.path=='/diagnostics' else 64)
                    if len(d)>64 and (self.path!='/diagnostics' or d.get('action')!=['legacy-review-bulk']):
                        raise ValueError('Troppi campi')
                if any((len(v) != 1 for v in d.values())):
                    raise ValueError('Campi duplicati')
                if not _mg_context316.hmac.compare_digest(d.get('csrf', [''])[0].encode('utf-8'), s['csrf'].encode('ascii')):
                    self.reply(403, b'Sessione non valida')
                    return
                with _mg_context316.AUTH_LOCK:
                    current = self.session_current(sid, s)
                if not current:
                    self.reply(403, b'Sessione scaduta: ricaricare la pagina')
                    return
                if self.path == '/login' and s['stage'] == 'login':
                    attempt = self.limited(sid)
                    if attempt is None:
                        self.reply(429, _mg_context316.login_page('Troppi tentativi. Riprova tra un minuto.'))
                        return
                    if _mg_context316.field(d, 'username', 80) != 'admin' or not _mg_context316.verify_password(_mg_context316.field(d, 'password', 256), self.server.cfg):
                        self.reply(401, _mg_context316.login_page('Credenziali non valide.'))
                        return
                    # Consume the exact login session once. A competing login
                    # or logout cannot resurrect it. Keep failed/stale attempts
                    # in the existing rate-limit window.
                    with _mg_context316.AUTH_LOCK:
                        if self.session_current(sid, s):
                            with _mg_context316.db() as c:
                                c.execute('DELETE FROM auth_attempts_v310 WHERE token=?', (attempt,))
                            stage = 'otp' if _mg_context316.panel_totp_enabled() else 'ok'
                            sid, s = self.replace_session(sid, stage, s)
                        else:
                            sid, s = None, None
                    if s is None:
                        self.reply(403, b'Sessione scaduta: ricaricare la pagina')
                        return
                    self.reply(303, location='/otp' if stage == 'otp' else '/', cookie=sid)
                    return
                if ((self.path == '/otp' and s['stage'] in ('otp','enroll')) or
                        (self.path == '/security' and s['stage'] == 'ok')):
                    if _mg_context316.BACKUP_GUARD.exists():
                        self.reply(503, b'Backup in corso')
                        return
                    attempt = self.limited(sid)
                    if attempt is None:
                        self.reply(429, b'Troppi tentativi. Riprova tra un minuto.')
                        return
                    action = s['stage']
                    if self.path == '/security':
                        action = _mg_context316.field(d,'action',12)
                        if (self.server.web.get('scheme','https')!='https' or action not in ('enroll','disable')
                                or not _mg_context316.verify_password(_mg_context316.field(d,'password',256),self.server.cfg)):
                            self.reply(403, b'Verifica non riuscita. Torna a Sicurezza.')
                            return
                    with _mg_context316.AUTH_LOCK:
                        if not self.session_current(sid,s):
                            status, target = 403, None
                        elif self.path == '/security' and action == 'enroll':
                            if _mg_context316.panel_totp_enabled():
                                status, target = 409, None
                            else:
                                candidate = _mg_context316.base64.b32encode(_mg_context316.secrets.token_bytes(20)).decode('ascii')
                                sid, s = self.replace_session(sid,'enroll',s)
                                if s is not None:
                                    s['candidate'] = candidate
                                status, target = 303, '/otp'
                        elif not _mg_context316.verify_totp(_mg_context316.field(d,'code',6),
                                s['candidate'] if action=='enroll' else None, disable=action=='disable'):
                            status, target = 401, None
                        else:
                            if action in ('enroll','disable'):
                                # One panel administrator: invalidate all pre-change sessions.
                                _mg_context316.SESSIONS.clear()
                                sid, s = _mg_context316.new_session('login' if action=='disable' else 'ok')
                            else:
                                sid, s = self.replace_session(sid,'ok',s)
                            status, target = 303, '/security' if action=='enroll' else '/'
                        if target and s is not None:
                            with _mg_context316.db() as c:
                                c.execute('DELETE FROM auth_attempts_v310 WHERE token=?',(attempt,))
                    if s is None:
                        self.reply(403, b'Sessione scaduta')
                    elif target:
                        self.reply(303, location=target, cookie=sid)
                    elif status==401 and self.path=='/otp':
                        self.reply(status, _mg_context316.otp_page(s,'Codice errato o già usato. Attendi il prossimo codice.'))
                    else:
                        self.reply(status, b'Verifica non riuscita. Riapri il pannello.')
                    return
                if s['stage'] != 'ok':
                    self.reply(403, b'Autenticazione richiesta')
                    return
                if _mg_context316.BACKUP_GUARD.exists() and self.path != '/logout':
                    self.reply(503, b'Backup coordinato in corso: riprovare al termine')
                    return
                if self.path in ('/policies', '/maintenance', '/analyzer', '/notifications', '/antivirus'):
                    if self.path == '/analyzer':
                        self.reply(200, _mg_context316.analyzer_result(d, package))
                        return
                    s['professional_notice'] = _mg_context316.professional_action(self.path, d)
                    self.reply(303, location=self.path)
                    return
                if self.path == '/folders':
                    _mg_context316.folders_save(s, d)
                    self.reply(303, location='/')
                    return
                if self.path == '/wizard':
                    if _mg_context316.maintenance() or (_mg_context316.STATE / 'update-request.json').exists():
                        raise ValueError('Aggiornamento in corso')
                    if not _mg_context316.WIZARD_LOCK.acquire(False):
                        raise ValueError('Configurazione in corso, riprova.')
                    try:
                        result = _mg_context316.wizard_action(s, d, self.server.web, self.headers['Host'])
                    finally:
                        _mg_context316.WIZARD_LOCK.release()
                    self.reply(200, result)
                    return
                if self.path == '/oauth':
                    if _mg_context316.maintenance():
                        raise ValueError('Aggiornamento in corso')
                    with _mg_context316.OAUTH_LOCK:
                        result = _mg_context316.oauth_action(s, d, self.server.web, self.headers['Host'])
                    self.reply(200, result)
                    return
                if self.path == '/optimization':
                    _mg_context316.optimization_save(d, require_revision=True)
                    s['optimization_notice'] = 'Configurazione salvata. Gli spostamenti automatici sono sospesi per la casella modificata.'
                    self.reply(303, location='/optimization')
                    return
                if self.path == '/accounts/bulk':
                    s['accounts_notice'] = _mg_context316.accounts_bulk(s, d)
                    self.reply(303, location='/')
                    return
                if self.path == '/training':
                    view402 = _mg_context316.training_view_for(s,d) or {}
                    result402 = _mg_context316.training_submit(s, d)
                    if result402 == 'lists' or view402.get('junk'):
                        self.reply(303, location='/training?' + _mg_context316.urllib.parse.urlencode({'id':view402['account'],'folder':view402['folder'],'page':view402['page'],**({'q':view402['q']} if view402.get('q') else {}),**({'show':'all'} if view402.get('show_all') else {})}))
                        return
                    self.reply(303, location='/operations')
                    return
                if self.path == '/quarantine/bulk':
                    target = s.get('quarantine_view', {}).get('return_url', '/quarantine')
                    _mg_context316.quarantine_bulk(s, d)
                    self.reply(303, location=target)
                    return
                if self.path == '/advisor':
                    try:
                        if d.get('action') in (['enable-ai'],['disable-ai']):
                            s['advisor_notice']=_mg_context316.ai_protection_toggle_v441(d)
                        elif d.get('action') in (['enable-auto-ai'],['disable-auto-ai']):
                            s['advisor_notice']=_mg_context316.ai_autonomous_toggle_v442(d)
                        elif d.get('action')==['discover-models']:
                            s['advisor_notice']=_mg_context316.discover_models_v447(d)
                        else:
                            _mg_context316.advisor_start_v440(d)
                            s['advisor_notice']='Seconda opinione richiesta. Nessuna modifica automatica.'
                    except (ValueError,OSError,UnicodeError):
                        s['advisor_notice']='Seconda opinione non avviata: controllare RAM, coda, modello, conferma e collegamento locale.'
                    self.reply(303,location='/advisor')
                    return
                if self.path == '/diagnostics':
                    result = _mg_context316.diagnostic_action(d)
                    if d.get('action') != ['reconcile-move']:
                        s['diagnostics_notice'] = result or ''
                    if d.get('action') == ['reconcile-move']:
                        s['professional_notice'] = result
                        self.reply(303, location='/notifications')
                        return
                    self.reply(303, location='/diagnostics')
                    return
                if self.path == '/operations':
                    action = _mg_context316.field(d, 'action', 20)
                    if action in ('archive-state','archive-selected','unarchive-selected','cancel-selected','recover-selected'):
                        s['operations_notice449']=_mg_context316.operation_cleanup_v449(s,d)
                        self.reply(303,location='/operations'+('?archive=1' if action=='unarchive-selected' else ''))
                        return
                    if action == 'recover-preflight':
                        if d.get('confirm') != ['1']:
                            raise ValueError('Conferma richiesta')
                        n319 = _mg_context316.recovery_enqueue_v319()
                        self.reply(200, _mg_context316.operations_page('Recupero: '+str(n319)+' nuove operazioni in attesa. Coda mantenuta in pausa.'))
                        return
                    if action == 'batch-release':
                        if _mg_context316.maintenance() or (_mg_context316.STATE/'update-request.json').exists() or d.get('confirm') != ['1']:
                            raise ValueError('Conferma richiesta o manutenzione in corso')
                        aid318 = int(_mg_context316.field(d, 'account', 20))
                        if not 1 <= aid318 <= 2**63-1:
                            raise ValueError('Casella non valida')
                        _mg_context316.batch_release_v318(aid318)
                        self.reply(303, location='/operations')
                        return
                    if action in ('pause', 'resume'):
                        if _mg_context316.maintenance() or (_mg_context316.STATE / 'update-request.json').exists():
                            raise ValueError('Aggiornamento in corso')
                        with _mg_context316.db() as c:
                            c.execute("INSERT OR REPLACE INTO engine_settings VALUES('manual_paused_v317',?)", ('1' if action == 'pause' else '0',))
                        self.reply(303, location='/operations')
                        return
                    if _mg_context316.field(d, 'action', 20) != 'cancel' or d.get('confirm') != ['1']:
                        raise ValueError('Conferma richiesta')
                    with _mg_context316.LOCK, _mg_context316.db() as c:
                        c.execute("UPDATE manual_tasks SET state='Annullato',result='Annullato dall’amministratore' WHERE state='In attesa'")
                    self.reply(303, location='/operations')
                    return
                if self.path == '/quarantine':
                    with _mg_context316.db() as c:
                        if c.execute("SELECT 1 FROM manual_tasks WHERE state IN ('In attesa','In corso') LIMIT 1").fetchone():
                            raise ValueError('Lotto in corso: verifica Operazioni')
                    result = _mg_context316.quarantine_action(d, require_identity=True)
                    with _mg_context316.db() as c:
                        _mg_context316.admin_event(c, 'quarantine_' + _mg_context316.field(d, 'action', 20), None)
                    s['quarantine_notice'] = result
                    self.reply(303, location='/quarantine?kind=all')
                    return
                if self.path == '/updates':
                    _mg_context316.enqueue_update(d, package)
                    self.reply(200, _mg_context316.update_page('Richiesta acquisita. Controlla lo stato prima di ripetere l’azione.'))
                    return
                if self.path == '/logout':
                    with _mg_context316.AUTH_LOCK:
                        _mg_context316.SESSIONS.pop(sid, None)
                    self.reply(303, location='/', cookie='')
                    return
                if self.path != '/':
                    self.reply(404)
                    return
                if _mg_context316.maintenance() or (_mg_context316.STATE / 'update-request.json').exists():
                    raise ValueError('Aggiornamento in corso')
                if d.get('action') == ['add']:
                    raise ValueError('Usa il wizard per aggiungere una casella.')
                if d.get('action') == ['detect_junk']:
                    s['accounts_notice'] = _mg_context316.discover_account_junk(d)
                    self.reply(303, location='/')
                    return
                _mg_context316.mutate(d, require_revision=True)
                with _mg_context316.db() as c:
                    _mg_context316.admin_event(c, 'account_' + _mg_context316.field(d, 'action', 20), _mg_context316.safe_aid(d))
                self.reply(303, location='/')
            except _mg_context316.AccountBusy as exc:
                # AccountBusy is raised before a protected mutation; only preserve an
                # explicitly nonce-bound training selection that is still available.
                view=_mg_context316.training_view_for(s,d) if self.path=='/training' and s['stage']=='ok' else None
                if view:
                    back='/training?'+_mg_context316.urllib.parse.urlencode({'id':view['account'],'folder':view['folder'],'page':view['page'],'q':view.get('q','')})
                    fields=''.join('<input type="hidden" name="'+_mg_context316.e(k)+'" value="'+_mg_context316.e(v[0])+'">' for k,v in d.items() if k!='csrf' and len(v)==1)
                    retry='<form method="post" action="/training">'+_mg_context316.csrf()+fields+'<button type="submit">Riprova l’operazione</button></form><p><a href="'+_mg_context316.e(back)+'">Torna alla stessa cartella</a></p>'
                    self.reply(409,_mg_context316.console_page('Operazione temporaneamente occupata','Nessuna modifica eseguita; la selezione è conservata.',retry))
                else:self.reply(409,_mg_context316.console_page('Operazione temporaneamente occupata','Riprova dalla pagina di origine.','<p><a href="/">Panoramica</a></p>'))
            except (ValueError, _mg_context316.sqlite3.IntegrityError) as exc:
                msg = 'Operazione rifiutata. ' + ('Formato dati non valido.' if isinstance(exc, (UnicodeError, _mg_context316.json.JSONDecodeError)) else str(exc) if isinstance(exc, ValueError) else 'Account già presente o dati non validi.')
                self.reply(400, (_mg_context316.update_page(msg) if self.path == '/updates' else _mg_context316.console_page('Operazione non completata', 'Riapri la pagina e ripeti la selezione.', '<p><a href="/">Dashboard</a> · <a href="/training">Addestramento</a> · <a href="/quarantine">Quarantena</a> · <a href="/operations">Operazioni</a></p>', msg) if self.path in ('/training', '/quarantine/bulk', '/operations', '/accounts/bulk', '/diagnostics') else _mg_context316.quarantine_page(msg) if self.path == '/quarantine' else _mg_context316.optimization_page(msg) if self.path == '/optimization' else _mg_context316.console_page('Operazione non completata', 'Controlla i dati e riprova.', '<p><a href="/professional">Centro Professional</a></p>', msg) if self.path in _mg_context316.PROFESSIONAL_ROUTES else _mg_context316.wizard_screen(s, msg) if self.path == '/wizard' else _mg_context316.oauth_page(self.server.web, self.headers['Host'], msg) if self.path == '/oauth' else _mg_context316.page(msg)) if s['stage'] == 'ok' else _mg_context316.auth_page('Richiesta non valida', '<p><a href="/">Riprova</a></p>', msg))
            except Exception:
                if self.path == '/quarantine' and s['stage'] == 'ok':
                    self.reply(400, _mg_context316.quarantine_page('Operazione non completata. Verifica lo stato e l’apprendimento eventualmente già registrato; se lo spostamento è incerto controlla il client di posta.', {'kind': ['all']}))
                else:
                    self.reply(500, b'Errore interno')
    _mg_context316.Handler = Handler

    class Server(_mg_context316.ThreadingHTTPServer):
        daemon_threads = True
        request_queue_size = 8

        def __init__(self, *args, **kwargs):
            self.slots = _mg_context316.threading.BoundedSemaphore(4)
            super().__init__(*args, **kwargs)

        def process_request(self, request, address):
            if not self.slots.acquire(False):
                # Avoid opaque ERR_EMPTY_RESPONSE under load. Keep the accept loop bounded.
                with _mg_context316.contextlib.suppress(OSError):
                    request.settimeout(0.2)
                    body=b'MailGuard: richieste simultanee al limite. Riprova.'
                    request.sendall(b'HTTP/1.0 503 Service Unavailable\r\nConnection: close\r\nRetry-After: 3\r\nCache-Control: no-store\r\nContent-Type: text/plain; charset=utf-8\r\nContent-Length: '+str(len(body)).encode()+b'\r\n\r\n'+body)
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
    _mg_context316.Server = Server
