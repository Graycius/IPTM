def bind(_mg_context316):

    def verify_password(password, cfg):
        return _mg_context316.hmac.compare_digest(_mg_context316.hashlib.scrypt(password.encode(), salt=bytes.fromhex(cfg['salt']), n=16384, r=8, p=1).hex(), cfg['hash'])
    _mg_context316.verify_password = verify_password

    def totp(secret, counter):
        raw = _mg_context316.base64.b32decode(secret, casefold=True)
        digest = _mg_context316.hmac.new(raw, _mg_context316.struct.pack('>Q', counter), _mg_context316.hashlib.sha1).digest()
        offset = digest[-1] & 15
        return f"{(_mg_context316.struct.unpack('>I', digest[offset:offset + 4])[0] & 2147483647) % 1000000:06d}"
    _mg_context316.totp = totp

    def security_value(c, key):
        row = c.execute('SELECT value FROM security WHERE key=?', (key,)).fetchone()
        return (_mg_context316.decrypt(row[0]) if key == 'totp' else row[0]) if row else None
    _mg_context316.security_value = security_value

    def verify_totp(code, candidate=None, now=None):
        if not _mg_context316.re.fullmatch('[0-9]{6}', code):
            return False
        with _mg_context316.AUTH_LOCK, _mg_context316.db() as c:
            secret = _mg_context316.security_value(c, 'totp')
            if candidate is not None and secret is not None:
                return False
            secret = secret or candidate
            if not secret:
                return False
            last = int(_mg_context316.security_value(c, 'last_counter') or '-1')
            counter = int((_mg_context316.time.time() if now is None else now) // 30)
            for step in (counter, counter - 1, counter + 1):
                if step > last and _mg_context316.hmac.compare_digest(_mg_context316.totp(secret, step), code):
                    c.execute('INSERT OR REPLACE INTO security VALUES(?,?)', ('totp', _mg_context316.encrypt(secret)))
                    c.execute('INSERT OR REPLACE INTO security VALUES(?,?)', ('last_counter', str(step)))
                    return True
        return False
    _mg_context316.verify_totp = verify_totp

    def update_page(message=''):
        try:
            report = _mg_context316.json.loads((_mg_context316.UPDATE_ROOT / 'status.json').read_text())
            info = _mg_context316.e(report.get('time', '')) + ' · ' + _mg_context316.e(report.get('message', ''))
        except (OSError, ValueError):
            info = 'Nessun aggiornamento registrato.'
        if _mg_context316.maintenance() or (_mg_context316.STATE / 'update-request.json').exists():
            info = 'Aggiornamento in attesa o in corso. Ricaricare la pagina.'
        form = '<p>Versione installata: <strong>' + _mg_context316.e(_mg_context316.VERSION) + '</strong></p><p class="warning">Carica esclusivamente ZIP da una fonte fidata. Firma facoltativa; il controllo strutturale e il manifest restano automatici. Un pacchetto non firmato può contenere codice non attendibile.</p><p role="status">' + info + '</p><form method="post" action="/updates" enctype="multipart/form-data">' + _mg_context316.csrf() + '<label>Pacchetto ZIP<input type="file" name="package" accept=".zip,application/zip" required></label><label>SHA-256 atteso (da fonte fidata)<input name="sha256" maxlength="64" pattern="[0-9a-fA-F]{64}"></label><label class="check"><input type="checkbox" name="trust" value="1"> Autorizzo senza hash atteso (solo fonte fidata)</label><button name="action" value="install">Installa aggiornamento</button></form><hr><h2>Ripristino versioni</h2><p>Rollback precedenti alla 3.0.9 non disponibili: non rispettano la scelta antivirus web. Ripristina solo il software, non il database o i messaggi remoti. I backup dati giornalieri sono separati (mailguardctl backup). Conservate fino a cinque copie software.</p>'
        if _mg_context316.bayes_isolated():
            form += '<p>Le versioni precedenti alla separazione Bayes 2.9.2 non sono ripristinabili dalla UI.</p>'
        try:
            versions = _mg_context316.json.loads((_mg_context316.UPDATE_ROOT / 'releases.json').read_text())
            for v in versions:
                _mg_context316.update_version(v)
                if _mg_context316.update_version(v) < (3, 0, 9):
                    continue
                form += '<form method="post" action="/updates">' + _mg_context316.csrf() + '<input type="hidden" name="version" value="' + _mg_context316.e(v) + '"><button name="action" value="rollback">Ripristina ' + _mg_context316.e(v) + '</button></form>'
        except (OSError, ValueError, TypeError):
            pass
        form += '<p><a href="/">Torna alla dashboard</a></p>'
        return _mg_context316.console_page('Aggiornamenti software', 'Installa un pacchetto nativo o consulta le versioni precedenti.', '<section class="settings-panel">' + form + '</section>', message)
    _mg_context316.update_page = update_page

    def multipart(headers, raw):
        content_type = headers.get('Content-Type', '')
        if '\r' in content_type or '\n' in content_type or len(content_type) > 300:
            raise ValueError('Content-Type non valido')
        msg = _mg_context316.email.message_from_bytes(('Content-Type: ' + content_type + '\r\nMIME-Version: 1.0\r\n\r\n').encode() + raw, policy=_mg_context316.email.policy.default)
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
                if not isinstance(value, bytes) or not 1 <= len(value) <= _mg_context316.MAX_ZIP:
                    raise ValueError('Dimensione ZIP non valida')
                package = value
            else:
                if len(value) > 256:
                    raise ValueError('Campo troppo lungo')
                fields[name] = [value.decode('utf-8')]
        return (fields, package)
    _mg_context316.multipart = multipart

    def enqueue_update(d, package):
        action = _mg_context316.field(d, 'action', 20)
        with _mg_context316.AUTH_LOCK:
            target = _mg_context316.STATE / 'update-request.json'
            if target.exists() or _mg_context316.maintenance():
                raise ValueError('Aggiornamento già in corso')
            if action == 'install':
                if package is None:
                    raise ValueError('ZIP mancante')
                sha = _mg_context316.hashlib.sha256(package).hexdigest()
                expected = _mg_context316.field(d, 'sha256', 64, False).lower()
                if expected and expected != sha:
                    raise ValueError('SHA-256 non corrispondente')
                if not expected and d.get('trust') != ['1']:
                    raise ValueError('Inserisci SHA-256 atteso o conferma la fonte fidata')
                try:
                    _mg_context316.parse_update(package, sha, _mg_context316.VERSION)
                except (ValueError, _mg_context316.zipfile.BadZipFile, SyntaxError, UnicodeError, RuntimeError) as exc:
                    raise ValueError('ZIP o manifest non valido: ' + type(exc).__name__) from None
                request = {'action': 'install', 'zip': _mg_context316.base64.b64encode(package).decode(), 'sha256': sha}
            elif action == 'rollback' and package is None:
                v = _mg_context316.field(d, 'version', 20, False)
                if not v or _mg_context316.update_version(v) < (3, 0, 9):
                    raise ValueError('Rollback precedente alla 3.0.9 non compatibile con antivirus web')
                if _mg_context316.bayes_isolated() and (not v or _mg_context316.update_version(v) < (2, 9, 2)):
                    raise ValueError('Rollback precedente alla separazione Bayes non consentito')
                request = {'action': 'rollback', **({'version': v} if v else {})}
            else:
                raise ValueError('Azione non valida')
            fd, name = _mg_context316.tempfile.mkstemp(prefix='.upload-', dir=_mg_context316.STATE)
            try:
                with _mg_context316.os.fdopen(fd, 'w') as f:
                    _mg_context316.json.dump(request, f)
                    f.flush()
                    _mg_context316.os.fsync(f.fileno())
                _mg_context316.os.replace(name, target)
                dfd = _mg_context316.os.open(_mg_context316.STATE, _mg_context316.os.O_RDONLY | _mg_context316.os.O_DIRECTORY)
                try:
                    _mg_context316.os.fsync(dfd)
                finally:
                    _mg_context316.os.close(dfd)
            finally:
                with _mg_context316.contextlib.suppress(FileNotFoundError):
                    _mg_context316.os.unlink(name)
    _mg_context316.enqueue_update = enqueue_update

    def new_session(stage):
        now = _mg_context316.time.monotonic()
        sid = _mg_context316.secrets.token_urlsafe(32)
        with _mg_context316.AUTH_LOCK:
            for key, v in list(_mg_context316.SESSIONS.items()):
                if v['expires'] <= now or now - v['seen'] > 1800:
                    _mg_context316.SESSIONS.pop(key, None)
            same = [k for k, v in _mg_context316.SESSIONS.items() if (v['stage'] == 'ok') == (stage == 'ok')]
            if len(same) >= 128:
                _mg_context316.SESSIONS.pop(min(same, key=lambda k: _mg_context316.SESSIONS[k]['seen']))
            _mg_context316.SESSIONS[sid] = {'stage': stage, 'csrf': _mg_context316.secrets.token_urlsafe(32), 'expires': now + (28800 if stage == 'ok' else 600), 'seen': now}
            return (sid, _mg_context316.SESSIONS[sid])
    _mg_context316.new_session = new_session

    def auth_page(title, body, message=''):
        return ('<!doctype html><html lang="it"><head><meta charset="utf-8"><meta name="viewport" content="width=device-width,initial-scale=1"><title>' + _mg_context316.e(title) + ' · MailGuard</title><style>' + _mg_context316.CSS + '</style></head><body><main><section class="login"><div class="brand"><span class="mark">✓</span><div>MailGuard<small style="color:#52667c">IPTM · ACCESSO PROTETTO</small></div></div><h1>' + _mg_context316.e(title) + '</h1>' + ('<p role="alert" class="warning">' + _mg_context316.e(message) + '</p>' if message else '') + body + '</section></main></body></html>').encode()
    _mg_context316.auth_page = auth_page

    def login_page(message=''):
        try:
            if _mg_context316.json.loads(_mg_context316.WEB.read_text()).get('scheme') == 'http':
                message = (message + ' · ' if message else '') + 'HTTP non cifrato: utilizzare solo una rete amministrativa fidata o WireGuard.'
        except (OSError, ValueError):
            pass
        return _mg_context316.auth_page('Accedi al pannello', '<p>Amministra la protezione delle tue caselle.</p><form method="post" action="/login">' + _mg_context316.csrf() + '<label>Utente<input name="username" value="admin" autocomplete="username" required></label><label>Password<input name="password" type="password" autocomplete="current-password" maxlength="256" required></label><button>Accedi</button></form>', message)
    _mg_context316.login_page = login_page

    def otp_page(session, message=''):
        body = ''
        if session['stage'] == 'enroll':
            secret = session['candidate']
            uri = 'otpauth://totp/IPTM%20MailGuard:admin?secret=' + secret + '&issuer=IPTM%20MailGuard&digits=6&period=30'
            try:
                import qrcode, qrcode.image.svg
                img = qrcode.make(uri, image_factory=qrcode.image.svg.SvgPathImage)
                buf = _mg_context316.io.BytesIO()
                img.save(buf)
                body = '<img class="qr" alt="QR per configurare il secondo fattore" src="data:image/svg+xml;base64,' + _mg_context316.base64.b64encode(buf.getvalue()).decode() + '">'
            except ImportError:
                pass
            body = '<p>Scansiona il QR con la tua app Authenticator, oppure inserisci manualmente questa chiave (TOTP, 6 cifre, 30 secondi).</p>' + body + '<code class="secret">' + _mg_context316.e(secret) + '</code><p>Conferma con un codice per completare l’attivazione.</p>'
        else:
            body = '<p>Inserisci il codice temporaneo generato dalla tua app Authenticator.</p>'
        return _mg_context316.auth_page('Configura il secondo fattore' if session['stage'] == 'enroll' else 'Verifica a due fattori', body + '<form method="post" action="/otp">' + _mg_context316.csrf() + '<label>Codice a 6 cifre<input name="code" inputmode="numeric" autocomplete="one-time-code" pattern="[0-9]{6}" maxlength="6" required></label><button>Verifica</button></form>', message)
    _mg_context316.otp_page = otp_page
