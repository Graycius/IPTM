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

    def full_status430():
        path=_mg_context316.UPDATE_ROOT/'full-status430.json'
        try:
            st=path.lstat()
        except FileNotFoundError:return {}
        if not _mg_context316.stat.S_ISREG(st.st_mode) or st.st_uid!=0 or st.st_mode&0o022 or not 1<=st.st_size<=4096:
            raise ValueError('Stato aggiornamento completo non valido')
        data=_mg_context316.json.loads(path.read_text())
        if not isinstance(data,dict) or data.get('phase') not in ('scheduled','downloading','installing','complete','failed'):
            raise ValueError('Stato aggiornamento completo non valido')
        return data
    _mg_context316.full_status430=full_status430

    def update_page(message=''):
        body='<section><h2>Versione installata · '+_mg_context316.e(_mg_context316.VERSION)+'</h2><p>Un solo inventario: ultime tre copie riconosciute. I backup ordinari dei dati sono separati. Il rollback non modifica il database corrente o la posta remota.</p>'
        try:
            index=_mg_context316.UPDATE_ROOT/'backup-index-v410.json'
            st=index.lstat()
            if not _mg_context316.stat.S_ISREG(st.st_mode) or st.st_uid!=0 or st.st_mode&0o022 or not 1<=st.st_size<=16384:
                raise ValueError('Inventario non sicuro')
            data=_mg_context316.json.loads(index.read_text())
            if not isinstance(data,dict) or data.get('version')!=_mg_context316.VERSION or not isinstance(data.get('copies'),list) or len(data['copies'])>3:
                raise ValueError('Inventario non valido')
            body+='<p role="status">'+_mg_context316.e(str(data.get('status',''))[:300])+'</p><p>Spazio copie riconosciute: '+_mg_context316.e(round(int(data.get('bytes',0))/1048576,1))+' MiB.</p><table><thead><tr><th>Versione</th><th>Copia</th><th>Dimensione</th><th>Azione</th></tr></thead><tbody>'
            for row in data['copies']:
                ident=str(row['id'])
                if not _mg_context316.re.fullmatch(r'mailguard-pre-[0-9]{3}-[0-9]{8}-[0-9]{6}-[0-9]{6}',ident):
                    raise ValueError('Identità copia non valida')
                body+='<tr><td>'+_mg_context316.e(row['version'])+'</td><td>'+_mg_context316.e(ident)+'</td><td>'+_mg_context316.e(round(int(row['bytes'])/1048576,1))+' MiB</td><td>'
                if row.get('rollback') is True:
                    body+='<form method="post" action="/updates">'+_mg_context316.csrf()+'<input type="hidden" name="copy" value="'+_mg_context316.e(ident)+'"><label><input type="checkbox" name="confirm" value="1" required> Caselle in pausa, coda vuota; confermo</label><button name="action" value="rollback410">Ripristina</button></form>'
                else:body+='Non disponibile'
                body+='</td></tr>'
            body+='</tbody></table><p>Copie non riconosciute, conservate: '+_mg_context316.e(int(data.get('ignored',0)))+'.</p>'
            body+='<form method="post" action="/updates">'+_mg_context316.csrf()+'<label><input type="checkbox" name="confirm" value="1" required> Confermo la pulizia delle copie oltre le ultime tre</label><button name="action" value="prune410">Pulisci copie</button></form>'
            if data.get('staged') is True:
                body+='<form method="post" action="/updates">'+_mg_context316.csrf()+'<label><input type="checkbox" name="confirm" value="1" required> Confermo il pacchetto ufficiale predisposto da root</label><button name="action" value="install410">Installa aggiornamento predisposto</button></form>'
        except (OSError,ValueError,TypeError,KeyError,OverflowError):
            body+='<p class="warning">Inventario non disponibile. Da SSH esegui mailguard-backup lista per verificare il servizio.</p>'
        if (_mg_context316.STATE/'update-request.json').exists() or _mg_context316.maintenance():
            body+='<p role="status">Operazione in attesa o in corso. Ricarica la pagina dopo il completamento.</p>'
        body+='</section><section><h2>Aggiornamento completo ufficiale</h2><p>Indica la versione pubblicata nella <a href="https://github.com/Graycius/IPTM/releases">pagina delle release GitHub</a>. Il server scarica soltanto dal repository ufficiale tramite HTTPS, verifica il digest e applica il pacchetto completo. Nessun URL, ZIP arbitrario o SHA da inserire.</p>'
        try:
            full=full_status430()
            if full:body+='<p role="status">'+_mg_context316.e(str(full.get('version',''))[:20])+' · '+_mg_context316.e(str(full.get('message',''))[:300])+'</p>'
            busy=full.get('phase') in ('scheduled','downloading','installing') or _mg_context316.maintenance() or (_mg_context316.STATE/'update-request.json').exists()
            if not busy:
                body+='<form method="post" action="/updates">'+_mg_context316.csrf()+'<label>Versione da installare<input name="version" placeholder="4.4.12" maxlength="11" pattern="[0-9]+[.][0-9]+[.][0-9]+" required></label><label><input type="checkbox" name="confirm" value="1" required> Confermo download e installazione dal repository ufficiale; la coda manuale è in pausa.</label><button name="action" value="official430">Verifica e installa</button></form>'
            else:body+='<p role="status">Aggiornamento in corso; ricarica questa pagina.</p>'
        except (OSError,ValueError,TypeError):
            body+='<p class="warning">Stato aggiornamento non disponibile: verifica da SSH.</p>'
        body+='<p>Per installazione completamente offline resta disponibile INSTALLA.sh da SSH. <a href="/">Torna alla panoramica</a></p></section>'
        return _mg_context316.console_page('Aggiornamenti software','Aggiornamenti e copie di ripristino',body,message)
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

    def enqueue_update(d, package=None):
        if package is not None or set(d)-{'csrf','action','copy','confirm','version'} or d.get('confirm')!=['1']:
            raise ValueError('Usa un pacchetto ufficiale predisposto da root; conferma richiesta')
        action=_mg_context316.field(d,'action',20)
        if action not in ('rollback410','prune410','install410','official430'):
            raise ValueError('Azione non disponibile: usa INSTALLA.sh da SSH')
        request={'action':action}
        if action=='official430':
            version=_mg_context316.field(d,'version',11)
            if 'copy' in d or not _mg_context316.re.fullmatch(r'(?:[1-9][0-9]{0,2}|0)\.(?:[1-9][0-9]{0,2}|0)\.(?:[1-9][0-9]{0,2}|0)',version) or tuple(map(int,version.split('.')))<=tuple(map(int,_mg_context316.VERSION.split('.'))):
                raise ValueError('Versione ufficiale non valida o non successiva')
            request['version']=version
        elif 'version' in d:raise ValueError('Campo inatteso')
        elif action=='rollback410':
            ident=_mg_context316.field(d,'copy',100)
            if not _mg_context316.re.fullmatch(r'mailguard-pre-[0-9]{3}-[0-9]{8}-[0-9]{6}-[0-9]{6}',ident):
                raise ValueError('Copia non valida')
            request['copy']=ident
        elif 'copy' in d:raise ValueError('Campo inatteso')
        with _mg_context316.AUTH_LOCK:
            target=_mg_context316.STATE/'update-request.json'
            if _mg_context316.maintenance() or target.exists() or full_status430().get('phase') in ('scheduled','downloading','installing'):
                raise ValueError('Operazione già in corso')
            fd,name=_mg_context316.tempfile.mkstemp(prefix='.backup410-',dir=_mg_context316.STATE)
            try:
                with _mg_context316.os.fdopen(fd,'w') as f:
                    _mg_context316.json.dump(request,f);f.flush();_mg_context316.os.fsync(f.fileno())
                # Atomic rename under AUTH_LOCK; the root worker checks the request identity.
                _mg_context316.os.replace(name,target)
                dfd=_mg_context316.os.open(_mg_context316.STATE,_mg_context316.os.O_RDONLY|_mg_context316.os.O_DIRECTORY)
                try:_mg_context316.os.fsync(dfd)
                finally:_mg_context316.os.close(dfd)
            finally:
                with _mg_context316.contextlib.suppress(FileNotFoundError):_mg_context316.os.unlink(name)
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
