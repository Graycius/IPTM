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
        return (_mg_context316.decrypt(row[0]) if key in ('totp','panel_totp_v1') else row[0]) if row else None
    _mg_context316.security_value = security_value

    def panel_totp_enabled():
        # A legacy, dormant secret is not consent to enable the panel factor.
        with _mg_context316.db() as c:
            return c.execute("SELECT 1 FROM security WHERE key='panel_totp_v1'").fetchone() is not None
    _mg_context316.panel_totp_enabled = panel_totp_enabled

    def verify_totp(code, candidate=None, now=None, *, disable=False):
        if not _mg_context316.re.fullmatch('[0-9]{6}', code):
            return False
        with _mg_context316.AUTH_LOCK, _mg_context316.db() as c:
            c.execute('BEGIN IMMEDIATE')
            secret = _mg_context316.security_value(c, 'panel_totp_v1')
            if candidate is not None and (disable or secret is not None):
                return False
            secret = secret or candidate
            if not secret:
                return False
            last = int(_mg_context316.security_value(c, 'panel_last_counter') or '-1')
            counter = int((_mg_context316.time.time() if now is None else now) // 30)
            for step in (counter, counter - 1, counter + 1):
                if step > last and _mg_context316.hmac.compare_digest(_mg_context316.totp(secret, step), code):
                    if disable:
                        c.execute("DELETE FROM security WHERE key IN ('panel_totp_v1','panel_last_counter')")
                        return True
                    if candidate is not None:
                        c.execute('INSERT INTO security VALUES(?,?)', ('panel_totp_v1', _mg_context316.encrypt(secret)))
                    c.execute('INSERT OR REPLACE INTO security VALUES(?,?)', ('panel_last_counter', str(step)))
                    return True
        return False
    _mg_context316.verify_totp = verify_totp

    def panel_security(secure):
        enabled = panel_totp_enabled()
        body = '<section class="settings-panel"><h2>Secondo fattore del pannello</h2>'
        body += '<p>TOTP: '+('attivo' if enabled else 'disattivato')+'. Sessione: 30 minuti di inattività, massimo 8 ore.</p>'
        if secure:
            body += '<form method="post" action="/security">'+_mg_context316.csrf()
            body += '<label>Password corrente<input name="password" type="password" autocomplete="current-password" maxlength="256" required></label>'
            if enabled:
                body += '<label>Nuovo codice TOTP<input name="code" inputmode="numeric" autocomplete="one-time-code" pattern="[0-9]{6}" maxlength="6" required></label>'
                body += '<button name="action" value="disable">Disattiva TOTP e chiudi le sessioni</button>'
            else:
                body += '<p>Prepara l’app Authenticator e una copia di recupero protetta. Conferma entro 10 minuti. Le altre sessioni verranno chiuse.</p>'
                body += '<button name="action" value="enroll">Configura TOTP</button>'
            body += '</form>'
        else:
            body += '<p>Per configurare il secondo fattore usa HTTPS. Usa HTTP soltanto su una rete amministrativa fidata o tramite WireGuard.</p>'
        body += '<p><a href="/">Torna alla dashboard</a></p><form method="post" action="/logout">'+_mg_context316.csrf()+'<button>Esci in sicurezza</button></form></section>'
        return _mg_context316.console_page('Sicurezza', 'Accesso amministrativo e sessioni.', body)
    _mg_context316.panel_security = panel_security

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

    def update_feed_status():
        """Local display only. Root rechecks the signed private cache on install."""
        p=_mg_context316.UPDATE_ROOT/'feed-status.json'
        try:
            st=p.lstat()
            if (not _mg_context316.stat.S_ISREG(st.st_mode) or st.st_uid!=0 or st.st_nlink!=1
                    or st.st_mode&0o022 or not 1<=st.st_size<=8192):return {}
            data=_mg_context316.json.loads(p.read_bytes())
            if type(data) is not dict or data.get('current')!=_mg_context316.VERSION:return {}
            if (data.get('available') is True and data.get('signed') is True
                    and _mg_context316.re.fullmatch(version_rx,data.get('version',''))
                    and _mg_context316.re.fullmatch('[a-f0-9]{64}',data.get('sha256',''))
                    and tuple(map(int,data['version'].split('.')))>tuple(map(int,_mg_context316.VERSION.split('.')))
                    and type(data.get('size')) is int and 100<=data['size']<=_mg_context316.MAX_FULL_UPLOAD
                    and type(data.get('checked_at')) is int and type(data.get('expires_at')) is int
                    and data['checked_at']<=_mg_context316.time.time()<data['expires_at']<=data['checked_at']+3600):
                return data
            return dict(available=False,state=data.get('state','') if data.get('available') is not True else 'stale')
        except (OSError,ValueError,TypeError,KeyError,RecursionError):return {}
    _mg_context316.update_feed_status=update_feed_status

    def update_notice():
        info=update_feed_status()
        if not info.get('available'):return ''
        return ('<aside class="mg-feed-notice" role="status">MailGuard '+_mg_context316.e(info['version'])+
                ' disponibile · feed firmato. <a href="/updates">Esamina aggiornamento</a></aside>')
    _mg_context316.update_notice=update_notice

    def feed_panel():
        info=update_feed_status()
        body='<section class="mg-online"><h2>Feed ufficiale firmato</h2>'
        states={'unconfigured':'Feed disattivato. Per abilitarlo configura URL HTTPS e chiave pubblica da console.',
                'up-to-date':'Versione aggiornata.','stale':'Controllo scaduto. Aggiorna lo stato prima di installare.',
                'offline-or-error':'Feed non raggiungibile o verifica fallita. Puoi usare uno ZIP locale.',
                'invalid-cache':'Firma o dati del feed non validi. Verifica chiave e orologio.',
                'invalid-config':'Verifica la configurazione da console.'}
        body+='<form method="post" action="/updates">'+_mg_context316.csrf()+'<input type="hidden" name="confirm" value="1"><button name="action" value="feed-check">Controlla aggiornamenti</button></form>'
        if info.get('available'):
            version=_mg_context316.e(info['version'])
            digest=_mg_context316.e(info['sha256'])
            body+=('<p><strong>MailGuard '+version+'</strong> · '+str(info['size'])+' byte · firma Ed25519 del feed verificata.</p>'
                   '<p>'+_mg_context316.e(str(info.get('summary',''))[:300])+'</p><p>SHA-256: <code>'+digest+'</code></p>'
                   '<form method="post" action="/updates">'+_mg_context316.csrf()+
                   '<input type="hidden" name="version" value="'+version+'"><input type="hidden" name="sha256" value="'+digest+'">'
                   '<label class="mg-confirm"><input type="checkbox" name="confirm_unsigned" value="1"> Accetto uno ZIP senza firma propria se il digest coincide con il feed firmato.</label>'
                   '<label class="mg-confirm"><input type="checkbox" name="confirm" value="1" required> Backup verificato e coda in pausa. Confermo l’installazione.</label>'
                   '<button name="action" value="official430">Scarica, verifica e installa '+version+'</button></form>')
        else:
            body+='<p role="status">'+states.get(str(info.get('state','')),'Nessun controllo disponibile. Verifica la configurazione del feed da console.')+'</p>'
        return body+'</section>'

    def update_page(message=''):
        body='<details class="mg-history"><summary>Copie precedenti e ripristino</summary><p>Puoi tornare a una delle ultime tre versioni disponibili. Il ripristino del programma conserva i dati attuali e non annulla le operazioni sulle caselle. Il backup dei dati è separato.</p>'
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
        history=body+'</details>'
        body='<section class="mg-update"><div class="section-head"><h2>Versione installata · '+_mg_context316.e(_mg_context316.VERSION)+'</h2><a href="/updates">Aggiorna stato</a></div>'
        try:
            full=full_status430()
            waiting=(_mg_context316.STATE/'update-request.json').exists()
            busy=waiting or full.get('phase') in ('scheduled','downloading','installing') or _mg_context316.maintenance()
            if waiting:
                body+='<p role="status">Richiesta in coda. Attendi il prossimo controllo automatico.</p>'
            elif full:
                body+='<p role="status"><strong>'+_mg_context316.e(str(full.get('version',''))[:20])+'</strong> · '+_mg_context316.e(str(full.get('message',''))[:300])+'</p>'
            if busy:
                body+='<p>Operazione in corso. Controlla lo stato prima di inviare altre richieste.</p>'
            else:
                body+='<p>Prima di iniziare verifica il backup e metti in pausa la coda in <a href="/operations">Operazioni</a>. Durante il riavvio MailGuard sarà brevemente irraggiungibile.</p>'
                body+=feed_panel()
                body+=('<form id="mg-file-update" method="post" enctype="multipart/form-data" action="/updates">'+_mg_context316.csrf()+
                       '<h2>Aggiorna da file</h2><p id="mg-file-hint">Scegli lo ZIP <strong>AGGIORNAMENTO_COMPLETO</strong> di una versione più recente. Mantieni il nome originale e lascialo compresso. Dimensione massima 8 MiB.</p>'
                       '<input type="hidden" name="action" value="file4414"><label for="mg-zip">Pacchetto MailGuard (.zip)</label>'
                       '<input id="mg-zip" name="package" type="file" accept=".zip,application/zip" required aria-describedby="mg-file-hint mg-file-note" data-installed="'+_mg_context316.e(_mg_context316.VERSION)+'">'
                       '<p id="mg-file-note" role="status">Il server verifica la firma Ed25519. Una firma non valida interrompe sempre la procedura.</p>'
                       '<label class="mg-confirm"><input type="checkbox" name="confirm_unsigned" value="1"> Accetto un archivio senza firma solo se coincide con il digest del feed firmato o con la copia privata predisposta da root.</label>'
                       '<label class="mg-confirm"><input type="checkbox" name="confirm" value="1" required> Ho verificato il backup e messo in pausa la coda. Confermo l’installazione.</label>'
                       '<button type="submit">Verifica e installa il file</button></form>')
        except (OSError,ValueError,TypeError):
            body+='<p class="warning">Stato non disponibile. Ricarica la pagina o verifica il servizio dalla console.</p>'
        body+='</section>'+history
        return _mg_context316.console_page('Aggiornamenti software','Installa una nuova versione o torna a una copia precedente.',body,message)
    _mg_context316.update_page = update_page

    _mg_context316.MAX_FULL_UPLOAD=8*1024**2
    version_rx=r'(?:[1-9][0-9]{0,2}|0)\.(?:[1-9][0-9]{0,2}|0)\.(?:[1-9][0-9]{0,2}|0)'

    def multipart(headers, raw):
        # Parse bounded headers only. The separate installer authenticates
        # the release before opening the ZIP.
        boundary=headers.get_boundary()
        if (len(headers.get_all('Content-Type',[]))!=1 or not boundary
                or not _mg_context316.re.fullmatch(r"[a-zA-Z0-9_.+/'=()-]{1,70}",boundary)):
            raise ValueError('Modulo di caricamento non valido')
        delimiter=b'--'+boundary.encode('ascii')
        parts=raw.split(b'\r\n'+delimiter,6)
        if len(parts) not in (5,6) or parts[-1] not in (b'--',b'--\r\n') or not parts[0].startswith(delimiter+b'\r\n'):
            raise ValueError('Seleziona un solo archivio completo e conferma')
        parts[0]=parts[0][len(delimiter):]
        fields={}
        package=None
        for data in parts[:-1]:
            head,sep,value=data[2:].partition(b'\r\n\r\n')
            if not data.startswith(b'\r\n') or not sep or len(head)>2048:
                raise ValueError('Intestazione del modulo non valida')
            part=_mg_context316.email.parser.BytesHeaderParser(policy=_mg_context316.email.policy.default).parsebytes(head+b'\r\n\r\n')
            name=part.get_param('name',header='content-disposition')
            if (part.defects or part.get_content_disposition()!='form-data' or len(part.get_all('Content-Disposition',[]))!=1
                    or name not in ('csrf','action','confirm','confirm_unsigned','package') or name in fields or part.get('Content-Transfer-Encoding')):
                raise ValueError('Campo del modulo non valido')
            if name=='package':
                match=_mg_context316.re.fullmatch(r'MailGuard_Rspamd_('+version_rx+r')_AGGIORNAMENTO_COMPLETO\.zip',part.get_filename() or '')
                if not match or package is not None or not value.startswith(b'PK\x03\x04') or len(value)>_mg_context316.MAX_FULL_UPLOAD:
                    raise ValueError('Scegli lo ZIP AGGIORNAMENTO_COMPLETO originale, fino a 8 MiB')
                fields['version']=[match[1]]
                package=value
            else:
                if len(value)>256 or part.get_filename() is not None:raise ValueError('Campo inatteso')
                fields[name]=[value.decode('utf-8')]
        if package is None or fields.get('action')!=['file4414']:
            raise ValueError('Seleziona il file di aggiornamento')
        return fields,package
    _mg_context316.multipart = multipart

    def enqueue_update(d, package=None):
        if set(d)-{'csrf','action','copy','confirm','version','sha256','confirm_unsigned'} or d.get('confirm')!=['1']:
            raise ValueError('Conferma l’operazione prima di continuare')
        action=_mg_context316.field(d,'action',20)
        if (action=='file4414') != (package is not None):
            raise ValueError('Il file è richiesto solo per l’aggiornamento da ZIP')
        if package is not None and (type(package) is not bytes or not package.startswith(b'PK\x03\x04') or len(package)>_mg_context316.MAX_FULL_UPLOAD):
            raise ValueError('File non valido o troppo grande')
        if action not in ('rollback410','prune410','install410','official430','file4414','feed-check'):
            raise ValueError('Azione non disponibile: usa INSTALLA.sh da SSH')
        if ('confirm_unsigned' in d and (action not in ('file4414','official430') or d['confirm_unsigned']!=['1'])
                or 'sha256' in d and action!='official430'):
            raise ValueError('Parametri di firma inattesi')
        allow_unsigned=d.get('confirm_unsigned')==['1']
        request={'action':action}
        if action in ('official430','file4414'):
            version=_mg_context316.field(d,'version',11)
            if 'copy' in d or not _mg_context316.re.fullmatch(version_rx,version) or tuple(map(int,version.split('.')))<=tuple(map(int,_mg_context316.VERSION.split('.'))):
                raise ValueError('Versione ufficiale non valida o non successiva')
            request['version']=version
            if action=='official430':
                digest=_mg_context316.field(d,'sha256',64)
                info=update_feed_status()
                if not info.get('available') or info['version']!=version or info['sha256']!=digest:
                    raise ValueError('Anteprima non valida o scaduta: controlla di nuovo il feed')
                request.update(sha256=digest,allow_unsigned=allow_unsigned)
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
                with _mg_context316.os.fdopen(fd,'wb') as f:
                    if package is None:f.write(_mg_context316.json.dumps(request).encode())
                    else:
                        f.write((b'MG-ZIP-2 ' if allow_unsigned else b'MG-ZIP-1 ')+version.encode('ascii')+b'\n')
                        f.write(package)
                    f.flush();_mg_context316.os.fsync(f.fileno())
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
