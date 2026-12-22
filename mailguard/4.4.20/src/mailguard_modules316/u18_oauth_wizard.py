def bind(_mg_context316):
    _mg_context316.OAUTH_LOCK = _mg_context316.threading.Lock()
    _mg_context316.OAUTH_AUTH = {'google': 'https://accounts.google.com/o/oauth2/v2/auth', 'microsoft': 'https://login.microsoftonline.com/common/oauth2/v2.0/authorize'}
    _mg_context316.OAUTH_SCOPE = {'google': 'https://mail.google.com/', 'microsoft': 'https://outlook.office.com/IMAP.AccessAsUser.All offline_access'}

    def oauth_post(url, data):

        class NoRedirect(_mg_context316.urllib.request.HTTPRedirectHandler):

            def redirect_request(self, *args, **kwargs):
                return None
        opener = _mg_context316.urllib.request.build_opener(NoRedirect(), _mg_context316.urllib.request.HTTPSHandler(context=_mg_context316.TLS), _mg_context316.urllib.request.ProxyHandler({}))
        req = _mg_context316.urllib.request.Request(url, data=_mg_context316.urllib.parse.urlencode(data).encode(), headers={'Content-Type': 'application/x-www-form-urlencoded'})
        try:
            with opener.open(req, timeout=20) as r:
                result = _mg_context316.json.loads(_mg_context316.bounded_http_body(r, 65536, 20))
        except _mg_context316.urllib.error.HTTPError as ex:
            if ex.code not in (400, 401):
                raise ValueError('Provider OAuth non disponibile') from None
            result = _mg_context316.json.loads(_mg_context316.bounded_http_body(ex, 65536, 20))
        if not isinstance(result, dict):
            raise ValueError('Risposta OAuth non valida')
        return result
    _mg_context316.oauth_post = oauth_post

    def oauth_page(web, host, message=''):
        redirect = web.get('scheme', 'https') + '://' + host.lower() + '/oauth/callback'
        body = '<p>Collega una casella senza incollare token. Prima registra un’app sul portale del provider. Non inserire mai la password Google o Microsoft in MailGuard.</p><p><a href="https://console.cloud.google.com/apis/credentials">Google Cloud: client Web OAuth</a> · <a href="https://entra.microsoft.com/">Microsoft Entra: registrazioni applicazioni</a></p><p>Google: abilita Gmail e autorizza questo URL HTTPS esatto (dominio ammesso dal provider): <code>' + _mg_context316.e(redirect) + '</code>. Google non accetta un IP LAN come callback. Microsoft: per il codice dispositivo abilita i flussi client pubblico, account supportati e permesso delegato IMAP.AccessAsUser.All.</p><form method="post" action="/oauth">' + _mg_context316.csrf() + '<label>Provider<select name="provider"><option value="microsoft">Microsoft — codice dispositivo</option><option value="google">Google — consenso browser</option></select></label><label>Indirizzo email<input name="username" type="email" required maxlength="254"></label><label>Nome casella<input name="label" required maxlength="80"></label><label>Client ID<input name="client_id" required maxlength="512"></label><label>Client secret (Google Web)<input name="client_secret" type="password" maxlength="1024" autocomplete="new-password"></label><label>Cartella spam (AUTO per rilevamento)<input name="folder" value="AUTO" required maxlength="200"></label>' + _mg_context316.btn('start', 'Collega casella') + '</form><p><a href="/">Dashboard</a></p>'
        return _mg_context316.console_page('Collegamento OAuth2', 'Collega la casella tramite autorizzazione del provider.', '<section class="settings-panel">' + body + '</section>', message)
    _mg_context316.oauth_page = oauth_page

    def discover_junk(client, provider):
        for row in _mg_context316.ok(client.list()):
            if not isinstance(row, bytes):
                continue
            m = _mg_context316.re.fullmatch(b'\\(([^)]*)\\) (?:"[^"\\\\]*"|NIL) (.+)', row)
            if not m or b'\\JUNK' not in m[1].upper().split():
                continue
            name = m[2]
            if name.startswith(b'"') and name.endswith(b'"'):
                name = _mg_context316.re.sub(b'\\\\(["\\\\])', b'\\1', name[1:-1])
            try:
                folder = name.decode('ascii')
            except UnicodeError:
                continue
            if folder and len(folder) <= 200 and (folder.upper() != 'INBOX') and all((32 <= ord(x) < 127 for x in folder)):
                return folder
        for folder in ('[Gmail]/Spam', '[Google Mail]/Spam', 'Spam') if provider == 'google' else ('Junk', 'Junk Email', 'Spam', 'Posta indesiderata', 'Indesiderata'):
            try:
                _mg_context316.ok(client.select(_mg_context316.quote(folder), readonly=True))
                return folder
            except RuntimeError:
                pass
        raise ValueError('Cartella spam non rilevata: indicare il nome esatto')
    _mg_context316.discover_junk = discover_junk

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
        a = {'auth': flow['provider'], 'host': _mg_context316.PROVIDERS[flow['provider']][0], 'username': flow['username'], 'secret': _mg_context316.encrypt(refresh), 'client_secret': _mg_context316.encrypt(flow['client_secret'])}
        with _mg_context316.mailbox(a, access) as client:
            _mg_context316.ok(client.select('INBOX', readonly=True))
            folder = flow['folder']
            if folder.upper() == 'AUTO':
                folder = _mg_context316.discover_junk(client, flow['provider'])
            _mg_context316.ok(client.select(_mg_context316.quote(folder), readonly=True))
            d['folder'] = [folder]
        with _mg_context316.LOCK, _mg_context316.db() as c:
            existing = c.execute('SELECT id,auth,folder FROM accounts WHERE host=? AND username=?', (a['host'], a['username'])).fetchone()
            if existing and flow.get('wizard_new'):
                raise ValueError('Casella già configurata: usa Ricollega OAuth2.')
            if existing:
                c.execute("UPDATE accounts SET auth=?,secret=?,client_id=?,client_secret=?,folder=?,active=0,enabled=1,rev=rev+1,status='OAuth rinnovato: simulazione' WHERE id=?", (flow['provider'], _mg_context316.encrypt(refresh), flow['client_id'], _mg_context316.encrypt(flow['client_secret']), folder, existing['id']))
                c.execute('DELETE FROM account_retry WHERE account=?', (existing['id'],))
                return
        d['choose_folders'] = ['1']
        _mg_context316.mutate(d)
    _mg_context316.save_oauth = save_oauth

    def valid_email_address_v324(value):
        # The original grammar accepts exactly one @, non-empty sides and no
        # whitespace. Bound the total length and scan once; no backtracking.
        return (isinstance(value,str) and 3<=len(value)<=254 and value.count('@')==1
                and not value.startswith('@') and not value.endswith('@')
                and not any(ch.isspace() or ord(ch)<32 or ord(ch)==127 for ch in value))

    _mg_context316.valid_email_address_v324 = valid_email_address_v324

    def oauth_action(session, d, web, host):
        action = _mg_context316.field(d, 'action', 20)
        if action == 'start':
            provider = _mg_context316.field(d, 'provider', 20)
            if provider not in _mg_context316.OAUTH_SCOPE:
                raise ValueError('Provider non valido')
            f = {k: _mg_context316.field(d, k, n, k != 'client_secret') for k, n in [('label', 80), ('username', 254), ('client_id', 512), ('client_secret', 1024), ('folder', 200)]}
            if not f['folder'].isascii() or f['folder'].upper() == 'INBOX':
                raise ValueError('Cartella non valida')
            if not _mg_context316.valid_email_address_v324(f['username']):
                raise ValueError('Indirizzo non valido')
            f.update(provider=provider, expires=_mg_context316.time.monotonic() + 600)
            if provider == 'microsoft':
                if f['client_secret']:
                    raise ValueError('Per codice dispositivo Microsoft lasciare vuoto il client secret')
                r = _mg_context316.oauth_post('https://login.microsoftonline.com/common/oauth2/v2.0/devicecode', {'client_id': f['client_id'], 'scope': _mg_context316.OAUTH_SCOPE[provider]})
                if r.get('error') or r.get('verification_uri') not in ('https://microsoft.com/devicelogin', 'https://www.microsoft.com/devicelogin', 'https://aka.ms/devicelogin'):
                    raise ValueError('Avvio Microsoft rifiutato')
                dc = r.get('device_code')
                uc = r.get('user_code')
                interval = int(r.get('interval', 5))
                if not isinstance(dc, str) or not 1 <= len(dc) <= 4096 or (not isinstance(uc, str)) or (not 1 <= len(uc) <= 32):
                    raise ValueError('Risposta dispositivo non valida')
                f.update(device_code=dc, interval=max(5, min(interval, 60)), next=_mg_context316.time.monotonic() + max(5, interval), expires=_mg_context316.time.monotonic() + min(900, int(r['expires_in'])), user_code=uc, verification_uri=r['verification_uri'])
                session['oauth'] = f
                return _mg_context316.device_page(f)
            if web.get('scheme', 'https') != 'https' or not f['client_secret']:
                raise ValueError('Google richiede HTTPS e client Web con secret')
            hostname = host.rsplit(':', 1)[0]
            try:
                _mg_context316.ipaddress.ip_address(hostname)
            except ValueError:
                pass
            else:
                raise ValueError('Google non accetta callback su IP LAN; configurare nome DNS HTTPS valido')
            f.update(state=_mg_context316.secrets.token_urlsafe(32), verifier=_mg_context316.secrets.token_urlsafe(64), redirect='https://' + host.lower() + '/oauth/callback')
            session['oauth'] = f
            challenge = _mg_context316.base64.urlsafe_b64encode(_mg_context316.hashlib.sha256(f['verifier'].encode()).digest()).decode().rstrip('=')
            url = _mg_context316.OAUTH_AUTH[provider] + '?' + _mg_context316.urllib.parse.urlencode({'client_id': f['client_id'], 'redirect_uri': f['redirect'], 'response_type': 'code', 'scope': _mg_context316.OAUTH_SCOPE[provider], 'state': f['state'], 'code_challenge': challenge, 'code_challenge_method': 'S256', 'access_type': 'offline', 'prompt': 'consent', 'login_hint': f['username']})
            return _mg_context316.auth_page('Consenso Google', '<p>Completa il consenso sul sito Google, poi tornerai automaticamente qui.</p><p><a href="' + _mg_context316.e(url) + '">Apri Google e autorizza</a></p>')
        f = session.get('oauth')
        if action != 'poll' or not f or f['provider'] != 'microsoft' or (f['expires'] <= _mg_context316.time.monotonic()):
            raise ValueError('Richiesta scaduta')
        if _mg_context316.time.monotonic() < f['next']:
            return _mg_context316.device_page(f, 'Attendere qualche secondo prima di riprovare.')
        f['next'] = _mg_context316.time.monotonic() + f['interval']
        r = _mg_context316.oauth_post(_mg_context316.PROVIDERS['microsoft'][1], {'grant_type': 'urn:ietf:params:oauth:grant-type:device_code', 'client_id': f['client_id'], 'device_code': f['device_code']})
        if r.get('error') in ('authorization_pending', 'slow_down'):
            if r['error'] == 'slow_down':
                f['interval'] += 5
                f['next'] = _mg_context316.time.monotonic() + f['interval']
            return _mg_context316.device_page(f, 'Consenso non ancora ricevuto.')
        session.pop('oauth', None)
        _mg_context316.save_oauth(f, r)
        with _mg_context316.db() as c:
            ident = c.execute('SELECT id FROM accounts WHERE host=? AND username=?', (_mg_context316.PROVIDERS[f['provider']][0], f['username'])).fetchone()
        return _mg_context316.auth_page('Casella collegata', '<p>Autorizzazione e connessione IMAP verificate. Scegli le cartelle da controllare.</p>' + ('<p><a class="btn" href="/folders?id=' + str(ident[0]) + '">Scegli cartelle</a></p>' if ident else '') + '<p><a href="/">Dashboard</a></p>')
    _mg_context316.oauth_action = oauth_action

    def device_page(f, message=''):
        return _mg_context316.auth_page('Autorizza Microsoft', '<p>Apri il sito Microsoft e inserisci il codice <strong>' + _mg_context316.e(f['user_code']) + '</strong>. Completa l’eventuale secondo fattore.</p><p><a target="_blank" rel="noopener noreferrer" href="' + _mg_context316.e(f['verification_uri']) + '">Apri Microsoft</a></p><form method="post" action="/oauth">' + _mg_context316.csrf() + _mg_context316.btn('poll', 'Ho autorizzato: verifica') + '</form>', message)
    _mg_context316.device_page = device_page

    def oauth_callback(session, query):
        f = session.pop('oauth', None)
        if not f or f['provider'] != 'google' or f['expires'] <= _mg_context316.time.monotonic() or (not _mg_context316.hmac.compare_digest(_mg_context316.field(query, 'state', 128), f['state'])):
            raise ValueError('Consenso non valido')
        result = _mg_context316.oauth_post(_mg_context316.PROVIDERS['google'][1], {'grant_type': 'authorization_code', 'code': _mg_context316.field(query, 'code', 4096), 'client_id': f['client_id'], 'client_secret': f['client_secret'], 'redirect_uri': f['redirect'], 'code_verifier': f['verifier']})
        _mg_context316.save_oauth(f, result)
        with _mg_context316.db() as c:
            ident = c.execute('SELECT id FROM accounts WHERE host=? AND username=?', (_mg_context316.PROVIDERS[f['provider']][0], f['username'])).fetchone()
        return ident[0] if ident else None
    _mg_context316.oauth_callback = oauth_callback
    _mg_context316.WIZARD_LOCK = _mg_context316.threading.Lock()
    _mg_context316.ISPDB = 'https://autoconfig.thunderbird.net/v1.1/'
    _mg_context316.WIZARD_PROFILES = {'libero.it': ('Libero Mail', 'imapmail.libero.it', ('password',)), 'virgilio.it': ('Virgilio Mail', 'in.virgilio.it', ('password',)), 'tiscali.it': ('Tiscali Mail', 'imap.tiscali.it', ('password',)), 'gmail.com': ('Gmail', 'imap.gmail.com', ('google', 'password')), 'googlemail.com': ('Gmail', 'imap.gmail.com', ('google', 'password')), 'outlook.com': ('Outlook', 'outlook.office365.com', ('microsoft',)), 'hotmail.com': ('Hotmail', 'outlook.office365.com', ('microsoft',)), 'hotmail.it': ('Hotmail', 'outlook.office365.com', ('microsoft',)), 'live.com': ('Microsoft', 'outlook.office365.com', ('microsoft',)), 'live.it': ('Microsoft', 'outlook.office365.com', ('microsoft',)), 'msn.com': ('Microsoft', 'outlook.office365.com', ('microsoft',)), 'yahoo.com': ('Yahoo', 'imap.mail.yahoo.com', ('password',)), 'yahoo.it': ('Yahoo', 'imap.mail.yahoo.com', ('password',)), 'icloud.com': ('iCloud', 'imap.mail.me.com', ('password',)), 'me.com': ('iCloud', 'imap.mail.me.com', ('password',)), 'mac.com': ('iCloud', 'imap.mail.me.com', ('password',))}
    _mg_context316.AUTH_NAMES = {'password': 'Password / password per applicazioni', 'google': 'OAuth2 Google', 'microsoft': 'OAuth2 Microsoft'}

    def wizard_host(value):
        value = value.strip().lower().rstrip('.')
        if not _mg_context316.re.fullmatch('(?=.{1,253}$)(?:[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?\\.)+[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?', value):
            raise ValueError('Indica un nome DNS valido per il server IMAP.')
        try:
            _mg_context316.ipaddress.ip_address(value)
        except ValueError:
            pass
        else:
            raise ValueError('Usa il nome DNS del server, non un indirizzo IP.')
        if 'pec' in value.split('.'):
            raise ValueError('Le caselle PEC sono escluse per prudenza.')
        return value
    _mg_context316.wizard_host = wizard_host

    def wizard_address(value):
        if not value.isascii() or not _mg_context316.valid_email_address_v324(value):
            raise ValueError('Indirizzo email non valido.')
        local, domain = value.rsplit('@', 1)
        return local + '@' + _mg_context316.wizard_host(domain)
    _mg_context316.wizard_address = wizard_address

    def ispdb_parse(raw, address):
        import xml.etree.ElementTree as ET
        if len(raw) > 65536:
            raise ValueError('Configurazione troppo grande.')
        text = raw.decode('utf-8-sig')
        if '\x00' in text or _mg_context316.re.search('<!\\s*(?:DOCTYPE|ENTITY)', text, _mg_context316.re.I):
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
                host = _mg_context316.wizard_host(node.findtext('hostname', '').strip())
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
    _mg_context316.ispdb_parse = ispdb_parse

    def wizard_discover(address):
        domain = address.rsplit('@', 1)[1]
        if _mg_context316.institution(address):
            return []
        if domain in _mg_context316.WIZARD_PROFILES:
            name, host, methods = _mg_context316.WIZARD_PROFILES[domain]
            return [{'host': host, 'username': address, 'auth': auth, 'source': 'Profilo integrato', 'name': name} for auth in methods]

        class NoRedirect(_mg_context316.urllib.request.HTTPRedirectHandler):

            def redirect_request(self, *a, **kw):
                return None
        opener = _mg_context316.urllib.request.build_opener(NoRedirect(), _mg_context316.urllib.request.HTTPSHandler(context=_mg_context316.TLS), _mg_context316.urllib.request.ProxyHandler({}))
        req = _mg_context316.urllib.request.Request(_mg_context316.ISPDB + _mg_context316.urllib.parse.quote(domain, safe=''), headers={'User-Agent': 'IPTM-MailGuard/' + _mg_context316.VERSION, 'Accept': 'application/xml, text/xml'})
        try:
            with opener.open(req, timeout=8) as response:
                raw = _mg_context316.bounded_http_body(response, 65536, 8)
            return _mg_context316.ispdb_parse(raw, address)
        except Exception:
            return []
    _mg_context316.wizard_discover = wizard_discover

    def wizard_state(session):
        f = session.get('wizard')
        if f and f['expires'] > _mg_context316.time.monotonic():
            return f
        session.pop('wizard', None)
        return None
    _mg_context316.wizard_state = wizard_state

    def wizard_screen(session, message='', manual=False):
        f = _mg_context316.wizard_state(session)
        step = f['step'] if f else 1
        names = ('Indirizzo', 'Configurazione', 'Accesso', 'Fine')
        progress = '<ol class="wizard-steps">' + ''.join(('<li' + (' aria-current="step" class="current"' if i == step else '') + '>' + str(i) + '. ' + _mg_context316.e(name) + '</li>' for i, name in enumerate(names, 1))) + '</ol>'
        start = '<form method="post" action="/wizard">' + _mg_context316.csrf()
        if not f:
            body = '<p>Inserisci il tuo indirizzo. Cercheremo i parametri IMAP in automatico. Solo il dominio viene comunicato al database pubblico Thunderbird; nessuna password.</p>' + start + '<label>Indirizzo email<input name="address" type="email" maxlength="254" required autocomplete="email" placeholder="nome@esempio.it"></label><label>Nome casella (facoltativo)<input name="label" maxlength="80" placeholder="Posta personale"></label>' + _mg_context316.btn('discover', 'Trova configurazione') + '</form>'
        elif step == 2:
            body = '<p><strong>' + _mg_context316.e(f['address']) + '</strong></p>' + ('<p class="warning">Casella istituzionale: configura soltanto con autorizzazione dell’amministrazione e i parametri IMAP ufficiali. Scansione sospesa: richiede un motore separato. Nessuna ricerca pubblica del dominio. Test antispam di rete e apprendimento Bayes condiviso disattivati. Non utilizzare un gateway personale non autorizzato.</p>' if _mg_context316.institution(f['address']) else '')
            if f['choices'] and (not (manual or f.get('manual'))):
                body += '<p>Controlla la configurazione proposta prima di inserire la credenziale.</p>' + start
                for i, c in enumerate(f['choices']):
                    body += '<article><label><input type="radio" name="choice" value="' + str(i) + '"' + (' checked' if i == 0 else '') + '> ' + _mg_context316.e(c['name']) + ' · ' + _mg_context316.e(_mg_context316.AUTH_NAMES[c['auth']]) + '</label><p class="muted">' + _mg_context316.e(c['host']) + ' · IMAP 993 · SSL/TLS<br>Utente: ' + _mg_context316.e(c['username']) + '<br>Fonte: ' + _mg_context316.e(c['source']) + '</p></article>'
                body += _mg_context316.btn('select', 'Continua') + '</form>' + start + _mg_context316.btn('manual', 'Configurazione manuale') + '</form>'
            else:
                body += '<p>Inserisci i dati ufficiali del provider. Sono supportati IMAP 993 con SSL/TLS e OAuth2 Google/Microsoft. Non usare POP o SMTP.</p>' + start + '<label>Server IMAP<input name="host" required maxlength="253" placeholder="imap.' + _mg_context316.e(f['address'].rsplit('@', 1)[1]) + '"></label><label>Nome utente IMAP<input name="username" required maxlength="254" value="' + _mg_context316.e(f['address']) + '"></label><label>Autenticazione<select name="auth"><option value="password">Password / password per app</option><option value="google">OAuth2 Google</option><option value="microsoft">OAuth2 Microsoft</option></select></label>' + _mg_context316.btn('manual-select', 'Continua') + '</form>'
        elif step == 3:
            c = f['config']
            auth = c['auth']
            body = '<article><strong>' + _mg_context316.e(f['address']) + '</strong><p>' + _mg_context316.e(c['host']) + ' · IMAP 993 · SSL/TLS<br>' + _mg_context316.e(c['username']) + ' · ' + _mg_context316.e(_mg_context316.AUTH_NAMES[auth]) + '</p></article>' + start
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
            if _mg_context316.institution(f['address']):
                body += '<label><input type="checkbox" name="institution_ok" value="1" required> Confermo di essere autorizzato a collegare questa casella a questo server e al filtro locale.</label>'
            body += '<details><summary>Impostazioni avanzate (facoltative)</summary><label>Cartella spam<input name="folder" value="AUTO" maxlength="200" required></label><p class="tiny muted">AUTO rileva una cartella esistente, senza crearne una nuova.</p></details><label><input type="checkbox" name="history" value="1" checked> Analizza anche la posta già presente</label>' + _mg_context316.btn('connect', 'Verifica e aggiungi' if auth == 'password' else 'Autorizza la casella') + '</form>'
        else:
            body = '<p class="pill">Connessione verificata</p><p><strong>' + _mg_context316.e(f['address']) + '</strong> è stata aggiunta. Scegli le cartelle prima di iniziare la simulazione.</p><p>Destinazione spam: <strong>' + _mg_context316.e(f['folder']) + '</strong></p><p>' + ('Il server supporta MOVE. Potrai attivare il filtro dalla dashboard dopo aver verificato i risultati.' if f['move'] else 'Il server non supporta MOVE: usa soltanto la simulazione.') + '</p><p>Nessun messaggio è stato modificato durante la configurazione.</p><p><a href="/">Vai alla dashboard</a></p>'
        if f and step == 4 and f.get('account_id'):
            body += '<p><a class="btn" href="/folders?id=' + str(f['account_id']) + '">Scegli cartelle da controllare</a></p>'
        if f:
            body += start + (_mg_context316.btn('back', 'Indietro') if step in (2, 3) else '') + _mg_context316.btn('reset', 'Aggiungi un’altra casella' if step == 4 else 'Annulla') + '</form>'
        body += '<p><a href="/">Torna alla dashboard</a></p>'
        result = _mg_context316.console_page('Aggiungi una casella', 'Configurazione guidata in quattro passaggi.', '<section class="login wizard-panel">' + progress + body + '</section>', message).decode()
        extra = ' .wizard-panel{max-width:760px;margin:12px auto}.login{max-width:760px}.wizard-steps{display:grid;grid-template-columns:repeat(4,minmax(0,1fr));gap:6px;list-style:none;padding:0;margin:20px 0}.wizard-steps li{border-top:4px solid #d5e0e9;padding:8px 0;font-size:12px;color:#4d6177;overflow-wrap:anywhere}.wizard-steps li.current{border-color:#168b80;color:#075d75;font-weight:750}.login input[type=radio]{display:inline;width:18px;min-height:0;margin:0 6px 0 0;vertical-align:middle}.login article label{margin:0}.login details{margin:16px 0}.login a{overflow-wrap:anywhere}'
        return result.replace('</style>', extra + '</style>', 1).encode()
    _mg_context316.wizard_screen = wizard_screen

    def wizard_password(f, password, folder, history):
        cfg = f['config']
        a = {'auth': 'password', 'host': cfg['host'], 'username': cfg['username'], 'secret': _mg_context316.encrypt(password), 'client_secret': ''}
        with _mg_context316.db() as c:
            if c.execute('SELECT 1 FROM accounts WHERE host=? AND username=?', (a['host'], a['username'])).fetchone():
                raise ValueError('Casella già configurata.')
            if c.execute('SELECT COUNT(*) FROM accounts').fetchone()[0] >= _mg_context316.MAX_ACCOUNTS:
                raise ValueError('Limite caselle raggiunto.')
        try:
            with _mg_context316.mailbox(a) as client:
                _mg_context316.ok(client.select('INBOX', readonly=True))
                if folder.upper() == 'AUTO':
                    folder = _mg_context316.discover_junk(client, 'google' if cfg['host'] == 'imap.gmail.com' else 'password')
                _mg_context316.ok(client.select(_mg_context316.quote(folder), readonly=True))
                caps = b' '.join(_mg_context316.ok(client.capability())).upper().split()
        except (_mg_context316.imaplib.IMAP4.error, OSError, RuntimeError, ValueError) as exc:
            if isinstance(exc, ValueError) and str(exc) == 'Cartella spam non rilevata: indicare il nome esatto':
                raise ValueError(str(exc)) from None
            raise ValueError('Connessione non riuscita. Controlla server, password per app, accesso IMAP e nome della cartella spam.') from None
        if _mg_context316.maintenance() or (_mg_context316.STATE / 'update-request.json').exists():
            raise ValueError('Aggiornamento in corso; riprova dopo il riavvio.')
        d = {k: [v] for k, v in dict(action='add', label=f['label'], username=cfg['username'], auth='password', host=cfg['host'], secret=password, folder=folder, threshold='8').items()}
        if history:
            d['history'] = ['1']
        d['choose_folders'] = ['1']
        if _mg_context316.institution(f['address']):
            d['institutional'] = ['1']
        _mg_context316.mutate(d)
        with _mg_context316.LOCK, _mg_context316.db() as c:
            ident = c.execute('SELECT id FROM accounts WHERE host=? AND username=?', (a['host'], a['username'])).fetchone()[0]
        f.update(step=4, folder=folder, move=b'MOVE' in caps, account_id=ident)
    _mg_context316.wizard_password = wizard_password

    def wizard_action(session, d, web, host):
        action = _mg_context316.field(d, 'action', 20)
        f = _mg_context316.wizard_state(session)
        if action == 'reset':
            session.pop('wizard', None)
            return _mg_context316.wizard_screen(session)
        if action == 'discover':
            address = _mg_context316.wizard_address(_mg_context316.field(d, 'address'))
            label = _mg_context316.field(d, 'label', 80, False).strip() or address[:80]
            choices = _mg_context316.wizard_discover(address)
            if web.get('scheme', 'https') == 'http':
                choices.sort(key=lambda c: c['auth'] == 'google')
            session['wizard'] = {'address': address, 'label': label, 'step': 2, 'choices': choices, 'expires': _mg_context316.time.monotonic() + 900}
            return _mg_context316.wizard_screen(session)
        if not f:
            raise ValueError('Procedura scaduta: ricomincia dal tuo indirizzo email.')
        if action == 'back':
            if f['step'] == 3:
                f['step'] = 2
                f.pop('config', None)
            elif f['step'] == 2:
                session.pop('wizard', None)
            return _mg_context316.wizard_screen(session)
        if action == 'manual' and f['step'] == 2:
            f['manual'] = True
            return _mg_context316.wizard_screen(session, manual=True)
        if action in ('select', 'manual-select') and f['step'] == 2:
            if action == 'select':
                idx = _mg_context316.field(d, 'choice', 2)
                if not idx.isdigit() or int(idx) >= len(f['choices']):
                    raise ValueError('Configurazione non valida.')
                cfg = dict(f['choices'][int(idx)])
            else:
                auth = _mg_context316.field(d, 'auth', 20)
                server = _mg_context316.wizard_host(_mg_context316.field(d, 'host', 253))
                username = _mg_context316.field(d, 'username')
                if auth not in _mg_context316.AUTH_NAMES:
                    raise ValueError('Autenticazione non valida.')
                if auth != 'password' and (server != _mg_context316.PROVIDERS[auth][0] or username != f['address']):
                    raise ValueError('OAuth2 richiede il server ufficiale e l’indirizzo email completo.')
                if auth == 'password' and server == 'outlook.office365.com':
                    raise ValueError('Usa OAuth2 per Microsoft Outlook.')
                cfg = dict(host=server, username=username, auth=auth, source='Manuale', name=f['address'])
            f.update(step=3, config=cfg)
            return _mg_context316.wizard_screen(session)
        if action == 'connect' and f['step'] == 3:
            if _mg_context316.institution(f['address']) and d.get('institution_ok') != ['1']:
                raise ValueError('Autorizzazione istituzionale richiesta')
            folder = _mg_context316.field(d, 'folder', 200, False) or 'AUTO'
            history = d.get('history') == ['1']
            if not folder.isascii() or folder.upper() == 'INBOX':
                raise ValueError('Indica una cartella spam IMAP valida, diversa da INBOX.')
            cfg = f['config']
            if cfg['auth'] == 'password':
                _mg_context316.wizard_password(f, _mg_context316.field(d, 'secret', 8192), folder, history)
                return _mg_context316.wizard_screen(session)
            od = {k: [v] for k, v in dict(action='start', provider=cfg['auth'], username=cfg['username'], label=f['label'], client_id=_mg_context316.field(d, 'client_id', 512), client_secret=_mg_context316.field(d, 'client_secret', 1024, False), folder=folder).items()}
            if not _mg_context316.OAUTH_LOCK.acquire(False):
                raise ValueError('Autorizzazione in corso, riprova.')
            try:
                result = _mg_context316.oauth_action(session, od, web, host)
                session['oauth']['wizard_new'] = True
                session['oauth']['history'] = history
            except (OSError, RuntimeError, _mg_context316.imaplib.IMAP4.error):
                raise ValueError('Provider OAuth non raggiungibile. Riprova e verifica il Client ID.') from None
            finally:
                _mg_context316.OAUTH_LOCK.release()
            session.pop('wizard', None)
            return result
        raise ValueError('Passaggio non valido: torna alla configurazione.')
    _mg_context316.wizard_action = wizard_action
