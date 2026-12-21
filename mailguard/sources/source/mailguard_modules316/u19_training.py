def bind(_mg_context316):
    _mg_context316.MANUAL_LIMIT = 20
    _mg_context316.MANUAL_LOCK = _mg_context316.threading.Lock()

    def institution(value):
        domain = value.rsplit('@', 1)[-1].lower().rstrip('.')
        return any((domain == x or domain.endswith('.' + x) for x in ('interno.gov.it', 'interno.it')))
    _mg_context316.institution = institution

    def manual_guard():
        if _mg_context316.maintenance() or (_mg_context316.STATE / 'update-request.json').exists():
            raise ValueError('Aggiornamento in corso')
        if not _mg_context316.memory_available():
            raise ValueError('Risorse temporaneamente non disponibili, riprovare')
    _mg_context316.manual_guard = manual_guard

    def training_folders(client, destination):
        result = []
        for row in _mg_context316.ok(client.list()):
            if not isinstance(row, bytes):
                continue
            m = _mg_context316.re.fullmatch(b'\\(([^)]*)\\) (?:(?:"(?:[^"\\\\]|\\\\.)*")|NIL) (.+)', row)
            if not m or set(m[1].upper().split()) & {b'\\NOSELECT', b'\\NONEXISTENT'}:
                continue
            raw = m[2]
            if raw.startswith(b'"') and raw.endswith(b'"'):
                raw = _mg_context316.re.sub(b'\\\\(["\\\\])', b'\\1', raw[1:-1])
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
            _mg_context316.ok(client.select('INBOX', readonly=True))
            result.insert(0, 'INBOX')
        return sorted(result, key=lambda x: (x != 'INBOX', x != destination, x.casefold(), x))
    _mg_context316.training_folders = training_folders

    def browse_headers(client, folder, page):
        total = _mg_context316.selected_count(client.select(_mg_context316.quote(folder), readonly=True))
        validity = _mg_context316.response_int(client, 'UIDVALIDITY')
        last = total - (page - 1) * _mg_context316.MANUAL_LIMIT
        if last <= 0:
            return (total, validity, [])
        first = max(1, last - _mg_context316.MANUAL_LIMIT + 1)
        rows = _mg_context316.ok(client.fetch(f'{first}:{last}', '(UID RFC822.SIZE BODY.PEEK[HEADER.FIELDS (FROM SUBJECT DATE)]<0.8192>)'))
        result = []
        uids = set()
        seqs = set()
        for part in rows:
            if isinstance(part, bytes) and part.strip() == b')':
                continue
            if not isinstance(part, tuple) or len(part) != 2 or (not all((isinstance(x, bytes) for x in part))):
                raise ValueError('Risposta IMAP non interpretabile')
            meta, raw = part
            uid = _mg_context316.re.findall(b'\\bUID\\s+(\\d+)\\b', meta)
            size = _mg_context316.re.findall(b'\\bRFC822\\.SIZE\\s+(\\d+)\\b', meta)
            seq = _mg_context316.re.match(b'^(\\d+)\\s+\\(', meta)
            if len(uid) != 1 or len(size) != 1 or (not seq):
                raise ValueError('Metadati IMAP non validi')
            u = int(uid[0])
            n = int(seq[1])
            z = int(size[0])
            if not 1 <= u <= 4294967295 or not first <= n <= last or u in uids or (n in seqs) or (len(raw) > 8192) or (z < 0) or (len(result) >= _mg_context316.MANUAL_LIMIT):
                raise ValueError('Identità IMAP non valida')
            uids.add(u)
            seqs.add(n)
            msg = _mg_context316.email.parser.BytesHeaderParser(policy=_mg_context316.email.policy.default).parsebytes(raw) if raw.endswith((b'\r\n\r\n', b'\n\n')) else {}
            result.append((n, u, z, str(msg.get('Subject', ''))[:300], str(msg.get('From', ''))[:300], str(msg.get('Date', ''))[:100]))
        return (total, validity, sorted(result, reverse=True))
    _mg_context316.browse_headers = browse_headers

    def training_page(session, query=None, message=''):
        query = query or {}
        aid = int(_mg_context316.field(query, 'id', 20, False) or '0')
        folder = _mg_context316.field(query, 'folder', 200, False)
        page_no = int(_mg_context316.field(query, 'page', 8, False) or '1')
        if not 0 <= aid <= 2 ** 63 - 1 or not 1 <= page_no <= 1000000:
            raise ValueError('Selezione non valida')
        with _mg_context316.db() as c:
            accounts = c.execute('SELECT id,label,username FROM accounts ORDER BY label,id').fetchall()
            a = c.execute('SELECT * FROM accounts WHERE id=?', (aid,)).fetchone() if aid else None
        session.pop('training_view', None)
        body = '<section><h2>Sfoglia la casella</h2><p>Legge le cartelle direttamente dal provider, anche quando il filtro è in pausa. La sola consultazione non segna come letto e non sposta messaggi. In INBOX, Segnala spam addestra e sposta esplicitamente nello spam del provider. Addestramento Bayes per casella quando è attivo il namespace dedicato; disabilitato per le caselle istituzionali.</p><form method="get" action="/training" class="filter-form"><label>Casella<select name="id" required><option value="">Seleziona</option>' + ''.join(('<option value="' + _mg_context316.e(r['id']) + '"' + (' selected' if aid == r['id'] else '') + '>' + _mg_context316.e(r['label']) + ' · ' + _mg_context316.e(r['username']) + '</option>' for r in accounts)) + '</select></label><button>Apri casella</button></form><p><a href="/operations">Esiti delle operazioni multiple</a></p>'
        if aid and (not a):
            raise ValueError('Casella non disponibile')
        if not a:
            return _mg_context316.console_page('Addestramento antispam', 'Classifica direttamente i messaggi della tua posta.', body + '</section>', message)
        _mg_context316.manual_guard()
        with _mg_context316.ACCOUNT_LEASES.hold(_mg_context316.account_key(a)):
            with _mg_context316.mailbox(a) as client:
                folders = _mg_context316.training_folders(client, a['folder'])
                folder = folder or 'INBOX'
                if folder not in folders:
                    raise ValueError('Cartella non disponibile')
                total, validity, rows = _mg_context316.browse_headers(client, folder, page_no)
        body += '<form method="get" action="/training" class="filter-form"><input type="hidden" name="id" value="' + _mg_context316.e(aid) + '"><label>Cartella<select name="folder">' + ''.join(('<option value="' + _mg_context316.e(f) + '"' + (' selected' if f == folder else '') + '>' + _mg_context316.e(f) + '</option>' for f in folders)) + '</select></label><button>Sfoglia</button></form></section><section><h2>Messaggi · ' + _mg_context316.e(folder) + '</h2><p>' + _mg_context316.e(total) + ' presenti · pagina ' + _mg_context316.e(page_no) + ' · massimo 20 per pagina</p>'
        nonce = _mg_context316.secrets.token_urlsafe(24)
        eligible = []
        restricted = _mg_context316.restricted_account(a)
        if restricted:
            body += '<p class="warning">Casella istituzionale: addestramento disabilitato; sola consultazione.</p>'
        with _mg_context316.db() as c:
            trained = {r[0]: r[1] for r in c.execute('SELECT uid,trained FROM quarantine WHERE account=? AND folder=? AND validity=? AND trained IS NOT NULL', (aid, folder, validity))}
            trained.update({r[0]: r[1] for r in c.execute('SELECT uid,classification FROM manual_learning WHERE account=? AND folder=? AND validity=?', (aid, folder, validity))})
        body += '<form method="post" action="/training">' + _mg_context316.csrf() + '<input type="hidden" name="nonce" value="' + _mg_context316.e(nonce) + '"><div class="scroll" tabindex="0" role="region" aria-label="Dati tabellari scorrevoli"><table><thead><tr><th>Seleziona</th><th>Oggetto e mittente</th><th>Data</th><th>Dimensione / esito</th></tr></thead><tbody>'
        for _, uid, size, title, sender, date in rows:
            enabled = not restricted and 0 < size <= _mg_context316.MAX_BYTES and (uid not in trained)
            if enabled:
                eligible.append(uid)
            body += '<tr><td>' + ('<label><input type="checkbox" name="item_' + str(uid) + '" value="1" aria-label="Seleziona UID ' + str(uid) + '"></label>' if enabled else '—') + '</td><td><strong>' + _mg_context316.e(title or '(Oggetto non disponibile)') + '</strong><br>' + _mg_context316.e(sender or 'Mittente non disponibile') + (' <a href="/training/preview?uid=' + str(uid) + '">Anteprima testo</a>' if 0 < size <= _mg_context316.MAX_BYTES else '') + '</td><td>' + _mg_context316.e(date) + '</td><td>' + _mg_context316.e(round(size / 1024, 1)) + ' KiB<br>' + _mg_context316.e(trained.get(uid, 'Da classificare' if enabled else 'Non addestrabile')) + '</td></tr>'
        body += '</tbody></table></div>'
        session['training_view'] = {'nonce': nonce, 'expires': _mg_context316.time.monotonic() + 900, 'account': aid, 'rev': a['rev'], 'folder': folder, 'validity': validity, 'uids': eligible, 'visible': [r[1] for r in rows], 'page': page_no}
        if eligible:
            body += '<label><input type="checkbox" name="all" value="1"> Tutti i messaggi addestrabili di questa pagina</label><label><input type="checkbox" name="confirm" value="1" required> Confermo l’azione scelta sui messaggi selezionati</label>' + _mg_context316.btn('learn-spam', 'Impara spam') + _mg_context316.btn('learn-ham', 'Impara non spam') + (_mg_context316.btn('report-spam', 'Segnala spam: impara e sposta nel provider') if folder == 'INBOX' else '')
        else:
            body += '<p>Nessun messaggio addestrabile in questa pagina.</p>'

        def nav(p, label):
            return '<a class="btn" href="/training?' + _mg_context316.e(_mg_context316.urllib.parse.urlencode({'id': aid, 'folder': folder, 'page': p})) + '">' + label + '</a>'
        body += '</form><div class="toolbar">' + (nav(page_no - 1, 'Più recenti') if page_no > 1 else '') + (nav(page_no + 1, 'Più vecchi') if total > page_no * _mg_context316.MANUAL_LIMIT else '') + '</div><p class="tiny muted">La paginazione segue la numerazione corrente IMAP; durante nuove consegne può cambiare. L’azione verifica UIDVALIDITY e UID reali. I messaggi oltre 25 MiB sono esclusi.</p></section>'
        return _mg_context316.console_page('Addestramento antispam', 'Classifica direttamente i messaggi della tua posta.', body, message)
    _mg_context316.training_page = training_page

    def training_preview(session, query):
        f = session.get('training_view')
        uid = int(_mg_context316.field(query, 'uid', 10))
        if not f or f['expires'] < _mg_context316.time.monotonic() or uid not in f['visible']:
            raise ValueError('Pagina scaduta')
        _mg_context316.manual_guard()
        with _mg_context316.db() as c:
            a = c.execute('SELECT * FROM accounts WHERE id=? AND rev=?', (f['account'], f['rev'])).fetchone()
        if not a:
            raise ValueError('Casella modificata')
        with _mg_context316.ACCOUNT_LEASES.hold(_mg_context316.account_key(a)):
            with _mg_context316.mailbox(a) as client:
                _mg_context316.ok(client.select(_mg_context316.quote(f['folder']), readonly=True))
                if _mg_context316.response_int(client, 'UIDVALIDITY') != f['validity']:
                    raise ValueError('UIDVALIDITY cambiata')
                meta = _mg_context316.ok(client.uid('FETCH', str(uid), '(UID RFC822.SIZE)'))
                _mg_context316.check_uid(meta, uid)
                sizes = [int(x) for part in meta if isinstance(part, bytes) for x in _mg_context316.re.findall(b'RFC822\\.SIZE\\s+(\\d+)', part)]
                if len(sizes) != 1 or not 0 < sizes[0] <= _mg_context316.MAX_BYTES:
                    raise ValueError('Dimensione oltre limite')
                parts = _mg_context316.ok(client.uid('FETCH', str(uid), f'(UID BODY.PEEK[]<0.{_mg_context316.MAX_BYTES + 1}>)'))
                _mg_context316.check_uid(parts, uid)
                chunks = [part[1] for part in parts if isinstance(part, tuple) and len(part) == 2 and isinstance(part[1], bytes)]
                if len(chunks) != 1 or len(chunks[0]) != sizes[0]:
                    raise ValueError('Messaggio incompleto')
            msg = _mg_context316.email.parser.BytesParser(policy=_mg_context316.email.policy.default).parsebytes(chunks[0])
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
        back = '/training?' + _mg_context316.urllib.parse.urlencode({'id': f['account'], 'folder': f['folder'], 'page': f['page']})
        body = '<section><p><a class="btn" href="' + _mg_context316.e(back) + '">Torna alla cartella</a></p><h2>' + _mg_context316.e(str(msg.get('Subject', ''))[:300] or '(Oggetto non disponibile)') + '</h2><p>' + _mg_context316.e(str(msg.get('From', ''))[:300]) + '</p><p class="muted">Solo testo semplice, massimo 4.000 caratteri. Nessun link attivo, contenuto remoto o allegato aperto; nessuna modifica al messaggio.</p><pre style="white-space:pre-wrap;overflow-wrap:anywhere;font:inherit">' + _mg_context316.e(text or 'Anteprima testuale non disponibile.') + '</pre></section>'
        return _mg_context316.console_page('Anteprima messaggio', 'Lettura temporanea in sola lettura.', body)
    _mg_context316.training_preview = training_preview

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
    _mg_context316.selected_items = selected_items

    def accounts_bulk(session, d):
        f = session.get('account_view')
        action = _mg_context316.field(d, 'action', 20)
        if not f or f['expires'] < _mg_context316.time.monotonic() or _mg_context316.field(d, 'nonce', 128) != f['nonce'] or (action not in ('pause', 'resume', 'rescan', 'scan_now')):
            raise ValueError('Pagina scaduta o azione non valida')
        ids = _mg_context316.selected_items(d, f['rows'])
        success = 0
        failed = 0
        if _mg_context316.maintenance() or (_mg_context316.STATE / 'update-request.json').exists():
            raise ValueError('Aggiornamento in corso')
        with _mg_context316.LOCK:
            for aid in ids:
                with _mg_context316.db() as c:
                    fresh = c.execute('SELECT rev FROM accounts WHERE id=?', (aid,)).fetchone()
                if not fresh or fresh[0] != f['rows'][aid]:
                    failed += 1
                    continue
                try:
                    _mg_context316.mutate({'action': [action], 'id': [str(aid)], 'confirm': ['1']})
                    success += 1
                except (ValueError, _mg_context316.sqlite3.Error):
                    failed += 1
        session.pop('account_view', None)
        return 'Azioni sulle caselle: ' + str(success) + ' completate, ' + str(failed) + ' non eseguite. Verifica gli stati delle singole caselle.'
    _mg_context316.accounts_bulk = accounts_bulk

    def manual_identity(kind, p):
        if kind == 'quarantine':
            _, aid, folder, validity, uid = p['identity']
        else:
            aid, folder, validity, uid = (p[k] for k in ('account', 'folder', 'validity', 'uid'))
        return (int(aid), folder, int(validity), int(uid))
    _mg_context316.manual_identity = manual_identity

    def manual_pending(c):
        result = {}
        for r in c.execute("SELECT batch,kind,payload,state FROM manual_tasks WHERE state IN ('In attesa','In corso') ORDER BY id"):
            try:
                result[_mg_context316.manual_identity(r['kind'], _mg_context316.json.loads(r['payload']))] = (r['batch'], r['state'])
            except (ValueError, TypeError, KeyError, IndexError):
                continue
        return result
    _mg_context316.manual_pending = manual_pending

    def manual_enqueue(kind, items, stats=None):
        _mg_context316.manual_guard()
        if kind not in ('training', 'quarantine', 'retry') or not 1 <= len(items) <= 50:
            raise ValueError('Lotto non valido')
        batch = _mg_context316.secrets.token_hex(12)
        accepted = []
        skipped = 0
        incompatible = 0
        existing = None
        with _mg_context316.db() as c:
            c.execute('BEGIN IMMEDIATE')
            _mg_context316.manual_guard()
            pending = _mg_context316.manual_pending(c)
            for item in items:
                ident = _mg_context316.manual_identity(kind, item)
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
                    if action != 'restore' and (_mg_context316.institution(a['username']) or _mg_context316.institution(a['host']) or c.execute('SELECT 1 FROM institutional_accounts WHERE account=?', (aid,)).fetchone()):
                        incompatible += 1
                        continue
                accepted.append(item)
                pending[ident] = (batch, 'In attesa')
            c.execute("DELETE FROM manual_tasks WHERE state IN ('Completato','Annullato') AND id NOT IN (SELECT id FROM manual_tasks WHERE state IN ('Completato','Annullato') ORDER BY id DESC LIMIT 500)")
            c.executemany('INSERT INTO manual_tasks(batch,kind,payload) VALUES(?,?,?)', [(batch, 'training' if kind == 'retry' else kind, _mg_context316.json.dumps(i, separators=(',', ':'))) for i in accepted])
        if stats is not None:
            stats.update(added=len(accepted), skipped=skipped, incompatible=incompatible)
        _mg_context316.WAKE.set()
        return batch if accepted else existing
    _mg_context316.manual_enqueue = manual_enqueue

    def training_submit(session, d):
        f = session.get('training_view')
        action = _mg_context316.field(d, 'action', 20)
        if not f or f['expires'] < _mg_context316.time.monotonic() or _mg_context316.field(d, 'nonce', 128) != f['nonce'] or (action not in ('learn-spam', 'learn-ham', 'report-spam')):
            raise ValueError('Pagina scaduta: riapri la casella')
        if action == 'report-spam' and f['folder'] != 'INBOX':
            raise ValueError('Segnalazione con spostamento disponibile soltanto da INBOX')
        ids = _mg_context316.selected_items(d, f['uids'])
        with _mg_context316.db() as c:
            if not c.execute('SELECT 1 FROM accounts WHERE id=? AND rev=?', (f['account'], f['rev'])).fetchone():
                raise ValueError('Casella modificata: riapri la pagina')
        batch = _mg_context316.manual_enqueue('training', [dict(account=f['account'], rev=f['rev'], folder=f['folder'], validity=f['validity'], uid=uid, action=action) for uid in ids])
        session.pop('training_view', None)
        return batch
    _mg_context316.training_submit = training_submit

    def learn_local(raw, classification):
        if classification not in ('spam', 'ham'):
            raise ValueError('Classificazione non valida')
        with _mg_context316.ENGINE_GATE.learn():
            with _mg_context316.SCORE_CACHE_LOCK:
                _mg_context316.SCORE_CACHE.clear()
            with _mg_context316.db() as c:
                c.execute("UPDATE engine_settings SET value=CAST(CAST(value AS INTEGER)+1 AS TEXT) WHERE key='score_epoch_v290'")
                c.execute('DELETE FROM score_cache_v290')
            result = _mg_context316.rspamd_request('controller', '/learnspam' if classification == 'spam' else '/learnham', raw)
            if result.get('success') is not True:
                raise ValueError('Rspamd non ha confermato l’apprendimento')
            return 1
    _mg_context316.learn_local = learn_local

    @_mg_context316.serialized_account(lambda p, *args, **kwargs: p['account'], background=False)
    def train_and_report(p):
        _mg_context316.manual_guard()
        if p['folder'] != 'INBOX':
            raise ValueError('Segnalazione disponibile solo da INBOX')
        with _mg_context316.LOCK:
            with _mg_context316.db() as c:
                a = c.execute('SELECT * FROM accounts WHERE id=? AND rev=?', (p['account'], p['rev'])).fetchone()
                if not a or _mg_context316.restricted_account(a) or _mg_context316.move_blocked(c, p['account']):
                    raise ValueError('Casella non autorizzata o operazione incerta')
                if c.execute('SELECT 1 FROM restore_exceptions WHERE account=? AND validity=? AND uid=?', (p['account'], p['validity'], p['uid'])).fetchone():
                    raise ValueError('Messaggio protetto come non spam')
            with _mg_context316.mailbox(a) as client:
                if b'MOVE' not in b' '.join(_mg_context316.ok(client.capability())).upper().split():
                    raise ValueError('MOVE non supportato')
                _mg_context316.verify_junk(client, a)
            _mg_context316.train_one(dict(p, action='learn-spam'))
            with _mg_context316.db() as c:
                row = c.execute('SELECT id FROM quarantine WHERE account=? AND folder=? AND validity=? AND uid=?', (p['account'], p['folder'], p['validity'], p['uid'])).fetchone()
                if not row:
                    c.execute("INSERT INTO quarantine(account,folder,validity,uid,state,trained) VALUES(?,?,?,?,'INBOX','spam')", (p['account'], p['folder'], p['validity'], p['uid']))
                    ident = c.execute('SELECT last_insert_rowid()').fetchone()[0]
                else:
                    ident = row[0]
            return _mg_context316.move_selected_spam(ident) + ' Addestramento spam registrato.'
    _mg_context316.train_and_report = train_and_report

    @_mg_context316.serialized_account(lambda p, *args, **kwargs: p['account'], background=False)
    def train_one(p):
        _mg_context316.manual_guard()
        aid = p['account']
        folder = p['folder']
        validity = p['validity']
        uid = p['uid']
        classification = {'learn-spam': 'spam', 'learn-ham': 'ham'}[p['action']]
        with _mg_context316.LOCK:
            with _mg_context316.db() as c:
                a = c.execute('SELECT * FROM accounts WHERE id=? AND rev=?', (aid, p['rev'])).fetchone()
                if not a or _mg_context316.restricted_account(a):
                    raise ValueError('Casella cambiata')
                previous = c.execute('SELECT classification FROM manual_learning WHERE account=? AND folder=? AND validity=? AND uid=?', (aid, folder, validity, uid)).fetchone() or c.execute('SELECT trained FROM quarantine WHERE account=? AND folder=? AND validity=? AND uid=? AND trained IS NOT NULL', (aid, folder, validity, uid)).fetchone()
                if previous:
                    if previous[0] != classification:
                        raise ValueError('Classificazione precedente diversa; nessuna modifica')
                    return 'Già classificato; ignorato'
        with _mg_context316.mailbox(a) as client:
            _mg_context316.ok(client.select(_mg_context316.quote(folder), readonly=True))
            if _mg_context316.response_int(client, 'UIDVALIDITY') != validity:
                raise ValueError('UIDVALIDITY cambiata')
            meta = _mg_context316.ok(client.uid('FETCH', str(uid), '(UID RFC822.SIZE)'))
            _mg_context316.check_uid(meta, uid)
            sizes = [int(x) for part in meta if isinstance(part, bytes) for x in _mg_context316.re.findall(b'RFC822\\.SIZE\\s+(\\d+)', part)]
            if len(sizes) != 1 or not 0 < sizes[0] <= _mg_context316.MAX_BYTES:
                raise ValueError('Dimensione non valida o oltre limite')
            parts = _mg_context316.ok(client.uid('FETCH', str(uid), f'(UID BODY.PEEK[]<0.{_mg_context316.MAX_BYTES + 1}>)'))
            _mg_context316.check_uid(parts, uid)
            chunks = [part[1] for part in parts if isinstance(part, tuple) and len(part) == 2 and isinstance(part[1], bytes)]
            if len(chunks) != 1 or len(chunks[0]) != sizes[0]:
                raise ValueError('Messaggio incompleto')
            raw = _mg_context316.clean_headers(chunks[0])
        with _mg_context316.LOCK:
            _mg_context316.manual_guard()
            with _mg_context316.db() as c:
                fresh = c.execute('SELECT * FROM accounts WHERE id=? AND rev=?', (aid, p['rev'])).fetchone()
                if not fresh or _mg_context316.restricted_account(fresh):
                    raise ValueError('Casella cambiata')
                if p.get('quarantine_id') is not None:
                    sample = c.execute('SELECT * FROM quarantine WHERE id=?', (p['quarantine_id'],)).fetchone()
                    if not sample or [sample[k] for k in ('account', 'folder', 'validity', 'uid')] != [aid, folder, validity, uid] or sample['state'] not in ('Disponibile', 'INBOX') or sample['trained']:
                        raise ValueError('Messaggio cambiato')
            learned = _mg_context316.record_learning(fresh, folder, validity, uid, raw, classification)
            if folder == 'INBOX':
                with _mg_context316.db() as c:
                    _mg_context316.remember_sample(c, aid, folder, validity, uid, None, raw, 'INBOX')
                    c.execute('UPDATE quarantine SET trained=COALESCE(trained,?) WHERE account=? AND folder=? AND validity=? AND uid=?', (classification, aid, folder, validity, uid))
            return 'Già classificato da altra cartella' if learned is None else 'Apprendimento registrato; nessuno spostamento' if learned else 'Motore: messaggio esaminato, nessun nuovo token; nessuno spostamento'
    _mg_context316.train_one = train_one

    def record_learning(a, folder, validity, uid, raw, classification):
        _mg_context316.MANUAL_MUTATION.set(True)
        with _mg_context316.LOCK:
            return _mg_context316.record_learning_locked(a, folder, validity, uid, raw, classification)
    _mg_context316.record_learning = record_learning

    def protect_ham_feedback(c, a, folder, validity, uid, raw):
        _mg_context316.protect_exact(c, a, raw)
        if folder.upper() == 'INBOX':
            c.execute('INSERT OR IGNORE INTO restore_exceptions VALUES(?,?,?)', (a['id'], validity, uid))
    _mg_context316.protect_ham_feedback = protect_ham_feedback

    def learning_uncertain(c, aid, fingerprint, folder, validity, uid):
        return bool(c.execute('SELECT 1 FROM professional_learn_uncertain WHERE fingerprint=? OR (account=? AND folder=? AND validity=? AND uid=?) LIMIT 1', (fingerprint, aid, folder, validity, uid)).fetchone())
    _mg_context316.learning_uncertain = learning_uncertain

    def record_learning_locked(a, folder, validity, uid, raw, classification):
        if classification not in ('spam', 'ham'):
            raise ValueError('Classificazione non valida')
        if _mg_context316.restricted_account(a):
            raise ValueError('Addestramento istituzionale sospeso: richiede un database Bayes separato')
        aid = a['id']
        legacy_fp = _mg_context316.hmac.new(_mg_context316.KEY.read_bytes().strip(), raw, _mg_context316.hashlib.sha256).hexdigest()
        isolated = _mg_context316.bayes_isolated()
        fingerprint = _mg_context316.hmac.new(bytes.fromhex(_mg_context316.campaign_identity(a)), raw, _mg_context316.hashlib.sha256).hexdigest() if isolated else legacy_fp
        with _mg_context316.db() as c:
            if classification == 'spam' and _mg_context316.exact_protected(c, a, raw):
                raise ValueError('Messaggio protetto: usa la correzione esplicita di apprendimento')
            if c.execute('SELECT 1 FROM learn_intent li WHERE (li.account=? AND NOT EXISTS (SELECT 1 FROM professional_learn_uncertain u WHERE u.account=li.account AND u.fingerprint=li.fingerprint)) OR li.fingerprint=? OR li.fingerprint=? LIMIT 1', (aid, fingerprint, legacy_fp)).fetchone() or _mg_context316.learning_uncertain(c, aid, fingerprint, folder, validity, uid) or _mg_context316.learning_uncertain(c, aid, legacy_fp, folder, validity, uid):
                raise ValueError('Apprendimento precedente incerto: verifica Diagnostica; nessuna ripetizione automatica')
            identity = c.execute('SELECT classification FROM manual_learning WHERE account=? AND folder=? AND validity=? AND uid=?', (aid, folder, validity, uid)).fetchone()
            if identity:
                if identity[0] != classification:
                    raise ValueError('Classificazione precedente diversa; nessuna modifica')
                if classification == 'ham':
                    _mg_context316.protect_ham_feedback(c, a, folder, validity, uid, raw)
                return None
            if c.execute('SELECT 1 FROM manual_learning WHERE fingerprint=? AND classification!=? LIMIT 1', (fingerprint, classification)).fetchone():
                raise ValueError('Messaggio già classificato diversamente; verifica la scelta')
            previous = c.execute('SELECT classification FROM manual_learning WHERE fingerprint=? LIMIT 1', (fingerprint,)).fetchone()
            legacy = c.execute('SELECT trained FROM quarantine WHERE account=? AND folder=? AND validity=? AND uid=? AND trained IS NOT NULL', (aid, folder, validity, uid)).fetchone()
        if previous and previous[0] != classification or (legacy and legacy[0] != classification):
            raise ValueError('Messaggio già classificato diversamente; verifica la scelta')
        learned = None
        if not previous and (not legacy):
            with _mg_context316.db() as c:
                if c.execute('SELECT 1 FROM learn_intent WHERE fingerprint=? OR (account=? AND (fingerprint=? OR (folder=? AND validity=? AND uid=?)))', (fingerprint, aid, legacy_fp, folder, validity, uid)).fetchone():
                    raise ValueError('Apprendimento precedente incerto: nessuna ripetizione automatica')
                c.execute('INSERT INTO learn_intent VALUES(?,?,?,?,?,?,?)', (fingerprint, aid, folder, validity, uid, classification, int(_mg_context316.time.time())))
                if classification == 'ham':
                    _mg_context316.protect_ham_feedback(c, a, folder, validity, uid, raw)
            with _mg_context316.bayes_context(a):
                learned = _mg_context316.learn_local(raw, classification)
        try:
            campaign = _mg_context316.campaign_sketch(raw, a)
        except (ValueError, TypeError, OSError, LookupError):
            campaign = None
        with _mg_context316.db() as c:
            _mg_context316.campaign_record(c, a, campaign, classification)
            _mg_context316.feedback_record(c, a, raw, classification)
            c.execute('INSERT INTO manual_learning(account,folder,validity,uid,classification,fingerprint) VALUES(?,?,?,?,?,?)', (aid, folder, validity, uid, classification, fingerprint))
            c.execute('UPDATE quarantine SET trained=? WHERE account=? AND folder=? AND validity=? AND uid=? AND trained IS NULL', (classification, aid, folder, validity, uid))
            if classification == 'ham':
                _mg_context316.protect_ham_feedback(c, a, folder, validity, uid, raw)
            c.execute('DELETE FROM learn_intent WHERE fingerprint=?', (fingerprint,))
            _mg_context316.event(c, aid, uid, None, 'Addestramento manuale: ' + classification)
        return learned
    _mg_context316.record_learning_locked = record_learning_locked

    def quarantine_bulk(session, d):
        f = session.get('quarantine_view')
        action = _mg_context316.field(d, 'action', 20)
        if not f or f['expires'] < _mg_context316.time.monotonic() or _mg_context316.field(d, 'nonce', 128) != f['nonce'] or (action not in ('restore', 'restore-ham', 'learn-spam', 'learn-ham', 'move-spam', 'report-spam')):
            raise ValueError('Pagina scaduta: riapri la quarantena')
        ids = _mg_context316.selected_items(d, f['rows'])
        items = []
        with _mg_context316.db() as c:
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
        batch = _mg_context316.manual_enqueue('quarantine', items, stats)
        session['quarantine_notice'] = str(stats['added']) + ' messaggi accodati; ' + str(stats['skipped']) + ' già in coda (non duplicati); ' + str(stats['incompatible']) + ' non compatibili con l’azione.' + (' Lotto ' + batch[:8] + '.' if batch else '')
        session.pop('quarantine_view', None)
        return batch
    _mg_context316.quarantine_bulk = quarantine_bulk

    @_mg_context316.serialized_account(lambda p, *args, **kwargs: p['identity'][1], background=False)
    def quarantine_task(p):
        ident, aid, folder, validity, uid = p['identity']
        action = p['action']
        if action in ('learn-spam', 'learn-ham'):
            with _mg_context316.LOCK.shared(), _mg_context316.db() as c:
                q = c.execute('SELECT * FROM quarantine WHERE id=?', (ident,)).fetchone()
                a = c.execute('SELECT * FROM accounts WHERE id=?', (aid,)).fetchone()
                if not q or [q[k] for k in ('id', 'account', 'folder', 'validity', 'uid')] != p['identity'] or q['state'] not in ('Disponibile', 'INBOX') or q['trained']:
                    raise ValueError('Messaggio cambiato')
                if not a or [a[k] for k in ('host', 'username', 'auth', 'folder')] != p['account_identity']:
                    raise ValueError('Configurazione casella cambiata')
                if _mg_context316.restricted_account(a):
                    raise ValueError('Training istituzionale sospeso: usa Solo ripristino')
                revision = a['rev']
            return _mg_context316.train_one(dict(account=aid, rev=revision, folder=folder, validity=validity, uid=uid, action=action, quarantine_id=ident))
        with _mg_context316.LOCK.shared() if action in ('move-spam', 'restore') else _mg_context316.LOCK:
            with _mg_context316.db() as c:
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
            return _mg_context316.quarantine_action({'action': [action], 'id': [str(ident)], 'confirm': ['1']})
    _mg_context316.quarantine_task = quarantine_task

    def manual_paused(c):
        row = c.execute("SELECT value FROM engine_settings WHERE key='manual_paused_v317'").fetchone()
        return bool(row and row[0] == '1')
    _mg_context316.manual_paused = manual_paused

    def manual_step():
        if not _mg_context316.MANUAL_LOCK.acquire(False):
            return False
        try:
            if _mg_context316.maintenance() or (_mg_context316.STATE / 'update-request.json').exists() or (not _mg_context316.memory_available()):
                return False
            with _mg_context316.db() as c:
                if _mg_context316.manual_paused(c):
                    return False
                rows = c.execute("SELECT * FROM manual_tasks WHERE state='In attesa' AND NOT EXISTS(SELECT 1 FROM manual_retry_v315 r WHERE r.task=manual_tasks.id AND r.next_try>?) ORDER BY id LIMIT 50", (int(_mg_context316.time.time()),)).fetchall()
            for row in rows:
                try:
                    p = _mg_context316.json.loads(row['payload'])
                    aid = int(p['identity'][1] if row['kind'] == 'quarantine' else p['account'])
                    if aid <= 0:
                        raise ValueError('Identità non valida')
                except (ValueError, TypeError, KeyError, IndexError):
                    with _mg_context316.LOCK.shared(), _mg_context316.db() as c:
                        c.execute("UPDATE manual_tasks SET state='Da verificare',result='Identità operazione non valida' WHERE id=? AND state='In attesa'", (row['id'],))
                    continue
                lease = _mg_context316.ACCOUNT_LEASES.hold(_mg_context316.account_key(aid))
                try:
                    lease.__enter__()
                except _mg_context316.AccountBusy:
                    continue
                try:
                    with _mg_context316.LOCK.shared(), _mg_context316.db() as c:
                        c.execute('BEGIN IMMEDIATE')
                        if _mg_context316.manual_paused(c) or _mg_context316.maintenance() or (_mg_context316.STATE / 'update-request.json').exists():
                            return False
                        if c.execute("UPDATE manual_tasks SET state='In corso' WHERE id=? AND state='In attesa'", (row['id'],)).rowcount != 1:
                            continue
                    started = _mg_context316.time.monotonic()
                    marker = _mg_context316.MANUAL_MUTATION.set(not (row['kind'] in ('quarantine', 'training') and p.get('action') in ('learn-spam', 'learn-ham')))
                    restore_id = p['identity'][0] if row['kind'] == 'quarantine' and p.get('action') in ('restore', 'restore-ham') and type(p['identity'][0]) is int and p['identity'][0] > 0 else 0
                    restore_marker = _mg_context316.MANUAL_RESTORE_ID_V317.set(restore_id)
                    pool_marker = _mg_context316.MANUAL_POOL.set(not _mg_context316.MANUAL_MUTATION.get() or bool(restore_id))
                    retry_kind = None
                    try:
                        result = _mg_context316.retry_one(p) if row['kind'] == 'retry' or (row['kind'] == 'training' and p.get('action') == 'retry') else (_mg_context316.train_and_report(p) if p.get('action') == 'report-spam' else _mg_context316.train_one(p)) if row['kind'] == 'training' else _mg_context316.quarantine_task(p)
                        state = 'Completato'
                    except Exception as exc:
                        state = 'Da verificare'
                        reason = _mg_context316.recovery_kind(exc)
                        safe_messages = {'Messaggio non disponibile', 'Messaggio già classificato: per recuperarlo usa Solo ripristino', 'Apprendimento precedente incerto: verifica Diagnostica; nessuna ripetizione automatica', 'Apprendimento precedente incerto: nessuna ripetizione automatica', 'Rspamd non ha confermato l’apprendimento', 'Classificazione precedente diversa; nessuna modifica', 'Casella cambiata', 'Messaggio cambiato', 'Configurazione casella cambiata', 'UIDVALIDITY cambiata', 'Identità della cartella cambiata: recuperare dal client di posta', 'Messaggio incompleto', 'Dimensione non valida o oltre limite', 'Esiste uno spostamento incerto nella casella; verifica dal client'}
                        safe_messages.update({'Messaggio non identificabile','Dimensione messaggio non verificabile','Dimensione FETCH diversa da RFC822.SIZE','UID FETCH incoerente','Offset FETCH incoerente','Identità o contenuto non confermati','Messaggio troppo grande per addestramento: usa il solo ripristino','Messaggio senza separatore MIME','Metadati IMAP mancanti','Metadati IMAP non validi','MOVE non supportato','Spostamento precedente da verificare in Diagnostica','Risorse temporaneamente non disponibili, riprovare','Risposta IMAP oltre limite','La cartella spam configurata è cambiata','Aggiornamento in corso'})
                        label = reason[0] if reason else str(exc) if isinstance(exc, ValueError) and str(exc) in safe_messages else type(exc).__name__
                        result = 'Operazione non completata (' + label + '); verifica stato e identità. Nessuna ripetizione di azioni incerte.'
                        if not _mg_context316.MANUAL_MUTATION.get() and reason and (reason[0] in ('DNS temporaneamente indisponibile', 'DNS: nome non risolto', 'Connessione IMAP interrotta o timeout', 'Rete o server IMAP indisponibile', 'OAuth temporaneamente indisponibile')):
                            retry_kind = reason
                    finally:
                        _mg_context316.MANUAL_POOL.reset(pool_marker)
                        _mg_context316.MANUAL_RESTORE_ID_V317.reset(restore_marker)
                        _mg_context316.MANUAL_MUTATION.reset(marker)
                    _mg_context316.perf_add(manual_count=1, manual_seconds=_mg_context316.time.monotonic() - started)
                    _mg_context316.LOG.info('Coda manuale: task=%s stato=%s durata=%.2fs', row['id'], state, _mg_context316.time.monotonic()-started)
                    with _mg_context316.LOCK.shared(), _mg_context316.db() as c:
                        if retry_kind:
                            old = c.execute('SELECT attempts FROM manual_retry_v315 WHERE task=?', (row['id'],)).fetchone()
                            attempts = (old[0] if old else 0) + 1
                            if attempts <= 5:
                                delay = min(retry_kind[2], retry_kind[1] * 2 ** (attempts - 1))
                                state = 'In attesa'
                                result = f'Preflight {retry_kind[0]}: nuovo tentativo {attempts}/5 fra {delay} s. Nessun apprendimento eseguito.'
                                c.execute('INSERT OR REPLACE INTO manual_retry_v315 VALUES(?,?,?)', (row['id'], attempts, int(_mg_context316.time.time()) + delay))
                        if state != 'In attesa':
                            c.execute('DELETE FROM manual_retry_v315 WHERE task=?', (row['id'],))
                        c.execute('UPDATE manual_tasks SET state=?,result=? WHERE id=?', (state, result, row['id']))
                    return True
                finally:
                    lease.__exit__(None, None, None)
            return False
        finally:
            _mg_context316.MANUAL_LOCK.release()
    _mg_context316.manual_step = manual_step
