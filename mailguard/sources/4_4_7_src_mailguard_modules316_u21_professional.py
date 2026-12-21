def bind(_mg_context316):
    _mg_context316.PROFESSIONAL_ROUTES = {'/professional', '/policies', '/threats', '/reports', '/reports.csv', '/maintenance', '/notifications', '/analyzer', '/antivirus'}
    _mg_context316.MAX_EML = 256 * 1024
    _mg_context316.CONSOLE_ROUTES.update({'Security Center Professional': '/professional', 'Politiche per casella': '/policies', 'Threat Intelligence': '/threats', 'Report e statistiche': '/reports', 'Manutenzione e salute': '/maintenance', 'Centro notifiche': '/notifications', 'Analizzatore EML': '/analyzer'})
    _mg_context316.CSS += '\n.pro-grid{display:grid;grid-template-columns:repeat(auto-fit,minmax(min(240px,100%),1fr));gap:14px}.pro-tile{display:flex;flex-direction:column;gap:6px;border:1px solid var(--line);border-radius:12px;background:white;padding:18px;text-decoration:none;color:var(--ink)}.pro-tile strong{font-size:18px;color:#075d75}.pro-tile:hover{border-color:#087b78;box-shadow:0 2px 6px #123c6110}.pro-tile span{color:var(--muted);font-size:14px}.pro-kicker{font-size:12px;letter-spacing:1px;font-weight:700;color:#08665f;text-transform:uppercase}.pro-table th,.pro-table td{white-space:normal;overflow-wrap:anywhere;vertical-align:top}.pro-form{display:grid;gap:12px;max-width:760px}.pro-form label{margin:0}.pro-form input[type=checkbox]{width:auto;margin-right:8px}.pro-form .check{display:flex;align-items:flex-start;gap:6px}.pro-form .check input{margin-top:5px}.pro-form button{justify-self:start;min-height:44px}.pro-notice{border-left:4px solid #b7791f;background:#fff6e2;padding:12px 16px;border-radius:6px;margin:10px 0}.pro-good{border-color:#16704f;background:#e8f5ed}.pro-actions{display:flex;flex-wrap:wrap;gap:8px;align-items:center}.pro-actions form{margin:0}.pro-actions button{margin:0}.pro-value{font-variant-numeric:tabular-nums;font-weight:700;font-size:23px}.pro-help{color:var(--muted);font-size:13px}.pro-page{max-width:100%;overflow-wrap:anywhere}.pro-page input,.pro-page select{max-width:100%}.pro-list{padding-left:22px}.pro-list li{margin:6px 0}.pro-form textarea{min-height:120px}.pro-grid .pro-tile:focus-visible{outline:3px solid #a86a09;outline-offset:3px}@media(max-width:600px){.pro-form button{width:100%;justify-self:stretch}.pro-actions .btn{flex:1}.pro-actions form{width:100%}.pro-actions form button{width:100%}.pro-tile{padding:14px}.pro-grid{gap:10px}}\n'

    def safe_aid(d):
        v = d.get('id', [''])[0]
        return int(v) if _mg_context316.re.fullmatch('[0-9]{1,18}', v) and int(v) > 0 else None
    _mg_context316.safe_aid = safe_aid

    def retention_limit(c):
        row = c.execute("SELECT value FROM engine_settings WHERE key='professional_retention'").fetchone()
        try:
            return max(2000, min(100000, int(row[0]))) if row else 10000
        except (ValueError, TypeError):
            return 10000
    _mg_context316.retention_limit = retention_limit

    def admin_event(c, operation, aid=None):
        if not _mg_context316.re.fullmatch('[a-z0-9_-]{1,64}', operation):
            raise ValueError('Evento non valido')
        c.execute('INSERT INTO professional_audit(operation,account) VALUES(?,?)', (operation, aid))
        c.execute('DELETE FROM professional_audit WHERE id <= (SELECT COALESCE(MAX(id),0)-? FROM professional_audit)', (_mg_context316.retention_limit(c),))
    _mg_context316.admin_event = admin_event

    def professional_maintenance():
        with _mg_context316.db() as c:
            c.execute('DELETE FROM professional_scan WHERE NOT EXISTS(SELECT 1 FROM accounts a WHERE a.id=professional_scan.account AND a.rev=professional_scan.rev)')
            c.execute('DELETE FROM professional_lists WHERE expires<?', (int(_mg_context316.time.time()) - 30 * 86400,))
            c.execute('DELETE FROM auth_attempts_v310 WHERE created<?', (int(_mg_context316.time.time()) - 60,))
            c.execute('DELETE FROM ai_move_budget_v443 WHERE day<? OR NOT EXISTS(SELECT 1 FROM accounts WHERE id=ai_move_budget_v443.account)',(int(_mg_context316.time.time())//86400-2,))
            day=int(_mg_context316.time.time())//86400
            # Retention applies even when native protection is disabled.
            c.execute('DELETE FROM learning_history_v447 WHERE day<? OR day>?',(day-29,day))
            n = _mg_context316.retention_limit(c)
            for table in ('events', 'professional_audit'):
                c.execute('DELETE FROM ' + table + ' WHERE id <= (SELECT COALESCE(MAX(id),0)-? FROM ' + table + ')', (n,))
    _mg_context316.professional_maintenance = professional_maintenance

    def professional_policy(c, aid):
        row = c.execute('SELECT phishing,malware,require_av,resume_restore FROM professional_policy WHERE account=?', (aid,)).fetchone()
        result = dict(row) if row else {'phishing': None, 'malware': 0, 'require_av': 0, 'resume_restore': 0}
        result['trust_off'] = bool(c.execute('SELECT 1 FROM whitelist_av_off_v310 WHERE account=?', (aid,)).fetchone())
        return result
    _mg_context316.professional_policy = professional_policy

    # Atomic reservation in the same DB transaction as the durable MOVE
    # intent. Count attempts, not successes: an uncertain move cannot release
    # capacity. No effect on ordinary Rspamd/explicit malware/blacklist actions.
    _mg_context316.AI_DAILY_LIMIT_V443=25
    def ai_move_capacity_v443(c,aid):
        day=int(_mg_context316.time.time())//86400
        row=c.execute('SELECT attempts FROM ai_move_budget_v443 WHERE account=? AND day=?',(aid,day)).fetchone()
        return max(0,_mg_context316.AI_DAILY_LIMIT_V443-(row[0] if row else 0))
    _mg_context316.ai_move_capacity_v443=ai_move_capacity_v443

    def reserve_ai_move_v443(c,a):
        if not c.in_transaction or not a['enabled'] or not a['active'] or not _mg_context316.ai_autonomous_v442(c):return False
        if _mg_context316.local_policy(c,a['id'])['mode'] not in ('observe','adaptive'):return False
        if _mg_context316.institution(a['username']) or _mg_context316.institution(a['host']) or c.execute('SELECT 1 FROM institutional_accounts WHERE account=?',(a['id'],)).fetchone():return False
        day=int(_mg_context316.time.time())//86400
        if _mg_context316.ai_move_capacity_v443(c,a['id'])<=0:return False
        c.execute('INSERT INTO ai_move_budget_v443 VALUES(?,?,1) ON CONFLICT(account,day) DO UPDATE SET attempts=attempts+1',(a['id'],day))
        return True
    _mg_context316.reserve_ai_move_v443=reserve_ai_move_v443

    def policy_decision(a, score, details, policy, protected=False):
        # A restored false positive never overrides an authorized confirmed malware action.
        if not isinstance(details, dict) or details.get('engine') != 'rspamd' or isinstance(score, bool) or (not isinstance(score, (int, float))) or (not _mg_context316.math.isfinite(score)):
            return (False, 'Analisi non confermata')
        if not isinstance(details.get('signals', []),(list,tuple,set)) or not isinstance(details.get('symbols', []),(list,tuple,set)) or any(not isinstance(x,str) for x in details.get('signals', [])) or any(not isinstance(x,str) for x in details.get('symbols', [])):
            return (False, 'Analisi non confermata')
        signals = set(details.get('signals', []))
        symbols = set(details.get('symbols', []))
        if policy['malware'] and details.get('antivirus') == 'found' and ('CLAMAV_FOUND' in signals):
            return (True, 'Malware confermato da antivirus')
        if 'EXPLICIT_BLOCK' in signals and 'INCOMPLETE' not in signals and (not policy['require_av'] or details.get('antivirus')=='clean'):
            return (True,'Blacklist operativa')
        if protected:
            # Keep the existing protection for ordinary spam; explicit phishing policy may override it.
            phishing = any(k.startswith('PHISHING') for k in symbols) or ('HTML_PASSWORD' in signals and bool(signals & {'LINK_MISMATCH','LOOKALIKE_PROTECTED','DECEPTIVE_SUBDOMAIN','QR_RISK'}))
            if not ('INCOMPLETE' not in signals and policy['phishing'] is not None and phishing and score >= float(policy['phishing']) and (not policy['require_av'] or details.get('antivirus') == 'clean')):
                return (False, 'Falso positivo protetto')
        if 'INCOMPLETE' in signals:
            return (False, 'Analisi locale incompleta: nessun MOVE automatico')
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
        learned=details.get('learned_campaign')
        # A learned move requires independent Rspamd support plus near-neighbour
        # evidence, never bypasses ham/whitelist, incomplete/AV or restore guards.
        if (not protected and details.get('mode')=='adaptive' and isinstance(learned,dict)
                and all(type(learned.get(k)) is int for k in ('neighbors','ham_examples','spam_examples'))
                and 3<=learned['neighbors']<=1000 and 10<=learned['ham_examples']<=1000 and 10<=learned['spam_examples']<=1000
                and details.get('antivirus') in ('clean','disabled')
                and not signals & {'INCOMPLETE','EXPLICIT_TRUST','LOCAL_TRUST','SENDER_PRIOR_HAM','CLAMAV_ERROR','CLAMAV_HEURISTIC','CLAMAV_FOUND'}
                and not symbols & {'BAYES_HAM','FUZZY_WHITE'}
                and (symbols & {'BAYES_SPAM','FUZZY_DENIED'} or any(k.startswith('PHISHING') for k in symbols))
                and type(details.get('base')) in (int,float) and _mg_context316.math.isfinite(details['base'])
                and details['base']>=max(2.0,float(a['threshold'])-2.0)
                and score>=max(2.0,threshold-2.0)
                and type(learned.get('valid_until')) is int and int(_mg_context316.time.time())<learned['valid_until']):
            return (True,'AI addestrata: campagna spam confermata da esempi e Rspamd')
        return (False, 'Sotto soglia di politica')
    _mg_context316.policy_decision = policy_decision

    def content_fingerprint(a, raw):
        if not raw or len(raw) > _mg_context316.MAX_BYTES:
            return None
        try:
            return _mg_context316.hmac.new(bytes.fromhex(_mg_context316.campaign_identity(a)), b'protected-v300\x00' + _mg_context316.clean_headers(raw), _mg_context316.hashlib.sha256).hexdigest()
        except (ValueError, OSError, TypeError):
            return None
    _mg_context316.content_fingerprint = content_fingerprint

    def protect_exact(c, a, raw):
        fp = _mg_context316.content_fingerprint(a, raw)
        if not fp:
            return False
        c.execute('INSERT OR IGNORE INTO professional_protected VALUES(?,?,?)', (a['id'], fp, int(_mg_context316.time.time())))
        return True
    _mg_context316.protect_exact = protect_exact

    def exact_protected(c, a, raw):
        if not c.execute('SELECT 1 FROM professional_protected WHERE account=? LIMIT 1', (a['id'],)).fetchone():
            return False
        fp = _mg_context316.content_fingerprint(a, raw)
        return bool(fp and c.execute('SELECT 1 FROM professional_protected WHERE account=? AND fingerprint=?', (a['id'], fp)).fetchone())
    _mg_context316.exact_protected = exact_protected

    def temporary_rules_present(aid):
        try:
            with _mg_context316.db() as c:
                return bool(c.execute('SELECT 1 FROM professional_lists WHERE account=? AND expires>? LIMIT 1', (aid, int(_mg_context316.time.time()))).fetchone())
        except _mg_context316.sqlite3.Error:
            return True
    _mg_context316.temporary_rules_present = temporary_rules_present

    def fetch_full_verified(client, uid, size=None):
        if size is None:
            size = _mg_context316.message_size(client, uid, {})
        if not 0 < size <= _mg_context316.MAX_BYTES:
            raise ValueError('Messaggio oltre limite analisi completa')
        parts = _mg_context316.ok(client.uid('FETCH', str(uid), f'(UID BODY.PEEK[]<0.{_mg_context316.MAX_BYTES + 1}>)'))
        _mg_context316.check_uid(parts, uid)
        chunks = [x[1] for x in parts if isinstance(x, tuple) and len(x) == 2 and isinstance(x[1], bytes)]
        if len(chunks) != 1 or len(chunks[0]) != size:
            raise ValueError('Identità o contenuto non confermati')
        return chunks[0]
    _mg_context316.fetch_full_verified = fetch_full_verified

    @_mg_context316.serialized_account(lambda ident, *args, **kwargs: _mg_context316.quarantine_account(ident), background=False)
    def correct_learning(ident, classification, identity=None, revision=None):
        """Explicit supervised reclassification. Never edit Redis token counts directly."""
        _mg_context316.manual_guard()
        if classification not in ('ham', 'spam'):
            raise ValueError('Classe non valida')
        if not _mg_context316.bayes_isolated():
            raise ValueError('Correzione disponibile solo con Bayes per casella attivo')
        with _mg_context316.LOCK:
            with _mg_context316.db() as c:
                q = c.execute('SELECT * FROM quarantine WHERE id=?', (ident,)).fetchone()
                if not q or q['state'] not in ('INBOX', 'Disponibile') or q['trained'] not in ('ham', 'spam') or (q['trained'] == classification):
                    raise ValueError('Classificazione precedente non disponibile')
                a = c.execute('SELECT * FROM accounts WHERE id=?', (q['account'],)).fetchone()
                if not a or _mg_context316.restricted_account(a) or _mg_context316.move_blocked(c, a['id']):
                    raise ValueError('Casella non autorizzata o esito incerto')
                if identity is not None and (not _mg_context316.hmac.compare_digest(identity, _mg_context316.quarantine_identity(q))):
                    raise ValueError('Identità cambiata')
                if revision is not None and revision != str(a['rev']):
                    raise ValueError('Casella modificata')
                if c.execute('SELECT 1 FROM learn_intent li WHERE li.account=? AND NOT EXISTS (SELECT 1 FROM professional_learn_uncertain u WHERE u.account=li.account AND u.fingerprint=li.fingerprint)', (a['id'],)).fetchone():
                    raise ValueError('Apprendimento incerto da verificare')
            with _mg_context316.mailbox(a) as client:
                _mg_context316.ok(client.select(_mg_context316.quote(q['folder']), readonly=True))
                if _mg_context316.response_int(client, 'UIDVALIDITY') != q['validity']:
                    raise ValueError('UIDVALIDITY cambiata')
                raw = _mg_context316.clean_headers(_mg_context316.fetch_full_verified(client, q['uid']))
            fp = _mg_context316.hmac.new(bytes.fromhex(_mg_context316.campaign_identity(a)), raw, _mg_context316.hashlib.sha256).hexdigest()
            with _mg_context316.db() as c:
                previous = c.execute('SELECT * FROM manual_learning WHERE account=? AND fingerprint=?', (a['id'], fp)).fetchall()
                if not previous or any((r['classification'] != q['trained'] for r in previous)):
                    raise ValueError('Modello precedente non attribuibile con certezza al namespace corrente; usa il ripristino senza addestramento')
                if _mg_context316.learning_uncertain(c, a['id'], fp, q['folder'], q['validity'], q['uid']):
                    raise ValueError('Apprendimento incerto già registrato; non ripeterlo')
                if classification == 'ham':
                    _mg_context316.protect_ham_feedback(c, a, q['folder'], q['validity'], q['uid'], raw)
                c.execute('INSERT INTO learn_intent VALUES(?,?,?,?,?,?,?)', (fp, a['id'], q['folder'], q['validity'], q['uid'], classification, int(_mg_context316.time.time())))
                _mg_context316.event(c, a['id'], q['uid'], None, 'Richiesta correzione Bayes: ' + classification)
            with _mg_context316.bayes_context(a):
                _mg_context316.learn_local(raw, classification)
            try:
                sketch = _mg_context316.campaign_sketch(raw, a)
            except (ValueError, TypeError, OSError, LookupError):
                sketch = None
            with _mg_context316.db() as c:
                _mg_context316.campaign_record(c, a, sketch, classification)
                _mg_context316.feedback_record(c, a, raw, classification)
                c.execute('UPDATE manual_learning SET classification=? WHERE account=? AND fingerprint=?', (classification, a['id'], fp))
                c.execute('INSERT OR REPLACE INTO manual_learning VALUES(?,?,?,?,?,?)', (a['id'], q['folder'], q['validity'], q['uid'], classification, fp))
                for old in [*previous, q]:
                    c.execute('UPDATE quarantine SET trained=? WHERE account=? AND folder=? AND validity=? AND uid=?', (classification, a['id'], old['folder'], old['validity'], old['uid']))
                    if classification == 'ham' and old['folder'].upper() == 'INBOX':
                        c.execute('INSERT OR IGNORE INTO restore_exceptions VALUES(?,?,?)', (a['id'], old['validity'], old['uid']))
                if classification == 'spam':
                    protected = _mg_context316.content_fingerprint(a, raw)
                    if protected:
                        c.execute('DELETE FROM professional_protected WHERE account=? AND fingerprint=?', (a['id'], protected))
                c.execute('DELETE FROM learn_intent WHERE fingerprint=?', (fp,))
                _mg_context316.admin_event(c, 'correct_' + classification, a['id'])
                _mg_context316.event(c, a['id'], q['uid'], None, 'Nuova classe Bayes confermata: ' + classification)
            return 'Nuova classe confermata dal motore. Nessuno spostamento. Le precedenti eccezioni UID rimangono protette.'
    _mg_context316.correct_learning = correct_learning

    def archive_findings(raw):
        if not raw or len(raw) > 5 * 1024 * 1024:
            return {'ARCHIVE_UNCHECKED'}
        result = set()
        try:
            with _mg_context316.zipfile.ZipFile(_mg_context316.io.BytesIO(raw)) as z:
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
                    if name.startswith('/') or _mg_context316.re.match('^[A-Za-z]:', name) or '..' in name.split('/') or (name.casefold() in names) or _mg_context316.stat.S_ISLNK(info.external_attr >> 16):
                        result.add('ARCHIVE_RISK')
                    names.add(name.casefold())
                    if name.rstrip(' .').rsplit('.', 1)[-1].lower() in _mg_context316.EXEC_EXT:
                        result.add('ARCHIVE_EXEC')
                    if info.file_size > 50 * 1024 * 1024 or info.file_size > 1000 * max(1, info.compress_size):
                        result.add('ARCHIVE_RISK')
                    if name.lower().endswith(('.zip', '.rar', '.7z', '.tar', '.gz')):
                        result.add('ARCHIVE_UNCHECKED')
                if total > 250 * 1024 * 1024:
                    result.add('ARCHIVE_RISK')
        except (ValueError, OSError, RuntimeError, _mg_context316.zipfile.BadZipFile, NotImplementedError, OverflowError):
            result.add('ARCHIVE_UNCHECKED')
        return result
    _mg_context316.archive_findings = archive_findings

    def image_dimensions(raw, mime):
        if mime == 'image/png' and len(raw) >= 24 and raw.startswith(b'\x89PNG\r\n\x1a\n') and (raw[12:16] == b'IHDR'):
            return _mg_context316.struct.unpack('!II', raw[16:24])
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
    _mg_context316.image_dimensions = image_dimensions
    _mg_context316.QR_DECODER = _mg_context316.Path('/usr/bin/zbarimg')

    def qr_findings(raw, mime, protected):
        if not _mg_context316.QR_DECODER.is_file() or not 0 < len(raw) <= 2 * 1024 * 1024:
            return set()
        w, h = _mg_context316.image_dimensions(raw, mime)
        if not 0 < w <= 4096 or not 0 < h <= 4096 or w * h > 4000000:
            return set()
        try:
            with _mg_context316.tempfile.TemporaryDirectory(prefix='.qr-', dir=_mg_context316.STATE) as td:
                p = _mg_context316.Path(td) / ('image.png' if mime == 'image/png' else 'image.jpg')
                p.write_bytes(raw)
                proc = _mg_context316.subprocess.run([str(_mg_context316.QR_DECODER), '--quiet', '--raw', '-Sdisable', '-Sqrcode.enable', str(p)], stdout=_mg_context316.subprocess.PIPE, stderr=_mg_context316.subprocess.DEVNULL, timeout=4, check=False)
            if proc.returncode or len(proc.stdout) > 65536:
                return set()
            result = set()
            for value in proc.stdout.decode('utf-8', 'replace').splitlines()[:32]:
                if not _mg_context316.re.match('^https?://', value, _mg_context316.re.I):
                    continue
                result.add('QR_LINK')
                found = set()
                parser = _mg_context316.LocalHTML(found, protected)
                parser.link(value[:2048])
                if found & {'LINK_IP', 'LINK_USERINFO', 'LINK_IDN', 'LOOKALIKE_PROTECTED', 'DECEPTIVE_SUBDOMAIN'}:
                    result.add('QR_RISK')
            return result
        except (OSError, ValueError, _mg_context316.subprocess.SubprocessError):
            return set()
    _mg_context316.qr_findings = qr_findings

    def av_component_status():
        paths = (('clamscan', _mg_context316.CLAMSCAN), ('freshclam', _mg_context316.Path('/usr/bin/freshclam')), ('clamd', _mg_context316.Path('/usr/sbin/clamd')), ('clamdscan', _mg_context316.Path('/usr/bin/clamdscan')), ('zbarimg', _mg_context316.QR_DECODER))
        parts = [name + ': ' + ('presente' if path.is_file() and _mg_context316.os.access(path, _mg_context316.os.X_OK) else 'non rilevato') for name, path in paths]
        mtimes = []
        for name in ('daily.cvd', 'daily.cld'):
            try:
                mtimes.append((_mg_context316.Path('/var/lib/clamav') / name).stat().st_mtime)
            except OSError:
                pass
        age = max(0, int((_mg_context316.time.time() - max(mtimes)) / 3600)) if mtimes else None
        parts.append('firme daily nel percorso standard: ' + ('file presente, ultima modifica ' + str(age) + ' ore fa' + (' · verificare freshclam' if age > 48 else '') + ' (versione caricata non certificata)' if age is not None else 'non rilevate (verificare freshclam o percorso personalizzato)'))
        return ' · '.join(parts)
    _mg_context316.av_component_status = av_component_status

    def av_health():
        mode = _mg_context316.av_mode()
        if mode == 'off':
            return 'Disattivato · componenti installati conservati'
        if mode == 'light':
            return 'ClamAV clamscan abilitato; nessuna soglia RAM applicativa.' if _mg_context316.clamscan_installed() else 'ClamAV clamscan richiesto ma eseguibile mancante o non sicuro'
        return _mg_context316.av_daemon_health()
    _mg_context316.av_health = av_health

    def av_daemon_health():
        try:
            path = _mg_context316.clamav_socket()
            with _mg_context316.socket.socket(_mg_context316.socket.AF_UNIX, _mg_context316.socket.SOCK_STREAM) as conn:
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
    _mg_context316.av_daemon_health = av_daemon_health

    def pro_account(c, d):
        aid = _mg_context316.safe_aid(d)
        if aid is None:
            raise ValueError('Casella non valida')
        a = c.execute('SELECT * FROM accounts WHERE id=?', (aid,)).fetchone()
        if not a:
            raise ValueError('Casella non disponibile')
        return a
    _mg_context316.pro_account = pro_account

    def pro_revision(a, d):
        if _mg_context316.field(d, 'revision', 20) != str(a['rev']):
            raise ValueError('Configurazione cambiata: ricarica la pagina')
    _mg_context316.pro_revision = pro_revision

    def checkbox_value(d, name):
        if name not in d:
            return 0
        if d[name] != ['1']:
            raise ValueError('Opzione non valida')
        return 1
    _mg_context316.checkbox_value = checkbox_value

    def policy_update(c, a, keep_active=False):
        c.execute('UPDATE accounts SET active=?,rev=rev+1,status=? WHERE id=?', (int(bool(a['active'] and a['enabled'] and keep_active)), 'Politica modificata: modalità attiva conservata' if keep_active and a['active'] and a['enabled'] else 'Politica modificata: simulazione (se abilitata)', a['id']))
        c.execute('UPDATE av_retry_v310 SET rev=?,next_try=0 WHERE account=? AND rev=?', (a['rev'] + 1, a['id'], a['rev']))
        c.execute('DELETE FROM account_retry WHERE account=?', (a['id'],))
        c.execute('DELETE FROM score_cache_v290 WHERE account=?', (a['id'],))
    _mg_context316.policy_update = policy_update

    def av_settings_save(d):
        if _mg_context316.maintenance() or (_mg_context316.STATE / 'update-request.json').exists():
            raise ValueError('Aggiornamento in corso')
        if _mg_context316.field(d, 'action', 24) != 'av-save' or d.get('confirm') != ['1']:
            raise ValueError('Conferma richiesta')
        mode = _mg_context316.field(d, 'mode', 10)
        previous = _mg_context316.field(d, 'previous', 10)
        if mode not in ('off', 'light', 'daemon') or previous not in ('off', 'light', 'daemon'):
            raise ValueError('Modalità antivirus non valida')
        if mode == 'light' and (not _mg_context316.clamscan_installed()):
            raise ValueError('clamscan assente o non sicuro: installare il componente da SSH')
        if mode == 'daemon' and (not _mg_context316.av_daemon_health().startswith('Raggiungibile (PING)')):
            raise ValueError('clamd non raggiungibile dal servizio web: verificare daemon e permessi da SSH')
        with _mg_context316.LOCK, _mg_context316.db() as c:
            c.execute('BEGIN IMMEDIATE')
            if _mg_context316.maintenance() or (_mg_context316.STATE / 'update-request.json').exists():
                raise ValueError('Aggiornamento in corso')
            seed = _mg_context316.root_av_config()
            if seed[1] == 'invalid' and mode != 'off':
                raise ValueError('Configurazione antivirus di sistema non valida')
            if _mg_context316.av_mode_from(c, seed) != previous:
                raise ValueError('Modalità modificata: ricarica la pagina')
            if previous == mode:
                return 'Modalità antivirus invariata.'
            c.execute('INSERT OR REPLACE INTO engine_settings VALUES(?,?)', (_mg_context316.AV_WEB_KEY, _mg_context316.json.dumps({'seed': seed[1], 'mode': mode}, separators=(',', ':'))))
            c.execute("INSERT OR REPLACE INTO engine_settings VALUES('antivirus_mode_v306',?)", (mode,))
            c.execute("UPDATE engine_settings SET value=CAST(CAST(value AS INTEGER)+1 AS TEXT) WHERE key='score_epoch_v290'")
            c.execute('DELETE FROM score_cache_v290')
            _mg_context316.admin_event(c, 'antivirus_mode_' + mode)
        with _mg_context316.SCORE_CACHE_LOCK:
            _mg_context316.SCORE_CACHE.clear()
        return 'Modalità antivirus salvata. Vale dalle prossime analisi; le operazioni già autorizzate possono terminare. Nessuna scansione storica azzerata.'
    _mg_context316.av_settings_save = av_settings_save

    def antivirus_page(message=''):
        mode = _mg_context316.av_mode()
        daemon = _mg_context316.av_daemon_health()
        light = _mg_context316.clamscan_installed()
        with _mg_context316.db() as c:
            required = c.execute('SELECT COUNT(*) FROM professional_policy p JOIN accounts a ON p.account=a.id WHERE p.require_av=1 AND a.enabled=1').fetchone()[0]
            waiting = c.execute('SELECT COUNT(*) FROM av_retry_v310').fetchone()[0]
            stale = c.execute('SELECT COUNT(*) FROM av_retry_v310 r JOIN accounts a ON a.id=r.account WHERE a.rev!=r.rev OR (a.validity IS NOT NULL AND a.validity!=r.validity)').fetchone()[0]
        body = '<section><h2>Modalità antivirus MailGuard</h2><p><strong>Modalità corrente: ' + _mg_context316.e(dict(_mg_context316.AV_CHOICES)[mode]) + '</strong></p><p>' + _mg_context316.e(daemon if mode == 'daemon' else _mg_context316.av_health()) + '</p><p>' + _mg_context316.e(_mg_context316.av_component_status()) + '</p><p>Scanner leggero: ' + ('eseguibile disponibile' if light else 'non disponibile') + ' · Demone: ' + _mg_context316.e(daemon) + '</p>'
        body += '<p role="status">Controlli antivirus INBOX in coda: ' + _mg_context316.e(waiting) + ' · ' + _mg_context316.e(stale) + ' richiedono verifica manuale dopo modifica casella. Con motore spento la coda resta sospesa. I riesami rispettano UIDVALIDITY e revisione.</p>'
        if required:
            body += '<p class="warning">' + _mg_context316.e(required) + ' caselle abilitate richiedono un esito antivirus pulito. Se ClamAV è spento o non disponibile, gli spostamenti che richiedono tale esito restano bloccati.</p>'
        body += '<form method="post" action="/antivirus" class="pro-form">' + _mg_context316.csrf() + '<input type="hidden" name="previous" value="' + _mg_context316.e(mode) + '"><label>Motore antivirus<select name="mode">' + _mg_context316.select_options(_mg_context316.AV_CHOICES, mode) + '</select></label><p>Clamscan carica le firme per ogni invocazione (fino a quattro messaggi INBOX per lotto); clamd usa più RAM ma resta residente. Disattivare non ferma i servizi condivisi. Il cambio vale dalle prossime analisi; le operazioni già autorizzate possono terminare. Nessun riesame storico automatico.</p><label class="check"><input type="checkbox" name="confirm" value="1" required><span>Confermo la modalità antivirus per tutte le caselle autorizzate</span></label>' + _mg_context316.btn('av-save', 'Salva modalità antivirus') + '</form><p>Componenti mancanti o permessi del demone: utilizzare l’installer SSH. Il pannello non installa pacchetti e non avvia o arresta servizi. Il PING non certifica la freschezza delle firme.</p><p><a href="/policies">Politiche per casella</a> · <a href="/diagnostics">Diagnostica</a></p></section>'
        return _mg_context316.console_page('Antivirus', 'Attiva o disattiva la scansione locale senza riavviare MailGuard.', body, message)
    _mg_context316.antivirus_page = antivirus_page

    def professional_action(path, d):
        if path == '/antivirus':
            return _mg_context316.av_settings_save(d)
        _mg_context316.manual_guard()
        action = _mg_context316.field(d, 'action', 24)
        if path == '/maintenance' and action == 'quick-check':
            with _mg_context316.db() as c:
                result = c.execute('PRAGMA quick_check(1)').fetchone()
                _mg_context316.admin_event(c, 'quick_check')
            return 'SQLite: controllo rapido superato.' if result and result[0] == 'ok' else 'SQLite: problema rilevato; consultare la diagnostica prima di modificare i dati.'
        with _mg_context316.LOCK, _mg_context316.db() as c:
            if path == '/maintenance' and action == 'retention':
                n = int(_mg_context316.field(d, 'count', 8))
                if not 2000 <= n <= 100000 or d.get('confirm') != ['1']:
                    raise ValueError('Conferma e valore tra 2000 e 100000 richiesti')
                c.execute("INSERT OR REPLACE INTO engine_settings VALUES('professional_retention',?)", (str(n),))
                _mg_context316.admin_event(c, 'retention')
                return 'Conservazione salvata; il registro sarà compattato al prossimo ciclo. Nessun messaggio eliminato.'
            if path == '/notifications' and action == 'ack-view':
                c.execute("INSERT OR REPLACE INTO engine_settings VALUES('professional_notice_seen',?)", (str(int(_mg_context316.time.time())),))
                _mg_context316.admin_event(c, 'notifications_seen')
                return 'Presa visione registrata; le condizioni irrisolte rimangono visibili.'
            if path != '/policies':
                raise ValueError('Operazione non valida')
            a = _mg_context316.pro_account(c, d)
            _mg_context316.pro_revision(a, d)
            if _mg_context316.restricted_account(a) or _mg_context316.move_blocked(c, a['id']):
                raise ValueError('Casella non autorizzata o spostamento incerto')
            if action == 'save-policy':
                if d.get('confirm') != ['1']:
                    raise ValueError('Conferma richiesta')
                v = _mg_context316.field(d, 'phishing', 16, False)
                ph = float(v) if v else None
                if ph is not None and (not _mg_context316.math.isfinite(ph) or not 0 <= ph <= 100):
                    raise ValueError('Soglia phishing non valida')
                c.execute('INSERT OR REPLACE INTO professional_policy VALUES(?,?,?,?,?)', (a['id'], ph, _mg_context316.checkbox_value(d, 'malware'), _mg_context316.checkbox_value(d, 'require_av'), _mg_context316.checkbox_value(d, 'resume_restore')))
                if _mg_context316.checkbox_value(d, 'trust_off'):
                    c.execute('INSERT OR IGNORE INTO whitelist_av_off_v310 VALUES(?)', (a['id'],))
                else:
                    c.execute('DELETE FROM whitelist_av_off_v310 WHERE account=?', (a['id'],))
                keep = bool(_mg_context316.checkbox_value(d, 'keep_active'))
                _mg_context316.policy_update(c, a, keep)
                _mg_context316.admin_event(c, 'policy_save', a['id'])
                return 'Politica salvata. Modalità attiva conservata se già attiva.' if keep else 'Politica salvata. Se la casella è abilitata, rimane in simulazione fino a esplicita riattivazione.'
            if action == 'add-list':
                kind = _mg_context316.field(d, 'kind', 10)
                days = int(_mg_context316.field(d, 'days', 3))
                value = _mg_context316.normalized_sender(_mg_context316.field(d, 'value', 254))
                if kind not in ('trusted', 'blocked') or not (days == 0 or 1 <= days <= 365):
                    raise ValueError('Lista o durata non valida')
                fp = _mg_context316.hmac.new(bytes.fromhex(_mg_context316.campaign_identity(a)), value.encode(), _mg_context316.hashlib.sha256).hexdigest()
                if c.execute('SELECT COUNT(*) FROM professional_lists WHERE account=? AND expires>?', (a['id'], int(_mg_context316.time.time()))).fetchone()[0] >= 100 and (not c.execute('SELECT 1 FROM professional_lists WHERE account=? AND kind=? AND fingerprint=?', (a['id'], kind, fp)).fetchone()):
                    raise ValueError('Massimo 100 voci temporanee attive')
                c.execute('INSERT INTO professional_lists(account,kind,value,fingerprint,expires) VALUES(?,?,?,?,?) ON CONFLICT(account,kind,fingerprint) DO UPDATE SET value=excluded.value,expires=excluded.expires', (a['id'], kind, _mg_context316.encrypt(value), fp, _mg_context316.PERMANENT_LIST if days == 0 else int(_mg_context316.time.time()) + days * 86400))
                if d.get('operational') == ['1']:
                    c.execute('INSERT OR IGNORE INTO operational_lists SELECT account,id FROM professional_lists WHERE account=? AND kind=? AND fingerprint=?', (a['id'], kind, fp))
                else:
                    c.execute('DELETE FROM operational_lists WHERE account=? AND rule IN (SELECT id FROM professional_lists WHERE account=? AND kind=? AND fingerprint=?)', (a['id'], a['id'], kind, fp))
                keep = bool(_mg_context316.checkbox_value(d, 'keep_active'))
                _mg_context316.policy_update(c, a, keep)
                _mg_context316.admin_event(c, 'temporary_rule_add', a['id'])
                return 'Regola salvata; modalità precedente conservata.' if keep else 'Regola salvata; filtro in simulazione se abilitato.'
            if action == 'delete-list':
                rid = int(_mg_context316.field(d, 'rule', 20))
                cur = c.execute('DELETE FROM professional_lists WHERE id=? AND account=?', (rid, a['id']))
                if cur.rowcount != 1:
                    raise ValueError('Regola non presente')
                keep = bool(_mg_context316.checkbox_value(d, 'keep_active'))
                _mg_context316.policy_update(c, a, keep)
                _mg_context316.admin_event(c, 'temporary_rule_delete', a['id'])
                return 'Regola rimossa; modalità precedente conservata.' if keep else 'Regola rimossa; filtro in simulazione se abilitato.'
            raise ValueError('Operazione non valida')
    _mg_context316.professional_action = professional_action

    def pro_hidden(a):
        return _mg_context316.csrf() + '<input type="hidden" name="id" value="' + _mg_context316.e(a['id']) + '"><input type="hidden" name="revision" value="' + _mg_context316.e(a['rev']) + '">'
    _mg_context316.pro_hidden = pro_hidden

    def pro_check(name, label, value):
        return '<label class="check"><input type="checkbox" name="' + name + '" value="1"' + (' checked' if value else '') + '><span>' + _mg_context316.e(label) + '</span></label>'
    _mg_context316.pro_check = pro_check

    def policies_page(message='', query=None, session=None):
        query = query or {}
        size = _mg_context316.page_size(session, query, 'policies')
        page_no = _mg_context316.view_page_number(query)
        account = _mg_context316.field(query,'account',20,False)
        if account and (not account.isascii() or not account.isdigit() or not 1<=int(account)<=2**63-1):
            raise ValueError('Casella non valida')
        where = ' WHERE p.account=?' if account else ''
        args = [int(account)] if account else []
        with _mg_context316.db() as c:
            accounts = c.execute('SELECT * FROM accounts ORDER BY id').fetchall()
            configs = {a['id']: _mg_context316.professional_policy(c, a['id']) for a in accounts}
            count = c.execute('SELECT COUNT(*) FROM professional_lists p'+where,args).fetchone()[0]
            page_no = min(page_no,max(1,(count+size-1)//size))
            rules = c.execute('SELECT p.*, EXISTS(SELECT 1 FROM operational_lists o WHERE o.account=p.account AND o.rule=p.id) operational FROM professional_lists p'+where+' ORDER BY p.account,p.expires,p.id LIMIT ? OFFSET ?',args+[size,(page_no-1)*size]).fetchall()
        body = '<section class="pro-page"><h2>Azioni configurabili, mai implicite</h2><p>Le soglie spam esistenti non cambiano. Le nuove soglie sono facoltative. Le liste operative valgono anche con euristiche disattivate. Blacklist: spostamento secondo le protezioni della casella. Whitelist: DKIM del dominio esatto, nessun segnale di rischio e ClamAV pulito; con AV spento è disponibile un consenso separato per casella. Non esclude la scansione. Le regole precedenti restano indicative finché non vengono salvate come operative. Una modifica sospende il MOVE automatico; riesamina i risultati prima della riattivazione.</p></section>'
        pager = _mg_context316.pager('/policies',{'account':account,'per_page':size},page_no,count,size)
        body += '<section><h2>Visualizzazione delle liste</h2><form method="get" action="/policies" class="filter-form"><label>Casella<select name="account">'+_mg_context316.select_options([('', 'Tutte')]+[(str(a['id']),a['label']) for a in accounts],account)+'</select></label>'+_mg_context316.page_size_select(size)+'<button>Filtra</button></form>'+pager+'</section>'
        for a in accounts:
            if account and str(a['id'])!=account: continue
            cfg = configs[a['id']]
            body += '<section class="pro-page"><div class="section-head"><h2>' + _mg_context316.e(a['label']) + '</h2><span class="state">' + ('Attiva' if a['active'] and a['enabled'] else 'Simulazione' if a['enabled'] else 'Pausa') + '</span></div><p>Soglia spam corrente: <strong>' + _mg_context316.e(a['threshold']) + '</strong> · <a href="/optimization">Modifica soglia base e filtri</a></p>'
            if _mg_context316.restricted_account(a):
                body += '<p class="warning">Casella istituzionale sospesa: necessario isolamento autorizzato.</p></section>'
                continue
            if _mg_context316.av_mode() == 'off':
                body += '<p class="warning">' + ('Whitelist con AV spento autorizzata; restano i controlli DKIM e phishing.' if cfg['trust_off'] and (not cfg['require_av']) else 'Whitelist: con AV spento non prevale sul verdetto spam.') + ' Le blacklist restano operative secondo le politiche.</p>'
            if cfg['require_av'] and _mg_context316.av_mode() == 'off':
                body += '<p class="warning"><strong>Spostamenti automatici bloccati:</strong> ClamAV è spento ma questa politica esige un esito pulito. Modifica consapevolmente la politica oppure abilita il motore.</p>'
            body += '<form class="pro-form" method="post" action="/policies">' + _mg_context316.pro_hidden(a) + '<label>Soglia phishing (vuota = soglia spam)<input name="phishing" type="number" step="0.1" min="0" max="100" value="' + _mg_context316.e(cfg['phishing'] if cfg['phishing'] is not None else '') + '"></label>' + _mg_context316.pro_check('malware', 'Sposta malware confermato da ClamAV anche sotto soglia spam', cfg['malware']) + _mg_context316.pro_check('require_av', 'Richiedi esito ClamAV pulito prima di altri spostamenti automatici', cfg['require_av']) + _mg_context316.pro_check('trust_off', 'Consenti whitelist DKIM verificata anche con AV spento (non vale se AV obbligatorio; non esclude phishing o malware)', cfg['trust_off']) + _mg_context316.pro_check('resume_restore', 'Riprendi stato precedente dopo un ripristino con COPYUID verificato e impronta protetta', cfg['resume_restore']) + _mg_context316.pro_check('keep_active', 'Mantieni spostamenti attivi se già autorizzati (senza riesame storico)', False) + '<label class="check"><input name="confirm" value="1" type="checkbox" required><span>Confermo il salvataggio e la modalità selezionata</span></label>' + _mg_context316.btn('save-policy', 'Salva politica') + '</form><details open><summary>Whitelist e blacklist</summary><form method="post" class="pro-form" action="/policies">' + _mg_context316.pro_hidden(a) + '<label>Tipo<select name="kind"><option value="blocked">Blacklist — blocca</option><option value="trusted">Whitelist — mittente fidato</option></select></label><label>Indirizzo o dominio esatto<input name="value" required maxlength="254"></label><label>Giorni di validità (0 = permanente)<input name="days" type="number" min="0" max="365" value="0" required></label><label class="check"><input type="checkbox" name="operational" value="1" checked> Regola operativa</label><label class="check"><input type="checkbox" name="keep_active" value="1"> Mantieni spostamenti già autorizzati</label>' + _mg_context316.btn('add-list', 'Aggiungi o aggiorna regola') + '</form>'
            for rule in rules:
                if rule['account'] != a['id']:
                    continue
                body += '<article><p><strong>' + _mg_context316.e(_mg_context316.decrypt(rule['value'])) + '</strong> · ' + _mg_context316.e('Whitelist' if rule['kind'] == 'trusted' else 'Blacklist') + ' · ' + ('Operativa' if rule['operational'] else 'Indicativa') + ' · ' + ('Permanente' if rule['expires'] == _mg_context316.PERMANENT_LIST else _mg_context316.e(_mg_context316.time.strftime('%d/%m/%Y %H:%M', _mg_context316.time.localtime(rule['expires'])))) + (' (scaduta)' if rule['expires'] <= _mg_context316.time.time() else '') + '</p><form method="post" action="/policies">' + _mg_context316.pro_hidden(a) + '<input type="hidden" name="rule" value="' + _mg_context316.e(rule['id']) + '"><label class="check"><input type="checkbox" name="keep_active" value="1"> Mantieni spostamenti già autorizzati</label>' + _mg_context316.btn('delete-list', 'Rimuovi') + '</form></article>'
            body += '</details></section>'
        body += pager
        if not accounts:
            body += '<section class="empty-state">Nessuna casella. <a href="/wizard">Configura una casella</a>.</section>'
        return _mg_context316.console_page('Politiche per casella', 'Separazione delle soglie, protezione dei ripristini e regole con scadenza.', body, message)
    _mg_context316.policies_page = policies_page

    def report_window(query):
        days = _mg_context316.field(query, 'days', 3, False) or '7'
        if days not in ('1', '7', '30'):
            raise ValueError('Intervallo non valido')
        aid = _mg_context316.field(query, 'account', 20, False)
        if aid and (not _mg_context316.re.fullmatch('[1-9][0-9]{0,17}', aid)):
            raise ValueError('Casella non valida')
        since = _mg_context316.time.strftime('%Y-%m-%d %H:%M:%S', _mg_context316.time.gmtime(_mg_context316.time.time() - int(days) * 86400))
        return (days, aid, since)
    _mg_context316.report_window = report_window

    def report_data(query):
        days, aid, since = _mg_context316.report_window(query)
        where = 'ev.created>=?' + (' AND ev.account=?' if aid else '')
        params = [since] + ([int(aid)] if aid else [])
        with _mg_context316.db() as c:
            rows = c.execute("SELECT substr(ev.created,1,10) day,ev.account,COALESCE(a.label,'Account rimosso') label,COUNT(*) events,SUM(CASE WHEN ev.action IN ('MOVE accettato dal server','MOVE manuale accettato dal server','MOVE manuale accettato senza COPYUID') THEN 1 ELSE 0 END) moves,SUM(CASE WHEN instr(lower(ev.action),'sospetto')>0 OR ev.action LIKE 'Spam rilevato%' THEN 1 ELSE 0 END) suspects,SUM(CASE WHEN instr(lower(ev.action),'errore')>0 OR instr(lower(ev.action),'fallit')>0 THEN 1 ELSE 0 END) errors,SUM(CASE WHEN ev.action='Esito MOVE riconciliato tramite IMAP (non ripetuto)' THEN 1 ELSE 0 END) reconciled FROM events ev LEFT JOIN accounts a ON a.id=ev.account WHERE " + where + ' GROUP BY day,ev.account ORDER BY day DESC,ev.account', params).fetchall()
            accounts = c.execute('SELECT id,label FROM accounts ORDER BY id').fetchall()
            oldest = c.execute('SELECT MIN(created) FROM events').fetchone()[0]
        return (days, aid, rows, accounts, oldest)
    _mg_context316.report_data = report_data

    def csv_safe(value):
        text = str(value if value is not None else '')
        return "'" + text if text.lstrip().startswith(('=', '+', '-', '@')) or text.startswith(('\t', '\r', '\n')) else text
    _mg_context316.csv_safe = csv_safe

    def report_csv(query):
        _, _, rows, _, _ = _mg_context316.report_data(query)
        out = _mg_context316.io.StringIO(newline='')
        w = _mg_context316.csv.writer(out, delimiter=';', lineterminator='\r\n')
        w.writerow(['Giorno UTC', 'ID casella', 'Casella', 'Eventi', 'MOVE accettati', 'Sospetti registrati', 'Errori registrati', 'Esiti riconciliati'])
        for r in rows:
            w.writerow([_mg_context316.csv_safe(r[k]) for k in ('day', 'account', 'label', 'events', 'moves', 'suspects', 'errors', 'reconciled')])
        return ('\ufeff' + out.getvalue()).encode('utf-8')
    _mg_context316.report_csv = report_csv

    def reports_page(query, session=None):
        size = _mg_context316.page_size(session, query, 'reports')
        page_no = _mg_context316.view_page_number(query)
        days, aid, rows, accounts, oldest = _mg_context316.report_data(query)
        body = '<section class="pro-page"><form class="filter-form" method="get" action="/reports"><label>Periodo<select name="days">' + _mg_context316.select_options([('1', '24 ore'), ('7', '7 giorni'), ('30', '30 giorni')], days) + '</select></label><label>Casella<select name="account">' + _mg_context316.select_options([('', 'Tutte')] + [(str(a['id']), a['label']) for a in accounts], aid) + '</select></label>' + _mg_context316.page_size_select(size) + '<button>Calcola</button></form><p class="muted">Primo evento disponibile: ' + _mg_context316.e(oldest or 'nessuno') + ' UTC. I conteggi derivano dal registro conservato, non dalle email uniche; il registro può non coprire tutto il periodo.</p><div class="pro-actions"><a class="btn" href="/reports.csv?' + _mg_context316.e(_mg_context316.urllib.parse.urlencode({'days': days, 'account': aid})) + '">Esporta CSV</a></div></section><div class="metrics">'
        for key, label in [('events', 'Eventi'), ('moves', 'MOVE accettati'), ('suspects', 'Sospetti registrati'), ('errors', 'Errori registrati'), ('reconciled', 'Esiti riconciliati')]:
            body += '<div class="metric"><span>' + label + '</span><strong>' + str(sum((r[key] or 0 for r in rows))) + '</strong></div>'
        count = len(rows)
        page_no = min(page_no,max(1,(count+size-1)//size))
        pager = _mg_context316.pager('/reports',{'days':days,'account':aid,'per_page':size},page_no,count,size)
        rows = rows[(page_no-1)*size:page_no*size]
        body += '</div><section><h2>Andamento giornaliero</h2>'+pager
        if rows:
            body += '<div class="scroll" tabindex="0"><table class="pro-table"><thead><tr>' + ''.join(('<th scope="col">' + x + '</th>' for x in ('Giorno UTC', 'Casella', 'Eventi', 'MOVE', 'Sospetti', 'Errori', 'Riconciliati'))) + '</tr></thead><tbody>'
            for r in rows:
                body += '<tr>' + ''.join(('<td>' + _mg_context316.e(r[k]) + '</td>' for k in ('day', 'label', 'events', 'moves', 'suspects', 'errors', 'reconciled'))) + '</tr>'
            body += '</tbody></table></div>'
        else:
            body += '<p class="empty-state">Nessun evento nel periodo.</p>'
        return _mg_context316.console_page('Report e statistiche', 'Riepiloghi verificabili, filtrabili e scaricabili.', body + pager + '</section>')
    _mg_context316.reports_page = reports_page

    def notifications_page(message=''):
        with _mg_context316.db() as c:
            counts = _mg_context316.dashboard_attention(c)
            rows = c.execute('SELECT id,label,status,enabled FROM accounts ORDER BY id').fetchall()
            last = c.execute("SELECT value FROM engine_settings WHERE key='professional_notice_seen'").fetchone()
            outstanding = c.execute('SELECT COUNT(*) FROM professional_scan').fetchone()[0]
        body = '<section><h2>Condizioni aperte</h2>' + _mg_context316.attention_panel(counts) + '<p class="muted">Richieste di scansione persistenti: ' + str(outstanding) + '. Le notifiche sono interne al pannello, non vengono spedite via email.</p>'
        for a in rows:
            if not a['enabled'] or any((k in a['status'].casefold() for k in ('errore', 'incert', 'sospes', 'non autorizz', 'non supporta'))):
                body += '<div class="pro-notice"><strong>' + _mg_context316.e(a['label']) + '</strong><p>' + _mg_context316.e(a['status']) + '</p><a href="/#accounts">Gestisci casella</a></div>'
        if last:
            body += '<p>Ultima presa visione: ' + _mg_context316.e(_mg_context316.time.strftime('%d/%m/%Y %H:%M', _mg_context316.time.localtime(int(last[0])))) + '</p>'
        body += '<form method="post" action="/notifications">' + _mg_context316.csrf() + _mg_context316.btn('ack-view', 'Registra presa visione') + '</form></section>'
        return _mg_context316.console_page('Centro notifiche', 'I problemi rimangono visibili finché non vengono risolti.', body, message)
    _mg_context316.notifications_page = notifications_page

    def threats_page(query):
        with _mg_context316.db() as c:
            cats = c.execute("SELECT CASE WHEN json_valid(details) THEN json_extract(details,'$.category') END category,COUNT(*) n FROM message_analysis GROUP BY category ORDER BY n DESC").fetchall()
            signs = _mg_context316.collections.Counter({r[0]: r[1] for r in c.execute("SELECT j.value,COUNT(DISTINCT ma.id) FROM message_analysis ma JOIN json_each(CASE WHEN json_valid(ma.details) THEN ma.details ELSE '{}' END,'$.signals') j WHERE j.type='text' GROUP BY j.value") if r[0] in _mg_context316.SIGNALS})
            learned = c.execute('SELECT a.label,m.classification,COUNT(DISTINCT m.fingerprint) n FROM manual_learning m JOIN accounts a ON a.id=m.account GROUP BY a.id,m.classification ORDER BY a.id,m.classification').fetchall()
            protected = c.execute('SELECT COUNT(*) FROM professional_protected').fetchone()[0]
        body = '<section><h2>Copertura delle minacce</h2><div class="pro-grid"><div class="pro-tile"><strong>Antivirus locale</strong><span>' + _mg_context316.e(_mg_context316.av_health()) + '</span><span>Il PING non certifica la freschezza delle firme.</span><a href="/antivirus">Configura antivirus</a></div><div class="pro-tile"><strong>QR phishing</strong><span>' + ('Decoder locale disponibile' if _mg_context316.QR_DECODER.is_file() else 'Decoder zbarimg non disponibile') + '</span><span>Solo allegati PNG/JPEG entro i limiti di analisi; nessun URL visitato.</span></div><div class="pro-tile"><strong>Falsi positivi protetti</strong><span class="pro-value">' + str(protected) + '</span><span>Impronte esatte, separate per account.</span></div></div></section><section><h2>Categorie dei campioni conservati</h2>'
        for r in cats:
            label = r['category'] or 'Non classificato'
            body += '<p><strong>' + _mg_context316.e(label) + '</strong> · ' + _mg_context316.e(r['n']) + '</p>'
        if not cats:
            body += '<p>Nessun campione analizzato.</p>'
        body += '</section><section><h2>Segnali osservati</h2><p class="muted">Più segnali possono appartenere alla stessa email. Non sono conferme autonome di malware.</p>'
        for signal, n in signs.most_common(30):
            body += '<p>' + _mg_context316.e(_mg_context316.SIGNALS[signal][0]) + ' · <strong>' + str(n) + '</strong></p>'
        if not signs:
            body += '<p>Nessun segnale conservato.</p>'
        body += '</section><section><h2>Apprendimento registrato per casella</h2><p>Conteggio di impronte nel registro locale, non numero di token Bayes né misura di precisione. <a href="/training">Apri addestramento</a></p>'
        for r in learned:
            body += '<p>' + _mg_context316.e(r['label']) + ' · ' + _mg_context316.e(r['classification']) + ' · ' + str(r['n']) + '</p>'
        return _mg_context316.console_page('Threat Intelligence', 'Segnali, copertura locale, categorie e apprendimento.', body + '</section>')
    _mg_context316.threats_page = threats_page

    def maintenance_page(message='', query=None, session=None):
        query = query or {}
        size = _mg_context316.page_size(session, query, 'maintenance')
        page_no = _mg_context316.view_page_number(query)
        with _mg_context316.db() as c:
            limit = _mg_context316.retention_limit(c)
            events = c.execute('SELECT COUNT(*) FROM events').fetchone()[0]
            count = c.execute('SELECT COUNT(*) FROM professional_audit').fetchone()[0]
            page_no = min(page_no,max(1,(count+size-1)//size))
            logs = c.execute('SELECT * FROM professional_audit ORDER BY id DESC LIMIT ? OFFSET ?',(size,(page_no-1)*size)).fetchall()
            pending = c.execute('SELECT COUNT(*) FROM professional_scan').fetchone()[0]
        disk = _mg_context316.shutil.disk_usage(_mg_context316.STATE)

        def file_size(name):
            try:
                return (_mg_context316.STATE / name).stat().st_size
            except OSError:
                return 0
        db_usage = file_size('mailguard.sqlite3') + file_size('mailguard.sqlite3-wal')
        body = '<section><h2>Stato applicativo</h2><p>SQLite + WAL: ' + _mg_context316.e(round(db_usage / 1024 ** 2, 1)) + ' MiB. Le impronte di protezione e gli intenti incerti non vengono eliminati automaticamente.</p><div class="metrics"><div class="metric"><span>Spazio libero filesystem</span><strong>' + _mg_context316.e(round(disk.free / 1024 ** 3, 2)) + ' GiB</strong></div><div class="metric"><span>Eventi conservati</span><strong>' + str(events) + '</strong></div><div class="metric"><span>Scansioni richieste</span><strong>' + str(pending) + '</strong></div></div>' + _mg_context316.native_stats_panel() + '<p>Backup root, watchdog, stato servizi e controllo ripartenza sono gestiti dall’installer SSH. <a href="/diagnostics">Diagnostica</a> · <a href="/updates">Aggiornamenti</a></p><form method="post" action="/maintenance">' + _mg_context316.csrf() + _mg_context316.btn('quick-check', 'Controlla integrità SQLite') + '</form></section><section><h2>Conservazione dei registri</h2><form method="post" class="pro-form" action="/maintenance">' + _mg_context316.csrf() + '<label>Numero massimo di eventi e operazioni amministrative<input type="number" min="2000" max="100000" name="count" value="' + str(limit) + '" required></label><label class="check"><input type="checkbox" name="confirm" value="1" required><span>Confermo la possibile eliminazione delle righe più vecchie dei registri, non dei messaggi o delle eccezioni</span></label>' + _mg_context316.btn('retention', 'Salva conservazione') + '</form></section><section><h2>Ultime operazioni amministrative registrate</h2>'
        pager = _mg_context316.pager('/maintenance',{'per_page':size},page_no,count,size)
        body += '<form method="get" action="/maintenance" class="filter-form">'+_mg_context316.page_size_select(size)+'<button>Visualizza</button></form>'+pager
        if logs:
            body += '<div class="scroll" tabindex="0"><table><thead><tr><th>UTC</th><th>Operazione</th><th>Casella ID</th></tr></thead><tbody>'
            for r in logs:
                body += '<tr>' + ''.join(('<td>' + _mg_context316.e(r[k] if r[k] is not None else '—') + '</td>' for k in ('created', 'operation', 'account'))) + '</tr>'
            body += '</tbody></table></div>'
        else:
            body += '<p>Nessuna operazione registrata dalla 3.0.0.</p>'
        return _mg_context316.console_page('Manutenzione e salute', 'Controlli non distruttivi, conservazione e registro amministrativo.', body + pager + '</section>', message)
    _mg_context316.maintenance_page = maintenance_page

    def eml_form(headers, raw):
        boundary = headers.get_boundary()
        if not isinstance(boundary, str) or not _mg_context316.re.fullmatch('[A-Za-z0-9_+./:=? -]{1,70}', boundary) or boundary.endswith(' '):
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
            parsed = _mg_context316.email.parser.BytesHeaderParser(policy=_mg_context316.email.policy.default).parsebytes(head + b'\r\n\r\n')
            if parsed.defects or len(parsed.get_all('Content-Disposition', [])) != 1 or parsed.get_content_disposition() != 'form-data' or parsed.get('Content-Transfer-Encoding'):
                raise ValueError('Modulo non valido')
            name = parsed.get_param('name', header='content-disposition')
            if name == 'eml' and eml is None:
                if not 0 < len(value) <= _mg_context316.MAX_EML:
                    raise ValueError('EML non valido')
                eml = value
            elif name in ('csrf', 'id') and name not in fields and (len(value) <= 256):
                fields[name] = [value.decode('utf-8')]
            else:
                raise ValueError('Campo EML non valido')
        if set(fields) != {'csrf', 'id'} or eml is None:
            raise ValueError('Modulo incompleto')
        return (fields, eml)
    _mg_context316.eml_form = eml_form

    def analyzer_page(result=None):
        with _mg_context316.db() as c:
            accounts = c.execute('SELECT * FROM accounts ORDER BY id').fetchall()
        choices = [(str(a['id']), a['label']) for a in accounts if not _mg_context316.restricted_account(a)]
        body = '<section><p><a href="/antivirus">Configura antivirus</a></p><h2>Analisi di un file EML</h2><p>Analisi manuale in sola lettura (massimo 256 KiB). Nessuna email viene inviata, spostata o appresa. I normali controlli reputazionali DNS del motore restano attivi. Non caricare messaggi istituzionali.</p>'
        if choices:
            body += '<form method="post" enctype="multipart/form-data" action="/analyzer" class="pro-form">' + _mg_context316.csrf() + '<label>Profilo di analisi<select name="id">' + _mg_context316.select_options(choices, choices[0][0]) + '</select></label><label>File EML<input type="file" name="eml" accept=".eml,message/rfc822" required></label><button>Analizza senza spostare</button></form>'
        else:
            body += '<p>Nessuna casella autorizzata al motore.</p>'
        body += '</section>'
        if result:
            score, details, decision, reason = result
            body += '<section><h2>Risultato</h2><div class="metrics"><div class="metric"><span>Punteggio</span><strong>' + _mg_context316.e(score) + '</strong></div><div class="metric"><span>Categoria</span><strong style="font-size:19px">' + _mg_context316.e(details.get('category', 'Non classificato')) + '</strong></div></div><p><strong>Simulazione politica:</strong> ' + ('Spostamento candidato' if decision else 'Nessuno spostamento') + ' · ' + _mg_context316.e(reason) + '</p><p>Antivirus: ' + _mg_context316.e(details.get('antivirus', 'non confermato')) + '</p>' + _mg_context316.analysis_details(_mg_context316.json.dumps(details)) + '</section>'
        return _mg_context316.console_page('Analizzatore EML', 'Prova le regole senza modificare le caselle.', body)
    _mg_context316.analyzer_page = analyzer_page

    def analyzer_result(d, raw):
        _mg_context316.manual_guard()
        if raw is None or not 0 < len(raw) <= _mg_context316.MAX_EML or (not _mg_context316.re.search(b'\\r?\\n\\r?\\n', raw)):
            raise ValueError('File EML non valido')
        with _mg_context316.db() as c:
            a = _mg_context316.pro_account(c, d)
            policy = _mg_context316.professional_policy(c, a['id'])
        if _mg_context316.restricted_account(a):
            raise ValueError('Casella non autorizzata')
        score, details = _mg_context316.evaluate_uncached(raw, a)
        with _mg_context316.db() as c:
            protected = _mg_context316.exact_protected(c, a, raw)
            _mg_context316.admin_event(c, 'eml_analyze', a['id'])
        decision, reason = _mg_context316.policy_decision(a, score, details, policy, protected)
        return _mg_context316.analyzer_page((score, details, decision, reason))
    _mg_context316.analyzer_result = analyzer_result

    def professional_home():
        tiles = (('01', 'Security Center', 'Panoramica caselle, stato e anomalie', '/'), ('02', 'Threat Intelligence', 'Segnali phishing, malware, archivi e QR', '/threats'), ('03', 'Motore delle politiche', 'Soglie per minaccia, liste con scadenza', '/policies'), ('04', 'Quarantena avanzata', 'Spam del provider, ripristini e falsi positivi', '/quarantine'), ('05', 'Antivirus e allegati', 'Attiva o disattiva scanner locale, stato e componenti', '/antivirus'), ('06', 'Apprendimento adattivo', 'Classi Bayes, addestramento e correzioni', '/training'), ('07', 'Report e notifiche', 'Andamento giornaliero, export e condizioni aperte', '/reports'), ('08', 'Manutenzione automatica', 'Integrità, diagnostica e conservazione', '/maintenance'))
        body = '<section><div class="section-head"><div><div class="pro-kicker">MailGuard Professional</div><h2>Otto aree operative</h2></div><a class="btn secondary" href="/notifications">Centro notifiche</a></div><div class="pro-grid">'
        for num, title, desc, url in tiles:
            body += '<a class="pro-tile" href="' + url + '"><span class="pro-kicker">' + num + '</span><strong>' + title + '</strong><span>' + desc + '</span></a>'
        body += '</div></section>'
        return _mg_context316.console_page('Security Center Professional', 'Console IMAP post-consegna: protezione, apprendimento, operazioni e salute in un unico ambiente.', body)
    _mg_context316.professional_home = professional_home

    def professional_route(path, query, message='', session=None):
        if path == '/professional':
            return _mg_context316.professional_home()
        if path == '/policies':
            return _mg_context316.policies_page(message, query, session)
        if path == '/threats':
            return _mg_context316.threats_page(query)
        if path == '/reports':
            return _mg_context316.reports_page(query, session)
        if path == '/maintenance':
            return _mg_context316.maintenance_page(message, query, session)
        if path == '/notifications':
            return _mg_context316.notifications_page(message)
        if path == '/analyzer':
            return _mg_context316.analyzer_page()
        if path == '/antivirus':
            return _mg_context316.antivirus_page(message)
        raise ValueError('Pagina non valida')
    _mg_context316.professional_route = professional_route
