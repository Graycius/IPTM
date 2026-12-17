def bind(_mg_context316):

    def memory_available():
        # Binary emergency admission guard only. No variable worker count, batch
        # size, cache size or prefetch policy based on resource pressure.
        if _mg_context316.available_kib()<131072:
            return False
        used,limit=_mg_context316.cgroup_usage()
        return limit is None or (used is not None and limit-used>=128*1024*1024)
    _mg_context316.memory_available = memory_available

    def inbox_enabled(account):
        with _mg_context316.db() as c:
            row = c.execute('SELECT inbox FROM scan_choices WHERE account=?', (account,)).fetchone()
            return row is None or bool(row[0])
    _mg_context316.inbox_enabled = inbox_enabled

    def folder_inventory(client, destination):
        result = []
        excluded = {b'\\NOSELECT', b'\\NONEXISTENT', b'\\JUNK', b'\\TRASH', b'\\SENT', b'\\DRAFTS'}
        for row in _mg_context316.ok(client.list()):
            if not isinstance(row, bytes):
                continue
            m = _mg_context316.re.fullmatch(b'\\(([^)]*)\\) (?:(?:"(?:[^"\\\\]|\\\\.)*")|NIL) (.+)', row)
            if not m:
                continue
            flags = set(m[1].upper().split())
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
            if name == destination or flags & excluded or (name != 'INBOX' and name.casefold().split('/')[-1] in {'spam', 'junk', 'junk email', 'trash', 'cestino', 'sent', 'sent mail', 'sent items', 'posta inviata', 'posta eliminata', 'deleted items', 'deleted messages', 'posta cancellata', 'drafts', 'bozze', 'posta indesiderata', 'indesiderata'}):
                continue
            if name not in result:
                result.append(name)
            if len(result) > 150:
                raise ValueError('Troppe cartelle: inventario non completo; ridurre le cartelle IMAP visibili.')
        if 'INBOX' not in result:
            _mg_context316.ok(client.select('INBOX', readonly=True))
            result.insert(0, 'INBOX')
        return sorted(result, key=lambda n: (n != 'INBOX', n.casefold(), n))
    _mg_context316.folder_inventory = folder_inventory

    @_mg_context316.serialized_account(lambda a, *args, **kwargs: a, background=True)
    def scan_extra(a):
        if _mg_context316.restricted_account(a):
            _mg_context316.status(a, 'Sospesa: casella istituzionale non autorizzata al motore condiviso')
            return
        with _mg_context316.db() as c:
            f = c.execute("SELECT * FROM scan_folders WHERE account=? AND status NOT LIKE 'UIDVALIDITY cambiata:%' AND (status NOT LIKE 'Errore connessione/cartella:%' OR last_scan<=?) ORDER BY last_scan,folder LIMIT 1", (a['id'], int(_mg_context316.time.time()) - 60)).fetchone()
        if not f or _mg_context316.maintenance():
            return
        name = f['folder']
        aid = a['id']
        now = int(_mg_context316.time.time())
        if name == a['folder']:
            return

        def valid(c):
            return _mg_context316.current(c, a) and c.execute('SELECT 1 FROM scan_folders WHERE account=? AND folder=?', (aid, name)).fetchone()
        with _mg_context316.LOCK.shared(), _mg_context316.db() as c:
            if not valid(c):
                return
            c.execute('UPDATE scan_folders SET last_scan=?,status=? WHERE account=? AND folder=?', (now, 'Connessione', aid, name))
        try:
            with _mg_context316.mailbox(a) as client:
                total = _mg_context316.selected_count(client.select(_mg_context316.quote(name), readonly=True))
                validity = _mg_context316.response_int(client, 'UIDVALIDITY')
                upper = _mg_context316.response_int(client, 'UIDNEXT') - 1
                with _mg_context316.LOCK.shared(), _mg_context316.db() as c:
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
                with _mg_context316.LOCK.shared(), _mg_context316.db() as c:
                    if not valid(c):
                        return
                    _mg_context316.progress_snapshot(c, aid, name, total)
                if cursor >= upper:
                    with _mg_context316.LOCK.shared(), _mg_context316.db() as c:
                        if valid(c):
                            _mg_context316.progress_snapshot(c, aid, name, total, 0)
                            c.execute("UPDATE scan_folders SET status='In pari · nessun nuovo UID' WHERE account=? AND folder=?", (aid, name))
                            c.execute('DELETE FROM account_retry WHERE account=? AND rev=?', (aid, a['rev']))
                            c.execute("UPDATE accounts SET status='Cartella aggiuntiva in pari' WHERE id=? AND (status LIKE 'Errore motore Rspamd:%' OR status LIKE 'Errore % · recovery automatico:%')", (aid,))
                    return
                uids, end, pending = _mg_context316.scan_search(client, a, name, validity, cursor, upper, total, True)
                with _mg_context316.LOCK.shared(), _mg_context316.db() as c:
                    if not valid(c) or _mg_context316.maintenance():
                        return
                    _mg_context316.progress_snapshot(c, aid, name, total, pending)
                    c.execute('UPDATE scan_folders SET status=? WHERE account=? AND folder=?', ('Analisi in corso' if uids else 'Ricerca in corso', aid, name))
                limit = _mg_context316.batch_limit()
                batch = uids[:limit]
                deadline = _mg_context316.time.monotonic() + _mg_context316.SLICE_SECONDS
                if _mg_context316.manual_priority_v4410(a['id']) or (batch and not _mg_context316.slice_allowed(deadline, 0)):
                    return
                gm = _mg_context316.gmail_metadata(client, a, batch)
                sizes = {uid: meta[0] for uid, meta in gm.items()} if gm else _mg_context316.batch_sizes(client, batch)
                for index, uid in enumerate(batch):
                    if _mg_context316.manual_priority_v4410(a['id']) or not _mg_context316.slice_allowed(deadline, index):
                        return
                    with _mg_context316.LOCK.shared(), _mg_context316.db() as c:
                        if not valid(c) or _mg_context316.maintenance():
                            return
                    try:
                        size = _mg_context316.message_size(client, uid, sizes)
                        partial = size > _mg_context316.MAX_BYTES
                        details = None
                        analysis_account = dict(a, active=0)
                        gkey, gepoch, hit = _mg_context316.gmail_cache_lookup(analysis_account, gm.get(uid), size)
                        if hit is not None:
                            score, details = hit
                            _mg_context316.perf_add(duplicate_scores=1)
                        elif partial:
                            parts = _mg_context316.ok(client.uid('FETCH', str(uid), '(UID BODY.PEEK[HEADER]<0.65536>)'))
                            _mg_context316.check_uid(parts, uid)
                            chunks = [x[1] for x in parts if isinstance(x, tuple) and isinstance(x[1], bytes)]
                            if len(chunks) != 1:
                                raise ValueError('Messaggio incompleto')
                            raw = chunks[0]
                            if not 0 < len(raw) < 65536 or not raw.endswith((b'\r\n\r\n', b'\n\n')):
                                raise ValueError('Header incompleto')
                            score = _mg_context316.partial_score(raw + b'\r\n', analysis_account)
                        else:
                            raw = _mg_context316.fetch_full_message(client, uid, size)
                            result = _mg_context316.evaluate_message(raw, analysis_account)
                            score, details = result
                            if len(raw) == size:
                                _mg_context316.gmail_cache_store(analysis_account, gkey, gepoch, result)
                    except (ValueError, RuntimeError, _mg_context316.subprocess.SubprocessError) as exc:
                        _mg_context316.invalidate_search(a, name, validity)
                        with _mg_context316.LOCK.shared(), _mg_context316.db() as c:
                            if not valid(c):
                                return
                            c.execute('INSERT INTO folder_failures VALUES(?,?,?,?,1) ON CONFLICT(account,folder,validity,uid) DO UPDATE SET attempts=attempts+1', (aid, name, validity, uid))
                            attempts = c.execute('SELECT attempts FROM folder_failures WHERE account=? AND folder=? AND validity=? AND uid=?', (aid, name, validity, uid)).fetchone()[0]
                            reason = _mg_context316.analysis_reason(exc)
                            _mg_context316.LOG.warning('Analisi account %s cartella aggiuntiva UID %s tentativo %s/3: %s', aid, uid, attempts, reason)
                            if attempts < 3:
                                c.execute('UPDATE scan_folders SET status=? WHERE account=? AND folder=?', (f'Errore analisi: UID {uid}, tentativo {attempts}/3 fallito · {reason} · ripresa automatica', aid, name))
                                return
                            c.execute("UPDATE scan_folders SET errors=errors+1,cursor=?,status='Messaggio non analizzato dopo 3 tentativi' WHERE account=? AND folder=?", (uid, aid, name))
                            _mg_context316.record_failure(c, aid, name, validity, uid)
                            c.execute('UPDATE failed_messages SET state=? WHERE account=? AND folder=? AND validity=? AND uid=?', ('Da riesaminare: ' + reason, aid, name, validity, uid))
                            _mg_context316.progress_done(c, aid, name, errors=1)
                            _mg_context316.event(c, aid, uid, None, 'Cartella ' + name + ' · analisi fallita dopo 3 tentativi: ' + reason)
                            c.execute('DELETE FROM folder_failures WHERE account=? AND folder=? AND validity=? AND uid=?', (aid, name, validity, uid))
                        continue
                    with _mg_context316.LOCK.shared(), _mg_context316.db() as c:
                        if not valid(c) or _mg_context316.maintenance():
                            return
                        if hit is not None:
                            c.execute('BEGIN IMMEDIATE')
                            epoch320 = c.execute("SELECT value FROM engine_settings WHERE key='score_epoch_v290'").fetchone()
                            if not epoch320 or int(epoch320[0]) != gepoch:
                                return
                        c.execute("UPDATE scan_folders SET cursor=?,checked=checked+?,suspect=suspect+?,partial=partial+?,status='Analisi in corso' WHERE account=? AND folder=?", (uid, int(not partial), int(score >= a['threshold']), int(partial), aid, name))
                        _mg_context316.progress_done(c, aid, name, checked=int(not partial), suspect=int(score >= a['threshold']), partial=int(partial))
                        c.execute('DELETE FROM account_retry WHERE account=? AND rev=?', (aid, a['rev']))
                        c.execute("UPDATE accounts SET status='Analisi cartella aggiuntiva in corso' WHERE id=? AND (status LIKE 'Errore motore Rspamd:%' OR status LIKE 'Errore % · recovery automatico:%')", (aid,))
                        _mg_context316.event(c, aid, uid, score, 'Cartella ' + name + ' · ' + ('Analisi parziale' if partial else 'Sospetto' if score >= a['threshold'] else 'Legittimo') + (' (cache Gmail, sola lettura)' if hit is not None else ' (sola lettura)'))
                        if _mg_context316.av_retry_needed(details, _mg_context316.professional_policy(c, aid)):
                            _mg_context316.record_failure(c, aid, name, validity, uid)
                            c.execute("UPDATE failed_messages SET state='Antivirus non completato: riesame manuale in sola lettura' WHERE account=? AND folder=? AND validity=? AND uid=?", (aid, name, validity, uid))
                        else:
                            c.execute('DELETE FROM failed_messages WHERE account=? AND folder=? AND validity=? AND uid=?', (aid, name, validity, uid))
                        c.execute('DELETE FROM folder_failures WHERE account=? AND folder=? AND validity=? AND uid=?', (aid, name, validity, uid))
                if len(uids) <= limit:
                    with _mg_context316.LOCK.shared(), _mg_context316.db() as c:
                        if valid(c):
                            c.execute('UPDATE scan_folders SET cursor=?,status=? WHERE account=? AND folder=?', (end, 'In pari' if end == upper else 'Ricerca in corso', aid, name))
                            c.execute('DELETE FROM account_retry WHERE account=? AND rev=?', (aid, a['rev']))
                            c.execute("UPDATE accounts SET status='Cartella aggiuntiva: connessione ripristinata' WHERE id=? AND status LIKE 'Errore % · recovery automatico:%'", (aid,))
        except _mg_context316.RspamdUnavailable as exc:
            _mg_context316.engine_backoff(a, exc, name)
        except Exception as exc:
            if not _mg_context316.recovery_backoff(a, exc, name):
                with _mg_context316.LOCK.shared(), _mg_context316.db() as c:
                    if valid(c):
                        c.execute('UPDATE scan_folders SET status=? WHERE account=? AND folder=?', ('Errore connessione/cartella: ' + type(exc).__name__, aid, name))
    _mg_context316.scan_extra = scan_extra
