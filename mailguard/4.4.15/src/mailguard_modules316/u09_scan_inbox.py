def bind(_mg_context316):

    def inbox_lane(c, row, validity, upper):
        """Split historical backlog at a fixed UIDNEXT boundary, interleave new mail.
    accounts.cursor always means a contiguous processed prefix, even on rollback.
    This method must run in the same transaction as the account/revision check.
    """
        aid = row['id']
        cursor = row['cursor']
        lane = c.execute('SELECT * FROM inbox_lanes_v291 WHERE account=?', (aid,)).fetchone()
        if lane and (lane['validity'] != validity or lane['boundary'] < cursor or lane['recent'] > upper):
            c.execute('DELETE FROM inbox_lanes_v291 WHERE account=?', (aid,))
            lane = None
        if lane and cursor == lane['boundary']:
            cursor = lane['recent']
            c.execute('UPDATE accounts SET cursor=? WHERE id=?', (cursor, aid))
            c.execute('DELETE FROM inbox_lanes_v291 WHERE account=?', (aid,))
            lane = None
        if not lane and row['history'] and (cursor < upper):
            c.execute('INSERT INTO inbox_lanes_v291(account,validity,boundary,recent) VALUES(?,?,?,?)', (aid, validity, upper, upper))
            lane = c.execute('SELECT * FROM inbox_lanes_v291 WHERE account=?', (aid,)).fetchone()
        if not lane:
            return ('history', cursor, upper, False)
        if lane['recent'] < upper and lane['prefer_recent']:
            c.execute('UPDATE inbox_lanes_v291 SET prefer_recent=0 WHERE account=?', (aid,))
            return ('recent', lane['recent'], upper, True)
        c.execute('UPDATE inbox_lanes_v291 SET prefer_recent=1 WHERE account=?', (aid,))
        return ('history', cursor, lane['boundary'], lane['boundary'] != upper)
    _mg_context316.inbox_lane = inbox_lane

    def inbox_advance(c, aid, lane, uid, upper, final=False):
        """Commit each analysed UID with its counter. Merge lanes only after the prefix is complete."""
        state = c.execute('SELECT * FROM inbox_lanes_v291 WHERE account=?', (aid,)).fetchone()
        if lane == 'recent':
            if not state or not state['recent'] <= uid <= upper:
                raise ValueError('Checkpoint recente non valido')
            c.execute('UPDATE inbox_lanes_v291 SET recent=? WHERE account=?', (uid, aid))
        else:
            if state and uid > state['boundary']:
                raise ValueError('Checkpoint storico non valido')
            c.execute('UPDATE accounts SET cursor=? WHERE id=?', (uid, aid))
            if state and uid == state['boundary']:
                c.execute('UPDATE accounts SET cursor=? WHERE id=?', (state['recent'], aid))
                c.execute('DELETE FROM inbox_lanes_v291 WHERE account=?', (aid,))
        cursor = c.execute('SELECT cursor FROM accounts WHERE id=?', (aid,)).fetchone()[0]
        complete = cursor >= upper
        msg = 'INBOX · scansione in pari' if complete else 'INBOX · analisi in corso (nuova posta)' if lane == 'recent' else 'INBOX · ricerca in corso' if final else 'INBOX · analisi in corso (storico)'
        c.execute('UPDATE accounts SET status=? WHERE id=?', (msg, aid))
        if complete:
            c.execute("UPDATE scan_progress SET pending=0 WHERE account=? AND folder='INBOX'", (aid,))
    _mg_context316.inbox_advance = inbox_advance

    def av_retry_needed(details, policy):
        if not isinstance(details, dict):
            return False
        av = details.get('antivirus')
        return av in ('error', 'absent', 'busy', 'timeout', 'unavailable') or (av == 'disabled' and bool(policy.get('require_av')))
    _mg_context316.av_retry_needed = av_retry_needed

    def defer_av(c, a, validity, uid):
        aid = a['id']
        rev = a['rev']
        now = int(_mg_context316.time.time())
        prev = c.execute('SELECT attempts FROM av_retry_v310 WHERE account=? AND validity=? AND uid=? AND rev=?', (aid, validity, uid, rev)).fetchone()
        count = min(10, (prev[0] if prev else 0) + 1)
        c.execute('INSERT OR REPLACE INTO av_retry_v310 VALUES(?,?,?,?,?,?)', (aid, validity, uid, rev, count, now + min(900, 30 * 2 ** (count - 1))))
        _mg_context316.record_failure(c, aid, 'INBOX', validity, uid)
        c.execute("UPDATE failed_messages SET state='Antivirus non completato: riesame automatico' WHERE account=? AND folder='INBOX' AND validity=? AND uid=?", (aid, validity, uid))
    _mg_context316.defer_av = defer_av

    def due_av_retry(a):
        if _mg_context316.av_mode() == 'off':
            return False
        with _mg_context316.db() as c:
            return bool(c.execute('SELECT 1 FROM av_retry_v310 WHERE account=? AND rev=? AND next_try<=? LIMIT 1', (a['id'], a['rev'], int(_mg_context316.time.time()))).fetchone())
    _mg_context316.due_av_retry = due_av_retry

    @_mg_context316.serialized_account(lambda a, *args, **kwargs: a, background=True)
    def scan(a, av_retry=False):
        if _mg_context316.restricted_account(a):
            _mg_context316.status(a, 'Sospesa: casella istituzionale non autorizzata al motore condiviso')
            return
        if not _mg_context316.inbox_enabled(a['id']):
            return
        client = None
        lease = None
        error = (None, None, None)
        try:
            lease = _mg_context316.authenticated_mailbox(a)
            client = lease.__enter__()
            caps = b' '.join(_mg_context316.ok(client.capability())).upper().split()
            junk_floor = None
            if a['active']:
                if _mg_context316.maintenance():
                    return
                if b'MOVE' not in caps:
                    raise _mg_context316.JunkDestinationError('Il server IMAP non supporta MOVE: usare simulazione o il client di posta')
                junk_validity = _mg_context316.verify_junk(client, a)
                junk_floor = _mg_context316.optional_uidnext(client)
            total = _mg_context316.selected_count(client.select('INBOX', readonly=not bool(a['active'])))
            validity = _mg_context316.response_int(client, 'UIDVALIDITY')
            upper = _mg_context316.response_int(client, 'UIDNEXT') - 1
            with _mg_context316.LOCK.shared(), _mg_context316.db() as c:
                row = _mg_context316.current(c, a)
                if not row:
                    return
                if (row['active'] or av_retry) and _mg_context316.move_blocked(c, a['id']):
                    c.execute("UPDATE accounts SET active=0,enabled=0,rev=rev+1,status='Esito MOVE da verificare in Diagnostica' WHERE id=?", (a['id'],))
                    return
                if row['validity'] is not None and row['validity'] != validity:
                    c.execute("UPDATE accounts SET enabled=0,active=0,rev=rev+1,status='UIDVALIDITY cambiata: verificare e riattivare con nuova scansione' WHERE id=?", (a['id'],))
                    return
                cursor = row['cursor']
                if cursor is None:
                    cursor = 0 if row['history'] else upper
                    c.execute('UPDATE accounts SET validity=?,cursor=? WHERE id=?', (validity, cursor, a['id']))
                    row = dict(row, cursor=cursor)
                if av_retry:
                    lane, target, split = ('retry', upper, False)
                    deferred = c.execute('SELECT uid FROM av_retry_v310 WHERE account=? AND validity=? AND rev=? AND next_try<=? ORDER BY next_try,uid LIMIT 1', (a['id'], validity, a['rev'], int(_mg_context316.time.time()))).fetchone()
                    if not deferred:
                        return
                    retry_uid = deferred[0]
                    c.execute('UPDATE av_retry_v310 SET next_try=? WHERE account=? AND validity=? AND uid=?', (int(_mg_context316.time.time()) + 120, a['id'], validity, retry_uid))
                else:
                    lane, cursor, target, split = _mg_context316.inbox_lane(c, row, validity, upper)
            if av_retry and (not _mg_context316.exact_uid_search(client, retry_uid, retry_uid, 1)):
                with _mg_context316.LOCK.shared(), _mg_context316.db() as c:
                    if _mg_context316.current(c, a) and (not _mg_context316.maintenance()):
                        c.execute('DELETE FROM av_retry_v310 WHERE account=? AND validity=? AND uid=?', (a['id'], validity, retry_uid))
                        c.execute("DELETE FROM failed_messages WHERE account=? AND folder='INBOX' AND validity=? AND uid=?", (a['id'], validity, retry_uid))
                        _mg_context316.event(c, a['id'], retry_uid, None, 'Riesame antivirus: UID non più presente in INBOX (nessun MOVE)')
                return
            with _mg_context316.LOCK.shared(), _mg_context316.db() as c:
                if not _mg_context316.current(c, a):
                    return
                _mg_context316.progress_snapshot(c, a['id'], 'INBOX', total)
            if not av_retry and cursor >= upper:
                with _mg_context316.LOCK.shared(), _mg_context316.db() as c:
                    if _mg_context316.current(c, a):
                        _mg_context316.progress_snapshot(c, a['id'], 'INBOX', total, 0)
                        c.execute('DELETE FROM account_retry WHERE account=? AND rev=?', (a['id'], a['rev']))
                _mg_context316.status(a, 'INBOX · in pari: nessun nuovo UID da analizzare')
                return
            if av_retry:
                uids, end, pending = ([retry_uid], retry_uid, None)
            else:
                uids, end, pending = _mg_context316.scan_search(client, a, 'INBOX', validity, cursor, target, total, not bool(a['active']))
            with _mg_context316.LOCK.shared(), _mg_context316.db() as c:
                if not _mg_context316.current(c, a) or _mg_context316.maintenance():
                    return
                if not av_retry:
                    _mg_context316.progress_snapshot(c, a['id'], 'INBOX', total, None if split else pending)
                c.execute('UPDATE accounts SET status=? WHERE id=?', (('INBOX · riesame antivirus in corso' if av_retry else 'INBOX · analisi in corso (nuova posta)' if lane == 'recent' else 'INBOX · analisi in corso (storico)') if uids else 'INBOX · ricerca in corso', a['id']))
            limit = _mg_context316.batch_limit()
            batch = uids[:limit]
            deadline = _mg_context316.time.monotonic() + _mg_context316.SLICE_SECONDS
            if _mg_context316.manual_priority_v4410(a['id']) or (batch and not _mg_context316.slice_allowed(deadline, 0)):
                return
            gm = _mg_context316.gmail_metadata(client, a, batch)
            sizes = {uid: meta[0] for uid, meta in gm.items()} if gm else _mg_context316.batch_sizes(client, batch)
            prepared = {}
            prefetched = {}
            batch_fetch_supported = True
            for index, uid in enumerate(batch):
                if _mg_context316.manual_priority_v4410(a['id']) or not _mg_context316.slice_allowed(deadline, 0 if uid in prepared else index):
                    return
                with _mg_context316.db() as c:
                    if not _mg_context316.current(c, a):
                        return
                try:
                    size = _mg_context316.message_size(client, uid, sizes)
                    score = None
                    preview = b''
                    details = None
                    verdict_epoch = None
                    action = 'Saltato: dimensione oltre 25 MiB'
                    if size <= _mg_context316.MAX_BYTES:
                        item = prepared.pop(uid, None)
                        if item and (item[2] != _mg_context316.score_epoch() or _mg_context316.av_mode() != 'light' or len(item[0]) != size):
                            item = None
                        if not item and (not prefetched) and (not av_retry) and batch_fetch_supported and (_mg_context316.av_mode() != 'light'):
                            group = []
                            for candidate in batch[index:index + 4]:
                                if not 0 < sizes.get(candidate, 0) <= 1048576:
                                    break
                                group.append(candidate)
                            if len(group) > 1:
                                prefetched = _mg_context316.fetch_batch_bodies(client, group, sizes)
                                if not prefetched:
                                    batch_fetch_supported = False
                        preview = item[0] if item else prefetched.pop(uid, None)
                        if preview is None or len(preview) != size:
                            preview = _mg_context316.fetch_full_message(client, uid, size)
                        if not item and (not av_retry) and (not prepared):
                            prepared, _ = _mg_context316.prepare_av_batch(client, a, uid, preview, batch, index, sizes)
                            item = prepared.pop(uid, None)
                        gkey, gepoch, _ = _mg_context316.gmail_cache_lookup(dict(a, active=0), gm.get(uid), len(preview))
                        verdict_epoch = _mg_context316.score_epoch()
                        marker = _mg_context316.AV_BATCH.set((_mg_context316.hashlib.sha256(preview).digest(), item[1], item[2]) if item else None)
                        try:
                            score, details = _mg_context316.evaluate_message(preview, a)
                        finally:
                            _mg_context316.AV_BATCH.reset(marker)
                        if len(preview) == size:
                            _mg_context316.gmail_cache_store(a, gkey, gepoch, (score, details))
                        action = 'Legittimo' if score < a['threshold'] else 'Spam rilevato (simulazione)'
                    if size > _mg_context316.MAX_BYTES:
                        parts = _mg_context316.ok(client.uid('FETCH', str(uid), '(UID BODY.PEEK[HEADER]<0.65536>)'))
                        _mg_context316.check_uid(parts, uid)
                        chunks = [p[1] for p in parts if isinstance(p, tuple) and isinstance(p[1], bytes)]
                        if len(chunks) != 1 or not 0 < len(chunks[0]) < 65536:
                            raise ValueError('Header incompleto')
                        header = chunks[0]
                        if not header.endswith((b'\r\n\r\n', b'\n\n')):
                            raise ValueError('Header troncato')
                        partial = _mg_context316.partial_score(header + b'\r\n', a)
                        action = 'Analisi parziale: sospetto (nessun MOVE)' if partial >= a['threshold'] else 'Analisi parziale: nessun MOVE'
                except (ValueError, RuntimeError, _mg_context316.subprocess.SubprocessError) as exc:
                    if av_retry:
                        with _mg_context316.LOCK.shared(), _mg_context316.db() as c:
                            if _mg_context316.current(c, a):
                                _mg_context316.defer_av(c, a, validity, uid)
                        return
                    _mg_context316.invalidate_search(a, 'INBOX', validity)
                    with _mg_context316.LOCK.shared(), _mg_context316.db() as c:
                        if not _mg_context316.current(c, a):
                            return
                        c.execute('INSERT INTO scan_failures VALUES(?,?,?,1) ON CONFLICT(account,validity,uid) DO UPDATE SET attempts=attempts+1', (a['id'], validity, uid))
                        attempts = c.execute('SELECT attempts FROM scan_failures WHERE account=? AND validity=? AND uid=?', (a['id'], validity, uid)).fetchone()[0]
                        reason = _mg_context316.analysis_reason(exc)
                        _mg_context316.LOG.warning('Analisi account %s INBOX UID %s tentativo %s/3: %s', a['id'], uid, attempts, reason)
                        if attempts < 3:
                            msg = f'INBOX · errore analisi: UID {uid}, tentativo {attempts}/3 fallito · {reason} · ripresa automatica'
                            c.execute('UPDATE accounts SET status=? WHERE id=?', (msg, a['id']))
                            return
                        _mg_context316.record_failure(c, a['id'], 'INBOX', validity, uid)
                        c.execute("UPDATE failed_messages SET state=? WHERE account=? AND folder='INBOX' AND validity=? AND uid=?", ('Da riesaminare: ' + reason, a['id'], validity, uid))
                        _mg_context316.progress_done(c, a['id'], 'INBOX', errors=1)
                        _mg_context316.event(c, a['id'], uid, None, 'Analisi fallita 3 volte: ' + reason + ' · messaggio lasciato in INBOX')
                        _mg_context316.inbox_advance(c, a['id'], lane, uid, upper)
                        c.execute('DELETE FROM scan_failures WHERE account=? AND validity=? AND uid=?', (a['id'], validity, uid))
                    continue
                with _mg_context316.LOCK.shared(), _mg_context316.db() as c:
                    c.execute('BEGIN IMMEDIATE')
                    row = _mg_context316.current(c, a)
                    if not row:
                        return
                    if _mg_context316.maintenance():
                        return
                    if score is not None:
                        epoch_row = c.execute("SELECT value FROM engine_settings WHERE key='score_epoch_v290'").fetchone()
                        if not epoch_row or int(epoch_row[0]) != verdict_epoch:
                            c.execute("UPDATE accounts SET status='INBOX · analisi in corso: modello modificato, nuovo tentativo' WHERE id=?", (a['id'],))
                            return
                    restored = c.execute('SELECT 1 FROM restore_exceptions WHERE account=? AND validity=? AND uid=?', (a['id'], validity, uid)).fetchone()
                    if not restored and preview:
                        restored = _mg_context316.exact_protected(c, row, preview)
                    candidate = False
                    policy = _mg_context316.professional_policy(c, a['id'])
                    if score is not None:
                        candidate, reason = _mg_context316.policy_decision(row, score, details, policy, bool(restored))
                        learned_move=candidate and reason.startswith('AI addestrata:')
                        if learned_move and (not _mg_context316.ai_autonomous_v442(c) or _mg_context316.ai_move_capacity_v443(c,row['id'])<=0):
                            candidate=False;reason='AI: consenso assente o limite giornaliero raggiunto'
                        elif learned_move and row['active'] and not _mg_context316.reserve_ai_move_v443(c,row):
                            candidate=False;reason='AI: autorizzazione corrente non confermata'
                        if details is not None:
                            details = dict(details, decision='move' if candidate else 'keep', decision_reason=reason)
                        action = 'Spam rilevato (simulazione)' if candidate else 'Sotto soglia' if score < row['threshold'] and reason == 'Sotto soglia di politica' else 'Sospetto: ' + reason
                    if restored and not candidate:
                        action = 'Ripristinato: escluso dallo spostamento'
                    if candidate and row['active']:
                        gm320 = None
                        if str(a['host']).lower()=='imap.gmail.com' and b'X-GM-EXT-1' in caps:
                            meta320=gm.get(uid)
                            gm320=meta320[1] if meta320 and meta320[0]==len(preview) else _mg_context316.mg316_gmail_id(client,uid)
                        _mg_context316.begin_move(c, a['id'], 'INBOX', validity, uid, 'scan')
                        _mg_context316.save_move_evidence(c, a, row['folder'], junk_validity, junk_floor, preview)
                        # Keep the canonical crash recovery marker as the last
                        # event; detailed reasons are retained immediately before it.
                        _mg_context316.event(c, a['id'], uid, score, 'Motivo MOVE: '+reason)
                        _mg_context316.event(c, a['id'], uid, score, 'Tentativo MOVE')
                        c.commit()
                        try:
                            client.response('COPYUID')
                            _mg_context316.ok(client.uid('MOVE', str(uid), _mg_context316.quote(row['folder'])))
                            dest = _mg_context316.copyuid(client, uid)
                            if dest and dest[0] != junk_validity:
                                dest = None
                            if dest is None and gm320 is not None:
                                dest = _mg_context316.gmail_spam_destination_v320(client,gm320,row['folder'],junk_validity,validity)
                            if dest:
                                _mg_context316.remember_sample(c, a['id'], row['folder'], dest[0], dest[1], score, preview, 'Disponibile', details)
                            else:
                                _mg_context316.event(c, a['id'], uid, score, 'MOVE accettato senza COPYUID: sincronizzare spam dal provider')
                            c.execute("UPDATE quarantine SET state='Spostato' WHERE account=? AND folder='INBOX' AND validity=? AND uid=? AND state='INBOX'", (a['id'], validity, uid))
                        except Exception:
                            c.execute("UPDATE accounts SET active=0,enabled=0,rev=rev+1,status='Esito MOVE incerto: verificare la casella prima di riprendere' WHERE id=?", (a['id'],))
                            c.commit()
                            error = _mg_context316.sys.exc_info()
                            return
                        _mg_context316.count_move(c, a['id'], False, dest)
                        c.execute('DELETE FROM move_intent WHERE account=?', (a['id'],))
                        c.execute('UPDATE accounts SET enabled=1,active=1 WHERE id=?', (a['id'],))
                        action = 'MOVE accettato dal server'
                    if score is not None and action != 'MOVE accettato dal server':
                        _mg_context316.remember_sample(c, a['id'], 'INBOX', validity, uid, score, preview, 'INBOX', details)
                    _mg_context316.event(c, a['id'], uid, score, action)
                    if action == 'MOVE accettato dal server' and _mg_context316.av_retry_needed(details, policy):
                        _mg_context316.event(c, a['id'], uid, score, 'Antivirus non completato: MOVE autorizzato dalla politica antispam indipendente')
                    deferred = action != 'MOVE accettato dal server' and (_mg_context316.av_retry_needed(details, policy) or (av_retry and score is None))
                    if deferred:
                        _mg_context316.defer_av(c, row, validity, uid)
                    else:
                        c.execute('DELETE FROM av_retry_v310 WHERE account=? AND validity=? AND uid=?', (a['id'], validity, uid))
                        c.execute('DELETE FROM failed_messages WHERE account=? AND folder=? AND validity=? AND uid=?', (a['id'], 'INBOX', validity, uid))
                    if not av_retry:
                        _mg_context316.progress_done(c, a['id'], 'INBOX', checked=int(score is not None), suspect=int(candidate or (score is not None and score >= row['threshold']) or (score is None and action.startswith('Analisi parziale: sospetto'))), partial=int(score is None))
                    c.execute('DELETE FROM scan_failures WHERE account=? AND validity=? AND uid=?', (a['id'], validity, uid))
                    c.execute('DELETE FROM account_retry WHERE account=? AND rev=?', (a['id'], a['rev']))
                    if not av_retry:
                        _mg_context316.inbox_advance(c, a['id'], lane, uid, upper)
            if not av_retry and len(uids) <= limit:
                with _mg_context316.LOCK.shared(), _mg_context316.db() as c:
                    if _mg_context316.current(c, a):
                        merged = c.execute('SELECT cursor FROM accounts WHERE id=?', (a['id'],)).fetchone()[0]
                        if lane == 'history' and merged > end:
                            pass
                        else:
                            _mg_context316.inbox_advance(c, a['id'], lane, end, upper, final=True)
                        c.execute('DELETE FROM account_retry WHERE account=? AND rev=?', (a['id'], a['rev']))
        except _mg_context316.JunkDestinationError as exc:
            _mg_context316.status(a, str(exc))
            _mg_context316.backoff(a)
        except _mg_context316.RspamdUnavailable as exc:
            _mg_context316.engine_backoff(a, exc)
        except Exception as exc:
            error = _mg_context316.sys.exc_info()
            if not _mg_context316.recovery_backoff(a, exc):
                _mg_context316.status(a, 'Errore: ' + type(exc).__name__ + ' · verificare connessione, credenziali, cartella e log')
                _mg_context316.LOG.warning('Account %s: %s', a['id'], type(exc).__name__)
                _mg_context316.backoff(a)
        finally:
            if client and lease:
                with _mg_context316.contextlib.suppress(Exception):
                    lease.__exit__(*error)
    _mg_context316.scan = scan
