def bind(_mg_context316):
    # The scheduler publishes only the account ID of the first eligible queued
    # operation. Reading this scalar is safe between committed messages.
    _mg_context316.MANUAL_PRIORITY_ACCOUNT_V4410 = None

    def manual_account_v4410(row):
        if not row:return None
        try:
            p=_mg_context316.json.loads(row['payload'])
            aid=p['identity'][1] if row['kind']=='quarantine' else p['account']
            return aid if type(aid) is int and aid>0 else None
        except (ValueError,TypeError,KeyError,IndexError):
            return None
    _mg_context316.manual_account_v4410=manual_account_v4410

    def manual_priority_v4410(aid):
        # Never interrupt an explicit manual retry or the currently executing
        # operation; only the background observation may yield.
        return _mg_context316.SCAN_CONTEXT.get() and _mg_context316.MANUAL_PRIORITY_ACCOUNT_V4410==aid
    _mg_context316.manual_priority_v4410=manual_priority_v4410

    def inbox_due(a):
        if 'in pari' not in a['status'].lower():
            return True
        with _mg_context316.db() as c:
            r = c.execute("SELECT updated,pending FROM scan_progress WHERE account=? AND folder='INBOX'", (a['id'],)).fetchone()
        return not r or r['pending'] != 0 or _mg_context316.time.time() - r['updated'] >= 30
    _mg_context316.inbox_due = inbox_due

    @_mg_context316.serialized_account(lambda a, *args, **kwargs: a, background=True)
    def account_round(a, force_scan=False):
        if not _mg_context316.memory_available():
            return
        if _mg_context316.maintenance() or (_mg_context316.STATE / 'update-request.json').exists():
            return
        marker = _mg_context316.SCAN_CONTEXT.set(True)
        with _mg_context316.ROUND_HEALTH_LOCK:
            _mg_context316.ROUND_HEALTH[a['id']] = _mg_context316.time.monotonic()
        try:
            with _mg_context316.db() as c:
                queued = c.execute('SELECT requested FROM professional_scan WHERE account=? AND rev=?', (a['id'], a['rev'])).fetchone()
            if _mg_context316.manual_priority_v4410(a['id']):return
            if _mg_context316.retry_allowed(a):
                if _mg_context316.inbox_enabled(a['id']) and (_mg_context316.inbox_due(a) or force_scan or queued or _mg_context316.WAKE.is_set()):
                    _mg_context316.scan(a)
                if _mg_context316.manual_priority_v4410(a['id']):return
                if _mg_context316.retry_allowed(a) and _mg_context316.inbox_enabled(a['id']) and _mg_context316.due_av_retry(a):
                    with _mg_context316.db() as c:
                        fresh = _mg_context316.current(c, a)
                    if fresh:
                        _mg_context316.scan(fresh, av_retry=True)
                if _mg_context316.manual_priority_v4410(a['id']):return
                with _mg_context316.db() as c:
                    fresh = _mg_context316.current(c, a)
                backlog = bool(fresh and _mg_context316.inbox_enabled(a['id']) and ('in pari' not in fresh['status'].casefold()))
                with _mg_context316.ROUND_PRIORITY_LOCK:
                    key = (str(_mg_context316.STATE), a['id'], a['rev'])
                    count = _mg_context316.ROUND_PRIORITY.get(key, 0) + 1
                    if len(_mg_context316.ROUND_PRIORITY) >= 256:
                        _mg_context316.ROUND_PRIORITY.clear()
                    _mg_context316.ROUND_PRIORITY[key] = count
                auxiliary_due = not backlog or count % 4 == 0
                if _mg_context316.retry_allowed(a) and fresh and auxiliary_due:
                    _mg_context316.scan_extra(fresh)
                elif backlog:
                    _mg_context316.perf_add(extra_deferred=1)
                if _mg_context316.manual_priority_v4410(a['id']):return
                if auxiliary_due and (not _mg_context316.maintenance()) and _mg_context316.retry_allowed(a):
                    _mg_context316.junk_sync_step(a['id'])
                    _mg_context316.reference_periodic_v323(a['id'])
            if queued and (not _mg_context316.maintenance()) and (not (_mg_context316.STATE / 'update-request.json').exists()) and _mg_context316.retry_allowed(a):
                with _mg_context316.db() as c:
                    fresh = _mg_context316.current(c, a)
                    if fresh and 'errore' not in fresh['status'].casefold():
                        c.execute('DELETE FROM professional_scan WHERE account=? AND rev=? AND requested=?', (a['id'], a['rev'], queued[0]))
        finally:
            with _mg_context316.ROUND_HEALTH_LOCK:
                _mg_context316.ROUND_HEALTH.pop(a['id'], None)
            _mg_context316.SCAN_CONTEXT.reset(marker)
    _mg_context316.account_round = account_round

    def run_account_rounds(executor, accounts, force_scan):
        futures = {executor.submit(_mg_context316.account_round, a, force_scan): a['id'] for a in accounts}
        for future in _mg_context316.concurrent.futures.as_completed(futures):
            try:
                future.result()
            except Exception as exc:
                _mg_context316.LOG.warning('Ciclo casella %s: %s', futures[future], type(exc).__name__)
    _mg_context316.run_account_rounds = run_account_rounds

    def account_delay(aid):
        now = int(_mg_context316.time.time())
        with _mg_context316.db() as c:
            a = c.execute('SELECT enabled,rev,status FROM accounts WHERE id=?', (aid,)).fetchone()
            if not a or not a['enabled']:
                return 30
            retry = c.execute('SELECT next_try FROM account_retry WHERE account=? AND rev=?', (aid, a['rev'])).fetchone()
            sync = c.execute('SELECT next_try FROM junk_sync_v290 WHERE account=?', (aid,)).fetchone()
            if retry and retry[0] > now:
                return max(1, min(30, retry[0] - now))
            busy = any((v in a['status'].lower() for v in ('ricerca in corso', 'analisi in corso', 'errore analisi')))
            busy = busy or c.execute("SELECT 1 FROM scan_folders WHERE account=? AND (status IN ('Ricerca in corso','Analisi in corso','In attesa','Connessione') OR status LIKE 'Errore analisi:%') LIMIT 1", (aid,)).fetchone()
            if busy or (sync and sync[0] <= now):
                return _mg_context316.BUSY_DELAY
            return max(1, min(30, sync[0] - now)) if sync else 30
    _mg_context316.account_delay = account_delay

    def dispatch_due(executor, accounts, pending, due, force, now):
        slots = max(0, _mg_context316.ACCOUNT_WORKERS - len(pending))
        ordered = sorted((a for a in accounts if a['id'] not in pending and due.get(a['id'], 0) <= now), key=lambda a: (due.get(a['id'], 0), a['id']))
        for a in ordered[:slots]:
            aid = a['id']
            pending[aid] = executor.submit(_mg_context316.account_round, a, aid in force)
            force.discard(aid)
        return min(slots, len(ordered))
    _mg_context316.dispatch_due = dispatch_due
    _mg_context316.IDLE_SECONDS = 120
    _mg_context316.IDLE_WORKERS = 2
    _mg_context316.IDLE_DIRTY = set()
    _mg_context316.IDLE_DIRTY_LOCK = _mg_context316.threading.Lock()

    def idle_notification(client):
        caps = _mg_context316.ok(client.capability())
        if not any((isinstance(x, bytes) and b'IDLE' in x.upper().split() for x in caps)):
            return 'unsupported'
        _mg_context316.ok(client.select(_mg_context316.quote('INBOX'), readonly=True))
        if hasattr(client, 'idle'):
            with client.idle(duration=_mg_context316.IDLE_SECONDS) as responses:
                for name, data in responses:
                    if name in ('EXISTS', 'RECENT', 'EXPUNGE', 'BYE'):
                        return 'changed'
            return 'timeout'
        tag = b'MG' + _mg_context316.secrets.token_hex(8).encode('ascii')
        try:
            client.sock.settimeout(_mg_context316.IDLE_SECONDS)
            client.send(tag + b' IDLE\r\n')
            line = client.readline()
            if not line:
                return 'closed'
            if not line.startswith(b'+'):
                return 'unsupported'
            deadline = _mg_context316.time.monotonic() + _mg_context316.IDLE_SECONDS
            changed = False
            while _mg_context316.time.monotonic() < deadline:
                client.sock.settimeout(max(0.1, deadline - _mg_context316.time.monotonic()))
                line = client.readline()
                if not line or line.startswith(b'* BYE'):
                    return 'closed'
                if _mg_context316.re.fullmatch(b'\\* [0-9]+ (?:EXISTS|RECENT|EXPUNGE)\\r?\\n', line):
                    changed = True
                    break
                if not line.startswith(b'* ') or _mg_context316.re.search(b'\\{[0-9]+\\+?\\}\\r?\\n$', line):
                    return 'closed'
            client.sock.settimeout(5)
            client.send(b'DONE\r\n')
            for _ in range(32):
                line = client.readline()
                if line.startswith(tag + b' OK'):
                    return 'changed' if changed else 'timeout'
                if not line or line.startswith(tag + b' ') or line.startswith(b'* BYE') or _mg_context316.re.search(b'\\{[0-9]+\\+?\\}\\r?\\n$', line):
                    return 'closed'
            return 'closed'
        except (TimeoutError, _mg_context316.socket.timeout):
            return 'timeout'
        except (OSError, _mg_context316.imaplib.IMAP4.error):
            return 'error'
        finally:
            with _mg_context316.contextlib.suppress(Exception):
                client.shutdown()
            with _mg_context316.contextlib.suppress(Exception):
                client.sock.close()
    _mg_context316.idle_notification = idle_notification

    def idle_watch(a):
        if _mg_context316.maintenance() or not _mg_context316.retry_allowed(a) or _mg_context316.restricted_account(a) or (not _mg_context316.inbox_enabled(a['id'])):
            return 'skip'
        try:
            with _mg_context316.authenticated_mailbox(a, dedicated_idle=True) as client:
                result = _mg_context316.idle_notification(client)
            if result == 'changed':
                with _mg_context316.IDLE_DIRTY_LOCK:
                    _mg_context316.IDLE_DIRTY.add((a['id'], a['rev']))
            return result
        except (OSError, ValueError, RuntimeError, _mg_context316.imaplib.IMAP4.error):
            return 'error'
    _mg_context316.idle_watch = idle_watch

    def idle_schedule(executor, accounts, pending, due, now):
        for key, job in list(pending.items()):
            if not job.done():
                continue
            pending.pop(key)
            try:
                result = job.result()
            except Exception:
                result = 'error'
            due[key] = now + (1 if result in ('changed', 'timeout') else 300)
        keys = {(a['id'], a['rev']) for a in accounts}
        for key in list(due):
            if key not in keys:
                due.pop(key, None)
        for a in sorted(accounts, key=lambda a: (due.get((a['id'], a['rev']), 0), a['id'])):
            key = (a['id'], a['rev'])
            if len(pending) >= _mg_context316.IDLE_WORKERS:
                break
            if key in pending or due.get(key, 0) > now or 'in pari' not in a['status'].lower():
                continue
            if any((other[0] == a['id'] for other in pending)):
                continue
            pending[key] = executor.submit(_mg_context316.idle_watch, a)
    _mg_context316.idle_schedule = idle_schedule

    def new_scan_requests(rows, seen):
        current = {r[0]: (r[1], r[2]) for r in rows}
        changed = {aid for aid, token in current.items() if seen.get(aid) != token}
        seen.clear()
        seen.update(current)
        return changed
    _mg_context316.new_scan_requests = new_scan_requests
    _mg_context316.WORKER_TICK = _mg_context316.time.monotonic()
    _mg_context316.MANUAL_JOB_STARTED = 0.0

    def worker():
        pending = {}
        due = {}
        force = set()
        sweep = 0
        manual_turn = True
        wake = True
        seen_requests = {}
        executor = _mg_context316.concurrent.futures.ThreadPoolExecutor(max_workers=_mg_context316.ACCOUNT_WORKERS, thread_name_prefix='mg-imap')
        idle_executor = _mg_context316.concurrent.futures.ThreadPoolExecutor(max_workers=_mg_context316.IDLE_WORKERS, thread_name_prefix='mg-idle')
        idle_pending = {}
        idle_due = {}
        manual_executor = _mg_context316.concurrent.futures.ThreadPoolExecutor(max_workers=1, thread_name_prefix='mg-manual')
        manual_future = None
        recovery_future=False
        recovery_after=0
        recovery_due=0
        while True:
            try:
                now = _mg_context316.time.monotonic()
                _mg_context316.WORKER_TICK = now
                if manual_future is not None and manual_future.done():
                    try:
                        result=manual_future.result()
                        if recovery_future:recovery_after=result
                    except Exception as exc:
                        _mg_context316.LOG.warning('Coda manuale: %s', type(exc).__name__)
                    manual_future = None
                    recovery_future=False
                    _mg_context316.MANUAL_JOB_STARTED = 0.0
                    manual_turn = True
                for aid, future in list(pending.items()):
                    if not future.done():
                        continue
                    pending.pop(aid)
                    try:
                        future.result()
                    except Exception as exc:
                        _mg_context316.LOG.warning('Ciclo casella %s: %s', aid, type(exc).__name__)
                    due[aid] = now + (0 if aid in force else _mg_context316.account_delay(aid))
                if now - sweep > 60:
                    _mg_context316.cache_maintenance()
                    _mg_context316.professional_maintenance()
                    sweep = now
                with _mg_context316.db() as c:
                    accounts = c.execute('SELECT * FROM accounts WHERE enabled=1 AND NOT EXISTS(SELECT 1 FROM restore_batch_v318 b WHERE b.account=accounts.id) ORDER BY id').fetchall()
                    manual_row = None if _mg_context316.manual_paused(c) else c.execute("SELECT kind,payload FROM manual_tasks WHERE state='In attesa' AND NOT EXISTS(SELECT 1 FROM manual_retry_v315 r WHERE r.task=manual_tasks.id AND r.next_try>?) AND NOT EXISTS (SELECT 1 FROM accounts a WHERE a.id=CASE WHEN json_valid(manual_tasks.payload) THEN CASE WHEN manual_tasks.kind='quarantine' THEN json_extract(manual_tasks.payload,'$.identity[1]') ELSE json_extract(manual_tasks.payload,'$.account') END END AND (EXISTS(SELECT 1 FROM move_intent mi WHERE mi.account=a.id) OR EXISTS(SELECT 1 FROM quarantine q WHERE q.account=a.id AND q.state='Esito da verificare') OR EXISTS(SELECT 1 FROM learn_intent li WHERE li.account=a.id AND NOT EXISTS(SELECT 1 FROM professional_learn_uncertain u WHERE u.account=li.account AND u.fingerprint=li.fingerprint AND u.acknowledged>0)) OR EXISTS(SELECT 1 FROM professional_learn_uncertain lu WHERE lu.account=a.id AND lu.acknowledged=0) OR EXISTS(SELECT 1 FROM restore_batch_v318 b WHERE b.account=a.id AND b.phase='review'))) ORDER BY CASE WHEN json_valid(payload) THEN CASE WHEN json_extract(payload,'$.action')='junk-deferred' THEN 1 ELSE 0 END ELSE 0 END,id LIMIT 1", (int(_mg_context316.time.time()),)).fetchone()
                    pool_accounts = list(accounts)
                    pool_accounts.extend(c.execute("SELECT a.* FROM accounts a JOIN restore_batch_v318 b ON b.account=a.id WHERE b.phase='active'").fetchall())
                    if manual_row:
                        try:
                            mp317 = _mg_context316.json.loads(manual_row['payload'])
                            ma317 = int(mp317['identity'][1] if manual_row['kind'] == 'quarantine' else mp317['account'])
                            if not any(a['id'] == ma317 for a in accounts):
                                extra317 = c.execute('SELECT * FROM accounts WHERE id=?', (ma317,)).fetchone()
                                if extra317:
                                    pool_accounts.append(extra317)
                        except (ValueError, TypeError, KeyError, IndexError):
                            pass
                    queued_ids = _mg_context316.new_scan_requests(c.execute('SELECT p.account,p.rev,p.requested FROM professional_scan p JOIN accounts a ON a.id=p.account AND a.rev=p.rev WHERE a.enabled=1 AND NOT EXISTS(SELECT 1 FROM account_retry r WHERE r.account=a.id AND r.rev=a.rev AND r.next_try>?)', (int(_mg_context316.time.time()),)), seen_requests)
                ids = {a['id'] for a in accounts}
                if wake:
                    force.update(ids)
                    for aid in ids:
                        due[aid] = min(due.get(aid, now), now)
                for aid in (_mg_context316.consume_scan_requests() | queued_ids) & ids:
                    force.add(aid)
                    due[aid] = now
                force.intersection_update(ids)
                for aid in list(due):
                    if aid not in ids and aid not in pending:
                        due.pop(aid, None)
                paused = _mg_context316.maintenance() or (_mg_context316.STATE / 'update-request.json').exists()
                _mg_context316.prune_scan_pool({_mg_context316.scan_pool_key(a) for a in pool_accounts}, force=paused)
                _mg_context316.MANUAL_PRIORITY_ACCOUNT_V4410 = None if paused else _mg_context316.manual_account_v4410(manual_row)
                if not paused:
                    with _mg_context316.IDLE_DIRTY_LOCK:
                        dirty = set(_mg_context316.IDLE_DIRTY)
                        _mg_context316.IDLE_DIRTY.clear()
                    for a in accounts:
                        if (a['id'], a['rev']) in dirty:
                            force.add(a['id'])
                            due[a['id']] = now
                    _mg_context316.idle_schedule(idle_executor, accounts, idle_pending, idle_due, now)
                    reserved = _mg_context316.MANUAL_PRIORITY_ACCOUNT_V4410
                    if manual_future is None and now>=recovery_due and _mg_context316.memory_available():
                        recovery_due=now+60
                        recovery_future=True
                        _mg_context316.MANUAL_JOB_STARTED=now
                        manual_future=manual_executor.submit(_mg_context316.recovery_tick_v438,recovery_after)
                    elif manual_row and manual_turn and (manual_future is None) and _mg_context316.memory_available():
                        _mg_context316.MANUAL_JOB_STARTED = now
                        manual_future = manual_executor.submit(_mg_context316.manual_step)
                        manual_turn = False
                    elif manual_future is None:
                        manual_turn = True
                    _mg_context316.dispatch_due(executor, [a for a in accounts if a['id'] != reserved], pending, due, force, now)
            except Exception as exc:
                _mg_context316.MANUAL_PRIORITY_ACCOUNT_V4410=None
                _mg_context316.LOG.error('Worker: %s', type(exc).__name__)
            wake = _mg_context316.WAKE.wait(1 if pending or manual_future is not None else 3)
            _mg_context316.WAKE.clear()
    _mg_context316.worker = worker
