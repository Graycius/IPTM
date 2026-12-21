def bind(_mg_context316):

    def copyuid(client, source):
        try:
            _, values = client.response('COPYUID')
            if not isinstance(values, (list, tuple)):
                return None
            found = set()
            for v in values:
                if v is None:
                    continue
                if not isinstance(v, bytes):
                    return None
                m = _mg_context316.re.fullmatch(rb'([1-9][0-9]{0,9}) +([1-9][0-9]{0,9})(?::([1-9][0-9]{0,9}))? +([1-9][0-9]{0,9})(?::([1-9][0-9]{0,9}))?', v.strip())
                if not m:
                    return None
                a,b,c,d,e = [int(x) if x else None for x in m.groups()]
                if b != source or c not in (None,b) or e not in (None,d) or any(x is not None and x > 4294967295 for x in (a,b,c,d,e)):
                    return None
                found.add((a,d))
            return next(iter(found)) if len(found)==1 else None
        except (AttributeError, TypeError, ValueError):
            return None

    def mg316_gmail_id(client, uid):
        try:
            data = _mg_context316.ok(client.uid('FETCH', str(uid), '(UID X-GM-MSGID)'))
            _mg_context316.check_uid(data, uid)
            ids = [int(m.group(1)) for item in data if isinstance(item, bytes) for m in _mg_context316.re.finditer(rb'\bX-GM-MSGID\s+([0-9]{1,20})\b', item, _mg_context316.re.I)]
            return ids[0] if len(ids)==1 and 0<ids[0]<2**64 else None
        except _mg_context316.imaplib.IMAP4.abort:
            raise
        except (ValueError, RuntimeError, _mg_context316.imaplib.IMAP4.error):
            return None

    def mg316_gmail_destination(client, msgid, target_validity):
        if not msgid:
            return None
        try:
            _mg_context316.ok(client.select('INBOX', readonly=True))
            if _mg_context316.response_int(client,'UIDVALIDITY') != target_validity:
                return None
            data = _mg_context316.ok(client.uid('SEARCH',None,'X-GM-MSGID',str(msgid)))
            if len(data)!=1 or not isinstance(data[0],bytes) or not _mg_context316.re.fullmatch(rb'[1-9][0-9]{0,9}',data[0].strip()):
                return None
            uid=int(data[0])
            if not 0<uid<=4294967295 or _mg_context316.mg316_gmail_id(client,uid)!=msgid:
                return None
            return (target_validity,uid)
        except (ValueError, RuntimeError, OSError, _mg_context316.imaplib.IMAP4.error):
            return None
    _mg_context316.mg316_gmail_id = mg316_gmail_id
    _mg_context316.mg316_gmail_destination = mg316_gmail_destination
    _mg_context316.copyuid = copyuid
    _mg_context316.SCAN_POOL = _mg_context316.collections.OrderedDict()
    _mg_context316.SCAN_POOL_LOCK = _mg_context316.threading.Lock()
    _mg_context316.POOL_IDLE = 120
    _mg_context316.POOL_AGE = 900
    _mg_context316.POOL_MAX = 8

    def close_scan_connection(client):
        try:
            client.shutdown()
        except Exception:
            with _mg_context316.contextlib.suppress(Exception):
                client.logout()
    _mg_context316.close_scan_connection = close_scan_connection

    def prune_scan_pool(enabled=None, force=False):
        now = _mg_context316.time.monotonic()
        closed = []
        with _mg_context316.SCAN_POOL_LOCK:
            for key, (client, created, used) in list(_mg_context316.SCAN_POOL.items()):
                if force or (enabled is not None and key not in enabled) or now - used > _mg_context316.POOL_IDLE or (now - created > _mg_context316.POOL_AGE):
                    _mg_context316.SCAN_POOL.pop(key, None)
                    closed.append(client)
        for client in closed:
            _mg_context316.close_scan_connection(client)
    _mg_context316.prune_scan_pool = prune_scan_pool

    def restore_pool_key_v317(before, fresh, qstate, uncertain):
        if uncertain or not fresh or qstate != 'Ripristinato':
            return None
        if fresh['rev'] != before['rev'] + 1 or fresh['status'] not in ('Ripristino verificato: filtro precedente ripristinato', 'Ripristino quarantena: filtro sospeso'):
            return None
        if (fresh['enabled'], fresh['active']) not in ((before['enabled'], before['active']), (0, 0)):
            return None
        allowed = {'rev','status','enabled','active'}
        if set(before) != set(fresh.keys()) or any(before[k] != fresh[k] for k in before if k not in allowed):
            return None
        return _mg_context316.scan_pool_key(fresh)
    _mg_context316.restore_pool_key_v317 = restore_pool_key_v317

    def scan_pool_key(a):
        return (str(_mg_context316.STATE), a['id'], a['rev'], a['host'], a['username'], a['auth'])
    _mg_context316.scan_pool_key = scan_pool_key

    def mailbox(a, access=None):
        return _mg_context316.authenticated_mailbox(a, access)
    _mg_context316.mailbox = mailbox

    @_mg_context316.contextlib.contextmanager
    def authenticated_mailbox(a, access=None, dedicated_idle=False):
        lease = _mg_context316.contextlib.nullcontext() if dedicated_idle else _mg_context316.ACCOUNT_LEASES.hold(_mg_context316.account_key(a))
        with lease, _mg_context316._authenticated_mailbox(a, access, dedicated_idle) as client:
            yield client
    _mg_context316.authenticated_mailbox = authenticated_mailbox

    @_mg_context316.contextlib.contextmanager
    def _authenticated_mailbox(a, access=None, dedicated_idle=False):
        pooled = (_mg_context316.SCAN_CONTEXT.get() or _mg_context316.MANUAL_POOL.get()) and access is None and (not dedicated_idle)
        restore_id = _mg_context316.MANUAL_RESTORE_ID_V317.get()
        restore_before = dict(a) if pooled and restore_id else None
        key = _mg_context316.scan_pool_key(a) if pooled else None
        client = None
        created = _mg_context316.time.monotonic()
        reusable = False
        if pooled:
            _mg_context316.prune_scan_pool()
            with _mg_context316.SCAN_POOL_LOCK:
                entry = _mg_context316.SCAN_POOL.pop(key, None)
            if entry:
                client, created, _ = entry
                _mg_context316.perf_add(imap_reused=1)
        try:
            if client is None:
                a = dict(a)
                a['secret'] = _mg_context316.decrypt(a['secret'])
                a['client_secret'] = _mg_context316.decrypt(a['client_secret'])
                if a['auth'] != 'password' and access is None:
                    access = _mg_context316.token(a)
                client = _mg_context316.BoundedIMAP(a['host'], 993, ssl_context=_mg_context316.TLS, timeout=25)
                if a['auth'] == 'password':
                    try:
                        _mg_context316.ok(client.login(_mg_context316.quote(a['username']), a['secret']))
                    except _mg_context316.imaplib.IMAP4.abort:
                        raise
                    except (_mg_context316.imaplib.IMAP4.error, RuntimeError) as exc:
                        raise _mg_context316.IMAPAuthError() from exc
                else:
                    data = ('user=' + a['username'] + '\x01auth=Bearer ' + access + '\x01\x01').encode()
                    sent = False

                    def cb(_):
                        nonlocal sent
                        if sent:
                            return b''
                        sent = True
                        return data
                    try:
                        _mg_context316.ok(client.authenticate('XOAUTH2', cb))
                    except _mg_context316.imaplib.IMAP4.abort:
                        _mg_context316.invalidate_token(a)
                        raise
                    except (_mg_context316.imaplib.IMAP4.error, RuntimeError) as exc:
                        _mg_context316.invalidate_token(a)
                        raise _mg_context316.IMAPAuthError() from exc
                    except Exception:
                        _mg_context316.invalidate_token(a)
                        raise
                if pooled:
                    _mg_context316.perf_add(imap_opened=1)
            yield client
            reusable = True
        finally:
            if client is not None:
                if pooled:
                    if reusable and restore_before is not None:
                        try:
                            with _mg_context316.db() as db317:
                                fresh = db317.execute('SELECT * FROM accounts WHERE id=?', (restore_before['id'],)).fetchone()
                                q317 = db317.execute('SELECT state FROM quarantine WHERE id=? AND account=?', (restore_id, restore_before['id'])).fetchone()
                                uncertain = _mg_context316.move_blocked(db317, restore_before['id']) or bool(db317.execute('SELECT 1 FROM learn_intent WHERE account=? LIMIT 1', (restore_before['id'],)).fetchone()) or bool(db317.execute('SELECT 1 FROM professional_learn_uncertain WHERE account=? LIMIT 1', (restore_before['id'],)).fetchone())
                            new_key = _mg_context316.restore_pool_key_v317(restore_before, fresh, q317[0] if q317 else None, uncertain)
                            if new_key is None:
                                reusable = False
                            else:
                                key = new_key
                        except (ValueError, KeyError, TypeError, _mg_context316.sqlite3.Error):
                            reusable = False
                    if reusable and (not _mg_context316.maintenance()) and (_mg_context316.time.monotonic() - created < _mg_context316.POOL_AGE):
                        closed = []
                        with _mg_context316.SCAN_POOL_LOCK:
                            prior = _mg_context316.SCAN_POOL.pop(key, None)
                            if prior:
                                closed.append(prior[0])
                            _mg_context316.SCAN_POOL[key] = (client, created, _mg_context316.time.monotonic())
                            while len(_mg_context316.SCAN_POOL) > _mg_context316.POOL_MAX:
                                _, entry = _mg_context316.SCAN_POOL.popitem(last=False)
                                closed.append(entry[0])
                        for old in closed:
                            _mg_context316.close_scan_connection(old)
                    else:
                        _mg_context316.close_scan_connection(client)
                elif dedicated_idle:
                    with _mg_context316.contextlib.suppress(Exception):
                        client.shutdown()
                    with _mg_context316.contextlib.suppress(Exception):
                        client.sock.close()
                else:
                    with _mg_context316.contextlib.suppress(Exception):
                        client.logout()
    _mg_context316._authenticated_mailbox = _authenticated_mailbox
