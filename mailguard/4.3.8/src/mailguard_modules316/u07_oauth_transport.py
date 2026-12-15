def bind(_mg_context316):
    _mg_context316.TOKEN_LOCK = _mg_context316.threading.Lock()
    _mg_context316.TOKEN_CACHE = _mg_context316.collections.OrderedDict()

    def token_key(a):
        return (str(_mg_context316.STATE), a['id'], a['rev'], a['auth'], _mg_context316.hashlib.sha256(_mg_context316.json.dumps([a['client_id'], a['client_secret'], a['secret'], a['username']]).encode()).digest())
    _mg_context316.token_key = token_key

    def token(a):
        key = _mg_context316.token_key(a)

        def cached():
            with _mg_context316.TOKEN_LOCK:
                entry = _mg_context316.TOKEN_CACHE.get(key)
                if entry and _mg_context316.time.monotonic() < entry[0]:
                    _mg_context316.TOKEN_CACHE.move_to_end(key)
                    _mg_context316.perf_add(token_cache_hits=1)
                    return entry[1]
                _mg_context316.TOKEN_CACHE.pop(key, None)
        access = cached()
        if access is not None:
            return access
        with _mg_context316.TOKEN_REFRESH_LEASES.hold(_mg_context316.account_key(a)):
            with _mg_context316.LOCK.shared(), _mg_context316.db() as c:
                fresh = c.execute('SELECT rev,secret FROM accounts WHERE id=?', (a['id'],)).fetchone()
                if not fresh or fresh['rev'] != a['rev']:
                    raise ValueError('Casella cambiata prima del rinnovo OAuth')
                a = dict(a, secret=_mg_context316.decrypt(fresh['secret']))
                key = _mg_context316.token_key(a)
            access = cached()
            return access if access is not None else _mg_context316.refresh_access_token(a, key)
    _mg_context316.token = token

    def invalidate_token(a):
        with _mg_context316.TOKEN_LOCK:
            for key in list(_mg_context316.TOKEN_CACHE):
                if key[:2] == (str(_mg_context316.STATE), a['id']):
                    _mg_context316.TOKEN_CACHE.pop(key, None)
    _mg_context316.invalidate_token = invalidate_token

    def bounded_http_body(response, limit, seconds):
        """Bound the response body and its absolute read duration, never accept a truncated JSON."""
        deadline = _mg_context316.time.monotonic() + seconds
        data = bytearray()
        while True:
            if _mg_context316.time.monotonic() >= deadline:
                raise TimeoutError('Scadenza risposta HTTP')
            chunk = response.read1(min(8192, limit + 1 - len(data)))
            if not chunk:
                return bytes(data)
            data.extend(chunk)
            if len(data) > limit:
                raise ValueError('Risposta HTTP oltre limite')
    _mg_context316.bounded_http_body = bounded_http_body

    def refresh_access_token(a, key):
        endpoint = _mg_context316.PROVIDERS[a['auth']][1]
        data = {'grant_type': 'refresh_token', 'refresh_token': a['secret'], 'client_id': a['client_id']}
        if a['client_secret']:
            data['client_secret'] = a['client_secret']
        req = _mg_context316.urllib.request.Request(endpoint, data=_mg_context316.urllib.parse.urlencode(data).encode(), headers={'Content-Type': 'application/x-www-form-urlencoded'})

        class NoRedirect(_mg_context316.urllib.request.HTTPRedirectHandler):

            def redirect_request(self, *args, **kwargs):
                return None
        opener = _mg_context316.urllib.request.build_opener(NoRedirect(), _mg_context316.urllib.request.HTTPSHandler(context=_mg_context316.TLS), _mg_context316.urllib.request.ProxyHandler({}))
        with opener.open(req, timeout=25) as r:
            response = _mg_context316.json.loads(_mg_context316.bounded_http_body(r, 65536, 25))
        access = response['access_token']
        if not isinstance(access, str) or not access or len(access) > 16384 or any((ord(x) < 32 or ord(x) == 127 for x in access)):
            raise ValueError('Token non valido')
        if response.get('refresh_token') and response['refresh_token'] != a['secret']:
            if not isinstance(response['refresh_token'], str) or len(response['refresh_token']) > 8192 or any((ord(x) < 32 or ord(x) == 127 for x in response['refresh_token'])):
                raise ValueError('Refresh token non valido')
        with _mg_context316.LOCK.shared(), _mg_context316.db() as c:
            fresh = c.execute('SELECT rev,secret FROM accounts WHERE id=?', (a['id'],)).fetchone()
            if not fresh or fresh['rev'] != a['rev'] or _mg_context316.decrypt(fresh['secret']) != a['secret']:
                raise ValueError('Credenziali cambiate durante il rinnovo OAuth')
            if response.get('refresh_token') and response['refresh_token'] != a['secret']:
                c.execute('UPDATE accounts SET secret=? WHERE id=? AND rev=?', (_mg_context316.encrypt(response['refresh_token']), a['id'], a['rev']))
        expires = response.get('expires_in', 0)
        if type(expires) is int and expires > 90:
            until = _mg_context316.time.monotonic() + min(600, expires - 60)
            with _mg_context316.TOKEN_LOCK:
                _mg_context316.TOKEN_CACHE[key] = (until, access)
                if response.get('refresh_token') and response['refresh_token'] != a['secret']:
                    _mg_context316.TOKEN_CACHE[_mg_context316.token_key(dict(a, secret=response['refresh_token']))] = (until, access)
                while len(_mg_context316.TOKEN_CACHE) > _mg_context316.MAX_ACCOUNTS:
                    _mg_context316.TOKEN_CACHE.popitem(last=False)
        return access
    _mg_context316.refresh_access_token = refresh_access_token
