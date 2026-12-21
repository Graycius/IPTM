def bind(_mg_context316):

    def normalized_domain(value):
        if not isinstance(value, str) or len(value) > 253 or (not value):
            raise ValueError('Dominio non valido')
        try:
            value = value.rstrip('.').encode('idna').decode('ascii').lower()
        except UnicodeError:
            raise ValueError('Dominio non valido') from None
        if not _mg_context316.re.fullmatch('(?=.{1,253}$)(?:[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?\\.)+[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?', value):
            raise ValueError('Dominio non valido')
        return value
    _mg_context316.normalized_domain = normalized_domain

    def normalized_sender(value):
        value = value.strip()
        if '@' not in value:
            return _mg_context316.normalized_domain(value)
        if value.count('@') != 1:
            raise ValueError('Indirizzo non valido')
        local, domain = value.rsplit('@', 1)
        if not _mg_context316.re.fullmatch("[A-Za-z0-9.!#$%&'*+/=?^_`{|}~-]{1,64}", local) or local.startswith('.') or local.endswith('.') or ('..' in local):
            raise ValueError('Indirizzo non valido')
        return local.lower() + '@' + _mg_context316.normalized_domain(domain)
    _mg_context316.normalized_sender = normalized_sender

    def policy_rules(text, domains_only=False):
        if len(text) > 4000:
            raise ValueError('Lista troppo lunga')
        result = []
        for value in text.splitlines():
            value = value.strip()
            if not value:
                continue
            value = _mg_context316.normalized_domain(value) if domains_only else _mg_context316.normalized_sender(value)
            if value not in result:
                result.append(value)
            if len(result) > 50:
                raise ValueError('Massimo 50 voci per lista')
        return result
    _mg_context316.policy_rules = policy_rules

    def local_policy(c, aid, include_temporary=True):
        row = c.execute('SELECT mode,rules FROM filter_policy WHERE account=?', (aid,)).fetchone()
        rules = {'mode': 'observe', 'trusted': [], 'blocked': [], 'protected': []} if not row else {'mode': row['mode'], **_mg_context316.json.loads(_mg_context316.decrypt(row['rules']))}
        for item in c.execute('SELECT kind,value FROM professional_lists WHERE account=? AND expires>? ORDER BY id', (aid, int(_mg_context316.time.time()))) if include_temporary else ():
            value = _mg_context316.decrypt(item['value'])
            rules[item['kind']] = list(dict.fromkeys(rules[item['kind']] + [value]))
        return rules
    _mg_context316.local_policy = local_policy

    def explicit_list_matches(c, aid, raw, dkim_domains):
        rows = c.execute('SELECT p.kind,p.value FROM professional_lists p JOIN operational_lists o ON o.account=p.account AND o.rule=p.id WHERE p.account=? AND p.expires>?', (aid, int(_mg_context316.time.time()))).fetchall()
        if not rows:
            return []
        try:
            msg = _mg_context316.email.message_from_bytes(raw, policy=_mg_context316.email.policy.default)
            if len(msg.get_all('From', [])) != 1 or msg.defects or getattr(msg['From'], 'defects', ()):
                return []
            _, addr, domain = _mg_context316.address_parts(msg, 'From')
        except (ValueError, TypeError):
            return []
        if not addr:
            return []
        matches = {r['kind'] for r in rows if _mg_context316.decrypt(r['value']) in (addr, domain)}
        if 'blocked' in matches:
            return ['EXPLICIT_BLOCK']
        if 'trusted' in matches and domain in dkim_domains and (not any((_mg_context316.re.search('(?:^|;)\\s*l\\s*=', str(h), _mg_context316.re.I) for h in msg.get_all('DKIM-Signature', [])))):
            return ['EXPLICIT_TRUST']
        return []
    _mg_context316.explicit_list_matches = explicit_list_matches

    def related_domain(a, b):
        return bool(a and b and (a == b or a.endswith('.' + b) or b.endswith('.' + a)))
    _mg_context316.related_domain = related_domain

    def address_parts(msg, name):
        try:
            values = _mg_context316.getaddresses([str(x) for x in msg.get_all(name, [])[:4]])
            if len(values) != 1:
                return ('', '', '')
            display, addr = values[0]
            addr = _mg_context316.normalized_sender(addr)
            if '@' not in addr:
                return ('', '', '')
            return (display[:300], addr, addr.rsplit('@', 1)[1])
        except (ValueError, TypeError, UnicodeError):
            return ('', '', '')
    _mg_context316.address_parts = address_parts

    def host_of(value):
        try:
            if len(value) > 2048 or any((ord(x) < 32 for x in value)):
                return ('', False)
            u = _mg_context316.urllib.parse.urlsplit(value.strip())
            if u.scheme.lower() not in ('http', 'https') or not u.hostname:
                return ('', False)
            try:
                return (str(_mg_context316.ipaddress.ip_address(u.hostname)), bool(u.username is not None))
            except ValueError:
                return (_mg_context316.normalized_domain(u.hostname), bool(u.username is not None))
        except (ValueError, UnicodeError):
            return ('', False)
    _mg_context316.host_of = host_of
    _mg_context316.BIDI_CONTROLS = frozenset('\u202a\u202b\u202c\u202d\u202e\u2066\u2067\u2068\u2069')
    _mg_context316.CONFUSABLES = str.maketrans({'а': 'a', 'е': 'e', 'о': 'o', 'р': 'p', 'с': 'c', 'у': 'y', 'х': 'x', 'і': 'i', 'ј': 'j', 'ѕ': 's', 'ԁ': 'd', 'һ': 'h', 'ӏ': 'l', 'α': 'a', 'ο': 'o', 'ρ': 'p', 'ι': 'i', 'ν': 'v', 'κ': 'k', 'χ': 'x', 'ε': 'e', 'τ': 't'})

    def domain_skeleton(label):
        try:
            decoded = label.encode('ascii').decode('idna')
        except (UnicodeError, ValueError):
            decoded = label
        return _mg_context316.unicodedata.normalize('NFKC', decoded).casefold().translate(_mg_context316.CONFUSABLES)
    _mg_context316.domain_skeleton = domain_skeleton

    def one_edit(a, b):
        if a == b or abs(len(a) - len(b)) > 1:
            return False
        if len(a) == len(b):
            diff = [i for i, (x, y) in enumerate(zip(a, b)) if x != y]
            return len(diff) == 1 or (len(diff) == 2 and diff[1] == diff[0] + 1 and (a[diff[0]] == b[diff[1]]) and (a[diff[1]] == b[diff[0]]))
        if len(a) > len(b):
            a, b = (b, a)
        i = 0
        while i < len(a) and a[i] == b[i]:
            i += 1
        return a[i:] == b[i + 1:]
    _mg_context316.one_edit = one_edit

    def protected_domain_signals(host, protected):
        if not host:
            return set()
        result = set()
        hp = host.split('.')
        for dom in protected:
            if _mg_context316.related_domain(host, dom):
                continue
            dp = dom.split('.')
            if '.' + dom + '.' in '.' + host + '.':
                result.add('DECEPTIVE_SUBDOMAIN')
                continue
            if len(hp) < len(dp) or len(dp) < 2 or hp[-len(dp) + 1:] != dp[1:]:
                continue
            candidate = hp[-len(dp)]
            wanted = dp[0]
            a, b = (_mg_context316.domain_skeleton(candidate), _mg_context316.domain_skeleton(wanted))
            if candidate != wanted and len(b) >= 4 and (a == b or _mg_context316.one_edit(a, b)):
                result.add('LOOKALIKE_PROTECTED')
        return result
    _mg_context316.protected_domain_signals = protected_domain_signals

    class LocalHTML(_mg_context316.HTMLParser):

        def __init__(self, signals, protected=()):
            super().__init__(convert_charrefs=True)
            self.signals = signals
            self.protected = protected
            self.links = 0
            self.anchor = None
            self.caption = ''

        def link(self, value):
            self.links += 1
            if self.links > 100:
                self.signals.add('INCOMPLETE')
                return ''
            host, user = _mg_context316.host_of(value)
            if host:
                self.signals.update(_mg_context316.protected_domain_signals(host, self.protected))
                if user:
                    self.signals.add('LINK_USERINFO')
                if any((part.startswith('xn--') for part in host.split('.'))):
                    self.signals.add('LINK_IDN')
                try:
                    _mg_context316.ipaddress.ip_address(host)
                    self.signals.add('LINK_IP')
                except ValueError:
                    pass
            return host

        def handle_starttag(self, tag, attrs):
            if tag == 'a':
                self.finish_anchor()
                self.anchor = self.link(dict(attrs).get('href') or '')
                self.caption = ''
            elif tag == 'input' and (dict(attrs).get('type') or '').lower() == 'password':
                self.signals.add('HTML_PASSWORD')

        def handle_data(self, data):
            if self.anchor:
                self.caption = (self.caption + data)[:2048]

        def handle_endtag(self, tag):
            if tag == 'a':
                self.finish_anchor()

        def finish_anchor(self):
            if self.anchor:
                for m in list(_mg_context316.re.finditer('https?://[^\\s<>\\"\']+', self.caption, _mg_context316.re.I))[:4]:
                    shown, _ = _mg_context316.host_of(m.group(0).rstrip('.,;)'))
                    if shown and (not _mg_context316.related_domain(shown, self.anchor)):
                        self.signals.add('LINK_MISMATCH')
            self.anchor = None
            self.caption = ''
    _mg_context316.LocalHTML = LocalHTML

    def inspect_local(raw, policy):
        found = set()
        if policy['mode'] == 'off':
            return []
        try:
            if len(raw) > _mg_context316.MAX_BYTES:
                return ['INCOMPLETE']
            msg = _mg_context316.email.message_from_bytes(raw, policy=_mg_context316.email.policy.default)
            display, addr, domain = _mg_context316.address_parts(msg, 'From')
            _, _, reply = _mg_context316.address_parts(msg, 'Reply-To')
            if domain and reply and (not _mg_context316.related_domain(domain, reply)):
                found.add('REPLY_DIFF')
            if any((ch in _mg_context316.BIDI_CONTROLS for ch in display)):
                found.add('BIDI_CONTROL')
            found.update(_mg_context316.protected_domain_signals(domain, policy['protected']))
            found.update(_mg_context316.protected_domain_signals(reply, policy['protected']))
            if msg.get('List-Unsubscribe'):
                found.add('LIST_UNSUBSCRIBE')
            if addr:
                if addr in policy['blocked'] or domain in policy['blocked']:
                    found.add('LOCAL_BLOCK')
                if addr in policy['trusted'] or domain in policy['trusted']:
                    found.add('LOCAL_TRUST')
                for d in policy['protected']:
                    if _mg_context316.re.search('(?<![a-z0-9.-])' + _mg_context316.re.escape(d) + '(?![a-z0-9.-])', display.casefold()) and (not _mg_context316.related_domain(d, domain)):
                        found.add('PROTECTED_NAME')
            budget = 65536
            qr_budget = 2
            parser = _mg_context316.LocalHTML(found, policy['protected'])
            subject = str(msg.get('Subject', ''))[:1024]
            if found & {'REPLY_DIFF', 'PROTECTED_NAME', 'LOOKALIKE_PROTECTED', 'DECEPTIVE_SUBDOMAIN'} and _mg_context316.re.search('\\b(?:bonific[oi]|pagament[oi]|fattur[ae]|iban|bank details|wire transfer|invoice|payment|stipendio|coordinate bancarie)\\b', subject, _mg_context316.re.I):
                found.add('BEC_INDICATOR')
            for i, part in enumerate(msg.walk()):
                if i >= 100:
                    found.add('INCOMPLETE')
                    break
                name = (part.get_filename() or '')[:300].lower().rstrip(' .')
                if any((ch in _mg_context316.BIDI_CONTROLS for ch in name)):
                    found.add('BIDI_CONTROL')
                extensions = name.rsplit('.', 2)
                if len(extensions) > 1 and extensions[-1] in _mg_context316.EXEC_EXT:
                    found.add('ATTACH_EXEC')
                    if len(extensions) == 3 and extensions[-2] in _mg_context316.DOC_EXT:
                        found.add('ATTACH_DOUBLE')
                if len(extensions) > 1 and extensions[-1] in _mg_context316.MACRO_EXT:
                    found.add('ATTACH_MACRO')
                if name and (name.endswith('.zip') or part.get_content_type() == 'application/zip'):
                    found.update(_mg_context316.archive_findings(part.get_payload(decode=True) or b''))
                if qr_budget and name.endswith(('.png', '.jpg', '.jpeg')) and (part.get_content_type() in ('image/png', 'image/jpeg')):
                    qr_budget -= 1
                    found.update(_mg_context316.qr_findings(part.get_payload(decode=True) or b'', part.get_content_type(), policy['protected']))
                if part.get_content_type() not in ('text/html', 'text/plain') or part.get_content_disposition() == 'attachment':
                    continue
                if budget <= 0:
                    found.add('INCOMPLETE')
                    continue
                payload = part.get_payload(decode=True) or b''
                if len(payload) > budget:
                    found.add('INCOMPLETE')
                text = payload[:budget].decode(part.get_content_charset() or 'utf-8', errors='replace')
                budget -= min(len(payload), budget)
                if part.get_content_type() == 'text/html':
                    parser.feed(text)
                    parser.finish_anchor()
                else:
                    for match in _mg_context316.re.finditer('https?://[^\\s<>\\"\']+', text, _mg_context316.re.I):
                        if parser.links >= 100:
                            found.add('INCOMPLETE')
                            break
                        parser.link(match.group(0).rstrip('.,;)'))
            parser.close()
            parser.finish_anchor()
        except (ValueError, TypeError, LookupError, UnicodeError, RecursionError):
            found.add('INCOMPLETE')
        return sorted(found)
    _mg_context316.inspect_local = inspect_local

    def restricted_account_snapshot(c, a):
        info = dict(a)
        if _mg_context316.institution(info.get('username', '')) or _mg_context316.institution(info.get('host', '')):
            return True
        return bool(c.execute('SELECT 1 FROM institutional_accounts WHERE account=?', (a['id'],)).fetchone())
    _mg_context316.restricted_account_snapshot = restricted_account_snapshot

    def restricted_account(a):
        info = dict(a)
        if _mg_context316.institution(info.get('username', '')) or _mg_context316.institution(info.get('host', '')):
            return True
        with _mg_context316.db() as c:
            return _mg_context316.restricted_account_snapshot(c, a)
    _mg_context316.restricted_account = restricted_account

    def partial_score(raw, a):
        marker = _mg_context316.NO_SHARED_BAYES.set(_mg_context316.restricted_account(a))
        fast = _mg_context316.FAST_ALLOWED.set(_mg_context316.SCAN_CONTEXT.get() or not bool(dict(a).get('active', 0)))
        try:
            with _mg_context316.bayes_context(a):
                return _mg_context316.score_message(raw, False)
        finally:
            _mg_context316.NO_SHARED_BAYES.reset(marker)
            _mg_context316.FAST_ALLOWED.reset(fast)
    _mg_context316.partial_score = partial_score

    def score_epoch():
        with _mg_context316.db() as c:
            row = c.execute("SELECT value FROM engine_settings WHERE key='score_epoch_v290'").fetchone()
        return int(row[0]) if row else 0
    _mg_context316.score_epoch = score_epoch

    def persistent_cache_key(raw, a):
        return _mg_context316.hmac.new(_mg_context316.KEY.read_bytes().strip(), b'score-v307\x00' + raw, _mg_context316.hashlib.sha256).hexdigest()
    _mg_context316.persistent_cache_key = persistent_cache_key

    def cache_read(a, fingerprint, epoch):
        with _mg_context316.db() as c:
            row = c.execute('SELECT score,details FROM score_cache_v290 WHERE account=? AND rev=? AND fingerprint=? AND epoch=? AND expires>?', (a['id'], a['rev'], fingerprint, epoch, int(_mg_context316.time.time()))).fetchone()
        if row:
            value = _mg_context316.json.loads(row['details'])
            score = row['score']
            if _mg_context316.math.isfinite(score) and isinstance(value, dict) and (value.get('engine') == 'rspamd'):
                return (score, value)
        return None
    _mg_context316.cache_read = cache_read

    def cache_write(a, fingerprint, epoch, result, ttl=None):
        score, details = result
        if not isinstance(details, dict) or details.get('engine') != 'rspamd' or (not _mg_context316.math.isfinite(score)) or (details.get('antivirus') in ('error', 'busy', 'timeout', 'unavailable', 'absent')):
            return
        if 'INCOMPLETE' in details.get('signals', ()):
            return
        now = int(_mg_context316.time.time())
        with _mg_context316.db() as c:
            row = c.execute("SELECT value FROM engine_settings WHERE key='score_epoch_v290'").fetchone()
            if not row or int(row[0]) != epoch:
                return
            c.execute('INSERT OR REPLACE INTO score_cache_v290 VALUES(?,?,?,?,?,?,?)', (a['id'], a['rev'], fingerprint, epoch, now + min(1800, max(1, int(ttl if ttl is not None else _mg_context316.CACHE_TTL))), score, _mg_context316.json.dumps(details, separators=(',', ':'))))
    _mg_context316.cache_write = cache_write

    def cache_maintenance():
        with _mg_context316.db() as c:
            c.execute('DELETE FROM score_cache_v290 WHERE expires<=?', (int(_mg_context316.time.time()),))
            c.execute('DELETE FROM score_cache_v290 WHERE rowid IN (SELECT rowid FROM score_cache_v290 ORDER BY expires DESC LIMIT -1 OFFSET ?)', (_mg_context316.CACHE_MAX,))
        with _mg_context316.SCORE_CACHE_LOCK:
            while len(_mg_context316.SCORE_CACHE)>128:
                _mg_context316.SCORE_CACHE.popitem(last=False)
    _mg_context316.cache_maintenance = cache_maintenance

    def evaluate_message(raw, a):
        key = None
        epoch = None
        fingerprint = None
        if _mg_context316.SCAN_CONTEXT.get() and (not a['active']) and (not _mg_context316.restricted_account(a)) and (not _mg_context316.clamav_present()) and (not _mg_context316.temporary_rules_present(a['id'])):
            try:
                epoch = _mg_context316.score_epoch()
                fingerprint = _mg_context316.persistent_cache_key(raw, a)
            except (_mg_context316.sqlite3.Error, OSError, ValueError):
                pass
            if epoch is None or fingerprint is None:
                return _mg_context316.evaluate_uncached(raw, a)
            key = (str(_mg_context316.STATE), a['id'], a['rev'], epoch, _mg_context316.hashlib.sha256(raw).digest())
            with _mg_context316.SCORE_CACHE_LOCK:
                entry = _mg_context316.SCORE_CACHE.get(key)
                if entry and _mg_context316.time.monotonic() - entry[0] < 120:
                    _mg_context316.SCORE_CACHE.move_to_end(key)
                    _mg_context316.perf_add(duplicate_scores=1)
                    return entry[1]
                _mg_context316.SCORE_CACHE.pop(key, None)
            if fingerprint is not None:
                try:
                    hit = _mg_context316.cache_read(a, fingerprint, epoch)
                    if hit is not None and _mg_context316.score_epoch() == epoch:
                        _mg_context316.perf_add(duplicate_scores=1)
                        return hit
                except (_mg_context316.sqlite3.Error, OSError, ValueError, TypeError):
                    pass
        result = _mg_context316.evaluate_uncached(raw, a)
        if key is not None:
            try:
                unchanged = epoch is None or _mg_context316.score_epoch() == epoch
            except (_mg_context316.sqlite3.Error, ValueError):
                unchanged = False
            if unchanged:
                with _mg_context316.SCORE_CACHE_LOCK:
                    _mg_context316.SCORE_CACHE[key] = (_mg_context316.time.monotonic(), result)
                    _mg_context316.SCORE_CACHE.move_to_end(key)
                    while len(_mg_context316.SCORE_CACHE) > 128:
                        _mg_context316.SCORE_CACHE.popitem(last=False)
                if fingerprint is not None:
                    try:
                        _mg_context316.cache_write(a, fingerprint, epoch, result)
                    except (_mg_context316.sqlite3.Error, OSError, ValueError, TypeError):
                        pass
        return result
    _mg_context316.evaluate_message = evaluate_message
    _mg_context316.CAMPAIGN_TTL = 90 * 86400
    _mg_context316.CAMPAIGN_MAX = 1000
    _mg_context316.CLAMD_PATH = _mg_context316.Path('/run/clamav/clamd.ctl')
    _mg_context316.CLAMD_CONF = _mg_context316.Path('/etc/clamav/clamd.conf')
    _mg_context316.CLAMD_HINT = _mg_context316.Path('/etc/iptm-mailguard/clamav-socket-v303')
    _mg_context316.CLAMSCAN = _mg_context316.Path('/usr/bin/clamscan')
    _mg_context316.CLAMSCAN_OPT = _mg_context316.Path('/etc/iptm-mailguard/clamscan-opt-in-v304')
    _mg_context316.AV_MODE = _mg_context316.Path('/etc/iptm-mailguard/antivirus-mode-v306')
    _mg_context316.AV_WEB_KEY = 'antivirus_web_v309'
