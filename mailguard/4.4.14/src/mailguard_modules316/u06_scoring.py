# BEGIN GENIETTO CORE — generated, do not edit
"""Genietto native intelligence core: deterministic, dependency-free strategies.

Domain adapters own all storage, feature extraction, thresholds and actions.
The core accepts only supplied evidence; no I/O, network, model or privileges.
"""
import math as _genietto_math
import re as _genietto_re

GENIETTO_CORE_ABI=1
GENIETTO_CORE_VERSION='1.1.0'


def genietto_sufficient(valid, hits, minimum, required, veto=False):
    """Common evidence gate: missing/invalid evidence and veto mean abstain."""
    return (veto is False and all(type(x) is int for x in (valid,hits,minimum,required))
            and 0<=hits<=valid and valid>=minimum>=1 and hits>=required>=1)


def genietto_track(row,value):
    """A missing observation breaks continuity without becoming negative evidence."""
    if type(value) is not bool:
        row['streak']=0
        return
    row['valid']+=1
    if value:
        row['hits']+=1
        row['streak']+=1
        row['longest']=max(row['longest'],row['streak'])
    else:row['streak']=0


def genietto_baseline(row,value,floor,*,upper_only=False,variance_key='variance',held_key='held'):
    """Incremental bounded moments; hold outliers rather than learn them."""
    def numeric(x,lo,hi):
        return type(x) in (int,float) and lo<=x<=hi and _genietto_math.isfinite(x)
    if not numeric(value,0,10**9) or not numeric(floor,0,10**9):return None
    if not isinstance(row,dict):return None
    n=row.get('n');mean=row.get('mean');variance=row.get(variance_key)
    if type(n) is not int or not 0<=n<=10**9 or not numeric(mean,0,10**9) or not numeric(variance,0,10**18):return None
    if held_key is not None and (type(row.get(held_key)) is not int or row[held_key]<0):return None
    delta=value-mean
    spike=n>=10 and (delta if upper_only else abs(delta))>max(floor,4*_genietto_math.sqrt(max(0,row[variance_key])))
    if spike:
        if held_key is not None:row[held_key]+=1
        return True
    alpha=1/(n+1) if n<20 else .05
    row.update(n=min(n+1,1000000000),mean=mean+alpha*delta)
    row[variance_key]=(1-alpha)*(row[variance_key]+alpha*delta*delta)
    return False


def genietto_evidence_level(row,min_streak=3):
    valid,hits,longest=(row.get(k,0) for k in ('valid','hits','longest'))
    if type(longest) is not int or not genietto_sufficient(valid,hits,5,min_streak) or not min_streak<=longest<=hits:return None
    return 'media' if hits>=5 and hits/valid>=.4 else 'bassa'


def genietto_neighbors(rows,counts,sketch,digest,ttl,*,now=None):
    """Conservative supervised strategy on supplied keyed sketches.
    No storage, self-training, probability claim or action. A nearby ham vetoes.
    """
    if not isinstance(counts,dict) or any(type(counts.get(k)) is not int or not 10<=counts[k]<=1000 for k in ('ham','spam')):return None
    if type(sketch) is not int or not 0<=sketch<2**64 or not isinstance(digest,str) or not digest or type(ttl) is not int or not 0<ttl<=366*86400:return None
    if not isinstance(rows,(list,tuple)) or not 0<len(rows)<=1000:return None
    if now is not None and (type(now) is not int or now<0):return None
    nearby=set();digests=set();labels={}
    for row in rows:
        try:
            value,label,identity,created=(row[k] for k in ('sketch','classification','digest','created'))
        except (KeyError,IndexError,TypeError):return None
        if not isinstance(value,str) or not _genietto_re.fullmatch('[a-f0-9]{16}',value) or label not in ('ham','spam') or not isinstance(identity,str) or type(created) is not int or created<0:return None
        if not identity or len(identity)>128 or (now is not None and not now-ttl<=created<=now):return None
        if identity in labels and labels[identity]!=label:return None
        labels[identity]=label
        distance=(int(value,16)^sketch).bit_count()
        if label=='ham' and (distance<=8 or identity==digest):return None
        if label=='spam' and distance<=3 and identity!=digest and identity not in digests and value not in nearby:
            nearby.add(value);digests.add(identity)
    if rows and genietto_sufficient(len(rows),len(nearby),3,3):
        return {'neighbors':len(nearby),'ham_examples':counts['ham'],'spam_examples':counts['spam'],
                'valid_until':min(r['created'] for r in rows)+ttl}
    return None

def genietto_history_priority(sessions,observed,useful,not_useful):
    """Advisory recurring-evidence flag; not a confidence or action decision."""
    if any(type(x) is not int for x in (sessions,observed,useful,not_useful)):return False
    if not 3<=sessions<=32 or not 0<=observed<=sessions or min(useful,not_useful)<0 or useful+not_useful>observed:return False
    if not_useful>=2 and not_useful>=useful:return False
    return observed>=3 and observed*5>=sessions*3
# END GENIETTO CORE

def bind(_mg_context316):
    _mg_context316.BAYES_MARKER = _mg_context316.Path('/etc/iptm-mailguard/bayes-per-account-v292')
    _mg_context316.BAYES_ID = _mg_context316.contextvars.ContextVar('bayes_identity', default=None)

    def bayes_isolated():
        try:
            return _mg_context316.BAYES_MARKER.read_text().strip() == 'v292'
        except OSError:
            return False
    _mg_context316.bayes_isolated = bayes_isolated

    @_mg_context316.contextlib.contextmanager
    def bayes_context(a):
        identity = _mg_context316.campaign_identity(a) if _mg_context316.bayes_isolated() else None
        tok = _mg_context316.BAYES_ID.set(identity)
        try:
            yield
        finally:
            _mg_context316.BAYES_ID.reset(tok)
    _mg_context316.bayes_context = bayes_context

    def campaign_identity(a):
        info = dict(a)
        return _mg_context316.hmac.new(_mg_context316.KEY.read_bytes().strip(), _mg_context316.json.dumps([info['id'], info['host'], info['username']], separators=(',', ':')).encode(), _mg_context316.hashlib.sha256).hexdigest()
    _mg_context316.campaign_identity = campaign_identity

    def campaign_sketch(raw, a):
        # The classifier is optional; avoid parsing large MIME trees twice
        # on low-memory gateways. Rspamd/AV and exact protection still apply.
        if not raw or len(raw)>4*1024*1024:return None
        msg = _mg_context316.email.message_from_bytes(raw, policy=_mg_context316.email.policy.default)
        pieces = []
        budget = 32768
        for index, part in enumerate(msg.walk()):
            if index >= 100 or budget <= 0:
                break
            if part.get_content_type() != 'text/plain' or part.get_content_disposition() == 'attachment':
                continue
            payload = (part.get_payload(decode=True) or b'')[:budget]
            budget -= len(payload)
            pieces.append(payload.decode(part.get_content_charset() or 'utf-8', errors='replace'))
        words = _mg_context316.re.findall('[^\\W_]{3,}', _mg_context316.unicodedata.normalize('NFKC', ' '.join(pieces)).casefold(), _mg_context316.re.UNICODE)[:2048]
        if len(words) < 40:
            return None
        shingles = set((' '.join(words[i:i + 3]) for i in range(len(words) - 2)))
        if len(shingles) < 30:
            return None
        identity = _mg_context316.campaign_identity(a)
        key = bytes.fromhex(identity)
        sums = [0] * 64
        for item in shingles:
            h = int.from_bytes(_mg_context316.hashlib.blake2b(item.encode(), key=key, digest_size=8).digest(), 'big')
            for bit in range(64):
                sums[bit] += 1 if h >> bit & 1 else -1
        sketch = sum((1 << bit for bit, value in enumerate(sums) if value > 0))
        digest = _mg_context316.hmac.new(key, raw, _mg_context316.hashlib.sha256).hexdigest()
        return (identity, digest, sketch)
    _mg_context316.campaign_sketch = campaign_sketch

    _mg_context316.CAMPAIGN_CACHE_V443=_mg_context316.contextvars.ContextVar('campaign_cache_v443',default=None)
    def cached_campaign_sketch_v443(raw,a):
        cached=_mg_context316.CAMPAIGN_CACHE_V443.get()
        if cached is None:return _mg_context316.campaign_sketch(raw,a)
        key=(a['id'],a['host'],a['username'])
        if cached and cached[0] is raw and cached[1]==key:return cached[2]
        sig=_mg_context316.campaign_sketch(raw,a)
        _mg_context316.CAMPAIGN_CACHE_V443.set((raw,key,sig))
        return sig
    _mg_context316.cached_campaign_sketch_v443=cached_campaign_sketch_v443

    def campaign_record(c, a, signature, classification):
        if signature is None:
            return
        identity, digest, sketch = signature
        now = int(_mg_context316.time.time())
        c.execute('INSERT OR REPLACE INTO campaign_v292 VALUES(?,?,?,?,?,?)', (a['id'], identity, digest, f'{sketch:016x}', classification, now))
        c.execute('DELETE FROM campaign_v292 WHERE account=? AND (identity!=? OR created<?)', (a['id'], identity, now - _mg_context316.CAMPAIGN_TTL))
        c.execute('DELETE FROM campaign_v292 WHERE rowid IN (SELECT rowid FROM campaign_v292 WHERE account=? ORDER BY created DESC,rowid DESC LIMIT -1 OFFSET ?)', (a['id'], _mg_context316.CAMPAIGN_MAX))
        # Invalidate outstanding scan verdicts in the same commit as training.
        c.execute("UPDATE engine_settings SET value=CAST(CAST(value AS INTEGER)+1 AS TEXT) WHERE key='score_epoch_v290'")
        c.execute('DELETE FROM score_cache_v290 WHERE account=?',(a['id'],))
    _mg_context316.campaign_record = campaign_record

    def learned_campaign_v442(a, raw):
        """Conservative nearest-neighbour classifier on confirmed manual labels.
        Sketches are account-keyed, bounded, and never sent to an AI service.
        No training from automatic decisions; a nearby ham always abstains."""
        try:
            identity=_mg_context316.campaign_identity(a)
            now=int(_mg_context316.time.time())
            cutoff=now-_mg_context316.CAMPAIGN_TTL
            with _mg_context316.db() as c:
                c.execute('BEGIN')
                if _mg_context316.restricted_account_snapshot(c,a) or _mg_context316.move_blocked(c,a['id']):return None
                counts=dict(c.execute("SELECT classification,COUNT(DISTINCT sketch) FROM campaign_v292 WHERE account=? AND identity=? AND created BETWEEN ? AND ? GROUP BY classification",(a['id'],identity,cutoff,now)))
                if counts.get('ham',0)<10 or counts.get('spam',0)<10:return None
                # The UI flags conflicting labels. Do not generate an extra
                # autonomous suggestion until the conflict is resolved.
                if c.execute("SELECT 1 FROM campaign_v292 WHERE account=? AND identity=? AND created BETWEEN ? AND ? GROUP BY sketch HAVING COUNT(DISTINCT classification)>1 LIMIT 1",(a['id'],identity,cutoff,now)).fetchone():return None
                rows=c.execute("SELECT sketch,classification,digest,created FROM campaign_v292 WHERE account=? AND identity=? AND created BETWEEN ? AND ? ORDER BY created DESC,rowid DESC LIMIT ?",(a['id'],identity,cutoff,now,_mg_context316.CAMPAIGN_MAX)).fetchall()
            sig=_mg_context316.cached_campaign_sketch_v443(raw,a)
            if sig is None or sig[0]!=identity:return None
            _,digest,sketch=sig
            return genietto_neighbors(rows,counts,sketch,digest,_mg_context316.CAMPAIGN_TTL,now=int(_mg_context316.time.time()))
        except (ValueError,TypeError,OSError,LookupError,_mg_context316.sqlite3.Error):pass
        return None
    _mg_context316.learned_campaign_v442=learned_campaign_v442

    def campaign_match(a, raw):
        try:
            now=int(_mg_context316.time.time())
            cutoff=now-_mg_context316.CAMPAIGN_TTL
            with _mg_context316.db() as c:
                if not c.execute('SELECT 1 FROM campaign_v292 WHERE account=? AND created BETWEEN ? AND ? LIMIT 1', (a['id'], cutoff, now)).fetchone():
                    return False
            signature = _mg_context316.cached_campaign_sketch_v443(raw, a)
            if signature is None:
                return False
            identity, _, sketch = signature
            with _mg_context316.db() as c:
                rows = c.execute('SELECT sketch,classification FROM campaign_v292 WHERE account=? AND identity=? AND created BETWEEN ? AND ? ORDER BY created DESC,rowid DESC LIMIT ?', (a['id'], identity, cutoff, now, _mg_context316.CAMPAIGN_MAX)).fetchall()
            spam = False
            for row in rows:
                if (int(row['sketch'], 16) ^ sketch).bit_count() <= 3:
                    if row['classification'] == 'ham':
                        return False
                    spam = True
            return spam
        except (ValueError, TypeError, OSError, LookupError, _mg_context316.sqlite3.Error):
            return False
    _mg_context316.campaign_match = campaign_match

    def clamav_verdict(answer):
        if answer == b'stream: OK\x00':
            return 'clean'
        match = _mg_context316.re.fullmatch(b'stream: ([^\\r\\n\\x00]{1,2048}) FOUND\\x00', answer)
        if not match:
            return 'error'
        if match[1].lower().startswith(b'heuristics.'):
            return 'heuristic'
        return 'found'
    _mg_context316.clamav_verdict = clamav_verdict

    def clamav_local(raw):
        mode = _mg_context316.av_mode()
        if mode == 'off':
            return 'disabled'
        if mode == 'light':
            batch = _mg_context316.AV_BATCH.get()
            if batch is not None and batch[0] == _mg_context316.hashlib.sha256(raw).digest() and (batch[2] == _mg_context316.score_epoch()):
                return batch[1]
            return _mg_context316.clamscan_local(raw)
        try:
            path = _mg_context316.clamav_socket()
        except FileNotFoundError:
            return 'error'
        except OSError:
            return 'error'
        try:
            if not 0 < len(raw) <= _mg_context316.MAX_BYTES:
                return 'error'
            with _mg_context316.socket.socket(_mg_context316.socket.AF_UNIX, _mg_context316.socket.SOCK_STREAM) as conn:
                deadline = _mg_context316.time.monotonic() + 120

                def remaining():
                    t = deadline - _mg_context316.time.monotonic()
                    if t <= 0:
                        raise TimeoutError('Scadenza ClamAV')
                    conn.settimeout(min(15, t))
                remaining()
                conn.connect(str(path))
                remaining()
                conn.sendall(b'zINSTREAM\x00')
                for i in range(0, len(raw), 65536):
                    chunk = raw[i:i + 65536]
                    remaining()
                    conn.sendall(_mg_context316.struct.pack('!I', len(chunk)) + chunk)
                remaining()
                conn.sendall(b'\x00' * 4)
                answer = bytearray()
                while b'\x00' not in answer and len(answer) < 4096:
                    remaining()
                    block = conn.recv(1024)
                    if not block:
                        break
                    answer.extend(block)
                if not answer.endswith(b'\x00') or answer.count(b'\x00') != 1:
                    return 'error'
                return _mg_context316.clamav_verdict(bytes(answer))
            return 'error'
        except (OSError, KeyError, ValueError):
            return 'error'
    _mg_context316.clamav_local = clamav_local

    def classify_result(score, threshold, details):
        signals = set(details.get('signals', []))
        symbols = set(details.get('symbols', []))
        if signals & {'CLAMAV_FOUND', 'CLAMAV_HEURISTIC'}:
            return 'Allegato a rischio'
        if signals & {'HTML_PASSWORD', 'PROTECTED_NAME', 'LINK_MISMATCH', 'LOOKALIKE_PROTECTED', 'DECEPTIVE_SUBDOMAIN', 'BEC_INDICATOR'} or any((x.startswith('PHISHING') for x in symbols)):
            return 'Sospetto phishing'
        if signals & {'ATTACH_EXEC', 'ATTACH_DOUBLE', 'ATTACH_MACRO', 'ARCHIVE_EXEC', 'ARCHIVE_ENCRYPTED', 'ARCHIVE_RISK'}:
            return 'Allegato a rischio'
        if score >= threshold:
            return 'Spam sospetto'
        if details.get('learned_campaign'):
            return 'Candidato AI: verifica politica'
        if 'LIST_UNSUBSCRIBE' in signals or symbols & {'MAILLIST', 'BULK', 'NEWSLETTER', 'LIST_UNSUB'}:
            return 'Possibile newsletter'
        return 'Sotto soglia'
    _mg_context316.classify_result = classify_result

    def adaptive_bonus(base, signals, symbols):
        """Bounded local evidence fusion; never treat an engine symbol as a second score.
    SMTP SPF/DMARC are deliberately excluded in IMAP context. No network lookups.
    """
        sig = set(signals)
        sym = set(symbols)
        if 'INCOMPLETE' in sig or 'EXPLICIT_TRUST' in sig or 'SENDER_PRIOR_HAM' in sig or ('BAYES_HAM' in sym) or ('FUZZY_WHITE' in sym):
            return (0.0, [])
        groups = {}
        if sig & {'PROTECTED_NAME', 'LOOKALIKE_PROTECTED', 'DECEPTIVE_SUBDOMAIN', 'BEC_INDICATOR'}:
            groups['Impersonificazione'] = 1.5
        if sig & {'LINK_MISMATCH', 'HTML_PASSWORD', 'QR_RISK'}:
            groups['Link o modulo sospetto'] = 2.0 if 'HTML_PASSWORD' in sig else 1.5
        elif sig & {'LINK_IP', 'LINK_USERINFO', 'LINK_IDN'} and len(sig & {'LINK_IP', 'LINK_USERINFO', 'LINK_IDN'}) >= 2:
            groups['Link o modulo sospetto'] = 0.75
        if sig & {'ATTACH_DOUBLE', 'ATTACH_EXEC', 'ARCHIVE_EXEC', 'ARCHIVE_RISK'}:
            groups['Allegato a rischio'] = 2.0 if 'ATTACH_DOUBLE' in sig else 1.5
        if 'LOCAL_BLOCK' in sig:
            groups['Lista di rischio locale'] = 2.0
        engine_support = base >= 2 and ('BAYES_SPAM' in sym or 'FUZZY_DENIED' in sym or 'PHISHING' in sym)
        if 'CAMPAIGN_MATCH' in sig and ('SENDER_PRIOR_SPAM' in sig and base >= 1.5 or engine_support or bool(groups)):
            groups['Campagna spam segnalata'] = 2.0
        if base < 1.5 or (len(groups) < 2 and (not (groups and engine_support))):
            return (0.0, [])
        return (min(4.0, sum(groups.values())), list(groups))
    _mg_context316.adaptive_bonus = adaptive_bonus

    def evaluate_uncached(raw, a):
        reset = _mg_context316.SCORE_SYMBOLS.set(())
        dkim_reset = _mg_context316.DKIM_DOMAINS.set(())
        marker = _mg_context316.SCORE_ENGINE.set('rspamd')
        action_marker = _mg_context316.SCORE_ACTION.set('')
        active = bool(dict(a).get('active', 0))
        fast = _mg_context316.FAST_ALLOWED.set(not active or (_mg_context316.SCAN_CONTEXT.get() and _mg_context316.fast_engine_mode() == '2'))
        restricted = _mg_context316.NO_SHARED_BAYES.set(_mg_context316.restricted_account(a))
        campaign_cache=_mg_context316.CAMPAIGN_CACHE_V443.set(())
        try:
            info = dict(a)
            online = bool(a['online'])
            if online:
                with _mg_context316.db() as c:
                    online = not (_mg_context316.institution(info.get('username', '')) or _mg_context316.institution(info.get('host', '')) or c.execute('SELECT 1 FROM institutional_accounts WHERE account=?', (a['id'],)).fetchone())
            with _mg_context316.bayes_context(a):
                base = _mg_context316.score_message(raw, online)
            symbols = _mg_context316.SCORE_SYMBOLS.get()
            engine = _mg_context316.SCORE_ENGINE.get()
            with _mg_context316.db() as c:
                policy = _mg_context316.local_policy(c, a['id'])
                if policy['mode']=='observe' and not _mg_context316.NO_SHARED_BAYES.get() and _mg_context316.ai_protection_v441(c):
                    policy=dict(policy,mode='adaptive')
                autonomous=bool(_mg_context316.ai_autonomous_v442(c)) and policy['mode']=='adaptive' and not _mg_context316.NO_SHARED_BAYES.get()
                explicit = _mg_context316.explicit_list_matches(c, a['id'], raw, _mg_context316.DKIM_DOMAINS.get())
            found = list(_mg_context316.inspect_local(raw, dict(policy, mode='observe') if 'EXPLICIT_TRUST' in explicit and policy['mode'] == 'off' else policy))
            found.extend(explicit)
            av = 'not-checked'
            if not _mg_context316.NO_SHARED_BAYES.get():
                if _mg_context316.campaign_match(a, raw):
                    found.append('CAMPAIGN_MATCH')
                found.extend(_mg_context316.sender_feedback_signals(a, raw))
                av_start = _mg_context316.time.monotonic()
                try:
                    av = _mg_context316.clamav_local(raw)
                except (OSError, ValueError, _mg_context316.subprocess.SubprocessError):
                    av = 'error'
                finally:
                    if av != 'disabled':
                        _mg_context316.perf_add(av_count=1, av_seconds=_mg_context316.time.monotonic() - av_start)
                if av == 'found':
                    found.append('CLAMAV_FOUND')
                elif av in ('error', 'busy', 'timeout', 'unavailable', 'absent'):
                    found.append('CLAMAV_ERROR')
                elif av == 'heuristic':
                    found.append('CLAMAV_HEURISTIC')
            found = sorted(set(found))
            potential = min(4.0, sum((_mg_context316.SIGNALS[x][1] for x in found))) if 'INCOMPLETE' not in found else 0.0
            adaptive, evidence = _mg_context316.adaptive_bonus(base, found, symbols) if policy['mode'] == 'adaptive' and engine == 'rspamd' else (0.0, [])
            delta = potential if policy['mode'] == 'enhanced' else adaptive
            if policy['mode'] == 'adaptive':
                potential = adaptive
            score = round(base + delta, 3)
            details = {'base': base, 'potential': potential, 'adjustment': delta, 'signals': found, 'symbols': list(symbols), 'mode': policy['mode'], 'engine': engine, 'engine_action': _mg_context316.SCORE_ACTION.get(), 'antivirus': av}
            if evidence:
                details['adaptive_evidence'] = evidence
            # Only borderline cases need the extra bounded local lookup.
            if autonomous and engine=='rspamd' and base>=max(2.0,float(info.get('threshold',8))-2.0) and score<float(info.get('threshold',8)) and not set(found)&{'INCOMPLETE','EXPLICIT_TRUST','LOCAL_TRUST','SENDER_PRIOR_HAM'} and not set(symbols)&{'BAYES_HAM','FUZZY_WHITE'}:
                learned=_mg_context316.learned_campaign_v442(a,raw)
                if learned:details['learned_campaign']=learned
            details['category'] = _mg_context316.classify_result(score, info.get('threshold', 8), details)
            return (score, details)
        finally:
            _mg_context316.DKIM_DOMAINS.reset(dkim_reset)
            _mg_context316.SCORE_SYMBOLS.reset(reset)
            _mg_context316.SCORE_ENGINE.reset(marker)
            _mg_context316.SCORE_ACTION.reset(action_marker)
            _mg_context316.FAST_ALLOWED.reset(fast)
            _mg_context316.NO_SHARED_BAYES.reset(restricted)
            _mg_context316.CAMPAIGN_CACHE_V443.reset(campaign_cache)
    _mg_context316.evaluate_uncached = evaluate_uncached
