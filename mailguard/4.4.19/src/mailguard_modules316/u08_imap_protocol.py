def bind(_mg_context316):

    def quote(s):
        return '"' + s.replace('\\', '\\\\').replace('"', '\\"') + '"'
    _mg_context316.quote = quote

    def ok(result):
        if result[0] != 'OK':
            raise RuntimeError('Comando IMAP rifiutato')
        return result[1]
    _mg_context316.ok = ok

    def maintenance():
        return (_mg_context316.STATE / 'maintenance-v317').exists() or _mg_context316.BACKUP_GUARD.exists() or (_mg_context316.UPDATE_ROOT / 'maintenance').exists() or (_mg_context316.UPDATE_ROOT / 'pending.json').exists()
    _mg_context316.maintenance = maintenance

    def current(c, a):
        return c.execute('SELECT * FROM accounts WHERE id=? AND rev=? AND enabled=1', (a['id'], a['rev'])).fetchone()
    _mg_context316.current = current

    def response_int(client, key):
        if key == 'UIDVALIDITY' and isinstance(client, _mg_context316.imaplib.IMAP4):
            # imaplib.response() removes the entry; SELECT clears the map.
            if client.state != 'SELECTED':
                raise ValueError('Cartella IMAP non selezionata')
            data = client.untagged_responses.get('UIDVALIDITY')
        else:
            _, data = client.response(key)
        if not data or not data[0] or (not _mg_context316.re.fullmatch(b'[0-9]{1,10}', data[0])):
            raise ValueError('Metadati IMAP mancanti')
        n = int(data[0])
        if not 1 <= n <= 4294967295 or any(not isinstance(x,bytes) or x != data[0] for x in data):
            raise ValueError('Metadati IMAP non validi')
        return n
    _mg_context316.response_int = response_int

    class BoundedIMAP(_mg_context316.imaplib.IMAP4_SSL):
        COMMAND_SECONDS = 90

        def _connect(self):
            with _mg_context316.SocketDeadline(self.sock, _mg_context316.browse_seconds(15) if _mg_context316.BROWSE_CONTEXT.get() else self.COMMAND_SECONDS):
                return super()._connect()

        def _clear_budget(self):
            budget = getattr(self, '_command_budget', None)
            self._command_budget = None
            if budget is not None:
                budget.__exit__(None, None, None)

        def _command(self, name, *args):
            if _mg_context316.BROWSE_CONTEXT.get():
                verb=name.upper()
                if verb not in ('CAPABILITY','LOGIN','AUTHENTICATE','LIST','EXAMINE','FETCH','UID','LOGOUT'):
                    raise ValueError('Comando non consentito in consultazione')
                if verb=='UID' and (not args or str(args[0]).upper() not in ('SEARCH','FETCH')):
                    raise ValueError('Comando UID non consentito in consultazione')
                if verb=='FETCH' or (verb=='UID' and str(args[0]).upper()=='FETCH'):
                    fetch=str(args[-1]).upper()
                    if 'BODY[' in fetch or 'RFC822.TEXT' in fetch or _mg_context316.re.search(r'\bRFC822(?!\.(?:SIZE|HEADER)\b)',fetch):
                        raise ValueError('FETCH non PEEK in consultazione')
            self._clear_budget()
            self._received_literal_bytes410=0
            self._command_budget = _mg_context316.SocketDeadline(self.sock, _mg_context316.IDLE_SECONDS + 30 if name == 'IDLE' else (_mg_context316.browse_seconds(15) if _mg_context316.BROWSE_CONTEXT.get() else self.COMMAND_SECONDS))
            self._command_budget.__enter__()
            try:
                return super()._command(name, *args)
            except BaseException:
                self._clear_budget()
                raise

        def _command_complete(self, name, tag):
            try:
                return super()._command_complete(name, tag)
            finally:
                self._clear_budget()

        def shutdown(self):
            try:
                self._clear_budget()
            finally:
                super().shutdown()

        def read(self, size):
            if size < 0 or size > _mg_context316.MAX_BYTES + 4096:
                raise ValueError('Risposta IMAP oltre limite')
            self._received_literal_bytes410=getattr(self,'_received_literal_bytes410',0)+size
            if self._received_literal_bytes410 > (2*1024*1024 if _mg_context316.BROWSE_CONTEXT.get() else 2*_mg_context316.MAX_BYTES+65536):
                raise ValueError('Risposta IMAP complessiva oltre limite')
            return super().read(size)
    _mg_context316.BoundedIMAP = BoundedIMAP

    ABSENT_V323 = 'UID non presente nella cartella originale'
    STALE_V323 = 'Non presente (sincronizzato)'
    def reference_search_v323(client, validity, uids):
        if not uids or len(uids)>50 or len(set(uids))!=len(uids) or any(type(uid) is not int or not 1<=uid<=4294967295 for uid in uids):
            raise ValueError('Identita UID non valida')
        if _mg_context316.response_int(client,'UIDVALIDITY')!=validity:
            raise ValueError('UIDVALIDITY cambiata')
        data=_mg_context316.ok(client.uid('SEARCH',None,'UID',','.join(map(str,uids))))
        if len(data)!=1 or not isinstance(data[0],bytes) or len(data[0])>550:
            raise ValueError('Risposta SEARCH non valida')
        tokens=data[0].split()
        if any(not _mg_context316.re.fullmatch(rb'[1-9][0-9]{0,9}',x) for x in tokens):
            raise ValueError('Risposta SEARCH non valida')
        present=set(map(int,tokens))
        if len(tokens)!=len(present) or not present.issubset(set(uids)):
            raise ValueError('Risposta SEARCH non valida')
        if _mg_context316.response_int(client,'UIDVALIDITY')!=validity:
            raise ValueError('UIDVALIDITY cambiata')
        return present

    def mark_absent_v323(c,a,folder,validity,uids):
        fresh=c.execute('SELECT rev,host,username,auth,folder FROM accounts WHERE id=?',(a['id'],)).fetchone()
        if not fresh or list(fresh)!=[a[k] for k in ('rev','host','username','auth','folder')] or _mg_context316.queue_blocked_v319(c,a['id']):
            return 0
        count=0
        for uid in uids:
            if c.execute('SELECT 1 FROM learn_intent WHERE account=? AND folder=? AND validity=? AND uid=?',(a['id'],folder,validity,uid)).fetchone() or c.execute('SELECT 1 FROM professional_learn_uncertain WHERE account=? AND folder=? AND validity=? AND uid=?',(a['id'],folder,validity,uid)).fetchone():
                continue
            cur=c.execute("UPDATE quarantine SET state=? WHERE account=? AND folder=? AND validity=? AND uid=? AND state IN ('INBOX','Disponibile')",(_mg_context316.STALE_V323,a['id'],folder,validity,uid))
            count+=cur.rowcount
        if count:_mg_context316.event(c,a['id'],None,None,'Riferimenti locali: '+str(count)+' UID assenti confermati via IMAP, nessuna modifica alla posta')
        return count

    def checked_fetch_v323(client,data,a,folder,validity,uid):
        try:
            _mg_context316.check_uid(data,uid)
        except ValueError:
            # A malformed FETCH is not evidence that a message has disappeared.
            # Only a successful exact UID SEARCH under unchanged UIDVALIDITY is.
            if _mg_context316.reference_search_v323(client,validity,[uid]):
                raise
            with _mg_context316.db() as c:
                c.execute('BEGIN IMMEDIATE')
                _mg_context316.mark_absent_v323(c,a,folder,validity,[uid])
            raise ValueError(_mg_context316.ABSENT_V323) from None

    def reference_init_v323(c):
        c.execute("CREATE TABLE IF NOT EXISTS reference_sweep_v323(account INTEGER PRIMARY KEY, rev INTEGER NOT NULL, cursor INTEGER NOT NULL, next_try INTEGER NOT NULL)")
        c.execute("DELETE FROM reference_sweep_v323 WHERE account NOT IN (SELECT id FROM accounts)")

    def reference_sweep_v323(aid, forced=False):
        if _mg_context316.maintenance() or (_mg_context316.STATE/'update-request.json').exists() or not _mg_context316.memory_available():
            return 'Verifica rinviata: manutenzione o risorse insufficienti'
        # A single read-only SELECT and bounded SEARCH per cycle. The account lease
        # excludes concurrent local MOVE, training and scan operations.
        with _mg_context316.ACCOUNT_LEASES.hold(_mg_context316.account_key(aid)):
            with _mg_context316.db() as c:
                a=c.execute('SELECT * FROM accounts WHERE id=?',(aid,)).fetchone()
                if not a or _mg_context316.restricted_account(a) or _mg_context316.queue_blocked_v319(c,aid):
                    return 'Casella non disponibile o con operazioni incerte'
                if not forced and not a['enabled']:
                    return 'Casella in pausa'
                now=int(_mg_context316.time.time())
                old=c.execute('SELECT rev,cursor,next_try FROM reference_sweep_v323 WHERE account=?',(aid,)).fetchone()
                cursor=old['cursor'] if old and old['rev']==a['rev'] else 0
                if not forced and old and old['next_try']>now:
                    return 'Verifica non ancora prevista'
                rows=c.execute("SELECT id,folder,validity,uid FROM quarantine WHERE account=? AND id>? AND state IN ('INBOX','Disponibile') ORDER BY id LIMIT 50",(aid,cursor)).fetchall()
                if not rows and cursor:
                    cursor=0
                    rows=c.execute("SELECT id,folder,validity,uid FROM quarantine WHERE account=? AND state IN ('INBOX','Disponibile') ORDER BY id LIMIT 50",(aid,)).fetchall()
                # Reserve next attempt before remote access, including on failure.
                c.execute('INSERT OR REPLACE INTO reference_sweep_v323 VALUES(?,?,?,?)',(aid,a['rev'],cursor,now+600))
            if not rows:
                return 'Nessun riferimento disponibile da controllare'
            folder,validity=rows[0]['folder'],rows[0]['validity']
            group=[]
            for row in rows:
                if row['folder']!=folder or row['validity']!=validity:break
                group.append(row)
            with _mg_context316.mailbox(a) as client:
                _mg_context316.ok(client.select(_mg_context316.quote(folder),readonly=True))
                if _mg_context316.response_int(client,'UIDVALIDITY')!=validity:
                    # A changed namespace is not proof of absence of a particular message.
                    present=None
                else:
                    present=_mg_context316.reference_search_v323(client,validity,[q['uid'] for q in group])
            with _mg_context316.db() as c:
                c.execute('BEGIN IMMEDIATE')
                fresh=c.execute('SELECT rev FROM accounts WHERE id=?',(aid,)).fetchone()
                if not fresh or fresh[0]!=a['rev'] or _mg_context316.queue_blocked_v319(c,aid) or _mg_context316.maintenance():
                    return 'Configurazione cambiata: nessun riferimento modificato'
                count=_mg_context316.mark_absent_v323(c,a,folder,validity,[q['uid'] for q in group if q['uid'] not in present]) if present is not None else 0
                c.execute('UPDATE reference_sweep_v323 SET cursor=? WHERE account=? AND rev=?',(group[-1]['id'],aid,a['rev']))
            if present is None:return 'UIDVALIDITY cambiata: riferimenti conservati per verifica manuale'
            return 'Riferimenti controllati: '+str(len(group))+'; UID assenti confermati: '+str(count)+'. Nessuna modifica alla posta.'

    def reference_periodic_v323(aid):
        try:_mg_context316.reference_sweep_v323(aid)
        except (_mg_context316.AccountBusy,_mg_context316.imaplib.IMAP4.error,OSError,RuntimeError,ValueError,_mg_context316.sqlite3.Error) as exc:
            _mg_context316.LOG.info('Verifica riferimenti casella %s: %s',aid,type(exc).__name__)

    def reference_panel_v323(live=False):
        with _mg_context316.db() as c:
            rows=c.execute("SELECT a.id,a.label,COUNT(q.id) AS total FROM accounts a LEFT JOIN quarantine q ON q.account=a.id AND q.state IN ('INBOX','Disponibile') GROUP BY a.id ORDER BY a.id").fetchall()
            absent=c.execute('SELECT COUNT(*) FROM quarantine WHERE state=?',(_mg_context316.STALE_V323,)).fetchone()[0]
        body='<section><h2>Riferimenti IMAP locali</h2><p>Non presenti nella cartella originale: '+str(absent)+'. Lo storico viene conservato. Verifica automatica a gruppi di massimo 50 UID, ogni 10 minuti per casella attiva. Nessun MOVE o apprendimento.</p>'
        if not live and rows:
            body+='<form method="post" action="/diagnostics">'+_mg_context316.csrf()+'<label>Casella<select name="id">'
            for a in rows:body+='<option value="'+str(a['id'])+'">'+_mg_context316.e(a['label'])+' · '+str(a['total'])+' riferimenti</option>'
            body+='</select></label>'+_mg_context316.btn('check-local-refs','Verifica prossimi riferimenti')+'</form><p class="muted">Disponibile anche con filtro in pausa; ripetere per il gruppo successivo. Nessuna eliminazione di email.</p>'
        return body+'</section>'

    def historical_unknown_v323(c):
        return tuple(c.execute("""SELECT COUNT(*),COUNT(CASE WHEN NOT EXISTS(SELECT 1 FROM legacy_review_v320 r WHERE r.id=q.id AND r.account=q.account AND r.folder=q.folder AND r.validity=q.validity AND r.uid=q.uid) THEN 1 END) FROM quarantine q WHERE q.state='Ripristinato · UID non noto'""").fetchone())

    def absent_history_v323(c,rows):
        result={}
        for r in rows:
            if r['state']!='Da verificare' or not (r['result'] or '').startswith('Operazione non completata (UID FETCH incoerente)'):
                continue
            try:k,p=_mg_context316.recovery_key_v319(r)
            except (ValueError,TypeError,KeyError,IndexError):continue
            if p.get('action') not in ('learn-spam','learn-ham'):continue
            if c.execute('SELECT 1 FROM quarantine WHERE account=? AND folder=? AND validity=? AND uid=? AND state=?',(*k,_mg_context316.STALE_V323)).fetchone():
                result[r['id']]=True
        return result

    _mg_context316.ABSENT_V323 = ABSENT_V323
    _mg_context316.STALE_V323 = STALE_V323
    _mg_context316.reference_search_v323 = reference_search_v323
    _mg_context316.mark_absent_v323 = mark_absent_v323
    _mg_context316.checked_fetch_v323 = checked_fetch_v323
    _mg_context316.reference_init_v323 = reference_init_v323
    _mg_context316.reference_sweep_v323 = reference_sweep_v323
    _mg_context316.reference_periodic_v323 = reference_periodic_v323
    _mg_context316.reference_panel_v323 = reference_panel_v323
    _mg_context316.historical_unknown_v323 = historical_unknown_v323
    _mg_context316.absent_history_v323 = absent_history_v323

    def check_uid(meta, uid):
        parts = [item[0] if isinstance(item, tuple) else item for item in meta]
        matches = [int(m.group(1)) for item in parts if isinstance(item, bytes) for m in _mg_context316.re.finditer(b'\\bUID\\s+(\\d+)\\b', item)]
        if matches != [uid]:
            raise ValueError('UID FETCH incoerente')
    _mg_context316.check_uid = check_uid

    def selected_count(result):
        data = _mg_context316.ok(result)
        if len(data) != 1 or not isinstance(data[0], bytes) or (not _mg_context316.re.fullmatch(b'[0-9]{1,10}', data[0])):
            raise ValueError('Numero messaggi IMAP non valido')
        return int(data[0])
    _mg_context316.selected_count = selected_count

    def find_uids(client, cursor, upper, total):
        if not 0 <= cursor <= 4294967295 or not 0 <= upper <= 4294967295:
            raise ValueError('UID IMAP fuori intervallo')
        if cursor >= upper:
            return ([], cursor, 0)
        start = cursor + 1
        span = 5000
        for _ in range(_mg_context316.SEARCH_PROBES):
            end = upper if total <= _mg_context316.SEARCH_MAX else min(upper, start + span - 1)
            result = _mg_context316.ok(client.uid('SEARCH', None, 'UID', f'{start}:{end}', 'UNDELETED'))
            if len(result) != 1 or (result[0] is not None and (not isinstance(result[0], bytes))):
                raise ValueError('Risposta SEARCH non valida')
            raw = result[0] or b''
            if len(raw) > 600000:
                raise ValueError('Risposta SEARCH oltre limite')
            tokens = raw.split()
            if len(tokens) > _mg_context316.SEARCH_MAX or any((not x.isdigit() or len(x) > 10 or (not start <= int(x) <= end) for x in tokens)):
                raise ValueError('Risposta SEARCH non valida')
            uids = sorted(set(map(int, tokens)))
            if uids or end == upper:
                return (uids, end, len(uids) if end == upper else None)
            start = end + 1
            span = min(_mg_context316.SEARCH_MAX, span * 4)
        return ([], end, None)
    _mg_context316.find_uids = find_uids
    _mg_context316.UID_CACHE = _mg_context316.collections.OrderedDict()
    _mg_context316.UID_CACHE_LOCK = _mg_context316.threading.Lock()

    def scan_search(client, a, folder, validity, cursor, upper, total, readonly):
        if not readonly:
            return _mg_context316.find_uids(client, cursor, upper, total)
        key = (str(_mg_context316.STATE), a['id'], a['rev'], a['host'], a['username'], folder, validity)
        with _mg_context316.UID_CACHE_LOCK:
            v = _mg_context316.UID_CACHE.get(key)
            if v:
                stamp, start, end, items = v
                if _mg_context316.time.monotonic() - stamp < 600 and start <= cursor < end <= upper:
                    i = _mg_context316.bisect.bisect_right(items, cursor)
                    if i < len(items):
                        _mg_context316.UID_CACHE.move_to_end(key)
                        _mg_context316.perf_add(uid_cache_hits=1)
                        return (list(items[i:i + _mg_context316.MAX_BATCH + 1]), end, len(items) - i if end == upper else None)
                _mg_context316.UID_CACHE.pop(key, None)
        items, end, pending = _mg_context316.find_uids(client, cursor, upper, total)
        if len(items) > _mg_context316.MAX_BATCH:
            with _mg_context316.UID_CACHE_LOCK:
                _mg_context316.UID_CACHE[key] = (_mg_context316.time.monotonic(), cursor, end, _mg_context316.array.array('I', items))
                _mg_context316.UID_CACHE.move_to_end(key)
                while len(_mg_context316.UID_CACHE) > 8:
                    _mg_context316.UID_CACHE.popitem(last=False)
        return (items[:_mg_context316.MAX_BATCH + 1], end, pending)
    _mg_context316.scan_search = scan_search

    def invalidate_search(a, folder, validity):
        with _mg_context316.UID_CACHE_LOCK:
            _mg_context316.UID_CACHE.pop((str(_mg_context316.STATE), a['id'], a['rev'], a['host'], a['username'], folder, validity), None)
    _mg_context316.invalidate_search = invalidate_search

    def batch_sizes(client, uids):
        if len(uids) < 2:
            return {}
        if len(uids) > _mg_context316.MAX_BATCH or len(set(uids)) != len(uids) or any((type(u) is not int or not 1 <= u <= 4294967295 for u in uids)):
            raise ValueError('Lotto UID non valido')
        try:
            rows = _mg_context316.ok(client.uid('FETCH', ','.join(map(str, uids)), '(UID RFC822.SIZE)'))
            if len(rows) != len(uids):
                raise ValueError('Risposta metadati incompleta')
            out = {}
            for row in rows:
                if not isinstance(row, bytes) or len(row) > 160:
                    raise ValueError('Metadati non validi')
                match = _mg_context316.re.fullmatch(b'\\d+ \\((?:UID (\\d+) RFC822\\.SIZE (\\d+)|RFC822\\.SIZE (\\d+) UID (\\d+))\\)', row, _mg_context316.re.I)
                if not match:
                    raise ValueError('Metadati non riconosciuti')
                uid, size = (int(match[1]), int(match[2])) if match[1] else (int(match[4]), int(match[3]))
                if uid not in uids or uid in out or (not 0 <= size <= 4294967295):
                    raise ValueError('Metadati UID incoerenti')
                out[uid] = size
            _mg_context316.perf_add(metadata_batches=1, metadata_saved=-1)
            return out
        except _mg_context316.imaplib.IMAP4.abort:
            raise
        except (ValueError, RuntimeError, _mg_context316.imaplib.IMAP4.error):
            _mg_context316.perf_add(metadata_fallbacks=1)
            return {}
    _mg_context316.batch_sizes = batch_sizes

    def gmail_metadata(client, a, uids):
        if str(a['host']).lower() != 'imap.gmail.com' or not uids:
            return {}
        if len(uids) > _mg_context316.MAX_BATCH or len(set(uids)) != len(uids) or any((type(u) is not int or not 1 <= u <= 4294967295 for u in uids)):
            raise ValueError('Lotto UID non valido')
        try:
            caps = b' '.join(_mg_context316.ok(client.capability())).upper().split()
            if b'X-GM-EXT-1' not in caps:
                return {}
            rows = _mg_context316.ok(client.uid('FETCH', ','.join(map(str, uids)), '(UID RFC822.SIZE X-GM-MSGID)'))
            if len(rows) != len(uids):
                raise ValueError('Metadati Gmail incompleti')
            out = {}
            for row in rows:
                if not isinstance(row, bytes) or len(row) > 256:
                    raise ValueError('Metadati Gmail non validi')
                match = _mg_context316.re.fullmatch(b'[0-9]+ \\(([^()]*)\\)', row)
                if not match:
                    raise ValueError('Metadati Gmail non riconosciuti')
                tokens = match[1].upper().split()
                if len(tokens) != 6:
                    raise ValueError('Metadati Gmail non riconosciuti')
                values = {}
                for k, v in zip(tokens[::2], tokens[1::2]):
                    if k in values or not v.isdigit() or len(v) > 20:
                        raise ValueError('Metadati Gmail non validi')
                    values[k] = int(v)
                if set(values) != {b'UID', b'RFC822.SIZE', b'X-GM-MSGID'}:
                    raise ValueError('Metadati Gmail non riconosciuti')
                uid, size, identity = (values[k] for k in (b'UID', b'RFC822.SIZE', b'X-GM-MSGID'))
                if uid not in uids or uid in out or (not 0 <= size <= 4294967295) or (not 0 < identity < 2 ** 64):
                    raise ValueError('Metadati Gmail incoerenti')
                out[uid] = (size, identity)
            _mg_context316.perf_add(metadata_batches=1, metadata_saved=-1)
            return out
        except _mg_context316.imaplib.IMAP4.abort:
            raise
        except (ValueError, RuntimeError, TypeError, _mg_context316.imaplib.IMAP4.error):
            _mg_context316.perf_add(metadata_fallbacks=1)
            return {}
    _mg_context316.gmail_metadata = gmail_metadata

    def gmail_cache_lookup(a, metadata, size):
        if str(a['host']).lower() != 'imap.gmail.com' or not metadata or len(metadata)!=2 or type(metadata[1]) is not int or not 0<metadata[1]<2**64:
            return (None,None,None)
        if not metadata or metadata[0] != size or size > _mg_context316.MAX_BYTES or a['active'] or _mg_context316.restricted_account(a) or _mg_context316.clamav_present() or _mg_context316.temporary_rules_present(a['id']):
            return (None, None, None)
        try:
            epoch = _mg_context316.score_epoch()
            key = _mg_context316.hmac.new(_mg_context316.KEY.read_bytes().strip(), ('gmail-id-v307:' + str(metadata[1]) + ':' + str(size)).encode(), _mg_context316.hashlib.sha256).hexdigest()
            hit = _mg_context316.cache_read(a, key, epoch)
            if hit is not None and _mg_context316.score_epoch() != epoch:
                return (None, None, None)
            return (key, epoch, hit)
        except (_mg_context316.sqlite3.Error, OSError, ValueError, TypeError):
            return (None, None, None)
    _mg_context316.gmail_cache_lookup = gmail_cache_lookup

    def gmail_cache_store(a, key, epoch, result):
        if key is None or str(a['host']).lower() != 'imap.gmail.com' or _mg_context316.restricted_account(a) or _mg_context316.clamav_present() or _mg_context316.temporary_rules_present(a['id']):
            return
        try:
            if _mg_context316.score_epoch() == epoch:
                _mg_context316.cache_write(a, key, epoch, result, ttl=1800)
        except (_mg_context316.sqlite3.Error, OSError, ValueError, TypeError):
            pass
    _mg_context316.gmail_cache_store = gmail_cache_store

    def message_size(client, uid, sizes):
        if uid in sizes:
            _mg_context316.perf_add(metadata_saved=1)
            return sizes[uid]
        meta = _mg_context316.ok(client.uid('FETCH', str(uid), '(UID RFC822.SIZE)'))
        _mg_context316.check_uid(meta, uid)
        values = [int(m.group(1)) for item in meta if isinstance(item, bytes) for m in _mg_context316.re.finditer(b'RFC822\\.SIZE\\s+(\\d+)', item)]
        if len(values) != 1 or not 0 <= values[0] <= 4294967295:
            raise ValueError('Dimensione messaggio non verificabile')
        return values[0]
    _mg_context316.message_size = message_size

    def fetch_batch_bodies(client, uids, sizes):
        if len(uids) < 2 or len(uids) > 4 or len(set(uids)) != len(uids) or any((type(uid) is not int or not 1 <= uid <= 4294967295 or (not 0 < sizes.get(uid, 0) <= 1048576) for uid in uids)):
            return {}
        start = _mg_context316.time.monotonic()
        try:
            cap = max((sizes[uid] for uid in uids)) + 1
            parts = _mg_context316.ok(client.uid('FETCH', ','.join(map(str, uids)), f'(UID BODY.PEEK[]<0.{cap}>)'))
            out = {}
            for part in parts:
                if isinstance(part, bytes) and part == b')':
                    continue
                if not isinstance(part, tuple) or len(part) != 2 or (not all((isinstance(x, bytes) for x in part))):
                    return {}
                head, body = part
                match = _mg_context316.re.fullmatch(b'\\d+ \\(UID (\\d+) BODY\\[\\]<0> \\{(\\d+)\\}', head, _mg_context316.re.I)
                if not match:
                    return {}
                uid, length = map(int, match.groups())
                if uid not in uids or uid in out or length != len(body) or (length != sizes[uid]):
                    return {}
                out[uid] = body
            if set(out) != set(uids):
                return {}
            _mg_context316.perf_add(imap_body_batches=1, imap_body_saved=len(out) - 1)
            return out
        except _mg_context316.imaplib.IMAP4.abort:
            raise
        except (ValueError, RuntimeError, _mg_context316.imaplib.IMAP4.error):
            return {}
        finally:
            _mg_context316.perf_add(imap_body_count=1, imap_body_seconds=_mg_context316.time.monotonic() - start)
    _mg_context316.fetch_batch_bodies = fetch_batch_bodies

    def fetch_full_message(client, uid, size):
        start = _mg_context316.time.monotonic()
        try:
            return _mg_context316.fetch_full_message_single(client, uid, size)
        finally:
            _mg_context316.perf_add(imap_body_count=1, imap_body_seconds=_mg_context316.time.monotonic() - start)
    _mg_context316.fetch_full_message = fetch_full_message

    def fetch_full_message_single(client, uid, size):
        parts = _mg_context316.ok(client.uid('FETCH', str(uid), f'(UID BODY.PEEK[]<0.{_mg_context316.MAX_BYTES + 1}>)'))
        _mg_context316.check_uid(parts, uid)
        for item in parts:
            if isinstance(item, tuple) and isinstance(item[0], bytes):
                offset = _mg_context316.re.search(b'BODY\\[\\]<(\\d+)>', item[0], _mg_context316.re.I)
                if offset and int(offset[1]) != 0:
                    raise ValueError('Offset FETCH incoerente')
        chunks = [p[1] for p in parts if isinstance(p, tuple) and isinstance(p[1], bytes)]
        if len(chunks) != 1 or not 0 < len(chunks[0]) <= _mg_context316.MAX_BYTES:
            raise ValueError('Messaggio incompleto')
        raw = chunks[0]
        if len(raw) != size:
            fresh = _mg_context316.message_size(client, uid, {})
            if fresh != len(raw):
                raise ValueError('Dimensione FETCH diversa da RFC822.SIZE')
        return raw
    _mg_context316.fetch_full_message_single = fetch_full_message_single
    _mg_context316.ANALYSIS_REASONS = {'Messaggio incompleto', 'Header incompleto', 'Header troncato', 'UID FETCH incoerente', 'Dimensione messaggio non verificabile', 'Dimensione FETCH diversa da RFC822.SIZE', 'Offset FETCH incoerente', 'Comando IMAP rifiutato', 'Metadati IMAP mancanti', 'Metadati IMAP non validi', 'risposta temporanea o analisi incompleta', 'messaggio non accettato dal motore'}

    def analysis_reason(exc):
        if isinstance(exc, _mg_context316.RspamdIncomplete):
            return 'Rspamd: ' + (str(exc) if str(exc) in _mg_context316.ANALYSIS_REASONS else 'analisi incompleta')
        if type(exc) in (ValueError, RuntimeError) and str(exc) in _mg_context316.ANALYSIS_REASONS:
            return str(exc)
        if isinstance(exc, _mg_context316.subprocess.TimeoutExpired):
            return 'Timeout componente locale'
        if isinstance(exc, _mg_context316.subprocess.SubprocessError):
            return 'Errore componente locale'
        return 'Errore interno ' + type(exc).__name__
    _mg_context316.analysis_reason = analysis_reason

    def progress_snapshot(c, aid, folder, total, pending=None):
        c.execute('INSERT INTO scan_progress(account,folder,total,pending,updated) VALUES(?,?,?,?,?) ON CONFLICT(account,folder) DO UPDATE SET total=excluded.total,pending=excluded.pending,updated=excluded.updated', (aid, folder, total, pending, int(_mg_context316.time.time())))
    _mg_context316.progress_snapshot = progress_snapshot

    def progress_done(c, aid, folder, checked=0, suspect=0, partial=0, errors=0):
        if _mg_context316.SCAN_CONTEXT.get():
            _mg_context316.note_progress(aid, folder, checked + partial)
        c.execute('UPDATE scan_progress SET checked=checked+?,suspect=suspect+?,partial=partial+?,errors=errors+?,pending=CASE WHEN pending IS NULL THEN NULL ELSE MAX(0,pending-1) END,updated=?,last_success=CASE WHEN ?>0 THEN ? ELSE last_success END WHERE account=? AND folder=?', (checked, suspect, partial, errors, int(_mg_context316.time.time()), checked + partial, int(_mg_context316.time.time()), aid, folder))
    _mg_context316.progress_done = progress_done

    class JunkDestinationError(ValueError):
        pass
    _mg_context316.JunkDestinationError = JunkDestinationError

    def special_junk(client, listing=None):
        names = set()
        for row in (_mg_context316.ok(client.list()) if listing is None else listing):
            if not isinstance(row, bytes):
                continue
            m = _mg_context316.re.fullmatch(b'\\(([^)]*)\\) (?:(?:"(?:[^"\\\\]|\\\\.)*")|NIL) (.+)', row)
            if not m:
                continue
            flags = set(m[1].upper().split())
            if b'\\JUNK' not in flags or flags & {b'\\NOSELECT', b'\\NONEXISTENT'}:
                continue
            raw = m[2]
            if raw.startswith(b'"') and raw.endswith(b'"'):
                raw = _mg_context316.re.sub(b'\\\\(["\\\\])', b'\\1', raw[1:-1])
            try:
                name = raw.decode('ascii')
            except UnicodeError:
                continue
            if name and len(name) <= 200 and (name.upper() != 'INBOX') and all((32 <= ord(x) < 127 for x in name)):
                names.add(name)
        if len(names) > 1:
            raise _mg_context316.JunkDestinationError('Il server indica più cartelle spam: verifica nel client')
        return next(iter(names), None)
    _mg_context316.special_junk = special_junk

    def verify_junk(client, a, readonly=True, listing=None):
        folder = a['folder']
        if not folder or folder.upper() == 'INBOX':
            raise _mg_context316.JunkDestinationError('Destinazione spam non valida')
        detected = _mg_context316.special_junk(client) if listing is None else _mg_context316.special_junk(client,listing)
        if detected and detected != folder:
            raise _mg_context316.JunkDestinationError('Cartella spam del provider diversa da quella configurata: usa Rileva cartella spam')
        try:
            _mg_context316.ok(client.select(_mg_context316.quote(folder), readonly=readonly))
            return _mg_context316.response_int(client, 'UIDVALIDITY')
        except (RuntimeError, ValueError, _mg_context316.imaplib.IMAP4.error) as exc:
            raise _mg_context316.JunkDestinationError('Cartella spam non accessibile: usa Rileva cartella spam') from exc
    _mg_context316.verify_junk = verify_junk

    @_mg_context316.serialized_account(lambda d, *args, **kwargs: int(_mg_context316.field(d, 'id', 20)), background=False)
    def discover_account_junk(d):
        _mg_context316.manual_guard()
        aid = int(_mg_context316.field(d, 'id', 20))
        rev = _mg_context316.field(d, 'revision', 20)
        if d.get('confirm') != ['1']:
            raise ValueError('Conferma richiesta: la verifica può cambiare la destinazione e sospendere gli spostamenti')
        with _mg_context316.LOCK, _mg_context316.db() as c:
            a = c.execute('SELECT * FROM accounts WHERE id=?', (aid,)).fetchone()
            if not a or str(a['rev']) != rev:
                raise ValueError('Casella modificata: ricarica la dashboard')
            if _mg_context316.move_blocked(c, aid):
                raise ValueError('Spostamento incerto: verifica prima in Diagnostica')
        with _mg_context316.mailbox(a) as client:
            provider = 'google' if a['host'].lower() == 'imap.gmail.com' else a['auth']
            folder = _mg_context316.special_junk(client) or _mg_context316.discover_junk(client, provider)
            if folder.upper() == 'INBOX':
                raise ValueError('Destinazione spam non valida')
            _mg_context316.ok(client.select(_mg_context316.quote(folder), readonly=True))
            _mg_context316.response_int(client, 'UIDVALIDITY')
            supports_move = b'MOVE' in b' '.join(_mg_context316.ok(client.capability())).upper().split()
        _mg_context316.manual_guard()
        with _mg_context316.LOCK, _mg_context316.db() as c:
            c.execute('BEGIN IMMEDIATE')
            if _mg_context316.maintenance() or _mg_context316.move_blocked(c, aid):
                raise ValueError('Casella o manutenzione cambiata')
            if not c.execute('SELECT 1 FROM accounts WHERE id=? AND rev=?', (aid, a['rev'])).fetchone():
                raise ValueError('Casella modificata')
            if a['folder'] != folder:
                c.execute("UPDATE accounts SET folder=?,active=0,rev=rev+1,status='Destinazione spam aggiornata: verifica in simulazione' WHERE id=?", (folder, aid))
                c.execute('DELETE FROM account_retry WHERE account=?', (aid,))
                c.execute('DELETE FROM scan_folders WHERE account=? AND folder=?', (aid, folder))
            _mg_context316.event(c, aid, None, None, 'Cartella spam verificata · ' + ('MOVE supportato' if supports_move else 'MOVE non supportato'))
        _mg_context316.WAKE.set()
        return 'Cartella spam verificata: ' + folder + '. ' + ('Il server supporta MOVE.' if supports_move else 'Il server non supporta MOVE: nessuno spostamento automatico.') + (' Destinazione aggiornata; filtro in simulazione.' if folder != a['folder'] else '')
    _mg_context316.discover_account_junk = discover_account_junk
