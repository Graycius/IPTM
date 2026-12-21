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

    def page_size(session, query, key):
        sizes = tuple(range(100, 1001, 100))
        raw = _mg_context316.field(query, 'per_page', 4, False)
        if raw and (not raw.isascii() or not raw.isdigit() or int(raw) not in sizes):
            raise ValueError('Numero di elementi non valido')
        pref = 'ui_page_size_' + key
        if raw:
            size = int(raw)
            if session is not None and session.get(pref) != size:
                with _mg_context316.db() as c:
                    c.execute('INSERT INTO engine_settings(key,value) VALUES(?,?) ON CONFLICT(key) DO UPDATE SET value=excluded.value WHERE value!=excluded.value',(pref,str(size)))
        elif session is not None and session.get(pref) in sizes:
            size = session[pref]
        else:
            with _mg_context316.db() as c:
                row = c.execute('SELECT value FROM engine_settings WHERE key=?',(pref,)).fetchone()
            size = int(row[0]) if row and row[0] in tuple(map(str,sizes)) else 100
        if session is not None:
            session[pref] = size
        return size
    _mg_context316.page_size = page_size

    def page_size_select(size):
        return '<label>Elementi per pagina<select name="per_page">' + ''.join('<option value="'+str(n)+'"'+(' selected' if n==size else '')+'>'+str(n)+'</option>' for n in range(100,1001,100)) + '</select></label>'
    _mg_context316.page_size_select = page_size_select

    def browse_headers(client, folder, page, size=None):
        size = _mg_context316.MANUAL_LIMIT if size is None else size
        total = _mg_context316.selected_count(client.select(_mg_context316.quote(folder), readonly=True))
        validity = _mg_context316.response_int(client, 'UIDVALIDITY')
        last = total - (page - 1) * size
        if last <= 0:
            return (total, validity, [])
        first = max(1, last - size + 1)
        rows = (part for start in range(first,last+1,50) for part in _mg_context316.ok(client.fetch(f'{start}:{min(start+49,last)}', '(UID RFC822.SIZE BODY.PEEK[HEADER.FIELDS (FROM SUBJECT DATE)]<0.8192>)')))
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
            size_fields = _mg_context316.re.findall(b'\\bRFC822\\.SIZE\\s+(\\d+)\\b', meta)
            seq = _mg_context316.re.match(b'^(\\d+)\\s+\\(', meta)
            if len(uid) != 1 or len(size_fields) != 1 or (not seq):
                raise ValueError('Metadati IMAP non validi')
            u = int(uid[0])
            n = int(seq[1])
            z = int(size_fields[0])
            if not 1 <= u <= 4294967295 or not first <= n <= last or u in uids or (n in seqs) or (len(raw) > 8192) or (z < 0) or (len(result) >= size):
                raise ValueError('Identità IMAP non valida')
            uids.add(u)
            seqs.add(n)
            msg = _mg_context316.email.parser.BytesHeaderParser(policy=_mg_context316.email.policy.default).parsebytes(raw) if raw.endswith((b'\r\n\r\n', b'\n\n')) else {}
            result.append((n, u, z, str(msg.get('Subject', ''))[:300], str(msg.get('From', ''))[:300], str(msg.get('Date', ''))[:100]))
        if _mg_context316.response_int(client,'UIDVALIDITY')!=validity:
            raise ValueError('UIDVALIDITY cambiata')
        return (total, validity, sorted(result, reverse=True))
    _mg_context316.browse_headers = browse_headers

    # MailGuard 4.0.2. Runtime context placeholder _mg_context316.
    def junk_actions_v402():
        return ('junk-restore', 'junk-restore-ham', 'junk-white', 'junk-black',
                'junk-unwhite', 'junk-unblack', 'junk-white-domain', 'junk-black-domain',
                'junk-unwhite-domain', 'junk-unblack-domain', 'junk-trash',
                'junk-restore-white', 'junk-spam-black')

    def junk_search_headers_v402(client, folder, page, query, size=None):
        """Server-side IMAP search, bounded UID list and batched headers, no BODY download."""
        size = _mg_context316.MANUAL_LIMIT if size is None else size
        from datetime import date
        query=query.strip()
        if not 1<=len(query)<=120 or any(ord(x)<32 or ord(x)==127 for x in query):
            raise ValueError('Ricerca non valida')
        _mg_context316.ok(client.select(_mg_context316.quote(folder),readonly=True))
        validity=_mg_context316.response_int(client,'UIDVALIDITY')
        if _mg_context316.re.fullmatch(r'[0-9]{4}-[0-9]{2}-[0-9]{2}',query):
            day=date.fromisoformat(query)
            months=('Jan','Feb','Mar','Apr','May','Jun','Jul','Aug','Sep','Oct','Nov','Dec')
            criteria=('ON',f'{day.day:02d}-{months[day.month-1]}-{day.year:04d}')
            raw=_mg_context316.ok(client.uid('SEARCH',None,*criteria))
        else:
            quoted=_mg_context316.quote(query)
            if query.isascii():
                raw=_mg_context316.ok(client.uid('SEARCH',None,'OR','FROM',quoted,'SUBJECT',quoted))
            else:
                encoded=quoted.encode('utf-8')
                if getattr(client,'utf8_enabled',False):
                    raw=_mg_context316.ok(client.uid('SEARCH',None,'OR','FROM',encoded,'SUBJECT',encoded))
                else:
                    merged=set()
                    for field403 in ('FROM','SUBJECT'):
                        client.literal=query.encode('utf-8')
                        try:
                            part403=_mg_context316.ok(client.uid('SEARCH','CHARSET','UTF-8',field403))
                        finally:
                            client.literal=None
                        if len(part403)!=1 or not isinstance(part403[0],bytes) or len(part403[0])>600000:
                            raise ValueError('Risposta SEARCH oltre limite')
                        tokens403=part403[0].split()
                        if len(tokens403)>50000 or any(not _mg_context316.re.fullmatch(rb'[1-9][0-9]{0,9}',x) or int(x)>4294967295 for x in tokens403) or len(set(tokens403))!=len(tokens403):
                            raise ValueError('Risposta SEARCH non valida')
                        merged.update(tokens403)
                        if len(merged)>50000:
                            raise ValueError('Troppi risultati: restringi la ricerca')
                    raw=[b' '.join(merged)]
        if len(raw)!=1 or not isinstance(raw[0],bytes) or len(raw[0])>600000:
            raise ValueError('Risposta SEARCH oltre limite')
        parts=raw[0].split()
        if len(parts)>50000 or any(not _mg_context316.re.fullmatch(rb'[0-9]{1,10}',x) or not 1<=int(x)<=4294967295 for x in parts):
            raise ValueError('Troppi risultati o UID non validi: restringi la ricerca')
        uids=[int(x) for x in parts]
        if len(set(uids))!=len(uids):
            raise ValueError('UID SEARCH duplicati')
        wanted=set(sorted(uids,reverse=True)[(page-1)*size:page*size])
        if not wanted:
            return len(uids),validity,[]
        ordered=sorted(wanted)
        rows=(part for start in range(0,len(ordered),50) for part in _mg_context316.ok(client.uid('FETCH',','.join(map(str,ordered[start:start+50])), '(UID RFC822.SIZE BODY.PEEK[HEADER.FIELDS (FROM SUBJECT DATE)]<0.8192>)')))
        result=[];seen=set()
        for part in rows:
            if part is None or isinstance(part,bytes) and part.strip()==b')':
                continue
            if not isinstance(part,tuple) or len(part)!=2 or not all(isinstance(x,bytes) for x in part):
                raise ValueError('Risposta IMAP non interpretabile')
            meta,header=part
            uid=_mg_context316.re.findall(rb'\bUID\s+(\d+)\b',meta)
            size=_mg_context316.re.findall(rb'\bRFC822\.SIZE\s+(\d+)\b',meta)
            seq=_mg_context316.re.match(rb'^(\d+)\s+\(',meta)
            if len(uid)!=1 or len(size)!=1 or not seq:
                raise ValueError('Metadati IMAP non validi')
            u=int(uid[0]); n=int(seq[1]); z=int(size[0])
            if u not in wanted or u in seen or z<0 or len(header)>8192:
                raise ValueError('Identità IMAP non valida')
            seen.add(u)
            msg=_mg_context316.email.parser.BytesHeaderParser(policy=_mg_context316.email.policy.default).parsebytes(header) if header.endswith((b'\r\n\r\n',b'\n\n')) else {}
            result.append((n,u,z,str(msg.get('Subject',''))[:300],str(msg.get('From',''))[:300],str(msg.get('Date',''))[:100]))
        if _mg_context316.response_int(client,'UIDVALIDITY')!=validity:
            raise ValueError('UIDVALIDITY cambiata')
        return len(uids),validity,sorted(result,key=lambda r:r[1],reverse=True)

    def junk_sender_v402(raw, domain_only=False):
        if not raw or len(raw)>8192 or not raw.endswith((b'\r\n\r\n', b'\n\n')):
            raise ValueError('Intestazione incompleta')
        msg = _mg_context316.email.parser.BytesHeaderParser(policy=_mg_context316.email.policy.default).parsebytes(raw)
        headers = msg.get_all('From', [])
        if len(headers) != 1 or msg.defects or getattr(headers[0], 'defects', ()):
            raise ValueError('Mittente ambiguo o non valido')
        _, addr, domain = _mg_context316.address_parts(msg, 'From')
        if not addr or not domain:
            raise ValueError('Mittente ambiguo o non valido')
        return domain if domain_only else addr

    def junk_trash_folder_v402(client, listing=None):
        candidates = set()
        for row in (_mg_context316.ok(client.list()) if listing is None else listing):
            if not isinstance(row, bytes) or len(row)>4096:
                continue
            m = _mg_context316.re.fullmatch(rb'\(([^)]*)\) (?:(?:"(?:[^"\\]|\\.)*")|NIL) (.+)', row)
            if not m:
                continue
            flags = set(m[1].upper().split())
            if b'\\TRASH' not in flags or flags & {b'\\NOSELECT', b'\\NONEXISTENT'}:
                continue
            raw = m[2]
            if raw.startswith(b'"') and raw.endswith(b'"'):
                raw = _mg_context316.re.sub(rb'\\(["\\])', rb'\1', raw[1:-1])
            elif b' ' in raw or raw.startswith(b'{'):
                continue
            try:
                name = raw.decode('ascii')
            except UnicodeError:
                continue
            if 0 < len(name) <= 200 and not any(ord(ch) < 32 or ord(ch) == 127 for ch in name):
                candidates.add(name)
        if len(candidates) != 1:
            raise ValueError('Cestino IMAP non identificabile in modo univoco')
        return candidates.pop()

    def junk_register_v402(c, a, validity, uid, raw):
        _mg_context316.remember_sample(c, a['id'], a['folder'], validity, uid, None, raw, 'Disponibile')
        q = c.execute('SELECT * FROM quarantine WHERE account=? AND folder=? AND validity=? AND uid=?',
                      (a['id'], a['folder'], validity, uid)).fetchone()
        if not q or q['state'] != 'Disponibile':
            raise ValueError('Messaggio non disponibile')
        previous = c.execute('SELECT classification FROM manual_learning WHERE account=? AND folder=? AND validity=? AND uid=?',
                             (a['id'], a['folder'], validity, uid)).fetchone()
        if previous and q['trained'] is None:
            c.execute('UPDATE quarantine SET trained=? WHERE id=?', (previous[0], q['id']))
        return q['id']

    def junk_rules_v402(c, a, values, action):
        if _mg_context316.restricted_account(a) or _mg_context316.move_blocked(c, a['id']):
            raise ValueError('Casella non autorizzata o spostamento incerto')
        if any(key[0] == a['id'] for key in _mg_context316.manual_pending(c,a['id'])):
            raise ValueError('Prima termina i lotti in coda per questa casella')
        kind = 'trusted' if 'white' in action else 'blocked'
        remove = action.startswith('junk-un')
        before = c.total_changes
        for value in sorted(set(values)):
            value = _mg_context316.normalized_sender(value)
            fp = _mg_context316.hmac.new(bytes.fromhex(_mg_context316.campaign_identity(a)), value.encode(), _mg_context316.hashlib.sha256).hexdigest()
            if remove:
                c.execute('DELETE FROM professional_lists WHERE account=? AND kind=? AND fingerprint=?', (a['id'], kind, fp))
                continue
            other = 'blocked' if kind == 'trusted' else 'trusted'
            c.execute('DELETE FROM professional_lists WHERE account=? AND kind=? AND fingerprint=?', (a['id'], other, fp))
            exists = c.execute('SELECT 1 FROM professional_lists WHERE account=? AND kind=? AND fingerprint=?', (a['id'], kind, fp)).fetchone()
            count = c.execute('SELECT COUNT(*) FROM professional_lists WHERE account=? AND expires>?', (a['id'], int(_mg_context316.time.time()))).fetchone()[0]
            if not exists and count >= 100:
                raise ValueError('Massimo 100 voci attive per casella')
            c.execute('INSERT INTO professional_lists(account,kind,value,fingerprint,expires) VALUES(?,?,?,?,?) ON CONFLICT(account,kind,fingerprint) DO UPDATE SET value=excluded.value,expires=excluded.expires WHERE professional_lists.expires!=excluded.expires',
                      (a['id'], kind, _mg_context316.encrypt(value), fp, _mg_context316.PERMANENT_LIST))
            c.execute('INSERT OR IGNORE INTO operational_lists SELECT account,id FROM professional_lists WHERE account=? AND kind=? AND fingerprint=?', (a['id'], kind, fp))
        if kind == 'trusted' and not remove:
            c.execute('DELETE FROM whitelist_av_off_v310 WHERE account=?', (a['id'],))
        if c.total_changes != before:
            _mg_context316.policy_update(c, a, True)
        _mg_context316.admin_event(c, 'junk_list_update', a['id'])
        return len(set(values))

    @_mg_context316.contextlib.contextmanager
    def junk_submit_gate_v437():
        # A queue write needs only the SQLite transaction. Immediate rule
        # changes still require the exclusive policy lock.
        acquired=_mg_context316.LOCK.acquire(False)
        try:yield acquired
        finally:
            if acquired:_mg_context316.LOCK.release()

    def junk_submit_v402(session, d, f, action):
        _mg_context316.manual_guard()
        if not f or f['expires'] < _mg_context316.time.monotonic() or _mg_context316.field(d, 'nonce', 128) != f['nonce'] or not f.get('junk'):
            raise ValueError('Pagina scaduta: riapri la cartella Spam')
        allowed=list(f['visible'])
        if action == 'junk-restore-ham':
            allowed=[uid for uid in allowed if uid in f['uids']]
        elif action == 'junk-trash':
            allowed=[uid for uid in allowed if uid in f.get('trash_uids', [])]
        elif action == 'junk-spam-black':
            allowed=[uid for uid in allowed if uid in f['uids'] or uid in f.get('spam_uids',[])]
        elif action == 'junk-restore-white':
            allowed=[uid for uid in allowed if uid in f['uids'] or uid in f.get('ham_uids',[])]
        ids = _mg_context316.selected_items(d, allowed)
        with _mg_context316.BROWSE_LEASES.hold(_mg_context316.account_key(f['account'])):
            with _mg_context316.db() as c:
                a = c.execute('SELECT * FROM accounts WHERE id=? AND rev=?', (f['account'], f['rev'])).fetchone()
            if not a or a['folder'] != f['folder'] or _mg_context316.restricted_account(a):
                raise ValueError('Casella modificata o non autorizzata')
            with _mg_context316.browse_mailbox(a) as client:
                _mg_context316.verify_junk(client, a)
                _mg_context316.ok(client.select(_mg_context316.quote(a['folder']), readonly=True))
                if _mg_context316.response_int(client, 'UIDVALIDITY') != f['validity']:
                    raise ValueError('UIDVALIDITY cambiata')
                samples = _mg_context316.junk_headers(client, ids)
                if _mg_context316.response_int(client,'UIDVALIDITY') != f['validity']:
                    raise ValueError('UIDVALIDITY cambiata')
                if set(samples) != set(ids):
                    raise ValueError('Uno o più messaggi non sono più presenti')
            with junk_submit_gate_v437() as policy_lock, _mg_context316.db() as c:
                c.execute('BEGIN IMMEDIATE')
                _mg_context316.manual_guard()
                fresh=c.execute('SELECT * FROM accounts WHERE id=? AND rev=?',(a['id'],a['rev'])).fetchone()
                if not fresh or _mg_context316.restricted_account(fresh):
                    raise ValueError('Casella modificata: aggiorna la pagina Spam')
                blocked=_mg_context316.move_blocked(c,a['id'])
                combined = action in ('junk-restore-white','junk-spam-black')
                # A pending move is not a reason to reject a new selection.
                # It is a reason to postpone execution. Policy changes must
                # still wait until the account is free.
                if (combined or action not in ('junk-restore','junk-restore-ham','junk-trash')) and (not policy_lock or blocked or _mg_context316.manual_pending(c,a['id'])):
                    items=[dict(account=a['id'],rev=a['rev'],folder=a['folder'],validity=f['validity'],uid=uid,action='junk-deferred',operation=action,account_identity=_mg_context316.campaign_identity(a),trainable=uid in f['uids']) for uid in ids]
                    stats={}
                    batch=_mg_context316.manual_enqueue('training',items,stats,connection=c)
                    session['junk_notice_v402']=str(stats['added'])+' richieste accodate; esecuzione dopo le operazioni precedenti e la verifica degli esiti incerti.'
                    _mg_context316.WAKE.set()
                    return batch or 'lists'
                if combined:
                    values=[_mg_context316.junk_sender_v402(samples[uid]) for uid in ids]
                    want_ham=action=='junk-restore-white'
                    chosen=[]
                    for uid in ids:
                        ident=_mg_context316.junk_register_v402(c,a,f['validity'],uid,samples[uid])
                        trained=c.execute('SELECT trained FROM quarantine WHERE id=?',(ident,)).fetchone()[0]
                        if not want_ham and trained=='ham':
                            raise ValueError('Messaggio già classificato non spam: correggi prima l’apprendimento')
                        if not want_ham and trained=='spam':
                            continue
                        if not want_ham and uid not in f['uids']:
                            raise ValueError('Messaggio non addestrabile: usa la sola blacklist')
                        if want_ham and trained == 'spam':
                            raise ValueError('Messaggio già classificato spam: usa Solo ripristino e verifica Bayes')
                        operation=('restore-ham' if trained is None and uid in f['uids'] else 'restore') if want_ham else 'learn-spam'
                        chosen.append((ident,uid,operation))
                    _mg_context316.junk_rules_v402(c,a,values,'junk-white' if want_ham else 'junk-black')
                    rev=c.execute('SELECT rev FROM accounts WHERE id=?',(a['id'],)).fetchone()[0]
                    items=[dict(identity=[ident,a['id'],a['folder'],f['validity'],uid],
                                account_identity=[a[k] for k in ('host','username','auth','folder')],
                                revision=rev,action=operation) for ident,uid,operation in chosen]
                    stats={}
                    batch=_mg_context316.manual_enqueue('quarantine',items,stats,connection=c) if items else None
                    if items and stats['added']!=len(items):
                        raise ValueError('Selezione cambiata; nessuna modifica alle liste o alla coda')
                elif action in ('junk-restore', 'junk-restore-ham'):
                    items = []
                    for uid in ids:
                        ident = _mg_context316.junk_register_v402(c, a, f['validity'], uid, samples[uid])
                        items.append(dict(identity=[ident,a['id'],a['folder'],f['validity'],uid],
                                          account_identity=[a[k] for k in ('host','username','auth','folder')],
                                          revision=a['rev'], action=action[5:]))
                elif action == 'junk-trash':
                    items = [dict(account=a['id'], rev=a['rev'], folder=a['folder'], validity=f['validity'], uid=uid, action=action) for uid in ids]
                else:
                    values = [_mg_context316.junk_sender_v402(samples[uid], action.endswith('-domain')) for uid in ids]
                    n = _mg_context316.junk_rules_v402(c, a, values, action)
                    _mg_context316.mark_list_treated_v449(c,a['id'],a['folder'],f['validity'],ids)
                    session['junk_notice_v402'] = str(n) + ' mittenti/domini: liste operative aggiornate.'
                    return 'lists'
                if not combined:
                    stats={}
                    batch=_mg_context316.manual_enqueue('training' if action == 'junk-trash' else 'quarantine', items, stats,connection=c)
            if combined:
                if batch:
                    _mg_context316.WAKE.set()
                session['junk_notice_v402']='Liste aggiornate; '+str(len(items))+' operazioni accodate. I messaggi già classificati non vengono riaddestrati automaticamente.'
                return batch or 'lists'
            _mg_context316.WAKE.set()
            session['junk_notice_v402'] = str(stats['added']) + ' accodati; ' + str(stats['skipped']) + ' già in coda; ' + str(stats['incompatible']) + ' non compatibili.'
            return batch

    def trash_gmail_destination_v433(client, a, target, tv, floor, gm_id, raw):
        # Gmail can accept MOVE without returning a usable COPYUID. Never send
        # a second MOVE: prove the destination identity via read-only queries.
        if type(gm_id) is not int or not 0 < gm_id < 2**64:
            return None
        _mg_context316.ok(client.select(_mg_context316.quote(target), readonly=True))
        if _mg_context316.response_int(client,'UIDVALIDITY') != tv:
            return None
        data = _mg_context316.ok(client.uid('SEARCH',None,'X-GM-MSGID',str(gm_id)))
        if len(data)!=1 or not isinstance(data[0],bytes) or not _mg_context316.re.fullmatch(rb'[1-9][0-9]{0,9}',data[0].strip()):
            return None
        uid=int(data[0])
        if not floor<=uid<=4294967295 or _mg_context316.mg316_gmail_id(client,uid)!=gm_id:
            return None
        if _mg_context316.message_size(client,uid,{})!=len(raw):
            return None
        received=_mg_context316.fetch_full_verified(client,uid,len(raw))
        if not _mg_context316.hmac.compare_digest(_mg_context316.move_fingerprint(a,received) or '',_mg_context316.move_fingerprint(a,raw) or ''):
            return None
        if _mg_context316.response_int(client,'UIDVALIDITY')!=tv:
            return None
        return (tv,uid)
    _mg_context316.trash_gmail_destination_v433 = trash_gmail_destination_v433

    def junk_trash_v402(p):
        _mg_context316.manual_guard()
        aid, folder, validity, uid = (p[k] for k in ('account','folder','validity','uid'))
        with _mg_context316.ACCOUNT_LEASES.hold(_mg_context316.account_key(aid)):
            with _mg_context316.db() as c:
                a = c.execute('SELECT * FROM accounts WHERE id=? AND rev=?', (aid,p['rev'])).fetchone()
                if not a:
                    raise ValueError('Cestino: revisione casella cambiata; selezionare nuovamente i messaggi')
                if a['folder'] != folder or _mg_context316.restricted_account(a):
                    raise ValueError('Cestino: casella o cartella non autorizzata')
                if _mg_context316.move_blocked(c, aid):
                    raise ValueError('Spostamento precedente da verificare in Diagnostica')
            with _mg_context316.mailbox(a) as client:
                caps = b' '.join(_mg_context316.ok(client.capability())).upper().split()
                if b'MOVE' not in caps:
                    raise ValueError('MOVE non supportato')
                listing = _mg_context316.ok(client.list())
                target = _mg_context316.junk_trash_folder_v402(client,listing)
                if target.casefold() in (folder.casefold(), 'inbox'):
                    raise ValueError('Cestino IMAP non valido')
                _mg_context316.ok(client.select(_mg_context316.quote(target), readonly=True))
                tv = _mg_context316.response_int(client, 'UIDVALIDITY')
                floor = _mg_context316.response_int(client, 'UIDNEXT')
                if _mg_context316.verify_junk(client,a,readonly=False,listing=listing) != validity:
                    raise ValueError('UIDVALIDITY cambiata')
                if not _mg_context316.exact_uid_search(client,uid,uid,1):
                    raise ValueError('Cestino: sorgente assente prima del MOVE; nessuno spostamento inviato')
                gm_id = _mg_context316.mg316_gmail_id(client,uid) if b'X-GM-EXT-1' in caps else None
                size = _mg_context316.message_size(client, uid, {})
                if not 0 < size <= _mg_context316.MAX_BYTES:
                    raise ValueError('Messaggio troppo grande per spostamento verificabile')
                raw = _mg_context316.fetch_full_verified(client, uid, size)
                if not _mg_context316.move_fingerprint(a, raw):
                    raise ValueError('Identità o contenuto non confermati')
                with _mg_context316.LOCK.shared():
                    with _mg_context316.db() as c:
                        c.execute('BEGIN IMMEDIATE')
                        _mg_context316.manual_guard()
                        if not c.execute('SELECT 1 FROM accounts WHERE id=? AND rev=?', (aid,a['rev'])).fetchone():
                            raise ValueError('Casella cambiata')
                        ident = _mg_context316.junk_register_v402(c, a, validity, uid, raw)
                        _mg_context316.begin_move(c, aid, folder, validity, uid, 'trash')
                        _mg_context316.save_move_evidence(c, a, target, tv, floor, raw)
                        if not c.execute('SELECT 1 FROM professional_move_evidence WHERE account=?', (aid,)).fetchone():
                            raise ValueError('Evidenza MOVE non registrata')
                        c.execute("UPDATE quarantine SET state='Esito da verificare' WHERE id=?", (ident,))
                    client.response('COPYUID')
                    _mg_context316.ok(client.uid('MOVE', str(uid), _mg_context316.quote(target)))
                    dest = _mg_context316.copyuid(client, uid)
                    if _mg_context316.response_int(client,'UIDVALIDITY') != validity:
                        raise ValueError('UIDVALIDITY cambiata')
                    if _mg_context316.exact_uid_search(client, uid, uid, 1):
                        raise ValueError('Cestino: sorgente ancora presente dopo MOVE; verifica in Diagnostica')
                    if not dest or dest[0] != tv or dest[1] < floor:
                        dest = _mg_context316.trash_gmail_destination_v433(client,a,target,tv,floor,gm_id,raw) if gm_id is not None else None
                        if not dest:
                            raise ValueError('Cestino: destinazione non confermata dopo MOVE; verifica in Diagnostica')
                        _mg_context316.ok(client.select(_mg_context316.quote(folder),readonly=True))
                        if _mg_context316.response_int(client,'UIDVALIDITY')!=validity or _mg_context316.exact_uid_search(client,uid,uid,1):
                            raise ValueError('Cestino: sorgente cambiata durante verifica; nessuna ripetizione')
                    with _mg_context316.db() as c:
                        c.execute('BEGIN IMMEDIATE')
                        c.execute("UPDATE quarantine SET state='Nel cestino' WHERE id=?", (ident,))
                        c.execute('DELETE FROM move_intent WHERE account=?', (aid,))
                        _mg_context316.event(c, aid, uid, None, 'Spostamento manuale nel cestino confermato')
                        # Only restore the captured filter flags if the configuration is unchanged.
                        if c.execute('UPDATE accounts SET enabled=?,active=?,status=? WHERE id=? AND rev=?', (a['enabled'],a['active'],a['status'],aid,a['rev'])).rowcount != 1:
                            raise ValueError('Casella cambiata')
                    return 'Messaggio spostato nel cestino del provider; nessuna eliminazione definitiva.'

    _mg_context316.junk_actions_v402 = junk_actions_v402
    _mg_context316.junk_search_headers_v402 = junk_search_headers_v402
    _mg_context316.junk_sender_v402 = junk_sender_v402
    _mg_context316.junk_trash_folder_v402 = junk_trash_folder_v402
    _mg_context316.junk_register_v402 = junk_register_v402
    _mg_context316.junk_rules_v402 = junk_rules_v402
    _mg_context316.junk_submit_v402 = junk_submit_v402
    _mg_context316.junk_trash_v402 = junk_trash_v402

    # Bounded encrypted in-process cache; never contains message bodies.
    _mg_context316.BROWSE_CACHE=_mg_context316.collections.OrderedDict()
    _mg_context316.BROWSE_CACHE_LOCK=_mg_context316.threading.Lock()
    _mg_context316.BROWSE_CACHE_FRESH=8
    _mg_context316.BROWSE_CACHE_STALE=120

    def browse_cached(a,folder,page,search,refresh=False,size=None):
        size = _mg_context316.MANUAL_LIMIT if size is None else size
        _mg_context316.manual_guard()
        key=(_mg_context316.account_key(a),a['rev'],a['host'],a['username'],a['auth'],a['folder'],folder,page,size,_mg_context316.hashlib.sha256(search.encode()).hexdigest())
        now=_mg_context316.time.monotonic()
        with _mg_context316.BROWSE_CACHE_LOCK:
            for old,(stamp,_) in list(_mg_context316.BROWSE_CACHE.items()):
                if now-stamp>_mg_context316.BROWSE_CACHE_STALE:_mg_context316.BROWSE_CACHE.pop(old,None)
            entry=_mg_context316.BROWSE_CACHE.get(key)
        def cached():
            if entry and _mg_context316.time.monotonic()-entry[0]<=_mg_context316.BROWSE_CACHE_STALE:
                try:return _mg_context316.json.loads(_mg_context316.decrypt(entry[1]))
                except (ValueError,TypeError):return None
            return None
        if not refresh and entry and now-entry[0]<_mg_context316.BROWSE_CACHE_FRESH:
            value=cached()
            if value is not None:return (*value,False,int(now-entry[0]))
        try:
            with _mg_context316.browse_mailbox(a) as client:
                folders=_mg_context316.training_folders(client,a['folder'])
                if not folder:
                    if not a['folder'] or a['folder'].upper()=='INBOX' or a['folder'] not in folders:
                        raise ValueError('Cartella Spam configurata non disponibile: rileva nuovamente la cartella dalla Panoramica')
                    selected=a['folder']
                else:selected=folder
                if selected==a['folder'] and selected.upper()!='INBOX' and selected not in folders:
                    raise ValueError('Cartella Spam configurata non disponibile: rileva nuovamente la cartella dalla Panoramica')
                if selected not in folders:raise ValueError('Cartella non disponibile')
                total,validity,rows=_mg_context316.junk_search_headers_v402(client,selected,page,search,size) if search else _mg_context316.browse_headers(client,selected,page,size)
        except (_mg_context316.AccountBusy,OSError,_mg_context316.imaplib.IMAP4.abort):
            _mg_context316.manual_guard()
            value=cached()
            if value is not None:return (*value,True,int(_mg_context316.time.monotonic()-entry[0]))
            raise
        value=(folders,selected,total,validity,rows)
        try:
            encoded=_mg_context316.json.dumps(value,ensure_ascii=False,separators=(',',':'))
            if len(encoded.encode())<=262144:
                token=_mg_context316.encrypt(encoded)
                with _mg_context316.BROWSE_CACHE_LOCK:
                    _mg_context316.BROWSE_CACHE[key]=(_mg_context316.time.monotonic(),token)
                    _mg_context316.BROWSE_CACHE.move_to_end(key)
                    while len(_mg_context316.BROWSE_CACHE)>16:_mg_context316.BROWSE_CACHE.popitem(last=False)
        except (ValueError,TypeError,OSError):pass
        return (*value,False,0)

    def training_view_for(session,request):
        nonce=_mg_context316.field(request,'nonce',128)
        with _mg_context316.AUTH_LOCK:
            f=session.get('training_views420',{}).get(nonce)
            return f if f and f['expires']>_mg_context316.time.monotonic() else None

    def remember_training_view(session,view):
        with _mg_context316.AUTH_LOCK:
            now=_mg_context316.time.monotonic()
            views=session.setdefault('training_views420',{})
            for key,item in list(views.items()):
                if item['expires']<=now:views.pop(key,None)
            views[view['nonce']]=view
            while len(views)>8:views.pop(next(iter(views)))
            session['training_view']=view

    def consume_training_view(session,request):
        nonce=_mg_context316.field(request,'nonce',128)
        with _mg_context316.AUTH_LOCK:
            f=session.get('training_views420',{}).pop(nonce,None)
            if session.get('training_view',{}).get('nonce')==nonce:session.pop('training_view',None)
            if not f or f['expires']<=_mg_context316.time.monotonic():raise ValueError('Pagina scaduta: riapri la cartella')
            return f
    _mg_context316.browse_cached=browse_cached
    _mg_context316.training_view_for=training_view_for
    _mg_context316.remember_training_view=remember_training_view
    _mg_context316.consume_training_view=consume_training_view

    _mg_context316.TRAINING_SCRIPT430 = "(()=>{for(const f of document.querySelectorAll('form[data-bulk]')){const rows=Array.from(f.elements).filter(x=>x.type==='checkbox'&&x.name.startsWith(f.dataset.bulk)),master=f.querySelector('[data-master]'),count=f.querySelector('[data-count]'),buttons=Array.from(f.querySelectorAll('button[data-bulk-action]')),confirm=f.elements.confirm;const sync=()=>{const checked=rows.filter(x=>x.checked);if(master){const target=Math.min(rows.length,Number(f.dataset.max)||rows.length);master.checked=target>0&&checked.length===target;master.indeterminate=checked.length>0&&checked.length!==target;master.disabled=!rows.length;}let incompatible=false;for(const btn of buttons){const bad=checked.filter(x=>x.dataset.actions!==undefined&&!x.dataset.actions.split(' ').includes(btn.value)).length;if(bad)incompatible=true;btn.disabled=!checked.length||bad>0;btn.title=bad?bad+' messaggi incompatibili: modifica la selezione':'';}if(count)count.textContent=checked.length+' / '+rows.length+' selezionati'+(f.dataset.max&&checked.length>Number(f.dataset.max)?' · massimo '+f.dataset.max:incompatible?' · alcune azioni non compatibili con la selezione':'');if(f.dataset.max){for(const btn of buttons)if(checked.length>Number(f.dataset.max))btn.disabled=true;}for(const x of rows){const tr=x.closest('tr');if(tr)tr.classList.toggle('bulk-selected',x.checked);}};if(master){master.closest('label').hidden=false;master.addEventListener('change',()=>{const max=Number(f.dataset.max)||rows.length;let n=0;for(const x of rows)x.checked=master.checked&&n++<max;sync();});}for(const x of rows)x.addEventListener('change',sync);f.addEventListener('change',sync);sync();}})();"
    _mg_context316.TRAINING_SCRIPT430 += r"""
;(()=>{
 const file=document.getElementById('mg-zip');
 if(file){
  const note=document.getElementById('mg-file-note'), initial=note.textContent;
  file.addEventListener('change',()=>{
   const f=file.files[0], found=f&&/^MailGuard_Rspamd_((?:0|[1-9][0-9]{0,2})\.(?:0|[1-9][0-9]{0,2})\.(?:0|[1-9][0-9]{0,2}))_AGGIORNAMENTO_COMPLETO\.zip$/.exec(f.name);
   const number=s=>s.split('.').reduce((n,x)=>n*1000+Number(x),0);
   let error='';
   if(f&&!found)error='Usa lo ZIP AGGIORNAMENTO_COMPLETO con il nome originale.';
   else if(f&&(!f.size||f.size>8388608))error='Scegli un file non vuoto di massimo 8 MiB.';
   else if(f&&number(found[1])<=number(file.dataset.installed))error='Scegli una versione successiva alla '+file.dataset.installed+'.';
   file.setCustomValidity(error);
   file.setAttribute('aria-invalid',String(!!error));
   note.toggleAttribute('data-error',!!error);
   note.textContent=error||(f?'Da '+file.dataset.installed+' a '+found[1]+' · '+Math.ceil(f.size/1024)+' KiB. '+initial:initial);
   for(const box of file.form.querySelectorAll('input[type=checkbox]'))box.checked=false;
  });
 }
 for(const table of document.querySelectorAll('main table')){
  if(table.closest('.scroll,.mg-table-frame,.mg-history,[role=region]'))continue;
  const wrap=document.createElement('div');
  wrap.className='mg-table-frame';table.before(wrap);wrap.append(table);
  if(wrap.scrollWidth>wrap.clientWidth){
   wrap.tabIndex=0;wrap.setAttribute('role','region');
   wrap.setAttribute('aria-label',table.caption?.textContent||'Tabella con scorrimento orizzontale');
  }
 }
})();
;(()=>{
 const topics=[
  ['payment','pagamento',/\b(iban|bonific[oi]|pagament[oi]|fattur[ae]|invoice|payment|wire transfer|bank account)\b/i],
  ['change','variazione',/\b(cambia\w*|modific\w*|nuov[oaie]|aggiorna\w*|change\w*|new|updated?)\b/i],
  ['pressure','urgenza o riservatezza',/\b(urgent\w*|subito|oggi|riservat[oa]|immediately|asap|confidential|today)\b/i],
  ['access','accesso o codici',/\b(password|credenzial[ie]|otp|codice di accesso|login|sign in|credentials?)\b/i],
  ['link','link o allegato',/https?:\/\/|\b(link|allegat[oi]|attachment|clicca|click)\b/i],
  ['meeting','appuntamento',/\b(appuntamento|riunione|incontro|meeting|appointment)\b/i],
  ['order','ordine o consegna',/\b(ordin[ei]|consegna|spedizione|order|delivery|shipment)\b/i]
 ];
 for(const panel of document.querySelectorAll('[data-thread-review]')){
  const text=panel.querySelector('textarea'), verified=panel.querySelector('input');
  const output=panel.querySelector('[role=status]'), download=panel.querySelector('[data-audit]');
  const checks=panel.dataset.threadReview.split(' ').filter(Boolean);
  let audit=null, timer;
  function invalidate(){
   audit=null; download.hidden=true; output.replaceChildren();
  }
  function clear(){
   clearTimeout(timer); invalidate(); text.value=''; verified.checked=false;
  }
  function expire(){
   clearTimeout(timer); timer=setTimeout(clear,600000);
  }
  function line(value){
   const p=document.createElement('p'); p.textContent=value; output.append(p);
  }
  function analyze(){
   invalidate(); expire();
   const lines=text.value.split(/\r?\n/).map(x=>x.trim()).filter(Boolean);
   if(!lines.length||lines.length>20||text.value.length>8000){
    line('Inserisci da 1 a 20 messaggi, entro 8.000 caratteri.');return;
   }
   const evidence=lines.map(s=>topics.filter(t=>t[2].test(s.normalize('NFKC'))));
   const signals=new Set(evidence.flat().map(t=>t[0]));
   const bec=signals.has('payment')&&(signals.has('pressure')||signals.has('change'));
   const phishing=signals.has('access')||signals.has('link');
   const unknown=evidence.some(row=>!row.length);
   line('1. Sintesi per argomenti: '+evidence.map((row,i)=>
    'M'+(i+1)+': '+(row.map(t=>t[1]).join(', ')||'tema non riconosciuto')).join(' → '));
   const flags=[];
   if(bec)flags.push('possibile frode aziendale (BEC): pagamento con variazione o urgenza');
   if(phishing)flags.push('verifica phishing: accesso, link o allegato');
   if(unknown)flags.push('informazioni parziali');
   if(verified.checked&&(bec||phishing))flags.push('conferma in conflitto con i segnali: riesamina');
   line('2. Triage: '+(flags.join('; ')||'nessun segnale specifico. La sicurezza resta da verificare.')+
        (checks.length?' Verifiche sulla casella: '+checks.join(', ')+'.':''));
   let proposal='review';
   if(!checks.length&&!unknown){
    if((bec||phishing)&&!verified.checked)proposal='review_quarantine';
    else if(!bec&&!phishing&&verified.checked&&!signals.has('payment')&&!signals.has('pressure')&&!signals.has('change'))proposal='review_allowlist';
   }
   const suggestions={
    review:'Mantieni le regole attuali. Riesamina le evidenze prima di decidere.',
    review_quarantine:'Valuta la quarantena del singolo messaggio dopo aver verificato gli avvisi e i veti non spam.',
    review_allowlist:'Valuta una sola eccezione per il mittente verificato, limitata a questa casella. Mantieni i controlli antivirus e phishing.'
   };
   line('3. Simulazione: '+suggestions[proposal]+' Nessuna azione applicata.');
   line('4. Bozza per un canale indipendente, da verificare prima dell’uso: '+
        (signals.has('payment')?'Prima di procedere, confermiamo la richiesta di pagamento attraverso i recapiti già registrati.':
         phishing?'Per sicurezza userò il portale ufficiale. Non condividerò codici di accesso.':
         'Grazie per la comunicazione. Verificherò i dettagli prima di confermare.'));
   audit={schema:1,advisory_only:true,checks,proposal,bec,phishing,independent_check:verified.checked,
          messages:evidence.map(row=>row.map(t=>t[0]))};
   download.hidden=false;
  }
  text.addEventListener('input',()=>{invalidate();verified.checked=false;expire();});
  verified.addEventListener('change',()=>{invalidate();expire();});
  panel.querySelector('[data-analyze]').addEventListener('click',analyze);
  panel.querySelector('[data-clear]').addEventListener('click',clear);
  download.addEventListener('click',()=>{
   if(!audit)return;
   const url=URL.createObjectURL(new Blob([JSON.stringify(audit,null,2)],{type:'application/json'}));
   const link=document.createElement('a'); link.href=url; link.download='mailguard-verifica.json';
   link.click(); setTimeout(()=>URL.revokeObjectURL(url),1000);
  });
  window.addEventListener('pagehide',clear);
  window.addEventListener('pageshow',clear);
  clear(); panel.hidden=false;
 }
})();
"""


    def handled_sql_v449():
        # q is the quarantine alias. Never hide an unresolved mutation.
        return """(q.state!='Esito da verificare' AND (
            (q.state NOT IN ('Disponibile','INBOX','Ripristinato · UID non noto'))
            OR (q.state='Ripristinato · UID non noto' AND EXISTS(SELECT 1 FROM legacy_review_v320 r WHERE r.id=q.id AND r.account=q.account AND r.folder=q.folder AND r.validity=q.validity AND r.uid=q.uid))
            OR (q.state IN ('Disponibile','INBOX') AND (q.trained IS NOT NULL
              OR EXISTS(SELECT 1 FROM manual_learning l WHERE l.account=q.account AND l.folder=q.folder AND l.validity=q.validity AND l.uid=q.uid)
              OR (q.folder='INBOX' AND EXISTS(SELECT 1 FROM restore_exceptions e WHERE e.account=q.account AND e.validity=q.validity AND e.uid=q.uid))
              OR EXISTS(SELECT 1 FROM treated_lists_v449 t WHERE t.account=q.account AND t.folder=q.folder AND t.validity=q.validity AND t.uid=q.uid)))))"""
    _mg_context316.handled_sql_v449=handled_sql_v449

    def mark_list_treated_v449(c,aid,folder,validity,uids):
        # Only called in the same committed transaction as a confirmed list action.
        c.executemany("INSERT OR REPLACE INTO treated_lists_v449 VALUES(?,?,?,?,?)",[(aid,folder,validity,u,int(_mg_context316.time.time())) for u in uids])
    _mg_context316.mark_list_treated_v449=mark_list_treated_v449

    def training_page(session, query=None, message=''):
        query = query or {}
        message = session.pop('junk_notice_v402', '') or message
        search = (_mg_context316.field(query, 'q', 120, False) or '').strip()
        aid = int(_mg_context316.field(query, 'id', 20, False) or '0')
        folder = _mg_context316.field(query, 'folder', 200, False)
        page_no = int(_mg_context316.field(query, 'page', 8, False) or '1')
        if not 0 <= aid <= 2 ** 63 - 1 or not 1 <= page_no <= 1000000:
            raise ValueError('Selezione non valida')
        with _mg_context316.db() as c:
            accounts = c.execute('SELECT id,label,username,folder FROM accounts ORDER BY label,id').fetchall()
            a = c.execute('SELECT * FROM accounts WHERE id=?', (aid,)).fetchone() if aid else None
        size = _mg_context316.page_size(session, query, 'training')
        refresh420=_mg_context316.field(query,'refresh',1,False)=='1'
        show_all=_mg_context316.field(query,'show',3,False)=='all'
        body = '<section><h2>Sfoglia la casella</h2><p>Legge le cartelle direttamente dal provider su una connessione separata, anche durante la scansione automatica o con il filtro in pausa. La sola consultazione non segna come letto e non sposta messaggi. In INBOX, Segnala spam addestra e sposta esplicitamente nello spam del provider. Addestramento Bayes per casella quando è attivo il namespace dedicato; disabilitato per le caselle istituzionali.</p><form method="get" action="/training" class="filter-form"><label>Casella<select name="id" required><option value="">Seleziona</option>' + ''.join(('<option value="' + _mg_context316.e(r['id']) + '"' + (' selected' if aid == r['id'] else '') + '>' + _mg_context316.e(r['label']) + ' · ' + _mg_context316.e(r['username']) + '</option>' for r in accounts)) + '</select></label><button>Apri casella</button></form><p><a href="/operations">Esiti delle operazioni multiple</a></p>'
        body+='<p><a class="btn secondary" href="/advisor">Avanzamento apprendimento, memoria e consigli</a></p>'
        if aid and (not a):
            raise ValueError('Casella non disponibile')
        if not a:
            body += '<div class="toolbar" aria-label="Accesso diretto alle cartelle">'
            for account410 in accounts:
                if account410['folder'] and account410['folder'].upper()!='INBOX':
                    url410=_mg_context316.urllib.parse.urlencode({'id':account410['id'],'folder':account410['folder']})
                    body += '<a class="btn" href="/training?'+_mg_context316.e(url410)+'">Apri Spam del provider · '+_mg_context316.e(account410['label'])+'</a>'
                body += '<a class="btn secondary" href="/training?id='+str(account410['id'])+'&amp;folder=INBOX">INBOX · '+_mg_context316.e(account410['label'])+'</a>'
            body += '</div><p><a href="/quarantine">Registro quarantena locale</a> · <a href="/policies">Whitelist e blacklist</a></p>'
            return _mg_context316.console_page('Spam e addestramento', 'Classifica direttamente i messaggi della tua posta.', body + '</section>'+_mg_context316.learning_summary_v447(), message)
        folders,folder,total,validity,rows,stale420,age420=_mg_context316.browse_cached(a,folder,page_no,search,refresh420,size)
        junk = folder == a['folder'] and folder.upper() != 'INBOX'
        body += '<div class="toolbar"><a class="btn" href="/training?id='+str(aid)+'&amp;folder=INBOX">INBOX</a> <a class="btn secondary" href="/quarantine?account='+str(aid)+'">Quarantena locale</a> <a href="/policies">Liste e politiche</a></div>'
        if a['folder'] in folders and a['folder'].upper() != 'INBOX':
            body += '<p><a class="btn" href="/training?' + _mg_context316.e(_mg_context316.urllib.parse.urlencode({'id':aid,'folder':a['folder']})) + '">Apri Spam del provider</a></p>'
        body += '<form method="get" action="/training" class="filter-form"><input type="hidden" name="id" value="' + _mg_context316.e(aid) + '"><label>Cartella<select name="folder">' + ''.join(('<option value="' + _mg_context316.e(f) + '"' + (' selected' if f == folder else '') + '>' + _mg_context316.e(f) + '</option>' for f in folders)) + '</select></label><label>Cerca nella cartella (mittente, oggetto, dominio o data AAAA-MM-GG)<input name="q" maxlength="120" value="' + _mg_context316.e(search) + '"></label>' + _mg_context316.page_size_select(size) + '<button>Sfoglia</button></form></section><section><h2>Messaggi · ' + _mg_context316.e(folder) + '</h2><p>' + _mg_context316.e(total) + ' presenti · pagina ' + _mg_context316.e(page_no) + ' · massimo ' + str(size) + ' per pagina</p>'
        nonce = _mg_context316.secrets.token_urlsafe(24)
        eligible = []
        restricted = _mg_context316.restricted_account(a) or stale420
        if stale420:
            body += '<p role="status" class="warning">Provider temporaneamente occupato: dati in cache, sola lettura. Ricarica per operare.</p>'
        if age420:
            body += '<p class="muted">Intestazioni acquisite '+str(age420)+' s fa.</p>'
        if restricted and not stale420:
            body += '<p class="warning">Casella istituzionale: addestramento disabilitato; sola consultazione.</p>'
        with _mg_context316.db() as c:
            visible403=[r[1] for r in rows]
            marks403=','.join('?' for _ in visible403) or 'NULL'
            trained = {r[0]: r[1] for r in c.execute('SELECT uid,trained FROM quarantine WHERE account=? AND folder=? AND validity=? AND trained IS NOT NULL AND uid IN ('+marks403+')', (aid, folder, validity,*visible403))}
            trained.update({r[0]: r[1] for r in c.execute('SELECT uid,classification FROM manual_learning WHERE account=? AND folder=? AND validity=? AND uid IN ('+marks403+')', (aid, folder, validity,*visible403))})
            queued403={key[3] for key in _mg_context316.manual_pending(c,aid) if key[1]==folder and key[2]==validity}
            treated449=set(trained)
            treated449.update(r[0] for r in c.execute('SELECT q.uid FROM quarantine q WHERE q.account=? AND q.folder=? AND q.validity=? AND q.uid IN ('+marks403+') AND '+_mg_context316.handled_sql_v449(),(aid,folder,validity,*visible403)))
            treated449.update(r[0] for r in c.execute('SELECT uid FROM treated_lists_v449 WHERE account=? AND folder=? AND validity=? AND uid IN ('+marks403+')',(aid,folder,validity,*visible403)))
            if folder=='INBOX':
                treated449.update(r[0] for r in c.execute('SELECT uid FROM restore_exceptions WHERE account=? AND validity=? AND uid IN ('+marks403+')',(aid,validity,*visible403)))
            uncertain449={r[0] for r in c.execute("SELECT uid FROM quarantine WHERE account=? AND folder=? AND validity=? AND state='Esito da verificare'",(aid,folder,validity))}
            uncertain449.update(r[0] for r in c.execute('SELECT uid FROM move_intent WHERE account=? AND folder=? AND validity=?',(aid,folder,validity)))
            treated449.difference_update(uncertain449|queued403)
            list403={'trusted':set(),'blocked':set()}
            for rule403 in c.execute('SELECT p.kind,p.value FROM professional_lists p JOIN operational_lists o ON o.account=p.account AND o.rule=p.id WHERE p.account=? AND p.expires>?',(aid,int(_mg_context316.time.time()))):
                list403[rule403['kind']].add(_mg_context316.decrypt(rule403['value']))
        hidden449=sum(r[1] in treated449 for r in rows)
        if not show_all:rows=[r for r in rows if r[1] not in treated449]
        view_params={'id':aid,'folder':folder,'page':page_no,'per_page':size,'q':search}
        if not show_all:view_params['show']='all'
        body+='<p role="status">'+str(hidden449)+' messaggi già trattati nella pagina. '+('Archivio incluso.' if show_all else 'Sono nascosti dalla lista di lavoro.')+' <a class="btn secondary" href="/training?'+_mg_context316.e(_mg_context316.urllib.parse.urlencode(view_params))+'">'+('Solo da trattare' if show_all else 'Mostra anche già trattati')+'</a></p>'
        if not rows:body+='<p>Nessun messaggio da trattare in questa pagina. Usa la navigazione per le altre pagine del provider.</p>'
        body += '<form id="training-selection" data-bulk="item_" data-max="50" method="post" action="/training">' + _mg_context316.csrf() + '<input type="hidden" name="nonce" value="' + _mg_context316.e(nonce) + '">' 
        toolbar_pos=len(body)
        body += '<div class="scroll" tabindex="0" role="region" aria-label="Messaggi della cartella"><table class="qtable training-table"><caption class="sr-only">Messaggi della cartella selezionata</caption><thead><tr><th scope="col">Seleziona</th><th scope="col">Oggetto e mittente</th><th scope="col">Data</th><th scope="col">Dimensione / esito</th></tr></thead><tbody>'
        for _, uid, message_size, title, sender, date in rows:
            enabled = not restricted and 0 < message_size <= _mg_context316.MAX_BYTES and uid not in trained and uid not in queued403
            if enabled:
                eligible.append(uid)
            state403 = 'In coda' if uid in queued403 else {'spam':'Addestrato spam','ham':'Addestrato non spam'}.get(trained.get(uid),'Da classificare' if enabled else 'Non addestrabile')
            try:
                addresses403=_mg_context316.getaddresses([sender])
                if len(addresses403)==1:
                    addr403=_mg_context316.normalized_sender(addresses403[0][1])
                    dom403=addr403.rsplit('@',1)[-1]
                    hits403={kind for kind,values in list403.items() if addr403 in values or dom403 in values}
                    state403 += ' · ' + ('Blacklist' if 'blocked' in hits403 else 'Whitelist registrata (autenticazione da verificare)' if 'trusted' in hits403 else 'Nessuna regola')
            except (ValueError,TypeError,UnicodeError):
                pass
            if uid in treated449:state403+=' · Già trattato'
            if uid in uncertain449:state403+=' · Esito da verificare'
            actions_row=[]
            if enabled:
                actions_row.extend(('learn-spam','learn-ham'))
                if folder=='INBOX':actions_row.append('report-spam')
            if junk and not restricted and uid not in queued403:
                actions_row.extend(('junk-restore','junk-white','junk-black','junk-unwhite','junk-unblack','junk-white-domain','junk-black-domain','junk-unwhite-domain','junk-unblack-domain'))
                if enabled:actions_row.append('junk-restore-ham')
                if enabled or trained.get(uid)=='ham':actions_row.append('junk-restore-white')
                if enabled or trained.get(uid)=='spam':actions_row.append('junk-spam-black')
                if 0<message_size<=_mg_context316.MAX_BYTES:actions_row.append('junk-trash')
            body += '<tr><td>' + ('<label><input type="checkbox" name="item_' + str(uid) + '" value="1" data-actions="' + _mg_context316.e(' '.join(actions_row)) + '" aria-label="Seleziona messaggio ' + _mg_context316.e((title or str(uid))[:120]) + '"></label>' if (enabled or (junk and not restricted and uid not in queued403)) else '—') + '</td><td><strong>' + _mg_context316.e(title or '(Oggetto non disponibile)') + '</strong><br>' + _mg_context316.e(sender or 'Mittente non disponibile') + (' <a href="/training/preview?uid=' + str(uid) + '&amp;nonce=' + _mg_context316.e(nonce) + '">Anteprima testo</a>' if not stale420 and uid not in queued403 and 0 < message_size <= _mg_context316.MAX_BYTES else '') + '</td><td>' + _mg_context316.e(date) + '</td><td>' + _mg_context316.e(round(message_size / 1024, 1)) + ' KiB<br>' + _mg_context316.e(state403) + '</td></tr>'
        body += '</tbody></table></div>'
        view420 = {'nonce': nonce, 'expires': _mg_context316.time.monotonic() + 900, 'account': aid, 'rev': a['rev'], 'folder': folder, 'validity': validity, 'uids': eligible, 'visible': [r[1] for r in rows], 'page': page_no, 'per_page': size}
        view420['junk'] = junk
        view420['show_all']=show_all
        view420['q'] = search
        view420['visible'] = [r[1] for r in rows if r[1] not in queued403]
        view420['trash_uids'] = [r[1] for r in rows if 0 < r[2] <= _mg_context316.MAX_BYTES and r[1] not in queued403]
        view420['ham_uids'] = [uid for uid in visible403 if trained.get(uid)=='ham' and uid not in queued403]
        view420['spam_uids'] = [uid for uid in visible403 if trained.get(uid)=='spam' and uid not in queued403]
        if not stale420:_mg_context316.remember_training_view(session,view420)
        if eligible or (junk and not restricted and view420['visible']):
            actions403=[('learn-spam','Impara spam'),('learn-ham','Impara non spam')] if eligible else []
            if folder=='INBOX' and eligible:
                actions403.append(('report-spam','Segnala spam e sposta'))
            if junk:
                actions403 += [('junk-restore','Ripristina in INBOX'),('junk-restore-ham','Ripristina e addestra non spam'),('junk-restore-white','Ripristina + whitelist'),('junk-spam-black','Impara spam + blacklist'),('junk-white','Whitelist mittente'),('junk-black','Blacklist mittente'),('junk-unwhite','Rimuovi dalla whitelist'),('junk-unblack','Rimuovi dalla blacklist'),('junk-white-domain','Whitelist dominio'),('junk-black-domain','Blacklist dominio'),('junk-unwhite-domain','Rimuovi dominio whitelist'),('junk-unblack-domain','Rimuovi dominio blacklist'),('junk-trash','Sposta nel cestino')]
            view410=view420
            if junk:
                conditions410={'junk-restore-ham':bool(view410['uids']),'junk-restore-white':bool(view410['uids'] or view410['ham_uids']),'junk-spam-black':bool(view410['uids'] or view410['spam_uids']),'junk-trash':bool(view410['trash_uids'])}
                actions403=[pair for pair in actions403 if conditions410.get(pair[0],True)]
            direct={'junk-restore','junk-restore-ham','junk-white','junk-black','junk-trash','learn-spam','learn-ham','report-spam'}
            order=('junk-restore','junk-restore-ham','junk-white','junk-black','junk-trash','report-spam','learn-spam','learn-ham')
            primary=sorted((pair for pair in actions403 if pair[0] in direct),key=lambda pair:order.index(pair[0]))
            other=[pair for pair in actions403 if pair[0] not in direct]
            def action_button(pair):
                value,label=pair
                return '<button type="submit" data-bulk-action name="action" value="'+_mg_context316.e(value)+'"'+(' class="bulk-danger"' if value=='junk-trash' else '')+'>'+_mg_context316.e(label)+'</button>'
            toolbar='<div class="bulk-toolbar" role="group" aria-label="Azioni sui messaggi"><div class="bulk-selection"><label hidden><input type="checkbox" data-master> Seleziona fino a 50 (pagina)</label><span id="training-count" data-count role="status" aria-live="polite">Seleziona i messaggi</span></div><div class="bulk-buttons">'+''.join(action_button(pair) for pair in primary)+'</div>'
            if other:toolbar+='<details><summary>Altre azioni</summary><div class="bulk-buttons">'+''.join(action_button(pair) for pair in other)+'</div><p class="tiny muted">Le regole di dominio valgono per tutti i mittenti del dominio esatto.</p></details>'
            toolbar+='<label><input type="checkbox" name="confirm" value="1" required> Confermo l’azione scelta</label><p class="tiny muted">Seleziona prima i messaggi, poi conferma e premi un’azione compatibile. Il cestino non elimina definitivamente. La whitelist è subordinata all’autenticazione e alla politica antivirus.</p></div>'
            body=body[:toolbar_pos]+toolbar+body[toolbar_pos:]
        else:
            body=body[:toolbar_pos]+'<p>Nessun messaggio disponibile per questa operazione.</p>'+body[toolbar_pos:]

        body += '<p><a class="btn secondary" href="/training?'+_mg_context316.e(_mg_context316.urllib.parse.urlencode({'id':aid,'folder':folder,'page':page_no,'per_page':size,'q':search,'refresh':'1',**({'show':'all'} if show_all else {})}))+'">Aggiorna dal provider</a></p>'
        def nav(p, label):
            return '<a class="btn" href="/training?' + _mg_context316.e(_mg_context316.urllib.parse.urlencode({'id': aid, 'folder': folder, 'page': p, 'per_page': size, **({'q': search} if search else {}),**({'show':'all'} if show_all else {})})) + '">' + label + '</a>'
        body += '</form><div class="toolbar">' + (nav(page_no - 1, 'Più recenti') if page_no > 1 else '') + (nav(page_no + 1, 'Più vecchi') if total > page_no * size else '') + '</div><p class="tiny muted">La paginazione segue la numerazione corrente IMAP; durante nuove consegne può cambiare. L’azione verifica UIDVALIDITY e UID reali. I messaggi oltre 25 MiB sono esclusi dall’addestramento e dallo spostamento verificato nel cestino; il solo ripristino resta disponibile nei limiti del provider.</p></section>'
        return _mg_context316.console_page('Spam e addestramento', 'Classifica direttamente i messaggi della tua posta.', body, message)
    _mg_context316.training_page = training_page

    def training_preview(session, query):
        f = _mg_context316.training_view_for(session,query)
        uid = int(_mg_context316.field(query, 'uid', 10))
        if not f or f['expires'] < _mg_context316.time.monotonic() or uid not in f['visible'] or _mg_context316.field(query,'nonce',128)!=f['nonce']:
            raise ValueError('Pagina scaduta')
        _mg_context316.manual_guard()
        with _mg_context316.db() as c:
            a = c.execute('SELECT * FROM accounts WHERE id=? AND rev=?', (f['account'], f['rev'])).fetchone()
        if not a:
            raise ValueError('Casella modificata')
        with _mg_context316.BROWSE_LEASES.hold(_mg_context316.account_key(a)):
            with _mg_context316.browse_mailbox(a) as client:
                _mg_context316.ok(client.select(_mg_context316.quote(f['folder']), readonly=True))
                if _mg_context316.response_int(client, 'UIDVALIDITY') != f['validity']:
                    raise ValueError('UIDVALIDITY cambiata')
                meta = _mg_context316.ok(client.uid('FETCH', str(uid), '(UID RFC822.SIZE)'))
                _mg_context316.check_uid(meta, uid)
                sizes = [int(x) for part in meta if isinstance(part, bytes) for x in _mg_context316.re.findall(b'RFC822\\.SIZE\\s+(\\d+)', part)]
                if len(sizes) != 1 or not 0 < sizes[0] <= _mg_context316.MAX_BYTES:
                    raise ValueError('Dimensione oltre limite')
                parts = _mg_context316.ok(client.uid('FETCH', str(uid), f'(UID BODY.PEEK[]<0.{min(sizes[0],524288)}>)'))
                _mg_context316.check_uid(parts, uid)
                chunks = [part[1] for part in parts if isinstance(part, tuple) and len(part) == 2 and isinstance(part[1], bytes)]
                if _mg_context316.response_int(client,'UIDVALIDITY')!=f['validity']:
                    raise ValueError('UIDVALIDITY cambiata')
                if len(chunks) != 1 or len(chunks[0]) != min(sizes[0],524288):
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
        back = '/training?' + _mg_context316.urllib.parse.urlencode({'id': f['account'], 'folder': f['folder'], 'page': f['page'], 'per_page': f.get('per_page',100), 'q': f.get('q','')})
        if f.get('q'):
            back += '&' + _mg_context316.urllib.parse.urlencode({'q':f['q']})
        body = '<section><p><a class="btn" href="' + _mg_context316.e(back) + '">Torna alla cartella</a></p><h2>' + _mg_context316.e(str(msg.get('Subject', ''))[:300] or '(Oggetto non disponibile)') + '</h2><p>' + _mg_context316.e(str(msg.get('From', ''))[:300]) + '</p><p class="muted">Solo testo semplice, massimo 4.000 caratteri. Si acquisiscono al massimo 512 KiB del messaggio; l’anteprima può essere parziale. Nessun link attivo, contenuto remoto o allegato aperto; nessuna modifica al messaggio.</p><pre style="white-space:pre-wrap;overflow-wrap:anywhere;font:inherit">' + _mg_context316.e(text or 'Anteprima testuale non disponibile.') + '</pre></section>'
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

    def manual_pending(c, aid=None):
        result = {}
        query="SELECT batch,kind,payload,state FROM manual_tasks WHERE state IN ('In attesa','In corso')"
        args=()
        if aid is not None:
            query += " AND CASE WHEN json_valid(payload) THEN CASE WHEN kind='quarantine' THEN json_extract(payload,'$.identity[1]') ELSE json_extract(payload,'$.account') END END=?"
            args=(aid,)
        for r in c.execute(query+' ORDER BY id',args):
            try:
                result[_mg_context316.manual_identity(r['kind'], _mg_context316.json.loads(r['payload']))] = (r['batch'], r['state'])
            except (ValueError, TypeError, KeyError, IndexError):
                continue
        return result
    _mg_context316.manual_pending = manual_pending

    def manual_enqueue(kind, items, stats=None, connection=None):
        _mg_context316.manual_guard()
        if kind not in ('training', 'quarantine', 'retry') or not 1 <= len(items) <= 50:
            raise ValueError('Lotto non valido')
        batch = _mg_context316.secrets.token_hex(12)
        accepted = []
        skipped = 0
        incompatible = 0
        existing = None
        with (_mg_context316.db() if connection is None else _mg_context316.contextlib.nullcontext(connection)) as c:
            if connection is None:
                c.execute('BEGIN IMMEDIATE')
            _mg_context316.manual_guard()
            accounts403={_mg_context316.manual_identity(kind,item)[0] for item in items}
            pending = _mg_context316.manual_pending(c,next(iter(accounts403)) if len(accounts403)==1 else None)
            if c.execute("SELECT COUNT(*) FROM manual_tasks WHERE state IN ('In attesa','In corso')").fetchone()[0]+len(items)>5000:
                raise ValueError('Coda manuale troppo grande: completa le operazioni in attesa')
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
                if kind != 'quarantine' and item.get('rev') != a['rev']:
                    raise ValueError('Casella modificata: riapri la pagina')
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
            c.execute("DELETE FROM manual_tasks WHERE state IN ('Completato','Annullato') AND id NOT IN (SELECT id FROM manual_tasks WHERE state IN ('Completato','Annullato') ORDER BY id DESC LIMIT 500) AND NOT EXISTS(SELECT 1 FROM recovery_v319 r WHERE r.replacement=manual_tasks.id OR r.original=manual_tasks.id)")
            c.executemany('INSERT INTO manual_tasks(batch,kind,payload) VALUES(?,?,?)', [(batch, 'training' if kind == 'retry' else kind, _mg_context316.json.dumps(i, separators=(',', ':'))) for i in accepted])
        if stats is not None:
            stats.update(added=len(accepted), skipped=skipped, incompatible=incompatible)
        if connection is None:
            _mg_context316.WAKE.set()
        return batch if accepted else existing
    _mg_context316.manual_enqueue = manual_enqueue

    def training_submit(session, d):
        f = _mg_context316.consume_training_view(session,d)
        try:
            action = _mg_context316.field(d, 'action', 20)
            if action in _mg_context316.junk_actions_v402():
                return _mg_context316.junk_submit_v402(session, d, f, action)
            if not f or f['expires'] < _mg_context316.time.monotonic() or _mg_context316.field(d, 'nonce', 128) != f['nonce'] or (action not in ('learn-spam', 'learn-ham', 'report-spam')):
                raise ValueError('Pagina scaduta: riapri la casella')
            if action == 'report-spam' and f['folder'] != 'INBOX':
                raise ValueError('Segnalazione con spostamento disponibile soltanto da INBOX')
            ids = _mg_context316.selected_items(d, f['uids'])
            with _mg_context316.db() as c:
                if not c.execute('SELECT 1 FROM accounts WHERE id=? AND rev=?', (f['account'], f['rev'])).fetchone():
                    raise ValueError('Casella modificata: riapri la pagina')
            batch = _mg_context316.manual_enqueue('training', [dict(account=f['account'], rev=f['rev'], folder=f['folder'], validity=f['validity'], uid=uid, action=action) for uid in ids])
            return batch
        except _mg_context316.AccountBusy:
            _mg_context316.remember_training_view(session,f)
            raise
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
        if p.get('action') == 'junk-trash':
            return _mg_context316.junk_trash_v402(p)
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
            _mg_context316.checked_fetch_v323(client,meta,a,folder,validity,uid)
            sizes = [int(x) for part in meta if isinstance(part, bytes) for x in _mg_context316.re.findall(b'RFC822\\.SIZE\\s+(\\d+)', part)]
            if len(sizes) != 1 or not 0 < sizes[0] <= _mg_context316.MAX_BYTES:
                raise ValueError('Dimensione non valida o oltre limite')
            parts = _mg_context316.ok(client.uid('FETCH', str(uid), f'(UID BODY.PEEK[]<0.{_mg_context316.MAX_BYTES + 1}>)'))
            _mg_context316.checked_fetch_v323(client,parts,a,folder,validity,uid)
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

    MANUAL_PENDING_V318 = "SELECT * FROM manual_tasks WHERE state='In attesa' AND NOT EXISTS(SELECT 1 FROM manual_retry_v315 r WHERE r.task=manual_tasks.id AND r.next_try>?) AND NOT EXISTS (SELECT 1 FROM accounts a WHERE a.id=CASE WHEN json_valid(manual_tasks.payload) THEN CASE WHEN manual_tasks.kind='quarantine' THEN json_extract(manual_tasks.payload,'$.identity[1]') ELSE json_extract(manual_tasks.payload,'$.account') END END AND (EXISTS(SELECT 1 FROM move_intent mi WHERE mi.account=a.id) OR EXISTS(SELECT 1 FROM quarantine q WHERE q.account=a.id AND q.state='Esito da verificare') OR EXISTS(SELECT 1 FROM learn_intent li WHERE li.account=a.id AND NOT EXISTS(SELECT 1 FROM professional_learn_uncertain u WHERE u.account=li.account AND u.fingerprint=li.fingerprint AND u.acknowledged>0)) OR EXISTS(SELECT 1 FROM professional_learn_uncertain lu WHERE lu.account=a.id AND lu.acknowledged=0) OR EXISTS(SELECT 1 FROM restore_batch_v318 b WHERE b.account=a.id AND b.phase='review')))"
    # Restore blocks: only a manual worker may own a suspended account.
    # This template is rendered into both native runtime implementations.
    BATCH_V318 = _mg_context316.contextvars.ContextVar('restore_batch_v318', default=None)
    BATCH_LOCK_V318 = _mg_context316.threading.Lock()
    BATCH_STATUS_V318 = 'Ripristino lotto: filtro sospeso'
    BATCH_REVIEW_V318 = 'Ripristino lotto: verifica necessaria'
    BATCH_LIMIT_V318 = 5
    BATCH_SECONDS_V318 = 120

    QUEUE_ALLOWED_V319 = "NOT EXISTS (SELECT 1 FROM accounts a WHERE a.id=CASE WHEN json_valid(manual_tasks.payload) THEN CASE WHEN manual_tasks.kind='quarantine' THEN json_extract(manual_tasks.payload,'$.identity[1]') ELSE json_extract(manual_tasks.payload,'$.account') END END AND (EXISTS(SELECT 1 FROM move_intent mi WHERE mi.account=a.id) OR EXISTS(SELECT 1 FROM quarantine q WHERE q.account=a.id AND q.state='Esito da verificare') OR EXISTS(SELECT 1 FROM learn_intent li WHERE li.account=a.id AND NOT EXISTS(SELECT 1 FROM professional_learn_uncertain u WHERE u.account=li.account AND u.fingerprint=li.fingerprint AND u.acknowledged>0)) OR EXISTS(SELECT 1 FROM professional_learn_uncertain lu WHERE lu.account=a.id AND lu.acknowledged=0) OR EXISTS(SELECT 1 FROM restore_batch_v318 b WHERE b.account=a.id AND b.phase='review')))"
    PREFLIGHT_V319 = 'Operazione non completata (Esiste uno spostamento incerto nella casella; verifica dal client); verifica stato e identità. Nessuna ripetizione di azioni incerte.'

    def queue_blocked_v319(c, aid):
        return bool(_mg_context316.batch_uncertain_v318(c, aid) or c.execute("SELECT 1 FROM restore_batch_v318 WHERE account=? AND phase='review'", (aid,)).fetchone())

    def legacy_init_v320(c):
        c.execute("CREATE TABLE IF NOT EXISTS legacy_review_v320(id INTEGER PRIMARY KEY,account INTEGER NOT NULL,folder TEXT NOT NULL,validity INTEGER NOT NULL,uid INTEGER NOT NULL,reviewed INTEGER NOT NULL)")
    def legacy_stamp_v320(q):
        return _mg_context316.hashlib.sha256(_mg_context316.json.dumps([q[k] for k in ('id','account','folder','validity','uid','state')],separators=(',',':')).encode()).hexdigest()
    def legacy_review_v320(ident,stamp):
        _mg_context316.legacy_review_many_v321([(ident,stamp)])
        return 'Verifica manuale registrata. Nessun MOVE, apprendimento, associazione UID o cambio filtro.'
    LEGACY_SCRIPT_V321 = "(()=>{const f=document.getElementById('legacybulk'),all=document.getElementById('legacyall'),n=document.getElementById('legacycount');if(!f||!all||!n)return;const a=Array.from(f.querySelectorAll('input[name^=legacy_]'));const b=f.querySelector('button[type=submit]')||f.querySelector('button');function sync(){const k=a.filter(x=>x.checked).length;all.checked=k===a.length&&a.length>0;all.indeterminate=k>0&&k<a.length;n.textContent=k+' / '+a.length+' selezionati';if(b)b.disabled=k===0;}all.addEventListener('change',()=>{a.forEach(x=>x.checked=all.checked);sync();});a.forEach(x=>x.addEventListener('change',sync));sync();})();"
    def legacy_review_many_v321(items):
        _mg_context316.manual_guard()
        if not 1<=len(items)<=100 or len({i for i,_ in items})!=len(items):
            raise ValueError('Selezionare da 1 a 100 messaggi distinti')
        with _mg_context316.LOCK,_mg_context316.db() as c:
            c.execute('BEGIN IMMEDIATE')
            _mg_context316.manual_guard()
            rows=[]
            for ident,stamp in items:
                if type(ident) is not int or not 1<=ident<=2**63-1 or not isinstance(stamp,str) or not _mg_context316.re.fullmatch('[0-9a-f]{64}',stamp):
                    raise ValueError('Identita non valida')
                q=c.execute("SELECT * FROM quarantine WHERE id=? AND state='Ripristinato · UID non noto'",(ident,)).fetchone()
                if not q or not _mg_context316.hmac.compare_digest(_mg_context316.legacy_stamp_v320(q),stamp):
                    raise ValueError('Messaggio cambiato: ricaricare Diagnostica')
                rows.append(q)
            count=0
            for q in rows:
                cur=c.execute('INSERT INTO legacy_review_v320 VALUES(?,?,?,?,?,?) ON CONFLICT(id) DO UPDATE SET account=excluded.account,folder=excluded.folder,validity=excluded.validity,uid=excluded.uid,reviewed=excluded.reviewed WHERE legacy_review_v320.account!=excluded.account OR legacy_review_v320.folder!=excluded.folder OR legacy_review_v320.validity!=excluded.validity OR legacy_review_v320.uid!=excluded.uid',(q['id'],q['account'],q['folder'],q['validity'],q['uid'],int(_mg_context316.time.time())))
                if cur.rowcount:
                    _mg_context316.event(c,q['account'],q['uid'],None,'Storico UID ignoto: verifica dichiarata nel client; destinazione non certificata')
                    count+=1
            return count
    def legacy_bulk_action_v321(d):
        if d.get('confirm')!=['1']:
            raise ValueError('Conferma richiesta')
        items=[]
        for key,value in d.items():
            if key in ('csrf','action','confirm'):continue
            if not _mg_context316.re.fullmatch(r'legacy_[1-9][0-9]{0,18}',key) or not isinstance(value,list) or len(value)!=1:
                raise ValueError('Selezione non valida')
            items.append((int(key[7:]),value[0]))
        return str(_mg_context316.legacy_review_many_v321(items))+' verifiche manuali registrate. Nessun MOVE, apprendimento, associazione UID o cambio filtro.'
    def legacy_panel_v320(live=False, query=None, session=None):
        query=query or {}
        size=_mg_context316.page_size(session, {'per_page':query.get('legacy_per_page',[]) } if query.get('legacy_per_page') else {}, 'legacy')
        page=_mg_context316.view_page_number({'page':query['legacy_page']} if 'legacy_page' in query else {})
        with _mg_context316.db() as c:
            base=" FROM quarantine q JOIN accounts a ON a.id=q.account LEFT JOIN quarantine_metadata m ON m.id=q.id LEFT JOIN legacy_review_v320 r ON r.id=q.id AND r.account=q.account AND r.folder=q.folder AND r.validity=q.validity AND r.uid=q.uid WHERE q.state='Ripristinato · UID non noto'"
            total=c.execute('SELECT COUNT(*)'+base).fetchone()[0]
            remaining=c.execute('SELECT COUNT(*)'+base+' AND r.id IS NULL').fetchone()[0]
            page=min(page,max(1,(remaining+size-1)//size))
            rows=c.execute('SELECT q.*,a.label,m.title,m.sender'+base+' AND r.id IS NULL ORDER BY q.id LIMIT ? OFFSET ?',(size,(page-1)*size)).fetchall()
        body='<section><h2>Ripristini storici con UID ignoto</h2><p>Registrati: '+str(total)+' · Da controllare nel client: '+str(remaining)+' · Verificati: '+str(total-remaining)+'.</p><p class="muted tiny">La conferma registra soltanto il controllo nel client; non certifica un UID di destinazione e non modifica il filtro.</p>'
        params={k:query[k][0] for k in ('page','per_page','live') if query.get(k)}
        def nav(n,label):
            return '<a class="btn" href="/diagnostics?'+_mg_context316.e(_mg_context316.urllib.parse.urlencode(dict(params,legacy_page=n,legacy_per_page=size)))+'">'+label+'</a>'
        pager='<nav class="pager" aria-label="Paginazione ripristini storici">'+(nav(page-1,'Precedente') if page>1 else '<span></span>')+'<span>Pagina '+str(page)+' / '+str(max(1,(remaining+size-1)//size))+'</span>'+(nav(page+1,'Successiva') if remaining>page*size else '<span></span>')+'</nav>'
        body+='<form method="get" action="/diagnostics" class="filter-form">'+''.join('<input type="hidden" name="'+k+'" value="'+_mg_context316.e(v)+'">' for k,v in params.items())+_mg_context316.page_size_select(size).replace('name="per_page"','name="legacy_per_page"')+'<button>Visualizza</button></form>'+pager
        if not rows:return body+'<p>Nessun messaggio da verificare.</p></section>'
        if not live:
            body+='<form id="legacybulk" data-bulk="legacy_" data-max="100" method="post" action="/diagnostics">'+_mg_context316.csrf()
            body+='<div class="bulk-toolbar" role="group" aria-label="Verifiche storiche"><div class="bulk-selection"><label hidden><input type="checkbox" data-master> Seleziona fino a 100 (pagina)</label><span data-count role="status" aria-live="polite">Seleziona i messaggi</span></div><label><input type="checkbox" name="confirm" value="1" required> Ho verificato nel client tutti i messaggi selezionati.</label><button type="submit" data-bulk-action name="action" value="legacy-review-bulk">Registra verifiche selezionate</button></div>'
        body+='<div class="scroll" role="region" aria-label="Ripristini storici" tabindex="0"><table class="qtable"><thead><tr>'+('' if live else '<th scope="col">Seleziona</th>')+'<th scope="col">Casella</th><th scope="col">Mittente</th><th scope="col">Oggetto</th><th scope="col">Cartella origine</th><th scope="col">UIDVALIDITY / UID</th></tr></thead><tbody>'
        for q in rows:
            try:title=_mg_context316.decrypt(q['title'])
            except Exception:title=''
            try:sender=_mg_context316.decrypt(q['sender'])
            except Exception:sender=''
            selection='' if live else '<td><input type="checkbox" name="legacy_'+str(q['id'])+'" value="'+_mg_context316.legacy_stamp_v320(q)+'" aria-label="Seleziona UID '+_mg_context316.e(q['uid'])+'"></td>'
            body+='<tr>'+selection+'<td>'+_mg_context316.e(q['label'])+'</td><td>'+_mg_context316.e(sender or 'Non disponibile')+'</td><td class="qsubject">'+_mg_context316.e(title or 'Oggetto non disponibile')+'</td><td>'+_mg_context316.e(q['folder'])+'</td><td>'+_mg_context316.e(q['validity'])+' / '+_mg_context316.e(q['uid'])+'</td></tr>'
        body+='</tbody></table></div>'
        if remaining>len(rows):body+='<p>Visualizzati '+str(len(rows))+' di '+str(remaining)+' da controllare.</p>'
        if not live:
            body+='</form>'
        return body+pager+'</section>'

    _mg_context316.LEGACY_SCRIPT_V321 = LEGACY_SCRIPT_V321
    _mg_context316.legacy_review_many_v321 = legacy_review_many_v321
    _mg_context316.legacy_bulk_action_v321 = legacy_bulk_action_v321
    _mg_context316.legacy_panel_v320 = legacy_panel_v320

    _mg_context316.legacy_init_v320 = legacy_init_v320
    _mg_context316.legacy_stamp_v320 = legacy_stamp_v320
    _mg_context316.legacy_review_v320 = legacy_review_v320
    
    def recovery_init_v319(c):
        c.execute("CREATE TABLE IF NOT EXISTS recovery_v319(original INTEGER PRIMARY KEY,replacement INTEGER NOT NULL,created INTEGER NOT NULL,action TEXT NOT NULL)")
        _mg_context316.legacy_init_v320(c)

    def recovery_stats_v319(c):
        waiting=c.execute("SELECT COUNT(*) FROM manual_tasks WHERE state='In attesa' AND NOT ("+_mg_context316.QUEUE_ALLOWED_V319+")").fetchone()[0]
        eligible=c.execute("SELECT COUNT(*) FROM manual_tasks t WHERE t.state='Da verificare' AND t.result=? AND NOT EXISTS(SELECT 1 FROM recovery_v319 r WHERE r.original=t.id)",(_mg_context316.PREFLIGHT_V319,)).fetchone()[0]
        return waiting,eligible,c.execute('SELECT COUNT(*) FROM recovery_v319').fetchone()[0]

    def recovery_history_v319(c, rows):
        ids=[r['id'] for r in rows]
        if not ids:return {}
        return {r[0]:r[1] for r in c.execute('SELECT original,replacement FROM recovery_v319 WHERE original IN ('+','.join('?' for _ in ids)+')',ids)}

    def recovery_key_v319(row):
        p=_mg_context316.json.loads(row['payload'])
        if row['kind']=='quarantine':
            ident,aid,folder,validity,uid=p['identity']
            if type(ident) is not int or ident<=0:raise ValueError('Identita')
        elif row['kind'] in ('training','retry'):
            aid,folder,validity,uid=(p[k] for k in ('account','folder','validity','uid'))
        else:raise ValueError('Tipo')
        if type(aid) is not int or not 1<=aid<=2**63-1 or not isinstance(folder,str) or not folder or type(validity) is not int or not 1<=validity<=4294967295 or type(uid) is not int or not 1<=uid<=4294967295:
            raise ValueError('Identita')
        return (aid,folder,validity,uid),p

    def recovery_plan_v319(c):
        rows=c.execute('SELECT id,batch,kind,payload,state,result FROM manual_tasks ORDER BY id LIMIT 20001').fetchall()
        if len(rows)>20000:raise ValueError('Registro troppo grande per recupero automatico')
        history={}
        for r in rows:
            try:k,p=_mg_context316.recovery_key_v319(r)
            except (ValueError,TypeError,KeyError,IndexError):
                if r['state']!='Annullato':raise ValueError('Registro con identita non valida: verifica necessaria')
                continue
            history.setdefault(k,[]).append((r,p))
        mapped={r[0] for r in c.execute('SELECT original FROM recovery_v319')}
        selected=[]
        for k, entries in history.items():
            candidates=[(r,p) for r,p in entries if r['state']=='Da verificare' and r['result']==_mg_context316.PREFLIGHT_V319 and r['id'] not in mapped and r['kind']=='quarantine' and p.get('action') in ('restore','restore-ham')]
            if not candidates:continue
            if any(r['state']!='Annullato' and (r['state']!='Da verificare' or r['result']!=_mg_context316.PREFLIGHT_V319 or r['id'] in mapped or r['kind']!='quarantine') for r,p in entries):continue
            r,p=candidates[0]
            if any(x.get('action')!=p['action'] or x.get('identity')!=p['identity'] or x.get('account_identity')!=p.get('account_identity') for rr,x in entries if rr['state']!='Annullato'):continue
            aid,folder,validity,uid=k
            if _mg_context316.queue_blocked_v319(c,aid):continue
            if c.execute('SELECT 1 FROM learn_intent WHERE account=? AND folder=? AND validity=? AND uid=? LIMIT 1',k).fetchone() or c.execute('SELECT 1 FROM professional_learn_uncertain WHERE account=? AND folder=? AND validity=? AND uid=? LIMIT 1',k).fetchone():continue
            q=c.execute('SELECT * FROM quarantine WHERE id=?',(p['identity'][0],)).fetchone()
            a=c.execute('SELECT * FROM accounts WHERE id=?',(aid,)).fetchone()
            if not q or not a or (not a['enabled'] and a['active']) or _mg_context316.restricted_account(a):continue
            if [q[x] for x in ('id','account','folder','validity','uid')]!=p['identity'] or q['state']!='Disponibile' or q['folder']!=a['folder']:continue
            if [a[x] for x in ('host','username','auth','folder')]!=p.get('account_identity'):continue
            learned=c.execute('SELECT classification FROM manual_learning WHERE account=? AND folder=? AND validity=? AND uid=?',k).fetchone()
            action=p['action']
            if q['trained'] not in (None,'ham') or (learned and learned[0]!='ham'):continue
            if action=='restore-ham' and (q['trained']=='ham' or learned):
                if not learned or learned[0]!='ham':continue
                action='restore'
            selected.append((k,[rr['id'] for rr,_ in candidates],dict(p,action=action,revision=a['rev'])))
        selected.sort(key=lambda x:(x[0][0],x[0][1],x[0][2],x[2]['action'],x[1][0]))
        return selected[:200]

    def recovery_enqueue_v319(only=None):
        _mg_context316.manual_guard()
        with _mg_context316.db() as c:
            c.execute('BEGIN IMMEDIATE')
            _mg_context316.manual_guard()
            if not _mg_context316.manual_paused(c):raise ValueError('Mettere in pausa la coda prima del recupero')
            if c.execute("SELECT 1 FROM manual_tasks WHERE state='In corso' LIMIT 1").fetchone() or c.execute("SELECT 1 FROM restore_batch_v318 WHERE phase='active' LIMIT 1").fetchone():
                raise ValueError('Attendere la fine del blocco in corso')
            selected=_mg_context316.recovery_plan_v319(c)
            if only is not None:selected=[(k,oldids,p) for k,oldids,p in selected if set(oldids).issubset(only)]
            remaining=max(0,5000-c.execute("SELECT COUNT(*) FROM manual_tasks WHERE state IN ('In attesa','In corso')").fetchone()[0])
            if len(selected)>remaining:
                raise ValueError('Coda manuale troppo grande: completa le operazioni in attesa')
            batches={}
            for k,oldids,p in selected:
                group=(k[0],k[1],k[2],p['action'])
                batch,n=batches.get(group,(None,50))
                if n>=50:batch,n=_mg_context316.secrets.token_hex(12),0
                batches[group]=(batch,n+1)
                cur=c.execute("INSERT INTO manual_tasks(batch,kind,payload,state) VALUES(?,'quarantine',?,'In attesa')",(batch,_mg_context316.json.dumps(p,separators=(',',':'))))
                for old in oldids:c.execute('INSERT INTO recovery_v319 VALUES(?,?,?,?)',(old,cur.lastrowid,int(_mg_context316.time.time()),p['action']))
            return len(selected)

    _mg_context316.QUEUE_ALLOWED_V319 = QUEUE_ALLOWED_V319
    _mg_context316.PREFLIGHT_V319 = PREFLIGHT_V319
    _mg_context316.queue_blocked_v319 = queue_blocked_v319
    _mg_context316.recovery_init_v319 = recovery_init_v319
    _mg_context316.recovery_stats_v319 = recovery_stats_v319
    _mg_context316.recovery_history_v319 = recovery_history_v319
    _mg_context316.recovery_key_v319 = recovery_key_v319
    _mg_context316.recovery_plan_v319 = recovery_plan_v319
    _mg_context316.recovery_enqueue_v319 = recovery_enqueue_v319

    def batch_init_v318():
        with _mg_context316.db() as c:
            c.execute("""CREATE TABLE IF NOT EXISTS restore_batch_v318(
                account INTEGER PRIMARY KEY, token TEXT NOT NULL, batch TEXT NOT NULL,
                original_enabled INTEGER NOT NULL, original_active INTEGER NOT NULL,
                rev INTEGER NOT NULL, phase TEXT NOT NULL CHECK(phase IN ('active','review')),
                started INTEGER NOT NULL, target INTEGER NOT NULL, done INTEGER NOT NULL DEFAULT 0,
                task INTEGER, verified INTEGER NOT NULL DEFAULT 0, reason TEXT NOT NULL DEFAULT '')""")
            c.execute("""CREATE TABLE IF NOT EXISTS restore_resume_v446(
                account INTEGER PRIMARY KEY, rev INTEGER NOT NULL,
                original_active INTEGER NOT NULL CHECK(original_active IN (0,1)),
                batch TEXT NOT NULL, first_task INTEGER NOT NULL,
                safe_active INTEGER NOT NULL CHECK(safe_active IN (0,1)))""")
            c.execute("""CREATE TRIGGER IF NOT EXISTS mg_restore_resume_delete_v446
                AFTER DELETE ON accounts BEGIN DELETE FROM restore_resume_v446 WHERE account=OLD.id; END""")
            c.execute("""CREATE TRIGGER IF NOT EXISTS mg_restore_resume_rev_v446
                AFTER UPDATE OF rev ON accounts WHEN NEW.rev!=OLD.rev
                BEGIN DELETE FROM restore_resume_v446 WHERE account=OLD.id; END""")
            _mg_context316.recovery_init_v319(c)
            c.execute("DELETE FROM restore_batch_v318 WHERE account NOT IN (SELECT id FROM accounts)")
            c.execute("UPDATE restore_batch_v318 SET phase='review',reason='Servizio riavviato durante il lotto: verificare gli esiti' WHERE phase='active'")
            c.execute("UPDATE accounts SET status=? WHERE enabled=0 AND active=0 AND EXISTS (SELECT 1 FROM restore_batch_v318 b WHERE b.account=accounts.id AND b.rev=accounts.rev)", (_mg_context316.BATCH_REVIEW_V318,))

    def batch_uncertain_v318(c, aid):
        return bool(c.execute('SELECT 1 FROM move_intent WHERE account=?', (aid,)).fetchone()
            or c.execute("SELECT 1 FROM quarantine WHERE account=? AND state='Esito da verificare' LIMIT 1", (aid,)).fetchone()
            or _mg_context316.learning_blocked_v322(c, aid)
            or c.execute('SELECT 1 FROM professional_learn_uncertain WHERE account=? AND acknowledged=0 LIMIT 1', (aid,)).fetchone())

    def batch_guarded_v318(c, aid):
        if not c.execute("SELECT 1 FROM sqlite_master WHERE type='table' AND name='restore_batch_v318'").fetchone():
            return False
        row = c.execute('SELECT token,phase FROM restore_batch_v318 WHERE account=?', (aid,)).fetchone()
        if not row:
            return False
        own = _mg_context316.BATCH_V318.get()
        return not (own and own[0] == aid and own[1] == row['token'] and row['phase'] == 'active')

    def batch_guard_v318(c, a):
        own = _mg_context316.BATCH_V318.get()
        if not own:
            return False
        b = c.execute("SELECT * FROM restore_batch_v318 WHERE account=? AND token=? AND phase='active'", own[:2]).fetchone()
        fresh = c.execute('SELECT * FROM accounts WHERE id=?', (a['id'],)).fetchone()
        if (not b or not fresh or own[0] != a['id'] or b['task'] != own[2]
            or fresh['rev'] != b['rev'] or a['rev'] != b['rev']
            or fresh['enabled'] != 0 or fresh['active'] != 0
            or fresh['status'] != _mg_context316.BATCH_STATUS_V318
            or not _mg_context316.professional_policy(c, a['id'])['resume_restore']
            or _mg_context316.restricted_account(fresh)):
            raise ValueError('Lotto ripristino: stato casella modificato')
        return True

    def batch_mark_v318(c, aid):
        own = _mg_context316.BATCH_V318.get()
        if not own or own[0] != aid:
            raise ValueError('Identita lotto non valida')
        if c.execute("UPDATE restore_batch_v318 SET verified=1,done=done+1 WHERE account=? AND token=? AND task=? AND phase='active' AND verified=0", own).rowcount != 1:
            raise ValueError('Registro lotto non coerente')

    def batch_review_v318(c, aid, token, reason):
        c.execute("UPDATE restore_batch_v318 SET phase='review',reason=? WHERE account=? AND token=?", (reason, aid, token))
        c.execute("UPDATE accounts SET status=? WHERE id=? AND enabled=0 AND active=0 AND rev=(SELECT rev FROM restore_batch_v318 WHERE account=? AND token=?)", (_mg_context316.BATCH_REVIEW_V318, aid, aid, token))

    def batch_finish_v318(aid, token, clean):
        with _mg_context316.LOCK, _mg_context316.db() as c:
            c.execute('BEGIN IMMEDIATE')
            b = c.execute('SELECT * FROM restore_batch_v318 WHERE account=? AND token=?', (aid, token)).fetchone()
            a = c.execute('SELECT * FROM accounts WHERE id=?', (aid,)).fetchone()
            if not b:
                return False
            if not a:
                c.execute('DELETE FROM restore_batch_v318 WHERE account=? AND token=?', (aid, token))
                return False
            safe = (clean and b['phase']=='active' and a['rev']==b['rev']
                    and a['enabled']==0 and a['active']==0 and a['status']==_mg_context316.BATCH_STATUS_V318
                    and _mg_context316.professional_policy(c, aid)['resume_restore']
                    and not _mg_context316.restricted_account(a) and not _mg_context316.batch_uncertain_v318(c, aid))
            if not safe:
                _mg_context316.batch_review_v318(c, aid, token, 'Lotto interrotto o protezione non confermata: verificare dal client')
                return False
            # The task result and exception have already been committed individually.
            if c.execute("UPDATE accounts SET enabled=?,active=?,status=? WHERE id=? AND rev=? AND enabled=0 AND active=0", (b['original_enabled'], b['original_active'], _mg_context316.restore_status_v320(b['original_enabled'],b['original_active'],True), aid, b['rev'])).rowcount != 1:
                _mg_context316.batch_review_v318(c, aid, token, 'Stato casella cambiato')
                return False
            c.execute('DELETE FROM restore_batch_v318 WHERE account=? AND token=?', (aid, token))
            _mg_context316.event(c, aid, None, None, 'Ripristino lotto verificato: '+str(b['done'])+' messaggi')
            _mg_context316.WAKE.set()
            return True

    def batch_release_v318(aid):
        # Explicit administrator confirmation, not automatic recovery.
        with _mg_context316.ACCOUNT_LEASES.hold(_mg_context316.account_key(aid)), _mg_context316.LOCK, _mg_context316.db() as c:
            c.execute('BEGIN IMMEDIATE')
            if not c.execute("SELECT 1 FROM restore_batch_v318 WHERE account=? AND phase='review'", (aid,)).fetchone():
                raise ValueError('Nessun lotto da verificare')
            if _mg_context316.batch_uncertain_v318(c, aid):
                raise ValueError('Risolvere prima gli intenti incerti in Diagnostica')
            c.execute("UPDATE accounts SET enabled=0,active=0,rev=rev+1,status='Lotto verificato manualmente: filtro in pausa' WHERE id=?", (aid,))
            c.execute("DELETE FROM restore_batch_v318 WHERE account=? AND phase='review'", (aid,))
            _mg_context316.event(c, aid, None, None, 'Revisione manuale lotto: filtro lasciato in pausa')
            _mg_context316.WAKE.set()

    def batch_group_v318(rows):
        if not rows:
            return []
        group = []
        first = None
        for row in rows:
            try:
                p = _mg_context316.json.loads(row['payload'])
                ident, aid, folder, validity, uid = p['identity']
                if row['kind'] != 'quarantine' or p['action'] not in ('restore','restore-ham') or type(aid) is not int or aid <= 0 or type(ident) is not int or ident <= 0:
                    break
                key = (row['batch'], aid, p['action'], p['account_identity'], folder, validity)
            except (ValueError,TypeError,KeyError,IndexError):
                break
            if first is None:
                first = key
            if first != key:
                break
            group.append((row['id'], p))
            if len(group) >= _mg_context316.BATCH_LIMIT_V318:
                break
        return group if len(group)>=2 else []

    def batch_begin_v318(group):
        p = group[0][1]
        aid = p['identity'][1]
        with _mg_context316.LOCK, _mg_context316.db() as c:
            c.execute('BEGIN IMMEDIATE')
            if _mg_context316.manual_paused(c) or _mg_context316.maintenance() or (_mg_context316.STATE/'update-request.json').exists():
                return None
            a = c.execute('SELECT * FROM accounts WHERE id=?', (aid,)).fetchone()
            if (not a or c.execute('SELECT 1 FROM restore_resume_v446 WHERE account=?',(aid,)).fetchone() or (not a['enabled'] and a['active']) or _mg_context316.restricted_account(a)
                or not _mg_context316.professional_policy(c, aid)['resume_restore']
                or _mg_context316.move_blocked(c, aid) or _mg_context316.batch_uncertain_v318(c, aid)
                or [a[k] for k in ('host','username','auth','folder')] != p['account_identity']):
                return None
            first = c.execute("SELECT batch FROM manual_tasks WHERE id=? AND state='In attesa'", (group[0][0],)).fetchone()
            if not first:
                return None
            token = _mg_context316.secrets.token_hex(16)
            rev = a['rev']+1
            c.execute("INSERT INTO restore_batch_v318(account,token,batch,original_enabled,original_active,rev,phase,started,target) VALUES(?,?,?,?,?,?,'active',?,?)",
                      (aid, token, first['batch'], a['enabled'], a['active'], rev, int(_mg_context316.time.time()), len(group)))
            if c.execute('UPDATE accounts SET enabled=0,active=0,rev=?,status=? WHERE id=? AND rev=?', (rev,_mg_context316.BATCH_STATUS_V318,aid,a['rev'])).rowcount!=1:
                raise ValueError('Casella cambiata prima del lotto')
            return token

    def batch_run_v318(group, aid, token):
        clean = True
        started = _mg_context316.time.monotonic()
        worked = False
        try:
            for task, p in group:
                if (_mg_context316.time.monotonic()-started >= _mg_context316.BATCH_SECONDS_V318 or _mg_context316.maintenance()
                    or (_mg_context316.STATE/'update-request.json').exists() or not _mg_context316.memory_available()):
                    break
                with _mg_context316.LOCK, _mg_context316.db() as c:
                    c.execute('BEGIN IMMEDIATE')
                    if _mg_context316.manual_paused(c):
                        break
                    a = c.execute('SELECT * FROM accounts WHERE id=?', (aid,)).fetchone()
                    b = c.execute("SELECT * FROM restore_batch_v318 WHERE account=? AND token=? AND phase='active'", (aid,token)).fetchone()
                    if (not a or not b or a['rev']!=b['rev'] or a['enabled']!=0 or a['active']!=0
                        or a['status']!=_mg_context316.BATCH_STATUS_V318 or _mg_context316.batch_uncertain_v318(c, aid)):
                        clean=False
                        break
                    row = c.execute("SELECT state,payload FROM manual_tasks WHERE id=?", (task,)).fetchone()
                    if not row or row['state']!='In attesa' or _mg_context316.json.loads(row['payload'])!=p:
                        break
                    c.execute("UPDATE restore_batch_v318 SET task=?,verified=0 WHERE account=? AND token=?", (task,aid,token))
                marker = _mg_context316.BATCH_V318.set((aid,token,task))
                try:
                    did = _mg_context316.manual_step_one_v318()
                    worked = worked or did
                finally:
                    _mg_context316.BATCH_V318.reset(marker)
                with _mg_context316.db() as c:
                    b = c.execute('SELECT phase,verified FROM restore_batch_v318 WHERE account=? AND token=?', (aid,token)).fetchone()
                    row = c.execute('SELECT state FROM manual_tasks WHERE id=?', (task,)).fetchone()
                    if did and b and b['phase']=='active' and b['verified']==1 and row and row['state']=='Completato':
                        continue
                    # A pause/cancel before claiming this task causes no mutation.
                    if not did and b and b['phase']=='active' and b['verified']==0 and row and row['state'] in ('In attesa','Annullato') and not _mg_context316.batch_uncertain_v318(c,aid):
                        break
                    clean=False
                    break
            return worked
        except BaseException:
            clean=False
            raise
        finally:
            _mg_context316.batch_finish_v318(aid,token,clean)

    def manual_step():
        if not _mg_context316.BATCH_LOCK_V318.acquire(False):
            return False
        try:
            if _mg_context316.maintenance() or (_mg_context316.STATE/'update-request.json').exists() or not _mg_context316.memory_available():
                return False
            with _mg_context316.db() as c:
                if _mg_context316.manual_paused(c):
                    return False
                rows = c.execute(_mg_context316.MANUAL_PENDING_V318+" ORDER BY CASE WHEN json_valid(payload) THEN CASE WHEN json_extract(payload,'$.action')='junk-deferred' THEN 1 ELSE 0 END ELSE 0 END,id LIMIT 5", (int(_mg_context316.time.time()),)).fetchall()
            if rows:
                try:
                    first_restore=_mg_context316.json.loads(rows[0]['payload'])
                    if rows[0]['kind']=='quarantine' and first_restore.get('action')=='restore':
                        restore_aid=first_restore['identity'][1]
                        if type(restore_aid) is int and restore_aid>0 and _mg_context316.trash_bulk_v436(restore_aid,restore=True):return True
                except (ValueError,TypeError,KeyError,IndexError):pass
            group = _mg_context316.batch_group_v318(rows)
            if group:
                aid=group[0][1]['identity'][1]
                lease=_mg_context316.ACCOUNT_LEASES.hold(_mg_context316.account_key(aid))
                try:
                    lease.__enter__()
                except _mg_context316.AccountBusy:
                    return _mg_context316.manual_step_one_v318()
                try:
                    token=_mg_context316.batch_begin_v318(group)
                    if token:
                        return _mg_context316.batch_run_v318(group,aid,token)
                finally:
                    lease.__exit__(None,None,None)
            if rows:
                try:
                    first=_mg_context316.json.loads(rows[0]['payload'])
                    aid=first.get('account')
                    trash=rows[0]['kind']=='training' and first.get('action')=='junk-trash' and type(aid) is int and aid>0
                except (ValueError,TypeError,KeyError,AttributeError):
                    trash=False
                if trash:
                    return _mg_context316.trash_slice_v435(aid)
                try:
                    op=first.get('action')
                    if rows[0]['kind']=='training' and op=='junk-deferred' and type(aid) is int and aid>0:
                        return _mg_context316.deferred_junk_v437(aid)
                    if op in ('learn-spam','learn-ham'):
                        learn_aid=first['identity'][1] if rows[0]['kind']=='quarantine' else aid
                        if type(learn_aid) is int and learn_aid>0:return _mg_context316.learning_slice_v437(learn_aid)
                except (ValueError,TypeError,KeyError,IndexError,AttributeError):pass
            return _mg_context316.manual_step_one_v318()
        finally:
            _mg_context316.BATCH_LOCK_V318.release()

    _mg_context316.BATCH_V318 = BATCH_V318
    _mg_context316.BATCH_LOCK_V318 = BATCH_LOCK_V318
    _mg_context316.BATCH_STATUS_V318 = BATCH_STATUS_V318
    _mg_context316.BATCH_REVIEW_V318 = BATCH_REVIEW_V318
    _mg_context316.BATCH_LIMIT_V318 = BATCH_LIMIT_V318
    _mg_context316.BATCH_SECONDS_V318 = BATCH_SECONDS_V318
    _mg_context316.MANUAL_PENDING_V318 = MANUAL_PENDING_V318
    _mg_context316.batch_init_v318 = batch_init_v318
    _mg_context316.batch_uncertain_v318 = batch_uncertain_v318
    _mg_context316.batch_guarded_v318 = batch_guarded_v318
    _mg_context316.batch_guard_v318 = batch_guard_v318
    _mg_context316.batch_mark_v318 = batch_mark_v318
    _mg_context316.batch_review_v318 = batch_review_v318
    _mg_context316.batch_finish_v318 = batch_finish_v318
    _mg_context316.batch_release_v318 = batch_release_v318
    _mg_context316.batch_group_v318 = batch_group_v318
    _mg_context316.batch_begin_v318 = batch_begin_v318
    _mg_context316.batch_run_v318 = batch_run_v318
    _mg_context316.manual_step = manual_step

    def manual_step_one_v318(trash_account=None,learn_account=None):
        if not _mg_context316.MANUAL_LOCK.acquire(False):
            return False
        try:
            if _mg_context316.maintenance() or (_mg_context316.STATE / 'update-request.json').exists() or (not _mg_context316.memory_available()):
                return False
            with _mg_context316.db() as c:
                if _mg_context316.manual_paused(c):
                    return False
                query=_mg_context316.MANUAL_PENDING_V318
                args=[int(_mg_context316.time.time())]
                if trash_account is not None:
                    query+=" AND kind='training' AND CASE WHEN json_valid(payload) THEN json_extract(payload,'$.action')='junk-trash' AND json_extract(payload,'$.account')=? ELSE 0 END"
                    args.append(trash_account)
                if learn_account is not None:
                    query+=" AND CASE WHEN json_valid(payload) THEN json_extract(payload,'$.action') IN ('learn-spam','learn-ham') AND (CASE WHEN kind='quarantine' THEN json_extract(payload,'$.identity[1]') ELSE json_extract(payload,'$.account') END)=? ELSE 0 END"
                    args.append(learn_account)
                query+=" AND CASE WHEN json_valid(payload) THEN COALESCE(json_extract(payload,'$.action'),'')!='junk-deferred' ELSE 1 END"
                rows=c.execute(query+' ORDER BY id LIMIT 50',args).fetchall()
                owner318 = _mg_context316.BATCH_V318.get()
                if owner318:
                    rows = [r for r in rows if r["id"] == owner318[2]]
            for row in rows:
                try:
                    p = _mg_context316.json.loads(row['payload'])
                    key322, p = _mg_context316.recovery_key_v319(row)
                    allowed322 = {'quarantine': ('restore','restore-ham','learn-spam','learn-ham','move-spam','report-spam'), 'training': ('learn-spam','learn-ham','report-spam','retry','junk-trash'), 'retry': ('retry',)}
                    if not isinstance(p,dict) or p.get('action') not in allowed322.get(row['kind'],()):
                        raise ValueError('Azione non valida')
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
                        if _mg_context316.queue_blocked_v319(c, aid):
                            continue
                        if _mg_context316.manual_paused(c) or _mg_context316.maintenance() or (_mg_context316.STATE / 'update-request.json').exists():
                            return False
                        if c.execute("UPDATE manual_tasks SET state='In corso' WHERE id=? AND state='In attesa'", (row['id'],)).rowcount != 1:
                            continue
                    started = _mg_context316.time.monotonic()
                    marker = _mg_context316.MANUAL_MUTATION.set(not (row['kind'] in ('quarantine', 'training') and p.get('action') in ('learn-spam', 'learn-ham')))
                    restore_id = p['identity'][0] if row['kind'] == 'quarantine' and p.get('action') in ('restore', 'restore-ham') and type(p['identity'][0]) is int and p['identity'][0] > 0 else 0
                    restore_marker = _mg_context316.MANUAL_RESTORE_ID_V317.set(restore_id)
                    pool_marker = _mg_context316.MANUAL_POOL.set(not _mg_context316.MANUAL_MUTATION.get() or bool(restore_id) or (row['kind']=='training' and p.get('action')=='junk-trash'))
                    retry_kind = None
                    try:
                        result = _mg_context316.retry_one(p) if row['kind'] == 'retry' or (row['kind'] == 'training' and p.get('action') == 'retry') else (_mg_context316.train_and_report(p) if p.get('action') == 'report-spam' else _mg_context316.train_one(p)) if row['kind'] == 'training' else _mg_context316.quarantine_task(p)
                        state = 'Completato'
                    except Exception as exc:
                        state = 'Da verificare'
                        reason = _mg_context316.recovery_kind(exc)
                        safe_messages = {'Messaggio non disponibile', 'Messaggio già classificato: per recuperarlo usa Solo ripristino', 'Apprendimento precedente incerto: verifica Diagnostica; nessuna ripetizione automatica', 'Apprendimento precedente incerto: nessuna ripetizione automatica', 'Rspamd non ha confermato l’apprendimento', 'Classificazione precedente diversa; nessuna modifica', 'Casella cambiata', 'Messaggio cambiato', 'Configurazione casella cambiata', 'UIDVALIDITY cambiata', 'Identità della cartella cambiata: recuperare dal client di posta', 'Messaggio incompleto', 'Dimensione non valida o oltre limite', 'Esiste uno spostamento incerto nella casella; verifica dal client'}
                        safe_messages.update({'Messaggio non identificabile','Dimensione messaggio non verificabile','Dimensione FETCH diversa da RFC822.SIZE','UID FETCH incoerente','Offset FETCH incoerente','Identità o contenuto non confermati','Messaggio troppo grande per addestramento: usa il solo ripristino','Messaggio senza separatore MIME','Metadati IMAP mancanti','Metadati IMAP non validi','MOVE non supportato','Spostamento precedente da verificare in Diagnostica','Risorse temporaneamente non disponibili, riprovare','Risposta IMAP oltre limite','La cartella spam configurata è cambiata','Aggiornamento in corso'})
                        safe_messages.add(_mg_context316.ABSENT_V323)
                        safe_messages.update({'Cestino IMAP non identificabile in modo univoco','Cestino IMAP non valido','Messaggio troppo grande per spostamento verificabile','Evidenza MOVE non registrata','Cartella IMAP non selezionata'})
                        safe_messages.update({'Cestino: revisione casella cambiata; selezionare nuovamente i messaggi','Cestino: casella o cartella non autorizzata','Cestino: sorgente assente prima del MOVE; nessuno spostamento inviato','Cestino: sorgente ancora presente dopo MOVE; verifica in Diagnostica','Cestino: destinazione non confermata dopo MOVE; verifica in Diagnostica','Cestino: sorgente cambiata durante verifica; nessuna ripetizione','SEARCH non verificabile','Intervallo troppo ampio o incoerente','Intervallo UID non valido','Casella non autorizzata o spostamento incerto','Cartella spam non accessibile: usa Rileva cartella spam','Cartella spam del provider diversa da quella configurata: usa Rileva cartella spam','Messaggio oltre limite analisi completa'})
                        safe_messages.update({'Lotto ripristino: stato casella modificato','Registro lotto non coerente','Identita lotto non valida'})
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
    _mg_context316.manual_step_one_v318 = manual_step_one_v318

    def gmail_uid_set_v436(uids):
        if not 1<=len(uids)<=128 or len(set(uids))!=len(uids) or any(type(u) is not int or not 1<=u<=4294967295 for u in uids):
            raise ValueError('Insieme UID non valido')
        return ','.join(map(str,sorted(uids)))

    def gmail_meta_v436(client,uids):
        if not uids:return {}
        data=_mg_context316.ok(client.uid('FETCH',_mg_context316.gmail_uid_set_v436(uids),'(UID X-GM-MSGID)'))
        found={}
        for part in data:
            if part is None:continue
            if not isinstance(part,bytes) or len(part)>4096:
                raise ValueError('Metadati Gmail non validi')
            uid=_mg_context316.re.findall(rb'\bUID ([1-9][0-9]{0,9})\b',part,_mg_context316.re.I)
            gm=_mg_context316.re.findall(rb'\bX-GM-MSGID ([1-9][0-9]{0,19})\b',part,_mg_context316.re.I)
            if len(uid)!=1 or len(gm)!=1:
                raise ValueError('Metadati Gmail incompleti')
            u,g=int(uid[0]),int(gm[0])
            if u not in uids or u in found or not 0<g<2**64 or str(g) in found.values():
                raise ValueError('Identita Gmail incoerenti')
            found[u]=str(g)
        return found

    def gmail_present_v436(client,uids):
        data=_mg_context316.ok(client.uid('SEARCH',None,'UID',_mg_context316.gmail_uid_set_v436(uids)))
        if len(data)!=1 or not isinstance(data[0],bytes) or len(data[0])>4096:
            raise ValueError('SEARCH Gmail non valido')
        parts=data[0].split()
        if any(not _mg_context316.re.fullmatch(rb'[1-9][0-9]{0,9}',p) for p in parts):
            raise ValueError('SEARCH Gmail incoerente')
        present=[int(p) for p in parts]
        if len(set(present))!=len(present) or not set(present)<=set(uids):
            raise ValueError('SEARCH Gmail incoerente')
        return set(present)

    def trash_bulk_v436(aid,restore=False):
        # Gmail only. Other providers retain the conservative per-UID path.
        with _mg_context316.db() as c:
            a=c.execute('SELECT * FROM accounts WHERE id=?',(aid,)).fetchone()
            if not a or a['host'].lower()!='imap.gmail.com' or _mg_context316.restricted_account(a) or _mg_context316.move_blocked(c,aid):
                return False
            if restore:
                if a['enabled'] or a['active']:return False
                query=" AND kind='quarantine' AND CASE WHEN json_valid(payload) THEN json_extract(payload,'$.action')='restore' AND json_extract(payload,'$.identity[1]')=? ELSE 0 END"
            else:
                query=" AND kind='training' AND CASE WHEN json_valid(payload) THEN json_extract(payload,'$.action')='junk-trash' AND json_extract(payload,'$.account')=? ELSE 0 END"
            rows=c.execute(_mg_context316.MANUAL_PENDING_V318+query+' ORDER BY id LIMIT 20',(int(_mg_context316.time.time()),aid)).fetchall()
        group=[];seen=set()
        for row in rows:
            try:
                key,p=_mg_context316.recovery_key_v319(row)
                if restore:
                    if p.get('revision')!=a['rev'] or p.get('account_identity')!=[a[k] for k in ('host','username','auth','folder')]:break
                    p=dict(p,uid=key[3],validity=key[2])
                elif p['rev']!=a['rev']:break
                if key[1]!=a['folder'] or (group and key[2]!=group[0][1]['validity']):break
                if key[3] in seen:break
                seen.add(key[3]);group.append((row,p))
            except (ValueError,TypeError,KeyError,IndexError):break
        if len(group)<2:return False
        validity=group[0][1]['validity'];uids=sorted(seen)
        started=_mg_context316.time.monotonic()
        journal=False
        try:
            with _mg_context316.ACCOUNT_LEASES.hold(_mg_context316.account_key(aid)):
                pool=_mg_context316.MANUAL_POOL.set(True)
                try:
                    with _mg_context316.mailbox(a) as client:
                        caps=b' '.join(_mg_context316.ok(client.capability())).upper().split()
                        if not {b'MOVE',b'X-GM-EXT-1'}<=set(caps):return False
                        listing=_mg_context316.ok(client.list())
                        target='INBOX' if restore else _mg_context316.junk_trash_folder_v402(client,listing)
                        if target.casefold()==a['folder'].casefold() or (not restore and target.casefold()=='inbox'):return False
                        _mg_context316.ok(client.select(_mg_context316.quote(target),readonly=True))
                        tv=_mg_context316.response_int(client,'UIDVALIDITY')
                        floor=_mg_context316.response_int(client,'UIDNEXT')
                        if _mg_context316.verify_junk(client,a,readonly=False,listing=listing)!=validity:return False
                        ids=_mg_context316.gmail_meta_v436(client,uids)
                        if set(ids)!=set(uids):return False
                        # Restore additionally needs the existing exact-content
                        # protection against re-filtering. Stream one message at
                        # a time; retain only its keyed fingerprint, not bodies.
                        protections={}
                        if restore:
                            for u in uids:
                                size=_mg_context316.message_size(client,u,{})
                                if not 0<size<=_mg_context316.MAX_BYTES:return False
                                raw=_mg_context316.fetch_full_verified(client,u,size)
                                fp=_mg_context316.content_fingerprint(a,raw)
                                del raw
                                if not fp:return False
                                protections[u]=fp
                        with _mg_context316.LOCK.shared(),_mg_context316.db() as c:
                            c.execute('BEGIN IMMEDIATE')
                            _mg_context316.manual_guard()
                            fresh=c.execute('SELECT * FROM accounts WHERE id=? AND rev=?',(aid,a['rev'])).fetchone()
                            if not fresh or _mg_context316.manual_paused(c) or _mg_context316.move_blocked(c,aid) or _mg_context316.restricted_account(fresh):return False
                            for row,p in group:
                                current=c.execute("SELECT payload FROM manual_tasks WHERE id=? AND state='In attesa'",(row['id'],)).fetchone()
                                if not current or current[0]!=row['payload']:return False
                            if restore:
                                if fresh['enabled'] or fresh['active']:return False
                                for row,p in group:
                                    q=c.execute('SELECT id,account,folder,validity,uid,state FROM quarantine WHERE id=?',(p['identity'][0],)).fetchone()
                                    if not q or list(q)[:5]!=p['identity'] or q['state']!='Disponibile':return False
                                c.executemany('INSERT OR IGNORE INTO professional_protected VALUES(?,?,?)',[(aid,fp,int(_mg_context316.time.time())) for fp in protections.values()])
                            _mg_context316.begin_move(c,aid,a['folder'],validity,uids[0],'restore-batch-gmail' if restore else 'trash-batch')
                            stamp=c.execute('SELECT created FROM move_intent WHERE account=?',(aid,)).fetchone()[0]
                            identity=_mg_context316.campaign_identity(a)
                            c.executemany('INSERT INTO trash_batch_v436 VALUES(?,?,?,?,?,?,?,?,?,?,?,?)',[(aid,stamp,row['id'],a['folder'],validity,p['uid'],ids[p['uid']],target,tv,floor,a['rev'],identity) for row,p in group])
                            c.executemany("UPDATE manual_tasks SET state='In corso' WHERE id=?",[(row['id'],) for row,p in group])
                        journal=True
                        client.response('COPYUID')
                        _mg_context316.ok(client.uid('MOVE',_mg_context316.gmail_uid_set_v436(uids),_mg_context316.quote(target)))
                        # Ignore COPYUID: the stable Gmail ID proves destination
                        # identity even with reordered or absent UIDPLUS mappings.
                        if _mg_context316.response_int(client,'UIDVALIDITY')!=validity:
                            raise ValueError('UIDVALIDITY sorgente cambiata')
                        present=_mg_context316.gmail_present_v436(client,uids)
                        _mg_context316.ok(client.select(_mg_context316.quote(target),readonly=True))
                        if _mg_context316.response_int(client,'UIDVALIDITY')!=tv:
                            raise ValueError('UIDVALIDITY destinazione cambiata')
                        ceiling=_mg_context316.response_int(client,'UIDNEXT')-1
                        if ceiling<floor or ceiling-floor>50000:
                            raise ValueError('Intervallo cestino non verificabile')
                        dest_uids=_mg_context316.exact_uid_search(client,floor,ceiling,128)
                        dest={g:u for u,g in _mg_context316.gmail_meta_v436(client,dest_uids).items()}
                        proven={u:dest[ids[u]] for u in uids if u not in present and ids[u] in dest}
                        _mg_context316.ok(client.select(_mg_context316.quote(a['folder']),readonly=True))
                        if _mg_context316.response_int(client,'UIDVALIDITY')!=validity:
                            raise ValueError('UIDVALIDITY sorgente cambiata')
                        for u in _mg_context316.gmail_present_v436(client,uids):proven.pop(u,None)
                        _mg_context316.trash_batch_finish_v436(aid,stamp,proven,a)
                finally:
                    _mg_context316.MANUAL_POOL.reset(pool)
        except Exception as exc:
            if not journal:
                # A fallback is safe only before the durable MOVE intent.
                return False
            _mg_context316.LOG.warning('Cestino multiplo: esito incerto (%s)',type(exc).__name__)
            with _mg_context316.db() as c:
                c.execute("UPDATE manual_tasks SET state='Da verificare',result='Lotto cestino: esito da riconciliare in Diagnostica; nessuna ripetizione' WHERE state='In corso' AND id IN (SELECT task FROM trash_batch_v436 WHERE account=?)",(aid,))
        if journal:
            _mg_context316.perf_add(manual_count=len(group),manual_seconds=_mg_context316.time.monotonic()-started)
        return journal

    _mg_context316.gmail_uid_set_v436=gmail_uid_set_v436
    _mg_context316.gmail_meta_v436=gmail_meta_v436
    _mg_context316.gmail_present_v436=gmail_present_v436
    _mg_context316.trash_bulk_v436=trash_bulk_v436

    def deferred_junk_v437(aid):
        # Local rules and combined actions: stage the request durably, then
        # re-read the exact messages before committing the policy and new tasks.
        with _mg_context316.db() as c:
            a=c.execute('SELECT * FROM accounts WHERE id=?',(aid,)).fetchone()
            rows=c.execute(_mg_context316.MANUAL_PENDING_V318+" AND kind='training' AND CASE WHEN json_valid(payload) THEN json_extract(payload,'$.action')='junk-deferred' AND json_extract(payload,'$.account')=? ELSE 0 END ORDER BY id LIMIT 50",(int(_mg_context316.time.time()),aid)).fetchall()
        if not a or not rows:return False
        group=[];first=None
        for row in rows:
            try:
                key,p=_mg_context316.recovery_key_v319(row)
                k=(row['batch'],p['operation'],key[1],key[2],p['rev'],p['account_identity'])
                if first is None:first=k
                if k!=first:break
                group.append((row,p))
            except (ValueError,TypeError,KeyError,IndexError):break
        if not group:return False
        action=first[1];ids=[p['uid'] for row,p in group]
        allowed=set(_mg_context316.junk_actions_v402())-{'junk-restore','junk-restore-ham','junk-trash'}
        try:
            if action not in allowed or len(set(ids))!=len(ids) or first[2]!=a['folder'] or first[4]!=a['rev'] or first[5]!=_mg_context316.campaign_identity(a) or _mg_context316.restricted_account(a):
                raise ValueError('Richiesta o revisione cambiata: selezionare nuovamente')
            with _mg_context316.ACCOUNT_LEASES.hold(_mg_context316.account_key(aid)):
                with _mg_context316.browse_mailbox(a) as client:
                    if _mg_context316.verify_junk(client,a)!=first[3]:raise ValueError('UIDVALIDITY cambiata')
                    samples=_mg_context316.junk_headers(client,ids)
                    if set(samples)!=set(ids) or _mg_context316.response_int(client,'UIDVALIDITY')!=first[3]:raise ValueError('Selezione cambiata')
                with _mg_context316.LOCK,_mg_context316.db() as c:
                    c.execute('BEGIN IMMEDIATE')
                    _mg_context316.manual_guard()
                    fresh=c.execute('SELECT * FROM accounts WHERE id=? AND rev=?',(aid,a['rev'])).fetchone()
                    if not fresh or _mg_context316.move_blocked(c,aid) or _mg_context316.manual_paused(c):return False
                    if c.execute("SELECT 1 FROM manual_tasks WHERE state IN ('In attesa','In corso') AND CASE WHEN json_valid(payload) THEN (CASE WHEN kind='quarantine' THEN json_extract(payload,'$.identity[1]') ELSE json_extract(payload,'$.account') END)=? AND COALESCE(json_extract(payload,'$.action'),'')!='junk-deferred' ELSE 0 END LIMIT 1",(aid,)).fetchone():return False
                    for row,p in group:
                        q=c.execute("SELECT payload FROM manual_tasks WHERE id=? AND state='In attesa'",(row['id'],)).fetchone()
                        if not q or q[0]!=row['payload']:return False
                    # Exclude deferred requests from the policy-change guard,
                    # without losing them or making them eligible for execution.
                    c.execute("UPDATE manual_tasks SET state='Differito' WHERE state='In attesa' AND kind='training' AND CASE WHEN json_valid(payload) THEN json_extract(payload,'$.account')=? AND json_extract(payload,'$.action')='junk-deferred' ELSE 0 END",(aid,))
                    combined=action in ('junk-restore-white','junk-spam-black')
                    chosen=[]
                    if combined:
                        want_ham=action=='junk-restore-white'
                        for row,p in group:
                            ident=_mg_context316.junk_register_v402(c,fresh,first[3],p['uid'],samples[p['uid']])
                            trained=c.execute('SELECT trained FROM quarantine WHERE id=?',(ident,)).fetchone()[0]
                            if (want_ham and trained=='spam') or (not want_ham and trained=='ham'):raise ValueError('Classificazione precedente diversa')
                            if not want_ham and trained=='spam':continue
                            if not want_ham and not p['trainable']:raise ValueError('Messaggio non addestrabile')
                            op=('restore-ham' if trained is None and p['trainable'] else 'restore') if want_ham else 'learn-spam'
                            chosen.append((ident,p['uid'],op))
                    values=[_mg_context316.junk_sender_v402(samples[u],action.endswith('-domain')) for u in ids]
                    _mg_context316.junk_rules_v402(c,fresh,values,('junk-white' if action=='junk-restore-white' else 'junk-black') if combined else action)
                    rev=c.execute('SELECT rev FROM accounts WHERE id=?',(aid,)).fetchone()[0]
                    if chosen:
                        items=[dict(identity=[i,aid,a['folder'],first[3],u],account_identity=[a[k] for k in ('host','username','auth','folder')],revision=rev,action=op) for i,u,op in chosen]
                        stats={}
                        _mg_context316.manual_enqueue('quarantine',items,stats,connection=c)
                        if stats['added']!=len(items):raise ValueError('Selezione cambiata')
                    if not combined:_mg_context316.mark_list_treated_v449(c,aid,a['folder'],first[3],ids)
                    for row,p in group:
                        c.execute("UPDATE manual_tasks SET state='Completato',result=? WHERE id=? AND state='Differito'",('Regole aggiornate; operazioni successive accodate' if combined else 'Regole aggiornate; nessuno spostamento',row['id']))
                    # Only rebase deferred requests after our own known local
                    # policy transaction, never after external account edits.
                    for row in c.execute("SELECT id,payload FROM manual_tasks WHERE state='Differito'").fetchall():
                        p=_mg_context316.json.loads(row['payload'])
                        if p.get('account')==aid and p.get('action')=='junk-deferred':
                            if p.get('rev')==a['rev'] and p.get('account_identity')==first[5]:p['rev']=rev
                            c.execute("UPDATE manual_tasks SET state='In attesa',payload=? WHERE id=?",(_mg_context316.json.dumps(p,separators=(',',':')),row['id']))
                _mg_context316.WAKE.set()
                return True
        except _mg_context316.AccountBusy:
            return False
        except Exception as exc:
            with _mg_context316.db() as c:
                c.executemany("UPDATE manual_tasks SET state='Da verificare',result='Richiesta differita non applicata: controllare identita e configurazione; nessuna ripetizione' WHERE id=? AND state='In attesa'",[(row['id'],) for row,p in group])
            _mg_context316.LOG.warning('Regole differite: %s',type(exc).__name__)
            return True

    _mg_context316.deferred_junk_v437=deferred_junk_v437

    def learning_slice_v437(aid):
        started=_mg_context316.time.monotonic()
        done=False
        for _ in range(10):
            if done and _mg_context316.time.monotonic()-started>=15:break
            if not _mg_context316.manual_step_one_v318(learn_account=aid):break
            done=True
        return done
    _mg_context316.learning_slice_v437=learning_slice_v437

    def trash_slice_v435(aid):
        if _mg_context316.trash_bulk_v436(aid):return True
        # Keep the one-intent-per-account invariant. Each UID is committed
        # independently; only the authenticated socket and scheduler turn
        # are reused. The next selection rechecks pause, memory and intent.
        started=_mg_context316.time.monotonic()
        done=False
        for _ in range(20):
            if done and _mg_context316.time.monotonic()-started>=15:
                break
            if not _mg_context316.manual_step_one_v318(trash_account=aid):
                break
            done=True
        return done
    _mg_context316.trash_slice_v435 = trash_slice_v435

