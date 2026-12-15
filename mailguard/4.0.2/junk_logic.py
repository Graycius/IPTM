# MailGuard 4.0.2. Runtime context placeholder C.
def junk_actions_v402():
    return ('junk-restore', 'junk-restore-ham', 'junk-white', 'junk-black',
            'junk-unwhite', 'junk-unblack', 'junk-white-domain', 'junk-black-domain',
            'junk-unwhite-domain', 'junk-unblack-domain', 'junk-trash')

def junk_sender_v402(raw, domain_only=False):
    if not raw or len(raw)>8192 or not raw.endswith((b'\r\n\r\n', b'\n\n')):
        raise ValueError('Intestazione incompleta')
    msg = C.email.parser.BytesHeaderParser(policy=C.email.policy.default).parsebytes(raw)
    headers = msg.get_all('From', [])
    if len(headers) != 1 or msg.defects or getattr(headers[0], 'defects', ()):
        raise ValueError('Mittente ambiguo o non valido')
    _, addr, domain = C.address_parts(msg, 'From')
    if not addr or not domain:
        raise ValueError('Mittente ambiguo o non valido')
    return domain if domain_only else addr

def junk_trash_folder_v402(client):
    candidates = set()
    for row in C.ok(client.list()):
        if not isinstance(row, bytes) or len(row)>4096:
            continue
        m = C.re.fullmatch(rb'\(([^)]*)\) (?:(?:"(?:[^"\\]|\\.)*")|NIL) (.+)', row)
        if not m:
            continue
        flags = set(m[1].upper().split())
        if b'\\TRASH' not in flags or flags & {b'\\NOSELECT', b'\\NONEXISTENT'}:
            continue
        raw = m[2]
        if raw.startswith(b'"') and raw.endswith(b'"'):
            raw = C.re.sub(rb'\\(["\\])', rb'\1', raw[1:-1])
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
    C.remember_sample(c, a['id'], a['folder'], validity, uid, None, raw, 'Disponibile')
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
    if C.restricted_account(a) or C.move_blocked(c, a['id']):
        raise ValueError('Casella non autorizzata o spostamento incerto')
    if any(key[0] == a['id'] for key in C.manual_pending(c)):
        raise ValueError('Prima termina i lotti in coda per questa casella')
    kind = 'trusted' if 'white' in action else 'blocked'
    remove = action.startswith('junk-un')
    for value in sorted(set(values)):
        value = C.normalized_sender(value)
        fp = C.hmac.new(bytes.fromhex(C.campaign_identity(a)), value.encode(), C.hashlib.sha256).hexdigest()
        if remove:
            c.execute('DELETE FROM professional_lists WHERE account=? AND kind=? AND fingerprint=?', (a['id'], kind, fp))
            continue
        other = 'blocked' if kind == 'trusted' else 'trusted'
        c.execute('DELETE FROM professional_lists WHERE account=? AND kind=? AND fingerprint=?', (a['id'], other, fp))
        exists = c.execute('SELECT 1 FROM professional_lists WHERE account=? AND kind=? AND fingerprint=?', (a['id'], kind, fp)).fetchone()
        count = c.execute('SELECT COUNT(*) FROM professional_lists WHERE account=? AND expires>?', (a['id'], int(C.time.time()))).fetchone()[0]
        if not exists and count >= 100:
            raise ValueError('Massimo 100 voci attive per casella')
        c.execute('INSERT INTO professional_lists(account,kind,value,fingerprint,expires) VALUES(?,?,?,?,?) ON CONFLICT(account,kind,fingerprint) DO UPDATE SET value=excluded.value,expires=excluded.expires',
                  (a['id'], kind, C.encrypt(value), fp, C.PERMANENT_LIST))
        c.execute('INSERT OR IGNORE INTO operational_lists SELECT account,id FROM professional_lists WHERE account=? AND kind=? AND fingerprint=?', (a['id'], kind, fp))
    if kind == 'trusted' and not remove:
        c.execute('DELETE FROM whitelist_av_off_v310 WHERE account=?', (a['id'],))
    C.policy_update(c, a, True)
    C.admin_event(c, 'junk_list_update', a['id'])
    return len(set(values))

def junk_submit_v402(session, d, f, action):
    C.manual_guard()
    if not f or f['expires'] < C.time.monotonic() or C.field(d, 'nonce', 128) != f['nonce'] or not f.get('junk'):
        raise ValueError('Pagina scaduta: riapri la cartella Spam')
    ids = C.selected_items(d, f['visible'])
    with C.ACCOUNT_LEASES.hold(C.account_key(f['account'])):
        with C.db() as c:
            a = c.execute('SELECT * FROM accounts WHERE id=? AND rev=?', (f['account'], f['rev'])).fetchone()
        if not a or a['folder'] != f['folder'] or C.restricted_account(a):
            raise ValueError('Casella modificata o non autorizzata')
        with C.mailbox(a) as client:
            C.verify_junk(client, a)
            C.ok(client.select(C.quote(a['folder']), readonly=True))
            if C.response_int(client, 'UIDVALIDITY') != f['validity']:
                raise ValueError('UIDVALIDITY cambiata')
            samples = C.junk_headers(client, ids)
            if set(samples) != set(ids):
                raise ValueError('Uno o più messaggi non sono più presenti')
        with C.LOCK, C.db() as c:
            c.execute('BEGIN IMMEDIATE')
            C.manual_guard()
            if not c.execute('SELECT 1 FROM accounts WHERE id=? AND rev=?', (a['id'],a['rev'])).fetchone() or C.move_blocked(c, a['id']):
                raise ValueError('Casella modificata o spostamento incerto')
            if action in ('junk-restore', 'junk-restore-ham'):
                items = []
                for uid in ids:
                    ident = C.junk_register_v402(c, a, f['validity'], uid, samples[uid])
                    items.append(dict(identity=[ident,a['id'],a['folder'],f['validity'],uid],
                                      account_identity=[a[k] for k in ('host','username','auth','folder')],
                                      revision=a['rev'], action=action[5:]))
            elif action == 'junk-trash':
                items = [dict(account=a['id'], rev=a['rev'], folder=a['folder'], validity=f['validity'], uid=uid, action=action) for uid in ids]
            else:
                values = [C.junk_sender_v402(samples[uid], action.endswith('-domain')) for uid in ids]
                n = C.junk_rules_v402(c, a, values, action)
                session['junk_notice_v402'] = str(n) + ' mittenti/domini: liste operative aggiornate.'
                session.pop('training_view', None)
                return 'lists'
        stats = {}
        batch = C.manual_enqueue('training' if action == 'junk-trash' else 'quarantine', items, stats)
        session['junk_notice_v402'] = str(stats['added']) + ' accodati; ' + str(stats['skipped']) + ' già in coda; ' + str(stats['incompatible']) + ' non compatibili.'
        session.pop('training_view', None)
        return batch

def junk_trash_v402(p):
    C.manual_guard()
    aid, folder, validity, uid = (p[k] for k in ('account','folder','validity','uid'))
    with C.LOCK:
        with C.db() as c:
            a = c.execute('SELECT * FROM accounts WHERE id=? AND rev=?', (aid,p['rev'])).fetchone()
            if not a or a['folder'] != folder or C.restricted_account(a) or C.move_blocked(c, aid):
                raise ValueError('Casella non autorizzata o spostamento incerto')
        with C.mailbox(a) as client:
            if b'MOVE' not in b' '.join(C.ok(client.capability())).upper().split():
                raise ValueError('MOVE non supportato')
            target = C.junk_trash_folder_v402(client)
            if target.casefold() in (folder.casefold(), 'inbox'):
                raise ValueError('Cestino IMAP non valido')
            C.ok(client.select(C.quote(target), readonly=True))
            tv = C.response_int(client, 'UIDVALIDITY')
            floor = C.response_int(client, 'UIDNEXT')
            C.verify_junk(client, a)
            C.ok(client.select(C.quote(folder), readonly=False))
            if C.response_int(client, 'UIDVALIDITY') != validity:
                raise ValueError('UIDVALIDITY cambiata')
            size = C.message_size(client, uid, {})
            if not 0 < size <= C.MAX_BYTES:
                raise ValueError('Messaggio troppo grande per spostamento verificabile')
            raw = C.fetch_full_verified(client, uid, size)
            if not C.move_fingerprint(a, raw):
                raise ValueError('Identità o contenuto non confermati')
            with C.db() as c:
                c.execute('BEGIN IMMEDIATE')
                C.manual_guard()
                if not c.execute('SELECT 1 FROM accounts WHERE id=? AND rev=?', (aid,a['rev'])).fetchone():
                    raise ValueError('Casella cambiata')
                ident = C.junk_register_v402(c, a, validity, uid, raw)
                C.begin_move(c, aid, folder, validity, uid, 'trash')
                C.save_move_evidence(c, a, target, tv, floor, raw)
                if not c.execute('SELECT 1 FROM professional_move_evidence WHERE account=?', (aid,)).fetchone():
                    raise ValueError('Evidenza MOVE non registrata')
                c.execute("UPDATE quarantine SET state='Esito da verificare' WHERE id=?", (ident,))
            client.response('COPYUID')
            C.ok(client.uid('MOVE', str(uid), C.quote(target)))
            dest = C.copyuid(client, uid)
            if not dest or dest[0] != tv or dest[1] < floor or C.exact_uid_search(client, uid, uid, 1):
                raise ValueError('Spostamento precedente da verificare in Diagnostica')
            with C.db() as c:
                c.execute('BEGIN IMMEDIATE')
                c.execute("UPDATE quarantine SET state='Nel cestino' WHERE id=?", (ident,))
                c.execute('DELETE FROM move_intent WHERE account=?', (aid,))
                C.event(c, aid, uid, None, 'Spostamento manuale nel cestino confermato')
                # Only restore the captured filter flags if the configuration is unchanged.
                if c.execute('UPDATE accounts SET enabled=?,active=?,status=? WHERE id=? AND rev=?', (a['enabled'],a['active'],a['status'],aid,a['rev'])).rowcount != 1:
                    raise ValueError('Casella cambiata')
            return 'Messaggio spostato nel cestino del provider; nessuna eliminazione definitiva.'
