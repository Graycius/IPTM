def bind(_mg_context316):

    def optional_uidnext(client):
        try:
            uid = _mg_context316.response_int(client, 'UIDNEXT')
            return uid if uid <= 4294967295 else None
        except (ValueError, RuntimeError, TypeError, KeyError, AttributeError):
            return None
    _mg_context316.optional_uidnext = optional_uidnext

    def move_fingerprint(a, raw):
        if not raw or len(raw) > _mg_context316.MAX_BYTES:
            return None
        return _mg_context316.hmac.new(bytes.fromhex(_mg_context316.campaign_identity(a)), b'move-v300\x00' + raw, _mg_context316.hashlib.sha256).hexdigest()
    _mg_context316.move_fingerprint = move_fingerprint

    def save_move_evidence(c, a, target, validity, floor, raw):
        if not raw or floor is None or (not 1 <= floor <= 4294967295) or (not 1 <= validity <= 4294967295):
            return
        fingerprint = _mg_context316.move_fingerprint(a, raw)
        if fingerprint is None:
            return
        intent = c.execute('SELECT created FROM move_intent WHERE account=?', (a['id'],)).fetchone()
        if not intent:
            raise RuntimeError('Intento MOVE mancante')
        c.execute('INSERT OR REPLACE INTO professional_move_evidence VALUES(?,?,?,?,?,?,?)', (a['id'], intent[0], target, validity, floor, len(raw), fingerprint))
    _mg_context316.save_move_evidence = save_move_evidence

    def exact_uid_search(client, first, last, limit):
        if not 1 <= first <= last <= 4294967295:
            raise ValueError('Intervallo UID non valido')
        result = _mg_context316.ok(client.uid('SEARCH', None, 'UID', str(first) if first == last else f'{first}:{last}'))
        if len(result) != 1 or not isinstance(result[0], bytes) or len(result[0]) > 600000:
            raise ValueError('SEARCH non verificabile')
        parts = result[0].split()
        if len(parts) > limit or any((not _mg_context316.re.fullmatch(b'[0-9]{1,10}', x) or not first <= int(x) <= last for x in parts)) or len(set(parts)) != len(parts):
            raise ValueError('Intervallo troppo ampio o incoerente')
        return [int(x) for x in parts]
    _mg_context316.exact_uid_search = exact_uid_search

    def trash_batch_finish_v436(aid,stamp,proven,a):
        with _mg_context316.LOCK.shared(),_mg_context316.db() as c:
            c.execute('BEGIN IMMEDIATE')
            intent=c.execute("SELECT * FROM move_intent WHERE account=? AND kind IN ('trash-batch','restore-batch-gmail') AND created=?",(aid,stamp)).fetchone()
            fresh=c.execute('SELECT * FROM accounts WHERE id=?',(aid,)).fetchone()
            rows=c.execute('SELECT * FROM trash_batch_v436 WHERE account=? AND stamp=? ORDER BY task',(aid,stamp)).fetchall()
            if not intent or not fresh or fresh['rev']!=a['rev'] or not rows or fresh['enabled'] or fresh['active'] or any(r['identity']!=_mg_context316.campaign_identity(fresh) or r['folder']!=fresh['folder'] for r in rows):
                raise ValueError('Lotto cestino o configurazione cambiata')
            restore=intent['kind']=='restore-batch-gmail'
            if not isinstance(proven,dict) or not set(proven)<={r['uid'] for r in rows} or len(set(proven.values()))!=len(proven) or any(type(v) is not int or not 1<=v<=4294967295 for v in proven.values()):
                raise ValueError('Verifica lotto incoerente')
            for r in rows:
                task=c.execute('SELECT kind,payload,state FROM manual_tasks WHERE id=?',(r['task'],)).fetchone()
                if not task or task['kind']!=('quarantine' if restore else 'training') or task['state'] not in ('In corso','Da verificare'):
                    raise ValueError('Registro operazioni cambiato')
                p=_mg_context316.json.loads(task['payload'])
                if restore:
                    if p.get('action')!='restore' or p.get('identity',[None])[1:]!=[aid,r['folder'],r['validity'],r['uid']] or p.get('revision')!=r['rev'] or r['target']!='INBOX':
                        raise ValueError('Identita ripristino cambiata')
                elif p.get('action')!='junk-trash' or [p.get(k) for k in ('account','folder','validity','uid','rev')]!=[aid,r['folder'],r['validity'],r['uid'],r['rev']]:
                    raise ValueError('Identita operazione cambiata')
                if r['uid'] in proven:
                    result='Ripristino in INBOX e protezione confermati; identita Gmail verificata.' if restore else 'Messaggio nel cestino del provider; identita Gmail verificata; nessuna eliminazione definitiva.'
                    c.execute("UPDATE manual_tasks SET state='Completato',result=? WHERE id=?",(result,r['task']))
                    c.execute("UPDATE quarantine SET state=? WHERE account=? AND folder=? AND validity=? AND uid=?",('Ripristinato' if restore else 'Nel cestino',aid,r['folder'],r['validity'],r['uid']))
                    if restore:c.execute('INSERT OR IGNORE INTO restore_exceptions VALUES(?,?,?)',(aid,r['target_validity'],proven[r['uid']]))
                    c.execute('DELETE FROM manual_retry_v315 WHERE task=?',(r['task'],))
                    c.execute('DELETE FROM trash_batch_v436 WHERE task=?',(r['task'],))
                    _mg_context316.event(c,aid,r['uid'],None,'Ripristino quarantena confermato' if restore else 'Spostamento multiplo nel cestino confermato')
                else:
                    c.execute("UPDATE manual_tasks SET state='Da verificare',result='Lotto cestino: esito da riconciliare in Diagnostica; nessuna ripetizione' WHERE id=?",(r['task'],))
            remaining=len(rows)-len(proven)
            if not remaining:
                c.execute('DELETE FROM move_intent WHERE account=? AND created=?',(aid,stamp))
                c.execute('UPDATE accounts SET enabled=?,active=?,status=? WHERE id=? AND rev=?',(a['enabled'],a['active'],a['status'],aid,a['rev']))
            else:
                c.execute("UPDATE accounts SET status='Lotto cestino: esiti da verificare; filtro in pausa' WHERE id=?",(aid,))
        return remaining

    def reconcile_trash_batch_v436(aid,stamp):
        with _mg_context316.db() as c:
            a=c.execute('SELECT * FROM accounts WHERE id=?',(aid,)).fetchone()
            intent=c.execute("SELECT * FROM move_intent WHERE account=? AND kind IN ('trash-batch','restore-batch-gmail')",(aid,)).fetchone()
            rows=c.execute('SELECT * FROM trash_batch_v436 WHERE account=? ORDER BY task',(aid,)).fetchall()
            if not a or not intent or not _mg_context316.hmac.compare_digest(_mg_context316.intent_key(intent),stamp) or not rows or len(rows)>20 or _mg_context316.restricted_account(a) or a['host'].lower()!='imap.gmail.com' or a['enabled'] or a['active']:
                raise ValueError('Lotto cestino cambiato')
            first=rows[0]
            if any(r['stamp']!=intent['created'] or r['identity']!=_mg_context316.campaign_identity(a) or r['folder']!=a['folder'] or any(r[k]!=first[k] for k in ('folder','validity','target','target_validity','floor')) for r in rows):
                raise ValueError('Evidenze lotto non coerenti')
        restore=intent['kind']=='restore-batch-gmail'
        uids=[r['uid'] for r in rows];proven={}
        with _mg_context316.mailbox(a) as client:
            caps=b' '.join(_mg_context316.ok(client.capability())).upper().split()
            if b'X-GM-EXT-1' not in caps:raise ValueError('Identificativi Gmail non disponibili')
            _mg_context316.ok(client.select(_mg_context316.quote(first['folder']),readonly=True))
            if _mg_context316.response_int(client,'UIDVALIDITY')!=first['validity']:raise ValueError('UIDVALIDITY sorgente cambiata')
            present=_mg_context316.gmail_present_v436(client,uids)
            if (restore and first['target']!='INBOX') or (not restore and _mg_context316.junk_trash_folder_v402(client)!=first['target']):raise ValueError('Destinazione modificata')
            _mg_context316.ok(client.select(_mg_context316.quote(first['target']),readonly=True))
            if _mg_context316.response_int(client,'UIDVALIDITY')!=first['target_validity']:raise ValueError('UIDVALIDITY destinazione cambiata')
            for r in rows:
                if r['uid'] in present:continue
                data=_mg_context316.ok(client.uid('SEARCH',None,'X-GM-MSGID',r['gm_id']))
                if len(data)!=1 or not isinstance(data[0],bytes) or not _mg_context316.re.fullmatch(rb'[1-9][0-9]{0,9}',data[0].strip()):continue
                dst=int(data[0])
                if not r['floor']<=dst<=4294967295:continue
                if _mg_context316.gmail_meta_v436(client,[dst]).get(dst)==r['gm_id']:proven[r['uid']]=dst
            _mg_context316.ok(client.select(_mg_context316.quote(first['folder']),readonly=True))
            if _mg_context316.response_int(client,'UIDVALIDITY')!=first['validity']:raise ValueError('UIDVALIDITY sorgente cambiata')
            for u in _mg_context316.gmail_present_v436(client,uids):proven.pop(u,None)
        left=_mg_context316.trash_batch_finish_v436(aid,intent['created'],proven,a)
        return 'Lotto cestino: '+str(len(proven))+' confermati, '+str(left)+' ancora da verificare. Nessun MOVE ripetuto.'

    _mg_context316.trash_batch_finish_v436=trash_batch_finish_v436
    _mg_context316.reconcile_trash_batch_v436=reconcile_trash_batch_v436

    @_mg_context316.serialized_account(lambda aid, *args, **kwargs: aid, background=False)
    def reconcile_move(aid, stamp):
        _mg_context316.manual_guard()
        with _mg_context316.db() as c:
            bulk=c.execute("SELECT 1 FROM move_intent WHERE account=? AND kind IN ('trash-batch','restore-batch-gmail')",(aid,)).fetchone()
        if bulk:return _mg_context316.reconcile_trash_batch_v436(aid,stamp)
        with _mg_context316.LOCK, _mg_context316.db() as c:
            a = c.execute('SELECT * FROM accounts WHERE id=?', (aid,)).fetchone()
            intent = c.execute('SELECT * FROM move_intent WHERE account=?', (aid,)).fetchone()
            evidence = c.execute('SELECT * FROM professional_move_evidence WHERE account=?', (aid,)).fetchone()
            if not a or not intent or (not _mg_context316.hmac.compare_digest(_mg_context316.intent_key(intent), stamp)):
                raise ValueError('Intento cambiato')
            if not evidence or evidence['stamp'] != intent['created']:
                return 'Evidenza insufficiente: verifica manualmente nel client. Nessun MOVE ripetuto.'
            if _mg_context316.restricted_account(a):
                raise ValueError('Casella istituzionale non autorizzata')
            expected = evidence['target'] if intent['kind'] == 'trash' else ('INBOX' if intent['kind'] == 'restore' else a['folder'])
            if evidence['target'] != expected or intent['folder'].upper() == expected.upper():
                raise ValueError('Destinazione modificata')
        with _mg_context316.mailbox(a) as client:
            _mg_context316.ok(client.select(_mg_context316.quote(intent['folder']), readonly=True))
            if _mg_context316.response_int(client, 'UIDVALIDITY') != intent['validity']:
                return 'UIDVALIDITY sorgente cambiata: esito non dimostrabile.'
            if _mg_context316.exact_uid_search(client, intent['uid'], intent['uid'], 1):
                return 'Sorgente ancora presente: nessuna chiusura automatica. Controlla il client.'
            if intent['kind'] == 'trash':
                if _mg_context316.junk_trash_folder_v402(client) != expected:
                    raise ValueError('Destinazione modificata')
                _mg_context316.ok(client.select(_mg_context316.quote(expected), readonly=True))
                if _mg_context316.response_int(client, 'UIDVALIDITY') != evidence['target_validity']:
                    return 'UIDVALIDITY destinazione cambiata: esito non dimostrabile.'
            elif expected != 'INBOX':
                if _mg_context316.verify_junk(client, a) != evidence['target_validity']:
                    return 'UIDVALIDITY destinazione cambiata: esito non dimostrabile.'
            else:
                _mg_context316.ok(client.select('INBOX', readonly=True))
                if _mg_context316.response_int(client, 'UIDVALIDITY') != evidence['target_validity']:
                    return 'UIDVALIDITY destinazione cambiata: esito non dimostrabile.'
            ceiling = _mg_context316.response_int(client, 'UIDNEXT') - 1
            first = evidence['floor']
            if ceiling < first:
                return 'Nessun nuovo UID nella destinazione: esito ancora incerto.'
            if ceiling - first > 50000:
                return 'Intervallo troppo ampio per una verifica prudente: controlla il client.'
            try:
                uids = _mg_context316.exact_uid_search(client, first, ceiling, 128)
            except ValueError:
                return 'Troppi candidati o risposta SEARCH non valida: esito ancora incerto.'
            matches = []
            budget = 50 * 1024 * 1024
            for uid in uids:
                size = _mg_context316.message_size(client, uid, {})
                if size != evidence['size']:
                    continue
                if size > budget:
                    return 'Verifica non completabile senza leggere troppi dati: esito ancora incerto.'
                raw = _mg_context316.fetch_full_verified(client, uid, size)
                budget -= size
                if _mg_context316.hmac.compare_digest(_mg_context316.move_fingerprint(a, raw) or '', evidence['fingerprint']):
                    matches.append((uid, raw))
                if len(matches) > 1:
                    return 'Più copie identiche: esito non univoco. Nessuna modifica remota.'
            if len(matches) != 1:
                return 'Nessuna copia esatta verificata: esito ancora incerto.'
            dest, raw = matches[0]
            _mg_context316.ok(client.select(_mg_context316.quote(intent['folder']), readonly=True))
            if _mg_context316.response_int(client, 'UIDVALIDITY') != intent['validity'] or _mg_context316.exact_uid_search(client, intent['uid'], intent['uid'], 1):
                return 'Sorgente cambiata durante la verifica: esito ancora incerto.'
        with _mg_context316.LOCK, _mg_context316.db() as c:
            c.execute('BEGIN IMMEDIATE')
            _mg_context316.manual_guard()
            fresh_evidence = c.execute('SELECT * FROM professional_move_evidence WHERE account=?', (aid,)).fetchone()
            if not fresh_evidence or tuple(fresh_evidence) != tuple(evidence):
                raise ValueError('Evidenza cambiata')
            current_intent = c.execute('SELECT * FROM move_intent WHERE account=?', (aid,)).fetchone()
            fresh = c.execute('SELECT rev FROM accounts WHERE id=?', (aid,)).fetchone()
            if not current_intent or not fresh or fresh['rev'] != a['rev'] or (not _mg_context316.hmac.compare_digest(_mg_context316.intent_key(current_intent), stamp)):
                raise ValueError('Operazione cambiata')
            if intent['kind'] == 'restore':
                _mg_context316.protect_exact(c, a, raw)
                c.execute('INSERT OR IGNORE INTO restore_exceptions VALUES(?,?,?)', (aid, evidence['target_validity'], dest))
                c.execute("UPDATE quarantine SET state='Ripristinato · riconciliato' WHERE account=? AND folder=? AND validity=? AND uid=?", (aid, intent['folder'], intent['validity'], intent['uid']))
            elif intent['kind'] == 'trash':
                c.execute("UPDATE quarantine SET state='Nel cestino · riconciliato' WHERE account=? AND folder=? AND validity=? AND uid=?", (aid, intent['folder'], intent['validity'], intent['uid']))
                task=c.execute("SELECT id FROM manual_tasks WHERE kind='training' AND state='Da verificare' AND CASE WHEN json_valid(payload) THEN json_extract(payload,'$.action')='junk-trash' AND json_extract(payload,'$.account')=? AND json_extract(payload,'$.folder')=? AND json_extract(payload,'$.validity')=? AND json_extract(payload,'$.uid')=? ELSE 0 END ORDER BY id DESC LIMIT 1",(aid,intent['folder'],intent['validity'],intent['uid'])).fetchone()
                if task:
                    c.execute("UPDATE manual_tasks SET state='Completato',result=COALESCE(result,'') || ' · Esito verificato in sola lettura: messaggio nel cestino; nessun MOVE ripetuto.' WHERE id=? AND state='Da verificare'",(task[0],))
            else:
                source = c.execute('SELECT score,trained,id FROM quarantine WHERE account=? AND folder=? AND validity=? AND uid=?', (aid, intent['folder'], intent['validity'], intent['uid'])).fetchone()
                _mg_context316.remember_sample(c, aid, expected, evidence['target_validity'], dest, source['score'] if source else None, raw, 'Disponibile')
                if source:
                    target = c.execute('SELECT id FROM quarantine WHERE account=? AND folder=? AND validity=? AND uid=?', (aid, expected, evidence['target_validity'], dest)).fetchone()[0]
                    c.execute('UPDATE quarantine SET trained=COALESCE(trained,?) WHERE id=?', (source['trained'], target))
                    c.execute('INSERT OR IGNORE INTO message_analysis SELECT ?,base,adjustment,details FROM message_analysis WHERE id=?', (target, source['id']))
                c.execute("UPDATE quarantine SET state='Spostato · riconciliato' WHERE account=? AND folder=? AND validity=? AND uid=?", (aid, intent['folder'], intent['validity'], intent['uid']))
            c.execute('DELETE FROM move_intent WHERE account=?', (aid,))
            next_row = c.execute("SELECT folder,validity,uid FROM quarantine WHERE account=? AND state='Esito da verificare' ORDER BY id LIMIT 1", (aid,)).fetchone()
            if next_row:
                c.execute('INSERT INTO move_intent VALUES(?,?,?,?,?,?)', (aid, next_row['folder'], next_row['validity'], next_row['uid'], 'restore', _mg_context316.time.time_ns()))
            # Trash reconciliation leaves an already paused account's
            # configuration unchanged. Do not invalidate the remaining queue.
            if intent['kind'] in ('trash','restore') and not a['enabled'] and not a['active']:
                c.execute("UPDATE accounts SET status=? WHERE id=? AND rev=?",('Cestino riconciliato; filtro in pausa' if intent['kind']=='trash' else 'Ripristino riconciliato; filtro in pausa',aid,a['rev']))
            else:
                c.execute("UPDATE accounts SET active=0,enabled=0,rev=rev+1,status='Esito riconciliato in sola lettura; riprendere in simulazione' WHERE id=?", (aid,))
            _mg_context316.event(c, aid, intent['uid'], None, 'Esito MOVE riconciliato tramite IMAP (non ripetuto)')
            _mg_context316.admin_event(c, 'move_reconcile', aid)
        return 'Esito riconciliato: sorgente assente e una copia esatta nella destinazione. Nessun MOVE ripetuto. Casella in pausa.'
    _mg_context316.reconcile_move = reconcile_move

    def resume_recovered_filter_v446(c, aid):
        """One transaction, under account lease/global lock: restore only consented mode."""
        t=c.execute('SELECT * FROM restore_resume_v446 WHERE account=?',(aid,)).fetchone()
        if not t:return False
        a=c.execute('SELECT * FROM accounts WHERE id=?',(aid,)).fetchone()
        if (not a or a['rev']!=t['rev'] or a['enabled'] or a['active']
            or _mg_context316.restricted_account(a)
            or not _mg_context316.professional_policy(c,aid)['resume_restore']):
            c.execute('DELETE FROM restore_resume_v446 WHERE account=?',(aid,))
            return False
        if _mg_context316.manual_paused(c) or _mg_context316.maintenance() or (_mg_context316.STATE/'update-request.json').exists():return False
        if _mg_context316.batch_uncertain_v318(c,aid) or c.execute('SELECT 1 FROM restore_batch_v318 WHERE account=?',(aid,)).fetchone():return False
        if c.execute("""SELECT 1 FROM manual_tasks WHERE state IN ('In attesa','In corso','Differito')
             AND CASE WHEN json_valid(payload) THEN CASE WHEN kind='quarantine' THEN json_extract(payload,'$.identity[1]') ELSE json_extract(payload,'$.account') END END=? LIMIT 1""",(aid,)).fetchone():return False
        scope=c.execute('SELECT inbox FROM scan_choices WHERE account=?',(aid,)).fetchone()
        if scope is not None and not scope[0] and not c.execute('SELECT 1 FROM scan_folders WHERE account=?',(aid,)).fetchone():
            c.execute('DELETE FROM restore_resume_v446 WHERE account=?',(aid,));return False
        # Original mode is authorization, not a confidence score about
        # training. Isolated Bayes failures or failed non-mutating tasks must
        # never silently change it. A genuine unresolved MOVE was already
        # rejected above. An accepted restore without identified destination
        # and without confirmed protection needs additional verification.
        active=int(t['original_active'])
        if active and scope is not None and not scope[0]:
            c.execute("UPDATE accounts SET status='Ripresa modalità attiva sospesa: INBOX non selezionata' WHERE id=? AND rev=?",(aid,t['rev']))
            return False
        if active and not t['safe_active']:
            unresolved=c.execute("""SELECT 1 FROM manual_tasks t JOIN quarantine q
                ON q.id=CASE WHEN json_valid(t.payload) THEN json_extract(t.payload,'$.identity[0]') END
                WHERE t.kind='quarantine' AND q.account=? AND (t.batch=? OR t.id>=?)
                AND CASE WHEN json_valid(t.payload) THEN json_extract(t.payload,'$.identity[1]')=? AND json_extract(t.payload,'$.action') IN ('restore','restore-ham') ELSE 0 END
                AND q.state='Ripristinato · UID non noto' LIMIT 1""",(aid,t['batch'],t['first_task'],aid)).fetchone()
            if unresolved:
                c.execute("UPDATE accounts SET status='Ripresa modalità attiva sospesa: verificare UID del messaggio ripristinato in Diagnostica' WHERE id=? AND rev=?",(aid,t['rev']))
                return False
        status='Recupero automatico: scansione ripresa in modalità attiva' if active else 'Recupero automatico: scansione ripresa in simulazione'
        if c.execute('UPDATE accounts SET enabled=1,active=?,status=? WHERE id=? AND rev=? AND enabled=0 AND active=0',(active,status,aid,t['rev'])).rowcount!=1:return False
        c.execute('DELETE FROM restore_resume_v446 WHERE account=?',(aid,))
        _mg_context316.admin_event(c,'restore_filter_auto_resume',aid)
        _mg_context316.event(c,aid,None,None,status)
        _mg_context316.WAKE.set()
        return True
    _mg_context316.resume_recovered_filter_v446=resume_recovered_filter_v446

    def recovery_account_v438(aid):
        """Quarantine ambiguous Bayes requests; prove MOVE outcomes read-only.
        Release interrupted restore controller without claiming its tasks succeeded.
        Resume only previously enabled, consented accounts after residual work; never repeat uncertain mutations."""
        if _mg_context316.maintenance() or (_mg_context316.STATE/'update-request.json').exists():
            return False
        try:
            with _mg_context316.ACCOUNT_LEASES.hold(_mg_context316.account_key(aid)):
                if not _mg_context316.LOCK.acquire(False):return False
                try:
                    with _mg_context316.db() as c:
                        c.execute('BEGIN IMMEDIATE')
                        if _mg_context316.maintenance() or (_mg_context316.STATE/'update-request.json').exists() or _mg_context316.manual_paused(c):return False
                        a=c.execute('SELECT * FROM accounts WHERE id=?',(aid,)).fetchone()
                        if not a or _mg_context316.restricted_account(a):return False
                        running=c.execute("SELECT 1 FROM manual_tasks WHERE state='In corso' AND CASE WHEN json_valid(payload) THEN (CASE WHEN kind='quarantine' THEN json_extract(payload,'$.identity[1]') ELSE json_extract(payload,'$.account') END)=? ELSE 0 END LIMIT 1",(aid,)).fetchone()
                        if running or c.execute("SELECT 1 FROM restore_batch_v318 WHERE account=? AND phase='active'",(aid,)).fetchone():return False
                        rows=c.execute("SELECT li.* FROM learn_intent li WHERE li.account=? AND NOT EXISTS(SELECT 1 FROM professional_learn_uncertain u WHERE u.account=li.account AND u.fingerprint=li.fingerprint AND u.acknowledged>0) ORDER BY li.created,li.fingerprint LIMIT 20",(aid,)).fetchall()
                        for row in rows:
                            if not _mg_context316.re.fullmatch('[a-f0-9]{64}',row['fingerprint']) or row['classification'] not in ('ham','spam') or not row['folder'] or not all(type(row[k]) is int and 1<=row[k]<=4294967295 for k in ('uid','validity')):continue
                            old=c.execute('SELECT * FROM professional_learn_uncertain WHERE account=? AND fingerprint=?',(aid,row['fingerprint'])).fetchone()
                            if old and tuple(old)[:7]!=tuple(row):continue
                            if old:
                                c.execute('UPDATE professional_learn_uncertain SET acknowledged=? WHERE account=? AND fingerprint=? AND acknowledged<=0',(int(_mg_context316.time.time()),aid,row['fingerprint']))
                            else:
                                c.execute('INSERT INTO professional_learn_uncertain VALUES(?,?,?,?,?,?,?,?)',(*tuple(row),int(_mg_context316.time.time())))
                            _mg_context316.event(c,aid,row['uid'],None,'Apprendimento incerto isolato automaticamente: esito non confermato, nessuna ripetizione')
                            _mg_context316.admin_event(c,'learn_uncertain_auto_isolate',aid)
                        intent=c.execute('SELECT * FROM move_intent WHERE account=?',(aid,)).fetchone()
                        # A recovery call is allowed only after the previous
                        # owner has left the account lease and the global lock.
                        can_probe=bool(intent and not a['enabled'] and not a['active'])
                finally:
                    _mg_context316.LOCK.release()
                if can_probe:
                    try:
                        _mg_context316.reconcile_move(aid,_mg_context316.intent_key(intent))
                    except Exception as exc:
                        _mg_context316.LOG.warning('Recupero IMAP automatico: %s',type(exc).__name__)
                if not _mg_context316.LOCK.acquire(False):return bool(rows)
                try:
                    with _mg_context316.db() as c:
                        c.execute('BEGIN IMMEDIATE')
                        if _mg_context316.maintenance() or (_mg_context316.STATE/'update-request.json').exists() or _mg_context316.manual_paused(c):return bool(rows)
                        a=c.execute('SELECT * FROM accounts WHERE id=?',(aid,)).fetchone()
                        b=c.execute("SELECT * FROM restore_batch_v318 WHERE account=? AND phase='review'",(aid,)).fetchone()
                        if not b:return _mg_context316.resume_recovered_filter_v446(c,aid) or bool(rows)
                        if not a or a['enabled'] or a['active'] or a['rev']!=b['rev'] or _mg_context316.restricted_account(a) or _mg_context316.batch_uncertain_v318(c,aid):return bool(rows)
                        if c.execute("SELECT 1 FROM manual_tasks WHERE state='In corso' AND CASE WHEN json_valid(payload) THEN (CASE WHEN kind='quarantine' THEN json_extract(payload,'$.identity[1]') ELSE json_extract(payload,'$.account') END)=? ELSE 0 END LIMIT 1",(aid,)).fetchone():return bool(rows)
                        # Persist original mode before releasing the controller.
                        # Revision trigger cancels the ticket on explicit changes.
                        resume=bool(b['original_enabled']==1 and b['original_active'] in (0,1) and _mg_context316.professional_policy(c,aid)['resume_restore'])
                        if resume:
                            first=c.execute("SELECT COALESCE(MIN(id),(SELECT COALESCE(MAX(id),0)+1 FROM manual_tasks)) FROM manual_tasks WHERE state IN ('In attesa','In corso','Differito') AND CASE WHEN json_valid(payload) THEN CASE WHEN kind='quarantine' THEN json_extract(payload,'$.identity[1]') ELSE json_extract(payload,'$.account') END END=?",(aid,)).fetchone()[0]
                            safe=int(b['task'] is None or b['verified']==1)
                            c.execute('INSERT OR IGNORE INTO restore_resume_v446 VALUES(?,?,?,?,?,?)',(aid,a['rev'],b['original_active'],b['batch'],first,safe))
                        c.execute("DELETE FROM restore_batch_v318 WHERE account=? AND token=? AND phase='review'",(aid,b['token']))
                        c.execute("UPDATE accounts SET status=? WHERE id=? AND rev=?",('Lotto recuperato: filtro riprende automaticamente a fine coda' if resume else 'Lotto interrotto isolato: coda residua disponibile; filtro in pausa',aid,a['rev']))
                        if resume:_mg_context316.resume_recovered_filter_v446(c,aid)
                        _mg_context316.admin_event(c,'restore_batch_auto_release',aid)
                        _mg_context316.event(c,aid,None,None,'Lotto interrotto isolato automaticamente: '+str(b['done'])+'/'+str(b['target'])+' verificati dal precedente controller; esiti storici conservati; nessun MOVE ripetuto')
                        _mg_context316.WAKE.set()
                        return True
                finally:
                    _mg_context316.LOCK.release()
        except _mg_context316.AccountBusy:
            return False
    _mg_context316.recovery_account_v438=recovery_account_v438

    def recovery_tick_v438(after=0):
        try:_mg_context316.learning_checkpoint_v447()
        except (OSError,ValueError,TypeError,_mg_context316.sqlite3.Error):
            _mg_context316.LOG.warning('Rilevazione apprendimento non disponibile')
        try:_mg_context316.advisor_tick_v441()
        except (OSError,ValueError,TypeError,_mg_context316.sqlite3.Error):
            _mg_context316.LOG.warning('Advisor automatico: richiesta non accodata')
        with _mg_context316.db() as c:
            if _mg_context316.manual_paused(c):return after
            rows=c.execute("""SELECT a.id FROM accounts a WHERE
                EXISTS(SELECT 1 FROM learn_intent li WHERE li.account=a.id AND NOT EXISTS(SELECT 1 FROM professional_learn_uncertain u WHERE u.account=li.account AND u.fingerprint=li.fingerprint AND u.acknowledged>0))
                OR EXISTS(SELECT 1 FROM restore_batch_v318 b WHERE b.account=a.id AND b.phase='review')
                OR EXISTS(SELECT 1 FROM move_intent mi WHERE mi.account=a.id)
                OR EXISTS(SELECT 1 FROM restore_resume_v446 r WHERE r.account=a.id)
                ORDER BY CASE WHEN a.id>? THEN 0 ELSE 1 END,a.id LIMIT 1""",(after,)).fetchall()
        if not rows:return after
        aid=rows[0][0]
        _mg_context316.recovery_account_v438(aid)
        return aid
    _mg_context316.recovery_tick_v438=recovery_tick_v438

    def feedback_identity(a, raw):
        try:
            msg = _mg_context316.email.parser.BytesHeaderParser(policy=_mg_context316.email.policy.default).parsebytes(raw)
            _, addr, _ = _mg_context316.address_parts(msg, 'From')
            if not addr:
                return None
            key = bytes.fromhex(_mg_context316.campaign_identity(a))
            sender = _mg_context316.hmac.new(key, b'sender-v300\x00' + addr.encode(), _mg_context316.hashlib.sha256).hexdigest()
            fingerprint = _mg_context316.content_fingerprint(a, raw)
            return (fingerprint, sender) if fingerprint else None
        except (OSError, ValueError, TypeError, UnicodeError):
            return None
    _mg_context316.feedback_identity = feedback_identity

    def feedback_record(c, a, raw, classification):
        identity = _mg_context316.feedback_identity(a, raw)
        if identity and classification in ('ham', 'spam'):
            c.execute('INSERT OR REPLACE INTO professional_feedback VALUES(?,?,?,?,?)', (a['id'], *identity, classification, int(_mg_context316.time.time())))
        # Short/HTML-only training can produce no campaign signature. Still
        # invalidate cached Rspamd/sender verdicts after every confirmed label.
        c.execute("UPDATE engine_settings SET value=CAST(CAST(value AS INTEGER)+1 AS TEXT) WHERE key='score_epoch_v290'")
        c.execute('DELETE FROM score_cache_v290 WHERE account=?',(a['id'],))
    _mg_context316.feedback_record = feedback_record

    def sender_feedback_signals(a, raw):
        try:
            with _mg_context316.db() as c:
                if not c.execute('SELECT 1 FROM professional_feedback WHERE account=? LIMIT 1', (a['id'],)).fetchone():
                    return []
            identity = _mg_context316.feedback_identity(a, raw)
            if not identity:
                return []
            with _mg_context316.db() as c:
                now=int(_mg_context316.time.time())
                counts = dict(c.execute('SELECT classification,COUNT(*) FROM professional_feedback WHERE account=? AND sender=? AND updated BETWEEN ? AND ? GROUP BY classification', (a['id'], identity[1], now - 90 * 86400, now)))
            if counts.get('spam', 0) >= 3 and (not counts.get('ham', 0)):
                return ['SENDER_PRIOR_SPAM']
            if counts.get('ham', 0) >= 3 and (not counts.get('spam', 0)):
                return ['SENDER_PRIOR_HAM']
        except (_mg_context316.sqlite3.Error, ValueError, TypeError, OSError):
            pass
        return []
    _mg_context316.sender_feedback_signals = sender_feedback_signals
