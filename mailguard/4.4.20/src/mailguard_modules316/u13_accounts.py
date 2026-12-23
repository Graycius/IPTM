def bind(_mg_context316):

    def field(d, key, limit=254, required=True):
        values = d.get(key, [''])
        if len(values) != 1:
            raise ValueError('Campo duplicato: ' + key)
        v = values[0]
        if len(v) > limit or (required and (not v.strip())) or any((ord(x) < 32 or ord(x) == 127 for x in v)):
            raise ValueError('Campo non valido: ' + key)
        return v
    _mg_context316.field = field

    def mutate(d, require_revision=False):
        action = _mg_context316.field(d, 'action', 20)
        with _mg_context316.LOCK, _mg_context316.db() as c:
            if action == 'add':
                if c.execute('SELECT COUNT(*) FROM accounts').fetchone()[0] >= _mg_context316.MAX_ACCOUNTS:
                    raise ValueError('Limite caselle raggiunto')
                label = _mg_context316.field(d, 'label', 80)
                username = _mg_context316.field(d, 'username')
                auth = _mg_context316.field(d, 'auth', 20)
                secret = _mg_context316.field(d, 'secret', 8192)
                if auth not in ('password', 'google', 'microsoft'):
                    raise ValueError('Autenticazione non valida')
                host = _mg_context316.field(d, 'host', 253, False) if auth == 'password' else _mg_context316.PROVIDERS[auth][0]
                if auth == 'password' and (not host):
                    domain = username.rsplit('@', 1)[-1].lower()
                    host = {'gmail.com': 'imap.gmail.com', 'googlemail.com': 'imap.gmail.com', 'yahoo.com': 'imap.mail.yahoo.com', 'yahoo.it': 'imap.mail.yahoo.com', 'outlook.com': 'outlook.office365.com', 'hotmail.com': 'outlook.office365.com', 'live.com': 'outlook.office365.com'}.get(domain, '')
                    if not host:
                        raise ValueError('Indicare il server IMAP del provider')
                host = host.lower().rstrip('.')
                if not _mg_context316.re.fullmatch('(?=.{1,253}$)(?:[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?\\.)+[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?', host):
                    raise ValueError('Server IMAP non valido')
                cid = _mg_context316.field(d, 'client_id', 512, auth != 'password')
                cs = _mg_context316.field(d, 'client_secret', 1024, False)
                folder = _mg_context316.field(d, 'folder', 200)
                if not folder.isascii() or folder.upper() == 'INBOX':
                    raise ValueError('Cartella spam non valida: usare nome IMAP ASCII (modified UTF-7 se necessario), diverso da INBOX')
                threshold = float(_mg_context316.field(d, 'threshold', 8))
                if not 5 <= threshold <= 20:
                    raise ValueError('Soglia non valida')
                if 'pec' in host.split('.') or 'pec' in username.lower().split('@')[-1].split('.'):
                    raise ValueError('PEC esclusa per prudenza')
                c.execute('INSERT INTO accounts(label,host,username,auth,secret,client_id,client_secret,folder,threshold,online,history) VALUES(?,?,?,?,?,?,?,?,?,?,?)', (label, host, username, auth, _mg_context316.encrypt(secret), cid, _mg_context316.encrypt(cs), folder, threshold, 1, int('history' in d)))
                c.execute('INSERT INTO filter_policy(account,mode,rules) SELECT id,?,? FROM accounts WHERE host=? AND username=?', ('adaptive', _mg_context316.encrypt(_mg_context316.json.dumps({'trusted': [], 'blocked': [], 'protected': []})), host, username))
                if d.get('institutional') == ['1'] or _mg_context316.institution(username) or _mg_context316.institution(host):
                    c.execute('INSERT OR IGNORE INTO institutional_accounts(account) SELECT id FROM accounts WHERE host=? AND username=?', (host, username))
                    c.execute('UPDATE accounts SET online=0 WHERE host=? AND username=?', (host, username))
                if d.get('choose_folders') == ['1']:
                    c.execute("UPDATE accounts SET enabled=0,status='Scegliere cartelle prima della scansione' WHERE host=? AND username=?", (host, username))
                    c.execute('INSERT INTO scan_choices(account,inbox) SELECT id,0 FROM accounts WHERE host=? AND username=?', (host, username))
                return
            i = int(_mg_context316.field(d, 'id', 20))
            row = c.execute('SELECT rev FROM accounts WHERE id=?', (i,)).fetchone() if 1 <= i <= 2 ** 63 - 1 else None
            if not row:
                raise ValueError('Casella non trovata')
            if require_revision and _mg_context316.field(d, 'revision', 20) != str(row['rev']):
                raise ValueError('Casella modificata: ricarica la dashboard')
            if action == 'recover':
                if _mg_context316.maintenance() or (_mg_context316.STATE / 'update-request.json').exists():
                    raise ValueError('Aggiornamento in corso')
                a = c.execute('SELECT * FROM accounts WHERE id=? AND enabled=1', (i,)).fetchone()
                if not a or _mg_context316.restricted_account(a) or _mg_context316.move_blocked(c, i):
                    raise ValueError('Casella in pausa o operazione MOVE da verificare')
                pending = c.execute('SELECT next_try FROM account_retry WHERE account=? AND rev=?', (i, row['rev'])).fetchone()
                if not pending or pending[0] <= int(_mg_context316.time.time()):
                    raise ValueError('Nessuna attesa di recovery: usa Analizza adesso')
                c.execute('UPDATE account_retry SET next_try=? WHERE account=? AND rev=?', (int(_mg_context316.time.time()), i, row['rev']))
                c.execute('INSERT OR REPLACE INTO professional_scan VALUES(?,?,?)', (i, _mg_context316.time.time_ns(), row['rev']))
                _mg_context316.request_scan(i)
                return
            if action == 'scan_now':
                if not c.execute('SELECT 1 FROM accounts WHERE id=? AND enabled=1', (i,)).fetchone():
                    raise ValueError('Casella in pausa o assente')
                c.execute('INSERT OR REPLACE INTO professional_scan VALUES(?,?,?)', (i, _mg_context316.time.time_ns(), row['rev']))
                _mg_context316.request_scan(i)
                return
            if action in ('activate', 'activate_history', 'rescan', 'delete') and d.get('confirm') != ['1']:
                raise ValueError('Selezionare la conferma esplicita')
            if action in ('resume','rescan','activate','activate_history') and _mg_context316.queue_blocked_v319(c,i):
                raise ValueError('Casella con operazioni incerte: completare Diagnostica prima di modificare lo stato')
            if action in ('resume', 'rescan', 'activate', 'activate_history'):
                a = c.execute('SELECT username,host FROM accounts WHERE id=?', (i,)).fetchone()
                if a and (_mg_context316.institution(a['username']) or _mg_context316.institution(a['host']) or c.execute('SELECT 1 FROM institutional_accounts WHERE account=?', (i,)).fetchone()):
                    raise ValueError('Casella istituzionale: richiede motore separato')
                scope = c.execute('SELECT inbox FROM scan_choices WHERE account=?', (i,)).fetchone()
                if scope is not None and (not scope[0]) and (not c.execute('SELECT 1 FROM scan_folders WHERE account=?', (i,)).fetchone()):
                    raise ValueError('Scegli prima le cartelle da controllare.')
            if action in ('activate', 'activate_history'):
                if _mg_context316.move_blocked(c, i):
                    raise ValueError('Verifica lo spostamento precedente in Diagnostica prima di riattivare il filtro')
                scope = c.execute('SELECT inbox FROM scan_choices WHERE account=?', (i,)).fetchone()
                if scope is not None and (not scope[0]):
                    raise ValueError('Seleziona INBOX per attivare lo spostamento; le altre cartelle sono in sola analisi.')
            if action == 'credentials':
                secret = _mg_context316.field(d, 'secret', 8192)
                row = c.execute('SELECT auth FROM accounts WHERE id=?', (i,)).fetchone()
                if not row:
                    raise ValueError('Casella non trovata')
                blocked322=_mg_context316.queue_blocked_v319(c,i)
                c.execute("UPDATE accounts SET secret=?,active=0,enabled=?,rev=rev+1,status=? WHERE id=?", (_mg_context316.encrypt(secret),int(not blocked322),'Credenziali aggiornate: verifica necessaria, filtro in pausa' if blocked322 else 'Credenziali aggiornate: simulazione',i))
                c.execute('DELETE FROM account_retry WHERE account=?', (i,))
                return
            if action == 'delete':
                if _mg_context316.move_blocked(c, i) or c.execute('SELECT 1 FROM learn_intent li WHERE li.account=? AND NOT EXISTS (SELECT 1 FROM professional_learn_uncertain u WHERE u.account=li.account AND u.fingerprint=li.fingerprint)', (i,)).fetchone():
                    raise ValueError('Operazione incerta: risolvere in Diagnostica prima di rimuovere la casella')
                if c.execute("SELECT 1 FROM manual_tasks WHERE state IN ('In attesa','In corso') LIMIT 1").fetchone():
                    raise ValueError('Operazioni multiple in corso: completarle o annullare le attese prima di rimuovere la casella')
                with _mg_context316.UID_CACHE_LOCK:
                    for key in list(_mg_context316.UID_CACHE):
                        if key[:2] == (str(_mg_context316.STATE), i):
                            _mg_context316.UID_CACHE.pop(key, None)
                with _mg_context316.TOKEN_LOCK:
                    for key in list(_mg_context316.TOKEN_CACHE):
                        if key[:2] == (str(_mg_context316.STATE), i):
                            _mg_context316.TOKEN_CACHE.pop(key, None)
            if action == 'delete':
                c.execute('DELETE FROM scan_progress WHERE account=?', (i,))
                c.execute('DELETE FROM scan_choices WHERE account=?', (i,))
                c.execute('DELETE FROM scan_folders WHERE account=?', (i,))
                c.execute('DELETE FROM folder_failures WHERE account=?', (i,))
                c.execute('DELETE FROM quarantine_metadata WHERE id IN (SELECT id FROM quarantine WHERE account=?)', (i,))
                c.execute('DELETE FROM restore_exceptions WHERE account=?', (i,))
                c.execute('DELETE FROM quarantine WHERE account=?', (i,))
                c.execute('DELETE FROM accounts WHERE id=?', (i,))
                c.execute('DELETE FROM events WHERE account=?', (i,))
                c.execute('DELETE FROM scan_failures WHERE account=?', (i,))
                c.execute('DELETE FROM account_retry WHERE account=?', (i,))
                return
            changes = {'pause': 'enabled=0,active=0', 'resume': 'enabled=1,active=0', 'simulate': 'active=0', 'activate': 'enabled=1,active=1', 'activate_history': 'enabled=1,active=1,history=1,cursor=CASE WHEN validity IS NULL THEN NULL ELSE 0 END', 'rescan': 'enabled=1,active=0,history=1,validity=NULL,cursor=NULL'}
            if action not in changes:
                raise ValueError('Operazione non valida')
            c.execute('DELETE FROM account_retry WHERE account=?', (i,))
            if action == 'activate_history':
                c.execute('DELETE FROM scan_failures WHERE account=?', (i,))
                c.execute("DELETE FROM scan_progress WHERE account=? AND folder='INBOX'", (i,))
                _mg_context316.event(c, i, None, None, 'Riesame INBOX in modalità attiva richiesto dall’amministratore')
            if action == 'rescan':
                c.execute('DELETE FROM scan_failures WHERE account=?', (i,))
                c.execute("DELETE FROM scan_progress WHERE account=? AND folder='INBOX'", (i,))
            if action == 'rescan':
                c.execute('DELETE FROM scan_progress WHERE account=?', (i,))
                c.execute('DELETE FROM folder_failures WHERE account=?', (i,))
                c.execute("UPDATE scan_folders SET validity=NULL,cursor=NULL,history=1,checked=0,suspect=0,partial=0,errors=0,last_scan=0,status='In attesa' WHERE account=?", (i,))
            c.execute('UPDATE accounts SET ' + changes[action] + ",rev=rev+1,status='In attesa' WHERE id=?", (i,))
            _mg_context316.WAKE.set()
    _mg_context316.mutate = mutate

    def folder_summary(a, folders, counts, progress=None):
        progress = progress or {}

        def amounts(name):
            r = progress.get(name)
            if not r:
                return ('—', '—')
            return (r['total'] if r['total'] is not None else '—', r['pending'] if r['pending'] is not None else 'Da stimare')

        def speed(name):
            rate = _mg_context316.scan_rate(a['id'], name)
            r = progress.get(name)
            if not r:
                return '—'
            age = max(0, int(_mg_context316.time.time() - r['updated']))
            last = r['last_success'] if 'last_success' in r.keys() else None
            suffix = ' · ultima analisi: ' + (_mg_context316.time.strftime('%d/%m %H:%M:%S', _mg_context316.time.localtime(last)) if last else 'non registrata') + ' · stato ' + str(age) + ' s fa'
            if r['pending'] not in (0, None) and last and (_mg_context316.time.time() - last > 300):
                suffix += ' · nessun completamento recente'
            state = a['status'] if name == 'INBOX' else next((f['status'] for f in folders if f['folder'] == name), '')
            if 'errore analisi:' in state.lower():
                return 'Nuovo tentativo automatico' + suffix
            if 'errore' in state.lower() or 'in attesa' in state.lower():
                return 'Sospesa / in attesa' + suffix
            if not a['enabled']:
                return 'In pausa · stima sospesa' + suffix
            if r['pending'] == 0:
                return 'In pari' + suffix
            if rate is None:
                return 'Non stimabile' + suffix
            result = f'{rate:.1f} email/min'
            if r['pending'] is not None and rate > 0:
                minutes = r['pending'] / rate
                result += f' · circa {minutes / 60:.1f} h' if minutes >= 60 else f' · circa {minutes:.0f} min'
            return result + suffix
        inbox = (a['inbox_enabled'] if 'inbox_enabled' in a.keys()
                 else _mg_context316.inbox_enabled(a['id']))
        columns = ('Cartella sorgente', 'Presenti (IMAP)', 'Da analizzare*', 'Analisi complete', 'Sospetti rilevati', 'Parziali', 'Errori definitivi', 'Stato', 'Velocità / tempo residuo*')

        def row_html(vals):
            return '<tr role="row">' + ''.join(('<td role="cell" data-label="' + _mg_context316.e(label) + '">' + _mg_context316.e(v) + '</td>' for label, v in zip(columns, vals))) + '</tr>'
        body = '<div class="scroll scan-scroll" role="region" aria-label="Avanzamento scansione per cartella" tabindex="0"><table class="scan-table" role="table"><thead role="rowgroup"><tr role="row">' + ''.join(('<th role="columnheader" scope="col">' + _mg_context316.e(x) + '</th>' for x in columns)) + '</tr></thead><tbody role="rowgroup">'
        if inbox:
            r = progress.get('INBOX')
            vals = ('INBOX', *amounts('INBOX'), r['checked'] if r else 0, r['suspect'] if r else 0, r['partial'] if r else 0, r['errors'] if r else 0, a['status'] + ' · ultimo UID registrato: ' + str(a['cursor'] if a['cursor'] is not None else '—'), speed('INBOX'))
            body += row_html(vals)
        for f in folders:
            vals = (f['folder'] + ' (sola analisi)', *amounts(f['folder']), f['checked'], f['suspect'], f['partial'], f['errors'], f['status'] + ' · ultimo UID registrato: ' + str(f['cursor'] if f['cursor'] is not None else '—') + (' · ' + _mg_context316.time.strftime('%d/%m %H:%M', _mg_context316.time.localtime(f['last_scan'])) if f['last_scan'] else ''), speed(f['folder']))
            body += row_html(vals)
        return body + '</tbody></table></div><p class="muted tiny">* UID ancora da elaborare nell’ultima ricerca completa; non include nuovi arrivi successivi. — = non rilevato.</p>'
    _mg_context316.folder_summary = folder_summary

    def folders_page(session, aid):
        with _mg_context316.db() as c:
            a = c.execute('SELECT * FROM accounts WHERE id=?', (aid,)).fetchone()
            selected = {r[0] for r in c.execute('SELECT folder FROM scan_folders WHERE account=?', (aid,))}
        if not a:
            raise ValueError('Casella non trovata')
        _mg_context316.manual_guard()
        with _mg_context316.BROWSE_LEASES.hold(_mg_context316.account_key(a)):
            with _mg_context316.browse_mailbox(a) as client:
                choices = _mg_context316.folder_inventory(client, a['folder'])
        if _mg_context316.inbox_enabled(aid) or a['status'] == 'Scegliere cartelle prima della scansione':
            selected.add('INBOX')
        session['folder_selection'] = {'id': aid, 'rev': a['rev'], 'choices': choices, 'expires': _mg_context316.time.monotonic() + 900, 'nonce': _mg_context316.secrets.token_urlsafe(20)}
        f = session['folder_selection']
        body = '<p><strong>' + _mg_context316.e(a['label']) + '</strong> · Destinazione spam: ' + _mg_context316.e(a['folder']) + '</p><p>Seleziona fino a 16 cartelle. INBOX è la sola cartella abilitabile allo spostamento automatico; le altre sono controllate in sola lettura. Spam, cestino, inviata e bozze riconosciute sono escluse. Puoi controllare anche Tutti i messaggi e Archivio se esposti dal provider; le etichette Gmail e le viste aggregate possono sovrapporsi, quindi i conteggi non rappresentano email uniche.</p><form data-bulk="folder_" data-max="16" method="post" action="/folders">' + _mg_context316.csrf() + '<input type="hidden" name="nonce" value="' + _mg_context316.e(f['nonce']) + '">'
        body += '<label><input type="checkbox" name="history" value="1"' + (' checked' if a['status'] == 'Scegliere cartelle prima della scansione' and a['history'] else '') + '> Riesamina anche i messaggi già presenti (azzera i progressi delle cartelle selezionate)</label><p>Il salvataggio riporta la casella in simulazione. Se non selezioni lo storico, le nuove cartelle iniziano dai nuovi messaggi; i progressi esistenti sono conservati.</p>' + ''
        body += '<div class="bulk-toolbar" role="group" aria-label="Salvataggio cartelle"><div class="bulk-selection">'+('<label hidden><input type="checkbox" data-master> Seleziona tutte</label>' if len(choices)<=16 else '')+'<span data-count role="status" aria-live="polite">Seleziona fino a 16 cartelle</span></div><button type="submit" data-bulk-action name="action" value="save">Salva cartelle e avvia simulazione</button></div>'
        for i, name in enumerate(choices):
            body += '<label><input type="checkbox" name="folder_' + str(i) + '" value="1"' + (' checked' if name in selected else '') + '> ' + _mg_context316.e(name) + '</label>'
        if selected - set(choices):
            body += '<p class="warning">Cartelle non più disponibili: ' + _mg_context316.e(', '.join(sorted(selected - set(choices)))) + '. Il salvataggio le rimuove dalla scansione.</p>'
        body += '</form><p><a href="/">Annulla / Dashboard</a></p>'
        return _mg_context316.console_page('Cartelle da controllare', 'Seleziona le sorgenti della scansione per questa casella.', '<section>' + body + '</section>')
    _mg_context316.folders_page = folders_page

    def folders_save(session, d):
        f = session.get('folder_selection')
        if not f or f['expires'] < _mg_context316.time.monotonic() or _mg_context316.field(d, 'nonce', 128) != f['nonce'] or (_mg_context316.field(d, 'action', 20) != 'save'):
            raise ValueError('Selezione scaduta: riapri Cartelle')
        names = []
        for k, v in d.items():
            if k.startswith('folder_'):
                idx = k[7:]
                if not idx.isdigit() or int(idx) >= len(f['choices']) or v != ['1']:
                    raise ValueError('Cartella non valida')
                names.append(f['choices'][int(idx)])
            elif k not in ('csrf', 'nonce', 'action', 'history', 'all_folders'):
                raise ValueError('Campo non valido')
        if 'all_folders' in d and d['all_folders'] != ['1']:
            raise ValueError('Selezione non valida')
        if d.get('all_folders') == ['1']:
            names = list(f['choices'])
        if not 1 <= len(set(names)) == len(names) <= 16:
            raise ValueError('Seleziona da 1 a 16 cartelle')
        history = d.get('history') == ['1']
        aid = f['id']
        with _mg_context316.LOCK, _mg_context316.db() as c:
            if _mg_context316.maintenance() or (_mg_context316.STATE / 'update-request.json').exists():
                raise ValueError('Aggiornamento in corso')
            a = c.execute('SELECT * FROM accounts WHERE id=? AND rev=?', (aid, f['rev'])).fetchone()
            if not a or a['folder'] in names:
                raise ValueError('Configurazione cambiata: riapri Cartelle')
            before = c.execute('SELECT inbox FROM scan_choices WHERE account=?', (aid,)).fetchone()
            was_inbox = before is None or bool(before[0])
            c.execute('INSERT OR REPLACE INTO scan_choices VALUES(?,?)', (aid, int('INBOX' in names)))
            for row in c.execute('SELECT folder FROM scan_folders WHERE account=?', (aid,)).fetchall():
                if row[0] not in names or history:
                    c.execute('DELETE FROM scan_progress WHERE account=? AND folder=?', (aid, row[0]))
                    c.execute('DELETE FROM scan_folders WHERE account=? AND folder=?', (aid, row[0]))
                    c.execute('DELETE FROM folder_failures WHERE account=? AND folder=?', (aid, row[0]))
            for name in names:
                if name != 'INBOX':
                    c.execute('INSERT OR IGNORE INTO scan_folders(account,folder,history) VALUES(?,?,?)', (aid, name, int(history)))
            if 'INBOX' not in names:
                c.execute("DELETE FROM scan_progress WHERE account=? AND folder='INBOX'", (aid,))
            if history or not was_inbox:
                c.execute("DELETE FROM scan_progress WHERE account=? AND folder='INBOX'", (aid,))
                c.execute('UPDATE accounts SET validity=NULL,cursor=NULL,history=? WHERE id=?', (int(history), aid))
                c.execute('DELETE FROM scan_failures WHERE account=?', (aid,))
            blocked322=_mg_context316.queue_blocked_v319(c,aid)
            c.execute("UPDATE accounts SET enabled=?,active=0,rev=rev+1,status=? WHERE id=?", (int(not blocked322),'Cartelle salvate: verifica necessaria, filtro in pausa' if blocked322 else 'Cartelle salvate · simulazione',aid))
            c.execute('DELETE FROM account_retry WHERE account=?', (aid,))
        session.pop('folder_selection', None)
        _mg_context316.WAKE.set()
    _mg_context316.folders_save = folders_save
