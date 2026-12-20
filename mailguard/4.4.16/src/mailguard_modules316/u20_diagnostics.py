def bind(_mg_context316):
    _mg_context316.EVENT_VIEWS = {'all': 'Tutte', 'moves': 'Spostamenti', 'suspects': 'Sospetti', 'errors': 'Errori / esiti incerti', 'learning': 'Apprendimento'}
    _mg_context316.EVENT_PREDICATES = {'moves': "(instr(lower(ev.action),'move')>0 OR instr(lower(ev.action),'ripristino')>0)", 'suspects': "instr(lower(ev.action),'sospetto')>0", 'errors': "(instr(lower(ev.action),'errore')>0 OR instr(lower(ev.action),'fallit')>0 OR instr(lower(ev.action),'incerto')>0 OR instr(lower(ev.action),'parziale')>0 OR instr(lower(ev.action),'senza copyuid')>0)", 'learning': "(instr(lower(ev.action),'apprendimento')>0 OR instr(lower(ev.action),'addestramento')>0)"}

    def select_options(items, selected):
        return ''.join(('<option value="' + _mg_context316.e(value) + '"' + (' selected' if value == selected else '') + '>' + _mg_context316.e(label) + '</option>' for value, label in items))
    _mg_context316.select_options = select_options

    def view_page_number(query):
        value = _mg_context316.field(query, 'page', 6, False) or '1'
        if not value.isascii() or not value.isdigit() or (not 1 <= int(value) <= 10000):
            raise ValueError('Pagina non valida')
        return int(value)
    _mg_context316.view_page_number = view_page_number

    def pager(path, params, page_no, total, size=50):

        def link(n, label):
            return '<a class="btn secondary" href="' + _mg_context316.e(path + '?' + _mg_context316.urllib.parse.urlencode(dict(params, page=n))) + '">' + label + '</a>'
        pages = max(1, (total + size - 1) // size)
        return '<nav class="pager" aria-label="Paginazione">' + (link(page_no - 1, 'Precedente') if page_no > 1 else '<span></span>') + '<span>Pagina ' + _mg_context316.e(page_no) + ' / ' + _mg_context316.e(pages) + ' · ' + _mg_context316.e(total) + ' record</span>' + (link(page_no + 1, 'Successiva') if page_no < pages else '<span></span>') + '</nav>'
    _mg_context316.pager = pager

    def activity_page(query=None, session=None):
        query = query or {}
        size = _mg_context316.page_size(session, query, 'activity')
        page_no = _mg_context316.view_page_number(query)
        kind = _mg_context316.field(query, 'kind', 16, False) or 'all'
        account = _mg_context316.field(query, 'account', 20, False)
        search = _mg_context316.field(query, 'q', 100, False).strip()
        if kind not in _mg_context316.EVENT_VIEWS or (account and (not account.isascii() or not account.isdigit() or (not 1 <= int(account) <= 2 ** 63 - 1))):
            raise ValueError('Filtro non valido')
        clauses = []
        args = []
        if kind != 'all':
            clauses.append(_mg_context316.EVENT_PREDICATES[kind])
        if account:
            clauses.append('ev.account=?')
            args.append(int(account))
        if search:
            clauses.append("instr(lower(COALESCE(ev.action,'')||' '||COALESCE(a.label,'')||' '||COALESCE(CAST(ev.uid AS TEXT),'')),lower(?))>0")
            args.append(search)
        base = ' FROM events ev LEFT JOIN accounts a ON a.id=ev.account' + (' WHERE ' + ' AND '.join(clauses) if clauses else '')
        with _mg_context316.db() as c:
            accounts = c.execute('SELECT id,label FROM accounts ORDER BY label,id').fetchall()
            count = c.execute('SELECT COUNT(*)' + base, args).fetchone()[0]
            page_no = min(page_no, max(1, (count + size - 1) // size))
            rows = c.execute("SELECT ev.*,COALESCE(a.label,'Account rimosso') AS label" + base + ' ORDER BY ev.id DESC LIMIT ? OFFSET ?', args + [size, (page_no - 1) * size]).fetchall()
        body = '<section><h2>Filtra attività</h2><form class="filter-form" method="get" action="/activity"><label>Casella<select name="account">' + _mg_context316.select_options([('', 'Tutte')] + [(str(a['id']), a['label']) for a in accounts], account) + '</select></label><label>Tipo<select name="kind">' + _mg_context316.select_options(list(_mg_context316.EVENT_VIEWS.items()), kind) + '</select></label><label>Cerca esito, casella o UID<input name="q" maxlength="100" value="' + _mg_context316.e(search) + '"></label>' + _mg_context316.page_size_select(size) + '<button>Filtra</button></form><p><a href="/activity">Azzera filtri</a></p><p class="muted tiny">Registro locale con conservazione configurabile in Manutenzione, non uno storico completo delle email. Gli esiti MOVE rappresentano la risposta IMAP; gli eventi di tentativo non sono spostamenti confermati.</p></section><section><h2>Risultati</h2>'
        if rows:
            body += '<div class="scroll" tabindex="0" role="region" aria-label="Registro attività"><table><thead><tr><th scope="col">Data UTC</th><th scope="col">Casella</th><th scope="col">UID</th><th scope="col">Score</th><th scope="col">Esito</th></tr></thead><tbody>'
            for r in rows:
                body += '<tr>' + ''.join(('<td>' + _mg_context316.e(r[k] if r[k] is not None else '—') + '</td>' for k in ('created', 'label', 'uid', 'score', 'action'))) + '</tr>'
            body += '</tbody></table></div>'
        else:
            body += '<p class="empty-state">Nessun evento corrispondente.</p>'
        return _mg_context316.console_page('Registro attività', 'Consulta e filtra gli eventi registrati senza accedere al corpo delle email.', body + _mg_context316.pager('/activity', {'account': account, 'kind': kind, 'q': search, 'per_page': size}, page_no, count, size) + '</section>')
    _mg_context316.activity_page = activity_page
    _mg_context316.OP_STATES = ('In attesa', 'In corso', 'Completato', 'Da verificare', 'Annullato')

    def operation_cleanup_v449(session,d):
        # Archive is a reversible view flag, never a state transition or deletion.
        action=_mg_context316.field(d,'action',20)
        if d.get('confirm')!=['1']:raise ValueError('Conferma richiesta')
        if _mg_context316.maintenance() or (_mg_context316.STATE/'update-request.json').exists():raise ValueError('Aggiornamento in corso')
        terminal=('Completato','Annullato','Da verificare')
        ids=None
        if action in ('archive-selected','unarchive-selected','cancel-selected','recover-selected'):
            f=session.pop('operations_view_v449',None)
            if not f or f['expires']<_mg_context316.time.monotonic() or _mg_context316.field(d,'nonce',128)!=f['nonce']:
                raise ValueError('Pagina scaduta: riapri Operazioni')
            ids=_mg_context316.selected_items(d,f['rows'])
            if action=='recover-selected':
                if any(f['rows'][i]!='Da verificare' for i in ids):raise ValueError('Selezionare solo esiti da verificare')
                return str(_mg_context316.recovery_enqueue_v319(set(ids)))+' richieste recuperabili riaccodate. La coda resta in pausa.'
        elif action=='archive-state':
            if set(d)-{'csrf','action','confirm','state','batch'}:raise ValueError('Campo inatteso')
            state=_mg_context316.field(d,'state',30)
            batch=_mg_context316.field(d,'batch',64,False)
            if state not in terminal:raise ValueError('Solo esiti conclusi o da verificare archiviabili')
        else:raise ValueError('Azione non valida')
        with _mg_context316.LOCK,_mg_context316.db() as c:
            c.execute('BEGIN IMMEDIATE')
            if _mg_context316.maintenance() or (_mg_context316.STATE/'update-request.json').exists():raise ValueError('Aggiornamento in corso')
            if action=='archive-state':
                cur=c.execute("INSERT OR IGNORE INTO operation_archive_v449 SELECT id,? FROM manual_tasks WHERE state=? AND (?='' OR instr(batch,?)=1)",(int(_mg_context316.time.time()),state,batch,batch))
                count=cur.rowcount
            else:
                rows={r['id']:r['state'] for r in c.execute('SELECT id,state FROM manual_tasks WHERE id IN ('+','.join('?' for _ in ids)+')',ids)}
                if rows!={i:f['rows'][i] for i in ids}:raise ValueError('Stato cambiato: ricarica Operazioni')
                if action=='cancel-selected':
                    if any(v!='In attesa' for v in rows.values()):raise ValueError('Annullabili soltanto le attese')
                    c.executemany("UPDATE manual_tasks SET state='Annullato',result='Annullato dall’amministratore' WHERE id=? AND state='In attesa'",[(i,) for i in ids])
                else:
                    if any(v not in terminal for v in rows.values()):raise ValueError('Operazioni in corso o in attesa non archiviabili')
                    if action=='archive-selected':
                        c.executemany("INSERT OR IGNORE INTO operation_archive_v449 VALUES(?,?)",[(i,int(_mg_context316.time.time())) for i in ids])
                    else:
                        c.executemany("DELETE FROM operation_archive_v449 WHERE task=?",[(i,) for i in ids])
                count=len(ids)
            _mg_context316.admin_event(c,'operations_'+action,None)
        _mg_context316.WAKE.set()
        return str(count)+' esiti '+('annullati' if action=='cancel-selected' else 'riportati nel registro' if action=='unarchive-selected' else 'archiviati')+'. Nessuna email o evidenza cancellata.'
    _mg_context316.operation_cleanup_v449=operation_cleanup_v449

    def operations_page(message='', query=None, session=None):
        query = query or {}
        size = _mg_context316.page_size(session, query, 'operations')
        page_no = _mg_context316.view_page_number(query)
        state = _mg_context316.field(query, 'state', 30, False)
        batch = _mg_context316.field(query, 'batch', 64, False)
        if state and state not in _mg_context316.OP_STATES:
            raise ValueError('Stato non valido')
        archived=_mg_context316.field(query,'archive',1,False)=='1'
        clauses = [('' if archived else 'NOT ')+'EXISTS(SELECT 1 FROM operation_archive_v449 ar WHERE ar.task=manual_tasks.id)']
        args = []
        if state:
            clauses.append('state=?')
            args.append(state)
        if batch:
            clauses.append('instr(batch,?)=1')
            args.append(batch)
        where = ' WHERE ' + ' AND '.join(clauses) if clauses else ''
        with _mg_context316.db() as c:
            counts = {r[0]: r[1] for r in c.execute('SELECT state,COUNT(*) FROM manual_tasks WHERE '+clauses[0]+' GROUP BY state')}
            archived_count=c.execute('SELECT COUNT(*) FROM operation_archive_v449').fetchone()[0]
            uncertain_all=c.execute("SELECT COUNT(*) FROM manual_tasks WHERE state='Da verificare'").fetchone()[0]
            paused = _mg_context316.manual_paused(c)
            unknown_total323, unknown_uid = _mg_context316.historical_unknown_v323(c)
            blocks318 = c.execute('SELECT account,phase,target,done,reason FROM restore_batch_v318 ORDER BY account').fetchall()
            waiting319, eligible319, recovered319 = _mg_context316.recovery_stats_v319(c)
            count = c.execute('SELECT COUNT(*) FROM manual_tasks' + where, args).fetchone()[0]
            page_no = min(page_no, max(1, (count + size - 1) // size))
            rows = c.execute('SELECT id,batch,kind,payload,state,result,created FROM manual_tasks' + where + ' ORDER BY id DESC LIMIT ? OFFSET ?', args + [size, (page_no - 1) * size]).fetchall()
            labels = {r['id']: r['label'] for r in c.execute('SELECT id,label FROM accounts')}
            recovery319 = _mg_context316.recovery_history_v319(c, rows)
            absent323 = _mg_context316.absent_history_v323(c,rows)
        body = '<div class="status-strip">' + ''.join((_mg_context316.indicator(k, counts.get(k, 0), '/operations?' + _mg_context316.urllib.parse.urlencode({'state': k, **({'archive':'1'} if archived else {})}), k == 'Da verificare') for k in _mg_context316.OP_STATES)) + '</div><section><h2>Filtra operazioni</h2><form method="get" action="/operations" class="filter-form">'+('<input type="hidden" name="archive" value="1">' if archived else '')+'<label>Stato<select name="state">' + _mg_context316.select_options([('', 'Tutti')] + [(k, k) for k in _mg_context316.OP_STATES], state) + '</select></label><label>ID lotto (anche prefisso)<input name="batch" maxlength="64" value="' + _mg_context316.e(batch) + '"></label>' + _mg_context316.page_size_select(size) + '<button>Filtra</button></form><p><a href="/operations">Azzera filtri</a> · <a href="/training">Addestramento</a> · <a href="/quarantine">Quarantena</a></p></section><section><h2>Esiti delle operazioni</h2><p class="muted">Se il servizio si arresta durante un’azione, questa non viene ripetuta automaticamente. Verifica gli esiti incerti nel client di posta.</p>'
        body+='<p><a class="btn secondary" href="/operations'+('' if archived else '?archive=1')+'">'+('Registro operativo' if archived else 'Archivio esiti ('+str(archived_count)+')')+'</a> · Esiti da verificare, anche archiviati: '+str(uncertain_all)+' · <a href="/diagnostics">Diagnostica</a></p>'
        if archived:body+='<p>Archivio: le evidenze e gli esiti rimangono nel database; le verifiche di sicurezza non vengono disattivate.</p>'
        else:
            body+='<form method="post" action="/operations" class="filter-form">'+_mg_context316.csrf()+'<label>Ripulisci per stato<select name="state">'+_mg_context316.select_options([(x,x) for x in ('Completato','Annullato','Da verificare')],state if state in ('Completato','Annullato','Da verificare') else 'Completato')+'</select></label><input type="hidden" name="batch" value="'+_mg_context316.e(batch)+'"><label><input type="checkbox" name="confirm" value="1" required> Archivia soltanto gli esiti selezionati; le verifiche incerte restano in Diagnostica.</label>'+_mg_context316.btn('archive-state','Ripulisci stato')+'</form>'
        nonce=''
        if session is not None and rows:
            nonce=_mg_context316.secrets.token_urlsafe(24)
            session['operations_view_v449']={'nonce':nonce,'expires':_mg_context316.time.monotonic()+900,'rows':{r['id']:r['state'] for r in rows}}
            body+='<form id="ops449" data-bulk="item_" data-max="50" method="post" action="/operations">'+_mg_context316.csrf()+'<input type="hidden" name="nonce" value="'+_mg_context316.e(nonce)+'"><div class="bulk-toolbar" role="group" aria-label="Azioni sugli esiti"><label hidden><input type="checkbox" data-master> Seleziona fino a 50</label><span data-count role="status">Seleziona operazioni</span><div class="bulk-buttons">'
            actions=(('unarchive-selected','Riporta nel registro'),) if archived else (('archive-selected','Archivia selezionati'),('cancel-selected','Annulla attese selezionate'),('recover-selected','Recupera rifiuti verificabili'))
            body+=''.join('<button data-bulk-action name="action" value="'+k+'">'+v+'</button>' for k,v in actions)+'</div><label><input type="checkbox" name="confirm" value="1" required> Confermo l’azione</label><p class="tiny muted">Recupero: solo rifiuti preventivi compatibili e coda in pausa. Nessuna ripetizione di MOVE incerti.</p></div></form>'
        total = sum(counts.values())
        finished = sum(counts.get(k, 0) for k in ('Completato', 'Da verificare', 'Annullato'))
        with _mg_context316.PERF_LOCK:
            perf = dict(_mg_context316.PERF)
        seconds = perf.get('manual_seconds', 0)
        rate = 60 * perf.get('manual_count', 0) / seconds if seconds > 0 else None
        body += '<p role="status"><strong>Coda manuale: ' + ('in pausa' if paused else 'attiva') + '</strong> · Esiti registrati: ' + str(finished) + ' / ' + str(total) + '</p><progress aria-label="Avanzamento operazioni" value="' + str(finished) + '" max="' + str(max(1,total)) + '"></progress>'
        if rate is not None:
            body += '<p>Velocità durante elaborazione: ' + format(rate, '.2f') + ' operazioni/min (da avvio servizio).</p>'
        body += '<form method="post" action="/operations">' + _mg_context316.csrf() + _mg_context316.btn('resume' if paused else 'pause', 'Riprendi coda' if paused else 'Metti in pausa la coda') + '</form><p class="muted">La pausa non interrompe un messaggio già preso in carico e non sospende la scansione automatica.</p>'
        body += '<section><h2>Recupero operazioni</h2><p>In attesa di verifica casella: ' + str(waiting319) + ' · Esiti preventivi da valutare: ' + str(eligible319) + ' · Esiti storici gia riaccodati: ' + str(recovered319) + '</p>'
        if eligible319 and paused:
            body += '<form method="post" action="/operations">' + _mg_context316.csrf() + '<p>Valuta fino a 200 identita distinte. Gli esiti originali restano nel registro; i nuovi task rimangono in pausa.</p><label><input type="checkbox" name="confirm" value="1" required> Confermo il recupero dei soli rifiuti preventivi verificabili; per i messaggi gia appresi come ham esegui il solo ripristino.</label>' + _mg_context316.btn('recover-preflight','Valuta e riaccoda') + '</form>'
        elif eligible319:
            body += '<p>Mettere in pausa la coda per valutare il recupero.</p>'
        body += '</section>'
        if blocks318:
            body += '<section><h2>Ripristino per blocchi</h2><p>Il recupero automatico tenta di liberare i lotti interrotti senza MOVE incerti, mantenendo il filtro in pausa. La verifica manuale rimane disponibile per gli esiti non dimostrabili.</p>'
            for block318 in blocks318:
                aid318 = int(block318['account'])
                body += '<p><strong>' + _mg_context316.e(labels.get(aid318,'Casella '+str(aid318))) + '</strong> · ' + str(block318['done']) + '/' + str(block318['target']) + (' · Filtro temporaneamente sospeso' if block318['phase']=='active' else ' · Verifica necessaria') + '</p>'
                if block318['phase']=='review':
                    body += '<p class="warning">' + _mg_context316.e(block318['reason']) + '</p><form method="post" action="/operations">' + _mg_context316.csrf() + '<input type="hidden" name="account" value="' + str(aid318) + '"><label><input type="checkbox" name="confirm" value="1" required> Ho verificato INBOX, Spam e Diagnostica. Il filtro rimarrà in pausa.</label>' + _mg_context316.btn('batch-release','Chiudi verifica lotto') + '</form>'
            body += '</section>'
        if unknown_total323 and not unknown_uid:
            body += '<p role="status">Tutti i ripristini storici con UID ignoto sono stati verificati manualmente. Destinazione non certificata.</p>'
        if unknown_uid:
            body += '<p class="warning">Ripristini con UID ignoto ancora da verificare: ' + str(unknown_uid) + '. Controllare INBOX e Diagnostica; non ripetere automaticamente MOVE o apprendimento.</p>'
        if counts.get('In attesa', 0):
            body += '<details><summary>Annulla le operazioni in attesa</summary><form method="post" action="/operations">' + _mg_context316.csrf() + '<label><input type="checkbox" name="confirm" value="1" required> Confermo: annulla tutte le azioni ancora in attesa, non quelle in corso</label>' + _mg_context316.btn('cancel', 'Annulla attese') + '</form></details>'
        if rows:
            body += '<div class="scroll" tabindex="0" role="region" aria-label="Registro operazioni"><table><thead><tr><th scope="col">Sel.</th><th scope="col">Data UTC / lotto</th><th scope="col">Casella / cartella / azione / UID</th><th scope="col">Stato</th><th scope="col">Esito</th></tr></thead><tbody>'
            for r in rows:
                try:
                    p = _mg_context316.json.loads(r['payload'])
                    uid = p.get('uid') if r['kind'] in ('training', 'retry') else p['identity'][-1]
                    aid = p['account'] if r['kind'] in ('training', 'retry') else p['identity'][1]
                    folder = p['folder'] if r['kind'] in ('training', 'retry') else p['identity'][2]
                    action = p['action']
                    label = labels.get(aid, 'Casella ' + str(aid))
                except (TypeError, KeyError, IndexError, ValueError):
                    uid = '—'
                    folder = '—'
                    action = 'Dati operazione non validi'
                    label = '—'
                cls = 'state-good' if r['state'] == 'Completato' else 'state-warn' if r['state'] == 'Da verificare' else 'state-muted'
                display319 = r['state']
                if r['id'] in absent323:
                    display319 = 'UID assente · storico'
                if r['state']=='Da verificare' and r['result']==_mg_context316.PREFLIGHT_V319:
                    display319 = 'Mai eseguita · riaccodata #'+str(recovery319[r['id']]) if r['id'] in recovery319 else 'Mai eseguita · da valutare'
                allowed449=[]
                if r['state'] in ('Completato','Annullato','Da verificare'):allowed449.append('unarchive-selected' if archived else 'archive-selected')
                if not archived and r['state']=='In attesa':allowed449.append('cancel-selected')
                if not archived and paused and r['state']=='Da verificare' and r['result']==_mg_context316.PREFLIGHT_V319 and r['id'] not in recovery319:allowed449.append('recover-selected')
                selection449='<input type="checkbox" form="ops449" name="item_'+str(r['id'])+'" value="1" data-actions="'+_mg_context316.e(' '.join(allowed449))+'" aria-label="Seleziona operazione '+str(r['id'])+'">' if nonce and allowed449 else '—'
                body += '<tr><td>'+selection449+'</td><td>' + _mg_context316.e(r['created']) + '<br><a href="/operations?' + _mg_context316.e(_mg_context316.urllib.parse.urlencode({'batch': r['batch']})) + '">' + _mg_context316.e(r['batch'][:8]) + '</a></td><td>' + _mg_context316.e(label) + ' · ' + _mg_context316.e(folder) + '<br>' + _mg_context316.e(action) + ' · UID ' + _mg_context316.e(uid) + '</td><td><span class="state ' + cls + '">' + _mg_context316.e(display319) + '</span></td><td>' + _mg_context316.e(r['result'] or '—') + '</td></tr>'
            body += '</tbody></table></div>'
        else:
            body += '<p class="empty-state">Nessuna operazione corrispondente.</p>'
        return _mg_context316.console_page('Operazioni multiple', 'Avanzamento, esiti e recupero delle operazioni per messaggio.', body + _mg_context316.pager('/operations', {'state': state, 'batch': batch, 'per_page': size, **({'archive':'1'} if archived else {})}, page_no, count, size) + '</section>', message)
    _mg_context316.operations_page = operations_page
    _mg_context316.FAST_ALLOWED = _mg_context316.contextvars.ContextVar('fast_allowed', default=False)
    _mg_context316.NO_SHARED_BAYES = _mg_context316.contextvars.ContextVar('no_shared_bayes', default=False)

    def fast_engine_mode():
        return '0'
    _mg_context316.fast_engine_mode = fast_engine_mode

    def fast_engine_enabled():
        return _mg_context316.fast_engine_mode() in ('1', '2')
    _mg_context316.fast_engine_enabled = fast_engine_enabled

    def cgroup_usage():
        try:
            rel = next((x[3:] for x in _mg_context316.Path('/proc/self/cgroup').read_text().splitlines() if x.startswith('0::')))
            root = _mg_context316.Path('/sys/fs/cgroup') / rel.lstrip('/')
            current_bytes = int((root / 'memory.current').read_text())
            limit = (root / 'memory.max').read_text().strip()
            return (current_bytes, int(limit) if limit != 'max' else None)
        except (OSError, ValueError, StopIteration):
            return (None, None)
    _mg_context316.cgroup_usage = cgroup_usage

    def cgroup_cpu():
        try:
            rel = next((x[3:] for x in _mg_context316.Path('/proc/self/cgroup').read_text().splitlines() if x.startswith('0::')))
            root = _mg_context316.Path('/sys/fs/cgroup') / rel.lstrip('/')
            quota, period = (root / 'cpu.max').read_text().split()
            stats = dict((line.split() for line in (root / 'cpu.stat').read_text().splitlines()))
            return ('senza quota locale' if quota == 'max' else f'{100 * int(quota) / int(period):.0f}% di un core', int(stats.get('nr_throttled', 0)), int(stats.get('throttled_usec', 0)) / 1000000.0)
        except (OSError, ValueError, ZeroDivisionError, StopIteration):
            return ('non rilevabile', None, None)
    _mg_context316.cgroup_cpu = cgroup_cpu

    def record_failure(c, aid, folder, validity, uid):
        c.execute("INSERT OR REPLACE INTO failed_messages VALUES(?,?,?,?,?,'Da riesaminare')", (aid, folder, validity, uid, int(_mg_context316.time.time())))
    _mg_context316.record_failure = record_failure

    @_mg_context316.serialized_account(lambda p, *args, **kwargs: p['account'], background=False)
    def retry_one(p):
        _mg_context316.manual_guard()
        aid = p['account']
        folder = p['folder']
        validity = p['validity']
        uid = p['uid']
        with _mg_context316.LOCK:
            with _mg_context316.db() as c:
                a = c.execute('SELECT * FROM accounts WHERE id=? AND rev=?', (aid, p['rev'])).fetchone()
                failed = c.execute('SELECT 1 FROM failed_messages WHERE account=? AND folder=? AND validity=? AND uid=?', (aid, folder, validity, uid)).fetchone()
            if not a or not failed:
                raise ValueError('Identità non più disponibile')
            with _mg_context316.mailbox(a) as client:
                _mg_context316.ok(client.select(_mg_context316.quote(folder), readonly=True))
                if _mg_context316.response_int(client, 'UIDVALIDITY') != validity:
                    raise ValueError('UIDVALIDITY cambiata')
                size = _mg_context316.message_size(client, uid, {})
                if size > _mg_context316.MAX_BYTES:
                    raise ValueError('Messaggio oltre limite analisi completa')
                parts = _mg_context316.ok(client.uid('FETCH', str(uid), f'(UID BODY.PEEK[]<0.{_mg_context316.MAX_BYTES + 1}>)'))
                _mg_context316.check_uid(parts, uid)
                chunks = [x[1] for x in parts if isinstance(x, tuple) and isinstance(x[1], bytes)]
                if len(chunks) != 1 or len(chunks[0]) != size:
                    raise ValueError('Messaggio incompleto')
                _mg_context316.manual_guard()
                score, details = _mg_context316.evaluate_message(chunks[0], dict(a, active=0))
                with _mg_context316.db() as c:
                    if _mg_context316.av_retry_needed(details, _mg_context316.professional_policy(c, aid)):
                        if folder == 'INBOX':
                            _mg_context316.defer_av(c, a, validity, uid)
                        return 'Antivirus non completato; riesame ancora pendente.'
                    pending_av = folder == 'INBOX' and c.execute('SELECT 1 FROM av_retry_v310 WHERE account=? AND validity=? AND uid=?', (aid, validity, uid)).fetchone()
                    if pending_av and a['active'] and (_mg_context316.av_mode() != 'off') and _mg_context316.current(c, a):
                        c.execute('UPDATE av_retry_v310 SET rev=?,next_try=0 WHERE account=? AND validity=? AND uid=?', (a['rev'], aid, validity, uid))
                        return 'Riesame in sola lettura riuscito; accodato al filtro automatico attivo.'
                    if folder == 'INBOX':
                        c.execute('DELETE FROM av_retry_v310 WHERE account=? AND validity=? AND uid=?', (aid, validity, uid))
                    c.execute('DELETE FROM failed_messages WHERE account=? AND folder=? AND validity=? AND uid=?', (aid, folder, validity, uid))
                    _mg_context316.event(c, aid, uid, score, 'Riesame errore · ' + folder + ' · sola lettura')
                    if folder == 'INBOX':
                        _mg_context316.remember_sample(c, aid, folder, validity, uid, score, chunks[0], 'INBOX', details)
                return 'Riesame completato; punteggio ' + str(score) + '; nessuno spostamento'
    _mg_context316.retry_one = retry_one

    def diagnostic_action(d):
        if _mg_context316.maintenance() or (_mg_context316.STATE / 'update-request.json').exists():
            raise ValueError('Aggiornamento in corso')
        action = _mg_context316.field(d, 'action', 20)
        if action == 'check-local-refs':
            aid=int(_mg_context316.field(d,'id',20))
            if not 1<=aid<=2**63-1:raise ValueError('Casella non valida')
            return _mg_context316.reference_sweep_v323(aid,True)
        if action == 'legacy-review-bulk':
            return _mg_context316.legacy_bulk_action_v321(d)
        if action == 'legacy-review':
            if d.get('confirm') != ['1']:
                raise ValueError('Conferma richiesta')
            ident=int(_mg_context316.field(d,'id',20))
            if not 1<=ident<=2**63-1:
                raise ValueError('Identita non valida')
            return _mg_context316.legacy_review_v320(ident,_mg_context316.field(d,'intent',64))
        if action == 'reconcile-move':
            if d.get('confirm') != ['1']:
                raise ValueError('Conferma richiesta')
            return _mg_context316.reconcile_move(int(_mg_context316.field(d, 'id', 20)), _mg_context316.field(d, 'intent', 64))
        if action == 'ack-learn':
            if d.get('confirm') != ['1']:
                raise ValueError('Conferma richiesta')
            aid = int(_mg_context316.field(d, 'id', 20))
            stamp = _mg_context316.field(d, 'intent', 64)
            with _mg_context316.LOCK, _mg_context316.db() as c:
                row = next((r for r in c.execute('SELECT li.* FROM learn_intent li WHERE li.account=? AND NOT EXISTS (SELECT 1 FROM professional_learn_uncertain u WHERE u.account=li.account AND u.fingerprint=li.fingerprint)', (aid,)) if _mg_context316.hmac.compare_digest(_mg_context316.intent_key(r), stamp)), None)
                if not row:
                    raise ValueError('Apprendimento cambiato: ricarica Diagnostica')
                c.execute('INSERT OR IGNORE INTO professional_learn_uncertain VALUES(?,?,?,?,?,?,?,?)', (*tuple(row), int(_mg_context316.time.time())))
                _mg_context316.admin_event(c, 'learn_uncertain_ack', aid)
                _mg_context316.event(c, aid, row['uid'], None, 'Apprendimento incerto archiviato: nessuna ripetizione')
            return 'Incertezza archiviata; il messaggio resta escluso da nuove operazioni Bayes. Nessun addestramento eseguito.'
        if action == 'ack-move':
            if d.get('confirm') != ['1']:
                raise ValueError('Conferma richiesta')
            aid = int(_mg_context316.field(d, 'id', 20))
            stamp = _mg_context316.field(d, 'intent', 64)
            with _mg_context316.LOCK, _mg_context316.db() as c:
                row = c.execute('SELECT * FROM move_intent WHERE account=?', (aid,)).fetchone()
                if not row or not _mg_context316.hmac.compare_digest(_mg_context316.intent_key(row), stamp):
                    raise ValueError('Esito cambiato: ricarica Diagnostica')
                if row['kind'] in ('trash-batch','restore-batch-gmail'):
                    if d.get('confirm_batch')!=['1']:
                        raise ValueError('Confermare la verifica di tutti i messaggi del lotto')
                    if c.execute("SELECT 1 FROM trash_batch_v436 b JOIN manual_tasks t ON t.id=b.task WHERE b.account=? AND t.state='In corso'",(aid,)).fetchone():
                        raise ValueError('Lotto ancora in corso')
                    c.execute("UPDATE manual_tasks SET state='Da verificare',result='Esito lotto archiviato manualmente; nessuna ripetizione automatica' WHERE id IN (SELECT task FROM trash_batch_v436 WHERE account=? AND stamp=?)",(aid,row['created']))
                    c.execute('DELETE FROM trash_batch_v436 WHERE account=? AND stamp=?',(aid,row['created']))
                    c.execute('DELETE FROM move_intent WHERE account=? AND created=?',(aid,row['created']))
                    c.execute("UPDATE accounts SET enabled=0,active=0,status='Lotto IMAP verificato manualmente; filtro in pausa' WHERE id=?",(aid,))
                    _mg_context316.admin_event(c,'trash_batch_manual_ack',aid)
                    return 'Lotto archiviato senza spostare o ripetere alcun messaggio.'
                c.execute('DELETE FROM move_intent WHERE account=?', (aid,))
                c.execute("UPDATE quarantine SET state='Esito verificato manualmente' WHERE account=? AND folder=? AND validity=? AND uid=? AND state='Esito da verificare'", (aid, row['folder'], row['validity'], row['uid']))
                next_row = c.execute("SELECT folder,validity,uid FROM quarantine WHERE account=? AND state='Esito da verificare' ORDER BY id LIMIT 1", (aid,)).fetchone()
                if next_row:
                    c.execute('INSERT INTO move_intent VALUES(?,?,?,?,?,?)', (aid, next_row['folder'], next_row['validity'], next_row['uid'], 'restore', _mg_context316.time.time_ns()))
                c.execute("UPDATE accounts SET enabled=0,active=0,rev=rev+1,status='Verifica manuale registrata; riprendere in simulazione' WHERE id=?", (aid,))
                _mg_context316.event(c, aid, row['uid'], None, 'Esito MOVE verificato manualmente; nessuna azione remota')
            return
        if action == 'retry':
            if d.get('confirm') != ['1']:
                raise ValueError('Conferma richiesta')
            page = _mg_context316.diagnostic_page_number(d)
            size = _mg_context316.page_size(None,d,'diagnostics') if d.get('per_page') else 20
            with _mg_context316.db() as c:
                rows = c.execute('SELECT f.*,a.rev FROM failed_messages f JOIN accounts a ON a.id=f.account ORDER BY f.created,f.account,f.folder,f.validity,f.uid LIMIT ? OFFSET ?', (size,(page - 1) * size)).fetchall()
            if d.get('selected') == ['1']:
                chosen = {k[5:] for k, v in d.items() if k.startswith('item_') and v == ['1']}
                rows = [r for r in rows if _mg_context316.retry_key(r) in chosen]
                if len(rows)!=len(chosen): raise ValueError('Selezione cambiata: ricarica Diagnostica')
            elif d.get('per_page'):
                raise ValueError('Seleziona gli errori da riesaminare')
            if len(rows)>20: raise ValueError('Massimo 20 errori per operazione')
            if not rows:
                raise ValueError('Nessun errore selezionato')
            _mg_context316.manual_enqueue('retry', [dict(account=r['account'], folder=r['folder'], validity=r['validity'], uid=r['uid'], rev=r['rev'], action='retry') for r in rows])
            return
        raise ValueError('Operazione non valida')
    _mg_context316.diagnostic_action = diagnostic_action

    def retry_key(r):
        return _mg_context316.hashlib.sha256(_mg_context316.json.dumps([r['account'], r['folder'], r['validity'], r['uid']], ensure_ascii=True, separators=(',', ':')).encode()).hexdigest()[:32]
    _mg_context316.retry_key = retry_key

    def diagnostic_page_number(q):
        n = q.get('page', ['1'])
        if len(n) != 1 or not _mg_context316.re.fullmatch('[1-9][0-9]{0,5}', n[0]):
            raise ValueError('Pagina non valida')
        return int(n[0])
    _mg_context316.diagnostic_page_number = diagnostic_page_number

    def intent_key(row):
        return _mg_context316.hmac.new(_mg_context316.CSRF.get().encode(), _mg_context316.json.dumps(list(row), separators=(',', ':')).encode(), _mg_context316.hashlib.sha256).hexdigest()
    _mg_context316.intent_key = intent_key

    # A bounded, read-only Advisor. No message bodies, identities or credentials
    # enter the report or the optional local model request.
    def advisor_snapshot_v440():
        with _mg_context316.db() as c:
            c.execute('BEGIN')
            def count(sql):return int(c.execute(sql).fetchone()[0])
            data={
                'accounts':count('SELECT COUNT(*) FROM accounts'),
                'enabled':count('SELECT COUNT(*) FROM accounts WHERE enabled=1'),
                'pending':count("SELECT COUNT(*) FROM manual_tasks WHERE state='In attesa'"),
                'running':count("SELECT COUNT(*) FROM manual_tasks WHERE state='In corso'"),
                'uncertain_tasks':count("SELECT COUNT(*) FROM manual_tasks WHERE state='Da verificare'"),
                'uncertain_moves':count('SELECT COUNT(*) FROM move_intent'),
                'uncertain_learning':count("SELECT COUNT(*) FROM learn_intent li WHERE NOT EXISTS(SELECT 1 FROM professional_learn_uncertain u WHERE u.account=li.account AND u.fingerprint=li.fingerprint AND u.acknowledged>0)"),
                'isolated_learning':count('SELECT COUNT(*) FROM professional_learn_uncertain WHERE acknowledged>0'),
                'review_batches':count("SELECT COUNT(*) FROM restore_batch_v318 WHERE phase='review'"),
                'failed_messages':count('SELECT COUNT(*) FROM failed_messages'),
                'feedback_ham':count("SELECT COUNT(*) FROM professional_feedback WHERE classification='ham'"),
                'feedback_spam':count("SELECT COUNT(*) FROM professional_feedback WHERE classification='spam'"),
                'protected_messages':count('SELECT COUNT(*) FROM professional_protected'),
                'learned_campaigns':count('SELECT COUNT(*) FROM campaign_v292'),
                'manual_paused':bool(_mg_context316.manual_paused(c))}
        data['ram_available_mib']=max(0,_mg_context316.available_kib()//1024)
        data['worker_healthy']=bool(_mg_context316.worker_is_healthy())
        data['maintenance']=bool(_mg_context316.maintenance())
        return data
    _mg_context316.advisor_snapshot_v440=advisor_snapshot_v440

    def advisor_findings_v440(d):
        out=[]
        def add(level,code,title,detail,link):
            out.append(dict(level=level,code=code,title=title,detail=detail,link=link))
        if not d['worker_healthy']:add('Alta','worker','Worker non risponde','Verificare il servizio e il registro: non riavviare alla cieca durante un MOVE.','/diagnostics')
        if d['uncertain_moves']:add('Alta','move','Spostamenti da riconciliare',str(d['uncertain_moves'])+' intenti. Il recupero automatico verifica la destinazione in sola lettura.','/diagnostics')
        if d['ram_available_mib']<256:add('Alta','ram','Memoria disponibile ridotta','Evitare il modello locale; non aumentare i worker.','/diagnostics')
        if d['uncertain_learning'] or d['review_batches']:add('Media','recovery','Recupero in attesa','Il recupero automatico isola Bayes incerti e libera i controller compatibili.','/diagnostics')
        if d['pending'] and d['manual_paused']:add('Media','pause','Coda manuale sospesa','Verificare la pausa prima di attendere ulteriori operazioni.','/operations')
        elif d['pending'] and not d['running']:add('Media','queue','Coda in attesa','Fotografia istantanea: controllare avanzamento e ritardi, non è prova di blocco.','/operations')
        if d['failed_messages']:add('Media','failed','Analisi da riesaminare',str(d['failed_messages'])+' messaggi nel registro errori.','/diagnostics')
        if d['uncertain_tasks'] or d['isolated_learning']:add('Info','history','Esiti storici conservati','Gli esiti incerti non sono automaticamente successi e non vanno ripetuti.','/operations')
        if not d['feedback_ham'] and not d['feedback_spam']:add('Info','feedback','Feedback classificazione non disponibile','Non ci sono ancora evidenze locali di correzioni registrate; non stimare la precisione del filtro.','/training')
        elif d['feedback_ham']:add('Info','feedback','Correzioni non spam registrate',str(d['feedback_ham'])+' evidenze ham. Non equivalgono a un conteggio certificato di falsi positivi; consultare le protezioni e le classificazioni precedenti.','/professional')
        if not out:add('Info','none','Nessuna anomalia nei controlli disponibili','Istantanea dei registri locali; non certifica il filtro, il provider o i falsi positivi.','/diagnostics')
        return out
    _mg_context316.advisor_findings_v440=advisor_findings_v440

    # 4.4.16: azioni già pronte per i risultati dell'Advisor. Solo operazioni già esistenti
    # nell'amministrazione; nessuna parte da sola, ognuna è un POST con CSRF avviato dal
    # pulsante. Durante una manutenzione non viene offerta nessuna azione.
    def advisor_actions_v4416(code,d):
        if d.get('maintenance'):return []
        pause=('/operations','pause','Sospendi la coda manuale','Riduce il carico mentre la memoria è scarsa. Puoi riprenderla in qualsiasi momento.',False)
        resume=('/operations','resume','Riprendi la coda manuale','Riavvia l’elaborazione delle operazioni in attesa.',False)
        recover=('/operations','recover-preflight','Avvia la verifica di recupero','Mette in coda la verifica in sola lettura degli esiti incerti. La coda resta in pausa.',True)
        quick=('/maintenance','quick-check','Esegui il controllo rapido del database','Controllo di integrità del registro locale. Non modifica dati.',False)
        pause_first=('/operations','pause','Sospendi la coda manuale','Necessario prima della verifica di recupero. Puoi riprenderla in qualsiasi momento.',False)
        # Il recupero richiede la coda in pausa e nessun blocco in corso (stesse regole del server).
        if d.get('manual_paused'):recovery=() if d.get('running') else (recover,)
        else:recovery=(pause_first,)
        table={'pause':(resume,),'move':recovery,'recovery':recovery,'failed':(quick,),'worker':(quick,),
               'ram':(() if d.get('manual_paused') else (pause,))}
        return [dict(path=a[0],action=a[1],label=a[2],detail=a[3],confirm=a[4]) for a in table.get(code,())]
    _mg_context316.advisor_actions_v4416=advisor_actions_v4416

    def advisor_action_forms_v4416(code,d):
        e=_mg_context316.e
        out=''
        for a in _mg_context316.advisor_actions_v4416(code,d):
            out+='<form method="post" action="'+e(a['path'])+'" class="advisor-ready">'+_mg_context316.csrf()+'<input type="hidden" name="action" value="'+e(a['action'])+'">'
            out+='<p><strong>Azione pronta:</strong> '+e(a['label'])+'. '+e(a['detail'])+'</p>'
            if a['confirm']:out+='<label><input type="checkbox" name="confirm" value="1" required> Confermo l’operazione.</label> '
            out+='<button type="submit">'+e(a['label'])+'</button></form>'
        return out
    _mg_context316.advisor_action_forms_v4416=advisor_action_forms_v4416

    def advisor_key_v440():
        # Only a systemd-provided opt-in credential; never read IPTM private files.
        import os,stat
        directory=os.environ.get('CREDENTIALS_DIRECTORY')
        if not directory:return ''
        try:
            fd=os.open(os.path.join(directory,'iptm-advisor-api'),os.O_RDONLY|os.O_NOFOLLOW|os.O_NONBLOCK)
        except FileNotFoundError:return ''
        try:
            st=os.fstat(fd)
            if not stat.S_ISREG(st.st_mode) or not 1<=st.st_size<=128:raise ValueError('Credenziale locale non valida')
            value=os.read(fd,129).decode('ascii').strip()
            if not _mg_context316.re.fullmatch('[a-f0-9]{64}',value):raise ValueError('Credenziale locale non valida')
            return value
        finally:os.close(fd)

    def advisor_http_v440(port,path,payload=None,key=''):
        import http.client
        # Fixed loopback, fixed protocol paths, no redirects/proxies/DNS.
        if port not in (8080,8000,11434) or path not in ('/v1/models','/api/tags','/v1/chat/completions','/api/chat'):raise ValueError('Endpoint locale non valido')
        timeout=3 if path in ('/v1/models','/api/tags') else 90
        con=http.client.HTTPConnection('127.0.0.1',port,timeout=timeout)
        try:
            con.connect()
            with _mg_context316.SocketDeadline(con.sock,timeout):
                headers={'Accept':'application/json','Connection':'close'}
                if key:headers['Authorization']='Bearer '+key
                body=None
                if payload is not None:
                    body=_mg_context316.json.dumps(payload,ensure_ascii=True).encode()
                    if len(body)>8192:raise ValueError('Richiesta troppo grande')
                    headers['Content-Type']='application/json'
                con.request('GET' if payload is None else 'POST',path,body,headers)
                response=con.getresponse()
                if response.status!=200:raise ValueError('Motore locale non disponibile o credenziale scaduta')
                raw=response.read(32769)
                if len(raw)>32768:raise ValueError('Risposta troppo grande')
                return _mg_context316.json.loads(raw)
        finally:con.close()
    _mg_context316.advisor_http_v440=advisor_http_v440

    _mg_context316.ADVISOR_LOCK_V440=_mg_context316.threading.Lock()
    _mg_context316.ADVISOR_RESULT_V440={'state':'idle'}
    _mg_context316.MODEL_LIST_V447={}
    def model_name_v447(name):
        return isinstance(name,str) and bool(_mg_context316.re.fullmatch('[A-Za-z0-9_.:/-]{1,100}',name)) and not any(x in name.lower() for x in ('cloud','://','..')) and not name.startswith('/')
    def model_list_v447(backend,key=''):
        if backend not in ('ollama','compatible','iptm'):raise ValueError('Motore non valido')
        port={'ollama':11434,'compatible':8000,'iptm':8080}[backend]
        d=_mg_context316.advisor_http_v440(port,'/api/tags' if backend=='ollama' else '/v1/models',key=key)
        if not isinstance(d,dict):raise ValueError('Inventario modelli non valido')
        rows=d.get('models' if backend=='ollama' else 'data')
        if not isinstance(rows,list) or len(rows)>256:raise ValueError('Inventario modelli non valido')
        models=set()
        for row in rows:
            if not isinstance(row,dict):continue
            name=row.get('name',row.get('model')) if backend=='ollama' else row.get('id')
            if model_name_v447(name) and not row.get('remote_host') and not row.get('remote_model'):models.add(name)
        return sorted(models)[:32]
    _mg_context316.model_list_v447=model_list_v447
    def discover_models_v447(d):
        if set(d)!={'csrf','action','backend'} or d.get('action')!=['discover-models']:raise ValueError('Azione non valida')
        backend=_mg_context316.field(d,'backend',20)
        if backend not in ('ollama','compatible'):raise ValueError('Motore non valido')
        if _mg_context316.maintenance():raise ValueError('Manutenzione in corso')
        if not _mg_context316.ADVISOR_LOCK_V440.acquire(False):raise ValueError('Seconda opinione in corso')
        try:
            _mg_context316.MODEL_LIST_V447.pop(backend,None)
            names=_mg_context316.model_list_v447(backend)
            _mg_context316.MODEL_LIST_V447[backend]=(int(_mg_context316.time.time()),tuple(names))
            return str(len(names))+' modelli locali rilevati. Nessun modello avviato.' if names else 'Nessun modello locale disponibile. Genietto continua a funzionare.'
        finally:_mg_context316.ADVISOR_LOCK_V440.release()
    _mg_context316.discover_models_v447=discover_models_v447

    def advisor_infer_v440(backend,model,data):
        try:
            if _mg_context316.maintenance() or _mg_context316.available_kib()<256*1024:raise ValueError('Risorse insufficienti')
            key=advisor_key_v440() if backend=='iptm' else ''
            if backend=='iptm' and not key:raise ValueError('Collegamento IPTM non autorizzato')
            port={'iptm':8080,'compatible':8000,'ollama':11434}[backend]
            names=_mg_context316.model_list_v447(backend,key)
            if not model:
                if len(names)!=1:raise ValueError('Rilevare e selezionare un modello locale')
                model=names[0]
            if model not in names:raise ValueError('Modello non presente sul server locale')
            messages=[{'role':'system','content':'Sei un consulente diagnostico. Rispondi in italiano, massimo tre consigli prudenti. Non inventare dati, non proporre comandi distruttivi o azioni automatiche. Distingui osservazioni da ipotesi.'},{'role':'user','content':'Indicatori aggregati MailGuard: '+_mg_context316.json.dumps(data,sort_keys=True)}]
            if backend=='ollama':
                result=_mg_context316.advisor_http_v440(port,'/api/chat',{'model':model,'messages':messages,'stream':False,'keep_alive':0,'options':{'num_ctx':1024,'num_predict':128,'num_thread':1,'temperature':0.1}})
                answer=result['message']['content']
            else:
                result=_mg_context316.advisor_http_v440(port,'/v1/chat/completions',{'model':model,'messages':messages,'stream':False,'max_tokens':128,'temperature':0.1},key)
                answer=result['choices'][0]['message']['content']
            if not isinstance(answer,str) or not answer.strip():raise ValueError('Risposta non valida')
            _mg_context316.ADVISOR_RESULT_V440={'state':'done','answer':answer[:4000],'at':int(_mg_context316.time.time())}
        except Exception:
            _mg_context316.ADVISOR_RESULT_V440={'state':'error','answer':'Seconda opinione non disponibile. Controllare motore, credenziale, modello e RAM. Il filtro rimane operativo.'}
        finally:_mg_context316.ADVISOR_LOCK_V440.release()

    def advisor_start_v440(d):
        backend=_mg_context316.field(d,'backend',20)
        model=_mg_context316.field(d,'model',100,False)
        if backend not in ('iptm','compatible','ollama') or d.get('confirm')!=['1']:raise ValueError('Conferma richiesta')
        if model and not model_name_v447(model):raise ValueError('Modello locale non valido')
        _mg_context316.manual_guard()
        # Alternative loopback services may load a model: use IPTM admission
        # thresholds, and never invoke them automatically.
        if _mg_context316.available_kib()<(256 if backend=='iptm' else 768)*1024:raise ValueError('RAM insufficiente per seconda opinione')
        if backend=='iptm' and not advisor_key_v440():raise ValueError('Collegamento IPTM non autorizzato')
        if not _mg_context316.ADVISOR_LOCK_V440.acquire(False):raise ValueError('Seconda opinione in corso')
        try:
            data=_mg_context316.advisor_snapshot_v440()
            if data['pending'] or data['running'] or data['maintenance']:raise ValueError('Completare prima la coda manuale')
            _mg_context316.ADVISOR_RESULT_V440={'state':'running'}
            _mg_context316.threading.Thread(target=advisor_infer_v440,args=(backend,model,data),daemon=True,name='mg-advisor-local').start()
        except BaseException:
            _mg_context316.ADVISOR_LOCK_V440.release()
            raise
    _mg_context316.advisor_start_v440=advisor_start_v440

    # One-click protection: the native scoring mode changes only from observe
    # to the existing deterministic adaptive mode. Explicit off and institutional
    # accounts remain unchanged. No account rev or manual authorization changes.
    def ai_protection_v441(c=None):
        if c is None:
            with _mg_context316.db() as conn:return _mg_context316.ai_protection_v441(conn)
        row=c.execute("SELECT value FROM engine_settings WHERE key='ai_protection_v441'").fetchone()
        try:return max(0,int(row[0])) if row else 0
        except (ValueError,TypeError):return 0
    _mg_context316.ai_protection_v441=ai_protection_v441

    def advisor_auto_result_v441():
        import stat,os
        path=_mg_context316.UPDATE_ROOT/'advisor-result-v441.json'
        try:
            fd=os.open(path,os.O_RDONLY|os.O_NOFOLLOW|os.O_NONBLOCK)
            try:
                st=os.fstat(fd)
                if not stat.S_ISREG(st.st_mode) or st.st_uid!=0 or st.st_nlink!=1 or st.st_mode&0o022 or not 1<=st.st_size<=8192:return {}
                raw=os.read(fd,8193)
                if len(raw)>8192:return {}
                d=_mg_context316.json.loads(raw)
                if not isinstance(d,dict) or d.get('state') not in ('ready','native','error','busy') or type(d.get('created')) is not int:return {}
                if not isinstance(d.get('answer',''),str) or len(d.get('answer',''))>4000:return {}
                return d
            finally:os.close(fd)
        except (OSError,ValueError,TypeError):return {}
    _mg_context316.advisor_auto_result_v441=advisor_auto_result_v441

    def advisor_tick_v441():
        if _mg_context316.maintenance() or (_mg_context316.STATE/'update-request.json').exists():return False
        with _mg_context316.AUTH_LOCK:
            with _mg_context316.db() as c:
                enabled=_mg_context316.ai_protection_v441(c)
                row=c.execute("SELECT value FROM engine_settings WHERE key='ai_protection_last_v441'").fetchone()
                last=int(row[0]) if row else 0
            now=int(_mg_context316.time.time())
            if not enabled or (last and now-last<900):return False
            target=_mg_context316.STATE/'advisor-request-v441.json'
            if target.exists() or target.is_symlink():return False
            data=_mg_context316.advisor_snapshot_v440()
            if data['maintenance'] or data['pending'] or data['running'] or not data['worker_healthy'] or data['ram_available_mib']<256:return False
            request={'created':now,'start':last==0,'data':data}
            fd,name=_mg_context316.tempfile.mkstemp(prefix='.advisor441-',dir=_mg_context316.STATE)
            try:
                with _mg_context316.os.fdopen(fd,'w') as f:
                    _mg_context316.json.dump(request,f,separators=(',',':'));f.flush();_mg_context316.os.fsync(f.fileno())
                _mg_context316.os.replace(name,target)
                with _mg_context316.db() as c:
                    c.execute("INSERT OR REPLACE INTO engine_settings VALUES('ai_protection_last_v441',?)",(str(now),))
                return True
            finally:
                with _mg_context316.contextlib.suppress(FileNotFoundError):_mg_context316.os.unlink(name)
    _mg_context316.advisor_tick_v441=advisor_tick_v441

    def ai_protection_toggle_v441(d):
        if set(d)!={'csrf','action'} or d.get('action') not in (['enable-ai'],['disable-ai']):raise ValueError('Azione non valida')
        enabled=d['action']==['enable-ai']
        if _mg_context316.maintenance() or (_mg_context316.STATE/'update-request.json').exists():raise ValueError('Aggiornamento in corso')
        with _mg_context316.AUTH_LOCK:
            with _mg_context316.db() as c:
                c.execute('BEGIN IMMEDIATE')
                if _mg_context316.maintenance() or (_mg_context316.STATE/'update-request.json').exists():raise ValueError('Aggiornamento in corso')
                old=_mg_context316.ai_protection_v441(c)
                if bool(old)!=enabled:
                    c.execute("INSERT OR REPLACE INTO engine_settings VALUES('ai_protection_v441',?)",(str(int(_mg_context316.time.time()) if enabled else 0),))
                    c.execute("INSERT OR REPLACE INTO engine_settings VALUES('ai_protection_last_v441','0')")
                    if not enabled:c.execute("INSERT OR REPLACE INTO engine_settings VALUES('ai_autonomous_v442','0')")
                    c.execute("UPDATE engine_settings SET value=CAST(CAST(value AS INTEGER)+1 AS TEXT) WHERE key='score_epoch_v290'")
                    c.execute('DELETE FROM score_cache_v290')
                    _mg_context316.admin_event(c,'ai_protection_enabled' if enabled else 'ai_protection_disabled')
            if not enabled:
                with _mg_context316.contextlib.suppress(FileNotFoundError):(_mg_context316.STATE/'advisor-request-v441.json').unlink()
        with _mg_context316.SCORE_CACHE_LOCK:_mg_context316.SCORE_CACHE.clear()
        _mg_context316.WAKE.set()
        return 'Protezione intelligente abilitata. Il motore nativo opera dalle prossime analisi; la seconda opinione IPTM si collega automaticamente quando possibile.' if enabled else 'Protezione intelligente disabilitata. Le politiche esplicite delle caselle e Rspamd restano invariati.'
    _mg_context316.ai_protection_toggle_v441=ai_protection_toggle_v441

    def ai_autonomous_v442(c=None):
        if c is None:
            with _mg_context316.db() as conn:return _mg_context316.ai_autonomous_v442(conn)
        row=c.execute("SELECT value FROM engine_settings WHERE key='ai_autonomous_v442'").fetchone()
        return bool(row and row[0]=='1' and _mg_context316.ai_protection_v441(c))
    _mg_context316.ai_autonomous_v442=ai_autonomous_v442

    def ai_autonomous_toggle_v442(d):
        if set(d)!={'csrf','action'} or d.get('action') not in (['enable-auto-ai'],['disable-auto-ai']):raise ValueError('Azione non valida')
        enabled=d['action']==['enable-auto-ai']
        if _mg_context316.maintenance() or (_mg_context316.STATE/'update-request.json').exists():raise ValueError('Aggiornamento in corso')
        with _mg_context316.AUTH_LOCK,_mg_context316.db() as c:
            c.execute('BEGIN IMMEDIATE')
            if _mg_context316.maintenance() or (_mg_context316.STATE/'update-request.json').exists():raise ValueError('Aggiornamento in corso')
            if enabled and not _mg_context316.ai_protection_v441(c):
                c.execute("INSERT OR REPLACE INTO engine_settings VALUES('ai_protection_v441',?)",(str(int(_mg_context316.time.time())),))
                c.execute("INSERT OR REPLACE INTO engine_settings VALUES('ai_protection_last_v441','0')")
            c.execute("INSERT OR REPLACE INTO engine_settings VALUES('ai_autonomous_v442',?)",('1' if enabled else '0',))
            c.execute("UPDATE engine_settings SET value=CAST(CAST(value AS INTEGER)+1 AS TEXT) WHERE key='score_epoch_v290'")
            c.execute('DELETE FROM score_cache_v290')
            _mg_context316.admin_event(c,'ai_autonomous_enabled' if enabled else 'ai_autonomous_disabled')
        with _mg_context316.SCORE_CACHE_LOCK:_mg_context316.SCORE_CACHE.clear()
        _mg_context316.WAKE.set()
        return 'Spostamento AI abilitato sulle caselle attive compatibili. Il modello si astiene finché gli esempi non sono sufficienti.' if enabled else 'Spostamento AI disabilitato. Rspamd e politiche ordinarie restano operativi.'
    _mg_context316.ai_autonomous_toggle_v442=ai_autonomous_toggle_v442

    def learning_rows_v447(c,aid=None):
        """Read-only aggregate evidence, no IMAP, messages or model calls."""
        now=int(_mg_context316.time.time());cutoff=now-_mg_context316.CAMPAIGN_TTL
        rows=[]
        accounts=c.execute('SELECT * FROM accounts'+(' WHERE id=?' if aid is not None else '')+' ORDER BY id',(() if aid is None else (aid,))).fetchall()
        for a in accounts:
            item=dict(id=a['id'],revision=a['rev'],label=a['label'],folder=a['folder'],enabled=bool(a['enabled']),active=bool(a['active']),ham=0,spam=0,conflicts=0,known=False,restricted=bool(_mg_context316.restricted_account_snapshot(c,a)),identity=None,previous=None)
            if not item['restricted']:
                try:identity=_mg_context316.campaign_identity(a)
                except (OSError,ValueError,TypeError):identity=None
                if identity:
                    item['identity']=identity;item['known']=True
                    counts=dict(c.execute("SELECT classification,COUNT(DISTINCT sketch) FROM campaign_v292 WHERE account=? AND identity=? AND created BETWEEN ? AND ? GROUP BY classification",(a['id'],identity,cutoff,now)))
                    item.update(ham=counts.get('ham',0),spam=counts.get('spam',0))
                    item['conflicts']=c.execute("SELECT COUNT(*) FROM (SELECT sketch FROM campaign_v292 WHERE account=? AND identity=? AND created BETWEEN ? AND ? GROUP BY sketch HAVING COUNT(DISTINCT classification)>1)",(a['id'],identity,cutoff,now)).fetchone()[0]
                    before=c.execute("SELECT day,ham,spam FROM learning_history_v447 WHERE account=? AND identity=? AND day<? AND day>=? ORDER BY day DESC LIMIT 1",(a['id'],identity,now//86400,now//86400-29)).fetchone()
                    if before:item['previous']=dict(before)
            item['compatible']=_mg_context316.local_policy(c,a['id'])['mode'] in ('observe','adaptive')
            # The same domain guard used before MOVE, plus deferred restore.
            # Preserve the read snapshot, including unresolved learning and
            # quarantine entries even if no move_intent remains.
            item['blocked']=bool(_mg_context316.move_blocked(c,a['id']) or c.execute('SELECT 1 FROM restore_batch_v318 WHERE account=?',(a['id'],)).fetchone() or c.execute('SELECT 1 FROM restore_resume_v446 WHERE account=?',(a['id'],)).fetchone())
            item['budget']=_mg_context316.ai_move_capacity_v443(c,a['id']) if not item['restricted'] else 0
            rows.append(item)
        return rows
    _mg_context316.learning_rows_v447=learning_rows_v447

    def learning_checkpoint_v447():
        # One bounded snapshot per UTC day while native protection is enabled.
        # Neither the classifier nor training data is changed.
        if _mg_context316.maintenance() or (_mg_context316.STATE/'update-request.json').exists():return False
        day=int(_mg_context316.time.time())//86400
        with _mg_context316.db() as c:
            if not _mg_context316.ai_protection_v441(c):return False
            last=c.execute("SELECT value FROM engine_settings WHERE key='learning_day_v447'").fetchone()
            if last and last[0]==str(day):return False
            c.execute('BEGIN IMMEDIATE')
            if not _mg_context316.ai_protection_v441(c):return False
            last=c.execute("SELECT value FROM engine_settings WHERE key='learning_day_v447'").fetchone()
            if last and last[0]==str(day):return False
            for r in learning_rows_v447(c):
                if r['known'] and not r['restricted']:
                    c.execute('INSERT OR REPLACE INTO learning_history_v447 VALUES(?,?,?,?,?)',(r['id'],r['identity'],day,r['ham'],r['spam']))
            c.execute('DELETE FROM learning_history_v447 WHERE day<? OR day>?',(day-29,day))
            c.execute("INSERT OR REPLACE INTO engine_settings VALUES('learning_day_v447',?)",(str(day),))
            return True
    _mg_context316.learning_checkpoint_v447=learning_checkpoint_v447

    def learning_guidance_v447(r):
        if r['restricted']:return 'Casella esclusa','Nessun addestramento sul motore condiviso.'
        if not r['known']:return 'Dati non disponibili','Verificare la diagnostica; non stimare la qualità.'
        if r['blocked']:return 'Recupero in corso','Attendere la riconciliazione; non ripetere operazioni incerte.'
        if not r['compatible']:return 'Politica non compatibile','Verificare le politiche della casella.'
        if r['conflicts']:return 'Esempi discordanti','Controllare le classificazioni manuali. Il veto non spam resta valido.'
        if r['ham']<10 or r['spam']<10:return 'Raccolta esempi','Servono ancora '+str(max(0,10-r['ham']))+' esempi non spam e '+str(max(0,10-r['spam']))+' spam distinti.'
        if not r['enabled']:return 'Evidenze minime raggiunte','Casella in pausa: nessuna riattivazione automatica.'
        if not r['active']:return 'Verifica in simulazione','Controllare sospetti e falsi positivi prima di attivare il filtro.'
        return 'Evidenze minime raggiunte','Continuare a correggere i falsi positivi; ogni decisione richiede riscontri indipendenti.'
    def learning_summary_v447(aid=None):
        e=_mg_context316.e
        with _mg_context316.db() as c:
            c.execute('BEGIN')
            rows=learning_rows_v447(c,aid)
        body='<section><h2>Percorso di apprendimento nativo</h2><p>1. Conferma esempi reali. 2. Controlla la copertura. 3. Verifica in simulazione. 4. Autorizza lo spostamento solo se opportuno. Non serve un modello generativo.</p>'
        # Reuse the already collected rows. No new SQL or broker/model calls.
        try:
            from .genietto_core.mailguard_panel import page_key, render_review
            review_key=page_key() if rows else None
        except (ImportError, OSError):
            review_key=None
        for r in rows:
            state,detail=learning_guidance_v447(r)
            body+='<article><h3>'+e(r['label'])+' · '+e(state)+'</h3><p>'+e(detail)+'</p>'
            if r['known'] and not r['restricted']:
                for key,label in (('spam','Spam'),('ham','Non spam')):
                    body+='<p>'+label+': '+str(r[key])+' distinti <progress aria-label="'+label+' · '+e(r['label'])+'" max="10" value="'+str(min(10,r[key]))+'">'+str(min(10,r[key]))+'/10</progress></p>'
                if r['previous']:
                    p=r['previous'];body+='<p>Rispetto alla rilevazione del '+e(_mg_context316.time.strftime('%d/%m/%Y',_mg_context316.time.gmtime(p['day']*86400)))+' UTC: spam '+format(r['spam']-p['spam'],'+d')+', non spam '+format(r['ham']-p['ham'],'+d')+'.</p>'
                else:body+='<p>Confronto storico non ancora disponibile.</p>'
                body+='<p>Firme identiche con etichette discordanti: '+str(r['conflicts'])+' · Tentativi AI aggiuntivi residui oggi: '+str(r['budget'])+'.</p>'
                url=_mg_context316.urllib.parse.urlencode({'id':r['id'],'folder':r['folder']})
                body+='<p><a class="btn" href="/training?'+e(url)+'">Apri Spam del provider</a> <a class="btn secondary" href="/training?id='+str(r['id'])+'&amp;folder=INBOX">Apri INBOX</a> <a href="/operations">Esiti della coda</a></p>'
            if review_key is not None:
                body+=render_review(r, review_key, e)
            else:
                body+='<p>Genietto condiviso non disponibile; protezione ordinaria invariata.</p>'
            body+='</article>'
        if not rows:body+='<p>Aggiungi una casella per iniziare.</p>'
        return body+'<p>Le firme sono valide 90 giorni; i confronti aggregati vengono conservati per 30 giorni. La copertura non è una misura di precisione, né un’autorizzazione allo spostamento. Nessun contenuto viene inviato al broker.</p></section>'
    _mg_context316.learning_summary_v447=learning_summary_v447

    def ai_learning_panel_v442():
        active=_mg_context316.ai_autonomous_v442()
        e=_mg_context316.e
        body='<section><h2>Addestramento AI e spostamento autonomo</h2><p><strong>'+('Attivo' if active else 'Disattivato')+'</strong>. Usa gli esempi spam/non spam confermati dagli utenti; nessun auto-addestramento sulle proprie decisioni. Solo INBOX delle caselle con filtro attivo, mai eliminazione definitiva. Limite di sicurezza: 25 tentativi AI aggiuntivi per casella al giorno UTC; il filtro ordinario non è limitato. In simulazione mostra i candidati senza spostarli.</p>'
        body+='<form method="post" action="/advisor">'+_mg_context316.csrf()+'<button name="action" value="'+('disable-auto-ai' if active else 'enable-auto-ai')+'">'+('Disabilita spostamento autonomo AI' if active else 'Abilita spostamento autonomo AI')+'</button></form><p><a href="/training">Addestra spam e non spam</a> · <a href="/quarantine">Correggi e ripristina falsi positivi</a></p>'
        return body+'<p>Il motore nativo richiede almeno tre esempi spam simili, nessun esempio non spam vicino e riscontri Rspamd. In caso di dubbio resta valida la politica ordinaria.</p></section>'+_mg_context316.learning_summary_v447()
    _mg_context316.ai_learning_panel_v442=ai_learning_panel_v442

    def ai_protection_panel_v441():
        enabled=_mg_context316.ai_protection_v441()
        result=_mg_context316.advisor_auto_result_v441() if enabled else {}
        if result.get('created',0)<enabled:result={}
        state={'ready':'Seconda opinione locale ricevuta','native':'Motore nativo · IPTM non disponibile','busy':'Motore nativo · IPTM occupato','error':'Motore nativo · collegamento temporaneamente non disponibile'}.get(result.get('state'),'Motore nativo · collegamento automatico in attesa')
        body='<section><h2>Protezione AI</h2><p><strong>'+('Attiva' if enabled else 'Disattivata')+'</strong> · '+(_mg_context316.e(state) if enabled else 'Rspamd e politiche correnti rimangono attivi')+'</p><p>Analisi nativa rafforzata dalle prossime email compatibili; seconda opinione locale periodica sui soli contatori. Nessun testo delle email inviato. Non riattiva caselle sospese. La modalità autonoma addestrata è configurabile separatamente.</p>'
        body+='<form method="post" action="/advisor">'+_mg_context316.csrf()+'<button name="action" value="'+('disable-ai' if enabled else 'enable-ai')+'">'+('Disabilita protezione AI' if enabled else 'Abilita protezione AI')+'</button></form>'
        if enabled and result.get('answer'):body+='<p>'+_mg_context316.e(result['answer'])+'</p>'
        return body+'<p><a href="/advisor">Dettagli analisi intelligente</a></p></section>'
    _mg_context316.ai_protection_panel_v441=ai_protection_panel_v441

    def advisor_page_v440(message=''):
        d=_mg_context316.advisor_snapshot_v440()
        findings=_mg_context316.advisor_findings_v440(d)
        e=_mg_context316.e
        body=_mg_context316.ai_protection_panel_v441()+_mg_context316.ai_learning_panel_v442()+'<section><h2>Analisi nativa</h2><p>Fotografia dei registri locali. Nessun download IMAP, nessuna IA necessaria, nessuna modifica automatica.</p><div class="status-strip">'
        for key,label in (('accounts','Caselle'),('pending','In attesa'),('uncertain_moves','MOVE incerti'),('uncertain_learning','Bayes incerti'),('ram_available_mib','RAM disponibile MiB'),('feedback_ham','Feedback non spam'),('feedback_spam','Feedback spam'),('protected_messages','Messaggi protetti'),('learned_campaigns','Campagne registrate')):
            body+='<p><strong>'+e(d[key])+'</strong> '+e(label)+'</p>'
        body+='</div></section><section><h2>Risultati e proposte</h2><p>Dove esiste un’operazione già pronta la trovi sotto il risultato. Non parte da sola: si avvia solo premendo il pulsante.</p>'
        for f in findings:body+='<article><h3>'+e(f['level'])+' · '+e(f['title'])+'</h3><p>'+e(f['detail'])+'</p><p><a href="'+e(f['link'])+'">Apri sezione</a></p>'+_mg_context316.advisor_action_forms_v4416(f['code'],d)+'</article>'
        body+='</section><details><summary>Motori alternativi (facoltativi)</summary><section><h2>Seconda opinione su altro server locale</h2><p>IPTM viene collegato automaticamente con il pulsante Protezione AI. Queste opzioni sono riservate a server locali già in esecuzione.</p>'
        result=dict(_mg_context316.ADVISOR_RESULT_V440)
        if result['state']=='running':body+='<p>Seconda opinione in corso. <a href="/advisor">Aggiorna risultato</a></p>'
        elif result.get('answer'):body+='<p>'+e(result['answer'])+'</p>'
        body+='<p>Solo server già avviati sullo stesso host (loopback). Non inserire URL o scaricare modelli da qui. Usa esclusivamente un server fidato e configurato per inferenza locale: non possiamo verificare eventuali inoltri del server.</p>'
        for backend,label in (('ollama','Ollama locale · 11434'),('compatible','Server compatibile OpenAI · 8000')):
            saved=_mg_context316.MODEL_LIST_V447.get(backend)
            names=saved[1] if saved and 0<=int(_mg_context316.time.time())-saved[0]<=300 else ()
            body+='<article><h3>'+label+'</h3><form method="post" action="/advisor">'+_mg_context316.csrf()+'<input type="hidden" name="backend" value="'+backend+'"><button name="action" value="discover-models">Rileva modelli · '+label+'</button></form>'
            if names:
                body+='<form method="post" action="/advisor">'+_mg_context316.csrf()+'<input type="hidden" name="backend" value="'+backend+'"><label>Modello<select name="model" required>'+''.join('<option value="'+e(n)+'">'+e(n)+'</option>' for n in names)+'</select></label><label><input type="checkbox" name="confirm" value="1" required> Autorizzo la sola analisi degli indicatori aggregati</label><button'+(' disabled' if result['state']=='running' else '')+'>Richiedi seconda opinione</button></form>'
            else:body+='<p>Nessun inventario recente. Premi Rileva modelli. Non necessario per Genietto nativo.</p>'
            body+='</article>'
        body+='</section></details>'

        return _mg_context316.console_page('Analisi intelligente','Motore nativo e seconda opinione locale',body,message)
    _mg_context316.advisor_page_v440=advisor_page_v440

    def diagnostics_page(live=False, page=1, message='', query=None, session=None):
        size = _mg_context316.page_size(session, query or {}, 'diagnostics')
        used, limit = _mg_context316.cgroup_usage()
        quota, throttled, throttle_seconds = _mg_context316.cgroup_cpu()
        with _mg_context316.db() as c:
            rows = c.execute('SELECT f.*,a.label FROM failed_messages f JOIN accounts a ON a.id=f.account ORDER BY f.created,f.account,f.folder,f.validity,f.uid LIMIT ? OFFSET ?', (size,(page - 1) * size)).fetchall()
            total = c.execute('SELECT count(*) FROM failed_messages').fetchone()[0]
            accounts = c.execute('SELECT a.label,a.status,a.enabled,a.active,r.failures,r.next_try FROM accounts a LEFT JOIN account_retry r ON r.account=a.id AND r.rev=a.rev ORDER BY a.id').fetchall()
            restricted = c.execute('SELECT count(*) FROM institutional_accounts').fetchone()[0]
            intents = c.execute('SELECT * FROM move_intent ORDER BY account').fetchall()
            evidence_accounts = {r[0] for r in c.execute('SELECT account FROM professional_move_evidence')}
            uncertain_learn = c.execute('SELECT li.* FROM learn_intent li WHERE NOT EXISTS (SELECT 1 FROM professional_learn_uncertain u WHERE u.account=li.account AND u.fingerprint=li.fingerprint) ORDER BY li.created LIMIT 50').fetchall()
            archived_learn = c.execute('SELECT COUNT(*) FROM professional_learn_uncertain').fetchone()[0]
            learn_total = c.execute('SELECT count(*) FROM learn_intent li WHERE NOT EXISTS (SELECT 1 FROM professional_learn_uncertain u WHERE u.account=li.account AND u.fingerprint=li.fingerprint)').fetchone()[0]
            cached = c.execute('SELECT count(*) FROM score_cache_v290 WHERE expires>?', (int(_mg_context316.time.time()),)).fetchone()[0]
            sync_jobs = c.execute('SELECT COUNT(*) FROM junk_sync_v290').fetchone()[0]
            campaigns = c.execute('SELECT COUNT(*) FROM campaign_v292 WHERE created>=?', (int(_mg_context316.time.time()) - _mg_context316.CAMPAIGN_TTL,)).fetchone()[0]
        body = _mg_context316.performance_panel() + '<section><h2>Stato risorse</h2><p>Quota CPU del servizio controllata da systemd. Il pannello non modifica direttamente i privilegi di sistema.</p><p>RAM disponibile: ' + _mg_context316.e(_mg_context316.available_kib() // 1024) + ' MiB. Cgroup: ' + _mg_context316.e(f'{used // 1024 ** 2} MiB / ' + (str(limit // 1024 ** 2) + ' MiB' if limit is not None else 'nessuna quota locale') if used is not None else 'non rilevabile') + '.</p><p>Quota CPU: ' + _mg_context316.e(quota) + ' · periodi limitati: ' + _mg_context316.e(throttled if throttled is not None else '—') + ' · tempo cumulativo di throttling: ' + _mg_context316.e(f'{throttle_seconds:.1f} s' if throttle_seconds is not None else '—') + '.</p><p><a class="btn" href="/diagnostics' + ('' if live else '?live=1') + '">' + ('Ferma aggiornamento automatico' if live else 'Aggiornamento automatico (15 s)') + '</a></p>'
        body += '<p>Configurazione fissa: 2 worker di scansione, 2 slot IDLE, lotti fino a 24 UID, cache in memoria di 128 voci. Prefetch soggetto ai limiti di dimensione e sicurezza preesistenti. Solo protezione di emergenza RAM a 128 MiB; nessuna regolazione automatica da CPU, swap, PSI o I/O.</p>'
        body += '<h3>Recovery automatico connessioni</h3><p>Ripresa dalla posizione salvata; nessun cambio DNS o credenziali, nessuna ripetizione di MOVE incerti. I retry usano attese progressive. I conteggi precedenti restano disponibili.</p>'
        for a in accounts:
            body += '<p><strong>' + _mg_context316.e(a['label']) + '</strong> · ' + _mg_context316.e(a['status']) + (' · prossimo tentativo tra ' + _mg_context316.e(max(0, a['next_try'] - int(_mg_context316.time.time()))) + ' s' if a['enabled'] and a['next_try'] is not None else '') + '</p>'
        body += '</section><section><h2>Operazioni da verificare</h2><p>Gli spostamenti incerti non vengono ripetuti. Controlla il client di posta prima di confermare. La conferma non sposta messaggi e lascia la casella in pausa.</p>'
        if not intents:
            body += '<p>Nessuno spostamento incerto registrato.</p>'
        for r in intents:
            body += '<p>Casella ' + _mg_context316.e(r['account']) + ' · ' + _mg_context316.e(r['folder']) + ' · UID ' + _mg_context316.e(r['uid']) + ' / validità ' + _mg_context316.e(r['validity']) + '</p>'
            if not live:
                hidden = _mg_context316.csrf() + '<input type="hidden" name="id" value="' + _mg_context316.e(r['account']) + '"><input type="hidden" name="intent" value="' + _mg_context316.intent_key(r) + '">'
                if r['kind'] in ('trash-batch','restore-batch-gmail'):
                    with _mg_context316.db() as c:
                        batch_rows=c.execute('SELECT uid FROM trash_batch_v436 WHERE account=? AND stamp=? ORDER BY uid',(r['account'],r['created'])).fetchall()
                    body += '<p>Lotto IMAP Gmail: '+str(len(batch_rows))+' esiti da verificare. UID: '+_mg_context316.e(', '.join(str(x[0]) for x in batch_rows))+'</p>'
                if r['account'] in evidence_accounts or r['kind'] in ('trash-batch','restore-batch-gmail'):
                    body += '<form method="post" action="/diagnostics">' + hidden + '<label><input type="checkbox" name="confirm" value="1" required> Verifica sorgente e destinazione in sola lettura</label>' + _mg_context316.btn('reconcile-move', 'Verifica esito tramite IMAP') + '</form>'
                extra = '<label><input type="checkbox" name="confirm_batch" value="1" required> Ho verificato tutti i messaggi del lotto; nessun esito non provato sarà dichiarato completato</label>' if r['kind'] in ('trash-batch','restore-batch-gmail') else ''
                body += '<form method="post" action="/diagnostics">' + hidden + '<label><input type="checkbox" name="confirm" value="1" required> Ho verificato la casella nel client; accetto di chiudere la segnalazione locale</label>' + extra + _mg_context316.btn('ack-move', 'Registra verifica manuale') + '</form>'
        body += '<h3>Apprendimenti incerti: ' + _mg_context316.e(learn_total) + '</h3><p>Il recupero automatico isola le richieste con esito non confermato, senza ripeterle. Il registro conserva l’impronta, non il testo. Verificare il database Bayes prima di una correzione esplicita.</p>'
        for r in uncertain_learn:
            body += '<p>Casella ' + _mg_context316.e(r['account']) + ' · ' + _mg_context316.e(r['folder']) + ' · UID ' + _mg_context316.e(r['uid']) + ' / validità ' + _mg_context316.e(r['validity']) + ' · ' + _mg_context316.e(r['classification']) + '</p>'
            if not live:
                body += '<form method="post" action="/diagnostics">' + _mg_context316.csrf() + '<input type="hidden" name="id" value="' + _mg_context316.e(r['account']) + '"><input type="hidden" name="intent" value="' + _mg_context316.intent_key(r) + '"><label><input type="checkbox" name="confirm" value="1" required> Archivia l’incertezza senza ripetere l’apprendimento; il messaggio non sarà riaddestrato</label>' + _mg_context316.btn('ack-learn', 'Archivia esito incerto') + '</form>'
        body += '<p>Apprendimenti incerti archiviati e protetti da ripetizione: ' + _mg_context316.e(archived_learn) + '. I messaggi isolati non vengono riaddestrati. Le altre email possono proseguire automaticamente.</p>'
        body += '</section><section><h2>Cache e sincronizzazione</h2><p>Risultati non scaduti in cache: ' + _mg_context316.e(cached) + ' · caselle con sincronizzazione spam attivata: ' + _mg_context316.e(sync_jobs) + '. La cache persistente è usata soltanto per analisi in sola lettura; Gmail può riutilizzare i risultati tra etichette con identità X-GM-MSGID verificata.</p><p><a href="/quarantine">Stato della sincronizzazione</a></p></section><section><h2>Rspamd — motore nativo</h2><p>Motore Rspamd persistente e controlli reputazionali DNS attivi. WebUI ufficiale sulla porta 11334, con lo stesso schema HTTP/HTTPS del pannello e password dedicata. Le caselle istituzionali restano escluse dal motore condiviso.</p>' + _mg_context316.rspamd_ui_link()
        body += _mg_context316.native_stats_panel()
        body += '<p>' + _mg_context316.e(_mg_context316.av_component_status()) + '</p>'
        body += '<p>Componenti opzionali: installazione esplicita da SSH come root. ClamAV disattivato per default. <code>--av-light</code> (solo clamscan + freshclam); <code>--av-daemon</code> (solo clamd + clamdscan); <code>--av-off</code> (disattiva la scansione MailGuard senza fermare il demone condiviso); <code>--qr</code> (zbarimg). Nessuna installazione automatica dalla UI. <a href="/antivirus">Configura antivirus dal web</a>.</p>'
        body += '<p>Bayes: ' + ('namespace distinto per account; apprendimento condiviso precedente conservato ma non applicato' if _mg_context316.bayes_isolated() else 'modello precedente condiviso; installare il pacchetto SSH per isolamento') + '.</p>'
        body += '<p>IMAP IDLE: notifica in sola lettura ove supportata, con polling di riserva. Campagne locali apprese: ' + _mg_context316.e(campaigns) + '. Antivirus ClamAV: ' + _mg_context316.e(_mg_context316.av_health()) + '. Le euristiche restano segnali. Le politiche che richiedono antivirus pulito e le eccezioni whitelist che richiedono tale esito non vengono aggirate quando ClamAV è spento.</p>'
        body += '</section><section><h2>Messaggi non elaborati (' + _mg_context316.e(total) + ')</h2><p>Gli errori definitivi sono conteggiati dopo tre tentativi; i tentativi in corso sono indicati nello stato della cartella. Registrati dalla 2.7.1; lo storico precedente non è ricostruibile. Riesame in sola lettura, senza arretrare il cursore, senza spostare o addestrare. Massimo 20 per operazione.</p>'
        body += '<form method="get" action="/diagnostics" class="filter-form">'+('<input type="hidden" name="live" value="1">' if live else '')+_mg_context316.page_size_select(size)+'<button>Visualizza</button></form>'
        if rows:
            if not live:
                body += '<form id="retryform" data-bulk="item_" data-max="20" class="bulk-fixed" method="post" action="/diagnostics">' + _mg_context316.csrf() + '<input type="hidden" name="page" value="' + _mg_context316.e(page) + '"><input type="hidden" name="per_page" value="' + str(size) + '"><input type="hidden" name="selected" value="1"><div class="bulk-toolbar" role="group" aria-label="Riesame errori"><div class="bulk-selection"><label hidden><input type="checkbox" data-master> Seleziona fino a 20 (pagina)</label><span data-count role="status" aria-live="polite">Seleziona gli errori</span></div><label><input type="checkbox" name="confirm" value="1" required> Confermo il riesame in sola lettura</label><button type="submit" data-bulk-action name="action" value="retry">Riesamina selezionati</button></div></form>'
            body += '<div class="scroll" tabindex="0" role="region" aria-label="Dati tabellari scorrevoli"><table><thead><tr>' + ('' if live else '<th>Seleziona</th>') + '<th>Casella</th><th>Cartella</th><th>UIDVALIDITY / UID</th><th>Motivo</th></tr></thead><tbody>'
            for r in rows:
                selection = '' if live else '<td><input type="checkbox" form="retryform" name="item_' + _mg_context316.retry_key(r) + '" value="1" aria-label="Seleziona UID ' + _mg_context316.e(r['uid']) + '"></td>'
                body += '<tr>' + selection + '<td>' + _mg_context316.e(r['label']) + '</td><td>' + _mg_context316.e(r['folder']) + '</td><td>' + _mg_context316.e(r['validity']) + ' / ' + _mg_context316.e(r['uid']) + '</td><td>' + _mg_context316.e(r['state']) + '</td></tr>'
            body += '</tbody></table></div>'
        body += '<p>Pagina ' + _mg_context316.e(page) + ' · ' + _mg_context316.e(total) + ' record. '
        if page > 1:
            body += '<a class="btn" href="/diagnostics?page=' + _mg_context316.e(page - 1) + '&amp;per_page=' + str(size) + ('&amp;live=1' if live else '') + '">Precedente</a> '
        if total > page * size:
            body += '<a class="btn" href="/diagnostics?page=' + _mg_context316.e(page + 1) + '&amp;per_page=' + str(size) + ('&amp;live=1' if live else '') + '">Successiva</a>'
        body += '</p>'
        body += '<p><a href="/operations">Esito operazioni</a></p></section>'
        body += _mg_context316.reference_panel_v323(live)
        body += _mg_context316.legacy_panel_v320(live,query,session)
        result = _mg_context316.console_page('Diagnostica e prestazioni', 'Stato del servizio, motore e recupero errori.', body, message)
        return result.replace(b'</head>', b'<meta http-equiv="refresh" content="15"></head>', 1) if live else result
    _mg_context316.diagnostics_page = diagnostics_page
