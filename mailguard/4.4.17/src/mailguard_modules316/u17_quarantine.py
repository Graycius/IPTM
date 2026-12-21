def bind(_mg_context316):

    def remember_sample(c, account, folder, validity, uid, score, raw, state, details=None):
        if state in ('INBOX','Disponibile'):
            c.execute("UPDATE quarantine SET state=?,score=? WHERE account=? AND folder=? AND validity=? AND uid=? AND state='Non presente (sincronizzato)'",(state,score,account,folder,validity,uid))
        c.execute('INSERT OR IGNORE INTO quarantine(account,folder,validity,uid,score,state) VALUES(?,?,?,?,?,?)', (account, folder, validity, uid, score, state))
        ident = c.execute('SELECT id FROM quarantine WHERE account=? AND folder=? AND validity=? AND uid=?', (account, folder, validity, uid)).fetchone()[0]
        if score is not None:
            c.execute('UPDATE quarantine SET score=? WHERE id=? AND state=?', (score, ident, state))
        try:
            msg = _mg_context316.email.parser.BytesHeaderParser(policy=_mg_context316.email.policy.default).parsebytes(raw)
            title = str(msg.get('Subject', ''))[:300]
            sender = str(msg.get('From', ''))[:300]
            c.execute('INSERT OR IGNORE INTO quarantine_metadata VALUES(?,?,?)', (ident, _mg_context316.encrypt(title), _mg_context316.encrypt(sender)))
        except (ValueError, TypeError, UnicodeError):
            pass
        if details is not None and c.execute('SELECT state FROM quarantine WHERE id=?', (ident,)).fetchone()[0] == state:
            c.execute('INSERT OR REPLACE INTO message_analysis VALUES(?,?,?,?)', (ident, details['base'], details['adjustment'], _mg_context316.json.dumps(details, separators=(',', ':'))))
        if folder != 'INBOX':
            return
        criteria = "account=? AND folder='INBOX' AND state='INBOX' AND trained IS NULL AND (score IS NULL OR score<(SELECT threshold FROM accounts WHERE id=?)) AND NOT EXISTS (SELECT 1 FROM message_analysis ma WHERE ma.id=quarantine.id AND CASE WHEN json_valid(ma.details) THEN json_extract(ma.details,'$.decision') END='move')"
        cutoff = c.execute('SELECT id FROM quarantine WHERE ' + criteria + ' ORDER BY id DESC LIMIT 1 OFFSET 999', (account, account)).fetchone()
        if cutoff:
            c.execute('DELETE FROM quarantine_metadata WHERE id IN (SELECT id FROM quarantine WHERE ' + criteria + ' AND id<?)', (account, account, cutoff[0]))
            c.execute('DELETE FROM quarantine WHERE ' + criteria + ' AND id<?', (account, account, cutoff[0]))
    _mg_context316.remember_sample = remember_sample
    _mg_context316.CONSOLE_ROUTES = {'Quarantena e ripristino': '/quarantine', 'Addestramento antispam': '/training', 'Spam e addestramento': '/training', 'Anteprima messaggio': '/training', 'Operazioni multiple': '/operations', 'Diagnostica e prestazioni': '/diagnostics', 'Registro attività': '/activity', 'Ottimizzazione antispam': '/optimization', 'Cartelle da controllare': '/#accounts', 'Aggiornamenti software': '/updates', 'Collegamento OAuth2': '/oauth', 'Sicurezza': '/security', 'Aggiungi una casella': '/wizard'}

    _mg_context316.CONSOLE_ROUTES.update({'Analisi intelligente':'/advisor','Antivirus':'/antivirus'})
    guidance={
        '/quarantine':('Apri il messaggio sospetto e verifica mittente e cartella. Ripristina soltanto le email che riconosci.','/operations','Controlla il ripristino'),
        '/training':('Segna come spam solo i messaggi indesiderati. Per correggere un errore seleziona il messaggio e segnala che è legittimo.','/operations','Segui le operazioni'),
        '/operations':('Se una richiesta è da verificare, controlla il risultato nella casella prima di ripeterla.','/activity','Consulta il registro'),
        '/diagnostics':('Parti dai controlli in errore. Verifica prima la connessione e poi le credenziali della singola casella.','/#accounts','Apri le caselle'),
        '/activity':('Trova la casella e l’ora del problema. Poi verifica se l’operazione è ancora in coda.','/operations','Verifica la coda'),
        '/optimization':('Inizia dal profilo prudente e prova il filtro in simulazione. Modifica un parametro alla volta.','/reports','Confronta i risultati'),
        '/#accounts':('Seleziona solo le cartelle che vuoi filtrare. Evita quelle di destinazione dello spam.','/#accounts','Rivedi le caselle'),
        '/oauth':('Autorizza l’accesso dal sito del provider. Conserva codici e token in privato.','/wizard','Torna alla configurazione'),
        '/security':('Conserva i dati di recupero prima di modificare la verifica in due passaggi.','/activity','Controlla gli accessi'),
        '/wizard':('Prepara indirizzo, impostazioni IMAP e password per le app se il provider la richiede. Prova la connessione prima di attivare il filtro.','/#accounts','Vedi le caselle'),
        '/advisor':('Controlla prima i dati osservati. La modalità nativa funziona anche senza il modello locale. I suggerimenti richiedono una verifica manuale.','/diagnostics','Verifica lo stato'),
        '/professional':('Parti dalle caselle con avvisi. Risolvi i problemi di collegamento prima di cambiare le regole.','/diagnostics','Controlla i servizi'),
        '/policies':('Scegli una casella e controlla le eccezioni prima di rendere il filtro più severo.','/optimization','Apri i filtri'),
        '/antivirus':('Controlla lo stato del motore e la data delle firme prima di attivare la scansione.','/diagnostics','Apri la diagnostica'),
        '/threats':('Esamina le prove disponibili prima di bloccare un mittente o un dominio.','/activity','Vedi gli eventi'),
        '/reports':('Confronta lo stesso periodo e la stessa casella. Distingui le simulazioni dagli spostamenti effettivi.','/activity','Verifica gli eventi'),
        '/maintenance':('Controlla spazio e backup prima di eliminare dati. Verifica le attività rimaste in coda.','/operations','Apri la coda'),
        '/notifications':('Controlla il destinatario delle notifiche e verifica la consegna prima di affidarti agli avvisi.','/activity','Vedi il registro'),
        '/analyzer':('Esporta un solo messaggio in formato .eml. Esamina i segnali rilevati prima di correggere il filtro.','/training','Correggi il filtro')}
    def help_for(route):
        if route not in guidance:return ''
        text,url,label=guidance[route]
        return '<details class="mg-help"><summary>Come si usa questa pagina?</summary><p>'+text+' <a href="'+url+'">'+label+'</a></p></details>'

    def console_page(title, description, body, message=''):
        style = _mg_context316.CSS + '.console-heading{margin:0 0 16px}.console-heading h1{margin:4px 0}.console-heading p{margin:0}.toolbar{display:flex;flex-wrap:wrap;gap:8px;align-items:center}.toolbar a{color:#075d75}.state{display:inline-block;padding:3px 9px;border-radius:20px;background:#e6edf4;color:#23455f;font-weight:650;font-size:12px}.state-warn{background:#fff0d3;color:#704600}.state-good{background:#dff4e9;color:#095b48}.row-actions{display:flex;flex-wrap:wrap;align-items:center;gap:6px}.row-actions button{margin:0}.row-actions label{margin:6px 0;flex-basis:100%}.qcard{background:white}.qcard h3{overflow-wrap:anywhere}.qcard .muted{margin:6px 0}.qcard form{margin-top:12px}.profile{display:grid;grid-template-columns:repeat(auto-fit,minmax(180px,1fr));gap:10px}.profile div{border:1px solid #dce5ed;border-radius:10px;padding:12px}.bar{height:8px;border-radius:5px;background:#e1eaf1;overflow:hidden}.bar span{display:block;height:100%;background:#087e83}.subnav a{display:inline-block;padding:7px 10px}.filter-form{display:grid;grid-template-columns:repeat(auto-fit,minmax(170px,1fr));gap:8px;align-items:end}textarea{box-sizing:border-box;width:100%;padding:10px;border:1px solid #c5d3df;border-radius:8px;font:inherit;resize:vertical;min-height:84px}.filter-form label{margin:0}.filter-form button{margin:0}.qtable{width:100%;min-width:880px;font-size:13px;line-height:1.35}.qtable th,.qtable td{padding:6px 8px;vertical-align:top}.qtable .qsubject{width:35%;max-width:380px;overflow-wrap:anywhere}.qsubject span,.qsubject strong{display:-webkit-box;-webkit-box-orient:vertical;-webkit-line-clamp:2;overflow:hidden}.qline{display:block}.qtable input[type=checkbox],.qbulk input[type=checkbox]{width:19px;height:19px;vertical-align:middle}.qtable .qdetails{margin:0 0 3px}.qtable .qdetails p{margin:4px 0}.qtable .row-actions{display:block}.qbulk{padding:8px 0}.qbulk label{display:inline-flex;align-items:center;margin:4px 12px 4px 0;gap:6px}.qbulk .toolbar{margin-top:6px}.qdetails{margin-top:8px}.qdetails summary{cursor:pointer;color:#075d75;font-weight:650}@media(max-width:600px){.row-actions button{width:100%}.filter-form{grid-template-columns:1fr}}'
        style += '.training-table{min-width:540px;table-layout:fixed}.training-table th:first-child{width:72px}.training-table th:nth-child(2){width:45%}.training-table td{overflow-wrap:anywhere}.training-table input[type=checkbox]{width:24px;height:24px;accent-color:#086a70}.sr-only{position:absolute;width:1px;height:1px;padding:0;margin:-1px;overflow:hidden;clip-path:inset(50%);white-space:nowrap}button:focus-visible,a:focus-visible,input:focus-visible,select:focus-visible,summary:focus-visible,[tabindex]:focus-visible{outline:3px solid #1b598e;outline-offset:3px}button:disabled{opacity:.65;cursor:not-allowed}@media(max-width:600px){.training-table{min-width:500px}.training-table th:first-child{width:65px}}'
        return ('<!doctype html><html lang="it"><head><meta charset="utf-8"><meta name="viewport" content="width=device-width,initial-scale=1"><title>' + _mg_context316.e(title) + ' · MailGuard</title><style>' + style + '</style></head><body>' + _mg_context316.console_nav(_mg_context316.CONSOLE_ROUTES.get(title, '')) + '<main id="main" tabindex="-1"><div class="console-heading"><h1>' + _mg_context316.e(title) + '</h1><p class="muted">' + _mg_context316.e(description) + '</p></div>' + ('<p role="status" class="warning">' + _mg_context316.e(message) + '</p>' if message else '') + help_for(_mg_context316.CONSOLE_ROUTES.get(title,'')) + body + '</main><footer>MailGuard · ' + _mg_context316.e(_mg_context316.VERSION) + '</footer><script>'+_mg_context316.TRAINING_SCRIPT430+'</script></body></html>').encode()
    _mg_context316.console_page = console_page
    _mg_context316.PROFILES = {'cautious': 12.0, 'balanced': 8.0, 'sensitive': 5.0}

    def optimization_page(message=''):
        with _mg_context316.db() as c:
            accounts = c.execute('SELECT id,label,threshold,online,enabled,active,rev FROM accounts ORDER BY id').fetchall()
            samples = {a['id']: c.execute("SELECT q.score,q.trained,q.state FROM quarantine q JOIN message_analysis ma ON ma.id=q.id WHERE q.account=? AND q.folder='INBOX' AND q.state='INBOX' AND q.score IS NOT NULL AND CASE WHEN json_valid(ma.details) THEN json_extract(ma.details,'$.engine') END='rspamd' ORDER BY q.id DESC LIMIT 1000", (a['id'],)).fetchall() for a in accounts}
            feedback = {a['id']: c.execute("SELECT COUNT(CASE WHEN trained='spam' THEN 1 END),COUNT(CASE WHEN trained='ham' THEN 1 END),COUNT(CASE WHEN state LIKE 'Ripristinato%' THEN 1 END) FROM quarantine WHERE account=?", (a['id'],)).fetchone() for a in accounts}
        body = '<section><h2>Scegli il livello di protezione</h2><p>Rspamd assegna un punteggio a ogni messaggio. Più bassa è la soglia, più sensibile è il filtro. I profili non cambiano le regole del firewall né eliminano messaggi.</p><div class="profile"><div><strong>Prudente · 12</strong><p>Riduce il rischio di falsi positivi.</p></div><div><strong>Bilanciato · 8</strong><p>Impostazione consigliata per iniziare.</p></div><div><strong>Sensibile · 5</strong><p>Più rilevamenti, da provare in simulazione.</p></div></div><p class="muted">Reputazione DNS attiva con i resolver del sistema; le liste possono richiedere condizioni di accesso del fornitore. Le analisi parziali e le cartelle aggiuntive non spostano mai messaggi.</p></section>'
        if not accounts:
            body += '<section><p>Nessuna casella configurata.</p><a class="btn" href="/wizard">Aggiungi casella</a></section>'
        for a in accounts:
            aid = a['id']
            rows = samples[aid]
            n = len(rows)
            trained_spam, trained_ham, restored = feedback[aid]
            body += '<section><div class="account-title"><h2>' + _mg_context316.e(a['label']) + '</h2><span class="state">' + ('Filtro attivo' if a['active'] and a['enabled'] else 'Simulazione' if a['enabled'] else 'In pausa') + '</span></div><p>Soglia attuale: <strong>' + _mg_context316.e(a['threshold']) + '</strong> · Analisi ' + ('online' if a['online'] else 'locale') + '</p><div class="metrics">' + ''.join(('<div class="metric"><span>' + _mg_context316.e(label) + '</span><strong>' + str(value) + '</strong></div>' for label, value in [('Campioni INBOX', n), ('Addestrati spam', trained_spam), ('Addestrati non spam', trained_ham), ('Ripristinati', restored)])) + '</div><h3 style="margin-top:18px">Confronto sui campioni Rspamd (esclusi i punteggi storici)</h3>'
            if n:
                for label, t in [('Prudente', 12), ('Bilanciato', 8), ('Sensibile', 5)]:
                    k = sum((r['score'] >= t for r in rows))
                    ham = sum((r['trained'] == 'ham' and r['score'] >= t for r in rows))
                    body += '<p>' + label + ' (' + str(t) + ') · ' + str(k) + '/' + str(n) + ' sospetti · ' + str(ham) + ' campioni marcati non spam sopra soglia</p><div class="bar" aria-hidden="true"><span style="width:' + str(round(k * 100 / n)) + '%"></span></div>'
            else:
                body += '<p class="muted">Dati insufficienti: avvia una scansione in simulazione.</p>'
            body += '<p class="muted tiny">Stima sui più recenti 1.000 campioni INBOX ancora registrati; non è una misura di precisione, né una previsione sui messaggi futuri. L’apprendimento è separato per casella se è stato applicato l’aggiornamento SSH.</p><form method="post" action="/optimization">' + _mg_context316.csrf() + '<input type="hidden" name="id" value="' + str(aid) + '"><input type="hidden" name="revision" value="' + str(a['rev']) + '"><div class="fields"><label>Profilo<select name="profile"><option value="custom">Personalizzato / mantieni soglia</option><option value="cautious">Prudente (12)</option><option value="balanced">Bilanciato (8)</option><option value="sensitive">Sensibile (5)</option></select></label><label>Soglia personalizzata<input name="threshold" type="number" min="5" max="20" step="0.5" value="' + _mg_context316.e(a['threshold']) + '" required></label></div><p class="muted">Reputazione DNS attiva per le caselle non istituzionali. Nessun collegamento trovato nei messaggi viene visitato dal connettore.</p><label><input type="checkbox" name="rescan" value="1"> Riesamina anche la posta già presente nelle cartelle selezionate</label><label><input type="checkbox" name="confirm" value="1" required> Confermo il salvataggio e la modalità selezionata</label><label><input type="checkbox" name="keep_active" value="1"> Mantieni la modalità attiva già autorizzata (senza riesame)</label>' + _mg_context316.btn('save', 'Salva configurazione') + '</form><p><a href="/quarantine?kind=inbox&amp;account=' + str(aid) + '">Valuta e addestra i campioni INBOX</a> · <a href="/training?id=' + str(aid) + '">Sfoglia la casella e addestra</a></p></section>'
        body += _mg_context316.advanced_panel(accounts)
        return _mg_context316.console_page('Ottimizzazione antispam', 'Calibra la sensibilità in base ai risultati reali delle tue caselle.', body, message)
    _mg_context316.optimization_page = optimization_page

    def analysis_details(raw):
        if not raw:
            return '<p class="muted tiny">Motivazioni non registrate: campione precedente o importato.</p>'
        try:
            d = _mg_context316.json.loads(raw)
            if not isinstance(d, dict):
                raise ValueError('Dati non validi')
            names = [_mg_context316.SIGNALS[x][0] for x in d.get('signals', []) if isinstance(x, str) and x in _mg_context316.SIGNALS]
            if not isinstance(d.get('symbols'), list):
                raise ValueError('Dati non validi')
        except (ValueError, TypeError):
            return '<p class="muted tiny">Motivazioni non disponibili.</p>'
        return '<details class="qdetails"><summary>Perché questo punteggio?</summary><p>Motore ' + _mg_context316.e('Rspamd' if d.get('engine') == 'rspamd' else 'storico') + ' · ' + _mg_context316.e(d.get('base', '—')) + ' · contributo locale ' + _mg_context316.e(d.get('adjustment', '—')) + ' · modalità ' + _mg_context316.e(d.get('mode', '—')) + ' · azione Rspamd ' + _mg_context316.e(d.get('engine_action') or 'non registrata') + ' (informativa)</p><p><strong>Categoria:</strong> ' + _mg_context316.e(d.get('category', 'Non classificato')) + '</p><p><strong>Politica:</strong> ' + _mg_context316.e(d.get('decision_reason', 'non registrata')) + ' · Antivirus: ' + _mg_context316.e(d.get('antivirus', 'non registrato')) + '</p><p>' + _mg_context316.e(' · '.join(names) or 'Nessun segnale locale rilevato') + '</p><p class="muted">Riscontri adattivi: ' + _mg_context316.e(' · '.join((str(x) for x in d.get('adaptive_evidence', []) if isinstance(x, str))) or 'nessuno registrato') + '</p><p class="muted">Regole del motore: ' + _mg_context316.e(', '.join((str(x) for x in d['symbols'])) or 'non disponibili') + '</p><p class="muted tiny">I segnali sono euristici, non prove di phishing o malware.</p></details>'
    _mg_context316.analysis_details = analysis_details

    def advanced_panel(accounts):
        out = '<section><h2>Protezione multilivello</h2><p>Analisi locale di link, intestazioni e nomi degli allegati. Non vengono aperti i link né eseguiti gli allegati. La lista fidata è informativa, non autorizza automaticamente un mittente: l’indirizzo From può essere contraffatto.</p><p class="muted">La modalità osservazione non cambia il punteggio Rspamd. La modalità adattiva (consigliata) richiede riscontri distinti, usa le campagne già segnalate e aggiunge al massimo 4 punti. La combinata conserva il comportamento precedente. Nessuna modifica automatica delle politiche esistenti. Le cartelle aggiuntive restano in sola lettura.</p></section>'
        for a in accounts:
            with _mg_context316.db() as c:
                policy = _mg_context316.local_policy(c, a['id'], include_temporary=False)
                rows = c.execute("SELECT ma.details FROM message_analysis ma JOIN quarantine q ON q.id=ma.id WHERE q.account=? AND CASE WHEN json_valid(ma.details) THEN json_extract(ma.details,'$.engine') END='rspamd' ORDER BY q.id DESC LIMIT 1000", (a['id'],)).fetchall()
            counts = {}
            compared = extra = 0
            for row in rows:
                detail = _mg_context316.json.loads(row[0])
                for sig in detail.get('signals', []):
                    counts[sig] = counts.get(sig, 0) + 1
                if detail.get('mode') not in ('off', 'adaptive') and 'INCOMPLETE' not in detail.get('signals', []) and ('potential' in detail):
                    compared += 1
                    extra += int(detail['base'] < a['threshold'] <= detail['base'] + detail['potential'])
            summary = ' · '.join((_mg_context316.e(_mg_context316.SIGNALS[k][0]) + ': ' + str(v) for k, v in sorted(counts.items(), key=lambda x: -x[1])[:8] if k in _mg_context316.SIGNALS)) or 'Nessun segnale registrato'
            out += '<section><h3>' + _mg_context316.e(a['label']) + ' · regole avanzate</h3><p class="muted">Ultimi ' + str(len(rows)) + ' campioni: ' + summary + '</p><p>Confronto storico della modalità combinata alla soglia attuale: ' + str(extra) + ' su ' + str(compared) + ' campioni passerebbero da sotto soglia a sospetti aggiungendo i segnali locali registrati. Non è una misura dei falsi positivi.</p><form method="post" action="/optimization">' + _mg_context316.csrf() + '<input type="hidden" name="id" value="' + str(a['id']) + '"><input type="hidden" name="revision" value="' + str(a['rev']) + '"><label>Modalità<select name="mode">' + ''.join(('<option value="' + v + '"' + (' selected' if v == policy['mode'] else '') + '>' + label + '</option>' for v, label in [('observe', 'Osservazione (solo motivazioni)'), ('enhanced', 'Combinata (punteggio locale + Rspamd)'), ('adaptive', 'Adattiva (consigliata: segnali correlati e campagne)'), ('off', 'Solo Rspamd')])) + '</select></label>'
            for key, label in [('blocked', 'Mittenti e domini a rischio'), ('trusted', 'Mittenti e domini fidati (segnalazione)'), ('protected', 'Domini da proteggere da impersonificazione nel nome')]:
                out += '<label>' + label + '<textarea name="' + key + '" rows="3" maxlength="4000" placeholder="esempio.it">' + _mg_context316.e('\n'.join(policy[key])) + '</textarea></label>'
            out += '<p class="muted tiny">Una voce per riga, massimo 50 per lista. Solo corrispondenze esatte; nessun wildcard. I domini protetti sono controllati nel nome visualizzato, non con una verifica DNS.</p><label><input type="checkbox" name="confirm" value="1" required> Confermo il salvataggio; senza l’opzione seguente avvio il riesame in simulazione</label><label><input type="checkbox" name="keep_active" value="1"> Mantieni modalità e cursori (senza riesame storico)</label>' + _mg_context316.btn('advanced', 'Salva protezione multilivello') + '</form></section>'
        return out
    _mg_context316.advanced_panel = advanced_panel

    def advanced_save(d, require_revision=False):
        if _mg_context316.maintenance() or (_mg_context316.STATE / 'update-request.json').exists():
            raise ValueError('Aggiornamento in corso')
        if d.get('confirm') != ['1']:
            raise ValueError('Conferma richiesta')
        aid = int(_mg_context316.field(d, 'id', 20))
        mode = _mg_context316.field(d, 'mode', 16)
        if not 1 <= aid <= 2 ** 63 - 1 or mode not in ('off', 'observe', 'enhanced', 'adaptive'):
            raise ValueError('Configurazione non valida')
        rules = {}
        for key in ('trusted', 'blocked', 'protected'):
            values = d.get(key, [''])
            if len(values) != 1 or any((ord(ch) < 32 and ch not in '\r\n' or ord(ch) == 127 for ch in values[0])):
                raise ValueError('Lista non valida')
            rules[key] = _mg_context316.policy_rules(values[0], key == 'protected')
        if set(rules['trusted']) & set(rules['blocked']):
            raise ValueError('Una voce non può essere in entrambe le liste')
        with _mg_context316.LOCK, _mg_context316.db() as c:
            if _mg_context316.maintenance() or (_mg_context316.STATE / 'update-request.json').exists():
                raise ValueError('Aggiornamento in corso')
            a = c.execute('SELECT * FROM accounts WHERE id=?', (aid,)).fetchone()
            if not a:
                raise ValueError('Casella non trovata')
            if require_revision and _mg_context316.field(d, 'revision', 20) != str(a['rev']):
                raise ValueError('Casella modificata: ricarica la pagina')
            keep = bool(_mg_context316.checkbox_value(d, 'keep_active'))
            if keep and (_mg_context316.move_blocked(c, aid) or _mg_context316.restricted_account(a)):
                raise ValueError('Casella non autorizzata o MOVE incerto')
            c.execute('INSERT OR REPLACE INTO filter_policy VALUES(?,?,?)', (aid, mode, _mg_context316.encrypt(_mg_context316.json.dumps(rules))))
            if keep:
                _mg_context316.policy_update(c, a, True)
                _mg_context316.event(c, aid, None, None, 'Protezione multilivello aggiornata: modalità precedente conservata, nessun riesame storico')
            else:
                c.execute("UPDATE accounts SET active=0,rev=rev+1,history=1,validity=NULL,cursor=NULL,status='Protezione modificata: nuova simulazione' WHERE id=?", (aid,))
                for table in ('account_retry', 'scan_failures', 'scan_progress', 'folder_failures'):
                    c.execute('DELETE FROM ' + table + ' WHERE account=?', (aid,))
                c.execute("UPDATE scan_folders SET validity=NULL,cursor=NULL,history=1,checked=0,suspect=0,partial=0,errors=0,last_scan=0,status='In attesa' WHERE account=?", (aid,))
                _mg_context316.event(c, aid, None, None, 'Protezione multilivello aggiornata: simulazione')
        _mg_context316.WAKE.set()
    _mg_context316.advanced_save = advanced_save

    def optimization_save(d, require_revision=False):
        if d.get('action') == ['advanced']:
            return _mg_context316.advanced_save(d, require_revision)
        if _mg_context316.maintenance() or (_mg_context316.STATE / 'update-request.json').exists():
            raise ValueError('Aggiornamento in corso')
        if _mg_context316.field(d, 'action', 20) != 'save' or d.get('confirm') != ['1']:
            raise ValueError('Conferma richiesta')
        aid = int(_mg_context316.field(d, 'id', 20))
        profile = _mg_context316.field(d, 'profile', 20)
        if not 1 <= aid <= 2 ** 63 - 1:
            raise ValueError('Casella non valida')
        if profile == 'custom':
            raw = _mg_context316.field(d, 'threshold', 8)
            if not _mg_context316.re.fullmatch('(?:[5-9]|1[0-9]|20)(?:\\.[05])?', raw):
                raise ValueError('Soglia: da 5 a 20, incrementi di 0,5')
            threshold = float(raw)
        elif profile in _mg_context316.PROFILES:
            threshold = _mg_context316.PROFILES[profile]
        else:
            raise ValueError('Profilo non valido')
        if not 5 <= threshold <= 20:
            raise ValueError('Soglia non valida')
        for key in ('online', 'rescan', 'keep_active'):
            if key in d and d[key] != ['1']:
                raise ValueError('Opzione non valida')
        with _mg_context316.LOCK, _mg_context316.db() as c:
            if _mg_context316.maintenance() or (_mg_context316.STATE / 'update-request.json').exists():
                raise ValueError('Aggiornamento in corso')
            a = c.execute('SELECT * FROM accounts WHERE id=?', (aid,)).fetchone()
            if not a:
                raise ValueError('Casella non trovata')
            if require_revision and _mg_context316.field(d, 'revision', 20) != str(a['rev']):
                raise ValueError('Casella modificata: ricarica la pagina')
            if d.get('online') == ['1'] and (_mg_context316.institution(a['username']) or _mg_context316.institution(a['host']) or c.execute('SELECT 1 FROM institutional_accounts WHERE account=?', (aid,)).fetchone()):
                raise ValueError('Casella istituzionale: test di rete disabilitati')
            keep = bool(_mg_context316.checkbox_value(d, 'keep_active'))
            if keep and (_mg_context316.move_blocked(c, aid) or _mg_context316.restricted_account(a)):
                raise ValueError('Casella non autorizzata o MOVE incerto')
            c.execute('UPDATE accounts SET threshold=?,online=?,active=?,rev=rev+1,status=? WHERE id=?', (threshold, int(not (_mg_context316.institution(a['username']) or _mg_context316.institution(a['host']) or c.execute('SELECT 1 FROM institutional_accounts WHERE account=?', (aid,)).fetchone())), int(keep and a['active'] and a['enabled']), 'Configurazione aggiornata: modalità attiva conservata' if keep and a['active'] and a['enabled'] else 'Configurazione aggiornata: simulazione' if a['enabled'] else 'Configurazione aggiornata: in pausa', aid))
            c.execute('DELETE FROM account_retry WHERE account=?', (aid,))
            if d.get('rescan') == ['1']:
                if keep:
                    raise ValueError('Per riesaminare in modalità attiva usa il comando dedicato INBOX')
                c.execute('UPDATE accounts SET history=1,validity=NULL,cursor=NULL WHERE id=?', (aid,))
                c.execute('DELETE FROM scan_failures WHERE account=?', (aid,))
                c.execute('DELETE FROM scan_progress WHERE account=?', (aid,))
                c.execute('DELETE FROM folder_failures WHERE account=?', (aid,))
                c.execute("UPDATE scan_folders SET validity=NULL,cursor=NULL,history=1,checked=0,suspect=0,partial=0,errors=0,last_scan=0,status='In attesa' WHERE account=?", (aid,))
            _mg_context316.event(c, aid, None, None, 'Configurazione antispam aggiornata: simulazione')
        _mg_context316.WAKE.set()
    _mg_context316.optimization_save = optimization_save

    def quarantine_identity(row):
        raw = _mg_context316.json.dumps([row[k] for k in ('id', 'account', 'folder', 'validity', 'uid')], separators=(',', ':'), ensure_ascii=True).encode()
        return _mg_context316.hmac.new(_mg_context316.CSRF.get().encode(), raw, _mg_context316.hashlib.sha256).hexdigest()
    _mg_context316.quarantine_identity = quarantine_identity

    def quarantine_page(message='', query=None, session=None):
        query = query or {}
        size = _mg_context316.page_size(session, query, 'quarantine')
        kind = _mg_context316.field(query, 'kind', 16, False) or 'spam'
        page_no = int(_mg_context316.field(query, 'page', 8, False) or '1')
        account = _mg_context316.field(query, 'account', 20, False)
        state = _mg_context316.field(query, 'state', 20, False) or 'all'
        search = _mg_context316.field(query, 'q', 100, False).strip().casefold()
        category = _mg_context316.field(query, 'category', 40, False)
        categories = ['Sospetto phishing', 'Allegato a rischio', 'Spam sospetto', 'Possibile newsletter', 'Sotto soglia']
        if category and category not in categories:
            raise ValueError('Categoria non valida')
        if kind not in ('spam', 'inbox', 'suspect', 'all') or state not in ('all', 'available', 'restored', 'uncertain', 'trained', 'untrained', 'handled') or (not 1 <= page_no <= 10000) or (account and (not account.isascii() or not account.isdigit() or (not 1 <= int(account) <= 2 ** 63 - 1))):
            raise ValueError('Filtro non valido')
        clauses = []
        args = []
        if kind == 'spam':
            clauses.append("q.folder!='INBOX'")
        elif kind == 'inbox':
            clauses.append("q.folder='INBOX' AND q.state='INBOX'")
        elif kind == 'suspect':
            clauses.append("q.folder='INBOX' AND q.state='INBOX' AND (q.score>=a.threshold OR CASE WHEN json_valid(ma.details) THEN json_extract(ma.details,'$.decision') END='move') AND CASE WHEN json_valid(ma.details) THEN json_extract(ma.details,'$.engine') END='rspamd'")
        if account:
            clauses.append('q.account=?')
            args.append(int(account))
        if category:
            clauses.append("CASE WHEN json_valid(ma.details) THEN json_extract(ma.details,'$.category') END=?")
            args.append(category)
        states = {'available': "q.state='Disponibile'", 'restored': "q.state LIKE 'Ripristinato%'", 'uncertain': "q.state='Esito da verificare'", 'trained': 'q.trained IS NOT NULL', 'untrained': 'q.trained IS NULL'}
        if state in states:
            clauses.append(states[state])
        if state=='handled':
            clauses.append(_mg_context316.handled_sql_v449())
        elif state in ('all','available','untrained'):
            clauses.append("NOT "+_mg_context316.handled_sql_v449())
        elif state=='restored':
            clauses.append("NOT "+_mg_context316.handled_sql_v449())
        where = ' WHERE ' + ' AND '.join(clauses) if clauses else ''
        base = ' FROM quarantine q JOIN accounts a ON a.id=q.account LEFT JOIN quarantine_metadata m ON m.id=q.id LEFT JOIN message_analysis ma ON ma.id=q.id '
        with _mg_context316.db() as c:
            accounts = c.execute('SELECT id,label FROM accounts ORDER BY label,id').fetchall()
            totals = c.execute("SELECT COUNT(CASE WHEN q.state='Disponibile' THEN 1 END),COUNT(CASE WHEN q.state LIKE 'Ripristinato%' THEN 1 END),COUNT(CASE WHEN q.state='Esito da verificare' THEN 1 END),COUNT(CASE WHEN q.trained IS NOT NULL THEN 1 END)" + base + (' WHERE q.account=?' if account else ''), [int(account)] if account else []).fetchone()
            count = c.execute('SELECT COUNT(*)' + base + where, args).fetchone()[0]
            select = 'SELECT q.*,a.label,a.threshold,a.rev AS account_rev,a.folder AS account_junk,a.username AS account_user,a.host AS account_host,EXISTS(SELECT 1 FROM institutional_accounts ia WHERE ia.account=a.id) AS account_institution,m.title,m.sender,ma.details' + base + where + ' ORDER BY q.id DESC '
            rows = [] if search else c.execute(select + 'LIMIT ? OFFSET ?', args + [size + 1, (page_no - 1) * size]).fetchall()
            pending = _mg_context316.manual_pending(c)
            queued_count, queued_batches = c.execute("SELECT COUNT(*),COUNT(DISTINCT batch) FROM manual_tasks WHERE state IN ('In attesa','In corso')").fetchone()
            sync_rows = c.execute('SELECT j.*,a.label FROM junk_sync_v290 j JOIN accounts a ON a.id=j.account ORDER BY a.label').fetchall()
        try:
            metadata_cipher = _mg_context316.cipher()
        except (OSError, ValueError):
            metadata_cipher = None

        def metadata(r):

            def safe(value):
                try:
                    if metadata_cipher is None or not value or (not value.startswith('enc:v1:')):
                        return ''
                    return metadata_cipher.decrypt(value[7:].encode()).decode()
                except Exception:
                    return ''
            return (safe(r['title']), safe(r['sender']))
        if search:
            found = 0
            rows = []
            offset = (page_no - 1) * size
            with _mg_context316.db() as c:
                for r in c.execute(select, args):
                    if search in ' '.join((*metadata(r), r['label'], r['folder'], str(r['uid']))).casefold():
                        if offset <= found < offset + size + 1:
                            rows.append(r)
                        found += 1
                        if len(rows) >= size + 1:
                            break
        else:
            found = count

        def options(items, selected):
            return ''.join(('<option value="' + _mg_context316.e(v) + '"' + (' selected' if v == selected else '') + '>' + _mg_context316.e(label) + '</option>' for v, label in items))
        body = '<div class="toolbar mg-quarantine-views" role="group" aria-label="Viste della quarantena"><a class="btn secondary" href="/quarantine">Spam del provider</a><a class="btn secondary" href="/quarantine?kind=suspect">Sospetti in arrivo</a><a class="btn secondary" href="/quarantine?kind=all&amp;state=uncertain">Esiti incerti</a><a class="btn secondary" href="/quarantine?kind=all&amp;state=restored">Ripristini da verificare</a><a class="btn secondary" href="/quarantine?kind=all&amp;state=handled">Messaggi già gestiti</a></div><div class="metrics">' + ''.join(('<div class="metric"><span>' + label + '</span><strong>' + str(value) + '</strong></div>' for label, value in zip(('Disponibili nel registro', 'Ripristinati (storico)', 'Esito incerto', 'Addestrati (storico)'), totals))) + '</div><section><details><summary>Filtri e ricerca</summary><form method="get" action="/quarantine" class="filter-form"><label>Casella<select name="account">' + options([('', 'Tutte')] + [(str(a['id']), a['label']) for a in accounts], account) + '</select></label><label>Vista<select name="kind">' + options([('spam', 'Quarantena'), ('suspect', 'Sospetti INBOX Rspamd (politica e soglia)'), ('inbox', 'Campioni INBOX'), ('all', 'Tutti i campioni')], kind) + '</select></label><label>Stato<select name="state">' + options([('all', 'Da trattare'), ('available', 'Disponibile'), ('restored', 'Ripristini da verificare'), ('uncertain', 'Esito incerto'), ('trained', 'Addestrati (storico)'), ('untrained', 'Non addestrato'), ('handled','Archivio già trattati')], state) + '</select></label><label>Categoria<select name="category">' + options([('', 'Tutte')] + [(x, x) for x in categories], category) + '</select></label><label>Cerca mittente, oggetto o UID<input name="q" maxlength="100" value="' + _mg_context316.e(_mg_context316.field(query, 'q', 100, False)) + '"></label>' + _mg_context316.page_size_select(size) + '<button>Filtra</button></form><p class="muted tiny">' + ('Almeno ' if search and len(rows) > size else '') + str(found) + ' risultati' + (' nel registro corrispondente ai filtri' if search else '') + '. La quarantena contiene messaggi tracciati da MailGuard e quelli importati su richiesta. Gli UID possono scadere. La sincronizzazione riflette gli UID non marcati come eliminati osservati durante il ciclo; una nuova modifica remota può renderla obsoleta. I sospetti INBOX sono distinti dai MOVE confermati. Apri la vista Sospetti INBOX per spostarli manualmente; la soglia è quella corrente e la classificazione può risalire a una scansione precedente.</p><p><a href="/quarantine">Azzera filtri</a> · <a href="/optimization">Ottimizza sensibilità</a></p></details></section><section id="qmessages"><h2>Messaggi</h2><p class="muted">Il ripristino sposta in INBOX e mette in pausa il filtro della casella, salvo ripresa verificata se abilitata nella politica. L’addestramento non sposta messaggi. L’azione esplicita Sposta nello spam sposta da INBOX anche in simulazione; non modifica le impostazioni del filtro. Nessuna cancellazione definitiva. Corpo e allegati non vengono conservati.</p>'
        if accounts:
            body += '<details><summary>Sincronizzazione spam del provider</summary><form method="post" action="/quarantine" class="filter-form">' + _mg_context316.csrf() + '<label>Cartella spam del provider<select name="id" required>' + options([(str(a['id']), a['label']) for a in accounts], account) + '</select></label>' + _mg_context316.btn('sync', 'Importa ultimi 20 messaggi') + _mg_context316.btn('sync-full', 'Sincronizza tutto (poi ogni 6 ore)') + _mg_context316.btn('sync-stop', 'Disattiva sincronizzazione periodica') + '</form><p class="muted tiny">Sincronizzazione in sola lettura. Non modifica email o etichette; non è una scansione antispam. La sincronizzazione completa riprende dopo il riavvio.</p>'
            for j in sync_rows:
                body += '<p role="status"><strong>' + _mg_context316.e(j['label']) + '</strong> · ' + _mg_context316.e(j['state']) + ' · ' + _mg_context316.e(j['seen']) + ' messaggi rilevati / ' + _mg_context316.e(j['total'] if j['total'] is not None else '—') + ' iniziali · ' + ('in pausa o prossimo tentativo: ' + _mg_context316.e(_mg_context316.time.strftime('%d/%m %H:%M', _mg_context316.time.localtime(j['next_try']))) if j['next_try'] > _mg_context316.time.time() else 'in attesa di un ciclo') + '</p>'
            body += '</details>'
        if not rows:
            body += '<p>Nessun messaggio corrispondente. Seleziona un’altra vista o avvia una simulazione.</p>'

        def link(n, label):
            return '<a class="btn" href="/quarantine?' + _mg_context316.e(_mg_context316.urllib.parse.urlencode({'kind': kind, 'account': account, 'state': state, 'category': category, 'q': _mg_context316.field(query, 'q', 100, False), 'page': n, 'per_page': size})) + '">' + label + '</a>'
        body += '<div class="toolbar">' + (link(page_no - 1, 'Precedente') if page_no > 1 else '') + '<span>Pagina ' + str(page_no) + '</span>' + (link(page_no + 1, 'Successiva') if len(rows) > size else '') + '<a href="/quarantine?state=untrained&amp;kind=' + _mg_context316.e(kind) + '&amp;account=' + _mg_context316.e(account) + '">Solo non addestrate</a></div>'
        eligible = {}
        nonce = ''
        if session is not None:
            nonce = _mg_context316.secrets.token_urlsafe(24)
            eligible = {r['id']: [r[k] for k in ('id', 'account', 'folder', 'validity', 'uid')] for r in rows[:size] if r['state'] in ('Disponibile', 'INBOX') and (r['account'], r['folder'], r['validity'], r['uid']) not in pending}
            return_url = '/quarantine?' + _mg_context316.urllib.parse.urlencode({'kind': kind, 'account': account, 'state': state, 'category': category, 'q': _mg_context316.field(query, 'q', 100, False), 'page': page_no, 'per_page': size})
            session['quarantine_view'] = {'nonce': nonce, 'expires': _mg_context316.time.monotonic() + 900, 'rows': eligible, 'revisions': {r['account']: r['account_rev'] for r in rows[:size]}, 'return_url': return_url}
        body += '<p role="status">' + _mg_context316.e(queued_batches) + ' lotti · ' + _mg_context316.e(queued_count) + ' operazioni in attesa o in corso · <a href="/operations">Esiti dei lotti</a></p>'
        if eligible:
            body += '<form id="bulkq" data-bulk="item_" data-max="50" class="bulk-fixed" method="post" action="/quarantine/bulk">' + _mg_context316.csrf() + '<input type="hidden" name="nonce" value="' + _mg_context316.e(nonce) + '"><div class="bulk-toolbar" role="group" aria-label="Azioni in quarantena"><div class="bulk-selection"><label hidden><input type="checkbox" data-master> Seleziona fino a 50 (pagina)</label><span id="qcount" data-count role="status" aria-live="polite">Seleziona i messaggi</span></div><div class="bulk-buttons">' + ''.join('<button type="submit" data-bulk-action name="action" value="'+action+'">'+label+'</button>' for action,label in (('restore','Ripristina'),('restore-ham','Ripristina e impara'),('learn-spam','Impara spam'),('learn-ham','Impara non spam'),('move-spam','Sposta nello spam'),('report-spam','Impara e sposta'))) + '</div><label><input type="checkbox" name="confirm" value="1" required> Confermo l’azione</label><p class="tiny muted">Seleziona i messaggi, poi conferma e premi un’azione compatibile. Controlla l’esito in Operazioni.</p></div></form>'
        if rows:
            body += '<div class="scroll" tabindex="0" role="region" aria-label="Messaggi quarantena"><table class="qtable"><thead><tr><th scope="col">Sel.</th><th scope="col">Oggetto / mittente</th><th scope="col">Casella / data UTC</th><th scope="col">Score / soglia</th><th scope="col">Stato / apprendimento</th><th scope="col">Dettagli</th></tr></thead><tbody>'
        for r in rows[:size]:
            title, sender = metadata(r)
            status = r['state']
            cls = 'state-good' if status.startswith('Ripristinato') else 'state-warn' if status == 'Esito da verificare' else ''
            queued = pending.get((r['account'], r['folder'], r['validity'], r['uid']))
            row_actions=[]
            institutional=bool(r['account_institution']) or _mg_context316.institution(r['account_user']) or _mg_context316.institution(r['account_host'])
            if status=='Disponibile' and r['folder']==r['account_junk']:
                row_actions.append('restore')
                if not institutional and r['trained'] is None:row_actions.append('restore-ham')
            if not institutional and r['trained'] is None:row_actions.extend(('learn-spam','learn-ham'))
            if not institutional and status=='INBOX' and r['folder']=='INBOX' and r['trained']!='ham':
                row_actions.extend(('move-spam','report-spam'))
            body += '<tr><td>' + ('<input type="checkbox" form="bulkq" name="item_' + str(r['id']) + '" value="1" data-actions="' + _mg_context316.e(' '.join(row_actions)) + '" aria-label="Seleziona messaggio ' + _mg_context316.e(r['id']) + '">' if r['id'] in eligible and row_actions else '—') + '</td><td class="qsubject"><strong title="' + _mg_context316.e(title or '(Oggetto non disponibile)') + '">' + _mg_context316.e(title or '(Oggetto non disponibile)') + '</strong><span class="muted" title="' + _mg_context316.e(sender or 'Mittente non disponibile') + '">' + _mg_context316.e(sender or 'Mittente non disponibile') + '</span></td><td>' + _mg_context316.e(r['label']) + '<span class="muted qline">' + _mg_context316.e(r['created']) + '</span></td><td>' + _mg_context316.e(r['score'] if r['score'] is not None else '—') + ' / ' + _mg_context316.e(r['threshold']) + '</td><td><span class="state ' + cls + '">' + _mg_context316.e(status) + '</span><span class="qline">' + _mg_context316.e({'spam': 'Spam', 'ham': 'Non spam'}.get(r['trained'], 'Non classificato')) + '</span>'
            if queued:
                body += '<a class="qline" href="/operations?batch=' + _mg_context316.e(queued[0]) + '">' + _mg_context316.e(queued[1]) + '</a>'
            body += '</td><td><details class="qdetails"><summary>Dettagli IMAP</summary><p>' + _mg_context316.e(r['folder']) + ' · UID ' + _mg_context316.e(r['uid']) + ' · UIDVALIDITY ' + _mg_context316.e(r['validity']) + '</p></details>' + _mg_context316.analysis_details(r['details'])
            if status in ('Disponibile', 'INBOX') and (not queued):
                body += '<details class="qdetails"><summary>Azioni singole</summary><p class="tiny muted">Se la coda è occupata, usa le azioni multiple anche per un solo messaggio.</p><form class="row-actions" method="post" action="/quarantine">' + _mg_context316.csrf() + '<input type="hidden" name="id" value="' + _mg_context316.e(r['id']) + '"><input type="hidden" name="identity" value="' + _mg_context316.quarantine_identity(r) + '"><input type="hidden" name="revision" value="' + _mg_context316.e(r['account_rev']) + '"><label><input type="checkbox" name="confirm" value="1" required> Confermo l’azione su questo messaggio</label>'
                if not r['trained']:
                    body += _mg_context316.btn('learn-spam', 'Impara spam') + _mg_context316.btn('learn-ham', 'Impara non spam')
                elif r['trained'] == 'spam':
                    body += _mg_context316.btn('correct-ham', 'Correggi in non spam')
                elif r['trained'] == 'ham':
                    body += _mg_context316.btn('correct-spam', 'Correggi in spam')
                if status == 'INBOX':
                    body += _mg_context316.btn('move-spam', 'Sposta nello spam del provider')
                    if r['trained'] != 'ham':
                        body += _mg_context316.btn('report-spam', 'Impara spam e sposta')
                if status == 'Disponibile':
                    body += _mg_context316.btn('restore', 'Ripristina in INBOX')
                    if not r['trained']:
                        body += _mg_context316.btn('restore-ham', 'Ripristina e impara non spam')
                body += '</form></details>'
            elif status == 'Esito da verificare':
                body += '<p class="warning">Verifica nel client; nessuna ripetizione automatica.</p>'
            body += '</td></tr>'
        if rows:
            body += '</tbody></table></div>'
        body += '<div class="toolbar">' + (link(page_no - 1, 'Precedente') if page_no > 1 else '') + '<span>Pagina ' + str(page_no) + '</span>' + (link(page_no + 1, 'Successiva') if len(rows) > size else '') + '</div></section>'
        return _mg_context316.console_page('Quarantena e ripristino', 'Controlla i risultati, sposta manualmente i falsi negativi nello spam, recupera i falsi positivi e addestra il filtro.', '<section><p>Questa pagina mostra il registro locale, non tutta la cartella remota. <a class="btn" href="/training">Apri Spam del provider</a></p></section>'+body, message)
    _mg_context316.quarantine_page = quarantine_page

    @_mg_context316.serialized_account(lambda aid, *args, **kwargs: aid, background=False)
    def sync_quarantine(aid):
        if not 1 <= aid <= 2 ** 63 - 1:
            raise ValueError('Casella non valida')
        if _mg_context316.maintenance() or (_mg_context316.STATE / 'update-request.json').exists():
            raise ValueError('Aggiornamento in corso')
        if not _mg_context316.memory_available():
            raise ValueError('Risorse temporaneamente non disponibili, riprovare')
        with _mg_context316.db() as c:
            a = c.execute('SELECT * FROM accounts WHERE id=?', (aid,)).fetchone()
        if not a or a['folder'].upper() == 'INBOX':
            raise ValueError('Cartella spam non valida')
        with _mg_context316.mailbox(a) as client:
            total = _mg_context316.selected_count(client.select(_mg_context316.quote(a['folder']), readonly=True))
            validity = _mg_context316.response_int(client, 'UIDVALIDITY')
            if not total:
                return 0
            first = max(1, total - 19)
            rows = _mg_context316.ok(client.fetch(f'{first}:{total}', '(UID BODY.PEEK[HEADER.FIELDS (FROM SUBJECT)]<0.8192>)'))
            samples = {}
            sequences = set()
            used = 0
            for row in rows:
                if isinstance(row, bytes) and row.strip() == b')':
                    continue
                if not isinstance(row, tuple) or len(row) != 2 or (not isinstance(row[0], bytes)) or (not isinstance(row[1], bytes)):
                    raise ValueError('Risposta IMAP non interpretabile')
                meta, raw = row
                uids = _mg_context316.re.findall(b'\\bUID\\s+(\\d+)\\b', meta)
                seq = _mg_context316.re.match(b'^(\\d+)\\s+\\(', meta)
                if not seq or len(uids) != 1 or (not 1 <= int(uids[0]) <= 4294967295) or (not first <= int(seq[1]) <= total) or (int(seq[1]) in sequences) or (int(uids[0]) in samples) or (len(raw) > 8192):
                    raise ValueError('Identità messaggio non verificabile')
                uid = int(uids[0])
                sequences.add(int(seq[1]))
                used += len(raw)
                if len(samples) >= 20 or used > 20 * 8192:
                    raise ValueError('Risposta IMAP oltre limite')
                samples[uid] = raw if raw.endswith((b'\r\n\r\n', b'\n\n')) else b''
        with _mg_context316.LOCK, _mg_context316.db() as c:
            if _mg_context316.maintenance() or (_mg_context316.STATE / 'update-request.json').exists():
                raise ValueError('Aggiornamento in corso')
            fresh = c.execute('SELECT rev,folder FROM accounts WHERE id=?', (aid,)).fetchone()
            if not fresh or fresh['rev'] != a['rev'] or fresh['folder'] != a['folder']:
                raise ValueError('Casella modificata: ripeti la sincronizzazione')
            for uid, raw in sorted(samples.items()):
                _mg_context316.remember_sample(c, aid, a['folder'], validity, uid, None, raw, 'Disponibile')
            _mg_context316.event(c, aid, None, None, 'Sincronizzazione cartella spam in sola lettura: ' + str(len(samples)))
        return len(samples)
    _mg_context316.sync_quarantine = sync_quarantine

    def queue_junk_sync(aid):
        with _mg_context316.LOCK, _mg_context316.db() as c:
            a = c.execute('SELECT * FROM accounts WHERE id=?', (aid,)).fetchone()
            if not a or not a['enabled'] or a['folder'].upper() == 'INBOX' or _mg_context316.restricted_account(a):
                raise ValueError('Casella non disponibile per la sincronizzazione automatica')
            c.execute('DELETE FROM junk_seen_v290 WHERE account=?', (aid,))
            c.execute('INSERT OR REPLACE INTO junk_sync_v290(account,rev,folder,generation) VALUES(?,?,?,?)', (aid, a['rev'], a['folder'], _mg_context316.secrets.token_hex(16)))
        _mg_context316.WAKE.set()
    _mg_context316.queue_junk_sync = queue_junk_sync

    def junk_headers(client, uids):
        if not uids:
            return {}
        if len(uids) > 64:
            raise ValueError('Lotto non valido')
        wanted = set(uids)
        result = {}
        rows = _mg_context316.ok(client.uid('FETCH', ','.join(map(str, uids)), '(UID BODY.PEEK[HEADER.FIELDS (FROM SUBJECT)]<0.8192>)'))
        for row in rows:
            if row is None or (isinstance(row, bytes) and row.strip() == b')'):
                continue
            if not isinstance(row, tuple) or len(row) != 2 or (not isinstance(row[0], bytes)) or (not isinstance(row[1], bytes)):
                raise ValueError('Risposta IMAP non interpretabile')
            meta, raw = row
            ids = _mg_context316.re.findall(b'\\bUID\\s+(\\d+)\\b', meta)
            if len(ids) != 1 or int(ids[0]) not in wanted or int(ids[0]) in result or (len(raw) > 8192):
                raise ValueError('Identità messaggio non verificabile')
            result[int(ids[0])] = raw if raw.endswith((b'\r\n\r\n', b'\n\n')) else b''
        return result
    _mg_context316.junk_headers = junk_headers

    @_mg_context316.serialized_account(lambda aid, *args, **kwargs: aid, background=True)
    def junk_sync_step(aid):
        if _mg_context316.maintenance() or (_mg_context316.STATE / 'update-request.json').exists():
            return
        now = int(_mg_context316.time.time())
        with _mg_context316.db() as c:
            j = c.execute('SELECT * FROM junk_sync_v290 WHERE account=? AND next_try<=?', (aid, now)).fetchone()
            a = c.execute('SELECT * FROM accounts WHERE id=? AND enabled=1', (aid,)).fetchone()
        if not j or not a:
            return
        if _mg_context316.restricted_account(a):
            return
        if j['rev'] != a['rev'] or j['folder'] != a['folder'] or j['state'] == 'Completata':
            with _mg_context316.LOCK.shared(), _mg_context316.db() as c:
                current_job = c.execute('SELECT generation FROM junk_sync_v290 WHERE account=?', (aid,)).fetchone()
                if not _mg_context316.current(c, a) or not current_job or current_job[0] != j['generation']:
                    return
                c.execute('DELETE FROM junk_seen_v290 WHERE account=?', (aid,))
                c.execute('INSERT OR REPLACE INTO junk_sync_v290(account,rev,folder,generation) VALUES(?,?,?,?)', (aid, a['rev'], a['folder'], _mg_context316.secrets.token_hex(16)))
                j = c.execute('SELECT * FROM junk_sync_v290 WHERE account=?', (aid,)).fetchone()
        gen = j['generation']
        search_account = dict(a, rev=gen)
        try:
            with _mg_context316.mailbox(a) as client:
                _mg_context316.verify_junk(client, a)
                total = _mg_context316.selected_count(client.select(_mg_context316.quote(a['folder']), readonly=True))
                validity = _mg_context316.response_int(client, 'UIDVALIDITY')
                upper = _mg_context316.response_int(client, 'UIDNEXT') - 1
                if j['validity'] is not None and j['validity'] != validity:
                    observed = 'Errore: UIDVALIDITY cambiata a ' + str(validity)
                    with _mg_context316.LOCK.shared(), _mg_context316.db() as c:
                        fresh = c.execute('SELECT generation,state FROM junk_sync_v290 WHERE account=?', (aid,)).fetchone()
                        if not _mg_context316.current(c, a) or not fresh or fresh['generation'] != gen:
                            return
                        if fresh['state'] != observed:
                            c.execute('UPDATE junk_sync_v290 SET state=?,next_try=?,updated=? WHERE account=? AND generation=?', (observed, now + 60, now, aid, gen))
                            return
                        c.execute('DELETE FROM junk_seen_v290 WHERE account=?', (aid,))
                        c.execute('INSERT OR REPLACE INTO junk_sync_v290(account,rev,folder,generation) VALUES(?,?,?,?)', (aid, a['rev'], a['folder'], _mg_context316.secrets.token_hex(16)))
                        _mg_context316.event(c, aid, None, None, 'Cartella spam: nuova UIDVALIDITY verificata; sincronizzazione in sola lettura riavviata')
                    _mg_context316.invalidate_search(search_account, a['folder'], j['validity'])
                    return
                target = upper if j['upper_uid'] is None else j['upper_uid']
                if upper < target:
                    raise ValueError('UIDNEXT inatteso')
                cursor = j['cursor']
                if cursor < target:
                    items, end, _ = _mg_context316.scan_search(client, search_account, a['folder'], validity, cursor, target, max(total, j['total'] or 0), True)
                    batch = items[:64]
                    headers = _mg_context316.junk_headers(client, batch)
                    missing = set(batch) - set(headers)
                    if missing:
                        for uid in missing:
                            replies = _mg_context316.ok(client.uid('SEARCH', None, 'UID', str(uid), 'UNDELETED'))
                            if replies != [b''] and replies != [None]:
                                raise ValueError('FETCH incompleto: nuovo tentativo')
                    next_cursor = batch[-1] if len(items) > 64 else end
                else:
                    headers = {}
                    next_cursor = target
            if _mg_context316.maintenance() or (_mg_context316.STATE / 'update-request.json').exists():
                return
            with _mg_context316.LOCK.shared(), _mg_context316.db() as c:
                fresh = c.execute('SELECT generation,refresh_requested FROM junk_sync_v290 WHERE account=?', (aid,)).fetchone()
                if not _mg_context316.current(c, a) or not fresh or fresh[0] != gen:
                    return
                for uid, raw in headers.items():
                    c.execute("UPDATE quarantine SET state='Disponibile' WHERE account=? AND folder=? AND validity=? AND uid=? AND state='Non presente (sincronizzato)'", (aid, a['folder'], validity, uid))
                    _mg_context316.remember_sample(c, aid, a['folder'], validity, uid, None, raw, 'Disponibile')
                    c.execute('INSERT OR IGNORE INTO junk_seen_v290 VALUES(?,?,?)', (aid, gen, uid))
                seen = c.execute('SELECT COUNT(*) FROM junk_seen_v290 WHERE account=? AND generation=?', (aid, gen)).fetchone()[0]
                complete = next_cursor >= target
                if complete:
                    _mg_context316.invalidate_search(search_account, a['folder'], validity)
                    c.execute("UPDATE quarantine SET state='Identità IMAP superata' WHERE account=? AND folder=? AND validity!=? AND state='Disponibile'", (aid, a['folder'], validity))
                    c.execute("UPDATE quarantine SET state='Non presente (sincronizzato)' WHERE account=? AND folder=? AND validity=? AND uid<=? AND state='Disponibile' AND NOT EXISTS (SELECT 1 FROM junk_seen_v290 z WHERE z.account=? AND z.generation=? AND z.uid=quarantine.uid)", (aid, a['folder'], validity, target, aid, gen))
                    c.execute('DELETE FROM junk_seen_v290 WHERE account=? AND generation=?', (aid, gen))
                c.execute('UPDATE junk_sync_v290 SET validity=?,upper_uid=?,cursor=?,seen=?,total=?,state=?,next_try=?,updated=?,refresh_requested=? WHERE account=? AND generation=?', (validity, target, next_cursor, seen, total if j['total'] is None else j['total'], 'Completata' if complete else 'In corso', now + 21600 if complete and (not fresh['refresh_requested']) else now, now, 0 if complete else fresh['refresh_requested'], aid, gen))
        except Exception as exc:
            if j['validity'] is not None:
                _mg_context316.invalidate_search(search_account, a['folder'], j['validity'])
            with _mg_context316.LOCK.shared(), _mg_context316.db() as c:
                c.execute('UPDATE junk_sync_v290 SET state=?,next_try=?,updated=? WHERE account=? AND generation=?', ('Errore: ' + type(exc).__name__, now + 60, now, aid, gen))
            _mg_context316.recovery_backoff(a, exc)
            _mg_context316.LOG.warning('Sincronizzazione spam account %s: %s', aid, type(exc).__name__)
    _mg_context316.junk_sync_step = junk_sync_step

    @_mg_context316.serialized_account(lambda ident, *args, **kwargs: _mg_context316.quarantine_account(ident), background=False)
    def move_selected_spam(ident, identity=None, revision=None):
        _mg_context316.manual_guard()
        with _mg_context316.LOCK.shared():
            with _mg_context316.db() as c:
                q = c.execute('SELECT * FROM quarantine WHERE id=?', (ident,)).fetchone()
                if not q or q['folder'] != 'INBOX' or q['state'] != 'INBOX':
                    raise ValueError('Seleziona un messaggio ancora in INBOX')
                if identity is not None and (not _mg_context316.hmac.compare_digest(identity, _mg_context316.quarantine_identity(q))):
                    raise ValueError('Messaggio cambiato')
                a = c.execute('SELECT * FROM accounts WHERE id=?', (q['account'],)).fetchone()
                if not a or _mg_context316.restricted_account(a) or _mg_context316.move_blocked(c, a['id']):
                    raise ValueError('Casella non autorizzata o spostamento precedente da verificare')
                if revision is not None and revision != str(a['rev']):
                    raise ValueError('Casella modificata: ricarica la quarantena')
                if q['trained'] == 'ham' or c.execute('SELECT 1 FROM restore_exceptions WHERE account=? AND validity=? AND uid=?', (a['id'], q['validity'], q['uid'])).fetchone():
                    raise ValueError('Messaggio protetto come non spam: rivedere dal client')
            with _mg_context316.mailbox(a) as client:
                if b'MOVE' not in b' '.join(_mg_context316.ok(client.capability())).upper().split():
                    raise ValueError('Server senza MOVE')
                dest_validity = _mg_context316.verify_junk(client, a)
                dest_floor = _mg_context316.optional_uidnext(client)
                _mg_context316.ok(client.select('INBOX', readonly=False))
                if _mg_context316.response_int(client, 'UIDVALIDITY') != q['validity']:
                    raise ValueError('UIDVALIDITY cambiata')
                parts = _mg_context316.ok(client.uid('FETCH', str(q['uid']), '(UID BODY.PEEK[HEADER]<0.65536>)'))
                _mg_context316.checked_fetch_v323(client,parts,a,q['folder'],q['validity'],q['uid'])
                chunks = [x[1] for x in parts if isinstance(x, tuple) and isinstance(x[1], bytes)]
                if len(chunks) != 1 or not 0 < len(chunks[0]) < 65536 or (not chunks[0].endswith((b'\r\n\r\n', b'\n\n'))):
                    raise ValueError('Intestazione non verificabile')
                _mg_context316.manual_guard()
                with _mg_context316.db() as c:
                    has_protected = bool(c.execute('SELECT 1 FROM professional_protected WHERE account=? LIMIT 1', (a['id'],)).fetchone())
                full = None
                if has_protected or dest_floor is not None:
                    try:
                        full = _mg_context316.fetch_full_verified(client, q['uid'])
                    except _mg_context316.imaplib.IMAP4.abort:
                        raise
                    except (ValueError, RuntimeError, _mg_context316.imaplib.IMAP4.error):
                        if has_protected:
                            raise
                    if has_protected:
                        with _mg_context316.db() as c:
                            if _mg_context316.exact_protected(c, a, full):
                                raise ValueError('Messaggio protetto per impronta: rivedere la classificazione')
                with _mg_context316.db() as c:
                    _mg_context316.begin_move(c, a['id'], 'INBOX', q['validity'], q['uid'], 'manual-spam')
                    _mg_context316.save_move_evidence(c, a, a['folder'], dest_validity, dest_floor, full)
                    c.execute("UPDATE quarantine SET state='Esito da verificare' WHERE id=?", (ident,))
                    _mg_context316.event(c, a['id'], q['uid'], q['score'], 'Tentativo MOVE manuale')
                try:
                    client.response('COPYUID')
                    _mg_context316.ok(client.uid('MOVE', str(q['uid']), _mg_context316.quote(a['folder'])))
                    dest = _mg_context316.copyuid(client, q['uid'])
                    if dest and dest[0] != dest_validity:
                        dest = None
                    with _mg_context316.db() as c:
                        if dest:
                            _mg_context316.remember_sample(c, a['id'], a['folder'], dest[0], dest[1], q['score'], chunks[0], 'Disponibile')
                            target = c.execute('SELECT id FROM quarantine WHERE account=? AND folder=? AND validity=? AND uid=?', (a['id'], a['folder'], dest[0], dest[1])).fetchone()[0]
                            source = c.execute('SELECT base,adjustment,details FROM message_analysis WHERE id=?', (ident,)).fetchone()
                            if source:
                                c.execute('INSERT OR IGNORE INTO message_analysis VALUES(?,?,?,?)', (target, *source))
                            if q['trained']:
                                c.execute('UPDATE quarantine SET trained=COALESCE(trained,?) WHERE id=?', (q['trained'], target))
                        c.execute("UPDATE quarantine SET state='Spostato' WHERE id=?", (ident,))
                        _mg_context316.count_move(c, a['id'], True, dest)
                        c.execute('DELETE FROM move_intent WHERE account=?', (a['id'],))
                        c.execute('UPDATE accounts SET enabled=?,active=?,status=? WHERE id=?', (a['enabled'], a['active'], a['status'], a['id']))
                        _mg_context316.event(c, a['id'], q['uid'], q['score'], 'MOVE manuale accettato dal server' if dest else 'MOVE manuale accettato senza COPYUID')
                except BaseException:
                    with _mg_context316.db() as c:
                        c.execute("UPDATE accounts SET active=0,enabled=0,rev=rev+1,status='Esito MOVE incerto: verificare la casella' WHERE id=?", (a['id'],))
                    raise
        return 'Messaggio spostato nello spam del provider.' if dest else 'MOVE accettato; UID di destinazione non noto. Sincronizza lo spam del provider.'
    _mg_context316.move_selected_spam = move_selected_spam

    @_mg_context316.serialized_account(lambda d, *args, **kwargs: int(_mg_context316.field(d, 'id', 20)) if _mg_context316.field(d, 'action', 20) in ('sync', 'sync-full', 'sync-stop') else _mg_context316.quarantine_account(int(_mg_context316.field(d, 'id', 20))))
    def quarantine_action(d, require_identity=False):
        action = _mg_context316.field(d, 'action', 20)
        ident = int(_mg_context316.field(d, 'id', 20))
        if not 1 <= ident <= 2 ** 63 - 1:
            raise ValueError('Identificativo non valido')
        if action == 'sync':
            return 'Sincronizzazione completata: ' + str(_mg_context316.sync_quarantine(ident)) + ' messaggi rilevati.'
        if action == 'sync-full':
            _mg_context316.queue_junk_sync(ident)
            return 'Sincronizzazione completa accodata; avanza in background. Vedi stato in Quarantena.'
        if action == 'sync-stop':
            with _mg_context316.LOCK, _mg_context316.db() as c:
                c.execute('DELETE FROM junk_sync_v290 WHERE account=?', (ident,))
                c.execute('DELETE FROM junk_seen_v290 WHERE account=?', (ident,))
            return 'Sincronizzazione periodica disattivata.'
        if action in ('correct-ham', 'correct-spam'):
            if d.get('confirm') != ['1']:
                raise ValueError('Conferma richiesta')
            return _mg_context316.correct_learning(ident, action[8:], _mg_context316.field(d, 'identity', 64) if require_identity else None, _mg_context316.field(d, 'revision', 20) if require_identity else None)
        if action not in ('restore', 'restore-ham', 'learn-spam', 'learn-ham', 'move-spam', 'report-spam') or d.get('confirm') != ['1']:
            raise ValueError('Conferma richiesta')
        if action == 'move-spam':
            return _mg_context316.move_selected_spam(ident, _mg_context316.field(d, 'identity', 64) if require_identity else None, _mg_context316.field(d, 'revision', 20) if require_identity else None)
        if action == 'report-spam':
            with _mg_context316.LOCK:
                with _mg_context316.db() as c:
                    q = c.execute('SELECT * FROM quarantine WHERE id=?', (ident,)).fetchone()
                    if not q or q['folder'] != 'INBOX' or q['state'] != 'INBOX':
                        raise ValueError('Seleziona un messaggio INBOX')
                    if require_identity and (not _mg_context316.hmac.compare_digest(_mg_context316.field(d, 'identity', 64), _mg_context316.quarantine_identity(q))):
                        raise ValueError('Messaggio cambiato')
                    a = c.execute('SELECT rev FROM accounts WHERE id=?', (q['account'],)).fetchone()
                    if not a:
                        raise ValueError('Casella non disponibile')
                    if require_identity and _mg_context316.field(d, 'revision', 20) != str(a['rev']):
                        raise ValueError('Casella modificata: ricarica la quarantena')
                return _mg_context316.train_and_report(dict(account=q['account'], rev=a['rev'], folder=q['folder'], validity=q['validity'], uid=q['uid'], action='report-spam'))
        restore = action in ('restore', 'restore-ham')
        learn = action != 'restore'
        if _mg_context316.maintenance() or (_mg_context316.STATE / 'update-request.json').exists():
            raise ValueError('Aggiornamento in corso')
        if not _mg_context316.memory_available():
            raise ValueError('Risorse temporaneamente non disponibili, riprovare')
        with _mg_context316.LOCK if learn else _mg_context316.LOCK.shared():
            with _mg_context316.db() as c:
                q = c.execute('SELECT * FROM quarantine WHERE id=?', (ident,)).fetchone()
                if not q or q['state'] not in ('Disponibile', 'INBOX') or (restore and (q['state'] != 'Disponibile' or q['folder'].upper() == 'INBOX')):
                    raise ValueError('Messaggio non disponibile')
                if require_identity and (not _mg_context316.hmac.compare_digest(_mg_context316.field(d, 'identity', 64), _mg_context316.quarantine_identity(q))):
                    raise ValueError('Messaggio cambiato: ricarica la quarantena')
                a = c.execute('SELECT * FROM accounts WHERE id=?', (q['account'],)).fetchone()
                if not a:
                    raise ValueError('Casella non disponibile')
                if require_identity and _mg_context316.field(d, 'revision', 20) != str(a['rev']):
                    raise ValueError('Casella modificata: ricarica la quarantena')
                if restore and q['folder'] != a['folder']:
                    raise ValueError('La cartella spam configurata è cambiata')
                batch318 = _mg_context316.batch_guard_v318(c, a) if restore else False
                if restore and _mg_context316.move_blocked(c, a['id']):
                    raise ValueError('Spostamento precedente da verificare in Diagnostica')
                if learn and q['trained']:
                    raise ValueError('Messaggio già classificato: per recuperarlo usa Solo ripristino')
                if learn and _mg_context316.restricted_account(a):
                    raise ValueError('Training istituzionale sospeso: usa Solo ripristino')
            with _mg_context316.mailbox(a) as client:
                caps = b' '.join(_mg_context316.ok(client.capability())).upper().split() if restore else ()
                if restore and b'MOVE' not in caps:
                    raise ValueError('MOVE non supportato')
                if restore:
                    _mg_context316.ok(client.select('INBOX', readonly=True))
                    target_validity = _mg_context316.response_int(client, 'UIDVALIDITY')
                    target_floor = _mg_context316.optional_uidnext(client)
                    _mg_context316.verify_junk(client, a)
                _mg_context316.ok(client.select(_mg_context316.quote(q['folder']), readonly=not restore))
                if _mg_context316.response_int(client, 'UIDVALIDITY') != q['validity']:
                    raise ValueError('Identità della cartella cambiata: recuperare dal client di posta')
                meta = _mg_context316.ok(client.uid('FETCH', str(q['uid']), '(UID RFC822.SIZE)'))
                _mg_context316.checked_fetch_v323(client,meta,a,q['folder'],q['validity'],q['uid'])
                sizes = [int(x[1]) for item in meta if isinstance(item, bytes) for x in _mg_context316.re.finditer(b'RFC822\\.SIZE\\s+(\\d+)', item)]
                if len(sizes) != 1:
                    raise ValueError('Messaggio non identificabile')
                if _mg_context316.maintenance() or (_mg_context316.STATE / 'update-request.json').exists():
                    raise ValueError('Aggiornamento in corso')
                gm_id = _mg_context316.mg316_gmail_id(client, q['uid']) if restore and b'X-GM-EXT-1' in caps else None
                full = None
                if learn:
                    if sizes[0] > _mg_context316.MAX_BYTES:
                        raise ValueError('Messaggio troppo grande per addestramento: usa il solo ripristino')
                    parts = _mg_context316.ok(client.uid('FETCH', str(q['uid']), f'(UID BODY.PEEK[]<0.{_mg_context316.MAX_BYTES + 1}>)'))
                    _mg_context316.checked_fetch_v323(client,parts,a,q['folder'],q['validity'],q['uid'])
                    chunks = [p[1] for p in parts if isinstance(p, tuple) and isinstance(p[1], bytes)]
                    if len(chunks) != 1 or len(chunks[0]) != sizes[0]:
                        raise ValueError('Messaggio incompleto')
                    full = chunks[0]
                    mode = '--spam' if action == 'learn-spam' else '--ham'
                    learned = _mg_context316.record_learning(a, q['folder'], q['validity'], q['uid'], _mg_context316.clean_headers(chunks[0]), mode[2:])
                    with _mg_context316.db() as c:
                        c.execute('UPDATE quarantine SET trained=? WHERE id=?', (mode[2:], ident))
                        if mode == '--ham' and q['folder'].upper() == 'INBOX':
                            c.execute('INSERT OR IGNORE INTO restore_exceptions VALUES(?,?,?)', (a['id'], q['validity'], q['uid']))
                        _mg_context316.event(c, a['id'], q['uid'], q['score'], 'Apprendimento locale: ' + mode[2:])
                if restore:
                    if full is None and sizes[0] <= _mg_context316.MAX_BYTES:
                        try:
                            full = _mg_context316.fetch_full_verified(client, q['uid'], sizes[0])
                        except _mg_context316.imaplib.IMAP4.abort:
                            raise
                        except (ValueError, RuntimeError, _mg_context316.imaplib.IMAP4.error):
                            full = None
                    if _mg_context316.maintenance() or (_mg_context316.STATE / 'update-request.json').exists():
                        raise ValueError('Aggiornamento in corso: eventuale apprendimento già registrato; ripeti solo il ripristino')
                    with _mg_context316.db() as c:
                        if batch318:
                            c.execute('BEGIN IMMEDIATE')
                            _mg_context316.batch_guard_v318(c, a)
                        protection = _mg_context316.protect_exact(c, a, full) if full is not None else False
                        resume = bool(_mg_context316.professional_policy(c, a['id'])['resume_restore'])
                        _mg_context316.begin_move(c, a['id'], q['folder'], q['validity'], q['uid'], 'restore')
                        _mg_context316.save_move_evidence(c, a, 'INBOX', target_validity, target_floor, full)
                        c.execute("UPDATE quarantine SET state='Esito da verificare' WHERE id=?", (ident,))
                        if batch318:
                            c.execute("UPDATE accounts SET status=? WHERE id=?", (_mg_context316.BATCH_STATUS_V318, a["id"]))
                        else:
                            # Recovery owns the suspension, so a verified residual
                            # restore must not invalidate its original mode ticket.
                            ticket=c.execute("SELECT 1 FROM restore_resume_v446 WHERE account=? AND rev=?",(a['id'],a['rev'])).fetchone()
                            if ticket:
                                c.execute("UPDATE accounts SET enabled=0,active=0,status='Ripristino recuperato: filtro sospeso fino a fine coda' WHERE id=? AND rev=?",(a['id'],a['rev']))
                            else:
                                c.execute("UPDATE accounts SET enabled=0,active=0,rev=rev+1,status='Ripristino quarantena: filtro sospeso' WHERE id=?", (a['id'],))
                    client.response('COPYUID')
                    _mg_context316.ok(client.uid('MOVE', str(q['uid']), 'INBOX'))
                    dest = _mg_context316.copyuid(client, q['uid'])
                    if dest and dest[0] != target_validity:
                        dest = None
                    if dest is None and gm_id is not None:
                        dest = _mg_context316.mg316_gmail_destination(client, gm_id, target_validity)
                    with _mg_context316.db() as c:
                        if dest:
                            c.execute('INSERT OR IGNORE INTO restore_exceptions VALUES(?,?,?)', (a['id'], dest[0], dest[1]))
                        c.execute('UPDATE quarantine SET state=? WHERE id=?', ('Ripristinato' if dest else 'Ripristinato · UID non noto', ident))
                        unresolved_restore=bool((batch318 or ticket) and not dest and not protection)
                        if unresolved_restore:
                            c.execute("UPDATE quarantine SET state='Esito da verificare' WHERE id=?",(ident,))
                        else:
                            c.execute('DELETE FROM move_intent WHERE account=?', (a['id'],))
                        _mg_context316.event(c, a['id'], q['uid'], q['score'], 'Ripristino quarantena confermato' if dest else 'Ripristino quarantena: UID destinazione non noto')
                        if batch318:
                            if dest and protection and resume and not _mg_context316.move_blocked(c, a['id']) and not _mg_context316.restricted_account(a) and not _mg_context316.batch_uncertain_v318(c, a['id']):
                                if c.execute("UPDATE accounts SET status=? WHERE id=? AND rev=? AND enabled=0 AND active=0", (_mg_context316.BATCH_STATUS_V318,a['id'],a['rev'])).rowcount == 1:
                                    _mg_context316.batch_mark_v318(c,a['id'])
                                    return 'Ripristino confermato e protezione salvata; filtro sospeso fino alla fine del blocco.'
                            _mg_context316.batch_review_v318(c,a['id'],_mg_context316.BATCH_V318.get()[1],'UID o protezione non confermati')
                            return 'Ripristino da verificare: filtro della casella sospeso; blocco interrotto.'
                        if ticket:
                            if unresolved_restore:
                                c.execute("UPDATE restore_resume_v446 SET safe_active=0 WHERE account=? AND rev=?",(a['id'],a['rev']))
                            c.execute("UPDATE accounts SET status='Recupero completamento coda: ripresa filtro programmata' WHERE id=? AND rev=? AND enabled=0 AND active=0",(a['id'],a['rev']))
                            return 'Ripristino registrato; ripresa filtro al termine della coda dopo verifica.'
                        if dest and protection and resume and (not _mg_context316.move_blocked(c, a['id'])) and (not _mg_context316.restricted_account(a)):
                            c.execute("UPDATE accounts SET enabled=?,active=?,status=? WHERE id=?", (a['enabled'], a['active'], _mg_context316.restore_status_v320(a['enabled'],a['active']), a['id']))
                            _mg_context316.event(c, a['id'], dest[1], None, 'Ripresa filtro dopo ripristino verificato')
                            return 'Ripristino confermato e protezione salvata; '+ _mg_context316.restore_status_v320(a['enabled'],a['active'])+'.'
                    return 'Ripristino completato' + (' e apprendimento non spam registrato' if learn else '') + '. Filtro della casella in pausa.' if dest else 'MOVE accettato, UID di destinazione non noto. Controlla INBOX prima di riattivare il filtro.'
        return 'Apprendimento registrato. Nessun messaggio spostato.'
    _mg_context316.quarantine_action = quarantine_action
