#!/usr/bin/env python3
"""Materialize MailGuard 4.4.9 from published 4.4.8, without changing IPTM."""
import hashlib,json,pathlib,re,zipfile
ROOT=pathlib.Path(__file__).resolve().parents[1]
old=ROOT/'mailguard/4.4.8';new=ROOT/'mailguard/4.4.9'
def replace(s,a,b):
    if s.count(a)!=1:raise ValueError('Template drift: '+a[:120])
    return s.replace(a,b)
if new.exists():
    assert (new/'build_449.py').is_file()
    raise SystemExit(0)
for p in sorted(old.rglob('*')):
    if not p.is_file() or p.suffix not in ('.py','.sh','.md') or p.name.startswith('AGGIORNA_'):continue
    dest=new/str(p.relative_to(old)).replace('_448.py','_449.py')
    dest.parent.mkdir(parents=True,exist_ok=True)
    s=p.read_text()
    if p.name=='test_spam_448.py':s=s.replace("'version':'4.4.9'","'version':'4.4.10'")
    s=s.replace('4.4.8','4.4.9').replace('_448.py','_449.py').replace('register_448','register_449').replace('known448.json','known449.json').replace('ACCESSIBILITY_448.json','ACCESSIBILITY_449.json')
    s=re.sub(r'\b(test_[a-z_]+|build|install)_448\b',r'\1_449',s)
    dest.write_text(s)
with zipfile.ZipFile(old/'MailGuard_Rspamd_4.4.8_UPDATE_SSH.zip') as z:
    m=json.loads(z.read('manifest.json'));assert m['version']=='4.4.8'
    h=tuple(hashlib.sha256(z.read(k)).hexdigest() for k in ('mailguard.py','mailguard_modules316.zip'))
    assert h==tuple(m['sha256'][k] for k in ('mailguard.py','mailguard_modules316.zip'))
p=new/'backup_admin.py';s=p.read_text()
s=replace(s,"PATTERN=re.compile(",f"KNOWN['4.4.8']={h!r}\nPATTERN=re.compile(")
s=s.replace("'4.4.7') and target=='4.4.9'","'4.4.7','4.4.8') and target=='4.4.9'").replace("'4.4.7') and enabled==0","'4.4.7','4.4.8') and enabled==0")
p.write_text(s)
p=new/'install_449.py';p.write_text(p.read_text().replace('4.4.7/4.4.9.','4.4.7/4.4.8/4.4.9.'))
p=new/'test_deployment_449.py';s=p.read_text()
s=replace(s,"prev447,new=[payload(p) for p in sys.argv[1:]]","prev447,prev448,new=[payload(p) for p in sys.argv[1:]]")
s=replace(s,"package=Path(sys.argv[24]).resolve()","package=Path(sys.argv[25]).resolve()")
s=replace(s,"'4.4.7':prev447,'4.4.9':new","'4.4.7':prev447,'4.4.8':prev448,'4.4.9':new")
s=replace(s,"('4.4.7',prev447)]:","('4.4.7',prev447),('4.4.8',prev448)]:")
p.write_text(s)



src=new/'src/mailguard_modules316'
p=src/'u19_training.py';s=p.read_text()
anchor="    def training_page(session, query=None, message=''):"
s=replace(s,anchor,'''    def handled_sql_v449():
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

'''+anchor)
s=replace(s,"        refresh420=_mg_context316.field(query,'refresh',1,False)=='1'","        refresh420=_mg_context316.field(query,'refresh',1,False)=='1'\n        show_all=_mg_context316.field(query,'show',3,False)=='all'")
s=replace(s,"            list403={'trusted':set(),'blocked':set()}","""            treated449=set(trained)
            treated449.update(r[0] for r in c.execute('SELECT q.uid FROM quarantine q WHERE q.account=? AND q.folder=? AND q.validity=? AND q.uid IN ('+marks403+') AND '+_mg_context316.handled_sql_v449(),(aid,folder,validity,*visible403)))
            treated449.update(r[0] for r in c.execute('SELECT uid FROM treated_lists_v449 WHERE account=? AND folder=? AND validity=? AND uid IN ('+marks403+')',(aid,folder,validity,*visible403)))
            if folder=='INBOX':
                treated449.update(r[0] for r in c.execute('SELECT uid FROM restore_exceptions WHERE account=? AND validity=? AND uid IN ('+marks403+')',(aid,validity,*visible403)))
            uncertain449={r[0] for r in c.execute("SELECT uid FROM quarantine WHERE account=? AND folder=? AND validity=? AND state='Esito da verificare'",(aid,folder,validity))}
            uncertain449.update(r[0] for r in c.execute('SELECT uid FROM move_intent WHERE account=? AND folder=? AND validity=?',(aid,folder,validity)))
            treated449.difference_update(uncertain449|queued403)
            list403={'trusted':set(),'blocked':set()}""")
s=replace(s,"        body += '<form id=\"training-selection\"","""        hidden449=sum(r[1] in treated449 for r in rows)
        if not show_all:rows=[r for r in rows if r[1] not in treated449]
        view_params={'id':aid,'folder':folder,'page':page_no,'per_page':size,'q':search}
        if not show_all:view_params['show']='all'
        body+='<p role="status">'+str(hidden449)+' messaggi già trattati nella pagina. '+('Archivio incluso.' if show_all else 'Sono nascosti dalla lista di lavoro.')+' <a class="btn secondary" href="/training?'+_mg_context316.e(_mg_context316.urllib.parse.urlencode(view_params))+'">'+('Solo da trattare' if show_all else 'Mostra anche già trattati')+'</a></p>'
        if not rows:body+='<p>Nessun messaggio da trattare in questa pagina. Usa la navigazione per le altre pagine del provider.</p>'
        body += '<form id="training-selection" """.rstrip())
# Keep the marker and ordinary manual-learning rows across view cleanup.
s=replace(s,"            state403 = 'In coda' if uid in queued403 else","            state403 = 'In coda' if uid in queued403 else")
s=replace(s,"            actions_row=[]","            if uid in treated449:state403+=' · Già trattato'\n            if uid in uncertain449:state403+=' · Esito da verificare'\n            actions_row=[]")
s=replace(s,"        view420['junk'] = junk","        view420['junk'] = junk\n        view420['show_all']=show_all")
s=replace(s,"'refresh':'1'}))","'refresh':'1',**({'show':'all'} if show_all else {})}))")
s=replace(s,"**({'q': search} if search else {})}))","**({'q': search} if search else {}),**({'show':'all'} if show_all else {})}))")
s=replace(s,"                    n = _mg_context316.junk_rules_v402(c, a, values, action)\n                    session","                    n = _mg_context316.junk_rules_v402(c, a, values, action)\n                    _mg_context316.mark_list_treated_v449(c,a['id'],a['folder'],f['validity'],ids)\n                    session")
s=replace(s,"                    for row,p in group:\n                        c.execute(\"UPDATE manual_tasks SET state='Completato',result=? WHERE id=? AND state='Differito'\"","                    if not combined:_mg_context316.mark_list_treated_v449(c,aid,a['folder'],first[3],ids)\n                    for row,p in group:\n                        c.execute(\"UPDATE manual_tasks SET state='Completato',result=? WHERE id=? AND state='Differito'\"")
s=replace(s,"    def recovery_enqueue_v319():","    def recovery_enqueue_v319(only=None):")
s=replace(s,"            selected=_mg_context316.recovery_plan_v319(c)","            selected=_mg_context316.recovery_plan_v319(c)\n            if only is not None:selected=[(k,oldids,p) for k,oldids,p in selected if set(oldids).issubset(only)]")
p.write_text(s)
p=src/'u02_storage.py';s=p.read_text()
# Initialize additive UI state immediately after existing schema initialization.
anchor="            c.execute(\"CREATE TABLE IF NOT EXISTS learning_history_v447"
s=replace(s,anchor,'''            c.execute("CREATE TABLE IF NOT EXISTS treated_lists_v449(account INTEGER NOT NULL,folder TEXT NOT NULL,validity INTEGER NOT NULL,uid INTEGER NOT NULL,created INTEGER NOT NULL,PRIMARY KEY(account,folder,validity,uid))")
            c.execute("CREATE TRIGGER IF NOT EXISTS mg_treated_delete_v449 AFTER DELETE ON accounts BEGIN DELETE FROM treated_lists_v449 WHERE account=OLD.id; END")
            c.execute("CREATE TABLE IF NOT EXISTS operation_archive_v449(task INTEGER PRIMARY KEY,archived INTEGER NOT NULL)")
            c.execute("CREATE TRIGGER IF NOT EXISTS mg_operation_archive_delete_v449 AFTER DELETE ON manual_tasks BEGIN DELETE FROM operation_archive_v449 WHERE task=OLD.id; END")
'''+anchor)
p.write_text(s)
p=src/'u17_quarantine.py';s=p.read_text()
s=replace(s,"'uncertain', 'trained', 'untrained')","'uncertain', 'trained', 'untrained', 'handled')")
s=replace(s,"        if state in states:\n            clauses.append(states[state])","""        if state in states:
            clauses.append(states[state])
        if state=='handled':
            clauses.append(_mg_context316.handled_sql_v449())
        elif state in ('all','available','untrained'):
            clauses.append("NOT "+_mg_context316.handled_sql_v449())
        elif state=='restored':
            clauses.append("NOT "+_mg_context316.handled_sql_v449())""")
s=replace(s,'href="/quarantine?kind=all&amp;state=restored">Ripristinati</a>','href="/quarantine?kind=all&amp;state=restored">Ripristini da verificare</a><a class="btn secondary" href="/quarantine?kind=all&amp;state=handled">Archivio già trattati</a>')
s=replace(s,"('all', 'Tutti'), ('available', 'Disponibile'), ('restored', 'Ripristinato'), ('uncertain', 'Esito incerto'), ('trained', 'Addestrato'), ('untrained', 'Non addestrato')","('all', 'Da trattare'), ('available', 'Disponibile'), ('restored', 'Ripristini da verificare'), ('uncertain', 'Esito incerto'), ('trained', 'Addestrati (storico)'), ('untrained', 'Non addestrato'), ('handled','Archivio già trattati')")
s=replace(s,"('Da verificare / ripristinabili', 'Ripristinati', 'Esito incerto', 'Addestrati')","('Disponibili nel registro', 'Ripristinati (storico)', 'Esito incerto', 'Addestrati (storico)')")
p.write_text(s)
p=src/'u12_dashboard.py';s=p.read_text()
s=replace(s,"END='rspamd'\").fetchone()[0]","END='rspamd' AND NOT \"+_mg_context316.handled_sql_v449()).fetchone()[0]")
p.write_text(s)
p=src/'u20_diagnostics.py';s=p.read_text()
anchor="    def operations_page(message='', query=None, session=None):"
s=replace(s,anchor,'''    def operation_cleanup_v449(session,d):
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

'''+anchor)
s=replace(s,"        clauses = []\n        args = []\n        if state:\n            clauses.append('state=?')","        archived=_mg_context316.field(query,'archive',1,False)=='1'\n        clauses = [('' if archived else 'NOT ')+'EXISTS(SELECT 1 FROM operation_archive_v449 ar WHERE ar.task=manual_tasks.id)']\n        args = []\n        if state:\n            clauses.append('state=?')")
s=replace(s,"            counts = {r[0]: r[1] for r in c.execute('SELECT state,COUNT(*) FROM manual_tasks GROUP BY state')}","""            counts = {r[0]: r[1] for r in c.execute('SELECT state,COUNT(*) FROM manual_tasks WHERE '+clauses[0]+' GROUP BY state')}
            archived_count=c.execute('SELECT COUNT(*) FROM operation_archive_v449').fetchone()[0]
            uncertain_all=c.execute("SELECT COUNT(*) FROM manual_tasks WHERE state='Da verificare'").fetchone()[0]""")
s=replace(s,"        total = sum(counts.values())","""        body+='<p><a class="btn secondary" href="/operations'+('' if archived else '?archive=1')+'">'+('Registro operativo' if archived else 'Archivio esiti ('+str(archived_count)+')')+'</a> · Esiti da verificare, anche archiviati: '+str(uncertain_all)+' · <a href="/diagnostics">Diagnostica</a></p>'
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
        total = sum(counts.values())""")
s=replace(s,"<table><thead><tr><th scope=\"col\">Data UTC / lotto</th>","<table><thead><tr><th scope=\"col\">Sel.</th><th scope=\"col\">Data UTC / lotto</th>")
s=replace(s,"                body += '<tr><td>' + _mg_context316.e(r['created'])","""                allowed449=[]
                if r['state'] in ('Completato','Annullato','Da verificare'):allowed449.append('unarchive-selected' if archived else 'archive-selected')
                if not archived and r['state']=='In attesa':allowed449.append('cancel-selected')
                if not archived and paused and r['state']=='Da verificare' and r['result']==_mg_context316.PREFLIGHT_V319 and r['id'] not in recovery319:allowed449.append('recover-selected')
                selection449='<input type="checkbox" form="ops449" name="item_'+str(r['id'])+'" value="1" data-actions="'+_mg_context316.e(' '.join(allowed449))+'" aria-label="Seleziona operazione '+str(r['id'])+'">' if nonce and allowed449 else '—'
                body += '<tr><td>'+selection449+'</td><td>' + _mg_context316.e(r['created'])""")
s=replace(s,"{'state': state, 'batch': batch, 'per_page': size}, page_no","{'state': state, 'batch': batch, 'per_page': size, **({'archive':'1'} if archived else {})}, page_no")
# Keep archive mode on the filter form and state badges.
s=replace(s,"{'state': k}), k == 'Da verificare')","{'state': k, **({'archive':'1'} if archived else {})}), k == 'Da verificare')")
s=replace(s,"action=\"/operations\" class=\"filter-form\"><label>Stato<select","action=\"/operations\" class=\"filter-form\">'+('<input type=\"hidden\" name=\"archive\" value=\"1\">' if archived else '')+'<label>Stato<select")
p.write_text(s)
p=src/'u15_http.py';s=p.read_text()
s=replace(s,"_mg_context316.training_page(s, _mg_context316.urllib.parse.parse_qs(_mg_context316.urllib.parse.urlsplit(self.path).query, max_num_fields=6))","_mg_context316.training_page(s, _mg_context316.urllib.parse.parse_qs(_mg_context316.urllib.parse.urlsplit(self.path).query, max_num_fields=7))")
s=replace(s,"_mg_context316.operations_page(query=q, session=s)","_mg_context316.operations_page(s.pop('operations_notice449',''),query=q, session=s)")
s=replace(s,"**({'q':view402['q']} if view402.get('q') else {})}))","**({'q':view402['q']} if view402.get('q') else {}),**({'show':'all'} if view402.get('show_all') else {})}))")
s=replace(s,"                    if action == 'recover-preflight':","                    if action in ('archive-state','archive-selected','unarchive-selected','cancel-selected','recover-selected'):\n                        s['operations_notice449']=_mg_context316.operation_cleanup_v449(s,d)\n                        self.reply(303,location='/operations'+('?archive=1' if action=='unarchive-selected' else ''))\n                        return\n                    if action == 'recover-preflight':")
p.write_text(s)
p=new/'test_spam_449.py';s=p.read_text()
# Explicitly open processed rows for the original correction/list mutation regression.
s=replace(s,"        form.update(action='junk-unwhite',nonce=session['training_view']['nonce'])","        require('Mostra anche già trattati' in html and 101 not in session['training_view']['visible'],'processed hidden by default')\n        require(call('GET',location+'&show=all')[0]==200,'history opt-in')\n        form.update(action='junk-unwhite',nonce=session['training_view']['nonce'])")
s=replace(s,"        form.update(action='junk-restore',nonce=session['training_view']['nonce'])","        form.update(action='junk-restore',nonce=session['training_view']['nonce'])")
# Retain the original direct fixtures which deliberately exercise the same UID repeatedly.
s=replace(s,"    # Subsequent direct tests exercise internal interfaces independently.","    with m.db() as c:c.execute('DELETE FROM treated_lists_v449')\n    # Subsequent direct tests exercise internal interfaces independently.")
a=s.index("    # Subsequent direct tests");b=s.index("    print(path.parent.name+': provider spam UI",a)
s=s[:a]+s[a:b].replace("m.training_page(s,{'id':['1']","m.training_page(s,{'show':['all'],'id':['1']")+s[b:]
anchor="    print(path.parent.name+': provider spam UI, list mutations, queue and trash journal verified',flush=True)"
s=replace(s,anchor,'''    # Archiving is a view operation, not mutation of the queue or IMAP.
    with m.db() as c:
        c.execute('DELETE FROM manual_tasks')
        for state in ('Completato','Da verificare','Annullato','In attesa','In corso'):
            c.execute('INSERT INTO manual_tasks(batch,kind,payload,state) VALUES(?,?,?,?)',('archive-fixture','training',json.dumps(dict(account=1,folder='Spam',validity=17,uid=101,action='learn-ham')),state))
        bystate={r['state']:r['id'] for r in c.execute('SELECT id,state FROM manual_tasks')}
    def archive_form(action,states):
        view={};m.operations_page(session=view)
        return view,dict(action=[action],confirm=['1'],nonce=[view['operations_view_v449']['nonce']],**{'item_'+str(bystate[st]):['1'] for st in states})
    m.operation_cleanup_v449({},dict(action=['archive-state'],state=['Completato'],confirm=['1']))
    require(len(sql('SELECT * FROM operation_archive_v449'))==1 and len(sql('SELECT * FROM manual_tasks'))==5,'archive preserves underlying records')
    view,form=archive_form('archive-selected',['Da verificare','Annullato'])
    m.operation_cleanup_v449(view,form)
    require(len(sql('SELECT * FROM operation_archive_v449'))==3,'bulk archive')
    require(sql("SELECT state FROM manual_tasks WHERE id=?",(bystate['Da verificare'],))[0][0]=='Da verificare','uncertainty preserved')
    view,form=archive_form('cancel-selected',['In attesa'])
    m.operation_cleanup_v449(view,form)
    require(sql("SELECT state FROM manual_tasks WHERE id=?",(bystate['In attesa'],))[0][0]=='Annullato','selected cancellation')
    view={};m.operations_page(query={'archive':['1']},session=view)
    m.operation_cleanup_v449(view,dict(action=['unarchive-selected'],confirm=['1'],nonce=[view['operations_view_v449']['nonce']],**{'item_'+str(bystate['Completato']):['1']}))
    require(len(sql('SELECT * FROM operation_archive_v449'))==2,'restore archived result')
    require(sql("SELECT state FROM manual_tasks WHERE id=?",(bystate['In corso'],))[0][0]=='In corso','running operation untouched')
'''+anchor)
# sql() in this fixture may be a one-argument helper; use literal IDs from SQLite.
s=s.replace("sql(\"SELECT state FROM manual_tasks WHERE id=?\",(bystate['Da verificare'],))","sql('SELECT state FROM manual_tasks WHERE id='+str(bystate['Da verificare']))").replace("sql(\"SELECT state FROM manual_tasks WHERE id=?\",(bystate['In attesa'],))","sql('SELECT state FROM manual_tasks WHERE id='+str(bystate['In attesa']))").replace("sql(\"SELECT state FROM manual_tasks WHERE id=?\",(bystate['In corso'],))","sql('SELECT state FROM manual_tasks WHERE id='+str(bystate['In corso']))")
p.write_text(s)
p=new/'test_runtime_449.py';s=p.read_text()
s=replace(s,"CREATE TABLE manual_retry_v315(task INTEGER PRIMARY KEY,attempts INTEGER,next_try INTEGER);","CREATE TABLE manual_retry_v315(task INTEGER PRIMARY KEY,attempts INTEGER,next_try INTEGER);\nCREATE TABLE operation_archive_v449(task INTEGER PRIMARY KEY,archived INTEGER NOT NULL);\nCREATE TABLE treated_lists_v449(account INTEGER,folder TEXT,validity INTEGER,uid INTEGER,created INTEGER,PRIMARY KEY(account,folder,validity,uid));")
p.write_text(s)
p=new/'install_449.py';s=p.read_text()
s=replace(s,"        namespace = dict(vars(m))","        # Extend only the synthetic in-memory operations-page schema; historical installer stays immutable.\n        anchor = 'CREATE TABLE quarantine(state TEXT);'\n        admin.need(source.count(anchor)==1,'Schema harness non riconosciuto')\n        source = source.replace(anchor,anchor+' CREATE TABLE operation_archive_v449(task INTEGER PRIMARY KEY,archived INTEGER NOT NULL);')\n        namespace = dict(vars(m))")
p.write_text(s)
p=new/'test_browser_449.py';s=p.read_text()
s=replace(s,"                form=page.locator('#training-selection')","                require(page.locator('input[name=item_102]').count()==0,'treated message hidden in default view')\n                page.get_by_role('link',name='Mostra anche già trattati').click()\n                form=page.locator('#training-selection')")
s=replace(s,"                require(q.is_visible() and qr.count()==2 and qr.first.is_enabled(),'quarantine selection visible without action')\n                q.locator('[data-master]').check()\n                require(qr.first.is_checked() and qr.last.is_checked(),'quarantine select all')\n                require(q.locator('button[value=restore]').is_enabled() and q.locator('button[value=learn-spam]').is_disabled(),'quarantine mixed classification safety')","""                require(q.is_visible() and qr.count()==1 and qr.first.is_enabled(),'quarantine defaults to unprocessed')
                q.locator('[data-master]').check()
                require(qr.first.is_checked() and q.locator('button[value=restore]').is_enabled(),'quarantine selection')
                page.get_by_role('link',name='Archivio già trattati').click()
                q=page.locator('#bulkq');qr=page.locator('input[form=bulkq][name^=item_]')
                require(qr.count()==1,'treated quarantine record in archive')
                q.locator('[data-master]').check()
                require(q.locator('button[value=restore]').is_enabled() and q.locator('button[value=learn-spam]').is_disabled(),'archive correction remains safe')""")
s=replace(s,"                audit('quarantine desktop')","""                audit('quarantine desktop')
                with m.db() as c:
                    payload=json.dumps(dict(account=1,folder='Spam',validity=17,uid=101,action='learn-ham'))
                    for state in ('Completato','Annullato','In attesa','In corso','Da verificare'):
                        c.execute('INSERT INTO manual_tasks(batch,kind,payload,state) VALUES(?,?,?,?)',('browser-fixture','training',payload,state))
                    ids={r['state']:r['id'] for r in c.execute('SELECT id,state FROM manual_tasks')}
                page.goto(url+'/operations')
                ops=page.locator('#ops449')
                for state in ('Completato','Annullato'):
                    page.locator('input[form=ops449][name=item_'+str(ids[state])+']').check()
                require(ops.locator('button[value=archive-selected]').is_enabled(),'bulk archive enabled')
                require(ops.locator('button[value=cancel-selected]').is_disabled(),'cannot cancel terminal selection')
                ops.locator('input[name=confirm]').check()
                audit('operations selected desktop')
                with page.expect_response(lambda r:r.url==url+'/operations' and r.request.method=='POST') as archived:
                    ops.locator('button[value=archive-selected]').click()
                require(archived.value.status==303,'archive HTTP action')
                page.wait_for_url(url+'/operations')
                require(page.locator('input[form=ops449][name=item_'+str(ids['Completato'])+']').count()==0,'archived item hidden')
                page.get_by_role('link',name='Archivio esiti (2)').click()
                require(page.locator('input[form=ops449][name^=item_]').count()==2,'archive accessible')
                audit('operations archive desktop')""")
p.write_text(s)
(new/'README.md').write_text('# MailGuard 4.4.9 — liste di lavoro ed esiti\n\nNasconde i messaggi già trattati dalle liste operative, mantenendo uno storico consultabile. La cartella remota conserva la paginazione IMAP e il totale del provider; i trattati vengono filtrati sulla pagina corrente. Le azioni sulle liste confermate vengono registrate per casella, cartella, UIDVALIDITY e UID; non si deducono azioni non documentate. Gli esiti incerti rimangono disponibili in Diagnostica. In Operazioni è possibile archiviare per stato o selezione, ripristinare lo storico, annullare attese selezionate e recuperare soltanto rifiuti preventivi verificabili, senza ripetere MOVE incerti. La pulizia non elimina email, addestramento o evidenze. Nessuna modifica IPTM.\n')
for p in new.rglob('*.py'):compile(p.read_bytes(),str(p),'exec')
