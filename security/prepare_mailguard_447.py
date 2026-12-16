#!/usr/bin/env python3
"""Materialize MailGuard 4.4.7 from published 4.4.6, without changing IPTM."""
import hashlib,json,pathlib,re,zipfile
ROOT=pathlib.Path(__file__).resolve().parents[1]
old=ROOT/'mailguard/4.4.6';new=ROOT/'mailguard/4.4.7'
def replace(s,a,b):
    if s.count(a)!=1:raise ValueError('Template drift: '+a[:120])
    return s.replace(a,b)
if new.exists():
    assert (new/'build_447.py').is_file()
    raise SystemExit(0)
for p in sorted(old.rglob('*')):
    if not p.is_file() or p.suffix not in ('.py','.sh','.md') or p.name.startswith('AGGIORNA_'):continue
    dest=new/str(p.relative_to(old)).replace('_446.py','_447.py')
    dest.parent.mkdir(parents=True,exist_ok=True)
    s=p.read_text()
    if p.name=='test_spam_446.py':s=s.replace("'version':'4.4.7'","'version':'4.4.8'")
    s=s.replace('4.4.6','4.4.7').replace('_446.py','_447.py').replace('register_446','register_447').replace('known446.json','known447.json').replace('ACCESSIBILITY_446.json','ACCESSIBILITY_447.json')
    s=re.sub(r'\b(test_[a-z_]+|build|install)_446\b',r'\1_447',s)
    dest.write_text(s)
with zipfile.ZipFile(old/'MailGuard_Rspamd_4.4.6_UPDATE_SSH.zip') as z:
    m=json.loads(z.read('manifest.json'));assert m['version']=='4.4.6'
    h=tuple(hashlib.sha256(z.read(k)).hexdigest() for k in ('mailguard.py','mailguard_modules316.zip'))
    assert h==tuple(m['sha256'][k] for k in ('mailguard.py','mailguard_modules316.zip'))
p=new/'backup_admin.py';s=p.read_text()
s=replace(s,"PATTERN=re.compile(",f"KNOWN['4.4.6']={h!r}\nPATTERN=re.compile(")
s=s.replace("'4.4.5') and target=='4.4.7'","'4.4.5','4.4.6') and target=='4.4.7'").replace("'4.4.5') and enabled==0","'4.4.5','4.4.6') and enabled==0")
p.write_text(s)
p=new/'install_447.py';p.write_text(p.read_text().replace('4.4.5/4.4.7.','4.4.5/4.4.6/4.4.7.'))
p=new/'test_deployment_447.py';s=p.read_text()
s=replace(s,"prev445,new=[payload(p) for p in sys.argv[1:]]","prev445,prev446,new=[payload(p) for p in sys.argv[1:]]")
s=replace(s,"package=Path(sys.argv[22]).resolve()","package=Path(sys.argv[23]).resolve()")
s=replace(s,"'4.4.5':prev445,'4.4.7':new","'4.4.5':prev445,'4.4.6':prev446,'4.4.7':new")
s=replace(s,"('4.4.5',prev445)]:","('4.4.5',prev445),('4.4.6',prev446)]:")
p.write_text(s)

src=new/'src/mailguard_modules316'
p=src/'u20_diagnostics.py';s=p.read_text()
s=replace(s,"('/v1/models','/v1/chat/completions','/api/chat')","('/v1/models','/api/tags','/v1/chat/completions','/api/chat')")
s=replace(s,"        con=http.client.HTTPConnection('127.0.0.1',port,timeout=90)","        timeout=3 if path in ('/v1/models','/api/tags') else 90\n        con=http.client.HTTPConnection('127.0.0.1',port,timeout=timeout)")
s=replace(s,"with _mg_context316.SocketDeadline(con.sock,90):","with _mg_context316.SocketDeadline(con.sock,timeout):")
anchor="    def advisor_infer_v440(backend,model,data):"
s=replace(s,anchor,'''    _mg_context316.MODEL_LIST_V447={}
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

'''+anchor)
start=s.index("            if not model:\n                listing=")
end=s.index("            messages=",start)
s=s[:start]+'''            names=_mg_context316.model_list_v447(backend,key)
            if not model:
                if len(names)!=1:raise ValueError('Rilevare e selezionare un modello locale')
                model=names[0]
            if model not in names:raise ValueError('Modello non presente sul server locale')
'''+s[end:]
s=replace(s,"        if (backend=='ollama' and not model) or (model and (not _mg_context316.re.fullmatch('[A-Za-z0-9_.:-]{1,100}',model) or 'cloud' in model.lower())):raise ValueError('Modello locale non valido')","        if model and not model_name_v447(model):raise ValueError('Modello locale non valido')")
anchor="    def ai_learning_panel_v442():"
s=replace(s,anchor,'''    def learning_rows_v447(c,aid=None):
        """Read-only aggregate evidence, no IMAP, messages or model calls."""
        now=int(_mg_context316.time.time());cutoff=now-_mg_context316.CAMPAIGN_TTL
        rows=[]
        accounts=c.execute('SELECT * FROM accounts'+(' WHERE id=?' if aid is not None else '')+' ORDER BY id',(() if aid is None else (aid,))).fetchall()
        for a in accounts:
            item=dict(id=a['id'],label=a['label'],folder=a['folder'],enabled=bool(a['enabled']),active=bool(a['active']),ham=0,spam=0,conflicts=0,known=False,restricted=bool(_mg_context316.restricted_account(a)),identity=None,previous=None)
            if not item['restricted']:
                try:identity=_mg_context316.campaign_identity(a)
                except (OSError,ValueError,TypeError):identity=None
                if identity:
                    item['identity']=identity;item['known']=True
                    counts=dict(c.execute("SELECT classification,COUNT(DISTINCT sketch) FROM campaign_v292 WHERE account=? AND identity=? AND created>=? GROUP BY classification",(a['id'],identity,cutoff)))
                    item.update(ham=counts.get('ham',0),spam=counts.get('spam',0))
                    item['conflicts']=c.execute("SELECT COUNT(*) FROM (SELECT sketch FROM campaign_v292 WHERE account=? AND identity=? AND created>=? GROUP BY sketch HAVING COUNT(DISTINCT classification)>1)",(a['id'],identity,cutoff)).fetchone()[0]
                    before=c.execute("SELECT day,ham,spam FROM learning_history_v447 WHERE account=? AND identity=? AND day<? AND day>=? ORDER BY day DESC LIMIT 1",(a['id'],identity,now//86400,now//86400-30)).fetchone()
                    if before:item['previous']=dict(before)
            item['compatible']=_mg_context316.local_policy(c,a['id'])['mode'] in ('observe','adaptive')
            item['blocked']=bool(c.execute('SELECT 1 FROM move_intent WHERE account=?',(a['id'],)).fetchone() or c.execute('SELECT 1 FROM restore_batch_v318 WHERE account=?',(a['id'],)).fetchone() or c.execute('SELECT 1 FROM restore_resume_v446 WHERE account=?',(a['id'],)).fetchone())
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
            c.execute('DELETE FROM learning_history_v447 WHERE day<? OR day>?',(day-30,day))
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
        for r in rows:
            state,detail=learning_guidance_v447(r)
            body+='<article><h3>'+e(r['label'])+' · '+e(state)+'</h3><p>'+e(detail)+'</p>'
            if r['known'] and not r['restricted']:
                for key,label in (('spam','Spam'),('ham','Non spam')):
                    body+='<p>'+label+': '+str(r[key])+' distinti <progress aria-label="'+label+' · '+e(r['label'])+'" max="10" value="'+str(min(10,r[key]))+'">'+str(min(10,r[key]))+'/10</progress></p>'
                if r['previous']:
                    p=r['previous'];body+='<p>Rispetto alla rilevazione del '+e(_mg_context316.time.strftime('%d/%m/%Y',_mg_context316.time.gmtime(p['day']*86400)))+' UTC: spam '+format(r['spam']-p['spam'],'+d')+', non spam '+format(r['ham']-p['ham'],'+d')+'.</p>'
                else:body+='<p>Confronto storico non ancora disponibile.</p>'
                body+='<p>Firme identiche con etichette discordanti: '+str(r['conflicts'])+'.</p>'
                url=_mg_context316.urllib.parse.urlencode({'id':r['id'],'folder':r['folder']})
                body+='<p><a class="btn" href="/training?'+e(url)+'">Apri Spam del provider</a> <a class="btn secondary" href="/training?id='+str(r['id'])+'&amp;folder=INBOX">Apri INBOX</a> <a href="/operations">Esiti della coda</a></p>'
            body+='</article>'
        if not rows:body+='<p>Aggiungi una casella per iniziare.</p>'
        return body+'<p>Le firme sono valide 90 giorni; i confronti aggregati vengono conservati per 30 giorni. La copertura non è una misura di precisione, né un’autorizzazione allo spostamento. Nessun contenuto viene inviato al broker.</p></section>'
    _mg_context316.learning_summary_v447=learning_summary_v447

'''+anchor)
s=replace(s,"        return body+'</tbody></table><p>Il modello locale cerca almeno tre esempi spam simili, nessun esempio non spam vicino e riscontri Rspamd. In caso di dubbio resta valida la politica ordinaria. Il modello generativo IPTM continua a fornire diagnosi consultive.</p></section>'","        return body+'</tbody></table><p>Il modello locale cerca almeno tre esempi spam simili, nessun esempio non spam vicino e riscontri Rspamd. In caso di dubbio resta valida la politica ordinaria. Il modello generativo IPTM continua a fornire diagnosi consultive.</p></section>'+_mg_context316.learning_summary_v447()")
a=s.index("        body+='<form method=\"post\" action=\"/advisor\">'+_mg_context316.csrf()+'<label>Motore<select")
b=s.index("\n        return _mg_context316.console_page('Analisi intelligente'",a)
s=s[:a]+'''        body+='<p>Solo server già avviati sullo stesso host (loopback). Non inserire URL o scaricare modelli da qui. Usa esclusivamente un server fidato e configurato per inferenza locale: non possiamo verificare eventuali inoltri del server.</p>'
        for backend,label in (('ollama','Ollama locale · 11434'),('compatible','Server compatibile OpenAI · 8000')):
            saved=_mg_context316.MODEL_LIST_V447.get(backend)
            names=saved[1] if saved and 0<=int(_mg_context316.time.time())-saved[0]<=300 else ()
            body+='<article><h3>'+label+'</h3><form method="post" action="/advisor">'+_mg_context316.csrf()+'<input type="hidden" name="backend" value="'+backend+'"><button name="action" value="discover-models">Rileva modelli · '+label+'</button></form>'
            if names:
                body+='<form method="post" action="/advisor">'+_mg_context316.csrf()+'<input type="hidden" name="backend" value="'+backend+'"><label>Modello<select name="model" required>'+''.join('<option value="'+e(n)+'">'+e(n)+'</option>' for n in names)+'</select></label><label><input type="checkbox" name="confirm" value="1" required> Autorizzo la sola analisi degli indicatori aggregati</label><button'+(' disabled' if result['state']=='running' else '')+'>Richiedi seconda opinione</button></form>'
            else:body+='<p>Nessun inventario recente. Premi Rileva modelli. Non necessario per Genietto nativo.</p>'
            body+='</article>'
        body+='</section></details>'
'''+s[b:]
p.write_text(s)
p=src/'u02_storage.py';s=p.read_text()
s=replace(s,"            c.execute(\"CREATE TABLE IF NOT EXISTS ai_move_budget_v443",'''            c.execute("CREATE TABLE IF NOT EXISTS learning_history_v447(account INTEGER NOT NULL,identity TEXT NOT NULL,day INTEGER NOT NULL,ham INTEGER NOT NULL,spam INTEGER NOT NULL,PRIMARY KEY(account,identity,day))")
            c.execute("CREATE TRIGGER IF NOT EXISTS mg_learning_history_delete_v447 AFTER DELETE ON accounts BEGIN DELETE FROM learning_history_v447 WHERE account=OLD.id; END")
            c.execute("CREATE TABLE IF NOT EXISTS ai_move_budget_v443''')
p.write_text(s)
p=src/'u22_reconciliation.py';s=p.read_text()
s=replace(s,"        try:_mg_context316.advisor_tick_v441()",'''        try:_mg_context316.learning_checkpoint_v447()
        except (OSError,ValueError,TypeError,_mg_context316.sqlite3.Error):
            _mg_context316.LOG.warning('Rilevazione apprendimento non disponibile')
        try:_mg_context316.advisor_tick_v441()''')
p.write_text(s)
p=src/'u15_http.py';s=p.read_text()
s=replace(s,"                        else:\n                            _mg_context316.advisor_start_v440(d)",'''                        elif d.get('action')==['discover-models']:
                            s['advisor_notice']=_mg_context316.discover_models_v447(d)
                        else:
                            _mg_context316.advisor_start_v440(d)''')
p.write_text(s)
p=src/'u19_training.py';s=p.read_text()
s=replace(s,"        if aid and (not a):","        body+='<p><a class=\"btn secondary\" href=\"/advisor\">Avanzamento apprendimento, memoria e consigli</a></p>'\n        if aid and (not a):")
# Include native progress only on the entry page; do not make a second IMAP call.
s=replace(s,"return _mg_context316.console_page('Spam e addestramento', 'Classifica direttamente i messaggi della tua posta.', body + '</section>', message)","return _mg_context316.console_page('Spam e addestramento', 'Classifica direttamente i messaggi della tua posta.', body + '</section>'+_mg_context316.learning_summary_v447(), message)")
p.write_text(s)
p=new/'test_spam_447.py';s=p.read_text()
anchor="    # One click: persistent native protection, no revision or active-mode change."
s=replace(s,anchor,'''    # Explicit model discovery must only list fixed local endpoints, never infer.
    old_http=m.advisor_http_v440;requests=[]
    def list_http(port,path,payload=None,key=''):
        requests.append((port,path,payload,key))
        return {'models':[{'name':'qwen2.5:0.5b'},{'name':'remote:cloud'},{'name':'remote','remote_host':'example.invalid'},{'name':'<script>'}]} if port==11434 else {'data':[{'id':'local-test'}]}
    m.advisor_http_v440=list_http
    require('1 modelli' in m.discover_models_v447({'csrf':['fixture'],'action':['discover-models'],'backend':['ollama']}),'model discovery')
    require(requests==[(11434,'/api/tags',None,'')],'listing only, no inference')
    require(b'qwen2.5:0.5b' in m.advisor_page_v440() and b'remote:cloud' not in m.advisor_page_v440(),'filtered dropdown')
    m.advisor_http_v440=old_http
    require('Percorso di apprendimento nativo' in m.learning_summary_v447(),'native learning progress')
    require(not m.learning_checkpoint_v447(),'history disabled without consent to native protection')
'''+anchor)
s=replace(s,"    require(m.ai_protection_v441()>0,'persistent activation')","    require(m.ai_protection_v441()>0,'persistent activation')\n    require(m.learning_checkpoint_v447() and not m.learning_checkpoint_v447(),'daily bounded history, no duplicate snapshot')\n    require(len(sql('SELECT * FROM learning_history_v447'))<=32,'bounded account memory')")
p.write_text(s)
(new/'README.md').write_text('# MailGuard 4.4.7 — centro apprendimento nativo\n\nRilevamento esplicito dei modelli dei server loopback già attivi, selezione guidata, esclusione delle voci cloud riconoscibili, nessun download. Addestramento nativo indipendente, progressi per casella, suggerimenti deterministici, memoria aggregata giornaliera di 30 giorni mentre Protezione AI è attiva. Le soglie, i veti, la ripresa della coda e il consenso autonomo restano invariati. Nessun contenuto mail inviato. Aggiornamento dalla 4.4.6; nessuna modifica IPTM.\n')
for p in new.rglob('*.py'):compile(p.read_bytes(),str(p),'exec')
