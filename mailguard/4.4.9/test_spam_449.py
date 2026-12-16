#!/usr/bin/env python3
"""Actual candidate runtime checks, local SQLite and simulated IMAP only."""
import argparse, contextlib, http.client, threading, urllib.parse, importlib.util, io, json, os, sqlite3, sys, tempfile, types, zipfile
from pathlib import Path
import build_449 as b
ROOT=Path(__file__).resolve().parents[1]
sys.path.insert(0,str(ROOT/'4.0.1'))
legacy=types.ModuleType('legacy403')
legacy.__file__=str(ROOT/'4.0.1'/'test_runtime_401.py')
exec(compile(Path(legacy.__file__).read_text().replace('4.0.1','4.4.9'),legacy.__file__,'exec'),legacy.__dict__)
RAW=b'From: Sender <sender@example.org>\r\nSubject: sample\r\n\r\nmessage\r\n'
HEADER=RAW.split(b'\r\n\r\n',1)[0]+b'\r\n\r\n'
def require(v,msg):
    if not v: raise AssertionError(msg)
def exercise(path):
    m=legacy.load(path)
    m.cipher=lambda:object()
    m.av_mode=lambda:'off'
    m.bayes_isolated=lambda:False
    m.encrypt=lambda v:'enc:v1:'+v
    m.decrypt=lambda v:v.removeprefix('enc:v1:')
    m.memory_available=lambda:True
    m.BROWSE_CACHE_FRESH=0
    m.restricted_account=lambda a:False
    m.campaign_identity=lambda a:'00'*32
    m.move_fingerprint=lambda a,raw:'ab'*32
    m.init()
    with m.db() as c:
        c.execute("INSERT INTO accounts(label,host,username,auth,secret,client_id,client_secret,folder,threshold,online,history,enabled,active,rev) VALUES('Test','imap.example.org','u@example.org','password','enc:v1:old','','','Spam',8,1,1,0,0,10)")
    def sql(q,p=()):
        with m.db() as c:return c.execute(q,p).fetchall()
    def account():return dict(sql('SELECT * FROM accounts WHERE id=1')[0])
    class Fake:
        def __init__(self):
            self.folder='';self.pending=None;self.fail=False;self.present=True;self.moves=0;self.search_response=b'101';self.search_args=None
        def list(self):
            return ('OK',[b'(\\HasNoChildren \\Junk) "/" Spam',b'(\\HasNoChildren \\Trash) "/" Trash',b'(\\HasNoChildren) "/" INBOX'])
        def select(self,name,readonly=False):
            self.folder=name.strip('"')
            return ('OK',[b'1'])
        def response(self,name):
            if name=='UIDVALIDITY':return (name,[b'17' if self.folder=='Spam' else b'19'])
            if name=='UIDNEXT':return (name,[b'201'])
            if name=='COPYUID':
                old=self.pending;self.pending=None
                return (name,[old])
            return (name,[None])
        def capability(self):return ('OK',[b'IMAP4rev1 MOVE UIDPLUS'])
        def fetch(self,seq,query):
            return ('OK',[(f'1 (UID 101 RFC822.SIZE {len(RAW)} BODY[HEADER.FIELDS (FROM SUBJECT DATE)]<0> {{{len(HEADER)}}}'.encode(),HEADER),b')'])
        def uid(self,cmd,uid,*args):
            if cmd=='SEARCH':
                self.search_args=(uid,*args)
                return ('OK',[self.search_response])
            if cmd=='FETCH':
                if args[0]=='(UID RFC822.SIZE)':
                    return ('OK',[f'1 (UID {uid} RFC822.SIZE {len(RAW)})'.encode()])
                if 'BODY.PEEK[]' in args[0]:
                    require('524288' not in args[0] or len(RAW)<=524288,'preview bound')
                    return ('OK',[(f'1 (UID {uid} BODY[]<0> {{{len(RAW)}}}'.encode(),RAW),b')'])
                size=f' RFC822.SIZE {len(RAW)}' if 'RFC822.SIZE' in args[0] else ''
                return ('OK',[(f'1 (UID {uid}{size} BODY[HEADER.FIELDS (FROM SUBJECT)]<0> {{{len(HEADER)}}}'.encode(),HEADER),b')']) if self.present else ('OK',[None])
            if cmd=='MOVE':
                require(self.folder=='Spam' and args[0].strip('"')=='Trash','MOVE destination')
                require(bool(sql('SELECT 1 FROM move_intent WHERE account=1')),'journal before MOVE')
                self.moves+=1;self.present=False
                if self.fail:raise m.imaplib.IMAP4.abort('synthetic timeout after MOVE')
                self.pending=b'19 101 201'
                return ('OK',[b'MOVE done'])
            raise AssertionError(cmd)
    fake=Fake()
    @contextlib.contextmanager
    def mailbox(a):
        yield fake
    real_mailbox=m.mailbox
    real_authenticated=m._authenticated_mailbox
    m.mailbox=mailbox
    @contextlib.contextmanager
    def independent(a,access=None,dedicated_idle=False):
        require(dedicated_idle and m.BROWSE_CONTEXT.get(),'separate nonpooled read-only lane')
        require(not m.BROWSE_LEASES.idle(),'tracked read lease')
        yield fake
    m._authenticated_mailbox=independent
    # Mutating IMAP commands must be blocked before any network access.
    marker=m.BROWSE_CONTEXT.set(True)
    try:
        proto=object.__new__(m.BoundedIMAP)
        for command,args in [('SELECT',('Spam',)),('UID',('MOVE','101','Trash')),('STORE',('101','+FLAGS','(\\Seen)')),('EXPUNGE',()),('FETCH',('1','(BODY[])')),('UID',('FETCH','101','(BODY[])'))]:
            try:proto._command(command,*args)
            except ValueError:pass
            else:raise AssertionError('unsafe command accepted: '+command)
    finally:m.BROWSE_CONTEXT.reset(marker)
    real_verify_junk=m.verify_junk
    m.verify_junk=lambda client,a,**kw:real_verify_junk(client,a,**kw) if kw else 17
    m.message_size=lambda client,uid,cache:len(RAW)
    m.fetch_full_verified=lambda client,uid,size:RAW
    m.exact_uid_search=lambda client,first,last,limit:[101] if fake.present else []
    # Exercise actual HTTP requests with real session, host/origin/CSRF checks,
    # including the previous bug: POST succeeded in DB but failed during 303.
    cfg=json.loads(m.WEB.read_text())
    server=m.Server(('127.0.0.1',0),m.Handler);server.cfg={};server.web=cfg
    th=threading.Thread(target=server.serve_forever,daemon=True);th.start()
    host=cfg['hosts'][0];origin='http://'+host
    sid,session=m.new_session('ok');cookie='mailguard-http='+sid
    def call(method,path,fields=None,auth=True,ori=origin):
        headers={'Host':host,'Connection':'close','Origin':ori,'Sec-Fetch-Site':'same-origin'}
        if auth:headers['Cookie']=cookie
        body=None
        if fields is not None:
            headers['Content-Type']='application/x-www-form-urlencoded';body=urllib.parse.urlencode(fields).encode()
        con=http.client.HTTPConnection('127.0.0.1',server.server_address[1],timeout=5)
        try:
            con.request(method,path,body=body,headers=headers)
            res=con.getresponse();return res.status,res.getheader('Location'),res.read().decode('utf-8','replace')
        finally:con.close()
    locked=threading.Event();release=threading.Event()
    def scan_holder():
        with m.ACCOUNT_LEASES.hold(m.account_key(1)):
            locked.set();release.wait(30)
    scanning=threading.Thread(target=scan_holder,daemon=True);scanning.start()
    require(locked.wait(5),'scanner owns exclusive lease')
    try:
        require(call('GET','/advisor')[0]==200 and 'Analisi nativa' in call('GET','/advisor')[2],'authenticated Advisor landing')
        require('Analisi nativa' not in call('GET','/advisor',auth=False)[2],'anonymous Advisor data unavailable')
        advisor={'backend':'iptm','model':'','confirm':'1','csrf':session['csrf']}
        require(call('POST','/advisor',dict(advisor,csrf='bad'))[0]==403,'Advisor CSRF')
        require(call('POST','/advisor',advisor,auth=False)[0]==403,'Advisor authentication')
        require(call('POST','/advisor',advisor,ori='http://foreign.example')[0]==403,'Advisor origin')
        require(call('POST','/advisor',dict(advisor,backend='http://example.org'))[0]==303 and m.ADVISOR_RESULT_V440['state']=='idle','arbitrary endpoint rejected')
        require(call('GET','/training')[0]==200,'authenticated training landing')
        require('Apri Spam del provider · Test' in call('GET','/training')[2],'direct spam account link')
        require(call('GET','/training?id=1&folder=Spam')[0]==200,'direct spam open')
        require('href="/training" aria-current="page">Spam e addestramento' in call('GET','/training?id=1&folder=Spam')[2],'accessible active navigation')
        require(call('GET','/training?id=1&folder=missing')[0]==400,'missing folder not silently switched')
        status,_,html=call('GET','/training?id=1&folder=Spam&q=sender')
        require(status==200 and 'name="nonce"' in html,'actual spam search')
        form={'action':'junk-white','nonce':session['training_view']['nonce'],'confirm':'1','item_101':'1','csrf':session['csrf']}
        require(call('POST','/training',dict(form,csrf='bad'))[0]==403,'CSRF')
        require(call('POST','/training',form,auth=False)[0]==403,'authentication')
        require(call('POST','/training',form,ori='http://foreign.example')[0]==403,'origin')
        require(call('POST','/training',dict(form,nonce='bad'))[0]==400,'nonce')
        require(not sql('SELECT * FROM professional_lists'),'rejected forms no mutation')
        require(call('GET','/training?id=1&folder=INBOX')[0]==200,'second tab opens')
        require(call('GET','/training/preview?uid=101&nonce='+form['nonce'])[0]==200,'first tab preview still valid')
        # A concurrent shared policy mutation cannot stall the HTTP thread.
        held=threading.Event();done=threading.Event()
        def writer():
            with m.LOCK.shared():held.set();done.wait(10)
        worker=threading.Thread(target=writer,daemon=True);worker.start();require(held.wait(3),'shared policy held')
        try:require(call('POST','/training',form)[0]==303,'fast contention queues authorization')
        finally:done.set();worker.join(3)
        require(not sql('SELECT * FROM professional_lists'),'busy submission has no immediate mutation')
        require(json.loads(sql('SELECT payload FROM manual_tasks')[0][0])['action']=='junk-deferred','busy submission durably queued')
        with m.db() as c:c.execute('DELETE FROM manual_tasks')
        require(call('GET','/training?id=1&folder=Spam&q=sender')[0]==200,'refresh after queued submission')
        form['nonce']=session['training_view']['nonce']
        status,location,_=call('POST','/training',form)
        require(status==303 and location=='/training?id=1&folder=Spam&page=1&q=sender','whitelist POST redirects to same search')
        require(sql('SELECT kind FROM professional_lists')[0][0]=='trusted','real HTTP committed whitelist')
        status,_,html=call('GET',location)
        require(status==200 and 'liste operative aggiornate' in html,'notice visible after redirect')
        require('Mostra anche già trattati' in html and 101 not in session['training_view']['visible'],'processed hidden by default')
        require(call('GET',location+'&show=all')[0]==200,'history opt-in')
        form.update(action='junk-unwhite',nonce=session['training_view']['nonce'])
        status,location,_=call('POST','/training',form)
        require(status==303 and not sql('SELECT * FROM professional_lists'),'HTTP remove whitelist')
        status,_,html=call('GET',location)
        form.update(action='junk-restore',nonce=session['training_view']['nonce'])
        status,location,_=call('POST','/training',form)
        require(status==303 and 'q=sender' in location and len(sql('SELECT * FROM manual_tasks'))==1,'HTTP restore queued exactly once')
        require(call('POST','/training',form)[0]==400,'repeated old form rejected')
        with m.db() as c:c.execute('DELETE FROM manual_tasks')
        require(not m.ACCOUNT_LEASES.idle(),'scanner lease preserved throughout browsing and submission')
        require(m.BROWSE_LEASES.idle(),'interactive socket and lease released')
        # Cached page is view-only when same-account connection is busy.
        require(call('GET','/training?id=1&folder=Spam')[0]==200,'prime cache')
        with m.BROWSE_LEASES.hold(m.account_key(1)):
            status,_,html=call('GET','/training?id=1&folder=Spam&refresh=1')
            require(status==200 and 'dati in cache, sola lettura' in html and 'Applica ai selezionati' not in html,'stale read-only fallback')
            # Different account can obtain separate lane; third distinct lane refused.
            with m.BROWSE_LEASES.hold(m.account_key(2)):
                try:
                    with m.BROWSE_LEASES.hold(m.account_key(3)):pass
                except m.AccountBusy:pass
                else:raise AssertionError('third lane admitted')
        # Backup guard prevents new reader admission and cannot report ready
        # while an independent read lane is active.
        m.BACKUP_GUARD.touch()
        require(call('GET','/training?id=1&folder=Spam')[0] in (400,409),'backup prevents read')
        m.BACKUP_GUARD.unlink()
        release.set();scanning.join(5)
        require(m.ACCOUNT_LEASES.idle(),'scan released normally')
        with m.BROWSE_LEASES.hold(m.account_key(1)):
            m.BACKUP_GUARD.touch()
            try:
                require(call('GET','/training?id=1&folder=Spam')[0] in (400,409),'second reader refused')
            finally:m.BACKUP_GUARD.unlink()
        require(call('GET','/updates')[0]==200,'unified backup page')
        require(call('POST','/updates',{'action':'rollback410','copy':'../../etc/passwd','confirm':'1','csrf':session['csrf']})[0]==400,'invalid copy path')
        require(not (m.STATE/'update-request.json').exists(),'invalid rollback not queued')
        require(call('POST','/updates',{'action':'prune410','confirm':'1','csrf':session['csrf']})[0]==200,'valid prune queued')
        require(json.loads((m.STATE/'update-request.json').read_text())=={'action':'prune410'},'fixed request')
        (m.STATE/'update-request.json').unlink()
        require(call('POST','/updates',{'action':'official430','version':'../../x','confirm':'1','csrf':session['csrf']})[0]==400,'reject arbitrary update version')
        require(call('POST','/updates',{'action':'official430','version':'4.4.9','confirm':'1','csrf':session['csrf']})[0]==400,'reject update to same version')
        require(call('POST','/updates',{'action':'official430','version':'4.4.10','confirm':'1','csrf':session['csrf']})[0]==200,'official update request')
        require(json.loads((m.STATE/'update-request.json').read_text())=={'action':'official430','version':'4.4.10'},'only fixed version in request')
        (m.STATE/'update-request.json').unlink()
        print(path.parent.name+': authenticated HTTP spam search, mutation, 303, stale replay and backup requests verified',flush=True)
    finally:
        release.set();scanning.join(5)
        server.shutdown();server.server_close();th.join(timeout=5)
    with m.db() as c:c.execute('DELETE FROM treated_lists_v449')
    # Subsequent direct tests exercise internal interfaces independently.
    m.csrf=lambda:'<input name="csrf" value="test">'
    # Verify actual rendered page and nonce-bound selection.
    s={}
    html=m.training_page(s,{'show':['all'],'id':['1']}).decode()
    require('Apri Spam del provider' in html and 'Ripristina in INBOX' in html and 'Sposta nel cestino' in html and 'training-count' in html and 'data-actions=' in html,'actual accessible spam UI')
    require(s['training_view']['folder']=='Spam' and s['training_view']['visible']==[101],'default provider spam and UID')
    def form(action):return {'action':[action],'nonce':[s['training_view']['nonce']],'confirm':['1'],'item_101':['1'],'csrf':['test']}
    wrong=form('junk-white');wrong['nonce']=['bad']
    try:m.training_submit(s,wrong)
    except ValueError:pass
    else:raise AssertionError('stale nonce accepted')
    require(not sql('SELECT * FROM professional_lists'),'stale nonce mutation')
    require(m.training_submit(s,form('junk-white'))=='lists','whitelist action')
    require(sql('SELECT kind FROM professional_lists')[0][0]=='trusted','real list')
    require(bool(sql('SELECT * FROM operational_lists')),'operational list')
    m.training_page(s,{'show':['all'],'id':['1']})
    require(m.training_submit(s,form('junk-black-domain'))=='lists','blacklist domain')
    require(len(sql('SELECT * FROM professional_lists'))==2,'per-address and domain lists')
    m.training_page(s,{'show':['all'],'id':['1']})
    require(m.training_submit(s,form('junk-unwhite'))=='lists','remove whitelist')
    require([r[0] for r in sql('SELECT kind FROM professional_lists')]==['blocked'],'remove exact rule')
    html=m.training_page(s,{'show':['all'],'id':['1'],'q':['sender@example.org']}).decode()
    require('name="q"' in html and 'sender@example.org' in html and s['training_view']['visible']==[101],'global search results')
    require(fake.search_args==(None,'OR','FROM','"sender@example.org"','SUBJECT','"sender@example.org"'),'server-side search')
    m.training_page(s,{'show':['all'],'id':['1'],'q':['2026-12-15']})
    require(fake.search_args==(None,'ON','15-Dec-2026'),'date search')
    fake.search_response=b'101 101'
    try:m.training_page(s,{'show':['all'],'id':['1'],'q':['sender']})
    except ValueError:pass
    else:raise AssertionError('duplicate search UIDs accepted')
    fake.search_response=b'101'
    m.training_page(s,{'show':['all'],'id':['1']})
    before=account()['rev']; old_lists=[tuple(r) for r in sql('SELECT * FROM professional_lists')]
    original_enqueue=m.manual_enqueue
    def reject_enqueue(kind,items,stats,connection=None):
        require(connection is not None,'atomic queue connection')
        stats.update(added=0,skipped=1,incompatible=0)
        return None
    m.manual_enqueue=reject_enqueue
    try:m.training_submit(s,form('junk-restore-white'))
    except ValueError:pass
    else:raise AssertionError('combined partial update accepted')
    finally:m.manual_enqueue=original_enqueue
    require(account()['rev']==before and [tuple(r) for r in sql('SELECT * FROM professional_lists')]==old_lists and not sql('SELECT * FROM manual_tasks'),'combined rollback')
    m.training_page(s,{'show':['all'],'id':['1']})
    require(m.training_submit(s,form('junk-restore-white')),'combined restore')
    task=sql('SELECT * FROM manual_tasks')[0];p=json.loads(task['payload'])
    require(p['action']=='restore-ham' and p['revision']==account()['rev'],'combined queue revision')
    require(bool(sql("SELECT 1 FROM professional_lists WHERE kind='trusted'")),'combined whitelist')
    with m.db() as c:c.execute('DELETE FROM manual_tasks')
    m.training_page(s,{'show':['all'],'id':['1']})
    require(m.training_submit(s,form('junk-spam-black')),'combined spam')
    p=json.loads(sql('SELECT * FROM manual_tasks')[0]['payload'])
    require(p['action']=='learn-spam' and p['revision']==account()['rev'],'combined blacklist queue revision')
    require(not sql("SELECT 1 FROM professional_lists WHERE kind='trusted'"),'combined switches rule')
    with m.db() as c:c.execute('DELETE FROM manual_tasks')
    m.training_page(s,{'show':['all'],'id':['1']})
    # Another uncertain MOVE must block execution, not new authorization.
    with m.db() as c:c.execute("INSERT INTO move_intent VALUES(1,'Spam',17,999,'trash',12345)")
    require(m.training_submit(s,form('junk-restore')),'restore accepted while MOVE pending')
    require(sql("SELECT state FROM manual_tasks")[0][0]=='In attesa','queued not executed')
    require(not m.manual_step(),'unsafe execution blocked')
    with m.db() as c:c.execute('DELETE FROM manual_tasks')
    m.training_page(s,{'show':['all'],'id':['1']})
    require(m.training_submit(s,form('junk-white')),'local rule deferred while MOVE pending')
    require(json.loads(sql('SELECT payload FROM manual_tasks')[0][0])['action']=='junk-deferred','durable deferred action')
    require(not m.manual_step(),'rule not applied during unresolved MOVE')
    with m.db() as c:c.execute('DELETE FROM move_intent')
    require(m.manual_step(),'deferred rule runs after resolution')
    require(sql('SELECT state FROM manual_tasks')[0][0]=='Completato','rule transaction committed')
    require(bool(sql("SELECT 1 FROM professional_lists WHERE kind='trusted'")),'whitelist applied')
    with m.db() as c:c.execute('DELETE FROM manual_tasks')
    m.training_page(s,{'show':['all'],'id':['1']})
    require(m.training_submit(s,form('junk-restore')),'restore batch')
    task=sql('SELECT * FROM manual_tasks')[0]
    p=json.loads(task['payload'])
    require(task['kind']=='quarantine' and p['action']=='restore' and p['identity'][2:]==['Spam',17,101],'existing restore pipeline')
    with m.db() as c:c.execute('DELETE FROM manual_tasks')
    m.training_page(s,{'show':['all'],'id':['1']})
    require(m.training_submit(s,form('junk-trash')),'trash batch')
    task=sql('SELECT * FROM manual_tasks')[0];p=json.loads(task['payload'])
    require(task['kind']=='training' and p['action']=='junk-trash','queue route')
    require('cestino' in m.junk_trash_v402(p),'trash execution')
    require(fake.moves==1 and not sql('SELECT * FROM move_intent'),'successful MOVE journal cleared')
    require(sql('SELECT state FROM quarantine')[0][0]=='Nel cestino','trash state')
    require(account()['enabled']==0 and account()['active']==0,'paused state preserved')
    # Gmail MOVE without COPYUID: identify the destination by X-GM-MSGID,
    # verify the full message and confirm source absence, never repeat MOVE.
    with m.db() as c:
        c.execute("UPDATE quarantine SET state='Disponibile'")
    fake.present=True
    original_uid=fake.uid
    original_caps=fake.capability
    original_id=m.mg316_gmail_id
    def gmail_uid(cmd,uid,*args):
        if cmd=='SEARCH' and args and args[0]=='X-GM-MSGID':
            require(fake.folder=='Trash','Gmail destination lookup')
            return 'OK',[b'201']
        result=original_uid(cmd,uid,*args)
        if cmd=='MOVE':fake.pending=None
        return result
    fake.uid=gmail_uid
    fake.capability=lambda:('OK',[b'IMAP4rev1 MOVE UIDPLUS X-GM-EXT-1'])
    m.mg316_gmail_id=lambda client,uid:123
    require('cestino' in m.junk_trash_v402(p),'Gmail fallback succeeds')
    require(fake.moves==2 and not sql('SELECT * FROM move_intent'),'fallback never repeats MOVE')
    require(sql('SELECT state FROM quarantine')[0][0]=='Nel cestino','fallback state')
    try:m.junk_trash_v402(p)
    except ValueError as exc:require('sorgente assente prima del MOVE' in str(exc),'missing source is preflight')
    else:raise AssertionError('missing source accepted')
    require(fake.moves==2,'missing source no remote mutation')
    fake.uid=original_uid
    fake.capability=original_caps
    m.mg316_gmail_id=original_id
    # Timeout after MOVE retains durable evidence, no automatic repetition.
    with m.db() as c:
        c.execute('DELETE FROM manual_tasks')
        c.execute("UPDATE quarantine SET state='Disponibile'")
    fake.present=True;fake.fail=True
    try:m.junk_trash_v402(p)
    except m.imaplib.IMAP4.abort:pass
    else:raise AssertionError('timeout ignored')
    require(fake.moves==3 and sql('SELECT kind FROM move_intent')[0][0]=='trash','uncertain MOVE journal')
    require(bool(sql('SELECT * FROM professional_move_evidence')),'reconciliation evidence')
    try:m.junk_trash_v402(p)
    except ValueError:pass
    else:raise AssertionError('uncertain MOVE retried')
    require(fake.moves==3,'never repeated')
    # A verified trash reconciliation must not invalidate queued operations
    # for the same configuration. The simulated provider holds the exact copy.
    fake.fail=False
    def recovered_search(client,first,last,limit):
        return [201] if client.folder=='Trash' and first<=201<=last else []
    m.exact_uid_search=recovered_search
    old_response=fake.response
    fake.response=lambda name: (name,[b'202']) if name=='UIDNEXT' else old_response(name)
    before=account()['rev']
    intent=sql('SELECT * FROM move_intent')[0]
    require('Esito riconciliato' in m.reconcile_move(1,m.intent_key(intent)),'trash reconciled')
    require(account()['rev']==before and not sql('SELECT * FROM move_intent'),'configuration revision unchanged')
    require(fake.moves==3,'reconcile never repeats MOVE')
    # Exercise the actual connection pool and manual queue with 23 distinct
    # messages. Each MOVE must have its own durable intent before mutation.
    opens=[];sent=[];present=set(range(301,324))
    class PoolFake(Fake):
        def __init__(self,*args,**kwargs):
            super().__init__();self.closed=False;opens.append(self)
        def login(self,*args):return 'OK',[b'logged in']
        def shutdown(self):self.closed=True
        def logout(self):self.closed=True;return 'BYE',[b'closed']
        def uid(self,cmd,uid,*args):
            if cmd=='MOVE':
                require(int(uid) in present and self.folder=='Spam','correct unique source')
                require(bool(sql('SELECT 1 FROM move_intent WHERE account=1 AND uid=?',(int(uid),))),'durable per-message journal')
                present.remove(int(uid));sent.append(int(uid));self.pending=('19 %s %s'%(uid,int(uid)+1000)).encode()
                return 'OK',[b'MOVE done']
            return super().uid(cmd,uid,*args)
    m.mailbox=real_mailbox
    m._authenticated_mailbox=real_authenticated
    m.verify_junk=real_verify_junk
    m.BoundedIMAP=PoolFake
    m.exact_uid_search=lambda client,first,last,limit: sorted(u for u in present if first<=u<=last)
    m.prune_scan_pool(force=True)
    with m.db() as c:
        c.execute('DELETE FROM manual_tasks')
        c.execute("DELETE FROM engine_settings WHERE key='manual_paused_v317'")
    m.manual_enqueue('training',[dict(p,uid=u,rev=before) for u in sorted(present)])
    require(m.manual_step(),'trash slice started')
    require(1<=len(sent)<=20,'bounded slice')
    for _ in range(23):
        if not present:break
        require(m.manual_step(),'remaining trash slice')
    require(not present and len(sent)==23 and len(set(sent))==23,'all selected messages moved once')
    require(len(opens)==1,'one authenticated connection reused for 23 moves')
    require(not sql('SELECT * FROM move_intent') and len(sql("SELECT id FROM manual_tasks WHERE state='Completato'"))==23,'all journals committed')
    require(account()['rev']==before and account()['enabled']==0 and account()['active']==0,'paused account unchanged')
    m.prune_scan_pool(force=True)
    require(opens[0].closed,'pooled connection closed')
    print('Trash performance: 23 distinct MOVE operations, one authenticated socket, per-message durable journal and preserved revision',flush=True)
    # Gmail fast path: metadata only, 20 UID per MOVE, durable journal for
    # every task, partial/timeout cannot trigger a second MOVE.
    src={u:str(100000+u) for u in range(401,424)}
    dst={};moveset=[];fail_bulk=[False]
    class BulkFake(PoolFake):
        def capability(self):return 'OK',[b'IMAP4rev1 MOVE UIDPLUS X-GM-EXT-1']
        def response(self,name):
            if name=='UIDNEXT':return name,[str(max(dst,default=200)+1).encode()]
            return super().response(name)
        def uid(self,cmd,uid,*args):
            box=src if self.folder=='Spam' else dst
            if cmd=='FETCH':
                require(args[0]=='(UID X-GM-MSGID)','fast path never downloads bodies')
                requested=[int(u) for u in str(uid).split(',')]
                return 'OK',[('1 (UID %d X-GM-MSGID %s)'%(u,box[u])).encode() for u in requested if u in box]
            if cmd=='SEARCH':
                if args[0]=='X-GM-MSGID':matches=[u for u,g in box.items() if g==str(args[1])]
                else:
                    require(args[0]=='UID','UID search')
                    matches=[int(u) for u in str(args[1]).split(',') if int(u) in box]
                return 'OK',[' '.join(map(str,matches)).encode()]
            if cmd=='MOVE':
                requested=[int(u) for u in str(uid).split(',')]
                require(self.folder=='Spam' and 2<=len(requested)<=20,'bounded bulk MOVE')
                require(len(sql('SELECT task FROM trash_batch_v436'))==len(requested),'durable evidence for every selected UID')
                require(bool(sql("SELECT 1 FROM move_intent WHERE kind IN ('trash-batch','restore-batch-gmail')")),'account sentinel')
                moveset.append(requested)
                for u in (requested[:1] if fail_bulk[0] else requested):
                    dst[max(dst,default=200)+1]=src.pop(u)
                if fail_bulk[0]:raise m.imaplib.IMAP4.abort('synthetic partial MOVE')
                return 'OK',[b'MOVE done']
            raise AssertionError('unexpected command '+cmd)
    m.BoundedIMAP=BulkFake
    m.exact_uid_search=lambda client,first,last,limit: sorted(u for u in (src if client.folder=='Spam' else dst) if first<=u<=last)
    with m.db() as c:
        c.execute('DELETE FROM manual_tasks')
        c.execute("UPDATE accounts SET host='imap.gmail.com',rev=rev+1 WHERE id=1")
    rev=account()['rev'];m.prune_scan_pool(force=True)
    m.manual_enqueue('training',[dict(p,uid=u,rev=rev) for u in sorted(src)])
    require(m.manual_step(),'first bulk MOVE')
    require(m.manual_step(),'second bulk MOVE')
    require(not src and [len(x) for x in moveset]==[20,3],'23 messages in two MOVE commands')
    require(len(sql("SELECT id FROM manual_tasks WHERE state='Completato'"))==23 and not sql('SELECT * FROM trash_batch_v436') and not sql('SELECT * FROM move_intent'),'bulk completion')
    src.update({u:str(100000+u) for u in range(501,504)})
    m.manual_enqueue('training',[dict(p,uid=u,rev=rev) for u in sorted(src)])
    fail_bulk[0]=True
    require(m.manual_step(),'partial MOVE recorded')
    require(len(src)==2 and len(moveset)==3 and len(sql('SELECT * FROM trash_batch_v436'))==3,'partial failure retained')
    require(not m.manual_step() and len(moveset)==3,'no replay after partial failure')
    intent=sql('SELECT * FROM move_intent')[0]
    message=m.reconcile_move(1,m.intent_key(intent))
    require('1 confermati, 2 ancora' in message,'partial reconciliation')
    require(len(sql('SELECT * FROM trash_batch_v436'))==2 and len(src)==2 and len(moveset)==3,'only proven message closed')
    require(not m.manual_step(),'remaining uncertainty blocks replay')
    m.prune_scan_pool(force=True)
    print('Gmail bulk: 23 messages in two MOVE commands, no BODY fetch; partial failure reconciled without replay',flush=True)
    # Close the synthetic unresolved test batch explicitly, then test restore.
    intent=sql('SELECT * FROM move_intent')[0]
    m.diagnostic_action({'action':['ack-move'],'id':['1'],'intent':[m.intent_key(intent)],'confirm':['1'],'confirm_batch':['1']})
    src.clear();dst.clear();moveset.clear();fail_bulk[0]=False
    src.update({u:str(100000+u) for u in range(601,604)})
    with m.db() as c:c.execute('DELETE FROM manual_tasks')
    a=account();m.content_fingerprint=lambda a,raw:'cd'*32
    with m.db() as c:
        items=[]
        for u in sorted(src):
            ident=m.junk_register_v402(c,a,17,u,HEADER)
            items.append(dict(identity=[ident,1,'Spam',17,u],account_identity=[a[k] for k in ('host','username','auth','folder')],revision=a['rev'],action='restore'))
    m.manual_enqueue('quarantine',items)
    require(m.manual_step(),'Gmail restore batch')
    require(not src and [len(x) for x in moveset]==[3],'three restores one MOVE')
    require(len(sql("SELECT * FROM restore_exceptions WHERE validity=19"))>=3,'destination protection')
    require(bool(sql('SELECT * FROM professional_protected')),'exact protection')
    require(not sql('SELECT * FROM move_intent'),'restore journal cleared')
    m.prune_scan_pool(force=True)
    # Verify the bounded learning scheduler without inventing Bayes success.
    with m.db() as c:c.execute('DELETE FROM manual_tasks')
    learned=[];original_train=m.train_one
    m.train_one=lambda p:learned.append(p['uid']) or 'synthetic learning scheduler'
    m.manual_enqueue('training',[dict(p,uid=u,rev=account()['rev'],action='learn-ham') for u in range(701,707)])
    require(m.manual_step() and len(learned)==6,'learning slice schedules six messages without waiting for another turn')
    m.train_one=original_train
    print('Deferred policies, queued authorization, Gmail restore and learning scheduler verified',flush=True)
    # Reproduce an interrupted restore controller plus a Bayes timeout.
    # The outcome of the failed message remains uncertain, never trained twice.
    with m.db() as c:
        c.execute('DELETE FROM manual_tasks')
        c.execute('DELETE FROM restore_batch_v318')
        c.execute('DELETE FROM learn_intent')
        c.execute('DELETE FROM professional_learn_uncertain')
        c.execute("UPDATE accounts SET enabled=0,active=0,status=? WHERE id=1",(m.BATCH_REVIEW_V318,))
    with m.db() as c:c.execute('UPDATE professional_policy SET resume_restore=0 WHERE account=1')
    # The fixture mocks Fernet, so supply a test-only HMAC key.
    if not m.KEY.exists():m.KEY.write_bytes(b'fixture-only-hmac-key-438')
    rev=account()['rev'];fp=m.hmac.new(m.KEY.read_bytes().strip(),RAW,m.hashlib.sha256).hexdigest()
    with m.db() as c:
        c.execute("INSERT INTO learn_intent VALUES(?,?,?,?,?,?,?)",(fp,1,'Spam',17,801,'ham',12345))
        c.execute("INSERT INTO restore_batch_v318(account,token,batch,original_enabled,original_active,rev,phase,started,target,done) VALUES(1,'test-token','test-batch',1,1,?,'review',12345,5,1)",(rev,))
    m.manual_enqueue('training',[dict(p,uid=u,rev=rev,action='learn-ham') for u in (801,802,803)])
    with m.db() as c:
        c.execute("UPDATE manual_tasks SET state='Da verificare',result='Bayes timeout' WHERE json_extract(payload,'$.uid')=801")
    require(not m.manual_step(),'old unresolved learning blocks execution before recovery')
    require(m.recovery_account_v438(1),'automatic recovery')
    require(len(sql('SELECT * FROM learn_intent'))==1,'original Bayes evidence preserved')
    require(sql('SELECT acknowledged FROM professional_learn_uncertain')[0][0]>0,'uncertain Bayes isolated')
    require(not sql('SELECT * FROM restore_batch_v318'),'review controller released')
    require(account()['rev']==rev and account()['enabled']==0 and account()['active']==0,'no automatic filter reactivation or revision change')
    require(sql("SELECT state FROM manual_tasks WHERE json_extract(payload,'$.uid')=801")[0][0]=='Da verificare','failed task not marked successful')
    with m.db() as c:require(m.learning_uncertain(c,1,fp,'Spam',17,801),'uncertain fingerprint still protected')
    try:m.record_learning(account(),'Spam',17,801,RAW,'ham')
    except ValueError:pass
    else:raise AssertionError('uncertain learning was repeated')
    learned=[];m.train_one=lambda p:learned.append(p['uid']) or 'synthetic learning scheduler'
    require(m.manual_step() and learned==[802,803],'unrelated tasks resume automatically')
    m.train_one=original_train
    require(not m.recovery_account_v438(1),'recovery idempotent')
    # Explicitly opted-in recovered filter: persist original mode during residual work.
    with m.db() as c:
        c.execute("INSERT OR REPLACE INTO professional_policy(account,phishing,malware,require_av,resume_restore) VALUES(1,NULL,0,0,1)")
        c.execute("INSERT INTO restore_batch_v318(account,token,batch,original_enabled,original_active,rev,phase,started,target,done) VALUES(1,'resume-token','resume-batch',1,1,?,'review',12345,2,1)",(rev,))
        c.execute("DELETE FROM manual_tasks")
    m.manual_enqueue('training',[dict(p,uid=805,rev=rev,action='learn-ham')])
    require(m.recovery_account_v438(1),'release interrupted controller with resume ticket')
    require(account()['enabled']==0 and len(sql('SELECT * FROM restore_resume_v446'))==1,'remain paused until queue drained')
    learned=[];m.train_one=lambda p:learned.append(p['uid']) or 'synthetic learning scheduler'
    require(m.manual_step() and learned==[805],'residual learning runs')
    m.train_one=original_train
    m.recovery_tick_v438()
    require(account()['enabled']==1 and account()['active']==1 and account()['rev']==rev,'resume original active mode without resetting cursor or revision')
    require(not sql('SELECT * FROM restore_resume_v446'),'ticket consumed')
    # Interrupted work is not a request to change the filter mode.
    # An unverified controller step with no outstanding remote mutation
    # must restore the original active mode, even with safe_active=0.
    with m.db() as c:
        c.execute("UPDATE accounts SET enabled=0,active=0 WHERE id=1")
        c.execute("INSERT INTO restore_resume_v446 VALUES(1,?,1,'isolated-learning',999999,0)",(rev,))
        cursor=c.execute('SELECT cursor,validity FROM accounts WHERE id=1').fetchone()
    require(m.recovery_account_v438(1) and account()['enabled']==1 and account()['active']==1,'isolated interruption restores real mode, never simulation')
    require(tuple(sql('SELECT cursor,validity FROM accounts WHERE id=1')[0])==tuple(cursor),'preserve scan position')
    with m.db() as c:
        c.execute("UPDATE accounts SET enabled=0,active=0 WHERE id=1")
        c.execute("INSERT INTO restore_resume_v446 VALUES(1,?,1,'pending-move',999999,0)",(rev,))
        c.execute("INSERT INTO move_intent VALUES(1,'Spam',17,999999,'restore',12345)")
    real_probe=m.reconcile_move;m.reconcile_move=lambda *a:'Evidenza insufficiente'
    require(not m.recovery_account_v438(1) and not account()['enabled'],'uncertain MOVE retains active mode ticket without enabling scan')
    require(sql('SELECT original_active FROM restore_resume_v446')[0][0]==1,'original mode retained')
    m.reconcile_move=real_probe
    with m.db() as c:c.execute('DELETE FROM move_intent WHERE account=1')
    require(m.recovery_account_v438(1) and account()['active']==1,'real mode resumes after intent resolved')
    # Preserve simulation and explicit manual pause; revision changes cancel ticket.
    with m.db() as c:
        c.execute("UPDATE accounts SET enabled=0,active=0 WHERE id=1")
        c.execute("INSERT INTO restore_resume_v446 VALUES(1,?,0,'resume-batch',999999,1)",(rev,))
    require(m.recovery_account_v438(1) and account()['enabled']==1 and account()['active']==0,'simulation restored')
    with m.db() as c:
        c.execute("UPDATE accounts SET enabled=0,active=0 WHERE id=1")
        c.execute("INSERT INTO restore_resume_v446 VALUES(1,?,1,'resume-batch',999999,1)",(rev,))
        c.execute("UPDATE accounts SET rev=rev+1 WHERE id=1")
    require(not sql('SELECT * FROM restore_resume_v446') and not account()['enabled'],'explicit pause invalidates ticket')
    rev=account()['rev']
    # A true MOVE uncertainty must not be blindly closed even if review exists.
    with m.db() as c:
        c.execute("INSERT INTO move_intent VALUES(1,'Spam',17,804,'trash',12345)")
        c.execute("INSERT INTO restore_batch_v318(account,token,batch,original_enabled,original_active,rev,phase,started,target) VALUES(1,'other-token','other-batch',0,0,?,'review',12345,2)",(rev,))
    probe=[];real_reconcile=m.reconcile_move
    m.reconcile_move=lambda aid,stamp:probe.append(aid) or 'Evidenza insufficiente'
    require(not m.recovery_account_v438(1) and probe==[1],'unproved MOVE is probed, not cleared')
    require(bool(sql('SELECT * FROM move_intent')) and bool(sql('SELECT * FROM restore_batch_v318')),'unproved MOVE and review preserved')
    m.reconcile_move=real_reconcile
    print('Automatic recovery: Bayes timeout isolated, unrelated tasks resumed, uncertain MOVE preserved, no filter reactivation',flush=True)
    # Native snapshot deliberately cannot include credentials or mail identity.
    snapshot=m.advisor_snapshot_v440()
    require(snapshot['accounts']==1 and snapshot['uncertain_moves']==1,'native facts')
    require(all(type(v) in (int,bool) for v in snapshot.values()),'aggregate-only data')
    require('sender@example.org' not in json.dumps(snapshot) and 'enc:v1:' not in json.dumps(snapshot),'no mail data or secrets')
    require(any(x['code']=='move' for x in m.advisor_findings_v440(snapshot)),'native finding')
    require(b'Analisi intelligente' in m.advisor_page_v440(),'advisor UI')
    try:m.advisor_start_v440({'backend':['iptm'],'model':[''],'confirm':['0']})
    except ValueError:pass
    else:raise AssertionError('missing consent accepted')
    # Synthetic local model exchange tests the exact outgoing JSON, not actual inference.
    with m.db() as c:c.execute('DELETE FROM manual_tasks')
    old_available=m.available_kib;m.available_kib=lambda:1024*1024
    old_http=m.advisor_http_v440;requests=[]
    def model_http(port,path,payload=None,key=''):
        requests.append((port,path,payload,key))
        if path=='/v1/models':return {'data':[{'id':'local-test'}]}
        return {'choices':[{'message':{'content':'<script>unsafe</script> Verificare coda'}}]}
    m.advisor_http_v440=model_http
    m.advisor_start_v440({'backend':['compatible'],'model':[''],'confirm':['1']})
    for _ in range(100):
        if m.ADVISOR_RESULT_V440['state']!='running':break
        m.time.sleep(.01)
    require(m.ADVISOR_RESULT_V440['state']=='done','local second opinion')
    require([r[1] for r in requests]==['/v1/models','/v1/chat/completions'] and all(r[0]==8000 and not r[3] for r in requests),'fixed local backend')
    require(json.loads(requests[1][2]['messages'][1]['content'].split(': ',1)[1])==m.advisor_snapshot_v440(),'exact aggregate payload')
    require(b'&lt;script&gt;' in m.advisor_page_v440() and b'<script>unsafe</script>' not in m.advisor_page_v440(),'escaped model output')
    # Verify the explicit systemd credential path with a synthetic token.
    from unittest.mock import patch
    with tempfile.TemporaryDirectory() as creds:
        secret='a'*64
        credential=Path(creds)/'iptm-advisor-api'
        # Synthetic credential: exercise the reader's open/read/fstat contract
        # without storing a token on disk, even in a temporary directory.
        import contextlib,stat
        from types import SimpleNamespace
        real_open,real_read,real_fstat,real_close=os.open,os.read,os.fstat,os.close
        fixture_fd=real_open(os.devnull,os.O_RDONLY)
        opened=set()
        def fixture_open(path,flags,*args,**kwargs):
            if os.fspath(path)==str(credential):
                require(flags==(os.O_RDONLY|os.O_NOFOLLOW|os.O_NONBLOCK),'credential open flags')
                fd=os.dup(fixture_fd);opened.add(fd);return fd
            return real_open(path,flags,*args,**kwargs)
        def fixture_read(fd,size):
            if fd in opened:
                require(size==129,'bounded credential read')
                return (secret+'\n').encode()
            return real_read(fd,size)
        def fixture_stat(fd):
            if fd in opened:return SimpleNamespace(st_mode=stat.S_IFREG|0o400,st_size=65)
            return real_fstat(fd)
        def fixture_close(fd):
            opened.discard(fd)
            return real_close(fd)
        requests.clear()
        with contextlib.ExitStack() as stack:
            stack.callback(os.close,fixture_fd)
            stack.enter_context(patch.dict(os.environ,{'CREDENTIALS_DIRECTORY':creds}))
            stack.enter_context(patch.object(os,'open',fixture_open))
            stack.enter_context(patch.object(os,'read',fixture_read))
            stack.enter_context(patch.object(os,'fstat',fixture_stat))
            stack.enter_context(patch.object(os,'close',fixture_close))
            m.advisor_start_v440({'backend':['iptm'],'model':[''],'confirm':['1']})
            for _ in range(100):
                if m.ADVISOR_RESULT_V440['state']!='running':break
                m.time.sleep(.01)
            require(m.ADVISOR_RESULT_V440['state']=='done','authorized shared IPTM backend')
            require(len(requests)==2 and all(r[0]==8080 and r[3]==secret for r in requests),'credential limited to managed loopback backend')
            require(secret not in json.dumps(requests[1][2]) and secret.encode() not in m.advisor_page_v440(),'credential never in prompt or UI')
    m.advisor_http_v440=old_http;m.available_kib=old_available
    print('Advisor: aggregate native findings, opt-in loopback backend, escaped opinion and no message content',flush=True)
    # Explicit model discovery must only list fixed local endpoints, never infer.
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
    with m.db() as conn:
        conn.execute('INSERT INTO learning_history_v447 VALUES(?,?,?,?,?)',(1,'fixture-old',int(m.time.time())//86400-31,1,1))
    m.professional_maintenance()
    require(not sql("SELECT * FROM learning_history_v447 WHERE identity='fixture-old'"),'retention even when protection off')
    # Model selection is validated again at inference; a stale selection must
    # never start a model no longer in the local listing.
    requests.clear()
    m.advisor_http_v440=list_http
    old_available=m.available_kib;m.available_kib=lambda:1024*1024
    m.advisor_start_v440({'backend':['ollama'],'model':['missing-model'],'confirm':['1']})
    for _ in range(100):
        if m.ADVISOR_RESULT_V440['state']!='running':break
        m.time.sleep(.01)
    require(m.ADVISOR_RESULT_V440['state']=='error' and requests==[(11434,'/api/tags',None,'')],'stale selection never invokes inference')
    m.advisor_http_v440=old_http;m.available_kib=old_available
    # One click: persistent native protection, no revision or active-mode change.
    original=account()
    require(not m.ai_protection_v441(),'default off')
    require('Abilita protezione AI' in m.ai_protection_panel_v441(),'visible enable button')
    m.ai_protection_toggle_v441({'action':['enable-ai'],'csrf':['fixture']})
    require(m.ai_protection_v441()>0,'persistent activation')
    require(m.learning_checkpoint_v447() and not m.learning_checkpoint_v447(),'daily bounded history, no duplicate snapshot')
    require(len(sql('SELECT * FROM learning_history_v447'))<=32,'bounded account memory')
    require('Disabilita protezione AI' in m.ai_protection_panel_v441(),'visible disable button')
    require([account()[k] for k in ('rev','active','enabled')]==[original[k] for k in ('rev','active','enabled')],'no account mode or revision changes')
    # Test the actual evaluation path with synthetic local engine evidence.
    old_score=m.score_message;old_inspect=m.inspect_local;old_policy=m.local_policy;old_campaign=m.campaign_match;old_sender=m.sender_feedback_signals
    def score_stub(raw,online):
        m.SCORE_SYMBOLS.set(('BAYES_SPAM',))
        return 6.0
    m.score_message=score_stub;m.inspect_local=lambda raw,policy:['LINK_MISMATCH','ATTACH_EXEC']
    m.campaign_match=lambda a,raw:False;m.sender_feedback_signals=lambda a,raw:[]
    m.local_policy=lambda c,aid:dict(mode='observe')
    score,details=m.evaluate_uncached(RAW,account())
    require(details['mode']=='adaptive' and score>6 and details['adaptive_evidence'],'one-click native scoring uses existing adaptive evidence')
    m.local_policy=lambda c,aid:dict(mode='off')
    score,details=m.evaluate_uncached(RAW,account())
    require(score==6 and details['mode']=='off','explicit off preserved')
    m.local_policy=old_policy;m.score_message=old_score;m.inspect_local=old_inspect;m.campaign_match=old_campaign;m.sender_feedback_signals=old_sender
    # Automatic requests contain only the fixed aggregate schema and are bounded.
    m.available_kib=lambda:1024*1024;m.worker_is_healthy=lambda:True
    require(m.advisor_tick_v441(),'automatically queues local broker request')
    target=m.STATE/'advisor-request-v441.json'
    req=json.loads(target.read_text())
    require(set(req)=={'created','start','data'} and req['start'] and req['data']==m.advisor_snapshot_v440(),'strict aggregate request')
    require(not m.advisor_tick_v441(),'duplicate request suppressed')
    m.ai_protection_toggle_v441({'action':['disable-ai'],'csrf':['fixture']})
    require(not target.exists() and not m.ai_protection_v441() and not m.advisor_tick_v441(),'disable removes pending request')
    m.available_kib=old_available
    print('One-click native scoring, explicit off, persistent toggle and automatic aggregate-only requests verified',flush=True)
    # Supervised local classifier: synthetic sketches represent confirmed,
    # distinct samples. Test both the actual matching and decision path.
    require(not m.ai_autonomous_v442(),'autonomous default off')
    before=account()
    m.ai_autonomous_toggle_v442({'action':['enable-auto-ai'],'csrf':['fixture']})
    require(m.ai_autonomous_v442() and m.ai_protection_v441(),'autonomous one-click consent')
    require([account()[k] for k in ('rev','active','enabled')]==[before[k] for k in ('rev','active','enabled')],'no mailbox activation')
    identity=m.campaign_identity(account());now=int(m.time.time())
    original_sketch=m.campaign_sketch
    m.campaign_sketch=lambda raw,a:(identity,'f'*64,0)
    with m.db() as c:
        c.execute('DELETE FROM campaign_v292')
        for i in range(10):
            m.campaign_record(c,account(),(identity,format(i+1,'064x'),(0xffffffffffff0000|i)),'ham')
        for i,v in enumerate((1,2,4,0x10000,0x20000,0x40000,0x80000,0x100000,0x200000,0x400000)):
            m.campaign_record(c,account(),(identity,format(101+i,'064x'),v),'spam')
    match=m.learned_campaign_v442(account(),RAW)
    require(match and match['ham_examples']==10 and match['spam_examples']==10 and match['neighbors']>=3,'real bounded neighbour matching')
    old_score=m.score_message;old_inspect=m.inspect_local;old_policy=m.local_policy;old_campaign=m.campaign_match;old_sender=m.sender_feedback_signals;old_lists=m.explicit_list_matches
    # Isolate the classifier from the blacklist intentionally installed by earlier tests.
    m.explicit_list_matches=lambda c,aid,raw,dkim:[]
    def score_stub(raw,online):
        m.SCORE_SYMBOLS.set(('BAYES_SPAM',))
        return 6.5
    m.score_message=score_stub;m.inspect_local=lambda raw,policy:[]
    m.campaign_match=lambda a,raw:False;m.sender_feedback_signals=lambda a,raw:[]
    m.local_policy=lambda c,aid:dict(mode='observe')
    a=account();policy=dict(malware=False,require_av=False,phishing=None,trust_off=False)
    score,details=m.evaluate_uncached(RAW,a)
    require(score<a['threshold'] and details.get('learned_campaign'),'learned evidence in actual scoring')
    decision,reason=m.policy_decision(a,score,details,policy)
    require(decision and reason.startswith('AI addestrata:'),'trained model independently authorizes borderline MOVE: '+repr((score,details,reason,a['threshold'])))
    for change in ({'symbols':[]},{'symbols':['BAYES_SPAM','BAYES_HAM']},{'signals':['EXPLICIT_TRUST']},{'signals':['INCOMPLETE']},{'signals':['CLAMAV_ERROR']},{'mode':'off'},{'learned_campaign':{'neighbors':2,'ham_examples':10,'spam_examples':10}}):
        require(not m.policy_decision(a,score,dict(details,**change),policy)[0],'unsafe evidence rejected: '+str(change))
    require(not m.policy_decision(a,score,details,policy,True)[0],'protected ham cannot move')
    require(not m.policy_decision(a,score,details,dict(policy,require_av=True))[0],'required antivirus cannot be bypassed')
    require(not m.policy_decision(a,score,dict(details,antivirus='error'),policy)[0],'AV transport failure veto')
    require(not m.policy_decision(a,score,dict(details,learned_campaign=dict(details['learned_campaign'],valid_until=int(m.time.time())-1)),policy)[0],'expired evidence veto')
    with m.db() as c:
        epoch=int(c.execute("SELECT value FROM engine_settings WHERE key='score_epoch_v290'").fetchone()[0])
        m.feedback_record(c,a,b'From: feedback@example.org\\r\\nSubject: short\\r\\n\\r\\nshort','ham')
        require(int(c.execute("SELECT value FROM engine_settings WHERE key='score_epoch_v290'").fetchone()[0])>epoch,'feedback without campaign invalidates verdict')
    # A reservation is transactional, persists across DB connections and
    # cannot be reset by toggling the UI. No actual provider mutation here.
    saved=account()
    with m.db() as c:
        c.execute('BEGIN IMMEDIATE')
        c.execute('UPDATE accounts SET enabled=1,active=1 WHERE id=1')
        fresh=c.execute('SELECT * FROM accounts WHERE id=1').fetchone()
        require(m.reserve_ai_move_v443(c,fresh),'reserve first move')
        require(m.ai_move_capacity_v443(c,1)==24,'one attempt counted')
        c.rollback()
    with m.db() as c:
        require(m.ai_move_capacity_v443(c,1)==25,'uncommitted reservation rolled back')
        c.execute('BEGIN IMMEDIATE')
        c.execute('UPDATE accounts SET enabled=1,active=1 WHERE id=1')
        fresh=c.execute('SELECT * FROM accounts WHERE id=1').fetchone()
        for i in range(25):require(m.reserve_ai_move_v443(c,fresh),'bounded reservation '+str(i))
        require(not m.reserve_ai_move_v443(c,fresh),'attempt 26 refused')
        c.execute('UPDATE accounts SET enabled=?,active=? WHERE id=1',(saved['enabled'],saved['active']))
    with m.db() as c:require(m.ai_move_capacity_v443(c,1)==0,'budget survives new connection')
    m.ai_autonomous_toggle_v442({'action':['disable-auto-ai'],'csrf':['fixture']})
    m.ai_autonomous_toggle_v442({'action':['enable-auto-ai'],'csrf':['fixture']})
    with m.db() as c:require(m.ai_move_capacity_v443(c,1)==0,'toggle cannot reset budget')
    # The optional sketch is bounded and cached only within a single call.
    require(original_sketch(b'x'*(4*1024*1024+1),a) is None,'oversize MIME abstains')
    calls=[];m.campaign_sketch=lambda raw,acct:calls.append(1) or (identity,'f'*64,0)
    token=m.CAMPAIGN_CACHE_V443.set(())
    try:
        require(m.cached_campaign_sketch_v443(RAW,a)==m.cached_campaign_sketch_v443(RAW,a) and len(calls)==1,'one sketch computation')
    finally:m.CAMPAIGN_CACHE_V443.reset(token)
    m.campaign_sketch=lambda raw,acct:(identity,'f'*64,0)
    print('Audit: AV and expired evidence veto, transactional daily cap, feedback epoch, bounded sketch verified',flush=True)

    with m.db() as c:m.campaign_record(c,a,(identity,'e'*64,8),'ham')
    require(m.learned_campaign_v442(a,RAW) is None,'nearby ham correction vetoes learned move')
    score,details=m.evaluate_uncached(RAW,a)
    require(not details.get('learned_campaign') and not m.policy_decision(a,score,details,policy)[0],'corrected evidence abstains')
    with m.db() as c:c.execute("DELETE FROM campaign_v292 WHERE classification='ham'")
    require(m.learned_campaign_v442(a,RAW) is None,'insufficient balanced training abstains')
    m.local_policy=old_policy;m.score_message=old_score;m.inspect_local=old_inspect;m.campaign_match=old_campaign;m.sender_feedback_signals=old_sender;m.campaign_sketch=original_sketch;m.explicit_list_matches=old_lists
    require('Disabilita spostamento autonomo AI' in m.ai_learning_panel_v442(),'learning UI')
    m.ai_protection_toggle_v441({'action':['disable-ai'],'csrf':['fixture']})
    require(not m.ai_autonomous_v442(),'disable protection also disables autonomous mode')
    print('Trained autonomous classifier: actual neighbour matching, independent Rspamd support, correction veto, privacy and opt-in verified',flush=True)
    # Archiving is a view operation, not mutation of the queue or IMAP.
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
    require(sql('SELECT state FROM manual_tasks WHERE id='+str(bystate['Da verificare']))[0][0]=='Da verificare','uncertainty preserved')
    view,form=archive_form('cancel-selected',['In attesa'])
    m.operation_cleanup_v449(view,form)
    require(sql('SELECT state FROM manual_tasks WHERE id='+str(bystate['In attesa']))[0][0]=='Annullato','selected cancellation')
    view={};m.operations_page(query={'archive':['1']},session=view)
    m.operation_cleanup_v449(view,dict(action=['unarchive-selected'],confirm=['1'],nonce=[view['operations_view_v449']['nonce']],**{'item_'+str(bystate['Completato']):['1']}))
    require(len(sql('SELECT * FROM operation_archive_v449'))==2,'restore archived result')
    require(sql('SELECT state FROM manual_tasks WHERE id='+str(bystate['In corso']))[0][0]=='In corso','running operation untouched')
    print(path.parent.name+': provider spam UI, list mutations, queue and trash journal verified',flush=True)
def main():
    parser=argparse.ArgumentParser()
    parser.add_argument('--package',type=Path,required=True)
    args=parser.parse_args()
    with tempfile.TemporaryDirectory(prefix='mg403-runtime-') as td:
        with zipfile.ZipFile(args.package) as z:
            code=z.read('mailguard.py');mods=z.read('mailguard_modules316.zip')
        for mode in ('modular',):
            root=Path(td)/mode;root.mkdir();path=root/'mailguard.py';path.write_bytes(code)
            if mode=='modular':(root/'mailguard_modules316.zip').write_bytes(mods)
            exercise(path)
if __name__=='__main__':main()
