#!/usr/bin/env python3
"""Exercise the actual 4.4.10 native batch worker and real IMAP pool with simulated provider responses."""
import argparse, contextlib, http.client, importlib.util, imaplib, json, os, sqlite3, subprocess, sys, tempfile, threading, types, urllib.parse, zipfile
from pathlib import Path
sys.path.insert(0,str(Path(__file__).resolve().parents[1]/'4.0.1'))
from install_401 import require

def load(path):
    update=types.ModuleType('update_format')
    update.parse=lambda *a: (_ for _ in ()).throw(RuntimeError('update disabled in test'))
    update.MAX_ZIP=262144
    update.version=lambda v:tuple(map(int,v.split('.')))
    sys.modules['update_format']=update
    try:import cryptography.fernet
    except ImportError:
        crypto=types.ModuleType('cryptography');crypto.__path__=[]
        fernet=types.ModuleType('cryptography.fernet')
        fernet.Fernet=lambda *a: (_ for _ in ()).throw(RuntimeError('encryption disabled in test'))
        crypto.fernet=fernet
        sys.modules['cryptography']=crypto;sys.modules['cryptography.fernet']=fernet
    root=path.parent
    state=root/'state';state.mkdir()
    upd=root/'update';upd.mkdir()
    web=root/'web.json'
    web.write_text(json.dumps({'scheme':'http','port':8443,'hosts':['192.168.1.165:8443','10.19.165.1:8443']}))
    for k,v in {'MAILGUARD_STATE':state,'MAILGUARD_UPDATE_ROOT':upd,'MAILGUARD_WEB':web,'MAILGUARD_CONFIG':root/'admin.json','MAILGUARD_KEY':root/'key'}.items():os.environ[k]=str(v)
    spec=importlib.util.spec_from_file_location('mg401_test',path)
    m=importlib.util.module_from_spec(spec);sys.modules[spec.name]=m
    spec.loader.exec_module(m)
    require(m.VERSION=='4.4.10','Runtime version')
    m.BACKUP_GUARD=root/'backup.guard'
    return m

SCHEMA="""
CREATE TABLE accounts(id INTEGER PRIMARY KEY,label TEXT,host TEXT,username TEXT,auth TEXT,secret TEXT,client_secret TEXT,client_id TEXT,folder TEXT,enabled INTEGER,active INTEGER,rev INTEGER,status TEXT);
CREATE TABLE quarantine(id INTEGER PRIMARY KEY,account INTEGER,folder TEXT,validity INTEGER,uid INTEGER,score REAL,state TEXT,trained TEXT);
CREATE TABLE manual_tasks(id INTEGER PRIMARY KEY,batch TEXT,kind TEXT,payload TEXT,state TEXT,result TEXT,created TEXT);
CREATE TABLE manual_retry_v315(task INTEGER PRIMARY KEY,attempts INTEGER,next_try INTEGER);
CREATE TABLE operation_archive_v449(task INTEGER PRIMARY KEY,archived INTEGER NOT NULL);
CREATE TABLE treated_lists_v449(account INTEGER,folder TEXT,validity INTEGER,uid INTEGER,created INTEGER,PRIMARY KEY(account,folder,validity,uid));
CREATE TABLE engine_settings(key TEXT PRIMARY KEY,value TEXT);
CREATE TABLE move_intent(account INTEGER PRIMARY KEY,folder TEXT,validity INTEGER,uid INTEGER,kind TEXT,created INTEGER);
CREATE TABLE learn_intent(fingerprint TEXT PRIMARY KEY,account INTEGER,folder TEXT,validity INTEGER,uid INTEGER,classification TEXT,created INTEGER);
CREATE TABLE professional_learn_uncertain(fingerprint TEXT,account INTEGER,folder TEXT,validity INTEGER,uid INTEGER,classification TEXT,created INTEGER,acknowledged INTEGER);
CREATE TABLE manual_learning(account INTEGER,folder TEXT,validity INTEGER,uid INTEGER,classification TEXT,fingerprint TEXT);
CREATE TABLE score_cache_v290(account INTEGER,rev INTEGER,fingerprint TEXT,epoch INTEGER,expires INTEGER,score REAL,details TEXT,PRIMARY KEY(account,rev,fingerprint,epoch));
CREATE TABLE quarantine_metadata(id INTEGER PRIMARY KEY,title TEXT,sender TEXT);
CREATE TABLE restore_exceptions(account INTEGER,validity INTEGER,uid INTEGER,PRIMARY KEY(account,validity,uid));
CREATE TABLE professional_protected(account INTEGER,fingerprint TEXT,created INTEGER,PRIMARY KEY(account,fingerprint));
"""
def child(path):
    m=load(path)
    count=0
    def check(v,msg):
        nonlocal count
        require(v,msg);count+=1
    control={}
    history=[]
    moves=[]
    opens=[]
    learned=[]
    def sql(q,p=()):
        with m.db() as c:return c.execute(q,p).fetchall()
    def account(aid=1):
        return dict(sql('SELECT * FROM accounts WHERE id=?',(aid,))[0])
    def queue():
        return [(r['id'],r['state']) for r in sql('SELECT id,state FROM manual_tasks ORDER BY id')]
    def block():
        rows=sql('SELECT * FROM restore_batch_v318 ORDER BY account')
        return [dict(r) for r in rows]
    def seed(n,aid=1,first=1,batch='one',enabled=1,active=1,action='restore'):
        with m.db() as c:
            c.execute('INSERT INTO accounts VALUES(?,?,?,?,?,?,?,?,?,?,?,?,?)',(aid,'Account '+str(aid),'imap.example.org','u'+str(aid),'password','opaque','', '', 'Spam',enabled,active,10,'ready'))
            for ident in range(first,first+n):
                uid=ident+100
                p={'identity':[ident,aid,'Spam',17,uid],'action':action,'account_identity':['imap.example.org','u'+str(aid),'password','Spam'],'revision':10}
                c.execute('INSERT INTO quarantine VALUES(?,?,?,?,?,?,?,?)',(ident,aid,'Spam',17,uid,8.0,'Disponibile',None))
                c.execute('INSERT INTO manual_tasks VALUES(?,?,?,?,?,?,?)',(ident,batch,'quarantine',json.dumps(p),'In attesa',None,'2026-12-14'))
    def reset(n=0,**kw):
        m.prune_scan_pool(force=True)
        for p in (m.STATE/'mailguard.sqlite3',m.STATE/'mailguard.sqlite3-wal',m.STATE/'mailguard.sqlite3-shm'):
            p.unlink(missing_ok=True)
        with m.db() as c:c.executescript(SCHEMA)
        m.batch_init_v318()
        control.clear();history.clear();moves.clear();opens.clear();learned.clear()
        if n:seed(n,**kw)
    class Fake:
        def __init__(self,*args,**kwargs):
            opens.append(self)
            self.folder='';self.pending=None;self.aid=None;self.closed=False
        def login(self,name,secret):
            require(secret=='opaque','credential')
            self.aid=int(name.strip('"')[1:])
            return ('OK',[b'logged in'])
        def capability(self):return ('OK',[b'IMAP4rev1 MOVE UIDPLUS'])
        def select(self,name,readonly=False):
            self.folder=name.strip('"')
            return ('OK',[b'20'])
        def response(self,name):
            if name=='UIDVALIDITY':return (name,[b'19' if self.folder=='INBOX' else b'17'])
            if name=='UIDNEXT':return (name,[b'201'])
            if name=='COPYUID':
                v=self.pending;self.pending=None
                return (name,[v])
            return (name,[None])
        def uid(self,command,uid,*args):
            uid=int(uid)
            if command=='FETCH':
                if 'RFC822.SIZE' in args[0]:return ('OK',[('1 (UID %d RFC822.SIZE 7)'%uid).encode()])
                return ('OK',[(('1 (UID %d BODY[] {7}'%uid).encode(),b'message'),b')'])
            if command=='MOVE':
                a=account(self.aid)
                require(a['enabled']==0 and a['active']==0,'MOVE with active filter')
                require(bool(sql('SELECT 1 FROM move_intent WHERE account=?',(self.aid,))),'MOVE without intent')
                moves.append((self.aid,uid,a['rev']))
                if control.get('fail_uid')==uid:raise imaplib.IMAP4.abort('synthetic timeout after MOVE')
                if control.get('unknown_uid')!=uid:self.pending=('19 %d %d'%(uid,uid+1000)).encode()
                return ('OK',[b'MOVE done'])
            raise RuntimeError('Unexpected command '+command)
        def shutdown(self):self.closed=True
        def logout(self):self.closed=True;return ('BYE',[b'closed'])
    def event(c,aid,uid,score,action):
        history.append((aid,uid,action))
        if action=='Ripristino quarantena confermato':
            if control.get('pause_uid')==uid:
                c.execute("INSERT OR REPLACE INTO engine_settings VALUES('manual_paused_v317','1')")
            if control.get('change_uid')==uid:
                c.execute('UPDATE accounts SET rev=rev+1,status=? WHERE id=?',('edited',aid))
    actual_memory401=m.memory_available
    m.memory_available=lambda:True
    m.restricted_account=lambda a:False
    m.professional_policy=lambda c,aid:{'resume_restore':not control.get('no_resume',False)}
    m.decrypt=lambda v:v
    m.BoundedIMAP=Fake
    m.verify_junk=lambda client,a:17
    m.fetch_full_verified=lambda client,uid,size=None:b'message'
    m.clean_headers=lambda b:b
    m.record_learning=lambda a,folder,validity,uid,raw,classification:learned.append((a['id'],uid,classification))
    m.protect_exact=lambda c,a,raw:False if control.get('no_protection') else True
    m.save_move_evidence=lambda *a:None
    m.event=event

    # Priority is account-specific and only affects automatic observation.
    check(m.manual_account_v4410({'kind':'quarantine','payload':'{"identity":[7,1]}'})==1,'quarantine priority identity')
    check(m.manual_account_v4410({'kind':'training','payload':'{"account":2}'})==2,'training priority identity')
    for raw in ('{}','null','{"account":true}','{"account":-1}','{"account":"1"}'):
        check(m.manual_account_v4410({'kind':'training','payload':raw}) is None,'malformed priority rejected')
    m.MANUAL_PRIORITY_ACCOUNT_V4410=1
    check(not m.manual_priority_v4410(1),'manual execution unaffected')
    token=m.SCAN_CONTEXT.set(True)
    try:
        check(m.manual_priority_v4410(1) and not m.manual_priority_v4410(2),'background yield only for queued account')
        m.MANUAL_PRIORITY_ACCOUNT_V4410=None
        check(not m.manual_priority_v4410(1),'cleared priority releases scanner')
    finally:m.SCAN_CONTEXT.reset(token)
    reset(7,action='restore-ham')
    check(m.manual_step(),'first batch worked')
    check(queue()==[(i,'Completato' if i<=5 else 'In attesa') for i in range(1,8)],'bounded block')
    check(account()['rev']==11 and account()['enabled']==1 and account()['active']==1,'single revision and original filter')
    check(len(opens)==1 and len(moves)==5 and len(learned)==5,'one real pool connection for 5 restore-ham operations')
    check(all(rev==11 for _,_,rev in moves),'constant revision during block')
    check(len(sql('SELECT * FROM restore_exceptions'))==5 and not sql('SELECT * FROM move_intent') and not block(),'all exceptions committed and journal closed')
    check(m.manual_step() and all(s=='Completato' for _,s in queue()) and account()['rev']==12,'remaining block')
    check(len(opens)==2 and len(moves)==7,'reuse within both blocks')

    reset(3);control['unknown_uid']=102
    check(m.manual_step(),'unknown block worked')
    check(queue()==[(1,'Completato'),(2,'Completato'),(3,'In attesa')],'unknown leaves remaining queued')
    check(account()['enabled']==0 and account()['active']==0 and block()[0]['phase']=='review' and block()[0]['done']==1,'unknown remains fail closed')
    check(len(sql('SELECT * FROM restore_exceptions'))==1 and len(moves)==2 and opens[0].closed,'unknown closes pool, no fabricated exception')
    check(not m.manual_step() and len(moves)==2,'uncertain account not replayed')
    seed(1,aid=2,first=4,batch='other')
    control.pop('unknown_uid')
    check(m.manual_step() and queue()[-1]==(4,'Completato') and queue()[2]==(3,'In attesa'),'other account continues')
    m.batch_release_v318(1)
    check(not block() and account()['enabled']==0 and account()['active']==0,'explicit review leaves filter paused')

    reset(3);control['fail_uid']=102
    check(m.manual_step(),'timeout block worked')
    check(queue()==[(1,'Completato'),(2,'Da verificare'),(3,'In attesa')],'timeout not retried')
    check(len(sql('SELECT * FROM move_intent'))==1 and block()[0]['phase']=='review' and account()['enabled']==0,'durable intent on timeout')
    try:m.batch_release_v318(1)
    except ValueError:check(True,'release refused with pending intent')
    else:check(False,'release erroneously allowed')

    reset(3);control['pause_uid']=101
    check(m.manual_step() and queue()==[(1,'Completato'),(2,'In attesa'),(3,'In attesa')],'pause drains one only')
    check(account()['enabled']==1 and account()['active']==1 and not block(),'safe pause restores original filter')
    check(not m.manual_step(),'pause persistent')

    reset(3);control['change_uid']=101
    check(m.manual_step() and block()[0]['phase']=='review','revision change stops block')
    check(account()['rev']==12 and account()['status']=='edited' and account()['enabled']==0,'no override admin state')
    check(len(moves)==1 and opens[0].closed,'changed revision closes pool')

    reset(2);control['no_protection']=True
    check(m.manual_step() and block()[0]['phase']=='review' and block()[0]['done']==0,'no protection stops block')
    check(account()['enabled']==0 and len(moves)==1,'protection failure does not reactivate')

    reset(2,enabled=1,active=0)
    check(m.manual_step() and account()['enabled']==1 and account()['active']==0,'simulation restored not activated')
    reset(2);control['no_resume']=True
    check(m.manual_step() and len(moves)==1 and not block() and account()['enabled']==0,'resumption policy respected')

    reset(2)
    with m.db() as c:rows=c.execute(m.MANUAL_PENDING_V318+' ORDER BY id LIMIT 5',(0,)).fetchall()
    group=m.batch_group_v318(rows)
    with m.ACCOUNT_LEASES.hold(m.account_key(1)):
        token=m.batch_begin_v318(group)
    check(bool(token) and account()['enabled']==0 and block()[0]['phase']=='active','persistent pause before mutation')
    m.batch_init_v318()
    check(block()[0]['phase']=='review' and account()['enabled']==0 and len(moves)==0,'restart never resumes interrupted block')
    check(not m.manual_step(),'restart does not replay')
    m.batch_release_v318(1)
    check(not block() and account()['enabled']==0,'manual release after restart')

    # Old preflight cascade: leave affected account queued, service another.
    reset(3)
    seed(1,aid=2,first=4,batch='other')
    with m.db() as c:
        c.execute("INSERT INTO move_intent VALUES(1,'Spam',17,999,'restore',1)")
    check(m.manual_step() and queue()==[(1,'In attesa'),(2,'In attesa'),(3,'In attesa'),(4,'Completato')],'existing MOVE blocks only its account')
    check(not m.manual_step() and len(moves)==1,'held tasks do not fail or repeat')
    check(m.recovery_stats_v319.__name__=='recovery_stats_v319','native recovery helper')
    with m.db() as c:
        check(m.recovery_stats_v319(c)[0]==3,'held count')
        c.execute('DELETE FROM move_intent')
    check(m.manual_step() and all(v=='Completato' for _,v in queue()),'reconciled account can continue')

    reset(6,action='restore-ham')
    with m.db() as c:
        c.execute("UPDATE manual_tasks SET state='Da verificare',result=?", (m.PREFLIGHT_V319,))
        c.execute("UPDATE manual_tasks SET result='Timeout IMAP' WHERE id=2")
        c.execute("UPDATE manual_tasks SET result='ValueError' WHERE id=3")
        c.execute("UPDATE quarantine SET trained='ham' WHERE id=4")
        c.execute("INSERT INTO manual_learning VALUES(1,'Spam',17,104,'ham','known')")
        c.execute("UPDATE quarantine SET trained='ham' WHERE id=5")
        c.execute("UPDATE quarantine SET state='Ripristinato' WHERE id=6")
        c.execute("INSERT INTO manual_tasks SELECT 7,batch,kind,payload,state,result,created FROM manual_tasks WHERE id=1")
    try:m.recovery_enqueue_v319()
    except ValueError:check(True,'recovery requires paused queue')
    else:check(False,'recovery while running')
    with m.db() as c:c.execute("INSERT OR REPLACE INTO engine_settings VALUES('manual_paused_v317','1')")
    check(m.recovery_enqueue_v319()==2,'recover eligible identities only')
    check(m.recovery_enqueue_v319()==0,'idempotent recovery')
    check(len(moves)==0 and len(learned)==0,'recovery button never mutates remote mailbox')
    check(len(sql('SELECT * FROM recovery_v319'))==3,'duplicate originals link to one new task')
    check(all(state=='Da verificare' for ident,state in queue() if ident<=7),'original history preserved')
    new=sql("SELECT payload FROM manual_tasks WHERE state='In attesa'")
    check({(json.loads(r[0])['identity'][0],json.loads(r[0])['action']) for r in new}=={(1,'restore-ham'),(4,'restore')},'verified ham only restore')
    check(not m.manual_step(),'recovered tasks remain paused')
    with m.db() as c:c.execute("UPDATE engine_settings SET value='0'")
    check(m.manual_step() and m.manual_step() and len(moves)==2 and len(learned)==1,'recovered tasks execute once')
    check(m.recovery_enqueue_v319.__name__=='recovery_enqueue_v319','native handler')

    # Adaptive resource limits: deterministic thresholds, no worker kill.
    check('resta in pausa' in m.restore_status_v320(0,0),'paused status explicit')
    check('simulazione' in m.restore_status_v320(1,0),'simulation status explicit')
    reset(5,enabled=0,active=0,action='restore-ham')
    check(m.manual_step() and len(moves)==5 and len(opens)==1,'paused mailbox can use batch')
    check(account()['enabled']==0 and account()['active']==0 and account()['rev']==11 and 'resta in pausa' in account()['status'],'paused mailbox never reactivated implicitly')
    reset(1,enabled=0,active=0)
    with m.db() as c:
        c.execute("UPDATE manual_tasks SET state='Da verificare',result=?", (m.PREFLIGHT_V319,))
        c.execute("INSERT OR REPLACE INTO engine_settings VALUES('manual_paused_v317','1')")
    check(m.recovery_enqueue_v319()==1,'recover paused mailbox without changing filter')
    check(account()['enabled']==0,'recovery does not activate')

    # Gmail automatic MOVE lookup: destination identity and restored INBOX selection.
    class Gmail(Fake):
        def __init__(self,search=b'42',reported=123,inbox=17,target=19):
            super().__init__()
            self.search=search;self.reported=reported;self.inbox=inbox;self.target=target
        def select(self,name,readonly=False):
            self.folder=name.strip('"');return ('OK',[b'1'])
        def response(self,name):
            if name=='UIDVALIDITY':return (name,[str(self.inbox if self.folder=='INBOX' else self.target).encode()])
            return super().response(name)
        def uid(self,command,*args):
            if command=='SEARCH':return 'OK',[self.search]
            if command=='FETCH':return 'OK',[('1 (UID %s X-GM-MSGID %s)'%(args[0],self.reported)).encode()]
            return super().uid(command,*args)
    for client,wanted in [(Gmail(),(19,42)),(Gmail(search=b'42 43'),None),(Gmail(reported=124),None),(Gmail(target=20),None)]:
        check(m.gmail_spam_destination_v320(client,123,'Spam',19,17)==wanted and client.folder=='INBOX','Gmail lookup confirms identity and restores INBOX')
    try:m.gmail_spam_destination_v320(Gmail(inbox=18),123,'Spam',19,17)
    except ValueError:check(True,'changed INBOX validity fails closed')
    else:check(False,'changed INBOX validity accepted')

    reset(1)
    with m.db() as c:
        c.execute("UPDATE accounts SET host='imap.gmail.com' WHERE id=1")
        c.execute("INSERT OR REPLACE INTO engine_settings VALUES('score_epoch_v290','7')")
    m.KEY.write_bytes(b'test-key')
    m.clamav_present=lambda:False
    m.temporary_rules_present=lambda aid:False
    a=dict(account(),active=0)
    key,ep,hit=m.gmail_cache_lookup(a,(7,123),7)
    check(key is not None and ep==7 and hit is None,'read-only Gmail cache key')
    result=(1.0,{'engine':'rspamd','antivirus':'disabled','signals':[]})
    m.gmail_cache_store(a,key,ep,result)
    check(m.gmail_cache_lookup(a,(7,123),7)[2]==result,'same message across labels reuse')
    check(m.gmail_cache_lookup(dict(a,active=1),(7,123),7)==(None,None,None),'active Gmail cache bypass')
    check(m.gmail_cache_lookup(dict(a,host='other.example'),(7,123),7)==(None,None,None),'non-Gmail cache bypass')
    check(m.gmail_cache_lookup(dict(a,rev=a['rev']+1),(7,123),7)[2] is None,'cache revision isolation')
    check(m.gmail_cache_lookup(dict(a,id=2),(7,123),7)[2] is None,'cache account isolation')
    check(m.gmail_cache_lookup(a,(7,2**64),7)==(None,None,None),'invalid Gmail id rejected')
    check(sql('SELECT expires FROM score_cache_v290')[0][0]-int(m.time.time())>=1795,'Gmail TTL bounded')
    with m.db() as c:c.execute("UPDATE engine_settings SET value='8' WHERE key='score_epoch_v290'")
    check(m.gmail_cache_lookup(a,(7,123),7)[2] is None,'cache epoch isolation')
    m.clamav_present=lambda:True
    check(m.gmail_cache_lookup(a,(7,123),7)==(None,None,None),'AV never bypassed')

    reset(1)
    with m.db() as c:
        c.execute("UPDATE quarantine SET state='Ripristinato · UID non noto' WHERE id=1")
        c.execute("INSERT INTO quarantine_metadata VALUES(1,'Subject <test>','Sender')")
        q=c.execute('SELECT * FROM quarantine WHERE id=1').fetchone()
        stamp=m.legacy_stamp_v320(q)
    check('Subject &lt;test&gt;' in m.legacy_panel_v320() and 'Da controllare nel client: 1' in m.legacy_panel_v320(),'legacy metadata escaped')
    try:m.legacy_review_v320(1,'bad')
    except ValueError:check(True,'legacy identity required')
    else:check(False,'bad legacy identity accepted')
    check('Nessun MOVE' in m.legacy_review_v320(1,stamp),'legacy review recorded')
    check('Da controllare nel client: 0' in m.legacy_panel_v320() and sql('SELECT state FROM quarantine')[0][0]=='Ripristinato · UID non noto','no invented destination')
    check(len(moves)==0 and len(learned)==0 and account()['enabled']==1,'review has no remote or filter side effects')

    reset(73)
    with m.db() as c:
        c.execute("UPDATE quarantine SET state='Ripristinato · UID non noto'")
        rows=c.execute('SELECT * FROM quarantine ORDER BY id').fetchall()
        items=[(q['id'],m.legacy_stamp_v320(q)) for q in rows]
    body=m.legacy_panel_v320()
    check(body.count('type="checkbox" name="legacy_')==73 and 'data-bulk="legacy_"' in body and 'data-master' in body and '<table' in body,'73 selectable rows in one compact table')
    check('type="checkbox" name="legacy_' not in m.legacy_panel_v320(True),'live view is read only')
    try:m.legacy_review_many_v321([items[0],(items[1][0],'0'*64)])
    except ValueError:check(not sql('SELECT * FROM legacy_review_v320'),'atomic rejection of stale selection')
    else:check(False,'invalid batch accepted')
    try:m.legacy_bulk_action_v321({'action':['legacy-review-bulk'],'legacy_1':[items[0][1]]})
    except ValueError:check(True,'explicit confirmation required')
    else:check(False,'confirmation bypass')
    check(m.legacy_review_many_v321(items)==73,'all selected historic records acknowledged')
    check(m.legacy_review_many_v321(items)==0,'duplicate submission idempotent')
    check(len(sql('SELECT * FROM legacy_review_v320'))==73 and not moves and not learned and account()['enabled']==1,'bulk changes audit only')
    check('Da controllare nel client: 0' in m.legacy_panel_v320(),'remaining count correct')

    # Archived learning preserves evidence but no longer blocks unrelated work.
    reset(2)
    with m.db() as c:
        c.execute("INSERT INTO learn_intent VALUES('old',1,'Spam',17,999,'ham',1)")
        check(m.learning_blocked_v322(c,1) and m.move_blocked(c,1),'unacknowledged learning blocks mutations')
    check(not m.manual_step() and len(moves)==0,'pending learning holds queue')
    with m.db() as c:
        c.execute("INSERT INTO professional_learn_uncertain VALUES('old',1,'Spam',17,999,'ham',1,2)")
        check(not m.learning_blocked_v322(c,1) and not m.move_blocked(c,1),'archived learning no longer blocks unrelated moves')
    check(m.manual_step() and len(moves)==2,'unrelated tasks resume')
    check(len(sql('SELECT * FROM learn_intent'))==1 and len(sql('SELECT * FROM professional_learn_uncertain'))==1,'uncertain learning evidence retained')
    reset(2,action='restore-ham')
    with m.db() as c:
        c.execute("UPDATE manual_tasks SET state='Da verificare',result=?", (m.PREFLIGHT_V319,))
        c.execute("INSERT INTO learn_intent VALUES('same',1,'Spam',17,101,'ham',1)")
        c.execute("INSERT INTO professional_learn_uncertain VALUES('same',1,'Spam',17,101,'ham',1,2)")
        c.execute("INSERT OR REPLACE INTO engine_settings VALUES('manual_paused_v317','1')")
    check(m.recovery_enqueue_v319()==1,'archived identity itself not recovered')
    check(json.loads(sql("SELECT payload FROM manual_tasks WHERE state='In attesa'")[0][0])['identity'][0]==2,'only unrelated identity recovered')

    reset(1)
    with m.db() as c:
        c.execute("UPDATE quarantine SET state='Ripristinato · UID non noto'")
        q=c.execute('SELECT * FROM quarantine').fetchone();stamp=m.legacy_stamp_v320(q)
    check(m.legacy_review_many_v321([(1,stamp)])==1,'initial review')
    with m.db() as c:
        c.execute("UPDATE quarantine SET uid=999 WHERE id=1")
        q=c.execute('SELECT * FROM quarantine').fetchone();fresh=m.legacy_stamp_v320(q)
    check('Da controllare nel client: 1' in m.legacy_panel_v320(),'reused identity is not treated as reviewed')
    try:m.legacy_review_many_v321([(1,stamp)])
    except ValueError:check(True,'stale review rejected')
    else:check(False,'stale review accepted')
    check(m.legacy_review_many_v321([(1,fresh)])==1 and m.legacy_review_many_v321([(1,fresh)])==0,'new identity review idempotent')
    check(sql('SELECT uid FROM legacy_review_v320')[0][0]==999,'review binds exact identity')

    reset(2)
    with m.db() as c:
        c.execute("UPDATE manual_tasks SET payload=? WHERE id=1",(json.dumps({'identity':[1,1],'action':'restore'}),))
    check(m.manual_step() and queue()[0]==(1,'Da verificare') and queue()[1]==(2,'Completato'),'malformed payload never left in progress')
    check(len(moves)==1,'only valid task moved')

    policy={'malware':0,'require_av':0,'phishing':None}
    a={'threshold':8}
    details={'engine':'rspamd','signals':['INCOMPLETE','EXPLICIT_BLOCK'],'symbols':[],'antivirus':'disabled'}
    check(m.policy_decision(a,99,details,policy)[0] is False,'incomplete inspection cannot authorize MOVE')
    check(m.policy_decision(a,99,dict(details,signals=['EXPLICIT_BLOCK']),policy)[0] is True,'complete explicit block preserved')
    check(m.policy_decision(a,99,dict(details,signals=[{}]),policy)[0] is False,'malformed signal fails closed')
    check(m.policy_decision(a,99,dict(details,signals=['INCOMPLETE','CLAMAV_FOUND'],antivirus='found'),dict(policy,malware=1))[0] is True,'explicit confirmed malware policy preserved')

    # Exact absent UID vs malformed FETCH, no learning or MOVE.
    reset(3)
    with m.db() as c:m.reference_init_v323(c)
    class SearchFake(Fake):
        def __init__(self,result=b'',validity=17):
            super().__init__();self.result=result;self.validity=validity
        def response(self,name):
            if name=='UIDVALIDITY':return name,[str(self.validity).encode()]
            return super().response(name)
        def uid(self,command,*args):
            if command=='SEARCH':return 'OK',[self.result]
            return super().uid(command,*args)
    a=account()
    try:m.checked_fetch_v323(SearchFake(),[None],a,'Spam',17,101)
    except ValueError as exc:check(str(exc)==m.ABSENT_V323,'confirmed missing UID distinguished')
    else:check(False,'absent UID accepted')
    check(sql("SELECT state FROM quarantine WHERE id=1")[0][0]==m.STALE_V323,'only local reference marked')
    try:m.checked_fetch_v323(SearchFake(b'102'),[b'2 (UID 999)'],a,'Spam',17,102)
    except ValueError as exc:check(str(exc)=='UID FETCH incoerente','existing UID retains strict FETCH check')
    else:check(False,'wrong UID accepted')
    check(sql("SELECT state FROM quarantine WHERE id=2")[0][0]=='Disponibile','malformed FETCH not marked missing')
    for bad in (b'102 102',b'999',b'102x',b'0'):
        try:m.reference_search_v323(SearchFake(bad),17,[102])
        except ValueError:check(True,'malformed SEARCH rejected')
        else:check(False,'malformed SEARCH accepted')
    try:m.reference_search_v323(SearchFake(b'',18),17,[102])
    except ValueError:check(True,'changed UIDVALIDITY rejected')
    else:check(False,'changed UIDVALIDITY accepted')
    with m.db() as c:
        c.execute("UPDATE manual_tasks SET state='Da verificare',result='Operazione non completata (UID FETCH incoerente); verifica stato e identità. Nessuna ripetizione di azioni incerte.' WHERE id=1")
        payload=json.loads(c.execute("SELECT payload FROM manual_tasks WHERE id=1").fetchone()[0]);payload['action']='learn-ham'
        c.execute('UPDATE manual_tasks SET payload=? WHERE id=1',(json.dumps(payload),))
        check(m.absent_history_v323(c,c.execute('SELECT * FROM manual_tasks').fetchall())=={1:True},'history label without changing original result')
    check(len(moves)==0 and len(learned)==0,'missing verification never mutates remote')
    # Sweep on a paused account: only one bounded group, no filter change.
    reset(3,enabled=0,active=0)
    with m.db() as c:m.reference_init_v323(c)
    original=m.mailbox
    @contextlib.contextmanager
    def search_mailbox(a):
        yield SearchFake(b'102')
    m.mailbox=search_mailbox
    try:
        check('UID assenti confermati: 2' in m.reference_sweep_v323(1,True),'read-only sweep marks absent subset')
        check([r[0] for r in sql('SELECT state FROM quarantine ORDER BY id')]==[m.STALE_V323,'Disponibile',m.STALE_V323],'present and absent UIDs distinguished')
        check(account()['enabled']==0 and account()['rev']==10 and not moves and not learned,'sweep preserves paused filter')
        check('in pausa' in m.reference_sweep_v323(1),'periodic sweep excludes paused account')
    finally:m.mailbox=original
    reset(2)
    with m.db() as c:
        c.execute("UPDATE quarantine SET state='Ripristinato · UID non noto'")
        q=c.execute('SELECT * FROM quarantine WHERE id=1').fetchone()
        check(m.historical_unknown_v323(c)==(2,2),'historical unknown counter')
    m.legacy_review_many_v321([(q['id'],m.legacy_stamp_v320(q))])
    with m.db() as c:check(m.historical_unknown_v323(c)==(2,1),'reviewed excluded from warning count')

    for value in ('a@b','a+b@example.org','x.y@example.com','é@example.org'):
        check(m.valid_email_address_v324(value),'email valid')
    for value in ('a'*1000000,'a@','@b','a@@b','a b@c','a@b\n','a\0@b','a@b\x7f',None,'a'*253+'@b'):
        check(not m.valid_email_address_v324(value),'invalid or overlong email rejected')
    for value in ('/','/operations','/folders?id=1','/quarantine?kind=all&q=a+b%26c'):
        check(m.safe_location_v324(value)==value,'valid local redirect preserved')
    for value in ('//foreign.example','https://foreign.example','/\\foreign.example','/operations\r\nX-Test: yes','/operations\n','/quarantine?x=\x00','/untrusted','/operations#frag','/operations?'+('x=1&'*17),'/'+'x'*5000):
        try:m.safe_location_v324(value)
        except ValueError:check(True,'invalid redirect rejected')
        else:check(False,'invalid redirect accepted')
    check(m.safe_location_v324('/quarantine?q=%0D%0A')=='/quarantine?q=%0D%0A','encoded query is not a raw header')
    check(m.safe_session_cookie_v324('')=='' and m.safe_session_cookie_v324('abc_DEF-123')=='abc_DEF-123','valid session tokens')
    for value in ('a; Domain=x','abc\r\nX-Test: yes','a b','a'*257):
        try:m.safe_session_cookie_v324(value)
        except ValueError:check(True,'invalid cookie rejected')
        else:check(False,'invalid cookie accepted')
    # The validation must take place before writing any status or header.
    from unittest.mock import Mock
    handler=object.__new__(m.Handler)
    handler.send_response=Mock()
    handler.send_header=Mock()
    for location,cookie in (('/operations\r\nX-Test: yes',None),('/', 'bad\r\nCookie: x')):
        try:handler.reply(303,location=location,cookie=cookie)
        except ValueError:check(not handler.send_response.called and not handler.send_header.called,'no response emitted for invalid header')
        else:check(False,'header injection accepted')

    # Fixed settings are independent of resource pressure and available RAM.
    check(m.ACCOUNT_WORKERS==2 and m.IDLE_WORKERS==2 and m.MAX_BATCH==24,'fixed worker and batch limits')
    check(not any(hasattr(m,n) for n in ('resource_profile_v320','resource_limits_v320','resource_limits_v400','psi_v400')),'adaptive runtime functions removed')
    from unittest.mock import patch
    # Use the actual memory admission function, not the test-wide stub.
    actual_memory=actual_memory401
    with patch.object(m,'available_kib',return_value=131071),patch.object(m,'cgroup_usage',return_value=(0,None)):
        check(not actual_memory(),'emergency guard below 128 MiB')
        check(m.batch_limit()==24,'batch size fixed below threshold')
    with patch.object(m,'available_kib',return_value=131072),patch.object(m,'cgroup_usage',return_value=(0,None)):
        check(actual_memory(),'emergency guard permits exact threshold')
        check(m.batch_limit()==24,'batch size fixed at threshold')
    with patch.object(m,'available_kib',return_value=900000),patch.object(m,'cgroup_usage',return_value=(100*1024*1024,200*1024*1024)):
        check(not actual_memory(),'cgroup headroom emergency guard')
    with patch.object(m,'available_kib',return_value=900000),patch.object(m,'cgroup_usage',return_value=(100*1024*1024,512*1024*1024)):
        check(actual_memory(),'cgroup sufficient headroom')
    with patch.object(m,'available_kib',return_value=4000000),patch.object(m,'cgroup_usage',return_value=(0,None)):
        check(actual_memory() and m.batch_limit()==24 and m.ACCOUNT_WORKERS==2 and m.IDLE_WORKERS==2,'high RAM never changes limits')

    # Real HTTP handler: authenticated review closure, origin and CSRF.
    reset(2)
    with m.db() as c:rows=c.execute(m.MANUAL_PENDING_V318+' ORDER BY id LIMIT 5',(0,)).fetchall()
    with m.ACCOUNT_LEASES.hold(m.account_key(1)):token=m.batch_begin_v318(m.batch_group_v318(rows))
    m.batch_init_v318()
    cfg=json.loads(m.WEB.read_text())
    server=m.Server(('127.0.0.1',0),m.Handler);server.cfg={};server.web=cfg
    th=threading.Thread(target=server.serve_forever,daemon=True);th.start()
    host=cfg['hosts'][0];origin='http://'+host
    sid,s=m.new_session('ok');cookie='mailguard-http='+sid;csrf=s['csrf']
    def call(method,path,fields=None,ck=None,ori=None,h=host):
        headers={'Host':h,'Connection':'close'}
        if ck:headers['Cookie']=ck
        if ori:headers.update({'Origin':ori,'Sec-Fetch-Site':'same-origin'})
        body=None
        if fields is not None:
            body=urllib.parse.urlencode(fields).encode()
            headers['Content-Type']='application/x-www-form-urlencoded'
        conn=http.client.HTTPConnection('127.0.0.1',server.server_address[1],timeout=5)
        try:
            conn.request(method,path,body=body,headers=headers)
            r=conn.getresponse();return r.status,r.read().decode('utf-8','replace')
        finally:conn.close()
    try:
        check(call('GET','/health-local',h='127.0.0.1:8787')==(200,'MAILGUARD 4.4.10'),'health')
        check(call('GET','/',h='foreign.example:8443')[0]==403,'untrusted Host')
        check(call('GET','/operations',ck=cookie)[0]==200,'authenticated operations')
        check('Chiudi verifica lotto' in call('GET','/operations',ck=cookie)[1],'review UI')
        fields={'action':'batch-release','account':'1','confirm':'1','csrf':csrf}
        check(call('POST','/operations',fields,None,origin)[0]==403 and block(),'requires login')
        check(call('POST','/operations',dict(fields,csrf='bad'),cookie,origin)[0]==403 and block(),'requires CSRF')
        check(call('POST','/operations',fields,cookie,'http://foreign.example')[0]==403 and block(),'requires origin')
        check(call('POST','/operations',dict(fields,confirm='0'),cookie,origin)[0]!=303 and block(),'requires explicit review confirmation')
        check(call('POST','/operations',fields,cookie,origin)[0]==303 and not block() and account()['enabled']==0,'review endpoint safe')
        check(call('POST','/operations',{'action':'pause','csrf':csrf},cookie,origin)[0]==303 and not m.manual_step(),'pause endpoint')
        check(call('POST','/operations',{'action':'resume','csrf':csrf},cookie,origin)[0]==303,'resume endpoint')
        fields={'action':'recover-preflight','confirm':'1','csrf':csrf}
        check(call('POST','/operations',fields,None,origin)[0]==403,'recovery authentication')
        check(call('POST','/operations',dict(fields,csrf='bad'),cookie,origin)[0]==403,'recovery CSRF')
        check(call('POST','/operations',fields,cookie,'http://foreign.example')[0]==403,'recovery origin')
        check(call('POST','/operations',{'action':'pause','csrf':csrf},cookie,origin)[0]==303,'pause for recovery')
        check(call('POST','/operations',dict(fields,confirm='0'),cookie,origin)[0]!=200,'explicit recovery confirmation')
        check(call('POST','/operations',fields,cookie,origin)[0]==200,'recovery endpoint')


        reset(73)
        with m.db() as c:
            c.execute("UPDATE quarantine SET state='Ripristinato · UID non noto'")
            fields={'action':'legacy-review-bulk','confirm':'1','csrf':csrf}
            fields.update({'legacy_'+str(q['id']):m.legacy_stamp_v320(q) for q in c.execute('SELECT * FROM quarantine')})
        check(call('POST','/diagnostics',fields,None,origin)[0]==403,'bulk requires authentication')
        check(call('POST','/diagnostics',dict(fields,csrf='bad'),cookie,origin)[0]==403,'bulk CSRF')
        check(call('POST','/diagnostics',fields,cookie,'http://foreign.example')[0]==403,'bulk origin')
        check(call('POST','/diagnostics',fields,cookie,'null')[0]==403,'opaque origin rejected')
        check(call('POST','/diagnostics',dict(fields,confirm='0'),cookie,origin)[0]!=303 and not sql('SELECT * FROM legacy_review_v320'),'bulk explicit confirmation')
        check(call('POST','/diagnostics',fields,cookie,origin)[0]==303 and len(sql('SELECT * FROM legacy_review_v320'))==73,'HTTP accepts all 73 unique fields')

    finally:
        server.shutdown();server.server_close();th.join(timeout=5)
        m.prune_scan_pool(force=True)
    # Real SQLite schema, not the reduced test fixture: migration and state transitions.
    m.prune_scan_pool(force=True)
    for p in (m.STATE/'mailguard.sqlite3',m.STATE/'mailguard.sqlite3-wal',m.STATE/'mailguard.sqlite3-shm'):
        p.unlink(missing_ok=True)
    m.cipher=lambda:object()
    m.av_mode=lambda:'off'
    m.bayes_isolated=lambda:False
    m.encrypt=lambda v:'enc:v1:'+v
    m.init()
    with m.db() as c:
        c.execute("INSERT INTO accounts(label,host,username,auth,secret,client_id,client_secret,folder,threshold,online,history,enabled,active,rev) VALUES('Test','imap.example.org','u@example.org','password','enc:v1:old','','','Spam',8,1,1,0,0,10)")
        c.execute("INSERT INTO learn_intent VALUES('intent',1,'Spam',17,999,'ham',1)")
        c.execute("INSERT INTO manual_tasks(batch,kind,payload,state) VALUES('test','training','{}','In corso')")
    m.init()
    check(sql("PRAGMA quick_check")[0][0]=='ok','real schema integrity after repeated init')
    check(sql("SELECT state FROM manual_tasks")[0][0]=='Da verificare','startup never repeats in-progress mutation')
    check(bool(sql("SELECT 1 FROM sqlite_master WHERE type='index' AND name='mg_learn_pending_account_v322'")),'learning index migrated')
    try:m.mutate({'action':['activate'],'id':['1'],'confirm':['1']})
    except ValueError:check(True,'explicit activation blocked while intent open')
    else:check(False,'activation allowed with pending intent')
    m.mutate({'action':['credentials'],'id':['1'],'secret':['new']})
    check(account()['secret']=='enc:v1:new' and account()['enabled']==0 and account()['active']==0,'credential repair available without reactivation')
    check(len(sql('SELECT * FROM learn_intent'))==1,'credential repair retains learning journal')
    sess={'folder_selection':{'expires':m.time.monotonic()+120,'nonce':'test','id':1,'rev':account()['rev'],'choices':['INBOX','Other']}}
    m.folders_save(sess,{'action':['save'],'nonce':['test'],'folder_0':['1']})
    check(account()['enabled']==0 and account()['active']==0,'folder configuration does not resume blocked account')
    with m.db() as c:c.execute("INSERT INTO professional_learn_uncertain VALUES('intent',1,'Spam',17,999,'ham',1,2)")
    m.mutate({'action':['activate'],'id':['1'],'confirm':['1']})
    check(account()['enabled']==1 and account()['active']==1,'archived unrelated intent allows explicit activation')
    check(len(sql('SELECT * FROM learn_intent'))==1,'archived evidence survives activation')
    print(path.parent.name+': '+str(count)+' batch/runtime/HTTP checks passed',flush=True)

def main():
    p=argparse.ArgumentParser()
    p.add_argument('--child',type=Path);p.add_argument('--package',type=Path)
    a=p.parse_args()
    if a.child:return child(a.child)
    require(a.package is not None,'--package required')
    with tempfile.TemporaryDirectory(prefix='mg322-test-') as td:
        root=Path(td)
        with zipfile.ZipFile(a.package) as z:
            code=z.read('mailguard.py');mods=z.read('mailguard_modules316.zip')
        for mode in ('modular',):
            d=root/mode;d.mkdir();path=d/'mailguard.py';path.write_bytes(code)
            if mode=='modular':(d/'mailguard_modules316.zip').write_bytes(mods)
            subprocess.run([sys.executable,'-B',__file__,'--child',str(path)],check=True,timeout=90)
if __name__=='__main__':main()
