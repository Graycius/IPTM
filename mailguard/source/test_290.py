import contextlib, concurrent.futures, importlib.util, json, sqlite3, tempfile, threading, time, unittest, zipfile
from pathlib import Path
from unittest.mock import patch
import mailguard as m
from test_284 import IMAP, RAW

class JunkIMAP(IMAP):
    def __init__(self, uids=range(1,101), validity=9, upper=111):
        super().__init__(dest=validity); self.uids=set(uids); self.upper=upper; self.bad=False
    def select(self,name,readonly=False):
        if not readonly: raise AssertionError('Sync must be read only')
        super().select(name,readonly);return 'OK',[str(len(self.uids)).encode()]
    def response(self,key):
        if key=='UIDNEXT':return key,[str(self.upper).encode()]
        return super().response(key)
    def uid(self,cmd,uid,*args):
        self.calls.append((cmd,uid,*args))
        if cmd=='SEARCH':
            v=args[1]; limits=v.split(':'); first=int(limits[0]); last=int(limits[-1]);return 'OK',[b' '.join(str(x).encode() for x in sorted(self.uids) if first<=x<=last)]
        if cmd=='FETCH':
            selected=[int(x) for x in uid.split(',') if int(x) in self.uids];
            if self.bad and selected: selected[0]=999999
            return 'OK',[(f'{i+1} (UID {x} BODY[HEADER.FIELDS (FROM SUBJECT)]<0> {{30}}'.encode(),b'From: example@example.org\r\nSubject: Item\r\n\r\n') for i,x in enumerate(selected)]
        raise AssertionError(cmd)

class Features(unittest.TestCase):
    def setUp(self):
        self.temp=tempfile.TemporaryDirectory();self.addCleanup(self.temp.cleanup);self.p=Path(self.temp.name)
        q=patch.multiple(m,STATE=self.p,KEY=self.p/'key',UPDATE_ROOT=self.p/'update');q.start();self.addCleanup(q.stop)
        m.KEY.write_bytes(m.Fernet.generate_key());m.init();self.add()
        m.SCORE_CACHE.clear();m.UID_CACHE.clear();self.addCleanup(m.SCORE_CACHE.clear);self.addCleanup(m.UID_CACHE.clear)
    def add(self,i=1):
        m.mutate(dict(action=['add'],label=['test'+str(i)],username=[f'test{i}@example.org'],auth=['password'],host=['imap.example.org'],secret=['secret'],folder=['Junk'],threshold=['8'],history=['1']))
    def account(self):
        with m.db() as c:return c.execute('SELECT * FROM accounts WHERE id=1').fetchone()
    def job(self):
        with m.db() as c:return c.execute('SELECT * FROM junk_sync_v290 WHERE account=1').fetchone()
    def cache_count(self):
        with m.db() as c:return c.execute('SELECT count(*) FROM score_cache_v290').fetchone()[0]
    def test_persistent_cache_reboot_and_active_bypass(self):
        a=self.account();t=m.SCAN_CONTEXT.set(True)
        try:
            with patch.object(m,'rspamd_request',return_value={'score':9,'symbols':{'PHISHING':{}}}) as r:
                x=m.evaluate_message(RAW,a);self.assertEqual(x[1]['category'],'Sospetto phishing');self.assertEqual(self.cache_count(),1)
                m.SCORE_CACHE.clear();m.init();self.assertEqual(m.evaluate_message(RAW,a),x);self.assertEqual(r.call_count,1)
                active=dict(a,active=1);m.evaluate_message(RAW,active);m.evaluate_message(RAW,active);self.assertEqual(r.call_count,3)
                with m.db() as c:
                    f=c.execute('SELECT fingerprint,details FROM score_cache_v290').fetchone();self.assertNotEqual(f[0],__import__('hashlib').sha256(RAW).hexdigest());self.assertNotIn('Message body',f[1]);self.assertNotIn('sender@example.org',f[1])
        finally:m.SCAN_CONTEXT.reset(t)
    def test_expired_cache_not_used(self):
        a=self.account();t=m.SCAN_CONTEXT.set(True)
        try:
            with patch.object(m,'rspamd_request',return_value={'score':4,'symbols':{}}) as r:
                m.evaluate_message(RAW,a);m.SCORE_CACHE.clear()
                with m.db() as c:c.execute('UPDATE score_cache_v290 SET expires=0')
                m.evaluate_message(RAW,a);self.assertEqual(r.call_count,2)
        finally:m.SCAN_CONTEXT.reset(t)
    def test_cache_invalidated_even_if_learning_reply_lost(self):
        a=self.account();t=m.SCAN_CONTEXT.set(True)
        try:
            with patch.object(m,'rspamd_request',return_value={'score':4,'symbols':{}}):m.evaluate_message(RAW,a)
            before=m.score_epoch();self.assertEqual(self.cache_count(),1)
            with patch.object(m,'rspamd_request',side_effect=TimeoutError),self.assertRaises(TimeoutError):m.learn_local(RAW,'spam')
            self.assertEqual(self.cache_count(),0);self.assertEqual(m.score_epoch(),before+1);self.assertFalse(m.SCORE_CACHE)
        finally:m.SCAN_CONTEXT.reset(t)
    def test_sync_full_resume_and_reconcile(self):
        with m.db() as c:
            m.remember_sample(c,1,'Junk',9,105,5,RAW,'Disponibile');m.remember_sample(c,1,'Junk',8,1,5,RAW,'Disponibile');m.remember_sample(c,1,'Junk',9,106,5,RAW,'Esito da verificare')
        # Do not initialize a MOVE intent from deliberately synthetic uncertainty on reboot.
        with m.db() as c:c.execute("UPDATE quarantine SET state='Ripristinato' WHERE uid=106")
        m.queue_junk_sync(1);im=JunkIMAP()
        with patch.object(m,'mailbox',side_effect=lambda a:contextlib.nullcontext(im)):
            m.junk_sync_step(1);self.assertEqual((self.job()['seen'],self.job()['cursor'],self.job()['state']),(64,64,'In corso'))
            m.UID_CACHE.clear();m.init();m.junk_sync_step(1)
        self.assertEqual((self.job()['seen'],self.job()['state']),(100,'Completata'))
        with m.db() as c:
            self.assertEqual(c.execute("SELECT count(*) FROM quarantine WHERE state='Disponibile' AND validity=9").fetchone()[0],100)
            self.assertEqual(c.execute('SELECT state FROM quarantine WHERE uid=105').fetchone()[0],'Non presente (sincronizzato)')
            self.assertEqual(c.execute('SELECT state FROM quarantine WHERE validity=8').fetchone()[0],'Identità IMAP superata')
            self.assertEqual(c.execute('SELECT state FROM quarantine WHERE uid=106').fetchone()[0],'Ripristinato')
        self.assertFalse(any(x[0] in ('MOVE','STORE','EXPUNGE') for x in im.calls))
    def test_bad_fetch_does_not_mark_missing_or_advance(self):
        with m.db() as c:m.remember_sample(c,1,'Junk',9,105,None,RAW,'Disponibile')
        m.queue_junk_sync(1);im=JunkIMAP();im.bad=True
        with patch.object(m,'mailbox',return_value=contextlib.nullcontext(im)):m.junk_sync_step(1)
        self.assertEqual(self.job()['cursor'],0);self.assertTrue(self.job()['state'].startswith('Errore'))
        with m.db() as c:self.assertEqual(c.execute('SELECT state FROM quarantine WHERE uid=105').fetchone()[0],'Disponibile')
    def test_uidvalidity_change_never_advances(self):
        m.queue_junk_sync(1);im=JunkIMAP()
        with patch.object(m,'mailbox',return_value=contextlib.nullcontext(im)):m.junk_sync_step(1)
        with patch.object(m,'mailbox',return_value=contextlib.nullcontext(JunkIMAP(validity=10))):m.junk_sync_step(1)
        self.assertEqual(self.job()['cursor'],64);self.assertTrue(self.job()['state'].startswith('Errore'))
    def test_new_generation_discards_old_cache(self):
        m.queue_junk_sync(1);im=JunkIMAP()
        t=m.SCAN_CONTEXT.set(True)
        try:
            with patch.object(m,'mailbox',return_value=contextlib.nullcontext(im)):m.junk_sync_step(1)
            old=self.job()['generation'];m.queue_junk_sync(1);self.assertNotEqual(self.job()['generation'],old)
            im=JunkIMAP([109]);
            with patch.object(m,'mailbox',return_value=contextlib.nullcontext(im)):m.junk_sync_step(1)
            self.assertEqual((self.job()['state'],self.job()['seen']),('Completata',1))
        finally:m.SCAN_CONTEXT.reset(t)
    def test_missing_fetch_reconfirmed(self):
        m.queue_junk_sync(1);im=JunkIMAP([1,2],upper=3);orig=im.uid
        def reply(cmd,uid,*args):
            if cmd=='FETCH':im.uids.remove(2)
            return orig(cmd,uid,*args)
        im.uid=reply
        with patch.object(m,'mailbox',return_value=contextlib.nullcontext(im)):m.junk_sync_step(1)
        self.assertEqual((self.job()['state'],self.job()['seen']),('Completata',1))
    def test_search_beyond_1000(self):
        with m.db() as c:
            m.remember_sample(c,1,'Junk',9,1,None,b'Subject: unique old result\r\n\r\n','Disponibile')
            c.executemany("INSERT INTO quarantine(account,folder,validity,uid,state) VALUES(1,'Junk',9,?,'Disponibile')",[(i,) for i in range(2,1105)])
        body=m.quarantine_page(query={'q':['unique old result']});self.assertIn(b'unique old result',body)
    def test_sync_cancel_in_flight_discards_results(self):
        m.queue_junk_sync(1);im=JunkIMAP([1],upper=2);orig=im.uid
        def reply(cmd,uid,*args):
            if cmd=='FETCH':m.quarantine_action({'action':['sync-stop'],'id':['1']})
            return orig(cmd,uid,*args)
        im.uid=reply
        with patch.object(m,'mailbox',return_value=contextlib.nullcontext(im)):m.junk_sync_step(1)
        self.assertIsNone(self.job())
        with m.db() as c:self.assertEqual(c.execute('SELECT count(*) FROM quarantine').fetchone()[0],0)
    def test_stale_restore_revision_refused_before_network(self):
        with m.db() as c:
            m.remember_sample(c,1,'Junk',9,5,None,RAW,'Disponibile');q=c.execute('SELECT * FROM quarantine').fetchone()
        with patch.object(m,'mailbox') as box,self.assertRaises(ValueError):
            m.quarantine_action(dict(action=['restore'],id=[str(q['id'])],confirm=['1'],identity=[m.quarantine_identity(q)],revision=['999']),True)
        box.assert_not_called()
    def test_manual_sync_requires_enabled_noninstitution(self):
        with m.db() as c:c.execute('UPDATE accounts SET enabled=0 WHERE id=1')
        with self.assertRaises(ValueError):m.queue_junk_sync(1)
    def test_lookalike_signals_are_explainable(self):
        p={'mode':'observe','trusted':[],'blocked':[],'protected':['example.org']}
        self.assertIn('LOOKALIKE_PROTECTED',m.protected_domain_signals('exampel.org',['example.org']))
        self.assertIn('DECEPTIVE_SUBDOMAIN',m.protected_domain_signals('example.org.evil.net',['example.org']))
        self.assertEqual(m.protected_domain_signals('mail.example.org',['example.org']),set())
        raw=b'From: Test <name@exampel.org>\r\nReply-To: test@other.net\r\nSubject: Pagamento fattura\r\n\r\nhttps://example.org.evil.net/path'
        self.assertTrue({'LOOKALIKE_PROTECTED','DECEPTIVE_SUBDOMAIN','BEC_INDICATOR','REPLY_DIFF'}<=set(m.inspect_local(raw,p)))
        with patch.object(m,'rspamd_request',return_value={'score':2,'symbols':{}}),patch.object(m,'local_policy',return_value=p):
            value,detail=m.evaluate_message(raw,self.account());self.assertEqual(value,2);self.assertEqual(detail['category'],'Sospetto phishing')
    def test_list_header_does_not_whitelist(self):
        p={'mode':'enhanced','trusted':[],'blocked':[],'protected':[]};raw=b'From: n@example.org\r\nList-Unsubscribe: <https://example.org/unsubscribe>\r\nSubject: Offer\r\n\r\nhello'
        with patch.object(m,'rspamd_request',return_value={'score':10,'symbols':{}}),patch.object(m,'local_policy',return_value=p):
            value,detail=m.evaluate_message(raw,self.account());self.assertEqual(value,10);self.assertEqual(detail['category'],'Spam sospetto');self.assertIn('LIST_UNSUBSCRIBE',detail['signals'])
    def test_stats_display_no_secret(self):
        with patch.object(m,'native_stats',return_value={'scanned':123,'spam_count':7}):
            v=m.diagnostics_page();self.assertIn(b'Scansioni Rspamd',v);self.assertIn(b'123',v)
        with patch.object(m,'native_stats',return_value=None):self.assertIn(b'Statistiche controller non disponibili',m.diagnostics_page())
    def test_category_filter_and_escape(self):
        with m.db() as c:
            m.remember_sample(c,1,'INBOX',7,1,9,b'Subject: &lt;unsafe&gt;\r\n\r\n','INBOX',dict(base=9,adjustment=0,signals=[],symbols=['PHISHING'],mode='observe',engine='rspamd',category='Sospetto phishing'))
            m.remember_sample(c,1,'INBOX',7,2,2,b'Subject: Other legitimate message\r\n\r\n','INBOX',dict(base=2,adjustment=0,signals=[],symbols=[],mode='observe',engine='rspamd',category='Sotto soglia'))
        body=m.quarantine_page(query={'kind':['inbox'],'category':['Sospetto phishing']});self.assertIn(b'Perch',body);self.assertNotIn(b'Other legitimate message',body)
        with self.assertRaises(ValueError):m.quarantine_page(query={'category':['invalid']})
    def test_restore_wrong_destination_uid_not_protected(self):
        with m.db() as c:
            m.remember_sample(c,1,'Junk',9,44,None,RAW,'Disponibile');q=c.execute('SELECT * FROM quarantine').fetchone()
        im=IMAP() # COPYUID returns destination validity=9, whereas actual INBOX validity=7.
        with patch.object(m,'mailbox',return_value=contextlib.nullcontext(im)):
            result=m.quarantine_action({'action':['restore'],'id':[str(q['id'])],'confirm':['1']})
        self.assertIn('UID',result)
        with m.db() as c:
            self.assertEqual(c.execute('SELECT count(*) FROM restore_exceptions').fetchone()[0],0)
            self.assertEqual(c.execute('SELECT state FROM quarantine').fetchone()[0],'Ripristinato · UID non noto')
    def test_migration_from_exact_284(self):
        # Import actual application bytes, not a reconstruction; use a different DB.
        with tempfile.TemporaryDirectory() as d:
            p=Path(d); src=p/'old.py'
            with zipfile.ZipFile(Path(__file__).with_name('fixtures')/'IPTM_MailGuard_Rspamd_2.8.4_UPDATE_DA_2.8.3.zip') as z:src.write_bytes(z.read('mailguard.py'))
            spec=importlib.util.spec_from_file_location('legacy284',src);old=importlib.util.module_from_spec(spec);spec.loader.exec_module(old)
            old.STATE=p;old.KEY=p/'key';old.UPDATE_ROOT=p/'update';old.KEY.write_bytes(m.Fernet.generate_key());old.init()
            old.mutate(dict(action=['add'],label=['old'],username=['test@example.org'],auth=['password'],host=['imap.example.org'],secret=['secret'],folder=['Junk'],threshold=['8'],history=['1']))
            with old.db() as c:c.execute('UPDATE accounts SET cursor=12345,validity=7,active=1 WHERE id=1');old.count_move(c,1,False,None)
            with patch.multiple(m,STATE=p,KEY=old.KEY,UPDATE_ROOT=old.UPDATE_ROOT):
                m.init();m.init()
                with m.db() as c:
                    a=c.execute('SELECT * FROM accounts').fetchone();self.assertEqual((a['cursor'],a['validity'],a['active']),(12345,7,1));self.assertEqual(m.decrypt(a['secret']),'secret');self.assertEqual(c.execute('SELECT automatic FROM move_statistics').fetchone()[0],1)

class Concurrency(unittest.TestCase):
    def test_engine_readers_concurrent_writer_waits(self):
        gate=m.EngineGate();barrier=threading.Barrier(3);release=threading.Event();writer_started=threading.Event()
        def read():
            with gate.scan():barrier.wait(2);release.wait(3)
        def write():
            with gate.learn():writer_started.set()
        with concurrent.futures.ThreadPoolExecutor(3) as pool:
            a=pool.submit(read);b=pool.submit(read);barrier.wait(2);w=pool.submit(write);self.assertFalse(writer_started.wait(.1));release.set();a.result(3);b.result(3);w.result(3);self.assertTrue(writer_started.is_set())
    def test_account_rounds_parallel(self):
        barrier=threading.Barrier(2);done=[]
        def run(a,force):barrier.wait(2);done.append(a['id'])
        with patch.object(m,'account_round',side_effect=run),concurrent.futures.ThreadPoolExecutor(2) as pool:m.run_account_rounds(pool,[{'id':1},{'id':2}],True)
        self.assertCountEqual(done,[1,2])
    def test_pool_pruning_concurrent(self):
        class Fake:
            def __init__(self):self.closed=0
            def shutdown(self):self.closed+=1
        clients=[Fake() for _ in range(20)]
        with m.SCAN_POOL_LOCK:m.SCAN_POOL.clear();m.SCAN_POOL.update({i:(c,0,0) for i,c in enumerate(clients)})
        with concurrent.futures.ThreadPoolExecutor(4) as pool:list(pool.map(lambda x:m.prune_scan_pool(force=True),range(4)))
        self.assertEqual([x.closed for x in clients],[1]*20)
if __name__=='__main__':unittest.main()
