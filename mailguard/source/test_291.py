import contextlib, concurrent.futures, threading, time, unittest, sqlite3, tempfile
from pathlib import Path
from unittest.mock import patch
import mailguard as m
from test_284 import IMAP, RAW
from test_290 import JunkIMAP

DETAILS=dict(base=3.0,adjustment=0.0,signals=[],symbols=[],mode='observe',engine='rspamd',engine_action='no action',category='Sotto soglia')

class Mail(IMAP):
    def __init__(self, uids, gmail=False):
        super().__init__();self.uids=set(uids);self.gmail=gmail; self.last_upper=max(self.uids,default=0)
    def select(self,name,readonly=False):
        super().select(name,readonly);return 'OK',[str(len(self.uids)).encode()]
    def capability(self): return 'OK',[b'IMAP4rev1 MOVE UIDPLUS'+(b' X-GM-EXT-1' if self.gmail else b'')]
    def response(self,key):
        if key=='UIDNEXT':return key,[str(self.last_upper+1).encode()]
        return super().response(key)
    def uid(self,cmd,uid,*args):
        if cmd=='SEARCH':
            self.calls.append((cmd,uid,*args));first,last=map(int,args[1].split(':'));return 'OK',[b' '.join(str(x).encode() for x in sorted(self.uids) if first<=x<=last)]
        if cmd=='FETCH' and 'RFC822.SIZE' in args[0]:
            self.calls.append((cmd,uid,*args))
            return 'OK',[(f'{i+1} (RFC822.SIZE {len(RAW)} UID {u}'+(' X-GM-MSGID 18446744073709551614)' if 'X-GM-MSGID' in args[0] else ')')).encode() for i,u in enumerate(uid.split(','))]
        return super().uid(cmd,uid,*args)

class Final(unittest.TestCase):
    def setUp(self):
        t=tempfile.TemporaryDirectory();self.addCleanup(t.cleanup);p=Path(t.name)
        q=patch.multiple(m,STATE=p,KEY=p/'key',UPDATE_ROOT=p/'update');q.start();self.addCleanup(q.stop)
        m.KEY.write_bytes(m.Fernet.generate_key());m.init()
        m.mutate(dict(action=['add'],label=['test'],username=['test@gmail.com'],auth=['password'],host=['imap.example.org'],secret=['secret'],folder=['Junk'],threshold=['8'],history=['1']))
        self.addCleanup(m.UID_CACHE.clear);self.addCleanup(m.SCORE_CACHE.clear);m.UID_CACHE.clear();m.SCORE_CACHE.clear()
    def account(self):
        with m.db() as c:return c.execute('SELECT * FROM accounts WHERE id=1').fetchone()
    def row(self):
        with m.db() as c:return c.execute('SELECT * FROM inbox_lanes_v291 WHERE account=1').fetchone()
    def call(self,im):
        with patch.object(m,'authenticated_mailbox',return_value=contextlib.nullcontext(im)),patch.object(m,'evaluate_message',return_value=(3,DETAILS)),patch.object(m,'MAX_BATCH',2),patch.object(m,'SLICE_SECONDS',120):m.scan(self.account())
    def test_priority_and_resume_preserves_contiguous_prefix(self):
        im=Mail(range(1,7));self.call(im);self.assertEqual(self.account()['cursor'],2);self.assertEqual(self.row()['boundary'],6)
        im.uids.update((7,8));im.last_upper=8;self.call(im);self.assertEqual(self.account()['cursor'],2);self.assertEqual(self.row()['recent'],8)
        m.init();m.UID_CACHE.clear();self.call(im);self.assertEqual(self.account()['cursor'],4)
        self.call(im);self.assertEqual(self.account()['cursor'],8);self.assertIsNone(self.row())
        with m.db() as c:
            self.assertEqual(c.execute("SELECT checked,pending FROM scan_progress WHERE account=1 AND folder='INBOX'").fetchone()[:],(8,0))
            self.assertEqual(c.execute("SELECT COUNT(DISTINCT uid) FROM events WHERE score IS NOT NULL").fetchone()[0],8)
            self.assertEqual([r[0] for r in c.execute('SELECT uid FROM events WHERE score IS NOT NULL ORDER BY id')],[1,2,7,8,3,4,5,6])
    def test_historical_gap_and_new_arrival_during_merge(self):
        im=Mail((1,2,100));self.call(im);im.uids.add(101);im.last_upper=101;self.call(im);self.assertEqual(self.row()['recent'],101)
        im.uids.add(102);im.last_upper=102;self.call(im);self.assertEqual(self.account()['cursor'],101)
        self.call(im);self.assertEqual(self.account()['cursor'],102)
        with m.db() as c:self.assertEqual(c.execute('SELECT checked FROM scan_progress').fetchone()[0],5)
    def test_revision_invalidates_recent_not_prefix(self):
        im=Mail(range(1,7));self.call(im);im.uids.add(7);im.last_upper=7;self.call(im);self.assertEqual(self.row()['recent'],7)
        m.mutate(dict(action=['pause'],id=['1'],revision=[str(self.account()['rev'])]),require_revision=True)
        self.assertIsNone(self.row());self.assertEqual(self.account()['cursor'],2)
    def test_engine_failure_does_not_skip_recent(self):
        im=Mail(range(1,7));self.call(im);im.uids.add(7);im.last_upper=7
        with patch.object(m,'authenticated_mailbox',return_value=contextlib.nullcontext(im)),patch.object(m,'evaluate_message',side_effect=m.RspamdUnavailable('timeout')),patch.object(m,'MAX_BATCH',2):m.scan(self.account())
        self.assertEqual(self.row()['recent'],6);self.assertEqual(self.account()['cursor'],2)
    def test_unknown_move_schedules_sync_and_refreshes_inflight_snapshot(self):
        with m.db() as c:m.count_move(c,1,False,None)
        im=JunkIMAP()
        with patch.object(m,'mailbox',side_effect=lambda a:contextlib.nullcontext(im)):
            m.junk_sync_step(1)
            with m.db() as c:m.count_move(c,1,True,None)
            m.junk_sync_step(1)
            with m.db() as c:
                job=c.execute('SELECT * FROM junk_sync_v290').fetchone();self.assertEqual(job['state'],'Completata');self.assertLessEqual(job['next_try'],int(time.time()));self.assertEqual(job['refresh_requested'],0)
            im.uids.add(109);m.junk_sync_step(1);m.junk_sync_step(1)
        with m.db() as c:self.assertEqual(c.execute("SELECT count(*) FROM quarantine WHERE folder='Junk' AND uid=109 AND state='Disponibile'").fetchone()[0],1)
    def test_known_move_does_not_force_sync(self):
        with m.db() as c:
            m.count_move(c,1,False,(9,44));self.assertIsNone(c.execute('SELECT * FROM junk_sync_v290').fetchone())
    def test_cache_epoch_error_never_uses_cache(self):
        t=m.SCAN_CONTEXT.set(True)
        try:
            with patch.object(m,'score_epoch',side_effect=sqlite3.OperationalError),patch.object(m,'evaluate_uncached',return_value=(3,DETAILS)) as fn:
                m.evaluate_message(RAW,self.account());m.evaluate_message(RAW,self.account());self.assertEqual(fn.call_count,2)
        finally:m.SCAN_CONTEXT.reset(t)
    def test_gmail_metadata_and_reuse_across_folders(self):
        with m.db() as c:
            c.execute("UPDATE accounts SET host='imap.gmail.com'");c.execute("INSERT INTO scan_folders(account,folder,history) VALUES(1,'Archive',1)")
        im=Mail((1,),gmail=True);self.call(im)
        with patch.object(m,'mailbox',return_value=contextlib.nullcontext(im)),patch.object(m,'evaluate_message',side_effect=AssertionError('Must use cached Gmail result')):
            before=len(im.calls);m.scan_extra(self.account());calls=im.calls[before:]
        self.assertFalse(any(c[0]=='FETCH' and 'BODY.PEEK' in c[-1] for c in calls));self.assertTrue(any(c[0]=='FETCH' and 'X-GM-MSGID' in c[-1] for c in calls))
        with m.db() as c:self.assertEqual(c.execute("SELECT checked FROM scan_folders WHERE folder='Archive'").fetchone()[0],1)
        a=self.account();self.assertEqual(m.gmail_cache_lookup(dict(a,active=1),(len(RAW),2**64-2),len(RAW)),(None,None,None))
    def test_gmail_metadata_bad_or_non_google_no_cache(self):
        im=Mail((1,),gmail=True);a=dict(self.account(),host='imap.gmail.com')
        with patch.object(im,'uid',return_value=('OK',[b'1 (UID 1 RFC822.SIZE 25 X-GM-MSGID 18446744073709551616)'])):self.assertEqual(m.gmail_metadata(im,a,[1]),{})
        self.assertEqual(m.gmail_metadata(im,self.account(),[1]),{})
    def test_gmail_epoch_and_size_isolation(self):
        a=dict(self.account(),host='imap.gmail.com');meta=(len(RAW),2**64-2);k,epoch,hit=m.gmail_cache_lookup(a,meta,len(RAW));self.assertIsNone(hit)
        m.gmail_cache_store(a,k,epoch,(3,DETAILS));self.assertIsNotNone(m.gmail_cache_lookup(a,meta,len(RAW))[2]);self.assertEqual(m.gmail_cache_lookup(a,meta,len(RAW)+1),(None,None,None))
        with m.db() as c:c.execute("UPDATE engine_settings SET value='1' WHERE key='score_epoch_v290'")
        self.assertIsNone(m.gmail_cache_lookup(a,meta,len(RAW))[2]);self.assertIsNone(m.gmail_cache_lookup(dict(a,rev=a['rev']+1),meta,len(RAW))[2])
    def test_scheduler_does_not_wait_for_slow_account(self):
        release=threading.Event();fast=threading.Event();runs=[]
        def go(a,force):
            runs.append(a['id']);
            if a['id']==1:release.wait(3)
            else:fast.set()
        pending={};due={};force=set();accounts=[{'id':1},{'id':2}]
        with patch.object(m,'account_round',side_effect=go),concurrent.futures.ThreadPoolExecutor(2) as pool:
            try:
                m.dispatch_due(pool,accounts,pending,due,force,1);self.assertTrue(fast.wait(1));pending.pop(2).result(1);self.assertFalse(pending[1].done());due[2]=2
                fast.clear();self.assertEqual(m.dispatch_due(pool,accounts,pending,due,force,2),1);self.assertTrue(fast.wait(1));self.assertEqual(runs.count(1),1);self.assertEqual(runs.count(2),2)
            finally:release.set()
if __name__=='__main__':unittest.main()
