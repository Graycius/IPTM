import contextlib, tempfile, time, unittest
from pathlib import Path
from unittest.mock import patch
import mailguard as m
from test_284 import RAW
from test_290 import JunkIMAP
from test_291 import Mail,DETAILS

class Regression301(unittest.TestCase):
 def setUp(self):
  t=tempfile.TemporaryDirectory();self.addCleanup(t.cleanup);p=Path(t.name)
  q=patch.multiple(m,STATE=p,KEY=p/'key',UPDATE_ROOT=p/'update',BAYES_MARKER=p/'marker',CLAMD_PATH=p/'clamd.ctl');q.start();self.addCleanup(q.stop)
  m.KEY.write_bytes(m.Fernet.generate_key());m.init()
  m.mutate(dict(action=['add'],label=['test'],username=['test@example.org'],auth=['password'],host=['imap.example.org'],secret=['secret'],folder=['Junk'],threshold=['8'],history=['1']))
  m.UID_CACHE.clear();m.SCORE_CACHE.clear();self.addCleanup(m.UID_CACHE.clear);self.addCleanup(m.SCORE_CACHE.clear)
 def account(self):
  with m.db() as c:return c.execute('SELECT * FROM accounts WHERE id=1').fetchone()
 def job(self):
  with m.db() as c:return c.execute('SELECT * FROM junk_sync_v290 WHERE account=1').fetchone()
 def sync(self,im):
  with patch.object(m,'mailbox',return_value=contextlib.nullcontext(im)):m.junk_sync_step(1)
 def test_validity_recovers_only_after_two_observations(self):
  m.queue_junk_sync(1);self.sync(JunkIMAP());old=self.job()['generation'];self.assertEqual(self.job()['cursor'],64)
  self.sync(JunkIMAP([1],validity=10,upper=2));self.assertEqual(self.job()['cursor'],64)
  with m.db() as c:c.execute('UPDATE junk_sync_v290 SET next_try=0')
  self.sync(JunkIMAP([1],validity=10,upper=2));self.assertNotEqual(self.job()['generation'],old);self.assertEqual(self.job()['cursor'],0)
  self.sync(JunkIMAP([1],validity=10,upper=2));self.assertEqual(self.job()['state'],'Completata')
  with m.db() as c:
   self.assertEqual(c.execute("SELECT COUNT(*) FROM quarantine WHERE validity=9 AND state='Identità IMAP superata'").fetchone()[0],64)
   self.assertEqual(c.execute("SELECT COUNT(*) FROM quarantine WHERE validity=10 AND state='Disponibile'").fetchone()[0],1)
 def test_ham_protected_before_failed_learn_and_ack_blocks_replay(self):
  a=self.account()
  with patch.object(m,'learn_local',side_effect=TimeoutError) as learn:
   with self.assertRaises(TimeoutError):m.record_learning(a,'INBOX',7,11,RAW,'ham')
   with m.db() as c:
    self.assertTrue(m.exact_protected(c,a,RAW));self.assertIsNotNone(c.execute('SELECT 1 FROM restore_exceptions WHERE uid=11').fetchone());stamp=m.intent_key(c.execute('SELECT * FROM learn_intent').fetchone())
   with self.assertRaises(ValueError):m.record_learning(a,'INBOX',7,12,RAW+b'other','spam')
   with self.assertRaises(ValueError):m.diagnostic_action(dict(action=['ack-learn'],id=['1'],intent=['0'*64],confirm=['1']))
   m.diagnostic_action(dict(action=['ack-learn'],id=['1'],intent=[stamp],confirm=['1']))
   with self.assertRaises(ValueError):m.record_learning(a,'INBOX',8,20,RAW,'ham')
   self.assertEqual(learn.call_count,1)
  with m.db() as c:
   self.assertEqual(c.execute('SELECT COUNT(*) FROM professional_learn_uncertain').fetchone()[0],1)
   self.assertEqual(c.execute('SELECT COUNT(*) FROM learn_intent').fetchone()[0],1)
  with patch.object(m,'learn_local',return_value=1) as learn:m.record_learning(a,'INBOX',7,12,RAW+b'other','spam');learn.assert_called_once()
 def test_clamav_limit_is_not_confirmed_malware(self):
  self.assertEqual(m.clamav_verdict(b'stream: Heuristics.Limits.Exceeded.MaxScanSize FOUND\0'),'heuristic')
  self.assertEqual(m.clamav_verdict(b'stream: Win.Test.EICAR FOUND\0'),'found')
  self.assertEqual(m.clamav_verdict(b'stream: OK\0'),'clean')
  self.assertEqual(m.clamav_verdict(b'stream: OK\0extra'),'error')
  d=dict(engine='rspamd',signals=['CLAMAV_HEURISTIC'],symbols=[],antivirus='heuristic');p=dict(phishing=None,malware=1,require_av=1)
  self.assertFalse(m.policy_decision(self.account(),100,d,p)[0]);p['require_av']=0;self.assertFalse(m.policy_decision(self.account(),0,d,p)[0])
 def test_phishing_symbols_survive_truncation(self):
  syms={f'SYM_{i}':{} for i in range(60)};syms['PHISHING']={}
  with patch.object(m,'rspamd_request',return_value={'score':5,'symbols':syms}):m.score_message(RAW)
  self.assertIn('PHISHING',m.SCORE_SYMBOLS.get());self.assertEqual(len(m.SCORE_SYMBOLS.get()),40)
 def test_model_epoch_changed_no_move(self):
  with m.db() as c:c.execute('UPDATE accounts SET active=1,cursor=0,validity=7')
  a=self.account();im=Mail([1])
  def evaluate(*args):
   with m.db() as c:c.execute("UPDATE engine_settings SET value=CAST(CAST(value AS INTEGER)+1 AS TEXT) WHERE key='score_epoch_v290'")
   return 20,dict(DETAILS,base=20)
  with patch.object(m,'authenticated_mailbox',return_value=contextlib.nullcontext(im)),patch.object(m,'evaluate_message',side_effect=evaluate):m.scan(a)
  self.assertFalse(any(x[0]=='MOVE' for x in im.calls));self.assertEqual(self.account()['cursor'],0);self.assertIn('modello modificato',self.account()['status'])
 def test_reconciled_report_separate(self):
  with m.db() as c:m.event(c,1,1,None,'Esito MOVE riconciliato tramite IMAP (non ripetuto)')
  r=m.report_data({})[2][0];self.assertEqual((r['moves'],r['reconciled']),(0,1))
 def test_history_reset_drops_recent_cursor(self):
  with m.db() as c:
   c.execute('UPDATE accounts SET cursor=3,validity=7');c.execute('INSERT INTO inbox_lanes_v291 VALUES(1,7,9,15,1)')
  m.mutate({'action':['activate_history'],'id':['1'],'confirm':['1']})
  with m.db() as c:self.assertIsNone(c.execute('SELECT * FROM inbox_lanes_v291').fetchone())
  self.assertEqual(self.account()['cursor'],0)
if __name__=='__main__':unittest.main()

class RootWorker301(unittest.TestCase):
 def test_guard_keeps_maintenance(self):
  import update_worker as w
  with tempfile.TemporaryDirectory() as d:
   p=Path(d); app=p/'mailguard.py';guard=p/'root-upgrade-301.json';marker=p/'maintenance';guard.write_text('{}')
   with patch.multiple(w,ROOT=p,APP=app,ROOT_GUARD=guard,MARKER=marker,PENDING=p/'pending.json'),patch.object(w,'recover') as recover,patch.object(w,'atomic') as atomic:
    w.main();recover.assert_not_called();atomic.assert_called_once_with(marker,b'1',0o644)
 def test_postcommit_metadata_failure_does_not_rollback(self):
  import update_worker as w,base64
  old=b'VERSION="3.0.0"\n';new=b'VERSION="3.0.1"\n'
  with patch.object(w,'root_file',return_value=old),patch.object(w,'parse',return_value=('3.0.1',new)),patch.object(w,'atomic'),patch.object(w,'restart'),patch.object(w,'healthy'),patch.object(w,'record_history'),patch.object(w,'status',side_effect=[None,OSError('disk')]),patch.object(w,'refresh_releases',side_effect=OSError('disk')),patch.object(w,'remove') as remove,patch.object(w,'recover') as recover:
   w.process({'action':'install','zip':base64.b64encode(b'zip').decode(),'sha256':'0'*64},hold_marker=True);recover.assert_not_called();remove.assert_called_once_with(w.PENDING)
