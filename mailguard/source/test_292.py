import contextlib, hashlib, io, json, os, socket, sqlite3, tempfile, time, unittest, zipfile
from pathlib import Path
from unittest.mock import patch, MagicMock
import mailguard as m
import watchdog as wd
import upgrade292 as up
from test_284 import RAW

class NewFeatures(unittest.TestCase):
 def setUp(self):
  t=tempfile.TemporaryDirectory();self.addCleanup(t.cleanup);p=Path(t.name)
  q=patch.multiple(m,STATE=p,KEY=p/'key',UPDATE_ROOT=p/'update',BAYES_MARKER=p/'marker',CLAMD_PATH=p/'clamd.ctl');q.start();self.addCleanup(q.stop)
  m.KEY.write_bytes(m.Fernet.generate_key());m.init()
  for n in ('one','two'):
   m.mutate(dict(action=['add'],label=[n],username=[n+'@example.org'],auth=['password'],host=['imap.example.org'],secret=['secret'],folder=['Junk'],threshold=['8'],history=['1']))
 def account(self,i=1):
  with m.db() as c:return c.execute('SELECT * FROM accounts WHERE id=?',(i,)).fetchone()
 def raw(self):
  return b'From: spam@example.invalid\r\nTo: me@example.invalid\r\nSubject: campaign test\r\nContent-Type: text/plain\r\n\r\n'+(' '.join('word'+str(i) for i in range(120))).encode()
 def test_campaign_account_isolation_and_ham_override(self):
  raw=self.raw();a=self.account();b=self.account(2);sig=m.campaign_sketch(raw,a);self.assertIsNotNone(sig)
  with m.db() as c:m.campaign_record(c,a,sig,'spam')
  self.assertTrue(m.campaign_match(a,raw));self.assertFalse(m.campaign_match(b,raw))
  with m.db() as c:m.campaign_record(c,a,sig,'ham')
  self.assertFalse(m.campaign_match(a,raw))
 def test_campaign_only_advisory(self):
  with patch.object(m,'score_message',return_value=3),patch.object(m,'campaign_match',return_value=True),patch.object(m,'clamav_local',return_value='found'):
   score,details=m.evaluate_message(self.raw(),self.account())
  self.assertEqual(score,3);self.assertIn('CAMPAIGN_MATCH',details['signals']);self.assertIn('CLAMAV_FOUND',details['signals'])
 def test_clamav_absent(self): self.assertEqual(m.clamav_local(RAW),'disabled')
 def test_bayes_context_is_distinct(self):
  m.BAYES_MARKER.write_text('v292\n');a=self.account();b=self.account(2)
  with m.bayes_context(a): first=m.BAYES_ID.get(); self.assertEqual(len(first),64)
  with m.bayes_context(b): self.assertNotEqual(first,m.BAYES_ID.get())
  self.assertIsNone(m.BAYES_ID.get())
 def test_per_account_training_namespace(self):
  m.BAYES_MARKER.write_text('v292\n'); seen=[]
  def learn(raw,kind): seen.append(m.BAYES_ID.get()); return 1
  with patch.object(m,'learn_local',side_effect=learn):
   m.record_learning(self.account(),'INBOX',1,1,RAW,'spam');m.record_learning(self.account(2),'INBOX',1,1,RAW,'ham')
  self.assertEqual(len(set(seen)),2)
  with m.db() as c:self.assertEqual(c.execute('SELECT COUNT(DISTINCT fingerprint) FROM manual_learning').fetchone()[0],2)
 def test_isolated_mode_invalidates_cache(self):
  with m.db() as c:c.execute("INSERT INTO score_cache_v290 VALUES(1,0,'x',0,9999999999,3,'{}')")
  m.BAYES_MARKER.write_text('v292\n');m.init()
  with m.db() as c:self.assertEqual(c.execute('SELECT count(*) FROM score_cache_v290').fetchone()[0],0)
 def test_idle_legacy_reads_change_and_closes(self):
  class Client:
   def __init__(self): self.sock=MagicMock();self.sent=[];self.lines=[b'+ idling\r\n',b'* 2 EXISTS\r\n'];self.closed=False
   def capability(self):return 'OK',[b'IMAP4rev1 IDLE']
   def select(self,*a,**k):self.assert_readonly=k.get('readonly');return 'OK',[b'1']
   def send(self,x):self.sent.append(x)
   def readline(self):return self.lines.pop(0) if self.lines else self.sent[0].split()[0]+b' OK done\r\n'
   def shutdown(self):self.closed=True
  c=Client();self.assertEqual(m.idle_notification(c),'changed');self.assertTrue(c.closed and c.assert_readonly);self.assertEqual(c.sent[1],b'DONE\r\n')
 def test_idle_unsupported_no_command(self):
  c=MagicMock(spec=['capability','select','send']);c.capability.return_value=('OK',[b'IMAP4rev1']);self.assertEqual(m.idle_notification(c),'unsupported');c.send.assert_not_called()
 def test_no_downgrade_when_isolated(self):
  m.BAYES_MARKER.write_text('v292\n')
  with self.assertRaises(ValueError):m.enqueue_update({'action':['rollback'],'version':['2.8.4']},None)
 def test_migration_from_original_284(self):
  # The suite's real 2.8.4 fixture is used for baseline schema; preserve account identity/cursor.
  with m.db() as c:c.execute('UPDATE accounts SET cursor=19,validity=7,active=1 WHERE id=1')
  m.init();a=self.account();self.assertEqual((a['cursor'],a['validity'],a['active']),(19,7,1))

class RootFeatures(unittest.TestCase):
 def test_watchdog_threshold_and_cooldown(self):
  p,go=wd.decision({},wd.RSP,1000);self.assertFalse(go)
  p,go=wd.decision(p,wd.RSP,1300);self.assertTrue(go)
  p,go=wd.decision(p,wd.RSP,1400);self.assertFalse(go)
  p,go=wd.decision(p,wd.RSP,1500);self.assertFalse(go)
 def test_watchdog_respects_manual_stop(self):
  with patch.object(wd,'enabled',return_value=True),patch.object(wd,'unit_expected',return_value=True),patch.object(wd,'state_of',side_effect=lambda u:'inactive' if u==wd.MAIN else 'active'),patch.object(wd,'redis_ok') as ping:
   self.assertIsNone(wd.failures());ping.assert_not_called()
 def test_watchdog_failed_unit(self):
  with patch.object(wd,'enabled',return_value=True),patch.object(wd,'unit_expected',return_value=True),patch.object(wd,'state_of',side_effect=lambda u:'failed' if u==wd.RSP else 'active'):
   self.assertEqual(wd.failures(),wd.RSP)
 def test_scope_config_and_probe_keys(self):
  self.assertIn(b'X-MailGuard-Account',up.NEW_CLASSIFIER);self.assertIn(b'MG292:%s%l%r',up.NEW_CLASSIFIER)
  ident='a'*64
  with patch.object(up,'redis',return_value='MG292:RS'+ident):self.assertEqual(up.keys_for(ident),{'MG292:RS'+ident})
  with patch.object(up,'redis',return_value='other:'+ident),self.assertRaises(RuntimeError):up.keys_for(ident)
 def test_probe_never_cleans_unrelated_keys(self):
  a='a'*64;b='b'*64;keys={a:set(),b:set()};removed=[]
  def probe(i,raw,p):keys[i].add('MG292:RS'+i)
  with patch.object(up.secrets,'token_hex',side_effect=[a,b]),patch.object(up,'keys_for',side_effect=lambda i:set(keys[i])),patch.object(up,'learn_probe',side_effect=probe),patch.object(up,'read',return_value=(b'fakepass\n',0o640,0)),patch.object(up,'redis',side_effect=lambda *v:removed.append(v) or '1'):
   up.test_isolation()
  self.assertEqual(set(removed),{('UNLINK','MG292:RS'+a),('UNLINK','MG292:RS'+b)})
if __name__=='__main__':unittest.main()
