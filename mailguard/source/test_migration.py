import importlib.util, json, pathlib, sqlite3, tempfile, unittest, zipfile, sys
from unittest.mock import patch
import mailguard as m
import migrate
RAW=b'From: sender@example.org\r\nTo: me@example.net\r\nSubject: Test\r\n\r\nMessage body\r\n'
class Migration(unittest.TestCase):
 def test_legacy_versions(self):
  for v,archive in [('2.7.2','IPTM_MailGuard_2.7.2_UPDATE_DA_2.7.1.zip'),('2.7.3','IPTM_MailGuard_2.7.3_UPDATE_DA_2.7.2.zip'),('2.7.4','IPTM_MailGuard_2.7.4_UPDATE_DA_2.7.2.zip')]:
   with self.subTest(version=v),tempfile.TemporaryDirectory() as d:
    p=pathlib.Path(d); legacy=p/'old.py'
    with zipfile.ZipFile(pathlib.Path(__file__).with_name('fixtures')/archive) as z: legacy.write_bytes(z.read('mailguard.py'))
    import hashlib
    self.assertIn(hashlib.sha256(legacy.read_bytes()).hexdigest(),migrate.BASE)
    spec=importlib.util.spec_from_file_location('legacy',legacy);old=importlib.util.module_from_spec(spec);spec.loader.exec_module(old)
    old.STATE=p;old.KEY=p/'key';old.KEY.write_bytes(m.Fernet.generate_key());old.UPDATE_ROOT=p/'updates';old.init()
    for i,domain in [(1,'example.org'),(2,'interno.gov.it')]:
     old.mutate(dict(action=['add'],label=['account'+str(i)],username=['test@'+domain],auth=['password'],host=['imap.'+domain],secret=['secret'+str(i)],folder=['Junk'],threshold=['8'],history=['1']))
    with old.db() as c:
     c.execute('UPDATE accounts SET cursor=12345,validity=7,active=1,online=1 WHERE id=1')
     c.execute("INSERT INTO manual_learning VALUES(1,'INBOX',7,10,'ham','test')")
     c.execute("INSERT INTO scan_folders(account,folder,validity,cursor,history,checked) VALUES(1,'Archive',7,500,1,50)")
     c.execute("INSERT INTO scan_progress(account,folder,total,pending,checked) VALUES(1,'INBOX',1000,700,300)")
     c.execute("INSERT INTO move_intent VALUES(2,'INBOX',7,10,'scan',1)")
    exec(migrate.MIGRATE.replace('/var/lib/iptm-mailguard/mailguard.sqlite3',str(p/'mailguard.sqlite3')), {})
    with patch.object(m,'STATE',p),patch.object(m,'KEY',old.KEY),patch.object(m,'UPDATE_ROOT',p/'updates'):
     m.init();m.init()
     with m.db() as c:
      a=c.execute('SELECT * FROM accounts ORDER BY id').fetchall(); self.assertEqual(len(a),2)
      self.assertEqual((a[0]['cursor'],a[0]['validity'],a[0]['active'],a[0]['enabled'],a[0]['online']),(12345,7,0,1,1));self.assertEqual(m.decrypt(a[0]['secret']),'secret1')
      self.assertEqual((a[1]['enabled'],a[1]['active']),(0,0));self.assertEqual(m.decrypt(a[1]['secret']),'secret2')
      self.assertEqual(c.execute('SELECT checked FROM scan_progress').fetchone()[0],300)
      self.assertEqual(c.execute('SELECT cursor FROM scan_folders').fetchone()[0],500)
      self.assertEqual(c.execute('SELECT uid FROM restore_exceptions').fetchone()[0],10)
      self.assertEqual(c.execute('SELECT count(*) FROM manual_learning').fetchone()[0],0)
      self.assertEqual(c.execute('SELECT count(*) FROM move_intent').fetchone()[0],1)
     self.assertIn(b'Rspamd',m.optimization_page());self.assertIn(b'Rspamd',m.diagnostics_page());self.assertIn(b'Rspamd',m.page());self.assertIn(b'Rspamd',m.quarantine_page(query={'kind':['suspect']}))
 def test_score(self):
  with patch.object(m,'rspamd_request',return_value={'score':8.25,'symbols':{'BAYES_SPAM':{'score':3}},'action':'add header','is_skipped':False}) as r:
   self.assertEqual(m.score_message(RAW),8.25);self.assertEqual(m.SCORE_ENGINE.get(),'rspamd');self.assertEqual(m.SCORE_SYMBOLS.get(),('BAYES_SPAM',));self.assertEqual(r.call_args.args[1],'/checkv2')
 def test_invalid_result(self):
  for result in ({'score':float('nan')},{'score':True},{'score':'1'}):
   with self.subTest(result=result),patch.object(m,'rspamd_request',return_value=result),self.assertRaises(m.RspamdUnavailable):m.score_message(RAW)
 def test_incomplete(self):
  for result in ({'score':8,'is_skipped':True},{'score':1,'action':'soft reject'},{'score':5,'action':'greylist'}):
   with self.subTest(result=result),patch.object(m,'rspamd_request',return_value=result),self.assertRaises(m.RspamdIncomplete):m.score_message(RAW)
 def test_failure_is_not_message_failure(self):
  with patch.object(m,'rspamd_request',side_effect=OSError),self.assertRaises(m.RspamdUnavailable):m.score_message(RAW)
  self.assertFalse(issubclass(m.RspamdUnavailable,(ValueError,RuntimeError)))
 def test_institution(self):
  t=m.NO_SHARED_BAYES.set(True)
  try:
   with patch.object(m,'rspamd_request') as r,self.assertRaises(ValueError): m.score_message(RAW)
   r.assert_not_called()
  finally:m.NO_SHARED_BAYES.reset(t)
 def test_learn(self):
  with tempfile.TemporaryDirectory() as d:
   p=pathlib.Path(d)
   with patch.multiple(m,STATE=p,KEY=p/'key',UPDATE_ROOT=p/'update'):
    m.KEY.write_bytes(m.Fernet.generate_key());m.init()
    for kind in ('spam','ham'):
     with patch.object(m,'rspamd_request',return_value={'success':True}) as r:
      self.assertEqual(m.learn_local(RAW,kind),1);self.assertEqual(r.call_args.args[1],'/learn'+kind)
    with patch.object(m,'rspamd_request',return_value={'success':False}),self.assertRaises(ValueError):m.learn_local(RAW,'ham')
if __name__=='__main__':unittest.main(verbosity=2)
