import contextlib,hashlib,io,json,sqlite3,tempfile,time,unittest,zipfile
from pathlib import Path
from unittest.mock import patch,Mock
import mailguard as m
import repair as r
import update_format as u
RAW=b'From: a@example.invalid\r\nTo: b@example.invalid\r\nSubject: example\r\n\r\nbody\r\n'
class Fix(unittest.TestCase):
 def setUp(self):
  self.tmp=tempfile.TemporaryDirectory();self.addCleanup(self.tmp.cleanup);p=Path(self.tmp.name)
  for name,val in [('STATE',p),('KEY',p/'key'),('UPDATE_ROOT',p/'updates')]:
   x=patch.object(m,name,val);x.start();self.addCleanup(x.stop)
  m.KEY.write_bytes(m.Fernet.generate_key());m.init()
  m.mutate(dict(action=['add'],label=['test'],username=['test@example.org'],auth=['password'],host=['imap.example.org'],secret=['secret'],folder=['Junk'],threshold=['8'],history=['1']))
  with m.db() as c:
   c.execute('UPDATE accounts SET cursor=87467,validity=7,active=0,enabled=1')
   c.execute("INSERT INTO scan_progress(account,folder,total,pending,checked) VALUES(1,'INBOX',1000,700,300)")
  self.a=self.account()
 def account(self):
  with m.db() as c:return c.execute('SELECT * FROM accounts').fetchone()
 def test_transport_distinguished(self):
  with patch.object(m,'rspamd_request',side_effect=ConnectionRefusedError(111,'private data')):
   with self.assertRaisesRegex(m.RspamdUnavailable,'^socket 111$'):m.score_message(RAW)
  with patch.object(m,'rspamd_request',side_effect=TimeoutError('private data')):
   with self.assertRaisesRegex(m.RspamdUnavailable,'^timeout$'):m.score_message(RAW)
  with patch.object(m,'rspamd_request',side_effect=m.RspamdHTTPError(503)):
   with self.assertRaisesRegex(m.RspamdUnavailable,'^HTTP 503$'):m.score_message(RAW)
 def test_engine_backoff_preserves_uid_and_counts(self):
  m.engine_backoff(self.a,m.RspamdUnavailable('socket 111'))
  self.assertEqual(self.account()['cursor'],87467);self.assertEqual(self.account()['enabled'],1);self.assertIn('socket 111',self.account()['status'])
  with m.db() as c:
   self.assertEqual(c.execute('SELECT checked,pending FROM scan_progress').fetchone()[:],(300,700));self.assertEqual(c.execute('SELECT count(*) FROM failed_messages').fetchone()[0],0)
   retry=c.execute('SELECT failures,next_try FROM account_retry').fetchone();self.assertEqual(retry[0],1);self.assertTrue(0<retry[1]-time.time()<=20)
  self.assertFalse(m.retry_allowed(self.a))
  m.init();self.assertTrue(m.retry_allowed(self.a));self.assertEqual(self.account()['cursor'],87467)
 def test_restart_pending_and_uncertain(self):
  with m.db() as c:
   c.execute("INSERT INTO manual_tasks(batch,kind,payload,state) VALUES('batch','training','{}','In attesa'),('batch','training','{}','In corso')")
  m.init();m.init()
  with m.db() as c:self.assertEqual([x[0] for x in c.execute('SELECT state FROM manual_tasks ORDER BY id')],['In attesa','Da verificare'])
 def test_provider_backoff_unchanged(self):
  with m.db() as c:c.execute("UPDATE accounts SET status='Errore: IMAP4' ")
  m.backoff(self.a);m.init();self.assertFalse(m.retry_allowed(self.a))
 def test_extra_backoff(self):
  with m.db() as c:c.execute("INSERT INTO scan_folders(account,folder,history) VALUES(1,'Archive',1)")
  m.engine_backoff(self.a,m.RspamdUnavailable('HTTP 503'),'Archive')
  with m.db() as c:self.assertIn('HTTP 503',c.execute('SELECT status FROM scan_folders').fetchone()[0])
 def test_incomplete_never_score_or_cache(self):
  marker=m.SCAN_CONTEXT.set(True)
  try:
   m.SCORE_CACHE.clear()
   for reply in ({'score':2,'symbols':{},'action':'soft reject'},{'score':10,'symbols':{},'is_skipped':True}):
    with patch.object(m,'rspamd_request',return_value=reply),self.assertRaises(m.RspamdIncomplete):m.evaluate_message(RAW,self.a)
    self.assertFalse(m.SCORE_CACHE)
  finally:m.SCAN_CONTEXT.reset(marker)
 def test_mobile_table_and_stale_eta(self):
  m.engine_backoff(self.a,m.RspamdUnavailable('timeout'))
  with m.db() as c:p=c.execute('SELECT * FROM scan_progress').fetchone()
  with patch.object(m,'scan_rate',return_value=16.1): html=m.folder_summary(self.account(),[],{}, {'INBOX':p})
  self.assertIn('class="scan-table"',html);self.assertIn('Sospesa / in attesa',html);self.assertNotIn('16.1 email/min',html)
 def test_unit_plans(self):
  main='[Unit]\nRequires=iptm-rspamd.service\nAfter=iptm-rspamd.service\n[Service]\nSupplementaryGroups=iptm-rspamd-io\n'
  rsp='[Unit]\nDescription=Rspamd dedicato a MailGuard IMAP\nRequires=iptm-rspamd-redis.service\nAfter=iptm-rspamd-redis.service\n[Service]\nExecStart=/usr/bin/rspamd\nRestart=on-failure\n'
  red='[Unit]\nDescription=Redis dedicato a MailGuard Rspamd\n[Service]\nExecStart=/usr/bin/redis-server\nRestart=on-failure\n'
  for kind,old in [('main',main),('rsp',rsp),('redis',red)]:
   new=r.unit_text(old,kind);self.assertIn('Restart=always',new);self.assertEqual(r.unit_text(new,kind),new);self.assertNotIn('Requires=',new);self.assertNotIn('CPUQuota',new)
  self.assertIn('ExecStartPre=',r.unit_text(rsp,'rsp'));self.assertIn('network-online.target',r.unit_text(rsp,'rsp'))
  with self.assertRaises(RuntimeError):r.unit_text(main+'Nice=15\n','main')
 def test_config_preserves_other_rules(self):
  old='task_timeout = 20s;\nmax_message = 25mb;\n';new=r.options_text(old);self.assertIn('max_message = 25mb;',new);self.assertIn('soft_reject_on_timeout = true;',new);self.assertEqual(new,r.options_text(new))
  actions='reject = 15;\nadd_header = 8;\ngreylist = 4;\n';new=r.actions_text(actions);self.assertIn('greylist = null;',new);self.assertIn('reject = 15;',new);self.assertEqual(new,r.actions_text(new))
 def test_zip(self):
  code=Path(m.__file__).read_bytes(); b=io.BytesIO()
  with zipfile.ZipFile(b,'w',zipfile.ZIP_DEFLATED) as z:
   z.writestr('manifest.json',json.dumps({'format':'mailguard-native','schema':2,'version':m.VERSION,'sha256':{'mailguard.py':hashlib.sha256(code).hexdigest()}}));z.writestr('mailguard.py',code)
  raw=b.getvalue(); self.assertEqual(u.parse(raw,u.digest(raw),'2.8.2'),(m.VERSION,code))
if __name__=='__main__':unittest.main()
