"""Professional features: actual SQLite, simulated IMAP/controller, no provider mutation."""
import contextlib, email.message, hashlib, io, importlib.util, tempfile, time, unittest, zipfile, threading, http.client, urllib.parse, struct, subprocess
from pathlib import Path
from unittest.mock import patch
import mailguard as m
from test_284 import IMAP,RAW

class Professional(unittest.TestCase):
 def setUp(self):
  t=tempfile.TemporaryDirectory();self.addCleanup(t.cleanup);self.p=Path(t.name)
  q=patch.multiple(m,STATE=self.p,KEY=self.p/'key',UPDATE_ROOT=self.p/'updates');q.start();self.addCleanup(q.stop)
  m.KEY.write_bytes(m.Fernet.generate_key());m.init()
  for n in ('one','two'):
   m.mutate(dict(action=['add'],label=[n],username=[n+'@example.org'],auth=['password'],host=['imap.example.org'],secret=['secret'],folder=['Junk'],threshold=['8'],history=['1']))
  with m.db() as c:
   c.execute('UPDATE accounts SET cursor=11,validity=7,active=1,enabled=1')
   m.remember_sample(c,1,'INBOX',7,11,10,RAW,'INBOX')
 def account(self,i=1):
  with m.db() as c:return c.execute('SELECT * FROM accounts WHERE id=?',(i,)).fetchone()
 def cfg(self):
  with m.db() as c:return m.professional_policy(c,1)
 def action(self,act,**kw):return m.professional_action('/policies',dict(action=[act],id=['1'],revision=[str(self.account()['rev'])],**kw))
 def test_policy_default_and_distinct(self):
  a=self.account();d={'engine':'rspamd','signals':[],'symbols':[]};p=self.cfg()
  self.assertFalse(m.policy_decision(a,7,d,p)[0]);self.assertTrue(m.policy_decision(a,8,d,p)[0])
  p.update(phishing=5);d['symbols']=['PHISHING'];self.assertTrue(m.policy_decision(a,5,d,p)[0]);self.assertFalse(m.policy_decision(a,5,d,p,True)[0]);self.assertFalse(m.policy_decision(a,float('nan'),d,p)[0])
 def test_av_policy(self):
  a=self.account();p=self.cfg();p.update(require_av=1,malware=1);d={'engine':'rspamd','signals':[],'symbols':[]}
  self.assertFalse(m.policy_decision(a,20,d,p)[0]);d.update(antivirus='clean');self.assertTrue(m.policy_decision(a,20,d,p)[0]);d.update(antivirus='found',signals=['CLAMAV_FOUND']);self.assertTrue(m.policy_decision(a,0,d,p)[0]);self.assertFalse(m.policy_decision(a,20,d,p,True)[0])
 def test_policy_save_and_revision(self):
  r=self.account()['rev'];self.action('save-policy',phishing=['6'],confirm=['1'],require_av=['1'])
  self.assertEqual(self.cfg()['phishing'],6);self.assertEqual((self.account()['cursor'],self.account()['active']),(11,0));self.assertEqual(m.decrypt(self.account()['secret']),'secret')
  with self.assertRaises(ValueError):m.professional_action('/policies',{'action':['save-policy'],'id':['1'],'revision':[str(r)],'confirm':['1']})
 def test_temporary_list_encrypted_and_expiry(self):
  self.action('add-list',kind=['blocked'],value=['test@evil.example'],days=['1'])
  with m.db() as c:
   self.assertIn('test@evil.example',m.local_policy(c,1)['blocked']);self.assertNotIn('test@evil.example',m.local_policy(c,1,False)['blocked']);self.assertNotEqual(c.execute('SELECT value FROM professional_lists').fetchone()[0],'test@evil.example');c.execute('UPDATE professional_lists SET expires=0');self.assertNotIn('test@evil.example',m.local_policy(c,1)['blocked'])
 def test_protection_isolated_and_spam_training_blocked(self):
  a=self.account();b=self.account(2)
  with m.db() as c:
   self.assertTrue(m.protect_exact(c,a,RAW));self.assertTrue(m.exact_protected(c,a,RAW));self.assertFalse(m.exact_protected(c,b,RAW));self.assertFalse(m.exact_protected(c,a,RAW+b'changed'))
  with patch.object(m,'learn_local') as learn,self.assertRaises(ValueError):m.record_learning(a,'INBOX',8,99,RAW,'spam')
  learn.assert_not_called()
 def test_feedback_distinct(self):
  a=self.account()
  with m.db() as c:
   for i in range(3):m.feedback_record(c,a,RAW+str(i).encode(),'spam')
  self.assertEqual(m.sender_feedback_signals(a,RAW),['SENDER_PRIOR_SPAM']);self.assertEqual(m.sender_feedback_signals(self.account(2),RAW),[])
  with m.db() as c:m.feedback_record(c,a,RAW,'ham')
  self.assertEqual(m.sender_feedback_signals(a,RAW),[])
 def test_correction_confirmed(self):
  a=self.account()
  with patch.object(m,'bayes_isolated',return_value=True),patch.object(m,'learn_local',return_value=1) as learn,patch.object(m,'mailbox',return_value=contextlib.nullcontext(IMAP())):
   m.record_learning(a,'INBOX',7,11,m.clean_headers(RAW),'spam');m.correct_learning(1,'ham');self.assertEqual(learn.call_count,2)
  with m.db() as c:self.assertEqual(c.execute('SELECT classification FROM manual_learning').fetchone()[0],'ham');self.assertTrue(m.exact_protected(c,a,RAW));self.assertEqual(c.execute('SELECT COUNT(*) FROM learn_intent').fetchone()[0],0)
 def test_correction_lost_response(self):
  a=self.account()
  with patch.object(m,'bayes_isolated',return_value=True),patch.object(m,'learn_local',side_effect=[1,OSError('lost')]) as learn,patch.object(m,'mailbox',return_value=contextlib.nullcontext(IMAP())):
   m.record_learning(a,'INBOX',7,11,m.clean_headers(RAW),'spam')
   with self.assertRaises(OSError):m.correct_learning(1,'ham')
   with self.assertRaises(ValueError):m.correct_learning(1,'ham')
   self.assertEqual(learn.call_count,2)
  with m.db() as c:self.assertTrue(m.exact_protected(c,a,RAW));self.assertEqual(c.execute('SELECT COUNT(*) FROM learn_intent').fetchone()[0],1)
 def test_persistent_request(self):
  m.mutate({'action':['scan_now'],'id':['1']});m.init()
  with m.db() as c:self.assertEqual(c.execute('SELECT account FROM professional_scan').fetchone()[0],1)
 def test_archive_directory(self):
  s=io.BytesIO()
  with zipfile.ZipFile(s,'w') as z:z.writestr('../evil.exe',b'no execution');z.writestr('nested.zip',b'not extracted')
  self.assertTrue({'ARCHIVE_RISK','ARCHIVE_EXEC','ARCHIVE_UNCHECKED'}<=m.archive_findings(s.getvalue()));self.assertIn('ARCHIVE_UNCHECKED',m.archive_findings(b'invalid'))
 def test_report_and_csv(self):
  with m.db() as c:
   c.execute("UPDATE accounts SET label='=CMD' WHERE id=1");m.event(c,1,11,10,'Tentativo MOVE');m.event(c,1,11,10,'MOVE accettato dal server')
  self.assertIn("'=CMD;2;1;0;0",m.report_csv({}).decode('utf-8-sig'))
 def test_eml_exact_and_bad(self):
  h=email.message.Message();h['Content-Type']='multipart/form-data; boundary=TEST'
  def part(name,v):return b'--TEST\r\nContent-Disposition: form-data; name="'+name+b'"\r\n\r\n'+v+b'\r\n'
  raw=part(b'csrf',b'token')+part(b'id',b'1')+part(b'eml',RAW)+b'--TEST--\r\n';d,eml=m.eml_form(h,raw);self.assertEqual(eml,RAW);self.assertEqual(d['id'],['1'])
  with self.assertRaises(ValueError):m.eml_form(h,raw[:-5])
 def test_eml_no_mutation(self):
  with patch.object(m,'evaluate_uncached',return_value=(10,{'engine':'rspamd','signals':[],'symbols':[]})),patch.object(m,'mailbox') as box:
   self.assertIn(b'Spostamento candidato',m.analyzer_result({'id':['1']},RAW));box.assert_not_called()
 def test_retention(self):
  with m.db() as c:
   m.protect_exact(c,self.account(),RAW);c.execute("INSERT OR REPLACE INTO engine_settings VALUES('professional_retention','2000')");c.executemany('INSERT INTO events(account,action) VALUES(1,?)',[('test',)]*2200)
  m.professional_maintenance()
  with m.db() as c:self.assertEqual(c.execute('SELECT COUNT(*) FROM events').fetchone()[0],2000);self.assertTrue(m.exact_protected(c,self.account(),RAW))
 def test_reconcile(self):
  a=self.account()
  with m.db() as c:m.begin_move(c,1,'INBOX',7,11,'manual');m.save_move_evidence(c,a,'Junk',9,40,RAW);stamp=m.intent_key(c.execute('SELECT * FROM move_intent').fetchone())
  class Reconcile(IMAP):
   def response(self,key):return (key,[b'45']) if key=='UIDNEXT' else super().response(key)
   def uid(self,cmd,uid,*args):
    if cmd=='SEARCH':return 'OK',[b'' if self.selected=='INBOX' else b'44']
    return super().uid(cmd,uid,*args)
  im=Reconcile()
  with patch.object(m,'mailbox',return_value=contextlib.nullcontext(im)):self.assertIn('Esito riconciliato',m.reconcile_move(1,stamp))
  self.assertFalse(any(c[0]=='MOVE' for c in im.calls))
  with m.db() as c:self.assertEqual(c.execute('SELECT COUNT(*) FROM move_intent').fetchone()[0],0);self.assertEqual(c.execute("SELECT uid FROM quarantine WHERE folder='Junk'").fetchone()[0],44)
 def test_no_evidence_no_move(self):
  with m.db() as c:m.begin_move(c,1,'INBOX',7,11,'manual');stamp=m.intent_key(c.execute('SELECT * FROM move_intent').fetchone())
  with patch.object(m,'mailbox') as box:self.assertIn('Evidenza insufficiente',m.reconcile_move(1,stamp));box.assert_not_called()
 def test_http_security_boundary(self):
  server=m.Server(('127.0.0.1',0),m.Handler);host='127.0.0.1:'+str(server.server_port);server.web={'scheme':'http','hosts':[host]}
  t=threading.Thread(target=server.serve_forever,daemon=True);t.start()
  sid,session=m.new_session('ok')
  def call(method,path,body=None,cookie=False,origin=None):
   headers={'Host':host}
   if cookie:headers['Cookie']='mailguard-http='+sid
   if body is not None:headers['Content-Type']='application/x-www-form-urlencoded'
   if origin:headers['Origin']=origin
   with contextlib.closing(http.client.HTTPConnection('127.0.0.1',server.server_port,timeout=5)) as c:
    c.request(method,path,body=body,headers=headers);r=c.getresponse();return r.status,r.getheader('Content-Type'),r.read()
  try:
   self.assertIn('text/html',call('GET','/reports.csv')[1]);self.assertIn('text/csv',call('GET','/reports.csv',cookie=True)[1]);self.assertEqual(call('GET','/professional',cookie=True)[0],200)
   body=urllib.parse.urlencode({'csrf':session['csrf'],'action':'quick-check'})
   self.assertEqual(call('POST','/maintenance','csrf=bad&action=quick-check',True)[0],403)
   self.assertEqual(call('POST','/maintenance',body,True,'http://foreign.invalid')[0],403)
   self.assertEqual(call('POST','/maintenance',body,True,'http://'+host)[0],303)
  finally:server.shutdown();server.server_close();t.join(2);m.SESSIONS.pop(sid,None)
 def test_qr_mock_and_size(self):
  decoder=self.p/'zbarimg';decoder.touch();png=b'\x89PNG\r\n\x1a\n'+b'\x00\x00\x00\x0dIHDR'+struct.pack('!II',100,100)
  with patch.object(m,'QR_DECODER',decoder),patch.object(m.subprocess,'run',return_value=subprocess.CompletedProcess([],0,b'https://127.0.0.1/login\n')) as call:
   self.assertTrue({'QR_LINK','QR_RISK'}<=m.qr_findings(png,'image/png',[]));self.assertEqual(m.qr_findings(png[:16]+struct.pack('!II',4000,4000),'image/png',[]),set());self.assertEqual(call.call_count,1)
 def test_actual_284_migration(self):
  with tempfile.TemporaryDirectory() as d:
   p=Path(d);f=p/'old.py'
   with zipfile.ZipFile(Path(__file__).parent/'fixtures/IPTM_MailGuard_Rspamd_2.8.4_UPDATE_DA_2.8.3.zip') as z:f.write_bytes(z.read('mailguard.py'))
   spec=importlib.util.spec_from_file_location('legacy284',f);old=importlib.util.module_from_spec(spec);spec.loader.exec_module(old)
   old.STATE=p;old.KEY=p/'key';old.UPDATE_ROOT=p/'updates';old.KEY.write_bytes(m.Fernet.generate_key());old.init();old.mutate(dict(action=['add'],label=['legacy'],username=['legacy@example.org'],auth=['password'],host=['imap.example.org'],secret=['abc'],folder=['Junk'],threshold=['8'],history=['1']))
   with old.db() as c:c.execute('UPDATE accounts SET cursor=54321,validity=7,active=1')
   with patch.multiple(m,STATE=p,KEY=old.KEY,UPDATE_ROOT=old.UPDATE_ROOT):
    m.init();m.init();a=self.account();self.assertEqual((a['cursor'],a['validity'],a['active']),(54321,7,1));self.assertEqual(m.decrypt(a['secret']),'abc')
if __name__=='__main__':unittest.main()
