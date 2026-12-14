"""UI and functional regression tests for 2.9.3 (local SQLite, no provider calls)."""
import tempfile,unittest,hashlib,zipfile,io,json
from pathlib import Path
from unittest.mock import patch
import mailguard as m
import upgrade293 as root
import update_format as u

class ConsoleFeatures(unittest.TestCase):
 def setUp(self):
  t=tempfile.TemporaryDirectory();self.addCleanup(t.cleanup);p=Path(t.name)
  q=patch.multiple(m,STATE=p,KEY=p/'key',UPDATE_ROOT=p/'update');q.start();self.addCleanup(q.stop)
  m.KEY.write_bytes(m.Fernet.generate_key());m.init();m.consume_scan_requests();self.addCleanup(m.consume_scan_requests)
  for n in ('one','two'):
   m.mutate(dict(action=['add'],label=[n],username=[n+'@example.org'],auth=['password'],host=['imap.example.org'],secret=['secret'],folder=['Junk'],threshold=['8'],history=['1']))
 def test_targeted_scan_does_not_wake_all(self):
  m.WAKE.clear()
  m.mutate({'action':['scan_now'],'id':['1']});m.mutate({'action':['scan_now'],'id':['1']})
  self.assertFalse(m.WAKE.is_set());self.assertEqual(m.consume_scan_requests(),{1});self.assertEqual(m.consume_scan_requests(),set())
 def test_targeted_scan_paused_account(self):
  m.mutate({'action':['pause'],'id':['1']})
  with self.assertRaises(ValueError):m.mutate({'action':['scan_now'],'id':['1']})
  self.assertEqual(m.consume_scan_requests(),set())
 def test_activity_pagination_and_account(self):
  with m.db() as c:
   for i in range(60):m.event(c,1,i,8,'Sospetto')
   m.event(c,2,900,20,'MOVE accettato dal server')
  h=m.activity_page({'account':['1'],'kind':['suspects'],'page':['2']}).decode()
  self.assertIn('Pagina 2 / 2 · 60 record',h);self.assertNotIn('<td>900</td>',h);self.assertIn('<td>0</td>',h)
 def test_activity_filters_literal_and_escaped(self):
  with m.db() as c:
   m.event(c,1,1,None,'Errore <script>test</script> %_');m.event(c,2,2,None,'Altro')
  h=m.activity_page({'kind':['errors'],'q':['%_']}).decode()
  self.assertIn('&lt;script&gt;test&lt;/script&gt;',h);self.assertNotIn('<script>test</script>',h);self.assertIn('1 record',h)
 def test_invalid_queries(self):
  for q in ({'page':['0']},{'kind':['bad']},{'account':['-1']},{'q':['a','b']}):
   with self.assertRaises(ValueError):m.activity_page(q)
  with self.assertRaises(ValueError):m.operations_page(query={'state':['invalid']})
 def test_operation_filters_and_bad_payload(self):
  with m.db() as c:
   for i in range(55):c.execute('INSERT INTO manual_tasks(batch,kind,payload,state) VALUES(?,?,?,?)',('abc','training',json.dumps({'account':1,'folder':'INBOX','action':'learn-spam','uid':i}),'Completato'))
   c.execute('INSERT INTO manual_tasks(batch,kind,payload,state) VALUES(?,?,?,?)',('xyz','training','{broken','Da verificare'))
  h=m.operations_page(query={'state':['Completato'],'batch':['ab'],'page':['2']}).decode()
  self.assertIn('Pagina 2 / 2 · 55 record',h);self.assertIn('one · INBOX',h);self.assertNotIn('Dati operazione non validi',h)
  self.assertIn('Dati operazione non validi',m.operations_page(query={'state':['Da verificare']}).decode())
 def test_attention_uses_actual_records(self):
  with m.db() as c:
   c.execute("INSERT INTO failed_messages VALUES(1,'INBOX',1,5,0,'Da riesaminare')")
   c.execute("INSERT INTO move_intent VALUES(1,'INBOX',1,9,'automatic',0)")
   self.assertEqual(m.dashboard_attention(c),(1,1,0,0,0))
  h=m.page(session={}).decode();self.assertIn('Spostamenti incerti',h);self.assertIn('Analisi da riesaminare',h)
 def test_navigation_and_login_boundary(self):
  self.assertIn('aria-current="page">Attività',m.activity_page().decode())
  self.assertIn('aria-current="page">Aggiornamenti',m.update_page().decode())
  self.assertNotIn('Navigazione principale',m.login_page().decode())
 def test_quarantine_metadata_search(self):
  with m.db() as c:
   m.remember_sample(c,1,'INBOX',1,4,12,b'From: spam@example.org\r\nSubject: Prova ricercabile\r\n\r\nbody','INBOX',{'base':12,'adjustment':0,'signals':[],'symbols':[],'mode':'observe','engine':'rspamd'})
  h=m.quarantine_page(query={'kind':['suspect'],'q':['ricercabile']},session={}).decode()
  self.assertIn('Prova ricercabile',h);self.assertIn('Sposta nello spam del provider',h)
 def test_native_zip_format_and_root_baseline(self):
  self.assertEqual(root.BASES['8c34301882c487fd534aebbfb6dae82568d9299025bb4de8d85f32fe1e2fcc54'],'2.9.2')
  code=Path(m.__file__).read_bytes();stream=io.BytesIO()
  with zipfile.ZipFile(stream,'w',zipfile.ZIP_DEFLATED) as z:
   z.writestr('manifest.json',json.dumps({'format':'mailguard-native','schema':2,'version':m.VERSION,'sha256':{'mailguard.py':u.digest(code)}}));z.writestr('mailguard.py',code)
  for base in ('2.8.4','2.9.1','2.9.2'):self.assertEqual(u.parse(stream.getvalue(),u.digest(stream.getvalue()),base),(m.VERSION,code))
if __name__=='__main__':unittest.main()
