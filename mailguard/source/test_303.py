import unittest, tempfile, socket, threading, os
from pathlib import Path
from unittest.mock import patch
import mailguard as m
import test_300

class Lists303(unittest.TestCase):
 setUp=test_300.Professional.setUp
 account=test_300.Professional.account
 cfg=test_300.Professional.cfg
 action=test_300.Professional.action
 def test_operational_permanent_blacklist(self):
  self.action('add-list',kind=['blocked'],value=['evil.example'],days=['0'],operational=['1'])
  raw=b'From: x@evil.example\r\n\r\nbody'
  with m.db() as c:
   self.assertEqual(m.explicit_list_matches(c,1,raw,()),['EXPLICIT_BLOCK'])
   self.assertEqual(m.explicit_list_matches(c,2,raw,()),[])
   self.assertEqual(c.execute('SELECT expires FROM professional_lists').fetchone()[0],m.PERMANENT_LIST)
  self.assertTrue(m.policy_decision(self.account(),0,{'engine':'rspamd','signals':['EXPLICIT_BLOCK']},self.cfg())[0])
  self.assertFalse(m.policy_decision(self.account(),0,{'engine':'rspamd','signals':['EXPLICIT_BLOCK']},self.cfg(),True)[0])
 def test_whitelist_requires_dkim_and_clean(self):
  self.action('add-list',kind=['trusted'],value=['example.org'],days=['0'],operational=['1'])
  raw=b'From: x@example.org\r\n\r\nbody'
  with m.db() as c:
   self.assertEqual(m.explicit_list_matches(c,1,raw,()),[])
   self.assertEqual(m.explicit_list_matches(c,1,raw,('other.org',)),[])
   self.assertEqual(m.explicit_list_matches(c,1,raw,('example.org',)),['EXPLICIT_TRUST'])
   self.assertEqual(m.explicit_list_matches(c,1,b'From: x@example.org\r\nDKIM-Signature: l=3; d=example.org\r\n\r\nbody',('example.org',)),[])
  d={'engine':'rspamd','signals':['EXPLICIT_TRUST'],'antivirus':'clean','symbols':['R_DKIM_ALLOW']}
  self.assertFalse(m.policy_decision(self.account(),8,d,self.cfg())[0])
  d['antivirus']='found';self.assertTrue(m.policy_decision(self.account(),8,d,self.cfg())[0])
  d['antivirus']='clean';d['symbols']=['PHISHING'];self.assertTrue(m.policy_decision(self.account(),8,d,self.cfg())[0])
 def test_legacy_and_conflict(self):
  self.action('add-list',kind=['trusted'],value=['example.org'],days=['1'])
  raw=b'From: x@example.org\r\n\r\nbody'
  with m.db() as c:self.assertEqual(m.explicit_list_matches(c,1,raw,('example.org',)),[])
  self.action('add-list',kind=['trusted'],value=['example.org'],days=['1'],operational=['1'])
  self.action('add-list',kind=['blocked'],value=['x@example.org'],days=['1'],operational=['1'])
  with m.db() as c:
   self.assertEqual(m.explicit_list_matches(c,1,raw,('example.org',)),['EXPLICIT_BLOCK'])
   c.execute('UPDATE professional_lists SET expires=0');self.assertEqual(m.explicit_list_matches(c,1,raw,('example.org',)),[])

class Clam303(unittest.TestCase):
 def test_config_discovery(self):
  with tempfile.TemporaryDirectory() as d:
   p=Path(d);conf=p/'clamd.conf';conf.write_text('LocalSocket /run/custom/antivirus.sock\n')
   with patch.multiple(m,CLAMD_CONF=conf,CLAMD_HINT=p/'missing',CLAMD_PATH=p/'default'):
    self.assertEqual(m.clamav_paths()[0],Path('/run/custom/antivirus.sock'))
 def test_ping_and_scan_protocol(self):
  with tempfile.TemporaryDirectory() as d:
   p=Path(d)/'sock'; server=socket.socket(socket.AF_UNIX);server.bind(str(p));server.listen(2)
   def respond():
    for _ in range(2):
     conn,_=server.accept()
     with conn:
      data=conn.recv(64)
      if data.startswith(b'zPING'):conn.sendall(b'PONG\0')
      else:
       while not data.endswith(b'\0'*4):data+=conn.recv(4096)
       conn.sendall(b'stream: OK\0')
   t=threading.Thread(target=respond,daemon=True);t.start()
   try:
    with patch.object(m,'av_mode',return_value='daemon'),patch.object(m,'clamav_socket',return_value=p):
     self.assertIn('Raggiungibile',m.av_health());self.assertEqual(m.clamav_local(b'hello'),'clean')
   finally:server.close();t.join(2)
 def test_permission_distinct(self):
  with patch.object(m,'av_mode',return_value='daemon'),patch.object(m,'clamav_socket',side_effect=PermissionError()):
   self.assertIn('Accesso negato',m.av_health());self.assertEqual(m.clamav_local(b'x'),'error');self.assertTrue(m.clamav_present())
