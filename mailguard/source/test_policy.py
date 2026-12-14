import unittest,tempfile,json,os,subprocess
from pathlib import Path
from unittest.mock import patch,Mock
import mailguard as m
import migrate as x
class Policy(unittest.TestCase):
 def test_no_ram_gate(self):
  with patch.object(m,'available_kib',return_value=0):
   self.assertTrue(m.memory_available());self.assertEqual(m.batch_limit(),64)
 def test_cache_simulation_only(self):
  a={'id':1,'rev':1,'active':0,'online':1,'host':'imap.example.org'}; t=m.SCAN_CONTEXT.set(True)
  try:
   m.SCORE_CACHE.clear()
   with patch.object(m,'restricted_account',return_value=False),patch.object(m,'temporary_rules_present',return_value=False),patch.object(m,'score_epoch',return_value=0),patch.object(m,'persistent_cache_key',return_value='test'),patch.object(m,'cache_read',return_value=None),patch.object(m,'cache_write'),patch.object(m,'evaluate_uncached',return_value=(5,{})) as fn:
    self.assertEqual(m.evaluate_message(b'x',a),m.evaluate_message(b'x',a));self.assertEqual(fn.call_count,1)
    a['active']=1;m.evaluate_message(b'x',a);m.evaluate_message(b'x',a);self.assertEqual(fn.call_count,3)
  finally: m.SCAN_CONTEXT.reset(t);m.SCORE_CACHE.clear()
 def test_original_mime_unchanged(self):
  raw=b'From: x@example.org\r\nX-Spam-Test: signed\r\n\r\nbody'
  with patch.object(m,'rspamd_request',return_value={'score':0,'symbols':{}}) as req:
   m.score_message(raw,True);self.assertEqual(req.call_args.args[2],raw)
 def test_controller_rejects_anonymous(self):
  with patch.object(x,'controller_status',side_effect=[(401,b''),(403,b''),(200,b'{}'),(403,b''),(403,b''),(403,b''),(403,b'')]): x.verify_controller('abc')
  with patch.object(x,'controller_status',return_value=(200,b'{}')),self.assertRaises(RuntimeError): x.verify_controller('abc')
 def test_proxy_acl_and_resources(self):
  with tempfile.TemporaryDirectory() as d:
   p=Path(d);cfg=p/'cfg';cfg.mkdir();sys=p/'units';sys.mkdir()
   (cfg/'web.json').write_text(json.dumps({'scheme':'http','nets':['192.168.1.0/24'],'hosts':['192.168.1.165:8443'],'port':8443}))
   base='server.port = 8443\n$HTTP["remoteip"] != "127.0.0.1" { url.access-deny = ( "" ) }\n';(cfg/'lighttpd.conf').write_text(base)
   for name in (x.MAIN,x.WEB,*x.WORKERS[:-1]):(sys/name).write_text('[Service]\nCPUQuota=40%\nMemoryMax=320M\nNice=15\nTasksMax=24\nNoNewPrivileges=yes\n')
   # Use real atomic writes; root ownership is available in test container.
   with patch.object(x,'CFG',cfg),patch.object(x,'SYSTEM',sys):
    x.configure_native_web();x.remove_project_limits()
   raw=(cfg/'lighttpd.conf').read_text();self.assertTrue(raw.startswith(base));self.assertIn('192.168.1.0/24',raw);self.assertIn('11335',raw);self.assertIn('$REQUEST_HEADER["File"]',raw);self.assertIn('$REQUEST_HEADER["Shm"]',raw)
   for name in (x.MAIN,x.WEB,*x.WORKERS[:-1]):self.assertEqual((sys/name).read_text(),'[Service]\nNoNewPrivileges=yes\n')
 def test_apt_collateral_refused(self):
  result=Mock(returncode=0,stdout=b'Purg spamassassin [4.0]\nPurg postfix [3.0]\n')
  def fake(*args,**kwargs):
   if args[0]=='/usr/bin/pgrep': return Mock(returncode=1)
   return result
  with patch.object(x,'apt_installed',side_effect=lambda n:n=='spamassassin'),patch.object(x,'active',return_value=False),patch.object(x,'enabled',return_value=False),patch.object(x,'run',side_effect=fake) as run:
   x.cleanup_old_packages();self.assertFalse(any('-y' in c.args for c in run.call_args_list))
 def test_plan_parser(self):
  self.assertEqual(x.planned_removals('Purg spamassassin:amd64 [4.0]\nRemv spamc [1]\n'),{'spamassassin','spamc'})
 def test_no_hardware_gating(self):
  text=Path(x.__file__).read_text();self.assertNotIn('SSSE3 assente',text);self.assertNotIn('maxmemory 64mb',text)
 def test_url_from_trusted_config(self):
  with tempfile.TemporaryDirectory() as d:
   p=Path(d)/'web.json';p.write_text(json.dumps({'scheme':'http','hosts':['192.168.1.165:8443']}))
   with patch.object(m,'WEB',p):self.assertIn('http://192.168.1.165:11334/',m.rspamd_ui_link())
if __name__=='__main__':unittest.main(verbosity=2)
