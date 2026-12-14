import json, tempfile, unittest, os
from pathlib import Path
from unittest.mock import patch, Mock
import migrate as x

class RetryTests(unittest.TestCase):
 def setUp(self):
  self.t=tempfile.TemporaryDirectory(); self.addCleanup(self.t.cleanup)
  self.root=Path(self.t.name); self.broot=self.root/'backups'; self.broot.mkdir(mode=0o700)
  self.system=self.root/'system'; self.system.mkdir(); self.mask=self.system/'rspamd.service';self.mask.symlink_to('/dev/null')
  self.b=self.broot/'migration-123';self.b.mkdir(mode=0o700)
  (self.broot/'latest').write_text(self.b.name+'\n')
  self.manifest={'phase':'rolled-back','created':[]}
  self.write_manifest()
  self.patches=[patch.object(x,'BROOT',self.broot),patch.object(x,'SYSTEM',self.system),patch.object(x,'secure_dir'),patch.object(x,'apt_installed',return_value=True),patch.object(x,'active',return_value=False),patch.object(x,'get',return_value=''),patch.object(x,'run',return_value=Mock(returncode=0,stdout=b''))]
  for p in self.patches:p.start();self.addCleanup(p.stop)
 def write_manifest(self): (self.b/'manifest.json').write_text(json.dumps(self.manifest))
 def test_valid_retry(self):
  self.assertEqual(x.retry_manifest(),self.b)
  x.run.reset_mock(); x.install_packages(self.b)
  self.assertEqual(len(x.run.call_args_list),2)
  self.assertFalse(any('apt-get' in str(c) for c in x.run.call_args_list))
 def test_no_retry_without_manifest(self):
  (self.broot/'latest').unlink();self.assertIsNone(x.retry_manifest())
 def test_pending_refused(self):
  self.manifest['phase']='prepared';self.write_manifest()
  with self.assertRaisesRegex(RuntimeError,'non conclusa'): x.retry_manifest()
 def test_residual_refused(self):
  path=self.root/'residual';path.touch();self.manifest['created']=[str(path)];self.write_manifest()
  with self.assertRaisesRegex(RuntimeError,'Residui'): x.retry_manifest()
 def test_active_refused(self):
  x.active.return_value=True
  with self.assertRaisesRegex(RuntimeError,'non isolato'): x.retry_manifest()
 def test_modified_refused(self):
  x.run.return_value=Mock(returncode=0,stdout=b'??5?????? c /etc/rspamd/rspamd.conf')
  with self.assertRaisesRegex(RuntimeError,'modificato'): x.retry_manifest()
 def test_later_migration_refused(self):
  self.manifest['db_changed']=True;self.write_manifest()
  with self.assertRaisesRegex(RuntimeError,'oltre il collaudo'): x.retry_manifest()
 def test_missing_package_refused(self):
  x.apt_installed.return_value=False
  with self.assertRaisesRegex(RuntimeError,'non completi'): x.retry_manifest()
 def test_mask_refused(self):
  self.mask.unlink()
  with self.assertRaisesRegex(RuntimeError,'non isolato'): x.retry_manifest()

class ControllerTests(unittest.TestCase):
 def test_forged_forwarded_refused(self):
  with patch.object(x,'controller_status',side_effect=[(401,b''),(403,b''),(200,b'{}'),(200,b'{}')]):
   with self.assertRaisesRegex(RuntimeError,'aggirabile'): x.verify_controller('abc')
 def test_old_unsupported_option_not_in_worker_config(self):
  text=Path(x.__file__).read_text()
  self.assertNotIn('allow_file_and_shm_inputs = false;',text)
  self.assertIn('gtube_patterns = "reject"',text)
  self.assertIn('group={NEWGROUP}',text)
 def test_all_sensitive_headers_blocked(self):
  with tempfile.TemporaryDirectory() as d:
   p=Path(d); (p/'web.json').write_text(json.dumps({'scheme':'http','nets':['192.168.1.0/24'],'hosts':['192.168.1.165:8443'],'port':8443}))
   (p/'lighttpd.conf').write_text('server.port = 8443\n')
   with patch.object(x,'CFG',p):x.configure_native_web()
   raw=(p/'lighttpd.conf').read_text()
   for h in ('File','Path','Shm','Shm-Offset','Shm-Length'):
    self.assertIn('$REQUEST_HEADER["'+h+'"]',raw)
if __name__=='__main__':unittest.main()
