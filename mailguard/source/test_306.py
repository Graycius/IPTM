import unittest, tempfile, subprocess, contextlib, io
from pathlib import Path
from unittest.mock import patch
import mailguard as m
import upgrade306 as u
from test_284 import RAW
import test_300

class Antivirus306(unittest.TestCase):
 def test_no_implicit_engine(self):
  with patch.object(m,'AV_MODE',Path('/nonexistent/av')),patch.object(m,'clamav_socket') as sock,patch.object(m,'clamscan_local') as cli:
   self.assertEqual(m.clamav_local(RAW),'disabled');self.assertFalse(m.clamav_present());self.assertIn('Disattivato',m.av_health());sock.assert_not_called();cli.assert_not_called()
 def test_separate_modes(self):
  with patch.object(m,'av_mode',return_value='light'),patch.object(m,'clamav_socket') as sock,patch.object(m,'clamscan_local',return_value='clean') as cli:
   self.assertTrue(m.clamav_present());self.assertEqual(m.clamav_local(RAW),'clean');sock.assert_not_called();cli.assert_called_once_with(RAW)
  with patch.object(m,'av_mode',return_value='daemon'),patch.object(m,'clamav_socket',side_effect=FileNotFoundError),patch.object(m,'clamscan_local') as cli:
   self.assertTrue(m.clamav_present());self.assertEqual(m.clamav_local(RAW),'error');cli.assert_not_called()
 def test_installer_defaults_no_apt(self):
  opts=u.component_options([]);self.assertEqual(u.selected_av_mode(opts),'off')
  for args,mode in [(['--av-off'],'off'),(['--av-disable-light'],'off'),(['--av-light'],'light'),(['--av-daemon'],'daemon')]:self.assertEqual(u.selected_av_mode(u.component_options(args)),mode)
  with patch.object(u,'package_installed',return_value=True),patch.object(u.subprocess,'run') as run,patch.object(u,'sc') as sc,contextlib.redirect_stdout(io.StringIO()):
   u.install_components(opts);run.assert_not_called();sc.assert_not_called()
 def test_marker_permissions(self):
  import os
  if os.geteuid()!=0: self.skipTest('root marker requires UID 0')
  with tempfile.TemporaryDirectory() as d:
   marker=Path(d)/'av'; marker.write_bytes(b'daemon\n');marker.chmod(0o644)
   with patch.object(m,'AV_MODE',marker):
    self.assertEqual(m.av_mode(),'daemon');marker.chmod(0o666);self.assertEqual(m.av_mode(),'off');marker.chmod(0o644);marker.write_bytes(b'unknown\n');self.assertEqual(m.av_mode(),'off');marker.unlink();self.assertEqual(m.av_mode(),'off')
class Policy306(unittest.TestCase):
 setUp=test_300.Professional.setUp
 account=test_300.Professional.account
 cfg=test_300.Professional.cfg
 def test_required_av_never_clean_when_off(self):
  details={'engine':'rspamd','signals':[],'symbols':[],'antivirus':'disabled'}
  self.assertFalse(m.policy_decision(self.account(),100,details,dict(self.cfg(),require_av=True))[0])
