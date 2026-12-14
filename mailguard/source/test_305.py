import unittest, subprocess, io, contextlib
from unittest.mock import patch
import upgrade305 as u
import mailguard as m
class Resource305(unittest.TestCase):
 def test_no_local_hardware_gating(self):
  with patch.object(m,'available_kib',return_value=0):
   self.assertTrue(m.memory_available());self.assertNotIn('CLAMSCAN_MIN_KIB',vars(m))
 def test_resource_scope(self):
  self.assertEqual(set(u.c.UNITS),{'iptm-rspamd-redis.service','iptm-rspamd.service','iptm-mailguard.service','iptm-mailguard-web.service'})
  for v in (b'CPUQuota=\n',b'MemoryMax=infinity\n',b'MemoryHigh=infinity\n',b'MemorySwapMax=infinity\n',b'CPUAffinity=\n',b'AllowedCPUs=\n'):
   self.assertIn(v,u.RESOURCE_DROPIN)
  for v in (b'NoNewPrivileges',b'TasksMax',b'ProtectSystem',b'CapabilityBoundingSet'):
   self.assertNotIn(v,u.RESOURCE_DROPIN)
 def test_report_inherited_caps(self):
  r=subprocess.CompletedProcess([],0,'CPUQuotaPerSecUSec=infinity\nMemoryMax=infinity\nEffectiveMemoryMax=12345\n')
  with patch.object(u,'sc',return_value=r),contextlib.redirect_stdout(io.StringIO()) as out:u.resource_report('iptm-mailguard.service')
  self.assertIn('EffectiveMemoryMax=12345; verificare',out.getvalue())
 def test_version_base(self):
  self.assertGreaterEqual(tuple(map(int,m.VERSION.split('.'))),(3,0,6)); self.assertEqual(u.BASES['34e82b07263a7a2e6a18043d5c9f388495569dd7e0ec29831773eb98eb83cec5'],'3.0.4')
