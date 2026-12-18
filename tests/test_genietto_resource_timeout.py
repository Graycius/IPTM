#!/usr/bin/env python3
"""QA offline: mocked systemd, temporary proc fixtures, pure PHP only."""
import sys, pathlib, tempfile, subprocess, json, importlib, unittest
from unittest.mock import patch
root=pathlib.Path(sys.argv.pop(1)).resolve()
sys.path.insert(0,str(root/'extensions'))
r=importlib.import_module('compat6_readiness')
php=r'''require $argv[1];
function h($v){return htmlspecialchars((string)$v,ENT_QUOTES|ENT_SUBSTITUTE,'UTF-8');}
$x=json_decode(stream_get_contents(STDIN),true,512,JSON_THROW_ON_ERROR);
$l=iptm_genietto_live_dependencies($x['report'],[],'test',$x['now']);
$m=iptm_genietto_system_model([],[],[],[],'test',$x['now']);
$m['local_resource_metrics']=$l['resource_metrics']??null;
echo json_encode(['valid'=>$l['valid'],'metrics'=>$l['resource_metrics']??null,'html'=>iptm_genietto_system_ui($m)],JSON_THROW_ON_ERROR);'''
class Tests(unittest.TestCase):
 def test_timeout_no_fanout(self):
  names=[n for n,_ in r.SERVICES]+['iptm-guard']
  with patch.object(r,'cmd',return_value=(None,'')) as c:
   self.assertEqual(r.services_status(names),dict.fromkeys(names))
  self.assertEqual(c.call_count,1)
 def test_failed_batch_output_not_trusted(self):
  with patch.object(r,'cmd',side_effect=[(1,'active\n'),(3,'inactive')]) as c:
   self.assertEqual(r.services_status(['unbound']),{'unbound':False})
  self.assertEqual(c.call_count,2)
 def report(self,mem):
  with tempfile.TemporaryDirectory() as d:
   p=pathlib.Path(d);(p/'meminfo').write_text(mem);(p/'pressure').mkdir()
   for k,v in [('cpu','some avg10=15.25'),('memory','full avg10=0.1'),('io','full avg10=99.0')]: (p/'pressure'/k).write_text(v+'\n')
   return r.host_resource_report(p)
 def test_valid(self):
  a=self.report('MemTotal: 1024 kB\nMemAvailable: 512 kB\nSwapTotal: 80 kB\nSwapFree: 30 kB\n')
  self.assertEqual((a['available_kib'],a['total_kib'],a['swap_used_kib'],a['cpu_psi'],a['memory_psi'],a['io_psi']),(512,1024,50,15.25,.1,99.0))
 def test_inconsistent(self):
  a=self.report('MemTotal: 100 kB\nMemAvailable: 101 kB\nSwapTotal: 10 kB\nSwapFree: 11 kB\n')
  self.assertIsNone(a['available_kib']);self.assertIsNone(a['swap_used_kib'])
 def test_duplicate(self):
  a=self.report('MemAvailable: 20 kB\nMemAvailable: 30 kB\nMemAvailable: 40 kB\n')
  self.assertIsNone(a['available_kib'])
 def test_long_number(self):
  self.assertIsNone(self.report('MemAvailable: '+'9'*5000+' kB\n')['available_kib'])
 def test_non_ascii(self):
  self.assertIsNone(self.report('MemAvailable: ² kB\n')['available_kib'])
 def test_out_of_bounds(self):
  self.assertIsNone(self.report('MemTotal: 1000000000001 kB\n')['total_kib'])
 def consume(self,resources,now=1003,boot='test'):
  x={'now':now,'report':{'ok':True,'mode':'READ_ONLY','evidence':{'schema':1,'boot_id':boot,'started':1000,'completed':1002,'services':{},'dns_loopback':{},'resources':resources}}}
  p=subprocess.run(['php','-r',php,str(root/'modules/42_policy_review.php')],input=json.dumps(x),text=True,capture_output=True,check=True,timeout=10)
  return json.loads(p.stdout)
 def test_php_valid(self):
  a=self.consume({'available_kib':10,'total_kib':20,'swap_used_kib':0,'cpu_psi':1.5,'memory_psi':0,'io_psi':100,'warnings':['not forwarded']})
  self.assertEqual(len(a['metrics']),6);self.assertEqual(a['metrics']['cpu_psi']['value'],1.5);self.assertNotIn('not forwarded',a['html']);self.assertIn('non costituiscono un benchmark',a['html'])
 def test_php_bad(self):
  a=self.consume({'available_kib':30,'total_kib':20,'swap_used_kib':False,'cpu_psi':'1','memory_psi':-1,'io_psi':101})
  self.assertEqual(list(a['metrics']),['total_kib'])
 def test_php_stale(self):
  for now,boot in [(1063,'test'),(1003,'other')]:
   a=self.consume({'cpu_psi':12},now,boot);self.assertFalse(a['valid']);self.assertEqual(a['metrics'],[])
 def test_php_missing(self):
  a=self.consume(None);self.assertTrue(a['valid']);self.assertEqual(a['metrics'],[])
 def test_producer_consumer(self):
  resources=self.report('MemTotal: 1024 kB\nMemAvailable: 512 kB\n')
  names=[n for n,_ in r.SERVICES]+['iptm-guard']
  with patch.object(r,'services_status',return_value=dict.fromkeys(names,None)),patch.object(r,'host_resource_report',return_value=resources),patch.object(r.shutil,'which',return_value=None),patch.object(r,'ipv6_disabled',return_value=None),patch.object(r,'transactions',return_value=[]),patch.object(r,'boot_identity',return_value='test'),patch.object(r.time,'time',side_effect=[1000,1002]):
   report=r.report()
  self.assertNotIn('warnings',report['evidence']['resources']);self.assertEqual(report['evidence']['resources']['available_kib'],512)
  x={'report':report,'now':1003};p=subprocess.run(['php','-r',php,str(root/'modules/42_policy_review.php')],input=json.dumps(x),text=True,capture_output=True,check=True,timeout=10);a=json.loads(p.stdout);self.assertEqual(a['metrics']['available_kib']['value'],512)
if __name__=='__main__':unittest.main(verbosity=2)
