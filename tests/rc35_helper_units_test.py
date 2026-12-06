import sys, pathlib, tempfile, unittest, types, subprocess
sys.path.insert(0,str(pathlib.Path(__file__).resolve().parents[1]/'extensions'))
import observation_units as u
from unittest.mock import patch
class Tests(unittest.TestCase):
 def setUp(self):
  self.tmp=tempfile.TemporaryDirectory();self.addCleanup(self.tmp.cleanup);self.d=pathlib.Path(self.tmp.name);self.cmds=[];self.fail=False;self.overrides={}
 def run_fake(self,args,**kw):
  self.cmds.append(args)
  if args[1]=='daemon-reload':
   if self.fail:self.fail=False;return types.SimpleNamespace(returncode=1,stdout='')
   return types.SimpleNamespace(returncode=0,stdout='')
  assert args[1]=='show',args
  name=args[2];p=self.d/name;stem,suffix=name.rsplit('.',1)
  data={'LoadState':'loaded' if p.exists() else 'not-found','FragmentPath':str(p) if p.exists() else '', 'DropInPaths':'','NeedDaemonReload':'no','ActiveState':'inactive','Job':'0','UnitFileState':('static' if suffix=='service' else 'disabled') if p.exists() else ''}
  if suffix=='timer':data['Unit']=stem+'.service'
  else:data['ExecStart']='{ path=/usr/local/sbin/iptm-helper ; argv[]=/usr/local/sbin/iptm-helper '+u.HELPER_JOBS[stem][0]+' ; }'
  data.update(self.overrides.get(name,{}))
  return types.SimpleNamespace(returncode=0,stdout='\n'.join(f'{k}={v}' for k,v in data.items()))
 def go(self,block=lambda:None):return u.reconcile_helper_jobs(unit_dir=self.d,run=self.run_fake,blocker=block)
 def existing(self):
  for n,b in u.helper_job_units().items():(self.d/n).write_bytes(b)
 def test_create_and_adopt(self):
  r=self.go();self.assertTrue(r['ok'],r);self.assertEqual(len(r['installed_disabled']),8);self.assertEqual(set(x.name for x in self.d.iterdir()),u.HELPER_JOB_NAMES)
  r=self.go();self.assertEqual(len(r['adopted']),8);self.assertEqual(r['installed_disabled'],[])
  self.assertTrue(all(c[1] in ('show','daemon-reload') for c in self.cmds))
 def test_keep_existing_schedule(self):
  self.existing();p=self.d/'iptm-lists.timer';p.write_bytes(p.read_bytes().replace(b'1d',b'2h'));before={p.name:p.read_bytes() for p in self.d.iterdir()};r=self.go();self.assertEqual(len(r['adopted']),8);self.assertEqual(before,{p.name:p.read_bytes() for p in self.d.iterdir()});self.assertTrue(all(c[1]=='show' for c in self.cmds))
 def test_dropin(self):
  self.existing();self.overrides['iptm-fqdn.service']={'DropInPaths':'/etc/systemd/system/iptm-fqdn.service.d/custom.conf'};r=self.go();self.assertEqual(len(r['adopted']),6);self.assertEqual(r['state'],'deferred')
 def test_bad_command(self):
  self.existing();p=self.d/'iptm-watch.service';raw=p.read_bytes()+b'ExecStartPost=/bin/true\n';p.write_bytes(raw);r=self.go();self.assertEqual(r['state'],'deferred');self.assertEqual(p.read_bytes(),raw)
 def test_partial_pair(self):
  (self.d/'iptm-devices.timer').write_bytes(u.helper_job_units()['iptm-devices.timer']);r=self.go();self.assertFalse((self.d/'iptm-devices.service').exists());self.assertEqual(len(r['installed_disabled']),6)
 def test_mask(self):
  (self.d/'iptm-fqdn.service').symlink_to('/dev/null');r=self.go();self.assertEqual(r['state'],'deferred');self.assertTrue((self.d/'iptm-fqdn.service').is_symlink())
 def test_rollback(self):
  self.fail=True;r=self.go();self.assertFalse(r['ok']);self.assertFalse((self.d/'iptm-devices.service').exists());self.assertFalse((self.d/'iptm-devices.timer').exists());self.assertEqual(len(r['installed_disabled']),6)
 def test_pending(self):
  r=self.go(lambda:'trial');self.assertEqual(r['state'],'deferred');self.assertEqual(self.cmds,[]);self.assertEqual(list(self.d.iterdir()),[])
 def test_actual_argv(self):
  self.existing();self.overrides['iptm-devices.service']={'ExecStart':'{ path=/bin/bash ; argv[]=/bin/bash /usr/local/sbin/iptm-helper devices-scan extra ; }'};r=self.go();self.assertEqual(len(r['adopted']),6)
 def test_vendor(self):
  self.overrides['iptm-lists.service']={'LoadState':'loaded','FragmentPath':'/usr/lib/systemd/system/iptm-lists.service'};r=self.go();self.assertFalse((self.d/'iptm-lists.timer').exists());self.assertEqual(r['state'],'deferred')
 def test_timeout(self):
  def no(*a,**k):raise subprocess.TimeoutExpired('systemctl',8)
  r=u.reconcile_helper_jobs(unit_dir=self.d,run=no,blocker=lambda:None);self.assertEqual(r['state'],'deferred');self.assertEqual(list(self.d.iterdir()),[])

class CompanionTests(unittest.TestCase):
 def test_exact_templates(self):
  import native_update as n
  for name in n.QOS_COMPANION_NAMES:
   spec=n.GUARD_MIGRATIONS[name];raw=n.guard_unit_bytes(name,'/tmp/test/'+spec[0]);self.assertIn(b'NoNewPrivileges=true\n[Install]',raw);self.assertIn(spec[1].encode(),raw)
   paths=n.guard_state_paths(name,pathlib.Path('/var/lib'));self.assertIn(pathlib.Path('/var/lib/iptm-qos-engine/active.json'),paths)
 def test_legacy_wan_status(self):
  import postinstall as p
  def fake(*args,**kw):return types.SimpleNamespace(returncode=0,stdout='LoadState=loaded\nActiveState=active\nUnitFileState=enabled\nJob=0\n')
  with patch.object(p,'call',side_effect=fake):self.assertEqual(p.inspect_legacy_wan()['state'],'transition-required')
  with patch.object(p,'call',return_value=types.SimpleNamespace(returncode=1,stdout='')):self.assertEqual(p.inspect_legacy_wan()['state'],'unverified')

if __name__=='__main__':unittest.main(verbosity=2)
