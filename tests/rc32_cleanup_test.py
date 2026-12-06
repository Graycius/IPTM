import sys, pathlib, tempfile, unittest, types, json, os
from unittest.mock import patch
sys.path.insert(0,str(pathlib.Path(__file__).resolve().parents[1]/'extensions'))
import upgrade_cleanup as c, observation_units as o, postinstall as p
class Cleanup(unittest.TestCase):
 def setUp(self):
  self.tmp=tempfile.TemporaryDirectory();self.addCleanup(self.tmp.cleanup);self.root=pathlib.Path(self.tmp.name)
  for key,val in {'UNIT_DIR':self.root,'STATE':self.root/'state','PENDING':self.root/'pending'}.items():
   x=patch.object(c,key,val);x.start();self.addCleanup(x.stop)
  for key,val in {'pending_network':None,'backup_candidates':[],'disabled_iot_post_script':None}.items():
   x=patch.object(c,key,return_value=val);x.start();self.addCleanup(x.stop)
 def unit(self,name,text='[Unit]\nDescription=Test\n'):
  path=self.root/name;path.write_text(text);path.chmod(0o644);return path
 def test_all_current_names_protected(self):
  units=o.observation_units('/usr/local/lib/iptables-manager/web/releases/6.99.32','/var/lib/iptables-manager');self.assertEqual(set(units),o.OBSERVATION_UNIT_NAMES)
  for n,(_,b) in units.items():self.unit(n,b.decode())
  self.unit('iptm-local-custom.service');(self.root/'iptm-symlink.service').symlink_to('/nonexistent')
  with patch.object(c,'call',side_effect=AssertionError('current must not be queried for retirement')):
   plan=c.plan();self.assertEqual(set(plan['current']),set(units));self.assertEqual(plan['removable'],[]);self.assertEqual({e['unit'] for e in plan['entries'] if e['action']=='preserve'},{'iptm-local-custom.service','iptm-symlink.service'})
   self.assertEqual(c.run(plan['sha256'])['state'],'clean')
   self.assertTrue(all((self.root/n).exists() for n in units))
 def test_no_unknown_retirement(self):
  self.unit('iptm-unknown.service','[Unit]\nDescription=IPTM\n[Service]\nExecStart=/usr/local/sbin/iptm-helper ping\n');self.assertEqual(c.plan()['removable'],[])
 def test_changed_digest_denied(self):
  old=c.plan()['sha256'];self.unit('iptm-local-custom.service');self.assertRaises(c.CleanupError,c.run,old)
 def test_blocker(self):
  c.pending_network.return_value='trial';self.assertEqual(c.run()['state'],'deferred')
 def test_retirement_systemd_proof(self):
  n='qos.service';path=self.unit(n,'[Unit]\nDescription=QoS Adattivo CAKE su bond0\n[Service]\nExecStart=/sbin/tc qdisc replace dev bond0 root cake\n');markers=c.RETIRED_UNITS[n]
  props=f'LoadState=loaded\nFragmentPath={path}\nDropInPaths=\nActiveState=inactive\nSubState=dead\nJob=0\nUnitFileState=disabled\nRequiredBy=\nWantedBy=\nBoundBy=\nTriggeredBy=\nNeedDaemonReload=no\n'
  def fake(*args):return types.SimpleNamespace(returncode=0,stdout={'is-active':'inactive','is-enabled':'disabled','show':props}[args[1]])
  with patch.object(c,'call',side_effect=fake):
   self.assertEqual(c.inspect_unit(n,markers)['action'],'retire')
   for field,replacement in [('DropInPaths=','DropInPaths=/etc/override.conf'),('RequiredBy=','RequiredBy=custom.service'),('Job=0','Job=9'),('UnitFileState=disabled','UnitFileState=static'),('LoadState=loaded','LoadState=not-found')]:
    previous=props;props=props.replace(field,replacement);self.assertEqual(c.inspect_unit(n,markers)['action'],'preserve');props=previous
 def test_historical_report_not_mutated(self):
  c.STATE.mkdir(mode=0o700);f=c.STATE/'last.json';raw=b'{"preserved_reasons":{"iptm-ipfix.service":"non catalogata","iptm-local.service":"unknown"}}';f.write_bytes(raw)
  with patch.object(sys,'argv',['cleanup','report']):
   r=c.main();self.assertEqual(r['current'],['iptm-ipfix.service']);self.assertIn('supportata',r['preserved_reasons']['iptm-ipfix.service']);self.assertEqual(f.read_bytes(),raw)
class Postinstall(unittest.TestCase):
 def test_native_ensure_no_nested_software_lock(self):
  with tempfile.TemporaryDirectory() as d:
   base=pathlib.Path(d);base.chmod(0o700)
   with patch.object(p,'STATE',base/'state'),patch.object(p,'PENDING',base/'pending'),patch.object(p,'ensure_firewall_lock',return_value={'ok':True}),patch.object(p,'cleanup_postcommit',return_value={'ok':True}),patch.object(p,'ensure_notifications',return_value={'ok':True}),patch.object(p,'_ensure_locked',return_value={'ok':True}),patch.object(p,'ensure_retention',return_value={'ok':True}),patch.object(p,'ensure_aggregate_observations',return_value={'ok':True}),patch.object(p,'reconcile_guard_references',return_value={'ok':True}),patch('native_update.cleanup_after_legacy_commit',side_effect=AssertionError('nested lock')):
    self.assertEqual(p.ensure()['release_cleanup']['state'],'managed-by-updater')
 def test_legacy_cleanup_and_warning(self):
  with tempfile.TemporaryDirectory() as d:
   base=pathlib.Path(d);base.chmod(0o700)
   with patch.object(p,'STATE',base/'state'),patch.object(p,'PENDING',base/'pending'),patch.object(p,'ensure_firewall_lock',return_value={'ok':True}),patch.object(p,'cleanup_postcommit',return_value={'ok':True}),patch.object(p,'ensure_notifications',return_value={'ok':True}),patch.object(p,'_ensure_locked',return_value={'ok':True}),patch.object(p,'ensure_retention',return_value={'ok':True}),patch.object(p,'ensure_aggregate_observations',return_value={'ok':False}),patch('native_update.cleanup_after_legacy_commit',return_value={'deleted':[]}) as legacy:
    r=p.ensure(legacy_release_cleanup=True);self.assertEqual(r['release_cleanup'],{'deleted':[]});self.assertEqual(r['state'],'completed-with-warnings');legacy.assert_called_once_with(p.VERSION)
if __name__=='__main__':unittest.main(verbosity=2)
