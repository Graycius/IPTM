import sys,pathlib,tempfile,unittest,types,os,json,hashlib
from unittest.mock import patch
sys.path.insert(0,str(pathlib.Path(__file__).resolve().parents[1]/'extensions'))
import upgrade_cleanup as c, native_update as n, postinstall as p
NAMES='''iptm-aggregate.service iptm-aggregate.timer iptm-antidpi-persist.service iptm-dns-boot-recover.service iptm-flow-interop.service iptm-guard.service iptm-ipfix-export.service iptm-ipfix.service iptm-ipset.service iptm-notification.service iptm-notification.timer iptm-observer-recovery.service iptm-observer-recovery.timer iptm-portable-backup.service iptm-portable-backup.timer iptm-qos-adaptive.service iptm-qos-adaptive.timer iptm-qos-auto-calibration.service iptm-qos-auto-calibration.timer iptm-qos-policy-restore.service iptm-qos-watchdog.service iptm-retention.service iptm-retention.timer iptm-rule-counter.service iptm-rule-counter.timer iptm-update-recover.service iptm-wanfo.service iptm-wanfo.timer iptm-devices.service iptm-devices.timer iptm-fqdn.service iptm-fqdn.timer iptm-lists.service iptm-lists.timer iptm-watch.service iptm-watch.timer'''.split()
class Units(unittest.TestCase):
 def setUp(self):
  self.tmp=tempfile.TemporaryDirectory();self.addCleanup(self.tmp.cleanup);self.base=pathlib.Path(self.tmp.name)
  self.units=self.base/'units';self.units.mkdir()
  self.state=self.base/'state'
  for key,val in {'UNIT_DIR':self.units,'STATE':self.state,'PENDING':self.base/'pending'}.items():
   x=patch.object(c,key,val);x.start();self.addCleanup(x.stop)
  for key,val in {'pending_network':None,'backup_candidates':[],'disabled_iot_post_script':None}.items():
   x=patch.object(c,key,return_value=val);x.start();self.addCleanup(x.stop)
 def unit(self,name,text):
  path=self.units/name;path.write_text(text);return path
 def test_all_36(self):
  for name in NAMES:self.unit(name,'[Unit]\nDescription=Test\n')
  with patch.object(c,'call',side_effect=AssertionError('supported cannot retire')):
   plan=c.plan();self.assertEqual(len(plan['current']),36);self.assertEqual(set(plan['current']),set(NAMES));self.assertEqual(plan['removable'],[])
   self.assertTrue(all('role' in e and e['action']=='current' for e in plan['entries']))
   result=c.run(plan['sha256']);self.assertEqual(result['state'],'clean');self.assertEqual(len(result['preserved']),36)
  self.assertEqual(len(list(self.units.iterdir())),36)
 def test_helper_commands_exist(self):
  text=(pathlib.Path(__file__).resolve().parents[1]/'runtime/iptm-helper').read_text()
  for stem,command in zip(('iptm-devices','iptm-fqdn','iptm-lists','iptm-watch'),('devices-scan','fqdn-update','lists-update','watch')):
   self.assertIn(command+')',text);self.assertIn(command,c.unit_role(stem+'.service'));self.assertIn(stem+'.timer',c.CURRENT_UNITS)
 def test_real_archival_in_fixture(self):
  name='qos.service';path=self.unit(name,'[Unit]\nDescription=QoS Adattivo CAKE su bond0\n[Service]\nExecStart=/sbin/tc qdisc replace dev bond0 root cake\n');raw=path.read_bytes()
  props=f'LoadState=loaded\nFragmentPath={path}\nDropInPaths=\nActiveState=inactive\nSubState=dead\nJob=0\nUnitFileState=disabled\nRequiredBy=\nWantedBy=\nBoundBy=\nTriggeredBy=\nNeedDaemonReload=no\n'
  def fake(*args):return types.SimpleNamespace(returncode=0,stdout={'is-active':'inactive','is-enabled':'disabled','show':props,'daemon-reload':''}[args[1]])
  with patch.object(c,'call',side_effect=fake):
   plan=c.plan();self.assertEqual(plan['removable'],[name]);report=c.run(plan['sha256']);self.assertEqual(report['retired'],[name]);self.assertFalse(path.exists());self.assertEqual((pathlib.Path(report['snapshot'])/name).read_bytes(),raw)
 def test_custom_legacy_preserved(self):
  for raw in ('[Unit]\nDescription=QoS Adattivo CAKE su bond0\n[Service]\n# /sbin/tc qdisc replace dev bond0 root cake\nExecStart=/bin/true\n','[Unit]\nDescription=QoS Adattivo CAKE su bond0\n[Service]\nExecStart=/sbin/tc qdisc replace dev bond0 root cake\nExecStop=/bin/true\n'):
   self.unit('qos.service',raw);self.assertEqual(c.plan()['removable'],[])
 def test_alias_and_dropin(self):
  self.unit('qos.service','test');(self.units/'alias.service').symlink_to(self.units/'qos.service');self.assertTrue(c.externally_referenced_unit('qos.service'));(self.units/'alias.service').unlink();(self.units/'qos.service.d').mkdir();self.assertTrue(c.externally_referenced_unit('qos.service'))
 def test_historical_real_warning_preserved(self):
  self.state.mkdir(mode=0o700);(self.state/'last.json').write_text(json.dumps({'preserved_reasons':{'iptm-watch.service':'unità IPTM non catalogata: verifica manuale necessaria','iptm-fqdn.service':'Nome supportato: file non verificato, conservato'}}))
  with patch.object(sys,'argv',['cleanup','report']):r=c.main()
  self.assertIn('supportata',r['preserved_reasons']['iptm-watch.service']);self.assertIn('file non verificato',r['preserved_reasons']['iptm-fqdn.service'])
class Migration(unittest.TestCase):
 def test_postcommit_calls_only_eligible_plan(self):
  with tempfile.TemporaryFile() as lock:
   with patch.object(n,'preflight_network_transactions'),patch.object(n.shared_transport(),'acquire_domain_lock',return_value=os.dup(lock.fileno())),patch.object(n,'guard_migration_plan',return_value={'rows':[{'unit':'iptm-dns-boot-recover.service','allowed':True,'from':'6.99.4'}],'sha256':'a'*64}),patch.object(n,'migrate_guard_units',return_value={'migrated':['iptm-dns-boot-recover.service'],'errors':[],'deferred':[]}) as migrate:
    report=p.reconcile_guard_references();self.assertTrue(report['ok']);self.assertEqual(report['migrated'],['iptm-dns-boot-recover.service']);migrate.assert_called_once_with(p.VERSION,'a'*64)
 def test_pending_blocks(self):
  with patch.object(n,'preflight_network_transactions',side_effect=n.UpdateError('trial')),patch.object(n,'guard_migration_plan',side_effect=AssertionError('must not inspect')):
   self.assertFalse(p.reconcile_guard_references()['ok'])
 def test_guard_real_file_migration_and_rollback(self):
  with tempfile.TemporaryDirectory() as d:
   root=pathlib.Path(d);base=root/'web/releases';old=base/'6.99.4';current=base/p.VERSION;units=root/'units';states=root/'state';backup=root/'backup';units.mkdir();states.mkdir();backup.mkdir(mode=0o700)
   name='iptm-dns-boot-recover.service';spec=n.GUARD_MIGRATIONS[name];mod,op,desc,order,install,state=spec
   for rel in (old,current):
    (rel/'extensions').mkdir(parents=True);(rel/'extensions'/mod).write_text('pass\n')
   path=units/name
   def expected(rel):return n.GUARD_TEMPLATE.format(description=desc,ordering=order,script=str(rel/'extensions'/mod),operation=op,install=install).encode()
   path.write_bytes(expected(old))
   def run(args,**kw):
    if args[1]=='daemon-reload':return types.SimpleNamespace(returncode=0,stdout='')
    execstart=str((current if path.read_bytes()==expected(current) else old)/'extensions'/mod)
    props=f'ActiveState=inactive\nSubState=dead\nJob=0\nFragmentPath={path}\nDropInPaths=\nNeedDaemonReload=no\nExecStart={execstart}\n'
    return types.SimpleNamespace(returncode=0,stdout=props)
   opts=dict(base=base,unit_dir=units,state_root=states,run=run)
   with patch.object(n,'verified_retired_tree',return_value=True):
    plan=n.guard_migration_plan(p.VERSION,**opts);self.assertTrue(plan['rows'][0]['allowed']);result=n.migrate_guard_units(p.VERSION,plan['sha256'],backup_dir=backup,**opts);self.assertEqual(result['migrated'],[name]);self.assertEqual(path.read_bytes(),expected(current));self.assertEqual((pathlib.Path(result['backup'])/name).read_bytes(),expected(old))
    path.write_bytes(expected(old));plan=n.guard_migration_plan(p.VERSION,**opts)
    def fail_reload(args,**kw):
     if args[1]=='daemon-reload' and path.read_bytes()==expected(current):return types.SimpleNamespace(returncode=1,stdout='')
     return run(args,**kw)
    opts['run']=fail_reload;result=n.migrate_guard_units(p.VERSION,plan['sha256'],backup_dir=backup,**opts);self.assertTrue(result['errors']);self.assertEqual(path.read_bytes(),expected(old))
if __name__=='__main__':unittest.main(verbosity=2)
