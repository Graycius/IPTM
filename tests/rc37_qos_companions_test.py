import sys, pathlib, tempfile, unittest, types, json, os
from unittest.mock import patch
from contextlib import ExitStack
sys.path.insert(0,str(pathlib.Path(__file__).resolve().parents[1]/'extensions'))
import postinstall as p, native_update as n, qos_engine as e, qos_policy as q

class QosStates(unittest.TestCase):
 def setUp(self):
  self.tmp=tempfile.TemporaryDirectory();self.addCleanup(self.tmp.cleanup);self.root=pathlib.Path(self.tmp.name)
  self.stack=ExitStack();self.addCleanup(self.stack.close)
  self.es=self.root/'engine';self.ps=self.root/'policy';self.es.mkdir(mode=0o700);self.ps.mkdir(mode=0o700)
  for key,filename in {'STATE':'active.json','CALIB':'calibration.json','UNSHAPED':'unshaped-calibration.json','ADAPT':'adaptive.json','AUTO_STATE':'auto-calibration.json'}.items():self.stack.enter_context(patch.object(e,key,self.es/filename))
  self.stack.enter_context(patch.object(q,'ACTIVE',self.ps/'active.json'));self.stack.enter_context(patch.object(p,'JOURNAL',self.es/'handoff.json'));self.stack.enter_context(patch.object(p,'guard_is_current',return_value=True));self.stack.enter_context(patch.object(e,'status',return_value={'verified':True}));self.stack.enter_context(patch.object(q,'matches_owned',return_value=True))
  self.data={'state':'confirmed','version':p.VERSION,'interface':'eth0','ifb':e.ifb_name('eth0'),'boot_id':'boot','up_mbit':100,'down_mbit':200,'diffserv':'diffserv4','nat':True,'wash':False,'ack_filter':False,'overhead':0,'timeout':60,'ifindex':2,'ifb_ifindex':3,'mac':'00:11:22:33:44:55','ingress_policy_count':0,'ingress_added':True}
  self.adapt={'enabled':True,'interface':'eth0','ifb':self.data['ifb'],'boot_id':'boot','base_up':100,'base_down':200,'up':99,'down':199,'trial':None,'next_direction':'down'}
 def test_lock_pair(self):
  from command_transport import domain_lock
  with patch.object(e,'BASE',self.es),patch.object(e,'LOCK',self.es/'lock'),patch.object(q,'BASE',self.ps):
   with p.qos_companion_checks() as check:
    self.assertIsNone(check('iptm-qos-adaptive.service'))
    with self.assertRaises(BlockingIOError):
     with domain_lock(self.es/'lock',nonblocking=True):pass
    with self.assertRaises(BlockingIOError):
     with domain_lock(self.ps/'lock',nonblocking=True):pass
   with domain_lock(self.ps/'lock',nonblocking=True):
    with p.qos_companion_checks() as check:self.assertIn('Lock/stato',check('iptm-qos-policy-restore.service'))
   with domain_lock(self.es/'lock',nonblocking=True):pass
 def write(self,path,doc):path.write_text(json.dumps(doc));path.chmod(0o600)
 def stable(self):
  self.write(e.STATE,self.data);self.write(e.ADAPT,self.adapt);self.write(e.AUTO_STATE,{'enabled':True,'version':'6.99.4'});self.write(e.CALIB,{'state':'completed'});self.write(e.UNSHAPED,{'state':'restored'})
  self.write(q.ACTIVE,{'interface':'eth0','rules':[{'protocol':'tcp','port':443,'priority':'normal'}],'chain':'IPTM_QP_12345678','rules_digest':'0'*64,'sha256':'1'*64,'created':1})
 def reason(self):return p.qos_companion_state_reason('iptm-qos-adaptive.service')
 def test_no_state(self):self.assertIsNone(self.reason())
 def test_stable_states(self):
  self.stable();before={x:x.read_bytes() for x in (*self.es.iterdir(),*self.ps.iterdir())}
  self.assertIsNone(self.reason());self.assertEqual(before,{x:x.read_bytes() for x in before})
 def test_pending_trial(self):
  self.stable();self.write(e.ADAPT,dict(self.adapt,trial={'direction':'up'}));self.assertIn('RTT',self.reason())
 def test_failed_recovery(self):
  self.stable();self.write(e.ADAPT,dict(self.adapt,recovery_needed=True));self.assertIn('recupero',self.reason())
 def test_running_calib(self):
  self.stable();self.write(e.CALIB,{'state':'running'});self.assertIn('Calibrazione',self.reason())
 def test_pending_unshaped(self):
  self.stable();self.write(e.UNSHAPED,{'state':'pending'});self.assertIn('shaping',self.reason())
 def test_other_owner(self):
  self.stable();self.write(e.STATE,dict(self.data,version='6.99.4'));self.assertIn('altra release',self.reason())
 def test_unverified_topology(self):
  self.stable();
  with patch.object(e,'status',return_value={'verified':False}):self.assertIn('CAKE/IFB',self.reason())
 def test_unverified_policy(self):
  self.stable();
  with patch.object(q,'matches_owned',return_value=False):self.assertIn('DSCP',self.reason())
 def test_symlink_state(self):
  self.stable();e.ADAPT.unlink();e.ADAPT.symlink_to(e.AUTO_STATE);self.assertIn('non verificabile',self.reason())
 def test_guard_not_current(self):
  with patch.object(p,'guard_is_current',return_value=False):self.assertIn('Watchdog',self.reason())
 def test_handoff_journal(self):
  self.write(p.JOURNAL,{});self.assertIn('Handoff',self.reason())
 def test_bad_rate(self):
  self.stable();self.write(e.ADAPT,dict(self.adapt,up=101));self.assertIn('Limiti',self.reason())

class Migration(unittest.TestCase):
 def setUp(self):
  self.tmp=tempfile.TemporaryDirectory();self.addCleanup(self.tmp.cleanup);self.root=pathlib.Path(self.tmp.name)
  self.base=self.root/'web/releases';self.units=self.root/'units';self.states=self.root/'states';self.backup=self.root/'backup'
  for d in (self.units,self.states,self.backup):d.mkdir(mode=0o700)
  self.names=sorted(n.QOS_COMPANION_NAMES);self.old={x:('6.99.30' if 'policy' in x else '6.99.4') for x in self.names}
  for name in self.names:
   for ver in (self.old[name],p.VERSION):
    f=self.base/ver/'extensions'/n.GUARD_MIGRATIONS[name][0];f.parent.mkdir(parents=True,exist_ok=True);f.write_text('pass\n')
   (self.units/name).write_bytes(self.template(name,self.old[name]))
   f=self.states/n.GUARD_MIGRATIONS[name][-1];f.parent.mkdir(parents=True,exist_ok=True);f.write_text('{}');f.chmod(0o600)
  self.commands=[];self.fail=False;self.active=False;self.dropin=False;self.reason=None;self.calls=0
  self.mock=patch.object(n,'verified_retired_tree',return_value=True);self.mock.start();self.addCleanup(self.mock.stop)
 def template(self,name,ver):return n.guard_unit_bytes(name,self.base/ver/'extensions'/n.GUARD_MIGRATIONS[name][0])
 def run_fake(self,args,**kw):
  self.commands.append(args)
  if args[1]=='daemon-reload':
   if self.fail:self.fail=False;return types.SimpleNamespace(returncode=1,stdout='')
   return types.SimpleNamespace(returncode=0,stdout='')
  name=args[2];path=self.units/name;start=next(x for x in path.read_text().splitlines() if x.startswith('ExecStart='))
  props=f'ActiveState={"active" if self.active else "inactive"}\nSubState={"running" if self.active else "dead"}\nJob=0\nFragmentPath={path}\nDropInPaths={"/tmp/custom.conf" if self.dropin else ""}\nNeedDaemonReload=no\n{start}\n'
  return types.SimpleNamespace(returncode=0,stdout=props)
 def opts(self):return dict(base=self.base,unit_dir=self.units,state_root=self.states,run=self.run_fake)
 def gate(self,name):self.calls+=1;return self.reason
 def migrate(self,name):
  opts=dict(self.opts(),only=name,qos_state_check=self.gate);plan=n.guard_migration_plan(p.VERSION,**opts);return n.migrate_guard_units(p.VERSION,plan['sha256'],backup_dir=self.backup,**opts)
 def test_policy_install_and_exact_legacy_migration(self):
     name = q.UNIT.name
     path = self.units / name
     ordering = b"After=network-online.target netfilter-persistent.service iptm-guard.service\n"
     legacy = self.template(name, self.old[name]).replace(
         ordering, b"After=network-online.target\n"
     )
     path.write_bytes(legacy)
     with (
         patch.object(p, "ROOT", self.root),
         patch.object(p, "UNIT", self.units / "watchdog.service"),
         patch.object(p, "call", lambda *args, **kw: self.run_fake(args, **kw)),
     ):
         self.assertEqual(p.companion_changes(self.old[name]), {str(path): legacy})
     result = self.migrate(name)
     self.assertEqual(result["migrated"], [name], result)
     expected = path.read_bytes()
     self.assertIn(ordering, expected)
     self.assertEqual((pathlib.Path(result["backup"]) / name).read_bytes(), legacy)
     path.unlink()
     script = self.base / p.VERSION / "extensions/qos_policy.py"
     with (
         patch.object(q, "UNIT", path),
         patch.object(q, "SCRIPT", str(script)),
         patch.object(
             q, "cmd", return_value=types.SimpleNamespace(stdout="enabled")
         ),
     ):
         q.install_boot_service()
     self.assertEqual(path.read_bytes(), expected)

 def test_legacy_policy_custom_directive_is_preserved(self):
     name = q.UNIT.name
     path = self.units / name
     raw = (
         path.read_bytes().replace(
             b" netfilter-persistent.service iptm-guard.service\n", b"\n"
         )
         + b"RequiredBy=custom.target\n"
     )
     path.write_bytes(raw)
     self.assertEqual(self.migrate(name)["migrated"], [])
     self.assertEqual(path.read_bytes(), raw)

 def test_default_preserves_state(self):
  plan=n.guard_migration_plan(p.VERSION,**self.opts());self.assertTrue(all(not row['allowed'] for row in plan['rows']));self.assertTrue(all('postinstall' in row['reason'] for row in plan['rows']))
 def test_three_mixed_versions(self):
  before={x:x.read_bytes() for x in self.states.rglob('*.json')}
  for name in self.names:
   result=self.migrate(name);self.assertEqual(result['migrated'],[name],result);self.assertEqual((self.units/name).read_bytes(),self.template(name,p.VERSION));self.assertEqual((pathlib.Path(result['backup'])/name).read_bytes(),self.template(name,self.old[name]))
  self.assertEqual(before,{x:x.read_bytes() for x in before});self.assertTrue(all(x[1] in ('show','daemon-reload') for x in self.commands));self.assertGreaterEqual(self.calls,9)
 def test_rollback(self):
  name=self.names[0];self.fail=True;r=self.migrate(name);self.assertTrue(r['errors']);self.assertEqual((self.units/name).read_bytes(),self.template(name,self.old[name]))
 def test_active(self):
  self.active=True;r=self.migrate(self.names[0]);self.assertEqual(r['migrated'],[]);self.assertIn('ActiveState',r['deferred'][0]['reason'])
 def test_dropin(self):
  self.dropin=True;r=self.migrate(self.names[0]);self.assertEqual(r['migrated'],[]);self.assertIn('DropInPaths',r['deferred'][0]['reason'])
 def test_pending(self):
  self.reason='prova pendente';r=self.migrate(self.names[0]);self.assertEqual(r['migrated'],[]);self.assertEqual(r['deferred'][0]['reason'],self.reason)
 def test_custom(self):
  name=self.names[0];path=self.units/name;path.write_bytes(path.read_bytes()+b'ExecStartPost=/bin/true\n');r=self.migrate(name);self.assertEqual(r['migrated'],[]);self.assertIn('diverso',r['deferred'][0]['reason'])
 def test_state_changes_mid_publication(self):
  name=self.names[0];opts=dict(self.opts(),only=name,qos_state_check=lambda _: 'prova apparsa' if (self.units/name).read_bytes()==self.template(name,p.VERSION) else None);plan=n.guard_migration_plan(p.VERSION,**opts);r=n.migrate_guard_units(p.VERSION,plan['sha256'],backup_dir=self.backup,**opts);self.assertTrue(r['errors']);self.assertEqual((self.units/name).read_bytes(),self.template(name,self.old[name]))
if __name__=='__main__':unittest.main(verbosity=2)
