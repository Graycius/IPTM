#!/usr/bin/python3
"""Offline setup tests. No apt, systemd, firewall or actual install writes."""
import importlib.util, pathlib, tempfile, unittest, os, sys, json, stat, hashlib, subprocess
from unittest.mock import patch
P=pathlib.Path
BASE=P(__file__).resolve().parent

def load(name,file):
    s=importlib.util.spec_from_file_location(name,BASE/file);m=importlib.util.module_from_spec(s);s.loader.exec_module(m);return m
if os.name!='posix':
    if __name__=='__main__':
        print('SKIP: installer tests require POSIX')
        sys.exit(0)
    raise unittest.SkipTest('installer tests require POSIX')
I=load('iptm_setup','install.py'); R=load('iptm_rescue','iptm-update-rescue.py')
class Config(unittest.TestCase):
    def test_loopback_default(self):self.assertEqual(I.networks('127.0.0.1',[]),('127.0.0.1',['127.0.0.0/8']))
    def test_lan_requires_acl(self):
        with self.assertRaises(ValueError):I.networks('192.168.1.1',[])
    def test_explicit_lan(self):self.assertEqual(I.networks('192.168.1.1',['192.168.1.10/32'])[1],['127.0.0.0/8','192.168.1.10/32'])
    def test_no_public_or_wildcard(self):
        for b in ['0.0.0.0','8.8.8.8','224.0.0.1','::1']:
            with self.subTest(b=b),self.assertRaises(ValueError):I.networks(b,[])
    def test_no_public_acl(self):
        for n in ['0.0.0.0/0','8.8.8.8/32','192.168.1.5/24','192.168.0.0/15']:
            with self.subTest(n=n),self.assertRaises(ValueError):I.networks('192.168.1.1',[n])
    def test_dedup(self):self.assertEqual(len(I.networks('127.0.0.1',['10.0.0.0/8']*3)[1]),2)
    def test_vhost_acl(self):
        b=I.vhost('192.168.1.1',8080,['127.0.0.0/8','192.168.1.10/32']).decode();self.assertIn('Listen 127.0.0.1:8080',b);self.assertIn('Listen 192.168.1.1:8080',b);self.assertIn('Require ip 127.0.0.0/8 192.168.1.10/32',b);self.assertIn('AllowOverride None',b);self.assertNotIn('Require all granted',b)
    def test_vhost_loopback(self):self.assertEqual(I.vhost('127.0.0.1',8080,['127.0.0.0/8']).count(b'Listen '),1)
    def test_archive(self):
        raw=I.verified_archive();self.assertEqual(hashlib.sha256(raw).hexdigest(),I.SHA)
        with tempfile.TemporaryDirectory() as d:
            nu,data=I.package(raw,P(d));self.assertEqual(len(data),127);self.assertEqual(nu.RUNTIME,I.RUNTIME)
    def test_archive_tamper(self):
        with tempfile.TemporaryDirectory() as d:
            p=P(d);(p/'native.zip').write_bytes(b'wrong')
            with patch.object(I,'BASE',p),self.assertRaises(ValueError):I.verified_archive()
    def test_archive_symlink(self):
        with tempfile.TemporaryDirectory() as d:
            p=P(d);(p/'native.zip').symlink_to(BASE/'native.zip')
            with patch.object(I,'BASE',p),self.assertRaises(OSError):I.verified_archive()
    def test_no_persistence_package(self):self.assertNotIn('iptables-persistent',I.PACKAGES);self.assertNotIn('netfilter-persistent',I.PACKAGES)

@unittest.skipUnless(os.geteuid()==0,'root required for ownership checks')
class Recovery(unittest.TestCase):
    def setUp(self):
        self.tmp=tempfile.TemporaryDirectory(dir='/root');self.addCleanup(self.tmp.cleanup);self.p=P(self.tmp.name)
        self.state=self.p/'state';self.state.mkdir(mode=0o700);self.a=self.p/'helper';self.b=self.p/'iptables-manager.php';self.targets=[self.a,self.b]
        for p,raw,mode in [(self.a,b'old helper',0o755),(self.b,b"APP_VERSION = '6.0.53'",0o644)]:R.write(p,raw,mode,True)
    def stage(self):R.stage(self.state,self.b,self.targets)
    def test_recover(self):
        self.stage();R.write(self.a,b'new helper',0o755);R.write(self.b,b'new loader',0o644);R.finish(self.state,self.targets,True);self.assertEqual(R.read(self.a),(b'old helper',0o755));self.assertEqual(R.read(self.b),(b"APP_VERSION = '6.0.53'",0o644));self.assertFalse((self.state/'pending.json').exists())
    def test_commit(self):
        self.stage();R.write(self.a,b'new helper',0o755);R.finish(self.state,self.targets);self.assertEqual(R.read(self.a)[0],b'new helper');self.assertFalse((self.state/'pending.json').exists())
    def test_no_commit_missing(self):
        self.stage();self.a.unlink()
        with self.assertRaises(OSError):R.finish(self.state,self.targets)
        self.assertTrue((self.state/'pending.json').exists())
    def test_recover_missing(self):self.stage();self.a.unlink();R.finish(self.state,self.targets,True);self.assertEqual(R.read(self.a)[0],b'old helper')
    def test_no_second_stage(self):
        self.stage()
        with self.assertRaises(ValueError):self.stage()
    def test_no_wrong_web(self):
        with self.assertRaises(ValueError):R.stage(self.state,self.a,self.targets)
    def test_tampered_snapshot(self):
        self.stage();R.write(self.a,b'new',0o755);R.write(self.state/'snapshot'/'01.bak',b'corrupt')
        with self.assertRaises(ValueError):R.finish(self.state,self.targets,True)
        self.assertEqual(self.a.read_bytes(),b'new');self.assertTrue((self.state/'pending.json').exists())
    def test_tampered_target(self):
        self.stage();p=self.state/'pending.json';j=json.loads(p.read_bytes());j['files'][0]['target']='/etc/passwd';R.write(p,json.dumps(j).encode())
        with self.assertRaises(ValueError):R.finish(self.state,self.targets,True)
    def test_symlink_target(self):
        self.stage();self.a.unlink();self.a.symlink_to(self.b)
        with self.assertRaises(OSError):R.finish(self.state,self.targets,True)
        self.assertTrue(self.a.is_symlink())
    def test_hardlink_snapshot(self):
        self.stage();os.link(self.state/'snapshot'/'00.bak',self.p/'link')
        with self.assertRaises(ValueError):R.finish(self.state,self.targets,True)
    def test_insecure_directory(self):
        self.state.chmod(0o755)
        with self.assertRaises(ValueError):self.stage()
    def test_mode_preserved(self):self.stage();R.write(self.a,b'new',0o644);R.finish(self.state,self.targets,True);self.assertEqual(stat.S_IMODE(self.a.stat().st_mode),0o755)
    def test_recover_idempotent(self):R.finish(self.state,self.targets,True);self.stage();R.finish(self.state,self.targets,True);R.finish(self.state,self.targets,True)
    def test_v1_compatibility(self):
        self.stage()
        with tempfile.TemporaryDirectory() as d:
            nu,_=I.package(I.verified_archive(),P(d));self.assertEqual(nu.legacy_journal_web(self.state),self.b);self.assertEqual(nu.previous_from_journal(self.b,self.state),'6.0.53')
    def test_no_overwrite(self):
        with self.assertRaises(FileExistsError):R.write(self.a,b'bad',0o755,True)
        self.assertEqual(self.a.read_bytes(),b'old helper')
    def test_duplicate_json(self):
        self.stage();p=self.state/'pending.json';raw=p.read_bytes();R.write(p,raw[:-1]+b',"phase":"pending"}')
        with self.assertRaises(ValueError):R.finish(self.state,self.targets,True)

class RC5010(unittest.TestCase):
    def test_notification_unprivileged(self):
        unit=I.notification_service().decode()
        for item in ('User=www-data','Group=www-data','NoNewPrivileges=true','ProtectSystem=strict','CapabilityBoundingSet=', '7.0.0/extensions/notification_worker.py','ReadWritePaths=/var/lib/iptables-manager'):
            self.assertIn(item,unit)
        self.assertIn('Unit=iptm-notification.service',I.notification_timer().decode())
    def test_manifest_exact_sources(self):
        import zipfile
        with zipfile.ZipFile(BASE/'native.zip') as z:
            self.assertEqual(z.testzip(),None)
            manifest=json.loads(z.read('native-manifest.json'))
            self.assertEqual(manifest['version'],'7.0.0')
            for k,h in manifest['sha256'].items():
                self.assertEqual(hashlib.sha256(((BASE.parent/'sorgenti' if (BASE.parent/'sorgenti').is_dir() else BASE.parents[1])/k).read_bytes()).hexdigest(),h)
                self.assertEqual(z.read(k),((BASE.parent/'sorgenti' if (BASE.parent/'sorgenti').is_dir() else BASE.parents[1])/k).read_bytes())
    @unittest.skipUnless(os.geteuid()==0,'root required')
    def test_insecure_ancestor(self):
        with tempfile.TemporaryDirectory(dir='/root') as d:
            parent=P(d)/'lib';parent.mkdir();os.chown(parent,1000,1000)
            with self.assertRaisesRegex(ValueError,'UID 1000'):I.protected(parent)
            os.chown(parent,0,0);os.chmod(parent,0o775)
            with self.assertRaises(ValueError):I.protected(parent)
            os.chmod(parent,0o755);I.protected(parent)
    @unittest.skipUnless(os.geteuid()==0,'root required')
    def test_symlink_ancestor(self):
        with tempfile.TemporaryDirectory(dir='/root') as d:
            p=P(d);(p/'lib').mkdir();(p/'link').symlink_to(p/'lib')
            with self.assertRaises(ValueError):I.protected(p/'link')
    def test_install_checks_before_apt(self):
        from types import SimpleNamespace
        with patch.object(I,'check_ancestors',side_effect=ValueError('bad path')),patch.object(I,'run') as run:
            with self.assertRaisesRegex(ValueError,'bad path'):I.install(SimpleNamespace(bind='127.0.0.1',allow=[],port=8080),None,None,None)
            run.assert_not_called()

    @unittest.skipUnless(os.geteuid()==0,'root required')
    def test_isolated_install_staging(self):
        from types import SimpleNamespace
        from contextlib import ExitStack
        import pwd
        with tempfile.TemporaryDirectory(dir='/root') as d, tempfile.TemporaryDirectory() as code:
            base=P(d); raw=I.verified_archive(); nu,data=I.package(raw,P(code))
            root=base/'lib'; web=base/'www'; release=root/'web/releases'/I.VERSION
            values={'ROOT':root,'WEB':web,'RELEASE':release,'DATA':base/'data','STATE':base/'recovery','INSTALL':base/'installed','SITE':base/'apache/site.conf','ENABLED':base/'apache/enabled.conf','SUDO':base/'sudo/iptm','RECOVER':root/'iptm-update-rescue.py','UNIT':base/'units/recovery.service','DROP':base/'units/apache2.service.d/iptm-recovery.conf','QUNIT':base/'units/qos.service','GUARD':base/'units/guard.service','NUNIT':base/'units/iptm-notification.service','NTIMER':base/'units/iptm-notification.timer','GENIETTO_UNIT':base/'units/iptm-genietto.service','GENIETTO_TIMER':base/'units/iptm-genietto.timer','CONF':base/'etc/web.json','HCONF':base/'etc/iptm.conf','DDIR':base/'etc/iptm.d','VAR':base/'var','QSTATE':base/'qos','HELPER':base/'sbin/iptm-helper','CREATED':[]}
            values['RUNTIME']={k:(values['HELPER'] if k=='runtime/iptm-helper' else root/v.name) for k,v in I.RUNTIME.items()}
            calls=[]
            def fake_run(args,*a,**kw):
                calls.append([str(x) for x in args]); return SimpleNamespace(returncode=0)
            def fake_out(args,*a,**kw):
                calls.append([str(x) for x in args]); return b'php_module mpm_prefork_module' if args[0]=='apache2ctl' else I.VERSION.encode()
            with ExitStack() as st:
                for name,val in values.items():st.enter_context(patch.object(I,name,val))
                for name in ('check_port','no_existing','check_ancestors','check_data_health','save_rules'):st.enter_context(patch.object(I,name))
                st.enter_context(patch.object(I,'run',side_effect=fake_run)); st.enter_context(patch.object(I,'out',side_effect=fake_out));st.enter_context(patch.object(I.shutil,'which',return_value='/usr/bin/tool'))
                st.enter_context(patch.object(nu,'cli_loader_health'));st.enter_context(patch.object(nu,'check_http_health'))
                I.install(SimpleNamespace(bind='127.0.0.1',allow=[],port=8080,no_apt=True,enable_firewall_boot=False),nu,data,raw)
                self.assertTrue(nu.release_matches(release,data,I.VERSION))
                worker=release/'extensions/notification_worker.py'
                self.assertIn(f" {worker} genietto-check {values['DATA']}\n",values['GENIETTO_UNIT'].read_text())
                self.assertIn(b'def genietto_check(',worker.read_bytes())
                self.assertEqual((web/'iptables-manager.php').read_bytes(),data['loader/iptables-manager.php'])
                self.assertEqual((root/'packages'/f'{I.VERSION}.zip').read_bytes(),raw)
                token=values['DATA']/'setup-token.txt';self.assertEqual(token.stat().st_uid,pwd.getpwnam('www-data').pw_uid);self.assertEqual(stat.S_IMODE(token.stat().st_mode),0o600)
                for d in (values['INSTALL'], values['STATE'], values['VAR'], values['QSTATE'], root/'packages'):
                    self.assertEqual((d.stat().st_uid, stat.S_IMODE(d.stat().st_mode)), (0, 0o700))
                for path,mode in ((root/'packages'/f'{I.VERSION}.zip',0o600),
                                  (values['INSTALL']/'installed.json',0o600),
                                  (values['SUDO'],0o440)):
                    meta=path.stat()
                    self.assertEqual((meta.st_uid,meta.st_gid,stat.S_IMODE(meta.st_mode)), (0,0,mode))
                self.assertEqual(stat.S_IMODE(values['DATA'].stat().st_mode),0o700)
                self.assertEqual(json.loads((values['INSTALL']/'installed.json').read_text())['version'],I.VERSION)
                self.assertTrue(any(c[-1]=='driver-check' for c in calls));self.assertTrue(any(c[-1]=='iptm-notification.timer' and '--now' in c for c in calls));self.assertTrue(any(c[-1]=='iptm-genietto.timer' and '--now' in c for c in calls))
                self.assertFalse(any(c[-1]=='ensure-units' or c[0] in ('apt-get','iptables','iptables-restore','tc') for c in calls))

if __name__=='__main__':unittest.main(verbosity=2)
