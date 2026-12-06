import json,os,pathlib,subprocess,sys,tempfile,unittest
sys.path.insert(0,str(pathlib.Path(__file__).resolve().parents[1]/'extensions'))
import portable_backup as m
from unittest.mock import patch
import pwd

class BackupTests(unittest.TestCase):
    def test_mount(self):
        raw='41 22 0:44 / /mnt/iptm-backup rw,relatime - nfs4 nas:/backup rw\n'
        self.assertEqual(m.mount_record(raw,m.MOUNT,'nas:/backup'),'41')
        for s in ('nas:/wrong','/dev/sda'):
            with self.assertRaises(ValueError):m.mount_record(raw,m.MOUNT,s)
        with self.assertRaises(ValueError):m.mount_record(raw.replace('nfs4','ext4'),m.MOUNT,'nas:/backup')
        with self.assertRaises(ValueError):m.mount_record(raw+raw,m.MOUNT,'nas:/backup')
    def test_config(self):
        d={'recipient':'age1'+'q'*58,'mount_source':'nas:/backup'}
        self.assertEqual(m.config(json.dumps(d)),d)
        with self.assertRaises(ValueError):m.config(json.dumps(dict(d,mount_source='nas:/bad\n')))
    @unittest.skipUnless(os.geteuid()==0,'root required for source ownership test')
    def test_snapshot_actual_files(self):
        uid=pwd.getpwnam('www-data').pw_uid
        with tempfile.TemporaryDirectory(dir='/root') as d:
            root=pathlib.Path(d);data=root/'web';data.mkdir(mode=0o700);os.chown(data,uid,-1)
            config=root/'web.json';config.write_text(json.dumps({'DATA_DIR':str(data),'RULES_FILE':str(root/'rules.v4')}));config.chmod(0o644)
            rules=root/'rules.v4';rules.write_text('*filter\n:INPUT DROP [0:0]\nCOMMIT\n');rules.chmod(0o600)
            for name,content in [('settings.json','{"api_token":"x","lan_if":"eth1"}'),('draft6.rules','*filter\n:INPUT DROP [0:0]\nCOMMIT\n'),('request-transaction.lock','')]:
                p=data/name;p.write_text(content);p.chmod(0o600);os.chown(p,uid,-1)
            with patch.object(m,'WEB',config):
                r=json.loads(m.snapshot('6.99.26'))
                self.assertEqual(r['payload']['draft_rules'],rules.read_text())
                self.assertNotIn('api_token',r['payload']['settings'])
                p=data/'configuration-stage.journal';p.write_text('{}')
                with self.assertRaises(ValueError):m.snapshot('6.99.26')
    def test_real_age_and_php(self):
        with tempfile.TemporaryDirectory() as d:
            key=pathlib.Path(d)/'id'
            subprocess.run(['/usr/bin/age-keygen','-o',str(key)],check=True,stdout=subprocess.DEVNULL,stderr=subprocess.DEVNULL)
            recipient=subprocess.check_output(['/usr/bin/age-keygen','-y',str(key)],text=True).strip()
            inp=json.dumps({'version':'6.99.26','settings':{'api_token':'secret','test':'é'},'draft_rules':'*filter\nCOMMIT\n','draft6_rules':''}).encode()
            result=subprocess.check_output(['/usr/bin/php','-n','-r',m.ENCODER],input=inp)
            doc=json.loads(result)
            self.assertNotIn('api_token',doc['payload']['settings'])
            self.assertEqual(doc['payload']['settings']['test'],'é')
            cipher=m.encrypt(result,recipient)
            plain=subprocess.check_output(['/usr/bin/age','--decrypt','--identity',str(key)],input=cipher)
            self.assertEqual(plain,result)
if __name__=='__main__':unittest.main()
