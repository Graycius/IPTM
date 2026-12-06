import datetime,json,os,pathlib,sys,tempfile,unittest
from unittest.mock import patch
sys.path.insert(0,str(pathlib.Path(__file__).resolve().parents[1]/'extensions'))
import portable_backup as m

CIPHER=b'age-encryption.org/v1\n'+b'a'*100
NOW=1765000000
@unittest.skipUnless(os.geteuid()==0,'root required')
class Retention(unittest.TestCase):
    def make(self,p,n,age,content=CIPHER):
        dt=NOW-age*86400
        name='iptm-portable-'+datetime.datetime.fromtimestamp(dt,datetime.timezone.utc).strftime('%Y%m%dT%H%M%SZ')+'-'+format(n,'016x')+'.age'
        path=p/name;path.write_bytes(content);path.chmod(0o600);os.utime(path,(dt,dt));return name
    def scenario(self,p):
        names=[self.make(p,n,n) for n in range(10)];return names
    def test_keep_seven_and_min_age(self):
        with tempfile.TemporaryDirectory() as d:
            p=pathlib.Path(d); names=self.scenario(p); (p/'unrelated.txt').write_text('keep')
            fd=os.open(p,os.O_DIRECTORY)
            try:
                with patch.object(m,'fd_mount',return_value='41'),patch.object(m,'mount_id',return_value='41'):
                    self.assertEqual(m.prune_verified(fd,'nas:/b','41',names[0],CIPHER,7,8,NOW),1)
                    self.assertFalse((p/names[9]).exists());self.assertTrue((p/names[8]).exists())
                    self.assertEqual(m.prune_verified(fd,'nas:/b','41',names[0],CIPHER,7,1,NOW),2)
                    self.assertTrue(all((p/n).exists() for n in names[:7]));self.assertTrue((p/'unrelated.txt').exists())
            finally:os.close(fd)
    def test_refuse_tamper_symlink_mount(self):
        with tempfile.TemporaryDirectory() as d:
            p=pathlib.Path(d); names=self.scenario(p);fd=os.open(p,os.O_DIRECTORY)
            try:
                with patch.object(m,'fd_mount',return_value='41'),patch.object(m,'mount_id',return_value='42'):
                    with self.assertRaises(ValueError):m.prune_verified(fd,'nas:/b','41',names[0],CIPHER,7,1,NOW)
                with patch.object(m,'fd_mount',return_value='41'),patch.object(m,'mount_id',return_value='41'):
                    with self.assertRaises(ValueError):m.prune_verified(fd,'nas:/b','41',names[0],CIPHER+b'x',7,1,NOW)
                    (p/names[9]).unlink();(p/names[9]).symlink_to(p/names[0])
                    with self.assertRaises(OSError):m.prune_verified(fd,'nas:/b','41',names[0],CIPHER,7,1,NOW)
                    self.assertTrue((p/names[8]).exists())
            finally:os.close(fd)
    def test_policy(self):
        d={'recipient':'age1'+'q'*58,'mount_source':'nas:/b','retain_count':7,'min_age_days':30}
        self.assertEqual(m.config(json.dumps(d)),d)
        for k,v in [('retain_count',6),('retain_count',True),('min_age_days',0)]:
            with self.assertRaises(ValueError):m.config(json.dumps(dict(d,**{k:v})))
if __name__=='__main__':unittest.main()
