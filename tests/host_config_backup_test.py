import json, os, pathlib, sys, tempfile, unittest, base64
sys.path.insert(0,str(pathlib.Path(__file__).resolve().parents[1]/'extensions'))
import host_config_backup as h

@unittest.skipUnless(os.geteuid()==0,'root fixture ownership')
class Backup(unittest.TestCase):
    def test_build_inspect_and_refusal(self):
        with tempfile.TemporaryDirectory(dir='/root') as tmp:
            root=pathlib.Path(tmp);p=root/h.ALLOWLIST[0];p.parent.mkdir(parents=True);p.write_bytes(b'{"secret":"example"}');p.chmod(0o600)
            q=root/h.ALLOWLIST[1];q.symlink_to(p)
            portable=lambda:json.dumps({'format':'iptm.config.v2','version':'6.99.31'}).encode()
            raw=h.build('6.99.31',root,portable);report=h.inspect(raw)
            self.assertEqual(report['files'][0]['status'],'included');self.assertEqual(report['files'][1]['status'],'refused');self.assertEqual(report['files'][2]['status'],'missing')
            self.assertNotIn('secret',json.dumps(report));self.assertFalse(report['complete_host_image'])
            d=json.loads(raw);d['files'][h.ALLOWLIST[0]]['base64']=base64.b64encode(b'tampered').decode()
            with self.assertRaises(ValueError):h.inspect(json.dumps(d).encode())
            d=json.loads(raw);d['files']['../../outside']=d['files'].pop(h.ALLOWLIST[0])
            with self.assertRaises(ValueError):h.inspect(json.dumps(d).encode())
            d=json.loads(raw);d['files'][h.ALLOWLIST[0]]['mode']=0o666
            with self.assertRaises(ValueError):h.inspect(json.dumps(d).encode())
            def change():p.write_bytes(b'changed');return portable()
            with self.assertRaises(ValueError):h.build('6.99.31',root,change)
    def test_publish_private_no_overwrite(self):
        with tempfile.TemporaryDirectory(dir='/root') as tmp:
            out=pathlib.Path(tmp)/'host';raw=b'age-encryption.org/v1\nfixture'
            a=h.publish(raw,out);b=h.publish(raw,out)
            self.assertNotEqual(a,b);self.assertEqual(a.read_bytes(),raw);self.assertEqual(a.stat().st_mode&0o777,0o600)
            out.chmod(0o755)
            with self.assertRaises(ValueError):h.publish(raw,out)
    def test_invalid_key(self):
        with self.assertRaises(ValueError):h.encrypt(b'example','invalid')
if __name__=='__main__':unittest.main()
