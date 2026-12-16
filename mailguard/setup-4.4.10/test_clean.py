#!/usr/bin/env python3
"""Offline setup contract and tamper tests; never installs services."""
import importlib.util,json,pathlib,shutil,tempfile,unittest,zipfile
ROOT=pathlib.Path(__file__).resolve().parents[2]
spec=importlib.util.spec_from_file_location('setup_clean',ROOT/'mailguard/setup-4.4.10/setup_clean.py')
s=importlib.util.module_from_spec(spec);spec.loader.exec_module(s)
class Contract(unittest.TestCase):
    def test_bind(self):
        self.assertEqual(s.network('127.0.0.1',[],8443),('127.0.0.1',['127.0.0.1/32']))
        self.assertEqual(s.network('192.168.10.1',['192.168.10.3/32'],8443)[1][-1],'192.168.10.3/32')
        for b,a,p in [('0.0.0.0',[],8443),('8.8.8.8',['192.168.1.0/24'],8443),('192.168.1.1',[],8443),('192.168.1.1',['0.0.0.0/0'],8443),('127.0.0.1',[],8787),('127.0.0.1',[],11335)]:
            with self.assertRaises((ValueError,RuntimeError)):s.network(b,a,p)
    def test_proxy(self):
        p=s.proxy_config('192.168.1.1',['127.0.0.1/32','192.168.1.2/32'],8443,False)
        self.assertIn('192.168.1.1:8443',p);self.assertNotIn('11334',p);self.assertNotIn('0.0.0.0',p)
        p=s.proxy_config('192.168.1.1',['127.0.0.1/32','192.168.1.2/32'],8443,True)
        for h in ('File','Path','Shm','Shm-Offset','Shm-Length','X-Forwarded-For','X-Real-IP'):self.assertIn('$REQUEST_HEADER["'+h+'"]',p)
    def test_archive(self):
        with tempfile.TemporaryDirectory() as td:
            p=pathlib.Path(td)
            with zipfile.ZipFile('/tmp/mailguard-clean-build/MailGuard_Rspamd_4.4.10_SETUP_COMPLETO.zip') as z:z.extractall(p)
            data,payload=s.verify(p);self.assertEqual(set(payload),{'mailguard.py','mailguard_modules316.zip'})
            extra=p/'extra';extra.write_text('x')
            with self.assertRaises(RuntimeError):s.verify(p)
            extra.unlink()
            f=p/s.PACKAGE;f.write_bytes(f.read_bytes()+b'x')
            with self.assertRaises(RuntimeError):s.verify(p)
if __name__=='__main__':unittest.main(verbosity=2)
