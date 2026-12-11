import hashlib,struct,tempfile,unittest
from pathlib import Path
from unittest.mock import patch
import middleware as m
import pdf_engine as p
class Core(unittest.TestCase):
    def test_digest(self):
        with tempfile.TemporaryDirectory() as d:
            f=Path(d)/'a.pdf'; f.write_bytes(b'%PDF-test'); h=m.sha256(f)
            self.assertEqual(p.source_bytes(f,h),b'%PDF-test')
            f.write_bytes(b'%PDF-change')
            with self.assertRaises(ValueError): p.source_bytes(f,h)
    def test_no_overwrite(self):
        with tempfile.TemporaryDirectory() as d:
            a=Path(d)/'a'; b=Path(d)/'b'; a.write_bytes(b'a'); b.write_bytes(b'b')
            with self.assertRaises(OSError): p.publish(a,b)
            self.assertEqual(b.read_bytes(),b'b'); b.unlink(); p.publish(a,b); self.assertEqual(b.read_bytes(),b'a')
    def test_tsa(self):
        self.assertEqual(p.tsa_url('https://example.org/tsa'),'https://example.org/tsa')
        self.assertEqual(p.tsa_url('http://example.org/tsa'),'http://example.org/tsa')
        for u in ('https://user:pass@example.org','file:///tmp/x','https://','http://example.org:bad','http://example.org/x#f'):
            with self.assertRaises(ValueError): p.tsa_url(u)
    def test_provider_hash(self):
        with tempfile.TemporaryDirectory() as d:
            root=Path(d); f=root/'module.dll'; f.write_bytes(b'dll')
            with patch.object(m,'BASE',root),patch.object(m,'CONFIG',root/'providers.json'),patch.object(m,'pe_bits',return_value=struct.calcsize('P')*8):
                with self.assertRaises(ValueError): m.check_module(f)
                m.approve(f); self.assertEqual(m.check_module(f),str(f.resolve()))
                f.write_bytes(b'modified')
                with self.assertRaises(ValueError): m.check_module(f)
                m.remove(str(f.resolve())); self.assertEqual(m.approved(),[])
    def test_pe(self):
        with tempfile.TemporaryDirectory() as d:
            f=Path(d)/'module.dll'; b=bytearray(128); b[:2]=b'MZ'; struct.pack_into('<I',b,60,64); b[64:68]=b'PE\0\0'
            for machine,bits in ((0x14c,32),(0x8664,64)):
                struct.pack_into('<H',b,68,machine); f.write_bytes(b); self.assertEqual(m.pe_bits(f),bits)
    def test_token_identity(self):
        from types import SimpleNamespace as N
        t=N(slot=N(slot_id=1),serial=b'abc',label='Test',model='Mock'); lib=N(get_tokens=lambda:[t]); ref=m.token_ref(t)
        self.assertIs(m.choose_token(lib,ref),t)
        with self.assertRaises(ValueError): m.choose_token(lib,dict(ref,serial='00'))
    def test_cert_filter(self):
        from cryptography import x509
        from cryptography.hazmat.primitives import hashes,serialization
        from cryptography.hazmat.primitives.asymmetric import rsa
        from datetime import datetime,timezone,timedelta
        from cryptography.x509.oid import NameOID
        key=rsa.generate_private_key(public_exponent=65537,key_size=2048); name=x509.Name([x509.NameAttribute(NameOID.COMMON_NAME,'TEST ONLY')]); now=datetime.now(timezone.utc)
        for commitment in (False,True):
            cert=x509.CertificateBuilder().subject_name(name).issuer_name(name).public_key(key.public_key()).serial_number(x509.random_serial_number()).not_valid_before(now-timedelta(days=1)).not_valid_after(now+timedelta(days=1)).add_extension(x509.KeyUsage(True,commitment,False,False,False,False,False,False,False),critical=True).sign(key,hashes.SHA256())
            self.assertEqual(m.cert_info(cert.public_bytes(serialization.Encoding.DER))['eligible'],commitment)
if __name__=='__main__': unittest.main()
