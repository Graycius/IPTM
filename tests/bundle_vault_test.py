import importlib.util,pathlib,tempfile,types,unittest,os
p=pathlib.Path(__file__).resolve().parents[1]/'tools'/'iptm_bundle_vault.py'
spec=importlib.util.spec_from_file_location('vault',p)
m=importlib.util.module_from_spec(spec);spec.loader.exec_module(m)

class VaultTests(unittest.TestCase):
    def test_encrypt_decrypt(self):
        with tempfile.TemporaryDirectory() as d:
            root=pathlib.Path(d);source=root/'source.json';cipher=root/'cipher.age';out=root/'out.json';key=root/'identity'
            source.write_bytes(b'{"schema":1}');key.write_text('test');key.chmod(0o600)
            def runner(argv,**kw):
                self.assertEqual(argv[0],m.AGE)
                self.assertNotIn('shell',kw)
                return types.SimpleNamespace(stdout=(b'age-encryption.org/v1\n'+kw['input'] if '--encrypt' in argv else kw['input'].split(b'\n',1)[1]))
            m.encrypt(source,cipher,'age1'+'q'*58,runner)
            self.assertEqual(cipher.stat().st_mode&0o777,0o600)
            with self.assertRaises(FileExistsError):m.encrypt(source,cipher,'age1'+'q'*58,runner)
            m.decrypt(cipher,out,key,runner)
            self.assertEqual(source.read_bytes(),out.read_bytes())
            key.chmod(0o644)
            with self.assertRaises(ValueError):m.decrypt(cipher,root/'bad.json',key,runner)
    def test_symlink(self):
        with tempfile.TemporaryDirectory() as d:
            root=pathlib.Path(d);p=root/'link';p.symlink_to('/dev/null')
            with self.assertRaises(OSError):m.read_regular(p,10)
            with self.assertRaises(FileExistsError):m.atomic_new(p,b'abc')
if __name__=='__main__':unittest.main()
