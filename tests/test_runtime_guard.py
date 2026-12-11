import io,json,sys,tempfile,unittest
from pathlib import Path
import runtime_guard as g
import pdf_engine as p
class Guard(unittest.TestCase):
    def test_lock(self):
        with tempfile.TemporaryDirectory() as d:
            with g.instance_lock(d):
                with self.assertRaises(RuntimeError):
                    with g.instance_lock(d): pass
            with g.instance_lock(d): pass
    def test_ipc(self):
        self.assertEqual(g.read_request(io.BytesIO(b'{"command":"ping"}\n')),{'command':'ping'})
        for data in (b'[]\n',b'{"command":1}\n',b'{"command":"ping"}',b'x'*(g.MAX_REQUEST+1)):
            with self.assertRaises(ValueError): g.read_request(io.BytesIO(data))
    def test_ipc_response(self):
        cmd=[sys.executable,'-c','import json; input(); print(json.dumps({"ok":True,"result":42}))']
        self.assertEqual(g.request(cmd,{'command':'ping'},timeout=5),42)
        with self.assertRaises(RuntimeError): g.request([sys.executable,'-c','print("bad")'],{'command':'ping'},timeout=5)
    def test_timeout(self):
        with self.assertRaises(RuntimeError): g.request([sys.executable,'-c','import time; time.sleep(20)'],{'command':'ping'},timeout=.2)
    def test_collisions(self):
        with tempfile.TemporaryDirectory() as d:
            root=Path(d); a=root/'a'; b=root/'b'; out=root/'out'
            for folder in (a,b,out): folder.mkdir()
            x=a/'file.pdf'; y=b/'FILE.pdf'
            x.write_bytes(b'%PDF-a'); y.write_bytes(b'%PDF-b')
            self.assertEqual(len(g.output_plan([x],out)),1)
            for sources in ([x,x],[x,y]):
                with self.assertRaises(ValueError): g.output_plan(sources,out)
            dest=out/'file_firmato.pdf'; dest.write_bytes(b'old')
            with self.assertRaises(FileExistsError): g.output_plan([x],out)
            self.assertEqual(dest.read_bytes(),b'old')
    def test_preflight_invalid(self):
        with tempfile.TemporaryDirectory() as d:
            root=Path(d); source=root/'bad.pdf'; source.write_bytes(b'not pdf')
            req=dict(source=str(source),dest=str(root/'out.pdf'),profile='B-B',sha256='0'*64)
            with self.assertRaises(ValueError): p.validate_document(req)
    def test_safe_errors(self):
        self.assertEqual(g.error_code(ValueError('PIN SECRET')),'ValueError')
        self.assertNotIn('SECRET',g.friendly_error('ValueError'))
if __name__=='__main__': unittest.main()
