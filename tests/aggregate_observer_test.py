import importlib.util
import pathlib
import tempfile
import unittest

p=pathlib.Path(__file__).resolve().parents[1]/'extensions'/'aggregate_observer.py'
spec=importlib.util.spec_from_file_location('aggregate_observer',p)
m=importlib.util.module_from_spec(spec);spec.loader.exec_module(m)

def sample(at):
    return {'at':at,'boot':'12345678-1234-1234-1234-123456789abc','ct':2,'max':10,'interfaces':{'eth0':[20,30]}}

class Observations(unittest.TestCase):
    def test_netdev(self):
        raw='a\nb\neth0: '+' '.join(str(x) for x in range(16))+'\n'
        self.assertEqual(m.parse_netdev(raw),{'eth0':[0,8]})
        with self.assertRaises(ValueError):m.parse_netdev(raw+raw.splitlines()[-1])
    def test_prune(self):
        h=[sample(1000+i*300) for i in range(288)]
        self.assertEqual(len(m.update(h,sample(1000+288*300))),288)
        self.assertEqual(m.update(h,sample(1000+287*300+30)),h)
        self.assertEqual(m.update(h,sample(200000)),[sample(200000)])
    def test_invalid(self):
        with self.assertRaises(ValueError):m.update([sample(1000),sample(1000)],sample(1500))
        with self.assertRaises(ValueError):m.update([],dict(sample(1000),ct=True))
    def test_state(self):
        with tempfile.TemporaryDirectory() as d:
            self.assertTrue(m.persist(d,sample(1000)))
            self.assertFalse(m.persist(d,sample(1020)))
            self.assertTrue(m.persist(d,sample(1300)))
            p=pathlib.Path(d)/m.NAME
            self.assertEqual(p.stat().st_mode&0o777,0o600)
            p.unlink();p.symlink_to('/dev/null')
            with self.assertRaises(OSError):m.persist(d,sample(1600))
if __name__=='__main__':unittest.main()
