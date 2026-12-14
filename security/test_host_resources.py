#!/usr/bin/env python3
"""Offline resource reporting with controlled procfs fixtures."""
import ast, pathlib, tempfile, unittest
P=pathlib.Path
ROOT=P(__file__).resolve().parents[1]
tree=ast.parse((ROOT/'extensions/compat6_readiness.py').read_text())
node=next(n for n in tree.body if isinstance(n,ast.FunctionDef) and n.name=='host_resource_report')
ns={'pathlib':pathlib}
exec(compile(ast.Module(body=[node],type_ignores=[]),'resource_report','exec'),ns)
report=ns['host_resource_report']
class HostResources(unittest.TestCase):
    def fixture(self,root,available=900000,cpu='0.00',memory='0.00',io='0.00'):
        (root/'pressure').mkdir()
        (root/'meminfo').write_text(f'MemTotal: 2048000 kB\nMemAvailable: {available} kB\nSwapTotal: 2000000 kB\nSwapFree: 1000000 kB\n')
        for kind,mode,value in [('cpu','some',cpu),('memory','full',memory),('io','full',io)]:
            (root/'pressure'/kind).write_text(f'{mode} avg10={value} avg60=0.00 avg300=0.00 total=0\n')
    def test_normal(self):
        with tempfile.TemporaryDirectory() as d:
            root=P(d);self.fixture(root);r=report(root)
            self.assertEqual(r['available_kib'],900000);self.assertEqual(r['swap_used_kib'],1000000);self.assertEqual(r['warnings'],[])
    def test_pressure(self):
        with tempfile.TemporaryDirectory() as d:
            root=P(d);self.fixture(root,100000,'25','2','5');r=report(root)
            self.assertEqual(set(r['warnings']),{'RAM critica','Pressione memoria','Contesa CPU','Attesa I/O'})
    def test_missing(self):
        with tempfile.TemporaryDirectory() as d:
            r=report(P(d));self.assertIsNone(r['available_kib']);self.assertIsNone(r['cpu_psi'])
    def test_invalid(self):
        with tempfile.TemporaryDirectory() as d:
            root=P(d);self.fixture(root,300000,'nan','101','bad');r=report(root)
            self.assertIsNone(r['cpu_psi']);self.assertIsNone(r['memory_psi']);self.assertIsNone(r['io_psi'])
            self.assertEqual(r['warnings'],['RAM ridotta'])
if __name__=='__main__':unittest.main(verbosity=2)
