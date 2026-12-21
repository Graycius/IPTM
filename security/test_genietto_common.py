#!/usr/bin/env python3
"""Verify canonical core identity and unchanged conservative strategies."""
import pathlib,sys,unittest,importlib.util
ROOT=pathlib.Path(__file__).resolve().parents[1]
sys.path.insert(0,str(ROOT/'genietto'))
import core as g

class SharedCore(unittest.TestCase):
    def test_baseline(self):
        row=dict(n=0,mean=0.,variance=0.,held=0)
        for _ in range(12):self.assertFalse(g.genietto_baseline(row,100,20))
        self.assertTrue(g.genietto_baseline(row,400,20))
        self.assertEqual(row['mean'],100);self.assertEqual(row['held'],1)
        self.assertIsNone(g.genietto_baseline(row,None,20))
    def test_missing_and_veto(self):
        r=dict(valid=0,hits=0,streak=0,longest=0)
        for x in (True,True,None,True,True,False):g.genietto_track(r,x)
        self.assertIsNone(g.genietto_evidence_level(r))
        self.assertFalse(g.genietto_sufficient(5,5,5,3,veto=True))
    def test_neighbor_policy(self):
        rows=[dict(sketch=f'{x:016x}',classification='spam',digest=str(x),created=100) for x in (1,2,4)]
        counts=dict(ham=10,spam=10)
        self.assertEqual(g.genietto_neighbors(rows,counts,0,'new',90)['neighbors'],3)
        self.assertIsNone(g.genietto_neighbors(rows,dict(ham=9,spam=10),0,'new',90))
        self.assertIsNone(g.genietto_neighbors(rows+[dict(sketch='0000000000000008',classification='ham',digest='ham',created=100)],counts,0,'new',90))
        self.assertIsNone(g.genietto_neighbors(rows,counts,0,'1',90))
    def test_exact_runtime_core(self):
        source=(ROOT/'genietto/core.py').read_text().rstrip()+'\n'
        begin='# BEGIN GENIETTO CORE — generated, do not edit\n';end='# END GENIETTO CORE\n'
        for p in (ROOT/'extensions/operator_insights.py',ROOT/'mailguard/sources/4_4_11_src_mailguard_modules316_u06_scoring.py'):
            self.assertEqual(p.read_text(encoding='utf-8').split(begin,1)[1].split(end,1)[0],source)
        self.assertIn('genietto_baseline(base.setdefault',(ROOT/'extensions/operator_insights.py').read_text(encoding='utf-8'))
        self.assertIn('return genietto_neighbors(rows,counts,sketch,digest,',(ROOT/'mailguard/sources/4_4_11_src_mailguard_modules316_u06_scoring.py').read_text(encoding='utf-8'))

if __name__=='__main__':unittest.main(verbosity=2)
