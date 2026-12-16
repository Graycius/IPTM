#!/usr/bin/env python3
"""Deterministic regressions and bounded synthetic benchmark for the paired core."""
import json,pathlib,sys,time,tracemalloc,unittest
ROOT=pathlib.Path(__file__).resolve().parents[1]
sys.path.insert(0,str(ROOT/'genietto'))
import core as g

def row(sketch,digest,label='spam',created=100):
    return dict(sketch=f'{sketch:016x}',digest=digest,classification=label,created=created)

class Core110(unittest.TestCase):
    def test_strict_veto(self):
        for v in (None,0,1,'',True,[]):
            self.assertFalse(g.genietto_sufficient(5,5,5,3,veto=v))
        self.assertTrue(g.genietto_sufficient(5,5,5,3))
    def test_independent_neighbors(self):
        rows=[row(1,'a'),row(2,'b'),row(4,'c')]
        counts=dict(ham=10,spam=10)
        self.assertEqual(g.genietto_neighbors(rows,counts,0,'new',90,now=100)['neighbors'],3)
        self.assertIsNone(g.genietto_neighbors([row(1,'a'),row(2,'a'),row(4,'a')],counts,0,'new',90,now=100))
        self.assertIsNone(g.genietto_neighbors([row(1,'a'),row(1,'b'),row(4,'c')],counts,0,'new',90,now=100))
        self.assertIsNone(g.genietto_neighbors(rows+[row(2**64-1,'a','ham')],counts,0,'new',90,now=100))
        self.assertIsNone(g.genietto_neighbors(rows+[row(2**64-1,'new','ham')],counts,0,'new',90,now=100))
        for t in (9,101):
            self.assertIsNone(g.genietto_neighbors(rows+[row(32,'d',created=t)],counts,0,'new',90,now=100))
    def test_recurrence(self):
        self.assertTrue(g.genietto_history_priority(5,3,1,0))
        self.assertTrue(g.genietto_history_priority(3,3,0,0))
        for args in ((2,2,0,0),(5,2,0,0),(6,3,0,0),(5,4,0,2),(5,4,2,2),(5,4,3,2),(33,33,0,0),(True,1,0,0)):
            self.assertFalse(g.genietto_history_priority(*args),args)

def benchmark():
    rows=[row(i,str(i)) for i in range(1000)]
    counts=dict(ham=100,spam=900)
    tracemalloc.start()
    start=time.process_time()
    for _ in range(100):
        g.genietto_neighbors(rows,counts,0,'query',90,now=100)
    cpu=time.process_time()-start
    _,peak=tracemalloc.get_traced_memory();tracemalloc.stop()
    # Broad guard against runaway allocation or runtime, not a physical N450 benchmark.
    assert peak<8*1024*1024 and cpu<30,(peak,cpu)
    result=dict(core=g.GENIETTO_CORE_VERSION,rows=1000,iterations=100,cpu_seconds=round(cpu,4),python_peak_bytes=peak,environment='synthetic CI, not N450')
    print(json.dumps(result,sort_keys=True))
    if len(sys.argv)>1:pathlib.Path(sys.argv[1]).write_text(json.dumps(result,indent=2)+'\n')

if __name__=='__main__':
    suite=unittest.defaultTestLoader.loadTestsFromTestCase(Core110)
    if not unittest.TextTestRunner(verbosity=2).run(suite).wasSuccessful():raise SystemExit(1)
    benchmark()
