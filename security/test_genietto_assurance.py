#!/usr/bin/env python3
"""Additional fault injection and fail-closed regression checks; no gateway changes."""
import pathlib,sys,time,unittest, tempfile
from unittest.mock import patch
ROOT=pathlib.Path(__file__).resolve().parents[1]
sys.path.insert(0,str(ROOT/'extensions'))
import operator_insights as a

class Assurance(unittest.TestCase):
    def req(self):
        d={k:0 for k in a.MAILGUARD_NUMBERS};d.update({k:False for k in a.MAILGUARD_FLAGS});d['worker_healthy']=True
        return dict(created=int(time.time()),start=True,data=d)
    def test_pending_recovery_blocks_broker(self):
        with patch.object(a.os.path,'lexists',return_value=True),patch.object(a,'aactive') as active,patch.object(a,'ahttp') as request:
            self.assertEqual(a.mailguard_diagnose(self.req())['state'],'busy')
            active.assert_not_called();request.assert_not_called()
    def test_start_uncertain_keeps_marker(self):
        with patch.object(a,'aload',return_value={'owner':'mailguard','phase':'starting','started':int(time.time())}),patch.object(a,'aactive',return_value=False),patch.object(a,'asave') as save:
            with self.assertRaises(ValueError):a.release_shared_runtime()
            save.assert_not_called()
    def test_invalid_signal_unknown(self):
        row=dict(valid=2,hits=2,longest=2,streak=2)
        a.genietto_track(row,'unknown');self.assertEqual(row,dict(valid=2,hits=2,longest=2,streak=0))
    def test_invalid_baseline(self):
        row=dict(n=10,mean=100.,variance=0.,held=0)
        for v in (float('nan'),float('inf'),True,-1,10**1000):
            before=dict(row);self.assertIsNone(a.genietto_baseline(row,v,20));self.assertEqual(row,before)
        self.assertIsNone(a.genietto_baseline({'n':-1},100,20))
    def test_unknown_training_label_veto(self):
        rows=[dict(sketch=f'{x:016x}',classification='spam',digest=str(x),created=100) for x in (1,2,4)]
        counts=dict(ham=10,spam=10)
        self.assertIsNotNone(a.genietto_neighbors(rows,counts,0,'new',90))
        self.assertIsNone(a.genietto_neighbors(rows+[dict(rows[0],classification='unknown')],counts,0,'new',90))
        self.assertIsNone(a.genietto_neighbors(rows+[{}],counts,0,'new',90))
        self.assertIsNone(a.genietto_neighbors(rows,dict(ham=True,spam=10),0,'new',90))
if __name__=='__main__':unittest.main(verbosity=2)
