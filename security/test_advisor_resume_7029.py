#!/usr/bin/env python3
"""Offline regression tests for resume gating and checkpoint preservation."""
import copy, importlib, pathlib, sys, unittest
from unittest.mock import patch
ROOT=pathlib.Path(__file__).resolve().parents[1]
sys.path.insert(0,str(ROOT/'extensions'))
import operator_insights as a

class Resume(unittest.TestCase):
    def report(self,**kw):
        r=dict(resume_schema=1,hours=72,observed_seconds=3600,status='running',resume_after_boot=True,boot_id='old',resumes=0,samples=60,flow_statistics=[60,2.0,12.0])
        r.update(kw);return r
    def test_gate(self):
        for state in ('complete','stopped','error',''):
            self.assertFalse(a.resume_eligible(self.report(status=state),'new',True))
            self.assertFalse(a.resume_eligible(self.report(status=state),'new',False))
        self.assertFalse(a.resume_eligible(self.report(resume_after_boot=False),'new',True))
        self.assertTrue(a.resume_eligible(self.report(resume_after_boot=False),'new',False))
        self.assertFalse(a.resume_eligible(self.report(),'old',True))
        self.assertTrue(a.resume_eligible(self.report(),'new',True))
        self.assertFalse(a.resume_eligible(self.report(resume_schema=None),'new',True))
        self.assertFalse(a.resume_eligible(self.report(observed_seconds=72*3600),'new',True))
        self.assertFalse(a.resume_eligible(self.report(observed_seconds=-1),'new',True))
        self.assertFalse(a.resume_eligible(self.report(observed_seconds=True),'new',True))
    def test_resume_preserves(self):
        r=self.report()
        with patch.object(a,'advisor_boot_id',return_value='new'),patch.object(a.os.path,'lexists',return_value=False),patch.object(a,'require_no_browser_upload'),patch.object(a,'aactive',return_value=False),patch.object(a,'asave') as save,patch.object(a,'alaunch') as launch:
            self.assertTrue(a.resume_observation(r,True)['resumed'])
            launch.assert_called_once_with('iptm-advisor','observe',71*3600+120)
            self.assertEqual(r['samples'],60);self.assertEqual(r['flow_statistics'],[60,2.0,12.0])
            self.assertEqual(r['observed_seconds'],3600);self.assertEqual(r['resumes'],1)
            self.assertEqual(r['boot_id'],'new')
            self.assertFalse(a.resume_observation(r,True)['resumed'])
            self.assertEqual(save.call_count,1)
    def test_busy_or_pending(self):
        for pending,busy in ((True,False),(False,True)):
            with patch.object(a,'advisor_boot_id',return_value='new'),patch.object(a.os.path,'lexists',return_value=pending),patch.object(a,'require_no_browser_upload'),patch.object(a,'aactive',return_value=busy),patch.object(a,'asave') as save,patch.object(a,'alaunch') as launch:
                with self.assertRaises(ValueError):a.resume_observation(self.report(),True)
                save.assert_not_called();launch.assert_not_called()
    def test_launch_failure(self):
        r=self.report()
        with patch.object(a,'advisor_boot_id',return_value='new'),patch.object(a.os.path,'lexists',return_value=False),patch.object(a,'require_no_browser_upload'),patch.object(a,'aactive',return_value=False),patch.object(a,'asave'),patch.object(a,'alaunch',side_effect=ValueError('failed')):
            with self.assertRaises(ValueError):a.resume_observation(r,True)
            self.assertEqual(r['status'],'error')
            self.assertFalse(a.resume_eligible(r,'another',True))
    def test_remaining_excludes_downtime(self):
        r=self.report(started=1,updated=2)
        self.assertEqual(a.resume_remaining(r),71*3600)
        r['updated']=999999999
        self.assertEqual(a.resume_remaining(r),71*3600)
    def test_manual_requires_compatible_checkpoint(self):
        with patch.object(a,'advisor_boot_id',return_value='new'),patch.object(a,'alaunch') as launch:
            with self.assertRaises(ValueError):a.resume_observation({'status':'running','hours':72},False)
            launch.assert_not_called()

if __name__=='__main__':unittest.main(verbosity=2)
