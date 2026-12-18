"""Console update with a transient Advisor observer, without running systemd."""
from pathlib import Path
import json
import subprocess
import sys
import tempfile
import unittest
from unittest.mock import patch

sys.path.insert(0,str(Path(__file__).resolve().parents[1]/'tools'))
import aggiorna_iptm_714 as updater


class ConsoleUpdate(unittest.TestCase):
    def setUp(self):
        tmp=tempfile.TemporaryDirectory()
        self.addCleanup(tmp.cleanup)
        self.root=Path(tmp.name)
        self.report=self.root/'report.json'
        self.pending=self.root/'pending.json'
        self.session=dict(status='running',started=100,hours=3,observed_seconds=70,
                          resume_schema=1,boot_id='example',resume_after_boot=False)
        self.report.write_text(json.dumps(self.session))
        self.active=True
        self.actions=[]
        self.transient='yes'
        self.effect=None

    def execute(self,cmd,**opts):
        if cmd[:2]==[updater.SYSTEMCTL,'show']:
            self.assertEqual(cmd[2],'iptm-advisor.service')
            state='active' if self.active else 'inactive'
            load='loaded' if self.active else 'not-found'
            return subprocess.CompletedProcess(cmd,0,f'ActiveState={state}\nLoadState={load}\nTransient={self.transient}\n')
        if cmd==[updater.SYSTEMCTL,'stop','iptm-advisor.service']:
            self.actions.append('pause')
            self.active=False
        elif cmd==['native']:
            self.assertFalse(self.active)
            self.actions.append('update')
            if self.effect:
                self.effect()
        else:
            self.assertEqual(cmd,[str(updater.HELPER),'advisor','resume'])
            self.assertEqual(json.loads(opts['input']),{'confirm':True})
            self.actions.append('resume')
            self.active=True
        return subprocess.CompletedProcess(cmd,0)

    def update(self):
        with patch.multiple(updater,REPORT=self.report,PENDING=self.pending), \
             patch.object(updater,'protected'),patch.object(subprocess,'run',self.execute), \
             patch.object(updater.time,'sleep'):
            return updater.run_update(['native'],self.root)

    def test_resume_after_success(self):
        self.assertTrue(self.update())
        self.assertEqual(self.actions,['pause','update','resume'])
        self.assertEqual(json.loads(self.report.read_text()),self.session)

    def test_resume_after_rejection(self):
        def reject():
            raise subprocess.CalledProcessError(1,['native'])
        self.effect=reject
        with self.assertRaises(subprocess.CalledProcessError):
            self.update()
        self.assertEqual(self.actions,['pause','update','resume'])

    def test_inactive_stays_inactive(self):
        self.active=False
        self.report.unlink()
        self.assertTrue(self.update())
        self.assertEqual(self.actions,['update'])

    def test_pending_blocks_resume(self):
        self.effect=self.pending.touch
        self.assertFalse(self.update())
        self.assertEqual(self.actions,['pause','update'])

    def test_different_session_not_resumed(self):
        self.effect=lambda:self.report.write_text(json.dumps(dict(self.session,started=200)))
        self.update()
        self.assertEqual(self.actions,['pause','update'])

    def test_no_checkpoint(self):
        self.report.write_text('{}')
        with self.assertRaises(RuntimeError):
            self.update()
        self.assertFalse(self.actions)

    def test_no_stopping_permanent_units(self):
        self.transient='no'
        with self.assertRaises(RuntimeError):
            self.update()
        self.assertFalse(self.actions)


if __name__=='__main__':
    unittest.main()
