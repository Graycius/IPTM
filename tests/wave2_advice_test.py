"""Offline tests for generated code and the actual unprivileged timer command."""
import hashlib
import json
import os
from pathlib import Path
import runpy
import subprocess
import sys
import tempfile
import unittest

ROOT = Path(__file__).resolve().parents[1]
WORKER = ROOT / 'extensions/notification_worker.py'
PANEL = ROOT / 'mailguard/4.4.16/src/mailguard_modules316/u20_diagnostics.py'


class AdviceTest(unittest.TestCase):
    def test_isolated_adapters(self):
        steps = runpy.run_path(str(ROOT / 'genietto/assistant.py'))['advisory_steps']
        iptm = runpy.run_path(str(ROOT / 'genietto/iptm_ai.py'))['iptm_advice']
        row = dict(spi=1, final_drop=1, lockout_on='1', mgmt_nets='', ssh_limit=1, portscan=1)
        report = iptm(row, steps)
        self.assertEqual(len(report['steps']), 1)
        self.assertEqual(report['steps'][0]['state'], 'review')
        self.assertTrue(iptm(dict(row, mgmt_nets='192.0.2.0/24'), steps)['complete'])
        self.assertFalse(iptm(dict(row, spi='false'), steps)['complete'])
        self.assertTrue(all(x['state'] == 'unknown' for x in iptm({}, steps)['steps']))
        panel = runpy.run_path(str(PANEL))
        mail = panel['mailguard_advice']
        snapshot = dict(known=True, restricted=False, conflicts=1, blocked=True, ham=10, spam=11)
        self.assertEqual([x['source'] for x in mail(snapshot, steps)['steps']],
                         ['learning.blocked', 'learning.conflicts'])
        self.assertTrue(mail(dict(snapshot, blocked=False, conflicts=0), steps)['complete'])
        self.assertEqual(mail(dict(snapshot, restricted=True), steps), mail({}, steps))
        self.assertEqual(mail(snapshot, steps), mail(snapshot, panel['advisory_steps']))

    @unittest.skipUnless(os.name == 'posix' and os.geteuid() != 0, 'non-root Linux worker')
    def test_worker(self):
        with tempfile.TemporaryDirectory() as tmp:
            data = Path(tmp)
            settings = data / 'settings.json'
            state = data / 'genietto-state.json'
            def check():
                subprocess.run([sys.executable, '-I', '-B', str(WORKER), 'genietto-check', tmp],
                               check=True, cwd=tmp, timeout=10)
                self.assertEqual(state.stat().st_mode & 0o777, 0o600)
                return json.loads(state.read_bytes())
            self.assertFalse(check()['available'])
            raw = b'{"spi":1,"notify":{"webhook":"private-marker"}}'
            settings.write_bytes(raw)
            settings.chmod(0o600)
            report = check()
            self.assertTrue(report['available'] and report['advisory_only'])
            self.assertEqual(report['revision'], hashlib.sha256(raw).hexdigest())
            self.assertNotIn('private-marker', state.read_text())
            self.assertEqual(settings.read_bytes(), raw)
            settings.write_bytes(b'{')
            self.assertFalse(check()['available'])
            settings.unlink()
            settings.symlink_to(state)
            self.assertFalse(check()['available'])
            self.assertEqual(set(data.iterdir()), {state, settings})


if __name__ == '__main__':
    unittest.main()
