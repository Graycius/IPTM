"""Offline checks of the generated setup, including the actual permission requests."""
from contextlib import ExitStack
from pathlib import Path
import sys
import tempfile
from types import SimpleNamespace
import unittest
from unittest.mock import patch
import zipfile

ARCHIVE = Path(sys.argv.pop(1)).resolve()


class Setup(unittest.TestCase):
    def setUp(self):
        stack = ExitStack()
        self.addCleanup(stack.close)
        self.root = Path(stack.enter_context(tempfile.TemporaryDirectory()))
        self.stage = self.root / 'setup'
        with zipfile.ZipFile(ARCHIVE) as z:
            z.extractall(self.stage)
        stack.enter_context(patch.object(sys, 'path', [str(self.stage), *sys.path]))
        import setup_clean
        self.setup = setup_clean

    def test_inventory_and_tamper(self):
        s = self.setup
        self.assertEqual(s.VERSION, '4.4.15')
        s.verify(self.stage)
        extra = self.stage / 'unlisted'
        extra.touch()
        with self.assertRaisesRegex(RuntimeError, 'Inventario'):
            s.verify(self.stage)
        extra.unlink()
        with (self.stage / s.PACKAGE).open('ab') as stream:
            stream.write(b'changed')
        with self.assertRaisesRegex(RuntimeError, 'Impronta'):
            s.verify(self.stage)

    def test_config_ownership_and_registry(self):
        s = self.setup
        import backup_admin as admin
        data, payload = s.verify(self.stage)
        requested = {}

        def record(path, mode, uid=0, gid=0):
            self.assertNotIn(path, requested)
            requested[path] = mode, uid, gid

        def write(path, content, mode=0o644, uid=0, gid=0):
            record(path, mode, uid, gid)

        class EndOfPlan(Exception):
            pass

        # No writes to system paths. Stop after the last unit is generated,
        # before installing administration tools or starting any services.
        with ExitStack() as stack:
            stack.enter_context(patch.multiple(s, RSP=self.root, mkdir=record, put=write))
            stack.enter_context(patch.object(s, 'run', return_value=SimpleNamespace(returncode=0)))
            stack.enter_context(patch.object(s, 'password_hash', return_value='fixture'))
            stack.enter_context(patch.object(s.pwd, 'getpwnam', return_value=SimpleNamespace(pw_uid=71, pw_gid=72)))
            groups = {s.IO: 73, 'www-data': 74}
            stack.enter_context(patch.object(s.grp, 'getgrnam', side_effect=lambda n: SimpleNamespace(gr_gid=groups[n])))
            stack.enter_context(patch.object(s.grp, 'getgrgid', return_value=SimpleNamespace(gr_name='_rspamd')))
            stack.enter_context(patch.dict(admin.KNOWN))
            stack.enter_context(patch.object(admin, 'install_tools', side_effect=EndOfPlan))
            with self.assertRaises(EndOfPlan):
                s.configure(data, payload, '127.0.0.1', ['127.0.0.1/32'], 8443, False)
            self.assertEqual(admin.known_payload(payload['mailguard.py'], payload['mailguard_modules316.zip']), s.VERSION)
            self.assertEqual(requested[s.CFG], (0o750, 0, 72))
            self.assertEqual(requested[s.STATE], (0o700, 71, 72))
            self.assertEqual(requested[s.CFG / 'access.txt'], (0o600, 0, 0))
            for name in ('admin.json', 'credentials.key', 'rspamd-password', 'web.json'):
                self.assertEqual(requested[s.CFG / name], (0o640, 0, 72))
            self.assertEqual(requested[s.REDIS], (0o640, 0, 73))
            self.assertEqual(requested[s.RSP / 'override.d/worker-controller.inc'], (0o640, 0, 73))
            self.assertEqual(requested[s.APP / 'lighttpd.conf'], (0o640, 0, 74))
            self.assertNotIn(s.CFG / 'lighttpd.conf', requested)
            for unit in s.UNITS:
                self.assertEqual(requested[s.SYSTEM / unit], (0o644, 0, 0))


if __name__ == '__main__':
    unittest.main(verbosity=2)
