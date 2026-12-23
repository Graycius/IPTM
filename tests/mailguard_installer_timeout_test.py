"""Exercise the real upload worker with isolated journal and installer doubles."""

import contextlib
import importlib.util
import os
import signal
from pathlib import Path
import subprocess
import sys
import tempfile
import unittest
from unittest.mock import Mock, patch


ROOT = Path(__file__).resolve().parents[1]


def need(condition, message):
    if not condition:
        raise RuntimeError(message)


class InstallerTest(unittest.TestCase):
    def setUp(self):
        tmp = tempfile.TemporaryDirectory()
        self.addCleanup(tmp.cleanup)
        root = Path(tmp.name)
        admin = Mock(INSTALL_DIR=root, need=need)
        admin.admin_lock.return_value = contextlib.nullcontext()
        admin.current_payload.return_value = ("4.4.20",)
        admin.m.STATE = admin.m.UPDATE = root
        admin.m.conflict.return_value = admin.m.active.return_value = False
        admin.m.APP = root / "app"
        admin.m.APP.write_bytes(b"fixture")
        admin.version.return_value = "4.4.21"
        admin.m.wait_health.return_value = True
        spec = importlib.util.spec_from_file_location(
            "worker", ROOT / "mailguard/4.4.20/full_update.py"
        )
        self.worker = w = importlib.util.module_from_spec(spec)
        with (
            patch.dict(sys.modules, backup_admin=admin),
            patch.object(sys, "path", sys.path.copy()),
        ):
            spec.loader.exec_module(w)
        w.read_job = Mock(
            return_value=dict(
                phase="scheduled",
                version="4.4.21",
                source="4.4.20",
                token="fixture",
                upload_bytes=5,
            )
        )
        w.save = Mock(side_effect=lambda job, phase, message: dict(job, phase=phase))
        w.extract_verified = Mock(return_value=root / "installer.py")
        w.consume_upload = Mock(return_value=b"local")
        w.clear_upload = Mock()
        self.proc = Mock(returncode=0, pid=12345)
        self.proc.wait.return_value = 0
        for obj, key, value in (
            (os, "geteuid", Mock(return_value=0)),
            (os, "killpg", Mock()),
            (signal, "SIGKILL", 9),
            (subprocess, "Popen", Mock(return_value=self.proc)),
        ):
            change = patch.object(obj, key, value, create=True)
            change.start()
            self.addCleanup(change.stop)

    def test_denied_before_private_journal_access(self):
        os.geteuid.return_value = 1000
        for action in (self.worker.cancel, self.worker.apply):
            with self.assertRaises(RuntimeError):
                action()
        self.worker.read_job.assert_not_called()
        self.worker.admin.admin_lock.assert_not_called()

    def test_installer_success_is_health_checked(self):
        self.worker.apply()
        self.assertEqual(self.worker.save.call_args.args[1], "complete")
        self.worker.m.wait_health.assert_called_once_with("4.4.21")
        self.assertTrue(0 < self.proc.wait.call_args.kwargs["timeout"] <= 900)

    def test_installer_exit_error_is_terminal(self):
        self.proc.wait.return_value = 7
        with self.assertRaises(subprocess.CalledProcessError):
            self.worker.apply()
        self.assertEqual(self.worker.save.call_args.args[1], "failed")
        self.worker.m.wait_health.assert_not_called()

    def test_timeout_allows_rollback_then_forces_stop_if_needed(self):
        for forced in (False, True):
            with self.subTest(forced=forced):
                timeout = subprocess.TimeoutExpired("installer", 900)
                self.proc.wait.side_effect = (
                    [timeout, timeout, -9] if forced else [timeout, 1]
                )
                with self.assertRaises(subprocess.TimeoutExpired):
                    self.worker.apply()
                self.proc.terminate.assert_called_once()
                self.assertEqual(os.killpg.called, forced)
                self.assertEqual(self.worker.save.call_args.args[1], "failed")
                self.assertIn("Tempo", self.worker.save.call_args.args[2])
                self.worker.clear_upload.assert_called_once()
                self.worker.m.wait_health.assert_not_called()
                self.worker.clear_upload.reset_mock()
                self.proc.reset_mock()

    def test_preparation_consumes_deadline(self):
        with patch.object(
            self.worker.time, "monotonic", side_effect=[0, 901, 901, 901]
        ):
            with self.assertRaises(subprocess.TimeoutExpired):
                self.worker.apply()
        subprocess.Popen.assert_not_called()
        self.assertEqual(self.worker.save.call_args.args[1], "failed")


if __name__ == "__main__":
    unittest.main()
