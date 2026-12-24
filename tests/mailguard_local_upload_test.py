"""Local ZIP upload for MailGuard 4.4.22 mirrors IPTM: no root approval file."""

import hashlib
import importlib.util
import json
import os
from pathlib import Path
import sys
import tempfile
import unittest
from unittest.mock import Mock, patch

ROOT = Path(__file__).resolve().parents[1]
SOURCES = ROOT / "mailguard/sources"
VERSION = "4.4.22"


def need(ok, message):
    if not ok:
        raise RuntimeError(message)


def load_worker():
    path = SOURCES / "4.4.22_full_update.py"
    spec = importlib.util.spec_from_file_location("worker4422", path)
    worker = importlib.util.module_from_spec(spec)
    admin = Mock()
    admin.need = need
    admin.hash_bytes = lambda data: hashlib.sha256(data).hexdigest()
    admin.current_payload.return_value = ("4.4.21",)
    admin.m = Mock()
    admin.m.conflict.return_value = False
    with (
        patch.dict(sys.modules, backup_admin=admin),
        patch.object(sys, "path", sys.path.copy()),
    ):
        spec.loader.exec_module(worker)
    worker.admin = admin
    return worker, admin


class LocalUpload(unittest.TestCase):
    def setUp(self):
        tmp = tempfile.TemporaryDirectory(prefix="mg4422-local-")
        self.addCleanup(tmp.cleanup)
        self.root = Path(tmp.name)
        self.w, self.admin = load_worker()
        self.admin.m.UPDATE = self.root / "update"
        self.admin.m.STATE = self.root / "state"
        self.admin.m.UPDATE.mkdir()
        self.admin.m.STATE.mkdir()
        self.w.pending = Mock(return_value=False)
        self.w.clear_upload = Mock()
        self.w.upload_path = Mock(return_value=self.root / "upload")
        self.w.save = Mock(side_effect=lambda d, phase, message: dict(d, phase=phase))
        self.raw = b"PK\x03\x04test"
        self.digest = hashlib.sha256(self.raw).hexdigest()

    def test_worker_has_no_administrative_approval_gate(self):
        self.assertFalse(hasattr(self.w, "APPROVAL"))
        self.assertFalse(hasattr(self.w, "authorize"))
        source = (SOURCES / "4.4.22_full_update.py").read_bytes()
        self.assertNotIn(b"/etc/iptm-mailguard-update.sha256", source)
        self.assertNotIn(b"def authorize(", source)

    def test_schedule_accepts_local_upload_without_sha256(self):
        with patch.object(os, "geteuid", return_value=0, create=True):
            self.w.schedule(VERSION, upload=self.raw)
        self.w.clear_upload.assert_called_once_with()
        self.admin.atomic_private.assert_called_once_with(
            self.root / "upload", self.raw
        )
        self.admin.m.cmd.assert_called_once()
        args = self.admin.m.cmd.call_args.args
        self.assertEqual(args[0], "systemd-run")
        self.assertIn("--unit=" + self.w.JOB_UNIT, args)
        self.assertEqual(args[-2:], (str(self.w.HERE / "full_update.py"), "--apply"))
        job = self.w.save.call_args.args[0]
        self.assertEqual(job["phase"], "scheduled")
        self.assertEqual(job["version"], VERSION)
        self.assertEqual(job["source"], "4.4.21")
        self.assertEqual(job["upload_bytes"], len(self.raw))
        self.assertEqual(job["upload_sha256"], self.digest)

    def test_schedule_checks_optional_sha256(self):
        with patch.object(os, "geteuid", return_value=0, create=True):
            self.w.schedule(VERSION, upload=self.raw, sha256=self.digest)
        self.assertEqual(self.admin.atomic_private.call_count, 1)
        for invalid in ("0" * 64, "A" * 64, "abc", self.digest[:-1]):
            with self.subTest(sha256=invalid):
                self.setUp()
                with patch.object(os, "geteuid", return_value=0, create=True):
                    with self.assertRaisesRegex(RuntimeError, "SHA-256"):
                        self.w.schedule(VERSION, upload=self.raw, sha256=invalid)
                self.admin.atomic_private.assert_not_called()
                self.w.clear_upload.assert_not_called()
                self.admin.m.cmd.assert_not_called()

    def test_schedule_requires_root(self):
        with patch.object(os, "geteuid", return_value=1000, create=True):
            with self.assertRaisesRegex(RuntimeError, "root"):
                self.w.schedule(VERSION, upload=self.raw)
        self.admin.atomic_private.assert_not_called()

    def test_index_and_launcher(self):
        index = json.loads((SOURCES / "INDEX.json").read_bytes())["versions"][VERSION]
        files = {row["source"]: (SOURCES / row["dest"]).read_bytes() for row in index}
        self.assertEqual(len(files), 32)
        self.assertIn(b"install_4422.py", files["INSTALLA.sh"])
        self.assertIn(b"def register_4422(", files["backup_admin.py"])
        for row in index:
            raw = files[row["source"]]
            self.assertEqual(hashlib.sha256(raw).hexdigest(), row["sha256"])
            if row["source"].endswith((".py", ".sh", ".md")):
                self.assertNotIn(b"\r", raw, row["source"])


if __name__ == "__main__":
    unittest.main()
