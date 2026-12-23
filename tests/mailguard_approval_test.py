"""Administrative approval cannot be supplied by the unprivileged queue."""

import contextlib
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


def need(ok, message):
    if not ok:
        raise RuntimeError(message)


class Approval(unittest.TestCase):
    def setUp(self):
        tmp = tempfile.TemporaryDirectory()
        self.addCleanup(tmp.cleanup)
        root = Path(tmp.name)
        path = SOURCES / "4.4.21_full_update.py"
        spec = importlib.util.spec_from_file_location("worker", path)
        w = self.w = importlib.util.module_from_spec(spec)
        admin = Mock(need=need, hash_bytes=lambda b: hashlib.sha256(b).hexdigest())
        with (
            patch.dict(sys.modules, backup_admin=admin),
            patch.object(sys, "path", sys.path.copy()),
        ):
            spec.loader.exec_module(w)
        w.APPROVAL = root / "approval"
        self.raw = b"PK\x03\x04test"
        self.digest = admin.hash_bytes(self.raw)
        self.version = "4.4.22"
        self.record = f"{self.digest}  MailGuard_Rspamd_{self.version}_AGGIORNAMENTO_COMPLETO.zip\n"
        admin.private.side_effect = lambda p: p.lstat()
        admin.current_payload.return_value = ("4.4.21",)
        admin.m.STATE = admin.m.UPDATE = root
        admin.m.conflict.return_value = False
        w.pending = Mock(return_value=False)
        w.clear_upload = Mock()
        w.upload_path = Mock(return_value=root / "upload")
        w.save = Mock()

    def test_queue_digest_alone_never_authorizes(self):
        w = self.w
        with patch.object(os, "geteuid", return_value=0, create=True):
            for record in (
                None,
                "",
                self.record * 2,
                self.record.replace("4.4.22", "4.4.23"),
                self.record.replace(self.digest, "0" * 64),
            ):
                if record is not None:
                    w.APPROVAL.write_bytes(record.encode())
                with self.assertRaises(RuntimeError):
                    w.schedule(self.version, upload=self.raw, sha256=self.digest)
            w.admin.atomic_private.assert_not_called()
            w.admin.m.cmd.assert_not_called()
            w.APPROVAL.write_bytes(self.record.encode())
            w.schedule(self.version, upload=self.raw)
            w.admin.m.cmd.assert_called_once()
            w.admin.private.assert_called_with(w.APPROVAL)

    def test_revocation_before_extraction(self):
        w = self.w
        w.APPROVAL.write_bytes(self.record.encode())
        w.authorize(self.version, self.raw)
        w.APPROVAL.unlink()
        w.admin.admin_lock.return_value = contextlib.nullcontext()
        job = dict(
            version=self.version,
            phase="scheduled",
            source="4.4.21",
            upload_bytes=len(self.raw),
        )
        w.read_job = Mock(return_value=job)
        w.save.side_effect = lambda d, phase, message: dict(d, phase=phase)
        w.consume_upload = Mock(return_value=self.raw)
        w.extract_verified = Mock()
        with patch.object(os, "geteuid", return_value=0, create=True):
            with self.assertRaisesRegex(
                RuntimeError, "Autorizzazione amministrativa mancante"
            ):
                w.apply()
        w.consume_upload.assert_called_once()
        w.extract_verified.assert_not_called()
        w.clear_upload.assert_called_once()
        self.assertEqual(w.save.call_args.args[1], "failed")

    def test_index_and_launcher(self):
        index = json.loads((SOURCES / "INDEX.json").read_bytes())["versions"]["4.4.21"]
        files = {r["source"]: (SOURCES / r["dest"]).read_bytes() for r in index}
        self.assertEqual(len(files), 32)
        self.assertIn(b"install_4421.py", files["INSTALLA.sh"])
        self.assertIn(b"def register_4421(", files["backup_admin.py"])
        for r in index:
            self.assertEqual(
                hashlib.sha256(files[r["source"]]).hexdigest(), r["sha256"]
            )


if __name__ == "__main__":
    unittest.main()
