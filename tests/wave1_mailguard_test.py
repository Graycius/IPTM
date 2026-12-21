"""Verify the MailGuard upload queue and worker journal without network or a deploy."""

import contextlib
import email.parser
import email.policy
import html
import io
import json
import os
from pathlib import Path
import re
import stat
import sys
import tempfile
import threading
import time
import types
import unittest
import zipfile

STAGE = Path(__file__).resolve().parents[1] / "mailguard/4.4.19"
sys.path[:0] = [str(STAGE), str(STAGE / "src/mailguard_modules316")]
if os.name == "nt":
    for mod in ("fcntl", "pwd", "grp"):
        sys.modules.setdefault(mod, types.ModuleType(mod))
import full_update as full
import u14_security_updates as security

VER = "4.4.20"


def archive():
    out = io.BytesIO()
    with zipfile.ZipFile(out, "w") as stream:
        stream.writestr("payload", b"a" * 8192)
    return out.getvalue()


class MailGuardUpload(unittest.TestCase):
    def setUp(self):
        context = tempfile.TemporaryDirectory()
        self.addCleanup(context.cleanup)
        self.root = Path(context.name)
        self.ui = types.SimpleNamespace(
            STATE=self.root,
            UPDATE_ROOT=self.root,
            VERSION="4.4.19",
            os=os,
            re=re,
            json=json,
            time=time,
            stat=stat,
            email=email,
            tempfile=tempfile,
            AUTH_LOCK=threading.RLock(),
            maintenance=lambda: False,
            field=lambda d, k, n: d[k][0],
            contextlib=contextlib,
            e=lambda x: html.escape(str(x)),
            csrf=lambda: "",
            console_page=lambda a, b, c, d: c,
        )
        security.bind(self.ui)
        self.data = archive()

    def envelope(self, **overrides):
        values = {"package": self.data, **overrides}
        body = b""
        for key, raw in [
            ("csrf", b"token"),
            ("action", b"file4414"),
            ("confirm", b"1"),
        ] + list(values.items()):
            name = (
                f'; filename="MailGuard_Rspamd_{VER}_AGGIORNAMENTO_COMPLETO.zip"'
                if key == "package"
                else ""
            )
            body += (
                (
                    f'--MGBoundary\r\nContent-Disposition: form-data; name="{key}"{name}\r\n\r\n'
                ).encode()
                + raw
                + b"\r\n"
            )
        header = email.parser.BytesHeaderParser(policy=email.policy.default).parsebytes(
            b"Content-Type: multipart/form-data; boundary=MGBoundary\r\n\r\n"
        )
        return self.ui.multipart(header, body + b"--MGBoundary--\r\n")

    def test_multipart_binds_the_original_archive(self):
        form, package = self.envelope()
        self.assertEqual(package, self.data)
        self.assertEqual(form["version"], [VER])
        self.assertEqual(form["action"], ["file4414"])
        for bad in (dict(package=b"not a zip"),):
            with self.assertRaises(ValueError):
                self.envelope(**bad)
        with self.assertRaises(ValueError):
            self.envelope(sha256=b"x")

    def test_enqueue_rejects_invalid_requests(self):
        request = {
            "csrf": ["t"],
            "action": ["file4414"],
            "confirm": ["1"],
            "version": [VER],
        }
        for bad, package in [
            (dict(request, confirm=["0"]), self.data),
            (dict(request, sha256=["a" * 64]), self.data),
            (dict(request, action=["feed-check"]), self.data),
            (dict(request, action=["install410"]), self.data),
            (request, None),
            (request, b"not a zip"),
            (dict(request, version=["4.4.19"]), self.data),
            (
                dict(request, copy=["mailguard-pre-001-20260101-000000-000000"]),
                self.data,
            ),
        ]:
            with self.assertRaises(ValueError):
                self.ui.enqueue_update(bad, package)

    def test_request_envelope_and_worker_boundary(self):
        raw = b"MG-ZIP-1 " + VER.encode() + b"\n" + self.data
        request = full.admin.decode_request(raw, True)
        self.assertEqual(request["action"], "file4414")
        self.assertEqual(request["version"], VER)
        self.assertEqual(request["archive"], self.data)
        with self.assertRaises(ValueError):
            full.admin.decode_request(b"MG-ZIP-1 4.4\n" + self.data, True)
        with self.assertRaises(RuntimeError):
            full.admin.dispatch({"action": "feed-check"})

    @unittest.skipUnless(os.name == "posix", "private request file is POSIX-only")
    def test_enqueue_writes_private_request(self):
        form, package = self.envelope()
        self.ui.enqueue_update(form, package)
        path = self.root / "update-request.json"
        self.assertEqual(stat.S_IMODE(path.stat().st_mode), 0o600)
        raw = path.read_bytes()
        self.assertTrue(raw.startswith(b"MG-ZIP-1 " + VER.encode() + b"\n"))
        request = full.admin.decode_request(raw, True)
        self.assertEqual(request["archive"], self.data)
        self.assertEqual(request["version"], VER)
        with self.assertRaises(ValueError):
            self.ui.enqueue_update(form, package)


if __name__ == "__main__":
    unittest.main(verbosity=2)
