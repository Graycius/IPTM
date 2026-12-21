#!/usr/bin/env python3
"""Regression checks for the current MailGuard sources; no production IO."""

import ast
import base64
import hashlib
import pathlib
import re
import ssl
import types
import urllib.parse
import unittest
from unittest.mock import Mock

ROOT = pathlib.Path(__file__).resolve().parents[1]
MODULES = "mailguard/4.4.18/src/mailguard_modules316/"


def source(path):
    return (ROOT / path).read_text(encoding="utf-8")


def extract(path, names, namespace=None):
    tree = ast.parse(source(path))
    nodes = []
    for name in names:
        found = [
            n
            for n in ast.walk(tree)
            if isinstance(n, ast.FunctionDef) and n.name == name
        ]
        assert len(found) == 1, (path, name)
        nodes.append(found[0])
    ns = dict(namespace or {})
    exec(compile(ast.Module(body=nodes, type_ignores=[]), path, "exec"), ns)
    return ns


class CodeQLRemediation(unittest.TestCase):
    def test_source_compiles(self):
        for p in (
            MODULES + "u15_http.py",
            MODULES + "u18_oauth_wizard.py",
            "mailguard/4.4.18/full_update.py",
            "extensions/pihole_credentials.py",
            "extensions/root_privileges.py",
            "discovery/src/relay.py",
        ):
            with self.subTest(p=p):
                compile(source(p), p, "exec")

    def test_email_and_header(self):
        f = extract(MODULES + "u18_oauth_wizard.py", ["valid_email_address_v324"])
        self.assertTrue(f["valid_email_address_v324"]("a+b@example.org"))
        for v in ("a" * 1000000, "a@@b", "a@", "a@b\n", "a\0@b"):
            self.assertFalse(f["valid_email_address_v324"](v))
        context = types.SimpleNamespace(urllib=urllib)
        f = extract(
            MODULES + "u15_http.py",
            ["safe_location_v324", "safe_session_cookie_v324"],
            {"_mg_context316": context},
        )
        self.assertEqual(
            f["safe_location_v324"]("/quarantine?q=a+b%26c"), "/quarantine?q=a+b%26c"
        )
        for v in (
            "//evil.example",
            "/operations\r\nX-Test: yes",
            "/\\evil.example",
            "https://evil.example",
            "/operations?x=\0",
        ):
            with self.assertRaises(ValueError):
                f["safe_location_v324"](v)
        with self.assertRaises(ValueError):
            f["safe_session_cookie_v324"]("abc\r\nX-Test: yes")

    def test_reply_wire_headers(self):
        context = types.SimpleNamespace(
            safe_location_v324=lambda value: value,
            safe_session_cookie_v324=lambda value: value,
            urllib=urllib,
            base64=base64,
            hashlib=hashlib,
            TRAINING_SCRIPT430="",
        )
        f = extract(MODULES + "u15_http.py", ["reply"], {"_mg_context316": context})
        h = Mock()
        h.server.web = {"scheme": "https"}
        f["reply"](
            h, 303, location="/operations?q=%0D%0AX-Test%3A+yes", cookie="fixture123"
        )
        for call in h.send_header.call_args_list:
            _, value = call.args
            self.assertNotIn("\r", value)
            self.assertNotIn("\n", value)

    def test_explicit_tls(self):
        s = source("mailguard/4.4.18/full_update.py")
        self.assertEqual(s.count("context.minimum_version = ssl.TLSVersion.TLSv1_2"), 1)
        self.assertIn("context = ssl.create_default_context()", s)
        self.assertIn("context.wrap_socket(raw, server_hostname=u.hostname)", s)
        c = ssl.create_default_context()
        c.minimum_version = ssl.TLSVersion.TLSv1_2
        self.assertEqual(c.minimum_version, ssl.TLSVersion.TLSv1_2)
        self.assertTrue(c.check_hostname)
        self.assertEqual(c.verify_mode, ssl.CERT_REQUIRED)

    def test_pihole_public_response(self):
        f = extract(
            "extensions/pihole_credentials.py",
            ["public_status"],
            {"SecretError": ValueError},
        )["public_status"]
        self.assertEqual(
            f({"ok": True, "stored": True, "password": "SECRET", "updated_at": 42}),
            {"ok": True, "stored": True, "updated_at": 42},
        )
        self.assertEqual(
            f({"ok": True, "stored": False, "updated_at": 42}),
            {"ok": True, "stored": False},
        )
        with self.assertRaises(ValueError):
            f({"ok": True, "stored": "SECRET"})

    def test_pihole_cli_independent_status(self):
        import contextlib
        import io
        import json

        save = Mock(return_value={"password": "NEVER OUTPUT"})
        status = Mock(return_value={"ok": True, "stored": True, "updated_at": 42})
        f = extract(
            "extensions/pihole_credentials.py",
            ["public_status", "cli"],
            {
                "SecretError": ValueError,
                "json": json,
                "coordinated_main": save,
                "coordinated_status": status,
            },
        )["cli"]
        for action, wanted in [
            ("save", {"ok": True, "stored": True}),
            ("clear", {"ok": True, "stored": False}),
            ("status", {"ok": True, "stored": True, "updated_at": 42}),
        ]:
            buf = io.StringIO()
            with contextlib.redirect_stdout(buf):
                f(action)
            self.assertEqual(json.loads(buf.getvalue()), wanted)
            self.assertNotIn("NEVER OUTPUT", buf.getvalue())
        self.assertEqual(save.call_count, 2)
        status.assert_called_once_with()

    def test_root_report_redaction(self):
        f = extract(
            "extensions/root_privileges.py",
            ["public_audit_report"],
            {
                "HELPER": "/usr/local/sbin/iptm-helper",
                "MAX_RULES": 500,
                "MAX_WARNINGS": 50,
                "AuditError": ValueError,
                "re": re,
            },
        )["public_audit_report"]
        report = {
            "ok": True,
            "readonly": True,
            "scan_complete": True,
            "effective_privileges_verified": False,
            "ready_for_replacement": False,
            "files_scanned": 1,
            "rules_found": 1,
            "warning_count": 1,
            "syntax": "valid",
            "warnings": ["SECRET TEXT"],
            "rules": [
                {
                    "source": "sudoers",
                    "line": 1,
                    "has_nopasswd": True,
                    "mentions_helper": True,
                    "needs_review": True,
                    "command": "SECRET COMMAND",
                }
            ],
            "password": "SECRET",
        }
        out = f(report)
        self.assertNotIn("SECRET", str(out))
        self.assertEqual(out["rules"][0]["source"], "sudoers")
        self.assertEqual(out["rules"][0]["line"], 1)
        self.assertTrue(out["rules"][0]["has_nopasswd"])


if __name__ == "__main__":
    unittest.main(verbosity=2)
