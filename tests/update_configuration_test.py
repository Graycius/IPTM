"""Verify that the native update guard never repairs or replaces panel data."""

import os
from pathlib import Path
import sys
import tempfile
import types
import unittest
from unittest.mock import patch

sys.path.insert(0, str(Path(__file__).resolve().parents[1] / "extensions"))
if os.name == "nt":
    sys.modules["fcntl"] = types.ModuleType("fcntl")
import native_update as nu


class ConfigurationGuard(unittest.TestCase):
    def setUp(self):
        tmp = tempfile.TemporaryDirectory()
        self.addCleanup(tmp.cleanup)
        self.root = Path(tmp.name)
        if os.name == "nt":
            # Windows lacks dir_fd and O_NOFOLLOW. Linux runs the real transport.
            reader = patch.object(
                nu, "read_regular", side_effect=lambda path, **kw: path.read_bytes()
            )
            reader.start()
            self.addCleanup(reader.stop)
        self.settings = self.root / "settings.json"
        self.settings.write_bytes(b'{"wan_if":"eth2"}')
        (self.root / "users.json").write_bytes(b'{"admin":{}}')

    def test_unchanged_files_preserved_and_no_new_files(self):
        files = {p: p.read_bytes() for p in self.root.iterdir()}
        before = nu.configuration_snapshot(self.root)
        nu.verify_configuration(self.root, before)
        self.assertEqual(files, {p: p.read_bytes() for p in self.root.iterdir()})

    def test_change_deletion_and_creation_abort_without_undoing_user_edits(self):
        for name, value in [
            ("settings.json", b"{}"),
            ("users.json", None),
            ("draft6.rules", b"v6"),
            ("settings.state", b"factory_reset\n"),
        ]:
            with self.subTest(name=name):
                path = self.root / name
                before = nu.configuration_snapshot(self.root)
                if value is None:
                    path.unlink()
                else:
                    path.write_bytes(value)
                with self.assertRaisesRegex(nu.UpdateError, name):
                    nu.verify_configuration(self.root, before)
                self.assertEqual(path.read_bytes() if path.exists() else None, value)

    def test_invalid_state_rejected_before_publication(self):
        for payload in [b"[]", b"{", b'{"a":1,"a":2}']:
            self.settings.write_bytes(payload)
            with self.assertRaises(nu.UpdateError):
                nu.configuration_snapshot(self.root)
        self.settings.write_bytes(b"{}")
        (self.root / "configuration-stage.journal").write_bytes(b"{}")
        with self.assertRaises(nu.UpdateError):
            nu.configuration_snapshot(self.root)

    @unittest.skipIf(os.name == "nt", "POSIX protected descriptors")
    def test_unsafe_state_refused(self):
        self.settings.chmod(0o666)
        with self.assertRaises(nu.UpdateError):
            nu.configuration_snapshot(self.root)
        self.settings.unlink()
        self.settings.symlink_to(self.root / "users.json")
        with self.assertRaises(nu.UpdateError):
            nu.configuration_snapshot(self.root)


if __name__ == "__main__":
    unittest.main()
