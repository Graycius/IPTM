"""Offline tests: no system directories, services or installer execution."""

import hashlib
import os
from pathlib import Path
import subprocess
import sys
import tempfile
import unittest
from unittest.mock import patch

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT / "tools"))
import aggiorna_mailguard as cli


class UpdateCLI(unittest.TestCase):
    def setUp(self):
        tmp = tempfile.TemporaryDirectory()
        self.addCleanup(tmp.cleanup)
        self.root = Path(tmp.name)
        self.package = next(
            (ROOT / "build_output/mailguard/4.4.20").glob("*AGGIORNAMENTO_COMPLETO.zip")
        )
        self.digest = hashlib.sha256(self.package.read_bytes()).hexdigest()
        self.args = [
            "--version",
            "4.4.20",
            "--package",
            str(self.package),
            "--sha256",
            self.digest,
        ]

    def test_simulation_and_refusal_have_no_side_effects(self):
        with (
            patch.object(cli, "apply") as apply,
            patch.object(subprocess, "run") as run,
            patch.object(tempfile, "mkdtemp") as work,
            patch.object(sys.stdin, "isatty", return_value=False),
        ):
            cli.main(self.args + ["--dry-run", "--keep", "--yes", "--fix-markers"])
            with self.assertRaises(RuntimeError):
                cli.main(self.args)
            apply.assert_not_called()
            run.assert_not_called()
            work.assert_not_called()

    def test_wrong_version_or_digest_stops_before_apply(self):
        with patch.object(cli, "apply") as apply:
            for flag, value in [("--sha256", "0" * 64), ("--version", "4.4.21")]:
                with self.assertRaises(RuntimeError):
                    cli.main(self.args + [flag, value, "--yes"])
            apply.assert_not_called()

    def test_tar_error_never_publishes_partial_backup(self):
        folders = [self.root / "state"]
        folders[0].mkdir()
        (folders[0] / "mailguard.sqlite3").write_bytes(b"test")
        with patch.object(
            subprocess, "run", side_effect=subprocess.CalledProcessError(1, "tar")
        ):
            with self.assertRaises(subprocess.CalledProcessError):
                cli.backup(
                    self.root, folders, [folders[0] / "mailguard.sqlite3"], "4.4.21"
                )
        self.assertEqual(list(self.root.glob("*.tar.gz")), [])

    @unittest.skipUnless(os.name == "posix", "GNU tar")
    def test_inventory_and_success(self):
        state = self.root / "state"
        state.mkdir()
        db = state / "mailguard.sqlite3"
        db.write_bytes(b"data")
        with self.assertRaises(RuntimeError):
            cli.backup(self.root, [state], [db, self.package], "4.4.21")
        self.assertFalse(list(self.root.glob("*.tar.gz")))
        result = cli.backup(self.root, [state], [db], "4.4.21")
        self.assertTrue(result.is_file())
        self.assertEqual(result.stat().st_mode & 0o077, 0)


if __name__ == "__main__":
    unittest.main()
