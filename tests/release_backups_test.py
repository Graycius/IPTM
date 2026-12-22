#!/usr/bin/env python3
"""Retention of retired-release backups: newest three, then thirty days."""

import importlib
import sys
import tempfile
import unittest
import zipfile
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT / "tools"))
backups = importlib.import_module("release_backups")


class BackupRetention(unittest.TestCase):
    def setUp(self):
        self.tmp = tempfile.TemporaryDirectory(prefix="release-backups-")
        self.root = Path(self.tmp.name)

    def tearDown(self):
        self.tmp.cleanup()

    def make(self, product, stamp, version="4.4.19"):
        folder = self.root / product
        folder.mkdir(parents=True, exist_ok=True)
        path = folder / f"{product}-{version}-{stamp}.zip"
        with zipfile.ZipFile(path, "w") as zf:
            zf.writestr("proof.txt", stamp)
        return path

    def test_keeps_newest_three_then_drops_expired(self):
        old = [self.make("mailguard", f"2020010{n}T000000Z") for n in range(1, 6)]
        report = backups.prune(self.root, days=30, keep=3)
        self.assertEqual(sorted(report["removed"]), sorted(str(p) for p in old[:2]))
        self.assertEqual(len(report["kept"]), 3)
        for path in old[2:]:
            self.assertTrue(path.exists())

    def test_old_but_newest_is_kept(self):
        paths = [self.make("iptm", f"2020010{n}T000000Z") for n in range(1, 4)]
        report = backups.prune(self.root, days=30, keep=3)
        self.assertEqual(report["removed"], [])
        for path in paths:
            self.assertTrue(path.exists())

    def test_recent_beyond_keep_is_kept(self):
        paths = [self.make("iptm", f"2099010{n}T000000Z") for n in range(1, 5)]
        report = backups.prune(self.root, days=30, keep=3)
        self.assertEqual(report["removed"], [])
        for path in paths:
            self.assertTrue(path.exists())

    def test_foreign_entries_untouched(self):
        folder = self.root / "iptm"
        folder.mkdir()
        foreign = folder / "notes.zip"
        foreign.write_text("keep me")
        alias = folder / "iptm-4.4.19-20200101T000000Z.zip"
        alias.symlink_to(foreign)
        self.make("iptm", "20200101T000000Z")
        report = backups.prune(self.root, days=30, keep=1)
        self.assertTrue(foreign.exists())
        self.assertTrue(alias.is_symlink())
        self.assertEqual(report["removed"], [])

    def test_dry_run_deletes_nothing(self):
        paths = [self.make("mailguard", f"2020010{n}T000000Z") for n in range(1, 5)]
        report = backups.prune(self.root, days=30, keep=3, dry_run=True)
        self.assertEqual(len(report["removed"]), 1)
        for path in paths:
            self.assertTrue(path.exists())

    def test_create_archives_directory_without_caches(self):
        source = self.root / "tree"
        (source / "src" / "__pycache__").mkdir(parents=True)
        (source / "src" / "app.py").write_text('VERSION = "4.4.19"\n')
        (source / "src" / "__pycache__" / "app.pyc").write_bytes(b"cache")
        destination, detail, _ = backups.create(
            "mailguard", "4.4.19", source, root=self.root / "store", keep=3, days=30
        )
        self.assertIn("1 file", detail)
        with zipfile.ZipFile(destination) as zf:
            self.assertEqual(zf.namelist(), ["src/app.py"])

    def test_failed_archive_leaves_no_partial_zip(self):
        source = self.root / "tree"
        source.mkdir()
        (source / "app.py").write_text("x")
        destination = self.root / "partial.zip"
        original = backups.open_regular

        def failing(path):
            raise OSError("simulated read failure")

        backups.open_regular = failing
        try:
            with self.assertRaises(OSError):
                backups.archive(source, destination)
        finally:
            backups.open_regular = original
        self.assertFalse(destination.exists())

    def test_create_rejects_bad_version(self):
        with self.assertRaises(ValueError):
            backups.create("iptm", "../../etc", self.root, root=self.root / "store")


if __name__ == "__main__":
    unittest.main(verbosity=2)
