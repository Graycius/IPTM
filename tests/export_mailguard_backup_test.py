#!/usr/bin/env python3
"""Synthetic-only tests of off-host backup serialization and rejection."""
import hashlib
import io
import json
import os
from pathlib import Path
import shutil
import subprocess
import sys
import tarfile
import tempfile
import unittest
from unittest import mock

sys.path.insert(0, str(Path(__file__).resolve().parents[1] / 'tools'))
import export_mailguard_backup as exporter


class Export(unittest.TestCase):
    def setUp(self):
        self.tmp = tempfile.TemporaryDirectory()
        self.addCleanup(self.tmp.cleanup)
        self.root = Path(self.tmp.name)
        self.folder = self.root / 'backup-1234567890123456789'
        self.folder.mkdir(mode=0o700)
        self.contents = {n: (n + '\n').encode() for n in exporter.REQUIRED}
        self.contents['extra.conf'] = b'fixture\n'
        for n, data in self.contents.items():
            (self.folder / n).write_bytes(data)
            (self.folder / n).chmod(0o600)
        self.manifest = self.folder / exporter.MANIFEST
        self.manifest.write_text(json.dumps({n: hashlib.sha256(data).hexdigest()
                                             for n, data in self.contents.items()}))
        self.manifest.chmod(0o600)

    def emit(self, output=None):
        out = io.BytesIO() if output is None else output
        fd = os.open(self.folder, exporter.DIR)
        try:
            exporter.archive(fd, out, os.geteuid())
        finally:
            os.close(fd)
        if output is None:
            return out.getvalue()

    def assert_tar(self, raw):
        with tarfile.open(fileobj=io.BytesIO(raw)) as archive:
            self.assertEqual(set(archive.getnames()), set(self.contents) | {exporter.MANIFEST})
            for member in archive:
                self.assertTrue(member.isfile())
                self.assertEqual(member.mode, 0o600)
                expected = self.manifest.read_bytes() if member.name == exporter.MANIFEST else self.contents[member.name]
                self.assertEqual(archive.extractfile(member).read(), expected)

    def test_roundtrip(self):
        self.assert_tar(self.emit())

    def test_latest_ignores_stage(self):
        (self.root / '.stage-9999999999999999999').mkdir()
        (self.root / 'backup-9999999999').mkdir()
        fd = os.open(self.root, exporter.DIR)
        try:
            self.assertEqual(exporter.latest(fd), self.folder.name)
        finally:
            os.close(fd)

    def test_missing_and_unexpected(self):
        (self.folder / 'unknown').touch(mode=0o600)
        with self.assertRaises(exporter.InvalidBackup):
            self.emit()
        (self.folder / 'unknown').unlink()
        (self.folder / 'credentials.key').unlink()
        with self.assertRaises(exporter.InvalidBackup):
            self.emit()

    def test_manifest_traversal_and_empty_required_rejected(self):
        data = json.loads(self.manifest.read_text())
        data['../outside'] = '0' * 64
        self.manifest.write_text(json.dumps(data))
        with self.assertRaises(exporter.InvalidBackup):
            self.emit()
        del data['../outside']
        (self.folder / 'credentials.key').write_bytes(b'')
        data['credentials.key'] = hashlib.sha256(b'').hexdigest()
        self.manifest.write_text(json.dumps(data))
        with self.assertRaises(exporter.InvalidBackup):
            self.emit()

    def test_digest_mismatch(self):
        (self.folder / 'credentials.key').write_bytes(b'different')
        with self.assertRaises(exporter.InvalidBackup):
            self.emit()

    def test_symlink_and_hardlink_rejected(self):
        target = self.folder / 'credentials.key'
        target.unlink()
        target.symlink_to('admin.json')
        with self.assertRaises(exporter.InvalidBackup):
            self.emit()
        target.unlink()
        os.link(self.folder / 'admin.json', target)
        with self.assertRaises(exporter.InvalidBackup):
            self.emit()

    def test_public_permissions_rejected(self):
        (self.folder / 'credentials.key').chmod(0o644)
        with self.assertRaises(exporter.InvalidBackup):
            self.emit()

    def test_duplicate_manifest_key(self):
        self.manifest.write_text('{"a":"b","a":"c"}')
        with self.assertRaises(exporter.InvalidBackup):
            self.emit()

    def test_file_changes_during_export(self):
        real = exporter.HashReader.read
        target = self.folder / 'credentials.key'
        def change(reader, size):
            data = real(reader, size)
            if target.exists():
                target.unlink()
            return data
        with mock.patch.object(exporter.HashReader, 'read', change):
            with self.assertRaises((exporter.InvalidBackup, FileNotFoundError)):
                self.emit()

    @unittest.skipUnless(shutil.which('age') and shutil.which('age-keygen'), 'age unavailable locally')
    def test_encrypted_roundtrip(self):
        key = self.root / 'test-key.txt'
        subprocess.run(['age-keygen', '-o', str(key)], check=True, stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL)
        recipient = subprocess.check_output(['age-keygen', '-y', str(key)], text=True).strip()
        with tempfile.TemporaryFile() as ciphertext:
            with subprocess.Popen(['age', '-r', recipient], stdin=subprocess.PIPE, stdout=ciphertext) as age:
                self.emit(age.stdin)
                age.stdin.close()
                self.assertEqual(age.wait(timeout=20), 0)
            ciphertext.seek(0)
            decrypted = subprocess.check_output(['age', '-d', '-i', str(key)], stdin=ciphertext)
        self.assert_tar(decrypted)


if __name__ == '__main__':
    unittest.main()
