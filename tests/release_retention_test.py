"""Verify the supported release window and offline distribution inventory."""

import hashlib
import json
from pathlib import Path
import re
import subprocess
import unittest
import zipfile

ROOT = Path(__file__).resolve().parents[1]
BUILD = ROOT / "build_output"
IPTM = ("7.1.9", "7.1.10", "7.1.11")
MAILGUARD = ("4.4.18", "4.4.19", "4.4.20")


def text_sha(path):
    """Digest as stored in Git: text files are compared with LF endings."""
    data = path.read_bytes()
    if b"\0" not in data:
        try:
            data.decode("utf-8")
        except UnicodeDecodeError:
            pass
        else:
            data = data.replace(b"\r\n", b"\n")
    return hashlib.sha256(data).hexdigest()


def sha(data, lf=False):
    if lf:
        data = data.replace(b"\r\n", b"\n")
    return hashlib.sha256(data).hexdigest()


class ReleaseWindow(unittest.TestCase):
    def test_supported_trees(self):
        for product, versions in [("iptm", IPTM), ("mailguard", MAILGUARD)]:
            dirs = {p.name for p in (BUILD / product).iterdir() if p.is_dir()}
            self.assertEqual(dirs, set(versions))
        tracked = subprocess.check_output(
            ["git", "ls-files", "mailguard"], cwd=ROOT, text=True
        )
        self.assertEqual(
            {name.split("/")[1] for name in tracked.splitlines()},
            {*MAILGUARD, "setup", "sources", "README.md"},
        )
        self.assertFalse(
            any(
                re.fullmatch(r"\d+\.\d+\.\d+", p.name)
                for p in ROOT.iterdir()
                if p.is_dir() and p.name.startswith("7.")
            )
        )
        # installer/setup/native.zip is a build-time input regenerated from
        # native-manifest.json by installer/build_setup_7035.py; it is not a
        # versioned release tree. Only versioned trees are checked above.

    def check_inventory(self, paths, sums):
        actual = {p.name: text_sha(p) for p in paths}
        expected = {}
        for path in sums:
            for line in path.read_text().splitlines():
                digest, name = line.split("  ")
                self.assertNotIn(name, expected)
                expected[name] = digest
        self.assertTrue(expected)
        self.assertEqual(actual, expected)

    def test_inventory(self):
        for folder in (BUILD, BUILD / "iptm", BUILD / "mailguard"):
            self.check_inventory(folder.rglob("*.zip"), [folder / "SHA256SUMS.txt"])
        for archive in BUILD.rglob("*.zip"):
            with self.subTest(archive=archive.name), zipfile.ZipFile(archive) as z:
                self.assertIsNone(z.testzip())
                self.assertIn("_" + archive.parent.name + "_", archive.name)
        for version in MAILGUARD:
            folder = BUILD / "mailguard" / version
            self.check_inventory(
                [p for p in folder.glob("*.zip") if "_SETUP_" not in p.name],
                [folder / "RELEASE_SHA256SUMS.txt"],
            )
            with zipfile.ZipFile(next(folder.glob("*AGGIORNAMENTO_COMPLETO.zip"))) as z:
                runtime = next(folder.glob("*UPDATE_SSH.zip"))
                self.assertEqual(z.read(runtime.name), runtime.read_bytes())

    def test_companions(self):
        discovery = ROOT / "discovery"
        runs = list(discovery.glob("*.run"))
        self.assertLessEqual(len(runs), 3)
        expected = {p.name: sha(p.read_bytes(), True) for p in runs}
        for name in ("SHA256SUMS.txt", "SHA256SUMS_1.0.2.txt"):
            lines = (discovery / name).read_text().splitlines()
            self.assertEqual(
                {name: digest for digest, name in (line.split("  ") for line in lines)},
                expected,
                name,
            )
        dist = ROOT / "suricata-atom/dist"
        self.check_inventory(
            [p for p in dist.iterdir() if p.suffix in (".deb", ".patch", ".zip")],
            [dist / "SHA256SUMS.txt"],
        )
        self.assertLessEqual(len(list(dist.glob("*.deb"))), 3)

    def test_setup_matches_sources_and_uses_unix_newlines(self):
        folder = BUILD / "mailguard" / MAILGUARD[-1]
        with zipfile.ZipFile(next(folder.glob("*SETUP_COMPLETO_QA.zip"))) as z:
            sums = json.loads(z.read("SETUP_SHA256.json"))
            self.assertEqual(set(sums), set(z.namelist()) - {"SETUP_SHA256.json"})
            for name, digest in sums.items():
                raw = z.read(name)
                self.assertEqual(hashlib.sha256(raw).hexdigest(), digest)
                if name.endswith((".py", ".sh", ".lua")):
                    self.assertNotIn(b"\r", raw, name)
                    source = ROOT / "mailguard/setup" / name
                    if not source.exists():
                        source = ROOT / "mailguard" / MAILGUARD[-1] / name
                    self.assertEqual(
                        source.read_bytes().replace(b"\r\n", b"\n"), raw, name
                    )


if __name__ == "__main__":
    unittest.main()
