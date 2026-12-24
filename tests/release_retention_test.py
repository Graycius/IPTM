"""Verify the supported release window and offline distribution inventory."""

import hashlib
import json
from pathlib import Path
import re
import subprocess
import tempfile
import unittest
import zipfile

ROOT = Path(__file__).resolve().parents[1]
BUILD = ROOT / "build_output"
IPTM = "7.1.11"
MAILGUARD = "4.4.22"
MAILGUARD_BUILD = {"4.4.20", "4.4.21", MAILGUARD}
MAILGUARD_SOURCES = {"4.4.18", "4.4.19", "4.4.20"}


def sha(data, lf=False):
    if lf:
        data = data.replace(b"\r\n", b"\n")
    return hashlib.sha256(data).hexdigest()


class ReleaseWindow(unittest.TestCase):
    def test_supported_trees(self):
        self.assertEqual(
            {p.name for p in (BUILD / "iptm").iterdir() if p.is_dir()}, {IPTM}
        )
        self.assertEqual(
            {p.name for p in (BUILD / "mailguard").iterdir() if p.is_dir()},
            MAILGUARD_BUILD,
        )
        tracked = subprocess.check_output(
            ["git", "ls-files", "mailguard"], cwd=ROOT, text=True
        )
        self.assertEqual(
            {name.split("/")[1] for name in tracked.splitlines()},
            {*MAILGUARD_SOURCES, "setup", "sources", "README.md"},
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

    def test_required_archives(self):
        expected = {
            f"iptm/{IPTM}/IPTM_{IPTM}_{kind}_ATOM_N450.zip"
            for kind in ("SETUP_COMPLETO", "UPDATE")
        } | {
            f"mailguard/{version}/MailGuard_Rspamd_{version}_{kind}.zip"
            for version in MAILGUARD_BUILD
            for kind in (
                "AGGIORNAMENTO_COMPLETO",
                "SETUP_COMPLETO_QA",
                "SOURCE",
                "UPDATE_SSH",
            )
        }
        self.assertEqual(
            {p.relative_to(BUILD).as_posix() for p in BUILD.rglob("*.zip")}, expected
        )

    def check_inventory(self, paths, manifest):
        actual = {
            p.relative_to(manifest.parent).as_posix(): sha(
                p.read_bytes(), lf=p.suffix == ".patch"
            )
            for p in paths
        }
        expected = {}
        for line in manifest.read_text(encoding="utf-8").splitlines():
            digest, name = line.split("  ")
            self.assertNotIn(name, expected, str(manifest))
            expected[name] = digest
        self.assertTrue(expected, str(manifest))
        self.assertEqual(actual, expected, str(manifest))

    def test_inventory_requires_exact_relative_paths_and_digests(self):
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            manifest = root / "SHA256SUMS.txt"
            archive = root / "7.1.11/update.zip"
            archive.parent.mkdir()
            archive.write_bytes(b"fixture")
            digest = hashlib.sha256(archive.read_bytes()).hexdigest()
            valid = f"{digest}  7.1.11/update.zip\n"
            manifest.write_text(valid, encoding="utf-8")
            self.check_inventory([archive], manifest)
            for case, content in {
                "obsolete": valid + f"{digest}  7.1.10/update.zip\n",
                "basename only": f"{digest}  update.zip\n",
                "wrong digest": valid.replace(digest, "0" * 64),
                "missing": "",
                "duplicate": valid + valid,
            }.items():
                with self.subTest(case=case):
                    manifest.write_text(content, encoding="utf-8")
                    with self.assertRaises(AssertionError):
                        self.check_inventory([archive], manifest)

    def test_inventory(self):
        releases = [
            BUILD / "mailguard" / version for version in sorted(MAILGUARD_BUILD)
        ]
        for folder in (BUILD, BUILD / "iptm", BUILD / "mailguard", *releases):
            with self.subTest(folder=folder):
                self.check_inventory(folder.rglob("*.zip"), folder / "SHA256SUMS.txt")
        for archive in BUILD.rglob("*.zip"):
            with self.subTest(archive=archive.name), zipfile.ZipFile(archive) as z:
                self.assertIsNone(z.testzip())
                self.assertIn("_" + archive.parent.name + "_", archive.name)
        for release in releases:
            with self.subTest(release=release.name):
                self.check_inventory(
                    [p for p in release.glob("*.zip") if "_SETUP_" not in p.name],
                    release / "RELEASE_SHA256SUMS.txt",
                )
                with zipfile.ZipFile(
                    next(release.glob("*AGGIORNAMENTO_COMPLETO.zip"))
                ) as z:
                    runtime = next(release.glob("*UPDATE_SSH.zip"))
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
            dist / "SHA256SUMS.txt",
        )
        self.assertLessEqual(len(list(dist.glob("*.deb"))), 3)

    @staticmethod
    def setup_expected(version, name):
        raw = (
            (ROOT / "mailguard/setup" / name)
            .read_bytes()
            .replace(b"\r\n", b"\n")
        )
        if version == "4.4.20" or name not in ("README.md", "setup_clean.py"):
            return raw
        if name == "README.md":
            return raw.replace(b"4.4.20", version.encode())
        runtime = (
            BUILD
            / "mailguard"
            / version
            / f"MailGuard_Rspamd_{version}_UPDATE_SSH.zip"
        )
        runtime_sha = hashlib.sha256(runtime.read_bytes()).hexdigest()
        for old, new, count in (
            (b"4.4.18", version.encode(), 1),
            (b"4.4.20", version.encode(), 2),
            (b"register_4417", f"register_{version.replace('.', '')}".encode(), 1),
            (
                b"f8b292cc0f6e94c2fce0c2c5fd886636321e51c4a3d254cfc99e0cb9aa80cced",
                runtime_sha.encode(),
                1,
            ),
        ):
            if raw.count(old) != count:
                raise AssertionError(f"setup template {name}")
            raw = raw.replace(old, new)
        return raw

    def test_setup_matches_sources_and_uses_unix_newlines(self):
        for version in sorted(MAILGUARD_BUILD):
            folder = BUILD / "mailguard" / version
            with self.subTest(version=version), zipfile.ZipFile(
                next(folder.glob("*SETUP_COMPLETO_QA.zip"))
            ) as z:
                sums = json.loads(z.read("SETUP_SHA256.json"))
                self.assertEqual(set(sums), set(z.namelist()) - {"SETUP_SHA256.json"})
                for name, digest in sums.items():
                    raw = z.read(name)
                    self.assertEqual(hashlib.sha256(raw).hexdigest(), digest)
                    if name.endswith((".py", ".sh", ".lua")):
                        self.assertNotIn(b"\r", raw, name)
                    if (ROOT / "mailguard/setup" / name).is_file():
                        self.assertEqual(self.setup_expected(version, name), raw, name)


if __name__ == "__main__":
    unittest.main()
