#!/usr/bin/env python3
"""Build a reproducible 4.4.20 QA kit. No installation, publishing or network."""

import argparse
import hashlib
import json
import os
from pathlib import Path
import subprocess
import sys
import tempfile
import zipfile

ROOT = Path(__file__).resolve().parents[1]
VERSION = "4.4.20"
PREFIX = f"MailGuard_Rspamd_{VERSION}_"
STAGE = ROOT / "mailguard" / VERSION
RUNTIME = PREFIX + "UPDATE_SSH.zip"
COMPLETE = PREFIX + "AGGIORNAMENTO_COMPLETO.zip"
SETUP = PREFIX + "SETUP_COMPLETO_QA.zip"
SETUP_SRC = ROOT / "mailguard/setup"
RUNTIME_SHA = "f8b292cc0f6e94c2fce0c2c5fd886636321e51c4a3d254cfc99e0cb9aa80cced"
# Canonical LF setup sources (4.4.20); CRLF is normalized before hashing/building.
SETUP_SHA = {
    "INSTALLA.sh": "8f2595ddbd9bd09d778e4b5a62fe13eb5466ffc682e49356b0140b2867aa7738",
    "README.md": "0e99b228d70d39e5a7f8f0a6aeccc07e3c269654ab600eebc9ca097a592f5507",
    "setup_clean.py": "70a1c5d985a54a576cd199d81c2b2a68224fe60c2a83249ce3c89216223302af",
    "scheduled_backup.py": "b41b065707234b041f1e6964815d5d026dd5325b2f212a8212e4f3c4847e9537",
    "imap-policy.lua": "3c6b59ad497ada0a673e9468b56d016b2f1f8086f9b9b1ada384ce02a2091fbe",
    "rspamd-probe.py": "5a316bfacc6c2861caa68900f9cbfc0c8e2e605fee72b17e7f7218ad3105a9b8",
}


def need(ok, message):
    if not ok:
        raise ValueError(message)


def sha(data):
    return hashlib.sha256(data).hexdigest()


def write_zip(path, entries):
    with zipfile.ZipFile(path, "x") as z:
        for name, data in sorted(entries.items()):
            info = zipfile.ZipInfo(name, (2026, 12, 17, 0, 0, 0))
            info.create_system = 3
            info.external_attr = 0o100644 << 16
            info.compress_type = zipfile.ZIP_DEFLATED
            z.writestr(info, data, compresslevel=6)
    with zipfile.ZipFile(path) as z:
        need(
            z.namelist() == sorted(entries) and z.testzip() is None,
            "ZIP inventory: " + path.name,
        )
        need(
            all(z.read(n) == data for n, data in entries.items()),
            "ZIP contents: " + path.name,
        )


def clean_setup(out, update, version=VERSION):
    # Every setup member is version-independent except the four files shared
    # with the update archive; read the reviewed LF sources directly so the
    # ZIP never inherits Windows CRLF from the checkout.
    files = {}
    for name, expected in SETUP_SHA.items():
        raw = (SETUP_SRC / name).read_bytes().replace(b"\r\n", b"\n")
        need(sha(raw) == expected, "Setup source drift: " + name)
        if version != VERSION:
            from mailguard_candidate import setup_source

            raw = setup_source(name, raw)
        files[name] = raw
    for name in (
        "backup_admin.py",
        "full_update.py",
        "install_401.py",
        "update_worker.py",
        RUNTIME.replace(VERSION, version),
    ):
        files[name] = update[name]
    sums = {n: sha(b) for n, b in sorted(files.items())}
    files["SETUP_SHA256.json"] = (json.dumps(sums, indent=2) + "\n").encode()
    write_zip(out / SETUP.replace(VERSION, version), files)


def assemble(out, stage=STAGE, version=VERSION, runtime_sha=RUNTIME_SHA):
    compact = version.replace(".", "")
    runtime = RUNTIME.replace(VERSION, version)
    subprocess.run(
        [sys.executable, "-B", stage / f"build_{compact}.py", "--out", out],
        check=True,
        timeout=60,
    )
    names = (
        "INSTALLA.sh",
        "README.md",
        "backup_admin.py",
        f"build_{compact}.py",
        "full_update.py",
        "install_401.py",
        f"install_{compact}.py",
        "update_worker.py",
    )
    paths = [stage / n for n in names] + sorted(
        (stage / "src/mailguard_modules316").glob("*.py")
    )
    need(len(paths) == 32, "Source inventory mismatch")
    update = {}
    for p in paths:
        need(p.is_file() and not p.is_symlink(), "Unsafe source: " + p.name)
        update[p.relative_to(stage).as_posix()] = p.read_bytes()
    update[runtime] = (out / runtime).read_bytes()
    need(sha(update[runtime]) == runtime_sha, "Candidate runtime drift")
    write_zip(out / COMPLETE.replace(VERSION, version), update)
    clean_setup(out, update, version)
    # Match the exact inventory name consumed by the installed web worker.
    sums = "".join(
        sha(p.read_bytes()) + "  " + p.name + "\n" for p in sorted(out.glob("*.zip"))
    )
    # The published release contract covers runtime, source and update only.
    # Setup QA is a separate deliverable and stays in the local QA inventory.
    release_sums = "".join(
        line
        for line in sums.splitlines(keepends=True)
        if not line.endswith("  " + SETUP.replace(VERSION, version) + "\n")
    )
    (out / "RELEASE_SHA256SUMS.txt").write_text(release_sums)
    return sums


def build(out, stage=STAGE, version=VERSION, runtime_sha=RUNTIME_SHA):
    need(
        not out.exists() and out != ROOT and ROOT not in out.parents,
        "Output must be a new directory outside the checkout",
    )
    sums = assemble(out, stage, version, runtime_sha)
    with tempfile.TemporaryDirectory(prefix="mg4420-rebuild-") as td:
        second = Path(td)
        need(
            assemble(second, stage, version, runtime_sha) == sums,
            "Non-reproducible MailGuard inventory",
        )
        for path in out.glob("*.zip"):
            need(
                path.read_bytes() == (second / path.name).read_bytes(),
                "Non-reproducible candidate: " + path.name,
            )
    with tempfile.TemporaryDirectory(prefix="mg4420-setup-") as td:
        with zipfile.ZipFile(out / SETUP.replace(VERSION, version)) as z:
            z.extractall(td)
        if os.name == "posix":
            subprocess.run(
                ["bash", "INSTALLA.sh", "--verify-only"], cwd=td, check=True, timeout=60
            )
        else:
            # The installer is Debian-specific; POSIX verification is a CI gate.
            print("SKIP: verifica setup POSIX non eseguibile su questo host")
    if os.name == "posix":
        for previous in ("4.4.15", "4.4.16", "4.4.17", "4.4.18", "4.4.19", "4.4.20"):
            if previous == version:
                break
            subprocess.run(
                [
                    sys.executable,
                    "-B",
                    ROOT / "tests/test_mailguard_4420_updater.py",
                    previous,
                    out,
                    version,
                ],
                check=True,
                timeout=150,
            )
    else:
        # The updater chain uses POSIX locks and systemd semantics; CI Linux runs it.
        print(
            "SKIP: test updater POSIX non eseguibile su questo host (CI Linux lo esegue)"
        )
    # Local QA adds the direct shell helper later. The release-format inventory
    # stays separate from setup and direct helper checksums.
    (out / "SHA256SUMS.txt").write_text(sums)
    (out / "QA_ONLY.txt").write_text(
        "QA candidate only. No live IMAP, systemd or gateway certification.\n"
    )
    (out / "SOURCE_COMMIT.txt").write_bytes(
        subprocess.check_output(["git", "rev-parse", "HEAD"], cwd=ROOT, timeout=10)
    )
    print(sums, end="")


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--out", type=Path, required=True)
    build(parser.parse_args().out.resolve())
