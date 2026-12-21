#!/usr/bin/env python3
"""Reproduce the audited candidate without applying it or publishing a release."""

import argparse
import hashlib
import json
from pathlib import Path
import subprocess
import sys
import tempfile
import zipfile

ROOT = Path(__file__).resolve().parents[1]
VERSION = "4.4.13"
PREFIX = f"MailGuard_Rspamd_{VERSION}_"
BUILDER = ROOT / "mailguard/sources/build_4413.py"
STAGE = ROOT / "mailguard" / VERSION
BASE = ROOT / "mailguard" / "4.4.12"
EXPECTED = {
    "UPDATE_SSH": "66343b6540c10a2b02956626dc51ccc42cbbc6c8f198745e95720a947de40ad3",
    "SOURCE": "b28b4e7c52fc34c85e4f48d234c7e03f880f9368bd45cb07c269307f2a0161a7",
}


def need(ok, message):
    if not ok:
        raise ValueError(message)


def sha(data):
    return hashlib.sha256(data).hexdigest()


def build(out, stage, base):
    need(
        not out.exists() and out != ROOT and ROOT not in out.parents,
        "Output must be a new directory outside the checkout",
    )
    subprocess.run(
        [
            sys.executable,
            "-B",
            str(BUILDER),
            "--source-root",
            str(stage / "src"),
            "--out",
            str(out),
        ],
        check=True,
        timeout=60,
    )
    runtime = out / (PREFIX + "UPDATE_SSH.zip")
    for suffix, digest in EXPECTED.items():
        path = out / (PREFIX + suffix + ".zip")
        need(sha(path.read_bytes()) == digest, "Audited candidate drift: " + path.name)
    names = (
        "INSTALLA.sh",
        "README.md",
        "backup_admin.py",
        "build_4413.py",
        "full_update.py",
        "install_401.py",
        "install_4413.py",
        "update_worker.py",
    )
    paths = [stage / n for n in names] + sorted(
        (stage / "src/mailguard_modules316").glob("*.py")
    )
    need(len(paths) == 32, "Source inventory mismatch")
    entries = {}
    for p in paths:
        need(p.is_file() and not p.is_symlink(), "Unsafe source: " + p.name)
        entries[p.relative_to(stage).as_posix()] = p.read_bytes()
    entries[runtime.name] = runtime.read_bytes()
    complete = out / (PREFIX + "AGGIORNAMENTO_COMPLETO.zip")
    with zipfile.ZipFile(complete, "x", zipfile.ZIP_DEFLATED, compresslevel=6) as z:
        for name, data in sorted(entries.items()):
            info = zipfile.ZipInfo(name, (2026, 12, 16, 0, 0, 0))
            info.create_system = 3
            info.external_attr = 0o100644 << 16
            info.compress_type = zipfile.ZIP_DEFLATED
            z.writestr(info, data)
    with zipfile.ZipFile(complete) as z:
        need(
            z.testzip() is None and set(z.namelist()) == set(entries),
            "Complete ZIP mismatch",
        )
        need(
            all(z.read(n) == data for n, data in entries.items()),
            "Complete source mismatch",
        )
    # Use the *previous* updater to verify the complete archive contract.
    with tempfile.TemporaryDirectory(prefix="mg4413-verify-") as td:
        code = (
            "from pathlib import Path; import sys; import full_update; "
            'p=full_update.extract_verified(Path(sys.argv[1]).read_bytes(),"4.4.13",Path(sys.argv[2])); '
            'print(p.name); assert p.name=="install_4413.py"'
        )
        subprocess.run(
            [sys.executable, "-B", "-c", code, str(complete), td],
            cwd=base,
            check=True,
            timeout=60,
        )
        subprocess.run(
            [sys.executable, "-B", str(Path(td) / "install_4413.py"), "--verify-only"],
            cwd=td,
            check=True,
            timeout=120,
        )
    sums = "".join(
        sha(p.read_bytes()) + "  " + p.name + "\n" for p in sorted(out.glob("*.zip"))
    )
    (out / "SHA256SUMS.txt").write_text(sums)
    (out / "QA_ONLY.txt").write_text(
        "QA candidate only; no live IMAP, systemd or gateway certification.\n"
    )
    print(sums, end="")


if __name__ == "__main__":
    p = argparse.ArgumentParser(description=__doc__)
    p.add_argument("--out", type=Path, required=True)
    p.add_argument(
        "--stage",
        type=Path,
        default=ROOT / "mailguard" / VERSION,
        help="directory with the 4.4.13 payload and src/ tree",
    )
    p.add_argument(
        "--base",
        type=Path,
        default=ROOT / "mailguard" / "4.4.12",
        help="directory with the previous 4.4.12 full_update.py",
    )
    a = p.parse_args()
    build(a.out.resolve(), a.stage.resolve(), a.base.resolve())
