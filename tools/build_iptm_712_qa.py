#!/usr/bin/env python3
"""Build a manifest-verified IPTM 7.1.2 QA setup and its exact native update.

Run only in an isolated CI runner or QA environment. No live installation,
publishing, version mutation, or writes to the checkout.
"""
import argparse
import hashlib
import json
from pathlib import Path
import subprocess
import sys
import tempfile
import zipfile

ROOT = Path(__file__).resolve().parents[1]
sys.path[:0] = [str(ROOT / "installer"), str(ROOT / "extensions")]
import build_setup_7035 as setup_builder
from native_update import parse_package, WEB_ARCHIVE_LIMIT

VERSION = "7.1.2"
BASELINE = "6f674f0c83a1820a8848ee7cf5fac8ee54cbabb9"
SETUP = f"IPTM_{VERSION}_SETUP_COMPLETO_ATOM_N450.zip"
UPDATE = f"IPTM_{VERSION}_UPDATE_ATOM_N450.zip"


def sha(data):
    return hashlib.sha256(data).hexdigest()


def require(value, message):
    if not value:
        raise ValueError(message)


def build(out):
    require(not out.exists() and out != ROOT and ROOT not in out.parents,
            "new output directory outside checkout required")
    raw_manifest = setup_builder.read_source("native-manifest.json")
    manifest = json.loads(raw_manifest)
    require(manifest["version"] == VERSION and len(manifest["sha256"]) == 129,
            "unexpected candidate manifest")
    entries = {}
    for name, digest in manifest["sha256"].items():
        data = setup_builder.read_source(name)
        require(sha(data) == digest, "source drift: " + name)
        entries[name] = data
    # The canonical prior updater and transport must be unchanged. Verify
    # against the pinned 7.1.0 commit rather than assuming compatibility.
    for name in ("extensions/native_update.py", "extensions/command_transport.py"):
        before = subprocess.check_output(["git", "show", BASELINE + ":" + name],
                                         cwd=ROOT, timeout=30)
        require(before == entries[name], "previous updater dependency changed: " + name)
    setup_builder.VERSION = VERSION
    setup_builder.NAME = SETUP
    setup_builder.build(out, test_root=True, external_test_log=True)
    with tempfile.TemporaryDirectory(prefix="iptm-712-rebuild-") as work:
        repeat = Path(work)
        setup_builder.build(repeat, test_root=True, external_test_log=True)
        require((out / SETUP).read_bytes() == (repeat / SETUP).read_bytes(),
                "Non-reproducible IPTM setup or embedded update")
        print("Two independent IPTM builds are byte-identical.")
    with zipfile.ZipFile(out / SETUP) as z:
        require(z.testzip() is None, "setup archive CRC")
        native = z.read("setup/native.zip")
        sums = json.loads(z.read("SETUP_SHA256.json"))
        require(set(z.namelist()) == set(sums) | {"SETUP_SHA256.json"},
                "unexpected setup inventory")
        for name, digest in sums.items():
            require(sha(z.read(name)) == digest, "setup checksum mismatch: " + name)
    require(len(native) <= WEB_ARCHIVE_LIMIT, "web update limit")
    update = out / UPDATE
    with update.open("xb") as f:
        f.write(native)
    version, decoded = parse_package(update, sha(native))
    require(version == VERSION and decoded == entries,
            "previous updater did not accept exact checkout")
    with zipfile.ZipFile(update) as z:
        require(z.read("native-manifest.json") == raw_manifest and z.testzip() is None,
                "native manifest or CRC mismatch")
    (out / (UPDATE + ".sha256")).write_text(sha(native) + "  " + UPDATE + "\n")
    (out / "SOURCE_COMMIT.txt").write_bytes(
        subprocess.check_output(["git", "rev-parse", "HEAD"], cwd=ROOT, timeout=10))
    (out / "QA_ONLY.txt").write_text(
        "Candidato QA: nessun collaudo del gateway fisico, nessuna certificazione.\n")
    subprocess.run(["sha256sum", "-c", SETUP + ".sha256", UPDATE + ".sha256"],
                   cwd=out, check=True, timeout=30)
    print("Exact manifest, previous parser and setup/update identity verified.")


if __name__ == "__main__":
    p = argparse.ArgumentParser(description=__doc__)
    p.add_argument("--out", type=Path, required=True)
    build(p.parse_args().out.resolve())
