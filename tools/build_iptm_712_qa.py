#!/usr/bin/env python3
"""Build a manifest-verified IPTM 7.1.14 QA setup and its exact native update.

Run only in an isolated CI runner or QA environment. No live installation,
publishing, version mutation, or writes to the checkout.
"""
import argparse
import hashlib
import importlib.util
import io
import json
from pathlib import Path
import subprocess
import sys
import tempfile
import zipfile

ROOT = Path(__file__).resolve().parents[1]
sys.path[:0] = [str(ROOT / "installer"), str(ROOT / "extensions")]
import build_setup_7035 as setup_builder
from native_update import parse_package, parse_archive, receive_web_archive, UpdateError, WEB_ARCHIVE_LIMIT

VERSION = "7.1.14"
BASELINES = (("7.1.0", "6f674f0c83a1820a8848ee7cf5fac8ee54cbabb9"),
             ("7.1.2", "764dd8d670aeb75583660c5a627127ad41136f30"),
             ("7.1.3", "e179dcb79e005f61a1cb6c0fbfb368c4f67c9627"),
             ("7.1.4", "9e6a1bb32fde51bcefc7427b3a29deab6202b83b"),
             ("7.1.5", "cc598745616efe482fb86a41f958ddba6d1a7e4a"),
             ("7.1.6", "8c19bc7"),
             ("7.1.7", "7ae7a0d"),
             ("7.1.8", "bfe4a91"),
             ("7.1.9", "5d52f00"),
             ("7.1.10", "a2b9534"),
             ("7.1.11", "ec9e917743fc45eb93c1a985aaa36f39dfba8996"),
             ("7.1.12", "ceab60ba36ad18d1da0f2fab969a0af7827703cc"),
             ("7.1.13", "1ff4390bcc1db153cc64d0755d7e97582cb141b6"))
SETUP = f"IPTM_{VERSION}_SETUP_COMPLETO_ATOM_N450.zip"
UPDATE = f"IPTM_{VERSION}_UPDATE_ATOM_N450.zip"


def sha(data):
    return hashlib.sha256(data).hexdigest()


def require(value, message):
    if not value:
        raise ValueError(message)


def verify_prior_updater(update, entries, previous_version, revision):
    # Test the actual prior parser, independently of the new stdin transport.
    def baseline(name):
        return subprocess.check_output(["git", "show", revision + ":" + name],
                                       cwd=ROOT, timeout=30)
    previous = json.loads(baseline("native-manifest.json"))
    require(previous["version"] == previous_version, "incorrect updater baseline")
    with tempfile.TemporaryDirectory(prefix="iptm-prior-") as work:
        for name in ("extensions/native_update.py", "extensions/command_transport.py"):
            data = baseline(name)
            require(sha(data) == previous["sha256"][name], "prior source drift: " + name)
            if name == "extensions/command_transport.py":
                require(data == entries[name], "previous transport dependency changed")
            (Path(work) / Path(name).name).write_bytes(data)
        spec = importlib.util.spec_from_file_location("prior_updater", Path(work)/"native_update.py")
        prior = importlib.util.module_from_spec(spec)
        spec.loader.exec_module(prior)
        require(update.stat().st_size <= prior.WEB_ARCHIVE_LIMIT, "prior upload limit")
        version, decoded = prior.parse_package(update, sha(update.read_bytes()))
        require(version == VERSION and decoded == entries,
                "previous updater did not accept exact checkout")


def verify_dashboard_upload(native, entries):
    data = receive_web_archive(io.BytesIO(native), str(len(native)))
    require(parse_archive(data) == (VERSION, entries), "incomplete stdin update")
    for payload, size in ((native[:-1], len(native)), (native+b'x', len(native)),
                          (b'', WEB_ARCHIVE_LIMIT+1), (b'?', -1), (b'x'*100, 100)):
        try:
            receive_web_archive(io.BytesIO(payload), str(size))
        except UpdateError:
            continue
        raise ValueError("invalid upload accepted")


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
    setup_builder.VERSION = VERSION
    setup_builder.NAME = SETUP
    setup_builder.build(out, test_root=True, external_test_log=True)
    with tempfile.TemporaryDirectory(prefix="iptm-715-rebuild-") as work:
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
    for previous_version, revision in BASELINES:
        require(tuple(map(int, previous_version.split("."))) < tuple(map(int, VERSION.split("."))),
                "target must have a separate release directory")
        verify_prior_updater(update, entries, previous_version, revision)
        print("Previous updater accepted the complete archive:", previous_version, "->", VERSION)
    verify_dashboard_upload(native, entries)
    version, decoded = parse_package(update, None)
    require(version == VERSION and decoded == entries,
            "current updater did not accept exact checkout")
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
