#!/usr/bin/env python3
"""Build a test-only IPTM 7.0.1 candidate from the reviewed 7.0.0 baseline.

No live installation, network requests, service changes or repository writes.
Only the specified output directory and private staging directory are written.
"""
import argparse
import hashlib
import io
import json
import pathlib
import re
import stat
import subprocess
import sys
import tempfile
import zipfile

ROOT = pathlib.Path(__file__).resolve().parents[1]
BASE = "61ba00b3afaf6c2a1a96d19df8948484c058082d"
OLD = "7.0.0"
NEW = "7.0.1"
APPROVED = {
    "modules/03_rule_generation.php",
    "modules/28_system_monitoring.php",
    "assets/forms.js",
}
NATIVE = "IPTM_7.0.1_UPDATE_DA_7.0.0.zip"
SETUP = "IPTM_7.0.1_SETUP_COMPLETO.zip"
SOURCE = "IPTM_7.0.1_SORGENTI.zip"
SUMS = "IPTM_7.0.1_SHA256SUMS.txt"
DOC = "docs/releases/7.0.1-vpn-audit.md"
# Match standalone release versions; never alter IPs such as 127.0.0.1.
VERSION = re.compile(rb"(?<![0-9.])7\.0\.0(?![0-9]|\.[0-9])")


def need(ok, message):
    if not ok:
        raise RuntimeError(message)


def digest(data):
    return hashlib.sha256(data).hexdigest()


def read(path):
    p = ROOT / path
    need(p.is_file() and not p.is_symlink(), "Invalid source: " + path)
    return p.read_bytes()


def write(root, path, data):
    p = root / path
    p.parent.mkdir(parents=True, exist_ok=True)
    p.write_bytes(data)
    if path.endswith((".sh", ".run")) or path.endswith("/iptm-helper"):
        p.chmod(0o755)


def run(*args, **kwargs):
    return subprocess.run(args, check=True, **kwargs)


def base_read(path):
    return run("git", "-C", str(ROOT), "show", BASE + ":" + path,
               stdout=subprocess.PIPE).stdout


def bump(data):
    return VERSION.sub(NEW.encode(), data)


def manifest(data, native=False):
    m = {"sha256": {p: digest(data[p]) for p in sorted(data)}}
    if native:
        m.update(format="iptm-native", schema=1, version=NEW)
    return (json.dumps(m, indent=2, sort_keys=True) + "\n").encode()


def archive(data, name):
    buf = io.BytesIO()
    with zipfile.ZipFile(buf, "w", zipfile.ZIP_DEFLATED, compresslevel=9) as z:
        for path, raw in sorted(data.items()):
            p = pathlib.PurePosixPath(path)
            need(not p.is_absolute() and ".." not in p.parts, "Invalid archive path")
            i = zipfile.ZipInfo(path, (2026, 12, 15, 0, 0, 0))
            i.create_system = 3
            mode = 0o755 if path.endswith((".sh", ".run", "/iptm-helper")) else 0o644
            i.external_attr = (stat.S_IFREG | mode) << 16
            z.writestr(i, raw, compress_type=zipfile.ZIP_DEFLATED, compresslevel=9)
    raw = buf.getvalue()
    with zipfile.ZipFile(io.BytesIO(raw)) as z:
        expected = json.loads(z.read(name))["sha256"]
        need(z.testzip() is None, "ZIP CRC")
        need(len(z.namelist()) == len(set(z.namelist())), "Duplicate entry")
        need(set(z.namelist()) == set(expected) | {name}, "Manifest inventory")
        for path, h in expected.items():
            need(digest(z.read(path)) == h, "ZIP hash: " + path)
    return raw


def native():
    original = json.loads(read("native-manifest.json"))
    need(original["version"] == OLD and original["schema"] == 1, "Wrong baseline")
    need(read("native-manifest.json") == base_read("native-manifest.json"),
         "Baseline manifest modified")
    need(bump(b"127.0.0.1 v7.0.0 7.0.0.zip 17.0.0 7.0.0.1") ==
         b"127.0.0.1 v7.0.1 7.0.1.zip 17.0.0 7.0.0.1", "Version replacement")
    changed = set()
    data = {}
    for path, h in original["sha256"].items():
        raw = read(path)
        if digest(raw) != h:
            need(path in APPROVED, "Unexpected source drift: " + path)
            need(digest(base_read(path)) == h, "Incorrect base: " + path)
            changed.add(path)
        if path == "CHANGELOG.md":
            raw = (
                "## 7.0.1 — candidato al collaudo VPN, 2026-12-15\n\n"
                "- Profili WireGuard esclusivi: grant generici espliciti rimossi.\n"
                "- Selettore servizi locali e sincronizzazione del profilo.\n"
                "- Guardia WireGuard in DOCKER-USER; nessuna apertura automatica.\n"
                "- Nessuna modifica automatica di NAT, DNS, policy IoT o servizi.\n"
                "- Richiede collaudo operativo; non costituisce release stabile.\n\n"
            ).encode() + raw
        else:
            raw = bump(raw)
        data[path] = raw
    need(changed == APPROVED, "Missing reviewed source changes")
    need(b"APP_VERSION = '7.0.1'" in data["loader/iptables-manager.php"],
         "Loader version")
    need(b"const APP_VERSION = '7.0.1'" in data["modules/00_bootstrap.php"],
         "Bootstrap version")
    data["native-manifest.json"] = manifest(data, native=True)
    return data, archive(data, "native-manifest.json")


def verify_sources(data, stage):
    for path, raw in data.items():
        write(stage, path, raw)
    for path in data:
        if path.endswith(".php"):
            run("php", "-l", str(stage / path), stdout=subprocess.DEVNULL)
        elif path.endswith(".py"):
            compile(data[path], path, "exec")
    run("node", "--check", str(stage / "assets/forms.js"))
    run("bash", "-n", str(stage / "runtime/iptm-helper"))
    write(stage, "security/test_vpn_exclusive_701.php",
          read("security/test_vpn_exclusive_701.php"))
    run("php", str(stage / "security/test_vpn_exclusive_701.php"))


def setup(data, raw, stage, root_tests):
    payload = {}
    for path in ("install.sh", "uninstall.sh", "LEGGIMI.txt",
                 "setup/install.py", "setup/test_setup.py",
                 "setup/iptm-update-rescue.py"):
        b = bump(read("installer/" + path))
        if path == "setup/install.py":
            b, n = re.subn(rb"(?m)^SHA='[0-9a-f]{64}'$",
                           ("SHA='" + digest(raw) + "'").encode(), b)
            need(n == 1, "Setup checksum anchor")
        payload[path] = b
    payload["setup/native.zip"] = raw
    payload.update({"sorgenti/" + p: b for p, b in data.items()})
    payload["docs/RELEASE-GATE.md"] = read(DOC)
    # Preserve the existing optional add-ons without rebuilding or activating them.
    old_sums = {}
    for line in read("releases/IPTM_7.0.0_SHA256SUMS.txt").decode().splitlines():
        h, name = line.split()
        old_sums[name.lstrip("*")] = h
    for p in ("IPTM_IOT_DISCOVERY_1.0.2.run",
              "MailGuard_Rspamd_4.0.0_AGGIORNAMENTO_COMPLETO.zip"):
        b = read("releases/" + p)
        need(digest(b) == old_sums.get(p), "Add-on checksum: " + p)
        payload["add-on/" + p] = b
    payload["add-on/LEGGIMI.txt"] = (
        "Add-on 7.0.0 invariati, facoltativi e non installati automaticamente. "
        "MailGuard: aggiornamento di un'installazione esistente.\n"
    ).encode()
    for path, b in payload.items():
        write(stage, path, b)
    run("bash", str(stage / "install.sh"), "--verify-only")
    cmd = ["python3", "-B", str(stage / "setup/test_setup.py")]
    if root_tests:
        cmd.insert(0, "sudo")
    result = run(*cmd, stdout=subprocess.PIPE, stderr=subprocess.STDOUT)
    print(result.stdout.decode(), flush=True)
    payload["setup/TEST_SETUP.log"] = result.stdout
    payload["SETUP_SHA256.json"] = manifest(payload)
    return archive(payload, "SETUP_SHA256.json")


def main():
    parser = argparse.ArgumentParser()
    parser.add_argument("--out", type=pathlib.Path, required=True)
    parser.add_argument("--root-tests", action="store_true")
    args = parser.parse_args()
    args.out.mkdir(parents=True, exist_ok=True)
    need(not any(args.out.iterdir()), "Output must be empty")
    data, raw = native()
    with tempfile.TemporaryDirectory(prefix="iptm701-") as d:
        root = pathlib.Path(d)
        verify_sources(data, root / "native")
        setup_raw = setup(data, raw, root / "setup", args.root_tests)
    sources = dict(data)
    for path in (DOC, "security/build_701_candidate.py",
                 "security/test_vpn_exclusive_701.php"):
        sources[path] = read(path)
    sources["SOURCE_SHA256.json"] = manifest(sources)
    result = {NATIVE: raw, SETUP: setup_raw,
              SOURCE: archive(sources, "SOURCE_SHA256.json")}
    result[SUMS] = "".join(digest(b) + "  " + p + "\n"
                           for p, b in sorted(result.items())).encode()
    for path, b in result.items():
        write(args.out, path, b)
        print(path, digest(b), flush=True)


if __name__ == "__main__":
    main()
