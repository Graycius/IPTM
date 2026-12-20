#!/usr/bin/env python3
"""Build a clean-install candidate from the checked-out, manifest-verified IPTM 7.0.35 source.

Does not modify the source tree, historical setup or installed firewall.
Run as an ordinary user; the CI runner invokes the isolated test suite as root.
"""
import argparse
import hashlib
import json
import pathlib
import re
import shutil
import stat
import subprocess
import sys
import tempfile
import zipfile

ROOT = pathlib.Path(__file__).resolve().parents[1]
VERSION = "7.0.35"
MAX_ARCHIVE = 18 * 1024 * 1024
NAME = f"IPTM_{VERSION}_SETUP_COMPLETO_ATOM_N450.zip"

def require(ok, message):
    if not ok:
        raise ValueError(message)

def sha(data):
    return hashlib.sha256(data).hexdigest()

def replace_once(text, old, new):
    require(text.count(old) == 1, f"Unexpected template drift: {old}")
    return text.replace(old, new)

def read_source(name):
    rel = pathlib.PurePosixPath(name)
    require(not rel.is_absolute() and ".." not in rel.parts and name == rel.as_posix(), "Unsafe source path")
    path = ROOT / name
    require(path.is_file() and all(not p.is_symlink() for p in (path, *path.parents) if p != ROOT.parent), f"Invalid source: {name}")
    return path.read_bytes()

def make_zip(path, entries):
    with zipfile.ZipFile(path, "x", compression=zipfile.ZIP_DEFLATED, compresslevel=6) as z:
        for name, data in sorted(entries.items()):
            info = zipfile.ZipInfo(name, (2026, 12, 15, 0, 0, 0))
            info.create_system = 3
            info.external_attr = (stat.S_IFREG | 0o644) << 16
            info.compress_type = zipfile.ZIP_DEFLATED
            z.writestr(info, data, compresslevel=6)
    with zipfile.ZipFile(path) as z:
        require(z.testzip() is None and set(z.namelist()) == set(entries), "Archive verification failed")

def run(*args, **kw):
    subprocess.run([str(x) for x in args], check=True, **kw)

def build(out, test_root, *, external_test_log=False):
    manifest_bytes = read_source("native-manifest.json")
    manifest = json.loads(manifest_bytes)
    require(manifest["version"] == VERSION and len(manifest["sha256"]) == 129, "Unexpected native version/component count")
    entries = {}
    for name, expected in manifest["sha256"].items():
        raw = read_source(name)
        require(sha(raw) == expected, f"Manifest mismatch: {name}")
        entries[name] = raw
    entries["native-manifest.json"] = manifest_bytes
    out.mkdir(parents=True, exist_ok=True)
    require(not (out / NAME).exists(), "Refusing to overwrite an existing package")
    with tempfile.TemporaryDirectory(prefix="iptm-clean-build-") as work:
        stage = pathlib.Path(work)
        stage.chmod(0o755)
        setup = stage / "setup"
        setup.mkdir()
        native = setup / "native.zip"
        make_zip(native, entries)
        if "extensions/security_stack.py" in entries and b"ATOM_DEB =" in entries["extensions/security_stack.py"]:
            atom = read_source("suricata-atom/dist/suricata-atom-amd64.deb")
            require(sha(atom) == "de46a6f0eab4efccd420ef574bc042e03a0204de3ed160d6c9404e5262eeae41",
                    "Unexpected Atom3 digest")
            (setup / "suricata-atom-amd64.deb").write_bytes(atom)
        require(native.stat().st_size <= 8 * 1024 * 1024, "Native archive exceeds existing web upload limit")
        for name in ("install.sh", "uninstall.sh", "setup/iptm-update-rescue.py"):
            (stage / name).write_bytes(read_source("installer/" + name))
        source = read_source("installer/setup/install.py").decode()
        source = replace_once(source, "VERSION='7.0.0'", f"VERSION='{VERSION}'")
        source = source.replace("IPTM 7.0.0", f"IPTM {VERSION}")
        source, n = re.subn(r"(?m)^SHA='[0-9a-f]{64}'$", f"SHA='{sha(native.read_bytes())}'", source)
        require(n == 1, "Installer archive digest anchor missing")
        source = replace_once(source, "s.st_size>2*1024*1024", "not 1<=s.st_size<=18*1024*1024")
        source = replace_once(source, "raw=f.read(2*1024*1024+1)", """raw=f.read(18*1024*1024+1)
        end=os.fstat(f.fileno())
        if s.st_nlink!=1 or len(raw)!=s.st_size or (s.st_size,s.st_ctime_ns,s.st_mtime_ns,s.st_nlink)!=(end.st_size,end.st_ctime_ns,end.st_mtime_ns,end.st_nlink): raise ValueError('Archivio nativo modificato durante la lettura')""")
        (setup / "install.py").write_text(source)
        tests = read_source("installer/setup/test_setup.py").decode()
        tests = replace_once(tests, "7.0.0/extensions/notification_worker.py", VERSION + "/extensions/notification_worker.py")
        tests = replace_once(tests, "manifest['version'],'7.0.0'", f"manifest['version'],'{VERSION}'")
        tests = replace_once(tests, "self.assertEqual(len(data),127)", "self.assertEqual(len(data),129)")
        (setup / "test_setup.py").write_text(tests)
        for name, raw in entries.items():
            dest = stage / "sorgenti" / name
            dest.parent.mkdir(parents=True, exist_ok=True)
            dest.write_bytes(raw)
            if name.endswith(".php"):
                run("php", "-l", dest, stdout=subprocess.DEVNULL)
            elif name.endswith(".py"):
                compile(raw, name, "exec")
            elif name.endswith(".js"):
                run("node", "--check", dest, stdout=subprocess.DEVNULL)
            elif name == "runtime/iptm-helper":
                run("bash", "-n", dest)
        run("bash", "-n", stage / "install.sh")
        run("bash", "-n", stage / "uninstall.sh")
        run("bash", stage / "install.sh", "--verify-only")
        command = [sys.executable, "-B", str(setup / "test_setup.py")]
        if test_root:
            command = ["sudo", "-n", *command]
        else:
            require(__import__("os").geteuid() == 0, "Root isolated setup tests required; use --ci-root-tests on an ephemeral CI runner")
        result = subprocess.run(command, stdout=subprocess.PIPE, stderr=subprocess.STDOUT, check=False)
        sys.stdout.buffer.write(result.stdout)
        require(result.returncode == 0, "Isolated installer tests failed")
        # Test timings are evidence for the run, not part of a reproducible ZIP.
        # Keep the original layout for historical callers.
        log_dir = out if external_test_log else setup
        (log_dir / "TEST_SETUP.log").write_bytes(result.stdout)
        (stage / "LEGGIMI.txt").write_text(
            f"IPTM {VERSION} - setup per host pulito DietPi/Debian amd64.\n"
            "Non usare come aggiornamento. Nessun add-on viene installato automaticamente.\n"
            "Verifica automatica inclusa: bash install.sh --verify-only\n"
            "Installazione: sudo bash install.sh\n"
            "Default HTTP loopback; per LAN indicare --bind IP_PRIVATO --allow RETE_CIDR.\n"
            "Istanza lighttpd dedicata: --web-server lighttpd. HTTPS facoltativo: --https --https-name HOST.\n"
            "IPTM > IPS: scegliere Debian o Atom3. Il DEB incluso è solo predisposto.\n"
            "HTTP non cifra credenziali e sessioni: non esporre su Internet.\n"
            "Backup e console locale prima del collaudo; nessuna policy applicata automaticamente.\n"
            "Il runtime AI incluso richiede glibc >= 2.38; il motore nativo non ne dipende.\n"
            "Test isolati, non una certificazione del gateway reale.\n")
        package = {p.relative_to(stage).as_posix():p.read_bytes() for p in stage.rglob("*") if p.is_file()}
        package["SETUP_SHA256.json"] = (json.dumps({k:sha(v) for k,v in sorted(package.items())},indent=2)+"\n").encode()
        # Build in a private staging directory and publish only a completed archive.
        final = stage / NAME
        make_zip(final, package)
        shutil.copyfile(final, out / NAME)
        (out / (NAME + ".sha256")).write_text(f"{sha(final.read_bytes())}  {NAME}\n")
        print(f"Verified setup candidate: {out / NAME}")

if __name__ == "__main__":
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--out", type=pathlib.Path, required=True)
    parser.add_argument("--ci-root-tests", action="store_true", help="Run isolated ownership tests via sudo on an ephemeral runner")
    args = parser.parse_args()
    build(args.out.resolve(), args.ci_root_tests)
