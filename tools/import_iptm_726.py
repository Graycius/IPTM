#!/usr/bin/env python3
"""Import the exact audited IPTM 7.0.26 archives. Never deploy to a host."""
import hashlib
import io
import json
import re
import stat
import subprocess
import sys
import zipfile
from pathlib import Path

OUTER = "IPTM_7.0.26_CUMULATIVO_DA_7.0.8_ATOM_N450.zip"
FINAL = "IPTM_7.0.26_UPDATE_ATOM_N450.zip"
BRIDGE = "IPTM_7.0.17_BRIDGE_DA_7.0.8.zip"
DOSSIER = "IPTM_7.0.26_DOSSIER_ASSURANCE.zip"
SUMS = "IPTM_7.0.26_SHA256SUMS.txt"
MANIFEST = "native-manifest.json"
PIN = {
    OUTER: "e5d4533a9d15a5ebecc8be51928b11a8939ad197876ff637ea94825991f2858d",
    FINAL: "ae993b97d3b0b332d45e19c87c1c10a133c148faf5638642e98685930b2b247c",
    BRIDGE: "d3e9c88a350a15e7b27e869cc0e98041f994fefa482199f9d0488446cfbb2681",
    DOSSIER: "0f153d3467a8cf00aa824115fea14474a8130a1573935758ca45dc653e30fd53",
}
RUNTIME = "extensions/llama_server.bin"
RUNTIME_SHA = "9e82ad45828321baa850cc571de05b6c5e5f43d692d1632f399d5347de39ba87"
PATH = re.compile(r"(?:modules/[0-9]{2}_[a-z0-9_]+\.php|actions/[a-z_]+\.php|assets/[a-z]+\.(?:css|js)|extensions/[a-z0-9_]+\.py|runtime/iptm-[a-z-]+(?:\.py)?|loader/iptables-manager\.php|CHANGELOG\.md|extensions/llama_server\.bin|extensions/llama_notices\.txt)")
HEX = re.compile(r"[a-f0-9]{64}")


def need(ok, message):
    if not ok:
        raise SystemExit(message)


def sha(data):
    return hashlib.sha256(data).hexdigest()


def pairs(items):
    result = {}
    for k, v in items:
        need(k not in result, "Duplicate JSON key")
        result[k] = v
    return result


def manifest(raw, version, count):
    m = json.loads(raw, object_pairs_hook=pairs)
    need(isinstance(m, dict) and set(m) == {"format", "schema", "version", "sha256"}, "Bad manifest")
    need(m["format"] == "iptm-native" and type(m["schema"]) is int and m["schema"] == 1, "Bad format")
    need(m["version"] == version, "Unexpected manifest version")
    d = m["sha256"]
    need(isinstance(d, dict) and len(d) == count, "Bad manifest count")
    need(all(PATH.fullmatch(k) and isinstance(v, str) and HEX.fullmatch(v) for k, v in d.items()), "Bad manifest path or digest")
    need(sum(k.startswith("modules/") for k in d) == 43, "Incomplete modules")
    return d


def safe(p):
    p = Path(p)
    need(not p.is_symlink() and all(not x.is_symlink() for x in p.parents), "Symlink: " + str(p))
    return p


def read(p, limit):
    p = safe(p)
    need(p.is_file() and 0 < p.stat().st_size <= limit, "Missing or oversized: " + str(p))
    data = p.read_bytes()
    need(len(data) <= limit, "Read limit")
    return data


def pinned(name, folder):
    data = read(Path(folder) / name, 12 * 1024 * 1024)
    need(sha(data) == PIN[name], "Pinned digest mismatch: " + name)
    return data


def archive(raw, allowed, limit, count):
    with zipfile.ZipFile(io.BytesIO(raw)) as z:
        entries = z.infolist()
        names = [e.filename for e in entries]
        need(len(names) == count and len(set(names)) == count, "ZIP member count")
        need(sum(e.file_size for e in entries) <= limit, "ZIP expansion limit")
        for e in entries:
            need(e.filename == e.orig_filename and allowed(e.filename) and not e.is_dir()
                 and not e.flag_bits & 1 and e.compress_type in (zipfile.ZIP_STORED, zipfile.ZIP_DEFLATED)
                 and stat.S_IFMT(e.external_attr >> 16) in (0, stat.S_IFREG), "ZIP forbidden member")
        return {e.filename: z.read(e) for e in entries}


def native(raw, version, count):
    files = archive(raw, lambda n: n == MANIFEST or PATH.fullmatch(n), 24 * 1024 * 1024, count + 1)
    raw_manifest = files.pop(MANIFEST)
    digests = manifest(raw_manifest, version, count)
    need(set(files) == set(digests), "Manifest membership mismatch")
    need(all(sha(b) == digests[n] for n, b in files.items()), "Native digest mismatch")
    return raw_manifest, files


def packages(folder):
    outer = pinned(OUTER, folder)
    dossier = pinned(DOSSIER, folder)
    with zipfile.ZipFile(io.BytesIO(dossier)) as z:
        need(z.testzip() is None, "Dossier CRC failure")
    parts = archive(outer, lambda n: n in {FINAL, BRIDGE, "aggiorna.py", "LEGGIMI.txt"}, 12 * 1024 * 1024, 4)
    for n in (FINAL, BRIDGE):
        need(n in parts and sha(parts[n]) == PIN[n], "Inner ZIP digest mismatch")
    native(parts[BRIDGE], "7.0.17", 127)
    raw, files = native(parts[FINAL], "7.0.26", 129)
    need(RUNTIME in files and sha(files[RUNTIME]) == RUNTIME_SHA and files[RUNTIME].startswith(b"\x7fELF\x02\x01"), "Runtime mismatch")
    return raw, files, {OUTER: outer, DOSSIER: dossier, FINAL: parts[FINAL], BRIDGE: parts[BRIDGE]}


def source_check(raw, files):
    need(read(MANIFEST, 100000) == raw, "Repository manifest differs from release")
    for n, b in files.items():
        p = safe(n)
        need(read(p, 32 * 1024 * 1024) == b, "Repository file differs: " + n)
        if n.endswith(".py"):
            compile(b, n, "exec")
        elif n.endswith(".php"):
            subprocess.run(["php", "-l", n], check=True, stdout=subprocess.DEVNULL, timeout=40)
        elif n.endswith(".js"):
            subprocess.run(["node", "--check", n], check=True, stdout=subprocess.DEVNULL, timeout=40)
        elif n == "runtime/iptm-helper":
            subprocess.run(["bash", "-n", n], check=True, timeout=40)
    sys.path.insert(0, str(Path("extensions").resolve()))
    import native_update
    for n, v, count in [(BRIDGE, "7.0.17", 127), (FINAL, "7.0.26", 129)]:
        version, data = native_update.parse_package(Path("releases") / n, PIN[n])
        need(version == v and len(data) == count, "Native parser failed")
    print("129 native members, 125 syntax checks and both native packages verified")


def checksum_text():
    return "".join(f"{h}  {n}\n" for n, h in PIN.items())


def run(mode):
    need(mode in {"import", "verify"}, "Usage: import_iptm_726.py import|verify")
    folder = Path(".") if mode == "import" else Path("releases")
    raw, files, blobs = packages(folder)
    if mode == "import":
        old = manifest(read(MANIFEST, 100000), "7.0.0", 127)
        for n, h in old.items():
            need(sha(read(n, 32 * 1024 * 1024)) == h, "Managed source drift; abort: " + n)
        for n in files:
            p = safe(n)
            need(n in old or not p.exists(), "Unmanaged collision: " + n)
        release = safe("releases")
        need(not release.exists() or release.is_dir(), "Bad release directory")
        for n in [*blobs, SUMS]:
            need(not safe(release / n).exists(), "Asset already exists: " + n)
        readme = read("README.md", 2 * 1024 * 1024).decode("utf-8")
        marker = "## IPTM 7.0.26"
        need(marker not in readme, "README already contains release")
        for n in set(old) - set(files):
            safe(n).unlink()
        for n, b in files.items():
            p = safe(n)
            p.parent.mkdir(parents=True, exist_ok=True)
            p.write_bytes(b)
        Path(MANIFEST).write_bytes(raw)
        release.mkdir(exist_ok=True)
        for n, b in blobs.items():
            (release / n).write_bytes(b)
        (release / SUMS).write_text(checksum_text(), encoding="utf-8")
        note = "\n## IPTM 7.0.26\n\nCandidato al collaudo controllato (Atom N450). [Release e download](https://github.com/Graycius/IPTM/releases/tag/v7.0.26) · [Documentazione](docs/releases/7.0.26.md). MailGuard e gli altri add-on non sono sostituiti dall'aggiornamento nativo.\n\n"
        first, sep, rest = readme.partition("\n")
        need(bool(sep), "README format")
        Path("README.md").write_text(first + "\n" + note + rest, encoding="utf-8")
        for n in (OUTER, DOSSIER):
            Path(n).unlink()
    for n, b in blobs.items():
        need(pinned(n, "releases") == b, "Release asset mismatch")
    need(read(Path("releases") / SUMS, 4096) == checksum_text().encode(), "Checksum list mismatch")
    source_check(raw, files)


if __name__ == "__main__":
    need(len(sys.argv) == 2, "Usage: import_iptm_726.py import|verify")
    run(sys.argv[1])
