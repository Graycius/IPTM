"""Verifica e installa uno ZIP MailGuard autorizzato dall'amministratore."""

import argparse
import hashlib
import hmac
import io
import ipaddress
import json
import os
from pathlib import Path
import re
import shutil
import stat
import subprocess
import sys
import tarfile
import tempfile
import zipfile

MAX = 8 * 1024**2
CONFIG = Path("/etc/iptm-mailguard")
BACKUPS = Path("/var/backups/iptm-mailguard")


def require(ok, message):
    if not ok:
        raise RuntimeError(message)


def read_package(args):
    if args.package:
        require(args.package.is_file(), "ZIP locale assente")
        with args.package.open("rb") as stream:
            return stream.read(MAX + 1)
    # Transport only: never query a release list, tag or remote checksum.
    host = "github.com"
    version = args.version
    url = (
        f"https://{host}/Graycius/IPTM/releases/download/mailguard-v{version}/"
        f"MailGuard_Rspamd_{version}_AGGIORNAMENTO_COMPLETO.zip"
    )
    cmd = [
        "curl",
        "-q",
        "-fsSL",
        "--proto",
        "=https",
        "--proto-redir",
        "=https",
        "--connect-timeout",
        "8",
        "--max-time",
        "240",
        "--max-filesize",
        str(MAX),
    ]
    for entry in args.resolve:
        name, _, address = entry.partition(":")
        require(
            name
            in (
                host,
                "release-assets.githubusercontent.com",
                "objects.githubusercontent.com",
            ),
            "Host --resolve non previsto",
        )
        cmd += ["--resolve", f"{name}:443:{ipaddress.IPv4Address(address)}"]
    return subprocess.run(
        [*cmd, url], stdout=subprocess.PIPE, check=True, timeout=250
    ).stdout


def verify(raw, version, digest):
    require(
        0 < len(raw) <= MAX
        and hmac.compare_digest(hashlib.sha256(raw).hexdigest(), digest),
        "Dimensione o SHA-256 non corrispondente al valore autorizzato",
    )
    installer = "install_" + version.replace(".", "") + ".py"
    runtime = f"MailGuard_Rspamd_{version}_UPDATE_SSH.zip"
    with zipfile.ZipFile(io.BytesIO(raw)) as z:
        names = set(z.namelist())
        require(
            len(names) == len(z.infolist())
            and {
                installer,
                runtime,
                "backup_admin.py",
                "full_update.py",
                "install_401.py",
            }
            <= names,
            "Inventario o versione inattesi",
        )
        require(
            all(
                re.fullmatch(
                    r"(?:src/mailguard_modules316/)?[A-Za-z0-9_][A-Za-z0-9_.-]*",
                    i.filename,
                )
                and i.filename == i.orig_filename
                and stat.S_IFMT(i.external_attr >> 16) in (0, stat.S_IFREG)
                for i in z.infolist()
            )
            and sum(i.file_size for i in z.infolist()) <= MAX
            and z.testzip() is None,
            "ZIP non valido",
        )
    return installer


def backup(root, folders, mandatory, version):
    for folder in folders:
        require(
            folder.is_dir() and not folder.is_symlink(),
            "Directory mancante o non sicura: " + str(folder),
        )
    for path in mandatory:
        require(
            path.is_file() and not path.is_symlink(),
            "File obbligatorio assente: " + str(path),
        )
    with tempfile.TemporaryDirectory(dir=root, prefix="pre-update-") as td:
        draft = Path(td) / "backup.tar.gz"
        with draft.open("xb") as stream:
            if os.name == "posix":
                os.fchmod(stream.fileno(), 0o600)
            subprocess.run(
                [
                    "tar",
                    "-C",
                    "/",
                    "-czf",
                    "-",
                    "--",
                    *(p.as_posix().lstrip("/") for p in folders),
                ],
                stdout=stream,
                check=True,
                timeout=900,
            )
            stream.flush()
            os.fsync(stream.fileno())
        subprocess.run(
            ["tar", "-tzf", draft], stdout=subprocess.DEVNULL, check=True, timeout=900
        )
        with tarfile.open(draft, "r:gz") as archive:
            inventory = {m.name for m in archive if m.isfile() or m.isdir()}
        require(
            all(p.as_posix().lstrip("/") in inventory for p in [*folders, *mandatory]),
            "Backup incompleto",
        )
        dest = root / (Path(td).name + "-" + version + ".tar.gz")
        os.link(draft, dest)
        return dest


def prepare(admin, full, args, work):
    m = admin.m
    admin.private(admin.INSTALL_DIR, True)
    require(
        not full.pending()
        and not m.conflict()
        and not m.active("iptm-mailguard-update.service")
        and not list(admin.INSTALL_DIR.glob("admin-txn*")),
        "Richiesta o transazione in corso",
    )
    admin.check_journal()
    admin.check_requests()
    markers = [
        p
        for p in (m.UPDATE / "maintenance", m.STATE / "maintenance-v317")
        if os.path.lexists(p)
    ]
    require(
        not markers or args.fix_markers,
        "Verificare manutenzione prima di usare --fix-markers",
    )
    registry = admin.INSTALL_DIR / "known4411.json"
    limit = (
        65536 if b"st_size<=65536" in (work / "backup_admin.py").read_bytes() else 1024
    )
    compact = None
    if registry.exists() and admin.private(registry).st_size > limit:
        require(
            args.fix_registry and registry.stat().st_size <= 1024**2,
            "Registro oltre il limite",
        )
        compact = json.dumps(
            json.loads(registry.read_bytes()), separators=(",", ":")
        ).encode()
        require(
            len(compact) <= limit, "Registro ancora troppo grande dopo la compattazione"
        )
    BACKUPS.mkdir(mode=0o700, parents=True, exist_ok=True)
    admin.private(BACKUPS, True)
    saved = backup(
        BACKUPS,
        [m.STATE, CONFIG, m.UPDATE, admin.INSTALL_DIR, m.APP.parent],
        [
            m.DB,
            CONFIG / "admin.json",
            CONFIG / "credentials.key",
            m.APP,
            m.MOD,
            registry,
        ],
        args.version,
    )
    print("Backup verificato:", saved, flush=True)
    if compact is not None:
        admin.atomic_private(registry, compact)
    for marker in markers:
        st = admin.private(marker)
        require(st.st_size == 0, "Marker inatteso")
        marker.unlink()


def apply(args, raw, installer):
    require(os.geteuid() == 0, "Eseguire da root")
    require(
        shutil.disk_usage("/var/tmp").free >= 300000 * 1024,
        "Spazio /var/tmp insufficiente",
    )
    work = Path(tempfile.mkdtemp(dir="/var/tmp", prefix="mailguard-update-"))
    try:
        with zipfile.ZipFile(io.BytesIO(raw)) as z:
            z.extractall(work)
        cmd = ["/usr/bin/python3", "-B", str(work / installer)]
        subprocess.run([*cmd, "--verify-only"], cwd=work, check=True, timeout=150)
        # Only import from the private copy after checking the independent pin.
        sys.path.insert(0, str(work))
        import backup_admin as admin
        import full_update as full

        with admin.admin_lock(wait_seconds=45):
            current = admin.version(admin.m.APP.read_bytes())
            require(
                full.parse_version(args.version) > full.parse_version(current),
                "Versione non successiva",
            )
            prepare(admin, full, args, work)
        # The installer reacquires both locks, rechecks conflicts and owns the
        # timer throughout the transaction, including recovery on failure.
        subprocess.run(
            ["timeout", "--kill-after=180", "900", *cmd, "--apply"],
            cwd=work,
            check=True,
        )
        require(
            admin.version(admin.m.APP.read_bytes()) == args.version
            and admin.m.wait_health(args.version),
            "Verifica finale del servizio non superata",
        )
    finally:
        if args.keep:
            print("Directory privata conservata:", work)
        else:
            shutil.rmtree(work)


def main(argv=None):
    p = argparse.ArgumentParser(description=__doc__, allow_abbrev=False)
    p.add_argument("--version", required=True, help="X.Y.Z esplicita")
    p.add_argument(
        "--sha256", required=True, help="impronta da un canale fidato indipendente"
    )
    p.add_argument(
        "--package",
        type=Path,
        help="ZIP locale; altrimenti download della sola versione indicata",
    )
    p.add_argument(
        "--resolve", action="append", default=[], help="HOST:IPv4 per il download"
    )
    for name in ("yes", "keep", "dry-run"):
        p.add_argument("--" + name, action="store_true")
    p.add_argument(
        "--fix-markers", action=argparse.BooleanOptionalAction, default=False
    )
    p.add_argument(
        "--fix-registry", action=argparse.BooleanOptionalAction, default=True
    )
    args = p.parse_args(argv)
    require(
        re.fullmatch(r"[1-9][0-9]{0,2}(?:\.(?:0|[1-9][0-9]{0,2})){2}", args.version)
        and re.fullmatch("[a-f0-9]{64}", args.sha256),
        "Versione o SHA-256 non valido",
    )
    raw = read_package(args)
    installer = verify(raw, args.version, args.sha256)
    print("Archivio verificato:", args.version, args.sha256)
    if args.dry_run:
        print("Simulazione: solo verifica archivio, nessuna installazione.")
        return
    require(
        args.yes
        or (sys.stdin.isatty() and input("Procedere? [s/N] ").lower() in ("s", "si")),
        "Aggiornamento non confermato",
    )
    apply(args, raw, installer)


if __name__ == "__main__":
    os.umask(0o077)
    try:
        main()
    except (
        RuntimeError,
        ValueError,
        OSError,
        subprocess.SubprocessError,
        zipfile.BadZipFile,
        tarfile.TarError,
    ) as exc:
        raise SystemExit("ERRORE: " + str(exc)) from None
