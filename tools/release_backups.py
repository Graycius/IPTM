#!/usr/bin/env python3
"""Back up retired release trees and keep the store bounded.

Backups live under ``backups/<product>/`` at the repository root by default
(ignored by Git). Every successful backup prunes the store: the newest
``--keep`` archives per product are always preserved, and anything else
older than ``--days`` is removed. Only regular files with the exact
generated name are ever deleted; foreign names and symlinks are ignored.
"""

from __future__ import annotations

import argparse
from contextlib import contextmanager
import datetime as dt
import os
import re
import shutil
import stat
import sys
import tempfile
import zipfile
import zlib
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
DEFAULT_ROOT = Path(os.environ.get("IPTM_BACKUP_ROOT") or (ROOT / "backups"))
PRODUCTS = ("iptm", "mailguard")
VERSION = re.compile(r"[0-9]+(?:\.[0-9]+){1,3}\Z")
NAME = re.compile(
    r"(?P<product>iptm|mailguard)-(?P<version>[0-9]+(?:\.[0-9]+){1,3})-"
    r"(?P<stamp>[0-9]{8}T[0-9]{6}Z)(?:-[a-z0-9][a-z0-9-]{0,31})?\.zip\Z"
)
DEFAULT_DAYS = 30
DEFAULT_KEEP = 3


def utc_stamp(now=None):
    return (now or dt.datetime.now(dt.timezone.utc)).strftime("%Y%m%dT%H%M%SZ")


def product_dir(root, product):
    if product not in PRODUCTS:
        raise ValueError("prodotto non valido: " + str(product))
    return Path(root) / product


def private_folder(folder, create=False):
    """Return the product folder, refusing a link or a shared-writable tree."""
    folder = Path(folder)
    if create:
        folder.mkdir(mode=0o700, parents=True, exist_ok=True)
    if folder.is_symlink() or not folder.is_dir():
        raise ValueError("directory backup non regolare: " + str(folder))
    info = folder.stat()
    if os.name == "posix" and (info.st_mode & 0o022 or info.st_uid != os.geteuid()):
        raise ValueError("directory backup non privata: " + str(folder))
    return folder


def open_regular(path):
    """Open a regular, single-link file without following a final symlink."""
    flags = (
        os.O_RDONLY
        | getattr(os, "O_NOFOLLOW", 0)
        | getattr(os, "O_CLOEXEC", 0)
        | getattr(os, "O_NONBLOCK", 0)
    )
    fd = os.open(path, flags)
    try:
        info = os.fstat(fd)
        if not stat.S_ISREG(info.st_mode) or info.st_nlink != 1:
            raise ValueError("file non regolare: " + str(path))
    except BaseException:
        os.close(fd)
        raise
    return fd, info


def verify_zip(stream):
    """Require a readable payload and check every member's CRC without extraction."""
    try:
        with zipfile.ZipFile(stream) as zf:
            members = zf.infolist()
            if not any(not m.is_dir() for m in members):
                raise ValueError("archivio vuoto")
            names = set()
            for m in members:
                parts = m.filename.replace("\\", "/").rstrip("/").split("/")
                if (
                    m.filename in names
                    or any(p in ("", ".", "..") for p in parts)
                    or ":" in parts[0]
                    or stat.S_ISLNK(m.external_attr >> 16)
                ):
                    raise ValueError("nome duplicato o percorso ZIP non sicuro")
                names.add(m.filename)
            if zf.testzip() is not None:
                raise ValueError("integrità ZIP non verificata")
    except (zipfile.BadZipFile, RuntimeError, EOFError, zlib.error) as exc:
        raise ValueError("archivio ZIP non leggibile") from exc


@contextmanager
def publish_zip(destination):
    """Publish a complete file exclusively, even if another writer wins the race."""
    with tempfile.TemporaryDirectory(dir=destination.parent, prefix=".backup-") as tmp:
        staged = Path(tmp) / "payload"
        with staged.open("x+b") as stream:
            yield stream
            stream.flush()
            os.fsync(stream.fileno())
            stream.seek(0)
            verify_zip(stream)
        # Same filesystem, atomic no-clobber. Never clean up the public path.
        os.link(staged, destination)


def archive(directory, destination):
    """Write a ZIP of a directory; never follow links, skip caches."""
    directory = Path(directory)
    if directory.is_symlink() or not directory.is_dir():
        raise ValueError("sorgente non valida: " + str(directory))
    members = []
    for path in sorted(directory.rglob("*")):
        relative = path.relative_to(directory)
        if path.is_symlink():
            raise ValueError("symlink nella sorgente: " + str(relative))
        if "__pycache__" in relative.parts or path.suffix == ".pyc":
            continue
        if path.is_dir():
            continue
        if not path.is_file():
            raise ValueError("file non regolare nella sorgente: " + str(relative))
        members.append((path, relative.as_posix()))
    with publish_zip(Path(destination)) as stream:
        with zipfile.ZipFile(stream, "w", compression=zipfile.ZIP_DEFLATED) as zf:
            for path, name in members:
                fd, _ = open_regular(path)
                info = zipfile.ZipInfo(name, date_time=(1980, 1, 1, 0, 0, 0))
                info.external_attr = (stat.S_IFREG | 0o600) << 16
                info.compress_type = zipfile.ZIP_DEFLATED
                with os.fdopen(fd, "rb") as src, zf.open(info, "w") as out:
                    shutil.copyfileobj(src, out, 1 << 20)
    return len(members)


def entries(root, product):
    """Matching regular archives, newest first, with their inode identity."""
    folder = product_dir(root, product)
    if not folder.exists():
        return []
    folder = private_folder(folder)
    found = []
    for item in folder.iterdir():
        match = NAME.fullmatch(item.name)
        if not match or match["product"] != product:
            continue
        info = item.lstat()
        if (
            item.is_symlink()
            or not stat.S_ISREG(info.st_mode)
            or (os.name == "posix" and info.st_mode & 0o022)
        ):
            continue
        found.append((match["stamp"], item, (info.st_dev, info.st_ino)))
    found.sort(key=lambda row: (row[0], row[1].name), reverse=True)
    return found


def prune(root=DEFAULT_ROOT, days=DEFAULT_DAYS, keep=DEFAULT_KEEP, dry_run=False):
    if not 1 <= int(keep) <= 100:
        raise ValueError("keep non valido")
    if not 1 <= int(days) <= 3650:
        raise ValueError("days non valido")
    cutoff = dt.datetime.now(dt.timezone.utc) - dt.timedelta(days=int(days))
    report = {"removed": [], "kept": [], "skipped": []}
    for product in PRODUCTS:
        valid = 0
        for stamp, path, identity in entries(root, product):
            try:
                when = dt.datetime.strptime(stamp, "%Y%m%dT%H%M%SZ").replace(
                    tzinfo=dt.timezone.utc
                )
                fd, info = open_regular(path)
                with os.fdopen(fd, "rb") as stream:
                    if (info.st_dev, info.st_ino) != identity:
                        raise ValueError("archivio sostituito")
                    verify_zip(stream)
            except (OSError, ValueError):
                report["skipped"].append(str(path))
                continue
            valid += 1
            if valid <= int(keep):
                report["kept"].append(str(path))
            elif when < cutoff:
                if dry_run:
                    report["removed"].append(str(path))
                    continue
                current = path.lstat()
                if (current.st_dev, current.st_ino) != identity or path.is_symlink():
                    report["skipped"].append(str(path))
                    continue
                path.unlink()
                report["removed"].append(str(path))
            else:
                report["skipped"].append(str(path))
    return report


def create(
    product,
    version,
    source=None,
    root=DEFAULT_ROOT,
    label=None,
    days=DEFAULT_DAYS,
    keep=DEFAULT_KEEP,
):
    if not VERSION.fullmatch(str(version)):
        raise ValueError("versione non valida: " + str(version))
    if source is None:
        raise ValueError("specificare --from o --file")
    folder = private_folder(product_dir(root, product), create=True)
    suffix = ("-" + label) if label else ""
    if label and not re.fullmatch(r"[a-z0-9][a-z0-9-]{0,31}", label):
        raise ValueError("etichetta non valida")
    destination = folder / f"{product}-{version}-{utc_stamp()}{suffix}.zip"
    if destination.exists() or destination.is_symlink():
        raise ValueError("destinazione già esistente: " + str(destination))
    source = Path(source)
    if source.is_dir() and not source.is_symlink():
        detail = f"{archive(source, destination)} file"
    elif source.is_file() and not source.is_symlink():
        fd, info = open_regular(source)
        with os.fdopen(fd, "rb") as src, publish_zip(destination) as dst:
            shutil.copyfileobj(src, dst, 1 << 20)
        detail = f"{info.st_size} byte"
    else:
        raise ValueError("sorgente non valida: " + str(source))
    report = prune(root, days=days, keep=keep)
    return destination, detail, report


def main(argv=None):
    parser = argparse.ArgumentParser(
        description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter
    )
    parser.add_argument(
        "--root",
        type=Path,
        default=DEFAULT_ROOT,
        help=f"directory del deposito backup (default: {DEFAULT_ROOT})",
    )
    commands = parser.add_subparsers(dest="command", required=True)
    make = commands.add_parser("create", help="crea un backup e applica la retention")
    make.add_argument("--product", required=True, choices=PRODUCTS)
    make.add_argument("--version", required=True)
    origin = make.add_mutually_exclusive_group()
    origin.add_argument(
        "--from", dest="source", type=Path, help="directory da archiviare"
    )
    origin.add_argument(
        "--file", dest="archive_file", type=Path, help="ZIP esistente da conservare"
    )
    make.add_argument("--label")
    make.add_argument("--days", type=int, default=DEFAULT_DAYS)
    make.add_argument("--keep", type=int, default=DEFAULT_KEEP)
    clean = commands.add_parser("prune", help="applica solo la retention")
    clean.add_argument("--days", type=int, default=DEFAULT_DAYS)
    clean.add_argument("--keep", type=int, default=DEFAULT_KEEP)
    clean.add_argument("--dry-run", action="store_true")
    commands.add_parser("list", help="elenca i backup riconosciuti")
    args = parser.parse_args(argv)
    if args.command == "list":
        for product in PRODUCTS:
            for stamp, path, _ in entries(args.root, product):
                print(f"{stamp}  {path}")
        return 0
    if args.command == "prune":
        report = prune(args.root, args.days, args.keep, args.dry_run)
        for key in ("removed", "kept", "skipped"):
            for path in report[key]:
                print(f"{key}: {path}")
        return 0
    source = args.source if args.source is not None else args.archive_file
    destination, detail, report = create(
        args.product, args.version, source, args.root, args.label, args.days, args.keep
    )
    print(f"creato: {destination} ({detail})")
    for path in report["removed"]:
        print("rimosso: " + path)
    return 0


if __name__ == "__main__":
    try:
        raise SystemExit(main())
    except (OSError, ValueError, zipfile.BadZipFile) as exc:
        print("release_backups: " + str(exc), file=sys.stderr)
        raise SystemExit(1)
