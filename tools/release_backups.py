#!/usr/bin/env python3
"""Back up retired release trees and keep the store bounded.

Backups live under ``backups/<product>/`` at the repository root by default
(ignored by Git). Every successful backup prunes the store: the newest
``--keep`` archives per product are always preserved, and anything else
older than ``--days`` is removed. Only regular files with the exact
generated name are ever deleted; foreign files, symlinks and directories
are reported and left untouched.
"""

from __future__ import annotations

import argparse
import datetime as dt
import os
import re
import sys
import zipfile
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


def archive(directory, destination):
    """Write a ZIP of a directory; never follow links, skip caches."""
    directory = Path(directory)
    if not directory.is_dir() or directory.is_symlink():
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
    with zipfile.ZipFile(destination, "x", compression=zipfile.ZIP_DEFLATED) as zf:
        for path, name in members:
            zf.write(path, name)
    return len(members)


def entries(root, product):
    """Matching regular archives, newest first; never follow a symlink."""
    folder = product_dir(root, product)
    if not folder.exists():
        return []
    if folder.is_symlink() or not folder.is_dir():
        raise ValueError("directory backup non regolare: " + str(folder))
    found = []
    for item in folder.iterdir():
        match = NAME.fullmatch(item.name)
        if not match or match["product"] != product:
            continue
        st = item.lstat()
        if (
            item.is_symlink()
            or not os.path.isfile(item)
            or (os.name == "posix" and st.st_mode & 0o022)
        ):
            continue
        found.append((match["stamp"], item))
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
        for rank, (stamp, path) in enumerate(entries(root, product)):
            when = dt.datetime.strptime(stamp, "%Y%m%dT%H%M%SZ").replace(
                tzinfo=dt.timezone.utc
            )
            if rank < int(keep):
                report["kept"].append(str(path))
            elif when < cutoff:
                if dry_run:
                    report["removed"].append(str(path))
                else:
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
    folder = product_dir(root, product)
    folder.mkdir(mode=0o700, parents=True, exist_ok=True)
    if folder.is_symlink() or not folder.is_dir():
        raise ValueError("directory backup non regolare: " + str(folder))
    suffix = ("-" + label) if label else ""
    if label and not re.fullmatch(r"[a-z0-9][a-z0-9-]{0,31}", label):
        raise ValueError("etichetta non valida")
    destination = folder / f"{product}-{version}-{utc_stamp()}{suffix}.zip"
    if destination.exists() or destination.is_symlink():
        raise ValueError("destinazione già esistente: " + str(destination))
    source = Path(source)
    if source.is_dir() and not source.is_symlink():
        count = archive(source, destination)
        detail = f"{count} file"
    elif source.is_file() and not source.is_symlink():
        with source.open("rb") as src, destination.open("xb") as dst:
            while True:
                chunk = src.read(1 << 20)
                if not chunk:
                    break
                dst.write(chunk)
        detail = f"{source.stat().st_size} byte"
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
    make.add_argument(
        "--from", dest="source", type=Path, help="directory da archiviare"
    )
    make.add_argument(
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
            for stamp, path in entries(args.root, product):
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
