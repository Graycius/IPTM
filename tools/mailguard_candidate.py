"""Reconstruct the QA payload from the consolidated, LF-normalized sources."""

import hashlib
import json
import re

VERSION = "4.4.22"
RUNTIME_SHA = "1cab64fa930e503bab5e0d8569bd97b287c1ee0a0b1363e3b984332e1caa67e7"


def sources(root):
    folder = root / "mailguard/sources"
    rows = json.loads((folder / "INDEX.json").read_bytes())["versions"][VERSION]
    files = {}
    for row in rows:
        name, dest = row["source"], row["dest"]
        if (
            not re.fullmatch(
                r"(?:src/mailguard_modules316/)?[\w-]+\.(?:py|md|sh)", name
            )
            or name in files
            or (dest != name and not re.fullmatch(r"[\w.-]+", dest))
        ):
            raise ValueError(f"Invalid candidate entry: {name}")
        path = folder / dest
        if (
            path.is_symlink()
            or not path.is_file()
            or not path.resolve().is_relative_to(folder.resolve())
        ):
            raise ValueError(f"Unsafe source: {dest}")
        raw = path.read_bytes()
        if hashlib.sha256(raw).hexdigest() != row["sha256"]:
            raise ValueError(f"Source drift: {name}")
        files[name] = raw
    if len(files) != 32:
        raise ValueError("Incomplete candidate")
    return files


def setup_source(name, raw):
    """Adapt only the hash-verified 4.4.20 setup templates."""
    if name == "README.md":
        return raw.replace(b"4.4.20", VERSION.encode())
    if name != "setup_clean.py":
        return raw
    for old, new, count in (
        (b"4.4.18", VERSION.encode(), 1),
        (b"4.4.20", VERSION.encode(), 2),
        (b"register_4417", b"register_4422", 1),
        (
            b"f8b292cc0f6e94c2fce0c2c5fd886636321e51c4a3d254cfc99e0cb9aa80cced",
            RUNTIME_SHA.encode(),
            1,
        ),
    ):
        if raw.count(old) != count:
            raise ValueError("Unexpected setup template")
        raw = raw.replace(old, new)
    compile(raw, name, "exec")
    return raw
