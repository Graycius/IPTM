"""Use the previous web updater against a local, exact release layout."""

import json
from pathlib import Path
import hashlib
import io
import zipfile
import subprocess
import sys
import tempfile
from unittest.mock import patch


def materialize_sources(version, baseline):
    """Rebuild a retired version tree from the consolidated source index."""
    root = Path(__file__).resolve().parents[1]
    index = json.loads((root / "mailguard/sources/INDEX.json").read_text())["versions"]
    if version in ("4.4.11", "4.4.12", "4.4.13"):
        # backup_admin.py resolves the 4.0.1 installer from its parent
        # directory, exactly like the historical layout under mailguard/.
        root_dir = baseline / "mailguard"
        for legacy in ("4.0.1", version):
            for entry in index[legacy]:
                data = (root / "mailguard/sources" / entry["dest"]).read_bytes()
                dest = root_dir / legacy / entry["source"]
                dest.parent.mkdir(parents=True, exist_ok=True)
                dest.write_bytes(data)
        return root_dir / version
    for entry in index[version]:
        data = (root / "mailguard/sources" / entry["dest"]).read_bytes()
        dest = baseline / entry["source"]
        dest.parent.mkdir(parents=True, exist_ok=True)
        dest.write_bytes(data)
    return baseline


def check(previous, out, baseline, version="4.4.20"):
    if (
        version not in ("4.4.20", "4.4.21", "4.4.22")
        or previous == version
        or previous
        not in (
            "4.4.13",
            "4.4.14",
            "4.4.15",
            "4.4.16",
            "4.4.17",
            "4.4.18",
            "4.4.19",
            "4.4.20",
            "4.4.21",
        )
    ):
        raise ValueError("Unexpected updater version")
    root = Path(__file__).resolve().parents[1]
    prior = root / "mailguard" / previous
    if previous in ("4.4.13", "4.4.16") or not prior.is_dir():
        if previous == "4.4.16":
            # The published release predates the Wave changes in the 4.4.16 directory.
            revision = "cc598745616efe482fb86a41f958ddba6d1a7e4a"
            prefix = "mailguard/4.4.16/"
            paths = subprocess.check_output(
                ["git", "ls-tree", "-r", "--name-only", revision, prefix],
                cwd=root,
                text=True,
            ).splitlines()
            for name in paths:
                path = baseline / Path(name).relative_to(prefix)
                path.parent.mkdir(parents=True, exist_ok=True)
                path.write_bytes(
                    subprocess.check_output(
                        ["git", "show", revision + ":" + name], cwd=root
                    )
                )
            prior = baseline
        else:
            prior = materialize_sources(previous, baseline)
    sys.path.insert(0, str(prior))
    import full_update as updater

    if previous == "4.4.16":
        import build_4416

        runtime, _ = build_4416.build(prior / "src")
        if (
            hashlib.sha256(runtime).hexdigest()
            != "77c9780506573837295eef7c5fc12ed524c1093d7675775bca76872062c9cda3"
        ):
            raise ValueError("Unexpected 4.4.16 runtime")
        with zipfile.ZipFile(io.BytesIO(runtime)) as z:
            for name in ("mailguard.py", "mailguard_modules316.zip"):
                (baseline / name).write_bytes(z.read(name))

    base = f"https://github.com/Graycius/IPTM/releases/download/mailguard-v{version}/"
    archive = f"MailGuard_Rspamd_{version}_AGGIORNAMENTO_COMPLETO.zip"
    inventory = "RELEASE_SHA256SUMS.txt"
    data = {base + n: (out / n).read_bytes() for n in (inventory, archive)}

    def download(url, limit):
        raw = data[url]
        if len(raw) > limit:
            raise ValueError("Download limit exceeded")
        return raw

    if hasattr(updater, "download"):
        with patch.object(updater, "download", download):
            raw = updater.official_archive(version)
            if previous not in ("4.4.14", "4.4.15", "4.4.16", "4.4.17", "4.4.18"):
                original = data[base + inventory]
                for invalid in (
                    b"",
                    original + original,
                    b"0" * 64 + b"  " + archive.encode() + b"\n",
                ):
                    data[base + inventory] = invalid
                    try:
                        updater.official_archive(version)
                    except RuntimeError:
                        continue
                    raise AssertionError("Previous updater accepted invalid checksums")
    else:
        # 4.4.17+ resolves the package through the signed feed. Without a feed
        # key here, verify the same archive contract on the release bytes.
        raw = (out / archive).read_bytes()
    with tempfile.TemporaryDirectory(prefix="mg4420-verify-") as td:
        installer = updater.extract_verified(raw, version, Path(td))
        if installer != Path(td) / ("install_" + version.replace(".", "") + ".py"):
            raise ValueError("Unexpected installer")
        subprocess.run(
            [sys.executable, "-B", installer, "--verify-only"],
            cwd=td,
            check=True,
            timeout=120,
        )
        if previous == "4.4.16":
            subprocess.run(
                [
                    sys.executable,
                    "-B",
                    "-c",
                    "import backup_admin as admin,sys; from pathlib import Path; "
                    "base=Path(sys.argv[1]); "
                    'v=admin.known_payload((base/"mailguard.py").read_bytes(),'
                    '(base/"mailguard_modules316.zip").read_bytes()); '
                    'admin.need(v=="4.4.16","Unexpected upgrade source")',
                    str(baseline),
                ],
                cwd=td,
                check=True,
                timeout=30,
            )
    print(f"MailGuard {previous} -> {version}: offline release contract passed")


if __name__ == "__main__":
    with tempfile.TemporaryDirectory(prefix="mg-prior-") as td:
        check(sys.argv[1], Path(sys.argv[2]), Path(td), *sys.argv[3:])
