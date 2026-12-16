#!/usr/bin/env python3
"""Migrate only Universal PDF Sign from IPTM to its own GitHub repository.

Requires Python >=3.10, git, Git LFS, gh authenticated as an account with
repository creation/admin rights. No secrets in command arguments or files.
The original branch, tags and releases are never deleted.
"""
import base64
import hashlib
import json
import os
from pathlib import Path
import re
import shutil
import subprocess
import sys
import tempfile

SOURCE = "Graycius/IPTM"
TARGET = "Graycius/UniversalPDFSign"
BRANCH = "universal-pdf-sign"
PREFIX = "universal-pdf-sign-"
ENV = dict(os.environ, GIT_LFS_SKIP_SMUDGE="1", GIT_TERMINAL_PROMPT="0", GH_PROMPT_DISABLED="1")
MARKER = "<!-- universal-pdf-sign-migration -->"

def call(*args, cwd=None, capture=False, check=True, input_text=None):
    return subprocess.run(list(args), cwd=cwd, env=ENV, text=True, input=input_text,
                          capture_output=capture, check=check)

def out(*args, cwd=None):
    return call(*args, cwd=cwd, capture=True).stdout.strip()

def api(endpoint):
    return json.loads(out("gh", "api", endpoint))

def maybe_api(endpoint):
    r = call("gh", "api", endpoint, capture=True, check=False)
    if r.returncode == 0:
        return json.loads(r.stdout)
    if "HTTP 404" in r.stderr or "(HTTP 404)" in r.stderr:
        return None
    raise RuntimeError("GitHub API non disponibile: " + endpoint + " — " + r.stderr.strip())

def pages(endpoint):
    return [item for page in json.loads(out("gh", "api", "--paginate", "--slurp", endpoint)) for item in page]

def find_release(repo, tag):
    matches = [r for r in pages('repos/' + repo + '/releases?per_page=100') if r['tag_name'] == tag]
    if len(matches) > 1:
        raise RuntimeError('Release duplicata: ' + tag)
    return matches[0] if matches else None

def digest(path):
    h = hashlib.sha256()
    with path.open("rb") as f:
        for chunk in iter(lambda: f.read(1024 * 1024), b""):
            h.update(chunk)
    return h.hexdigest()

def validate_assets(assets):
    names = [a["name"] for a in assets]
    if len({n.casefold() for n in names}) != len(names):
        raise RuntimeError("Nomi asset duplicati")
    for n in names:
        if not n or n in (".", "..") or "/" in n or "\\" in n or ":" in n:
            raise RuntimeError("Nome asset non sicuro")
    return {a["name"]: a for a in assets}

def verified_download(repo, tag, assets, folder):
    folder.mkdir(parents=True, exist_ok=True)
    for name, a in assets.items():
        with (folder / name).open("wb") as stream:
            subprocess.run(["gh", "api", "-H", "Accept: application/octet-stream",
                            "repos/" + repo + "/releases/assets/" + str(a["id"])],
                           env=ENV, stdout=stream, check=True)
    manifest = {}
    for name, a in assets.items():
        p = folder / name
        if not p.is_file() or p.stat().st_size != a["size"]:
            raise RuntimeError("Asset mancante o di dimensione errata: " + name)
        sha = digest(p)
        if a.get("digest") and a["digest"] != "sha256:" + sha:
            raise RuntimeError("Hash API non corrispondente: " + name)
        manifest[name] = sha
    for name in assets:
        if name.endswith(".sha256") and name[:-7] in manifest:
            expected = (folder / name).read_text(encoding="utf-8-sig").split()[0].lower()
            if expected != manifest[name[:-7]]:
                raise RuntimeError("Checksum storico non corrispondente: " + name)
    return manifest

def copy_release(release, work):
    tag = release["tag_name"]
    src = validate_assets(release["assets"])
    print("Release:", tag, flush=True)
    folder = work / tag
    expected = verified_download(SOURCE, tag, src, folder / "source")
    destination = find_release(TARGET, tag)
    if destination is None:
        notes = folder / "notes.md"
        notes.write_text((release.get("body") or "") + "\n\nArchivio migrato da " + release["html_url"] +
                         "\nData di pubblicazione originale: " + str(release.get("published_at")) + "\n",
                         encoding="utf-8")
        args = ["gh", "release", "create", tag, "--repo", TARGET, "--verify-tag", "--draft",
                "--title", release.get("name") or tag, "--notes-file", str(notes), "--latest=false"]
        if release.get("prerelease"):
            args.append("--prerelease")
        call(*args)
        destination = find_release(TARGET, tag)
        if destination is None:
            raise RuntimeError("Bozza non rilevata: " + tag)
    existing = validate_assets(destination["assets"])
    if set(existing) - set(src):
        raise RuntimeError("Release destinazione contiene asset estranei: " + tag)
    missing = set(src) - set(existing)
    if missing and not destination["draft"]:
        raise RuntimeError("Release pubblicata incompleta: nessuna sovrascrittura automatica")
    for name in sorted(missing):
        call("gh", "release", "upload", tag, str(folder / "source" / name), "--repo", TARGET)
    destination = find_release(TARGET, tag)
    if destination is None:
        raise RuntimeError("Release destinazione non rilevata: " + tag)
    target_assets = validate_assets(destination["assets"])
    if set(target_assets) != set(src):
        raise RuntimeError("Asset destinazione incompleti: " + tag)
    for name in src:
        if target_assets[name]["size"] != src[name]["size"]:
            raise RuntimeError("Dimensione asset non corrispondente: " + name)
    if all(target_assets[n].get("digest") == "sha256:" + expected[n] for n in src):
        pass
    else:
        if verified_download(TARGET, tag, target_assets, folder / "target") != expected:
            raise RuntimeError("Asset destinazione differente: " + tag)
    if destination["draft"] and not release["draft"]:
        call("gh", "release", "edit", tag, "--repo", TARGET, "--draft=false", "--latest=false")
    shutil.rmtree(folder)
    return len(src)

def old_reference():
    endpoint = "repos/" + SOURCE + "/contents/README.md"
    item = api(endpoint + "?ref=main")
    old = base64.b64decode(item["content"]).decode("utf-8")
    new_section = (MARKER + "\n## Universal PDF Sign\n\n"
        "Il progetto Windows di firma digitale PDF è ora mantenuto nel repository dedicato "
        "[Graycius/UniversalPDFSign](https://github.com/Graycius/UniversalPDFSign). "
        "Per sorgenti, aggiornamenti e installazione consultare il nuovo repository e le "
        "[sue release](https://github.com/Graycius/UniversalPDFSign/releases).\n\n"
        "Restano disponibili il [ramo storico](https://github.com/Graycius/IPTM/tree/universal-pdf-sign) "
        "e le [release originali](https://github.com/Graycius/IPTM/releases?q=universal-pdf-sign). "
        "Nessun altro componente IPTM è stato trasferito.\n<!-- /universal-pdf-sign-migration -->")
    new, count = re.subn(re.escape(MARKER) + r".*?<!-- /universal-pdf-sign-migration -->",
                          lambda _: new_section, old, count=1, flags=re.S)
    if count != 1:
        raise RuntimeError("Segnaposto nel README IPTM non trovato; nessuna modifica automatica")
    if new != old:
        payload = {"message": "Refer to dedicated Universal PDF Sign repository",
                   "content": base64.b64encode(new.encode()).decode(), "sha": item["sha"], "branch": "main"}
        call("gh", "api", "-X", "PUT", endpoint, "--input", "-", input_text=json.dumps(payload))

def main():
    for tool in ("git", "gh"):
        if not shutil.which(tool):
            raise RuntimeError(tool + " non installato")
    call("git", "lfs", "version")
    call("gh", "auth", "status")
    # GitHub requires workflow scope when pushing historical workflow files via OAuth.
    # A missing scope will stop the push; never obtain credentials automatically.
    if api("user")["login"].casefold() != "graycius":
        raise RuntimeError("Accedere con l'account GitHub Graycius")
    source = api("repos/" + SOURCE)
    runs = api("repos/" + SOURCE + "/actions/runs?branch=" + BRANCH + "&per_page=15")["workflow_runs"]
    if any(r["status"] != "completed" for r in runs):
        raise RuntimeError("Attendere la conclusione delle build in corso prima della migrazione")
    releases = [r for r in pages("repos/" + SOURCE + "/releases?per_page=100") if r["tag_name"].startswith(PREFIX)]
    if not releases:
        raise RuntimeError("Nessuna release del progetto trovata")
    target = maybe_api("repos/" + TARGET)
    if target is None:
        call("gh", "repo", "create", TARGET, "--private" if source["private"] else "--public",
             "--description", "Universal PDF Sign — firma digitale PDF per Windows")
        target = api("repos/" + TARGET)
    if target["private"] != source["private"]:
        raise RuntimeError("Visibilità destinazione differente: interrompo senza copiare")
    heads = out("git", "ls-remote", "--heads", target["clone_url"])
    if any(not l.endswith("\trefs/heads/" + BRANCH) for l in heads.splitlines() if l.strip()):
        raise RuntimeError("Destinazione non vuota con altri rami: nessuna sovrascrittura")
    # Keep Actions off during import, so the historical workflow cannot republish old versions.
    call("gh", "api", "-X", "PUT", "repos/" + TARGET + "/actions/permissions", "-F", "enabled=false")
    with tempfile.TemporaryDirectory(prefix="universal-pdf-sign-migration-") as tmp:
        work = Path(tmp)
        local = work / "repo"
        call("git", "clone", "--single-branch", "--no-tags", "--branch", BRANCH, source["clone_url"], str(local))
        def git(*args):
            return out("git", *args, cwd=local)
        git("config", "--local", "credential.helper", "")
        git("config", "--local", "--add", "credential.helper", "!gh auth git-credential")
        git("lfs", "install", "--local")
        git("remote", "add", "target", target["clone_url"])
        source_head = git("rev-parse", "HEAD")
        tags = sorted({line.split("\t")[1] for line in git("ls-remote", "--tags", "origin", "refs/tags/" + PREFIX + "*").splitlines()
                       if "\t" in line and not line.endswith("^{}")})
        if not all("refs/tags/" + r["tag_name"] in tags for r in releases):
            raise RuntimeError("Tag release mancante")
        for tag in tags:
            git("fetch", "--no-tags", "origin", tag + ":" + tag)
        if heads:
            git("fetch", "--no-tags", "target", BRANCH)
            target_head = git("rev-parse", "FETCH_HEAD")
            if target_head != source_head:
                if call("git", "merge-base", "--is-ancestor", source_head, target_head, cwd=local, check=False).returncode:
                    raise RuntimeError("Ramo destinazione divergente: nessun force-push")
                git("merge", "--ff-only", "FETCH_HEAD")
        git("lfs", "fetch", "--all", "origin")
        git("lfs", "push", "--all", "target")
        git("push", "target", "HEAD:refs/heads/" + BRANCH)
        for tag in tags:
            git("push", "target", tag + ":" + tag)
            remote_tag = git("ls-remote", "target", tag).split("\t")[0]
            if remote_tag != git("rev-parse", tag):
                raise RuntimeError("Tag non verificato: " + tag)
        call("gh", "api", "-X", "PATCH", "repos/" + TARGET, "-f", "default_branch=" + BRANCH)
        total = 0
        for release in reversed(releases):
            total += copy_release(release, work)
        # Adapt current application links; historical audit and CI URLs stay intact.
        for name in ("app.py", "README.md"):
            path = local / name
            if path.is_file():
                txt = path.read_text(encoding="utf-8")
                txt = txt.replace("https://github.com/Graycius/IPTM/releases", "https://github.com/" + TARGET + "/releases")
                txt = txt.replace("https://github.com/Graycius/IPTM/tree/" + BRANCH, "https://github.com/" + TARGET + "/tree/" + BRANCH)
                path.write_text(txt, encoding="utf-8")
        archive = local / "docs" / "archive" / "workflows"
        archive.mkdir(parents=True, exist_ok=True)
        for path in (local / ".github" / "workflows").glob("*.yml"):
            if path.name != "universal-pdf-sign.yml":
                shutil.move(str(path), str(archive / path.name))
        history = local / "MIGRATION.md"
        history.write_text("# Provenienza\n\nRepository originale: https://github.com/" + SOURCE + "/tree/" + BRANCH +
                           "\n\nCommit di origine: " + source_head +
                           "\n\nTag e asset delle release migrati; date di pubblicazione originali nelle note. "
                           "Log Actions storici e discussioni rimangono nel repository originario. "
                           "Le vecchie procedure di recupero release sono archiviate, non attive.\n", encoding="utf-8")
        git("add", "app.py", "README.md", "MIGRATION.md", ".github/workflows", "docs/archive/workflows")
        if call("git", "diff", "--cached", "--quiet", cwd=local, check=False).returncode == 1:
            git("config", "user.name", "Graycius")
            git("config", "user.email", "Graycius@users.noreply.github.com")
            git("commit", "-m", "Finalize independent Universal PDF Sign repository")
            git("push", "target", "HEAD:refs/heads/" + BRANCH)
        if git("ls-remote", "target", "refs/heads/" + BRANCH).split("\t")[0] != git("rev-parse", "HEAD"):
            raise RuntimeError("Commit destinazione non verificato")
        # Update the old project reference only after verifying the new source and all assets.
        old_reference()
        call("gh", "api", "-X", "PUT", "repos/" + TARGET + "/actions/permissions", "-F", "enabled=true", "-f", "allowed_actions=all")
        print(f"Migrazione verificata: {len(tags)} tag, {len(releases)} release, {total} asset.")
        print("Repository: https://github.com/" + TARGET)
        print("Sorgenti e release originali conservati; non riavviare le vecchie procedure di pubblicazione.")

if __name__ == "__main__":
    try:
        main()
    except (RuntimeError, subprocess.CalledProcessError, OSError, ValueError, KeyError) as e:
        print("Migrazione non completata: " + str(e), file=sys.stderr)
        print("Il repository originale non viene cancellato. Se la destinazione è stata creata, "
              "le Actions possono rimanere disabilitate fino al completamento.", file=sys.stderr)
        sys.exit(1)
