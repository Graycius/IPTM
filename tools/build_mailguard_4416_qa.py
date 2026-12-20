#!/usr/bin/env python3
"""Build a reproducible 4.4.16 QA kit. No installation, publishing or network."""
import argparse
import hashlib
import json
from pathlib import Path
import subprocess
import sys
import tempfile
import zipfile

ROOT = Path(__file__).resolve().parents[1]
VERSION = '4.4.16'
PREFIX = f'MailGuard_Rspamd_{VERSION}_'
STAGE = ROOT / 'mailguard' / VERSION
RUNTIME = PREFIX + 'UPDATE_SSH.zip'
COMPLETE = PREFIX + 'AGGIORNAMENTO_COMPLETO.zip'
SETUP = PREFIX + 'SETUP_COMPLETO_QA.zip'
OLD_SETUP_SHA = 'd693018684c8fb95937e3b39cd0b34d39726d27694fb06ed2f7cdf998a3a99b2'
TEMPLATE_SHA = 'af3f98cceed5b1f37e044b5e7eff8a732258ed979975bfe31b60f6bd8aa71900'
RUNTIME_SHA = '77c9780506573837295eef7c5fc12ed524c1093d7675775bca76872062c9cda3'


def need(ok, message):
    if not ok:
        raise ValueError(message)


def sha(data):
    return hashlib.sha256(data).hexdigest()


def write_zip(path, entries):
    with zipfile.ZipFile(path, 'x') as z:
        for name, data in sorted(entries.items()):
            info = zipfile.ZipInfo(name, (2026, 12, 17, 0, 0, 0))
            info.create_system = 3
            info.external_attr = 0o100644 << 16
            info.compress_type = zipfile.ZIP_DEFLATED
            z.writestr(info, data, compresslevel=6)
    with zipfile.ZipFile(path) as z:
        need(z.namelist() == sorted(entries) and z.testzip() is None, 'ZIP inventory: ' + path.name)
        need(all(z.read(n) == data for n, data in entries.items()), 'ZIP contents: ' + path.name)


def clean_setup(out, update):
    # Rebuild the pinned baseline offline and carry forward only the five
    # version-independent helpers. Do not copy its runtime or admin registry.
    with tempfile.TemporaryDirectory(prefix='mg4416-base-') as work:
        builder = ROOT / 'mailguard/setup-4.4.11/build_clean.py'
        subprocess.run([sys.executable, '-B', builder, '--out', work], check=True, timeout=60)
        old = Path(work) / 'MailGuard_Rspamd_4.4.11_SETUP_COMPLETO.zip'
        need(sha(old.read_bytes()) == OLD_SETUP_SHA, 'Unexpected 4.4.11 setup')
        with zipfile.ZipFile(old) as z:
            files = {n: z.read(n) for n in ('INSTALLA.sh', 'scheduled_backup.py',
                     'update_format.py', 'imap-policy.lua', 'rspamd-probe.py')}
    for name in ('backup_admin.py', 'full_update.py', 'install_401.py', 'update_worker.py', RUNTIME):
        files[name] = update[name]

    # Reuse the reviewed setup logic without changing any archived release.
    raw = (ROOT / 'mailguard/setup-4.4.13-rc1/setup_clean.py').read_bytes()
    need(sha(raw) == TEMPLATE_SHA, 'Review changed clean setup template before rebuilding')
    source = raw.decode().replace('4.4.13', VERSION).replace('register_4413', 'register_4416')
    source = source.replace('66343b6540c10a2b02956626dc51ccc42cbbc6c8f198745e95720a947de40ad3',
                            RUNTIME_SHA)
    # Only the proxy group needs the LAN access list under /opt.
    source = source.replace("    put(CFG/'lighttpd.conf',proxy_config(bind,nets,port,ui))\n", '')
    source = source.replace("put(APP/'lighttpd.conf',proxy_config(bind,nets,port,ui))",
                            "put(APP/'lighttpd.conf',proxy_config(bind,nets,port,ui),0o640,0,grp.getgrnam('www-data').gr_gid)")
    files['setup_clean.py'] = source.encode()
    files['README.md'] = (
        f'# MailGuard {VERSION} · setup per Debian 13 e DietPi amd64\n\n'
        'Estrai in una cartella vuota su un host pulito. Esegui `sudo bash INSTALLA.sh --apply` '
        'per installare su loopback. Per la LAN consulta la '
        f'[guida](https://github.com/Graycius/IPTM/blob/mailguard-v{VERSION}/docs/INSTALLATION.md). '
        'Se MailGuard è già installato usa lo ZIP di aggiornamento completo.\n'
    ).encode()
    sums = {n: sha(b) for n, b in sorted(files.items())}
    files['SETUP_SHA256.json'] = (json.dumps(sums, indent=2) + '\n').encode()
    write_zip(out / SETUP, files)


def assemble(out):
    subprocess.run([sys.executable, '-B', STAGE / 'build_4416.py', '--out', out],
                   check=True, timeout=60)
    names = ('INSTALLA.sh', 'README.md', 'backup_admin.py', 'build_4416.py',
             'full_update.py', 'install_401.py', 'install_4416.py', 'update_worker.py')
    paths = [STAGE / n for n in names] + sorted((STAGE / 'src/mailguard_modules316').glob('*.py'))
    need(len(paths) == 32, 'Source inventory mismatch')
    update = {}
    for p in paths:
        need(p.is_file() and not p.is_symlink(), 'Unsafe source: ' + p.name)
        update[p.relative_to(STAGE).as_posix()] = p.read_bytes()
    update[RUNTIME] = (out / RUNTIME).read_bytes()
    need(sha(update[RUNTIME]) == RUNTIME_SHA, 'Candidate runtime drift')
    write_zip(out / COMPLETE, update)
    clean_setup(out, update)
    # Match the exact inventory name consumed by the installed web worker.
    sums = ''.join(sha(p.read_bytes()) + '  ' + p.name + '\n' for p in sorted(out.glob('*.zip')))
    # The published release contract covers runtime, source and update only.
    # Setup QA is a separate deliverable and stays in the local QA inventory.
    release_sums = ''.join(line for line in sums.splitlines(keepends=True)
                           if not line.endswith('  ' + SETUP + '\n'))
    (out / 'RELEASE_SHA256SUMS.txt').write_text(release_sums)
    return sums


def build(out):
    need(not out.exists() and out != ROOT and ROOT not in out.parents,
         'Output must be a new directory outside the checkout')
    sums = assemble(out)
    with tempfile.TemporaryDirectory(prefix='mg4416-rebuild-') as td:
        second = Path(td)
        need(assemble(second) == sums, 'Non-reproducible MailGuard inventory')
        for path in out.glob('*.zip'):
            need(path.read_bytes() == (second / path.name).read_bytes(),
                 'Non-reproducible candidate: ' + path.name)
    with tempfile.TemporaryDirectory(prefix='mg4416-setup-') as td:
        with zipfile.ZipFile(out / SETUP) as z:
            z.extractall(td)
        subprocess.run(['bash', 'INSTALLA.sh', '--verify-only'], cwd=td, check=True, timeout=60)
    for previous in ('4.4.12', '4.4.13', '4.4.14', '4.4.15'):
        subprocess.run([sys.executable, '-B', ROOT / 'tests/test_mailguard_4416_updater.py',
                        previous, out], check=True, timeout=150)
    # Local QA adds the direct shell helper later. The release-format inventory
    # stays separate from setup and direct helper checksums.
    (out / 'SHA256SUMS.txt').write_text(sums)
    (out / 'QA_ONLY.txt').write_text('QA candidate only. No live IMAP, systemd or gateway certification.\n')
    (out / 'SOURCE_COMMIT.txt').write_bytes(
        subprocess.check_output(['git', 'rev-parse', 'HEAD'], cwd=ROOT, timeout=10))
    print(sums, end='')


if __name__ == '__main__':
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('--out', type=Path, required=True)
    build(parser.parse_args().out.resolve())
