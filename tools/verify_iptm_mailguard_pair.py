#!/usr/bin/env python3
"""Read-only cross-product integrity checks on the two newly built QA packages."""
import argparse
import hashlib
import io
import json
from pathlib import Path
import zipfile

ROOT = Path(__file__).resolve().parents[1]
BEGIN = b'# BEGIN GENIETTO CORE \xe2\x80\x94 generated, do not edit\n'
END = b'# END GENIETTO CORE\n'
CORE = ('domain_plans.py', 'mailguard_panel.py', 'planner.py', 'runtime_adapters.py')
IPTM = 'IPTM_7.1.1_'
MG = 'MailGuard_Rspamd_4.4.13_'


def need(ok, message):
    if not ok:
        raise ValueError(message)


def sha(data):
    return hashlib.sha256(data).hexdigest()


def members(z, expected):
    infos = z.infolist()
    need(len(infos) == len(expected) and set(z.namelist()) == set(expected),
         'Archive member inventory mismatch')
    need(sum(i.file_size for i in infos) <= 64 * 1024 * 1024,
         'QA archive exceeds bounded expansion')
    need(z.testzip() is None, 'Archive CRC mismatch')


def embedded(data):
    need(data.count(BEGIN) == 1 and data.count(END) == 1,
         'Invalid inline core boundaries')
    return data.split(BEGIN, 1)[1].split(END, 1)[0]


def verify(iptm_dir, mailguard_dir, root=ROOT):
    update = iptm_dir / (IPTM + 'UPDATE_ATOM_N450.zip')
    setup = iptm_dir / (IPTM + 'SETUP_COMPLETO_ATOM_N450.zip')
    mg_runtime = mailguard_dir / (MG + 'UPDATE_SSH.zip')
    mg_source = mailguard_dir / (MG + 'SOURCE.zip')
    mg_complete = mailguard_dir / (MG + 'AGGIORNAMENTO_COMPLETO.zip')
    manifest_raw = (root / 'native-manifest.json').read_bytes()
    manifest = json.loads(manifest_raw)
    need(manifest['version'] == '7.1.1' and len(manifest['sha256']) == 129,
         'Unexpected IPTM candidate')
    with zipfile.ZipFile(setup) as z:
        sums = json.loads(z.read('SETUP_SHA256.json'))
        members(z, set(sums) | {'SETUP_SHA256.json'})
        for name, digest in sums.items():
            need(sha(z.read(name)) == digest, 'Setup member drift: ' + name)
        need(z.read('setup/native.zip') == update.read_bytes(), 'Setup/update mismatch')
    with zipfile.ZipFile(update) as z:
        members(z, set(manifest['sha256']) | {'native-manifest.json'})
        need(z.read('native-manifest.json') == manifest_raw, 'Manifest drift')
        for name, digest in manifest['sha256'].items():
            data = z.read(name)
            need(sha(data) == digest and data == (root / name).read_bytes(),
                 'Native source drift: ' + name)
        iptm_core = embedded(z.read('extensions/operator_insights.py'))
    canonical = (root / 'genietto/core.py').read_bytes().rstrip() + b'\n'
    need(iptm_core == canonical, 'IPTM inline core drift')
    stage = root / 'mailguard/4.4.13'
    source = stage / 'src/mailguard_modules316'
    module_prefix = 'mailguard_modules316/'
    core_prefix = module_prefix + 'genietto_core/'
    expected = {module_prefix + p.name: p.read_bytes() for p in source.glob('*.py')}
    need(len(expected) == 24, 'MailGuard source module inventory')
    for name in CORE:
        expected[core_prefix + name] = (root / 'genietto' / name).read_bytes()
    expected[core_prefix + '__init__.py'] = b'"""Bundled advisory core; no runtime binding."""\n'
    with zipfile.ZipFile(mg_runtime) as z:
        members(z, {'manifest.json', 'mailguard.py', 'mailguard_modules316.zip'})
        raw = z.read('manifest.json')
        m = json.loads(raw)
        payload = {n: z.read(n) for n in ('mailguard.py', 'mailguard_modules316.zip')}
        need(m['version'] == '4.4.13' and m['format'] == 'mailguard-ssh-runtime-v1'
             and m['sha256'] == {n: sha(v) for n, v in payload.items()}, 'MailGuard manifest drift')
        with zipfile.ZipFile(io.BytesIO(payload['mailguard_modules316.zip'])) as modules:
            members(modules, set(expected))
            for name, data in expected.items():
                need(modules.read(name) == data, 'MailGuard module/core drift: ' + name)
            need(embedded(modules.read(module_prefix + 'u06_scoring.py')) == canonical,
                 'MailGuard inline core drift')
    with zipfile.ZipFile(mg_source) as z:
        members(z, set(expected) | {'mailguard.py', 'manifest.json'})
        need(z.read('manifest.json') == raw and z.read('mailguard.py') == payload['mailguard.py'],
             'MailGuard bootstrap/source manifest drift')
        for name, data in expected.items():
            need(z.read(name) == data, 'MailGuard source archive drift: ' + name)
    complete_files = {p.relative_to(stage).as_posix(): p.read_bytes() for p in (
        [stage / n for n in ('INSTALLA.sh', 'README.md', 'backup_admin.py', 'build_4413.py',
                              'full_update.py', 'install_401.py', 'install_4413.py', 'update_worker.py')]
        + sorted(source.glob('*.py')))}
    complete_files[mg_runtime.name] = mg_runtime.read_bytes()
    with zipfile.ZipFile(mg_complete) as z:
        members(z, set(complete_files))
        for name, data in complete_files.items():
            need(z.read(name) == data, 'MailGuard complete updater drift: ' + name)
    return {'status': 'QA integrity only', 'iptm': '7.1.1', 'mailguard': '4.4.13',
            'native_members': len(manifest['sha256']), 'mailguard_modules': len(expected),
            'core_identical': True, 'core_sha256': sha(canonical),
            'archives': {p.name: sha(p.read_bytes()) for p in (update, setup, mg_runtime, mg_source, mg_complete)}}


if __name__ == '__main__':
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('--iptm-dir', type=Path, required=True)
    parser.add_argument('--mailguard-dir', type=Path, required=True)
    args = parser.parse_args()
    print(json.dumps(verify(args.iptm_dir, args.mailguard_dir), indent=2, sort_keys=True))
