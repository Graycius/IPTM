#!/usr/bin/env python3
"""Reproduce the static CycloneDX inventory offline without importing product code."""
import argparse
import ast
import hashlib
import json
from pathlib import Path
import re

ROOT = Path(__file__).resolve().parents[1]
OUTPUT = ROOT / 'docs/audit/sbom.cdx.json'


def source(path):
    p = ROOT / path
    if p.is_symlink() or not p.is_file() or ROOT not in p.resolve().parents:
        raise ValueError(f'Unsafe component: {path}')
    return p.read_bytes()


def packages(path):
    for node in ast.parse(source(path)).body:
        if isinstance(node, ast.Assign) and any(isinstance(t, ast.Name) and t.id == 'PACKAGES'
                                                for t in node.targets):
            return set(ast.literal_eval(node.value))
    raise ValueError(f'Missing PACKAGES: {path}')


def inventory():
    manifest = json.loads(source('native-manifest.json'))
    files = dict(manifest['sha256'])
    if len(files) != 129:
        raise ValueError('IPTM member count')
    from mailguard_candidate import VERSION, sources
    candidate = sources(ROOT)
    modules = [name for name in candidate if name.startswith('src/mailguard_modules316/')]
    if len(modules) != 24:
        raise ValueError('MailGuard module count')
    for entry in json.loads(source('mailguard/sources/INDEX.json'))['versions'][VERSION]:
        files['mailguard/sources/' + entry['dest']] = entry['sha256']
    files['installer/setup/install.py'] = None
    for line in source('suricata-atom/dist/SHA256SUMS.txt').decode().splitlines():
        digest, name = line.split('  ', 1)
        if name.endswith('.deb'):
            files['suricata-atom/dist/' + name] = digest
    if sum(name.endswith('.deb') for name in files) != 2:
        raise ValueError('Suricata inventory')
    components = []
    for name, expected in sorted(files.items()):
        digest = hashlib.sha256(source(name)).hexdigest()
        if expected is not None and digest != expected:
            raise ValueError(f'Unexpected SHA-256: {name}')
        components.append({'type': 'file', 'name': name, 'hashes': [{'alg': 'SHA-256', 'content': digest}]})
    css = source('assets/app.css').decode()
    notices = source('extensions/llama_notices.txt').decode()
    if 'SHA-256: ' + files['extensions/llama_server.bin'] not in notices:
        raise ValueError('Unexpected llama.cpp provenance')
    components.extend([
        {'type': 'application', 'name': 'IPTM', 'version': manifest['version']},
        {'type': 'application', 'name': 'MailGuard', 'version': VERSION},
        {'type': 'library', 'name': 'Bootstrap CSS',
         'version': re.search(r'Bootstrap ([0-9.]+) MIT license', css)[1],
         'licenses': [{'license': {'id': 'MIT'}}]},
        {'type': 'application', 'name': 'llama.cpp',
         'version': re.search(r'llama.cpp/tree/([0-9a-f]{40})', notices)[1]},
    ])
    declared = (packages('installer/setup/install.py') |
                packages('mailguard/setup/setup_clean.py') |
                {'php-cgi', 'lighttpd-mod-openssl', 'openssl', 'suricata'})
    for package in sorted(declared):
        components.append({'type': 'library', 'group': 'debian', 'name': package,
                           'scope': 'optional', 'description': 'Prerequisito esterno in base al profilo di installazione.'})
    return {'bomFormat': 'CycloneDX', 'specVersion': '1.5', 'version': 1, 'components': components}


if __name__ == '__main__':
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('--write', action='store_true', help='Update the checked-in inventory')
    args = parser.parse_args()
    bom = inventory()
    raw = (json.dumps(bom, indent=2, sort_keys=True) + '\n').encode()
    if args.write:
        OUTPUT.write_bytes(raw)
    if OUTPUT.read_bytes() != raw:
        raise SystemExit('Inventory drift: review inputs and run tools/generate_sbom.py --write')
    print('CycloneDX 1.5:', len(bom['components']), 'entries')
