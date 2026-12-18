"""Verify the exact public asset list against the paired build of this commit."""
import hashlib
import json
import os
from pathlib import Path
import re
import sys
import zipfile


def require(condition, reason):
    if not condition:
        raise ValueError(reason)


def check(root, report):
    require(report['source_commit'] == os.environ['GITHUB_SHA'], 'Different source commit')
    ip, mg = report['iptm'], report['mailguard']
    for version in (ip, mg):
        require(re.fullmatch(r'[0-9]+\.[0-9]+\.[0-9]+', version), 'Invalid version')
    native = f'IPTM_{ip}_UPDATE_ATOM_N450.zip'
    setup = f'IPTM_{ip}_SETUP_COMPLETO_ATOM_N450.zip'
    prefix = f'MailGuard_Rspamd_{mg}_'
    runtime = prefix + 'UPDATE_SSH.zip'
    bundle = prefix + 'AGGIORNAMENTO_COMPLETO.zip'
    clean = prefix + 'SETUP_COMPLETO.zip'
    inventory = 'RELEASE_SHA256SUMS.txt'
    expected = {'iptm': {native, setup}, 'mailguard': {
        runtime, bundle, prefix + 'SOURCE.zip', clean, inventory}}
    for folder, names in expected.items():
        path = root / folder
        require({f.name for f in path.iterdir()} == names, 'Unexpected assets in ' + folder)
        for name in names:
            f = path / name
            require(f.is_file() and not f.is_symlink(), name)
            if name == inventory:
                continue
            key = prefix + 'SETUP_COMPLETO_QA.zip' if name == clean else name
            require(hashlib.sha256(f.read_bytes()).hexdigest() == report['archives'][key], name)
            with zipfile.ZipFile(f) as z:
                require(z.testzip() is None, name)
    with zipfile.ZipFile(root / 'iptm' / setup) as z:
        require(z.read('setup/native.zip') == (root / 'iptm' / native).read_bytes(), setup)
        for name, digest in json.loads(z.read('sorgenti/native-manifest.json'))['sha256'].items():
            require(hashlib.sha256(z.read('sorgenti/' + name)).hexdigest() == digest, name)
    sums = ''.join(report['archives'][name] + '  ' + name + '\n'
                   for name in sorted(expected['mailguard'] - {clean, inventory}))
    require((root / 'mailguard' / inventory).read_text() == sums, inventory)
    print(f'IPTM {ip} and MailGuard {mg} verified from {report["source_commit"]}')


if __name__ == '__main__':
    check(Path(sys.argv[1]), json.loads(Path(sys.argv[2]).read_bytes()))
