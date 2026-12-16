#!/usr/bin/env python3
"""Verify a temporary native QA archive with the actual installed-version parser.

The historical manifest and release artifacts remain untouched. This archive
retains the baseline version only to test its format; it is never published.
"""
import hashlib
import json
from pathlib import Path
import subprocess
import sys
import tempfile

ROOT = Path(__file__).resolve().parents[1]
sys.path[:0] = [str(ROOT / 'installer'), str(ROOT / 'extensions')]
from build_setup_7035 import make_zip, read_source
from native_update import parse_package, WEB_ARCHIVE_LIMIT

PIN = 'f90f08385a9a249258590fd779684198d2f396ed'
CHANGES = {'extensions/operator_insights.py', 'modules/32_diagnostics_pages.php'}


def sha(data):
    return hashlib.sha256(data).hexdigest()


def require(value, message):
    if not value:
        raise ValueError(message)


def main():
    raw = read_source('native-manifest.json')
    current=json.loads(raw)
    if current.get('version')=='7.1.0':
        require(len(current['sha256'])==129,'unexpected canonical inventory')
        entries={name:read_source(name) for name in current['sha256']}
        for name,data in entries.items():
            require(sha(data)==current['sha256'][name],'canonical source drift: '+name)
        with tempfile.TemporaryDirectory(prefix='iptm-canonical-qa-') as tmp:
            package=Path(tmp)/'candidate-QA-NOT-FOR-INSTALL.zip'
            make_zip(package,dict(entries,**{'native-manifest.json':raw}))
            require(package.stat().st_size<=WEB_ARCHIVE_LIMIT,'web upload limit exceeded')
            version,decoded=parse_package(package,sha(package.read_bytes()))
            require(version=='7.1.0' and decoded==entries,'canonical parse mismatch')
        print('Canonical native QA: 129 members verified')
        return
    manifest_pin = subprocess.check_output(
        ['git', 'hash-object', '--stdin'], input=raw, cwd=ROOT, timeout=10).decode().strip()
    require(manifest_pin == PIN, 'historical manifest changed')
    m = json.loads(raw)
    require(m['version'] == '7.0.35' and len(m['sha256']) == 129, 'unexpected baseline')
    entries = {}
    changed = set()
    for name, old_digest in m['sha256'].items():
        data = read_source(name)
        digest = sha(data)
        if digest != old_digest:
            require(name in CHANGES, 'unexpected native source drift: ' + name)
            changed.add(name)
        entries[name] = data
    require(changed == CHANGES, 'QA native changes missing')
    compile(entries['extensions/operator_insights.py'], 'operator_insights.py', 'exec')
    subprocess.run(['php', '-l', str(ROOT / 'modules/32_diagnostics_pages.php')],
                   check=True, timeout=15)
    m['sha256'] = {name: sha(data) for name, data in entries.items()}
    with tempfile.TemporaryDirectory(prefix='iptm-native-qa-') as tmp:
        package = Path(tmp) / 'candidate-QA-NOT-FOR-INSTALL.zip'
        make_zip(package, dict(entries, **{'native-manifest.json':
                     (json.dumps(m, sort_keys=True, indent=2)+'\n').encode()}))
        require(package.stat().st_size <= WEB_ARCHIVE_LIMIT, 'web upload limit exceeded')
        with package.open('rb') as f:
            digest = hashlib.file_digest(f, 'sha256').hexdigest()
        version, decoded = parse_package(package, digest)
        require(version == m['version'] and decoded == entries, 'native parse mismatch')
        print('Native QA: all', len(decoded), 'members verified; bytes:', package.stat().st_size)
    print('QA archive removed; no installation or release performed')


if __name__ == '__main__':
    main()
