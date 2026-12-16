#!/usr/bin/env python3
"""Stage versioned IPTM 7.1.0 QA update and setup without changing tracked files.

Artifacts are for QA, not release publication. The 7.0.35 updater must accept
the candidate before the isolated clean-install tests are run.
"""
import argparse
import hashlib
import importlib.util
import json
from pathlib import Path
import re
import shutil
import subprocess
import sys
import tempfile

ROOT = Path(__file__).resolve().parents[1]
sys.path[:0] = [str(ROOT / 'installer'), str(ROOT / 'extensions')]
from build_setup_7035 import make_zip, read_source
from native_update import parse_package, WEB_ARCHIVE_LIMIT

OLD = '7.0.35'
NEW = '7.1.0'
OLD_BUILD = '20261215.138.iptm-7.0.35'
NEW_BUILD = '20261216.1.iptm-7.1.0'
CHANGES = {'extensions/operator_insights.py', 'modules/32_diagnostics_pages.php'}
MANIFEST_PIN = 'f90f08385a9a249258590fd779684198d2f396ed'


def require(value, message):
    if not value:
        raise ValueError(message)


def sha(data):
    return hashlib.sha256(data).hexdigest()


def stage_native(stage):
    raw = read_source('native-manifest.json')
    current = json.loads(raw)
    if current.get('version') == NEW:
        require(len(current['sha256'])==129, 'unexpected canonical inventory')
        entries={}
        for name,digest in current['sha256'].items():
            data=read_source(name)
            require(sha(data)==digest,'canonical source drift: '+name)
            entries[name]=data
            dest=stage/name
            dest.parent.mkdir(parents=True,exist_ok=True)
            dest.write_bytes(data)
        (stage/'native-manifest.json').write_bytes(raw)
        return entries,raw
    pin = subprocess.check_output(['git', 'hash-object', '--stdin'], input=raw,
                                  cwd=ROOT, timeout=10).decode().strip()
    require(pin == MANIFEST_PIN, 'historical manifest changed')
    manifest = json.loads(raw)
    require(manifest['version'] == OLD and len(manifest['sha256']) == 129,
            'unexpected historical inventory')
    entries = {}
    changed = set()
    for name, old_digest in manifest['sha256'].items():
        data = read_source(name)
        if sha(data) != old_digest:
            require(name in CHANGES, 'unexpected native source drift: ' + name)
            changed.add(name)
        if name == 'CHANGELOG.md':
            data = ('# IPTM 7.1.0 — candidato QA Genietto 2.0\n\n'
                    '- Riutilizzo delle fotografie NAT/filter e dei risultati consultivi.\n'
                    '- Ripresa facoltativa con il timer esistente; nessun nuovo demone.\n'
                    '- Evidenze correnti, trial e rollback restano obbligatori.\n'
                    '- Candidato non pubblicato; collaudo fisico ancora necessario.\n\n').encode() + data
        elif name != 'extensions/llama_server.bin':
            # Version references in executable files and UI point to the
            # same staged release. Keep third-party notices untouched.
            if name != 'extensions/llama_notices.txt':
                text = data.decode('utf-8')
                text = text.replace(OLD_BUILD, NEW_BUILD).replace(OLD, NEW)
                data = text.encode('utf-8')
        entries[name] = data
    require(changed == CHANGES, 'QA native changes missing')
    manifest['version'] = NEW
    manifest['sha256'] = {name: sha(data) for name, data in entries.items()}
    for name, data in entries.items():
        dest = stage / name
        dest.parent.mkdir(parents=True, exist_ok=True)
        dest.write_bytes(data)
    manifest_bytes = (json.dumps(manifest, sort_keys=True, indent=2)+'\n').encode()
    (stage/'native-manifest.json').write_bytes(manifest_bytes)
    return entries, manifest_bytes


def build(out):
    require(not out.exists() and ROOT not in out.parents and out != ROOT,
            'new candidate directory outside repository required')
    out.mkdir(parents=True)
    with tempfile.TemporaryDirectory(prefix='iptm-versioned-qa-') as tmp:
        stage = Path(tmp)
        stage.chmod(0o755)
        entries, manifest = stage_native(stage)
        package = out / ('IPTM_'+NEW+'_UPDATE_ATOM_N450.zip')
        make_zip(package, dict(entries, **{'native-manifest.json': manifest}))
        require(package.stat().st_size <= WEB_ARCHIVE_LIMIT, 'web upload limit exceeded')
        digest = sha(package.read_bytes())
        version, decoded = parse_package(package, digest)
        require(version == NEW and decoded == entries,
                'previous updater rejected versioned candidate')
        print('Previous updater accepted', version, len(decoded), 'members')
        for name in ('install.sh','uninstall.sh','setup/iptm-update-rescue.py',
                     'setup/install.py','setup/test_setup.py'):
            dest = stage / 'installer' / name
            dest.parent.mkdir(parents=True, exist_ok=True)
            dest.write_bytes(read_source('installer/'+name))
        script = read_source('installer/build_setup_7035.py').decode('utf-8')
        require(script.count('VERSION = "7.0.35"') == 1, 'setup builder version drift')
        script = script.replace('VERSION = "7.0.35"', 'VERSION = "7.1.0"')
        path = stage / 'installer' / 'build_candidate.py'
        path.write_text(script)
        # Reuse the established builder, full source lint, archive verification,
        # and isolated setup suite; no installation on a real gateway.
        subprocess.run([sys.executable, '-B', str(path), '--out', str(out),
                        '--ci-root-tests'], check=True, timeout=240, cwd=stage)
        (out/(package.name+'.sha256')).write_text(digest+'  '+package.name+'\n')
        commit = subprocess.check_output(['git','rev-parse','HEAD'],cwd=ROOT,
                                         timeout=10).decode()
        (out/'SOURCE_COMMIT.txt').write_text(commit)
        (out/'QA_ONLY.txt').write_text(
            'Candidato 7.1.0. Non pubblicato. Non installare su gateway di produzione '
            'prima del collaudo fisico e della verifica del rollback.\n')
        subprocess.run(['sha256sum','-c',*sorted(p.name for p in out.glob('*.sha256'))],
                       check=True,cwd=out,timeout=30)


if __name__ == '__main__':
    p = argparse.ArgumentParser(description=__doc__)
    p.add_argument('--out',type=Path,required=True)
    build(p.parse_args().out.resolve())
