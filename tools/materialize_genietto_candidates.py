#!/usr/bin/env python3
"""Materialize only the exact independently tested QA candidate sources.

No deployment, network or release publication. Run on a disposable checkout
of integration/genietto-2-release, with the two verified artifact directories.
"""
import argparse
import hashlib
import importlib.util
import json
from pathlib import Path
import subprocess
import tempfile
import zipfile

from build_genietto_iptm_candidate import stage_native
from build_genietto_mailguard_versioned import stage_sources, PREFIX, sha

ROOT=Path(__file__).resolve().parents[1]
VERIFIED='6159f27bc8f0a5f2606b650d638084be182343b7'
NATIVE='IPTM_7.1.0_UPDATE_ATOM_N450.zip'
SETUP='IPTM_7.1.0_SETUP_COMPLETO_ATOM_N450.zip'


def require(ok,msg):
    if not ok:raise ValueError(msg)


def read(path):
    require(path.is_file() and not path.is_symlink(),'invalid regular file: '+str(path))
    return path.read_bytes()


def write(name,data):
    p=ROOT/name
    require(all(not x.is_symlink() for x in (p,*p.parents) if x!=ROOT.parent),'unsafe destination')
    p.parent.mkdir(parents=True,exist_ok=True)
    if p.is_file() and read(p)==data:return
    p.write_bytes(data)


def archive(path):
    require(path.stat().st_size<=32*1024*1024,'artifact too large')
    with zipfile.ZipFile(path) as z:
        names=z.namelist()
        require(len(names)==len(set(names)) and z.testzip() is None,'invalid archive')
        require(all(not i.is_dir() and i.file_size<=32*1024*1024 for i in z.infolist()),'invalid member')
        require(sum(i.file_size for i in z.infolist())<=96*1024*1024,'expanded artifact too large')
        return {n:z.read(n) for n in names}


def checked_artifact(directory, names, sums_file=None):
    require(read(directory/'SOURCE_COMMIT.txt').decode().strip()==VERIFIED,'artifact source revision mismatch')
    if sums_file:
        lines=read(directory/sums_file).decode('ascii').splitlines()
        expected={n:sha(read(directory/n)) for n in names}
        require(sorted(lines)==sorted(h+'  '+n for n,h in expected.items()),'artifact checksum mismatch')
    else:
        for n in names:
            require(read(directory/(n+'.sha256')).decode().strip()==sha(read(directory/n))+'  '+n,
                    'artifact checksum mismatch: '+n)


def main(iptm,mg):
    checked_artifact(iptm,(NATIVE,SETUP))
    names=tuple(PREFIX+s+'.zip' for s in ('UPDATE_SSH','SOURCE','AGGIORNAMENTO_COMPLETO'))
    checked_artifact(mg,names,'RELEASE_SHA256SUMS.txt')
    native=archive(iptm/NATIVE)
    setup=archive(iptm/SETUP)
    require(setup['setup/native.zip']==read(iptm/NATIVE),'setup native archive differs')
    setup_sums=json.loads(setup['SETUP_SHA256.json'])
    require(set(setup_sums)|{'SETUP_SHA256.json'}==set(setup),'setup inventory')
    require(all(sha(setup[n])==h for n,h in setup_sums.items()),'setup digest mismatch')
    with tempfile.TemporaryDirectory(prefix='genietto-canonical-') as td:
        tmp=Path(td)
        entries,manifest=stage_native(tmp/'iptm')
        require(native==dict(entries,**{'native-manifest.json':manifest}),'IPTM source regeneration differs')
        stage=tmp/'mailguard'
        stage_sources(stage)
        spec=importlib.util.spec_from_file_location('canonical_builder',stage/'build_4412.py')
        builder=importlib.util.module_from_spec(spec);spec.loader.exec_module(builder)
        runtime,source=builder.build(stage/'src')
        require(runtime==read(mg/names[0]) and source==read(mg/names[1]),'MailGuard rebuild differs')
        files={p.relative_to(stage).as_posix():read(p) for p in stage.rglob('*') if p.is_file()}
        files[names[0]]=runtime
        require(archive(mg/names[2])==files,'MailGuard complete source differs')
        # All input and source identities checked before the first write.
        require(not (ROOT/'mailguard/4.4.12').exists(),'canonical MailGuard already exists')
        for n,b in native.items():write(n,b)
        for n,b in files.items():write('mailguard/4.4.12/'+n,b)
        for n in names[1:]:write('mailguard/4.4.12/'+n,read(mg/n))
        write('mailguard/4.4.12/RELEASE_SHA256SUMS.txt',read(mg/'RELEASE_SHA256SUMS.txt'))
        original=read(ROOT/'installer/build_setup_7035.py').decode()
        require(original.count('VERSION = "7.0.35"')==1,'setup builder anchor drift')
        write('installer/build_setup_710.py',original.replace('VERSION = "7.0.35"','VERSION = "7.1.0"').encode())
    print('Exact QA source materialization completed; no gateway modified.')


if __name__=='__main__':
    p=argparse.ArgumentParser(description=__doc__)
    p.add_argument('--iptm',type=Path,required=True)
    p.add_argument('--mailguard',type=Path,required=True)
    a=p.parse_args()
    main(a.iptm,a.mailguard)
