#!/usr/bin/env python3
"""Build and verify a MailGuard 4.4.12 QA candidate, never install/publish it."""
import argparse
import hashlib
import importlib.util
import json
from pathlib import Path
import shutil
import stat
import subprocess
import sys
import tempfile
import zipfile

from build_genietto_mailguard_qa import diagnostics_transform, replace_once, read_pinned

ROOT = Path(__file__).resolve().parents[1]
OLD = '4.4.11'
NEW = '4.4.12'
MG = ROOT/'mailguard'/OLD
PREFIX = 'MailGuard_Rspamd_'+NEW+'_'
CORE_NAMES = ('planner.py','domain_plans.py','runtime_adapters.py','mailguard_panel.py')
VERSIONS = ('4.0.1','4.0.2','4.0.3','4.1.0','4.1.1','4.2.0',
            '4.3.0','4.3.1','4.3.2','4.3.3','4.3.4','4.3.5','4.3.6',
            '4.3.7','4.3.8','4.4.0','4.4.1','4.4.2','4.4.3','4.4.4',
            '4.4.5','4.4.6','4.4.7','4.4.8','4.4.9','4.4.10',OLD)


def require(ok, msg):
    if not ok:
        raise ValueError(msg)


def sha(data):
    return hashlib.sha256(data).hexdigest()


def read(path):
    require(path.is_file() and not path.is_symlink(),'missing or unsafe source: '+str(path))
    return path.read_bytes()


def write(path, data):
    path.parent.mkdir(parents=True,exist_ok=True)
    if isinstance(data,str):
        data=data.encode('utf-8')
    path.write_bytes(data)


def run(*args, cwd=None, timeout=180):
    subprocess.run([str(x) for x in args],check=True,cwd=cwd,timeout=timeout)


def zip_file(path, entries):
    with zipfile.ZipFile(path,'x',zipfile.ZIP_DEFLATED,compresslevel=6) as z:
        for name,data in sorted(entries.items()):
            i=zipfile.ZipInfo(name,(2026,12,16,0,0,0))
            i.create_system=3;i.external_attr=(stat.S_IFREG|0o644)<<16
            i.compress_type=zipfile.ZIP_DEFLATED
            z.writestr(i,data)
    with zipfile.ZipFile(path) as z:
        require(z.testzip() is None and set(z.namelist())==set(entries),'ZIP verification failed')


def old_runtime():
    path=MG/('MailGuard_Rspamd_'+OLD+'_UPDATE_SSH.zip')
    raw=read(path)
    require(sha(raw)=='b9498c176d6271120841cb0744850c34a829e9f92664241149566eb9955c5ad1',
            'historical runtime digest mismatch')
    with zipfile.ZipFile(path) as z:
        return (sha(z.read('mailguard.py')),sha(z.read('mailguard_modules316.zip')))


def stage_sources(stage):
    src=stage/'src/mailguard_modules316'
    src.mkdir(parents=True)
    for p in (MG/'src/mailguard_modules316').iterdir():
        require(p.suffix=='.py','unexpected native inventory')
        text=read(p).decode('utf-8')
        if p.name=='u20_diagnostics.py':
            text=diagnostics_transform(read_pinned(p,'7729029b27cbc5a2e18020164914644d9644cc61'))
        text=text.replace(OLD,NEW)
        compile(text,p.name,'exec')
        write(src/p.name,text)
    core={'__init__.py':b'"""Bundled advisory core; no runtime binding."""\n'}
    for name in CORE_NAMES:
        core[name]=read(ROOT/'genietto'/name)
        compile(core[name],name,'exec')
    # Preserve the old outer full-update inventory. The trusted reproducible
    # builder contains exact canonical core bytes, adding a private namespace
    # only inside the existing integrity-checked module archive.
    builder=read_pinned(MG/'build_4411.py','6819a07c53fca92af89f129ae4bc55dbed8d4a10').replace(OLD,NEW)
    builder=replace_once(builder,'def require(v,msg):','CORE_FILES='+repr(core)+'\ndef require(v,msg):')
    builder=replace_once(builder,'    module_zip=archive(mods)\n',
        '''    for name,data in CORE_FILES.items():
        compile(data,name,'exec')
        mods[PREFIX+'genietto_core/'+name]=data
    module_zip=archive(mods)
''')
    write(stage/'build_4412.py',builder)
    installer=read(MG/'install_4411.py').decode().replace(OLD,NEW).replace('build_4411','build_4412').replace('register_4411','register_4412')
    installer=replace_once(installer,
        '{builder.PREFIX+n for n in builder.NAMES},512*1024)',
        '{builder.PREFIX+n for n in builder.NAMES}|{builder.PREFIX+\"genietto_core/\"+n for n in builder.CORE_FILES},512*1024)')
    # Keep one persistent registry filename for the existing transaction.
    write(stage/'install_4412.py',installer)
    admin=read(MG/'backup_admin.py').decode()
    admin=replace_once(admin,'PATTERN=re.compile(', 'KNOWN[\"4.4.11\"]='+repr(old_runtime())+'\nPATTERN=re.compile(')
    admin=replace_once(admin,'def register_4411(payload):','def register_4412(payload):')
    admin=replace_once(admin,"need(version(code)=='4.4.11','Versione da registrare non valida')",
                       "need(version(code)=='4.4.12','Versione da registrare non valida')")
    admin=replace_once(admin,"KNOWN['4.4.11']=(hash_bytes(code),hash_bytes(mods))",
                       "KNOWN['4.4.12']=(hash_bytes(code),hash_bytes(mods))")
    admin=replace_once(admin,"need('4.4.11' in KNOWN,'Runtime 4.4.11 non verificato')",
                       "need('4.4.12' in KNOWN,'Runtime 4.4.12 non verificato')")
    admin=replace_once(admin,"json.dumps({'4.4.11':list(KNOWN['4.4.11'])}).encode()",
                       "json.dumps({v:list(KNOWN[v]) for v in ('4.4.11','4.4.12')}).encode()")
    admin=replace_once(admin,
        "need(set(d)=={'4.4.11'} and isinstance(d['4.4.11'],list) and len(d['4.4.11'])==2 and all(isinstance(x,str) and re.fullmatch('[a-f0-9]{64}',x) for x in d['4.4.11']),'Registro non valido')\n    KNOWN['4.4.11']=tuple(d['4.4.11'])",
        """need(type(d) is dict and set(d) in ({'4.4.11'},{'4.4.11','4.4.12'}),'Registro non valido')
    for v,hashes in d.items():
        need(isinstance(hashes,list) and len(hashes)==2 and all(isinstance(x,str) and re.fullmatch('[a-f0-9]{64}',x) for x in hashes),'Registro non valido')
        if v=='4.4.11':need(tuple(hashes)==KNOWN[v],'Registro storico non corrispondente')
        else:KNOWN[v]=tuple(hashes)""")
    # Existing forward-only reconciliation whitelist, extended only to the
    # same schema with the new advisory UI. No automatic replay.
    old="'4.4.10') and target=='4.4.11'"
    require(admin.count(old)==2,'intent compatibility guards drifted')
    admin=admin.replace(old,"'4.4.10','4.4.11') and target in ('4.4.11','4.4.12')")
    # Keep strict forward-only behavior for already installed 4.4.11.
    admin=admin.replace("and target in ('4.4.11','4.4.12')", "and target in ('4.4.11','4.4.12') and tuple(map(int,source_version.split('.')))<tuple(map(int,target.split('.')))")
    write(stage/'backup_admin.py',admin)
    for name in ('full_update.py','update_worker.py'):
        write(stage/name,read(MG/name))
    write(stage/'install_401.py',read(ROOT/'mailguard/4.0.1/install_401.py'))
    write(stage/'INSTALLA.sh','#!/bin/sh\nset -eu\ncd "$(dirname "$0")"\nexec python3 -B install_4412.py "$@"\n')
    write(stage/'README.md',
          '# MailGuard 4.4.12 — candidato QA, non release\n'
          'Genietto condiviso consultivo; nessun nuovo processo, nessuna autorizzazione IMAP.\n'
          'Verifica isolata: bash INSTALLA.sh --verify-only. Non installare in produzione.\n')
    for p in stage.glob('*.py'):
        compile(read(p),p.name,'exec')


def tests(stage,package,complete):
    # Previous official updater must recognize this precise full-update layout.
    with tempfile.TemporaryDirectory(prefix='mg-old-parser-') as td:
        run(sys.executable,'-B','-c',
            'import sys;from pathlib import Path;sys.path.insert(0,sys.argv[1]);'
            'import full_update; p=full_update.extract_verified(Path(sys.argv[2]).read_bytes(),"4.4.12",Path(sys.argv[3]));'
            'assert p.name=="install_4412.py";print("4.4.11 full updater accepted candidate")',
            MG,complete,td)
        run(sys.executable,'-B',Path(td)/'install_4412.py','--verify-only',cwd=td)
    # Copy only small test sources; historic runtime artifacts remain in checkout.
    fixture=stage.parent/'4.0.1'
    for name in ('install_401.py','test_runtime_401.py'):
        write(fixture/name,read(ROOT/'mailguard/4.0.1'/name))
    for name in ('pagination','runtime','spam','hardening','wire'):
        p=MG/('test_'+name+'_4411.py')
        text=read(p).decode()
        if name=='spam':
            # The original suite requests the next version (4.4.12) as
            # well as rejecting its own version. Advance the future fixture
            # first so both assertions retain their original meaning.
            require(text.count('4.4.12')==2,'future-version test fixture drift')
            text=text.replace('4.4.12','4.4.13')
        text=text.replace(OLD,NEW).replace('import build_4411 as b','import build_4412 as b')
        write(stage/p.name,text)
    for name in ('pagination','runtime','spam','hardening','wire'):
        run(sys.executable,'-B',stage/('test_'+name+'_4411.py'),'--package',package,cwd=stage)
    deployment=read(MG/'test_deployment_4411.py').decode().replace(OLD,NEW).replace('import install_4411 as installer','import install_4412 as installer').replace('register_4411','register_4412')
    deployment=replace_once(deployment,'prev4410,new=[payload(p) for p in sys.argv[1:]]','prev4410,prev4411,new=[payload(p) for p in sys.argv[1:]]')
    deployment=replace_once(deployment,'package=Path(sys.argv[27]).resolve()','package=Path(sys.argv[28]).resolve()')
    deployment=replace_once(deployment,"'4.4.12':new}","'4.4.11':prev4411,'4.4.12':new}")
    deployment=replace_once(deployment,"('4.4.10',prev4410)]:","('4.4.10',prev4410),('4.4.11',prev4411)]:")
    test=stage/'test_deployment_candidate.py'
    write(test,deployment)
    packages=[ROOT/'mailguard'/v/('MailGuard_Rspamd_'+v+'_UPDATE_SSH.zip') for v in VERSIONS]
    run('sudo','-n',sys.executable,'-B',test,*packages,package,cwd=stage,timeout=300)


def build(out):
    require(not out.exists() and out!=ROOT and ROOT not in out.parents,'new QA output outside repository required')
    out.mkdir(parents=True)
    with tempfile.TemporaryDirectory(prefix='mg-versioned-qa-') as tmp:
        stage=Path(tmp)/NEW
        stage_sources(stage)
        spec=importlib.util.spec_from_file_location('candidate_builder',stage/'build_4412.py')
        m=importlib.util.module_from_spec(spec);spec.loader.exec_module(m)
        runtime,source=m.build(stage/'src')
        package=out/(PREFIX+'UPDATE_SSH.zip')
        write(package,runtime)
        write(out/(PREFIX+'SOURCE.zip'),source)
        complete=out/(PREFIX+'AGGIORNAMENTO_COMPLETO.zip')
        files={p.relative_to(stage).as_posix():read(p) for p in stage.rglob('*') if p.is_file()}
        files[package.name]=runtime
        zip_file(complete,files)
        require(complete.stat().st_size<=8*1024*1024,'full archive too large')
        canonical=ROOT/'mailguard'/NEW
        if canonical.exists():
            require(canonical.is_dir() and not canonical.is_symlink(),'invalid canonical directory')
            for name,data in files.items():
                require(read(canonical/name)==data,'canonical MailGuard source drift: '+name)
            for name in (PREFIX+'UPDATE_SSH.zip',PREFIX+'SOURCE.zip',PREFIX+'AGGIORNAMENTO_COMPLETO.zip'):
                require(read(canonical/name)==read(out/name),'canonical package drift: '+name)
        tests(stage,package,complete)
        # Builder and sources are delivered separately for reproducibility.
        zip_file(out/'QA_BUILD_SOURCES.zip',files)
        sums=''.join(sha(read(p))+'  '+p.name+'\n' for p in sorted(out.glob(PREFIX+'*.zip')))
        write(out/'RELEASE_SHA256SUMS.txt',sums)
        write(out/'SOURCE_COMMIT.txt',subprocess.check_output(['git','rev-parse','HEAD'],cwd=ROOT))
        write(out/'QA_ONLY.txt','Candidato verificato in ambiente isolato. Non pubblicato o collaudato sul gateway.\n')
        run('sha256sum','-c','RELEASE_SHA256SUMS.txt',cwd=out)
    print('MailGuard 4.4.12 candidate build and deployment regression complete')


if __name__=='__main__':
    p=argparse.ArgumentParser(description=__doc__)
    p.add_argument('--out',type=Path,required=True)
    build(p.parse_args().out.resolve())
