#!/usr/bin/env python3
"""Build a temporary MailGuard candidate from pinned historical sources.

QA only: never replace historical source, install, upload or publish.
"""
import argparse
import hashlib
import importlib.util
from pathlib import Path
import shutil
import stat
import tempfile

ROOT = Path(__file__).resolve().parents[1]
MG = ROOT / 'mailguard/4.4.11'
CORE = ROOT / 'genietto'
NAMES = ('planner.py','domain_plans.py','runtime_adapters.py','mailguard_panel.py')


def blob(data):
    return hashlib.sha1(b'blob '+str(len(data)).encode()+b'\0'+data).hexdigest()


def read_pinned(path, sha):
    if path.is_symlink() or not path.is_file():
        raise ValueError('nonregular source')
    data = path.read_bytes()
    if len(sha) != 40:
        raise ValueError('invalid pinned Git SHA: '+str(path))
    if blob(data) != sha:
        raise ValueError('historical source changed: '+str(path))
    return data.decode('utf-8')


def replace_once(source, old, new):
    if source.count(old) != 1:
        raise ValueError('unexpected pinned fragment: '+old[:100])
    return source.replace(old,new,1)


def diagnostics_transform(source):
    source=replace_once(source,"item=dict(id=a['id'],label=a['label'],folder=a['folder'],enabled=bool(a['enabled']),active=bool(a['active']),ham=0,spam=0,conflicts=0,known=False,restricted=bool(_mg_context316.restricted_account(a)),identity=None,previous=None)",
        "item=dict(id=a['id'],revision=a['rev'],label=a['label'],folder=a['folder'],enabled=bool(a['enabled']),active=bool(a['active']),ham=0,spam=0,conflicts=0,known=False,restricted=bool(_mg_context316.restricted_account(a)),identity=None,previous=None)")
    source=replace_once(source,"        for r in rows:\n            state,detail=learning_guidance_v447(r)\n", '''        # Reuse the already collected rows. No new SQL or broker/model calls.
        try:
            from .genietto_core.mailguard_panel import page_key, render_review
            review_key=page_key() if rows else None
        except (ImportError, OSError):
            review_key=None
        for r in rows:
            state,detail=learning_guidance_v447(r)
''')
    source=replace_once(source,"            body+='</article>'\n        if not rows:body+='<p>Aggiungi una casella per iniziare.</p>'", '''            if review_key is not None:
                body+=render_review(r, review_key, e)
            else:
                body+='<p>Genietto condiviso non disponibile; protezione ordinaria invariata.</p>'
            body+='</article>'
        if not rows:body+='<p>Aggiungi una casella per iniziare.</p>'
'''.rstrip())
    compile(source,'diagnostics','exec')
    return source


def builder_transform(source):
    source=replace_once(source,'def build(source_root):','def build(source_root, core_root):')
    source=replace_once(source,'    module_zip=archive(mods)\n', '''    core_names=('__init__.py','planner.py','domain_plans.py','runtime_adapters.py','mailguard_panel.py')
    require(core_root.is_dir() and not core_root.is_symlink(),'Core Genietto assente')
    require({p.name for p in core_root.iterdir()}==set(core_names),'Inventario core non valido')
    for name in core_names:
        p=core_root/name;st=p.lstat()
        require(stat.S_ISREG(st.st_mode) and st.st_size<128*1024,'Core non regolare: '+name)
        data=p.read_bytes();compile(data,name,'exec');mods[PREFIX+'genietto_core/'+name]=data
    module_zip=archive(mods)
''')
    start=source.index('def main():')
    source=source[:start]+'''if __name__=='__main__':
    raise SystemExit('Development builder only; no release CLI. Import build() for isolated QA.')
'''
    compile(source,'builder','exec')
    return source


def build(output):
    output=output.resolve()
    if output.exists() or ROOT==output or ROOT in output.parents:
        raise ValueError('new QA package outside checkout required')
    source=MG/'src/mailguard_modules316'
    diag=diagnostics_transform(read_pinned(source/'u20_diagnostics.py','7729029b27cbc5a2e18020164914644d9644cc61'))
    builder=builder_transform(read_pinned(MG/'build_4411.py','6819a07c53fca92af89f129ae4bc55dbed8d4a10'))
    with tempfile.TemporaryDirectory(prefix='mg-genietto-qa-') as tmp:
        tmp=Path(tmp)
        stage=tmp/'src/mailguard_modules316'
        stage.mkdir(parents=True)
        for p in source.iterdir():
            if p.is_symlink() or not p.is_file() or p.suffix!='.py':
                raise ValueError('unexpected source inventory')
            (stage/p.name).write_bytes(p.read_bytes())
        (stage/'u20_diagnostics.py').write_text(diag)
        core=tmp/'core'
        core.mkdir()
        (core/'__init__.py').write_text('"""Bundled Genietto advisory core; no runtime binding."""\n')
        for name in NAMES:
            p=CORE/name
            if p.is_symlink() or not p.is_file():
                raise ValueError('unexpected shared source')
            (core/name).write_bytes(p.read_bytes())
        script=tmp/'builder.py'
        script.write_text(builder)
        spec=importlib.util.spec_from_file_location('qa_candidate_builder',script)
        m=importlib.util.module_from_spec(spec)
        spec.loader.exec_module(m)
        runtime,_source=m.build(stage.parent,core)
        output.parent.mkdir(parents=True,exist_ok=True)
        with output.open('xb') as f:
            f.write(runtime)
        print('Temporary QA package SHA256:',hashlib.sha256(runtime).hexdigest())


if __name__=='__main__':
    p=argparse.ArgumentParser(description=__doc__)
    p.add_argument('--output',type=Path,required=True)
    build(p.parse_args().output)
