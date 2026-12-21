#!/usr/bin/env python3
"""Read-only, version-aware repository hygiene gate; no root/network/install."""
import argparse,ast,hashlib,io,json,os,re,stat,subprocess,zipfile
from pathlib import Path
ROOT=Path(__file__).resolve().parents[1]
def need(v,m):
    if not v:raise RuntimeError(m)
def tracked():
    return [p.decode('utf-8') for p in subprocess.check_output(['git','ls-files','-z'],cwd=ROOT).split(b'\0') if p]
def sha(p):
    with p.open('rb') as f:return hashlib.file_digest(f,'sha256').hexdigest()
def regular(p):
    return p.is_file() and not p.is_symlink() and all(not parent.is_symlink() for parent in p.parents if parent!=ROOT.parent)
def archived_source_matches(path, expected):
    """Allow only Git's exact Windows CRLF checkout of a matching LF blob."""
    raw=path.read_bytes()
    if raw==expected:return True
    if os.name!='nt' or b'\r' in expected or raw!=expected.replace(b'\n',b'\r\n'):
        return False
    name=path.relative_to(ROOT).as_posix()
    return subprocess.check_output(['git','cat-file','blob',':'+name],cwd=ROOT)==expected
def archives_for(version):
    """Published archives live in build_output; the checkout keeps sources."""
    packaged=ROOT/'build_output/mailguard'/version
    if (packaged/'RELEASE_SHA256SUMS.txt').is_file():
        return packaged
    return ROOT/'mailguard'/version
def latest_mailguard():
    candidates=[p for p in (ROOT/'mailguard').iterdir() if re.fullmatch(r'[0-9]+\.[0-9]+\.[0-9]+',p.name) and p.is_dir() and (p/'src/mailguard_modules316/u06_scoring.py').is_file() and (archives_for(p.name)/'RELEASE_SHA256SUMS.txt').is_file()]
    need(candidates,'No complete native MailGuard release')
    return max(candidates,key=lambda p:tuple(map(int,p.name.split('.'))))
def verify_mailguard(p, archives=None):
    archives = p if archives is None else archives
    version=p.name
    sums={}
    for line in (archives/'RELEASE_SHA256SUMS.txt').read_text().splitlines():
        m=re.fullmatch(r'([a-f0-9]{64})  ([A-Za-z0-9_.-]+)',line)
        need(m and m[2] not in sums,'Invalid MailGuard checksum inventory')
        sums[m[2]]=m[1]
    expected={'MailGuard_Rspamd_'+version+'_'+suffix+'.zip' for suffix in ('UPDATE_SSH','SOURCE','AGGIORNAMENTO_COMPLETO')}
    need(set(sums)==expected,'Unexpected MailGuard archive set')
    for n,h in sums.items():
        f=archives/n;need(regular(f) and sha(f)==h,'MailGuard checksum mismatch: '+n)
    source=p/'src/mailguard_modules316'
    with zipfile.ZipFile(archives/('MailGuard_Rspamd_'+version+'_UPDATE_SSH.zip')) as z:
        need(len(z.infolist())==3 and set(z.namelist())=={'manifest.json','mailguard.py','mailguard_modules316.zip'},'Unexpected runtime inventory')
        m=json.loads(z.read('manifest.json'))
        payload={n:z.read(n) for n in ('mailguard.py','mailguard_modules316.zip')}
        need(m['version']==version and m['sha256']=={n:hashlib.sha256(b).hexdigest() for n,b in payload.items()},'Runtime manifest mismatch')
    # New modular archive keeps the previous updater's outer inventory.
    # Check the literal bundled source against the canonical shared files;
    # never import a builder just to inspect its data.
    bundled={}
    if version in ('4.4.12','4.4.14','4.4.15','4.4.16','4.4.17','4.4.18'):
        builder=p/('build_'+version.replace('.','')+'.py')
        need(regular(builder),'Missing canonical builder')
        tree=ast.parse(builder.read_bytes())
        values=[node.value for node in tree.body if isinstance(node,ast.Assign)
                and any(isinstance(t,ast.Name) and t.id=='CORE_FILES' for t in node.targets)]
        need(len(values)==1,'Invalid bundled core declaration')
        bundled=ast.literal_eval(values[0])
        names={'__init__.py','planner.py','domain_plans.py','runtime_adapters.py','mailguard_panel.py'}
        need(type(bundled) is dict and set(bundled)==names and all(type(b) is bytes for b in bundled.values()),'Invalid bundled core inventory')
        need(bundled['__init__.py']==b'"""Bundled advisory core; no runtime binding."""\n','Invalid private package initializer')
        for n in names-{'__init__.py'}:
            f=ROOT/'genietto'/n
            need(regular(f) and f.read_bytes()==bundled[n],'Shared core drift: '+n)
    with zipfile.ZipFile(io.BytesIO(payload['mailguard_modules316.zip'])) as z:
        names={f'mailguard_modules316/{f.name}' for f in source.iterdir() if f.is_file() and f.suffix=='.py'}
        core_names={'mailguard_modules316/genietto_core/'+n for n in bundled}
        need(len(z.infolist())==len(names|core_names) and set(z.namelist())==names|core_names,'Source module inventory mismatch')
        for n in sorted(core_names):
            data=z.read(n)
            need(data==bundled[Path(n).name],'Bundled runtime drift: '+n)
            compile(data,n,'exec')
        for n in sorted(names):
            f=source/Path(n).name
            need(regular(f) and archived_source_matches(f,z.read(n)),'Runtime source drift: '+n)
            compile(z.read(n),n,'exec')
    return version
def main():
    parser=argparse.ArgumentParser();parser.add_argument('--lint',action='store_true')
    parser.add_argument('--mailguard-4416-dir',type=Path,help='Also verify 4.4.16 packages produced outside the checkout')
    parser.add_argument('--mailguard-4417-dir',type=Path,help='Also verify 4.4.17 packages produced outside the checkout')
    parser.add_argument('--mailguard-4418-dir',type=Path,help='Also verify 4.4.18 packages produced outside the checkout')
    args=parser.parse_args()
    files=tracked()
    bad=[n for n in files if '__pycache__' in Path(n).parts or n.endswith(('.pyc','.pyo'))]
    need(not bad,'Generated bytecode tracked: '+', '.join(bad))
    m=json.loads((ROOT/'native-manifest.json').read_text())
    need(len(m['sha256'])==129,'Unexpected native inventory')
    for folder,count in (('modules',43),('actions',10)):
        names={n for n in files if n.startswith(folder+'/') and n.endswith('.php')}
        members={n for n in m['sha256'] if n.startswith(folder+'/') and n.endswith('.php')}
        need(len(names)==count and names==members,'Unexpected PHP inventory: '+folder)
    for n,h in m['sha256'].items():
        p=ROOT/n
        need(regular(p) and sha(p)==h,'Native manifest mismatch: '+n)
        if p.suffix=='.py':compile(p.read_bytes(),str(p),'exec')
        elif args.lint and p.suffix=='.php':subprocess.run(['php','-l',str(p)],check=True,stdout=subprocess.DEVNULL)
        elif args.lint and p.suffix=='.js':subprocess.run(['node','--check',str(p)],check=True,stdout=subprocess.DEVNULL)
        elif args.lint and (p.suffix=='.sh' or n=='runtime/iptm-helper'):subprocess.run(['bash','-n',str(p)],check=True)
    mg=latest_mailguard()
    archived=version=verify_mailguard(mg,archives_for(mg.name))
    if args.mailguard_4418_dir:
        mg=ROOT/'mailguard/4.4.18'
        version=verify_mailguard(mg,args.mailguard_4418_dir.resolve())
    if args.mailguard_4416_dir:
        mg=ROOT/'mailguard/4.4.16'
        version=verify_mailguard(mg,args.mailguard_4416_dir.resolve())
    if args.mailguard_4417_dir:
        mg=ROOT/'mailguard/4.4.17'
        version=verify_mailguard(mg,args.mailguard_4417_dir.resolve())
    core=(ROOT/'genietto/core.py').read_text(encoding='utf-8').rstrip()+'\n';compile(core,'genietto/core.py','exec')
    for p in (ROOT/'extensions/operator_insights.py',mg/'src/mailguard_modules316/u06_scoring.py'):
        s=p.read_text(encoding='utf-8')
        need(s.split('# BEGIN GENIETTO CORE — generated, do not edit\n',1)[1].split('# END GENIETTO CORE\n',1)[0]==core,'Core drift: '+str(p))
    print(json.dumps({'tracked':len(files),'iptm':m['version'],'native_members':len(m['sha256']),'mailguard_archived':archived,'mailguard':version,'bytecode_tracked':len(bad),'core_identical':True,'current_runtime_source_identical':True}))
if __name__=='__main__':main()
