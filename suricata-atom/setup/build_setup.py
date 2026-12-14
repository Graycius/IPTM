#!/usr/bin/env python3
"""Package already published Suricata binaries with pinned digests."""
import hashlib,json,pathlib,shutil,subprocess,tempfile,zipfile
ROOT=pathlib.Path(__file__).resolve().parents[2]
SRC=ROOT/'suricata-atom'
DIST=SRC/'dist'
NAME='Suricata_8.0.8_Atom3_DietPi_SETUP_COMPLETO.zip'
def run(*a):subprocess.run(a,check=True)
def digest(p):return hashlib.sha256(p.read_bytes()).hexdigest()
def main():
    DIST.mkdir(exist_ok=True)
    with tempfile.TemporaryDirectory(prefix='suricata-setup-') as td:
        d=pathlib.Path(td)
        for obj in json.loads((SRC/'setup/assets.json').read_text()):
            path=d/obj['path']
            path.parent.mkdir(parents=True,exist_ok=True)
            url='https://github.com/Graycius/IPTM/releases/download/'+obj['tag']+'/'+obj['name']
            run('curl','-fsSL','--proto','=https','--proto-redir','=https','--retry','3','--max-time','120',url,'-o',str(path))
            if digest(path)!=obj['sha256']:raise RuntimeError('Digest mismatch: '+obj['path'])
        for name in ('INSTALLA.sh','install-clean-or-manual.sh','update-atom2.sh','assets.json'):
            shutil.copy2(SRC/'setup'/name,d/name)
        shutil.copy2(SRC/'README.md',d/'README.md')
        for path in sorted(SRC.glob('*.sh')):
            run('bash','-n',str(path))
        (d/'sorgenti').mkdir()
        for path in sorted(SRC.glob('*.sh')):shutil.copy2(path,d/'sorgenti'/path.name)
        for path in sorted((ROOT/'.github/workflows').glob('suricata-atom*.yml')):
            if path.name!='suricata-atom-setup.yml':shutil.copy2(path,d/'sorgenti'/path.name)
        run('bash',str(d/'INSTALLA.sh'),'--verify-only')
        payload=sorted(p for p in d.rglob('*') if p.is_file())
        (d/'SHA256SUMS.txt').write_text(''.join(f'{digest(p)}  {p.relative_to(d)}\n' for p in payload))
        with zipfile.ZipFile(DIST/NAME,'w',zipfile.ZIP_DEFLATED,compresslevel=9) as z:
            for p in sorted(d.rglob('*')):
                if p.is_file():z.write(p,p.relative_to(d))
        with zipfile.ZipFile(DIST/NAME) as z:
            assert z.testzip() is None
            for p in payload:assert hashlib.sha256(z.read(str(p.relative_to(d)))).hexdigest()==digest(p)
        shutil.copy2(d/'packages/suricata-atom3-amd64.deb',DIST/'suricata-atom-amd64.deb')
        shutil.copy2(d/'packages/suricata-atom2-rollback-amd64.deb',DIST/'suricata-atom2-rollback-amd64.deb')
        shutil.copy2(d/'reports/atom3-tcp.patch',DIST/'atom3-tcp.patch')
    files=[NAME,'suricata-atom-amd64.deb','suricata-atom2-rollback-amd64.deb','atom3-tcp.patch']
    (DIST/'SHA256SUMS.txt').write_text(''.join(f'{digest(DIST/p)}  {p}\n' for p in files))
    for p in files:print(p,digest(DIST/p),flush=True)
if __name__=='__main__':main()
