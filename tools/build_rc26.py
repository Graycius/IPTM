#!/usr/bin/env python3
"""Build a versioned candidate from the exact checkout; no publication/deploy."""
import hashlib
import json
from pathlib import Path
import re
import shutil
import stat
import subprocess
import sys
import zipfile

ROOT=Path(__file__).resolve().parents[1]
OLD='6.99.25'
NEW='6.99.27'
RX=re.compile(r'(?:modules/[0-9]{2}_[a-z0-9_]+\.php|actions/[a-z_]+\.php|assets/[a-z]+\.(?:css|js)|extensions/[a-z0-9_]+\.py|runtime/iptm-[a-z-]+(?:\.py)?|loader/iptables-manager\.php|CHANGELOG\.md)\Z')

def digest(b):return hashlib.sha256(b).hexdigest()
def manifest_bytes(obj):return (json.dumps(obj,sort_keys=True,indent=2)+'\n').encode()
def zip_write(path,files):
    with zipfile.ZipFile(path,'x',zipfile.ZIP_DEFLATED,compresslevel=9) as z:
        for name,data in sorted(files.items()):
            i=zipfile.ZipInfo(name,(2026,12,6,0,0,0))
            i.compress_type=zipfile.ZIP_DEFLATED
            i.create_system=3
            i.external_attr=(stat.S_IFREG|(0o755 if name.endswith('.sh') or name.endswith('/iptm-helper') else 0o644))<<16
            z.writestr(i,data)
    with zipfile.ZipFile(path) as z:
        assert z.testzip() is None and len(z.namelist())==len(files)
        assert all(z.read(n)==b for n,b in files.items())

def main():
    out=Path(sys.argv[1]).absolute()
    out.mkdir(parents=True,exist_ok=False)
    names=subprocess.check_output(['git','ls-files','-z'],cwd=ROOT).decode().split('\0')
    source={}
    for name in sorted(n for n in names if RX.fullmatch(n)):
        p=ROOT/name
        if p.is_symlink() or not p.is_file():raise ValueError(name)
        raw=p.read_bytes()
        if name=='CHANGELOG.md':
            raw=b'# RC27 (6.99.27) - cumulative development candidate\n\nSee docs/releases/post-RC25-roadmap-consolidata.md. Not a stable 7.0.0 release.\n\n'+raw
        else:
            raw=raw.replace(OLD.encode(),NEW.encode()).replace(b'20261206.82.iptm-',b'20261206.84.iptm-')
        if not 1<=len(raw)<=900000:raise ValueError(name)
        source[name]=raw
    assert len(source)<=127 and len([n for n in source if n.startswith('modules/')])==43
    assert sum(map(len,source.values()))<18*1024*1024
    source['native-manifest.json']=manifest_bytes({'format':'iptm-native','schema':1,'version':NEW,'sha256':{k:digest(v) for k,v in source.items()}})
    update=out/'IPTM_7.0.0_RC27_UPDATE_DA_RC25_RC26.zip'
    zip_write(update,source)
    native=update.read_bytes();sha=digest(native)
    assert len(native)<=2*1024*1024
    stage=out/'setup-test'
    setup={f'sorgenti/{k}':v for k,v in source.items()}
    for n in ('install.sh','uninstall.sh','setup/install.py','setup/test_setup.py','setup/iptm-update-rescue.py'):
        raw=(ROOT/'installer'/n).read_bytes().replace(OLD.encode(),NEW.encode())
        if n=='setup/install.py':
            raw,count=re.subn(rb"(?m)^SHA='[0-9a-f]{64}'$",("SHA='"+sha+"'").encode(),raw)
            assert count==1
        setup[n]=raw
    setup['setup/native.zip']=native
    setup['LEGGIMI.txt']=b'IPTM RC27 (6.99.27), candidate, Debian 12/13 amd64. Verify SHA256 independently. Run bash install.sh --verify-only before any installation. Existing RC25/RC26: use only the native UPDATE archive through the UI. Fresh setup requires dedicated host; no live firewall apply by default. Not qualified on DietPi hardware. See the roadmap report.\n'
    setup['ROADMAP.md']=(ROOT/'docs/releases/post-RC25-roadmap-consolidata.md').read_bytes()
    setup['SETUP_SHA256.json']=manifest_bytes({'sha256':{k:digest(v) for k,v in setup.items()},'version':NEW})
    for n,b in setup.items():
        p=stage/n;p.parent.mkdir(parents=True,exist_ok=True);p.write_bytes(b)
    zip_write(out/'IPTM_7.0.0_RC27_SETUP_COMPLETO.zip',setup)
    extra={'ROADMAP.md':setup['ROADMAP.md'],'tools/iptm_bundle_vault.py':(ROOT/'tools/iptm_bundle_vault.py').read_bytes()}
    for n in names:
        if n.startswith('tests/') and re.fullmatch(r'tests/[A-Za-z0-9_.-]+\.(?:php|py|sh)',n):
            extra[n]=(ROOT/n).read_bytes()
    zip_write(out/'IPTM_7.0.0_RC27_SORGENTI.zip',{**source,**extra})
    for p in (stage/'sorgenti').rglob('*'):
        if not p.is_file():continue
        if p.suffix=='.php':subprocess.run(['php','-l',str(p)],check=True,stdout=subprocess.DEVNULL)
        elif p.suffix=='.py':compile(p.read_bytes(),str(p),'exec')
        elif p.name=='iptm-helper':subprocess.run(['bash','-n',str(p)],check=True)
    subprocess.run(['bash',str(stage/'install.sh'),'--verify-only'],check=True)
    # Explicitly test the previous update parser with its own immutable code.
    old=out/'rc25-parser';old.mkdir()
    for n in ('native_update.py','command_transport.py'):
        b=subprocess.check_output(['git','show','95fdde0d72fb7a6cfd399eea20b9ece1ebeb65a8:extensions/'+n],cwd=ROOT)
        (old/n).write_bytes(b)
    subprocess.run([sys.executable,'-c','import native_update as n,sys; v,d=n.parse_package(sys.argv[1],sys.argv[2]); assert v=="6.99.27"; print("RC25 parser:",v,len(d),"verified components")',str(update),sha],cwd=old,check=True)
    subprocess.run(['sudo','-n',sys.executable,'-B',str(stage/'setup/test_setup.py')],check=True)
    shutil.rmtree(stage);shutil.rmtree(old)
    (out/'SHA256.txt').write_text(''.join(f'{digest(p.read_bytes())}  {p.name}\n' for p in sorted(out.glob('*.zip'))))
    (out/'ROADMAP.md').write_bytes(setup['ROADMAP.md'])
    commit=subprocess.check_output(['git','rev-parse','HEAD'],cwd=ROOT,text=True).strip()
    (out/'BUILD_INFO.txt').write_text(f'Versione: {NEW}\nCommit sorgente: {commit}\nComponenti nativi: {len(source)-1}\nVerifiche: integrita ZIP, manifest, PHP/Python/shell, verify-only, parser RC25, test installer/recovery superati.\nNessun deploy o collaudo DietPi reale.\n')
    print('RC27 candidate archives verified. No system deployment.')

if __name__=='__main__':main()
