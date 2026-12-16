#!/usr/bin/env python3
"""Build native update from current checked manifest; validate previous parser."""
import hashlib, importlib.util, json, pathlib, subprocess, sys, tempfile
ROOT=pathlib.Path(__file__).resolve().parents[1]
OUT=pathlib.Path(sys.argv[1]).resolve()
OUT.mkdir(parents=True,exist_ok=True)
sys.path.insert(0,str(ROOT/'installer'))
from build_setup_7035 import make_zip, read_source
m=json.loads(read_source('native-manifest.json'))
assert m['version']=='7.0.35' and len(m['sha256'])==129
data={}
for n,h in m['sha256'].items():
    b=read_source(n)
    if hashlib.sha256(b).hexdigest()!=h:raise RuntimeError('Manifest mismatch: '+n)
    data[n]=b
data['native-manifest.json']=read_source('native-manifest.json')
p=OUT/'IPTM_7.0.35_UPDATE_ATOM_N450.zip'
make_zip(p,data)
assert p.stat().st_size<=8*1024*1024
digest=hashlib.sha256(p.read_bytes()).hexdigest()
with tempfile.TemporaryDirectory() as td:
    d=pathlib.Path(td)
    for name in ('native_update.py','command_transport.py'):
        (d/name).write_bytes(subprocess.check_output(['git','show','v7.0.34:extensions/'+name],cwd=ROOT))
    subprocess.run([sys.executable,'-B','-c','import sys;from pathlib import Path;from native_update import parse_package;v,d=parse_package(Path(sys.argv[1]),sys.argv[2]);assert v=="7.0.35" and len(d)==129;print("Previous parser accepted all 129 files")',str(p),digest],cwd=d,check=True)
(OUT/(p.name+'.sha256')).write_text(digest+'  '+p.name+'\n')
