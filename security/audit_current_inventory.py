#!/usr/bin/env python3
"""Read-only inventory and syntax coverage for current active source trees."""
import hashlib,json,pathlib,subprocess,sys
ROOT=pathlib.Path(__file__).resolve().parents[1]
m=json.loads((ROOT/'native-manifest.json').read_text())
assert m['version']=='7.0.32'
seen=set()
totals={'native_manifest':len(m['sha256']),'python':0,'php':0,'javascript':0,'shell':0}
for name,digest in m['sha256'].items():
    p=ROOT/name;assert p.is_file() and not p.is_symlink() and hashlib.sha256(p.read_bytes()).hexdigest()==digest,name
    seen.add(p)
for d in ('mailguard/4.4.5','genietto','security','installer'):
    for p in (ROOT/d).rglob('*'):
        if p.is_file() and not p.is_symlink() and p.suffix in ('.py','.php','.js','.sh'):seen.add(p)
for p in sorted(seen):
    if p.suffix=='.py':
        compile(p.read_bytes(),str(p),'exec');totals['python']+=1
    elif p.suffix=='.php':
        subprocess.run(['php','-l',str(p)],check=True,stdout=subprocess.DEVNULL);totals['php']+=1
    elif p.suffix=='.js':
        subprocess.run(['node','--check',str(p)],check=True,stdout=subprocess.DEVNULL);totals['javascript']+=1
    elif p.suffix=='.sh' or p.name=='iptm-helper' or p.read_bytes()[:20].startswith((b'#!/bin/bash',b'#!/bin/sh')):
        subprocess.run(['bash','-n',str(p)],check=True);totals['shell']+=1
print(json.dumps(totals,sort_keys=True))
