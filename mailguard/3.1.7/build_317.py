#!/usr/bin/env python3
"""Reproduce the deterministic stored ZIPs from committed native sources."""
import argparse,hashlib,json,struct,zlib
from pathlib import Path

def sha(b):return hashlib.sha256(b).hexdigest()
def zip_stored(entries):
    local=[];central=[];offset=0
    # Match the published inventory order, punctuation before letters.
    for name in sorted(entries,key=lambda s:s.replace('_','!')):
        data=entries[name];n=name.encode();crc=zlib.crc32(data)&0xffffffff
        h=struct.pack('<I5H3I2H',0x04034b50,20,0x800,0,0,33,crc,len(data),len(data),len(n),0)
        c=struct.pack('<I6H3I5H2I',0x02014b50,0x0314,20,0x800,0,0,33,crc,len(data),len(data),len(n),0,0,0,0,0x81a40000,offset)
        local.extend((h,n,data));central.extend((c,n));offset+=len(h)+len(n)+len(data)
    ce=b''.join(central)
    end=struct.pack('<I4H2IH',0x06054b50,0,0,len(entries),len(entries),len(ce),offset,0)
    return b''.join(local)+ce+end
def main():
    p=argparse.ArgumentParser();p.add_argument('--out',type=Path,required=True);a=p.parse_args()
    base=Path(__file__).parent
    main=(base/'source/mailguard.py').read_bytes()
    mods={str(f.relative_to(base/'source')):f.read_bytes() for f in (base/'source/mailguard_modules316').glob('*.py')}
    if len(mods)!=24:raise RuntimeError('Module count')
    runtime=zip_stored(mods)
    manifest=(base/'manifest.json').read_bytes()
    expected=json.loads(manifest)['sha256']
    if sha(runtime)!=expected['mailguard_modules316.zip'] or sha(main)!=expected['mailguard.py']:raise RuntimeError('Source/runtime digest mismatch')
    packages={'MailGuard_Rspamd_3.1.7_UPDATE_SSH.zip':zip_stored({'mailguard.py':main,'mailguard_modules316.zip':runtime,'manifest.json':manifest}),'MailGuard_Rspamd_3.1.7_SOURCE.zip':zip_stored({'mailguard.py':main,'manifest.json':manifest,**mods})}
    sums={line.split()[1]:line.split()[0] for line in (base/'SHA256SUMS.txt').read_text().splitlines()}
    a.out.mkdir(parents=True,exist_ok=True)
    for name,raw in packages.items():
        if sha(raw)!=sums[name]:raise RuntimeError('Non reproducible package: '+name)
        (a.out/name).write_bytes(raw)
        print(sha(raw),name)
if __name__=='__main__':main()
