#!/usr/bin/env python3
"""Read-only AMIBIOS8 SLAB inventory and checksum investigation for 1001PX 1201."""
import argparse, hashlib, json, os, re, struct, tempfile, zlib
from pathlib import Path
import workbench23 as wb

POWER = bytes.fromhex('01 d4 03 36 24 01 02 03 84 03 85 03 86 03')

def sha(b): return hashlib.sha256(b).hexdigest()

def parse(s):
    if len(s)<4: raise ValueError('SLAB header truncated')
    n,h=struct.unpack_from('<HH',s)
    if not 0<n<=128 or not 4+8*n<=h<=len(s): raise ValueError('SLAB header invalid')
    # This name-table layout is specific to the supplied 4.12 SLAB.
    names=list(re.finditer(rb'([\x00-\x22])([\x00-\xff])([\x00-\x01])([A-Z][A-Z0-9_]{2,30})\x00',s[4+8*n:h]))
    mapping={}
    for m in names:
        idx=int.from_bytes(m.group(2)+m.group(3),'little')
        if idx<4 or (idx-4)%8 or (idx-4)//8>=n: continue
        k=(idx-4)//8
        if k in mapping: raise ValueError('Duplicate component name')
        mapping[k]=m.group(4).decode('ascii')
    if len(mapping)!=n: raise ValueError('Incomplete SLAB name table')
    pos=h; rows=[]
    for i in range(n):
        addr,flags=struct.unpack_from('<II',s,4+8*i)
        size=flags&0x7fffffff; present=bool(flags&0x80000000)
        if present and (not size or pos+size>len(s)): raise ValueError('SLAB component out of bounds')
        rows.append(dict(index=i,name=mapping[i],address=addr,size=size,present=present,offset=pos if present else None,sha256=sha(s[pos:pos+size]) if present else None))
        if present: pos+=size
    if pos!=len(s): raise ValueError('SLAB length mismatch')
    return h,rows

def checksums(b):
    a=0x63fea
    if b[a:a+12]!=b'AMIBIOSC0800': raise ValueError('Unexpected AMIBIOSC header')
    q,stored=struct.unpack_from('<HI',b,a+12); end=q*8
    if end!=0x64000: raise ValueError('Unexpected checksum length')
    variants={}; matches=[]
    for start in (0,0x10000):
        for stop in (a,a+14,end,len(b)):
            for label,fill in (('as_is',None),('zero',0),('ff',255)):
                c=bytearray(b)
                if fill is not None: c[a+14:a+18]=bytes([fill])*4
                d=bytes(c[start:stop]); key=f'{start:x}-{stop:x}:{label}'
                values={'crc32':zlib.crc32(d)&0xffffffff,'sum32le':sum(x[0] for x in struct.iter_unpack('<I',d+b'\0'*(-len(d)%4)))&0xffffffff}
                values['neg_sum32le']=(-values['sum32le'])&0xffffffff
                variants[key]={k:f'{v:08x}' for k,v in values.items()}
                matches.extend(key+':'+k for k,v in values.items() if v==stored)
    return dict(header_offset=a,length_qwords=q,length_bytes=end,stored=f'{stored:08x}',candidates=variants,matches=matches,algorithm_validated=False)

def analyze(path):
    b=wb.readrom(path)
    if sha(b)!=wb.EXPECTED: raise ValueError('Only exact original ASUS 1201 supported')
    s=next(o for m,p,o in wb.modules(b) if m['id']=='0x1b')
    h,rows=parse(s)
    hits=[m.start() for m in re.finditer(re.escape(POWER),s)]
    if hits!=[0x34358]: raise ValueError('Unexpected Power Loss record')
    r=next(r for r in rows if r['present'] and r['offset']<=hits[0]<r['offset']+r['size'])
    if r['name']!='SETSVR_CSEG' or hits[0]+len(POWER)>r['offset']+r['size']: raise ValueError('Unexpected Setup component')
    rebuilt=s[:h]+b''.join(s[r['offset']:r['offset']+r['size']] for r in rows if r['present'])
    if rebuilt!=s: raise ValueError('SLAB rebuild mismatch')
    report=dict(version='2.7',rom_sha256=sha(b),slab_sha256=sha(s),slab_header_bytes=h,components=rows,present=sum(r['present'] for r in rows),power_loss=dict(slab_offset=hits[0],component=r['name'],relative_offset=hits[0]-r['offset'],loaded_address=r['address']+hits[0]-r['offset'],record_hex=POWER.hex(),field_2436_semantics='unknown'),slab_roundtrip=True,checksum=checksums(b),flash_ready=False)
    return s,report

def export(path,parent):
    s,r=analyze(path); d=Path(tempfile.mkdtemp(prefix='slab27-',dir=parent))
    for c in r['components']:
        if c['present']: wb.write(d/(f"{c['index']:02d}_{c['name']}.bin"),s[c['offset']:c['offset']+c['size']])
    wb.write(d/'header.bin',s[:r['slab_header_bytes']]); wb.write(d/'report.json',(json.dumps(r,indent=2)+'\n').encode())
    print(d)

def test(path):
    s,r=analyze(path)
    assert len(r['components'])==37 and r['present']==24 and r['slab_header_bytes']==0x353
    assert r['power_loss']['relative_offset']==0x9f7 and r['slab_roundtrip']
    assert r['checksum']['stored']=='d2f38273' and not r['flash_ready']
    for bad in (s[:2],s[:-1],b'\xff\xff'+s[2:]):
        try: parse(bad)
        except ValueError: pass
        else: raise AssertionError('Malformed SLAB accepted')
    print('SELFTEST 2.7 OK: 37 descriptors, 24 payloads, byte-identical rebuild, malformed data rejected.')

def main():
    os.umask(0o077); p=argparse.ArgumentParser(description=__doc__); p.add_argument('command',choices=['test','audit','extract']); p.add_argument('rom'); p.add_argument('--out',default='.'); a=p.parse_args()
    if a.command=='test': test(a.rom)
    elif a.command=='audit': print(json.dumps(analyze(a.rom)[1],indent=2))
    else: export(a.rom,a.out)
if __name__=='__main__':
    try: main()
    except (ValueError,OSError,struct.error,StopIteration) as e: raise SystemExit('STOP: '+str(e))
