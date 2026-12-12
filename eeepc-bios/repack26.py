#!/usr/bin/env python3
"""Experimental LH5 repacking, no firmware installation or hardware access."""
import argparse, collections, hashlib, heapq, json, os, random, struct, tempfile
from pathlib import Path
import workbench23 as wb

class Writer:
    def __init__(self): self.out=bytearray(); self.acc=0; self.n=0
    def put(self,v,n):
        if n<0 or v<0 or v >= (1<<n): raise ValueError('invalid bit field')
        self.acc=(self.acc<<n)|v; self.n+=n
        while self.n>=8:
            self.n-=8; self.out.append(self.acc>>self.n); self.acc &= (1<<self.n)-1
    def finish(self):
        if self.n: self.put(0,8-self.n)
        return bytes(self.out)

def lengths(freq):
    if len(freq)<=1: return {}
    heap=[(n,i,[i]) for i,n in freq.items()]; heapq.heapify(heap); ls={i:0 for i in freq}; serial=max(freq)+1
    while len(heap)>1:
        a,_,x=heapq.heappop(heap); b,_,y=heapq.heappop(heap)
        for i in x+y: ls[i]+=1
        heapq.heappush(heap,(a+b,serial,x+y)); serial+=1
    if max(ls.values())>16:
        n=len(ls); k=(n-1).bit_length(); short=(1<<k)-n
        ls={i:k-(j<short) for j,i in enumerate(sorted(freq,key=lambda i:(-freq[i],i)))}
    return ls

def codes(ls):
    code=0; out={}
    for n in range(1,17):
        code<<=1
        for i in sorted(i for i,k in ls.items() if k==n): out[i]=(code,n); code+=1
    return out

def table(w, freq, nb, special=-1):
    ls=lengths(freq)
    if not ls:
        w.put(0,nb); w.put(next(iter(freq),0),nb); return {i:(0,0) for i in freq}
    count=max(ls)+1; w.put(count,nb)
    for i in range(count):
        n=ls.get(i,0); w.put(min(n,7),3)
        if n>=7:
            for _ in range(n-7): w.put(1,1)
            w.put(0,1)
        if i+1==special: w.put(0,2)
    return codes(ls)

def emit(w,c,i): w.put(*c[i])

def block(w,tokens):
    w.put(len(tokens),16)
    cf=collections.Counter(c for c,d in tokens); ls=lengths(cf)
    if not ls:
        table(w,{},5,3); w.put(0,9); w.put(next(iter(cf)),9); cc={next(iter(cf)):(0,0)}
    else:
        count=max(ls)+1; seq=[]; i=0
        while i<count:
            n=ls.get(i,0)
            if n: seq.append((n+2,0,0)); i+=1; continue
            j=i+1
            while j<count and not ls.get(j,0): j+=1
            run=j-i; i=j
            if run>=20: seq.append((2,run-20,9))
            elif run>=3:
                if run==19: seq.append((0,0,0)); run-=1
                seq.append((1,run-3,4))
            else: seq.extend([(0,0,0)]*run)
        pc=table(w,collections.Counter(x[0] for x in seq),5,3); w.put(count,9)
        for s,v,n in seq: emit(w,pc,s); w.put(v,n)
        cc=codes(ls)
    pf=collections.Counter(d.bit_length() for c,d in tokens if c>=256)
    pp=table(w,pf,4)
    for c,d in tokens:
        emit(w,cc,c)
        if c>=256:
            k=d.bit_length(); emit(w,pp,k)
            if k: w.put(d-(1<<(k-1)),k-1)

def original_tokens(packed,size):
    r=wb.Bits(packed); out=bytearray(); chunks=[]
    while len(out)<size:
        count=r.get(16)
        if not count: raise ValueError('zero block')
        p=wb.pt(r,19,5,3); c=wb.ct(r,p); p=wb.pt(r,14,4,-1); chunk=[]
        for _ in range(count):
            v=c.dec(r); d=0
            if v<256: out.append(v)
            else:
                n=v-253; k=p.dec(r); d=0 if k==0 else (1<<(k-1))+r.get(k-1)
                if d>=len(out) or len(out)+n>size: raise ValueError('invalid original match')
                for _ in range(n): out.append(out[-d-1])
            chunk.append((v,d))
            if len(out)>size: raise ValueError('original overrun')
        chunks.append(chunk)
    return bytes(out),chunks

def recompress(packed, original, edited):
    if len(edited)!=len(original): raise ValueError('module size must remain unchanged')
    decoded,chunks=original_tokens(packed,len(original))
    if decoded!=original: raise ValueError('original decode mismatch')
    w=Writer(); i=0
    for chunk in chunks:
        out=[]
        for c,d in chunk:
            if c<256: out.append((edited[i],0)); i+=1
            else:
                n=c-253; end=i+n; src=i-d-1
                if edited[i:end]==edited[src:src+n]: out.append((c,d))
                else: out.extend((x,0) for x in edited[i:end])
                i=end
        for j in range(0,len(out),65535): block(w,out[j:j+65535])
    result=w.finish()
    if i!=len(edited) or wb.decode(result,len(edited))!=edited: raise ValueError('round trip mismatch')
    return result

def exact_rom(path):
    b=wb.readrom(path)
    if wb.digest(b)!=wb.EXPECTED: raise ValueError('ROM must match original 1201')
    return b

def module_results(rom):
    b=exact_rom(rom); reports=[]
    for m,p,o in wb.modules(b):
        if not m['compressed']: continue
        q=recompress(p,o,o); reports.append({'module':m['file'],'original_bytes':len(p),'repacked_bytes':len(q),'fits_original_payload':len(q)<=len(p),'roundtrip':True})
    return reports

def test(rom):
    wb.selftest()
    for s in (b'A'*100,bytes(range(256))*2,random.Random(1201).randbytes(4096)):
        w=Writer(); block(w,[(x,0) for x in s]); p=w.finish(); assert wb.decode(p,len(s))==s
        e=bytes([s[0]^1])+s[1:]; assert wb.decode(recompress(p,s,e),len(e))==e
    w=Writer(); block(w,[(65,0),(66,0),(259,1)]); p=w.finish(); assert wb.decode(p,8)==b'ABABABAB'
    assert wb.decode(recompress(p,b'ABABABAB',b'ACABABAB'),8)==b'ACABABAB'
    results=module_results(rom); assert len(results)==10 and all(x['roundtrip'] for x in results)
    print(json.dumps(results,indent=2)); print('SELFTEST OK: 10 moduli originali; nessun accesso hardware')

def experiment(rom, mid, edited, dest):
    b=exact_rom(rom)
    if mid not in ('04_56890','1b_157a8','21_5affc'): raise ValueError('modulo non consentito')
    for m,p,o in wb.modules(b):
        if m['file']!=mid: continue
        with Path(edited).open('rb') as f: e=f.read(len(o)+1)
        if e==o: raise ValueError('nessuna modifica')
        q=recompress(p,o,e)
        d=Path(dest); d.mkdir(mode=0o700,exist_ok=False)
        wb.write(d/'module.experimental.packed',q)
        r={'module':mid,'original_bytes':len(p),'repacked_bytes':len(q),'fits_original_payload':len(q)<=len(p),'expanded_sha256':wb.digest(e),'packed_sha256':wb.digest(q),'roundtrip':True,'flash_ready':False,'note':'No ROM assembled. AMI checksums, setup semantics and EC write backend unverified.'}
        wb.write(d/'report.json',(json.dumps(r,indent=2)+'\n').encode()); print(json.dumps(r,indent=2)); return
    raise ValueError('module not found')

def main():
    os.umask(0o077); p=argparse.ArgumentParser(description=__doc__); sub=p.add_subparsers(dest='cmd',required=True)
    for c in ('test','audit'):
        s=sub.add_parser(c); s.add_argument('rom')
    s=sub.add_parser('experiment'); s.add_argument('rom'); s.add_argument('module'); s.add_argument('edited'); s.add_argument('dest')
    a=p.parse_args()
    if a.cmd=='test': test(a.rom)
    elif a.cmd=='audit': print(json.dumps(module_results(a.rom),indent=2))
    else: experiment(a.rom,a.module,a.edited,a.dest)
if __name__=='__main__':
    try: main()
    except (ValueError,OSError,struct.error) as e: raise SystemExit('STOP: '+str(e))
