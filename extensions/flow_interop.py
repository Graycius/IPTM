#!/usr/bin/env python3
"""Bounded loopback IPFIX/NetFlow v9 collector, independent of IPTM counters.
Normal data templates only; no options, sampling extrapolation or flow identity storage.
"""
import json, os, re, socket, struct, sys, time
from pathlib import Path
from command_transport import durable_replace, read_private_json
from ipfix_receiver import active_version, MAX_DATAGRAM, MAX_AGE, MAX_DOMAINS

PORT=4740
STATE='flow-interop.json'
MAX_TEMPLATES=64
MAX_FIELDS=64
TTL=600
FORMAT='iptm-flow-interop-v1'

def take(data, offset, fmt):
    n=struct.calcsize(fmt)
    if offset+n>len(data): raise ValueError('truncated field')
    return struct.unpack_from(fmt,data,offset),offset+n

def parse(raw, templates, now):
    if not isinstance(raw,bytes) or not 16<=len(raw)<=MAX_DATAGRAM: raise ValueError('datagram length')
    version=struct.unpack_from('!H',raw)[0]
    if version==10:
        (_,length,_,seq,domain),pos=take(raw,0,'!HHIII')
        if length!=len(raw): raise ValueError('IPFIX length')
        template_set=2; expected=None
    elif version==9:
        (_,expected,_,_,seq,domain),pos=take(raw,0,'!HHIIII')
        template_set=0
    else: raise ValueError('version')
    local={k:v for k,v in templates.items() if 0<=now-v[0]<=TTL}
    records=definitions=0
    while pos<len(raw):
        (sid,n),_=take(raw,pos,'!HH')
        if n<4 or pos+n>len(raw): raise ValueError('set length')
        data=raw[pos+4:pos+n]; pos+=n; off=0
        if sid==template_set:
            while off<len(data):
                remaining=data[off:]
                if len(remaining)<=3 and not any(remaining): break
                (tid,count),off=take(data,off,'!HH')
                if tid<256 or not 1<=count<=MAX_FIELDS: raise ValueError('template id/count; withdrawals unsupported on UDP')
                fields=[]
                for _ in range(count):
                    (ident,width),off=take(data,off,'!HH')
                    if not ident or not width or (version==9 and width==65535): raise ValueError('field')
                    if version==10 and ident&0x8000:
                        (enterprise,),off=take(data,off,'!I')
                        if not enterprise or not (ident&0x7fff): raise ValueError('enterprise field')
                    fields.append(width)
                minimum=sum(1 if w==65535 else w for w in fields)
                # With tiny records, zero padding cannot be distinguished reliably.
                if not 4<=minimum<=MAX_DATAGRAM-20: raise ValueError('unsupported record width')
                if tid not in local and len(local)>=MAX_TEMPLATES: raise ValueError('template limit')
                local[tid]=(now,tuple(fields),minimum); definitions+=1
        elif sid>=256 and sid in local:
            _,fields,minimum=local[sid]
            while len(data)-off>=minimum:
                for width in fields:
                    if width==65535:
                        (width,),off=take(data,off,'!B')
                        if width==255:
                            (width,),off=take(data,off,'!H')
                            if width<255: raise ValueError('noncanonical variable width')
                    if off+width>len(data): raise ValueError('truncated record')
                    off+=width
                records+=1
            if len(data)-off>3 or any(data[off:]): raise ValueError('padding')
        else: raise ValueError('unknown template or unsupported options set')
    if expected is not None and expected!=definitions+records: raise ValueError('NetFlow v9 record count')
    return version,domain,seq,local,records

class Collector:
    def __init__(self): self.sessions={}; self.buckets={}
    def receive(self,raw,peer,now):
        if peer[0]!='127.0.0.1' or len(raw)<16: raise ValueError('peer/header')
        ver=struct.unpack_from('!H',raw)[0]
        if ver not in (9,10) or (ver==9 and len(raw)<20): raise ValueError('version/header')
        domain=struct.unpack_from('!I',raw,12 if ver==10 else 16)[0]
        key=(peer[1],ver,domain)
        live={k:v for k,v in self.sessions.items() if 0<=now-v[0]<=TTL}
        old=live.get(key)
        if old is None and len(live)>=MAX_DOMAINS: raise ValueError('session limit')
        ver,_,seq,templates,records=parse(raw,old[1] if old else {},now)
        gap=int(old is not None and seq!=old[2])
        live[key]=(now,templates,(seq+(records if ver==10 else 1))&0xffffffff)
        self.sessions=live
        minute=now//60*60
        row=self.buckets.setdefault(minute,[0,0,0,0])
        for i,v in enumerate((1,records if ver==10 else 0,records if ver==9 else 0,gap)):
            row[i]=min(2**53-1,row[i]+v)
        self.prune(now)
    def prune(self,now): self.buckets={k:v for k,v in self.buckets.items() if 0<=now-k<MAX_AGE}
    def report(self,now):
        self.prune(now)
        return {'format':FORMAT,'at':now,'minutes':[[k,*v] for k,v in sorted(self.buckets.items())]}
    def load(self,doc,now):
        if doc is None: return
        if not isinstance(doc,dict) or set(doc)!={'format','at','minutes'} or doc['format']!=FORMAT or type(doc['at']) is not int or not isinstance(doc['minutes'],list) or len(doc['minutes'])>1440: raise ValueError('history')
        rows={}
        for row in doc['minutes']:
            if not isinstance(row,list) or len(row)!=5 or any(type(v) is not int or not 0<=v<=2**53-1 for v in row) or row[0]%60 or row[0] in rows: raise ValueError('history row')
            rows[row[0]]=row[1:]
        self.buckets=rows; self.prune(now)

def main():
    import stat
    if os.geteuid()==0 or len(sys.argv)!=2: return 2
    data=Path(sys.argv[1]); st=data.lstat()
    if not data.is_absolute() or '..' in data.parts or not stat.S_ISDIR(st.st_mode) or st.st_uid!=os.geteuid() or st.st_mode&0o077: return 2
    if not active_version(): return 0
    path=data/STATE; r=Collector(); r.load(read_private_json(path,owner=os.geteuid(),limit=262144),int(time.time()))
    with socket.socket(socket.AF_INET,socket.SOCK_DGRAM) as sock:
        sock.bind(('127.0.0.1',PORT)); sock.settimeout(1)
        next_write=0.; window=time.monotonic(); count=0
        while True:
            mono=time.monotonic()
            if mono>=next_write:
                if not active_version(): return 0
                durable_replace(path,json.dumps(r.report(int(time.time())),separators=(',',':')).encode(),owner=os.geteuid()); next_write=mono+30
            if mono-window>=1: window=mono; count=0
            if count>=200: time.sleep(.02); continue
            try: raw,peer=sock.recvfrom(MAX_DATAGRAM+1)
            except socket.timeout: continue
            count+=1
            try: r.receive(raw,peer,int(time.time()))
            except (ValueError,struct.error): continue

if __name__=='__main__':
    try: sys.exit(main())
    except (OSError,ValueError,RuntimeError): sys.exit(1)
