#!/usr/bin/env python3
"""Opt-in loopback IPFIX v10 receiver for IPTM's documented snapshot templates.

No packet payload, flow IP address, port or raw datagram is retained.
Only aggregate counts are persisted, with separate closure counts. UDP is unauthenticated, lossy and
not a source of policy or accounting truth. Never binds an external NIC.
"""
import json
import os
from pathlib import Path
import re
import socket
import stat
import struct
import sys
import time
from command_transport import durable_replace, read_private_json

TEMPLATES={
    256:((8,4),(12,4),(7,2),(11,2),(4,1),(322,4),(85,8),(86,8)),
    257:((27,16),(28,16),(7,2),(11,2),(4,1),(322,4),(85,8),(86,8)),
    258:((8,4),(12,4),(7,2),(11,2),(4,1),(322,4)),
    259:((27,16),(28,16),(7,2),(11,2),(4,1),(322,4)),
}
TEMPLATES.update({k+4:v for k,v in tuple(TEMPLATES.items())})
MAX_DOMAINS=32
MAX_DATAGRAM=8192
MAX_AGE=86400
PORT=4739
STATE='ipfix-receiver.json'

def parse_message(raw, known):
    if not isinstance(raw,bytes) or not 16<=len(raw)<=MAX_DATAGRAM:
        raise ValueError('message length')
    version,size,at,seq,domain=struct.unpack_from('!HHIII',raw)
    if version!=10 or size!=len(raw) or not domain:
        raise ValueError('header')
    templates=set(known)
    records=missing=closed=0
    pos=16
    while pos<len(raw):
        if len(raw)-pos<4:raise ValueError('set header')
        sid,n=struct.unpack_from('!HH',raw,pos)
        if n<4 or n%4 or pos+n>len(raw):raise ValueError('set length')
        data=raw[pos+4:pos+n];pos+=n
        if sid==2:
            offset=0
            while offset<len(data):
                if len(data)-offset<=3 and not any(data[offset:]):break
                if len(data)-offset<4:raise ValueError('template header')
                tid,count=struct.unpack_from('!HH',data,offset);offset+=4
                fields=TEMPLATES.get(tid)
                if fields is None or count!=len(fields) or offset+4*count>len(data):
                    raise ValueError('unsupported template')
                observed=tuple(struct.unpack_from('!HH',data,offset+4*i) for i in range(count))
                if observed!=fields:raise ValueError('template schema')
                templates.add(tid);offset+=4*count
        elif sid in templates and sid in TEMPLATES:
            width=sum(n for _,n in TEMPLATES[sid])
            count,pad=divmod(len(data),width)
            if count==0 or pad>3 or any(data[count*width:]):raise ValueError('record padding')
            proto_offset=12 if sid in (256,258,260,262) else 36
            for i in range(count):
                if data[i*width+proto_offset] not in (6,17):raise ValueError('protocol')
            records+=count
            if sid in (258,259,262,263):missing+=count
            if sid>=260:closed+=count
        else:raise ValueError('unknown set')
    return domain,seq,templates,records,missing,closed

class Receiver:
    def __init__(self):
        self.domains={}
        self.buckets={}
    def receive(self,raw,peer,now):
        if peer[0]!='127.0.0.1':raise ValueError('not loopback')
        if len(raw)<16:raise ValueError('header')
        domain=struct.unpack_from('!I',raw,12)[0]
        key=(peer[1],domain)
        self.domains={k:v for k,v in self.domains.items() if 0<=now-v[0]<=600}
        old=self.domains.get(key)
        if old is None and len(self.domains)>=MAX_DOMAINS:raise ValueError('domain limit')
        _,seq,templates,records,missing,closed=parse_message(raw,old[1] if old else set())
        # Sequence discontinuities are observations, not a count of lost flows:
        # sender restart, reordering and duplication also cause them.
        gap=int(old is not None and seq!=old[2])
        self.domains[key]=(now,templates,(seq+records)&0xffffffff)
        minute=now//60*60
        row=self.buckets.setdefault(minute,[0,0,0,0,0])
        for i,v in enumerate((1,records,missing,gap,closed)):row[i]=min(2**53-1,row[i]+v)
        self.prune(now)
    def prune(self,now):
        self.buckets={k:v for k,v in self.buckets.items() if 0<=now-k<MAX_AGE}
    def report(self,now):
        self.prune(now)
        return {'format':'iptm-ipfix-summary-v2','at':now,'minutes':[[k,*v] for k,v in sorted(self.buckets.items())]}

def load_history(receiver,path,uid,now):
    doc=read_private_json(path,owner=uid,limit=262144)
    if doc is None:return
    if not isinstance(doc,dict) or set(doc)!={'format','at','minutes'} or doc['format'] not in ('iptm-ipfix-summary-v1','iptm-ipfix-summary-v2') or type(doc['at']) is not int or not isinstance(doc['minutes'],list) or len(doc['minutes'])>1440:
        raise ValueError('history')
    for row in doc['minutes']:
        if not isinstance(row,list) or len(row)!=(5 if doc['format']=='iptm-ipfix-summary-v1' else 6) or any(type(v) is not int or v<0 or v>2**53-1 for v in row) or row[0]%60 or row[0] in receiver.buckets:
            raise ValueError('history row')
        receiver.buckets[row[0]]=row[1:]+([0] if len(row)==5 else [])
    receiver.prune(now)

def active_version():
    version=Path(__file__).resolve().parent.parent.name
    if not re.fullmatch(r'\d+\.\d+\.\d+(?:\.\d+)?',version):return False
    with open('/usr/local/sbin/iptm-helper','rb') as f:header=f.read(512)
    return bool(re.search(rb'^# iptm-helper v'+re.escape(version.encode())+rb'\s',header,re.M))

def main():
    if os.geteuid()==0 or len(sys.argv)!=2:return 2
    data=Path(sys.argv[1])
    if not data.is_absolute() or '..' in data.parts:return 2
    st=data.lstat()
    if not stat.S_ISDIR(st.st_mode) or st.st_uid!=os.geteuid() or st.st_mode&0o077:return 2
    path=data/STATE
    receiver=Receiver()
    load_history(receiver,path,os.geteuid(),int(time.time()))
    if not active_version():return 0
    with socket.socket(socket.AF_INET,socket.SOCK_DGRAM) as sock:
        sock.bind(('127.0.0.1',PORT));sock.settimeout(1.0)
        next_write=0.0
        # CPU cap independent of sender: at most 200 datagrams/second.
        window=time.monotonic();count=0
        while True:
            mono=time.monotonic()
            if mono>=next_write:
                if not active_version():return 0
                report=receiver.report(int(time.time()))
                durable_replace(path,json.dumps(report,separators=(',',':')).encode(),owner=os.geteuid())
                next_write=mono+30
            if mono-window>=1:window=mono;count=0
            if count>=200:
                time.sleep(.02);continue
            try:raw,peer=sock.recvfrom(MAX_DATAGRAM+1)
            except socket.timeout:continue
            count+=1
            try:receiver.receive(raw,peer,int(time.time()))
            except (ValueError,struct.error):continue

if __name__=='__main__':
    try:sys.exit(main())
    except (OSError,ValueError,RuntimeError):sys.exit(1)
