#!/usr/bin/env python3
"""Read-only conntrack DESTROY event exporter to local IPTM IPFIX receiver.
Original direction counters only; no sysctl changes, no remote destinations.
"""
import ipaddress
import os
import re
import selectors
import socket
import struct
import subprocess
import sys
import time
from ipfix_receiver import TEMPLATES, PORT, active_version

MAX_LINE=4096
MAX_RATE=100
BIN='/usr/sbin/conntrack'

def event_record(line,family,now):
    if not isinstance(line,bytes) or len(line)>MAX_LINE:return None
    try:s=line.decode('ascii').strip()
    except UnicodeError:return None
    m=re.fullmatch(r'\[DESTROY\]\s+(?:(ipv4|ipv6)\s+\d+\s+)?(tcp|udp)\s+(\d+)\s+(.*)',s)
    if not m or (m[1] and m[1]!=f'ipv{family}'):return None
    proto=6 if m[2]=='tcp' else 17
    if int(m[3])!=proto:return None
    fields={}
    seen=0
    for key,val in re.findall(r'(?:^|\s)(src|dst|sport|dport|packets|bytes)=(\S+)',m[4]):
        if key=='src':
            seen+=1
            if seen==2:break
        if seen!=1 or key in fields:return None
        fields[key]=val
    if seen!=2:return None
    try:
        src=ipaddress.ip_address(fields['src']);dst=ipaddress.ip_address(fields['dst'])
        if src.version!=family or dst.version!=family or '%' in fields['src'] or '%' in fields['dst']:return None
        ports=[fields[k] for k in ('sport','dport')]
        if any(not re.fullmatch(r'\d{1,5}',x) or int(x)>65535 for x in ports):return None
        record=src.packed+dst.packed+struct.pack('!HHBI',*(int(x) for x in ports),proto,now)
        counters={}
        for k in ('bytes','packets'):
            if k not in fields:continue
            val=fields[k]
            if not re.fullmatch(r'\d{1,20}',val) or int(val)>2**64-1:return None
            counters[k]=int(val)
        tid=260 if family==4 else 261
        if len(counters)==2:record+=struct.pack('!QQ',counters['bytes'],counters['packets'])
        else:tid+=2
        return tid,record
    except (ValueError,KeyError,struct.error):return None

def message(sid,payload,seq,domain,now):
    payload+=b'\0'*((-len(payload))%4)
    return struct.pack('!HHIIIHH',10,20+len(payload),now,seq,domain,sid,4+len(payload))+payload

def template_message(seq,domain,now):
    data=b''
    for tid,fields in TEMPLATES.items():
        if tid<260:continue
        data+=struct.pack('!HH',tid,len(fields))+b''.join(struct.pack('!HH',*f) for f in fields)
    return message(2,data,seq,domain,now)

def main():
    if os.geteuid()!=0 or len(sys.argv)!=1:return 2
    if not active_version():return 0
    processes=[]
    try:
        with socket.socket(socket.AF_INET,socket.SOCK_DGRAM) as sock,selectors.DefaultSelector() as sel:
            sock.setblocking(False)
            for family in (4,6):
                proc=subprocess.Popen([BIN,'-E','-f',f'ipv{family}','-e','DESTROY','-o','extended'],stdin=subprocess.DEVNULL,stdout=subprocess.PIPE,stderr=None,bufsize=0,env={'PATH':'/usr/sbin:/usr/bin','LC_ALL':'C'})
                processes.append(proc)
                os.set_blocking(proc.stdout.fileno(),False)
                sel.register(proc.stdout,selectors.EVENT_READ,family)
            buffers={4:b'',6:b''};discard={4:False,6:False}
            seq=0;domain=0x4950544d;template_due=0.;window=time.monotonic();sent=0;dropped=0;log_due=window+60
            while True:
                mono=time.monotonic()
                now=int(time.time())
                if mono>=template_due:
                    if not active_version():return 0
                    try:sock.sendto(template_message(seq,domain,now),('127.0.0.1',PORT));template_due=mono+30
                    except OSError:template_due=mono+1
                if mono-window>=1:window=mono;sent=0
                if mono>=log_due:
                    if dropped:print(f'IPTM IPFIX exporter: {dropped} events skipped by limit or local send error',file=sys.stderr)
                    dropped=0;log_due=mono+60
                if any(p.poll() is not None for p in processes):return 1
                for key,_ in sel.select(1):
                    family=key.data
                    chunk=os.read(key.fileobj.fileno(),16384)
                    if not chunk:return 1
                    parts=chunk.split(b'\n')
                    for n,part in enumerate(parts):
                        end=n<len(parts)-1
                        if not discard[family]:
                            if len(buffers[family])+len(part)>MAX_LINE:
                                discard[family]=True;buffers[family]=b''
                            else:buffers[family]+=part
                        if not end:continue
                        if not discard[family]:
                            item=event_record(buffers[family],family,now)
                            if item is not None:
                                if sent>=MAX_RATE:dropped+=1
                                else:
                                    tid,record=item
                                    try:
                                        sock.sendto(message(tid,record,seq,domain,now),('127.0.0.1',PORT))
                                        seq=(seq+1)&0xffffffff;sent+=1
                                    except OSError:dropped+=1
                        buffers[family]=b'';discard[family]=False
    finally:
        for p in processes:
            if p.poll() is None:p.terminate()
        for p in processes:
            try:p.wait(timeout=2)
            except subprocess.TimeoutExpired:p.kill();p.wait()
    return 0
if __name__=='__main__':
    try:sys.exit(main())
    except (OSError,ValueError,RuntimeError):sys.exit(1)
