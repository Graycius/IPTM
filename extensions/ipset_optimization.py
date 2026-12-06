#!/usr/bin/env python3
"""Isolated kernel capability probe. No command operates in the caller's netns.
A positive result is NOT permission to substitute the live MAC/blacklist rules.
"""
from __future__ import annotations
import json
import os
import re
import subprocess
import socket
import sys


class ProbeError(ValueError):
    pass


def namespace_id():
    s = os.stat('/proc/self/ns/net')
    return f'{s.st_dev}:{s.st_ino}'


def probe(run):
    checks = []
    def call(args, *, expect=0, payload=None):
        rc, output = run(args, payload)
        if rc != expect:
            raise ProbeError(f'{args[0]} {args[1]}: atteso {expect}, ricevuto {rc}: {output[:300]}')
        return output
    def ip(*args, expect=0):
        return call(['ipset', *args], expect=expect)
    old, new = '02:00:00:00:00:01', '02:00:00:00:00:02'
    ip('create', 'iptm_probe_mac', 'hash:mac', 'hashsize', '64', 'maxelem', '64')
    ip('create', 'iptm_probe_stage', 'hash:mac', 'hashsize', '64', 'maxelem', '64')
    ip('add', 'iptm_probe_mac', old)
    ip('add', 'iptm_probe_stage', new)
    ip('test', 'iptm_probe_mac', old)
    ip('test', 'iptm_probe_mac', new, expect=1)
    checks.append('hash:mac staging: insieme precedente invariato prima dello swap')
    ip('swap', 'iptm_probe_stage', 'iptm_probe_mac')
    ip('test', 'iptm_probe_mac', new)
    ip('test', 'iptm_probe_mac', old, expect=1)
    ip('test', 'iptm_probe_stage', old)
    checks.append('hash:mac swap e disponibilità del precedente insieme')
    ip('swap', 'iptm_probe_stage', 'iptm_probe_mac')
    ip('test', 'iptm_probe_mac', old)
    ip('test', 'iptm_probe_mac', new, expect=1)
    checks.append('hash:mac rollback mediante swap')
    for name, addr in [('iptm_probe_a','198.51.100.0/24'),('iptm_probe_b','203.0.113.0/24'),('iptm_probe_c','192.0.2.0/24')]:
        ip('create',name,'hash:net','family','inet','hashsize','64','maxelem','64')
        ip('add',name,addr)
    for name, members in [('iptm_probe_in',['iptm_probe_a','iptm_probe_b']),('iptm_probe_out',['iptm_probe_b','iptm_probe_c'])]:
        ip('create',name,'list:set','size','8')
        for member in members:
            ip('add',name,member)
        for candidate in ('iptm_probe_a','iptm_probe_b','iptm_probe_c'):
            ip('test',name,candidate,expect=0 if candidate in members else 1)
    checks.append('list:set: membership separata ingresso e uscita')
    ip('create','iptm_probe_groupstage','list:set','size','8')
    ip('add','iptm_probe_groupstage','iptm_probe_c')
    ip('swap','iptm_probe_groupstage','iptm_probe_in')
    ip('test','iptm_probe_in','iptm_probe_c')
    ip('test','iptm_probe_in','iptm_probe_a',expect=1)
    ip('swap','iptm_probe_groupstage','iptm_probe_in')
    ip('test','iptm_probe_in','iptm_probe_a')
    checks.append('list:set: pubblicazione atomica e rollback del gruppo')
    text = ('*filter\n:INPUT ACCEPT [0:0]\n:FORWARD ACCEPT [0:0]\n:OUTPUT ACCEPT [0:0]\n'
            '-A INPUT -m set --match-set iptm_probe_mac src -j DROP\n'
            '-A FORWARD -m set --match-set iptm_probe_in src -j DROP\n'
            '-A OUTPUT -m set --match-set iptm_probe_out dst -j DROP\nCOMMIT\n')
    call(['iptables-restore','--test'],payload=text)
    checks.append('iptables-restore --test: supporto dei match sintetici')
    return {'ok':True,'checks':checks,'scope':'isolated-network-namespace','live_changes':False,
            'limitations':'Nessun test traffico reale o recovery/persistenza host; non autorizza la conversione delle policy.'}


def packet_probe(run):
    """Real loopback traffic, only after the caller verifies an isolated netns."""
    def call(args,payload=None):
        rc,output=run(args,payload)
        if rc: raise ProbeError('Collaudo pacchetti: '+args[0]+': '+output[:300])
        return output
    call(['ip','link','set','lo','up'])
    for name,address in [('iptm_probe_pkt_a','127.0.0.2/32'),('iptm_probe_pkt_b','127.0.0.3/32')]:
        call(['ipset','create',name,'hash:net','family','inet','hashsize','64','maxelem','64'])
        call(['ipset','add',name,address])
    call(['ipset','create','iptm_probe_pkt','list:set','size','8'])
    for name in ('iptm_probe_pkt_a','iptm_probe_pkt_b'): call(['ipset','add','iptm_probe_pkt',name])
    with socket.socket(socket.AF_INET,socket.SOCK_DGRAM) as receiver, socket.socket(socket.AF_INET,socket.SOCK_DGRAM) as sender:
        receiver.bind(('127.0.0.4',0)); receiver.settimeout(1)
        port=receiver.getsockname()[1]
        call(['iptables','-A','OUTPUT','-p','udp','--dport',str(port),'-m','set','--match-set','iptm_probe_pkt','dst','-j','DROP'])
        def drops():
            lines=call(['iptables-save','-c','-t','filter']).splitlines()
            hits=[re.match(r'^\[([0-9]+):[0-9]+\] ',line) for line in lines if '--match-set iptm_probe_pkt dst' in line]
            if len(hits)!=1 or hits[0] is None: raise ProbeError('Contatori aggregato non verificabili')
            return int(hits[0][1])
        start=drops()
        for address in ('127.0.0.2','127.0.0.3'):
            try: sender.sendto(b'iptm', (address,port))
            except PermissionError: pass # OUTPUT DROP can report EPERM.
        if drops()!=start+2: raise ProbeError('Due membri aggregati non scartati dal kernel')
        sender.sendto(b'iptm-ok',('127.0.0.4',port))
        if receiver.recvfrom(32)[0]!=b'iptm-ok' or drops()!=start+2:
            raise ProbeError('Traffico esterno all’aggregato non preservato')
    return 'list:set: due membri bloccati, destinazione non membro consegnata (traffico loopback reale)'


def mac_packet_probe(run):
    """Test Ethernet source matching, using a veth pair in the isolated netns."""
    import struct
    def call(args):
        rc,output=run(args,None)
        if rc: raise ProbeError('Collaudo MAC: '+args[0]+': '+output[:300])
        return output
    call(['ip','link','add','iptmprobe0','type','veth','peer','name','iptmprobe1'])
    call(['ip','link','set','iptmprobe0','address','02:00:00:00:00:11'])
    call(['ip','link','set','iptmprobe1','address','02:00:00:00:00:12'])
    for link in ('iptmprobe0','iptmprobe1'):call(['ip','link','set',link,'up'])
    call(['ip','addr','add','198.18.0.2/24','dev','iptmprobe1'])
    call(['ipset','create','iptm_probe_macpkt','hash:mac','hashsize','64','maxelem','64'])
    call(['ipset','add','iptm_probe_macpkt','02:00:00:00:00:11'])
    with socket.socket(socket.AF_INET,socket.SOCK_DGRAM) as receiver, socket.socket(socket.AF_PACKET,socket.SOCK_RAW,socket.htons(0x0800)) as sender:
        receiver.bind(('198.18.0.2',0));receiver.settimeout(1)
        sender.bind(('iptmprobe0',0));port=receiver.getsockname()[1]
        call(['iptables','-A','INPUT','-i','iptmprobe1','-p','udp','--dport',str(port),'-m','set','--match-set','iptm_probe_macpkt','src','-j','DROP'])
        def drops():
            lines=call(['iptables-save','-c','-t','filter']).splitlines()
            hits=[re.match(r'^\[([0-9]+):[0-9]+\] ',line) for line in lines if '--match-set iptm_probe_macpkt src' in line]
            if len(hits)!=1 or hits[0] is None:raise ProbeError('Contatori MAC non verificabili')
            return int(hits[0][1])
        def frame(mac,body):
            udp=struct.pack('!HHHH',12345,port,8+len(body),0)+body
            ip=struct.pack('!BBHHHBBH4s4s',0x45,0,20+len(udp),0,0,64,17,0,socket.inet_aton('198.18.0.1'),socket.inet_aton('198.18.0.2'))
            checksum=sum(struct.unpack('!10H',ip));checksum=(checksum&0xffff)+(checksum>>16);checksum=(checksum&0xffff)+(checksum>>16)
            ip=ip[:10]+struct.pack('!H',(~checksum)&0xffff)+ip[12:]
            return bytes.fromhex('020000000012')+bytes.fromhex(mac)+b'\x08\x00'+ip+udp
        before=drops();sender.send(frame('020000000011',b'blocked'))
        try:receiver.recvfrom(32)
        except socket.timeout:pass
        else:raise ProbeError('MAC membro non bloccato')
        if drops()!=before+1:raise ProbeError('Match MAC non verificato dal contatore')
        sender.send(frame('020000000013',b'allowed'))
        if receiver.recvfrom(32)[0]!=b'allowed' or drops()!=before+1:raise ProbeError('MAC non membro non preservato')
    return 'hash:mac: traffico Ethernet membro scartato e non membro consegnato'


def main():
    if os.geteuid()!=0 or len(sys.argv) not in (2,3) or not re.fullmatch(r'[0-9]+:[0-9]+',sys.argv[1]) or namespace_id()==sys.argv[1]:
        raise ProbeError('Namespace di rete isolato non verificato: nessun comando IPSet eseguito.')
    # The helper supplies the original namespace identity and creates a new
    # anonymous namespace. It is destroyed automatically when this process exits.
    def run(args,payload):
        r=subprocess.run(args,input=payload,text=True,capture_output=True,timeout=8,check=False,
                         env={'PATH':'/usr/sbin:/usr/bin:/sbin:/bin','LC_ALL':'C'})
        return r.returncode,(r.stderr or r.stdout)
    mode=sys.argv[2] if len(sys.argv)==3 else 'both'
    if mode not in ('both','mac','aggregate'): raise ProbeError('Modalità probe non valida')
    result=probe(run)
    if mode in ('both','aggregate'): result['checks'].append(packet_probe(run))
    if mode in ('both','mac'): result['checks'].append(mac_packet_probe(run))
    result['limitations']='Traffico sintetico in namespace isolato; non certifica le policy complete o il recovery host.'
    print(json.dumps(result,ensure_ascii=False))


if __name__=='__main__':
    try:
        main()
    except (OSError,ValueError,subprocess.TimeoutExpired) as exc:
        print(json.dumps({'ok':False,'error':str(exc),'live_changes':False},ensure_ascii=False))
        sys.exit(1)
