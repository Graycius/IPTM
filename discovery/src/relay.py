#!/usr/bin/env python3
"""Bounded IPv4 discovery query proxy. No raw sockets, no firewall changes."""
import argparse, ipaddress, json, os, re, secrets, selectors, socket, struct, time
from pathlib import Path
import xml.etree.ElementTree as ET
IP_PKTINFO=8
IP_MULTICAST_ALL=49
MAX_QUERY=1400
MAX_RESPONSE=4096
RETURN_PORTS=tuple(range(62090,62098))
STANDARD={5353:('mdns','224.0.0.251',2.5),1900:('ssdp','239.255.255.250',5.0),3702:('wsd','239.255.255.250',4.0)}

def ipv4(value): return ipaddress.IPv4Address(value)
def config(data):
    if set(data)!={'wg','lan','wg_ip','lan_ip','network','peers','broadcast_ports'}: raise ValueError('Configurazione non valida')
    for key in ('wg','lan'):
        if not re.fullmatch(r'[A-Za-z0-9][A-Za-z0-9_.-]{0,14}',data[key]): raise ValueError('Interfaccia non valida')
    if data['wg']==data['lan'] or 'lo' in (data['wg'],data['lan']): raise ValueError('Interfacce non distinte')
    network=ipaddress.IPv4Network(data['network'],strict=True)
    if network.prefixlen<16 or network.prefixlen>30 or not any(network.subnet_of(ipaddress.IPv4Network(x)) for x in ('10.0.0.0/8','172.16.0.0/12','192.168.0.0/16')): raise ValueError('Serve una LAN privata RFC1918 /16–/30')
    local=ipv4(data['lan_ip']); vpn=ipv4(data['wg_ip'])
    if local not in network or local in (network.network_address,network.broadcast_address) or vpn in network or vpn.is_multicast or vpn.is_unspecified or vpn.is_loopback: raise ValueError('Indirizzi non coerenti')
    peers=[ipv4(x) for x in data['peers']]
    if not 1<=len(peers)<=8 or len(set(peers))!=len(peers) or any(p in network or p==vpn or p.is_multicast or p.is_loopback or p.is_unspecified or p==ipv4('255.255.255.255') for p in peers): raise ValueError('Peer non validi')
    ports=data['broadcast_ports']
    if not isinstance(ports,list) or len(ports)>4 or len(set(ports))!=len(ports) or any(type(p)!=int or not 1024<=p<=65535 or p in STANDARD or p in (1900,3702,5353,51820) for p in ports): raise ValueError('Porte broadcast non valide')
    return network, frozenset(str(p) for p in peers)

def xml_id(payload, operation, field):
    # Reject DTD/entity declarations before bounded XML parsing.
    if b'<!' in payload or b'\x00' in payload: return None
    try: root=ET.fromstring(payload)
    except (ET.ParseError,ValueError): return None
    tags=lambda x: x.tag.rsplit('}',1)[-1]
    if tags(root)!='Envelope': return None
    bodies=[e for e in root if tags(e)=='Body']; headers=[e for e in root if tags(e)=='Header']
    if len(bodies)!=1 or len(headers)!=1 or not any(tags(e)==operation for e in bodies[0]): return None
    ids=[e.text for e in headers[0] if tags(e)==field]
    return ids[0] if len(ids)==1 and ids[0] and len(ids[0])<=256 else None

def ssdp_headers(payload):
    try:
        text=payload.decode('ascii')
        if '\x00' in text or not text.endswith('\r\n\r\n'): return None
        lines=text.split('\r\n'); headers={}
        for l in lines[1:]:
            if not l: break
            k,v=l.split(':',1); k=k.strip().lower()
            if k in headers: return None
            headers[k]=v.strip()
        return lines[0].upper(),headers
    except (UnicodeError,ValueError): return None

def query(kind, data):
    if not 0<len(data)<=MAX_QUERY:return None
    if kind=='mdns':
        if len(data)<12:return None
        ident,flags,qd,an,ns,ar=struct.unpack('!6H',data[:12])
        if flags & 0xF800 or not 1<=qd<=32 or ns: return None
        # Convert query to legacy unicast (ephemeral LAN source port). Keep the original ID for reply.
        new=secrets.token_bytes(2)
        return new+data[2:],(new,data[:2])
    if kind=='ssdp':
        parsed=ssdp_headers(data)
        if not parsed:return None
        first,h=parsed
        if first!='M-SEARCH * HTTP/1.1' or h.get('host','').lower()!='239.255.255.250:1900' or h.get('man','').lower()!='"ssdp:discover"' or not h.get('st'):return None
        if h.get('mx') not in ('1','2','3','4','5'):return None
        return data,None
    if kind=='wsd':
        ident=xml_id(data,'Probe','MessageID')
        return (data,ident) if ident else None
    if kind=='broadcast':return data,None
    return None

def response(kind, data, port, ctx, expected_port):
    if not 0<len(data)<=MAX_RESPONSE:return None
    if kind=='mdns':
        if port!=5353 or len(data)<12 or data[:2]!=ctx[0] or not data[2]&0x80:return None
        return ctx[1]+data[2:]
    if kind=='ssdp':
        parsed=ssdp_headers(data)
        if not parsed:return None
        first,h=parsed
        return data if first.startswith('HTTP/1.1 200 ') and h.get('st') and h.get('usn') and h.get('location') else None
    if kind=='wsd':return data if xml_id(data,'ProbeMatches','RelatesTo')==ctx else None
    return data if port==expected_port else None

def bind_device(s, iface):
    # Linux interface binding is mandatory for every relay socket.
    encoded = iface.encode('ascii')
    s.setsockopt(socket.SOL_SOCKET, socket.SO_BINDTODEVICE, encoded+b'\0')
    actual = s.getsockopt(socket.SOL_SOCKET, socket.SO_BINDTODEVICE, 16).rstrip(b'\0')
    if actual != encoded:
        raise OSError('Vincolo interfaccia non verificato')
def pktinfo(idx, source):return [(socket.IPPROTO_IP,IP_PKTINFO,struct.pack('=I4s4s',idx,socket.inet_aton(source),b'\0'*4))]
def receive(s):
    data,anc,flags,addr=s.recvmsg(MAX_RESPONSE+1, socket.CMSG_SPACE(12))
    if flags&(socket.MSG_TRUNC|socket.MSG_CTRUNC) or len(data)>MAX_RESPONSE:return None
    for level,typ,raw in anc:
        if level==socket.IPPROTO_IP and typ==IP_PKTINFO and len(raw)>=12:
            index,_,dst=struct.unpack('=I4s4s',raw[:12]);return data,addr,index,socket.inet_ntoa(dst)
    return None

def listener(iface,port,group,idx,address=None):
    address=str(ipv4(address if address is not None else group))
    if ipv4(address).is_unspecified:raise ValueError('Indirizzo listener non valido')
    s=socket.socket(socket.AF_INET,socket.SOCK_DGRAM)
    try:
        bind_device(s,iface);s.setsockopt(socket.SOL_SOCKET,socket.SO_REUSEADDR,1)
        s.setsockopt(socket.IPPROTO_IP,IP_PKTINFO,1);s.setsockopt(socket.IPPROTO_IP,IP_MULTICAST_ALL,0)
        s.setsockopt(socket.SOL_SOCKET,socket.SO_RCVBUF,32768)
        # Dedicated destination sockets preserve multicast and unicast delivery.
        # SO_BINDTODEVICE and IP_PKTINFO still restrict the interface.
        s.bind((address,port))
        if group and address==group:s.setsockopt(socket.IPPROTO_IP,socket.IP_ADD_MEMBERSHIP,struct.pack('=4s4si',socket.inet_aton(group),b'\0'*4,idx))
        s.setblocking(False);return s
    except BaseException:s.close();raise

def upstream(cfg, port, group, kind):
    s=socket.socket(socket.AF_INET,socket.SOCK_DGRAM)
    try:
        bind_device(s,cfg['lan']);start=secrets.randbelow(len(RETURN_PORTS))
        for candidate in RETURN_PORTS[start:]+RETURN_PORTS[:start]:
            try:s.bind((cfg['lan_ip'],candidate));break
            except OSError as exc:
                if exc.errno!=98:raise
        else:raise OSError('Porte di risposta discovery occupate')
        s.setsockopt(socket.SOL_SOCKET,socket.SO_RCVBUF,32768)
        s.setsockopt(socket.IPPROTO_IP,IP_PKTINFO,1)
        if kind=='broadcast':s.setsockopt(socket.SOL_SOCKET,socket.SO_BROADCAST,1);s.setsockopt(socket.IPPROTO_IP,socket.IP_TTL,1)
        else:
            s.setsockopt(socket.IPPROTO_IP,socket.IP_MULTICAST_IF,socket.inet_aton(cfg['lan_ip']))
            s.setsockopt(socket.IPPROTO_IP,socket.IP_MULTICAST_TTL,255 if kind=='mdns' else 1)
            s.setsockopt(socket.IPPROTO_IP,socket.IP_MULTICAST_LOOP,0)
        s.setblocking(False);return s
    except BaseException:s.close();raise

class Relay:
    def __init__(self,cfg):
        self.cfg=cfg;self.net,self.peers=config(cfg);self.wg_idx=socket.if_nametoindex(cfg['wg']);self.lan_idx=socket.if_nametoindex(cfg['lan'])
        self.sel=selectors.DefaultSelector();self.requests={};self.last={};self.listeners={};self.reply_sockets={}
    def close_request(self,s):
        self.sel.unregister(s);self.requests.pop(s,None);s.close()
    def close(self):
        for s in list(self.requests):self.close_request(s)
        for s in self.listeners:self.sel.unregister(s);s.close()
        self.sel.close()
    def start(self):
        for port,(kind,group,seconds) in {**STANDARD,**{p:('broadcast',None,3.0) for p in self.cfg['broadcast_ports']}}.items():
            destinations=[self.cfg['wg_ip'],group] if group else [self.cfg['wg_ip'],'255.255.255.255',str(self.net.broadcast_address)]
            for address in dict.fromkeys(destinations):
                s=listener(self.cfg['wg'],port,group,self.wg_idx,address)
                self.listeners[s]=(port,kind,group,seconds)
                self.sel.register(s,selectors.EVENT_READ,False)
                if address==self.cfg['wg_ip']:self.reply_sockets[port]=s
        # Verify the configured local addresses still exist on the expected devices.
        for iface,addr in ((self.cfg['wg'],self.cfg['wg_ip']),(self.cfg['lan'],self.cfg['lan_ip'])):
            with socket.socket(socket.AF_INET,socket.SOCK_DGRAM) as probe:
                bind_device(probe,iface);probe.bind((addr,0))
        notify=os.environ.get('NOTIFY_SOCKET')
        if notify:
            with socket.socket(socket.AF_UNIX,socket.SOCK_DGRAM) as ns:
                ns.connect('\0'+notify[1:] if notify.startswith('@') else notify);ns.sendall(b'READY=1')
        print('Discovery IPv4 in ascolto su '+self.cfg['wg']+' per '+str(len(self.peers))+' peer; LAN '+str(self.net),flush=True)
    def handle_query(self,s):
        item=receive(s)
        if not item:return
        data,addr,index,dst=item;port,kind,group,seconds=self.listeners[s]
        if index!=self.wg_idx or addr[0] not in self.peers or addr[1]<1024:return
        if kind=='broadcast':
            if dst not in ('255.255.255.255',str(self.net.broadcast_address),self.cfg['wg_ip']):return
            target=str(self.net.broadcast_address)
        else:
            if dst not in (group,self.cfg['wg_ip']):return
            target=group
        parsed=query(kind,data)
        if parsed is None:return
        now=time.monotonic();key=(addr[0],port)
        if now-self.last.get(key,-10)<1 or len(self.requests)>=8:return
        if any(r['peer']==addr and r['port']==port for r in self.requests.values()):return
        self.last[key]=now
        payload,ctx=parsed;up=upstream(self.cfg,port,group,kind)
        try:up.sendto(payload,(target,port));self.sel.register(up,selectors.EVENT_READ,True)
        except OSError:up.close();return
        self.requests[up]={'peer':addr,'port':port,'kind':kind,'ctx':ctx,'deadline':now+seconds,'count':0,'bytes':0,'listen':self.reply_sockets[port],'seen':set()}
    def handle_reply(self,s):
        r=self.requests[s];item=receive(s)
        if not item:return
        data,addr,index,dst=item
        if time.monotonic()>r['deadline'] or index!=self.lan_idx or dst!=self.cfg['lan_ip'] or ipv4(addr[0]) not in self.net or addr[0] in (self.cfg['lan_ip'],str(self.net.network_address),str(self.net.broadcast_address)):return
        payload=response(r['kind'],data,addr[1],r['ctx'],r['port'])
        if payload is None:return
        # Bounded response window, deduplication, only the initiating authorized peer.
        marker=(addr[0],payload)
        if marker in r['seen'] or r['count']>=16 or r['bytes']+len(payload)>24576:return
        r['seen'].add(marker);r['count']+=1;r['bytes']+=len(payload)
        r['listen'].sendmsg([payload],pktinfo(self.wg_idx,self.cfg['wg_ip']),0,r['peer'])
    def run(self):
        self.start()
        while True:
            now=time.monotonic()
            for s,r in list(self.requests.items()):
                if r['deadline']<=now:self.close_request(s)
            for key,mask in self.sel.select(.5):
                try:
                    if key.data:self.handle_reply(key.fileobj)
                    else:self.handle_query(key.fileobj)
                except BlockingIOError:pass
                except OSError as exc:print('Datagramma non inoltrato: '+str(exc)[:160],flush=True)

def main():
    ap=argparse.ArgumentParser();ap.add_argument('--config',default='/etc/iptm-discovery/config.json');ap.add_argument('--check',action='store_true');a=ap.parse_args()
    cfg=json.loads(Path(a.config).read_text());config(cfg)
    if a.check:print('Configurazione valida');return
    relay=Relay(cfg)
    try:relay.run()
    finally:relay.close()
if __name__=='__main__':main()
