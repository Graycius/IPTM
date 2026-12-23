#!/usr/bin/env python3
"""IPTM local operator summaries. No writes, no UI framework, no extra daemon.

Inspired by CrowdSec Manager (decisions/scenarios), EveBox (event triage),
Scirius (source/rules visibility) and Cockpit (NetworkManager profile inventory).
Never emits IP addresses or secrets. Explicitly bounded work for Atom N450.
"""
from __future__ import annotations
import collections
import contextlib
import errno
import fcntl
import ipaddress
import time
import json
import os
from pathlib import Path
import re
import shutil
import stat
import sys
from datetime import datetime, timezone
from command_transport import strict_json_loads
from network_audit import trusted_directory
from traffic_observer import eve_owners

EVE_PATHS=(Path('/var/log/suricata/eve.json'), Path('/var/log/suricata/fast.json'))
MAX_EVE=1024*1024
SAFE_NAME=re.compile(r'^[A-Za-z0-9_.:@/+ -]{1,110}$')


def execute(args, timeout=6):
    # Same bounded process adapter as the connection inventory; no shell or stderr capture.
    from device_insights import bounded_output
    status, output = bounded_output(args, 524288, timeout)
    return output if status == 'ok' else None


def bounded_json(raw):
    if raw is None or len(raw)>524288:
        return None
    try:
        return strict_json_loads(raw)
    except (ValueError,TypeError):
        return None


def crowdsec_summary():
    """Aggregate without exporting subjects, IPs, decisions or PII."""
    decisions=bounded_json(execute(['cscli','decisions','list','-o','json']))
    alerts=bounded_json(execute(['cscli','alerts','list','-o','json']))
    def rows(value, field):
        if isinstance(value,dict):
            value=value.get(field, value.get('items'))
        if not isinstance(value,list) or not all(isinstance(v,dict) for v in value):
            return None
        return value
    dl=rows(decisions,'decisions'); al=rows(alerts,'alerts')
    origins=collections.Counter(); scenarios=collections.Counter()
    for items, field, counter, limit in ((dl,'origin',origins,72),(al,'scenario',scenarios,110)):
        for item in (items or [])[:1000]:
            value=item.get(field)
            if isinstance(value,str) and len(value)<=limit and SAFE_NAME.fullmatch(value):
                counter[value]+=1
    return {'available':dl is not None or al is not None,
            'decisions_count':len(dl) if dl is not None else None,
            'alerts_count':len(al) if al is not None else None,
            'origins':origins.most_common(8),'scenarios':scenarios.most_common(8),
            'partial':dl is None or al is None or len(dl)>1000 or len(al)>1000,
            'complete_inventory':False,'privacy':'aggregate-only'}


def safe_tail(path,max_bytes=MAX_EVE):
    """Refuse symlinks, non-regular and group/world-writable log files."""
    if type(max_bytes) is not int or not 1<=max_bytes<=MAX_EVE:
        raise ValueError('Limite EVE non valido')
    path=Path(path)
    owners=eve_owners()
    parent=trusted_directory(path.parent,owners=owners)
    try:
        fd=os.open(path.name,os.O_RDONLY|os.O_NONBLOCK|os.O_NOFOLLOW|os.O_CLOEXEC,dir_fd=parent)
        with os.fdopen(fd,'rb') as handle:
            before=os.fstat(handle.fileno())
            if not stat.S_ISREG(before.st_mode) or before.st_uid not in owners or before.st_nlink!=1 or before.st_mode&0o022:
                raise ValueError('proprietà/permessi EVE non sicuri')
            start=max(0,before.st_size-max_bytes)
            handle.seek(start)
            data=handle.read(before.st_size-start)
            after=os.fstat(handle.fileno())
            current=os.stat(path.name,dir_fd=parent,follow_symlinks=False)
            def identity(st):return (st.st_dev,st.st_ino,st.st_uid,st.st_mode,st.st_nlink)
            if (len(data)!=before.st_size-start or identity(before)!=identity(after) or identity(after)!=identity(current)
                    or after.st_size<before.st_size or (after.st_size==before.st_size and after.st_mtime_ns!=before.st_mtime_ns)):
                raise ValueError('EVE cambiato durante lettura')
    finally:os.close(parent)
    if start:data=data.partition(b'\n')[2]
    if data and not data.endswith(b'\n'):data=data.rpartition(b'\n')[0]
    return data.splitlines()


def analyze_eve(lines):
    signatures=collections.Counter(); categories=collections.Counter()
    severity=collections.Counter(); hours=collections.Counter(); events=0; invalid=0
    for line in lines:
        if not line or len(line)>131072:continue
        try: row=strict_json_loads(line)
        except (ValueError,UnicodeError):invalid+=1;continue
        if not isinstance(row,dict) or row.get('event_type')!='alert':continue
        alert=row.get('alert')
        if not isinstance(alert,dict):continue
        events+=1
        sid=alert.get('signature_id',0)
        if type(sid) is not int:sid=0
        if 0<sid<2**32:signatures[sid]+=1
        category=alert.get('category')
        if isinstance(category,str) and len(category)<=72 and SAFE_NAME.fullmatch(category):categories[category]+=1
        sev=alert.get('severity',0)
        if type(sev) is not int:sev=0
        if 1<=sev<=4:severity[sev]+=1
        timestamp=row.get('timestamp')
        if isinstance(timestamp,str) and len(timestamp)<=64:
            try:
                stamp=datetime.fromisoformat(timestamp.replace('Z','+00:00'))
                if stamp.tzinfo is not None:hours[stamp.astimezone(timezone.utc).strftime('%Y-%m-%dT%H')]+=1
            except (ValueError,OverflowError):pass
    return {'events':events,'invalid_lines':invalid,'severities':sorted(severity.items()),
            'top_sids':signatures.most_common(12),'categories':categories.most_common(8),
            'hour_buckets':sorted(hours.items())[-12:],'privacy':'no IP addresses or payloads','complete_inventory':False,'hour_timezone':'UTC'}



def utc_timestamp(value):
    if not isinstance(value,str) or len(value)>64 or not re.fullmatch(r'\d{4}-\d\d-\d\dT\d\d:\d\d:\d\d(?:\.\d{1,9})?(?:Z|[+-]\d\d:?\d\d)',value):
        return None
    try:
        dt=datetime.fromisoformat(value.replace('Z','+00:00'))
        return dt.timestamp() if dt.tzinfo is not None else None
    except (ValueError,OverflowError,OSError):
        return None

def correlate_alerts(lines, alerts, now):
    """Match observed sources and explicit alert intervals, not ban status.
    Do not export the addresses, payloads, usernames or raw events."""
    if isinstance(alerts,dict):
        alerts=alerts.get('alerts',alerts.get('items'))
    if not isinstance(alerts,list) or len(alerts)>1000:
        return {'available':False,'reason':'CrowdSec JSON assente o non interpretabile'}
    windows=[];excluded=0
    for row in alerts:
        if not isinstance(row,dict):excluded+=1;continue
        source=row.get('source')
        start=utc_timestamp(row.get('start_at'));stop=utc_timestamp(row.get('stop_at'))
        if not isinstance(source,dict) or start is None or stop is None or start>stop or stop-start>86400 or stop<now-86400-300 or start>now+60 or stop>now+60:
            excluded+=1;continue
        scope=source.get('scope');value=source.get('value')
        if not isinstance(scope,str) or not isinstance(value,str) or len(value)>80:
            excluded+=1;continue
        try:
            if scope.lower()=='ip':
                addr=ipaddress.ip_address(value);net=ipaddress.ip_network(f'{addr}/{addr.max_prefixlen}')
                # Source.Range may be the ASN range, not the alert scope.
            elif scope.lower()=='range':
                net=ipaddress.ip_network(value,strict=True)
                if net.prefixlen==0:raise ValueError('unbounded scope')
            else:raise ValueError('unsupported scope')
        except ValueError:
            excluded+=1;continue
        windows.append((net,start-300,stop+300))
    matched=set();hours=collections.Counter();pairs=0;observed=0;invalid=0
    # Bound work independently of log size, and never rely on EVE line order.
    for line in lines[-1200:]:
        if not line or len(line)>131072:continue
        try:row=strict_json_loads(line)
        except (ValueError,UnicodeError):invalid+=1;continue
        if not isinstance(row,dict) or row.get('event_type')!='alert':continue
        stamp=utc_timestamp(row.get('timestamp'));ip=row.get('src_ip')
        if stamp is None or not now-86400<=stamp<=now+60 or not isinstance(ip,str) or len(ip)>64:
            invalid+=1;continue
        try:addr=ipaddress.ip_address(ip)
        except ValueError:invalid+=1;continue
        observed+=1
        hits=[i for i,(net,start,stop) in enumerate(windows) if addr.version==net.version and start<=stamp<=stop and addr in net]
        if hits:
            matched.update(hits);pairs+=len(hits)
            hours[datetime.fromtimestamp(stamp,timezone.utc).strftime('%Y-%m-%dT%H')]+=1
    return {'available':True,'suricata_observations':observed,'crowdsec_intervals':len(windows),
            'crowdsec_matched':len(matched),'suricata_matched':sum(hours.values()),'pairs':pairs,
            'excluded_crowdsec':excluded,'excluded_suricata':invalid,
            'hour_buckets':sorted(hours.items())[-24:],'tolerance_seconds':300,
            'window_seconds':86400,'partial':True,'privacy':'aggregate-only'}

def suricata_summary():
    for path in EVE_PATHS:
        try:
            rows=safe_tail(path)
            alerts=bounded_json(execute(['cscli','alerts','list','-l','200','-o','json'],timeout=4))
            return {'available':True,'log_path':str(path),**analyze_eve(rows),
                    'correlation':correlate_alerts(rows,alerts,time.time())}
        except (FileNotFoundError,PermissionError,ValueError,OSError):continue
    return {'available':False,'reason':'EVE JSON non disponibile o non verificabile'}


def network_summary():
    # Never use GENERAL.CONNECTION secret-bearing fields or nmcli show-secrets.
    raw=execute(['nmcli','-t','-f','DEVICE,TYPE,STATE','device','status'])
    devices=[]
    if raw is not None:
        for line in raw.splitlines()[:128]:
            parts=line.split(':',2)
            if len(parts)==3 and all(re.fullmatch('[A-Za-z0-9_. -]{1,80}',p) for p in parts):
                devices.append({'device':parts[0],'type':parts[1],'state':parts[2]})
    return {'available':raw is not None,'devices':devices,'complete_inventory':False,
            'partial':raw is not None and len(devices)!=len(raw.splitlines()),
            'checkpoint':'NetworkManager D-Bus checkpoint required for activation',
            'credentials':'never exported'}


def qos_summary():
    policy_path=Path('/var/lib/iptm-qos-policy/active.json')
    engine_path=Path('/var/lib/iptm-qos-engine/state.json')
    result={'available':shutil.which('tc') is not None,
            'features':{'bidirectional_cake':'requires verified qdiscs',
                        'ipv4_flow_dscp':'implemented',
                        'ingress_ipv4_pre_ifb':'implemented when topology verified',
                        'latency_adaptation':'optional; RTT only',
                        'process_level_classification':'not implemented',
                        'layer7_detection':'not implemented'},
            'cfosspeed_certified':False,'reason':'comparative real-device benchmarks absent'}
    for key,path in [('policy',policy_path),('engine',engine_path)]:
        try:
            from command_transport import read_private_json
            val=read_private_json(path,limit=65536)
            if isinstance(val,dict):result[key+'_state']=str(val.get('state','present'))[:36]
        except (OSError,ValueError,TypeError):pass
    return result


# IPTM Intelligent Advisor: bounded, metadata-only, advisory-only.
# Lives in the existing native module to keep the v7 native package contract.
import hashlib
import ssl
import urllib.request
import urllib.error
import subprocess
import getpass
import math
import secrets
from command_transport import read_private_json, durable_replace, domain_lock, open_directory
from device_insights import bounded_output, kernel_data

ADIR=Path('/var/lib/iptm-advisor')
PROVIDERS={
 'groq':'https://api.groq.com/openai/v1/chat/completions',
 'gemini':'https://generativelanguage.googleapis.com/v1beta/openai/chat/completions',
 'mistral':'https://api.mistral.ai/v1/chat/completions',
 'openrouter':'https://openrouter.ai/api/v1/chat/completions',
 'openai':'https://api.openai.com/v1/chat/completions',
}
LOCAL_PROVIDERS=('ollama','llama','compatible','compatible-ollama')
CUSTOM_PROVIDERS=('compatible','compatible-ollama')
DURATIONS=(1,3,6,12,24,48,72,168)
AREAS=('firewall','vpn','iot','docker','dns','qos','ids','resources')
DEFAULT={'provider':'native','model':'','host':'127.0.0.1','port':11434}
PREFIXES={'IPTM-WG-DROP:':'vpn','IPTM-DKR-DROP:':'docker','IPTM-BL:':'blacklist','IPTM-UNMATCHED:':'unmatched','IPT-DROP:':'denied'}
BLOCKED_GLOBAL={('tcp',25),('tcp',853),('udp',853),('udp',443)}


def advisor_dir():
    fd=open_directory(ADIR.parent);os.close(fd)
    try: ADIR.mkdir(mode=0o700)
    except FileExistsError: pass
    fd=open_directory(ADIR)
    try:
        m=os.fstat(fd)
        if m.st_uid!=0 or m.st_mode&0o077: raise ValueError('Archivio Advisor non privato')
    finally:os.close(fd)


def aload(name):
    return read_private_json(ADIR/name,limit=262144) or {}


def asave(name,value):
    data=json.dumps(value,ensure_ascii=False,allow_nan=False,separators=(',',':')).encode()
    if len(data)>262144:raise ValueError('Limite archivio Advisor')
    durable_replace(ADIR/name,data)


REPORT_TTL=14*86400

def expire_reports(now=None):
    now=int(time.time()) if now is None else now
    for name,unit in (('report.json','iptm-advisor'),('ai.json','iptm-advisor-ai'),('simulation.json','iptm-advisor')):
        doc=aload(name);stamp=doc.get('updated',doc.get('started',0))
        if type(stamp)==int and stamp>0 and now-stamp>REPORT_TTL and not aactive(unit):
            asave(name,{})


def arequest():
    raw=sys.stdin.buffer.read(8193)
    if len(raw)>8192:raise ValueError('Richiesta eccessiva')
    value=strict_json_loads(raw or b'{}')
    if not isinstance(value,dict):raise ValueError('Richiesta non valida')
    return value


def aconfig(d):
    if set(d)!=set(DEFAULT):raise ValueError('Configurazione incompleta')
    p,m,h,port=(d[x] for x in ('provider','model','host','port'))
    if p not in ('native',)+LOCAL_PROVIDERS+tuple(PROVIDERS):raise ValueError('Motore non supportato')
    if not isinstance(m,str) or len(m)>120 or (m and not re.fullmatch(r'[A-Za-z0-9][A-Za-z0-9_./:+-]*',m)) or '..' in m:raise ValueError('Nome modello non valido')
    if p!='native' and not m:raise ValueError('Specifica il modello esatto')
    if p=='openrouter' and not (m.endswith(':free') or m=='openrouter/free'):raise ValueError('OpenRouter: scegliere un modello :free')
    if p in ('ollama','compatible-ollama') and ('cloud' in m.lower() or '/' in m):raise ValueError('Ollama: solo un modello locale già scaricato, senza namespace remoto')
    if not isinstance(h,str) or len(h)>15 or type(port)!=int or not 1<=port<=65535:raise ValueError('Indirizzo o porta non validi')
    a=ipaddress.IPv4Address(h)
    if not any(a in ipaddress.IPv4Network(x) for x in ('127.0.0.1/32','10.0.0.0/8','172.16.0.0/12','192.168.0.0/16')):raise ValueError('Server locale: solo loopback o IPv4 privato')
    if p in ('ollama','llama') and port not in (11434,8080,8000):raise ValueError('Per porte personalizzate usare Server compatibile')
    return {'provider':p,'model':m,'host':str(a),'port':port}


def metrics():
    result={}
    for key,path in [('conntrack_count','/proc/sys/net/netfilter/nf_conntrack_count'),('conntrack_max','/proc/sys/net/netfilter/nf_conntrack_max')]:
        try:result[key]=int(Path(path).read_text()[:64].strip())
        except (OSError,ValueError):pass
    try:
        for l in Path('/proc/meminfo').read_text()[:16384].splitlines():
            if l.startswith('MemAvailable:'):result['available_mb']=int(l.split()[1])//1024
    except (OSError,ValueError,IndexError):pass
    return result


def aactive(unit):
    r=subprocess.run(['/usr/bin/systemctl','show',unit+'.service','--property=ActiveState,LoadState'],stdout=subprocess.PIPE,stderr=subprocess.DEVNULL,timeout=4,text=True)
    values=dict(line.split('=',1) for line in r.stdout.splitlines() if '=' in line)
    if values.get('LoadState')=='not-found' and values.get('ActiveState') in ('inactive','failed'):return False
    if r.returncode or values.get('ActiveState') not in ('active','activating','deactivating','reloading','inactive','failed','maintenance','refreshing'):raise ValueError('Stato systemd non verificabile')
    return values['ActiveState'] not in ('inactive','failed')


def alaunch(unit,mode,duration):
    # Only fixed code, no model-generated commands, and no package installation.
    args=['/usr/bin/systemd-run','--quiet','--collect','--unit='+unit,
          '--property=Type=exec','--property=RuntimeMaxSec='+str(duration),
          '--property=MemoryMax=128M','--property=MemorySwapMax=0','--property=CPUQuota=10%','--property=Nice=15',
          '--property=TasksMax=24','--property=ProtectSystem=strict','--property=ProtectHome=yes',
          '--property=PrivateTmp=yes','--property=NoNewPrivileges=yes','--property=UMask=0077',
          '--property=ReadWritePaths='+str(ADIR),'--property=StandardOutput=null','--property=StandardError=null',
          '--property=ProtectKernelTunables=yes','--property=ProtectKernelModules=yes','--property=ProtectControlGroups=yes','--property=PrivateDevices=yes',
          '--property=CapabilityBoundingSet='+('CAP_NET_ADMIN CAP_DAC_READ_SEARCH CAP_SETUID CAP_SETGID CAP_NET_RAW' if mode=='observe' else ''),
          '--property=RestrictAddressFamilies='+('AF_UNIX AF_NETLINK AF_INET' if mode=='observe' else 'AF_UNIX AF_INET AF_INET6')]
    if mode=='observe':args+=['--property=IPAddressDeny=any','--property=SocketBindDeny=any','--property=InaccessiblePaths=-/etc/shadow -/etc/gshadow -/etc/ssh -/etc/wireguard -/var/lib/iptm-mailguard']
    else:args+=['--property=InaccessiblePaths=-/etc/shadow -/etc/gshadow -/etc/ssh -/etc/wireguard -/var/lib/iptables-manager -/var/lib/iptm-mailguard']
    args+=['/usr/bin/python3','-E','-s','-B',str(Path(__file__).resolve()),'advisor-worker-'+mode]
    r=subprocess.run(args,stdin=subprocess.DEVNULL,stdout=subprocess.DEVNULL,stderr=subprocess.DEVNULL,timeout=12)
    if r.returncode:raise ValueError('Avvio unità Advisor rifiutato da systemd')


def known_rule(line):
    try:words=shlex.split(line)
    except ValueError:return None
    if len(words)<4 or words[0]!='-A':return None
    keys={'-i','-s','-p','-j','--ctstate','--ctdir','--ctorigdst','--ctorigdstport','--mac-source','--dports','--dport','-d'}
    out={};mods=set();i=2;neg=False
    while i<len(words):
        k=words[i];i+=1
        if k=='!' and not neg:neg=True;continue
        if i>=len(words):return None
        v=words[i];i+=1
        if k=='-m' and not neg and v in ('conntrack','multiport','mac','tcp','udp'):mods.add(v);continue
        if k not in keys or k in out:return None
        out[k]=('!'+v if neg else v);neg=False
    if neg:return None
    if 'tcp' in mods and out.get('-p')!='tcp' or 'udp' in mods and out.get('-p')!='udp':return None
    return out


def ordered_rule(line,keys):
    # Canonicalize only exact known predicates; unknown rules remain opaque.
    d=known_rule(line)
    if d is None or set(d)!=set(keys):return None
    return [d[k] for k in keys]


def afirewall(raw):
    # Conservative structural checks on known generated forms; never infer
    # semantic equivalence, effective reachability or permission from a port alone.
    tagged=[];table=''
    for line in raw.splitlines():
        if line.startswith('*'):table=line[1:]
        elif re.match(r'^(?:\[[0-9]+:[0-9]+\]\s+)?-A ',line):tagged.append((table,re.sub(r'^\[[0-9]+:[0-9]+\]\s+','',line)))
    filt=[l for t,l in tagged if t=='filter'];nat=[l for t,l in tagged if t=='nat']
    pub=set();dnat=0;lan=[];scopes=set()
    for l in filt:
        m=ordered_rule(l,('-i','-s','--ctstate','-j')) if l.startswith('-A FORWARD ') else None
        if m and m[2:]==['NEW','IPTM-LAN-EGRESS'] and not m[0].startswith('!'):
            try:scopes.add((m[0],str(ipaddress.IPv4Network(m[1]))))
            except ValueError:pass
    for l in nat:
        if l.startswith('-A DOCKER ') and ' -j DNAT ' in l:
            p=re.search(r' -p (tcp|udp) ',l);n=re.search(r' --dport (\d{1,5})(?: |$)',l)
            if p and n and 1<=int(n[1])<=65535:pub.add((p[1],int(n[1])))
    for l in filt:
        if l.startswith('-A IPTM-DKR-IN ') and '--ctorigdstport ' in l:
            dnat+=1
            # Only exact generated LAN tuple, not wg or other interfaces.
            # iptables-save often prints NEW,DNAT as a single match. Two
            # --ctstate matches are represented as separate tokens below.
            norm=l.replace(' -m conntrack --ctstate DNAT','').replace('--ctstate NEW,DNAT','--ctstate NEW').replace('--ctstate DNAT,NEW','--ctstate NEW')
            # NEW,DNAT is an OR, not an AND: don't treat that as known grant.
            if '--ctstate NEW,DNAT' in l or '--ctstate DNAT,NEW' in l or ' --ctstate DNAT' not in l:continue
            m=ordered_rule(norm,('-i','-s','-p','--ctstate','--ctdir','--ctorigdst','--ctorigdstport','-j'))
            if m and m[2] in ('tcp','udp') and m[3:5]==['NEW','ORIGINAL'] and m[7]=='RETURN':
                try:
                    dest=ipaddress.IPv4Network(m[5]);src=ipaddress.IPv4Network(m[1]);lo,_,hi=m[6].partition(':');lo=int(lo);hi=int(hi or lo)
                    if (m[0],str(src)) in scopes and dest.prefixlen==32 and dest.subnet_of(src) and 1<=lo<=hi<=65535:lan.append((m[2],lo,hi))
                except ValueError:pass
    missing=sorted([list(x) for x in pub if not any(x[0]==p and lo<=x[1]<=hi for p,lo,hi in lan)]) if scopes else []
    inputs=[l for l in filt if l.startswith('-A INPUT ')]
    conflict=False
    for i,l in enumerate(inputs):
        m=re.fullmatch(r'-A INPUT -m mac --mac-source [0-9a-fA-F:]{17} -j (IPTM46-I-[a-f0-9]+)',l)
        if not m:continue
        body=[x for x in filt if x.startswith('-A '+m[1]+' ')]
        if not body:continue
        # First rule matching UDP must be the known isolation DROP. TCP-only
        # rules before it cannot match. Unknown predicates => no conclusion.
        for rule in body:
            if ' -p tcp ' in rule:continue
            d=ordered_rule(rule,('--ctdir','-p','--dports','-j'))
            if d and d[:2]==['ORIGINAL','udp'] and d[3]=='DROP' and re.fullmatch(r'![0-9]+(?::[0-9]+)?(?:,[0-9]+(?::[0-9]+)?)*',d[2]):
                allowed=set()
                for token in d[2][1:].split(','):
                    lo,_,hi=token.partition(':');allowed.update(p for p in (1900,3702,5353,5683,62090,62097) if int(lo)<=p<=int(hi or lo))
                for later in inputs[i+1:]:
                    q=re.search(r' --dport (1900|3702|5353|5683|62090:62097)(?: |$)',later)
                    if q and ' -p udp ' in later and ' -j ACCEPT' in later and int(q[1].split(':')[0]) not in allowed:conflict=True
            break
    return {'rules':len(tagged),'duplicates':len(tagged)-len(set(tagged)),'dnat_permissions':dnat,
            'published_ports':sorted([list(x) for x in pub])[:64],'published_without_visible_lan_permission':missing[:64],
            'lan_scope_known':bool(scopes),'iot_discovery_conflict_possible':conflict,
            'docker_runtime_hook_visible':any(l.startswith('-A FORWARD ') and '-j DOCKER-USER' in l for l in filt)}


# Read-only, conservative replay of the three generated peer guard chains.
# Unknown predicates are never interpreted as an authorization. This is not a
# whole-firewall simulator (NAT, IPSet, Docker, conntrack history are external).
PEER_GUARDS=('IPTM-WGP-IN','IPTM-WGP-FW','IPTM-WGP-TO')

def guard_snapshot(raw):
    chains={k:[] for k in PEER_GUARDS};terminal={};canonical=[];table='';declared=set();complete=False;oversize=False
    for line in raw.splitlines():
        if line.startswith('*'):table=line[1:];canonical.append(line);continue
        if line=='COMMIT':
            if table=='filter':complete=True
            canonical.append(line);table='';continue
        if line.startswith(':'):
            fields=line.split()
            if len(fields)>=2:
                canonical.append(' '.join(fields[:2]))
                if table=='filter':
                    declared.add(fields[0][1:])
            continue
        m=re.fullmatch(r'(?:\[(\d+):(\d+)\]\s+)?(-A (\S+) .+)',line)
        if not m:continue
        rule=m[3];canonical.append(rule)
        if table=='filter' and m[4] in chains:
            chains[m[4]].append(rule)
            if len(chains[m[4]])>1024:chains[m[4]].pop();oversize=True;continue
            if rule=='-A '+m[4]+' -j DROP' and m[1] is not None:terminal[m[4]]=int(m[1])
    # The generated terminal DROP must be the last rule, not just any DROP.
    for k in list(terminal):
        if chains[k][-1]!='-A '+k+' -j DROP' or chains[k].count('-A '+k+' -j DROP')!=1:terminal.pop(k)
    return {'digest':hashlib.sha256('\n'.join(canonical).encode()).hexdigest(),'chains':chains,'terminal':terminal,'complete':complete and not oversize and all(k in declared for k in PEER_GUARDS)}


def _unsigned_operand(text, maximum):
    if type(text) is not str or len(text)>12 or not re.fullmatch(r'(?:0[xX][0-9a-fA-F]+|[0-9]+)',text):raise ValueError('operand')
    value=int(text,16 if text.lower().startswith('0x') else 10)
    if not 0<=value<=maximum:raise ValueError('operand')
    return value


def _masked_operand(text,maximum):
    value,sep,mask=text.partition('/')
    return _unsigned_operand(value,maximum),_unsigned_operand(mask,maximum) if sep else maximum


def guard_match(rule,packet):
    try:words=shlex.split(rule)[2:]
    except ValueError:return None,''
    # Model a hypothetical NEW IPv4 TCP/UDP packet; no SYN flag, MAC,
    # ct original tuple or packet history is assumed from a log line.
    unknown=False;negative=False;failed=False;target='';i=0;set_module=False;set_predicate=False;addrtype_module=False;addrtype_predicate=False;mac_module=False;mac_predicate=False;mark_module=False;mark_predicate=False;dscp_module=False;dscp_predicate=False;tos_module=False;tos_predicate=False
    while i<len(words):
        opt=words[i];i+=1
        if opt=='!':
            if negative:return None,''
            negative=True;continue
        if opt=='--syn':unknown=True;negative=False;continue
        if i>=len(words):return None,''
        val=words[i];i+=1;match=None
        try:
            if opt=='-j':
                if negative or target:return None,''
                target=val;negative=False;continue
            if opt=='-m':
                if negative:return None,''
                if val=='set':set_module=True
                elif val=='addrtype':addrtype_module=True
                elif val=='mac':mac_module=True
                elif val=='mark':mark_module=True
                elif val=='dscp':dscp_module=True
                elif val=='tos':tos_module=True
                elif val=='conntrack' and packet.get('before_conntrack'):unknown=True
                elif val not in ('conntrack','multiport','tcp','udp','comment','addrtype'):unknown=True
                continue
            if opt in ('--reject-with','--comment'):
                if negative:return None,''
                continue
            if opt in ('-s','-d'):
                address=ipaddress.ip_address(packet['src' if opt=='-s' else 'dst']);network=ipaddress.ip_network(val,strict=False)
                if address.version==network.version:match=address in network
            elif opt in ('-i','-o'):
                actual=packet['in' if opt=='-i' else 'out']
                if isinstance(actual,str):match=actual.startswith(val[:-1]) if val.endswith('+') else actual==val
            elif opt=='-p':
                protocol={'6':'tcp','17':'udp','0':'all','58':'ipv6-icmp','icmpv6':'ipv6-icmp'}.get(val,val)
                if protocol in ('all','tcp','udp','icmp','igmp','ipv6-icmp'):
                    match=protocol in ('all',packet['proto'])
                    if match==negative:return False,target
            elif opt=='--mark':
                mark_predicate=True;value,mask=_masked_operand(val,0xffffffff)
                if type(packet.get('mark')) is int:match=(packet['mark'] & mask)==value
            elif opt=='--dscp':
                dscp_predicate=True;value=_unsigned_operand(val,63)
                if type(packet.get('tos')) is int:match=packet['tos']>>2==value
            elif opt=='--tos':
                tos_predicate=True;value,mask=_masked_operand(val,255)
                if type(packet.get('tos')) is int:match=(packet['tos'] & mask)==value
            elif opt=='--ctstate':
                states=val.split(',')
                if packet.get('before_conntrack'):pass
                elif set(states)<= {'NEW','ESTABLISHED','RELATED','INVALID','UNTRACKED','DNAT','SNAT'}:
                    state=packet.get('ct_state','NEW')
                    if state in states:match=True
                    else:
                        flags=[packet.get(name.lower()) for name in ('DNAT','SNAT') if name in states]
                        match=True if any(x is True for x in flags) else None if any(type(x) is not bool for x in flags) else False
            elif opt in ('--dport','--dports','--sport','--sports','--ctorigdstport'):
                field='sport' if opt in ('--sport','--sports') else 'original_port' if opt=='--ctorigdstport' else 'port'
                if type(packet.get(field))!=int or (opt=='--ctorigdstport' and packet.get('before_conntrack')):raise ValueError()
                ranges=[]
                for tok in val.split(','):
                    lo,sep,hi=tok.partition(':');a=int(lo);b=int(hi) if sep else a
                    if not 0<=a<=b<=65535:raise ValueError()
                    ranges.append((a,b))
                match=any(a<=packet[field]<=b for a,b in ranges)
            elif opt=='--ctorigdst' and not packet.get('before_conntrack') and packet.get('original_dst'):
                address=ipaddress.ip_address(packet['original_dst']);network=ipaddress.ip_network(val,strict=False)
                if address.version==network.version:match=address in network
            elif opt=='--dst-type':
                addrtype_predicate=True
                if val=='LOCAL' and packet['dst'] in packet.get('local_ips',[]):match=True
            elif opt=='--mac-source':
                mac_predicate=True
                if packet.get('mac_absent') is True:
                    # xt_mac returns false before inversion for non-Ethernet ingress.
                    failed=True;negative=False;continue
                if isinstance(packet.get('mac'),str) and re.fullmatch(r'(?:[a-fA-F0-9]{2}:){5}[a-fA-F0-9]{2}',val):match=packet['mac'].lower()==val.lower()
            elif opt=='--match-set':
                if i>=len(words) or words[i].startswith('-'):return None,''
                direction=words[i];i+=1;set_predicate=True
                if direction in ('src','dst'):
                    evidence=packet.get('set_evidence',{}).get(val+'|'+packet.get(direction,''))
                    if type(evidence)==bool:match=evidence
                # Other dimensions, types, extensions and missing results remain unknown.
            elif opt=='--ctdir' and not packet.get('before_conntrack') and packet.get('direction') in ('ORIGINAL','REPLY') and val in ('ORIGINAL','REPLY'):match=val==packet['direction']
            elif opt in ('--ctdir','--ctorigdst','--ctorigdstport','--mac-source','--limit','--limit-burst','--log-prefix','--log-level','--sport','--sports'):unknown=True
            else:return None,''
        except (ValueError,TypeError,KeyError):unknown=True;match=None
        if match is None:unknown=True
        elif match==negative:failed=True
        negative=False
    if (negative or not target or set_module!=set_predicate or addrtype_module!=addrtype_predicate or mac_module!=mac_predicate
            or mark_module!=mark_predicate or dscp_module!=dscp_predicate or tos_module!=tos_predicate):return None,target
    return (False if failed else None if unknown else True),target


def replay_guard(snapshot,packet):
    chain=packet['chain'];rules=snapshot['chains'].get(chain,[])
    if not snapshot['complete'] or not rules:return {'verdict':'unknown','reason':'snapshot incompleto'}
    for n,rule in enumerate(rules,1):
        matched,target=guard_match(rule,packet)
        # LOG is nonterminal; unknown rate limits cannot change its verdict.
        if target=='LOG' or matched is False:continue
        if matched is None or target not in ('RETURN','DROP','REJECT','ACCEPT'):
            return {'verdict':'unknown','rule':n,'reason':'predicato o salto non modellato'}
        return {'verdict':target.lower(),'rule':n,'reason':'corrispondenza nella sola guardia'}
    return {'verdict':'return','reason':'fine catena utente'}


# Conservative IPv4 filter-table traversal, not a network reachability proof.
# Log tuples are already at their observed hook; no NAT reconstruction.
FILTER_ROOTS=('INPUT','FORWARD','OUTPUT')

def table_snapshot(raw,table,roots):
    chains={};policies={};inside=False;complete=False;bad=False;count=0
    if not isinstance(raw,str) or len(raw)>524288:return {'complete':False,'chains':{},'policies':{}}
    for line in raw.splitlines():
        if line.startswith('*'):
            if inside:bad=True
            inside=line=='*'+table
            if inside and (complete or chains):bad=True
            continue
        if not inside:continue
        if line=='COMMIT':complete=True;inside=False;continue
        if not line or line.startswith('#'):continue
        d=re.fullmatch(r':([A-Za-z0-9_.:+-]{1,64}) (ACCEPT|DROP|-) \[\d+:\d+\]',line)
        if d:
            name,policy=d.groups()
            if name in chains or len(chains)>=256:bad=True;break
            chains[name]=[];policies[name]=policy;continue
        a=re.fullmatch(r'(?:\[\d+:\d+\]\s+)?(-A (\S+) .+)',line)
        if a and a[2] in chains and count<4096 and len(a[1])<=4096:
            chains[a[2]].append(a[1]);count+=1
        else:bad=True;break
    complete=complete and not bad and not inside and all(policies.get(k) in ('ACCEPT','DROP') for k in roots) and all(v=='-' for k,v in policies.items() if k not in roots)
    return {'complete':complete,'chains':chains,'policies':policies}


def filter_snapshot(raw):return table_snapshot(raw,'filter',FILTER_ROOTS)

def replay_filter(snapshot,packet):
    root=packet.get('chain');trace=[];steps=0
    def result(verdict,chain='',rule=0,reason=''):
        return {'verdict':verdict,'at_chain':chain,'rule':rule,'reason':reason,'path':trace[-12:]}
    if not snapshot.get('complete') or root not in FILTER_ROOTS:return result('unknown',reason='fotografia filter incompleta')
    try:
        if ipaddress.ip_address(packet['src']).version!=ipaddress.ip_address(packet['dst']).version:raise ValueError()
        if packet['proto'] not in ('tcp','udp') or type(packet['port'])!=int or not 1<=packet['port']<=65535:raise ValueError()
        if not all(re.fullmatch(r'[A-Za-z0-9_.:+-]{0,15}',packet[k]) for k in ('in','out')):raise ValueError()
        if (root=='INPUT' and (not packet['in'] or packet['out'])) or (root=='OUTPUT' and (packet['in'] or not packet['out'])) or (root=='FORWARD' and (not packet['in'] or not packet['out'])):raise ValueError()
    except (ValueError,TypeError,KeyError):return result('unknown',reason='tupla non valida')
    packet=dict(packet);packet.setdefault('direction','ORIGINAL')
    def walk(chain,stack):
        nonlocal steps
        if chain in stack or len(stack)>=16:return result('unknown',chain,reason='salto ricorsivo o profondità massima')
        for n,rule in enumerate(snapshot['chains'][chain],1):
            steps+=1
            if steps>4096:return result('unknown',chain,n,'limite di valutazione')
            matched,target=guard_match(rule,packet)
            if matched is False or target=='LOG':continue
            if matched is None:
                reason='predicato non verificabile (stato, MAC, IPSet, flag o estensione)'
                if '--match-set' in rule:reason='appartenenza IPSet non acquisita'
                return result('unknown',chain,n,reason)
            if target in ('ACCEPT','DROP','REJECT'):
                trace.append(f'{chain}:{n} {target}');return result(target.lower(),chain,n,'verdetto nella fotografia filter')
            if target=='RETURN':
                trace.append(f'{chain}:{n} RETURN');return result('return',chain,n,'ritorno alla catena chiamante')
            if target in snapshot['chains'] and snapshot['policies'][target]=='-':
                trace.append(f'{chain}:{n} → {target}');child=walk(target,stack+(chain,))
                if child['verdict']!='return':return child
                continue
            return result('unknown',chain,n,'target o salto non supportato')
        return result('return',chain,reason='fine catena')
    verdict=walk(root,())
    if verdict['verdict']=='return':
        trace.append(root+' policy '+snapshot['policies'][root]);return result(snapshot['policies'][root].lower(),root,reason='policy predefinita della catena base')
    return verdict


NAT_ROOTS=('PREROUTING','INPUT','OUTPUT','POSTROUTING')


def replay_nat(snapshot,packet,hook):
    trace=[];steps=0
    def result(verdict,reason,**kw):return dict(verdict=verdict,reason=reason,path=trace[-12:],**kw)
    if not snapshot.get('complete') or hook not in NAT_ROOTS:return result('unknown','fotografia nat incompleta')
    def walk(chain,stack):
        nonlocal steps
        if chain in stack or len(stack)>=16:return result('unknown','salto ricorsivo NAT')
        for n,rule in enumerate(snapshot['chains'][chain],1):
            steps+=1
            if steps>4096:return result('unknown','limite NAT')
            try:
                words=shlex.split(rule);to=None;toopt=None
                for option in ('--to-destination','--to-source'):
                    if option in words:
                        if toopt or words.count(option)!=1 or words.index(option)==len(words)-1:raise ValueError()
                        i=words.index(option);toopt=option;to=words[i+1];del words[i:i+2]
                matched,target=guard_match(shlex.join(words),packet)
            except (ValueError,TypeError):return result('unknown','regola NAT non supportata')
            if matched is False or target=='LOG':continue
            if matched is None:return result('unknown','predicato NAT non verificabile: '+chain+':'+str(n))
            trace.append(chain+':'+str(n)+' '+target)
            if target in ('DNAT','SNAT'):
                if toopt!=('--to-destination' if target=='DNAT' else '--to-source'):return result('unknown','traduzione non valida')
                try:
                    family=ipaddress.ip_address(packet['dst']).version
                    if family==6:
                        # ip6tables-save uses [IPv6]:port when a port is present.
                        if to.startswith('['):
                            match=re.fullmatch(r'\[([0-9a-fA-F:.]+)\]:(\d{1,5})',to)
                            if not match:raise ValueError('translation')
                            address,port=match.groups();sep=':'
                        else:address,sep,port=to,'',''
                        if '%' in address:raise ValueError('scope')
                        address=str(ipaddress.IPv6Address(address))
                    else:
                        address,sep,port=to.partition(':');address=str(ipaddress.IPv4Address(address))
                    port=int(port) if sep else (packet['port'] if target=='DNAT' else packet.get('sport'))
                    if port is not None and not 1<=port<=65535:raise ValueError()
                except (ValueError,TypeError):return result('unknown','intervallo o traduzione NAT non supportata')
                return result(target.lower(),'traduzione ipotetica nella fotografia nat',address=address,port=port)
            if target=='MASQUERADE' and toopt is None:return result('masquerade','indirizzo effettivo dipende dall’interfaccia di uscita')
            if toopt:return result('unknown','opzione di traduzione inattesa')
            if target=='ACCEPT':return result('unchanged','terminazione nat senza traduzione')
            if target=='RETURN':return result('return','ritorno NAT')
            if target in snapshot['chains'] and snapshot['policies'][target]=='-':
                child=walk(target,stack+(chain,))
                if child['verdict']!='return':return child
                continue
            return result('unknown','target NAT non supportato: '+target)
        return result('return','fine catena NAT')
    out=walk(hook,())
    if out['verdict']=='return':return result('unchanged','fine catena base NAT') if snapshot['policies'][hook]=='ACCEPT' else result('unknown','policy NAT non supportata')
    return out


_METADATA_ROOTS={'raw':('PREROUTING','OUTPUT'),
                 'mangle':('PREROUTING','INPUT','FORWARD','OUTPUT','POSTROUTING')}


def replay_metadata(raw, table, hook, packet, snapshots):
    """Replay a bounded subset of IPv4 raw/mangle for one hypothetical NEW flow.

    No rule execution, no real conntrack lookup. Only stateless, numeric
    MARK/TOS/DSCP mutations, terminal verdicts and ordinary user-chain calls.
    Missing tables mean no rules *in this snapshot*, not proof of kernel state.
    """
    def result(status,reason):
        return {'status':status,'reason':reason,'mark':packet['mark'],'tos':packet['tos']}
    if table not in snapshots:
        snapshots[table]=(table_snapshot(raw,table,_METADATA_ROOTS[table])
                          if any(line=='*'+table for line in raw.splitlines()) else None)
    snap=snapshots[table]
    if snap is None:return result('known','Tabella assente nella fotografia: nessuna trasformazione modellata')
    if not snap['complete']:return result('unknown','Fotografia '+table+' incompleta')
    steps=0
    def walk(chain,stack):
        nonlocal steps
        if chain in stack or len(stack)>=16:return 'unknown','Salto ricorsivo o profondità massima '+table
        for number,rule in enumerate(snap['chains'][chain],1):
            steps+=1
            if steps>4096:return 'unknown','Limite valutazione '+table
            where=table+'/'+chain+':'+str(number)
            try:
                words=shlex.split(rule);mutation=None
                # Only a single trailing supported operand after the target.
                if len(words)>=6 and words[-4]=='-j' and words[-3] in ('MARK','TOS','DSCP'):
                    target,option,operand=words[-3:];mutation=(target,option,operand);words=words[:-2]
                matched,target=guard_match(shlex.join(words),packet)
            except (ValueError,TypeError):return 'unknown','Regola non interpretabile '+where
            if matched is False or target=='LOG':continue
            if matched is None:return 'unknown','Predicato non modellato '+where
            if target=='ACCEPT':return 'known','Terminazione '+table
            if target=='DROP':return 'blocked','DROP in '+where
            if target=='RETURN':return 'return','Ritorno '+where
            if target in snap['chains'] and snap['policies'][target]=='-':
                state,why=walk(target,stack+(chain,))
                if state!='return':return state,why
                continue
            if table=='mangle' and mutation is not None and mutation[0]==target:
                try:
                    _,option,operand=mutation
                    if target=='MARK' and option in ('--set-xmark','--set-mark'):
                        value,mask=_masked_operand(operand,0xffffffff)
                        cleared=packet['mark'] & (0xffffffff ^ mask)
                        packet['mark']=(cleared ^ value) if option=='--set-xmark' else (cleared | value)
                    elif target=='TOS' and option=='--set-tos':
                        value,mask=_masked_operand(operand,255)
                        packet['tos']=(packet['tos'] & (255 ^ mask)) ^ value
                    elif target=='DSCP' and option=='--set-dscp':
                        packet['tos']=(packet['tos'] & 3) | (_unsigned_operand(operand,63)<<2)
                    else:raise ValueError('unsupported')
                except ValueError:return 'unknown','Trasformazione non modellata '+where
                continue
            return 'unknown','Target non modellato '+where+': '+target
        return 'return','Fine catena '+table
    state,why=walk(hook,())
    if state=='return':
        state='known' if snap['policies'][hook]=='ACCEPT' else 'blocked';why='Policy '+table+'/'+hook
    return result(state,why)


def simulate_path(raw,packet,evidence,local_ips,nonether=()):
    return _simulate_path(raw,packet,evidence,local_ips,nonether,{})


def prepare_simulation(raw):
    """Return a batch-local simulator; cache parsed tables, never verdicts.

    Use sequentially for this immutable ruleset only. Packet, topology and
    IPSet evidence remain explicit arguments evaluated on every call.
    No global cache, privileged operation or persistent state.
    """
    snapshots={}
    def run(packet,evidence,local_ips,nonether=()):
        return _simulate_path(raw,packet,evidence,local_ips,nonether,snapshots)
    return run


def _simulate_path(raw,packet,evidence,local_ips,nonether,snapshots):
    # NEW only. The operator supplies *post-DNAT* filter hook and interfaces.
    # Ingress raw/mangle metadata is partial; no routing, IPS, bridge or connection history is inferred here.
    root=packet['chain'];p=dict(packet,direction='ORIGINAL',set_evidence=evidence,local_ips=local_ips,original_dst=packet['dst'],original_port=packet['port'],mac_absent=packet['in'] in nonether)
    family=ipaddress.ip_address(packet['dst']).version
    if family==6:
        if 'filter' not in snapshots:snapshots['filter']=filter_snapshot(raw)
        if not snapshots['filter']['complete']:
            return {'pre':{'verdict':'unknown','reason':'Fotografia filter IPv6 assente o incompleta'},'filter':{'verdict':'unknown'},'post':{'verdict':'unknown'},'translated_dst':p['dst'],'translated_port':p['port']}
    if 'nat' not in snapshots:snapshots['nat']=table_snapshot(raw,'nat',NAT_ROOTS)
    n=snapshots['nat']
    # IPv6 ip6tables-save commonly has no NAT table. A complete filter
    # snapshot without a NAT table models no translation in that snapshot.
    if family==6 and 'nat_absent' not in snapshots:
        snapshots['nat_absent']=not any(line=='*nat' for line in raw.splitlines())
    def nat_at(q,hook):
        if family==6 and snapshots.get('nat_absent'):
            return {'verdict':'unchanged','reason':'Tabella NAT IPv6 assente nella fotografia','path':[]}
        return replay_nat(n,q,hook)
    if p['mac_absent'] and p.get('mac'):return {'pre':{'verdict':'unknown','reason':'MAC dichiarato su ingresso WireGuard L3'},'filter':{'verdict':'unknown'},'post':{'verdict':'unknown'},'translated_dst':p['dst'],'translated_port':p['port']}
    metadata={};routing_input=None
    before=dict(p,**{'out':''}) if root!='OUTPUT' else dict(p,**{'out':None})
    if root=='OUTPUT':
        # Socket UID, initial packet marks and the pre-DNAT egress are not
        # known for locally generated traffic. Only an empty, accepting
        # raw/mangle OUTPUT hook can safely be skipped. Nontrivial hooks stay
        # UNKNOWN rather than reporting a downstream FILTER verdict.
        for table in ('raw','mangle'):
            if table not in snapshots:
                snapshots[table]=(table_snapshot(raw,table,_METADATA_ROOTS[table])
                                  if any(line=='*'+table for line in raw.splitlines()) else None)
            snap=snapshots[table]
            if snap is not None and (not snap['complete'] or snap['policies'].get('OUTPUT')!='ACCEPT' or snap['chains'].get('OUTPUT')):
                why='OUTPUT locale: '+table+' non modellabile senza contesto socket e percorso iniziale'
                return {'pre':{'verdict':'unknown','reason':why},'filter':{'verdict':'unknown','reason':why},'post':{'verdict':'unknown'},'translated_dst':p['dst'],'translated_port':p['port'],'metadata':{table:{'status':'unknown','reason':why}}}
    else:
        # Hypothetical ingress mark/TOS initially zero; no historical conntrack.
        before.update(mark=0,tos=0,before_conntrack=True)
        metadata['raw']=replay_metadata(raw,'raw','PREROUTING',before,snapshots)
        before.pop('before_conntrack',None)
        if metadata['raw']['status']=='known':
            metadata['mangle_pre']=replay_metadata(raw,'mangle','PREROUTING',before,snapshots)
        if metadata['raw']['status']!='known' or metadata.get('mangle_pre',{}).get('status')!='known':
            why=next(v['reason'] for v in metadata.values() if v['status']!='known')
            return {'pre':{'verdict':'unknown','reason':why},'filter':{'verdict':'unknown','reason':'Stadio precedente non determinabile'},'post':{'verdict':'unknown'},'translated_dst':p['dst'],'translated_port':p['port'],'metadata':metadata}
        p.update(mark=before['mark'],tos=before['tos'])
        routing_input={'mark':p['mark'],'tos':p['tos']}
    pre=nat_at(before,'OUTPUT' if root=='OUTPUT' else 'PREROUTING')
    result={'pre':pre,'filter':{'verdict':'unknown','reason':'NAT precedente non determinabile'},'post':{'verdict':'unknown','reason':'filter non determinabile'},'translated_dst':p['dst'],'translated_port':p['port'],'metadata':metadata}
    if routing_input is not None:result['routing_input']=routing_input
    if pre['verdict'] not in ('unchanged','dnat'):return result
    p['dnat']=pre['verdict']=='dnat'
    if p['dnat']:p['dst']=pre['address'];p['port']=pre['port']
    result.update(translated_dst=p['dst'],translated_port=p['port'])
    # Explicit hook may conflict with a known local address after translation.
    if root=='FORWARD' and p['dst'] in local_ips or root=='INPUT' and local_ips and p['dst'] not in local_ips:
        result['filter']['reason']='hook dichiarato non coerente con indirizzi locali conosciuti';return result
    if root!='OUTPUT':
        metadata['mangle_filter']=replay_metadata(raw,'mangle',root,p,snapshots)
        if metadata['mangle_filter']['status']!='known':
            result['filter']['reason']=metadata['mangle_filter']['reason'];return result
    if 'filter' not in snapshots:snapshots['filter']=filter_snapshot(raw)
    result['filter']=replay_filter(snapshots['filter'],p)
    if result['filter']['verdict']=='accept' and root in ('OUTPUT','FORWARD'):
        outgoing=dict(p,**{'in':''})
        if root=='FORWARD':
            metadata['mangle_post']=replay_metadata(raw,'mangle','POSTROUTING',outgoing,snapshots)
            if metadata['mangle_post']['status']!='known':
                result['post']['reason']=metadata['mangle_post']['reason'];return result
        else:
            snap=snapshots.get('mangle')
            if snap is not None and (not snap['complete'] or snap['policies'].get('POSTROUTING')!='ACCEPT' or snap['chains'].get('POSTROUTING')):
                why='OUTPUT locale: mangle POSTROUTING non modellabile senza contesto socket'
                metadata['mangle_post']={'status':'unknown','reason':why}
                result['post']['reason']=why;return result
        result['post']=nat_at(outgoing,'POSTROUTING')
    elif root=='INPUT':result['post']={'verdict':'not-applicable','reason':'destinazione locale'}
    return result


def simulation_packet(d):
    required={'chain','src','dst','proto','port','sport','in','out','confirm'}
    if not required<=set(d) or set(d)-required-{'mac'} or d['confirm'] is not True:raise ValueError('Conferma e tupla completa richieste')
    if d['chain'] not in FILTER_ROOTS or d['proto'] not in ('tcp','udp'):raise ValueError('Hook o protocollo non valido')
    addresses={}
    for key in ('src','dst'):
        if type(d[key]) is not str or len(d[key])>45 or '%' in d[key]:raise ValueError('Indirizzo IP non valido')
        addresses[key]=ipaddress.ip_address(d[key])
    if addresses['src'].version!=addresses['dst'].version:raise ValueError('Famiglie IP differenti')
    if type(d['port'])!=int or not 1<=d['port']<=65535 or (d['sport'] is not None and (type(d['sport'])!=int or not 1<=d['sport']<=65535)):raise ValueError('Porta non valida')
    if not all(isinstance(d[k],str) and re.fullmatch(r'[A-Za-z0-9_.:-]{0,15}',d[k]) for k in ('in','out')):raise ValueError('Interfaccia non valida')
    if (d['chain']=='INPUT' and (not d['in'] or d['out'])) or (d['chain']=='OUTPUT' and (d['in'] or not d['out'])) or (d['chain']=='FORWARD' and (not d['in'] or not d['out'])):raise ValueError('Interfacce incoerenti con hook dichiarato')
    if 'mac' in d and (not isinstance(d['mac'],str) or (d['mac'] and not re.fullmatch(r'(?:[a-fA-F0-9]{2}:){5}[a-fA-F0-9]{2}',d['mac']))):raise ValueError('MAC non valido')
    return {k:(str(addresses[k]) if k in addresses else v) for k,v in d.items() if k!='confirm' and not (k=='mac' and not v)}


def current_local_ips():
    st,raw=bounded_output(['/usr/sbin/ip','-j','-4','addr','show'],131072,2)
    if st!='ok':return []
    try:
        rows=strict_json_loads(raw);return sorted({str(ipaddress.IPv4Address(a['local'])) for row in rows for a in row.get('addr_info',[]) if a.get('family')=='inet'})[:128]
    except (ValueError,TypeError,KeyError,AttributeError):return []


def current_local_ips6():
    st,raw=bounded_output(['/usr/sbin/ip','-j','-6','addr','show'],131072,2)
    if st!='ok':return []
    try:
        rows=strict_json_loads(raw);return sorted({str(ipaddress.IPv6Address(a['local'])) for row in rows for a in row.get('addr_info',[]) if a.get('family')=='inet6' and '%' not in a['local']})[:128]
    except (ValueError,TypeError,KeyError,AttributeError):return []


def current_nonether():
    st,raw=bounded_output(['/usr/sbin/ip','-j','-d','link','show'],131072,2)
    if st!='ok':return []
    try:
        rows=strict_json_loads(raw)
        return sorted({row['ifname'] for row in rows if row.get('link_type')=='none' and row.get('linkinfo',{}).get('info_kind')=='wireguard' and re.fullmatch(r'[A-Za-z0-9_.:-]{1,15}',row['ifname'])})[:32]
    except (ValueError,TypeError,KeyError,AttributeError):return []


def routing_hypothesis(packet, preview, *, runner=None):
    """One read-only kernel RPDB lookup, conditional on explicit NEW tuple.

    This is not a network probe or proof of policy equivalence. The running
    routing tables are used for both live and draft. Packet metadata is the
    bounded hypothetical raw/mangle replay; VRFs, real initial metadata,
    conntrack and actual traffic are not reconstructed. Ingress only:
    local OUTPUT can depend on the originating process UID/socket.
    """
    unknown=lambda reason: {'status':'unknown','reason':reason}
    if packet['chain']=='OUTPUT':return unknown('Routing OUTPUT dipendente dal processo: non valutato')
    if packet['sport'] is None:return unknown('Porta sorgente necessaria per lookup RPDB completo della tupla')
    if not isinstance(preview,dict) or not isinstance(preview.get('pre'),dict) or preview['pre'].get('verdict') not in ('unchanged','dnat'):
        return unknown('Destinazione dopo NAT non determinabile')
    try:
        family=ipaddress.ip_address(packet['dst']).version
        translated=ipaddress.ip_address(preview['translated_dst'])
        if translated.version!=family or '%' in str(translated):raise ValueError('family')
        dst=str(translated)
        port=preview['translated_port']
        if type(port) is not int or not 1<=port<=65535:raise ValueError('port')
        context=preview.get('routing_input')
        if type(context) is not dict or set(context)!={'mark','tos'}:return unknown('Mark/TOS prima del routing non determinabili')
        mark,tos=context['mark'],context['tos']
        if type(mark) is not int or not 0<=mark<=0xffffffff or type(tos) is not int or not 0<=tos<=255:raise ValueError('metadata')
        # Validate all command arguments again at the privileged boundary.
        validated=simulation_packet(dict(packet,confirm=True))
        args=['/usr/sbin/ip','-j','-'+str(family),'route','get',dst,'from',validated['src'],
              'iif',validated['in'],'ipproto',validated['proto'],'sport',str(validated['sport']),
              'dport',str(port),'mark',str(mark),'tos',hex(tos) if tos else '0']
        status,raw=(runner or bounded_output)(args,16384,1.5)
        if status!='ok':return unknown('Lookup del kernel indisponibile o non riuscito')
        rows=strict_json_loads(raw)
        if type(rows) is not list or len(rows)!=1 or type(rows[0]) is not dict:raise ValueError('route')
        row=rows[0];kind=row.get('type','unicast');dev=row.get('dev')
        if type(row.get('dst')) is not str or str(ipaddress.ip_address(row['dst']))!=dst or type(dev) is not str or not re.fullmatch(r'[A-Za-z0-9_.:-]{1,15}',dev):raise ValueError('route')
        if kind not in ('local','unicast') or any(k in row for k in ('multipath','nexthops','encap','nhid','vrf')):return unknown('Tipo o percorso routing non modellato')
        chain='INPUT' if kind=='local' else 'FORWARD'
        out='' if chain=='INPUT' else dev
        return {'status':'sampled','chain':chain,'out':out,'device':dev,
                'family':family,'mark':mark,'tos':tos,'reason':f'Lookup kernel attuale: mark={mark}, TOS={tos}; ingresso iniziale 0/0, raw/mangle parziale, VRF e conntrack non simulati'}
    except (ValueError,TypeError,KeyError,OSError):
        return unknown('Risposta routing non interpretabile')


def route_hypotheses(packet, result, *, runner=None):
    # At most two queries; identical translated tuples reuse the first lookup
    # within this one manual request, never across requests or boots.
    routes={};seen={}
    for side in ('live','draft'):
        sample=result.get(side)
        if sample is None:continue
        pre=sample.get('pre',{}) if isinstance(sample,dict) else {}
        context=sample.get('routing_input') if isinstance(sample,dict) else None
        key=(pre.get('verdict'),sample.get('translated_dst'),sample.get('translated_port'),context.get('mark'),context.get('tos')) if isinstance(pre,dict) and isinstance(context,dict) else ()
        if (len(key)==5 and type(key[0]) is str and type(key[1]) is str and all(type(x) is int for x in key[2:])):
            if key not in seen:seen[key]=routing_hypothesis(packet,sample,runner=runner)
            route=dict(seen[key])
        else:route={'status':'unknown','reason':'Fotografia NAT non interpretabile'}
        if route['status']=='sampled':
            route['matches_declared']=route['chain']==packet['chain'] and route['out']==packet['out']
        routes[side]=route
    return routes


def simulation_policy_digest(raw):
    """Digest exact policy lines, ignoring save timestamps and counters only.

    Shared format with the PHP audit; never used as apply authorization.
    """
    if type(raw) is not str or len(raw.encode('utf-8'))>524288:return None
    if not filter_snapshot(raw)['complete']:return None
    lines=[]
    for line in raw.split('\n'):
        line=line.strip(' \t\r')
        if not line or line.startswith('#'):continue
        line=re.sub(r'^\[\d+:\d+\]\s+(?=-A )','',line)
        line=re.sub(r'^(:\S+ (?:ACCEPT|DROP|-)) \[\d+:\d+\]$',r'\1 [0:0]',line)
        if not (line.startswith(('*',':','-A ')) or line=='COMMIT'):return None
        lines.append(line)
    return hashlib.sha256('\n'.join(lines).encode('utf-8')).hexdigest()



# Existing, confirmed connection: reuse the observed binding in both directions.
# Neither an ASSURED entry nor a successful lookup proves actual traffic delivery.
# No conntrack mutation, fresh NAT decision, socket UID, zone, or packet-mark
# inference. Forwarded ingress only; raw/mangle remains deliberately partial.
def existing_conntrack_binding(raw, original):
    if type(raw) is not str or len(raw)>1000000:raise ValueError('Fotografia Conntrack oltre limite')
    lines=raw.splitlines()
    if len(lines)>3500:raise ValueError('Fotografia Conntrack oltre limite righe')
    wanted=(original['src'],original['dst'],original['sport'],original['port'])
    family=ipaddress.ip_address(original['src']).version
    matches=[]
    def tup(values):
        a,b,c,d=values
        if '%' in a or '%' in b:raise ValueError('scope')
        x,y=ipaddress.ip_address(a),ipaddress.ip_address(b)
        if x.version!=family or y.version!=family:raise ValueError('family')
        ports=int(c),int(d)
        if not all(1<=n<=65535 for n in ports):raise ValueError('port')
        return str(x),str(y),*ports
    for line in lines:
        if len(line)>2048:raise ValueError('Riga Conntrack oltre limite')
        head=line.split('src=',1)[0].split()
        if original['proto'] not in head:continue
        pairs=re.findall(r'\bsrc=(\S+) dst=(\S+) sport=(\d{1,5}) dport=(\d{1,5})(?:\s|$)',line)
        if not pairs:continue
        try:first=tup(pairs[0])
        except (ValueError,TypeError):continue
        if first!=wanted:continue
        # Any matching entry with missing reply, unknown zone or incomplete
        # state makes the sampled binding ambiguous, not a NEW packet.
        try:
            if len(pairs)!=2 or re.search(r'\bzone(?:-[a-z]+)?=(?!0(?:\s|$))\S+',line) or '[ASSURED]' not in line or '[UNREPLIED]' in line or (original['proto']=='tcp' and 'ESTABLISHED' not in head):raise ValueError('state')
            reply=tup(pairs[1]);matches.append({'original':dict(zip(('src','dst','sport','port'),first)), 'reply':dict(zip(('src','dst','sport','port'),reply)), 'proto':original['proto'],'family':family})
        except (ValueError,TypeError):matches.append(None)
    if len(matches)!=1 or matches[0] is None:raise ValueError('Connessione non identificabile in modo univoco nella fotografia: serve una tupla ASSURED (TCP ESTABLISHED o UDP), zona predefinita')
    return matches[0]


def existing_conntrack_packets(binding, ingress):
    if type(binding) is not dict or set(binding)!={'original','reply','proto','family'} or type(ingress) is not dict or set(ingress)!={'original','reply'} or binding['family'] not in (4,6):raise ValueError('Conntrack binding non valido')
    tuples={}
    for side in ('original','reply'):
        row=binding[side]
        if type(row) is not dict or set(row)!={'src','dst','sport','port'}:raise ValueError('Tupla Conntrack non valida')
        q=simulation_packet(dict(row,chain='INPUT',proto=binding['proto'],**{'in':ingress[side],'out':''},confirm=True))
        if q['sport'] is None or ipaddress.ip_address(q['src']).version!=binding['family']:raise ValueError('Tupla Conntrack non valida')
        tuples[side]=q
    a,b=tuples['original'],tuples['reply']
    dnat=(a['dst'],a['port'])!=(b['src'],b['sport']);snat=(a['src'],a['sport'])!=(b['dst'],b['port'])
    result={}
    for side,q,other in (('original',a,b),('reply',b,a)):
        result[side]={'pre':q,'translated_dst':other['src'],'translated_port':other['sport'],
            'post_src':other['dst'],'post_sport':other['port'],
            'ct_state':'ESTABLISHED','direction':side.upper(),'dnat':dnat,'snat':snat,
            'original_dst':a['dst'],'original_port':a['port']}
    return result


def existing_conntrack_replay(d):
    """Isolated worker for pre-routing metadata or final FILTER replay.

    Rebuild the validated packet from the binding at both stages. A kernel
    route hypothesis is accepted only for the same translated tuple and
    metadata computed in this worker; no actual packet is sent.
    """
    packets=existing_conntrack_packets(d['ct_binding'],d['ingress']);routes=d.get('ct_routes')
    result={}
    for side,raw in (('live',d['rules']),('draft',d.get('draft',''))):
        if not raw:continue
        snapshots={};result[side]={}
        for direction,spec in packets.items():
            before=spec['pre'];q=dict(before,ct_state='ESTABLISHED',direction=spec['direction'],dnat=spec['dnat'],snat=spec['snat'],original_dst=spec['original_dst'],original_port=spec['original_port'],set_evidence=d.get('evidence',{}),local_ips=d.get('local_ips',[]),mac_absent=before['in'] in d.get('nonether',[]),mark=0,tos=0,before_conntrack=True)
            row={'pre':{'verdict':'dnat' if (before['dst'],before['port'])!=(spec['translated_dst'],spec['translated_port']) else 'unchanged','reason':'Binding Conntrack osservato, non nuova regola NAT'},'translated_dst':spec['translated_dst'],'translated_port':spec['translated_port'],'post_src':spec['post_src'],'post_sport':spec['post_sport'],'filter':{'verdict':'unknown','reason':'Percorso non determinato'},'post':{'verdict':'unknown'},'metadata':{}}
            result[side][direction]=row
            row['metadata']['raw']=replay_metadata(raw,'raw','PREROUTING',q,snapshots);q.pop('before_conntrack',None)
            if row['metadata']['raw']['status']=='known':row['metadata']['mangle_pre']=replay_metadata(raw,'mangle','PREROUTING',q,snapshots)
            if row['metadata']['raw']['status']!='known' or row['metadata'].get('mangle_pre',{}).get('status')!='known':
                row['filter']['reason']='Raw/mangle precedente non determinabile';continue
            row['routing_input']={'mark':q['mark'],'tos':q['tos']}
            if routes is None:continue
            route=routes.get(side,{}).get(direction,{})
            row['route']=route
            if route.get('status')!='sampled' or route.get('chain')!='FORWARD' or route.get('family')!=d['ct_binding']['family'] or (route.get('mark'),route.get('tos'))!=(q['mark'],q['tos']) or type(route.get('out')) is not str or not re.fullmatch(r'[A-Za-z0-9_.:-]{1,15}',route['out']) or spec['translated_dst'] in q['local_ips']:
                row['filter']['reason']='Percorso non determinabile o locale: supportato solo FORWARD in entrambi i versi';continue
            q.update(chain='FORWARD',out=route['out'],dst=spec['translated_dst'],port=spec['translated_port'])
            row['metadata']['mangle_filter']=replay_metadata(raw,'mangle','FORWARD',q,snapshots)
            if row['metadata']['mangle_filter']['status']!='known':row['filter']['reason']='Mangle FORWARD non determinabile';continue
            if 'filter' not in snapshots:snapshots['filter']=filter_snapshot(raw)
            row['filter']=replay_filter(snapshots['filter'],q)
            if row['filter']['verdict']=='accept':
                outgoing=dict(q,**{'in':''});row['metadata']['mangle_post']=replay_metadata(raw,'mangle','POSTROUTING',outgoing,snapshots)
                if row['metadata']['mangle_post']['status']=='known':row['post']={'verdict':'observed-binding','reason':'Traduzione esistente (nessuna nuova valutazione NAT)'}
                else:row['post']['reason']='Mangle POSTROUTING non determinabile'
    return result


def simulate_existing_conntrack(d):
    if d.get('chain')!='CT_EXISTING' or set(d)-{'chain','src','dst','proto','port','sport','in','out','mac','reply_in','confirm'} or d.get('out')!='' or d.get('mac','')!='':raise ValueError('Modalità Conntrack: indicare solo i due ingressi e la tupla originale')
    original=simulation_packet(dict({k:v for k,v in d.items() if k!='reply_in'},chain='INPUT'))
    if original['sport'] is None or type(d.get('reply_in')) is not str or not re.fullmatch(r'[A-Za-z0-9_.:-]{1,15}',d['reply_in']):raise ValueError('Porta sorgente e ingresso di risposta obbligatori')
    family=ipaddress.ip_address(original['src']).version
    # Read-only filtered netlink dump, explicit default zone and exact original tuple.
    # No full connection table retained; all operands validated above.
    args=['/usr/sbin/conntrack','-L','-f','ipv6' if family==6 else 'ipv4','-p',original['proto'],'--orig-src',original['src'],'--orig-dst',original['dst'],'--sport',str(original['sport']),'--dport',str(original['port']),'--zone','0']
    st,ct=bounded_output(args,65536,3)
    if st!='ok':raise ValueError('Fotografia Conntrack indisponibile o troncata')
    binding=existing_conntrack_binding(ct,original);ingress={'original':original['in'],'reply':d['reply_in']};packets=existing_conntrack_packets(binding,ingress)
    st,raw=bounded_output(['/usr/sbin/ip6tables-save' if family==6 else '/usr/sbin/iptables-save','-c'],524288,5)
    if st!='ok' or not filter_snapshot(raw)['complete']:raise ValueError('Fotografia filter indisponibile o incompleta')
    draft=read_draft6() if family==6 else read_draft();ips=current_local_ips6() if family==6 else current_local_ips();nonether=current_nonether()
    if not ips or any(spec['pre']['src'] in ips for spec in packets.values()):raise ValueError('Indirizzi locali non verificabili o connessione locale: supportato solo FORWARD')
    key=lambda q:'|'.join(str(q[k]) for k in ('chain','src','dst','proto','port','in','out'))
    scenarios={}
    for spec in packets.values():
        q=spec['pre'];scenarios[key(q)]=1;scenarios[key(dict(q,dst=spec['translated_dst'],port=spec['translated_port']))]=1
    evidence=sample_ipsets(raw,scenarios,draft,family=family)
    payload={'ct_binding':binding,'ingress':ingress,'rules':raw,'draft':draft,'local_ips':ips,'nonether':nonether,'evidence':evidence}
    preview=isolated_sample(payload,timeout=8);routes={};seen={}
    for side,rows in preview.items():
        if side not in ('live','draft') or type(rows) is not dict:raise ValueError('Anteprima Conntrack non valida')
        routes[side]={}
        for direction,spec in packets.items():
            row=rows.get(direction,{})
            if row.get('translated_dst')!=spec['translated_dst'] or row.get('translated_port')!=spec['translated_port']:raise ValueError('Binding Conntrack incoerente')
            ctx=row.get('routing_input');q=spec['pre']
            if type(ctx) is not dict or any(type(ctx.get(k)) is not int for k in ('mark','tos')):route={'status':'unknown','reason':'Raw/mangle non determinabile'}
            else:
                k=(direction,ctx['mark'],ctx['tos'])
                if k not in seen:seen[k]=routing_hypothesis(q,row)
                route=dict(seen[k])
                if route.get('status')=='sampled':route['reason']='Lookup corrente con binding Conntrack osservato e mark/TOS iniziali ipotetici 0/0; non è il percorso storico'
            routes[side][direction]=route
    result=isolated_sample(dict(payload,ct_routes=routes),timeout=8)
    for side,rows in result.items():
        if side not in ('live','draft') or type(rows) is not dict or set(rows)!={'original','reply'}:raise ValueError('Risultato Conntrack non valido')
        if any(rows[k].get('route',{}).get('chain')!='FORWARD' for k in ('original','reply')):
            for row in rows.values():
                row['filter']={'verdict':'unknown','reason':'Coppia FORWARD non verificabile in entrambi i versi'};row['post']={'verdict':'unknown'}
    try:boot=advisor_boot_id()
    except (OSError,ValueError):boot=None
    # Persist only the explicitly selected binding and advisory result, not
    # the complete conntrack dump or any authorization. Never reuse after boot.
    asave('simulation.json',{'mode':'ct-existing-forward','binding':binding,'ingress':ingress,'stateful':result,'updated':int(time.time()),'policy_identity':{'schema':1,'family':family,'live':simulation_policy_digest(raw),'draft':simulation_policy_digest(draft) if draft else None,'boot':boot}})
    return {'ok':True}


def simulate_manual(d):
    if d.get('chain')=='CT_EXISTING':return simulate_existing_conntrack(d)
    auto=d.get('chain')=='AUTO'
    # AUTO describes ingress only. Validate using the existing INPUT tuple
    # parser; no arbitrary command arguments and no change to other callers.
    p=simulation_packet(dict(d,chain='INPUT') if auto else d)
    family=ipaddress.ip_address(p['dst']).version
    st,raw=bounded_output(['/usr/sbin/ip6tables-save' if family==6 else '/usr/sbin/iptables-save','-c'],524288,5)
    if st!='ok' or (family==6 and not filter_snapshot(raw)['complete']):raise ValueError('Fotografia regole attive IPv'+str(family)+' indisponibile o incompleta')
    draft=read_draft6() if family==6 else read_draft();ips=current_local_ips6() if family==6 else current_local_ips();nonether=current_nonether()
    # First derive only destinations of deterministic translations; no root execution of targets.
    key=lambda q:'|'.join(str(q[k]) for k in ('chain','src','dst','proto','port','in','out'))
    scenarios={key(p):1}
    first=isolated_sample({'simulate':p,'rules':raw,'draft':draft,'local_ips':ips,'nonether':nonether,'evidence':{}},timeout=8)
    for preview in (first['live'],first['draft']):
        if preview and preview['pre']['verdict']=='dnat':scenarios[key(dict(p,dst=preview['translated_dst'],port=preview['translated_port']))]=1
    evidence=sample_ipsets(raw,scenarios,draft,family=6) if family==6 else sample_ipsets(raw,scenarios,draft)
    # No new membership evidence: the first isolated simulation already
    # evaluated exactly these inputs. Never reuse across separate requests.
    result=isolated_sample({'simulate':p,'rules':raw,'draft':draft,'local_ips':ips,'nonether':nonether,'evidence':evidence},timeout=12) if evidence else first
    routes=route_hypotheses(p,result)
    if auto:
        # The first simulation was only a NAT preview. Replay both rulesets
        # in one existing unprivileged worker using their own derived hooks.
        # UNKNOWN routing must never turn a preview into an ACCEPT verdict.
        packets={}
        for side,route in routes.items():
            route.pop('matches_declared',None)
            if route['status']=='sampled':
                packets[side]=simulation_packet(dict(p,chain=route['chain'],out=route['out'],confirm=True))
        if packets:
            routed=isolated_sample({'simulate_routed':packets,'rules':raw,'draft':draft,
                'local_ips':ips,'nonether':nonether,'evidence':evidence},timeout=8)
            for side,packet in packets.items():
                candidate=routed.get(side)
                prior=result[side]
                # A changed NAT hypothesis is not evidence for the route
                # used by this replay; discard instead of silently accepting.
                if (isinstance(candidate,dict) and candidate.get('pre')==prior.get('pre')
                        and candidate.get('translated_dst')==prior.get('translated_dst')
                        and candidate.get('translated_port')==prior.get('translated_port')
                        and candidate.get('routing_input')==prior.get('routing_input')):
                    result[side]=candidate
                else:
                    routes[side]={'status':'unknown','reason':'Traduzione NAT non coerente con lookup'}
        for side,route in routes.items():
            if route['status']!='sampled':
                result[side]['filter']={'verdict':'unknown','reason':'Hook di routing non determinabile'}
                result[side]['post']={'verdict':'unknown','reason':'Percorso successivo non determinabile'}
        result['packet']=dict(p,chain='AUTO')
    result['routing']={'mode':'auto-ingress' if auto else 'declared',
        'coverage':'current-kernel-ipv'+str(family)+'-new-tuple-bounded-raw-mangle', 'paths':routes,
        'advisory_only':True}
    # Keep only digests of rule snapshots, no additional raw addresses or rules.
    # Topology/IPSet/routes can change even when policy digests agree.
    try:boot=advisor_boot_id()
    except (OSError,ValueError):boot=None
    result['policy_identity']={'schema':1,'family':family,'live':simulation_policy_digest(raw),
                               'draft':simulation_policy_digest(draft) if draft else None,'boot':boot}
    result['updated']=int(time.time());asave('simulation.json',result)
    return {'ok':True}


# Existing private report is the checkpoint. Reuse is advisory only and
# requires a new complete table snapshot and fresh membership evidence.
_FILTER_CACHE_TTL=24*3600
_FILTER_KNOWN=frozenset(('accept','drop','reject'))


def _filter_digest(*parts):
    h=hashlib.sha256()
    for part in parts:
        data=json.dumps(part,sort_keys=True,ensure_ascii=True,allow_nan=False,separators=(',',':')).encode('ascii')
        h.update(len(data).to_bytes(8,'big'));h.update(data)
    return h.hexdigest()


def _filter_checkpoint_key(report,snap,candidate,scenarios,evidence,nonether):
    if (not scenarios or not snap['complete'] or (candidate is not None and not candidate['complete'])
            or type(report.get('started')) is not int or type(report.get('boot_id')) is not str
            or not report['boot_id'] or type(evidence) is not dict or len(evidence)>256
            or any(type(k) is not str or len(k)>80 or type(v) is not bool for k,v in evidence.items())
            or type(nonether) not in (tuple,list) or len(nonether)>128
            or any(type(x) is not str or len(x)>64 for x in nonether)
            or any(type(k) is not str or len(k)>160 or type(n) is not int or n<0 for k,n in scenarios)):
        return None
    try:
        # Bind to the actual installed analyzer and interpreter. Never
        # replay checkpoints from a different release or analyzer build.
        with open(__file__,'rb') as f:build=hashlib.file_digest(f,'sha256').hexdigest()
        boot_scope='opt-in' if report.get('resume_after_boot') is True else report['boot_id']
        return _filter_digest('filter-checkpoint-v1',build,sys.version,str(Path(__file__).resolve()),
                              report['started'],boot_scope,snap,
                              'identical' if candidate==snap else candidate,
                              [k for k,_ in scenarios],evidence,list(nonether))
    except (OSError,ValueError,TypeError):
        return None


def _filter_known_rows(out,comparison,scenarios,candidate):
    if type(out) is not list or type(comparison) is not list or len(out)!=len(scenarios):
        return False
    if len(comparison)!=(len(scenarios) if candidate is not None else 0):
        return False
    fields=('chain','src','dst','proto','port','in','out')
    for index,(row,(key,_)) in enumerate(zip(out,scenarios)):
        if (type(row) is not dict or row.get('verdict') not in _FILTER_KNOWN
                or '|'.join(str(row.get(k,'')) for k in fields)!=key):
            return False
        if candidate is not None:
            c=comparison[index]
            if (type(c) is not dict or any(c.get(k)!=row.get(k) for k in fields)
                    or c.get('live')!=row['verdict'] or c.get('draft') not in _FILTER_KNOWN
                    or c.get('comparable') is not True):
                return False
    return True


def filter_observation(report,raw,evidence=None,draft='',nonether=()):
    snap=filter_snapshot(raw);out=[];comparison=[];candidate=(snap if draft==raw else filter_snapshot(draft)) if draft else None
    same_filter=candidate is snap or candidate==snap
    scenarios=sorted(report.get('filter_scenarios',{}).items(),key=lambda x:-x[1])[:24]
    evidence={} if evidence is None else evidence
    now=int(time.time())
    key=_filter_checkpoint_key(report,snap,candidate,scenarios,evidence,nonether)
    old=report.pop('filter_replay_checkpoint',None)
    reused=0;created=now
    if key is not None and type(old) is dict and old.get('key')==key:
        try:
            old_rows=report.get('filter_replay');old_comparison=report.get('draft_comparison')
            if (type(old.get('created')) is int and 0<=now-old['created']<=_FILTER_CACHE_TTL
                    and _filter_known_rows(old_rows,old_comparison,scenarios,candidate)
                    and old.get('result')==_filter_digest(old_rows,old_comparison)):
                out=[dict(row,logs=count) for row,(_,count) in zip(old_rows,scenarios)]
                comparison=old_comparison
                created=old['created']
                reused=len(out)*(2 if candidate is not None and not same_filter else 1)
        except (ValueError,TypeError,KeyError):
            out=[];comparison=[];reused=0;created=now
    if not reused:
        for scenario,count in scenarios:
            try:
                chain,src,dst,proto,port,i,o=scenario.split('|');packet={'chain':chain,'src':src,'dst':dst,'proto':proto,'port':int(port),'in':i,'out':o}
                hypothesis=dict(packet,set_evidence=evidence or {},mac_absent=i in nonether)
                result=replay_filter(snap,hypothesis)
                out.append(dict(packet,logs=count,**result))
                if candidate and candidate['complete']:
                    proposed=result if same_filter else replay_filter(candidate,hypothesis)
                    comparison.append(dict(packet,live=result['verdict'],draft=proposed['verdict'],live_point=result['at_chain'],draft_point=proposed['at_chain'],comparable=False if 'unknown' in (result['verdict'],proposed['verdict']) else True))
            except (ValueError,TypeError):continue
    if key is not None and _filter_known_rows(out,comparison,scenarios,candidate):
        report['filter_replay_checkpoint']={'key':key,'result':_filter_digest(out,comparison),'created':created}
    report['filter_replay_reused']=reused
    report['draft_comparison']=comparison;report['draft_available']=bool(candidate and candidate['complete']);report['ipset_probe_count']=len(evidence or {});report['filter_replay']=out;report['filter_replay_complete']=snap['complete'];report['filter_replay_at']=now


def guard_observation(report,raw,evidence=None,draft='',nonether=()):
    snap=guard_snapshot(raw);old=report.get('guard_counter_baseline',{});current=snap['terminal']
    if old.get('digest')==snap['digest'] and snap['complete'] and current and set(current)==set(old.get('values',{})):
        previous=old['values']
        if all(current[k]>=previous[k] for k in current):
            totals=report.setdefault('guard_drop_delta',{})
            for k,v in current.items():totals[k]=totals.get(k,0)+v-previous[k]
            report['guard_counter_intervals']=report.get('guard_counter_intervals',0)+1
        else:report['guard_counter_resets']=report.get('guard_counter_resets',0)+1
    elif old:report['guard_counter_resets']=report.get('guard_counter_resets',0)+1
    report['guard_counter_baseline']={'digest':snap['digest'],'values':current if snap['complete'] else {}}
    out=[]
    for key,count in sorted(report.get('guard_scenarios',{}).items(),key=lambda x:-x[1])[:24]:
        try:
            chain,src,dst,proto,port,iface,oif=key.split('|');packet={'chain':chain,'src':src,'dst':dst,'proto':proto,'port':int(port),'in':iface,'out':oif}
            if chain not in PEER_GUARDS or proto not in ('tcp','udp') or not 1<=packet['port']<=65535:continue
            ipaddress.IPv4Address(src);ipaddress.IPv4Address(dst)
            out.append(dict(packet,logs=count,**replay_guard(snap,packet)))
        except (ValueError,TypeError):continue
    report['guard_replay']=out
    report['guard_replay_digest']=snap['digest'];report['guard_replay_at']=int(time.time())
    filter_observation(report,raw,evidence,draft,nonether)
    return snap['digest']


def ajournal(raw,counts,details,scenarios=None,filter_scenarios=None):
    # Keep only verified IPv4/port metadata, never arbitrary log text.
    for l in raw.splitlines()[:1000]:
        kind=next((v for k,v in PREFIXES.items() if k in l),None)
        if not kind:continue
        fields=dict(re.findall(r'\b(IN|OUT|SRC|DST|PROTO|DPT)=([^\s]*)',l))
        proto=fields.get('PROTO','').lower()
        try:
            src=str(ipaddress.IPv4Address(fields.get('SRC','')));dst=str(ipaddress.IPv4Address(fields.get('DST','')))
            port=int(fields.get('DPT','0'))
        except ValueError:continue
        if proto not in ('tcp','udp') or not 1<=port<=65535:continue
        if filter_scenarios is not None:
            i,o=fields.get('IN',''),fields.get('OUT','')
            if 'IN' in fields and 'OUT' in fields and (i or o) and all(re.fullmatch(r'[A-Za-z0-9_.:+-]{0,15}',x) for x in (i,o)):
                root='FORWARD' if i and o else 'INPUT' if i else 'OUTPUT'
                key='|'.join((root,src,dst,proto,str(port),i,o))
                if key in filter_scenarios or len(filter_scenarios)<48:filter_scenarios[key]=filter_scenarios.get(key,0)+1
        if kind=='vpn' and scenarios is not None:
            i,o=fields.get('IN',''),fields.get('OUT','')
            if all(re.fullmatch(r'[A-Za-z0-9_.:+-]{0,15}',x) for x in (i,o)):
                chain=('IPTM-WGP-IN' if not o else 'IPTM-WGP-FW') if i.startswith('wg') else ('IPTM-WGP-TO' if o.startswith('wg') else '')
                if chain and not (i.startswith('wg') and o.startswith('wg')):
                    key='|'.join((chain,src,dst,proto,str(port),i,o))
                    if key in scenarios or len(scenarios)<48:scenarios[key]=scenarios.get(key,0)+1
        zone='vpn' if kind=='vpn' or fields.get('IN','').startswith('wg') else 'other'
        if kind=='vpn':
            addr=ipaddress.IPv4Address(dst)
            if not fields.get('IN','').startswith('wg'):kind='vpn-other'
            elif not fields.get('OUT',''):kind='vpn-local'
            elif not addr.is_global or addr.is_multicast or addr.is_reserved:kind='vpn-private'
        k=f'{kind}|{zone}|{proto}|{port}'
        if k not in counts and len(counts)>=256:k='other|other|other|0'
        counts[k]=counts.get(k,0)+1
        if kind!='blacklist' and zone=='vpn':
            key=f'{src}|{dst}|{proto}|{port}'
            if key in details or len(details)<96:details[key]=details.get(key,0)+1


def aflow(raw):
    n=0;unanswered=0;dns=0;dns_unanswered=0
    for l in raw.splitlines()[:16000]:
        m=re.search(r'\b(tcp|udp)\s+\d+\s+\d+\s+(?:[A-Z_]+\s+)?src=\S+ dst=\S+ sport=\d+ dport=(\d+)',l)
        if not m:continue
        try:
            addresses=re.search(r'\bsrc=(\S+) dst=(\S+)',l)
            if not addresses:continue
            ipaddress.IPv4Address(addresses[1]);ipaddress.IPv4Address(addresses[2])
            if not 1<=int(m[2])<=65535:continue
        except ValueError:continue
        n+=1;bad='[UNREPLIED]' in l or ' SYN_SENT ' in l
        unanswered+=int(bad)
        if m[2]=='53':dns+=1;dns_unanswered+=int(bad)
    return n,unanswered,dns,dns_unanswered


def advisor_coverage(r):
    """Explain absence of recommendations, including reports from older releases.

    This is sample coverage, never proof that an area is healthy. A firewall
    baseline alone is not a successful live observation. Unknown legacy metric
    counts are not inferred from the number of loop iterations.
    """
    def count(k):
        n=r.get(k,0)
        return n if type(n) is int and n>=0 else 0
    specs={
        'firewall':(('firewall','journal','flow'),3),
        'vpn':(('firewall','journal','flow'),3),
        'iot':(('firewall','flow','isolated'),3),
        'docker':(('firewall','flow','isolated'),3),
        'dns':(('flow',),3), 'qos':(('qos',),3), 'ids':(('ids',),1),
        'resources':(('memory','conntrack'),3),
    }
    names={'firewall':'Fotografie firewall','journal':'Journal kernel','flow':'Conntrack (flussi)',
           'isolated':'Analizzatore isolato','qos':'Code tc','ids':'Suricata EVE',
           'memory':'Memoria disponibile','conntrack':'Contatori Conntrack'}
    areas=r.get('areas',[]);rows=[]
    for area,(sources,minimum) in specs.items():
        if area not in areas:
            rows.append({'area':area,'state':'not_selected','sources':[]});continue
        evidence=[]
        for source in sources:
            good=count(source+'_samples');bad=count(source+'_unavailable')
            if source=='ids' and r.get('ids_sample') is True:good=max(good,1)
            if source=='firewall' and r.get('firewall_baseline'):good=max(0,good-1)
            unknown=source in ('memory','conntrack') and source+'_samples' not in r
            # Firewall photos are taken once per five samples; do not require three photos.
            required=1 if source in ('firewall','ids','isolated') else minimum
            state='unknown' if unknown else 'missing' if not good else 'partial' if bad or good<required else 'sampled'
            evidence.append({'name':names[source],'samples':good,'unavailable':bad,'state':state})
        states={v['state'] for v in evidence}
        state='sampled' if states=={'sampled'} else 'missing' if states=={'missing'} else 'partial'
        if area=='iot' and count('neighbour_unavailable'):state='partial'
        rows.append({'area':area,'state':state,'sources':evidence})
    selected=[v for v in rows if v['state']!='not_selected']
    complete=bool(selected) and all(v['state']=='sampled' for v in selected) and not count('partial_samples') and not r.get('firewall_baseline')
    return {'areas':rows,'coverage_ok':complete,'selected':len(selected),
            'sampled':sum(v['state']=='sampled' for v in selected),
            'incomplete':sum(v['state']!='sampled' for v in selected)}


# Genietto: bounded online statistics, stored in the observation checkpoint.
# No external models, subprocesses, raw traffic retention or policy writes.
# BEGIN GENIETTO CORE — generated, do not edit
"""Genietto native intelligence core: deterministic, dependency-free strategies.

Domain adapters own all storage, feature extraction, thresholds and actions.
The core accepts only supplied evidence; no I/O, network, model or privileges.
"""
import math as _genietto_math
import re as _genietto_re

GENIETTO_CORE_ABI=1
GENIETTO_CORE_VERSION='1.1.0'


def genietto_sufficient(valid, hits, minimum, required, veto=False):
    """Common evidence gate: missing/invalid evidence and veto mean abstain."""
    return (veto is False and all(type(x) is int for x in (valid,hits,minimum,required))
            and 0<=hits<=valid and valid>=minimum>=1 and hits>=required>=1)


def genietto_track(row,value):
    """A missing observation breaks continuity without becoming negative evidence."""
    if type(value) is not bool:
        row['streak']=0
        return
    row['valid']+=1
    if value:
        row['hits']+=1
        row['streak']+=1
        row['longest']=max(row['longest'],row['streak'])
    else:row['streak']=0


def genietto_baseline(row,value,floor,*,upper_only=False,variance_key='variance',held_key='held'):
    """Incremental bounded moments; hold outliers rather than learn them."""
    def numeric(x,lo,hi):
        return type(x) in (int,float) and lo<=x<=hi and _genietto_math.isfinite(x)
    if not numeric(value,0,10**9) or not numeric(floor,0,10**9):return None
    if not isinstance(row,dict):return None
    n=row.get('n');mean=row.get('mean');variance=row.get(variance_key)
    if type(n) is not int or not 0<=n<=10**9 or not numeric(mean,0,10**9) or not numeric(variance,0,10**18):return None
    if held_key is not None and (type(row.get(held_key)) is not int or row[held_key]<0):return None
    delta=value-mean
    spike=n>=10 and (delta if upper_only else abs(delta))>max(floor,4*_genietto_math.sqrt(max(0,row[variance_key])))
    if spike:
        if held_key is not None:row[held_key]+=1
        return True
    alpha=1/(n+1) if n<20 else .05
    row.update(n=min(n+1,1000000000),mean=mean+alpha*delta)
    row[variance_key]=(1-alpha)*(row[variance_key]+alpha*delta*delta)
    return False


def genietto_evidence_level(row,min_streak=3):
    valid,hits,longest=(row.get(k,0) for k in ('valid','hits','longest'))
    if type(longest) is not int or not genietto_sufficient(valid,hits,5,min_streak) or not min_streak<=longest<=hits:return None
    return 'media' if hits>=5 and hits/valid>=.4 else 'bassa'


def genietto_neighbors(rows,counts,sketch,digest,ttl,*,now=None):
    """Conservative supervised strategy on supplied keyed sketches.
    No storage, self-training, probability claim or action. A nearby ham vetoes.
    """
    if not isinstance(counts,dict) or any(type(counts.get(k)) is not int or not 10<=counts[k]<=1000 for k in ('ham','spam')):return None
    if type(sketch) is not int or not 0<=sketch<2**64 or not isinstance(digest,str) or not digest or type(ttl) is not int or not 0<ttl<=366*86400:return None
    if not isinstance(rows,(list,tuple)) or not 0<len(rows)<=1000:return None
    if now is not None and (type(now) is not int or now<0):return None
    nearby=set();digests=set();labels={}
    for row in rows:
        try:
            value,label,identity,created=(row[k] for k in ('sketch','classification','digest','created'))
        except (KeyError,IndexError,TypeError):return None
        if not isinstance(value,str) or not _genietto_re.fullmatch('[a-f0-9]{16}',value) or label not in ('ham','spam') or not isinstance(identity,str) or type(created) is not int or created<0:return None
        if not identity or len(identity)>128 or (now is not None and not now-ttl<=created<=now):return None
        if identity in labels and labels[identity]!=label:return None
        labels[identity]=label
        distance=(int(value,16)^sketch).bit_count()
        if label=='ham' and (distance<=8 or identity==digest):return None
        if label=='spam' and distance<=3 and identity!=digest and identity not in digests and value not in nearby:
            nearby.add(value);digests.add(identity)
    if rows and genietto_sufficient(len(rows),len(nearby),3,3):
        return {'neighbors':len(nearby),'ham_examples':counts['ham'],'spam_examples':counts['spam'],
                'valid_until':min(r['created'] for r in rows)+ttl}
    return None

def genietto_history_priority(sessions,observed,useful,not_useful):
    """Advisory recurring-evidence flag; not a confidence or action decision."""
    if any(type(x) is not int for x in (sessions,observed,useful,not_useful)):return False
    if not 3<=sessions<=32 or not 0<=observed<=sessions or min(useful,not_useful)<0 or useful+not_useful>observed:return False
    if not_useful>=2 and not_useful>=useful:return False
    return observed>=3 and observed*5>=sessions*3
# END GENIETTO CORE

def native_sample(report, metrics, flow=None, backlog=None):
    state=report.setdefault('native_intelligence',{'schema':1,'baseline':{},'signals':{}})
    if state.get('schema')!=1:return
    areas=report.get('areas',[])
    base=state['baseline'];signals=state['signals']
    def number(x,limit):
        return type(x) in (int,float) and math.isfinite(x) and 0<=x<=limit
    def track(name,value):
        genietto_track(signals.setdefault(name,{'valid':0,'hits':0,'streak':0,'longest':0}),value)
    def learn(name,value,floor):
        if value is None:return None
        return genietto_baseline(base.setdefault(name,{'n':0,'mean':0.,'variance':0.,'held':0}),value,floor)
    mem=metrics.get('available_mb');ct=metrics.get('conntrack_count');cap=metrics.get('conntrack_max')
    low=mem<256 if number(mem,10**9) else None
    full=ct/cap>=0.75 if number(ct,10**9) and number(cap,10**9) and cap>0 else None
    if 'resources' in areas:
        track('resource_joint',low and full if low is not None and full is not None else None)
    if flow is None:
        n=u=d=du=None
    else:n,u,d,du=flow
    valid=number(n,16000) and number(u,16000) and u<=n and number(d,16000) and d<=n and number(du,16000) and du<=d
    if 'firewall' in areas:
        spike=learn('flow_count',n if valid else None,20.0)
        track('flow_shift',spike)
    else:spike=None
    if 'dns' in areas:
        dns_bad=du/d>=0.5 if valid and d>=5 else None
        track('dns_persistent',dns_bad)
        if 'resources' in areas:
            track('dns_conntrack',dns_bad and full if dns_bad is not None and full is not None else None)
    if 'qos' in areas and 'firewall' in areas:
        track('qos_flow',bool(backlog and spike) if type(backlog) is bool and spike is not None else None)


NATIVE_MEMORY_KEYS=('dns_conntrack','resource_joint','qos_flow','dns_persistent','flow_shift')
NATIVE_MEMORY_LIMIT=32
NATIVE_MEMORY_TTL=90*86400


def native_trend(report, metrics, stamp):
    """Short-range extrapolation, not a probability or guaranteed forecast."""
    if 'resources' not in report.get('areas',[]):return
    state=report.setdefault('native_trend',{})
    cap=metrics.get('conntrack_max');ct=metrics.get('conntrack_count');mem=metrics.get('available_mb')
    def valid(x):return type(x) in (int,float) and math.isfinite(x) and 0<=x<=10**9
    for key,value,threshold,direction,minimum in (
        ('memory',mem,256,-1,2),('conntrack',100*ct/cap if valid(ct) and valid(cap) and cap>0 and ct<=cap else None,75,1,0.5)):
        row=state.setdefault(key,{'points':[]})
        row.pop('forecast_minutes',None)
        points=row['points']
        if not valid(value) or not valid(stamp):
            row['points']=[];continue
        if points and (not 0<stamp-points[-1][0]<=180 or (key=='conntrack' and row.get('capacity')!=cap)):
            points=[]
        if key=='conntrack':row['capacity']=cap
        points=(points+[[stamp,value]])[-6:];row['points']=points
        if len(points)<6:continue
        slopes=[direction*(b[1]-a[1])*60/(b[0]-a[0]) for a,b in zip(points,points[1:])]
        if min(slopes)<minimum:continue
        slope=sorted(slopes)[2];distance=direction*(threshold-value)
        if distance<=0:continue
        minutes=distance/slope
        if 0<minutes<=30:row['forecast_minutes']=max(1,math.ceil(minutes))


def native_device_sample(report,sample):
    """Learn per-neighbour snapshot volume; absence never means offline."""
    if 'iot' not in report.get('areas',[]):return
    index=report.get('samples',0);profiles=report.setdefault('native_devices',{})
    for mac,row in sample.get('devices',{}).items():
        if not re.fullmatch(r'(?:[a-f0-9]{2}:){5}[a-f0-9]{2}',mac):continue
        n=row.get('flows')
        if type(n)!=int or not 1<=n<=3500:continue
        if mac not in profiles and len(profiles)>=48:continue
        v=profiles.setdefault(mac,dict(n=0,mean=0.,var=0.,streak=0,last=-1,peak=0))
        if v['last']==index:continue
        if v['last']!=index-1:v['streak']=0
        v['last']=index
        if genietto_baseline(v,n,5,upper_only=True,variance_key='var',held_key=None):
            v['streak']+=1;v['peak']=max(v['peak'],v['streak'])
        else:v['streak']=0


def native_extra_recommendations(report):
    result=[]
    def add(area,title,evidence,action,route):
        result.append(dict(area=area,confidence='bassa',title=title,evidence=evidence,action=action,route=route))
    if 'resources' in report.get('areas',[]):
        for key,label,route in (('memory','Memoria disponibile','health'),('conntrack','Conntrack','conns')):
            minutes=report.get('native_trend',{}).get(key,{}).get('forecast_minutes')
            if type(minutes)==int and 1<=minutes<=30:
                add('resources',label+' — soglia in avvicinamento',f'Proiezione riferita al campione piu recente: circa {minutes} min, se la tendenza continua (6 campioni).','Controllare i servizi e ripetere la misura. Non modificare automaticamente limiti o regole.',route)
    if 'iot' in report.get('areas',[]):
        index=report.get('samples',0)
        devices=[mac for mac,row in report.get('native_devices',{}).items() if row['last']==index and row['streak']>=3]
        if devices:add('iot','Variazione persistente del profilo dispositivi locali',f'{len(devices)} associazioni MAC con almeno tre campioni consecutivi sopra il profilo appreso.','Verificare i dispositivi nella pagina IoT; aggiornamenti, DHCP e variazioni legittime sono possibili. Nessun blocco automatico.','zones')
    return result


def native_compare_sessions(rows,report):
    """Compare with most recent saved prior session; no causal claim."""
    token=native_memory_token(report);started=report.get('started')
    if not token or type(started)!=int:return {}
    prior=[row for row in rows if row['token']!=token and row['stamp']<=started]
    if not prior:return {}
    old=max(prior,key=lambda row:row['stamp'])['outcomes'];new=native_memory_outcomes(report)
    return {key:('unchanged' if old[key]==new[key] else 'improved' if new[key]=='not_observed' else 'worsened')
            for key in NATIVE_MEMORY_KEYS if key in old and key in new}


def native_memory_rows(doc,now=None):
    """Bounded, typed local history. No network identifiers, free text or commands."""
    now=int(time.time()) if now is None else now
    if not isinstance(doc,dict) or doc.get('schema')!=1 or not isinstance(doc.get('sessions'),list):return []
    rows=[];seen=set()
    for row in doc['sessions'][-NATIVE_MEMORY_LIMIT:]:
        if not isinstance(row,dict):continue
        stamp=row.get('stamp');token=row.get('token')
        if type(stamp)!=int or not now-NATIVE_MEMORY_TTL<=stamp<=now or not isinstance(token,str) or not re.fullmatch(r'[a-f0-9]{64}',token) or token in seen:continue
        outcomes=row.get('outcomes',{});feedback=row.get('feedback',{})
        if not isinstance(outcomes,dict) or not isinstance(feedback,dict):continue
        outcomes={k:v for k,v in outcomes.items() if k in NATIVE_MEMORY_KEYS and v in ('observed','not_observed')}
        feedback={k:v for k,v in feedback.items() if outcomes.get(k)=='observed' and v in ('useful','not_useful')}
        if not outcomes:continue
        seen.add(token);rows.append(dict(stamp=stamp,token=token,outcomes=outcomes,feedback=feedback))
    return rows


def native_memory_token(report):
    if report.get('status') not in ('complete','stopped') or type(report.get('started'))!=int or type(report.get('updated'))!=int:return ''
    # Bind UI requests to the exact finished report; never store the raw report.
    return hashlib.sha256(json.dumps(report,sort_keys=True,ensure_ascii=True,separators=(',',':'),allow_nan=False).encode()).hexdigest()


def native_memory_outcomes(report):
    state=report.get('native_intelligence',{})
    if state.get('schema')!=1:return {}
    selected=set(report.get('areas',[]));signals=state.get('signals',{})
    requirements={'dns_conntrack':{'dns','resources'},'resource_joint':{'resources'},'qos_flow':{'qos','firewall'},'dns_persistent':{'dns'},'flow_shift':{'firewall'}}
    result={}
    for key,areas in requirements.items():
        row=signals.get(key,{})
        valid,hits,longest=(row.get(x,0) for x in ('valid','hits','longest'))
        if not areas<=selected or not all(type(x)==int for x in (valid,hits,longest)) or not 0<=longest<=hits<=valid or valid<5:continue
        result[key]='observed' if longest>=3 else 'not_observed'
    return result


def native_memory_summary(rows):
    summary={}
    for key in NATIVE_MEMORY_KEYS:
        eligible=[row for row in rows if key in row['outcomes']]
        if eligible:
            summary[key]=dict(sessions=len(eligible),observed=sum(row['outcomes'][key]=='observed' for row in eligible),
                useful=sum(row['feedback'].get(key)=='useful' for row in eligible),
                not_useful=sum(row['feedback'].get(key)=='not_useful' for row in eligible))
    return summary


def native_memory_record(doc,report,request,now=None):
    now=int(time.time()) if now is None else now
    rows=native_memory_rows(doc,now)
    token=native_memory_token(report)
    if not token or request.get('token')!=token:raise ValueError('Rapporto cambiato o non concluso')
    outcomes=native_memory_outcomes(report)
    if not outcomes:raise ValueError('Campioni Genietto insufficienti')
    op=request.get('action')
    if op=='save' and set(request)!={'action','token'}:raise ValueError('Richiesta memoria non valida')
    if op=='feedback' and (set(request)!={'action','token','signal','rating'} or request.get('signal') not in NATIVE_MEMORY_KEYS or outcomes.get(request['signal'])!='observed' or request.get('rating') not in ('useful','not_useful')):raise ValueError('Valutazione non valida')
    if op not in ('save','feedback'):raise ValueError('Azione memoria non valida')
    row=next((x for x in rows if x['token']==token),None)
    if row is None:
        row=dict(stamp=now,token=token,outcomes=outcomes,feedback={});rows.append(row)
    if op=='feedback':row['feedback'][request['signal']]=request['rating']
    return dict(schema=1,sessions=rows[-NATIVE_MEMORY_LIMIT:])


def native_correlations(report):
    """Diagnoses from co-observed evidence, not proof of causal attribution."""
    state=report.get('native_intelligence',{})
    if state.get('schema')!=1:return []
    signals=state.get('signals',{});areas=report.get('areas',[])
    result=[]
    def add(key,area,requires,title,action,route,min_streak=3):
        if area not in areas or not all(a in areas for a in requires):return
        row=signals.get(key,{})
        valid=row.get('valid',0);hits=row.get('hits',0);longest=row.get('longest',0)
        confidence=genietto_evidence_level(row,min_streak)
        if confidence is None:return
        result.append(dict(signal=key,area=area,confidence=confidence,title=title,
            evidence=f'{hits}/{valid} campioni valutabili; sequenza massima {longest}.',
            action=action,route=route))
    add('dns_conntrack','dns',['resources'],'DNS e pressione Conntrack concomitanti',
        'Verificare prima saturazione e timeout Conntrack, poi Pi-hole e Unbound. La concomitanza non dimostra causalità. Non ampliare le regole DNS.','dns')
    add('resource_joint','resources',[],'Pressione simultanea su memoria e Conntrack',
        'Verificare memoria, swap, servizi e numero di connessioni; evitare nuovi carichi e non cambiare limiti senza verifica.','health')
    add('qos_flow','qos',['firewall'],'Code QoS durante variazioni del traffico',
        'Controllare CAKE e latenza sotto carico; distinguere traffico atteso da congestione prima di ricalibrare.','qos')
    add('dns_persistent','dns',[],'DNS senza risposta in campioni consecutivi',
        'Verificare il percorso DNS del singolo client; ogni campione contiene almeno cinque flussi DNS, ma può includere connessioni già osservate.','dns')
    add('flow_shift','firewall',[],'Variazione persistente rispetto al profilo appreso',
        'Confrontare con attività pianificate, backup e IDS. Il profilo è relativo alla sessione e non identifica attacchi.','conns')
    return result


def arecommend(report):
    rec=[];areas=report.get('areas',[])
    def add(area,level,title,evidence,action,route):
        if area in areas:rec.append(dict(area=area,confidence=level,title=title,evidence=evidence,action=action,route=route))
    ports=[]
    for k,n in sorted(report.get('blocks',{}).items(),key=lambda x:-x[1]):
        kind,zone,proto,port=k.split('|');port=int(port)
        if kind=='vpn' and (proto,port) not in BLOCKED_GLOBAL and n>=2:
            ports.append(f'{proto.upper()} {port}: {n} log')
    if ports:add('vpn','media','Traffico scartato dal profilo VPN',', '.join(ports[:16]),'Verificare prima profilo attivo, versione e contatori; se il profilo è già completo, non ampliarlo. Correlare con la funzione e con i filtri globali.','vpn')
    for kind,title,action,route in [('vpn-local','Servizi del gateway scartati','Verificare il servizio in ascolto e le autorizzazioni locali del singolo peer, non l’accesso Internet.','vpn'),('vpn-private','Destinazioni LAN o private scartate','Verificare subnet, routing e porte LAN del peer. Non autorizzare reti private indiscriminatamente.','vpn'),('vpn-other','Traffico reverse VPN da verificare','Verificare direzione e autorizzazioni LAN verso VPN.','vpn')]:
        items=[]
        for k,n in sorted(report.get('blocks',{}).items(),key=lambda x:-x[1]):
            cat,zone,proto,port=k.split('|')
            if cat==kind and n>=2:items.append(f'{proto.upper()} {port}: {n} log')
        if items:add('vpn','media',title,', '.join(items[:12]),action,route)
    f=report.get('firewall',{})
    if report.get('rules_changes'):add('firewall','alta','Configurazione cambiata durante l’osservazione',str(report['rules_changes'])+' variazioni tra fotografie','Ripetere l’analisi dopo stabilizzazione della configurazione; le evidenze possono riferirsi a regole precedenti.','rulesaudit')
    if f.get('duplicates'):add('firewall','alta','Regole identiche',str(f['duplicates'])+(' duplicati testuali nella fotografia iniziale' if report.get('firewall_baseline') else ' duplicati testuali nella fotografia più recente'),'Usare audit/compattazione IPTM; verificare equivalenza, contatori e trial.','operations')
    if f.get('dnat_permissions',0)>max(12,4*len(f.get('published_ports',[]))) and f.get('published_ports'):
        add('docker','media','Autorizzazioni DNAT da riesaminare',f"{f['dnat_permissions']} autorizzazioni; {len(f['published_ports'])} pubblicazioni riconosciute",'Impostare accessi Docker dedicati dopo verifica delle pubblicazioni e delle sorgenti. Non rimuovere automaticamente regole.','vpn')
    if f.get('published_without_visible_lan_permission'):add('docker','media','Porte pubblicate senza corrispondenza LAN riconosciuta',str(f['published_without_visible_lan_permission']),'Confronto strutturale con scope LAN generati; non prova l’assenza di accesso. Verificare destinazione originale, percorso Docker e contatori prima di configurare sorgenti.','vpn')
    if f.get('iot_discovery_conflict_possible'):add('iot','media','Isolamento IoT e discovery locale','Salto MAC diretto prima di permessi discovery INPUT; DROP UDP compatibile con le porte rilevate. Indizio statico, non prova del percorso effettivo o del cloud.','Verificare singolo MAC e contatori. Usare eccezioni locali per dispositivo solo se necessarie.','zones')
    changes=[v for v in report.get('draft_comparison',[]) if v.get('comparable') and v.get('live')!=v.get('draft')]
    if changes:add('firewall','media','Differenze ipotetiche tra bozza e attivo',str(len(changes))+' tuple con verdetti filter differenti','Verificare il percorso e le regole dinamiche, poi usare solo il trial nativo. Non applicare automaticamente.','rulesaudit')
    devices=[(mac,v) for mac,v in report.get('device_profiles',{}).items() if v.get('dns_unanswered_samples',0)>=3]
    if devices:add('iot','bassa','Dispositivi con DNS senza risposta nei campioni',str(len(devices))+' associazioni MAC/IP con almeno tre campioni','Controllare profilo individuale, Pi-hole e DHCP; una connessione UNREPLIED non dimostra guasto cloud.','zones')
    if report.get('dns_bad_samples',0)>=3:add('dns','bassa','Risoluzione DNS da verificare','Più campioni con flussi DNS senza risposta; non equivale a perdita certa.','Controllare Pi-hole, resolver, redirect e log DNS per il singolo dispositivo.','dns')
    if report.get('lowmem_samples',0)>=3:add('resources','media','Memoria disponibile ridotta','Almeno tre campioni sotto 256 MiB disponibili.','Non avviare LLM sul gateway; verificare memoria e swap dei servizi.','health')
    if report.get('ct_peak_pct',0)>=75:add('resources','media','Conntrack vicino alla saturazione',f"Picco osservato {report['ct_peak_pct']}%",'Verificare flussi e timeout prima di modificare la capacità.','conns')
    if report.get('flow_anomalies',0)>=2:add('firewall','bassa','Variazioni nel numero di connessioni','Scostamenti ripetuti dalla media incrementale dei campioni.','Correlare con backup, servizi e IDS; non bloccare automaticamente.','conns')
    if report.get('qos_backlog_samples',0)>=3:add('qos','bassa','Code persistenti rilevate','Backlog non nullo in almeno tre campioni tc.','Controllare CAKE, latenza e rate effettivi prima di ricalibrare.','qos')
    if report.get('blacklist_events',0):add('firewall','alta','Traffico bloccato da liste IP',str(report['blacklist_events'])+' log osservati; conteggio limitato dal rate limit.','Solo informazione: blacklist e GeoIP non modificabili dall’Advisor.','security')
    if report.get('ids_alerts',0):add('ids','bassa','Alert Suricata presenti',str(report['ids_alerts'])+' alert nei campioni EVE periodici (copertura non completa)','Correlare con i log di CrowdSec e il traffico; non trasformare alert isolati in blocchi.','operations')
    correlated=native_correlations(report)+native_extra_recommendations(report)
    return sorted(correlated+rec,key=lambda x:{'alta':0,'media':1,'bassa':2}.get(x['confidence'],3))[:24]


# 7.1.3: bounded, read-only collection and a privilege-separated policy analyzer.
# Only single IPv4 address hash:ip/net sets are probed, without dumping members.
def _ipset_probe_pairs(raw,scenarios,draft='',*,family=4):
    # Same priority and 40-probe ceiling as the original collector.
    # No membership result is cached across acquisitions.
    addresses=[]
    for key,count in sorted(scenarios.items(),key=lambda x:-x[1])[:8]:
        try:
            _,src,dst,_,_,_,_=key.split('|');a=ipaddress.ip_address(src);b=ipaddress.ip_address(dst)
            if a.version!=family or b.version!=family or '%' in src or '%' in dst:continue
            src,dst=str(a),str(b)
        except (ValueError,TypeError):continue
        addresses.append((src,dst))
    if not addresses:return []
    names=set()
    for rules in ((raw,) if raw==draft or not draft else (raw,draft)):
        for line in rules.splitlines():
            if line.startswith(('-A ','[')):
                for m in re.finditer(r' --match-set ([A-Za-z0-9_][A-Za-z0-9_.:-]{0,30}) (src|dst)(?: |$)',line):names.add((m[1],m[2]))
    ordered=sorted(names)
    pairs=[];seen=set()
    for src,dst in addresses:
        for name,direction in ordered:
            pair=(name,src if direction=='src' else dst)
            if pair not in seen:
                seen.add(pair);pairs.append(pair)
                if len(pairs)==40:return pairs
    return pairs


def sample_ipsets(raw,scenarios,draft='',*,family=4):
    from command_transport import capture
    if family not in (4,6):raise ValueError('family')
    pairs=_ipset_probe_pairs(raw,scenarios,draft,family=family)
    results={};types={};deadline=time.monotonic()+4
    for name,address in pairs[:40]:
        if time.monotonic()>=deadline:break
        try:
            if name not in types:
                st,header=bounded_output(['/usr/sbin/ipset','list',name,'-terse'],4096,min(0.7,max(.05,deadline-time.monotonic())))
                types[name]=st=='ok' and bool(re.search(r'^Type: hash:(?:ip|net)$',header,re.M)) and bool(re.search(r'^Header:.*\bfamily '+('inet6' if family==6 else 'inet')+r'\b',header,re.M))
            if not types[name]:continue
            v=capture(['/usr/sbin/ipset','test',name,address],timeout=min(.7,max(.05,deadline-time.monotonic())),stdout_limit=4096,stderr_limit=4096,env={'PATH':'/usr/sbin:/usr/bin:/sbin:/bin','LC_ALL':'C'})
            msg=v.stdout+'\n'+v.stderr
            # Distinguish an explicit negative test from a missing set/error.
            if v.returncode==0:results[name+'|'+address]=True
            elif v.returncode==1 and re.search(r'\bis NOT in set '+re.escape(name)+r'(?:\.|\s|$)',msg):results[name+'|'+address]=False
        except (OSError,ValueError,subprocess.SubprocessError):continue
    return results


def observed_nat_and_devices(raw,mapping):
    # Conntrack original/reply tuple evidence, not simulation of nat rule selection.
    translations=collections.Counter();snat=collections.Counter();profiles={};count=0
    for line in raw.splitlines()[:3500]:
        head=line.split('src=',1)[0];proto='tcp' if re.search(r'\btcp\b',head) else 'udp' if re.search(r'\budp\b',head) else ''
        if not proto or re.search(r'\bzone=(?!0(?:\s|$))\d+',line):continue
        tuples=re.findall(r'\bsrc=(\S+) dst=(\S+) sport=(\d{1,5}) dport=(\d{1,5})(?:\s|$)',line)
        if len(tuples)!=2:continue
        try:
            a,b,c,d=tuples[0];e,f,g,h=tuples[1]
            for ip in (a,b,e,f):ipaddress.IPv4Address(ip)
            c,d,g,h=map(int,(c,d,g,h))
            if not all(1<=n<=65535 for n in (c,d,g,h)):continue
        except (ValueError,TypeError):continue
        count+=1
        unanswered='[UNREPLIED]' in line or ' SYN_SENT ' in line
        if (b,d)!=(e,g):
            key=(proto,a,b,d,e,g)
            if key in translations or len(translations)<32:translations[key]+=1
        if (a,c)!=(f,h):
            key=(proto,a,c,f,h)
            if key in snat or len(snat)<32:snat[key]+=1
        # Attribute original source only, and use current unambiguous neighbour evidence.
        mac=mapping.get(a)
        if not isinstance(mac,str) or not re.fullmatch(r'(?:[a-f0-9]{2}:){5}[a-f0-9]{2}',mac):continue
        if mac not in profiles and len(profiles)>=48:continue
        row=profiles.setdefault(mac,{'ip':a,'flows':0,'unanswered':0,'dns':0,'dns_unanswered':0,'ports':{}})
        if row['ip']!=a:row['ip']='multiple'
        row['flows']+=1;row['unanswered']+=int(unanswered)
        if d==53:row['dns']+=1;row['dns_unanswered']+=int(unanswered)
        key=proto+'/'+str(d)
        if key in row['ports'] or len(row['ports'])<16:row['ports'][key]=row['ports'].get(key,0)+1
    return {'nat_observed':[dict(proto=k[0],source=k[1],original=k[2],port=k[3],translated=k[4],translated_port=k[5],flows=v) for k,v in translations.most_common(16)],'snat_observed':[dict(proto=k[0],source=k[1],port=k[2],translated=k[3],translated_port=k[4],flows=v) for k,v in snat.most_common(16)],'devices':profiles,'parsed':count}


def accumulate_devices(report,sample):
    report['nat_observed']=sample['nat_observed'];report['snat_observed']=sample['snat_observed'];report['nat_sample_flows']=sample['parsed'];report['nat_sample_at']=int(time.time())
    native_device_sample(report,sample)
    profiles=report.setdefault('device_profiles',{})
    for mac,row in sample['devices'].items():
        if mac not in profiles and len(profiles)>=48:continue
        dst=profiles.setdefault(mac,{'samples':0,'flow_peak':0,'unanswered_samples':0,'dns_unanswered_samples':0,'ports':{}})
        dst['last_ip']=row['ip'];dst['samples']+=1;dst['flow_peak']=max(dst['flow_peak'],row['flows']);dst['unanswered_samples']+=int(row['unanswered']>0);dst['dns_unanswered_samples']+=int(row['dns_unanswered']>0)
        for port in row['ports']:
            if port in dst['ports'] or len(dst['ports'])<16:dst['ports'][port]=dst['ports'].get(port,0)+1


def read_draft():
    from command_transport import read_regular
    try:return read_regular(Path('/var/lib/iptables-manager/draft.rules'),limit=524288).decode('utf-8','strict')
    except (OSError,ValueError,UnicodeError):return ''


def read_draft6():
    from command_transport import read_regular
    try:return read_regular(Path('/var/lib/iptables-manager/draft6.rules'),limit=524288).decode('utf-8','strict')
    except (OSError,ValueError,UnicodeError):return ''


def isolated_sample(payload,timeout=35):
    # Explicit fixed UID/GID, no supplementary groups. Child cannot access root-only report or keys.
    # Inherits collector cgroup, no-IP policy and NoNewPrivileges. No raw file from web.
    raw=json.dumps(payload,ensure_ascii=True,separators=(',',':')).encode()
    if len(raw)>2500000:raise ValueError('Campione oltre limite')
    cmd=['/usr/bin/python3','-E','-s','-B',str(Path(__file__).resolve()),'advisor-analyze-sample']
    p=subprocess.run(cmd,input=raw,stdout=subprocess.PIPE,stderr=subprocess.DEVNULL,timeout=timeout,user=65534,group=65534,extra_groups=[],env={'PATH':'/usr/bin:/bin','LC_ALL':'C'})
    if p.returncode or len(p.stdout)>262144:raise ValueError('Analizzatore isolato non disponibile')
    out=strict_json_loads(p.stdout)
    if not isinstance(out,dict):raise ValueError('Risultato analizzatore non valido')
    return out


def simulate_pair(raw,draft,packet,evidence,local_ips,nonether=()):
    """Read-only comparison for the isolated analyzer; exact-input reuse."""
    live=simulate_path(raw,packet,evidence,local_ips,nonether)
    proposed=(live if draft==raw else simulate_path(draft,packet,evidence,local_ips,nonether)) if draft else None
    return {'packet':packet,'live':live,'draft':proposed,'ipset_probe_count':len(evidence)}


def simulate_routed_pair(d):
    """Pure bounded replay of the root collector’s two derived paths."""
    packets=d['simulate_routed'];e=d.get('evidence',{});ips=d.get('local_ips',[])
    if type(packets) is not dict or not packets or set(packets)-{'live','draft'}:raise ValueError('Percorsi non validi')
    results={};memo={}
    for side,packet in packets.items():
        p=simulation_packet(dict(packet,confirm=True));raw=d['rules'] if side=='live' else d['draft']
        if not raw:raise ValueError('Fotografia non disponibile')
        k=(raw,tuple(sorted(p.items())))
        if k not in memo:memo[k]=simulate_path(raw,p,e,ips,d.get('nonether',[]))
        results[side]=memo[k]
    return results


def analyzer_entry():
    import ctypes
    if ctypes.CDLL(None,use_errno=True).prctl(38,1,0,0,0)!=0:raise ValueError('Impossibile impostare NoNewPrivileges')
    if os.getuid()!=65534 or os.geteuid()!=65534 or os.getgid()!=65534 or os.getgroups():raise ValueError('Identità analizzatore non valida')
    status=Path('/proc/self/status').read_text()[:16384]
    if not re.search(r'^CapEff:\s+0+$',status,re.M) or not re.search(r'^CapPrm:\s+0+$',status,re.M):raise ValueError('Capacità analizzatore inattese')
    data=sys.stdin.buffer.read(2500001)
    if len(data)>2500000:raise ValueError('Campione eccessivo')
    d=strict_json_loads(data)
    if 'ct_binding' in d:
        return existing_conntrack_replay(d)
    if 'simulate_routed' in d:
        # Root collector has already done the bounded kernel lookup. The
        # isolated worker performs only pure NAT/filter replay.
        return simulate_routed_pair(d)
    if 'simulate' in d:
        p=d['simulate'];raw=d['rules'];draft=d.get('draft','');e=d.get('evidence',{});ips=d.get('local_ips',[])
        return simulate_pair(raw,draft,p,e,ips,d.get('nonether',[]))
    r=d['report']
    if d.get('rules') is not None:
        raw=d['rules'];digest=guard_observation(r,raw,d.get('evidence',{}),d.get('draft',''),d.get('nonether',[]))
        if r.get('rules_digest') and r['rules_digest']!=digest:r['rules_changes']=r.get('rules_changes',0)+1
        r['rules_digest']=digest;r['firewall']=afirewall(raw);r['firewall_samples']+=1;r['firewall_baseline']=False
    if d.get('flows') is not None:accumulate_devices(r,observed_nat_and_devices(d['flows'],d.get('neighbours',{})))
    r['recommendations']=arecommend(r)
    return r


RESUME_SCHEMA=1
RESUME_TIMER='iptm-advisor-resume.timer'
RESUME_SERVICE='iptm-advisor-resume.service'

def advisor_boot_id():
    value=Path('/proc/sys/kernel/random/boot_id').read_text().strip()
    if not re.fullmatch(r'[0-9a-f]{8}(?:-[0-9a-f]{4}){3}-[0-9a-f]{12}',value):raise ValueError('Identificativo boot non valido')
    return value

def resume_remaining(r):
    hours=r.get('hours')
    seconds=r.get('observed_seconds')
    if r.get('resume_schema')!=RESUME_SCHEMA or type(hours)!=int or hours not in DURATIONS or type(seconds)!=int or not 0<=seconds<=hours*3600:return 0
    return hours*3600-seconds

def resume_eligible(r,boot,automatic):
    if r.get('status') not in ('queued','running','interrupted') or resume_remaining(r)<=0:return False
    if automatic and (r.get('resume_after_boot') is not True or r.get('boot_id')==boot):return False
    return True

def ensure_resume_timer():
    # Fixed root-owned unit, stable helper path across supported updates.
    base=Path('/etc/systemd/system')
    service=("[Unit]\nDescription=IPTM resume opted-in observation after boot\n"
             "Wants=network-online.target\nAfter=network-online.target iptm-update-recover.service\n"
             "[Service]\nType=oneshot\nExecStart=/usr/local/sbin/iptm-helper advisor boot-resume\n"
             "StandardInput=null\nTimeoutStartSec=45\nUMask=0077\n")
    timer=("[Unit]\nDescription=IPTM optional observation recovery at boot\n"
           "[Timer]\nOnBootSec=120s\nAccuracySec=15s\nUnit="+RESUME_SERVICE+"\n"
           "[Install]\nWantedBy=timers.target\n")
    for name,content in ((RESUME_SERVICE,service),(RESUME_TIMER,timer)):
        path=base/name;raw=content.encode()
        if os.path.lexists(path):
            st=path.lstat()
            if not stat.S_ISREG(st.st_mode) or st.st_uid!=0 or st.st_nlink!=1 or st.st_mode&0o022 or path.read_bytes()!=raw:
                raise ValueError('Unità ripresa già presente ma non riconosciuta')
        else:durable_replace(path,raw,mode=0o644,create_only=True)
    subprocess.run(['/usr/bin/systemctl','daemon-reload'],check=True,timeout=8,stdout=subprocess.DEVNULL,stderr=subprocess.DEVNULL)
    # Only enable for future boots; never start the timer immediately.
    subprocess.run(['/usr/bin/systemctl','enable',RESUME_TIMER],check=True,timeout=8,stdout=subprocess.DEVNULL,stderr=subprocess.DEVNULL)

def resume_observation(r,automatic=False):
    boot=advisor_boot_id()
    if not resume_eligible(r,boot,automatic):
        if automatic:return {'ok':True,'resumed':False}
        raise ValueError('Nessuna osservazione interrotta con checkpoint compatibile')
    if os.path.lexists('/var/lib/iptm-update-recovery/pending.json'):
        raise ValueError('Aggiornamento pendente: ripresa non consentita')
    require_no_browser_upload()
    release_shared_runtime()
    if any(aactive(u) for u in ('iptm-advisor','iptm-advisor-ai',LOCAL_UNIT,DOWNLOAD_UNIT)):
        raise ValueError('Altra attività Advisor in corso')
    r.update(status='queued',boot_id=boot,resumes=int(r.get('resumes',0))+1,updated=int(time.time()))
    r.pop('diagnostic',None)
    asave('report.json',r)
    try:alaunch('iptm-advisor','observe',resume_remaining(r)+120)
    except Exception:
        r.update(status='error',diagnostic='Ripresa non riuscita; nessun tentativo automatico ripetuto.')
        asave('report.json',r);raise
    return {'ok':True,'resumed':True}

def native_resource_guard(report, metrics):
    """Explicit, session-scoped protection of the observer only."""
    if report.get('protect_resources') is not True:
        return False
    mb = metrics.get('available_mb')
    streak = report.get('critical_memory_streak', 0)
    if type(streak) is not int or not 0 <= streak <= 3:
        streak = 0
    streak = min(3, streak + 1) if type(mb) is int and 0 <= mb < 128 else 0
    report['critical_memory_streak'] = streak
    return streak >= 3


def native_auto_memory(report):
    """Save only the existing aggregate-only memory format, with explicit opt-in."""
    if report.get('auto_memory') is not True or report.get('status') != 'complete':
        return False
    token = native_memory_token(report)
    if not token or not native_memory_outcomes(report):
        return False
    asave('native-memory.json', native_memory_record(
        aload('native-memory.json'), report, {'action': 'save', 'token': token}))
    return True


def observe():
    r=aload('report.json')
    remaining=resume_remaining(r)
    if r.get('status')!='queued' or remaining<=0:raise ValueError('Checkpoint osservazione non valido')
    r['status']='running';asave('report.json',r)
    # A reboot or manual resume cannot establish continuity of resource trends.
    r.pop('native_trend',None)
    r['critical_memory_streak']=0
    for row in r.get('native_devices',{}).values():row['streak']=0
    for row in r.get('native_intelligence',{}).get('signals',{}).values():row['streak']=0
    base=r['observed_seconds'];segment_start=time.monotonic()
    deadline=segment_start+remaining;last=int(time.time())-1;eve_last=int(time.time()) if r.get('resumes',0) else r['started']
    valid,mean,m2=r.get('flow_statistics',[0,0.0,0.0])
    def checkpoint():
        r['observed_seconds']=min(r['hours']*3600,base+max(0,int(time.monotonic()-segment_start)))
        r['flow_statistics']=[valid,mean,m2]

    try:
        while time.monotonic()<deadline:
            m=metrics()
            if native_resource_guard(r,m):
                r.update(status='stopped',resume_after_boot=False,
                         diagnostic='Protezione risorse: osservazione arrestata dopo tre campioni consecutivi sotto 128 MiB disponibili. Riavvio automatico disabilitato.')
                break
            r['samples']+=1;flows=None;mapping={};native_flow=None;native_backlog=None
            if 'available_mb' in m:
                r['memory_samples']=r.get('memory_samples',0)+1
                if m['available_mb']<256:r['lowmem_samples']+=1
            else:r['memory_unavailable']=r.get('memory_unavailable',0)+1
            if m.get('conntrack_max',0)>0 and 'conntrack_count' in m:
                r['conntrack_samples']=r.get('conntrack_samples',0)+1
                r['ct_peak_pct']=max(r['ct_peak_pct'],round(100*m['conntrack_count']/m['conntrack_max'],1))
            else:r['conntrack_unavailable']=r.get('conntrack_unavailable',0)+1
            if set(r['areas'])&{'vpn','iot','dns','resources','firewall','docker'}:
                mode,raw=kernel_data()
                if mode in ('kernel','netlink'):
                    n,u,d,du=aflow(raw);native_flow=(n,u,d,du);r['flow_samples']+=1
                    if 'iot' in r['areas'] or 'docker' in r['areas']:
                        flows=raw
                        if 'iot' in r['areas']:
                            try:
                                from device_insights import neighbours
                                mapping=neighbours()
                            except (OSError,ValueError):r['neighbour_unavailable']=r.get('neighbour_unavailable',0)+1
                    if valid>=5 and abs(n-mean)>max(10,3*math.sqrt(max(0,m2/(valid-1)))):r['flow_anomalies']+=1
                    valid+=1;delta=n-mean;mean+=delta/valid;m2+=delta*(n-mean)
                    r['flow_mean']=round(mean,1);r['flow_peak']=max(r['flow_peak'],n)
                    if d and du/d>=0.5:r['dns_bad_samples']+=1
                else:
                    r['partial_samples']+=1;r['flow_unavailable']=r.get('flow_unavailable',0)+1
            now=int(time.time())-1
            if now>=last:
                st,raw=bounded_output(['/usr/bin/journalctl','-k','--since','@'+str(last),'--until','@'+str(now)+'.999999','-o','cat','--no-pager','-n','1000'],262144,5)
                if st=='ok':
                    ajournal(raw,r['blocks'],r['vpn_destinations'],r.setdefault('guard_scenarios',{}),r.setdefault('filter_scenarios',{}));r['journal_samples']+=1
                    if len(raw.splitlines())>=1000:r['partial_samples']+=1
                else:
                    r['partial_samples']+=1;r['journal_unavailable']=r.get('journal_unavailable',0)+1
                last=now+1
            if 'qos' in r['areas']:
                st,raw=bounded_output(['/usr/sbin/tc','-s','qdisc','show'],131072,4)
                if st=='ok':
                    r['qos_samples']+=1
                    # An unrecognized tc format is missing evidence, not an empty queue.
                    if re.search(r'backlog \S+ [0-9]+p',raw):
                        native_backlog=bool(re.search(r'backlog \S+ [1-9][0-9]*p',raw))
                    if native_backlog:r['qos_backlog_samples']+=1
                else:
                    r['partial_samples']+=1;r['qos_unavailable']=r.get('qos_unavailable',0)+1
            if 'ids' in r['areas']:
                end=int(time.time())
                if end>eve_last:
                    try:
                        rows=safe_tail(EVE_PATHS[0],262144)
                        for line in rows:
                            try:
                                e=strict_json_loads(line);stamp=utc_timestamp(e.get('timestamp'))
                                if e.get('event_type')=='alert' and stamp is not None and eve_last<=stamp<end:r['ids_alerts']+=1
                            except (ValueError,AttributeError,TypeError):pass
                        r['ids_sample']=True;r['ids_samples']=r.get('ids_samples',0)+1
                        # Tail windows can miss events under rotation or load.
                        if sum(len(x)+1 for x in rows)>=250000:r['partial_samples']+=1
                    except (OSError,ValueError):
                        r['partial_samples']+=1;r['ids_unavailable']=r.get('ids_unavailable',0)+1
                    eve_last=end
            payload={'report':r,'flows':flows,'neighbours':mapping}
            if set(r['areas'])&{'vpn','iot','docker','firewall'} and (r['samples']==1 or r['samples']%5==0):
                st,raw=bounded_output(['/usr/sbin/iptables-save','-c'],524288,5)
                if st=='ok':
                    draft=read_draft();evidence=sample_ipsets(raw,r.get('filter_scenarios',{}),draft)
                    payload.update(rules=raw,evidence=evidence,draft=draft,nonether=current_nonether())
                else:
                    r['partial_samples']+=1;r['firewall_unavailable']=r.get('firewall_unavailable',0)+1
            if flows is not None or 'rules' in payload:
                try:r=isolated_sample(payload);r['isolated_samples']=r.get('isolated_samples',0)+1
                except (OSError,ValueError,subprocess.SubprocessError):r['partial_samples']+=1;r['isolated_unavailable']=r.get('isolated_unavailable',0)+1
            native_sample(r,m,native_flow,native_backlog)
            native_trend(r,m,time.monotonic())
            r['blacklist_events']=sum(n for k,n in r['blocks'].items() if k.startswith('blacklist|'))
            checkpoint();r['updated']=int(time.time());r['recommendations']=arecommend(r);asave('report.json',r)
            time.sleep(max(0,min(60,deadline-time.monotonic())))
        if r['status']!='stopped':r['status']='complete' if report_has_evidence(r) else 'error'
    except Exception:r['status']='error';r['diagnostic']='Raccolta interrotta da errore; verificare disponibilità delle sorgenti e risorse.'
    checkpoint();r['updated']=int(time.time());r['recommendations']=arecommend(r);asave('report.json',r)
    try:native_auto_memory(r)
    except (OSError,ValueError):
        r['memory_auto_error']=True
        asave('report.json',r)


def external_summary(r):
    # Construct from known numeric fields only. No raw text, IP/MAC, domains,
    # exact tuples, credentials, timestamps, logs, configurations or identifiers.
    fields=('samples','flow_samples','journal_samples','partial_samples','flow_peak','flow_mean','flow_anomalies','dns_bad_samples','ct_peak_pct','lowmem_samples','qos_samples','qos_backlog_samples','blacklist_events','ids_alerts','ids_samples')
    result={k:r[k] for k in fields if type(r.get(k)) in (int,float) and math.isfinite(r[k]) and 0<=r[k]<=10**9}
    result['blocks']=[]
    for k,v in sorted(r.get('blocks',{}).items())[:256]:
        if re.fullmatch(r'(vpn|vpn-local|vpn-private|vpn-other|docker|blacklist|unmatched|denied)\|(vpn|other)\|(tcp|udp)\|[0-9]{1,5}',k) and type(v)==int and 0<=v<=10**9:
            result['blocks'].append([*k.split('|'),v])
    result['firewall']={k:v for k,v in r.get('firewall',{}).items() if k in ('rules','duplicates','dnat_permissions','iot_discovery_conflict_possible','docker_runtime_hook_visible') and type(v) in (bool,int)}
    result['areas']=[a for a in AREAS if a in r.get('areas',[])]
    return result

class NoRedirect(urllib.request.HTTPRedirectHandler):
    def redirect_request(self,*args,**kwargs):raise ValueError('Redirect API non consentito')


def ahttp(url,payload,key='',timeout=25):
    headers={'Content-Type':'application/json','Accept':'application/json'}
    if key:headers['Authorization']='Bearer '+key
    req=urllib.request.Request(url,data=json.dumps(payload,ensure_ascii=True).encode(),headers=headers,method='POST')
    opener=urllib.request.build_opener(urllib.request.ProxyHandler({}),NoRedirect(),urllib.request.HTTPSHandler(context=ssl.create_default_context()))
    with opener.open(req,timeout=timeout) as f:
        data=f.read(131073)
    if len(data)>131072:raise ValueError('Risposta troppo grande')
    return strict_json_loads(data)


def preview_summary(c,r,test=False):
    summary={'test':True,'samples':0,'areas':[]} if test else external_summary(r)
    if c['provider'] in LOCAL_PROVIDERS and 'blocks' in summary:summary['blocks']=summary['blocks'][:12]
    return summary


def preview_digest(c,summary):
    return hashlib.sha256(json.dumps({'config':c,'summary':summary},sort_keys=True,separators=(',',':'),ensure_ascii=True).encode()).hexdigest()


def infer():
    state=aload('ai.json');r=aload('report.json');c=aconfig(state['config']);p=c['provider'];model=c['model']
    state['status']='running';asave('ai.json',state)
    try:
        if not state.get('test_only') and r.get('started')!=state['report_started']:raise ValueError('Report cambiato')
        summary=preview_summary(c,r,state.get('test_only',False))
        if not secrets.compare_digest(state.get('preview_digest',''),preview_digest(c,summary)):raise ValueError('Riepilogo cambiato; nuovo consenso necessario')
        messages=[{'role':'system','content':'Sei un revisore di firewall. Rispondi in italiano con consigli verificabili, rischi e incertezze. Dati campionati, non una traccia completa. Non proporre modifica di blacklist, GeoIP o CrowdSec, né comandi shell, né regole da applicare automaticamente. Non inventare IP o attribuzioni di app. Nessun tool disponibile.'},{'role':'user','content':json.dumps(summary,ensure_ascii=True,separators=(',',':'))}]
        if p in PROVIDERS:
            key=aload('keys.json').get(p,'')
            if not isinstance(key,str) or not re.fullmatch(r'[!-~]{8,512}',key):raise ValueError('Chiave API mancante o non valida')
            data={'model':model,'messages':messages,'max_tokens':512,'stream':False,'temperature':0.1}
            if p=='openrouter':data['provider']={'data_collection':'deny','allow_fallbacks':False}
            out=ahttp(PROVIDERS[p],data,key);content=out['choices'][0]['message']['content']
        elif p in ('ollama','compatible-ollama'):
            # Local model must already be installed by the administrator. No pull.
            local_admission(c)
            out=ahttp(f"http://{c['host']}:{c['port']}/api/chat",{'model':model,'messages':messages,'stream':False,'keep_alive':0,'options':{'num_ctx':2048,'num_predict':128,'num_thread':1,'temperature':0.1}},key=custom_key(c),timeout=240);content=out['message']['content']
        elif p in ('llama','compatible'):
            local_admission(c)
            out=ahttp(f"http://{c['host']}:{c['port']}/v1/chat/completions",{'model':model,'messages':messages,'max_tokens':128,'stream':False,'temperature':0.1},key=managed_key(c) if p=='llama' else custom_key(c),timeout=240);content=out['choices'][0]['message']['content']
        else:raise ValueError('Motore non selezionato')
        if not isinstance(content,str) or not content.strip():raise ValueError('Risposta testuale assente')
        # Never echo credential-like strings or API errors. Provider answer is
        # untrusted text, not a structured action or executable rule.
        redact=list(aload('keys.json').values())
        if p=='llama':redact.append(managed_key(c))
        for k in redact:
            if isinstance(k,str) and k:content=content.replace(k,'[redatto]')
        state['text']=''.join(x for x in content[:10000] if x in '\n\t' or (ord(x)>=32 and ord(x)!=127));state['status']='complete'
    except urllib.error.HTTPError as e:state['status']='error';state['error']='API HTTP '+str(e.code)+'; verificare modello, chiave, disponibilità e quota.'
    except Exception:state['status']='error';state['error']='Richiesta non completata: verificare chiave, endpoint, modello, RAM e timeout. Nessun fallback automatico.'
    state['updated']=int(time.time());asave('ai.json',state)


# Local model provisioning is explicitly separate from the web-facing sudo helper.
# Build source code as a normal user; only a root operator can import verified artifacts.
import tempfile
import shlex
import socket
LOCALDIR=Path('/var/lib/iptm-advisor-local')
MODEL_ID=re.compile(r'[a-zA-Z0-9][a-zA-Z0-9_-]{0,47}\Z')
LOCAL_UNIT='iptm-advisor-llama'
MODEL_TOTAL_LIMIT=512*1024**2
MODEL_COUNT_LIMIT=8
ATOM_FLAGS='-march=x86-64 -mtune=atom -mno-avx -mno-avx2 -mno-sse4.1 -mno-sse4.2 -mno-fma -mno-f16c -mno-bmi -mno-bmi2 -mno-popcnt -mno-avx512f -mno-aes -mno-pclmul -DWUFFS_CONFIG__AVOID_CPU_ARCH -DMA_NO_AVX2'
ATOM_OFF=('GGML_NATIVE','GGML_AVX','GGML_AVX2','GGML_AVX_VNNI','GGML_AVX512','GGML_AVX512_VBMI','GGML_AVX512_VNNI','GGML_AVX512_BF16','GGML_FMA','GGML_F16C','GGML_BMI2','GGML_SSE42','GGML_AMX_TILE','GGML_AMX_INT8','GGML_AMX_BF16','GGML_CPU_ALL_VARIANTS','GGML_BACKEND_DL','GGML_CPU_REPACK','GGML_LLAMAFILE','GGML_OPENMP','GGML_BLAS','GGML_CUDA','GGML_VULKAN','GGML_RPC','GGML_SYCL','GGML_METAL','GGML_OPENCL','LLAMA_CURL','LLAMA_BUILD_TESTS','LLAMA_BUILD_EXAMPLES','LLAMA_BUILD_WEBUI','LLAMA_BUILD_UI','LLAMA_USE_PREBUILT_UI','LLAMA_OPENSSL','LLAMA_LLGUIDANCE','GGML_CCACHE','BUILD_SHARED_LIBS')


def atom_build_args(src,build):
    return ['/usr/bin/cmake','-S',str(src),'-B',str(build),'-DCMAKE_BUILD_TYPE=Release','-DCMAKE_C_FLAGS_RELEASE=-O2 -DNDEBUG','-DCMAKE_CXX_FLAGS_RELEASE=-O2 -DNDEBUG','-DCMAKE_EXPORT_COMPILE_COMMANDS=ON','-DCMAKE_C_COMPILER=/usr/bin/gcc','-DCMAKE_CXX_COMPILER=/usr/bin/g++','-DCMAKE_C_FLAGS='+ATOM_FLAGS,'-DCMAKE_CXX_FLAGS='+ATOM_FLAGS,'-DLLAMA_BUILD_SERVER=ON','-DLLAMA_BUILD_TOOLS=ON','-DFETCHCONTENT_FULLY_DISCONNECTED=ON',*['-D'+k+'=OFF' for k in ATOM_OFF]]


def atom_check_commands(build):
    # Reject accidental native or higher-ISA flags. This does not certify
    # target attributes/assembly or dependencies; test on the target CPU too.
    data=json.loads((build/'compile_commands.json').read_text())
    if not isinstance(data,list) or not data:raise ValueError('Database di compilazione mancante')
    for row in data:
        args=row.get('arguments') or shlex.split(row['command'])
        for f in args:
            if f.startswith('-march=') and f!='-march=x86-64':raise ValueError('Architettura di compilazione non ammessa')
            if re.match(r'^-m(?:avx|sse4|fma|f16c|bmi|popcnt|amx|aes|pclmul)',f):raise ValueError('Flag CPU non ammesso: '+f)
    return len(data)


def atom_build_step(args, env, timeout):
    import signal
    # CMake may have spawned make and a compiler; stop the whole build group.
    with subprocess.Popen(['/usr/bin/nice','-n','19',*args],env=env,
                          stdin=subprocess.DEVNULL,start_new_session=True) as proc:
        try:
            rc=proc.wait(timeout=timeout)
        except subprocess.TimeoutExpired:
            with contextlib.suppress(ProcessLookupError):
                os.killpg(proc.pid,signal.SIGKILL)
            raise ValueError(f'Tempo massimo della compilazione superato ({timeout} s)') from None
        if rc:
            raise subprocess.CalledProcessError(rc,args)


def atom_compile(path):
    if os.geteuid()==0:raise ValueError('Compilare come utente non privilegiato, non root')
    if os.uname().machine!='x86_64':raise ValueError('Richiesto ambiente Linux amd64')
    src=Path(path).resolve(strict=True)
    if not (src/'CMakeLists.txt').is_file() or not (src/'ggml'/'CMakeLists.txt').is_file():raise ValueError('Selezionare i sorgenti ufficiali llama.cpp già verificati')
    for tool in ('cmake','gcc','g++','make'):
        if not Path('/usr/bin',tool).is_file():raise ValueError('Dipendenza mancante: '+tool)
    if metrics().get('available_mb',0)<768:raise ValueError('Compilazione rifiutata: meno di 768 MiB di RAM disponibili. Compilare su un altro host amd64 con Debian compatibile.')
    if shutil.disk_usage(Path.home()).free<3*1024**3:raise ValueError('Servono almeno 3 GiB liberi nella home')
    build=Path(tempfile.mkdtemp(prefix='iptm-llama-atom-',dir=Path.home()))
    env={'PATH':'/usr/bin:/bin','HOME':str(Path.home()),'LANG':'C','LC_ALL':'C'}
    atom_build_step(atom_build_args(src,build),env,600)
    count=atom_check_commands(build)
    atom_build_step(['/usr/bin/cmake','--build',str(build),'--target','llama-server','--parallel','1'],env,14400)
    binary=build/'bin'/'llama-server'
    if not binary.is_file():raise ValueError('llama-server non prodotto')
    subprocess.run([str(binary),'--version'],env=env,check=True,timeout=30,stdin=subprocess.DEVNULL)
    with binary.open('rb') as f:digest=hashlib.file_digest(f,'sha256').hexdigest()
    return {'ok':True,'binary':str(binary),'sha256':digest,'compile_commands':count,'note':'Collaudo --version eseguito su questo host; compatibilità e inferenza sul N450 ancora da verificare.'}


def local_directory(create=False):
    if create:
        try:
            LOCALDIR.mkdir(mode=0o755)
            LOCALDIR.chmod(0o755)
        except FileExistsError:pass
    fd=open_directory(LOCALDIR)
    try:
        st=os.fstat(fd)
        if st.st_uid!=0 or st.st_mode&0o022 or st.st_mode&0o005!=0o005:raise ValueError('Archivio modelli non protetto o non leggibile dal servizio')
    finally:os.close(fd)


def local_file(path,kind):
    try:
        s=path.lstat()
        size_limit=(128 if kind=='runtime' else 256)*1024**2
        return stat.S_ISREG(s.st_mode) and s.st_uid==0 and s.st_nlink==1 and not s.st_mode&0o222 and bool(s.st_mode&(0o111 if kind=='runtime' else 0o444)) and 0<s.st_size<=size_limit
    except OSError:return False


def gguf_header(head,size):
    """Check little-endian GGUF v2/v3 framing and plausible table bounds.

    This is deliberately a header gate, not a full GGUF parser or proof of
    compatibility with a specific runtime. Full model loading is sandboxed.
    """
    import struct
    if len(head)<24 or head[:4]!=b'GGUF':raise ValueError('Intestazione GGUF incompleta o non valida')
    version,tensors,metadata=struct.unpack_from('<IQQ',head,4)
    if version not in (2,3) or not 1<=tensors<=65536 or not 1<=metadata<=65536:
        raise ValueError('Versione o conteggi GGUF non supportati (v2/v3, modello non vuoto)')
    # Minimum encoded bytes: tensor name length, dimension count, type, offset;
    # metadata key length and value type. Real tables/data require more.
    if size<=24+24*tensors+12*metadata:raise ValueError('Tabelle GGUF oltre la dimensione del file')
    return version


def model_header_valid(path):
    try:
        fd=os.open(path,os.O_RDONLY|os.O_NOFOLLOW|os.O_NONBLOCK|os.O_CLOEXEC)
        try:
            st=os.fstat(fd)
            if not stat.S_ISREG(st.st_mode) or st.st_uid!=0 or st.st_nlink!=1 or st.st_mode&0o222:return False
            gguf_header(os.read(fd,24),st.st_size)
            return True
        finally:os.close(fd)
    except (OSError,ValueError):return False


def local_inventory():
    try:local_directory()
    except FileNotFoundError:return {'runtime':False,'models':[]}
    return {'runtime':local_file(LOCALDIR/'llama-server','runtime'),'models':[{'id':p.stem,'size_mb':round(p.stat().st_size/1048576,1),'header_valid':model_header_valid(p)} for p in sorted(LOCALDIR.glob('*.gguf'))[:32] if MODEL_ID.fullmatch(p.stem) and local_file(p,'model')]}


def bundled_runtime_info():
    # Only the fixed immutable release member; no web-supplied path or digest.
    from command_transport import read_regular
    root=Path(__file__).absolute().parent.parent
    rel='extensions/llama_server.bin'
    try:
        for directory in (root,root/'extensions'):
            fd=open_directory(directory)
            try:
                ds=os.fstat(fd)
                if ds.st_uid or ds.st_mode&0o022:return None
            finally:os.close(fd)
        raw=read_regular(root/'native-manifest.json',owner=0,limit=256*1024)
        manifest=strict_json_loads(raw)
        digest=manifest['sha256'].get(rel,'')
        if not re.fullmatch('[a-f0-9]{64}',digest):return None
        p=root/rel;st=p.lstat()
        if not stat.S_ISREG(st.st_mode) or st.st_uid or st.st_nlink!=1 or st.st_mode&0o022 or not 64<=st.st_size<=32*1024**2:return None
        return {'sha256':digest,'size_mb':round(st.st_size/1048576,1)}
    except (OSError,ValueError,TypeError,KeyError,AttributeError):return None


def local_install_bundled():
    meta=bundled_runtime_info()
    if not meta:raise ValueError('Runtime Atom incorporato non disponibile o non protetto')
    if os.uname().machine!='x86_64':raise ValueError('Runtime riservato ad amd64')
    if aactive(LOCAL_UNIT):raise ValueError('Arrestare prima il motore locale')
    p=Path(__file__).absolute().with_name('llama_server.bin')
    return local_import('runtime',p,meta['sha256'])


def local_import(kind,src,digest,model_id=''):
    # Fixed staging path for browser uploads or explicit root CLI. Never execute imported code here.
    if kind not in ('runtime','model') or not isinstance(digest,str) or (digest and not re.fullmatch('[a-fA-F0-9]{64}',digest)):raise ValueError('SHA-256 facoltativo non valido')
    if kind=='model' and model_id in MODEL_CATALOG:
        expected=MODEL_CATALOG[model_id][1]
        if digest and digest.lower()!=expected:raise ValueError('Nome catalogo riservato al modello verificato')
        digest=expected
    if kind=='model' and not MODEL_ID.fullmatch(model_id):raise ValueError('Identificatore modello non valido')
    local_directory(create=True)
    if aactive(LOCAL_UNIT):raise ValueError('Arrestare prima il motore locale')
    target=LOCALDIR/('llama-server' if kind=='runtime' else model_id+'.gguf')
    limit=(128 if kind=='runtime' else 256)*1024**2
    fd=os.open(src,os.O_RDONLY|os.O_NOFOLLOW|os.O_NONBLOCK)
    tmp=None
    try:
        st=os.fstat(fd)
        if not stat.S_ISREG(st.st_mode) or not 0<st.st_size<=limit:raise ValueError('File non regolare o troppo grande')
        head=os.read(fd,64);os.lseek(fd,0,os.SEEK_SET)
        if kind=='model':gguf_header(head,st.st_size)
        if kind=='runtime':
            import struct
            if len(head)!=64 or head[:7]!=b'\x7fELF\x02\x01\x01' or head[18:20]!=b'\x3e\x00' or head[16:18] not in (b'\x02\x00',b'\x03\x00'):raise ValueError('Eseguibile ELF Linux amd64 atteso')
            _,_,ev,entry,phoff,_,_,ehsize,phsize,phnum,_,_,_=struct.unpack_from('<HHIQQQIHHHHHH',head,16)
            if ev!=1 or not entry or ehsize!=64 or phsize!=56 or not 1<=phnum<=256 or phoff<64 or phoff+phsize*phnum>st.st_size:raise ValueError('Intestazione ELF incompleta')
            ph=os.pread(fd,phsize*phnum,phoff)
            if len(ph)!=phsize*phnum:raise ValueError('Tabella segmenti ELF incompleta')
            executable=False
            for i in range(phnum):
                typ,flags,off,va,pa,fs,ms,align=struct.unpack_from('<IIQQQQQQ',ph,i*phsize)
                if typ==1:
                    if fs>ms or off+fs>st.st_size:raise ValueError('Segmento ELF non valido')
                    if flags&1 and va<=entry<va+fs:executable=True
            if not executable:raise ValueError('Punto di ingresso ELF non eseguibile')
        if kind=='model':
            models=[p for p in LOCALDIR.glob('*.gguf') if p!=target]
            if len(models)>=MODEL_COUNT_LIMIT or any(not local_file(p,'model') for p in models):raise ValueError('Archivio modelli pieno o non integro')
            if sum(p.stat().st_size for p in models)+st.st_size>MODEL_TOTAL_LIMIT:raise ValueError('Limite complessivo modelli 512 MiB')
        if shutil.disk_usage(LOCALDIR).free<st.st_size+128*1024**2:raise ValueError('Spazio insufficiente: riserva minima 128 MiB')
        n=0;h=hashlib.sha256()
        tmpfd,name=tempfile.mkstemp(prefix='.import-',dir=LOCALDIR);tmp=Path(name)
        with os.fdopen(tmpfd,'wb') as dst:
            while True:
                b=os.read(fd,1024*1024)
                if not b:break
                n+=len(b)
                if n>limit:raise ValueError('File oltre il limite')
                h.update(b);dst.write(b)
            if n!=st.st_size or (digest and h.hexdigest()!=digest.lower()):raise ValueError('SHA-256 non corrispondente; nessuna sostituzione')
            dst.flush()
            if kind=='model':
                with tmp.open('rb') as check:gguf_header(check.read(24),n)
            os.fchmod(dst.fileno(),0o555 if kind=='runtime' else 0o444);os.fsync(dst.fileno())
        os.replace(tmp,target);tmp=None
        dfd=open_directory(LOCALDIR)
        try:os.fsync(dfd)
        finally:os.close(dfd)
    finally:
        os.close(fd)
        if tmp is not None:tmp.unlink(missing_ok=True)
    return {'ok':True,'imported':target.name,'sha256':h.hexdigest(),'external_digest_verified':bool(digest)}


MODEL_CATALOG={
    'smollm2-135m-q4km':('https://huggingface.co/backpack-run/SmolLM2-135M-Instruct-GGUF/resolve/main/SmolLM2-135M-Instruct-Q4_K_M.gguf','dd18a11b8634d1684448986b8c166f75319f52082d759654aaa8fe5bd2f057e3'),
    'smollm2-135m-q5km':('https://huggingface.co/backpack-run/SmolLM2-135M-Instruct-GGUF/resolve/main/SmolLM2-135M-Instruct-Q5_K_M.gguf','00680963c363ba10593daf7568dd6e1ee4c4771a608fe1b4e43f86b564d9b823'),
}
DOWNLOADDIR=Path('/var/lib/iptm-advisor-download')
DOWNLOAD_UNIT='iptm-advisor-download'
DOWNLOAD_MAX=128*1024**2


def download_directory(create=False):
    if create:
        try:DOWNLOADDIR.mkdir(mode=0o700)
        except FileExistsError:pass
    fd=open_directory(DOWNLOADDIR)
    try:
        st=os.fstat(fd)
        if st.st_uid!=0 or st.st_mode&0o077:raise ValueError('Archivio download non privato')
    finally:os.close(fd)


def dload():
    try:download_directory()
    except FileNotFoundError:return {}
    return read_private_json(DOWNLOADDIR/'state.json',limit=4096) or {}


def dsave(value):
    download_directory()
    raw=json.dumps(value,ensure_ascii=True,separators=(',',':')).encode()
    if len(raw)>4096:raise ValueError('Stato download eccessivo')
    durable_replace(DOWNLOADDIR/'state.json',raw)


def cleanup_download():
    # Only after worker is stopped, under control lock. No arbitrary paths.
    for directory,pattern in ((DOWNLOADDIR,'.download-*'),(LOCALDIR,'.import-*')):
        if directory==DOWNLOADDIR:download_directory()
        else:local_directory()
        for path in directory.glob(pattern):
            st=path.lstat()
            if stat.S_ISREG(st.st_mode) and st.st_uid==0 and st.st_nlink==1:path.unlink()


def model_url_ok(url):
    from urllib.parse import urlsplit
    try:
        p=urlsplit(url);h=p.hostname or ''
        return p.scheme=='https' and p.port in (None,443) and p.username is None and p.password is None and (h in ('huggingface.co','hf.co') or h.endswith('.huggingface.co') or h.endswith('.hf.co'))
    except ValueError:return False


class ModelRedirect(urllib.request.HTTPRedirectHandler):
    max_redirections=5
    def redirect_request(self,req,fp,code,msg,headers,newurl):
        if not model_url_ok(newurl):raise ValueError('Destinazione download non ammessa')
        return super().redirect_request(req,fp,code,msg,headers,newurl)


def custom_model_spec(model_id,url,digest):
    from urllib.parse import urlsplit
    if not isinstance(model_id,str) or not MODEL_ID.fullmatch(model_id) or model_id in MODEL_CATALOG:raise ValueError('Nome personalizzato non valido o riservato')
    if not isinstance(url,str) or len(url)>1024 or not isinstance(digest,str) or (digest and not re.fullmatch(r'[a-fA-F0-9]{64}',digest)):raise ValueError('Link o SHA-256 facoltativo non validi')
    p=urlsplit(url)
    if p.scheme!='https' or p.netloc!='huggingface.co' or p.query or p.fragment or not re.fullmatch(r'/[A-Za-z0-9_.-]+/[A-Za-z0-9_.-]+/resolve/[A-Za-z0-9_.-]+/(?:[A-Za-z0-9_.-]+/)*[A-Za-z0-9_.-]+\.gguf',p.path,re.I) or any(x in ('.','..') for x in p.path.split('/')):raise ValueError('Usare il link HTTPS diretto /resolve/ al file GGUF su Hugging Face')
    return url,digest.lower()


def download_payload(model_id,spec=None):
    if spec is None:
        if not isinstance(model_id,str) or model_id not in MODEL_CATALOG:raise ValueError('Modello non in catalogo')
        url,digest=MODEL_CATALOG[model_id]
    else:url,digest=custom_model_spec(model_id,*spec)
    download_directory();local_directory()
    target=LOCALDIR/(model_id+'.gguf');models=[p for p in LOCALDIR.glob('*.gguf') if p!=target]
    if len(models)>=MODEL_COUNT_LIMIT or any(not local_file(p,'model') for p in models):raise ValueError('Archivio modelli pieno o non integro')
    if sum(p.stat().st_size for p in models)+DOWNLOAD_MAX>MODEL_TOTAL_LIMIT:raise ValueError('Riserva spazio modelli insufficiente')
    if shutil.disk_usage(DOWNLOADDIR).free<DOWNLOAD_MAX+128*1024**2 or shutil.disk_usage(LOCALDIR).free<400*1024**2:raise ValueError('Spazio insufficiente per download e importazione')
    opener=urllib.request.build_opener(urllib.request.ProxyHandler({}),ModelRedirect(),urllib.request.HTTPSHandler(context=ssl.create_default_context()))
    fd,name=tempfile.mkstemp(prefix='.download-',dir=DOWNLOADDIR);tmp=Path(name)
    try:
        deadline=time.monotonic()+600;count=0
        with os.fdopen(fd,'wb') as out,opener.open(urllib.request.Request(url,headers={'Accept-Encoding':'identity','User-Agent':'IPTM-Model-Manager'}),timeout=10) as response:
            if not model_url_ok(response.geturl()):raise ValueError('Destinazione download non ammessa')
            length=response.headers.get('Content-Length')
            if length is not None and (not length.isdecimal() or not 1<=int(length)<=DOWNLOAD_MAX):raise ValueError('Dimensione download non ammessa')
            while True:
                if time.monotonic()>deadline:raise ValueError('Timeout download')
                b=response.read(262144)
                if not b:break
                count+=len(b)
                if count>DOWNLOAD_MAX:raise ValueError('Download oltre limite')
                out.write(b)
            if length is not None and count!=int(length):raise ValueError('Download incompleto')
            out.flush();os.fsync(out.fileno())
        return local_import('model',tmp,digest,model_id)
    finally:tmp.unlink(missing_ok=True)


def download_worker():
    state=dload()
    if state.get('status')!='queued':raise ValueError('Richiesta download non valida')
    state.update(status='running',updated=int(time.time()));dsave(state)
    try:
        (download_payload(state['model'],state['spec']) if 'spec' in state else download_payload(state['model']));state.update(status='complete',updated=int(time.time()))
    except Exception:
        # Avoid displaying URL query strings (signed CDN redirects) or raw exceptions.
        state.update(status='error',updated=int(time.time()),diagnostic='Download o importazione non riusciti: verificare HTTPS, disponibilità, spazio e SHA-256.')
    dsave(state)
    if state['status']!='complete':raise ValueError('Download non riuscito; consultare lo stato Advisor')
    return {'ok':True}


def download_start(model_id,spec=None):
    if spec is None:
        if not isinstance(model_id,str) or model_id not in MODEL_CATALOG:raise ValueError('Modello non in catalogo')
    else:spec=custom_model_spec(model_id,*spec)
    if any(aactive(u) for u in ('iptm-advisor','iptm-advisor-ai',LOCAL_UNIT,DOWNLOAD_UNIT)):raise ValueError('Arrestare prima i processi Advisor')
    require_no_browser_upload()
    download_directory(create=True);local_directory(create=True);cleanup_download()
    state={'model':model_id,'status':'queued','updated':int(time.time())}
    if spec is not None:state['spec']=spec
    dsave(state)
    args=['/usr/bin/systemd-run','--quiet','--collect','--unit='+DOWNLOAD_UNIT,
          '--property=Type=exec','--property=RuntimeMaxSec=660','--property=MemoryMax=128M','--property=MemorySwapMax=0','--property=CPUQuota=10%','--property=Nice=15','--property=TasksMax=12','--property=LimitFSIZE='+str(DOWNLOAD_MAX),'--property=UMask=0077',
          '--property=ProtectSystem=strict','--property=ProtectHome=yes','--property=PrivateTmp=yes','--property=PrivateDevices=yes','--property=NoNewPrivileges=yes','--property=CapabilityBoundingSet=',
          '--property=ProtectKernelTunables=yes','--property=ProtectKernelModules=yes','--property=ProtectControlGroups=yes','--property=RestrictSUIDSGID=yes','--property=RestrictAddressFamilies=AF_UNIX AF_INET AF_INET6',
          '--property=SocketBindDeny=any','--property=ReadWritePaths='+str(DOWNLOADDIR)+' '+str(LOCALDIR),
          '--property=InaccessiblePaths=-/etc/shadow -/etc/gshadow -/etc/ssh -/etc/wireguard -/var/lib/iptables-manager -/var/lib/iptm-advisor -/var/lib/iptm-mailguard','--property=StandardOutput=null','--property=StandardError=null',
          '/usr/bin/python3','-E','-s','-B',str(Path(__file__).resolve()),'advisor-worker-download']
    # No automatic retry or alternative provider.
    try:r=subprocess.run(args,stdin=subprocess.DEVNULL,stdout=subprocess.DEVNULL,stderr=subprocess.DEVNULL,timeout=12)
    except subprocess.SubprocessError:raise ValueError('Esito avvio download incerto: verificare lo stato prima di riprovare') from None
    if r.returncode:state['status']='error';dsave(state);raise ValueError('Avvio download rifiutato')
    return {'ok':True}


def catalog_download(model_id):
    if os.geteuid()!=0 or not sys.stdin.isatty() or not sys.stderr.isatty() or os.environ.get('SUDO_UID','0')!='0':raise ValueError('Download da console root diretta')
    if model_id not in MODEL_CATALOG:raise ValueError('Modello non in catalogo')
    print('Download esplicito da Hugging Face. Il provider vede IP e richiesta, nessun dato della rete. SHA-256 atteso: '+MODEL_CATALOG[model_id][1],file=sys.stderr)
    if input('Confermi? Scrivi SI: ').strip()!='SI':raise ValueError('Conferma richiesta')
    advisor_dir()
    with domain_lock(Path('/run/iptm-software-update.lock'),nonblocking=True),domain_lock(ADIR/'control.lock',nonblocking=True):return download_start(model_id)


def local_import_cli(op):
    if not sys.stdin.isatty() or not sys.stderr.isatty() or os.environ.get('SUDO_UID','0')!='0':raise ValueError('Importazione riservata alla console root diretta')
    kind=op.removeprefix('import-')
    model_id=input('Identificatore modello: ').strip() if kind=='model' else ''
    src=input('Percorso del file verificato: ').strip();digest=input('SHA-256 atteso (Invio per omettere): ').strip()
    if input('Confermi la provenienza fidata? Scrivi SI: ').strip()!='SI':raise ValueError('Conferma richiesta')
    advisor_dir()
    with domain_lock(Path('/run/iptm-software-update.lock'),nonblocking=True),domain_lock(ADIR/'control.lock',nonblocking=True):
        if any(aactive(u) for u in ('iptm-advisor','iptm-advisor-ai',LOCAL_UNIT,DOWNLOAD_UNIT)):raise ValueError('Arrestare prima i processi Advisor')
        require_no_browser_upload()
        return local_import(kind,src,digest,model_id)


def custom_scope(c):
    return '|'.join((c['provider'],c['host'],str(c['port'])))


def custom_key(c):
    if c['provider'] not in CUSTOM_PROVIDERS:return ''
    keys=aload('keys.json')
    k=keys.get('custom_key','') if keys.get('custom_scope')==custom_scope(c) else ''
    if not isinstance(k,str) or (k and not re.fullmatch(r'[!-~]{8,512}',k)):raise ValueError('Chiave server non valida')
    return k


def managed_key(c):
    if c['provider']=='llama' and c['host']=='127.0.0.1' and c['port']==8080 and aload('local-state.json').get('model')==c['model']:
        from command_transport import read_regular
        key=read_regular(ADIR/'local-api.key',owner=0,private=True,limit=128).decode('ascii').strip()
        if not re.fullmatch(r'[a-f0-9]{64}',key):raise ValueError('Credenziale runtime assente o non valida; riavviare il motore')
        return key
    return ''


def local_start(model_id,select_provider=True):
    if not isinstance(model_id,str) or not MODEL_ID.fullmatch(model_id):raise ValueError('Modello non valido')
    inv=local_inventory()
    if not inv['runtime'] or model_id not in [x['id'] for x in inv['models']]:raise ValueError('Importare prima runtime e modello verificati')
    if not any(x['id']==model_id and x.get('header_valid') is True for x in inv['models']):raise ValueError('Intestazione del modello GGUF non valida; rimuoverlo e importarlo di nuovo')
    if aactive(LOCAL_UNIT):raise ValueError('Motore locale già avviato; arrestarlo prima di cambiare modello')
    if metrics().get('available_mb',0)<768:raise ValueError('RAM disponibile insufficiente: minimo 768 MiB prima dell’avvio')
    with socket.socket(socket.AF_INET,socket.SOCK_STREAM) as probe:
        try:probe.bind(('127.0.0.1',8080))
        except OSError:raise ValueError('Porta locale 8080 già occupata; nessun avvio') from None
    # Persist temporary ownership before systemd can accept the start job.
    if not select_provider:
        asave('local-state.json',{'model':model_id,'started':int(time.time()),'owner':'mailguard','phase':'starting'})
    # Auth token is delivered via systemd credential file, never argv or UI.
    durable_replace(ADIR/'local-api.key',(secrets.token_hex(32)+'\n').encode())
    # No remote API, no filesystem writes or root, no automatic model download.
    # A separate service prevents the web/helper process from running the binary.
    args=['/usr/bin/systemd-run','--quiet','--collect','--unit='+LOCAL_UNIT,
          '--property=Type=exec','--property=DynamicUser=yes','--property=LoadCredential=api-key:'+str(ADIR/'local-api.key'),('--property=RuntimeMaxSec=1800' if select_provider else '--property=RuntimeMaxSec=75'),'--property=MemoryMax=512M','--property=MemorySwapMax=0','--property=CPUQuota=50%','--property=Nice=15','--property=TasksMax=32','--property=ProtectSystem=strict','--property=ProtectHome=yes','--property=PrivateTmp=yes','--property=PrivateDevices=yes','--property=ProtectProc=invisible','--property=NoNewPrivileges=yes','--property=CapabilityBoundingSet=','--property=ProtectKernelTunables=yes','--property=ProtectKernelModules=yes','--property=ProtectControlGroups=yes','--property=RestrictSUIDSGID=yes','--property=ProtectHostname=yes','--property=ProtectClock=yes','--property=RestrictNamespaces=yes','--property=RestrictRealtime=yes','--property=LockPersonality=yes','--property=SystemCallArchitectures=native','--property=RestrictAddressFamilies=AF_INET','--property=IPAddressDeny=any','--property=IPAddressAllow=localhost','--property=SocketBindDeny=any','--property=SocketBindAllow=ipv4:tcp:8080','--property=InaccessiblePaths=-/etc/shadow -/etc/gshadow -/etc/ssh -/etc/wireguard -/var/lib/iptables-manager -/var/lib/iptm-advisor -/var/lib/iptm-mailguard','--property=StandardOutput=null','--property=StandardError=null',str(LOCALDIR/'llama-server'),'-m',str(LOCALDIR/(model_id+'.gguf')),'--alias',model_id,'--offline','--no-webui','--no-webui-mcp-proxy','--api-key-file','/run/credentials/'+LOCAL_UNIT+'.service/api-key','--host','127.0.0.1','--port','8080','-t','1','-c','2048','-b','64','-ub','32','-np','1','-ngl','0']
    try:r=subprocess.run(args,stdin=subprocess.DEVNULL,stdout=subprocess.DEVNULL,stderr=subprocess.DEVNULL,timeout=12)
    except Exception:
        # Startup outcome may be uncertain after timeout: retain credential
        # for manual stop, never launch a second instance.
        raise ValueError('Esito avvio incerto; verificare stato e arrestare il motore') from None
    if r.returncode:
        (ADIR/'local-api.key').unlink(missing_ok=True)
        raise ValueError('Avvio modello locale rifiutato')
    try:
        asave('local-state.json',{'model':model_id,'started':int(time.time()),'owner':'iptm' if select_provider else 'mailguard'})
        if select_provider:asave('config.json',aconfig(dict(provider='llama',model=model_id,host='127.0.0.1',port=8080)))
    except Exception:
        subprocess.run(['/usr/bin/systemctl','stop',LOCAL_UNIT+'.service'],timeout=12,stdout=subprocess.DEVNULL,stderr=subprocess.DEVNULL)
        (ADIR/'local-api.key').unlink(missing_ok=True)
        raise


MAILGUARD_NUMBERS=frozenset('accounts enabled pending running uncertain_tasks uncertain_moves uncertain_learning isolated_learning review_batches failed_messages feedback_ham feedback_spam protected_messages learned_campaigns ram_available_mib'.split())
MAILGUARD_FLAGS=frozenset(('manual_paused','worker_healthy','maintenance'))


def mailguard_request(req,now=None):
    now=int(time.time()) if now is None else now
    if not isinstance(req,dict) or set(req)!={'created','start','data'} or type(req['created'])!=int or not now-900<=req['created']<=now+10 or type(req['start'])!=bool:raise ValueError('Richiesta MailGuard non valida')
    d=req['data']
    if not isinstance(d,dict) or set(d)!=MAILGUARD_NUMBERS|MAILGUARD_FLAGS or not all(type(d[k])==int and 0<=d[k]<=2147483647 for k in MAILGUARD_NUMBERS) or not all(type(d[k])==bool for k in MAILGUARD_FLAGS):raise ValueError('Indicatori MailGuard non validi')
    return d


def release_shared_runtime():
    """Only stop a runtime explicitly owned by this short-lived broker."""
    state=aload('local-state.json')
    if state.get('owner')!='mailguard':return
    if aactive(LOCAL_UNIT):
        subprocess.run(['/usr/bin/systemctl','stop',LOCAL_UNIT+'.service'],check=True,timeout=12,stdout=subprocess.DEVNULL,stderr=subprocess.DEVNULL)
        if aactive(LOCAL_UNIT):raise ValueError('Arresto modello temporaneo non verificato')
    elif state.get('phase')=='starting':
        # A timed-out systemd-run may have submitted a job. Keep ownership
        # and fail closed until the bounded temporary lifetime has elapsed.
        started=state.get('started')
        if type(started)!=int or not 0<=int(time.time())-started or int(time.time())-started<90:
            raise ValueError('Avvio modello temporaneo incerto; riprovare dopo il limite di sicurezza')
    asave('local-state.json',{})
    (ADIR/'local-api.key').unlink(missing_ok=True)


def mailguard_diagnose(req, *, existing_only=False):
    # Caller holds the software-update lock and Advisor control lock. The
    # native observer and asynchronous IPTM inference are excluded by unit.
    import signal
    d=mailguard_request(req)
    def result(state,answer=''):return {'ok':True,'state':state,'answer':answer}
    if os.path.lexists('/var/lib/iptm-update-recovery/pending.json'):return result('busy')
    if d['pending'] or d['running'] or d['maintenance'] or not d['worker_healthy'] or any(aactive(u) for u in ('iptm-advisor','iptm-advisor-ai',DOWNLOAD_UNIT)) or metrics().get('available_mb',0)<256:return result('busy')
    require_no_browser_upload()
    previous=aload('local-state.json')
    temporary=False
    def expired(*_):raise TimeoutError('Tempo broker esaurito')
    prev=signal.signal(signal.SIGALRM,expired)
    signal.alarm(48)
    try:
        # A previous interrupted shared launch must not become a permanent
        # model or silently change the user's selected provider.
        if previous.get('owner')=='mailguard':
            if existing_only:return result('busy')
            release_shared_runtime()
            previous={}
        if not aactive(LOCAL_UNIT):
            if existing_only or not req['start'] or metrics().get('available_mb',0)<768:return result('native')
            choices=[x['id'] for x in local_inventory()['models'] if x.get('header_valid') is True]
            model=previous.get('model','')
            if model not in choices:model=choices[0] if len(choices)==1 else ''
            if not model:return result('native')
            temporary=True
            local_start(model,select_provider=False)
            # Do not retry inference. Only wait for the local server health.
            deadline=time.monotonic()+8
            opener=urllib.request.build_opener(urllib.request.ProxyHandler({}),NoRedirect())
            while True:
                try:
                    with opener.open('http://127.0.0.1:8080/health',timeout=2) as f:
                        if f.status==200:break
                except (OSError,urllib.error.URLError):pass
                if time.monotonic()>=deadline:return result('native')
                time.sleep(.25)
        state=aload('local-state.json');model=state.get('model','')
        if not isinstance(model,str) or not MODEL_ID.fullmatch(model) or not aactive(LOCAL_UNIT) or metrics().get('available_mb',0)<256:return result('native')
        key=managed_key(dict(provider='llama',model=model,host='127.0.0.1',port=8080))
        if not key:return result('native')
        messages=[{'role':'system','content':'Valuta solo gli indicatori aggregati antispam. Rispondi in italiano con al massimo tre suggerimenti prudenti, senza comandi. Non inventare dati.'},{'role':'user','content':'Indicatori MailGuard: '+json.dumps(d,sort_keys=True)}]
        out=ahttp('http://127.0.0.1:8080/v1/chat/completions',dict(model=model,messages=messages,stream=False,max_tokens=96,temperature=.1),key,timeout=35)
        answer=out['choices'][0]['message']['content']
        if not isinstance(answer,str) or not answer.strip():return result('native')
        return result('ready',''.join(x for x in answer.replace(key,'[redatto]')[:4000] if x in '\n\t' or 32<=ord(x)!=127))
    except Exception:return result('native')
    finally:
        signal.alarm(0);signal.signal(signal.SIGALRM,prev)
        if temporary and aload('local-state.json').get('owner')=='mailguard':
            release_shared_runtime()
            asave('local-state.json',previous)


def local_admission(c):
    if c['host']!='127.0.0.1':return
    managed=c['provider']=='llama' and c['port']==8080 and aload('local-state.json').get('model')==c['model']
    if managed:
        if not aactive(LOCAL_UNIT):raise ValueError('Motore gestito non attivo; riavviarlo dalla pagina Advisor')
        managed_key(c)
    minimum=256 if managed else 768
    if metrics().get('available_mb',0)<minimum:raise ValueError('RAM disponibile insufficiente per LLM locale')


UPLOAD_CHUNK=1024*1024
UPLOAD_MAX=256*1024**2
UPLOAD_TTL=86400

def browser_upload_status(now=None):
    # Never expose the bearer token, expected digest or raw metadata.
    now=time.time() if now is None else now
    if not os.path.lexists(DOWNLOADDIR):return {}
    download_directory()
    try:state=read_private_json(DOWNLOADDIR/'browser.json',limit=4096) or {}
    except (OSError,ValueError):return {'status':'interrupted'}
    stage=DOWNLOADDIR/'browser.gguf.part'
    if not state:return {'status':'interrupted'} if os.path.lexists(stage) else {}
    stamp=state.get('updated');size=state.get('size');offset=state.get('offset');model=state.get('model');kind=state.get('kind','model')
    if not isinstance(state.get('token'),str) or not re.fullmatch(r'[a-f0-9]{48}',state['token']) or not isinstance(state.get('sha256'),str) or (state['sha256']!='' and not re.fullmatch(r'[a-f0-9]{64}',state['sha256'])):return {'status':'interrupted'}
    if kind not in ('model','runtime') or (kind=='runtime' and model!='llama-server') or type(stamp)!=int or type(size)!=int or type(offset)!=int or not (64 if kind=='runtime' else 24)<=size<=(128*1024**2 if kind=='runtime' else UPLOAD_MAX) or not 0<=offset<=size or not isinstance(model,str) or not MODEL_ID.fullmatch(model):
        return {'status':'interrupted'}
    status='expired' if now-stamp>=UPLOAD_TTL or stamp>now+300 else 'pending'
    try:
        st=stage.lstat()
        if not stat.S_ISREG(st.st_mode) or st.st_uid!=0 or st.st_nlink!=1 or st.st_mode&0o077 or st.st_size!=offset:status='interrupted'
    except FileNotFoundError:status='interrupted'
    return {'status':status,'model':model,'size':size,'offset':offset,'updated':stamp,'kind':kind}


def require_no_browser_upload():
    if browser_upload_status():raise ValueError('Caricamento modello o runtime non concluso: annullarlo nella pagina Advisor prima di continuare')


def report_has_evidence(r):
    return any(type(r.get(k))==int and r[k]>0 for k in ('flow_samples','journal_samples','firewall_samples','qos_samples','ids_samples','memory_samples','conntrack_samples')) or r.get('ids_sample') is True


def upload_model(op,d):
    import base64,binascii
    if op!='upload-cancel' and any(aactive(u) for u in ('iptm-advisor','iptm-advisor-ai',LOCAL_UNIT,DOWNLOAD_UNIT)):raise ValueError('Arrestare prima i processi Advisor')
    if op=='upload-cancel' and not os.path.lexists(DOWNLOADDIR):
        if d!={'confirm':True}:raise ValueError('Conferma richiesta')
        return {'ok':True}
    download_directory(create=op!='upload-cancel')
    if op!='upload-cancel':local_directory(create=True)
    stage=DOWNLOADDIR/'browser.gguf.part';meta=DOWNLOADDIR/'browser.json'
    def discard():
        stage.unlink(missing_ok=True);meta.unlink(missing_ok=True)
    def save():durable_replace(meta,json.dumps(state,separators=(',',':')).encode())
    if op=='upload-cancel':
        if d!={'confirm':True}:raise ValueError('Conferma richiesta')
        discard();return {'ok':True}
    state=read_private_json(meta,limit=4096) or {}
    if op=='upload-begin':
        kind=d.get('kind','model')
        if set(d) not in ({'model','size','sha256','confirm'},{'model','size','sha256','confirm','kind'}) or kind not in ('model','runtime') or d['confirm'] is not True or not isinstance(d['model'],str) or not MODEL_ID.fullmatch(d['model']) or type(d['size'])!=int or not (64 if kind=='runtime' else 24)<=d['size']<=(128*1024**2 if kind=='runtime' else UPLOAD_MAX) or not isinstance(d['sha256'],str) or (d['sha256']!='' and not re.fullmatch(r'[a-fA-F0-9]{64}',d['sha256'])):raise ValueError('File, nome o SHA-256 non validi')
        if kind=='runtime' and (d['model']!='llama-server' or os.uname().machine!='x86_64'):raise ValueError('Solo runtime llama-server Linux amd64')
        if kind=='model' and d['model'] in MODEL_CATALOG:
            expected=MODEL_CATALOG[d['model']][1]
            if d['sha256'] and d['sha256'].lower()!=expected:raise ValueError('Nome catalogo riservato al modello verificato; scegliere un nome diverso')
            d=dict(d,sha256=expected)
        require_no_browser_upload()
        if kind=='model':
            models=[p for p in LOCALDIR.glob('*.gguf') if p.stem!=d['model']]
            if len(models)>=MODEL_COUNT_LIMIT or any(not local_file(p,'model') for p in models) or sum(p.stat().st_size for p in models)+d['size']>MODEL_TOTAL_LIMIT:raise ValueError('Limite archivio modelli')
        if DOWNLOADDIR.stat().st_dev==LOCALDIR.stat().st_dev:
            enough=shutil.disk_usage(DOWNLOADDIR).free>=2*d['size']+128*1024**2
        else:
            enough=all(shutil.disk_usage(path).free>=d['size']+128*1024**2 for path in (DOWNLOADDIR,LOCALDIR))
        if not enough:raise ValueError('Spazio insufficiente per upload e importazione')
        discard();fd=os.open(stage,os.O_WRONLY|os.O_CREAT|os.O_EXCL|os.O_NOFOLLOW,0o600);os.close(fd)
        state=dict(token=secrets.token_hex(24),kind=kind,model=d['model'],size=d['size'],sha256=d['sha256'].lower(),offset=0,updated=int(time.time()));save();return {'ok':True,'token':state['token']}
    if not state or browser_upload_status().get('status')!='pending' or not isinstance(d.get('token'),str) or not secrets.compare_digest(state['token'],d['token']):raise ValueError('Upload non valido o scaduto')
    if op=='upload-chunk':
        if set(d)!={'token','offset','data'} or type(d['offset'])!=int or d['offset']!=state['offset'] or not isinstance(d['data'],str):raise ValueError('Sequenza upload non valida')
        try:raw=base64.b64decode(d['data'],validate=True)
        except (ValueError,binascii.Error):raise ValueError('Blocco non valido') from None
        if not 0<len(raw)<=UPLOAD_CHUNK or state['offset']+len(raw)>state['size'] or (not state['offset'] and raw[:4]!=(b'\x7fELF' if state.get('kind')=='runtime' else b'GGUF')):raise ValueError('Blocco o formato file non valido (GGUF o ELF amd64)')
        fd=os.open(stage,os.O_WRONLY|os.O_NOFOLLOW|os.O_NONBLOCK)
        with os.fdopen(fd,'wb') as f:
            st=os.fstat(f.fileno())
            if not stat.S_ISREG(st.st_mode) or st.st_uid!=0 or st.st_nlink!=1 or st.st_mode&0o077 or st.st_size!=state['offset']:raise ValueError('Staging non coerente; annullare upload')
            f.seek(state['offset']);f.write(raw);f.flush();os.fsync(f.fileno())
        state.update(offset=state['offset']+len(raw),updated=int(time.time()));save();return {'ok':True,'offset':state['offset']}
    if op=='upload-finish':
        if set(d)!={'token'} or state['offset']!=state['size']:raise ValueError('Upload incompleto')
        try:return local_import(state.get('kind','model'),stage,state['sha256'],state['model'])
        finally:discard()
    raise ValueError('Operazione upload non valida')


def _mailguard_lock(stack, path):
    """Keep the original exclusive flock even inside a read-only systemd mount."""
    try:
        stack.enter_context(domain_lock(path, nonblocking=True))
        return False
    except OSError as exc:
        if exc.errno != errno.EROFS:
            raise

    # Linux flock on local files accepts an O_RDONLY descriptor. Never create,
    # replace or skip a lock in this path. Preserve owner and pathname checks.
    directory = open_directory(path.parent)
    stack.callback(os.close, directory)
    parent = os.fstat(directory)
    if parent.st_uid != 0 or parent.st_mode & 0o022:
        raise ValueError('Directory lock Advisor non protetta')
    fd = os.open(path.name, os.O_RDONLY | os.O_NONBLOCK | os.O_NOFOLLOW | os.O_CLOEXEC,
                 dir_fd=directory)
    stack.callback(os.close, fd)

    def checked():
        st = os.fstat(fd)
        entry = os.stat(path.name, dir_fd=directory, follow_symlinks=False)
        if (not stat.S_ISREG(st.st_mode) or st.st_uid or st.st_nlink != 1
                or st.st_mode & 0o077 or not os.path.samestat(st, entry)
                or not os.fstatvfs(fd).f_flag & os.ST_RDONLY):
            raise ValueError('Lock Advisor non protetto o cambiato')

    checked()
    fcntl.flock(fd, fcntl.LOCK_EX | fcntl.LOCK_NB)
    checked()
    return True


def advisor_main(op):
    advisor_dir()
    if op in ('worker-observe','worker-infer'):
        return _advisor_main(op)
    if op == 'mailguard-diagnose':
        # The MailGuard worker may reuse an active model without write access.
        # Do not let a protected invocation mutate the model lifecycle. The two
        # acquisitions are unconditional and the request body runs only once.
        with contextlib.ExitStack() as stack:
            software_ro = _mailguard_lock(stack, Path('/run/iptm-software-update.lock'))
            control_ro = _mailguard_lock(stack, ADIR / 'control.lock')
            existing_only = software_ro or control_ro or bool(os.statvfs(ADIR).f_flag & os.ST_RDONLY)
            return mailguard_diagnose(arequest(), existing_only=existing_only)
    # Shared lock with Native Update; existing worker units are checked by updater.
    with domain_lock(Path('/run/iptm-software-update.lock'),nonblocking=True):
        return _advisor_main(op)


def _advisor_main(op):
    if op=='worker-observe':observe();return {'ok':True}
    if op=='worker-infer':infer();return {'ok':True}
    if op=='status':
        download=dload();download.pop('spec',None);download_active=aactive(DOWNLOAD_UNIT)
        if download.get('status') in ('queued','running') and not download_active:download['status']='interrupted'
        # Avoid expiry during a concurrent admin operation. No resident timer.
        with domain_lock(ADIR/'control.lock',nonblocking=True):expire_reports()
        c=aconfig(aload('config.json') or DEFAULT);r=aload('report.json');a=aload('ai.json')
        for item,unit in ((r,'iptm-advisor'),(a,'iptm-advisor-ai')):
            if item.get('status') in ('queued','running') and not aactive(unit):item['status']='interrupted'
        memory_rows=native_memory_rows(aload('native-memory.json'))
        token=native_memory_token(r)
        memory_current=next((x for x in memory_rows if x['token']==token),{})
        summary=preview_summary(c,r);return {'ok':True,'native_memory':{'sessions':len(memory_rows),'history':native_memory_summary([x for x in memory_rows if x['token']!=token]),'priority':{k:genietto_history_priority(v['sessions'],v['observed'],v['useful'],v['not_useful']) for k,v in native_memory_summary([x for x in memory_rows if x['token']!=token]).items()},'comparison':native_compare_sessions(memory_rows,r),'token':token if native_memory_outcomes(r) else '', 'saved':bool(memory_current),'feedback':memory_current.get('feedback',{})},'config':c,'report':r,'coverage':advisor_coverage(r),'ai':a,'simulation':aload('simulation.json'),'download':download,'download_active':download_active,'upload':browser_upload_status(),'preview':summary,'preview_digest':preview_digest(c,summary),'test_digest':preview_digest(c,preview_summary(c,r,True)),'keys':sorted(k for k in aload('keys.json') if k in PROVIDERS),'custom_key_present':bool(custom_key(c)),'config_backup_at':aload('config-backup.json').get('created',0),'hardware':metrics(),'ollama_installed':bool(shutil.which('ollama')),'llama_installed':bool(shutil.which('llama-server')),'local':dict(local_inventory(),active=aactive(LOCAL_UNIT),state=aload('local-state.json'),bundled=bundled_runtime_info())}
    with domain_lock(ADIR/'control.lock',nonblocking=True):
        if op=='boot-resume':
            if arequest()!={}:raise ValueError('Richiesta boot non valida')
            return resume_observation(aload('report.json'),automatic=True)
        if op=='key':
            if aactive('iptm-advisor-ai'):raise ValueError('Richiesta IA in corso')
            if not sys.stdin.isatty() or not sys.stderr.isatty():raise ValueError('Configurare la chiave da terminale SSH root, non da HTTP')
            p=input('Provider (groq/gemini/mistral/openrouter/openai): ').strip()
            if p not in PROVIDERS:raise ValueError('Provider non valido')
            k=getpass.getpass('Chiave API (vuoto per rimuovere): ');keys=aload('keys.json')
            if k and not re.fullmatch(r'[!-~]{8,512}',k):raise ValueError('Chiave non valida')
            if k:keys[p]=k
            else:keys.pop(p,None)
            asave('keys.json',keys);return {'ok':True}
        if op=='upload-chunk':
            raw=sys.stdin.buffer.read(1400001)
            if len(raw)>1400000:raise ValueError('Blocco eccessivo')
            d=strict_json_loads(raw)
            if not isinstance(d,dict):raise ValueError('Blocco non valido')
        else:d=arequest()
        if op in ('upload-begin','upload-chunk','upload-finish','upload-cancel'):return upload_model(op,d)
        if op in ('start','resume','infer','test','local-prepare','local-start','local-install-bundled','local-remove-model','download-start','download-custom','config-restore'):require_no_browser_upload()
        if op=='download-stop':
            if d!={'confirm':True}:raise ValueError('Conferma richiesta')
            if aactive(DOWNLOAD_UNIT):subprocess.run(['/usr/bin/systemctl','stop',DOWNLOAD_UNIT+'.service'],check=True,timeout=12,stdout=subprocess.DEVNULL,stderr=subprocess.DEVNULL)
            if aactive(DOWNLOAD_UNIT):raise ValueError('Download ancora attivo')
            if DOWNLOADDIR.exists():
                state=dload();cleanup_download()
                if state.get('status') in ('queued','running'):state.update(status='stopped',updated=int(time.time()));dsave(state)
            return {'ok':True}
        if aactive(DOWNLOAD_UNIT):raise ValueError('Download modello in corso')
        if op=='local-prepare':
            if set(d)!={'model','confirm'} or d['confirm'] is not True or not isinstance(d['model'],str) or d['model'] not in MODEL_CATALOG:raise ValueError('Modello o conferma non validi')
            if any(aactive(u) for u in ('iptm-advisor','iptm-advisor-ai',LOCAL_UNIT,DOWNLOAD_UNIT)):raise ValueError('Arrestare prima i processi Advisor')
            if not local_inventory()['runtime']:local_install_bundled()
            return download_start(d['model'])
        if op=='download-custom':
            if set(d)!={'model','url','sha256','confirm'} or d['confirm'] is not True:raise ValueError('Conferma richiesta')
            return download_start(d['model'],(d['url'],d['sha256']))
        if op=='download-start':
            if set(d)!={'model','confirm'} or d['confirm'] is not True:raise ValueError('Conferma richiesta')
            return download_start(d['model'])
        if op in ('key-save','key-remove'):
            expected={'provider','confirm','key'} if op=='key-save' else {'provider','confirm'}
            if set(d)!=expected or d.get('confirm') is not True or not isinstance(d.get('provider'),str) or d['provider'] not in PROVIDERS:raise ValueError('Provider o conferma non validi')
            if aactive('iptm-advisor-ai'):raise ValueError('Attendere il termine della richiesta IA prima di modificare la chiave')
            keys=aload('keys.json')
            if op=='key-save':
                k=d.get('key')
                if not isinstance(k,str) or not re.fullmatch(r'[!-~]{8,512}',k):raise ValueError('Chiave API non valida')
                keys[d['provider']]=k
            else:keys.pop(d['provider'],None)
            asave('keys.json',keys);return {'ok':True}
        if op in ('config-backup','config-restore'):
            if d!={'confirm':True}:raise ValueError('Conferma richiesta')
            if any(aactive(u) for u in ('iptm-advisor','iptm-advisor-ai',LOCAL_UNIT)):raise ValueError('Arrestare prima i processi Advisor')
            if op=='config-backup':asave('config-backup.json',{'schema':1,'config':aconfig(aload('config.json') or DEFAULT),'created':int(time.time())})
            else:
                b=aload('config-backup.json')
                if b.get('schema')!=1:raise ValueError('Backup configurazione assente')
                c=aconfig(b['config'])
                if c['provider']=='llama' and c['host']=='127.0.0.1' and c['port']==8080:raise ValueError('Riavviare esplicitamente il modello locale; non ripristinare endpoint gestito inattivo')
                asave('config.json',c)
            return {'ok':True}
        if op=='configure':
            require_no_browser_upload()
            if any(aactive(u) for u in ('iptm-advisor','iptm-advisor-ai')):raise ValueError('Arrestare prima l’osservazione o la richiesta IA')
            asave('config.json',aconfig(d));return {'ok':True}
        if op=='custom-key':
            if aactive('iptm-advisor-ai') or set(d)!={'key','confirm'} or d['confirm'] is not True:raise ValueError('Conferma richiesta o richiesta IA in corso')
            c=aconfig(aload('config.json') or DEFAULT)
            if c['provider'] not in CUSTOM_PROVIDERS:raise ValueError('Selezionare prima il server compatibile')
            k=d['key']
            if not isinstance(k,str) or (k and not re.fullmatch(r'[!-~]{8,512}',k)):raise ValueError('Chiave non valida')
            keys=aload('keys.json');keys.pop('custom_key',None);keys.pop('custom_scope',None)
            if k:keys.update(custom_key=k,custom_scope=custom_scope(c))
            asave('keys.json',keys);return {'ok':True}
        if op=='local-stop':
            if d!={'confirm':True}:raise ValueError('Conferma richiesta')
            if aactive('iptm-advisor-ai'):raise ValueError('Richiesta IA in corso')
            if aactive(LOCAL_UNIT):subprocess.run(['/usr/bin/systemctl','stop',LOCAL_UNIT+'.service'],check=True,timeout=12,stdout=subprocess.DEVNULL,stderr=subprocess.DEVNULL)
            c=aconfig(aload('config.json') or DEFAULT)
            if c['provider']=='llama' and c['host']=='127.0.0.1' and c['port']==8080 and c['model']==aload('local-state.json').get('model'):asave('config.json',DEFAULT)
            asave('local-state.json',{});(ADIR/'local-api.key').unlink(missing_ok=True);return {'ok':True}
        if op=='infer-stop':
            if d!={'confirm':True}:raise ValueError('Conferma richiesta')
            if aactive('iptm-advisor-ai'):
                subprocess.run(['/usr/bin/systemctl','stop','iptm-advisor-ai.service'],check=True,timeout=12,stdout=subprocess.DEVNULL,stderr=subprocess.DEVNULL)
            state=aload('ai.json')
            if state.get('status') in ('running','queued'):
                state['status']='stopped';state['updated']=int(time.time());asave('ai.json',state)
            return {'ok':True}
        if op=='resume':
            if d!={'confirm':True}:raise ValueError('Conferma richiesta')
            return resume_observation(aload('report.json'))
        if op=='stop':
            if aactive('iptm-advisor'):
                subprocess.run(['/usr/bin/systemctl','stop','iptm-advisor.service'],check=True,timeout=12,stdout=subprocess.DEVNULL,stderr=subprocess.DEVNULL)
            r=aload('report.json')
            if r.get('status') in ('running','queued','interrupted'):r['status']='stopped';r['resume_after_boot']=False;r['updated']=int(time.time());r['recommendations']=arecommend(r);asave('report.json',r)
            return {'ok':True}
        if aactive('iptm-advisor') or aactive('iptm-advisor-ai'):raise ValueError('Analisi già in corso')
        if op=='local-install-bundled':
            if d!={'confirm':True}:raise ValueError('Conferma richiesta')
            return local_install_bundled()
        if op=='local-remove-model':
            if set(d)!={'model','confirm'} or d['confirm'] is not True or not isinstance(d['model'],str) or not MODEL_ID.fullmatch(d['model']):raise ValueError('Modello o conferma non validi')
            if aactive(LOCAL_UNIT):raise ValueError('Arrestare prima il motore locale')
            local_directory();target=LOCALDIR/(d['model']+'.gguf')
            if not local_file(target,'model'):raise ValueError('Modello assente o non protetto')
            target.unlink()
            c=aconfig(aload('config.json') or DEFAULT)
            if c['provider']=='llama' and c['host']=='127.0.0.1' and c['port']==8080 and c['model']==d['model']:
                asave('config.json',DEFAULT)
            if aload('local-state.json').get('model')==d['model']:
                asave('local-state.json',{});(ADIR/'local-api.key').unlink(missing_ok=True)
            return {'ok':True}
        if op=='local-start':
            if set(d)!={'model','confirm'} or d['confirm'] is not True:raise ValueError('Conferma richiesta')
            release_shared_runtime()
            local_start(d['model']);return {'ok':True}
        if op=='native-memory':
            require_no_browser_upload()
            if d=={'action':'reset','confirm':True}:asave('native-memory.json',{});return {'ok':True}
            asave('native-memory.json',native_memory_record(aload('native-memory.json'),aload('report.json'),d));return {'ok':True}
        if op=='simulate':return simulate_manual(d)
        if op=='clear':
            if d!={'confirm':True}:raise ValueError('Conferma richiesta')
            asave('report.json',{});asave('ai.json',{});asave('simulation.json',{});return {'ok':True}
        if op=='start':
            release_shared_runtime()
            if aactive(LOCAL_UNIT):raise ValueError('Arrestare prima il motore locale gestito per preservare le risorse del gateway')
            if not {'hours','areas'}<=set(d) or not set(d)<={'hours','areas','resume_after_boot','auto_memory','protect_resources'} or any(type(d.get(k,False)) is not bool for k in ('resume_after_boot','auto_memory','protect_resources')) or type(d['hours'])!=int or d['hours'] not in DURATIONS or not isinstance(d['areas'],list) or not d['areas'] or len(d['areas'])>len(AREAS) or any(x not in AREAS for x in d['areas']):raise ValueError('Durata o ambiti non validi')
            r={k:0 for k in ('samples','flow_samples','journal_samples','partial_samples','flow_mean','flow_peak','flow_anomalies','dns_bad_samples','ct_peak_pct','lowmem_samples','qos_samples','qos_backlog_samples','blacklist_events','firewall_samples','ids_alerts','memory_samples','memory_unavailable','conntrack_samples','conntrack_unavailable')}
            auto=d.get('resume_after_boot',False)
            if auto:ensure_resume_timer()
            r.update(status='queued',started=int(time.time()),hours=d['hours'],areas=list(dict.fromkeys(d['areas'])),blocks={},vpn_destinations={},recommendations=[],resume_schema=RESUME_SCHEMA,resume_after_boot=auto,auto_memory=d.get('auto_memory',False),protect_resources=d.get('protect_resources',False),boot_id=advisor_boot_id(),observed_seconds=0,resumes=0,flow_statistics=[0,0.0,0.0])
            if set(r['areas'])&{'firewall','docker','iot','vpn'}:
                st,raw=bounded_output(['/usr/sbin/iptables-save','-c'],524288,5)
                if st=='ok':
                    try:
                        r=isolated_sample({'report':r,'rules':raw},timeout=7);r['firewall_baseline']=True
                    except (OSError,ValueError,subprocess.SubprocessError):r['partial_samples']+=1;r['isolated_unavailable']=r.get('isolated_unavailable',0)+1
                else:r['partial_samples']+=1
            asave('report.json',r);asave('ai.json',{})
            try:alaunch('iptm-advisor','observe',d['hours']*3600+120)
            except Exception:r['status']='error';asave('report.json',r);raise
            return {'ok':True}
        if op in ('infer','test'):
            if set(d)!={'consent','preview_digest'} or d['consent'] is not True or not isinstance(d['preview_digest'],str) or not re.fullmatch(r'[a-f0-9]{64}',d['preview_digest']):raise ValueError('Conferma esplicita e anteprima richiesta')
            c=aconfig(aload('config.json') or DEFAULT);r=aload('report.json')
            if c['provider']=='native' or (op=='infer' and (r.get('status') not in ('complete','stopped') or not report_has_evidence(r))):raise ValueError('Selezionare un motore e, per l’analisi, terminare una raccolta con almeno una sorgente valida')
            if c['provider'] in PROVIDERS and not aload('keys.json').get(c['provider']):raise ValueError('Chiave API da configurare nella pagina Advisor o via SSH')
            if c['provider'] in LOCAL_PROVIDERS:local_admission(c)
            digest=preview_digest(c,preview_summary(c,r,op=='test'))
            if not secrets.compare_digest(d['preview_digest'],digest):raise ValueError('Anteprima obsoleta; aggiornare la pagina')
            a={'status':'queued','preview_digest':digest,'config':c,'report_started':r.get('started',0),'test_only':op=='test','updated':int(time.time())};asave('ai.json',a)
            try:alaunch('iptm-advisor-ai','infer',300 if c['provider'] in LOCAL_PROVIDERS else 90)
            except Exception:a['status']='error';asave('ai.json',a);raise
            return {'ok':True}
        raise ValueError('Operazione Advisor non valida')

FUNCTIONS={'crowdsec':crowdsec_summary,'suricata':suricata_summary,
           'network':network_summary,'qos':qos_summary}

def main(args):
    if args==['advisor-analyze-sample']:return analyzer_entry()
    if len(args)==2 and args[0]=='advisor-compile-atom':return atom_compile(args[1])
    if args==['advisor-worker-download']:
        if os.geteuid()!=0:raise ValueError('Worker root atteso')
        return download_worker()
    if len(args)==2 and args[0]=='advisor-download-model':return catalog_download(args[1])
    if os.geteuid()!=0:raise PermissionError('root required')
    if len(args)==1 and args[0] in ('advisor-import-runtime','advisor-import-model'):return local_import_cli(args[0][8:])
    if len(args)==1 and args[0].startswith('advisor-'):return advisor_main(args[0][8:])
    if len(args)!=1 or args[0] not in FUNCTIONS:raise ValueError('unknown mode')
    return {'ok':True,'module':args[0],**FUNCTIONS[args[0]]()}

if __name__=='__main__':
    try: print(json.dumps(main(sys.argv[1:]),ensure_ascii=False,sort_keys=True))
    except (ValueError,PermissionError,OSError,subprocess.SubprocessError) as exc:
        print(json.dumps({'ok':False,'error':str(exc)}));sys.exit(1)
