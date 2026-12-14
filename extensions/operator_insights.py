#!/usr/bin/env python3
"""IPTM local operator summaries. No writes, no UI framework, no extra daemon.

Inspired by CrowdSec Manager (decisions/scenarios), EveBox (event triage),
Scirius (source/rules visibility) and Cockpit (NetworkManager profile inventory).
Never emits IP addresses or secrets. Explicitly bounded work for Atom N450.
"""
from __future__ import annotations
import collections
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


FUNCTIONS={'crowdsec':crowdsec_summary,'suricata':suricata_summary,
           'network':network_summary,'qos':qos_summary}

def main(args):
    if os.geteuid()!=0:raise PermissionError('root required')
    if len(args)!=1 or args[0] not in FUNCTIONS:raise ValueError('unknown mode')
    return {'ok':True,'module':args[0],**FUNCTIONS[args[0]]()}

if __name__=='__main__':
    try: print(json.dumps(main(sys.argv[1:]),ensure_ascii=False,sort_keys=True))
    except (ValueError,PermissionError) as exc:
        print(json.dumps({'ok':False,'error':str(exc)}));sys.exit(1)
