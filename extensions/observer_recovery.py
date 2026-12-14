#!/usr/bin/env python3
"""Opt-in typed service-recovery automation. No network/security mutations.

Only failed or inactive explicitly enabled IPTM observability units can be
restarted. Root-owned policy, durable intent before restart, bounded attempts
per rolling hour, never accept arbitrary service names or shell commands.
"""
import json
import os
from pathlib import Path
import re
import stat
import subprocess
import sys
import time
from command_transport import capture, domain_lock, durable_replace, read_private_json, read_regular, strict_json_loads
from ipfix_receiver import active_version

ROOT=Path('/var/lib/iptm')
CONFIG=Path('/etc/iptm-observer-recovery.json')
STATE=ROOT/'observer-recovery.json'
LOCK=ROOT/'observer-recovery.lock'
ALLOWED=frozenset({'iptm-aggregate.timer','iptm-rule-counter.timer','iptm-notification.timer','iptm-ipfix.service','iptm-ipfix-export.service','iptm-flow-interop.service'})
SYSTEMCTL='/usr/bin/systemctl'
WINDOW=3600
MAX_TRIES=3
MAX_JOURNAL=100

def config(raw):
    obj=strict_json_loads(raw)
    if not isinstance(obj,dict) or set(obj)!={'schema','services','cooldown_seconds'} or type(obj['schema']) is not int or obj['schema']!=1:
        raise ValueError('automation config')
    names=obj['services'];cd=obj['cooldown_seconds']
    if not isinstance(names,list) or not names or len(names)>len(ALLOWED) or any(not isinstance(n,str) or n not in ALLOWED for n in names) or len(set(names))!=len(names):
        raise ValueError('unsupported service')
    if type(cd) is not int or not 300<=cd<=3600:raise ValueError('cooldown')
    return obj

def validate_state(doc):
    if doc is None:return {'schema':1,'events':[]}
    if not isinstance(doc,dict) or set(doc)!={'schema','events'} or type(doc['schema']) is not int or doc['schema']!=1 or not isinstance(doc['events'],list) or len(doc['events'])>MAX_JOURNAL:
        raise ValueError('automation journal')
    previous=0
    for row in doc['events']:
        if not isinstance(row,dict) or set(row)!={'at','service','result'} or type(row['at']) is not int or row['at']<previous or row['at'] <= 0 or not isinstance(row['service'],str) or row['service'] not in ALLOWED or not isinstance(row['result'],str) or row['result'] not in ('intent','restarted','failed'):
            raise ValueError('automation journal record')
        previous=row['at']
    return doc

def decision(state,name,now,cooldown):
    attempts=[r for r in state['events'] if r['service']==name]
    if attempts and now<attempts[-1]['at']:return 'clock-reversed'
    if attempts and now-attempts[-1]['at']<cooldown:return 'cooldown'
    if sum(1 for r in attempts if now-r['at']<WINDOW)>=MAX_TRIES:return 'limit'
    return 'restart'

def systemctl(*args):
    return capture([SYSTEMCTL,*args],timeout=8,stdout_limit=8192,stderr_limit=8192,env={'PATH':'/usr/bin:/usr/sbin','LC_ALL':'C'})

def probe(name,run=systemctl):
    # Explicitly require installed, enabled units (not masked/static/disabled).
    if name not in ALLOWED:raise ValueError('unit')
    p=run('is-enabled',name)
    if p.returncode!=0 or p.stdout.strip()!='enabled':return 'disabled'
    p=run('show','--property=LoadState,ActiveState','--value',name)
    if p.returncode!=0:return 'unknown'
    values=p.stdout.splitlines()
    # Do not rely on ordering of systemd property output.
    if len(values)!=2 or values.count('loaded')!=1:return 'unknown'
    value=next(v for v in values if v!='loaded')
    return value if value in ('active','inactive','failed','activating','deactivating') else 'unknown'

def persist(state):
    durable_replace(STATE,json.dumps(state,separators=(',',':')).encode())

def cycle(policy,state,now,run=systemctl,save=persist):
    state=validate_state(state)
    if any(x['at']>now for x in state['events']):return [('clock','clock-reversed')]
    results=[]
    for name in policy['services']:
        health=probe(name,run)
        if health not in ('failed','inactive'):
            results.append((name,health));continue
        reason=decision(state,name,now,policy['cooldown_seconds'])
        if reason!='restart':
            results.append((name,reason));continue
        # A crash leaves a durable counted intent and consumes the cooldown.
        if len(state['events'])>=MAX_JOURNAL:
            # Drop only events older than a full rate-limit window.
            state['events']=[r for r in state['events'] if now-r['at']<WINDOW]
            if len(state['events'])>=MAX_JOURNAL:return results+[(name,'journal-full')]
        entry={'at':now,'service':name,'result':'intent'}
        state['events'].append(entry);save(state)
        # Recheck just before acting; a manual disable must not be overridden.
        if probe(name,run) not in ('failed','inactive'):
            entry['result']='failed';save(state);results.append((name,'changed'));continue
        try:
            p=run('restart','--no-block',name)
            entry['result']='restarted' if p.returncode==0 else 'failed'
        except (OSError,ValueError,RuntimeError,subprocess.SubprocessError):
            entry['result']='failed'
        save(state);results.append((name,entry['result']))
    return results

def main():
    if os.geteuid()!=0 or len(sys.argv)!=1:return 2
    if not active_version():return 0
    try:
        # /etc is root-owned; the file itself must be regular root:0600.
        st=CONFIG.parent.lstat()
        if not stat.S_ISDIR(st.st_mode) or st.st_uid!=0 or st.st_mode&0o022:raise ValueError('config directory')
        policy=config(read_regular(CONFIG,owner=0,private=True,limit=4096))
        with domain_lock(LOCK,nonblocking=True):
            state=read_private_json(STATE,limit=65536)
            results=cycle(policy,state,int(time.time()))
        print(json.dumps(results))
        return 0
    except (OSError,ValueError,RuntimeError,subprocess.SubprocessError):
        print('IPTM observer recovery: configuration, state or systemd unavailable',file=sys.stderr)
        return 1
if __name__=='__main__':sys.exit(main())
