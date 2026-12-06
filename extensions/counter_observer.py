#!/usr/bin/env python3
"""Root-only, bounded observation of rule counters; never changes the firewall."""
from collections import Counter
import hashlib
import json
import os
from pathlib import Path
import re
import sys
import subprocess
import time
from command_transport import capture, domain_lock, durable_replace, read_private_json

ROOT = Path('/var/lib/iptm')
MAX_RULES = 2000
MAX_SAMPLES = 6
MAX_BYTES = 2 * 1024 * 1024
MAX_AGE = 86400
U64 = 2**64 - 1
TABLES = {'filter', 'nat', 'mangle', 'raw', 'security'}
BINS = {'4': '/usr/sbin/iptables-save', '6': '/usr/sbin/ip6tables-save'}
BOOT = re.compile(r'[0-9a-f]{8}(?:-[0-9a-f]{4}){3}-[0-9a-f]{12}')


def digest(s):
    return hashlib.sha256(s.encode('utf-8')).hexdigest()


def parse_save(text):
    if not isinstance(text, str) or len(text.encode('utf-8')) > MAX_BYTES:
        raise ValueError('snapshot size')
    table = None
    tables = set()
    chains = set()
    counts = Counter()
    layout = []
    rules = []
    for line in text.splitlines():
        if not line or line.startswith('#'):
            continue
        if line.startswith('*'):
            name = line[1:]
            if table is not None or name not in TABLES or name in tables:
                raise ValueError('table')
            table = name
            tables.add(name)
            chains = set()
            layout.append(line)
        elif line == 'COMMIT':
            if table is None:
                raise ValueError('commit')
            table = None
            layout.append(line)
        elif table is not None:
            c = re.fullmatch(r':(\S+) (\S+) \[\d+:\d+\]', line)
            if c:
                if c[1] in chains:
                    raise ValueError('duplicate chain')
                chains.add(c[1])
                layout.append(':' + c[1] + ' ' + c[2])
                continue
            r = re.fullmatch(r'\[(\d{1,20}):(\d{1,20})\]\s+(-A (\S+)(?: .*)?)', line)
            if not r or r[4] not in chains or len(r[3]) > 4096:
                raise ValueError('rule')
            packets, octets = int(r[1]), int(r[2])
            if max(packets, octets) > U64 or len(rules) >= MAX_RULES:
                raise ValueError('counter limit')
            h = digest(table + '\0' + r[3])
            counts[h] += 1
            key = h + ':' + str(counts[h])
            rules.append([key, str(packets), str(octets)])
            layout.append(key)
        else:
            raise ValueError('line outside table')
    if table is not None or not tables:
        raise ValueError('incomplete snapshot')
    return {'layout': digest('\n'.join(layout)), 'rules': rules}


def validate(doc):
    if doc is None:
        return []
    if not isinstance(doc, dict) or set(doc) != {'samples'} or not isinstance(doc['samples'], list) or len(doc['samples']) > MAX_SAMPLES:
        raise ValueError('history')
    previous=0
    for s in doc['samples']:
        if not isinstance(s, dict) or set(s) != {'at', 'boot', 'layout', 'rules'}:
            raise ValueError('sample')
        if type(s['at']) is not int or s['at'] <= 0 or not isinstance(s['boot'], str) or not BOOT.fullmatch(s['boot']):
            raise ValueError('sample time')
        if s['at']<=previous:raise ValueError('sample order')
        previous=s['at']
        if not isinstance(s['layout'], str) or not re.fullmatch(r'[0-9a-f]{64}', s['layout']) or not isinstance(s['rules'], list) or len(s['rules']) > MAX_RULES:
            raise ValueError('sample layout')
        seen = set()
        for r in s['rules']:
            if not isinstance(r, list) or len(r) != 3 or not all(isinstance(v, str) for v in r):
                raise ValueError('row')
            if not re.fullmatch(r'[0-9a-f]{64}:[1-9]\d{0,3}', r[0]) or r[0] in seen:
                raise ValueError('row identity')
            seen.add(r[0])
            if any(not re.fullmatch(r'\d{1,20}', v) or int(v) > U64 for v in r[1:]):
                raise ValueError('row counter')
    return doc['samples']


def summary(samples, now):
    current = [s for s in samples if 0 <= now - s['at'] <= MAX_AGE]
    result = {'available': bool(current), 'samples': [[s['at'], len(s['rules']), s['layout'][:12]] for s in current],
              'status': 'insufficient', 'reset': 0, 'rows': []}
    if not current:
        return result
    result['age'] = now - current[-1]['at']
    if len(current) < 2:
        return result
    a, b = current[-2:]
    if a['boot'] != b['boot'] or a['layout'] != b['layout'] or b['at'] <= a['at'] or [r[0] for r in a['rules']] != [r[0] for r in b['rules']]:
        result['status'] = 'changed'
        return result
    rows = []
    for old, new in zip(a['rules'], b['rules']):
        dp, db = int(new[1])-int(old[1]), int(new[2])-int(old[2])
        if min(dp, db) < 0:
            result['reset'] += 1
            continue
        rows.append((new[0], dp, db))
    rows.sort(key=lambda r: (-r[1], -r[2], r[0]))
    result.update(status='observed', rows=[[k, str(p), str(b)] for k,p,b in rows[:50]])
    return result


def path_for(family):
    if family not in BINS:
        raise ValueError('family')
    return ROOT / ('rule-counter-observations-' + family + '.json')


def collect(family):
    path = path_for(family)
    with domain_lock(ROOT / ('rule-counter-' + family + '.lock'), nonblocking=True):
        boot = Path('/proc/sys/kernel/random/boot_id').read_text().strip()
        if not BOOT.fullmatch(boot):
            raise ValueError('boot')
        proc = capture([BINS[family], '-c'], timeout=3, stdout_limit=MAX_BYTES, stderr_limit=8192)
        if proc.returncode:
            raise ValueError('iptables-save')
        sample = parse_save(proc.stdout)
        now = int(time.time())
        sample.update(at=now, boot=boot)
        old = validate(read_private_json(path, limit=MAX_BYTES))
        old = [s for s in old if 0 <= now-s['at'] <= MAX_AGE]
        if old and now-old[-1]['at'] < 60:
            return
        samples = (old + [sample])[-MAX_SAMPLES:]
        data = json.dumps({'samples': samples}, separators=(',', ':')).encode()
        while len(data) > MAX_BYTES and len(samples) > 1:
            samples.pop(0)
            data = json.dumps({'samples': samples}, separators=(',', ':')).encode()
        if len(data) > MAX_BYTES:
            raise ValueError('history size')
        durable_replace(path, data)


def main():
    if os.geteuid() != 0:
        return 2
    if sys.argv[1:] == ['collect']:
        version=Path(__file__).resolve().parent.parent.name
        # A failed update or rollback must leave old version-pinned timers inert.
        if not re.fullmatch(r'\d+\.\d+\.\d+',version):return 2
        with open('/usr/local/sbin/iptm-helper','rb') as f:header=f.read(512)
        if not re.search(rb'^# iptm-helper v'+re.escape(version.encode())+rb'\s',header,re.M):return 0
        failed = False
        for family in BINS:
            try:
                collect(family)
            except (OSError, ValueError, TimeoutError, RuntimeError, subprocess.SubprocessError):
                failed = True
                print('Contatori IPv' + family + ': campione non acquisito', file=sys.stderr)
        return int(failed)
    if len(sys.argv) == 3 and sys.argv[1] == 'read' and sys.argv[2] in BINS:
        try:
            print(json.dumps(summary(validate(read_private_json(path_for(sys.argv[2]), limit=MAX_BYTES)), int(time.time()))))
            return 0
        except (OSError, ValueError, RuntimeError):
            return 1
    return 2


if __name__ == '__main__':
    sys.exit(main())
