#!/usr/bin/env python3
"""Bounded read-only historical observations, never packet classification."""
from __future__ import annotations

from collections import Counter
import json
import os
import pathlib
import pwd
import re
import stat
import subprocess
import time

from command_transport import capture, strict_json_loads
from network_audit import trusted_directory

EVE = pathlib.Path('/var/log/suricata/eve.json')
MAX_TAIL = 262_144
MAX_EVENTS = 600
MAX_EVENT_BYTES = 16_384
MAX_SS_BYTES = 300_000
MAX_SS_LINES = 1500
MAX_PROCESSES_PER_LINE = 4
PROTO = re.compile(r'[A-Za-z0-9_.+-]{1,32}\Z')
PROCESS = re.compile(r'[A-Za-z0-9_.:+-]{1,64}\Z')
SS_PROCESS = re.compile(r'"([^"\\]{1,64})",pid=(\d{1,10})\b')
CLASSES = {'dns':'interactive','ssh':'interactive','ntp':'interactive','sip':'realtime',
           'rtp':'realtime','stun':'interactive','bittorrent':'background',
           'bittorrent-dht':'background','http':'normal','tls':'normal','quic':'normal'}
PROCESSES = {'sshd':'interactive','ssh':'interactive','unbound':'interactive',
             'dnsmasq':'interactive','pihole-ftl':'interactive','asterisk':'realtime',
             'freeswitch':'realtime','rsync':'background','rclone':'background',
             'syncthing':'background','qbittorrent':'background',
             'transmission-daemon':'background','apt-get':'background'}
EVENT_TYPES = frozenset(('flow','alert','http','dns','tls','fileinfo'))
UNKNOWN = frozenset(('unknown','failed','undetected','none'))


def parse_eve(text):
    if not isinstance(text, str) or len(text) > MAX_TAIL:
        raise ValueError('Campione EVE non valido')
    result = Counter()
    for line in text.rstrip('\n').rsplit('\n', MAX_EVENTS)[-MAX_EVENTS:]:
        if not line or len(line) > MAX_EVENT_BYTES:
            continue
        try:
            if len(line.encode('utf-8', 'strict')) > MAX_EVENT_BYTES:
                continue
            obj = strict_json_loads(line)
        except (ValueError, UnicodeError):
            continue
        if not isinstance(obj, dict) or not isinstance(obj.get('event_type'), str) or obj['event_type'] not in EVENT_TYPES:
            continue
        proto = obj.get('app_proto')
        if not isinstance(proto, str) or not PROTO.fullmatch(proto):
            continue
        proto = proto.lower()
        if proto not in UNKNOWN:
            result[proto] += 1
    return [{'protocol': p, 'observations': n, 'class': CLASSES.get(p, 'normal')}
            for p, n in result.most_common(12)]


def eve_owners():
    owners = {0}
    try:
        owners.add(pwd.getpwnam('suricata').pw_uid)
    except KeyError:
        pass
    return owners


def read_eve(path=EVE):
    path = pathlib.Path(path)
    try:
        owners = eve_owners()
        dfd = trusted_directory(path.parent, owners=owners)
        try:
            fd = os.open(path.name, os.O_RDONLY | os.O_NOFOLLOW | os.O_NONBLOCK | os.O_CLOEXEC, dir_fd=dfd)
            with os.fdopen(fd, 'rb') as f:
                before = os.fstat(f.fileno())
                if (not stat.S_ISREG(before.st_mode) or before.st_uid not in owners or
                        before.st_nlink != 1 or before.st_mode & 0o022):
                    raise ValueError('EVE non affidabile')
                start = max(0, before.st_size - MAX_TAIL)
                f.seek(start)
                data = f.read(before.st_size - start)
                after = os.fstat(f.fileno())
                current = os.stat(path.name, dir_fd=dfd, follow_symlinks=False)
                identity = lambda st: (st.st_dev, st.st_ino, st.st_uid, st.st_mode, st.st_nlink)
                if (len(data) != before.st_size - start or identity(before) != identity(after)
                        or identity(after) != identity(current) or after.st_size < before.st_size
                        or (after.st_size == before.st_size and after.st_mtime_ns != before.st_mtime_ns)):
                    raise ValueError('EVE modificato o ruotato durante lettura')
        finally:
            os.close(dfd)
        # Never interpret a partial first or last event as a full JSON record.
        if start:
            data = data.partition(b'\n')[2]
        if data and not data.endswith(b'\n'):
            data = data.rpartition(b'\n')[0]
        protocols = parse_eve(data.decode('utf-8', errors='surrogateescape'))
        return {'available': True, 'source': 'Suricata EVE app_proto', 'protocols': protocols,
                'window': 'campione storico limitato, non classificazione inline', 'sample_bytes': len(data),
                'complete_inventory': False}
    except (OSError, ValueError):
        return {'available': False, 'reason': 'EVE non disponibile o non verificabile', 'protocols': []}


def parse_ss(text):
    if not isinstance(text, str) or len(text) > MAX_SS_BYTES:
        raise ValueError('Campione ss non valido')
    result = Counter()
    for line in text.split('\n', MAX_SS_LINES)[:MAX_SS_LINES]:
        # A socket may list the same process more than once (multiple FDs).
        names = set()
        for index, match in enumerate(SS_PROCESS.finditer(line)):
            if index >= MAX_PROCESSES_PER_LINE:
                break
            name, pid = match.groups()
            if PROCESS.fullmatch(name) and 1 <= int(pid) <= 4294967295:
                names.add(name)
        result.update(sorted(names))
    return [{'process': p, 'sockets': n, 'class': PROCESSES.get(p.lower(), 'normal')}
            for p, n in result.most_common(12)]


def local_processes():
    try:
        r = capture(['ss', '-H', '-tunap'], timeout=4, stdout_limit=MAX_SS_BYTES, stderr_limit=65_536)
        if r.returncode:
            raise ValueError('ss non verificabile')
        processes = parse_ss(r.stdout)
    except (OSError, ValueError, subprocess.TimeoutExpired):
        return {'available': False, 'reason': 'ss non disponibile o non verificabile', 'processes': []}
    return {'available': True, 'scope': 'soli processi locali del gateway, campione limitato',
            'processes': processes, 'complete_inventory': False}


def status():
    if os.geteuid() != 0:
        return {'ok': False, 'error': 'root richiesto'}
    return {'ok': True, 'layer7': read_eve(), 'process': local_processes(),
            'enforcement': False, 'measured_at': int(time.time())}


if __name__ == '__main__':
    print(json.dumps(status(), ensure_ascii=False))
