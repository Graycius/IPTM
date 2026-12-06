#!/usr/bin/env python3
"""Local aggregate observation worker. No sudo, sockets, IP addresses or payloads."""
import fcntl
import json
import os
import pathlib
import re
import secrets
import stat
import sys
import time

NAME = 'aggregate-observations.json'
LIMIT = 2 * 1024 * 1024
MAX_SAMPLES = 288
MAX_AGE = 86400
MAX_IFACES = 32
IFACE = re.compile(r'[A-Za-z0-9_.-]{1,15}\Z')
BOOT = re.compile(r'[0-9a-f]{8}(?:-[0-9a-f]{4}){3}-[0-9a-f]{12}\Z')

def read_small(path, limit=65536):
    with open(path, 'rb') as f:
        data = f.read(limit + 1)
    if len(data) > limit:
        raise ValueError('oversize source')
    return data.decode('ascii')

def number(path):
    try:
        raw = read_small(path, 64).strip()
        n = int(raw) if raw.isdecimal() else -1
        return n if 0 <= n < 2**63 else None
    except (OSError, ValueError):
        return None

def parse_netdev(text):
    result = {}
    for line in text.splitlines()[2:]:
        if ':' not in line:
            raise ValueError('malformed netdev row')
        name, values = line.rsplit(':', 1)
        name = name.strip()
        if not IFACE.fullmatch(name) or name in result:
            raise ValueError('invalid or duplicate interface')
        cols = values.split()
        if len(cols) != 16 or not all(v.isascii() and v.isdecimal() and len(v) <= 20 for v in cols):
            raise ValueError('malformed interface counters')
        rx, tx = int(cols[0]), int(cols[8])
        if max(rx, tx) >= 2**63:
            raise ValueError('counter out of range')
        if name != 'lo':
            result[name] = [rx, tx]
    if len(result) > MAX_IFACES:
        raise ValueError('too many interfaces')
    return result

def validate_sample(s):
    if not isinstance(s, dict) or set(s) != {'at','boot','ct','max','interfaces'}:
        raise ValueError('invalid sample')
    if type(s['at']) is not int or s['at'] <= 0 or not isinstance(s['boot'], str) or not BOOT.fullmatch(s['boot']):
        raise ValueError('invalid time or boot')
    for key in ('ct', 'max'):
        n = s[key]
        if n is not None and (type(n) is not int or not 0 <= n < 2**63):
            raise ValueError('invalid occupancy')
    items = s['interfaces']
    if items is None:
        return
    if not isinstance(items, dict) or len(items) > MAX_IFACES:
        raise ValueError('invalid interfaces')
    for k, v in items.items():
        if not IFACE.fullmatch(k) or not isinstance(v, list) or len(v) != 2 or not all(type(x) is int and 0 <= x < 2**63 for x in v):
            raise ValueError('invalid interface entry')

def update(history, sample):
    validate_sample(sample)
    if not isinstance(history, list) or len(history) > MAX_SAMPLES:
        raise ValueError('invalid history')
    previous = 0
    for row in history:
        validate_sample(row)
        if row['at'] <= previous:
            raise ValueError('invalid sample order')
        previous = row['at']
    if previous and sample['at'] - previous < 240:
        return history
    return ([row for row in history if row['at'] > sample['at'] - MAX_AGE] + [sample])[-MAX_SAMPLES:]

def collect():
    boot = read_small('/proc/sys/kernel/random/boot_id', 80).strip()
    try:
        interfaces = parse_netdev(read_small('/proc/net/dev'))
    except (OSError, ValueError):
        interfaces = None
    return {'at': int(time.time()), 'boot': boot,
            'ct': number('/proc/sys/net/netfilter/nf_conntrack_count'),
            'max': number('/proc/sys/net/netfilter/nf_conntrack_max'),
            'interfaces': interfaces}

def checked_file(fd):
    st = os.fstat(fd)
    if not stat.S_ISREG(st.st_mode) or st.st_uid != os.geteuid() or st.st_nlink != 1 or st.st_mode & 0o077:
        raise ValueError('unprotected state')
    return st

def persist(directory, sample):
    directory = pathlib.Path(directory)
    if not directory.is_absolute() or '..' in directory.parts:
        raise ValueError('invalid data directory')
    dfd = os.open(directory, os.O_RDONLY | os.O_DIRECTORY | os.O_NOFOLLOW | os.O_CLOEXEC)
    lock = None
    tmp = None
    try:
        st = os.fstat(dfd)
        if st.st_uid != os.geteuid() or st.st_mode & 0o022:
            raise ValueError('unprotected data directory')
        lock = os.open(NAME+'.lock', os.O_RDWR | os.O_CREAT | os.O_NOFOLLOW | os.O_NONBLOCK | os.O_CLOEXEC, 0o600, dir_fd=dfd)
        checked_file(lock)
        fcntl.flock(lock, fcntl.LOCK_EX | fcntl.LOCK_NB)
        current = None
        try:
            fd = os.open(NAME, os.O_RDONLY | os.O_NOFOLLOW | os.O_NONBLOCK | os.O_CLOEXEC, dir_fd=dfd)
        except FileNotFoundError:
            history = []
        else:
            with os.fdopen(fd, 'rb') as f:
                current = checked_file(f.fileno())
                raw = f.read(LIMIT+1)
                after = os.fstat(f.fileno())
                if len(raw) > LIMIT or len(raw) != current.st_size or after.st_mtime_ns != current.st_mtime_ns or after.st_ctime_ns != current.st_ctime_ns:
                    raise ValueError('invalid history read')
                history = json.loads(raw)
        new = update(history, sample)
        if new == history:
            return False
        raw = json.dumps(new, separators=(',', ':'), sort_keys=False).encode()
        if len(raw) > LIMIT:
            raise ValueError('history too large')
        tmp = '.iptm-aggregate-'+secrets.token_hex(16)
        fd = os.open(tmp, os.O_WRONLY | os.O_CREAT | os.O_EXCL | os.O_NOFOLLOW | os.O_CLOEXEC, 0o600, dir_fd=dfd)
        with os.fdopen(fd, 'wb') as f:
            f.write(raw)
            f.flush()
            os.fsync(f.fileno())
        try:
            latest = os.stat(NAME, dir_fd=dfd, follow_symlinks=False)
        except FileNotFoundError:
            latest = None
        def identity(s):
            return None if s is None else (s.st_dev, s.st_ino, s.st_ctime_ns)
        if identity(latest) != identity(current):
            raise ValueError('history changed')
        os.replace(tmp, NAME, src_dir_fd=dfd, dst_dir_fd=dfd)
        tmp = None
        os.fsync(dfd)
        return True
    finally:
        if tmp is not None:
            try: os.unlink(tmp, dir_fd=dfd)
            except FileNotFoundError: pass
        if lock is not None:
            os.close(lock)
        os.close(dfd)

def main():
    if os.geteuid() == 0 or len(sys.argv) != 2:
        raise ValueError('unprivileged worker required')
    # A rollback must not let an old release continue collecting.
    version = pathlib.Path(__file__).parent.parent.name
    with open('/usr/local/sbin/iptm-helper', 'rb') as f:
        header = f.read(512)
    if not re.search(rb'^# iptm-helper v'+re.escape(version.encode())+rb'\s', header, re.M):
        return
    persist(sys.argv[1], collect())

if __name__ == '__main__':
    try: main()
    except (ValueError, OSError, TypeError):
        print('IPTM aggregate observation: acquisition or state error', file=sys.stderr)
        sys.exit(1)
