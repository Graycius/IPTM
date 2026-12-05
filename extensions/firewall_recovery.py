#!/usr/bin/env python3
"""Bounded, conservative preparation of firewall rollback snapshots.
Only an exact, positive, single-set CrowdSec DROP may be omitted when its
set no longer exists. Native restore --test remains mandatory at the caller.
"""
from __future__ import annotations

import os
import fcntl
import hashlib
import pathlib
import stat
import time
import re
import shlex
import subprocess
import sys

from command_transport import capture, open_directory, strict_json_loads

MAX_BYTES = 2 * 1024 * 1024
MAX_LINES = 30_000
MAX_LINE = 65_536
MAX_SETS = 20_000
TABLES = {'filter', 'nat', 'mangle', 'raw', 'security'}
BUILTINS = {'INPUT', 'FORWARD', 'OUTPUT'}
NAME = re.compile(r'[A-Za-z0-9_.:+-]{1,31}\Z')
PATTERNS = {
    '4': re.compile(r'crowdsec-blacklists(?:-[0-9]{1,3})?\Z'),
    '6': re.compile(r'crowdsec6-blacklists(?:-[0-9]{1,3})?\Z'),
}
DECLARATION = re.compile(r':([^\s]+) (ACCEPT|DROP|-) \[[0-9]+:[0-9]+\]\Z')
COUNTER = re.compile(r'\[[0-9]+:[0-9]+\][ \t]+')
SIMPLE_DROP = re.compile(r'-A ([A-Za-z0-9_.:+-]{1,31}) -m set --match-set ([A-Za-z0-9_.:+-]{1,31}) (src|dst) -j DROP\Z')


class RecoveryError(ValueError):
    pass


def set_references(parts):
    """Skip comment arguments; reject incomplete or malformed set references."""
    found = []
    i = 2
    module = None
    while i < len(parts):
        token = parts[i]
        if token in ('-m', '--match') and i + 1 < len(parts):
            module = parts[i + 1]
            i += 2
            continue
        if token == '--comment':
            if i + 1 >= len(parts):
                raise RecoveryError('Commento senza argomento')
            i += 2
            continue
        if token == '--match-set' or (token == '--set' and module == 'set'):
            if i + 2 >= len(parts) or not NAME.fullmatch(parts[i + 1]) or not re.fullmatch(r'(?:src|dst)(?:,(?:src|dst)){0,5}', parts[i + 2]):
                raise RecoveryError('Riferimento IPSet non interpretabile')
            found.append(parts[i + 1])
            i += 3
            continue
        if token.startswith('--match-set='):
            raise RecoveryError('Sintassi IPSet non verificabile')
        i += 1
    return found


def normalized(snapshot: bytes, installed: set[str] | None, fam: str):
    if fam not in PATTERNS:
        raise RecoveryError('Famiglia IPv4/IPv6 non valida')
    if not isinstance(snapshot, bytes) or not 1 <= len(snapshot) <= MAX_BYTES:
        raise RecoveryError('Snapshot di rollback non valido')
    if installed is not None and (not isinstance(installed, (set, frozenset)) or len(installed) > MAX_SETS or any(not isinstance(n, str) or not NAME.fullmatch(n) for n in installed)):
        raise RecoveryError('Inventario IPSet non valido')
    try:
        text = snapshot.decode('utf-8', 'strict')
    except UnicodeError as exc:
        raise RecoveryError('Snapshot non UTF-8') from exc
    if any((ord(c) < 32 and c not in '\n\t') or c in '\x7f\x85\u2028\u2029' for c in text):
        raise RecoveryError('Caratteri di controllo nello snapshot')
    if text.count('\n') + (not text.endswith('\n')) > MAX_LINES:
        raise RecoveryError('Troppe righe nello snapshot')
    result, removed, seen = [], set(), set()
    table = None
    chains = {}
    rules_started = False
    for line in text.splitlines(keepends=True):
        if len(line) > MAX_LINE:
            raise RecoveryError('Riga snapshot troppo lunga')
        stripped = line.strip()
        if not stripped or stripped.startswith('#'):
            result.append(line)
            continue
        if stripped.startswith('*'):
            name = stripped[1:]
            if table is not None or name not in TABLES or name in seen:
                raise RecoveryError('Tabella non valida, duplicata o non terminata')
            table = name
            seen.add(name)
            chains = {}
            rules_started = False
        elif stripped == 'COMMIT':
            if table is None or not chains:
                raise RecoveryError('COMMIT senza tabella o catene')
            if table == 'filter' and any(chains.get(n) not in ('ACCEPT', 'DROP') for n in BUILTINS):
                raise RecoveryError('Catene filter obbligatorie mancanti')
            table = None
        elif stripped.startswith(':'):
            match = DECLARATION.fullmatch(stripped)
            if table is None or rules_started or not match or not NAME.fullmatch(match[1]) or match[1] in chains:
                raise RecoveryError('Dichiarazione catena non valida')
            chains[match[1]] = match[2]
        else:
            rule = COUNTER.sub('', stripped, count=1)
            try:
                parts = shlex.split(rule, comments=False, posix=True)
            except ValueError as exc:
                raise RecoveryError('Regola non interpretabile') from exc
            if table is None or len(parts) < 3 or parts[0] != '-A' or parts[1] not in chains:
                raise RecoveryError('Direttiva o catena non valida')
            rules_started = True
            references = set_references(parts)
            if references and installed is None:
                installed = inventory()
            missing = set(references) - (installed or set())
            if missing:
                exact = SIMPLE_DROP.fullmatch(rule)
                if (table != 'filter' or exact is None or missing != {exact[2]}
                        or not PATTERNS[fam].fullmatch(exact[2])):
                    raise RecoveryError('Dipendenza IPSet mancante non riconciliabile')
                removed.update(missing)
                continue
        result.append(line)
    if table is not None or 'filter' not in seen:
        raise RecoveryError('Snapshot incompleto')
    return ''.join(result).encode('utf-8'), sorted(removed)


def inventory():
    try:
        result = capture(['ipset', 'list', '-name'], timeout=8, stdout_limit=700_000, stderr_limit=65_536)
    except (OSError, subprocess.TimeoutExpired) as exc:
        raise RecoveryError('Inventario IPSet indisponibile') from exc
    names = result.stdout.splitlines()
    if result.returncode or len(names) > MAX_SETS or len(set(names)) != len(names) or any(not NAME.fullmatch(n) for n in names):
        raise RecoveryError('Inventario IPSet non attendibile')
    return set(names)


def read_at(directory, name, limit):
    """Read web-owned transaction data through a pinned directory, not a path."""
    fd = os.open(name, os.O_RDONLY | os.O_NOFOLLOW | os.O_NONBLOCK | os.O_CLOEXEC, dir_fd=directory)
    with os.fdopen(fd, 'rb') as stream:
        before = os.fstat(stream.fileno())
        if (not stat.S_ISREG(before.st_mode) or before.st_nlink != 1 or
                before.st_mode & 0o022 or not 1 <= before.st_size <= limit):
            raise RecoveryError('File transazione non regolare o non protetto: ' + name)
        raw = stream.read(limit + 1)
        after = os.fstat(stream.fileno())
        entry = os.stat(name, dir_fd=directory, follow_symlinks=False)
        if len(raw) != before.st_size or identity(before) != identity(after) or identity(after) != identity(entry):
            raise RecoveryError('File transazione modificato: ' + name)
        return raw, before


def identity(st):
    return (st.st_dev, st.st_ino, st.st_mode, st.st_uid, st.st_nlink,
            st.st_size, st.st_mtime_ns, st.st_ctime_ns)


def transaction_matches(record, family, txid):
    if (not isinstance(record, dict) or record.get('fam') not in ('4', '6') or
            type(record.get('until')) is not int or record['until'] <= 0 or
            not isinstance(record.get('txid', ''), str) or
            not re.fullmatch(r'(?:[a-f0-9]{32})?', record.get('txid', ''))):
        raise RecoveryError('Journal firewall non valido')
    return record['fam'] == family and record.get('txid', '') == txid


def run_pending(data_dir, family, txid, manual=False, helper='/usr/local/sbin/iptm-helper'):
    """Both watchdog and web recovery restore only the matching stored snapshot.

    No dependency on an active timer: the timer guard is for new applications.
    Old watchdogs become harmless once the matching journal has been removed.
    """
    if family not in PATTERNS or not re.fullmatch(r'(?:[a-f0-9]{32})?', txid):
        raise RecoveryError('Identificatore rollback non valido')
    dfd = open_directory(pathlib.Path(data_dir))
    lock = None
    try:
        # Do not create a root-owned lock in the web data directory or follow links.
        try:
            os.stat('pending.json', dir_fd=dfd, follow_symlinks=False)
        except FileNotFoundError:
            if manual:
                raise RecoveryError('Transazione non più pendente: ricarica la pagina e verifica il firewall')
            return False
        lock = os.open('apply.lock', os.O_RDWR | os.O_NOFOLLOW | os.O_NONBLOCK | os.O_CLOEXEC, dir_fd=dfd)
        lockstat = os.fstat(lock)
        if (not stat.S_ISREG(lockstat.st_mode) or lockstat.st_nlink != 1 or lockstat.st_mode & 0o022):
            raise RecoveryError('Lock firewall non regolare o non protetto')
        deadline = time.monotonic() + (2 if manual else 600)
        while True:
            try:
                fcntl.flock(lock, fcntl.LOCK_EX | fcntl.LOCK_NB)
                break
            except BlockingIOError:
                if time.monotonic() >= deadline:
                    raise RecoveryError('Applicazione o ripristino in corso: riprova dopo la conclusione')
                time.sleep(0.1)
        def check_lock():
            current = os.stat('apply.lock', dir_fd=dfd, follow_symlinks=False)
            if (current.st_dev, current.st_ino) != (lockstat.st_dev, lockstat.st_ino):
                raise RecoveryError('Lock firewall sostituito')
        check_lock()
        try:
            raw, journal = read_at(dfd, 'pending.json', 1048576)
        except FileNotFoundError:
            if manual:
                raise RecoveryError('Transazione non più pendente: ricarica la pagina e verifica il firewall')
            return False
        record = strict_json_loads(raw)
        if not transaction_matches(record, family, txid):
            if manual:
                raise RecoveryError('Transazione firewall cambiata: ricarica la pagina')
            return False
        filename = 'rollback6.rules' if family == '6' else 'rollback.rules'
        snapshot, _ = read_at(dfd, filename, MAX_BYTES)
        if 'rollback_hash' in record and (not isinstance(record['rollback_hash'], str) or
                not re.fullmatch(r'[a-f0-9]{64}', record['rollback_hash']) or
                hashlib.sha256(snapshot).hexdigest() != record['rollback_hash']):
            raise RecoveryError('Snapshot precedente non corrispondente al journal')
        candidate, pruned = normalized(snapshot, None, family)
        binary = 'ip6tables-restore' if family == '6' else 'iptables-restore'
        def execute(args, timeout):
            result = capture([binary, *args], timeout=timeout, input_data=candidate,
                             stdout_limit=65536, stderr_limit=65536, pass_fds=(lock,))
            if result.returncode:
                phase = 'Test' if args else 'Ripristino'
                raise RecoveryError(phase + ' IPv' + family + ' fallito; journal conservato: ' + (result.stderr or result.stdout).strip()[:2000])
        def check_journal():
            check_lock()
            current = os.stat('pending.json', dir_fd=dfd, follow_symlinks=False)
            if identity(current) != identity(journal):
                raise RecoveryError('Journal modificato durante il recupero; verifica lo stato del firewall')
        execute(['--test'], 30)
        check_journal()
        execute([], 45)
        check_journal()
        os.unlink('pending.json', dir_fd=dfd)
        os.fsync(dfd)
        print('rollback=restored', flush=True)
        if pruned:
            print('ATTENZIONE: DROP CrowdSec non ripristinati per set assenti: ' + ', '.join(pruned), file=sys.stderr, flush=True)
        # The rollback is committed. A post-hook failure is separate, not a
        # reason to pretend that the pending firewall transaction is still open.
        try:
            post = capture([helper, 'post'], timeout=135, stdout_limit=262144,
                           stderr_limit=65536, pass_fds=(lock,))
            if post.returncode or any(line.startswith('FAIL') for line in post.stdout.splitlines()):
                print('ATTENZIONE: rollback eseguito; servizi post-ripristino da verificare.', file=sys.stderr)
        except (OSError, ValueError, subprocess.TimeoutExpired):
            print('ATTENZIONE: rollback eseguito; servizi post-ripristino non verificati.', file=sys.stderr)
        return True
    finally:
        if lock is not None:
            os.close(lock)
        os.close(dfd)


def main():
    if os.geteuid() == 0 and len(sys.argv) == 6 and sys.argv[1] == 'run-pending' and sys.argv[5] in ('manual', 'watchdog'):
        run_pending(sys.argv[2], sys.argv[3], sys.argv[4], sys.argv[5] == 'manual')
        return
    if os.geteuid() != 0 or len(sys.argv) != 2 or sys.argv[1] not in PATTERNS:
        raise RecoveryError('Uso: root firewall_recovery.py 4|6')
    raw = sys.stdin.buffer.read(MAX_BYTES + 1)
    if len(raw) > MAX_BYTES:
        raise RecoveryError('Snapshot troppo grande')
    # Query the set inventory only if the parsed snapshot contains a reference.
    prepared, pruned = normalized(raw, None, sys.argv[1])
    if pruned:
        print('IPTM recovery: esclusi esclusivamente DROP diretti per set CrowdSec non presenti: ' + ', '.join(pruned), file=sys.stderr)
    sys.stdout.buffer.write(prepared)


if __name__ == '__main__':
    try:
        main()
    except (ValueError, OSError, subprocess.TimeoutExpired) as exc:
        print('IPTM rollback: ' + str(exc), file=sys.stderr)
        sys.exit(1)
