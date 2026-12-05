#!/usr/bin/env python3
"""Read-only inspection of duplicate rules in runtime IPTM-named user chains.

The xtables lock protects an individual invocation, not the interval between a
snapshot and a numeric deletion. A chain name is not an ownership proof. Live
mutation is deliberately unavailable; changes use the managed draft workflow.
"""
from __future__ import annotations

import hashlib
import json
import os
import re
import subprocess
import sys

from command_transport import capture

TABLES = frozenset(('filter', 'nat', 'mangle', 'raw', 'security'))
CHAIN = re.compile(r'IPTM_[A-Za-z0-9_]{1,23}')
DECL = re.compile(r':(\S+) (\S+) \[\d+:\d+\]')
APPEND = re.compile(r'-A (\S+) (.+)')
MAX_BYTES = 2 * 1024 * 1024
MAX_LINES = 30000
MAX_FINDINGS = 200
REASON = ('Pulizia diretta nel kernel sospesa: verifica e cancellazione non sono atomiche. '
          'Usa la bozza conservativa e Applica con rollback. Nessuna regola runtime modificata.')


class CleanupError(Exception):
    pass


def command(*args):
    try:
        result = capture(args, timeout=20, stdout_limit=MAX_BYTES, stderr_limit=65536)
    except (OSError, subprocess.TimeoutExpired) as exc:
        raise CleanupError('Acquisizione regole non riuscita: ' + type(exc).__name__) from exc
    if result.returncode:
        raise CleanupError('Acquisizione regole non riuscita: ' + args[0])
    return result.stdout


def digest(value):
    return hashlib.sha256(value.encode('utf-8')).hexdigest()


def candidates(snapshot):
    if len(snapshot.encode('utf-8')) > MAX_BYTES or snapshot.count('\n') + 1 > MAX_LINES:
        raise CleanupError('Snapshot oltre i limiti di analisi')
    table = None
    tables = set()
    declarations = {}
    positions = {}
    previous = None
    findings = []
    for line in snapshot.splitlines():
        if line.startswith('#') or not line:
            previous = None
            continue
        if line.startswith('*'):
            if table is not None or line[1:] not in TABLES or line[1:] in tables:
                raise CleanupError('Tabella runtime non valida o duplicata')
            table = line[1:]
            tables.add(table)
            declarations.clear()
            positions.clear()
            previous = None
            continue
        if line == 'COMMIT':
            if table is None:
                raise CleanupError('COMMIT senza tabella')
            table = None
            previous = None
            continue
        if table is None:
            raise CleanupError('Direttiva fuori tabella')
        declared = DECL.fullmatch(line)
        if declared:
            chain, policy = declared.groups()
            if chain in declarations:
                raise CleanupError('Catena runtime duplicata')
            declarations[chain] = policy
            previous = None
            continue
        rule = APPEND.fullmatch(line)
        if not rule or rule[1] not in declarations:
            raise CleanupError('Direttiva runtime non riconosciuta o catena non dichiarata')
        chain, spec = rule.groups()
        positions[chain] = positions.get(chain, 0) + 1
        # Only unconditional DROP is classified as a duplicate candidate. The
        # finding is informational and is never used as a deletion authority.
        if (previous == line and table == 'filter' and declarations[chain] == '-'
                and CHAIN.fullmatch(chain) and spec == '-j DROP'):
            if len(findings) >= MAX_FINDINGS:
                raise CleanupError('Troppe regole candidate: analisi manuale necessaria')
            findings.append({'table': table, 'chain': chain, 'number': positions[chain], 'rule': line})
        previous = line
    if table is not None:
        raise CleanupError('Snapshot runtime senza COMMIT')
    return findings


def snapshot():
    # Do not infer the absence of IPv6 rules from disable_ipv6: previously
    # installed rules can still exist and re-enabling IPv6 can make them relevant.
    return {'v4': command('iptables-save'), 'v6': command('ip6tables-save')}


def plan(current):
    if set(current) != {'v4', 'v6'}:
        raise CleanupError('Snapshot dual-stack incompleto')
    found = []
    for family, rules in current.items():
        found.extend(dict(family=family, **item) for item in candidates(rules))
        if len(found) > MAX_FINDINGS:
            raise CleanupError('Troppe regole candidate: analisi manuale necessaria')
    payload = {'hashes': {fam: digest(rules) for fam, rules in current.items()},
               'findings': found, 'readonly': True, 'reason': REASON}
    payload['plan_sha256'] = digest(json.dumps(payload, sort_keys=True))
    return payload


def main(argv):
    if os.geteuid() != 0:
        raise CleanupError('Root richiesto')
    if argv == ['scan']:
        return dict(ok=True, **plan(snapshot()))
    if len(argv) == 2 and argv[0] == 'apply':
        raise CleanupError(REASON)
    raise CleanupError('Uso: scan (sola lettura)')


if __name__ == '__main__':
    try:
        print(json.dumps(main(sys.argv[1:]), ensure_ascii=False))
    except (CleanupError, ValueError, OSError) as exc:
        print(json.dumps({'ok': False, 'error': str(exc)}, ensure_ascii=False))
        sys.exit(1)
