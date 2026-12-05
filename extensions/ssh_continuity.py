#!/usr/bin/env python3
"""Diagnostic-only legacy SSH continuity inspection.

A matching ACCEPT in INPUT does not establish effective authorization: earlier
rules, ingress interfaces, ipsets, rate limits and caller chains matter. Never
insert a terminal ACCEPT ahead of the installed policy. The legacy repair CLI
remains an alias for the diagnostic, not a bypass of firewall transactions.
"""
from __future__ import annotations

import ipaddress
import json
import os
import shlex
import subprocess
import sys

from command_transport import capture

PRIVATE = tuple(ipaddress.ip_network(net) for net in (
    '10.0.0.0/8', '172.16.0.0/12', '192.168.0.0/16', '100.64.0.0/10'))
LEGACY_TAGS = frozenset(('IPTM_SSH_RECOVERY_EST', 'IPTM_SSH_RECOVERY_NEW'))
MAX_RULES = 20000


class RecoveryError(Exception):
    pass


def trusted_ipv4(value):
    try:
        addr = ipaddress.IPv4Address(value)
    except (ValueError, TypeError) as exc:
        raise RecoveryError('Indirizzo client IPv4 non valido') from exc
    if not any(addr in net for net in PRIVATE):
        raise RecoveryError('Diagnosi SSH disponibile solo da client LAN o VPN locale')
    return str(addr)


def parse_kernel_rules(output):
    parsed = []
    if output.count('\n') + 1 > MAX_RULES:
        raise RecoveryError('Troppe regole INPUT da analizzare')
    for line in output.splitlines():
        if not line:
            continue
        try:
            tokens = shlex.split(line)
        except ValueError as exc:
            raise RecoveryError('Regola INPUT non interpretabile') from exc
        if tokens[:2] == ['-A', 'INPUT']:
            parsed.append(tokens)
        elif len(tokens) == 3 and tokens[:2] == ['-P', 'INPUT']:
            continue
        else:
            raise RecoveryError('Output INPUT non riconosciuto')
    return parsed


def legacy_signals(rules):
    # Diagnostic hints only: do not infer reachability or permission from these
    # lexical markers, nor claim a configured SSH port is necessarily 22.
    prior_exceptions = 0
    limit_rules = 0
    for tokens in rules:
        for i in range(len(tokens) - 1):
            if tokens[i] == '--comment' and tokens[i+1] in LEGACY_TAGS:
                prior_exceptions += 1
                break
        if ('--connlimit-above' in tokens or '--update' in tokens) and '22' in tokens:
            limit_rules += 1
    return prior_exceptions, limit_rules


def inspect(ip):
    if os.geteuid() != 0:
        raise RecoveryError('Root richiesto')
    trusted_ipv4(ip)
    try:
        result = capture(['iptables', '-w', '5', '-t', 'filter', '-S', 'INPUT'],
                         timeout=9, stdout_limit=2*1024*1024, stderr_limit=65536)
    except (OSError, subprocess.TimeoutExpired) as exc:
        raise RecoveryError('Lettura iptables non riuscita: ' + type(exc).__name__) from exc
    if result.returncode:
        raise RecoveryError('Lettura iptables non riuscita')
    prior, limits = legacy_signals(parse_kernel_rules(result.stdout))
    reason = ('Diagnosi in sola lettura: nessuna apertura SSH creata. '
              f'Indizi di limiti legacy porta 22: {limits}; eccezioni legacy marcate: {prior}. '
              'Verifica rete, porta e policy SSH, poi rigenera la bozza e usa Applica con rollback.')
    if prior:
        reason += ' Le eccezioni legacy presenti richiedono revisione: non sono state rimosse automaticamente.'
    return {'ok': True, 'readonly': True, 'changed': False, 'authorization_verified': False,
            'legacy_exception_count': prior, 'legacy_limit_hints': limits, 'reason': reason}


def main(argv):
    if len(argv) == 2 and argv[0] in ('inspect', 'repair'):
        return inspect(argv[1])
    raise RecoveryError('Uso: inspect IPV4_CLIENT_LAN')


if __name__ == '__main__':
    try:
        print(json.dumps(main(sys.argv[1:]), ensure_ascii=False))
    except (RecoveryError, ValueError, OSError) as exc:
        print(json.dumps({'ok': False, 'error': str(exc)}, ensure_ascii=False))
        sys.exit(1)
