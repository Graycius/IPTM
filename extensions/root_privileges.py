#!/usr/bin/env python3
"""Bounded, read-only sudoers triage; never an effective privilege evaluator."""
from __future__ import annotations

import json
import os
import pathlib
import re
import subprocess
import sys

from command_transport import capture
from network_audit import read_root_file, trusted_directory

HELPER = '/usr/local/sbin/iptm-helper'
SUDOERS = pathlib.Path('/etc/sudoers')
DROPIN = pathlib.Path('/etc/sudoers.d')
MAX_FILES = 256
MAX_ENTRIES = 4096
MAX_FILE = 256 * 1024
MAX_TOTAL = 4 * 1024 * 1024
MAX_RULES = 500
MAX_WARNINGS = 50
INCLUDE = re.compile(r'^([@#]include(?:dir)?)\s+([^\s#]+)')
NOPASSWD = re.compile(r'\bNOPASSWD\s*:')
ALL = re.compile(r'(?<![A-Za-z0-9_])ALL(?![A-Za-z0-9_])')


class AuditError(Exception):
    pass


def logical_lines(text):
    pending = []
    start = 1
    for number, line in enumerate(text.splitlines(), 1):
        if not pending:
            start = number
        tail = len(line) - len(line.rstrip('\\'))
        if tail % 2:
            pending.append(line[:-1])
            continue
        pending.append(line)
        yield start, ''.join(pending).strip(), False
        pending.clear()
    if pending:
        yield start, ''.join(pending).strip(), True


def find_rules():
    if os.geteuid() != 0:
        raise AuditError('Verifica sudoers riservata a root')
    files = [SUDOERS]
    warnings, matches = [], []
    warning_count = 0
    complete = True
    seen = 0
    total = 0

    def warn(message):
        nonlocal warning_count, complete
        complete = False
        warning_count += 1
        if len(warnings) < MAX_WARNINGS:
            warnings.append(message)

    try:
        dfd = trusted_directory(DROPIN)
        try:
            with os.scandir(dfd) as entries:
                for entry in entries:
                    seen += 1
                    if seen > MAX_ENTRIES:
                        warn('Limite enumerazione sudoers.d raggiunto')
                        break
                    if '.' in entry.name or entry.name.endswith('~'):
                        continue
                    if len(files) >= MAX_FILES:
                        warn('Limite file sudoers raggiunto')
                        break
                    files.append(DROPIN / entry.name)
        finally:
            os.close(dfd)
    except FileNotFoundError:
        pass
    except (OSError, ValueError):
        warn('Directory sudoers.d non verificabile')

    count = 0
    scanned = 0
    for path in sorted(files):
        try:
            raw, _ = read_root_file(pathlib.Path('/'), str(path).lstrip('/'), max_bytes=MAX_FILE)
            total += len(raw)
            if total > MAX_TOTAL:
                warn('Budget complessivo sudoers raggiunto')
                break
            text = raw.decode('utf-8', 'strict')
            if '\x00' in text:
                raise ValueError('NUL')
            scanned += 1
        except (OSError, ValueError):
            warn('File sudoers non leggibile o non sicuro')
            continue
        for number, line, truncated in logical_lines(text):
            if truncated:
                warn('Continuazione sudoers incompleta')
            if not line:
                continue
            if line.startswith(('#include', '@include')):
                include = INCLUDE.fullmatch(line)
                # Other includes and aliases are not expanded. Even the known
                # directory is scanned as a candidate source, not a proof of use.
                if not include or include[1] not in ('#includedir', '@includedir') or include[2] != str(DROPIN):
                    warn('Include sudoers non risolto dalla scansione')
                continue
            if line.startswith('#'):
                continue
            nopasswd = bool(NOPASSWD.search(line))
            helper = HELPER in line
            if nopasswd or helper:
                count += 1
                if len(matches) < MAX_RULES:
                    matches.append({'source': path.name, 'line': number, 'has_nopasswd': nopasswd,
                                    'mentions_helper': helper, 'needs_review': bool(nopasswd or '*' in line or ALL.search(line))})
    if count > MAX_RULES:
        warn('Dettagli candidati limitati')

    syntax = 'unavailable'
    visudo = next((p for p in ('/usr/sbin/visudo', '/usr/bin/visudo') if os.path.isfile(p)), None)
    if visudo:
        try:
            r = capture([visudo, '-c'], timeout=10, stdout_limit=65_536, stderr_limit=65_536)
            syntax = 'valid' if r.returncode == 0 else 'invalid'
        except (OSError, ValueError, subprocess.TimeoutExpired):
            pass
    if syntax != 'valid':
        warn('Sintassi sudoers non verificata come valida')
    return {'ok': True, 'readonly': True, 'mode': 'audit-only', 'syntax': syntax,
            'scan_complete': complete, 'effective_privileges_verified': False,
            'files_scanned': scanned, 'helper_path': HELPER, 'rules_found': count, 'rules': matches,
            'warnings': warnings, 'warning_count': warning_count, 'ready_for_replacement': False,
            'required_next_step': 'Verificare i privilegi effettivi per identità e comando; la scansione testuale non espande alias, gruppi o precedenze.'}


def public_audit_report(report):
    """IPC schema: never emit sudoers text, command arguments or subprocess output."""
    flags=('ok','readonly','scan_complete','effective_privileges_verified','ready_for_replacement')
    counts=('files_scanned','rules_found','warning_count')
    out={k: True if report[k] is True else False for k in flags}
    for k in counts:
        value=report[k]
        if type(value) is not int or value<0: raise AuditError('Contatore non valido')
        out[k]=value
    out.update(mode='audit-only',helper_path=HELPER,
               syntax=report['syntax'] if report['syntax'] in ('valid','invalid','unavailable') else 'unavailable',
               required_next_step='Verificare i privilegi effettivi per identità e comando; la scansione testuale non espande alias, gruppi o precedenze.')
    warnings=('Limite enumerazione sudoers.d raggiunto','Limite file sudoers raggiunto','Directory sudoers.d non verificabile','Budget complessivo sudoers raggiunto','File sudoers non leggibile o non sicuro','Continuazione sudoers incompleta','Include sudoers non risolto dalla scansione','Dettagli candidati limitati','Sintassi sudoers non verificata come valida')
    out['warnings']=[warning if warning in warnings else 'Dettaglio non pubblicabile' for warning in report['warnings'][:MAX_WARNINGS]]
    out['rules']=[]
    for rule in report['rules'][:MAX_RULES]:
        name=rule['source']
        # Only a bounded basename from the directory enumeration, never rule text.
        if not isinstance(name,str) or not re.fullmatch(r'[A-Za-z0-9_.-]{1,255}',name):
            name='(nome non pubblicabile)'
        line=rule['line']
        if type(line) is not int or line<1: raise AuditError('Numero riga non valido')
        out['rules'].append({'source':name,'line':line,
                             'has_nopasswd':rule['has_nopasswd'] is True,
                             'mentions_helper':rule['mentions_helper'] is True,
                             'needs_review':rule['needs_review'] is True})
    return out


if __name__ == '__main__':
    try:
        print(json.dumps(public_audit_report(find_rules()), ensure_ascii=False))
    except (AuditError, OSError, ValueError) as exc:
        print(json.dumps({'ok': False, 'error': 'Audit sudoers non completato'}, ensure_ascii=False))
        sys.exit(1)
