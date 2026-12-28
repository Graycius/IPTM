#!/usr/bin/env python3
"""Bounded, conservative preparation of firewall rollback snapshots.
Missing persistent managed sets may be restored from a matching verified backup.
The operational rollback never omits a rule. Native restore --test is mandatory.
"""
from __future__ import annotations

import os
import contextlib
import errno
import json
import base64
import ipaddress
import secrets
import fcntl
import hashlib
import pathlib
import stat
import time
import re
import shlex
import subprocess
import sys

from command_transport import capture, open_directory, strict_json_loads, read_regular, durable_json, domain_lock, durable_replace

MAX_BYTES = 2 * 1024 * 1024
MAX_LINES = 30_000
MAX_LINE = 65_536
MAX_SETS = 20_000
CROWDSEC_WAIT = 180
IPSET_INVENTORY_TIMEOUT = 30
IPSET_SNAPSHOT_TIMEOUT = 240
IPSET_RECOVERY_TIMEOUT = 300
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


class RuntimeOwnerError(RecoveryError):
    """Confirmed structural difference while another service owns live rules."""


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
        if token in ('--match-set','--add-set','--del-set','--map-set') or (token == '--set' and module == 'set'):
            if i + 2 >= len(parts) or not NAME.fullmatch(parts[i + 1]) or not re.fullmatch(r'(?:src|dst)(?:,(?:src|dst)){0,5}', parts[i + 2]):
                raise RecoveryError('Riferimento IPSet non interpretabile')
            found.append(parts[i + 1])
            i += 3
            continue
        if token.startswith(('--match-set=','--add-set=','--del-set=','--map-set=')):
            raise RecoveryError('Sintassi IPSet non verificabile')
        i += 1
    return found


def normalized(snapshot: bytes, installed: set[str] | None, fam: str, *, collect=None):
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
            if collect is not None:
                collect.update(references)
                result.append(line)
                continue
            if references and installed is None:
                installed = inventory()
            missing = set(references) - (installed or set())
            if missing:
                exact = SIMPLE_DROP.fullmatch(rule)
                if (table != 'filter' or exact is None or missing != {exact[2]}
                        or not PATTERNS[fam].fullmatch(exact[2])):
                    raise RecoveryError('Dipendenza IPSet mancante non riconciliabile: ' + ', '.join(sorted(missing)))
                removed.update(missing)
                continue
        result.append(line)
    if table is not None or 'filter' not in seen:
        raise RecoveryError('Snapshot incompleto')
    return ''.join(result).encode('utf-8'), sorted(removed)



# Startup health is structural, not a byte-for-byte comparison: iptables-save
# canonicalizes expressions and other services may append legitimate rules.
# Count rules by table, chain and jump target, not across unrelated tables.
def boot_selector(parts, *, scope_only=False):
    """Stable selectors for critical IPTM paths; tolerate save syntax."""
    selectors = {}
    aliases = {'--source':'-s', '--destination':'-d', '--in-interface':'-i',
               '--out-interface':'-o', '--protocol':'-p',
               '--destination-port':'--dport', '--source-port':'--sport'}
    fields = {'-s', '-d', '-i', '-o', '-p', '--dport', '--sport',
              '--to-destination', '--to-source', '--to-ports'}
    if scope_only:
        fields = {"-s", "-d", "-i", "-o"}
    i = 2
    invert = False
    while i < len(parts):
        part = parts[i]
        if part == '!':
            invert = True
            i += 1
            continue
        if part in ('--comment', '-m', '--match'):
            i += 2
            invert = False
            continue
        field = aliases.get(part, part)
        if field in fields and i + 1 < len(parts):
            i += 1
            if parts[i] == '!' and i + 1 < len(parts):
                invert = True
                i += 1
            value = parts[i]
            if field in ('-s', '-d'):
                value = str(ipaddress.ip_network(value, strict=False))
            if field in ('--dport', '--sport') and ':' in value:
                lo, hi = value.split(':', 1)
                if lo == hi:
                    value = lo
            selectors[field] = (invert, value)
        invert = False
        i += 1
    # iptables-save can omit explicitly configured universal source/dest.
    for field in ('-s', '-d'):
        if selectors.get(field) in ((False, '0.0.0.0/0'), (False, '::/0')):
            selectors.pop(field)
    return tuple(sorted(selectors.items()))


def boot_shape(raw, family):
    normalized(raw, None, family, collect=set())
    policies, counts = {}, {}
    table = None
    for line in raw.decode('utf-8').splitlines():
        line = line.strip()
        if line.startswith('*'):
            table = line[1:]
        elif line.startswith(':'):
            match = DECLARATION.fullmatch(line)
            policies[(table, match[1])] = match[2]
        elif line == 'COMMIT':
            table = None
        else:
            rule = COUNTER.sub('', line, count=1)
            if not re.match(r'-A\s', rule):
                continue
            parts = shlex.split(rule)
            target = ''
            # A quoted comment may itself look like a jump option.
            i = 2
            while i < len(parts):
                if parts[i] in ('--comment', '-m', '--match'):
                    i += 2
                    continue
                if parts[i] in ('-j', '--jump', '-g', '--goto'):
                    if i + 1 >= len(parts):
                        raise RecoveryError('Destinazione salto assente')
                    target = parts[i + 1]
                    break
                i += 1
            selector = ()
            if table == 'nat' and target in ('IPTM-MASQ', 'MASQUERADE', 'DNAT'):
                selector = boot_selector(parts)
            elif table == 'filter' and (
                    parts[1] in ('IPTM-WGP-FW', 'IPTM-WGP-IN', 'IPTM-WGP-TO', 'IPTM-LAN-EGRESS')
                    or target in ('IPTM-WGP-FW', 'IPTM-WGP-IN', 'IPTM-WGP-TO', 'IPTM-LAN-EGRESS')
                    or (parts[1] == 'FORWARD' and target == 'ACCEPT')):
                selector = boot_selector(parts, scope_only=True)
            key = (table, parts[1], target, selector)
            counts[key] = counts.get(key, 0) + 1
    return policies, counts


def boot_health(saved, live, family):
    expected_policies, expected_counts = boot_shape(saved, family)
    live_policies, live_counts = boot_shape(live, family)
    reasons = []
    for (table, chain), policy in expected_policies.items():
        # Missing unloaded empty built-in tables (e.g. raw) are harmless.
        if (table != 'filter' and policy == 'ACCEPT'
                and not any(t == table for t, _, _, _ in expected_counts)
                and (table, chain) not in live_policies):
            continue
        if live_policies.get((table, chain)) != policy:
            reasons.append(f'{table}/{chain}: catena o policy assente/diversa')
    for key, count in expected_counts.items():
        if live_counts.get(key, 0) < count:
            table, chain, target, _selector = key
            reasons.append(f'{table}/{chain}: salto {target or "(contatore)"} incompleto')
    # A full restore would flush Docker-owned chains and NAT. Never perform
    # automatic repair once its dynamic chains exist. Report a precise fault;
    # normal boot orders this guard before Docker. The operator force mode is
    # separate and remains explicit.
    runtime_docker = any(chain == 'DOCKER' or (chain.startswith('DOCKER-')
                         and chain != 'DOCKER-USER') for _, chain in live_policies)
    if reasons and runtime_docker:
        raise RuntimeOwnerError('Docker runtime presente; ripristino automatico sospeso: '+ '; '.join(reasons[:6]))
    if reasons and any(chain.startswith('CROWDSEC') for _, chain in live_policies):
        raise RuntimeOwnerError('CrowdSec runtime presente, ripristino automatico sospeso')
    return reasons


def default_filter_snapshot(probe):
    """An empty save is not evidence of an empty firewall by itself."""
    policies = {}
    for line in probe.decode('ascii', 'strict').splitlines():
        fields = line.split()
        if (len(fields) != 3 or fields[0] != '-P' or fields[1] not in BUILTINS
                or fields[2] not in ('ACCEPT', 'DROP') or fields[1] in policies):
            raise RecoveryError('Sonda filter non coerente con uno snapshot assente')
        policies[fields[1]] = fields[2]
    if policies.keys() != BUILTINS:
        raise RecoveryError('Sonda filter incompleta')
    return ('*filter\n'+''.join(f':{n} {policies[n]} [0:0]\n'
                               for n in ('INPUT', 'FORWARD', 'OUTPUT'))+'COMMIT\n').encode()


def inspect_boot_health(family, *, paths=None, run=capture):
    if family not in PATTERNS:
        raise RecoveryError('Famiglia firewall non valida')
    path = (BOOT_RULES if paths is None else paths)[family]
    saved = read_regular(path, owner=0, limit=MAX_BYTES)
    binary = 'iptables' if family == '4' else 'ip6tables'
    result = run([binary+'-save'], timeout=15, stdout_limit=MAX_BYTES, text=False)
    if result.returncode:
        raise RecoveryError('Lettura '+binary+'-save fallita')
    live = result.stdout
    if b'*filter' not in live.splitlines():
        # Legacy save does not load unused tables; nft save can be empty on a
        # cold kernel. Require a second successful, explicit filter observation.
        probe = run([binary, '-w', '5', '-t', 'filter', '-S'],
                    timeout=10, stdout_limit=MAX_BYTES, text=False)
        if probe.returncode:
            raise RecoveryError('Sonda '+binary+' filter fallita')
        live = live.rstrip(b'\n')+b'\n'+default_filter_snapshot(probe.stdout)
    return boot_health(saved, live, family)



BOOT_GUARD_UNIT = pathlib.Path('/etc/systemd/system/iptm-guard.service')
BOOT_GUARD_LEGACY = b"""[Unit]
Description=Guardia del firewall di iptables-manager (verifica all'avvio)
After=netfilter-persistent.service iptm-ipset.service network-pre.target
[Service]
Type=oneshot
ExecStart=/usr/local/sbin/iptm-helper fw-boot-guard
[Install]
WantedBy=multi-user.target
"""
BOOT_GUARD_DOCKER = BOOT_GUARD_LEGACY.replace(
    b'network-pre.target\n', b'network-pre.target\nBefore=docker.service\n', 1
).replace(b'Type=oneshot\n', b'Type=oneshot\nTimeoutStartSec=15min\n', 1)


# Queue a separate observation even on guard failure. Never wait for online
# services while holding the early firewall startup barrier.
BOOT_GUARD_HEALTH = BOOT_GUARD_DOCKER.replace(
    b'Before=docker.service\n', b'Before=docker.service crowdsec-firewall-bouncer.service\n'
).replace(
    b'[Install]\n',
    b'ExecStopPost=-/usr/bin/systemd-run --no-block --collect --unit=iptm-boot-health '
    b'"--property=After=iptm-guard.service network-online.target pihole-FTL.service '
    b'unbound.service dnscrypt-proxy.service docker.service crowdsec-firewall-bouncer.service" '
    b'--property=TimeoutStartSec=120s --property=Type=oneshot '
    b'/usr/local/sbin/iptm-helper boot-health-report\n[Install]\n'
)

# Order even an older policy unit whose migration is suspended while the
# saved DSCP chain is missing. Before= does not enable or start QoS.
BOOT_GUARD_CURRENT = BOOT_GUARD_HEALTH.replace(
    b'Before=docker.service crowdsec-firewall-bouncer.service\n',
    b'Before=docker.service crowdsec-firewall-bouncer.service iptm-qos-policy-restore.service\n',
)


def reconcile_boot_guard(*, install=False, path=BOOT_GUARD_UNIT, run=capture):
    """Update only IPTM's exact unit; never enable a disabled unit on upgrade."""
    from command_transport import durable_unlink
    try:
        old = read_regular(path, owner=0, limit=16384)
    except FileNotFoundError:
        if not install:
            return {'ok': True, 'state': 'absent'}
        old = None
    if old not in (None, BOOT_GUARD_LEGACY, BOOT_GUARD_DOCKER, BOOT_GUARD_HEALTH, BOOT_GUARD_CURRENT):
        return {'ok': False, 'state': 'deferred', 'reason': 'Unità guardia locale non riconosciuta'}
    reply = run(['systemctl', 'show', path.name, '--all', '--no-pager',
                 '--property=LoadState,FragmentPath,DropInPaths,NeedDaemonReload,ActiveState,Job'],
                timeout=10)
    props = dict(line.split('=', 1) for line in reply.stdout.splitlines() if '=' in line)
    if old is None:
        valid = (props.get('LoadState') == 'not-found' and not props.get('FragmentPath')
                 and props.get('DropInPaths') == '' and props.get('Job') in ('', '0'))
    else:
        valid = (not reply.returncode and props.get('LoadState') == 'loaded'
                 and props.get('FragmentPath') == str(path) and props.get('DropInPaths') == ''
                 and props.get('NeedDaemonReload') == 'no'
                 and props.get('ActiveState') in ('inactive', 'failed')
                 and props.get('Job') in ('', '0'))
    if not valid:
        return {'ok': False, 'state': 'deferred', 'reason': 'Unità guardia attiva, personalizzata o non verificabile'}
    if old != BOOT_GUARD_CURRENT:
        # Recheck protected bytes before replacing; no live service restart.
        try:
            current = read_regular(path, owner=0, limit=16384)
        except FileNotFoundError:
            current = None
        if current != old:
            return {'ok': False, 'state': 'deferred', 'reason': 'Unità guardia modificata durante la verifica'}
        durable_replace(path, BOOT_GUARD_CURRENT, mode=0o644, create_only=old is None)
        try:
            if run(['systemctl', 'daemon-reload'], timeout=15).returncode:
                raise RecoveryError('daemon-reload guardia fallito')
        except (OSError, ValueError, subprocess.TimeoutExpired):
            if read_regular(path, owner=0, limit=16384) != BOOT_GUARD_CURRENT:
                raise RecoveryError('Unità guardia cambiata: rollback manuale necessario')
            if old is None:
                durable_unlink(path)
            else:
                durable_replace(path, old, mode=0o644)
            run(['systemctl', 'daemon-reload'], timeout=15)
            raise
    if install and run(['systemctl', 'enable', path.name], timeout=15).returncode:
        raise RecoveryError('Attivazione guardia di avvio fallita')
    return {'ok': True, 'state': 'updated' if old != BOOT_GUARD_CURRENT else 'current'}


# Managed persistent IP sets only. Never invent contents or resurrect expired
# dynamic decisions. A verified empty snapshot is different from a placeholder.
MANAGED_SET = re.compile(r'(?:bl_[a-z0-9]{1,16}|bl_spamhaus_edrop|geo_block|fq_[a-z0-9]{1,12}|al_[A-Za-z][A-Za-z0-9_-]{1,24}|iptm_manual|iptm_allow|iptm_mac_(?:[a-f0-9]{12}|v1_[a-f0-9]{16})|iptm_bl_[46]_(?:src|dst|[a-f0-9]{12}))\Z')
SET_ARCHIVE = pathlib.Path('/var/lib/iptm/firewall-rollback-sets.json')
SET_BYTES = 16 * 1024 * 1024
SET_LOCK = pathlib.Path('/var/lib/iptm/ipset-write.lock')
IPSET_LOCK_WAIT = 90.0


class IPSetBusy(RecoveryError):
    """Only acquisition contention is transient; never retry a mutation."""


@contextlib.contextmanager
def ipset_publication_lock(*, wait=IPSET_LOCK_WAIT, pending=None, phase='operazione IPSet'):
    # Retry only flock acquisition, never the protected body. A feed worker
    # may hold this lock while publishing a completed download or cache.
    deadline = time.monotonic() + wait
    with contextlib.ExitStack() as stack:
        while True:
            require_no_pending(pending)
            try:
                lock = stack.enter_context(domain_lock(SET_LOCK, nonblocking=True))
            except BlockingIOError as exc:
                if exc.errno not in (errno.EAGAIN, errno.EACCES, errno.EWOULDBLOCK):
                    raise
                remaining = deadline - time.monotonic()
                if remaining <= 0:
                    raise IPSetBusy(f'{phase}: lock IPSet occupato dopo {wait:g}s; nessuna operazione avviata in questa fase.') from exc
                time.sleep(min(.2, remaining))
                continue
            break
        require_no_pending(pending)
        yield lock


def required_sets(snapshot, family):
    refs = set()
    normalized(snapshot, None, family, collect=refs)
    return refs


def _parse_set(name, rows):
    """Strict subset of persistent ipset-save records. No dynamic decisions."""
    if not MANAGED_SET.fullmatch(name) or not rows or rows[0][:2] != ['create', name]:
        raise RecoveryError('Dichiarazione IPSet non valida: '+name)
    head=rows[0]; kind=head[2] if len(head)>2 else ''
    allowed = ('hash:mac',) if name.startswith('iptm_mac_') else (('list:set',) if name.startswith('iptm_bl_') else ('hash:net','hash:ip'))
    if kind not in allowed: raise RecoveryError('Tipo IPSet non recuperabile: '+name)
    tail=head[3:]; opts=dict(zip(tail[::2],tail[1::2]))
    if len(opts)*2 != len(tail): raise RecoveryError('Opzioni IPSet duplicate o incomplete: '+name)
    family=opts.get('family')
    if kind in ('hash:net','hash:ip') and family not in ('inet','inet6'):
        raise RecoveryError('Famiglia IPSet non verificabile: '+name)
    if kind in ('hash:mac','list:set') and family is not None:
        raise RecoveryError('Famiglia IPSet inattesa: '+name)
    for k,v in opts.items():
        if k=='family': continue
        if kind!='list:set' and k=='initval' and re.fullmatch(r'0x[0-9a-fA-F]{1,8}',v): continue
        numeric=('size',) if kind=='list:set' else ('hashsize','maxelem','bucketsize')
        if k in numeric and re.fullmatch(r'[0-9]{1,10}',v) and 0<int(v)<=2**31-1: continue
        raise RecoveryError('Opzione IPSet non recuperabile: '+name+' / '+k)
    deps=[]; seen=set()
    for row in rows[1:]:
        if len(row)!=3 or row[:2]!=['add',name]: raise RecoveryError('Record IPSet non recuperabile: '+name)
        value=row[2]
        if kind=='list:set':
            # Aggregates contain only managed persistent IP sets, never other
            # lists, MACs, CrowdSec, staging names or arbitrary external sets.
            if not re.fullmatch(r'(?:bl_[a-z0-9]{1,16}|bl_spamhaus_edrop|geo_block)',value):
                raise RecoveryError('Dipendenza aggregato non autorizzata: '+value)
            deps.append(value); canonical=value
        elif kind=='hash:mac':
            if not re.fullmatch(r'(?:[0-9a-fA-F]{2}:){5}[0-9a-fA-F]{2}',value) or value.lower()=='00:00:00:00:00:00':
                raise RecoveryError('MAC non valido: '+name)
            canonical=value.lower()
        else:
            ip=ipaddress.ip_network(value,strict=False) if kind=='hash:net' else ipaddress.ip_address(value)
            if ip.version!=(4 if family=='inet' else 6) or '%' in value:
                raise RecoveryError('Elemento IPSet non verificabile: '+name)
            canonical=str(ip)
        if canonical in seen: raise RecoveryError('Elemento IPSet duplicato: '+name)
        seen.add(canonical)
    if name.startswith('iptm_mac_v1_') and (len(seen)<2 or len(seen)>1024 or name != mac_set_name(sorted(seen))):
        raise RecoveryError('Impronta MAC non corrispondente: '+name)
    if kind=='list:set' and re.fullmatch(r'iptm_bl_[46]_[a-f0-9]{12}',name):
        if deps!=sorted(deps) or len(deps)<2 or len(deps)>128:
            raise RecoveryError('Composizione aggregato non canonica: '+name)
        prefix=name[:10]
        if name not in {prefix+hashlib.sha256((d+':'+','.join(deps)).encode('ascii')).hexdigest()[:12] for d in ('src','dst')}:
            raise RecoveryError('Impronta composizione aggregato non corrispondente: '+name)
    return kind,family,deps


def managed_records(raw,wanted):
    """Validate requested sets and their dependency closure; leaves precede groups."""
    if len(raw)>32*1024*1024: raise RecoveryError('Archivio IPSet troppo grande')
    index={}
    for line in raw.decode('utf-8','strict').splitlines():
        parts=line.split()
        if len(parts)>=2 and MANAGED_SET.fullmatch(parts[1]):
            index.setdefault(parts[1],[]).append(parts)
    result={}
    for name in sorted(wanted):
        if name not in index: continue
        kind,family,deps=_parse_set(name,index[name])
        for dep in deps:
            if dep not in index: raise RecoveryError('Dipendenza IPSet assente: '+dep)
            dk,df,_=_parse_set(dep,index[dep])
            if dk not in ('hash:net','hash:ip') or df!=('inet' if name.startswith('iptm_bl_4_') else 'inet6'):
                raise RecoveryError('Famiglia dipendenza aggregato incompatibile: '+dep)
            result[dep]=index[dep]
        result[name]=index[name]
    # Ensure all leaf sets precede groups even if requested independently.
    return dict(sorted(result.items(),key=lambda item:(item[0].startswith('iptm_bl_'),item[0])))

def snapshot_sets(snapshot, family, txid, archive=None, *, pending_path=None):
    if not re.fullmatch(r'[a-f0-9]{32}',txid):
        raise RecoveryError('Identificatore snapshot IPSet non valido')
    refs = required_sets(snapshot,family)
    wanted = {n for n in refs if MANAGED_SET.fullmatch(n)}
    # Always capture current membership under the same lock as publication.
    # Equal firewall rules do not imply equal feed contents in a rescue backup.
    chunks=[]; total=0
    pending=set(wanted); captured=set()
    if pending:
        with ipset_publication_lock(pending=pending_path, phase='Snapshot rollback') as lock:
            deadline=time.monotonic()+IPSET_SNAPSHOT_TIMEOUT
            while pending:
                name=min(pending); pending.remove(name)
                if name in captured: continue
                if len(captured)>=MAX_SETS or time.monotonic()>=deadline or total>=SET_BYTES:
                    raise RecoveryError('Limite acquisizione IPSet superato; nessuna prova avviata')
                result=capture(['ipset','save',name],timeout=max(1,deadline-time.monotonic()),
                    stdout_limit=SET_BYTES-total,text=False,pass_fds=(lock,))
                if result.returncode or not result.stdout:
                    raise RecoveryError('Salvataggio IPSet fallito: '+name)
                data=result.stdout.rstrip(b'\n')+b'\n'; total+=len(data)
                if total>SET_BYTES: raise RecoveryError('Snapshot IPSet oltre il limite')
                rows=[line.split() for line in data.decode('utf-8','strict').splitlines() if line.strip()]
                _,_,deps=_parse_set(name,rows)
                captured.add(name); pending.update(set(deps)-captured); chunks.append(data)
    records=managed_records(b''.join(chunks),wanted)
    missing=wanted-records.keys()
    if missing:
        raise RecoveryError('Snapshot IPSet incompleto: '+', '.join(sorted(missing)))
    # Store only relevant sets, bind both the rules and transaction identity.
    data = ''.join(' '.join(row)+'\n' for rows in records.values() for row in rows).encode()
    if len(data)>SET_BYTES: raise RecoveryError('Snapshot IPSet oltre il limite; nessuna prova avviata')
    durable_json(archive or SET_ARCHIVE, {'family':family,'txid':txid,'rules_sha256':hashlib.sha256(snapshot).hexdigest(),
                 'data':base64.b64encode(data).decode('ascii'),'data_sha256':hashlib.sha256(data).hexdigest()})


def rule_identity(raw):
    # Rescue and rollback snapshots can have different iptables-save timestamps
    # and counters, but no different ordered rules, policies or declarations.
    result=[]
    for line in raw.decode('utf-8','strict').splitlines():
        line=line.strip()
        if not line or line.startswith('#'): continue
        line=COUNTER.sub('',line,count=1) if line.startswith('[') else line
        if line.startswith(':'): line=re.sub(r' \[\d+:\d+\]$',' [0:0]',line)
        result.append(line)
    return result


def recovery_records(snapshot,family,txid,wanted,archive=None):
    try:
        raw=read_regular(archive or SET_ARCHIVE,owner=0,private=True,limit=24*1024*1024)
    except FileNotFoundError:
        raw=None
    if raw is not None:
        doc=strict_json_loads(raw)
        if (isinstance(doc,dict) and doc.get('family')==family and doc.get('txid')==txid and
                doc.get('rules_sha256')==hashlib.sha256(snapshot).hexdigest()):
            if not isinstance(doc.get('data'),str): raise RecoveryError('Archivio IPSet non valido')
            data=base64.b64decode(doc['data'],validate=True)
            if len(data)>SET_BYTES: raise RecoveryError('Archivio IPSet oltre il limite')
            if hashlib.sha256(data).hexdigest()!=doc.get('data_sha256'):
                raise RecoveryError('Integrita snapshot IPSet non verificata')
            return managed_records(data,wanted)
    # Legacy IPv4 journal: only use the independently verified rescue snapshot
    # if its ordered rules are identical to the rollback snapshot.
    if family=='4':
        from network_guard import rescue_read
        try:
            _,parts=rescue_read()
        except (OSError,ValueError) as exc:
            raise RecoveryError('Backup rescue IPSet non disponibile: '+', '.join(sorted(wanted))) from exc
        if rule_identity(parts['iptables.v4'])!=rule_identity(snapshot):
            raise RecoveryError('Backup rescue non corrispondente al rollback: '+', '.join(sorted(wanted)))
        return managed_records(parts['ipsets.txt'],wanted)
    return {}


def restore_missing(snapshot,family,txid,installed,lock=None):
    if not any(MANAGED_SET.fullmatch(n) for n in required_sets(snapshot,family)-installed):
        return installed
    # Wait only for a local commit, never for a network fetch. A retry is safe:
    # the journal and the original rule snapshot remain intact.
    with ipset_publication_lock(wait=30, phase='Recupero IPSet (journal conservato)') as setlock:
        return _restore_missing(snapshot,family,txid,installed,lock,setlock)

def _restore_missing(snapshot,family,txid,installed,lock,setlock):
    missing=required_sets(snapshot,family)-installed
    wanted={n for n in missing if MANAGED_SET.fullmatch(n)}
    if not wanted: return installed
    records=recovery_records(snapshot,family,txid,wanted)
    if wanted-records.keys():
        raise RecoveryError('Nessuna copia verificata per IPSet: '+', '.join(sorted(wanted-records.keys())))
    return publish_missing_records(records, lock, setlock)

def publish_missing_records(records, lock=None, setlock=None):
    # Stage under unique temporary names. Never overwrite an existing set or
    # expose an incomplete load under the referenced live name.
    deadline=time.monotonic()+IPSET_RECOVERY_TIMEOUT
    for name in records:
        if time.monotonic()>=deadline: raise RecoveryError('Recupero IPSet incompleto; riprovare, journal conservato')
        if name in inventory(): continue
        temp='iptmr_'+secrets.token_hex(10)
        rows=records[name]
        def call(args,data=None):
            result=capture(['ipset',*args],timeout=max(1,min(180,deadline-time.monotonic())),input_data=data,stdout_limit=65536,stderr_limit=65536,pass_fds=tuple(fd for fd in (lock,setlock) if fd is not None))
            if result.returncode:
                raise RecoveryError('Ripristino IPSet '+name+' fallito: '+(result.stderr or result.stdout).strip()[:500])
        call(['create',temp,*rows[0][2:]])
        try:
            payload=''.join(' '.join([row[0],temp,*row[2:]])+'\n' for row in rows[1:]).encode()
            if payload: call(['restore'],payload)
            if name not in inventory(): call(['rename',temp,name])
        finally:
            if temp in inventory(): call(['destroy',temp])
    return inventory()


BOOT_CACHE = pathlib.Path('/etc/iptables/ipsets')
SET_REGISTRY = pathlib.Path('/etc/iptables-manager.d/sets.list')
BOOT_RULES = {'4': pathlib.Path('/etc/iptables/rules.v4'), '6': pathlib.Path('/etc/iptables/rules.v6')}

def boot_reference_families(paths=None):
    wanted={}
    for family,path in (BOOT_RULES if paths is None else paths).items():
        try: raw=read_regular(path,owner=0,limit=MAX_BYTES,allow_empty=True)
        except FileNotFoundError: continue
        if raw:
            for n in required_sets(raw,family):
                if MANAGED_SET.fullmatch(n): wanted.setdefault(n,set()).add(family)
    return wanted

def boot_references(paths=None):
    return set(boot_reference_families(paths))

def verify_record_families(records, refs):
    for name,families in refs.items():
        kind,family,_=_parse_set(name,records[name])
        if kind=='hash:mac': continue
        actual=('4' if name.startswith('iptm_bl_4_') else '6') if kind=='list:set' else ('4' if family=='inet' else '6')
        if families!={actual}: raise RecoveryError('Famiglia IPSet incompatibile con le regole: '+name)

def registry_names(path=None):
    path=SET_REGISTRY if path is None else path
    try: raw=read_regular(path,owner=0,limit=1024*1024,allow_empty=True)
    except FileNotFoundError: return set()
    names=set(raw.decode('ascii','strict').split())
    if len(names)>MAX_SETS or any(not MANAGED_SET.fullmatch(n) for n in names):
        raise RecoveryError('Registro IPSet non gestito o non valido')
    return names

def records_bytes(records):
    data=''.join(' '.join(row)+'\n' for rows in records.values() for row in rows).encode()
    if len(data)>SET_BYTES: raise RecoveryError('Cache IPSet oltre il limite')
    return data

def capture_records(wanted,setlock):
    pending=set(wanted); captured=set(); chunks=[]; total=0
    deadline=time.monotonic()+IPSET_SNAPSHOT_TIMEOUT
    while pending:
        name=min(pending); pending.remove(name)
        if name in captured: continue
        if len(captured)>=MAX_SETS or time.monotonic()>=deadline or total>=SET_BYTES:
            raise RecoveryError('Limite acquisizione cache IPSet superato')
        result=capture(['ipset','save',name],timeout=max(1,deadline-time.monotonic()),stdout_limit=SET_BYTES-total,text=False,pass_fds=(setlock,))
        if result.returncode or not result.stdout:
            reason = ('ipset save, codice '+str(result.returncode)) if result.returncode else 'risposta vuota'
            raise RecoveryError('IPSet non acquisibile: '+name+' ('+reason+')')
        data=result.stdout.rstrip(b'\n')+b'\n'; total+=len(data)
        if total>SET_BYTES: raise RecoveryError('Cache IPSet oltre il limite')
        _,_,deps=_parse_set(name,[line.split() for line in data.decode('utf-8','strict').splitlines() if line.strip()])
        captured.add(name); pending.update(set(deps)-captured); chunks.append(data)
    records=managed_records(b''.join(chunks),wanted)
    if set(wanted)-records.keys(): raise RecoveryError('Cache IPSet incompleta')
    return records

def require_no_pending(pending):
    if pending is not None and os.path.lexists(pending):
        raise RecoveryError('Prova firewall pendente: cache IPSet non modificata')

def persist_boot_sets(cache=None, registry=None, paths=None, *, candidate=None, pending=None):
    cache=BOOT_CACHE if cache is None else cache
    with ipset_publication_lock(pending=pending, phase='Persistenza cache IPSet') as lock:
        require_no_pending(pending)
        refs=boot_reference_families(paths)
        names=registry_names(registry)
        if candidate is not None:
            raw,family=candidate
            for name in required_sets(raw,family):
                if MANAGED_SET.fullmatch(name): refs.setdefault(name,set()).add(family)
        # Ignore absent registry-only entries during both trial and boot persistence.
        # All policy references and transitive dependencies remain mandatory.
        if names - refs.keys():
            names &= inventory()
        wanted=names | refs.keys()
        if not wanted: return 0
        records=capture_records(wanted,lock)
        verify_record_families(records,refs)
        data=records_bytes(records)
        require_no_pending(pending)
        durable_replace(cache,data,mode=0o600)
        return len(wanted)

def boot_restore_sets(cache=None,paths=None,*,pending=None):
    cache=BOOT_CACHE if cache is None else cache
    with ipset_publication_lock(pending=pending, phase='Ripristino cache IPSet') as lock:
        require_no_pending(pending)
        refs=boot_reference_families(paths); wanted=set(refs)
        if not wanted: return 0
        live=inventory()
        missing=wanted-live
        if not missing:
            # One bounded export verifies the existing dependency closure.
            # Nothing was written, so no cache parse or re-export is needed.
            verify_record_families(capture_records(wanted,lock), refs)
            require_no_pending(pending)
            return 0
        # Do not recreate empty placeholders for missing protected sets.
        try: raw=read_regular(cache,owner=0,limit=SET_BYTES)
        except FileNotFoundError: raw=b''
        records=managed_records(raw,missing)
        if missing-records.keys():
            raise RecoveryError('Cache di avvio priva di IPSet richiesti: '+', '.join(sorted(missing-records.keys())))
        verify_record_families(records,{n:refs[n] for n in missing})
        # An existing referenced set may be externally refreshed. Verify its
        # schema and dependency closure, but never overwrite its contents.
        existing=wanted & live
        if existing: verify_record_families(capture_records(existing,lock),{n:refs[n] for n in existing})
        # Validate already-present members of any missing aggregate too.
        for name,rows in records.items():
            if name in live:
                current=capture_records({name},lock)[name]
                if _parse_set(name,current)[:2]!=_parse_set(name,rows)[:2]:
                    raise RecoveryError('Tipo/famiglia IPSet esistente incompatibile: '+name)
        require_no_pending(pending)
        final=publish_missing_records(records,setlock=lock) if records else live
        if wanted-final: raise RecoveryError('Ripristino IPSet di avvio incompleto')
        verify_record_families(capture_records(wanted,lock),refs)
        return len(missing)


FEED_NAME = re.compile(r'(?:bl_[a-z0-9]{1,16}|bl_spamhaus_edrop|geo_block)\Z')

def mac_set_name(members):
    return 'iptm_mac_v1_'+hashlib.sha256(','.join(members).encode('ascii')).hexdigest()[:16]


def mac_plan(payload):
    obj=strict_json_loads(payload)
    if not isinstance(obj,dict) or len(obj)>128:
        raise RecoveryError('Piano MAC non valido')
    result={}
    for name,members in obj.items():
        if not isinstance(members,list) or not 2<=len(members)<=1024 or any(not isinstance(m,str) or not re.fullmatch(r'(?:[0-9a-f]{2}:){5}[0-9a-f]{2}',m) or m=='00:00:00:00:00:00' for m in members):
            raise RecoveryError('Elementi MAC non validi')
        if members!=sorted(set(members)) or name!=mac_set_name(members):
            raise RecoveryError('Identità MAC non canonica')
        result[name]=[['create',name,'hash:mac','hashsize','1024','maxelem','1024'],*[['add',name,m] for m in members]]
    return result


def prepare_macs(payload, *, pending=None):
    plan=mac_plan(payload)
    if not plan: return 0
    with ipset_publication_lock(pending=pending, phase='Preparazione MAC') as lock:
        require_no_pending(pending)
        live=inventory(); existing=set(plan)&live
        if existing: capture_records(existing,lock) # validates digest and membership
        require_no_pending(pending)
        publish_missing_records({n:r for n,r in plan.items() if n not in live},setlock=lock)
        final=capture_records(set(plan),lock)
        for name,rows in final.items():
            if sorted(r[2].lower() for r in rows[1:])!=[r[2] for r in plan[name][1:]]:
                raise RecoveryError('Contenuto MAC non corrispondente: '+name)
        return len(plan)


def verify_macs(snapshot):
    wanted={n for n in required_sets(snapshot,'4') if n.startswith('iptm_mac_v1_')}
    if not wanted: return 0
    # The confirmation watchdog must retain its deadline. Writers should
    # already be quiescent while pending; use a shorter acquisition window.
    with ipset_publication_lock(wait=8, phase='Verifica MAC') as lock:
        capture_records(wanted,lock)
    return len(wanted)


def aggregate_plan(payload):
    obj=strict_json_loads(payload)
    if not isinstance(obj,dict) or set(obj)!={'src','dst'}:
        raise RecoveryError('Piano aggregati non valido')
    plan={}
    for direction,members in obj.items():
        if not isinstance(members,list) or len(members)>128 or any(not isinstance(n,str) or not FEED_NAME.fullmatch(n) for n in members):
            raise RecoveryError('Membri aggregato non validi')
        if members!=sorted(set(members)): raise RecoveryError('Membri aggregato non canonici')
        if len(members)<2: continue
        name='iptm_bl_4_'+hashlib.sha256((direction+':'+','.join(members)).encode('ascii')).hexdigest()[:12]
        plan[name]=members
    return plan

def prepare_aggregates(payload, *, pending=None):
    plan=aggregate_plan(payload)
    if not plan: return 0
    with ipset_publication_lock(pending=pending, phase='Preparazione aggregati') as lock:
        require_no_pending(pending)
        leaves={n for members in plan.values() for n in members}
        records=capture_records(leaves,lock)
        verify_record_families(records,{n:{'4'} for n in leaves})
        if any(len(records[n])<2 for n in leaves):
            raise RecoveryError('Aggregazione sospesa: uno o più feed sono vuoti. Aggiornare le liste o mantenere le regole separate.')
        live=inventory(); new={}
        for name,members in plan.items():
            if name in live:
                current=capture_records({name},lock)[name]
                if _parse_set(name,current)[2]!=members:
                    raise RecoveryError('Aggregato esistente non corrispondente; nessuna sostituzione: '+name)
            else:
                new[name]=[['create',name,'list:set','size',str(max(8,len(members)))],*[['add',name,n] for n in members]]
        require_no_pending(pending)
        if new: publish_missing_records(new,setlock=lock)
        final=capture_records(set(plan),lock)
        for name,members in plan.items():
            if _parse_set(name,final[name])[2]!=members: raise RecoveryError('Aggregato pubblicato non verificabile: '+name)
        return len(plan)


def inventory(timeout=IPSET_INVENTORY_TIMEOUT):
    try:
        result = capture(['ipset', 'list', '-name'], timeout=timeout, stdout_limit=700_000, stderr_limit=65_536)
    except (OSError, subprocess.TimeoutExpired) as exc:
        raise RecoveryError('Inventario IPSet indisponibile') from exc
    names = result.stdout.splitlines()
    if result.returncode or len(names) > MAX_SETS or len(set(names)) != len(names) or any(not NAME.fullmatch(n) for n in names):
        raise RecoveryError('Inventario IPSet non attendibile')
    return set(names)


# Wait only for exact external CrowdSec names already referenced by the rules.
# Never create an empty stand-in, restart an external service or resurrect expired
# decisions. Presence is a prerequisite, not proof of full decision ingestion.
def wait_crowdsec_sets(refs, family, installed=None, *, budget=None):
    wanted = {name for name in refs if PATTERNS[family].fullmatch(name)}
    if not wanted:
        return installed if installed is not None else set()
    deadline = time.monotonic() + (CROWDSEC_WAIT if budget is None else budget)
    observed = installed
    while True:
        remaining=deadline-time.monotonic()
        if remaining <= 0:
            missing=wanted-(observed or set())
            raise RecoveryError('Attesa CrowdSec esaurita; IPSet non verificati: '+', '.join(sorted(missing or wanted)))
        if observed is None:
            try:
                observed=inventory(timeout=min(IPSET_INVENTORY_TIMEOUT,remaining))
            except RecoveryError:
                observed=None
        if observed is not None and wanted <= observed:
            return observed
        missing=wanted-(observed or set())
        remaining=deadline-time.monotonic()
        if remaining <= 0:
            continue
        # On a stopped or failed bouncer waiting cannot repair the dependency.
        try:
            state = capture(['systemctl','is-active','crowdsec-firewall-bouncer'],
                            timeout=min(10,remaining),stdout_limit=4096,stderr_limit=4096)
        except (OSError,ValueError,subprocess.TimeoutExpired) as exc:
            raise RecoveryError('Stato bouncer non verificabile; IPSet mancanti: '+', '.join(sorted(missing))) from exc
        if state.stdout.strip() not in ('active','activating','reloading'):
            raise RecoveryError('Bouncer non attivo/in avvio; IPSet mancanti: '+', '.join(sorted(missing)))
        remaining=deadline-time.monotonic()
        if remaining > 0:
            time.sleep(min(3,remaining))
        observed=None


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
        snapshot, snapshot_stat = read_at(dfd, filename, MAX_BYTES)
        if 'rollback_hash' in record and (not isinstance(record['rollback_hash'], str) or
                not re.fullmatch(r'[a-f0-9]{64}', record['rollback_hash']) or
                hashlib.sha256(snapshot).hexdigest() != record['rollback_hash']):
            raise RecoveryError('Snapshot precedente non corrispondente al journal')
        def check_journal():
            check_lock()
            current = os.stat('pending.json', dir_fd=dfd, follow_symlinks=False)
            if identity(current) != identity(journal):
                raise RecoveryError('Journal modificato durante il recupero; verifica lo stato del firewall')
            current_snapshot = os.stat(filename, dir_fd=dfd, follow_symlinks=False)
            if identity(current_snapshot) != identity(snapshot_stat):
                raise RecoveryError('Snapshot modificato durante il recupero; journal conservato')
        check_journal()
        refs = required_sets(snapshot, family)
        try:
            installed = inventory() if refs else set()
        except RecoveryError:
            if not any(PATTERNS[family].fullmatch(n) for n in refs):
                raise
            installed = wait_crowdsec_sets(refs,family)
        check_journal()
        if refs - installed:
            installed = restore_missing(snapshot, family, txid, installed, lock)
        if refs-installed:
            installed = wait_crowdsec_sets(refs, family, installed)
        if refs-installed:
            raise RecoveryError('IPSet mancanti: '+', '.join(sorted(refs-installed))+'. Ripristinare le dipendenze; journal conservato.')
        candidate, pruned = normalized(snapshot, installed, family)
        if pruned:
            raise RecoveryError('IPSet CrowdSec mancanti: '+', '.join(pruned)+'. Ripristinare il bouncer e riprovare; nessuna regola rimossa.')
        binary = 'ip6tables-restore' if family == '6' else 'iptables-restore'
        def execute(args, timeout):
            result = capture([binary, *args], timeout=timeout, input_data=candidate,
                             stdout_limit=65536, stderr_limit=65536, pass_fds=(lock,))
            if result.returncode:
                phase = 'Test' if args else 'Ripristino'
                raise RecoveryError(phase + ' IPv' + family + ' fallito; journal conservato: ' + (result.stderr or result.stdout).strip()[:2000])
        check_journal()
        execute(['--test'], 90)
        check_journal()
        execute([], 120)
        check_journal()
        os.unlink('pending.json', dir_fd=dfd)
        os.fsync(dfd)
        print('rollback=restored', flush=True)
        # The rollback is committed. A post-hook failure is separate, not a
        # reason to pretend that the pending firewall transaction is still open.
        try:
            post = capture([helper, 'post'], timeout=390, stdout_limit=262144,
                           stderr_limit=65536, pass_fds=(lock,))
            if post.returncode or any(line.startswith('FAIL') for line in post.stdout.splitlines()):
                print('ATTENZIONE: rollback eseguito; servizi post-ripristino da verificare.', file=sys.stderr)
        except (OSError, ValueError, subprocess.TimeoutExpired):
            print('ATTENZIONE: rollback eseguito; servizi post-ripristino non verificati.', file=sys.stderr)
        return True
    finally:
        if lock is not None:
            try: fcntl.flock(lock, fcntl.LOCK_UN)
            finally: os.close(lock)
        os.close(dfd)


def prepare_apply_lock(data_dir):
    """Repair the old root-created empty lock in place, never unlink/recreate it.
    Only an idle, regular single-link lock in the approved web-owned directory
    is eligible. A busy lock or pending recovery is not disturbed.
    """
    import pwd
    account = pwd.getpwnam('iptm-web' if pathlib.Path('/etc/iptm-lighttpd/lighttpd.conf').is_file() else 'www-data')
    dfd = open_directory(pathlib.Path(data_dir))
    fd = None
    try:
        parent = os.fstat(dfd)
        if parent.st_uid != account.pw_uid or parent.st_mode & 0o022:
            raise RecoveryError('Directory lock firewall non protetta o proprietario errato')
        flags = os.O_RDWR | os.O_NOFOLLOW | os.O_NONBLOCK | os.O_CLOEXEC
        try:
            fd = os.open('apply.lock', flags, dir_fd=dfd)
        except FileNotFoundError:
            try:
                fd = os.open('apply.lock', flags | os.O_CREAT | os.O_EXCL, 0o600, dir_fd=dfd)
            except FileExistsError:
                fd = os.open('apply.lock', flags, dir_fd=dfd)
        def checked():
            st = os.fstat(fd)
            entry = os.stat('apply.lock', dir_fd=dfd, follow_symlinks=False)
            if (not stat.S_ISREG(st.st_mode) or st.st_nlink != 1 or st.st_mode & 0o022
                    or st.st_uid not in (0, account.pw_uid) or st.st_size != 0
                    or (st.st_dev, st.st_ino) != (entry.st_dev, entry.st_ino)):
                raise RecoveryError('Lock firewall non regolare, non vuoto o non protetto')
            return st
        checked()
        try: fcntl.flock(fd, fcntl.LOCK_EX | fcntl.LOCK_NB)
        except BlockingIOError: return 'busy'
        st = checked()
        if st.st_uid == 0:
            try: os.stat('pending.json', dir_fd=dfd, follow_symlinks=False)
            except FileNotFoundError: pass
            else: return 'pending'
            os.fchown(fd, account.pw_uid, account.pw_gid)
            os.fchmod(fd, 0o600)
            os.fsync(fd); os.fsync(dfd)
            if checked().st_uid != account.pw_uid:
                raise RecoveryError('Proprietà lock firewall non verificata')
            return 'repaired'
        return 'ready'
    finally:
        if fd is not None: os.close(fd)
        os.close(dfd)


def main():
    if os.geteuid()==0 and sys.argv[1:]==['ensure-boot-unit']:
        result=reconcile_boot_guard(install=True)
        if not result['ok']:
            raise RecoveryError(result['reason'])
        print('Unità iptm-guard.service pronta')
        return
    if os.geteuid()==0 and len(sys.argv)==3 and sys.argv[1]=='boot-health':
        reasons=inspect_boot_health(sys.argv[2])
        for reason in reasons[:12]:
            print('IPTM guard: '+reason, file=sys.stderr)
        print('repair' if reasons else 'healthy')
        return
    if os.geteuid()==0 and len(sys.argv)==3 and sys.argv[1]=='prepare-apply-lock':
        state=prepare_apply_lock(sys.argv[2]); print(state); return
    if os.geteuid()==0 and len(sys.argv)==3 and sys.argv[1]=='prepare-macs':
        payload=sys.stdin.buffer.read(2097153)
        if len(payload)>2097152: raise RecoveryError('Piano MAC troppo grande')
        print('Gruppi MAC verificati:',prepare_macs(payload,pending=pathlib.Path(sys.argv[2])/'pending.json'))
        return
    if os.geteuid()==0 and len(sys.argv)==3 and sys.argv[1]=='verify-macs':
        print('Gruppi MAC verificati:',verify_macs(sys.stdin.buffer.read(MAX_BYTES+1)))
        return
    if os.geteuid()==0 and len(sys.argv)==3 and sys.argv[1]=='prepare-aggregates':
        payload=sys.stdin.buffer.read(16385)
        if len(payload)>16384: raise RecoveryError('Piano aggregati troppo grande')
        print('Aggregati verificati:',prepare_aggregates(payload,pending=pathlib.Path(sys.argv[2])/'pending.json'))
        return
    if os.geteuid()==0 and len(sys.argv)==3 and sys.argv[1] in ('persist-boot-sets','restore-boot-sets'):
        pending=pathlib.Path(sys.argv[2])/'pending.json'
        count=persist_boot_sets(pending=pending) if sys.argv[1]=='persist-boot-sets' else boot_restore_sets(pending=pending)
        print('IPSet verificati:',count)
        return
    if os.geteuid()==0 and len(sys.argv)==4 and sys.argv[1]=='persist-candidate-sets' and sys.argv[2] in PATTERNS:
        count=persist_boot_sets(candidate=(sys.stdin.buffer.read(MAX_BYTES+1),sys.argv[2]),pending=pathlib.Path(sys.argv[3])/'pending.json')
        print('IPSet verificati:',count)
        return
    if os.geteuid() == 0 and len(sys.argv) == 3 and sys.argv[1] == 'wait-crowdsec' and sys.argv[2] in PATTERNS:
        snapshot=sys.stdin.buffer.read(MAX_BYTES+1)
        refs=required_sets(snapshot,sys.argv[2])
        wait_crowdsec_sets(refs,sys.argv[2])
        print('crowdsec=ready-names')
        return
    if os.geteuid() == 0 and len(sys.argv) in (4,5) and sys.argv[1] == 'snapshot-sets' and sys.argv[2] in PATTERNS:
        pending_path=pathlib.Path(sys.argv[4])/'pending.json' if len(sys.argv)==5 else None
        snapshot_sets(sys.stdin.buffer.read(MAX_BYTES+1),sys.argv[2],sys.argv[3],pending_path=pending_path)
        return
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
        raise RecoveryError('IPSet CrowdSec mancanti: '+', '.join(pruned))
    sys.stdout.buffer.write(prepared)


if __name__ == '__main__':
    try:
        main()
    except IPSetBusy as exc:
        print('IPTM IPSet: ' + str(exc), file=sys.stderr)
        sys.exit(75)
    except (ValueError, OSError, subprocess.TimeoutExpired) as exc:
        cmd=sys.argv[1] if len(sys.argv)>1 else ''
        phase='IPSet '+cmd if cmd in ('prepare-macs','verify-macs','prepare-aggregates','persist-boot-sets','persist-candidate-sets','restore-boot-sets','snapshot-sets') else 'rollback'
        print('IPTM '+phase+': '+str(exc), file=sys.stderr)
        sys.exit(1)
