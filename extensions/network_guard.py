#!/usr/bin/env python3
"""IPTM network guard: configuration snapshots and console-only firewall rescue.

The rescue action can restore live IPv4 firewall rules; it never changes
NetworkManager, interfaces, DHCP, routes or CAKE. Backups are root-only.
"""
from __future__ import annotations
from command_transport import capture, strict_json_loads
import hashlib
import subprocess
import shutil
import json
import os
import pwd
from pathlib import Path
import re
import secrets
import stat
import sys
import tempfile
import time
import resource

from network_audit import (MAX_FILE_BYTES, MAX_FILES, audit, validate_dhcp,
                           trusted_directory, read_root_file, allowed_config_path, scan_files)

VERSION = '6.99.50.10'
ROOT = Path('/')
SNAPSHOTS = Path('/var/lib/iptm-network-guard/snapshots')
ID_RE = re.compile(r'^[0-9]{8}T[0-9]{6}Z-[a-f0-9]{12}$')
MAX_REQUEST = 8192

class GuardError(ValueError):
    pass


def _safe_relative(name: str) -> tuple[str, ...]:
    if not isinstance(name, str) or not name.startswith('/') or '\\' in name or any(ord(c)<32 or ord(c)==127 for c in name):
        raise GuardError('Percorso backup non valido')
    parts = tuple(name[1:].split('/'))
    if not parts or any(p in ('', '..', '.') for p in parts):
        raise GuardError('Percorso backup non valido')
    return parts


def _safe_read(root: Path, absolute: str, *, max_bytes: int = MAX_FILE_BYTES, private=False) -> tuple[bytes, os.stat_result]:
    parts = _safe_relative(absolute)
    return read_root_file(root, '/'.join(parts), max_bytes=max_bytes, private=private)


def _private_directory(path: Path, create: bool = True) -> None:
    fd = trusted_directory(path, create=create, private=True)
    os.close(fd)


def _sync_directory(path: Path) -> None:
    fd = trusted_directory(path)
    try:
        os.fsync(fd)
    finally:
        os.close(fd)


def _require_console():
    # sudo may allocate a pseudo-TTY for web callers; terminal presence alone
    # is not an authorization check. The supported web account is www-data.
    if os.getuid() != 0 or os.geteuid() != 0:
        raise GuardError('Richiesta console root')
    caller = os.environ.get('SUDO_UID')
    if caller is not None:
        if not re.fullmatch(r'[0-9]{1,10}', caller):
            raise GuardError('Identita sudo non verificabile')
        if int(caller) != 0:
            try:
                account = pwd.getpwuid(int(caller))
            except KeyError as exc:
                raise GuardError('Identita sudo non verificabile') from exc
            if account.pw_name in ('www-data', 'apache', 'nginx', 'nobody') or account.pw_shell.endswith(('/nologin', '/false')):
                raise GuardError('Operazione riservata alla console amministrativa')
    if not sys.stdin.isatty():
        raise GuardError('Richiesta console root TTY')
    try:
        fd = os.open('/dev/tty', os.O_RDONLY | os.O_NOCTTY | os.O_CLOEXEC)
    except OSError as exc:
        raise GuardError('Richiesta console root per il recupero') from exc
    else:
        os.close(fd)


def _write_private(path: Path, data: bytes) -> None:
    fd = os.open(path, os.O_WRONLY | os.O_CREAT | os.O_EXCL | os.O_NOFOLLOW, 0o600)
    try:
        with os.fdopen(fd, 'wb') as handle:
            os.fchmod(handle.fileno(), 0o600)
            handle.write(data);handle.flush();os.fsync(handle.fileno())
    except BaseException:
        try:path.unlink()
        except OSError:pass
        raise


def create_snapshot(report: dict, *, source: Path = ROOT, store: Path = SNAPSHOTS) -> dict:
    """Capture exact network config bytes in an isolated root-only directory.

    No automatic restore: modifying a live NIC requires an independent watchdog.
    Never return contents, only paths/hashes/counts. Fail on incomplete inventory.
    """
    if report.get('scan_complete') is not True:
        raise GuardError('Inventario parziale: backup rifiutato')
    entries = report.get('network_files')
    if not isinstance(entries, list) or len(entries) > MAX_FILES or not entries:
        raise GuardError('Inventario configurazioni assente o troppo esteso')
    _private_directory(store.parent)
    _private_directory(store)
    stamp=time.strftime('%Y%m%dT%H%M%SZ', time.gmtime())
    ident=stamp+'-'+secrets.token_hex(6)
    folder=Path(tempfile.mkdtemp(prefix='.snapshot-', dir=store))
    target_folder=store/ident
    try:
        meta=[]; already=set(); directories={folder}
        for row in entries:
            if not isinstance(row,dict):raise GuardError('Voce inventario non valida')
            rel=row.get('path')
            parts=_safe_relative(rel)
            if not allowed_config_path('/'.join(parts)):
                raise GuardError('Percorso fuori inventario di rete')
            if rel in already:raise GuardError('Duplicato inventario: '+rel)
            already.add(rel)
            expected=row.get('sha256')
            if not isinstance(expected,str) or not re.fullmatch('[0-9a-f]{64}',expected):
                raise GuardError('Digest inventario assente: '+rel)
            raw,st=_safe_read(source, rel)
            digest=hashlib.sha256(raw).hexdigest()
            if digest!=expected or type(row.get('bytes')) is not int or len(raw)!=row['bytes']:
                raise GuardError('Configurazione cambiata durante il backup: '+rel)
            dest=folder/'files'
            for part in parts[:-1]:
                dest=dest/part
            _private_directory(dest)
            directories.add(dest)
            directories.update(p for p in dest.parents if folder in p.parents)
            target=dest/parts[-1]
            _write_private(target,raw)
            meta.append({'path':rel,'sha256':digest,'size':len(raw),
                         'source_mode':stat.S_IMODE(st.st_mode),'source_uid':st.st_uid,'source_gid':st.st_gid})
        scan = {}
        current = scan_files(source, details=scan)
        expected_files = {r['path']: r['sha256'] for r in meta}
        if not scan['complete'] or {r['path']: r['sha256'] for r in current} != expected_files:
            raise GuardError('Inventario cambiato durante il backup: snapshot rifiutato')
        document={'schema':1,'version':VERSION,'id':ident,'created_utc':stamp,
                  'warning':'Backup root locale: include eventuali segreti; non pubblicare sul web',
                  'files':meta}
        data=json.dumps(document,sort_keys=True,separators=(',',':')).encode()
        if len(data)>256*1024:
            raise GuardError('Manifest snapshot oltre il limite')
        _write_private(folder/'manifest.json',data)
        # Sync bottom-up, then publish the complete generation and its directory entry.
        for path in sorted(directories, key=lambda x: len(x.parts), reverse=True):
            _sync_directory(path)
        if target_folder.exists() or target_folder.is_symlink():
            raise GuardError('Identificativo snapshot gia esistente')
        os.rename(folder,target_folder)
        _sync_directory(store)
        return {'ok':True,'id':ident,'files':len(meta),'root_only':True,
                'restored':False,'secrets_included':True,'live_changes':False}
    except BaseException:
        # If publication already happened, keep the complete generation;
        # the caller receives an error rather than an unearned durability claim.
        if folder.exists():
            shutil.rmtree(folder)
        raise


def verify_snapshot(ident: str, *, source: Path = ROOT, store: Path = SNAPSHOTS) -> dict:
    if not isinstance(ident,str) or not ID_RE.fullmatch(ident):raise GuardError('Identificativo snapshot non valido')
    _private_directory(store,create=False)
    folder=store/ident
    _private_directory(folder,create=False)
    raw,_=_safe_read(folder,'/manifest.json',max_bytes=256*1024,private=True)
    try:doc=strict_json_loads(raw)
    except (ValueError,UnicodeError) as e:raise GuardError('Manifest snapshot non valido') from e
    if (not isinstance(doc,dict) or type(doc.get('schema')) is not int or doc['schema'] != 1
            or doc.get('id') != ident or not isinstance(doc.get('files'),list)
            or not 1 <= len(doc['files']) <= MAX_FILES):
        raise GuardError('Manifest snapshot incoerente')
    results=[]; paths=set()
    for row in doc['files']:
        if not isinstance(row,dict):raise GuardError('Voce manifest non valida')
        path=row.get('path');parts=_safe_relative(path)
        if not allowed_config_path('/'.join(parts)):
            raise GuardError('Percorso manifest fuori inventario di rete')
        if type(row.get('size')) is not int or not 0 <= row['size'] <= MAX_FILE_BYTES:
            raise GuardError('Dimensione manifest non valida')
        if path in paths:raise GuardError('Voce duplicata nel manifest')
        paths.add(path);expected=row.get('sha256')
        if not isinstance(expected,str) or not re.fullmatch('[0-9a-f]{64}',expected):
            raise GuardError('Digest manifest malformato')
        backup,_=_safe_read(folder/'files',path,private=True)
        if len(backup)!=row['size'] or hashlib.sha256(backup).hexdigest()!=expected:raise GuardError('Backup alterato: '+path)
        try:
            current,_=_safe_read(source,path)
            state='unchanged' if hashlib.sha256(current).hexdigest()==expected else 'modified'
        except (OSError,ValueError):state='missing-or-unreadable'
        results.append({'path':path,'status':state})
    return {'ok':True,'id':ident,'files_checked':len(results),
            'unchanged':sum(x['status']=='unchanged' for x in results),
            'changes':[x for x in results if x['status']!='unchanged'],
            'restore_performed':False}


def preflight(report: dict, *, dhcp: dict | None = None) -> dict:
    """A deployment gate, not a promise that a remote upgrade cannot disconnect."""
    blocker=[];warnings=[]
    links={x.get('name'):x for x in report.get('interfaces',[]) if isinstance(x,dict) and x.get('name')}
    services=report.get('services') or {}
    actives={k for k,v in services.items() if isinstance(v,dict) and v.get('active')}
    if report.get('scan_complete') is not True: blocker.append('inventario-file-incompleto')
    if not links: blocker.append('nessuna-interfaccia-verificata')
    if not any(x.get('physical') is True for x in links.values()):
        blocker.append('nessuna-nic-fisica-verificata')
    if not report.get('routes'):
        warnings.append('route-non-verificate')
    if 'iptm-wanfo.timer' in actives:
        blocker.append('legacy-multiwan-timer-attivo')
    if {'NetworkManager','systemd-networkd'}.issubset(actives):
        blocker.append('gestori-networkmanager-networkd-concorrenti')
    if 'networking' in actives and 'NetworkManager' in actives:
        warnings.append('verificare-ownership-networkmanager-ifupdown')
    if report.get('dhcp_listeners')!='collected':
        warnings.append('udp67-non-verificabile')
    for signal in report.get('warnings', []):
        if not isinstance(signal,dict):continue
        code=signal.get('code')
        if code in ('physical-link-not-ready','bond-redundancy-unavailable','bond-multiple-ipv4-subnets'):
            warnings.append(str(code) + ':' + str(signal.get('interface','unknown')))
    pihole=report.get('pihole') or {}
    if not pihole.get('installed_config'):
        warnings.append('config-pihole-non-rilevata')
    dhcp_plan=None
    if dhcp is not None:
        if not isinstance(dhcp,dict) or set(dhcp)!={'primary','secondary'}:
            raise GuardError('Configurazione doppio DHCP non valida')
        dhcp_plan=validate_dhcp(dhcp['primary'],dhcp['secondary'])
        first=dhcp_plan['primary']['interface'];second=dhcp_plan['secondary']['interface']
        if first not in links or second not in links:
            blocker.append('interfaccia-dhcp-mancante')
        if pihole.get('dhcp',{}).get('verified') is not True or 'pihole-FTL' not in actives:
            blocker.append('pihole-primario-non-verificato')
        if any(x in actives for x in ('dnsmasq','isc-dhcp-server','kea-dhcp4-server','udhcpd')):
            blocker.append('secondo-server-dhcp-gia-attivo-verificare-binding')
        first_master=links.get(first,{}).get('master')
        second_master=links.get(second,{}).get('master')
        if first_master and first_master==second_master:
            blocker.append('dhcp-stesso-bridge-l2')
        # This can only be proven with switch/VLAN inventory and packet captures.
        blocker.append('isolamento-l2-da-confermare-in-console')
        blocker.append('udp67-binding-e-pihole-api-da-validare')
    # Always fail closed: no real route/DHCP/manager migration through this command.
    return {'version':VERSION,'ok':True,'mode':'read-only',
            'physical_nics':sum(x.get('physical') is True for x in links.values()),
            'interfaces':sorted(links),'active_managers':sorted(actives.intersection({'NetworkManager','networking','systemd-networkd','dhcpcd'})),
            'blockers':sorted(set(blocker)),'warnings':sorted(set(warnings)),
            'dhcp_plan':dhcp_plan,'backup_recommended':True,
            'can_apply_live':False,'changes_performed':False,
            'next':'Acquisire snapshot root e verificare accesso console + L2/DHCP prima di eventuale trial'}


# Root-only last-known-working firewall snapshot. It never changes NetworkManager,
# DNS, the WAN route, or CAKE. It exists for the common case where an IPTM
# firewall policy made the web application unreachable.
RESCUE_ROOT = Path('/var/lib/iptm-network-guard/rescue')


def _rescue_command(argv, data=None, *, runner=None):
    call = runner or subprocess.run
    try:
        p=capture(argv, input_data=data, input_limit=RESCUE_IPSET_MAX, text=False, timeout=18, stdout_limit=4*1024*1024) if runner is None else call(argv,input=data,stdout=subprocess.PIPE,stderr=subprocess.PIPE,
               timeout=18,check=False)
    except (OSError,subprocess.TimeoutExpired) as exc:
        raise GuardError('Ripristino: comando non disponibile: '+argv[0]) from exc
    if p.returncode:
        raise GuardError('Ripristino: '+argv[0]+' ha restituito exit '+str(p.returncode))
    if len(p.stdout)>4*1024*1024:
        raise GuardError('Ripristino: output troppo grande')
    return p.stdout


# A bounded, file-backed snapshot avoids capturing very large ipset output in
# subprocess.PIPE. Limits are intentionally finite to avoid disk exhaustion.
RESCUE_IPSET_MAX = 32 * 1024 * 1024
RESCUE_IPTABLES_MAX = 2 * 1024 * 1024


def _rescue_capture_file(argv, dest: Path, *, max_bytes: int, runner=None) -> tuple[str, int]:
    fd=os.open(dest,os.O_CREAT|os.O_EXCL|os.O_WRONLY|os.O_NOFOLLOW,0o600)
    try:
        with os.fdopen(fd,'wb') as output:
            os.fchmod(output.fileno(),0o600)
            if runner is not None:
                # Test injection uses the original CompletedProcess interface.
                result=runner(argv,input=None,stdout=subprocess.PIPE,stderr=subprocess.PIPE,timeout=240 if argv[0]=='ipset' else 45,check=False)
                if result.returncode:
                    raise GuardError('Ripristino: comando fallito: '+argv[0])
                value=result.stdout
                if len(value)>max_bytes:
                    raise GuardError('Ripristino: output troppo grande: '+argv[0])
                output.write(value)
            else:
                def limit_file_size():
                    resource.setrlimit(resource.RLIMIT_FSIZE,(max_bytes,max_bytes))
                try:
                    subprocess.run(argv,stdout=output,stderr=subprocess.DEVNULL,
                                   check=True,timeout=240 if argv[0]=='ipset' else 45,preexec_fn=limit_file_size)
                except (OSError,subprocess.TimeoutExpired,subprocess.CalledProcessError) as exc:
                    raise GuardError('Ripristino: acquisizione non riuscita: '+argv[0]) from exc
            output.flush();os.fsync(output.fileno())
    except BaseException:
        dest.unlink(missing_ok=True)
        raise
    size=dest.stat().st_size
    if size>max_bytes:
        dest.unlink(missing_ok=True)
        raise GuardError('Ripristino: output troppo grande: '+argv[0])
    digest=hashlib.sha256()
    with dest.open('rb') as handle:
        for chunk in iter(lambda:handle.read(65536),b''):
            digest.update(chunk)
    return digest.hexdigest(),size


def _validate_ipv4_snapshot(raw: bytes) -> None:
    if not isinstance(raw,bytes) or not 1 <= len(raw) <= RESCUE_IPTABLES_MAX or b'\0' in raw:
        raise GuardError('Snapshot IPv4 non valido')
    try:
        text = raw.decode('utf-8', 'strict')
    except UnicodeError as exc:
        raise GuardError('Snapshot IPv4 non UTF-8') from exc
    table = None
    seen = set()
    chains = {}
    for line in text.splitlines():
        if not line or line.startswith('#'):
            continue
        if line.startswith('*'):
            if table is not None or line[1:] not in ('filter','nat','raw','mangle','security') or line in seen:
                raise GuardError('Tabella snapshot non valida o duplicata')
            table = line
            seen.add(line)
            chains = {}
        elif line == 'COMMIT':
            if table is None:
                raise GuardError('COMMIT senza tabella')
            if table == '*filter' and any(chains.get(c) not in ('ACCEPT','DROP') for c in ('INPUT','FORWARD','OUTPUT')):
                raise GuardError('Catene filter obbligatorie assenti')
            table = None
        elif table is None:
            raise GuardError('Direttiva fuori tabella')
        else:
            decl = re.fullmatch(r':(\S+) (ACCEPT|DROP|-) \[\d+:\d+\]', line)
            rule = re.fullmatch(r'(?:\[\d+:\d+\] )?-A (\S+) (.+)', line)
            if decl:
                if decl[1] in chains:
                    raise GuardError('Catena snapshot duplicata')
                chains[decl[1]] = decl[2]
            elif not rule or rule[1] not in chains:
                raise GuardError('Regola snapshot non riconosciuta')
    if table is not None or '*filter' not in seen:
        raise GuardError('Snapshot IPv4 incompleto')


def _rescue_read_folder(folder: Path):
    _private_directory(folder,create=False)
    manifest_bytes,_=_safe_read(folder,'/manifest.json',max_bytes=8192,private=True)
    meta=strict_json_loads(manifest_bytes)
    names={'iptables.v4','ipsets.txt'}
    if (not isinstance(meta,dict) or type(meta.get('schema')) is not int or meta['schema']!=1
            or meta.get('kind')!='firewall-live' or type(meta.get('created_at')) is not int
            or meta['created_at'] <= 0 or not isinstance(meta.get('sha256'),dict)
            or not isinstance(meta.get('size'),dict) or set(meta['sha256'])!=names or set(meta['size'])!=names):
        raise GuardError('Snapshot rescue non valido')
    results={}
    for name in ('iptables.v4','ipsets.txt'):
        limit=RESCUE_IPSET_MAX if name=='ipsets.txt' else RESCUE_IPTABLES_MAX
        size=meta['size'][name]; digest=meta['sha256'][name]
        if type(size) is not int or not 0 <= size <= limit or not isinstance(digest,str) or not re.fullmatch('[0-9a-f]{64}',digest):
            raise GuardError('Metadati snapshot non validi')
        raw,_=_safe_read(folder,'/'+name,max_bytes=limit,private=True)
        if len(raw)!=size or hashlib.sha256(raw).hexdigest()!=digest:
            raise GuardError('Integrita snapshot non verificata: '+name)
        results[name]=raw
    _validate_ipv4_snapshot(results['iptables.v4'])
    return meta,results


def rescue_save(*, root=RESCUE_ROOT, runner=None):
    """Capture last-known-working firewall without altering live rules.

    Stage and verify fully before atomic publish. A failed capture never rotates
    the previous known-good snapshot.
    """
    _private_directory(root.parent)
    _private_directory(root)
    from command_transport import acquire_domain_lock
    fd=acquire_domain_lock(root/'lock')
    try:
        # Reserve room for new + old snapshots; do not overwrite on low disk.
        free=shutil.disk_usage(root).free
        if free < 3*(RESCUE_IPSET_MAX+RESCUE_IPTABLES_MAX):
            raise GuardError('Ripristino: spazio disco insufficiente per snapshot sicuro')
        tmp=Path(tempfile.mkdtemp(prefix='.rescue-',dir=root))
        try:
            iphash,ipsize=_rescue_capture_file(['iptables-save'],tmp/'iptables.v4',
                                                   max_bytes=RESCUE_IPTABLES_MAX,runner=runner)
            # Must be an actual parseable-looking ruleset before committing anything.
            with (tmp/'iptables.v4').open('rb') as handle:
                ipbytes=handle.read(RESCUE_IPTABLES_MAX+1)
            _validate_ipv4_snapshot(ipbytes)
            if shutil.which('ipset'):
                sethash,setsize=_rescue_capture_file(['ipset','save'],tmp/'ipsets.txt',
                                                  max_bytes=RESCUE_IPSET_MAX,runner=runner)
            else:
                if b'--match-set' in ipbytes:
                    raise GuardError('IPSet richiesti ma utility non disponibile')
                _write_private(tmp/'ipsets.txt',b'')
                sethash=hashlib.sha256(b'').hexdigest();setsize=0
            manifest={'schema':1,'kind':'firewall-live','created_at':int(time.time()),
                'sha256':{'iptables.v4':iphash,'ipsets.txt':sethash},
                'size':{'iptables.v4':ipsize,'ipsets.txt':setsize}}
            _write_private(tmp/'manifest.json',json.dumps(manifest,sort_keys=True).encode())
            _rescue_read_folder(tmp)  # Verify before touching previous generations.
            # Preserve the most recent known-good on a failure during publication.
            prior=root/'previous';current=root/'last-good';old=root/'.previous-old'
            if old.exists() or old.is_symlink():
                raise GuardError('Ripristino: rotazione incompleta da recuperare')
            for existing in (prior,current):
                if existing.exists() or existing.is_symlink():
                    _rescue_read_folder(existing)
            if prior.exists() and not current.exists():
                raise GuardError('Ripristino: precedente presente senza last-good; recupero manuale richiesto')
            if prior.exists():os.replace(prior,old)
            try:
                if current.exists():os.replace(current,prior)
                try:os.replace(tmp,current)
                except BaseException:
                    if prior.exists():os.replace(prior,current)
                    raise
            except BaseException:
                if old.exists():os.replace(old,prior)
                raise
            # Preserve the older generation until the new directory entries are durable.
            _sync_directory(root)
            if old.exists():
                shutil.rmtree(old)
                _sync_directory(root)
        finally:
            if tmp.exists():shutil.rmtree(tmp)
    finally:os.close(fd)
    return {'ok':True,'saved':True,'scope':'firewall-ipv4','network_manager_unchanged':True}


def rescue_read(*, root=RESCUE_ROOT):
    _private_directory(root,create=False)
    return _rescue_read_folder(root/'last-good')


def rescue_restore(*, root=RESCUE_ROOT, runner=None, interactive=True):
    """Emergency restore of confirmed live firewall, never interface settings."""
    if interactive:
        _require_console()
    _private_directory(root,create=False)
    from command_transport import acquire_domain_lock
    fd=acquire_domain_lock(root/'lock')
    try:
        meta,parts=rescue_read(root=root)
        # Capture and validate current firewall BEFORE any ipset mutation.
        old=_rescue_command(['iptables-save'],runner=runner)
        _validate_ipv4_snapshot(old)
        _rescue_command(['iptables-restore','--test'],old,runner=runner)
        if shutil.disk_usage(root).free < RESCUE_IPSET_MAX + RESCUE_IPTABLES_MAX:
            raise GuardError('Spazio insufficiente per lo snapshot pre-rescue')
        generations=0
        with os.scandir(root) as entries:
            for i, entry in enumerate(entries, 1):
                if i > 1000:
                    raise GuardError('Troppi elementi nella directory rescue')
                if entry.name.startswith('pre-rescue-'):
                    generations+=1
        if generations >= 20:
            raise GuardError('Limite snapshot pre-rescue: archiviare manualmente le copie precedenti')
        stage=Path(tempfile.mkdtemp(prefix='.pre-rescue-',dir=root))
        pre=root/('pre-rescue-'+time.strftime('%Y%m%dT%H%M%SZ', time.gmtime())+'-'+secrets.token_hex(6))
        try:
            _write_private(stage/'iptables.v4',old)
            if parts['ipsets.txt'] or shutil.which('ipset'):
                sethash,setsize=_rescue_capture_file(['ipset','save'],stage/'ipsets.txt',max_bytes=RESCUE_IPSET_MAX,runner=runner)
            else:
                _write_private(stage/'ipsets.txt',b'')
                sethash,setsize=hashlib.sha256(b'').hexdigest(),0
            before={'schema':1,'kind':'firewall-live','created_at':int(time.time()),
                    'sha256':{'iptables.v4':hashlib.sha256(old).hexdigest(),'ipsets.txt':sethash},
                    'size':{'iptables.v4':len(old),'ipsets.txt':setsize}}
            _write_private(stage/'manifest.json',json.dumps(before,sort_keys=True).encode())
            _rescue_read_folder(stage)
            _sync_directory(stage)
            if pre.exists() or pre.is_symlink():
                raise GuardError('Identificativo pre-rescue gia esistente')
            os.rename(stage,pre)
            _sync_directory(root)
        except BaseException:
            if stage.exists():
                shutil.rmtree(stage)
            raise
        # ipset restore -exist is a merge, not a transaction. Preserve the prior
        # inventory and never flush shared sets to attempt an automatic undo.
        sets_attempted=False
        rules_attempted=False
        try:
            if parts['ipsets.txt']:
                sets_attempted=True
                _rescue_command(['ipset','restore','-exist'],parts['ipsets.txt'],runner=runner)
            _rescue_command(['iptables-restore','--test'],parts['iptables.v4'],runner=runner)
            rules_attempted=True
            _rescue_command(['iptables-restore'],parts['iptables.v4'],runner=runner)
        except (OSError,ValueError,GuardError,subprocess.TimeoutExpired,KeyboardInterrupt) as exc:
            rollback='non-necessario'
            if rules_attempted:
                try:
                    _rescue_command(['iptables-restore','--test'],old,runner=runner)
                    _rescue_command(['iptables-restore'],old,runner=runner)
                    rollback='regole-precedenti-riapplicate'
                except (OSError,ValueError,GuardError,subprocess.TimeoutExpired):
                    rollback='fallito-o-non-verificabile'
            raise GuardError('Rescue fallito; rollback IPv4: '+rollback+
                             '; IPSet: '+('possibili modifiche parziali, verifica manuale' if sets_attempted else 'non modificato')+
                             '; snapshot precedente: '+pre.name) from exc
        return {'ok':True,'restored':'firewall-live','source_saved_at':meta['created_at'],
                'manager_changes':False,'requires_persistence_review':True,
                'ipset_merge_performed':sets_attempted,'pre_rescue_snapshot':pre.name}
    finally:os.close(fd)


def rescue_action(argv):
    if argv==['save']:return rescue_save()
    if argv==['status']:
        try:
            meta,_=rescue_read()
            return {'ok':True,'available':True,'saved_at':meta['created_at'],'scope':'firewall-ipv4'}
        except (OSError,ValueError,TypeError,GuardError):
            return {'ok':True,'available':False,'scope':'firewall-ipv4'}
    if argv==['restore'] or argv==[]:return rescue_restore()
    raise GuardError('Uso: rescue [save|status|restore]')


def main(argv: list[str]) -> int:
    if os.geteuid() != 0:
        print(json.dumps({'ok':False,'error':'Solo root via console/helper autorizzato'}));return 1
    try:
        if argv and argv[0]=='rescue':
            print(json.dumps(rescue_action(argv[1:]),ensure_ascii=False));return 0
        if argv == ['preflight']:
            print(json.dumps(preflight(audit()),ensure_ascii=False));return 0
        if argv == ['snapshot']:
            _require_console()
            print(json.dumps(create_snapshot(audit()),ensure_ascii=False));return 0
        if len(argv)==2 and argv[0]=='verify':
            print(json.dumps(verify_snapshot(argv[1]),ensure_ascii=False));return 0
        if argv == ['dhcp-preflight']:
            data=sys.stdin.buffer.read(MAX_REQUEST+1)
            if len(data)>MAX_REQUEST:raise GuardError('Input oltre 8KiB')
            doc=strict_json_loads(data)
            print(json.dumps(preflight(audit(),dhcp=doc),ensure_ascii=False));return 0
        raise GuardError('Uso: preflight|snapshot|verify ID|dhcp-preflight')
    except (GuardError,ValueError,TypeError,OSError) as e:
        print(json.dumps({'ok':False,'error':str(e)},ensure_ascii=False));return 2

if __name__=='__main__':raise SystemExit(main(sys.argv[1:]))
