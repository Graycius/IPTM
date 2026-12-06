#!/usr/bin/env python3
"""IPTM 6.99.23: conservative retention of IPTM-owned completed artifacts.

CLI is root-only. Preview and run share the SAME selection function. No deletion of
live files, user-named backups, journals, locks, pending transactions or external logs.
This engine never touches iptables, resolvers, CAKE, journald or other services.
"""
from __future__ import annotations
import datetime as dt
import json
import os
from pathlib import Path
import re
import stat
import subprocess
import sys
import time

from command_transport import (capture, open_directory, durable_json, transaction_gate,
                               read_regular, strict_json_loads)

DATA = Path('/var/lib/iptables-manager')
DIAG = Path('/var/lib/iptm-diagnostics')
SOURCES = Path('/var/lib/iptm-antidpi/sources')
RECOVERY = Path('/var/lib/iptm-update-recovery')
POLICY_NAME = 'retention-policy.json'
REPORT_NAME = 'retention-last.json'
STATE_ROOT = Path('/var/lib/iptm-retention')
DEFAULTS = {'backup_days': 45, 'backup_keep': 10, 'report_days': 30,
            'report_keep': 15, 'stats_days': 30, 'max_backup_mib': 1024,
            'log_copies': 14}
BOUNDS = {'backup_days': (7, 730), 'backup_keep': (3, 100),
          'report_days': (7, 365), 'report_keep': (3, 100),
          'stats_days': (14, 365), 'max_backup_mib': (128, 65536),
          'log_copies': (3, 90)}
MIN_AGE = 24 * 3600
MAX_ITEMS = 5000
MAX_DIR_FILES = 4000
MAX_TREE_DEPTH = 12
MAX_SCAN_ENTRIES = 20000
MAX_TREE_ENTRIES_PER_CATEGORY = 50000
MAX_DELETIONS_PER_RUN = 500
TERMINAL_STATES = frozenset({'confirmed', 'rolled-back', 'restored', 'completed', 'recovered', 'committed', 'done', 'rebooted-not-persistent'})

# Explicitly owned paths/patterns only. Every unmatched path is forever excluded.
CATEGORIES = (
    ('firewall', 'data/backups', r'rules\.v[46]\.\d{8}-\d{6}(?:-[0-9a-f]{8})?|settings\.migrate-\d{8}-\d{6}-[0-9a-f]{8}\.json|live\.minimal-\d{8}[^/]*\.rules', 'file','backup'),
    ('upgrades','data/backups',r'pre-update-(?:\d+\.\d+\.\d+|old)-\d{8}-\d{6}','dir','backup'),
    ('fw_rescue','data/backups',r'fw-guard-\d{8}-\d{6}','dir','backup'),
    ('dns_import','data/backups',r'dns-import-\d{8}-\d{6}-\d+-[0-9a-f]{8}','dns_journal','backup'),
    ('dns_guard','data/backups/dns-guard',r'dnscrypt\.\d{8}-\d{6}-\d+\.toml','file','backup'),
    ('unbound','data/backups/unbound-managed',r'iptm-hardening\.[a-zA-Z0-9._-]+\.conf','file','backup'),
    ('maintenance','data/backups/maintenance',r'[a-zA-Z0-9_.-]+\.\d{8}-\d{6}\.\d+\.bak|pihole-api-before-[a-zA-Z0-9_.-]+\.json','file','backup'),
    ('lynis','data/lynis-audits',r'[0-9a-f]{16}','lynis','report'),
    ('diagnostics','diag',r'run-[0-9a-f]{20}\.json','file','report'),
    ('antidpi_jobs','sources',r'[0-9a-f]{24}\.json','file','report'),
    ('statistics','data/stats',r'day-\d{4}-\d{2}-\d{2}\.jsonl','file','stats'),
)


def safe_fd(path: Path):
    return open_directory(path)


def child_stat(fd,name):
    return os.stat(name,dir_fd=fd,follow_symlinks=False)


def optional_json(path, limit=200000, *, owner=None):
    """Absent is None; unreadable, malformed or ambiguous state is an error."""
    try:
        blob = read_regular(path, owner=owner, limit=limit)
    except FileNotFoundError:
        return None
    value = strict_json_loads(blob)
    if not isinstance(value, dict) or not value:
        raise ValueError('Documento retention non valido')
    return value


def safe_json(path, limit=200000):
    try:
        return optional_json(path, limit) or {}
    except (OSError, ValueError, TypeError):
        return {}


def identity(st):
    return (st.st_dev, st.st_ino, st.st_mode, st.st_uid, st.st_gid,
            st.st_nlink, st.st_size, st.st_mtime_ns, st.st_ctime_ns)


def bounded_names(fd, limit=MAX_SCAN_ENTRIES):
    with os.scandir(fd) as entries:
        for index, entry in enumerate(entries):
            if index >= limit:
                raise ValueError('Directory oltre limite di scansione')
            yield entry.name


def mount_id(fd):
    with open('/proc/self/fdinfo/'+str(fd), encoding='ascii') as stream:
        for line in stream:
            if line.startswith('mnt_id:'):
                return int(line.split(':', 1)[1])
    raise ValueError('Identità mount non verificabile')


def trusted_directory(path):
    """Recursive root deletion only beneath a root-controlled path chain."""
    path = Path(path)
    if not path.is_absolute() or '..' in path.parts:
        raise ValueError('Percorso non sicuro')
    flags = os.O_RDONLY | os.O_DIRECTORY | os.O_NOFOLLOW | os.O_CLOEXEC
    fd = os.open('/', flags)
    try:
        for part in path.parts[1:]:
            st = os.fstat(fd)
            if st.st_uid != 0 or (st.st_mode & 0o022 and not st.st_mode & stat.S_ISVTX):
                raise ValueError('Antenato non controllato da root')
            child = os.open(part, flags, dir_fd=fd)
            os.close(fd)
            fd = child
        st = os.fstat(fd)
        if st.st_uid != 0 or st.st_mode & 0o022:
            raise ValueError('Directory non controllata da root')
        return fd
    except BaseException:
        os.close(fd)
        raise


def state_root(data=DATA, *, create=False):
    # Web data is deliberately www-data-owned. Administrative state is not.
    root = STATE_ROOT if data == DATA else data / '.retention-state'
    if create:
        root.mkdir(mode=0o700, parents=True, exist_ok=True)
    try: fd = open_directory(root)
    except FileNotFoundError:
        if create: raise
        return root
    try:
        st = os.fstat(fd)
        if st.st_uid != 0 or st.st_mode & 0o077:
            raise ValueError('Directory stato retention non privata')
    finally: os.close(fd)
    return root


def atomic_json(path,record):
    durable_json(path,record,ensure_ascii=False)


def load_policy(data=DATA):
    root=state_root(data)
    target=root/POLICY_NAME
    # Read the old policy only for migration; validated limits below still apply.
    row=optional_json(target, owner=0)
    if row is None:
        row=optional_json(data/POLICY_NAME)
    return dict(DEFAULTS) if row is None else validate_policy(row)


def validate_policy(raw):
    if not isinstance(raw,dict) or set(raw)!=set(DEFAULTS):raise ValueError('Specificare tutti i parametri della retention')
    for key,(lo,hi) in BOUNDS.items():
        value=raw.get(key)
        if type(value) is not int or value<lo or value>hi:raise ValueError('Valore fuori intervallo: '+key)
    return dict(raw)


def active_recovery(data,rec):
    """Unknown, malformed or inaccessible journals are never treated as terminal."""
    guards=[data/'pending.json',data/'fw-pending.json',data/'dns-guard/pending.json',
            data/'backups/dns-guard/pending.json',data/'update-pending.json',
            Path('/var/lib/iptm/ipv6-control/pending.json')]
    for path in guards:
        try:
            fd=safe_fd(path.parent)
            try:child_stat(fd,path.name)
            finally:os.close(fd)
            return True
        except FileNotFoundError:
            pass
        except OSError:
            return True
    journals=(Path('/var/lib/iptm-qos-engine/active.json'),
              Path('/var/lib/iptm-qos-engine/unshaped-calibration.json'),
              Path('/var/lib/iptm-nm-editor/trial.json'),
              Path('/var/lib/iptm-network-runtime/transaction.json'),
              Path('/var/lib/iptm-fabric-runtime/fabric-trial.json'),
              Path('/var/lib/iptm-alias-trial/state.json'),
              Path('/var/lib/iptm-sqm-uplink/state.json'),
              Path('/var/lib/iptm-sqm-reconcile/state.json'),
              Path('/var/lib/iptm-pihole-bind/state.json'),
              Path('/var/lib/iptm-update-recovery/pending.json'))
    try:
        for path in journals:
            doc=optional_json(path,owner=0)
            if doc is None:continue
            values=[doc[key] for key in ('state','status') if key in doc]
            if not values or any(not isinstance(value,str) or value not in TERMINAL_STATES for value in values):return True
        try:fd=safe_fd(rec)
        except FileNotFoundError:return False
        try:
            for name in bounded_names(fd):
                if not name.endswith('.json'):continue
                doc=optional_json(rec/name,owner=0)
                if not doc or doc.get('status') not in ('committed','recovered','completed','done'):return True
        finally:os.close(fd)
    except (OSError,ValueError,TypeError):return True
    return False


def protected_names(data,diag,sources):
    # None means the protection pointer is present but unverifiable: protect category.
    result={}
    specs=(('lynis',data/'lynis-job.json','run_id',r'[0-9a-f]{16}','',''),
           ('diagnostics',diag/'state.json','id',r'[0-9a-f]{20}','run-','.json'),
           ('antidpi_jobs',sources/'latest.json','token',r'[0-9a-f]{24}','','.json'),
           ('dns_guard',data/'backups/dns-guard/pending.json','backup',r'dnscrypt\.\d{8}-\d{6}-\d+\.toml','',''))
    for category,path,key,pattern,prefix,suffix in specs:
        try:
            doc=optional_json(path)
            if doc is None:result[category]=set();continue
            value=doc.get(key)
            result[category]={prefix+value+suffix} if isinstance(value,str) and re.fullmatch(pattern,value) else None
        except (OSError,ValueError,TypeError):result[category]=None
    return result


def is_protected(protection,category,name):
    values=protection.get(category,set())
    return values is None or name in values


def check_regular_entry(fd,name,st,root_mount):
    if not stat.S_ISREG(st.st_mode) or st.st_nlink!=1:
        raise ValueError('File non regolare o hardlink nel backup')
    child=os.open(name,os.O_PATH|os.O_NOFOLLOW|os.O_CLOEXEC,dir_fd=fd)
    try:
        if identity(os.fstat(child))!=identity(st) or mount_id(child)!=root_mount:
            raise ValueError('File sostituito o mount differente')
    finally:os.close(child)


def tree_size(fd,depth=0,counter=None,root_mount=None,budget=None):
    if counter is None:counter=[0]
    if root_mount is None:root_mount=mount_id(fd)
    meta=os.fstat(fd)
    if meta.st_uid != 0 or meta.st_mode & 0o022 or mount_id(fd)!=root_mount:
        raise ValueError('Albero backup non controllato o mount differente')
    if depth>MAX_TREE_DEPTH:raise ValueError('profondità backup eccessiva')
    total=0
    for name in bounded_names(fd,MAX_DIR_FILES):
        counter[0]+=1
        if budget is not None:
            budget[0]-=1
            if budget[0]<0:raise ValueError('Budget scansione albero esaurito')
        if counter[0]>MAX_DIR_FILES:raise ValueError('troppi file nel backup')
        st=child_stat(fd,name)
        if stat.S_ISREG(st.st_mode):
            check_regular_entry(fd,name,st,root_mount)
            total+=st.st_size
        elif stat.S_ISDIR(st.st_mode):
            sub=os.open(name,os.O_RDONLY|os.O_DIRECTORY|os.O_NOFOLLOW|os.O_CLOEXEC,dir_fd=fd)
            try:
                if identity(os.fstat(sub))!=identity(st):raise ValueError('Directory sostituita')
                total+=tree_size(sub,depth+1,counter,root_mount,budget)
            finally:os.close(sub)
        else:raise ValueError('oggetto non regolare nel backup')
    return total


def delete_tree(fd,depth=0,counter=None,root_mount=None):
    if counter is None:counter=[0]
    if root_mount is None:root_mount=mount_id(fd)
    meta=os.fstat(fd)
    if meta.st_uid!=0 or meta.st_mode&0o022 or mount_id(fd)!=root_mount or depth>MAX_TREE_DEPTH:
        raise ValueError('Albero backup non sicuro durante pulizia')
    names=list(bounded_names(fd,MAX_DIR_FILES))
    for name in names:
        counter[0]+=1
        if counter[0]>MAX_DIR_FILES:raise ValueError('troppi file durante pulizia')
        st=child_stat(fd,name)
        if stat.S_ISREG(st.st_mode):
            check_regular_entry(fd,name,st,root_mount)
            os.unlink(name,dir_fd=fd)
        elif stat.S_ISDIR(st.st_mode):
            sub=os.open(name,os.O_RDONLY|os.O_DIRECTORY|os.O_NOFOLLOW|os.O_CLOEXEC,dir_fd=fd)
            try:
                if identity(os.fstat(sub))!=identity(st):raise ValueError('Directory sostituita')
                delete_tree(sub,depth+1,counter,root_mount)
                current=child_stat(fd,name)
                if (current.st_dev,current.st_ino)!=(st.st_dev,st.st_ino):raise ValueError('Directory sostituita')
                os.rmdir(name,dir_fd=fd)
            finally:os.close(sub)
        else:raise ValueError('oggetto non regolare durante pulizia')


def directory_marker(fd,name,kind):
    if kind=='dns_journal':
        # Only completed/recovered imports are eligible. Unknown state is protected.
        sub=os.open(name,os.O_RDONLY|os.O_DIRECTORY|os.O_NOFOLLOW,dir_fd=fd)
        try:
            try:
                f=os.open('restore-journal.json',os.O_RDONLY|os.O_NOFOLLOW|os.O_NONBLOCK,dir_fd=sub)
                with os.fdopen(f,'rb') as stream:
                    st=os.fstat(stream.fileno())
                    if not stat.S_ISREG(st.st_mode) or st.st_uid!=0 or st.st_nlink!=1 or st.st_mode&0o077 or st.st_size>131072:return False
                    blob=stream.read(131073)
                    if len(blob)>131072:return False
                state=strict_json_loads(blob).get('state')
                return state in ('completed','recovered')
            except (OSError,ValueError,TypeError,AttributeError):return False
        finally:os.close(sub)
    if kind=='lynis':
        sub=os.open(name,os.O_RDONLY|os.O_DIRECTORY|os.O_NOFOLLOW,dir_fd=fd)
        try:
            for name in ('report.dat','stdout.log'):
                try:
                    if stat.S_ISREG(child_stat(sub,name).st_mode):return True
                except FileNotFoundError:pass
            return False
        finally:os.close(sub)
    return True


def candidate_inventory(data=DATA,diag=DIAG,sources=SOURCES,rec=RECOVERY,now=None,policy=None):
    now=time.time() if now is None else now
    policy=load_policy(data) if policy is None else validate_policy(policy)
    roots={'data':data,'diag':diag,'sources':sources}
    protection=protected_names(data,diag,sources)
    pending=active_recovery(data,rec)
    notices=[]; all_rows=[]; candidates=[];total_bytes=0
    for category,rel,pattern,kind,group in CATEGORIES:
        base,*parts=rel.split('/')
        folder=roots[base].joinpath(*parts)
        try:fd=trusted_directory(folder)
        except (OSError,ValueError):
            notices.append(category+': directory assente/non sicura');continue
        rows=[];matches=0;tree_budget=[MAX_TREE_ENTRIES_PER_CATEGORY]
        try:
            # Enumerate once. Non-matching names are NEVER considered.
            for name in bounded_names(fd):
                if tree_budget[0]<0:
                    raise ValueError('Budget scansione albero esaurito')
                if not re.fullmatch(pattern,name):continue
                matches+=1
                if matches>MAX_ITEMS:
                    notices.append(category+': catalogo oltre limite; nessuna pulizia');rows=[];break
                try:
                    st=child_stat(fd,name)
                    if kind=='file':
                        if not stat.S_ISREG(st.st_mode) or st.st_nlink!=1:continue
                        check_regular_entry(fd,name,st,mount_id(fd))
                        size=st.st_size
                    else:
                        if not stat.S_ISDIR(st.st_mode) or not directory_marker(fd,name,kind):continue
                        sub=os.open(name,os.O_RDONLY|os.O_DIRECTORY|os.O_NOFOLLOW,dir_fd=fd)
                        try:
                            if identity(os.fstat(sub))!=identity(st):raise ValueError('Directory sostituita')
                            size=tree_size(sub,root_mount=mount_id(fd),budget=tree_budget)
                        finally:os.close(sub)
                    if st.st_mtime>now+60:continue
                    rows.append({'category':category,'kind':kind,'group':group,'path':str(folder/name),
                                 'name':name,'mtime':st.st_mtime,'identity':identity(st),'size':size,
                                 'parent_identity':(os.fstat(fd).st_dev,os.fstat(fd).st_ino),
                                 'protected':is_protected(protection,category,name)})
                except (OSError,ValueError):
                    if len(notices)<200:notices.append(category+': elemento non regolare escluso')
            if tree_budget[0]<0:raise ValueError('Budget scansione albero esaurito')
            rows.sort(key=lambda row:(-row['mtime'],row['name']))
        except (OSError,ValueError):
            notices.append(category+': scansione incompleta; nessuna pulizia');rows=[]
        finally:os.close(fd)
        total_bytes+=sum(x['size'] for x in rows if group=='backup')
        all_rows+=rows
        if group=='stats':
            # Last 14 days are required by graphs, and current day is never touched.
            keep=14;days=policy['stats_days']
        elif group=='backup':keep=policy['backup_keep'];days=policy['backup_days']
        else:keep=policy['report_keep'];days=policy['report_days']
        for i,row in enumerate(rows):
            row['rank']=i
            if row['protected'] or i<keep or now-row['mtime']<max(days*86400,MIN_AGE):continue
            if group=='backup' and pending:continue
            candidates.append(row)
    if pending:notices.append('Transazione di recupero/aggiornamento pendente: eliminazione backup disattivata')
    # An overall backup budget may expire older non-critical backups earlier, but
    # never during the last day and never the newest N of any category.
    if not pending:
        cap=policy['max_backup_mib']*1048576
        selected={row['path'] for row in candidates}
        remaining=total_bytes-sum(row['size'] for row in candidates if row['group']=='backup')
        if remaining>cap:
            sorted_rows=sorted((r for r in all_rows if r['group']=='backup'),key=lambda r:(r['mtime'],r['path']))
            for row in sorted_rows:
                if remaining<=cap:break
                if row['path'] in selected or row['rank']<policy['backup_keep'] or row['protected'] or now-row['mtime']<MIN_AGE:continue
                candidates.append(row);selected.add(row['path']);remaining-=row['size']
    candidates.sort(key=lambda x:(x['mtime'],x['category'],x['name']))
    return {'candidates':candidates,'all':all_rows,'warnings':list(dict.fromkeys(notices)),
            'backup_bytes':sum(x['size'] for x in all_rows if x['group']=='backup'),
            'pending_recovery':pending,'policy':policy}


def prune_one(row):
    path=Path(row['path']);fd=trusted_directory(path.parent)
    try:
        parent=os.fstat(fd)
        st=child_stat(fd,path.name)
        if (parent.st_dev,parent.st_ino)!=row['parent_identity'] or identity(st)!=row['identity']:
            return 'changed'
        if row['kind']=='file':
            if not stat.S_ISREG(st.st_mode) or st.st_nlink!=1:return 'changed'
            check_regular_entry(fd,path.name,st,mount_id(fd))
            os.unlink(path.name,dir_fd=fd)
        else:
            if not stat.S_ISDIR(st.st_mode) or not directory_marker(fd,path.name,row['kind']):return 'changed'
            sub=os.open(path.name,os.O_RDONLY|os.O_DIRECTORY|os.O_NOFOLLOW|os.O_CLOEXEC,dir_fd=fd)
            try:
                if identity(os.fstat(sub))!=identity(st):return 'changed'
                root_mount=mount_id(fd)
                tree_size(sub,root_mount=root_mount)
                if identity(child_stat(fd,path.name))!=identity(st):return 'changed'
                delete_tree(sub,root_mount=root_mount)
                current=child_stat(fd,path.name)
                if (current.st_dev,current.st_ino)!=(st.st_dev,st.st_ino):return 'changed'
                os.rmdir(path.name,dir_fd=fd)
            finally:os.close(sub)
        os.fsync(fd)
        return 'deleted'
    finally:os.close(fd)


def logrotate_config(policy,data=DATA):
    # Only IPTM-owned logs, not system journals nor logs of other applications.
    # copytruncate prevents a stale PHP file descriptor; retention engine only
    # installs this file on the explicit admin's own system.
    a=str(data/'audit.log');b=str(data/'sqm-decisions.log')
    return (f'{a} {b} {{\n  daily\n  maxsize 2M\n  rotate {policy["log_copies"]}\n'
            '  compress\n  delaycompress\n  missingok\n  notifempty\n  copytruncate\n  dateext\n'
            '  dateformat -%Y%m%d-%H%M%S\n  create 0600 root root\n}\n')


def check_logrotate_config(path,data=DATA):
    try:blob=read_regular(path,owner=0,limit=16384)
    except FileNotFoundError:return
    for copies in range(BOUNDS['log_copies'][0],BOUNDS['log_copies'][1]+1):
        if blob==logrotate_config(dict(DEFAULTS,log_copies=copies),data).encode('utf-8'):
            return
    raise ValueError('Configurazione logrotate preesistente non riconosciuta')


def atomic_system_file(path,content):
    from command_transport import durable_replace
    durable_replace(path,content.encode("utf-8"),mode=0o644)


def install(release=None,data=DATA):
    if os.geteuid()!=0:raise ValueError('Solo root')
    release=release or str(Path(__file__).resolve())
    if not re.fullmatch(r'/usr/local/lib/iptables-manager/web/releases/\d+(?:\.\d+){2}/extensions/retention_manager\.py',release):
        raise ValueError('percorso release non autorizzato')
    policy=load_policy(data)
    # Do not take ownership of pre-existing units not created by IPTM.
    unit=Path('/etc/systemd/system/iptm-retention.service')
    timer=Path('/etc/systemd/system/iptm-retention.timer')
    for p in (unit,timer):
        try:blob=read_regular(p,owner=0,limit=16384)
        except FileNotFoundError:continue
        if not any(line.startswith(b'Description=IPTM managed retention - ') for line in blob.splitlines()):
            raise ValueError('unità systemd esistente non riconosciuta: '+str(p))
    has_logrotate=Path('/usr/sbin/logrotate').is_file() or Path('/usr/bin/logrotate').is_file()
    if has_logrotate:check_logrotate_config(Path('/etc/logrotate.d/iptm'),data)
    atomic_system_file(unit,('[Unit]\nDescription=IPTM managed retention - backups and logs\n'
       'After=local-fs.target\n[Service]\nType=oneshot\nUser=root\n'
       f'ExecStart=/usr/bin/python3 -B {release} run\n'
       'Nice=10\nIOSchedulingClass=best-effort\nIOSchedulingPriority=7\n'
       'NoNewPrivileges=true\nPrivateTmp=true\n'))
    atomic_system_file(timer,('[Unit]\nDescription=IPTM managed retention - daily\n'
       '[Timer]\nOnCalendar=daily\nPersistent=true\nRandomizedDelaySec=15min\nUnit=iptm-retention.service\n'
       '[Install]\nWantedBy=timers.target\n'))
    if has_logrotate:
        atomic_system_file(Path('/etc/logrotate.d/iptm'),logrotate_config(policy,data))
    r=capture(['/usr/bin/systemctl', 'daemon-reload'], timeout=15, text=False, stdout_limit=1048576, stderr_limit=262144)
    if r.returncode:raise ValueError('systemd daemon-reload fallito')
    r=capture(['/usr/bin/systemctl', 'enable', '--now', 'iptm-retention.timer'], timeout=20, text=False, stdout_limit=1048576, stderr_limit=262144)
    if r.returncode:raise ValueError('timer systemd non avviabile')
    return {'ok':True,'timer':'iptm-retention.timer','logrotate_present':bool(Path('/usr/sbin/logrotate').exists() or Path('/usr/bin/logrotate').exists())}


def status(data=DATA):
    row=safe_json(state_root(data)/REPORT_NAME)
    return {'ok':True,'policy':load_policy(data),'last_run':row if isinstance(row,dict) else {},
            'scope':'Solo archivi IPTM. Journald/Pi-hole/Suricata/CrowdSec esclusi.'}


def preview(data=DATA,diag=DIAG,sources=SOURCES,rec=RECOVERY,now=None):
    inv=candidate_inventory(data,diag,sources,rec,now)
    counts={}
    for r in inv['candidates']:
        group=counts.setdefault(r['category'],{'items':0,'bytes':0})
        group['items']+=1;group['bytes']+=r['size']
    return {'ok':True,'dry_run':True,'total':len(inv['candidates']),
            'reclaim_bytes':sum(r['size'] for r in inv['candidates']),
            'backup_bytes':inv['backup_bytes'],'groups':counts,'warnings':inv['warnings'],
            'max_deletions_per_run':MAX_DELETIONS_PER_RUN,
            'policy':inv['policy'],'pending_recovery':inv['pending_recovery'],
            'note':'Anteprima: nessun file cancellato, nessun servizio modificato'}


def run(data=DATA,diag=DIAG,sources=SOURCES,rec=RECOVERY,now=None,rotate_logs=True):
    data.mkdir(parents=True,exist_ok=True)
    if data.is_symlink():raise ValueError('Directory IPTM non sicura')
    root=state_root(data,create=True)
    try:
        with transaction_gate(domain=root/'retention.lock'):
            return _run_locked(data,diag,sources,rec,now,rotate_logs,root)
    except BlockingIOError:
        return {'ok':False,'reason':'rotation-or-software-transaction-busy'}


def _run_locked(data,diag,sources,rec,now,rotate_logs,root):
    if not (root/POLICY_NAME).exists() and not (root/POLICY_NAME).is_symlink():
        atomic_json(root/POLICY_NAME,load_policy(data))
    inventory=candidate_inventory(data,diag,sources,rec,now)
    deleted=0;reclaimed=0;errors=[]
    for row in inventory['candidates'][:MAX_DELETIONS_PER_RUN]:
        try:
            # Recheck live protection before EVERY deletion, not just at scan time.
            if row['group']=='backup' and active_recovery(data,rec):
                continue
            current=protected_names(data,diag,sources)
            if is_protected(current,row['category'],row['name']):
                continue
            outcome=prune_one(row)
            if outcome=='deleted':deleted+=1;reclaimed+=row['size']
        except (OSError,ValueError) as exc:
            errors.append(row['category']+': '+type(exc).__name__)
    if len(inventory['candidates'])>MAX_DELETIONS_PER_RUN:
        inventory['warnings'].insert(0,'Limite cancellazioni per esecuzione raggiunto; elementi residui conservati')
    logs='not-available'
    if rotate_logs and data==DATA:
        exe='/usr/sbin/logrotate' if Path('/usr/sbin/logrotate').exists() else '/usr/bin/logrotate'
        cfg=Path('/etc/logrotate.d/iptm')
        if Path(exe).is_file() and cfg.is_file():
            try:
                state_dir=Path('/var/lib/iptm-retention')
                if state_dir.is_symlink():raise ValueError('logrotate state directory symlink')
                state_dir.mkdir(mode=0o700,parents=True,exist_ok=True)
                if state_dir.stat().st_uid!=0 or state_dir.stat().st_mode&0o077:
                    raise ValueError('logrotate state directory insecure')
                check_logrotate_config(cfg,data)
                r=capture([exe, '-s', '/var/lib/iptm-retention/logrotate.state', str(cfg)], timeout=20, text=False, stdout_limit=1048576, stderr_limit=262144)
                logs='ok' if r.returncode==0 else 'error'
            except (OSError,subprocess.TimeoutExpired,ValueError):logs='error'
        if logs=='error':errors.append('logrotate: errore; controllare il journal timer')
    out={'ok':not errors,'time':dt.datetime.now(dt.timezone.utc).isoformat(),
         'deleted':deleted,'reclaimed_bytes':reclaimed,'errors':errors[:30],
         'warnings':inventory['warnings'][:30],'logs':logs,
         'note':'Solo backup e report IPTM completati; stato live invariato'}
    atomic_json(root/REPORT_NAME,out)
    return out


def main():
    if os.geteuid()!=0:raise ValueError('Gestore retention riservato a root')
    if len(sys.argv)!=2:raise ValueError('Comando invalido')
    op=sys.argv[1]
    if op=='status':return status()
    if op=='preview':return preview()
    if op=='run':return run()
    if op=='install':return install()
    if op=='configure':
        raw=sys.stdin.buffer.read(4097)
        if len(raw)>4096:raise ValueError('Configurazione troppo grande')
        values=validate_policy(strict_json_loads(raw))
        root=state_root(create=True)
        with transaction_gate(domain=root/'retention.lock'):
            cfg=Path('/etc/logrotate.d/iptm')
            has_cfg=cfg.exists() or cfg.is_symlink()
            if has_cfg:check_logrotate_config(cfg)
            atomic_json(root/POLICY_NAME,values)
            if has_cfg:atomic_system_file(cfg,logrotate_config(values))
        return {'ok':True,'policy':values}
    if op=='trigger':
        p=capture(['/usr/bin/systemctl', 'start', '--no-block', 'iptm-retention.service'], timeout=8, text=False, stdout_limit=1048576, stderr_limit=262144)
        return {'ok':p.returncode==0,'queued':p.returncode==0}
    raise ValueError('Operazione retention non autorizzata')

if __name__=='__main__':
    try:
        print(json.dumps(main(),ensure_ascii=False))
    except (OSError,ValueError,TypeError) as e:
        print(json.dumps({'ok':False,'error':str(e)[:240]},ensure_ascii=False));sys.exit(1)
