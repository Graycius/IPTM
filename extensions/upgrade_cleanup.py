#!/usr/bin/env python3
"""Post-commit retirement of verified, unused IPTM artifacts.

The updater invokes this only *after* the durable upgrade recovery journal has
been committed. It deliberately never changes live iptables/nftables, tc/IFB,
interfaces, DNS, service files for active/ enabled services, or user backups.
All removed unit bytes are archived in a root-only snapshot first.
"""
from __future__ import annotations
from command_transport import capture, read_private_json, durable_replace, durable_unlink, domain_lock
import hashlib, json, os, pathlib, re, shlex, stat, subprocess, sys, time
from observation_units import OBSERVATION_UNIT_NAMES, HELPER_JOB_NAMES

STATE=pathlib.Path('/var/lib/iptm-update-cleanup')
PENDING=pathlib.Path('/var/lib/iptm-update-recovery/pending.json')
UNIT_DIR=pathlib.Path('/etc/systemd/system')
EXTERNAL_UNIT_DIRS=tuple(pathlib.Path(x) for x in ('/run/systemd/system','/run/systemd/transient','/run/systemd/generator','/run/systemd/generator.early','/run/systemd/generator.late','/usr/lib/systemd/system','/lib/systemd/system'))
LEGACY_CONFIG=pathlib.Path('/etc/iptables-manager.conf')
# Identical stable signatures from the retired official QoS components; never
# match arbitrary names or locally customized units by guesswork.
RETIRED_UNITS={
 'qos.service':('Description=QoS Adattivo CAKE su bond0','/sbin/tc qdisc replace dev bond0 root cake'),
 'iot-warden.service':('Description=IoT Warden','ExecStart=/root/iot_warden.sh'),
 'iot_warden.service':('Description=IoT Warden','ExecStart=/root/iot_warden.sh'),
 'iptm-iot-warden.service':('Description=IPTM IoT Warden','ExecStart=/root/iot_warden.sh'),
 # HTTP caching proxy retired in 5.30.12 — residual units only.
 'iptm-cache-proxy.service':('Description=IPTM isolated LAN HTTP caching proxy','iptm-cache-proxy'),
 'iptm-cache-redirect.service':('Description=IPTM HTTP cache redirect reconciliation','iptm-cache'),
 'iptm-cache-redirect.timer':('# IPTM HTTP redirect timer','iptm-cache'),
}
# Current production services are *not* legacy. They remain functional and
# are intentionally not eligible for automatic retirement, even if disabled.
CURRENT_UNITS=frozenset('iptm-alias-boot-recover.service iptm-antidpi-persist.service iptm-dhcp-secondary.service\niptm-dns-boot-recover.service iptm-fabric-boot-recover.service iptm-guard.service\niptm-ipset.service iptm-ipv6-recovery.service iptm-network-runtime.service\niptm-network-wan-health.service iptm-network-wan-health.timer\niptm-pihole-bind-boot.service iptm-qos-adaptive.service iptm-qos-adaptive.timer\niptm-qos-auto-calibration.service iptm-qos-auto-calibration.timer\niptm-qos-policy-restore.service iptm-qos-watchdog.service\niptm-retention.service iptm-retention.timer iptm-notification.service iptm-notification.timer iptm-sqm-calibrate.service\niptm-sqm-calibrate.timer iptm-sqm.service iptm-sqm-reconcile-recover.service\niptm-sqm-uplink-recover.service iptm-traffic-proxy.service\niptm-update-recover.service iptm-wanfo.service iptm-wanfo.timer'.split()) | OBSERVATION_UNIT_NAMES
# Persistent helper entrypoints inherited from the earlier installer. They
# are not duplicates of the aggregate/counter or rollback watchdog workers.
HELPER_UNIT_ROLES={
 'iptm-devices':'Rilevamento dispositivi e notifica nuovi MAC (devices-scan)',
 'iptm-fqdn':'Aggiornamento IPSet associati a nomi DNS (fqdn-update)',
 'iptm-lists':'Aggiornamento e pubblicazione atomica liste IPSet (lists-update)',
 'iptm-watch':'Controlli di salute, notifiche e alert regole (watch)',
}
CURRENT_UNITS |= HELPER_JOB_NAMES
# Function labels describe the shipped implementation, not live service health.
UNIT_ROLES={
 'iptm-aggregate':'Statistiche aggregate di rete', 'iptm-rule-counter':'Storico contatori per regola',
 'iptm-antidpi-persist':'Persistenza protezioni anti-DPI', 'iptm-dns-boot-recover':'Ripristino DNS al boot',
 'iptm-flow-interop':'Ricevitore IPFIX/NetFlow interoperabile (UDP locale 4740)',
 'iptm-ipfix':'Ricevitore IPFIX IPTM (UDP locale 4739)', 'iptm-ipfix-export':'Esportazione chiusure conntrack verso IPFIX IPTM',
 'iptm-guard':'Ripristino e protezione firewall', 'iptm-ipset':'Ripristino IPSet',
 'iptm-notification':'Consegna notifiche', 'iptm-observer-recovery':'Recupero osservatori opt-in',
 'iptm-portable-backup':'Backup portabile cifrato opt-in', 'iptm-qos-adaptive':'Controllo QoS adattivo',
 'iptm-qos-auto-calibration':'Calibrazione QoS', 'iptm-qos-policy-restore':'Ripristino policy QoS',
 'iptm-qos-watchdog':'Watchdog indipendente rollback QoS', 'iptm-retention':'Retention dati e log',
 'iptm-update-recover':'Recupero aggiornamenti interrotti', 'iptm-wanfo':'Failover WAN legacy: preservato fino a transizione verificata al runtime Multi-NIC',
 **HELPER_UNIT_ROLES,
}

def unit_role(name):
    stem,suffix=name.rsplit('.',1)
    role=UNIT_ROLES.get(stem,'Componente IPTM supportato')
    return ('Pianificazione: ' if suffix=='timer' else '')+role

ORPHAN_RX=re.compile(r'^iptm-[a-z0-9][a-z0-9-]{0,70}\.(?:service|timer)$')

def obsolete_iptm_units():
    """Inventory unknown IPTM names only; never authorize their retirement."""
    # Inventory all unknown names, including custom files and symlinks. No
    # heuristic classification can ever promote an unknown name to retirement.
    if UNIT_DIR.is_symlink() or not UNIT_DIR.is_dir():return set()
    return {path.name for path in UNIT_DIR.iterdir()
            if ORPHAN_RX.fullmatch(path.name) and path.name not in CURRENT_UNITS
            and path.name not in RETIRED_UNITS}


# Backup filename candidates are only old, automatically generated copies of
# executable software; settings, rules, credentials and named snapshots are out of scope.
OLD_SOFTWARE_BACKUP_DIRS={
 pathlib.Path('/usr/local/sbin'):('iptm-helper.bak-',),
 pathlib.Path('/usr/local/lib/iptables-manager'):('iptm-maintenance.py.bak-','iptm-traffic-av.py.bak-',
     'iptm-security.py.bak-','iptm-iot-warden.py.bak-','iptm-dns-bundle.py.bak-',
     'iptm-crowdsec-audit.py.bak-'),
}
BACKUP_NAME_RX=re.compile(r'^[0-9]{8}-[0-9]{6}$')
class CleanupError(Exception):pass

def secure_directory(path, create=False):
    if path.is_symlink():raise CleanupError('Percorso simbolico: '+str(path))
    if create:path.mkdir(mode=0o700,parents=True,exist_ok=True)
    if not path.is_dir():raise CleanupError('Directory assente: '+str(path))
    st=path.stat()
    if st.st_uid!=0 or st.st_mode & 0o022:raise CleanupError('Directory non protetta: '+str(path))

def secure_file(path):
    if path.is_symlink() or not path.is_file():return False
    st=path.stat()
    return st.st_uid==0 and st.st_nlink==1 and not(st.st_mode & 0o022) and stat.S_ISREG(st.st_mode)

def call(*args):
    try:return capture(args,timeout=8,stdout_limit=1048576,stderr_limit=262144)
    except (OSError, subprocess.TimeoutExpired) as exc:raise CleanupError('Stato servizi non verificabile') from exc

def pending_network():
    if PENDING.exists() or PENDING.is_symlink():return 'aggiornamento non confermato'
    data='/var/lib/iptables-manager'
    config=pathlib.Path('/etc/iptables-manager.web.json')
    if config.exists() or config.is_symlink():
        try:
            from command_transport import read_regular,strict_json_loads
            data=strict_json_loads(read_regular(config,owner=0,limit=65536)).get('DATA_DIR',data)
            if not isinstance(data,str) or not re.fullmatch(r'/[A-Za-z0-9._/-]{1,200}',data) or '..' in pathlib.Path(data).parts:raise ValueError('DATA_DIR')
        except (OSError,ValueError,TypeError,AttributeError):return 'configurazione web non verificabile'
    for raw in sorted({data+'/pending.json',data+'/backups/dns-guard/pending.json','/var/lib/iptables-manager/pending.json','/var/lib/iptm/ipv6-control/pending.json','/var/lib/iptables-manager/backups/dns-guard/pending.json'}):
        marker=pathlib.Path(raw)
        if marker.exists() or marker.is_symlink():return 'transazione pendente: '+raw
    for raw in ('/var/lib/iptm-qos-engine/active.json','/var/lib/iptm-nm-editor/trial.json',
                '/var/lib/iptm-network-runtime/transaction.json','/var/lib/iptm-fabric-runtime/fabric-trial.json',
                '/var/lib/iptm-sqm-uplink/state.json','/var/lib/iptm-sqm-reconcile/state.json'):
        path=pathlib.Path(raw)
        if not path.exists() and not path.is_symlink():continue
        if not secure_file(path) or path.stat().st_mode & 0o077:return 'journal non verificabile: '+raw
        try:data=read_private_json(path)
        except (OSError, ValueError, UnicodeError):return 'journal incompleto: '+raw
        if not isinstance(data,dict):return 'journal non valido: '+raw
        if data.get('state') in ('pending','applying','rolling-back','rollback-failed','rollback-incomplete','reconciling','recovery_required') or data.get('status') in ('pending','applying','rolling-back','rollback-failed','rollback-incomplete','reconciling','recovery_required'):
            return 'transazione rete attiva: '+raw
    return None

def externally_referenced_unit(name, permitted_refs=frozenset()):
    # A disabled service may still be launched by another active timer/unit.
    # A custom reference means the unit is not proven redundant.
    try:
        # Search other systemd load paths on the host as well as /etc. Avoid
        # scanning host paths in isolated test fixtures.
        roots=(UNIT_DIR,*EXTERNAL_UNIT_DIRS) if UNIT_DIR==pathlib.Path('/etc/systemd/system') else (UNIT_DIR,)
        seen=set();count=0
        for root in roots:
            if not root.exists():continue
            canonical=root.resolve()
            if canonical in seen:continue
            seen.add(canonical)
            for link in root.rglob('*'):
                count+=1
                if count>30000:return True
                if link.name==name and (link.is_symlink() or link!=UNIT_DIR/name):return True
                if link.is_symlink():
                    if pathlib.Path(os.readlink(link)).name==name:return True
                    continue
                if link.name==name+'.d' and link.is_dir():return True
                if not link.is_file() or link==UNIT_DIR/name or (link.parent==UNIT_DIR and link.name in permitted_refs):continue
                if link.suffix not in ('.service','.timer','.socket','.path','.target','.conf'):continue
                if link.stat().st_size>1048576:return True
                if name.encode() in link.read_bytes():return True
        if name.endswith('.service'):
            timer=name[:-8]+'.timer'
            if (UNIT_DIR/timer).exists() or (UNIT_DIR/timer).is_symlink():
                active=call('systemctl','is-active',timer).stdout.strip()
                enabled=call('systemctl','is-enabled',timer).stdout.strip()
                if active not in ('inactive','failed') or enabled not in ('disabled','masked','not-found'):
                    return True
    except (OSError, PermissionError, CleanupError):return True
    return False

def legacy_signature(name,content):
    """Only a single known legacy action, not incidental strings/comments."""
    try:text=content.decode('utf-8','strict')
    except UnicodeError:return False
    lines=[line.strip() for line in text.splitlines() if line.strip()]
    if any(line.endswith('\\') for line in lines):return False
    directives=[line for line in lines if not line.startswith(('#',';','['))]
    keys=[line.partition('=')[0] for line in directives]
    if len(set(keys))!=len(keys):return False
    if any(key.startswith('Exec') and key!='ExecStart' for key in keys):return False
    if any(key in keys for key in ('Environment','EnvironmentFile','RootDirectory','RootImage','OnFailure','OnSuccess','Also','Alias')):return False
    desc=[line for line in directives if line.startswith('Description=')]
    starts=[line for line in directives if line.startswith('ExecStart=')]
    if name=='qos.service':
        return desc==['Description=QoS Adattivo CAKE su bond0'] and len(starts)==1 and bool(re.fullmatch(r'ExecStart=/sbin/tc qdisc replace dev bond0 root cake(?: [A-Za-z0-9._/-]+)*',starts[0]))
    if name in ('iot-warden.service','iot_warden.service','iptm-iot-warden.service'):
        return desc==[RETIRED_UNITS[name][0]] and starts==['ExecStart=/root/iot_warden.sh']
    # The cache proxy was retired before the native distribution. Its original
    # templates are not shipped; a comment/description alone is not proof.
    return False

def inspect_unit(name,markers,permitted_refs=frozenset()):
    path=UNIT_DIR/name
    if not path.exists() and not path.is_symlink():return None
    record={'unit':name,'action':'preserve','reason':'file personalizzato o non verificato'}
    if not secure_file(path):return record
    content=path.read_bytes()
    if len(content)>16384 or not all(x.encode() in content for x in markers):return record
    if not legacy_signature(name,content):
        record['reason']='modello storico non riconosciuto integralmente';return record
    if externally_referenced_unit(name,permitted_refs):
        record['reason']='riferimento systemd esterno non migrato';return record
    if any(term in content for term in (b'ExecStartPre=',b'ExecStartPost=',b'ExecStopPost=',
                                       b'ExecReload=',b'EnvironmentFile=',b'BindsTo=')):
        record['reason']='direttive aggiuntive non riconosciute';return record
    try:
        active=call('systemctl','is-active',name).stdout.strip()
        enabled=call('systemctl','is-enabled',name).stdout.strip()
    except CleanupError:
        record['reason']='impossibile verificare systemd';return record
    # A zero-returning one-shot can show inactive while it has a queued job:
    # use systemctl show too; uncertainty always means preserve.
    try:props=call('systemctl','show',name,'--property=LoadState,FragmentPath,DropInPaths,ActiveState,SubState,Job,UnitFileState,RequiredBy,WantedBy,BoundBy,TriggeredBy,NeedDaemonReload','--no-pager')
    except CleanupError:
        record['reason']='proprietà systemd non verificabili';return record
    values=dict(x.split('=',1) for x in props.stdout.splitlines() if '=' in x)
    if (props.returncode or active not in ('inactive','failed') or
        enabled!='disabled' or values.get('UnitFileState')!='disabled' or
        values.get('LoadState')!='loaded' or values.get('FragmentPath')!=str(path) or
        values.get('DropInPaths')!= '' or values.get('NeedDaemonReload')!='no' or
        values.get('SubState') not in ('dead','failed') or
        any(values.get(k) is None or any(ref not in permitted_refs for ref in values[k].split()) for k in ('RequiredBy','WantedBy','BoundBy','TriggeredBy')) or
        values.get('ActiveState') not in ('inactive','failed') or
        values.get('Job') not in ('','0')):
        record['reason']='servizio attivo, pianificato o non classificabile ('+active+'/'+enabled+')'
        return record
    # A timer must not be retired while its paired service is active.
    if name.endswith('.timer'):
        service=name[:-6]+'.service'
        state=call('systemctl','is-active',service).stdout.strip()
        if state not in ('inactive','failed','unknown'):
            record['reason']='servizio associato operativo: '+service;return record
    record.update(action='retire',reason='firma IPTM verificata; unità inattiva, disabilitata e senza job',
                  sha256=hashlib.sha256(content).hexdigest(),mode=path.stat().st_mode & 0o777, gid=path.stat().st_gid)
    return record

def backup_candidates(now=None):
    now=time.time() if now is None else now
    results=[]
    for folder,prefixes in OLD_SOFTWARE_BACKUP_DIRS.items():
        if not folder.is_dir() or folder.is_symlink():continue
        try:secure_directory(folder)
        except CleanupError:continue
        for prefix in prefixes:
            files=[]
            for file in folder.glob(prefix+'*'):
                if not BACKUP_NAME_RX.fullmatch(file.name[len(prefix):]) or not secure_file(file):continue
                files.append(file)
            files.sort(key=lambda item:(item.stat().st_mtime,item.name),reverse=True)
            for file in files[3:]:
                if now-file.stat().st_mtime < 30*86400 or file.stat().st_size > 16*1024*1024:continue
                results.append({'file':str(file),'sha256':hashlib.sha256(file.read_bytes()).hexdigest(),
                                'mode':file.stat().st_mode & 0o777,'gid':file.stat().st_gid,'size':file.stat().st_size})
    if results:
        from native_update import scan_reference_sources,release_locations,UpdateError
        tokens={item['file']:os.fsencode(pathlib.Path(item['file']).name) for item in results}
        referenced=set()
        def inspect(content,source):
            for name,token in tokens.items():
                if str(source)!=name and token in content:referenced.add(name)
        try:scan_reference_sources(release_locations(),inspect)
        except (OSError,ValueError,UpdateError):return []
        results=[item for item in results if item['file'] not in referenced]
    return sorted(results,key=lambda x:x["file"])

def disabled_iot_post_script():
    """Convert only a script that the helper ALREADY refuses to execute.

    Never interpret shell configuration and never rename/delete an IoT script.
    A customized or ambiguous assignment is preserved, not normalized.
    """
    path=LEGACY_CONFIG
    if not secure_file(path) or path.stat().st_size>65536:return None
    try:secure_directory(path.parent)
    except CleanupError:return None
    try:
        content=path.read_bytes()
        text=content.decode('utf-8')
        matches=list(re.finditer(r'(?m)^[ \t]*POST_SCRIPT[ \t]*=[ \t]*(.*)$',text))
        if len(matches)!=1:return None
        tokens=shlex.split(matches[0].group(1),posix=True)
        if len(tokens)!=1:return None
        value=tokens[0]
        if not re.fullmatch(r'(?:/[A-Za-z0-9_.-]+)*/iot_warden\.sh',value):return None
        output=text[:matches[0].start()]+ 'POST_SCRIPT=""'+text[matches[0].end():]
        return {'path':str(path),'sha256':hashlib.sha256(content).hexdigest(),
                'mode':path.stat().st_mode & 0o777,'gid':path.stat().st_gid,'replacement':output.encode()}
    except (UnicodeError, OSError, ValueError):return None

def plan():
    blocker=pending_network()
    entries=[]
    candidates=dict(RETIRED_UNITS)
    # Unknown units are inventory only; a name or description is not proof of ownership.
    unidentified=obsolete_iptm_units()
    # A retired timer may be the sole remaining reference to a retired service:
    # only ignore that reference after the timer itself passed independent checks.
    prelim={name:inspect_unit(name,markers) for name,markers in candidates.items()}
    linked={name for name,record in prelim.items() if name.endswith('.timer')
            and record is not None and record.get('action')=='retire'}
    for name,markers in sorted(candidates.items()):
        entry=prelim[name]
        if entry is not None and entry.get('action')!='retire' and name.endswith('.service'):
            # Allow only the already verified disabled companion timer, not arbitrary references.
            paired=name[:-8]+'.timer'
            if paired in linked:
                entry=inspect_unit(name,markers,frozenset([paired]))
        if entry is not None:entries.append(entry)
    for name in sorted(CURRENT_UNITS):
        path=UNIT_DIR/name
        if path.exists() or path.is_symlink():
            entries.append({'unit':name,'action':'current','reason':('Failover WAN legacy: conservato fino a transizione verificata' if name in ('iptm-wanfo.service','iptm-wanfo.timer') else 'Unità IPTM supportata: esclusa dalla bonifica') if secure_file(path) else 'Nome supportato: file non verificato, conservato','role':unit_role(name)})
    for name in sorted(unidentified):
        entries.append({"unit":name,"action":"preserve","reason":"unità IPTM non catalogata: verifica manuale necessaria"})
    if blocker:
        for entry in entries:
            if entry['action']=='retire':entry.update(action='preserve',reason=blocker)
    backups=[] if blocker else backup_candidates()
    conversion=None if blocker else disabled_iot_post_script()
    # A digest is sufficient for planning; do not leak the replacement config in scan output.
    conversions=[{k:v for k,v in conversion.items() if k!='replacement'}] if conversion else []
    summary={'entries':entries,'old_software_backups':backups,
             'configuration_conversions':conversions,'blocked':blocker,
             'removable':[e['unit'] for e in entries if e['action']=='retire'],
             'current':[e['unit'] for e in entries if e['action']=='current']}
    fingerprint=json.dumps(summary,sort_keys=True,separators=(',',':')).encode()
    return dict({'ok':True,'sha256':hashlib.sha256(fingerprint).hexdigest()},**summary)

def atomic_json(path,obj):
    from command_transport import durable_json
    durable_json(path,obj,ensure_ascii=False)


def run(expected=None):
    if os.geteuid():raise CleanupError('root richiesto')
    if PENDING.exists() or PENDING.is_symlink():
        raise CleanupError('Aggiornamento non ancora confermato; pulizia non avviata')
    secure_directory(STATE,create=True)
    with domain_lock(STATE/'lock'):
        before=plan()
        if expected is not None and before['sha256']!=expected:
            raise CleanupError('Inventario cambiato: eseguire nuova scansione')
        if before['blocked']:
            report={'ok':True,'state':'deferred','reason':before['blocked'],'retired':[],
                    'archived':[],'converted':[],'preserved':[e['unit'] for e in before['entries']],
                    'preserved_reasons':{e['unit']:e.get('reason','') for e in before['entries']}}
            atomic_json(STATE/'last.json',report)
            return report
        # Always keep a recoverable snapshot. No live firewall, qdisc, VPN, DNS
        # or running systemd service is touched here.
        retired=[];archived=[];preserved=[e['unit'] for e in before['entries'] if e['action']!='retire']
        eligible=[e for e in before['entries'] if e['action']=='retire']
        stale=before['old_software_backups']
        config=disabled_iot_post_script()
        actual_conversions=[{k:v for k,v in config.items() if k!='replacement'}] if config else []
        if before['configuration_conversions'] != actual_conversions:
            raise CleanupError('Configurazione modificata durante la scansione')
        if not eligible and not stale and not config:
            report={'ok':True,'state':'clean','retired':[],'archived':[], 'preserved':preserved,
                    'preserved_reasons':{e['unit']:e.get('reason','') for e in before['entries']}}
            # Do not overwrite the last meaningful completed snapshot report.
            if not (STATE/'last.json').is_file() and not (STATE/'last.json').is_symlink():
                atomic_json(STATE/'last.json',report)
            return report
        stamp=time.strftime('%Y%m%dT%H%M%SZ',time.gmtime())
        folder=STATE/('snapshot-'+stamp+'-'+before['sha256'][:12])
        folder.mkdir(mode=0o700)
        # Verify bytes *again* before any mutation; copies in 0600 snapshot.
        snapshot=[]
        for entry in eligible:
            src=UNIT_DIR/entry['unit']
            if not secure_file(src) or hashlib.sha256(src.read_bytes()).hexdigest()!=entry['sha256']:
                raise CleanupError('Unità modificata dopo inventario: '+entry['unit'])
            dest=folder/entry['unit']; durable_replace(dest,src.read_bytes(),create_only=True)
            snapshot.append({'source':str(src),'copy':dest.name,'sha256':entry['sha256'],'mode':entry['mode'],'gid':entry['gid']})
        for i,item in enumerate(stale):
            src=pathlib.Path(item['file'])
            if not secure_file(src) or hashlib.sha256(src.read_bytes()).hexdigest()!=item['sha256']:
                raise CleanupError('Backup variato: '+str(src))
            if item['size']>16*1024*1024:
                preserved.append(str(src));continue
            name='old-file-'+str(i)
            dest=folder/name; durable_replace(dest,src.read_bytes(),create_only=True)
            snapshot.append({'source':str(src),'copy':name,'sha256':item['sha256'],'mode':item['mode'],'gid':item['gid']})
        if config:
            src=LEGACY_CONFIG
            if not secure_file(src) or hashlib.sha256(src.read_bytes()).hexdigest()!=config['sha256']:
                raise CleanupError('Configurazione post-apply cambiata durante la preparazione')
            config_backup=folder/'post-apply-config'
            durable_replace(config_backup,src.read_bytes(),create_only=True)
            snapshot.append({'source':str(src),'copy':config_backup.name,'sha256':config['sha256'],
                             'mode':config['mode'],'gid':config['gid']})
        atomic_json(folder/'manifest.json',{'version':1,'files':snapshot,'created':int(time.time()),'status':'prepared'})
        # Abort before mutation if a transaction began while preparing the backup.
        blocker=pending_network()
        if blocker:raise CleanupError('Bonifica rinviata: '+blocker)
        # Reverify systemd immediately before removal; never stop an active service.
        changed=[];converted=[];did_convert=False
        try:
            if config:
                original=LEGACY_CONFIG.stat()
                if hashlib.sha256(LEGACY_CONFIG.read_bytes()).hexdigest()!=config['sha256']:
                    raise CleanupError('Configurazione modificata: conversione rinviata')
                # Mark before publishing: an fsync error may occur after rename.
                did_convert=True
                durable_replace(LEGACY_CONFIG,config['replacement'],mode=config['mode'],group=original.st_gid)
                converted.append('POST_SCRIPT IoT Warden disabilitato')
            current_candidates=dict(RETIRED_UNITS)
            # Do not retire unclassified units automatically.
            eligible_timer_names={x['unit'] for x in eligible if x['unit'].endswith('.timer')}
            for entry in eligible:
                markers=current_candidates.get(entry['unit'])
                if markers is None:
                    preserved.append(entry['unit']);continue
                paired=entry['unit'][:-8]+'.timer' if entry['unit'].endswith('.service') else ''
                permit=frozenset([paired]) if paired in eligible_timer_names else frozenset()
                rechecked=inspect_unit(entry['unit'],markers,permit)
                if not rechecked or rechecked.get('action')!='retire' or rechecked.get('sha256')!=entry['sha256']:
                    preserved.append(entry['unit']);continue
                changed.append(entry['unit'])
                durable_unlink(UNIT_DIR/entry['unit'])
                retired.append(entry['unit'])
            if changed:
                r=call('systemctl','daemon-reload')
                if r.returncode:raise CleanupError('systemd daemon-reload fallito')
        except Exception:
            if did_convert:
                src=LEGACY_CONFIG
                data=(folder/'post-apply-config').read_bytes()
                durable_replace(src,data,mode=config['mode'],group=config['gid'])
            for name in changed:
                original=next(x for x in snapshot if x['source']==str(UNIT_DIR/name))
                src=UNIT_DIR/name
                if not src.exists() and not src.is_symlink():
                    durable_replace(src,(folder/original['copy']).read_bytes(),mode=original['mode'],group=original['gid'],create_only=True)
            call('systemctl','daemon-reload')
            raise
        still_eligible={item['file']:item['sha256'] for item in backup_candidates()} if stale else {}
        for item in stale:
            src=pathlib.Path(item['file'])
            if still_eligible.get(item['file'])!=item['sha256']:
                preserved.append(str(src));continue
            match=next((x for x in snapshot if x['source']==str(src)),None)
            if match is None:continue
            if secure_file(src) and hashlib.sha256(src.read_bytes()).hexdigest()==item['sha256']:
                durable_unlink(src);archived.append(str(src))
        atomic_json(folder/'manifest.json',{'version':1,'files':snapshot,'created':int(time.time()),'status':'completed'})
        report={'ok':True,'state':'completed','retired':retired,'archived':archived,
                'converted':converted,'preserved':preserved,'snapshot':str(folder),
                'preserved_reasons':{e['unit']:e.get('reason','') for e in before['entries']
                                     if e['unit'] in preserved}}
        atomic_json(STATE/'last.json',report)
        return report

def main():
    if os.geteuid():raise CleanupError('root richiesto')
    if sys.argv[1:]==['scan']:return plan()
    if sys.argv[1:]==['apply']:return run()
    if len(sys.argv)==3 and sys.argv[1]=='retire' and re.fullmatch(r'[a-f0-9]{64}',sys.argv[2]):
        # The privileged helper already holds the global software lock across exec.
        # Do not acquire it again here; the domain lock in run() is separate.
        return run(sys.argv[2])
    if sys.argv[1:]==['report']:
        target=STATE/'last.json'
        if not secure_file(target):return {'ok':True,'state':'not-run'}
        report=json.loads(target.read_text())
        # Historical reports may predate the catalog. Keep the report and snapshot
        # untouched on disk, but label known names accurately at presentation time.
        if isinstance(report,dict) and isinstance(report.get('preserved_reasons'),dict):
            report['preserved_reasons']={name:('Unità IPTM supportata: esclusa dalla bonifica' if name in CURRENT_UNITS and isinstance(why,str) and 'non catalogata' in why.lower() else why)
                for name,why in report['preserved_reasons'].items()}
            report['current']=[name for name in report['preserved_reasons'] if name in CURRENT_UNITS]
        return report
    raise CleanupError('uso: scan | apply | retire SHA256 | report')

if __name__=='__main__':
    try:print(json.dumps(main(),ensure_ascii=False))
    except (CleanupError,OSError,ValueError,TypeError,subprocess.TimeoutExpired) as exc:
        print(json.dumps({'ok':False,'error':str(exc)},ensure_ascii=False));sys.exit(1)
