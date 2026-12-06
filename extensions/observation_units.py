"""Shared fixed service templates for the two observation timers."""
import pathlib
import re

OBSERVATION_UNIT_NAMES = frozenset((
    'iptm-aggregate.service', 'iptm-aggregate.timer',
    'iptm-rule-counter.service', 'iptm-rule-counter.timer',
    'iptm-portable-backup.service', 'iptm-portable-backup.timer',
    'iptm-ipfix.service', 'iptm-ipfix-export.service', 'iptm-flow-interop.service',
    'iptm-observer-recovery.service', 'iptm-observer-recovery.timer',
))

def observation_units(release, data):
    release=str(release); data=str(data)
    if not re.fullmatch(r'/[A-Za-z0-9._/-]{1,250}',release) or not re.fullmatch(r'/[A-Za-z0-9._/-]{1,200}',data) or '..' in pathlib.Path(release).parts or '..' in pathlib.Path(data).parts:
        raise ValueError('invalid observation paths')
    common='TimeoutStartSec=20\nUMask=0077\nNoNewPrivileges=true\nPrivateTmp=true\nProtectSystem=strict\nProtectHome=true\nMemoryMax=96M\n'
    specs={
        'iptm-aggregate':('IPTM managed aggregate network observations',
            f'User=www-data\nGroup=www-data\nExecStart=/usr/bin/python3 -I -B {release}/extensions/aggregate_observer.py {data}\nReadWritePaths={data}\nRestrictAddressFamilies=AF_UNIX AF_NETLINK\nCapabilityBoundingSet=\n'),
        'iptm-rule-counter':('IPTM managed rule counter observations',
            f'User=root\nExecStart=/usr/bin/python3 -E -s -B {release}/extensions/counter_observer.py collect\nReadWritePaths=/var/lib/iptm\nRestrictAddressFamilies=AF_UNIX AF_NETLINK AF_INET AF_INET6\nCapabilityBoundingSet=CAP_NET_ADMIN CAP_NET_RAW\n')
    }
    out={}
    for name,(desc,body) in specs.items():
        description='Description='+desc
        out[name+'.service']=(description,('[Unit]\n'+description+'\n[Service]\nType=oneshot\n'+common+body).encode())
        out[name+'.timer']=(description,('[Unit]\n'+description+'\n[Timer]\nOnBootSec=2min\nOnUnitInactiveSec=5min\nUnit='+name+'.service\n[Install]\nWantedBy=timers.target\n').encode())
    # Optional: installed but never enabled by default; the administrator
    # must configure the authenticated mount and age recipient first.
    desc='Description=IPTM encrypted portable backup'
    out['iptm-portable-backup.service']=(desc,(f'[Unit]\n{desc}\nConditionPathExists=/etc/iptm-portable-backup.json\n[Service]\nType=oneshot\nUser=root\nExecStart=/usr/bin/python3 -E -s -B {release}/extensions/portable_backup.py\nTimeoutStartSec=90\nUMask=0077\nNoNewPrivileges=true\nPrivateTmp=true\nProtectSystem=strict\nProtectHome=true\nReadWritePaths=-/mnt/iptm-backup\nRestrictAddressFamilies=AF_UNIX\nCapabilityBoundingSet=CAP_DAC_READ_SEARCH\nMemoryMax=128M\n').encode())
    out['iptm-portable-backup.timer']=(desc,(f'[Unit]\n{desc}\n[Timer]\nOnCalendar=daily\nPersistent=true\nRandomizedDelaySec=15min\nUnit=iptm-portable-backup.service\n[Install]\nWantedBy=timers.target\n').encode())
    desc='Description=IPTM local IPFIX snapshot receiver'
    out['iptm-ipfix.service']=(desc,(f'[Unit]\n{desc}\n[Service]\nType=simple\nUser=www-data\nGroup=www-data\nExecStart=/usr/bin/python3 -E -s -B {release}/extensions/ipfix_receiver.py {data}\nUMask=0077\nNoNewPrivileges=true\nPrivateTmp=true\nProtectSystem=strict\nProtectHome=true\nReadWritePaths={data}\nRestrictAddressFamilies=AF_INET AF_UNIX\nIPAddressDeny=any\nIPAddressAllow=localhost\nCapabilityBoundingSet=\nMemoryMax=96M\nCPUQuota=20%\nRestart=on-failure\nRestartSec=10s\n[Install]\nWantedBy=multi-user.target\n').encode())
    desc='Description=IPTM local interoperable flow receiver'
    out['iptm-flow-interop.service']=(desc,(f'[Unit]\n{desc}\n[Service]\nType=simple\nUser=www-data\nGroup=www-data\nExecStart=/usr/bin/python3 -E -s -B {release}/extensions/flow_interop.py {data}\nUMask=0077\nNoNewPrivileges=true\nPrivateTmp=true\nProtectSystem=strict\nProtectHome=true\nReadWritePaths={data}\nRestrictAddressFamilies=AF_INET AF_UNIX\nIPAddressDeny=any\nIPAddressAllow=localhost\nCapabilityBoundingSet=\nMemoryMax=96M\nCPUQuota=20%\nRestart=on-failure\nRestartSec=10s\n[Install]\nWantedBy=multi-user.target\n').encode())
    desc='Description=IPTM local conntrack closure IPFIX exporter'
    out['iptm-ipfix-export.service']=(desc,(f'[Unit]\n{desc}\nRequires=iptm-ipfix.service\nAfter=iptm-ipfix.service\n[Service]\nType=simple\nUser=root\nExecStart=/usr/bin/python3 -E -s -B {release}/extensions/ipfix_exporter.py\nUMask=0077\nNoNewPrivileges=true\nPrivateTmp=true\nProtectSystem=strict\nProtectHome=true\nRestrictAddressFamilies=AF_INET AF_UNIX AF_NETLINK\nIPAddressDeny=any\nIPAddressAllow=localhost\nCapabilityBoundingSet=CAP_NET_ADMIN\nMemoryMax=96M\nCPUQuota=20%\nRestart=on-failure\nRestartSec=10s\n[Install]\nWantedBy=multi-user.target\n').encode())
    desc='Description=IPTM opt-in observer service recovery'
    out['iptm-observer-recovery.service']=(desc,(f'[Unit]\n{desc}\nConditionPathExists=/etc/iptm-observer-recovery.json\n[Service]\nType=oneshot\nUser=root\nExecStart=/usr/bin/python3 -E -s -B {release}/extensions/observer_recovery.py\nUMask=0077\nNoNewPrivileges=true\nPrivateTmp=true\nProtectSystem=strict\nProtectHome=true\nReadWritePaths=/var/lib/iptm\nRestrictAddressFamilies=AF_UNIX\nCapabilityBoundingSet=\nMemoryMax=96M\nTimeoutStartSec=90\n').encode())
    out['iptm-observer-recovery.timer']=(desc,(f'[Unit]\n{desc}\n[Timer]\nOnBootSec=5min\nOnUnitInactiveSec=5min\nUnit=iptm-observer-recovery.service\n[Install]\nWantedBy=timers.target\n').encode())
    if set(out) != OBSERVATION_UNIT_NAMES:
        raise ValueError("catalogo unità osservazione incoerente")
    return out

# First-class helper timers. The stable helper is replaced atomically by the
# native updater, so these jobs never need an immutable release path.
HELPER_JOBS = {
    'iptm-devices': ('devices-scan', 'Device discovery', '5min'),
    'iptm-fqdn': ('fqdn-update', 'FQDN IPSet refresh', '1h'),
    'iptm-lists': ('lists-update', 'IPSet list refresh', '1d'),
    'iptm-watch': ('watch', 'Health checks and rule alerts', '5min'),
}
HELPER_JOB_NAMES = frozenset(stem+suffix for stem in HELPER_JOBS for suffix in ('.service','.timer'))
HELPER_PATH = '/usr/local/sbin/iptm-helper'


def helper_job_units():
    """Canonical definitions for missing pairs; never enable them on upgrade."""
    out = {}
    for stem,(command,description,interval) in HELPER_JOBS.items():
        out[stem+'.service'] = (f'[Unit]\nDescription=IPTM {description}\nAfter=network-online.target\n'
            f'[Service]\nType=oneshot\nExecStart={HELPER_PATH} {command}\nUMask=0077\n').encode()
        out[stem+'.timer'] = (f'[Unit]\nDescription=IPTM {description} timer\n[Timer]\n'
            f'OnBootSec=5min\nOnUnitInactiveSec={interval}\nUnit={stem}.service\n'
            '[Install]\nWantedBy=timers.target\n').encode()
    return out


def helper_unit_signature(raw, name):
    """Admit only simple root oneshots and their own timers. Keep original
    schedules/directives byte-for-byte; never import a shell expression."""
    stem,suffix=name.rsplit('.',1)
    if stem not in HELPER_JOBS:return False
    command=HELPER_JOBS[stem][0]
    sections={}; section=None
    try: lines=raw.decode('utf-8').splitlines()
    except UnicodeError:return False
    allowed={
      'Unit': {'Description','After','Before','Wants','Requires','Documentation','ConditionPathExists'},
      'Service': {'Type','ExecStart','User','Group','UMask','TimeoutStartSec','Nice','IOSchedulingClass','IOSchedulingPriority','NoNewPrivileges','PrivateTmp','RemainAfterExit'},
      'Timer': {'OnBootSec','OnStartupSec','OnActiveSec','OnUnitActiveSec','OnUnitInactiveSec','OnCalendar','AccuracySec','RandomizedDelaySec','Persistent','Unit'},
      'Install': {'WantedBy'},
    }
    for rawline in lines:
        line=rawline.strip()
        if not line or line.startswith(('#',';')):continue
        if line.endswith('\\') or '\x00' in line:return False
        if line.startswith('[') and line.endswith(']'):
            section=line[1:-1]
            if section not in allowed or section in sections:return False
            sections[section]={};continue
        if section is None or '=' not in line:return False
        key,value=line.split('=',1);key=key.strip();value=value.strip()
        if key not in allowed[section] or key in sections[section]:return False
        sections[section][key]=value
    if suffix=='service':
        if set(sections)-{'Unit','Service','Install'}:return False
        s=sections.get('Service',{})
        return (s.get('Type','simple')=='oneshot' and s.get('User','root')=='root' and s.get('Group','root')=='root'
            and s.get('RemainAfterExit','no') in ('no','false','0')
            and s.get('ExecStart') in (HELPER_PATH+' '+command,'/bin/bash '+HELPER_PATH+' '+command,'/usr/bin/bash '+HELPER_PATH+' '+command))
    if suffix!='timer' or set(sections)-{'Unit','Timer','Install'}:return False
    t=sections.get('Timer',{})
    return (t.get('Unit',stem+'.service')==stem+'.service' and
        any(t.get(k) for k in ('OnBootSec','OnStartupSec','OnActiveSec','OnUnitActiveSec','OnUnitInactiveSec','OnCalendar'))
        and sections.get('Install',{}).get('WantedBy','timers.target')=='timers.target')


def reconcile_helper_jobs(*, unit_dir=pathlib.Path('/etc/systemd/system'), run=None, blocker=None):
    """Adopt official-shaped stable jobs or provision absent pairs. Never
    start, stop, enable, disable, or rewrite existing units. A partial pair is
    deliberately preserved, since recreating it may activate an old timer.
    All created files are exclusive and rolled back on verification failure."""
    import os,stat,subprocess
    from command_transport import capture,read_regular,durable_replace,durable_unlink,open_directory,StatePublishError
    if run is None:run=capture
    if blocker is None:
        from upgrade_cleanup import pending_network
        blocker=pending_network
    report={'ok':True,'state':'completed','adopted':[],'installed_disabled':[],'preserved':[],'errors':[]}
    def call(args):return run(args,timeout=8,stdout_limit=65536,stderr_limit=16384)
    def props(name):
        r=call(['systemctl','show',name,'--all','--property=LoadState,FragmentPath,DropInPaths,NeedDaemonReload,ExecStart,Unit,ActiveState,Job,UnitFileState','--no-pager'])
        if r.returncode:raise ValueError('systemctl show non verificabile: '+name)
        return dict(line.split('=',1) for line in r.stdout.splitlines() if '=' in line)
    def effective(name, expected):
        p=props(name)
        if (p.get('LoadState')!='loaded' or p.get('FragmentPath')!=str(unit_dir/name) or p.get('DropInPaths')!='' or p.get('NeedDaemonReload')!='no'):
            raise ValueError('file caricato o personalizzazione non verificabile: '+name)
        stem,suffix=name.rsplit('.',1)
        if suffix=='timer':
            if p.get('Unit')!=stem+'.service':raise ValueError('timer associato a unità diversa')
        else:
            # systemd's ExecStart display contains argv[]; exact command and
            # arguments are checked, not just a substring of the executable.
            args=re.findall(r'argv\[\]=([^;{}]*?)\s*;',p.get('ExecStart',''))
            command=HELPER_JOBS[stem][0]
            if len(args)!=1 or args[0].strip() not in (HELPER_PATH+' '+command,'/bin/bash '+HELPER_PATH+' '+command,'/usr/bin/bash '+HELPER_PATH+' '+command):
                raise ValueError('ExecStart effettivo non riconosciuto: '+name)
        if read_regular(unit_dir/name,owner=0,limit=16384)!=expected:raise ValueError('unità cambiata durante verifica')
        return p
    try:
        reason=blocker()
        if reason:return dict(report,ok=False,state='deferred',reason=reason)
        fd=open_directory(unit_dir)
        try:
            st=os.fstat(fd)
            if st.st_uid or st.st_mode&0o022:raise ValueError('directory systemd non protetta')
        finally:os.close(fd)
        templates=helper_job_units()
        for stem in HELPER_JOBS:
            names=[stem+'.service',stem+'.timer']; created=[]
            try:
                current={}
                for name in names:
                    try:current[name]=read_regular(unit_dir/name,owner=0,limit=16384)
                    except FileNotFoundError:pass
                if current:
                    if len(current)!=2:raise ValueError('coppia incompleta; nessun avvio o ricostruzione automatica')
                    for name,raw in current.items():
                        if not helper_unit_signature(raw,name):raise ValueError('modello locale non riconosciuto: '+name)
                        effective(name,raw)
                    report['adopted'].extend(names)
                    continue
                # Also refuse masked/vendor/transient units and dangling
                # enablement links. Missing fragments alone are insufficient.
                for name in names:
                    p=props(name)
                    if p.get('LoadState')!='not-found' or p.get('FragmentPath') or p.get('DropInPaths') or p.get('ActiveState')!='inactive' or p.get('Job') not in ('','0'):
                        raise ValueError('unità alternativa o job presente: '+name)
                    if p.get('UnitFileState') not in ('','not-found'):raise ValueError('stato abilitazione non verificabile')
                for link in unit_dir.rglob('*'):
                    if link.is_symlink() and (link.name in names or pathlib.Path(os.readlink(link)).name in names):
                        raise ValueError('riferimento systemd preesistente')
                if blocker():raise ValueError('transazione iniziata durante la verifica')
                for name in names:
                    try:
                        durable_replace(unit_dir/name,templates[name],mode=0o644,create_only=True)
                    except StatePublishError as exc:
                        if exc.published:created.append(name)
                        raise
                    created.append(name)
                if call(['systemctl','daemon-reload']).returncode:raise ValueError('daemon-reload fallito')
                for name in names:
                    p=effective(name,templates[name])
                    if p.get('ActiveState')!='inactive' or p.get('UnitFileState') not in ('disabled','static'):
                        raise ValueError('unità nuova non inattiva/disabilitata')
                report['installed_disabled'].extend(names)
            except (OSError,ValueError,TypeError,subprocess.TimeoutExpired) as exc:
                report['preserved'].append({'units':names,'reason':str(exc)[:240]})
                if created:
                    for name in reversed(created):
                        try:
                            if read_regular(unit_dir/name,owner=0,limit=16384)==templates[name]:durable_unlink(unit_dir/name)
                            else:raise ValueError('file modificato: preservato')
                        except (OSError,ValueError,subprocess.TimeoutExpired) as rollback:report['errors'].append(name+': '+str(rollback)[:180])
                    try:
                        if call(['systemctl','daemon-reload']).returncode:raise ValueError('rollback daemon-reload fallito')
                    except (OSError,ValueError,subprocess.TimeoutExpired) as rollback:report['errors'].append(str(rollback)[:180])
                    report['errors'].append(stem+': '+str(exc)[:180])
        report['ok']=not report['errors']
        if report['preserved']:report['state']='deferred'
        return report
    except (OSError,ValueError,TypeError,subprocess.TimeoutExpired) as exc:return dict(report,ok=False,state='deferred',reason=str(exc)[:240])

# Shared lifecycle for immutable-release workers. A timer and its service are
# a single adoption group. No activation/enablement change is implicit.
RELEASE_PATH_RX = re.compile(rb'/usr/local/lib/iptables-manager/web/releases/[0-9]+\.[0-9]+\.[0-9]+(?:\.[0-9]+)?(?=/extensions/)')


def notification_units(release, data):
    desc='Description=IPTM managed notification queue'
    return {
        'iptm-notification.service': (f'[Unit]\n{desc}\nAfter=network-online.target\n[Service]\nType=oneshot\nUser=www-data\nGroup=www-data\nExecStart=/usr/bin/python3 -I -B {release}/extensions/notification_worker.py drain {data}\nTimeoutStartSec=65\nUMask=0077\nNoNewPrivileges=true\nPrivateTmp=true\nProtectSystem=strict\nProtectHome=true\nReadWritePaths={data}\nRestrictAddressFamilies=AF_UNIX AF_INET AF_INET6\nCapabilityBoundingSet=\n').encode(),
        'iptm-notification.timer': (f'[Unit]\n{desc}\n[Timer]\nOnBootSec=45s\nOnUnitInactiveSec=60s\nUnit=iptm-notification.service\n[Install]\nWantedBy=timers.target\n').encode(),
    }


def retention_units(release):
    return {
        'iptm-retention.service': (f'[Unit]\nDescription=IPTM managed retention - backups and logs\nAfter=local-fs.target\n[Service]\nType=oneshot\nUser=root\nExecStart=/usr/bin/python3 -B {release}/extensions/retention_manager.py run\nNice=10\nIOSchedulingClass=best-effort\nIOSchedulingPriority=7\nNoNewPrivileges=true\nPrivateTmp=true\n').encode(),
        'iptm-retention.timer': b'[Unit]\nDescription=IPTM managed retention - daily\n[Timer]\nOnCalendar=daily\nPersistent=true\nRandomizedDelaySec=15min\nUnit=iptm-retention.service\n[Install]\nWantedBy=timers.target\n',
    }


def reconcile_release_units(templates, release, *, unit_dir=pathlib.Path('/etc/systemd/system'), run=None, blocker=None):
    """Rebind exact official fragments, including active timers; never interrupt
    a running worker. Active continuous receivers are deferred to an explicit
    maintenance window. No stop/start/enable/disable is done here. Individual
    files are atomic; a failed reload restores the originals when unchanged.
    """
    import os,stat,subprocess
    from command_transport import capture,read_regular,durable_replace,durable_unlink,open_directory,StatePublishError
    if run is None:run=capture
    if blocker is None:
        from upgrade_cleanup import pending_network
        blocker=pending_network
    release=str(release).encode()
    report={'ok':True,'state':'completed','adopted':[],'migrated':[],'installed_disabled':[],'preserved':[],'errors':[]}
    def call(args):return run(args,timeout=8,stdout_limit=65536,stderr_limit=16384)
    def props(name):
        r=call(['systemctl','show',name,'--all','--property=LoadState,FragmentPath,DropInPaths,NeedDaemonReload,ActiveState,Job,UnitFileState,ExecStart,Unit','--no-pager'])
        if r.returncode:raise ValueError('systemctl show non verificabile: '+name)
        return dict(line.split('=',1) for line in r.stdout.splitlines() if '=' in line)
    def verify(name, raw, p):
        if p.get('LoadState')!='loaded' or p.get('FragmentPath')!=str(unit_dir/name) or p.get('DropInPaths')!='' or p.get('NeedDaemonReload')!='no' or p.get('Job') not in ('','0'):
            raise ValueError('fragment, drop-in o job non verificabile: '+name)
        if name.endswith('.service'):
            expected=[x[10:].decode() for x in raw.splitlines() if x.startswith(b'ExecStart=')]
            args=re.findall(r'argv\[\]=([^;{}]*?)\s*;',p.get('ExecStart',''))
            if len(expected)!=1 or len(args)!=1 or args[0].strip()!=expected[0]:raise ValueError('ExecStart effettivo diverso: '+name)
        elif p.get('Unit')!=name[:-6]+'.service':raise ValueError('timer associato a unità diversa: '+name)
    try:
        reason=blocker()
        if reason:return dict(report,ok=False,state='deferred',reason=reason)
        fd=open_directory(unit_dir)
        try:
            st=os.fstat(fd)
            if st.st_uid or st.st_mode&0o022:raise ValueError('directory systemd non protetta')
        finally:os.close(fd)
        for stem in sorted({name.rsplit('.',1)[0] for name in templates}):
            names=[n for n in (stem+'.service',stem+'.timer') if n in templates]
            old={}; before={}; changed=[]
            try:
                for name in names:
                    p=props(name);before[name]=p
                    try:raw=read_regular(unit_dir/name,owner=0,limit=16384)
                    except FileNotFoundError:
                        if p.get('LoadState')!='not-found' or p.get('FragmentPath') or p.get('DropInPaths') or p.get('ActiveState')!='inactive' or p.get('Job') not in ('','0') or p.get('UnitFileState') not in ('','not-found'):
                            raise ValueError('unità alternativa, mask o job: '+name)
                        continue
                    if RELEASE_PATH_RX.sub(release,raw)!=templates[name]:raise ValueError('modello locale diverso: '+name)
                    current_version=tuple(map(int,release.rsplit(b'/',1)[-1].split(b'.')))
                    if any(tuple(map(int,ref.rsplit(b'/',1)[-1].split(b'.')))>current_version for ref in RELEASE_PATH_RX.findall(raw)):raise ValueError('riferimento a release futura: '+name)
                    verify(name,raw,p)
                    st=(unit_dir/name).lstat();old[name]=(raw,stat.S_IMODE(st.st_mode),st.st_gid)
                if old and len(old)!=len(names):raise ValueError('coppia incompleta')
                if not old:
                    for link in unit_dir.rglob('*'):
                        if link.is_symlink() and (link.name in names or pathlib.Path(os.readlink(link)).name in names):raise ValueError('riferimento systemd preesistente')
                targets=[name for name in names if name not in old or old[name][0]!=templates[name]]
                if not targets:report['adopted'].extend(names);continue
                # Do not change a running oneshot or receiver; a service may own
                # its old release until it finishes. Timers themselves are not rewritten.
                if any(n.endswith('.service') and before[n].get('ActiveState')!='inactive' for n in targets):raise ValueError('worker attivo: migrazione rinviata alla finestra di manutenzione')
                if blocker():raise ValueError('transazione iniziata durante verifica')
                for name in targets:
                    if props(name)!=before[name]:raise ValueError('stato systemd cambiato: '+name)
                    if name in old and read_regular(unit_dir/name,owner=0,limit=16384)!=old[name][0]:raise ValueError('unità cambiata: '+name)
                for name in targets:
                    mode,gid=old[name][1:] if name in old else (0o644,0)
                    try:durable_replace(unit_dir/name,templates[name],mode=mode,group=gid,create_only=name not in old)
                    except StatePublishError as exc:
                        if exc.published:changed.append(name)
                        raise
                    changed.append(name)
                if call(['systemctl','daemon-reload']).returncode:raise ValueError('daemon-reload fallito')
                for name in names:
                    p=props(name);verify(name,templates[name],p)
                    if read_regular(unit_dir/name,owner=0,limit=16384)!=templates[name]:raise ValueError('fragment modificato dopo reload')
                    if name in old and p.get('UnitFileState')!=before[name].get('UnitFileState'):raise ValueError('abilitazione cambiata durante migrazione')
                    if name not in old and (p.get('UnitFileState') not in ('disabled','static') or p.get('ActiveState')!='inactive'):raise ValueError('unità nuova non inattiva/disabilitata')
                report['migrated' if old else 'installed_disabled'].extend(changed)
                report['adopted'].extend(n for n in names if n not in changed)
            except (OSError,ValueError,TypeError,subprocess.TimeoutExpired) as exc:
                report['preserved'].append({'units':names,'reason':str(exc)[:240]})
                if changed:
                    for name in reversed(changed):
                        try:
                            if read_regular(unit_dir/name,owner=0,limit=16384)!=templates[name]:raise ValueError('file cambiato: preservato')
                            if name in old:
                                raw,mode,gid=old[name];durable_replace(unit_dir/name,raw,mode=mode,group=gid)
                            else:durable_unlink(unit_dir/name)
                        except (OSError,ValueError) as err:report['errors'].append(name+': '+str(err)[:180])
                    try:
                        if call(['systemctl','daemon-reload']).returncode:raise ValueError('rollback daemon-reload fallito')
                    except (OSError,ValueError,subprocess.TimeoutExpired) as err:report['errors'].append(str(err)[:180])
                    report['errors'].append(stem+': '+str(exc)[:180])
        report['ok']=not report['errors']
        if report['preserved']:report['state']='deferred'
        return report
    except (OSError,ValueError,TypeError,subprocess.TimeoutExpired) as exc:return dict(report,ok=False,state='deferred',reason=str(exc)[:240])

# Registry of the 36 units reported by the gateway. The owner is the only
# component authorized to change a unit's functional configuration.
UNIT_LIFECYCLE = {
    **{n:'observation' for n in OBSERVATION_UNIT_NAMES},
    **{n:'helper' for n in HELPER_JOB_NAMES},
    'iptm-notification.service':'notification','iptm-notification.timer':'notification',
    'iptm-retention.service':'retention','iptm-retention.timer':'retention',
    'iptm-antidpi-persist.service':'antidpi-confirmed',
    'iptm-dns-boot-recover.service':'guard-migration',
    'iptm-guard.service':'firewall-boot-helper',
    'iptm-ipset.service':'ipset-legacy-boot',
    'iptm-qos-adaptive.service':'qos-handoff','iptm-qos-adaptive.timer':'qos-handoff',
    'iptm-qos-auto-calibration.service':'qos-handoff','iptm-qos-auto-calibration.timer':'qos-handoff',
    'iptm-qos-policy-restore.service':'qos-handoff','iptm-qos-watchdog.service':'qos-handoff',
    'iptm-update-recover.service':'independent-update-recovery',
    'iptm-wanfo.service':'wan-legacy-transition','iptm-wanfo.timer':'wan-legacy-transition',
}


def lifecycle_inventory(release, *, unit_dir=pathlib.Path('/etc/systemd/system'), run=None):
    """Report actual loaded fragment and activation, not just catalog membership.
    No command strings or arbitrary file contents are returned to the UI."""
    from command_transport import capture,read_regular
    import subprocess
    if run is None:run=capture
    rows=[]
    keys='Id,LoadState,FragmentPath,DropInPaths,NeedDaemonReload,ActiveState,Job,UnitFileState'
    try:
        reply=run(['systemctl','show',*sorted(UNIT_LIFECYCLE),'--all','--property='+keys,'--no-pager'],timeout=8,stdout_limit=262144,stderr_limit=16384)
        blocks={}
        # systemctl may return nonzero for missing units; individual complete
        # records still describe those units. Never infer absence from silence.
        for block in reply.stdout.split('\n\n'):
            props=dict(line.split('=',1) for line in block.splitlines() if '=' in line)
            if props.get('Id') in UNIT_LIFECYCLE:blocks[props['Id']]=props
        for name,owner in sorted(UNIT_LIFECYCLE.items()):
            p=blocks.get(name,{})
            row={'unit':name,'owner':owner,'load':p.get('LoadState','unknown'),'active':p.get('ActiveState','unknown'),'enabled':p.get('UnitFileState','unknown'),'state':'unverified'}
            if p.get('LoadState')=='not-found' and not p.get('FragmentPath'):row['state']='absent'
            elif p.get('LoadState')=='loaded' and p.get('FragmentPath')==str(unit_dir/name) and p.get('DropInPaths')=='' and p.get('NeedDaemonReload')=='no':
                try:
                    raw=read_regular(unit_dir/name,owner=0,limit=16384)
                    refs=sorted({x.decode() for x in RELEASE_PATH_RX.findall(raw)})
                    row['state']='protected-fragment';row['release_refs']=[x.rsplit('/',1)[-1] for x in refs]
                    if refs and any(x!=str(release) for x in refs):row['state']='previous-release-reference'
                    if owner=='wan-legacy-transition':row['state']='legacy-transition-required'
                    if owner=='ipset-legacy-boot':row['state']='legacy-template-not-proven'
                except (OSError,ValueError):pass
            elif p.get('DropInPaths'):row['state']='local-override-preserved'
            rows.append(row)
        return {'ok':all(r['state']!='unverified' for r in rows),'count':len(rows),'rows':rows}
    except (OSError,ValueError,TypeError,subprocess.TimeoutExpired) as exc:
        return {'ok':False,'count':len(UNIT_LIFECYCLE),'error':str(exc)[:200]}
