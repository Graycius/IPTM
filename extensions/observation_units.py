"""Shared fixed service templates for the two observation timers."""
import pathlib
import re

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
    desc='Description=IPTM local conntrack closure IPFIX exporter'
    out['iptm-ipfix-export.service']=(desc,(f'[Unit]\n{desc}\nRequires=iptm-ipfix.service\nAfter=iptm-ipfix.service\n[Service]\nType=simple\nUser=root\nExecStart=/usr/bin/python3 -E -s -B {release}/extensions/ipfix_exporter.py\nUMask=0077\nNoNewPrivileges=true\nPrivateTmp=true\nProtectSystem=strict\nProtectHome=true\nRestrictAddressFamilies=AF_INET AF_UNIX AF_NETLINK\nIPAddressDeny=any\nIPAddressAllow=localhost\nCapabilityBoundingSet=CAP_NET_ADMIN\nMemoryMax=96M\nCPUQuota=20%\nRestart=on-failure\nRestartSec=10s\n[Install]\nWantedBy=multi-user.target\n').encode())
    desc='Description=IPTM opt-in observer service recovery'
    out['iptm-observer-recovery.service']=(desc,(f'[Unit]\n{desc}\nConditionPathExists=/etc/iptm-observer-recovery.json\n[Service]\nType=oneshot\nUser=root\nExecStart=/usr/bin/python3 -E -s -B {release}/extensions/observer_recovery.py\nUMask=0077\nNoNewPrivileges=true\nPrivateTmp=true\nProtectSystem=strict\nProtectHome=true\nReadWritePaths=/var/lib/iptm\nRestrictAddressFamilies=AF_UNIX\nCapabilityBoundingSet=\nMemoryMax=96M\nTimeoutStartSec=90\n').encode())
    out['iptm-observer-recovery.timer']=(desc,(f'[Unit]\n{desc}\n[Timer]\nOnBootSec=5min\nOnUnitInactiveSec=5min\nUnit=iptm-observer-recovery.service\n[Install]\nWantedBy=timers.target\n').encode())
    return out
