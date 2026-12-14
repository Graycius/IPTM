#!/usr/bin/env python3
"""IPTM network inventory and safe NetworkManager helpers, 5.4.3.

Inventory and DHCP probes are read-only and never export secrets. Separate,
explicitly dispatched NM commands may create an inactive static profile or
activate/disconnect only independently verified, IPTM-owned spare ports.
No automatic gateway, DHCP, primary bond or managed-client route changes.
"""
from __future__ import annotations

from command_transport import capture, strict_json_loads, acquire_domain_lock

import hashlib
import fnmatch
import time
import tomllib
import ipaddress
import json
import os
import pwd
from pathlib import Path
import re
import shutil
import stat
import subprocess
import sys
from typing import Any

VERSION = '6.99.50.12'
MAX_FILES = 384
MAX_FILE_BYTES = 256 * 1024
MAX_SCAN_ENTRIES = 20000
MAX_SCAN_ISSUES = 50
IFACE_RE = re.compile(r'^[A-Za-z0-9][A-Za-z0-9_.:-]{0,14}$')
CONFIG_GROUPS: dict[str, tuple[str, ...]] = {
    'dietpi-ifupdown': ('etc/network/interfaces', 'etc/network/interfaces.d/*', 'boot/dietpi.txt',
                       'boot/dietpi/config.txt', 'boot/dietpi/network/*'),
    'networkmanager': ('etc/NetworkManager/NetworkManager.conf', 'etc/NetworkManager/conf.d/*.conf',
                       'etc/NetworkManager/system-connections/*'),
    'systemd-networkd': ('etc/systemd/network/*.network', 'etc/systemd/network/*.netdev',
                         'etc/systemd/network/*.link', 'etc/systemd/resolved.conf'),
    'dhcpcd': ('etc/dhcpcd.conf', 'etc/dhcpcd.conf.d/*'),
    'pihole': ('etc/pihole/pihole.toml', 'etc/pihole/01-pihole.conf'),
    'dhcp-dnsmasq': ('etc/dnsmasq.conf', 'etc/dnsmasq.d/*.conf', 'etc/default/dnsmasq'),
    'dhcp-isc-kea': ('etc/default/isc-dhcp-server', 'etc/dhcp/dhcpd.conf',
                     'etc/kea/kea-dhcp4.conf', 'etc/kea/kea-dhcp6.conf', 'etc/udhcpd.conf'),
    'vpn': ('etc/wireguard/*.conf', 'etc/openvpn/*.conf', 'etc/openvpn/server/*.conf',
            'etc/openvpn/client/*.conf', 'etc/ipsec.conf', 'etc/strongswan.conf'),
    'firewall-qos': ('etc/iptables/rules.v4', 'etc/iptables/rules.v6', 'etc/nftables.conf',
                     'etc/iptables-manager.conf', 'etc/iptables-manager.d/*',
                     'etc/shorewall/interfaces', 'etc/ufw/before.rules'),
    'security-dns': ('etc/suricata/suricata.yaml', 'etc/crowdsec/acquis.yaml',
                     'etc/unbound/unbound.conf', 'etc/unbound/unbound.conf.d/*.conf',
                     'etc/dnscrypt-proxy/dnscrypt-proxy.toml', 'etc/hostapd/hostapd.conf'),
    'services': ('etc/systemd/system/iptm-*.service', 'etc/systemd/system/iptm-*.timer',
                 'etc/systemd/system/dnsmasq*.service.d/*.conf'),
}
SERVICES = ('NetworkManager', 'systemd-networkd', 'networking', 'dhcpcd', 'pihole-FTL',
            'dnsmasq', 'isc-dhcp-server', 'kea-dhcp4-server', 'udhcpd', 'hostapd',
            'suricata', 'crowdsec', 'unbound', 'dnscrypt-proxy', 'iptm-wanfo.timer')
PACKAGES = ('network-manager', 'ifupdown', 'systemd-networkd', 'dhcpcd5', 'dnsmasq',
            'dnsmasq-base', 'isc-dhcp-server', 'kea-dhcp4-server', 'pihole-FTL',
            'iproute2', 'ifenslave', 'vlan', 'ethtool', 'bridge-utils', 'openvswitch-switch')

# Feature ideas traditionally available in consumer and enterprise routers.
# Local-only: no device discovery, credentials, remote commands or vendor APIs.
LOCAL_ROUTER_FEATURES = {
    'guest_isolation': {'linux': ['802.1Q VLAN', 'iptables zone rules'], 'mode':'local'},
    'parental_schedules': {'linux': ['iptables time matches', 'IPTM ACL schedules'], 'mode':'local'},
    'per_device_qos': {'linux': ['tc CAKE', 'iptables marks'], 'mode':'design-only'},
    'dhcp_reservations': {'linux': ['Pi-hole FTL v6 API', 'IPTM reservation validator'], 'mode':'local'},
    'vpn_access': {'linux': ['WireGuard'], 'mode':'local'},
    'traffic_statistics': {'linux': ['vnStat', 'tc', 'iptables counters'], 'mode':'local'},
    'dns_privacy': {'linux': ['Pi-hole', 'Unbound', 'DNSCrypt'], 'mode':'local'},
    'wan_health': {'linux': ['iproute2', 'conntrack marks'], 'mode':'local'},
}


def installed_packages() -> dict[str,bool]:
    status={}
    for name in PACKAGES:
        code,output=command(['dpkg-query','-W','-f=${Status}',name],timeout=2)
        status[name] = code==0 and output.strip()=='install ok installed'
    return status


def kernel_l2(sys_root: Path = Path('/')) -> dict:
    result={'bonding':{},'bridge_ports':{},'vlan_config_present':False}
    bonding=sys_root/'proc/net/bonding'
    if not bonding.is_symlink() and bonding.is_dir():
        for path in sorted(bonding.iterdir())[:16]:
            if path.is_symlink() or not path.is_file() or not IFACE_RE.fullmatch(path.name):
                continue
            try:
                content=path.read_text(encoding='utf-8',errors='replace')[:65536]
                result['bonding'][path.name]={'slaves':re.findall(r'(?m)^Slave Interface: ([A-Za-z0-9_.:-]{1,15})$',content),
                                              'active':True}
            except OSError:
                continue
    net=sys_root/'sys/class/net'
    if not net.is_symlink() and net.is_dir():
        for path in sorted(net.iterdir())[:64]:
            if not IFACE_RE.fullmatch(path.name):continue
            brif=path/'brif'
            if brif.is_dir():
                try:result['bridge_ports'][path.name]=[p.name for p in brif.iterdir() if IFACE_RE.fullmatch(p.name)][:64]
                except OSError:pass
    result['vlan_config_present']=(sys_root/'proc/net/vlan/config').is_file()
    return result


def command(argv: list[str], timeout: float = 3.0) -> tuple[int, str]:
    if not shutil.which(argv[0]):
        return 127, ''
    try:
        result = capture(argv, timeout=timeout, stdout_limit=32768)
        return result.returncode, result.stdout[:32768]
    except (OSError, subprocess.TimeoutExpired):
        return 124, ''


def _json_command(argv: list[str]) -> Any:
    rc, output = command(argv)
    if rc:
        return []
    try:
        result = strict_json_loads(output)
        return result if isinstance(result, list) and all(isinstance(row, dict) for row in result) else []
    except ValueError:
        return []


def _intf_refs(data: str, names: set[str]) -> list[str]:
    # A full identifier must match: eth0 does not match eth00 or myeth0.
    return sorted(n for n in names if re.search(r'(?<![A-Za-z0-9_.:-])'+re.escape(n)+r'(?![A-Za-z0-9_.:-])', data))


def trusted_directory(path: Path, *, create=False, private=False, owners=(0,)) -> int:
    """Open a root-controlled directory chain; reject symlinks in every component."""
    path = Path(path)
    if not path.is_absolute() or '..' in path.parts:
        raise ValueError('Percorso directory non valido')
    flags = os.O_RDONLY | os.O_DIRECTORY | os.O_NOFOLLOW | os.O_CLOEXEC
    fd = os.open('/', flags)
    try:
        for part in path.parts[1:]:
            st = os.fstat(fd)
            if st.st_uid not in owners or (st.st_mode & 0o022 and not (st.st_uid == 0 and st.st_mode & stat.S_ISVTX)):
                raise ValueError('Antenato directory non controllato da root')
            try:
                child = os.open(part, flags, dir_fd=fd)
            except FileNotFoundError:
                if not create:
                    raise
                # Only create below a non-writable parent, never a shared directory.
                if st.st_mode & 0o022:
                    raise ValueError('Creazione sotto directory condivisa non consentita')
                try:
                    os.mkdir(part, 0o700, dir_fd=fd)
                    os.fsync(fd)
                except FileExistsError:
                    pass
                child = os.open(part, flags, dir_fd=fd)
            os.close(fd)
            fd = child
        st = os.fstat(fd)
        if st.st_uid not in owners or st.st_mode & (0o077 if private else 0o022):
            raise ValueError('Directory non controllata da root o non privata')
        return fd
    except BaseException:
        os.close(fd)
        raise


def _file_identity(st):
    return (st.st_dev, st.st_ino, st.st_mode, st.st_uid, st.st_gid,
            st.st_nlink, st.st_size, st.st_mtime_ns, st.st_ctime_ns)


def read_root_file(root: Path, relative: str, *, max_bytes=MAX_FILE_BYTES, private=False, owners=(0,)):
    """Read exact bytes, including valid empty files, through verified descriptors."""
    if not isinstance(relative, str) or '\\' in relative or any(ord(c)<32 or ord(c)==127 for c in relative):
        raise ValueError('Percorso non valido')
    relative.encode('utf-8', 'strict')
    parts = relative.split('/')
    if not parts or any(x in ('', '.', '..') for x in parts):
        raise ValueError('Percorso non valido')
    fd = trusted_directory(Path(root).joinpath(*parts[:-1]), owners=owners)
    try:
        child = os.open(parts[-1], os.O_RDONLY | os.O_NONBLOCK | os.O_NOFOLLOW | os.O_CLOEXEC, dir_fd=fd)
        with os.fdopen(child, 'rb') as stream:
            before = os.fstat(stream.fileno())
            if (not stat.S_ISREG(before.st_mode) or before.st_uid not in owners or before.st_nlink != 1
                    or before.st_mode & (0o077 if private else 0o022)
                    or not 0 <= before.st_size <= max_bytes):
                raise ValueError('File non regolare, non protetto o troppo grande')
            data = stream.read(max_bytes + 1)
            after = os.fstat(stream.fileno())
            current = os.stat(parts[-1], dir_fd=fd, follow_symlinks=False)
            if (len(data) != before.st_size or len(data) > max_bytes
                    or _file_identity(before) != _file_identity(after)
                    or _file_identity(after) != _file_identity(current)):
                raise ValueError('File modificato durante lettura')
            return data, before
    finally:
        os.close(fd)


def read_config_snapshot(root, relative):
    return read_root_file(root, relative)[0]


def allowed_config_path(relative: str) -> bool:
    parts = relative.split('/')
    if any(x in ('', '.', '..') for x in parts):
        return False
    return any(len(pattern.split('/')) == len(parts)
               and all(fnmatch.fnmatchcase(part, glob) for part, glob in zip(parts, pattern.split('/')))
               for patterns in CONFIG_GROUPS.values() for pattern in patterns)


class ScanLimit(ValueError):
    pass


def scan_files(root: Path = Path('/'), interface_names: set[str] | None = None, *, details=None) -> list[dict]:
    """Bound every directory enumeration and report skipped configured candidates."""
    names = {x for x in (interface_names or set()) if isinstance(x, str) and IFACE_RE.fullmatch(x)}
    found = []
    seen = set()
    count = 0
    issues = []
    issue_count = 0

    def issue(relative, reason):
        nonlocal issue_count
        issue_count += 1
        if len(issues) < MAX_SCAN_ISSUES:
            safe = relative.encode('utf-8', 'backslashreplace').decode('utf-8')
            issues.append({'path': '/' + safe, 'reason': reason})

    def candidates(prefix, pattern):
        nonlocal count
        part, *rest = pattern
        relative = '/'.join(prefix)
        # Do not use glob: it silently suppresses some enumeration errors and
        # materialises entire directories before the result quota is enforced.
        try:
            fd = trusted_directory(root.joinpath(*prefix))
        except FileNotFoundError:
            return
        except (OSError, ValueError):
            issue(relative, 'directory-non-verificabile')
            return
        try:
            wildcard = any(c in part for c in '*?[')
            if wildcard:
                matched = []
                with os.scandir(fd) as entries:
                    for entry in entries:
                        count += 1
                        if count > MAX_SCAN_ENTRIES:
                            raise ScanLimit('Limite enumerazione')
                        if fnmatch.fnmatchcase(entry.name, part):
                            matched.append(entry.name)
                matches = sorted(matched)
            else:
                matches = [part]
            for name in matches:
                path = prefix + [name]
                rel = '/'.join(path)
                try:
                    meta = os.stat(name, dir_fd=fd, follow_symlinks=False)
                except FileNotFoundError:
                    if wildcard:
                        issue(rel, 'file-scomparso-durante-inventario')
                    continue
                except OSError:
                    issue(rel, 'file-non-verificabile')
                    continue
                if rest:
                    if not stat.S_ISDIR(meta.st_mode):
                        issue(rel, 'directory-non-regolare')
                    else:
                        yield from candidates(path, rest)
                elif stat.S_ISDIR(meta.st_mode) and wildcard:
                    continue  # generic file patterns also encounter subdirectories
                elif stat.S_ISREG(meta.st_mode):
                    yield rel
                else:
                    issue(rel, 'file-non-regolare')
        except OSError:
            issue(relative, 'enumerazione-incompleta')
        finally:
            os.close(fd)

    try:
        for group, patterns in CONFIG_GROUPS.items():
            for pattern in patterns:
                for rel in candidates([], pattern.split('/')):
                    if rel in seen:
                        continue
                    seen.add(rel)
                    if len(seen) > MAX_FILES:
                        raise ScanLimit('Limite file')
                    try:
                        content = read_config_snapshot(root, rel)
                    except (OSError, ValueError):
                        issue(rel, 'file-non-leggibile-o-non-sicuro')
                        continue
                    refs = _intf_refs(content.decode('utf-8', 'replace'), names)
                    found.append({'path': '/' + rel, 'category': group, 'bytes': len(content),
                                  'sha256': hashlib.sha256(content).hexdigest(),
                                  'interfaces': refs, 'requires_review': bool(refs)})
    except ScanLimit:
        issue('', 'limite-inventario-superato')
    if details is not None:
        details.update(complete=issue_count == 0, issue_count=issue_count,
                       issues=issues, entries_scanned=count)
    return found


def _pihole(root: Path) -> dict:
    p = root / 'etc/pihole/pihole.toml'
    status = {'installed_config': False, 'dhcp': {'verified': False}, 'api_v6': 'probe_from_console'}
    if p.is_symlink() or not p.is_file():
        return status
    status['installed_config'] = True
    try:
        if p.stat().st_size > MAX_FILE_BYTES:
            return status
        import tomllib  # Debian 12 and newer
        data = tomllib.loads(read_config_snapshot(root,'etc/pihole/pihole.toml').decode('utf-8'))
        settings = data.get('dhcp') if isinstance(data, dict) else None
        if isinstance(settings, dict):
            # Deliberate allow-list, do not return the TOML or credentials.
            dhcp = {k: settings.get(k) for k in ('active','start','end','router','netmask','ipv6')
                    if isinstance(settings.get(k), (str, bool))}
            status['dhcp'] = {'verified': True, **dhcp}
    except (ImportError, OSError, UnicodeError, ValueError):
        pass
    return status


def _services() -> dict:
    status = {}
    for name in SERVICES:
        active_rc, active = command(['systemctl', 'is-active', name], timeout=2)
        enabled_rc, enabled = command(['systemctl', 'is-enabled', name], timeout=2)
        status[name] = {'active': active_rc == 0 and active.strip() == 'active',
                        'enabled': enabled_rc == 0 and enabled.strip() == 'enabled'}
    return status


def _l2_topology(links: list[dict]) -> list[dict]:
    result=[]
    for x in links[:96]:
        if not isinstance(x,dict) or not isinstance(x.get('ifname'),str): continue
        ifname = x['ifname']
        if not IFACE_RE.fullmatch(ifname): continue
        info = x.get('linkinfo')
        if not isinstance(info,dict):info = {}
        result.append({'name': ifname, 'ifindex': x.get('ifindex'),
                       'master': x.get('master'), 'kind': info.get('info_kind') or x.get('link_type'),
                       'physical': x.get('physical') is True or (Path('/sys/class/net')/ifname/'device').exists(),
                       'link': x.get('link'), 'operstate': x.get('operstate')})
    return result



def topology_risks(links: list[dict], addresses: list[dict], kernel: dict) -> list[dict]:
    """Report link/bond/subnet risks without inferring a new LAN or WAN role.

    Advisory only: the result is never used to change the active interface,
    restart a network manager, or alter DHCP/routes. Input can be synthetic.
    """
    warnings: list[dict] = []
    seen: set[tuple[str, str]] = set()
    def add(code: str, name: str, message: str) -> None:
        if (code, name) in seen: return
        seen.add((code,name))
        warnings.append({'severity':'warning', 'code':code, 'interface':name,
                         'message':message})
    interfaces={x.get('ifname'):x for x in links[:96]
                if isinstance(x,dict) and isinstance(x.get('ifname'),str)}
    for ifname, link in interfaces.items():
        if not IFACE_RE.fullmatch(ifname):continue
        if link.get('physical') is not True and not (Path('/sys/class/net')/ifname/'device').exists():
            continue
        oper=str(link.get('operstate') or '').upper()
        # This is a warning; 'DOWN' is not proof that the NIC is unused.
        if oper in ('DOWN','LOWERLAYERDOWN','NOTPRESENT') or link.get('carrier') is False:
            add('physical-link-not-ready',ifname,
                'Portante fisica assente o interfaccia non operativa; non usarla per DHCP/WAN automaticamente')
    bonding=kernel.get('bonding',{}) if isinstance(kernel,dict) else {}
    for name, data in bonding.items():
        if name not in interfaces or not IFACE_RE.fullmatch(name) or not isinstance(data,dict):continue
        slaves=data.get('slaves',[])
        if isinstance(slaves,list) and len(slaves)<2:
            add('bond-redundancy-unavailable',name,
                'Bond con meno di due slave: non presumere failover o somma delle velocita')
    for addr in addresses[:96]:
        if not isinstance(addr,dict):continue
        name=addr.get('ifname')
        if not isinstance(name,str) or name not in bonding:continue
        nets=set()
        for item in (addr.get('addr_info') if isinstance(addr.get('addr_info'),list) else [])[:24]:
            if not isinstance(item,dict) or item.get('family')!='inet':continue
            try: nets.add(str(ipaddress.ip_interface(item['local']+'/'+str(item['prefixlen'])).network))
            except (ValueError, KeyError, TypeError):continue
        if len(nets)>1:
            add('bond-multiple-ipv4-subnets',name,
                'Piu subnet IPv4 sullo stesso bond: non costituiscono segmentazione Layer 2')
    return warnings


def audit(*, root: Path = Path('/'), live: dict | None = None,
          services: dict | None = None, files: list[dict] | None = None) -> dict:
    if live is None:
        links = _json_command(['ip', '-j', 'link', 'show'])
        addr = _json_command(['ip', '-j', '-4', 'addr', 'show'])
        route = _json_command(['ip', '-j', '-4', 'route', 'show', 'table', 'all'])
        rules = _json_command(['ip', '-j', '-4', 'rule', 'show'])
        listeners_rc, listeners = command(['ss', '-H', '-u', '-l', '-n', '-p'], timeout=3)
        live = {'links': links, 'addresses': addr, 'routes': route, 'rules': rules,
                'dhcp_listeners': listeners if listeners_rc == 0 else None}
    names = {x['ifname'] for x in live.get('links', []) if isinstance(x,dict)
             and isinstance(x.get('ifname'),str) and IFACE_RE.fullmatch(x['ifname'])}
    scan = {}
    paths = scan_files(root, names, details=scan) if files is None else files
    if files is not None:
        scan = {'complete': len(paths) < MAX_FILES, 'issue_count': 0, 'issues': [], 'entries_scanned': 0}
    deps = {n: [] for n in names}
    for row in paths:
        for name in set(row.get('interfaces', [])) & names:
            deps[name].append(row['path'])
    deps = {n: sorted(set(refs)) for n, refs in deps.items()}
    services = _services() if services is None else services
    active = [k for k,v in services.items() if v.get('active')]
    pihole = _pihole(root)
    warning = []
    if not scan['complete']:
        warning.append({'severity': 'block', 'code': 'config-inventory-incomplete',
                        'message': 'Inventario configurazioni incompleto: snapshot e preflight bloccati'})
    network_owners = [k for k in ('NetworkManager','systemd-networkd','networking','dhcpcd') if k in active]
    if len(network_owners)>1:
        warning.append({'severity': 'block', 'code': 'manager-ownership',
                        'message': 'Diversi gestori attivi: verificare il proprietario per NIC, non arrestarli globalmente'})
    dhcps = [k for k in ('pihole-FTL','dnsmasq','isc-dhcp-server','kea-dhcp4-server','udhcpd') if k in active]
    if pihole['dhcp'].get('active') is True and len(dhcps)>1:
        warning.append({'severity': 'block', 'code': 'dhcp-l2-unknown',
                        'message': 'Pi-hole e altri daemon DHCP attivi: isolamento L2 e binding UDP67 da verificare'})
    if live.get('dhcp_listeners') is None:
        warning.append({'severity': 'unknown', 'code': 'dhcp-sockets',
                        'message': 'Porta UDP 67 non verificata: non avviare un secondo server senza controllare i bind'})
    kernel = kernel_l2(root)
    warning.extend(topology_risks(live.get('links',[]),live.get('addresses',[]),kernel))
    return {'schema': 1, 'version': VERSION, 'mode': 'read-only', 'scan_complete': scan['complete'], 'scan_issues': scan['issues'],
            'scan_issue_count': scan['issue_count'], 'scan_entries': scan['entries_scanned'],
            'interfaces': _l2_topology(live.get('links',[])),
            'addresses': live.get('addresses',[])[:96], 'routes': live.get('routes',[])[:96],
            'rules': live.get('rules',[])[:96], 'services': services, 'active_services': active,
            'packages': installed_packages() if live.get('read_packages', True) else {},
            'kernel_l2': kernel, 'local_router_features': LOCAL_ROUTER_FEATURES,
            'pihole': pihole, 'network_files': paths, 'references': deps,
            'dhcp_listeners': 'collected' if live.get('dhcp_listeners') is not None else 'unavailable',
            'warnings': warning, 'applied': False}


def _ip(value: str) -> ipaddress.IPv4Address:
    try:
        v = ipaddress.ip_address(value)
        if not isinstance(v, ipaddress.IPv4Address) or not v.is_private or v.is_loopback or v.is_multicast:
            raise ValueError()
        return v
    except (TypeError, ValueError) as e:
        raise ValueError('Indirizzo IPv4 privato richiesto') from e


def validate_dhcp(primary: dict, secondary: dict) -> dict:
    """DHCP Pi-hole LAN and second dnsmasq segment; fail-closed on L2 uncertainty."""
    if not isinstance(primary, dict) or not isinstance(secondary, dict):
        raise ValueError('DHCP: due configurazioni obbligatorie')
    if set(primary)-{'interface','address','start','end','gateway'} or set(secondary)-{'interface','address','start','end','gateway','dns'}:
        raise ValueError('DHCP: proprietà sconosciute')
    n1,n2=primary.get('interface'),secondary.get('interface')
    if not all(isinstance(n,str) and IFACE_RE.fullmatch(n) for n in (n1,n2)) or n1==n2:
        raise ValueError('DHCP: interfacce separate obbligatorie')
    try:
        pnet = ipaddress.ip_interface(primary['address']); snet = ipaddress.ip_interface(secondary['address'])
        if not all(isinstance(x,ipaddress.IPv4Interface) for x in (pnet,snet)):
            raise ValueError()
    except (TypeError,KeyError,ValueError) as ex:
        raise ValueError('DHCP: indirizzi gateway CIDR non validi') from ex
    if (not pnet.ip.is_private or not snet.ip.is_private or
            not 8 <= pnet.network.prefixlen <= 30 or not 8 <= snet.network.prefixlen <= 30):
        raise ValueError('DHCP: reti private con prefisso /8-/30 obbligatorie')
    if pnet.network.overlaps(snet.network):
        raise ValueError('DHCP: subnet sovrapposte, vietato doppio DHCP sulla stessa rete')
    def pool(config, nic):
        lo,hi,gw=(_ip(config[k]) for k in ('start','end','gateway'))
        if not all(x in nic.network for x in (lo,hi,gw)) or not (int(lo)<=int(hi)):
            raise ValueError('DHCP: pool/gateway fuori subnet o invertiti')
        if any(int(lo)<=int(x)<=int(hi) for x in (gw,nic.ip)):
            raise ValueError('DHCP: pool include gateway o server DHCP')
        if lo==nic.network.network_address or hi==nic.network.broadcast_address:
            raise ValueError('DHCP: pool include network/broadcast')
        return str(lo),str(hi),str(gw)
    plo,phi,pgw=pool(primary,pnet)
    slo,shi,sgw=pool(secondary,snet)
    dns = secondary.get('dns',str(snet.ip))
    dns_ip=_ip(dns)
    if dns_ip not in snet.network and dns_ip not in pnet.network:
        raise ValueError('DHCP secondario: DNS non raggiungibile tramite reti previste')
    config = ('# IPTM 5.4.3 - BOZZA, non installare senza verifica UDP/67 e isolamento L2\n'
              'port=0\n'
              'interface='+n2+'\n'
              'bind-dynamic\n'
              'dhcp-range='+slo+','+shi+',12h\n'
              'dhcp-option=option:router,'+sgw+'\n'
              'dhcp-option=option:dns-server,'+str(dns_ip)+'\n'
              'dhcp-leasefile=/var/lib/iptm-dhcp-secondary.leases\n')
    api_patch = pihole_dhcp_patch({'active':True,'start':plo,'end':phi,
                                   'router':pgw,'netmask':str(pnet.network.netmask)})
    return {'valid': True, 'primary_api':{'method':'PATCH','path':'/api/config',
                                            'payload':api_patch,'apply_enabled':False}, 'primary': {'provider':'pihole-FTL-v6', 'interface':n1,
            'network':str(pnet.network), 'pool':[plo,phi], 'gateway':pgw},
            'secondary': {'provider':'dnsmasq-dhcp-only','interface':n2,'network':str(snet.network),
             'pool':[slo,shi], 'gateway':sgw, 'server_ip':str(snet.ip), 'dns':str(dns_ip)},
            'secondary_config_preview':config,
            'requirements':['Pi-hole v6 active/healthy','disjoint physical L2 or proven VLAN isolation',
                            'UDP 67 binding verified on both services','no other DHCP servers on either segment',
                            'router DHCP disabled in both segments','DNS accessible from secondary VLAN',
                            'confirmed console and rollback before activation'],
            'execution_enabled': False}



def validate_dhcp_reservations(
    entries,
    *,
    address: str,
    start: str,
    end: str,
    gateway: str,
    allow_in_pool: bool = False,
    max_entries: int = 256,
) -> dict:
    """Validate static DHCP host reservations against a LAN/subnet and pool.

    Returns structured errors so the UI can show actionable messages.
    Does not write configuration or contact Pi-hole.
    """
    errors: list[dict] = []
    warnings: list[dict] = []
    if not isinstance(entries, list):
        raise ValueError('DHCP reservation: lista host obbligatoria')
    if len(entries) > max_entries:
        raise ValueError(f'DHCP reservation: massimo {max_entries} voci')
    try:
        iface = ipaddress.ip_interface(address)
        if not isinstance(iface, ipaddress.IPv4Interface):
            raise ValueError()
        net = iface.network
        pool_lo = _ip(start)
        pool_hi = _ip(end)
        gw = _ip(gateway)
        server = iface.ip
    except (TypeError, ValueError) as exc:
        raise ValueError('DHCP reservation: subnet/pool/gateway non validi') from exc
    if not net.is_private or not 8 <= net.prefixlen <= 30:
        raise ValueError('DHCP reservation: rete privata /8-/30 obbligatoria')
    if pool_lo not in net or pool_hi not in net or int(pool_lo) > int(pool_hi):
        raise ValueError('DHCP reservation: pool fuori subnet o invertito')

    seen_mac: set[str] = set()
    seen_ip: set[str] = set()
    seen_host: set[str] = set()
    normalized: list[dict] = []
    host_re = re.compile(r'^(?=.{1,63}$)[A-Za-z0-9](?:[A-Za-z0-9-]{0,61}[A-Za-z0-9])?$')
    mac_re = re.compile(r'^(?:[0-9A-Fa-f]{2}:){5}[0-9A-Fa-f]{2}$')

    for index, row in enumerate(entries):
        if not isinstance(row, dict):
            errors.append({'code': 'row-type', 'index': index, 'message': 'Voce non oggetto'})
            continue
        unknown = set(row) - {'mac', 'ip', 'hostname', 'name', 'comment'}
        if unknown:
            errors.append({
                'code': 'unknown-field',
                'index': index,
                'message': 'Campi non supportati: ' + ','.join(sorted(unknown)),
            })
            continue
        mac = str(row.get('mac') or '').strip().lower()
        ip_s = str(row.get('ip') or '').strip()
        host = str(row.get('hostname') or row.get('name') or '').strip()
        comment = str(row.get('comment') or '').strip()
        if not mac or not mac_re.fullmatch(mac):
            errors.append({'code': 'mac-invalid', 'index': index, 'message': f'MAC non valido: {mac or "(vuoto)"}'})
            continue
        try:
            ip = _ip(ip_s)
        except ValueError:
            errors.append({'code': 'ip-invalid', 'index': index, 'message': f'IP non valido: {ip_s or "(vuoto)"}'})
            continue
        if ip not in net:
            errors.append({'code': 'ip-outside-subnet', 'index': index, 'message': f'{ip} fuori dalla subnet {net}'})
            continue
        if ip in (net.network_address, net.broadcast_address):
            errors.append({'code': 'ip-network-broadcast', 'index': index, 'message': f'{ip} è network/broadcast'})
            continue
        if ip in (gw, server):
            errors.append({'code': 'ip-gateway-server', 'index': index, 'message': f'{ip} coincide con gateway o server DHCP'})
            continue
        if int(pool_lo) <= int(ip) <= int(pool_hi):
            if allow_in_pool:
                warnings.append({
                    'code': 'ip-in-pool',
                    'index': index,
                    'message': f'{ip} è dentro il pool dinamico {pool_lo}-{pool_hi}',
                })
            else:
                errors.append({
                    'code': 'ip-in-pool',
                    'index': index,
                    'message': f'{ip} è dentro il pool dinamico {pool_lo}-{pool_hi}: scegli un IP fuori range o restringi il pool',
                })
                continue
        if mac in seen_mac:
            errors.append({'code': 'mac-duplicate', 'index': index, 'message': f'MAC duplicato: {mac}'})
            continue
        if str(ip) in seen_ip:
            errors.append({'code': 'ip-duplicate', 'index': index, 'message': f'IP duplicato: {ip}'})
            continue
        if host:
            if not host_re.fullmatch(host) or host.lower() in ('localhost', 'broadcasthost'):
                errors.append({'code': 'hostname-invalid', 'index': index, 'message': f'Hostname non valido: {host}'})
                continue
            key = host.lower()
            if key in seen_host:
                errors.append({'code': 'hostname-duplicate', 'index': index, 'message': f'Hostname duplicato: {host}'})
                continue
            seen_host.add(key)
        if comment and (len(comment) > 80 or any(c in comment for c in '\n\r\x00')):
            errors.append({'code': 'comment-invalid', 'index': index, 'message': 'Commento troppo lungo o non testuale'})
            continue
        seen_mac.add(mac)
        seen_ip.add(str(ip))
        item = {'mac': mac, 'ip': str(ip)}
        if host:
            item['hostname'] = host
        if comment:
            item['comment'] = comment
        normalized.append(item)

    ok = not errors
    return {
        'ok': ok,
        'reservations': normalized,
        'count': len(normalized),
        'errors': errors,
        'warnings': warnings,
        'subnet': str(net),
        'pool': {'start': str(pool_lo), 'end': str(pool_hi)},
        'gateway': str(gw),
        'server': str(server),
    }



PIHOLE_DHCP_CONFIG = Path('/etc/pihole/pihole.toml')
IPTM_DHCP_STATE = Path('/var/lib/iptm-dhcp-reservations')
DHCP_CONFIG_MAX = 2 * 1024 * 1024
DHCP_ARG_MAX = 120 * 1024
DHCP_MAC_RE = re.compile(r'^(?:[0-9a-f]{2}:){5}[0-9a-f]{2}$', re.I)


def _dhcp_existing_hosts() -> list[str]:
    path = PIHOLE_DHCP_CONFIG
    owners = {0}
    try:
        owners.add(pwd.getpwnam('pihole').pw_uid)
    except KeyError:
        pass
    try:
        raw,_ = read_root_file(path.parent,path.name,max_bytes=DHCP_CONFIG_MAX,owners=owners)
        data = tomllib.loads(raw.decode('utf-8','strict'))
        entries = data['dhcp']['hosts']
    except (OSError, ValueError, KeyError, TypeError, tomllib.TOMLDecodeError) as exc:
        raise ValueError('Pi-hole: impossibile leggere dhcp.hosts da pihole.toml in sicurezza') from exc
    if not isinstance(entries, list) or len(entries) > 2048 or not all(isinstance(x, str) and '\n' not in x and '\r' not in x and len(x) <= 256 for x in entries):
        raise ValueError('Pi-hole: formato dhcp.hosts non supportato; non sovrascrivo')
    return entries


def _dhcp_host_identity(text: str) -> tuple[str, str | None]:
    parts = [x.strip() for x in text.split(',')]
    mac = parts[0].lower()
    if not DHCP_MAC_RE.fullmatch(mac):
        raise ValueError('Pi-hole: reservation esistente con MAC non riconosciuto; modifica dalla UI Pi-hole')
    ip = None
    for part in parts[1:]:
        try:
            value = str(ipaddress.IPv4Address(part))
        except ipaddress.AddressValueError:
            continue
        if ip is not None:
            raise ValueError('Pi-hole: reservation esistente con più IP; merge non sicuro')
        ip = value
    return mac, ip


def _dhcp_merge_hosts(previous: list[str], requested: list[dict]) -> tuple[list[str], int]:
    by_mac: dict[str, tuple[str | None, str]] = {}
    by_ip: dict[str, str] = {}
    for raw in previous:
        mac, ip = _dhcp_host_identity(raw)
        if mac in by_mac:
            raise ValueError('Pi-hole: MAC duplicato già presente; correzione necessaria in Pi-hole')
        if ip is not None and ip in by_ip:
            raise ValueError('Pi-hole: IP duplicato già presente; correzione necessaria in Pi-hole')
        by_mac[mac] = (ip, raw)
        if ip is not None:
            by_ip[ip] = mac
    merged = previous.copy()
    additions = 0
    for row in requested:
        mac = row['mac'].lower()
        ip = row['ip']
        if mac in by_mac:
            if by_mac[mac][0] != ip:
                raise ValueError('Pi-hole: MAC ' + mac + ' già associato a un IP diverso; aggiornalo manualmente in Pi-hole')
            # Existing host (including tags, lease and hostname) is preserved byte for byte.
            continue
        if ip in by_ip:
            raise ValueError('Pi-hole: IP ' + ip + ' già assegnato a un altro MAC; merge annullato')
        item = mac + ',' + ip
        if row.get('hostname'):
            item += ',' + row['hostname']
        merged.append(item)
        by_mac[mac] = (ip, item)
        by_ip[ip] = mac
        additions += 1
    if len(merged) > 2048:
        raise ValueError('Pi-hole: troppe prenotazioni DHCP; nessuna scrittura')
    return merged, additions


def _dhcp_payload(hosts: list[str]) -> str:
    value=json.dumps(hosts,separators=(',', ':'),ensure_ascii=True)
    if len(value.encode('utf-8')) > DHCP_ARG_MAX:
        raise ValueError('Pi-hole: elenco troppo grande per la CLI; nessuna scrittura DHCP')
    return value


def _dhcp_write_backup(previous: list[str]) -> str:
    backup = IPTM_DHCP_STATE / 'backups'
    dfd = trusted_directory(backup, create=True, private=True)
    name = 'hosts-' + str(int(time.time())) + '-' + os.urandom(6).hex() + '.json'
    try:
        flags = os.O_WRONLY | os.O_CREAT | os.O_EXCL | os.O_NOFOLLOW | os.O_CLOEXEC
        fd = os.open(name,flags,0o600,dir_fd=dfd)
        try:
            with os.fdopen(fd,'w',encoding='utf-8') as file:
                os.fchmod(file.fileno(),0o600)
                json.dump(previous,file,separators=(',', ':'),ensure_ascii=False)
                file.flush()
                os.fsync(file.fileno())
            os.fsync(dfd)
        except BaseException:
            os.unlink(name,dir_fd=dfd)
            raise
    finally:
        os.close(dfd)
    return str(backup/name)


def apply_dhcp_reservations(
    entries,
    *,
    address: str,
    start: str,
    end: str,
    gateway: str,
    allow_in_pool: bool = False,
    mode: str = 'check',
) -> dict:
    """Check or merge DHCP reservations without deleting existing Pi-hole hosts.

    An IPTM-only advisory lock prevents simultaneous IPTM writes. Other Pi-hole
    interfaces may still write concurrently; read-back rejects mismatches and
    restores only when the resulting state can be identified safely.
    """
    if mode not in ('check', 'apply'):
        raise ValueError('DHCP reservation: mode deve essere check o apply')
    if type(allow_in_pool) is not bool:
        raise ValueError('DHCP reservation: allow_in_pool deve essere booleano')
    result = validate_dhcp_reservations(
        entries, address=address, start=start, end=end, gateway=gateway,
        allow_in_pool=allow_in_pool,
    )
    result.update({'applied': False, 'mode': mode})
    if not result.get('ok') or mode != 'apply':
        return result
    if os.geteuid() != 0:
        raise ValueError('DHCP reservation apply: richiede root')
    if not shutil.which('pihole-FTL'):
        raise ValueError('DHCP reservation apply: pihole-FTL non trovato')
    base = IPTM_DHCP_STATE
    os.close(trusted_directory(base,create=True,private=True))
    try:
        fd=acquire_domain_lock(base/'dhcp-reservations.lock',nonblocking=True)
    except BlockingIOError as exc:
        raise ValueError('IPTM: altra applicazione DHCP in corso; riprova') from exc
    try:
        previous = _dhcp_existing_hosts()
        merged, additions = _dhcp_merge_hosts(previous, result['reservations'])
        result['hosts_preserved'] = len(previous)
        result['hosts_added'] = additions
        result['hosts_written'] = len(merged)
        if additions == 0:
            result['applied'] = True
            result['unchanged'] = True
            return result
        next_payload=_dhcp_payload(merged)
        previous_payload=_dhcp_payload(previous)
        # Ensure local FTL is reachable; its human-facing printout is NOT a
        # machine-readable array and cannot be used for lossless merge.
        probe_rc, _ = command(['pihole-FTL', '--config', 'dhcp.hosts'], timeout=5)
        if probe_rc != 0:
            raise ValueError('Pi-hole: FTL non disponibile; nessuna scrittura')
        backup = _dhcp_write_backup(previous)
        result['backup'] = backup
        if _dhcp_existing_hosts() != previous:
            raise ValueError('Pi-hole: dhcp.hosts modificato durante il controllo; riprova')
        rc, _ = command(['pihole-FTL', '--config', 'dhcp.hosts', next_payload], timeout=10)
        # Even a failing CLI command may have changed persistent config.
        try:
            effective = _dhcp_existing_hosts()
        except ValueError as _cause672:
            raise ValueError('Pi-hole: lettura dopo applicazione fallita; backup salvato in ' + backup + ', necessario controllo manuale') from _cause672
        if rc != 0 or effective != merged:
            if effective != previous and effective != merged:
                raise ValueError('Pi-hole: modifica concorrente o inattesa; backup ' + backup + '. NON sovrascrivo modifiche esterne: controlla manualmente')
            if effective == merged:
                rb_rc, _ = command(['pihole-FTL', '--config', 'dhcp.hosts', previous_payload], timeout=10)
                if rb_rc != 0 or _dhcp_existing_hosts() != previous:
                    raise ValueError('Pi-hole: RIPRISTINO DHCP FALLITO; backup in ' + backup + '. Intervento da console necessario')
            raise ValueError('Pi-hole: scrittura o verifica DHCP fallita, configurazione precedente preservata')
        result['applied'] = True
        return result
    except BlockingIOError as exc:
        raise ValueError('IPTM: altra applicazione DHCP in corso; riprova') from exc
    finally:
        os.close(fd)


def pihole_dhcp_patch(plan: dict) -> dict:
    """Only allow well-typed, bounded DHCP fields. Never patch hosts/dns interface."""
    if set(plan) != {'active','start','end','router','netmask'} or type(plan['active']) is not bool:
        raise ValueError('Schema PATCH Pi-hole ristretto al DHCP')
    net = ipaddress.ip_network('0.0.0.0/'+plan['netmask'])
    if not 8 <= net.prefixlen <= 30:
        raise ValueError('Pi-hole: netmask DHCP non valida')
    start,end,router=(_ip(plan[k]) for k in ('start','end','router'))
    if not (start<=end and not start<=router<=end and
            router in ipaddress.ip_network(f'{router}/{net.prefixlen}',strict=False) and
            start in ipaddress.ip_network(f'{router}/{net.prefixlen}',strict=False) and
            end in ipaddress.ip_network(f'{router}/{net.prefixlen}',strict=False)):
        raise ValueError('Pi-hole: intervallo e gateway non compatibili')
    return {'config':{'dhcp':{'active':plan['active'],'start':str(start),
                              'end':str(end),'router':str(router),'netmask':str(net.netmask)}}}


def change_impact(report: dict, rename: dict[str,str] | None = None) -> dict:
    """Explicit dependency graph and rollback requirements, zero shell substitutions."""
    names={x['name'] for x in report.get('interfaces',[]) if 'name' in x}
    rename=rename or {}
    if not isinstance(rename,dict) or any(a not in names or not isinstance(b,str) or not IFACE_RE.fullmatch(b) or a==b for a,b in rename.items()):
        raise ValueError('Mappatura rename non valida')
    if len(set(rename.values()))!=len(rename) or any(b in names and b not in rename for b in rename.values()):
        raise ValueError('Rename collide con una interfaccia esistente')
    affected={a:report.get('references',{}).get(a,[]) for a in rename}
    steps=[{'stage':'01-inventory','mode':'read-only','detail':'Acquisire link/route/rule, DNS e processi DHCP e tutti i file citanti le NIC'},
           {'stage':'02-preflight','mode':'read-only','detail':'Verificare manager owner, bonding, subnet, L2, UDP67, gateway, SSH e DNS'},
           {'stage':'03-backup','mode':'root-console','detail':'Backup cifrato o offline dei file, snapshot iptables/ip rule/ip route e configurazione gestori'},
           {'stage':'04-migration','mode':'NOT IMPLEMENTED','detail':'Rendere coerenti per-service i riferimenti: prima componenti inattivi, poi NIC e policy'},
           {'stage':'05-verify','mode':'NOT IMPLEMENTED','detail':'Verificare DHCP, DNS Pi-hole, routing simmetrico, accesso LAN/SSH, servizi e VPN'},
           {'stage':'06-confirm','mode':'NOT IMPLEMENTED','detail':'Conferma esplicita con scadenza e watchdog di rollback persistente'}]
    return {'steps':steps, 'referenced_files':affected, 'blockers':report.get('warnings',[]),
            'safe_to_apply': False, 'execution_enabled':False,
            'note':'Nessuna riconfigurazione automatica o promessa di continuità; richiede console e watchdog.'}


def pihole_dhcp_local(*, root: Path = Path('/'), config: dict | None = None) -> dict:
    """Read-only Pi-hole DHCP configuration. Whitelisted fields only.

    Prefer the on-host Pi-hole v6 CLI for effective values. TOML is a
    configuration fallback, not proof of a running DHCP service. Never export
    passwords or arbitrary TOML fields. No requests or writes to FTL.
    """
    keys=('active','start','end','router','netmask')
    dns_keys=('interface','listeningMode')
    values={}
    source='unavailable'
    dns_fields={}
    file=root/'etc/pihole/pihole.toml'
    if config is not None:
        raw=config.get('dhcp', {}) if isinstance(config, dict) else {}
        dns_fields=config.get('dns', {}) if isinstance(config.get('dns', {}),dict) else {}
        if isinstance(raw, dict):
            values={key:raw[key] for key in keys if key in raw}
            source='fixture'
    elif file.is_file() and not file.is_symlink():
        try:
            import tomllib
            with file.open('rb') as stream:
                cfg=tomllib.load(stream)
            dns_fields=cfg.get('dns', {}) if isinstance(cfg.get('dns',{}),dict) else {}
            raw=cfg.get('dhcp', {})
            if isinstance(raw,dict):
                values={key:raw[key] for key in keys if key in raw}
                source='pihole.toml'
        except (OSError,ValueError,ImportError):
            pass
    if config is None and root==Path('/') and shutil.which('pihole-FTL'):
        cli_values={}
        for key in keys:
            rc,out=command(['pihole-FTL','--config','dhcp.'+key],timeout=2)
            if rc:continue
            line=out.strip().splitlines()[-1].strip() if out.strip() else ''
            # Accept either a bare value or 'dhcp.start = "..."'. Never
            # trust a long or multiline response from an unexpected binary.
            if len(line)>100:continue
            if '=' in line: line=line.rsplit('=',1)[1].strip()
            line=line.strip().strip(chr(34)).strip(chr(39))
            if key=='active':
                if line.lower() in ('true','false'): cli_values[key]=line.lower()=='true'
            elif re.fullmatch(r'[0-9.]{7,16}',line):
                try: cli_values[key]=str(ipaddress.IPv4Address(line))
                except ValueError: pass
        if len(cli_values)==len(keys):
            values=cli_values
            source='pihole-ftl-cli'
        for key in dns_keys:
            rc,out=command(['pihole-FTL','--config','dns.'+key],timeout=2)
            if rc or len(out)>512:continue
            line=out.strip().splitlines()[-1].strip() if out.strip() else ''
            if '=' in line:line=line.rsplit('=',1)[1].strip()
            line=line.strip().strip(chr(34)).strip(chr(39))
            if key=='interface' and (line=='' or IFACE_RE.fullmatch(line)):
                dns_fields[key]=line
            elif key=='listeningMode' and re.fullmatch(r'[A-Za-z0-9_-]{1,32}',line):
                dns_fields[key]=line
    result={'ok':bool(values),'source':source,'verified_live':source=='pihole-ftl-cli',
            'fields':{},'writes_enabled':False}
    for key in keys:
        value=values.get(key)
        if key=='active' and type(value) is bool:
            result['fields'][key]=value
        elif key!='active' and isinstance(value,str) and len(value)<32:
            try:result['fields'][key]=str(ipaddress.IPv4Address(value))
            except ValueError:pass
    if isinstance(dns_fields.get('interface'),str):
        value=dns_fields['interface']
        if value=='' or IFACE_RE.fullmatch(value):result['fields']['interface']=value
    if isinstance(dns_fields.get('listeningMode'),str):
        result['fields']['listening_mode']=dns_fields['listeningMode'][:32]
    result['interface_explicit']=bool(result['fields'].get('interface'))
    result['dhcp_iface_source']='dns.interface (imposta anche l’interfaccia DNS)' if 'interface' in result['fields'] else 'non verificato'
    if source=='pihole.toml':
        result['note']='Configurazione locale letta; confermare eventuali override FTL/env prima di applicare'
    return result


def pihole_api_probe(*, port: int = 8089) -> dict:
    """Probe only the loopback API. No password transmission and never a PATCH."""
    from urllib.error import HTTPError, URLError
    from urllib.request import Request, HTTPHandler, HTTPRedirectHandler, build_opener
    if not isinstance(port, int) or port < 1 or port > 65535:
        raise ValueError('Porta API fuori intervallo')
    url = f'http://127.0.0.1:{port}/api/config/dhcp'
    class NoRedirect(HTTPRedirectHandler):
        def redirect_request(self, request, fp, code, msg, headers, newurl):
            return None  # Never follow HTTP redirects to remote hosts.
    opener=build_opener(HTTPHandler(),NoRedirect())
    try:
        with opener.open(Request(url, method='GET'), timeout=2.5) as response:
            body=response.read(4096)
            try: obj=json.loads(body)
            except ValueError: obj={}
            return {'reachable':True, 'http_status':response.status,
                    'api_v6_dhcp':isinstance(obj,dict) and ('config' in obj or 'dhcp' in obj),
                    'auth_required':False,'writes_enabled':False}
    except HTTPError as exc:
        return {'reachable':True,'http_status':exc.code,'auth_required':exc.code in (401,403),
                'writes_enabled':False}
    except (URLError,OSError,TimeoutError):
        return {'reachable':False,'http_status':None,'writes_enabled':False}


# DHCP socket and manager probes (fail closed; no network changes).
IFNAME = re.compile(r'^[A-Za-z0-9][A-Za-z0-9_.-]{0,14}$')
KNOWN_DHCP = ('pihole-FTL','dnsmasq','isc-dhcp-server','kea-dhcp4-server','udhcpd')
class SafetyError(RuntimeError):
    pass


def invoke(argv, *, timeout=4):
    if not shutil.which(argv[0]):
        raise SafetyError('Comando non installato: '+argv[0])
    try:
        p = capture(argv, timeout=timeout, stdout_limit=65536)
    except (OSError, subprocess.TimeoutExpired) as exc:
        raise SafetyError('Probe fallita: '+argv[0]) from exc
    if p.returncode:
        raise SafetyError('Probe exit non zero: '+argv[0])
    return p.stdout[:65536]


def parse_dhcp_sockets(stdout: str) -> list[dict]:
    """Parse ss -H -u -l -n -p, retaining only UDP port 67 sockets.

    ss usually prints e.g. 'UNCONN 0 0 0.0.0.0:67 0.0.0.0:* users:...'.
    UDP 67 with wildcard address is unsafe for a second DHCP binding.
    """
    if not isinstance(stdout, str) or len(stdout) > 65536:
        raise SafetyError('Output socket non valido')
    rows = []
    for line in stdout.splitlines():
        fields = line.split(None, 6)
        if len(fields) < 5 or not fields[0].startswith(('UNCONN','ESTAB')):
            continue
        endpoint = fields[3]
        if not re.search(r':67$', endpoint):
            continue
        match=re.search(r'%([A-Za-z0-9_.:-]{1,15}):67$',endpoint)
        rows.append({'local':endpoint, 'interface_scope':match.group(1) if match else '',
                     'wildcard':endpoint.startswith(('0.0.0.0:', '*:', '[::]:', ':::')),
                     'process':(fields[5][:200] if len(fields) > 5 else '')})
    return rows


def dhcp_preflight(primary_iface: str, secondary_iface: str, *, sockets: str | None = None,
                   active_services: dict | None = None) -> dict:
    if (not isinstance(primary_iface, str) or not isinstance(secondary_iface, str)
        or not IFNAME.fullmatch(primary_iface) or not IFNAME.fullmatch(secondary_iface)
        or primary_iface == secondary_iface):
        raise SafetyError('Le interfacce DHCP devono essere differenti')
    data = sockets if sockets is not None else invoke(['ss','-H','-u','-l','-n','-p'])
    entries = parse_dhcp_sockets(data)
    if active_services is None:
        active_services = {}
        for name in KNOWN_DHCP:
            try:
                active_services[name] = invoke(['systemctl','is-active',name]).strip()=='active'
            except SafetyError:
                active_services[name] = False
    blockers = []
    if not active_services.get('pihole-FTL'):
        blockers.append('Pi-hole FTL non risulta attivo')
    for name in KNOWN_DHCP:
        if name!='pihole-FTL' and active_services.get(name):
            blockers.append('Altro DHCP attivo: '+name)
    if not entries:
        blockers.append('Nessun listener DHCP primario verificabile su UDP 67')
    if any(x['wildcard'] for x in entries):
        blockers.append('DHCP UDP 67 su indirizzo wildcard; binding secondario non isolabile con certezza')
    # Requiring a known listener is safer than assuming Pi-hole is bound correctly.
    if not any('pihole-FTL' in x['process'] for x in entries):
        blockers.append('Socket UDP 67 non attribuibile con certezza a Pi-hole FTL')
    for row in entries:
        if 'pihole-FTL' in row['process'] and row['interface_scope'] and row['interface_scope']!=primary_iface:
            blockers.append('Pi-hole DHCP non limitato al master '+primary_iface)
        if row['interface_scope']==secondary_iface:
            blockers.append('La NIC secondaria ha già un listener DHCP: '+secondary_iface)
    return {'version':VERSION, 'primary':primary_iface, 'secondary':secondary_iface,
            'sockets':entries, 'blockers':sorted(set(blockers)),
            'can_start_secondary':not blockers, 'applied':False}


def interface_owners(ifname: str, *, nmcli: str | None = None, networkd: str | None = None,
                     interfaces_file: str | None = None) -> dict:
    if not isinstance(ifname, str) or not IFNAME.fullmatch(ifname):
        raise SafetyError('Nome NIC non valido')
    if nmcli is None:
        try:nmcli = invoke(['nmcli','-t','-f','DEVICE,STATE,CONNECTION','device','status'])
        except SafetyError:nmcli = ''
    if networkd is None:
        try:networkd = invoke(['networkctl','status',ifname,'--no-pager'])
        except SafetyError:networkd = ''
    if interfaces_file is None:
        try: interfaces_file = Path('/etc/network/interfaces').read_text(errors='replace')[:65536]
        except OSError: interfaces_file = ''
    nm = []
    for line in nmcli.splitlines():
        # nmcli escaped ':' in connection names; device name is always first.
        if line.split(':',1)[0] == ifname:
            nm.append(line[:200])
    ifup = bool(re.search(r'(?m)^\s*iface\s+'+re.escape(ifname)+r'\s+inet(?:6)?\s+',interfaces_file))
    nd = bool(re.search(r'(?i)Network File\s*:',networkd))
    return {'interface':ifname,'networkmanager':nm,'ifupdown':ifup,
            'networkd_configuration':nd,
            'conflict':bool(nm and (ifup or nd)), 'mode':'read-only'}



# Native NetworkManager integration, limited to *spare physical NICs*.  No
# bond member, default gateway or management-client path may be disrupted.
# device down is never a substitute for a coordinated network transaction.
def nm_safety(name: str, *, client: str = '', links: list | None = None,
              routes: list | None = None, pihole_iface: str | None = None) -> dict:
    if not isinstance(name,str) or not IFACE_RE.fullmatch(name):
        raise SafetyError('Nome di interfaccia non valido')
    if links is None:
        links=_json_command(['ip','-j','link','show'])
    if routes is None:
        routes=_json_command(['ip','-j','route','show','table','main'])
    record=next((r for r in links if isinstance(r,dict) and r.get('ifname')==name),None)
    if not record:raise SafetyError('Interfaccia non rilevata dal kernel')
    kind=(record.get('linkinfo') or {}).get('info_kind','')
    sysdev=Path('/sys/class/net')/name
    physical=record.get('physical') is True or (sysdev/'device').exists()
    reasons=[]
    if not physical:reasons.append('non è una NIC fisica indipendente')
    if record.get('master'):reasons.append('porta slave di '+str(record['master']))
    if kind in ('bond','bridge','vlan','veth','wireguard','tun','dummy'):reasons.append('interfaccia virtuale protetta')
    if any(r.get('dst')=='default' and r.get('dev')==name for r in routes if isinstance(r,dict)):
        reasons.append('porta della route predefinita')
    if pihole_iface is None:
        pihole_iface=pihole_dhcp_local()['fields'].get('interface','')
    if pihole_iface==name:reasons.append('interfaccia primaria Pi-hole')
    # If FTL auto-detects, only permit operations on a truly spare physical NIC
    # distinct from any interface holding a configured local address.
    if not pihole_iface and _json_command(['ip','-j','-4','addr','show','dev',name]):
        addresses=_json_command(['ip','-j','-4','addr','show','dev',name])
        if any(row.get('addr_info') for row in addresses if isinstance(row,dict)):
            reasons.append('Pi-hole è in auto-rilevamento e questa NIC ha indirizzi')
    if client:
        try:
            address=ipaddress.ip_address(client)
            if address.version!=4:reasons.append('sessione IPv6 non verificabile')
            else:
                table=_json_command(['ip','-j','route','get',str(address)])
                if not table:reasons.append('route verso il client non verificabile')
                elif any(r.get('dev')==name for r in table if isinstance(r,dict)):
                    reasons.append('sessione amministrativa passa da questa NIC')
        except ValueError:reasons.append('indirizzo IP client non valido')
    else:reasons.append('client amministrativo non identificato')
    # Inventory only: the GUI must not offer an unusable Up button before an
    # IPTM-owned, offline NetworkManager profile exists.
    profile_rc, profile_iface = command(['nmcli','-g','connection.interface-name',
                                        'connection','show','iptm-secondary-'+name],timeout=2)
    profile_present = profile_rc==0 and profile_iface.strip()==name
    profile_info={}
    if profile_present:
        for key,label in [('ipv4.addresses','profile_ipv4'),('802-3-ethernet.mtu','profile_mtu'),
                          ('ipv4.route-metric','profile_metric')]:
            prc, value=command(['nmcli','-g',key,'connection','show','iptm-secondary-'+name],timeout=2)
            if prc==0:profile_info[label]=value.strip()
    return {'ok':True,'interface':name,'safe_to_disconnect':not reasons,
            'managed_profile':profile_present,'blockers':reasons,
            'bond_member':bool(record.get('master')),'bond_master':str(record.get('master') or ''),
            'carrier':record.get('operstate'),
            **profile_info,
            'note':'Il controllo protegge la sessione corrente, non garantisce accesso alternativo.'}


def nm_manage(action: str, name: str, client: str, *, checker=None, executor=None) -> dict:
    if action not in ('up','down'):raise SafetyError('Comando NetworkManager non autorizzato')
    check=(checker or nm_safety)(name,client=client)
    if not check.get('safe_to_disconnect'):
        raise SafetyError('Operazione bloccata: '+', '.join(check.get('blockers',[])))
    if action=='up':
        pihole=pihole_dhcp_local()
        if pihole.get('fields',{}).get('active') and not pihole.get('fields',{}).get('interface'):
            raise SafetyError('Pi-hole DHCP in auto-rilevamento: vincolare dns.interface al master prima di attivare una NIC')
        # A port can be configured while unplugged, but NM cannot turn a
        # missing physical carrier into a working link.
        if executor is None:
            carrier=Path('/sys/class/net')/name/'carrier'
            try:ready=carrier.read_text().strip()=='1'
            except OSError:ready=False
            if not ready:raise SafetyError('Cavo non collegato: profilo salvato ma interfaccia non attivabile')
    if not shutil.which('nmcli'):
        raise SafetyError('NetworkManager/nmcli non installato')
    if command(['systemctl','is-active','NetworkManager'],timeout=2)!=(0,'active\n'):
        raise SafetyError('NetworkManager non risulta attivo')
    # Only activate the unique profile created by this module. A pre-existing
    # Ethernet profile might contain a default route, DHCP client or autoconnect
    # rules: "nmcli device up" could silently select it and steal the gateway.
    profile='iptm-secondary-'+name
    p=capture(['nmcli', '-g', 'connection.id', 'connection', 'show', profile], timeout=3, text=False, stdout_limit=1048576, stderr_limit=262144)
    if p.returncode!=0:
        raise SafetyError('Profilo IPTM non presente: creare prima Configura offline')
    values={}
    for key in ('connection.interface-name','ipv4.never-default','ipv4.method','connection.autoconnect'):
        rc,out=command(['nmcli','-g',key,'connection','show',profile],timeout=3)
        if rc:raise SafetyError('Impossibile verificare il profilo NM: '+key)
        values[key]=out.strip().lower()
    if (values['connection.interface-name']!=name.lower() or
        values['ipv4.never-default'] not in ('yes','true') or
        values['ipv4.method']!='manual' or
        values['connection.autoconnect'] not in ('no','false')):
        raise SafetyError('Profilo IPTM alterato o con rischio route/autoconnect')
    call=executor or invoke
    if executor is None:
        rc,current=command(['nmcli','-g','GENERAL.CONNECTION','device','show',name],timeout=3)
        if rc:raise SafetyError('Connessione attiva non verificabile')
        current=current.strip()
        if action=='down' and current!=profile:
            raise SafetyError('Disconnessione rifiutata: NetworkManager non sta usando il profilo IPTM')
        if action=='up' and current not in ('','--',profile):
            raise SafetyError('Un altro profilo NetworkManager è attivo sulla scheda')
    if action=='up':
        call(['nmcli','--wait','8','connection','up','id',profile,'ifname',name],timeout=12)
    else:
        call(['nmcli','--wait','8','connection','down','id',profile],timeout=12)
    if executor is None:
        # After the subprocess completes, NM must report the expected state.
        code,reported=command(['nmcli','-g','GENERAL.CONNECTION','device','show',name],timeout=3)
        if code or (action=='up' and reported.strip()!=profile) or (action=='down' and reported.strip()==profile):
            raise SafetyError('NetworkManager non conferma il nuovo stato; controlla la scheda')
    return {'ok':True,'interface':name,'operation':action,'applied':True,
            'dhcp_started':False,'warning':'NetworkManager verificato; nessun server DHCP è stato modificato'}


def nm_prepare(name: str, client: str, cidr: str, *, checker=None, executor=None,
               addresses: list | None = None) -> dict:
    """Provision an OFFLINE, non-autoconnecting NM profile for a spare port.

    Does not bring a link up; fails if any live address or overlapping subnet
    already exists. Never accepts a gateway or DNS override from the web.
    """
    status=(checker or nm_safety)(name,client=client)
    if not status.get('safe_to_disconnect'):
        raise SafetyError('Interfaccia protetta: '+', '.join(status.get('blockers',[])))
    if not isinstance(cidr,str) or len(cidr)>32:
        raise SafetyError('CIDR non valido')
    try:
        selected=ipaddress.IPv4Interface(cidr)
        if (not selected.ip.is_private or not 8<=selected.network.prefixlen<=30 or
            selected.ip in (selected.network.network_address,selected.network.broadcast_address)):
            raise ValueError()
    except ValueError as exc:
        raise SafetyError('Indirizzo secondario privato /8–/30 richiesto') from exc
    addresses = addresses if addresses is not None else _json_command(['ip','-j','-4','addr','show'])
    for entry in addresses:
        if not isinstance(entry,dict):continue
        for item in entry.get('addr_info',[]):
            try:
                other=ipaddress.IPv4Interface(item['local']+'/'+str(item['prefixlen']))
            except (KeyError,TypeError,ValueError):continue
            if other.network.overlaps(selected.network):
                raise SafetyError('Subnet '+str(selected.network)+' in conflitto con '+str(other.network))
    if not shutil.which('nmcli'):
        raise SafetyError('NetworkManager non installato')
    if command(['systemctl','is-active','NetworkManager'],timeout=2)!=(0,'active\n'):
        raise SafetyError('NetworkManager non attivo')
    profile='iptm-secondary-'+name
    rc,_=command(['nmcli','-g','connection.id','connection','show',profile],timeout=3)
    if rc==0:raise SafetyError('Profilo già esistente: modificare da NetworkManager, non sovrascrivere')
    call=executor or invoke
    call(['nmcli','--wait','8','connection','add','type','ethernet','ifname',name,
          'con-name',profile,'connection.autoconnect','no','ipv4.method','manual',
          'ipv4.addresses',str(selected),'ipv4.never-default','yes',
          'ipv6.method','disabled'],timeout=12)
    return {'ok':True,'profile':profile,'interface':name,'ipv4':str(selected),
            'applied':True,'activated':False,'message':'Profilo creato senza attivare la scheda o il server DHCP'}



# Curated NetworkManager operations.  Only IPTM-owned, inactive profiles on
# spare physical ports may be edited.  No web request may modify the primary
# bond/bridge, its members, routes, DNS or a currently active profile.
def _nm_profile(name: str) -> str:
    if not isinstance(name,str) or not IFACE_RE.fullmatch(name):
        raise SafetyError('Interfaccia non valida')
    return 'iptm-secondary-'+name


def nm_ipv4_list(values: Any, *, addresses: list | None = None, iface: str = '') -> list[str]:
    if not isinstance(values,list) or not 1<=len(values)<=8:
        raise SafetyError('Inserire da 1 a 8 indirizzi IPv4 CIDR')
    result=[];subnets=[]
    for raw in values:
        if not isinstance(raw,str) or len(raw)>32:
            raise SafetyError('Indirizzo IPv4 non valido')
        try:
            address=ipaddress.IPv4Interface(raw.strip())
            if not (address.ip.is_private and 8<=address.network.prefixlen<=30) or address.ip in (address.network.network_address,address.network.broadcast_address):
                raise ValueError()
        except ValueError as exc:raise SafetyError('Richiesto un IPv4 privato valido con prefisso /8–/30') from exc
        if any(address.ip == ipaddress.IPv4Interface(previous).ip for previous in result):
            raise SafetyError('Indirizzo IPv4 duplicato sulla stessa interfaccia')
        # NetworkManager supports several IPs in one subnet on a single NIC.
        # Different overlapping prefixes remain unsafe/ambiguous for the manager.
        if any(address.network.overlaps(x) and address.network != x for x in subnets):
            raise SafetyError('Sottoreti sovrapposte con maschere diverse sulla stessa scheda')
        subnets.append(address.network);result.append(str(address))
    if addresses is None:addresses=_json_command(['ip','-j','-4','addr','show'])
    if not isinstance(addresses,list):raise SafetyError('Inventario indirizzi non disponibile')
    for row in addresses:
        if not isinstance(row,dict) or row.get('ifname')==iface:continue
        for rec in row.get('addr_info',[]):
            try:other=ipaddress.IPv4Interface(str(rec['local'])+'/'+str(rec['prefixlen']))
            except (KeyError,ValueError,TypeError):continue
            if any(other.network.overlaps(x) for x in subnets):
                raise SafetyError('Subnet già utilizzata da '+str(row.get('ifname','un altro dispositivo')))
    return result


def nm_profile_save(name: str, client: str, config: dict, *, checker=None,
                    executor=None, command_func=None, addresses: list | None=None) -> dict:
    safety=(checker or nm_safety)(name,client=client)
    if not safety.get('safe_to_disconnect'):
        raise SafetyError('Scheda protetta: '+', '.join(safety.get('blockers',[])))
    if not isinstance(config,dict) or set(config)!={'ipv4','mtu','metric'}:
        raise SafetyError('Schema del profilo non valido')
    ips=nm_ipv4_list(config['ipv4'],addresses=addresses,iface=name)
    mtu=config['mtu'];metric=config['metric']
    if type(mtu) is not int or not 576<=mtu<=9000 or type(metric) is not int or not 1<=metric<=9999:
        raise SafetyError('MTU o metrica fuori intervallo')
    if not shutil.which('nmcli'):
        raise SafetyError('NetworkManager non installato')
    cmd=command_func or command
    if cmd(['systemctl','is-active','NetworkManager'],timeout=3)!=(0,'active\n'):
        raise SafetyError('NetworkManager non attivo')
    profile=_nm_profile(name)
    rc,old_iface=cmd(['nmcli','-g','connection.interface-name','connection','show',profile],timeout=3)
    exists=rc==0
    if exists and old_iface.strip()!=name:
        raise SafetyError('Profilo con identificativo IPTM non appartenente alla scheda')
    if exists:
        rc,typ=cmd(['nmcli','-g','connection.type','connection','show',profile],timeout=3)
        if rc or typ.strip()!='802-3-ethernet':
            raise SafetyError('Il profilo IPTM non è di tipo Ethernet')
        rc,controller=cmd(['nmcli','-g','connection.controller','connection','show',profile],timeout=3)
        if rc or controller.strip() not in ('','--'):
            raise SafetyError('Il profilo è già assegnato a un master')
        rc,active=cmd(['nmcli','-g','GENERAL.CONNECTION','device','show',name],timeout=3)
        if rc or active.strip()==profile:
            raise SafetyError('Profilo attivo o stato incerto: disconnettere prima di modificare')
        for key,accepted in [('ipv4.never-default',('yes','true')),('connection.autoconnect',('no','false'))]:
            rc,old=cmd(['nmcli','-g',key,'connection','show',profile],timeout=3)
            if rc or old.strip().lower() not in accepted:
                raise SafetyError('Profilo IPTM alterato: '+key)
    options=['connection.autoconnect','no','ipv4.method','manual','ipv4.addresses',','.join(ips),
             'ipv4.never-default','yes','ipv4.gateway','','ipv4.dns','','ipv4.ignore-auto-dns','yes',
             'ipv4.route-metric',str(metric),'802-3-ethernet.mtu',str(mtu),'ipv6.method','disabled']
    execute=executor or invoke
    if exists:
        execute(['nmcli','--wait','8','connection','modify',profile]+options,timeout=12)
    else:
        execute(['nmcli','--wait','8','connection','add','type','ethernet','ifname',name,
                 'con-name',profile]+options,timeout=12)
    return {'ok':True,'interface':name,'profile':profile,'addresses':ips,'mtu':mtu,
            'metric':metric,'activated':False,'dhcp_started':False,
            'message':'Profilo NetworkManager salvato, non attivato'}


def nm_bond_port(action: str, port: str, client: str, config: dict, *, checker=None,
                 executor=None, command_func=None) -> dict:
    # Bond editing via the web is deliberately limited to creating/deleting
    # OFFLINE IPTM-owned port profiles. Never reparent an active port.
    if action not in ('bond-add','bond-remove') or not isinstance(config,dict) or set(config)!={'bond'}:
        raise SafetyError('Richiesta bond non valida')
    bond=config['bond']
    if not isinstance(bond,str) or not IFACE_RE.fullmatch(bond) or bond==port:
        raise SafetyError('Nome bond non valido')
    safe=(checker or nm_safety)(port,client=client)
    if not safe.get('safe_to_disconnect'):
        raise SafetyError('Porta protetta: '+', '.join(safe.get('blockers',[])))
    cmd=command_func or command
    if cmd(['systemctl','is-active','NetworkManager'],timeout=3)!=(0,'active\n'):
        raise SafetyError('NetworkManager non attivo')
    rc,kind=cmd(['nmcli','-g','connection.type','connection','show',bond],timeout=3)
    if rc or kind.strip()!='bond':raise SafetyError('Bond non trovato fra i profili NetworkManager')
    profile='iptm-bond-port-'+port
    rc,ifname=cmd(['nmcli','-g','connection.interface-name','connection','show',profile],timeout=3)
    if action=='bond-add':
        if rc==0:raise SafetyError('Profilo porta bond già presente')
        rc,_=cmd(['nmcli','-g','connection.id','connection','show',_nm_profile(port)],timeout=3)
        if rc==0:raise SafetyError('La scheda ha già un profilo IP secondario IPTM')
        (executor or invoke)(['nmcli','--wait','8','connection','add','type','ethernet',
            'ifname',port,'con-name',profile,'connection.controller',bond,
            'connection.port-type','bond','connection.autoconnect','no',
            'ipv4.method','disabled','ipv6.method','disabled'],timeout=12)
    else:
        if rc or ifname.strip()!=port:raise SafetyError('Porta non configurata da IPTM')
        for key,want in [('connection.controller',bond),('connection.port-type','bond'),('connection.autoconnect','no')]:
            code,out=cmd(['nmcli','-g',key,'connection','show',profile],timeout=3)
            if code or out.strip()!=want:raise SafetyError('Profilo bond alterato: '+key)
        code,active=cmd(['nmcli','-g','GENERAL.CONNECTION','device','show',port],timeout=3)
        if code or active.strip()==profile:raise SafetyError('Porta ancora attiva: rifiuto scollegamento dal bond')
        (executor or invoke)(['nmcli','--wait','8','connection','delete',profile],timeout=12)
    return {'ok':True,'profile':profile,'interface':port,'bond':bond,
            'operation':action,'activated':False,'message':'Solo profilo offline modificato; bond live invariato'}


def nm_bond_live(action: str, port: str, bond: str, *, command_func=None,
                 executor=None, link_reader=None, carrier_reader=None,
                 require_console=True) -> dict:
    """Activate/deactivate an IPTM-owned standby bond port with NM's confirmation checkpoint.

    Never changes a bond master, active slave or profile configuration. NM asks
    for confirmation on the controlling terminal and reverts if the session dies.
    This cannot be called through a web CGI or headless scheduler.
    """
    if action not in ('attach','detach') or not all(isinstance(n,str) and IFNAME.fullmatch(n)
           for n in (port,bond)) or port==bond:
        raise SafetyError('Operazione o interfaccia bond non valida')
    if require_console:
        try: fd=os.open('/dev/tty',os.O_RDONLY|os.O_NOCTTY)
        except OSError as exc: raise SafetyError('Usare una console root interattiva per il bond') from exc
        else: os.close(fd)
    cmd=command_func or command
    if not shutil.which('nmcli') or cmd(['systemctl','is-active','NetworkManager'],timeout=3)!=(0,'active\n'):
        raise SafetyError('NetworkManager non attivo')
    if not (Path('/sys/class/net')/port/'device').exists() and link_reader is None:
        raise SafetyError('La porta non e una NIC fisica')
    rc,typ=cmd(['nmcli','-g','connection.type','connection','show',bond],timeout=3)
    if rc or typ.strip()!='bond': raise SafetyError('Il master non e un bond NetworkManager')
    rc,controller=cmd(['nmcli','-g','GENERAL.CONNECTION','device','show',bond],timeout=3)
    if rc or controller.strip() not in (bond,):
        raise SafetyError('Bond master non attivo nel profilo atteso')
    profile='iptm-bond-port-'+port
    expected={'connection.interface-name':port,'connection.controller':bond,
              'connection.port-type':'bond','connection.autoconnect':'no',
              'ipv4.method':'disabled','ipv6.method':'disabled'}
    for key,want in expected.items():
        rc,value=cmd(['nmcli','-g',key,'connection','show',profile],timeout=3)
        if rc or value.strip()!=want:raise SafetyError('Profilo porta non verificato: '+key)
    rc,mode=cmd(['cat','/proc/net/bonding/'+bond],timeout=3)
    if rc or 'Bonding Mode: fault-tolerance (active-backup)' not in mode:
        raise SafetyError('Attivazione live consentita soltanto a bond active-backup')
    reader=link_reader or (lambda n:_json_command(['ip','-j','-d','link','show','dev',n]))
    ports=reader(port)
    if len(ports)!=1 or ports[0].get('ifname')!=port:
        raise SafetyError('Identita della porta non verificabile')
    master=ports[0].get('master')
    rc,src=cmd(['ip','-4','-o','address','show','dev',port],timeout=3)
    if rc or src.strip():raise SafetyError('Porta con indirizzi IPv4: operazione vietata')
    rc,defaults=cmd(['ip','-4','route','show','default','dev',port],timeout=3)
    if rc or defaults.strip():raise SafetyError('La porta possiede una route predefinita')
    if action=='attach':
        if master:raise SafetyError('Porta gia assegnata a un master')
        reader_carrier=carrier_reader or (lambda n:(Path('/sys/class/net')/n/'carrier').read_text().strip())
        try: plugged=reader_carrier(port)=='1'
        except OSError:plugged=False
        if not plugged:raise SafetyError('Portante assente: prepara soltanto il profilo offline')
        rc,current=cmd(['nmcli','-g','GENERAL.CONNECTION','device','show',port],timeout=3)
        if rc or current.strip() not in ('','--'):
            raise SafetyError('Un altro profilo attivo controlla la porta')
        command_line=['nmcli','--wait','12','connection','up','id',profile,'ifname',port]
    else:
        if master!=bond:raise SafetyError('La porta non appartiene al bond previsto')
        if re.search(r'(?m)^Currently Active Slave:\s*'+re.escape(port)+r'\s*$',mode):
            raise SafetyError('Porta attiva del bond: distacco vietato')
        rc,current=cmd(['nmcli','-g','GENERAL.CONNECTION','device','show',port],timeout=3)
        if rc or current.strip()!=profile:
            raise SafetyError('Porta non attivata con profilo IPTM')
        command_line=['nmcli','--wait','12','connection','down','id',profile]
    # The outer nmcli command owns a DBus checkpoint and demands interactive
    # confirmation. A lost SSH session causes NM to revert within 120s.
    argv=['nmcli','device','checkpoint','--timeout','120',bond,port,'--']+command_line
    if executor is not None:
        executor(argv)
    else:
        cp=subprocess.run(argv,timeout=170,stdin=None,stdout=None,stderr=None,check=False)
        if cp.returncode:raise SafetyError('Operazione non confermata da NetworkManager; checkpoint annullato')
        after=reader(port)
        if len(after)!=1 or after[0].get('master')!= (bond if action=='attach' else None):
            raise SafetyError('Master della porta inatteso dopo il checkpoint')
    return {'ok':True,'operation':action,'interface':port,'master':bond,
            'applied':True,'checkpoint':'confirmed' if executor is None else 'simulated',
            'dhcp_started':False}


def main(argv: list[str]) -> int:
    if len(argv)==4 and argv[0]=='bond-live':
        if os.geteuid()!=0:
            print(json.dumps({'ok':False,'error':'Solo root'}));return 1
        try:
            result=nm_bond_live(argv[1],argv[2],argv[3])
            print(json.dumps(result,ensure_ascii=False));return 0
        except (SafetyError,ValueError,OSError,subprocess.TimeoutExpired) as exc:
            print(json.dumps({'ok':False,'error':str(exc)},ensure_ascii=False));return 2
    if len(argv)==3 and argv[0] in ('profile-save','bond-add','bond-remove'):
        if os.geteuid()!=0:
            print(json.dumps({'ok':False,'error':'Solo root'}));return 1
        try:
            raw=sys.stdin.buffer.read(4097)
            if len(raw)>4096:raise SafetyError('Richiesta troppo grande')
            obj=strict_json_loads(raw)
            if argv[0]=='profile-save':res=nm_profile_save(argv[1],argv[2],obj)
            else:res=nm_bond_port(argv[0],argv[1],argv[2],obj)
            print(json.dumps(res,ensure_ascii=False));return 0
        except (SafetyError,ValueError,TypeError,KeyError) as exc:
            print(json.dumps({'ok':False,'error':str(exc)},ensure_ascii=False));return 2
    if len(argv) in (2,3,4) and argv[0] in ('owner','dhcp','nm-check','nm-up','nm-down','nm-prepare'):
        if os.geteuid()!=0:
            print(json.dumps({'ok':False,'error':'Solo root'}));return 1
        try:
            if argv[0]=='owner' and len(argv)==2:
                result=interface_owners(argv[1])
            elif argv[0]=='dhcp' and len(argv)==3:
                result=dhcp_preflight(argv[1],argv[2])
            elif argv[0]=='nm-check' and len(argv)==3:
                result=nm_safety(argv[1],client=argv[2])
            elif argv[0] in ('nm-up','nm-down') and len(argv)==3:
                result=nm_manage(argv[0][3:],argv[1],argv[2])
            elif argv[0]=='nm-prepare' and len(argv)==4:
                result=nm_prepare(argv[1],argv[2],argv[3])
            else:raise SafetyError('Parametri errati')
            print(json.dumps(result,ensure_ascii=False));return 0
        except SafetyError as exc:
            print(json.dumps({'ok':False,'error':str(exc)},ensure_ascii=False));return 2
    if len(argv)!=1 or argv[0] not in ('inventory','impact','pihole-schema','pihole-probe','pihole-dhcp','dhcp-preview','dhcp-reservations'):
        print('uso: iptm-helper net-audit inventory|impact|pihole-schema|pihole-probe|dhcp-preview|dhcp-reservations',file=sys.stderr)
        return 2
    if os.geteuid()!=0:
        print('Audit da console root o helper autorizzato',file=sys.stderr)
        return 1
    if argv[0]=='dhcp-reservations':
        raw=sys.stdin.buffer.read(65537)
        if len(raw)>65536:
            print(json.dumps({'ok':False,'error':'DHCP reservation: input oltre 64 KiB'}))
            return 2
        try:
            data=strict_json_loads(raw)
            if not isinstance(data,dict):
                raise ValueError('DHCP reservation: JSON oggetto richiesto')
            entries=data.get('reservations', data.get('hosts', []))
            mode=data.get('mode','check')
            if type(data.get('allow_in_pool',False)) is not bool:
                raise ValueError('DHCP reservation: allow_in_pool deve essere booleano')
            result=apply_dhcp_reservations(
                entries,
                address=str(data.get('address') or ''),
                start=str(data.get('start') or ''),
                end=str(data.get('end') or ''),
                gateway=str(data.get('gateway') or ''),
                allow_in_pool=data.get('allow_in_pool',False),
                mode=mode,
            )
            print(json.dumps(result, ensure_ascii=False))
            return 0 if result.get('ok') else 2
        except (ValueError, TypeError, KeyError, OSError) as exc:
            print(json.dumps({'ok':False,'error':str(exc),'errors':[{'code':'fatal','message':str(exc)}]}, ensure_ascii=False))
            return 2
    if argv[0]=='dhcp-preview':
        raw=sys.stdin.buffer.read(8193)
        if len(raw)>8192:
            print(json.dumps({'ok':False,'error':'DHCP: input oltre 8 KiB'}))
            return 2
        try:
            data=strict_json_loads(raw)
            if not isinstance(data,dict) or set(data) != {'primary','secondary'}:
                raise ValueError('DHCP: formato non valido')
            result=validate_dhcp(data['primary'],data['secondary'])
            print(json.dumps({'ok':True,'plan':result},ensure_ascii=False))
            return 0
        except (ValueError,TypeError,KeyError) as exc:
            print(json.dumps({'ok':False,'error':str(exc)},ensure_ascii=False))
            return 2
    if argv[0]=='pihole-dhcp':
        print(json.dumps(pihole_dhcp_local(),ensure_ascii=False));return 0
    if argv[0]=='pihole-schema':
        print(json.dumps({'endpoint':'PATCH /api/config','auth':'POST /api/auth, X-FTL-SID',
                          'enabled':False,'secrets':'never included in CLI/UI'}))
        return 0
    if argv[0]=='pihole-probe':
        print(json.dumps(pihole_api_probe()))
        return 0
    result=audit()
    if argv[0]=='impact': result={'inventory':result,'plan':change_impact(result)}
    print(json.dumps(result,ensure_ascii=False,sort_keys=True))
    return 0


if __name__=='__main__':
    sys.exit(main(sys.argv[1:]))
