#!/usr/bin/env python3
"""Transactional Unbound hardening profiles for IPTM. All inputs are allowlisted."""

from command_transport import capture, read_regular
import subprocess
import json,os,pathlib,re,shutil,stat,sys,secrets
from datetime import datetime,timezone
PROFILES={
'balanced':{'hide-identity':'yes','hide-version':'yes','harden-glue':'yes','harden-dnssec-stripped':'yes','qname-minimisation':'yes','qname-minimisation-strict':'no','aggressive-nsec':'yes','prefetch':'yes','minimal-responses':'yes','log-queries':'no','log-replies':'no'},
'strict':{'hide-identity':'yes','hide-version':'yes','harden-glue':'yes','harden-dnssec-stripped':'yes','qname-minimisation':'yes','qname-minimisation-strict':'yes','aggressive-nsec':'yes','prefetch':'yes','minimal-responses':'yes','log-queries':'no','log-replies':'no'},
'compatible':{'hide-identity':'yes','hide-version':'yes','harden-glue':'yes','harden-dnssec-stripped':'yes','qname-minimisation':'yes','qname-minimisation-strict':'no','aggressive-nsec':'yes','prefetch':'no','minimal-responses':'no','log-queries':'no','log-replies':'no'},
}
MARK='# IPTM managed Unbound hardening v3.9.115'
CONF=pathlib.Path('/etc/unbound/unbound.conf.d/iptm-hardening.conf')
MAIN=pathlib.Path('/etc/unbound/unbound.conf')
# Keep privileged backups outside the web-owned DATA_DIR. Legacy backups remain untouched.
BACKUP=pathlib.Path('/var/lib/iptm-unbound-hardening')
def fail(msg):raise RuntimeError(msg)
def command(argv,timeout=15):
 p=capture(argv,timeout=timeout)
 if p.returncode:fail(' '.join(argv[:2])+' non riuscito: '+(p.stderr or p.stdout)[-400:])
 return p.stdout
MAX_CONFIG = 2 * 1024 * 1024
INCLUDE = re.compile(r"""^\s*include(?:-toplevel)?:[ \t]*(?:"/etc/unbound/unbound\.conf\.d/\*\.conf"|'/etc/unbound/unbound\.conf\.d/\*\.conf'|/etc/unbound/unbound\.conf\.d/\*\.conf)[ \t]*(?:#.*)?$""")

def includes_managed_directory(config):
 return any(INCLUDE.fullmatch(line) for line in config.splitlines())

def read_config(path, optional=False):
 try:return read_regular(path, owner=0, limit=MAX_CONFIG)
 except FileNotFoundError:
  if optional:return None
  raise

def protected_directory(path, create=False, mode=0o755):
 # Create and verify each component on a held descriptor; no symlink traversal.
 if path.anchor!='/' or '..' in path.parts:fail('Directory non valida')
 fd=os.open('/',os.O_RDONLY|os.O_DIRECTORY|os.O_CLOEXEC)
 try:
  for index, part in enumerate(path.parts[1:]):
   flags=os.O_RDONLY|os.O_DIRECTORY|os.O_NOFOLLOW|os.O_CLOEXEC
   try:child=os.open(part,flags,dir_fd=fd)
   except FileNotFoundError:
    if not create:raise
    os.mkdir(part,mode if index==len(path.parts)-2 else 0o755,dir_fd=fd)
    child=os.open(part,flags,dir_fd=fd)
   os.close(fd);fd=child
   st=os.fstat(fd)
   if st.st_uid!=0 or st.st_mode&0o022:fail('Directory non protetta: '+str(path))
  if mode==0o700 and os.fstat(fd).st_mode&0o077:fail('Directory backup non privata')
 finally:os.close(fd)

def service_live():
 state=command(['systemctl','show','--property=ActiveState','--value','unbound'],8).strip()
 if state not in ('active','inactive'):fail('Stato Unbound non stabile o non verificabile')
 return state=='active'

def data(profile):return MARK+'\nserver:\n'+''.join('    '+k+': '+v+'\n' for k,v in sorted(PROFILES[profile].items()))
# The DietPi fragment is parked only during an explicit profile change.
# Keep the original file, permissions, comments and certificate settings.
DOT = MAIN.parent / 'unbound.conf.d/dietpi-dot.conf'
PARKED = DOT.with_name('dietpi-dot.conf.iptm-disabled')
DUPLICATE = re.compile(r'duplicate\s+forward\s+zone\s+\.(?:\s|$)', re.I)
BLOCKED = re.compile(r'(?im)^;\s*EDE:\s*(?:15|16|17|18)\b|^\S+\s+\d+\s+IN\s+A\s+(?:0\.0\.0\.0|127\.\d+\.\d+\.\d+)\s*$')
HEALTH = pathlib.Path('/var/lib/iptm-boot-health')
PROBE_ERRORS = (OSError, ValueError, RuntimeError, subprocess.TimeoutExpired)


CA_BUNDLE = 'tls-cert-bundle: /etc/ssl/certs/ca-certificates.crt'
FORWARD = DOT.with_name('iptm-dnscrypt-forward.conf')
MANAGED = b"""# IPTM managed DNSCrypt forward
forward-zone:
    name: "."
    forward-addr: 127.0.0.1@5053
    forward-first: no
"""
WITH_CA = MANAGED + ('server:\n    '+CA_BUNDLE+'\n').encode()


def publish_forward(*, verify_only=False):
    from command_transport import durable_replace
    protected_directory(FORWARD.parent)
    old = read_config(FORWARD, optional=True)
    if old not in (None, MANAGED, WITH_CA):
        fail('Frammento DNSCrypt personalizzato, nessuna sovrascrittura')
    if verify_only:
        return
    if not includes_managed_directory(read_config(MAIN).decode()):
        fail('Include Unbound non riconosciuto')
    parked = read_config(PARKED, optional=True)
    if parked is not None and not dietpi_dot_only(parked):
        fail('Backup DoT non riconosciuto')
    keep_ca = parked is not None and any(line.strip().startswith('tls-cert-bundle:')
                                           for line in parked.decode().splitlines())
    durable_replace(FORWARD, WITH_CA if keep_ca else MANAGED, mode=0o644, create_only=old is None)


def dietpi_dot_only(raw):
    """Recognize only a single authenticated DoT root, never custom zones."""
    import ipaddress
    rows = [re.sub(r'\s+#.*$', '', line).strip() for line in raw.decode().splitlines()
            if line.strip() and not line.lstrip().startswith('#')]
    if rows[:2] == ['server:', CA_BUNDLE]:
        rows = rows[2:]
    if not rows or rows[0] != 'forward-zone:':
        return False
    keys = []
    for row in rows[1:]:
        key, sep, value = row.partition(':')
        value = value.strip()
        if not sep or key not in ('name', 'forward-tls-upstream', 'forward-addr'):
            return False
        if key == 'name' and value not in ('.', '"."', "'.'"):
            return False
        if key == 'forward-tls-upstream' and value != 'yes':
            return False
        if key == 'forward-addr':
            addr, sep, host = value.partition('@853#')
            if not sep or not re.fullmatch(r'[A-Za-z0-9.-]+', host):
                return False
            try:
                ipaddress.ip_address(addr)
            except ValueError:
                return False
        keys.append(key)
    return (keys.count('name') == keys.count('forward-tls-upstream') == 1
            and 'forward-addr' in keys)


def switch_dot(direction):
    if direction not in ('park', 'resume'):
        fail('Transizione DoT non valida')
    protected_directory(DOT.parent)
    source, dest = (DOT, PARKED) if direction == 'park' else (PARKED, DOT)
    raw = read_config(source, optional=True)
    if raw is None:
        return 'none'
    if read_config(dest, optional=True) is not None or not dietpi_dot_only(raw):
        fail('Frammento DoT personalizzato o backup già presente, intervento manuale richiesto')
    if not includes_managed_directory(read_config(MAIN).decode()):
        fail('Include Unbound non riconosciuto')
    # Both files are on the same protected directory. link refuses overwrite.
    os.link(source, dest, follow_symlinks=False)
    try:
        source.unlink()
    except OSError:
        dest.unlink()
        raise
    return 'resume' if direction == 'park' else 'park'


def check_unbound():
    result = capture(['unbound-checkconf'], timeout=8)
    if DUPLICATE.search(result.stdout + '\n' + result.stderr):
        return 'duplicate-root'
    return 'error' if result.returncode else 'ok'


def dns_probe(port, transport, address='127.0.0.1'):
    options = ['+tcp'] if transport == 'tcp' else ['+notcp', '+ignore']
    for name in ('example.com', 'wikipedia.org'):
        try:
            result = capture(['dig', '-r', '@'+address, '-p', str(port), name, 'A',
                              '+time=2', '+tries=1', '+noall', '+comments', '+question',
                              '+answer', '+additional', '+edns=0', *options], timeout=4)
        except subprocess.TimeoutExpired:
            return 'timeout'
        except PROBE_ERRORS:
            return 'unavailable'
        if result.returncode:
            return 'timeout' if result.returncode == 9 else 'error'
        if BLOCKED.search(result.stdout):
            continue
        if validate_dns_response(result.stdout, name):
            return 'ok' if name == 'example.com' else 'ok-after-block'
        return 'invalid'
    return 'blocked'


def dns_pair(port, address='127.0.0.1'):
    return {proto: dns_probe(port, proto, address) for proto in ('udp', 'tcp')}


def local_redirects():
    """Probe only IPv4 addresses owned by this host and targeted by DNS DNAT."""
    rules = read_config(pathlib.Path('/etc/iptables/rules.v4')).decode()
    targets = set(re.findall(r'(?m)^-A PREROUTING .*--dport 53 .*--to-destination ([0-9.]+):53\s*$', rules))
    if not targets:
        return []
    interfaces = json.loads(command(['ip', '-j', '-4', 'address', 'show'], 4))
    local = {item['local'] for link in interfaces for item in link.get('addr_info', []) if 'local' in item}
    return sorted(targets & local)[:1] or [None]


def boot_health():
    from command_transport import durable_json, domain_lock
    from firewall_recovery import inspect_boot_health, RuntimeOwnerError
    root = pathlib.Path('/proc/sys')
    report = {'boot': (root/'kernel/random/boot_id').read_text().strip(),
              'utc': datetime.now(timezone.utc).isoformat(timespec='seconds'),
              'ipv6': 'present' if (root/'net/ipv6/conf').exists() else 'absent'}
    try:
        report['forward'] = (root/'net/ipv4/ip_forward').read_text().strip()
        report['rules4'] = 'partial' if inspect_boot_health('4') else 'ok'
    except RuntimeOwnerError:
        report['rules4'] = 'partial-runtime'
    except PROBE_ERRORS:
        report['rules4'] = 'unverified'
    try:
        report['route4'] = 'present' if command(['ip', '-4', 'route', 'show', 'default'], 3).strip() else 'missing'
    except PROBE_ERRORS:
        report['route4'] = 'unknown'
    for unit in ('iptm-ipset', 'iptm-guard', 'netfilter-persistent', 'docker', 'crowdsec-firewall-bouncer',
                 'pihole-FTL', 'unbound', 'dnscrypt-proxy'):
        try:
            props = command(['systemctl', 'show', unit+'.service',
                             '-p', 'LoadState,ActiveState,Result,ExecMainStartTimestampMonotonic,ExecMainExitTimestampMonotonic'], 2)
            fields = dict(line.split('=', 1) for line in props.splitlines() if '=' in line)
            if fields.get('LoadState') != 'loaded':
                continue
            start = int(fields.get('ExecMainStartTimestampMonotonic') or 0)
            end = int(fields.get('ExecMainExitTimestampMonotonic') or 0)
            report[unit] = fields.get('ActiveState', '?')+'/'+fields.get('Result', '?')
            if start and end >= start:
                report[unit+'_ms'] = (end-start)//1000
        except PROBE_ERRORS:
            report[unit] = 'unknown'
    if shutil.which('unbound-checkconf'):
        try:
            report['config'] = check_unbound()
        except PROBE_ERRORS:
            report['config'] = 'unknown'
    if pathlib.Path('/etc/pihole/pihole.toml').is_file():
        report['53'] = dns_pair(53)
        try:
            for address in local_redirects():
                report['dnat'] = dns_pair(53, address) if address else 'address-missing'
        except (KeyError, TypeError, *PROBE_ERRORS):
            report['dnat'] = 'unknown'
    if (DOT.parent/'iptm-local-recursive.conf').is_file():
        report['5335'] = dns_pair(5335)
    if (DOT.parent/'iptm-dnscrypt-forward.conf').is_file() or 'dnscrypt-proxy' in report:
        report['5053'] = dns_pair(5053)
    protected_directory(HEALTH, create=True, mode=0o700)
    with domain_lock(HEALTH/'write.lock'):
        dest = HEALTH/'boots.json'
        previous = json.loads(read_config(dest, optional=True) or b'{}').get('boots', [])
        durable_json(dest, {'boots': ([report]+[r for r in previous if r['boot'] != report['boot']])[:5]})
    print(json.dumps(report, separators=(',', ':')))


def validate_dns_response(output,query):
 """Check an actual complete A response, following one unambiguous CNAME chain."""
 import ipaddress
 if BLOCKED.search(output):return False
 headers=re.findall(r'(?m)^;; ->>HEADER<<-.*status: ([A-Z]+),',output)
 flags=re.findall(r'(?m)^;; flags: ([^;]*); QUERY: (\d+), ANSWER: (\d+),',output)
 if headers!=['NOERROR'] or len(flags)!=1:return False
 bits,questions,count=flags[0];bits=bits.split()
 if 'qr' not in bits or 'tc' in bits or questions!='1' or int(count)<1:return False
 sections={};current=None
 for line in output.splitlines():
  m=re.match(r'^;; (QUESTION|ANSWER) SECTION:',line)
  if m:
   current=m.group(1)
   if current in sections:return False
   sections[current]=[];continue
  if line.startswith(';;') or not line.strip():current=None;continue
  if current:sections[current].append(line)
 name=query.lower().rstrip('.')+'.'
 question=[row.lstrip(';').lower().split() for row in sections.get('QUESTION',[])]
 if question!=[[name,'in','a']] or len(sections.get('ANSWER',[]))!=int(count):return False
 aliases={};addresses=set()
 for row in sections['ANSWER']:
  fields=row.split()
  if len(fields)<5 or fields[2].upper()!='IN':continue
  owner,ttl,_,kind=fields[:4];owner=owner.lower();kind=kind.upper()
  if kind not in ('CNAME','A'):continue
  if len(fields)!=5 or not ttl.isdigit():return False
  value=fields[4].lower()
  if kind=='CNAME':
   if not value.endswith('.') or (owner in aliases and aliases[owner]!=value):return False
   aliases[owner]=value
  else:
   try:
    if ipaddress.ip_address(value).version!=4:return False
   except ValueError:return False
   addresses.add(owner)
 if addresses.intersection(aliases):return False
 seen=set()
 while name not in seen:
  if name in addresses:return True
  seen.add(name)
  if name not in aliases:return False
  name=aliases[name]
 return False

def run(profile,mode):
 if mode not in ('preview','apply'):fail('Modalità non valida')
 if mode=='preview':return _run(profile,mode)
 if os.geteuid()!=0:fail('Richiede root')
 from command_transport import transaction_gate
 with transaction_gate(domain='/run/lock/iptm-unbound-hardening.lock'):
  return _run(profile,mode)

def _run(profile,mode):
 if profile not in PROFILES:fail('Profilo non previsto')
 cfg=read_config(MAIN).decode('utf-8')
 if not includes_managed_directory(cfg):
  fail('File principale non include /etc/unbound/unbound.conf.d/*.conf: nessuna modifica')
 old=read_config(CONF,optional=True)
 if old is not None and not old.startswith(MARK.encode()+b'\n'):fail('Configurazione Unbound personalizzata: non sovrascrivo')
 old_meta=CONF.lstat() if old is not None else None
 old_mode=stat.S_IMODE(old_meta.st_mode) if old_meta is not None else 0o644
 old_gid=old_meta.st_gid if old_meta is not None else None
 proposed=data(profile).encode()
 if mode=='preview':
  print(json.dumps({'ok':True,'profile':profile,'changed':old!=proposed,'config':proposed.decode(),'note':'Non cambia listener, forwarder né upstream. Nessun riavvio in anteprima.'}));return
 if os.geteuid()!=0:fail('Richiede root')
 if shutil.which('unbound-checkconf') is None:fail('unbound-checkconf assente')
 if old==proposed:
  command(['unbound-checkconf'],12)
  print(json.dumps({'ok':True,'changed':False,'profile':profile}));return
 command(['unbound-checkconf'],12)
 live=service_live()
 protected_directory(CONF.parent,create=True)
 protected_directory(BACKUP,create=True,mode=0o700)
 stamp=datetime.now(timezone.utc).strftime('%Y%m%d-%H%M%S')+'-'+secrets.token_hex(3)
 if old is not None:
  dest=BACKUP/('iptm-hardening.'+stamp+'.conf')
  from command_transport import durable_replace
  durable_replace(dest,old,create_only=True)
 from command_transport import durable_replace,durable_unlink,StatePublishError
 published=False
 try:
  if read_config(CONF,optional=True)!=old:fail('Configurazione Unbound modificata durante la preparazione')
  try:
   durable_replace(CONF,proposed,mode=old_mode,group=old_gid)
   published=True
  except StatePublishError as exc:
   published=exc.published
   raise
  command(['unbound-checkconf'],12)
  if live:command(['systemctl','reload','unbound'],25)
  # Only if the currently installed profile uses the standard local port.
  # A failure during this optional probe does NOT change custom Unbound ports.
  if live and shutil.which('dig') is not None:
   listener=''.join([cfg,proposed.decode()])
   if re.search(r'(?m)^\s*port:\s*5335\s*$',listener):
    answer=command(['dig','-r','+time=2','+tries=1','@127.0.0.1','-p','5335','example.com','A','+noall','+comments','+question','+answer'],10)
    if not validate_dns_response(answer,'example.com'):fail('Test DNS: nessuna risposta IPv4 valida')
 except BaseException as original:
  if published:
   try:
    if read_config(CONF,optional=True)!=proposed:fail('Configurazione cambiata esternamente: rollback automatico rifiutato')
    if old is None:durable_unlink(CONF)
    else:durable_replace(CONF,old,mode=old_mode,group=old_gid)
    if live:command(['systemctl','reload','unbound'],25)
   except Exception as rollback:
    raise RuntimeError('Rollback Unbound non verificato: '+str(rollback)) from original
  raise
 print(json.dumps({'ok':True,'changed':True,'profile':profile,'backup':str(dest) if old is not None else None,'reloaded':live,'note':'Configurazione validata; rollback locale in caso di errore.'}))
if __name__=='__main__':
 try:
  if sys.argv[1:] == ['boot-health']:
   boot_health()
   sys.exit(0)
  if sys.argv[1:] == ['prepare-backup']:
   protected_directory(BACKUP, create=True, mode=0o700)
   sys.exit(0)
  if sys.argv[1:] in (['verify-managed'], ['publish-forward']):
   publish_forward(verify_only=sys.argv[1]=='verify-managed')
   sys.exit(0)
  if sys.argv[1:] == ['check-forward']:
   state=check_unbound()
   if state!='ok':fail('Unbound: '+state)
   sys.exit(0)
  if len(sys.argv)==3 and sys.argv[1]=='dietpi-dot':
   print(switch_dot(sys.argv[2]))
   sys.exit(0)
  if len(sys.argv)==3 and sys.argv[1]=='probe' and sys.argv[2] in ('53','5335','5053'):
   results=dns_pair(int(sys.argv[2]))
   print(' '.join(k+'='+v for k,v in results.items()))
   sys.exit(0 if all(v.startswith('ok') for v in results.values()) else 1)
  if len(sys.argv)!=3 or sys.argv[1] not in ('preview','apply'):fail('Uso: preview|apply balanced|strict|compatible')
  run(sys.argv[2],sys.argv[1])
 except Exception as exc:
  print(json.dumps({'ok':False,'error':str(exc)}));sys.exit(1)
