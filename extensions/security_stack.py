#!/usr/bin/env python3
"""IPTM security-stack operator: CrowdSec feeds and Suricata rule operations.

CLI is root-only, machine-readable; previews have no side effects to either engine.
Only explicit approved local sources are accepted for feed downloads. Web requests
are never performed by the admin PHP process. CLI invocation is strictly argv.
"""

from command_transport import capture, strict_json_loads
from network_audit import trusted_directory, read_root_file
import hashlib, hmac, http.client, ipaddress, json, os, pathlib, re, shutil, socket, ssl, subprocess, sys, tempfile, time, secrets, stat
from urllib.parse import urlsplit

BASE=pathlib.Path('/var/lib/iptm-security-stack')
LOCK=BASE/'lock'
PLAN=BASE/'plan.json'
MAX_BYTES=3*1024*1024
MAX_ENTRIES=25000
TTL=900
DOWNLOAD_TIMEOUT=12
MAX_URL_LENGTH=250
MAX_DNS_RESULTS=32
MAX_FEED_SOURCES=8
SOURCE=re.compile(r'[A-Za-z0-9][A-Za-z0-9_-]{0,47}/[A-Za-z0-9][A-Za-z0-9_.-]{0,47}')
SU_RULES=pathlib.Path('/var/lib/suricata/rules')
SU_SOURCES=pathlib.Path('/var/lib/suricata/update/sources')
SU_CONFIG=pathlib.Path('/etc/suricata')
SU_MAX_RULE_BYTES=30*1024*1024
SU_MAX_TOTAL=64*1024*1024
SU_MAX_FILES=512
SU_MAX_GENERATIONS=20
URL=re.compile(r'^https://[A-Za-z0-9.-]+(?:/[A-Za-z0-9_./?&=%+~-]*)?$')
# The security feeds already require HTTPS. Connect only to validated numeric
# addresses, retaining the original hostname for TLS verification and HTTP Host.
ALLOWED_HOSTS={'raw.githubusercontent.com','github.com','www.spamhaus.org','iplists.firehol.org','blocklist.de','rules.emergingthreats.net'}
class StackError(Exception): pass

def check_root():
    if os.geteuid(): raise StackError('richiede root')
def safe_dir():
    fd = trusted_directory(BASE, create=True, private=True)
    os.close(fd)


def plan_digest(plan):
    """Bind every approved field, including creation time and unique revision."""
    return hashlib.sha256(json.dumps({k:v for k,v in plan.items() if k != 'digest'},
                                    sort_keys=True, separators=(',', ':'), allow_nan=False).encode()).hexdigest()

def write_json(path,obj):
    from command_transport import durable_json
    durable_json(path,obj)


def read_plan():
    from command_transport import read_private_json
    import math
    try:v=read_private_json(PLAN,limit=MAX_BYTES+65536)
    except (OSError,ValueError,UnicodeError) as exc:raise StackError('Piano non protetto') from exc
    if v is None:raise StackError('Nessun piano')
    created=v.get('created')
    if type(created) not in (int,float) or not math.isfinite(created) or not 0<=time.time()-created<=TTL:raise StackError('Piano scaduto')
    digest=v.get('digest')
    if not isinstance(digest,str) or not re.fullmatch('[a-f0-9]{64}',digest):raise StackError('Digest del piano non valido')
    if not isinstance(v.get('revision'),str) or not re.fullmatch('[a-f0-9]{32}',v['revision']):raise StackError('Piano precedente: rigenerare')
    if not hmac.compare_digest(plan_digest(v),digest):raise StackError('Piano modificato')
    if v.get('type')=='crowdsec-feed':
        values=v.get('values')
        if not isinstance(values,list) or not 1<=len(values)<=MAX_ENTRIES or not all(isinstance(x,str) for x in values):raise StackError('Feed non valido')
        raw=('\n'.join(values)+'\n').encode()
        parsed,_=parse_feed(raw)
        if parsed!=values:raise StackError('Feed modificato')
        if v.get('duration') not in ('1h','4h','12h','24h','48h') or not isinstance(v.get('reason'),str) or not re.fullmatch('[a-z0-9_-]{3,32}',v['reason']):raise StackError('Metadati feed non validi')
    elif v.get('type')=='suricata-source':
        if not isinstance(v.get('source'),str) or not SOURCE.fullmatch(v['source']) or type(v.get('enabled')) is not bool:raise StackError('Piano Suricata non valido')
    else:raise StackError('Tipo piano non valido')
    return v


def run(args,timeout=45,check=True):
    try:r=capture(args,timeout=timeout)
    except (OSError,subprocess.TimeoutExpired) as e:raise StackError('esecuzione non disponibile: '+str(e)) from e
    if check and r.returncode:raise StackError('comando fallito: '+(r.stderr or r.stdout)[-350:])
    return r

def inventory():
    result={}
    for cmd in ['cscli','crowdsec','crowdsec-firewall-bouncer','suricata','suricata-update','suricatasc','evebox','nmcli']:
        result[cmd]=shutil.which(cmd)
    for unit in ['crowdsec','crowdsec-firewall-bouncer','suricata','NetworkManager']:
        try:
            status=run(['systemctl','is-active',unit],timeout=3,check=False).stdout.strip()
            result[unit+'_status']=status if status in ('active','inactive','failed','activating','deactivating','reloading','maintenance','unknown') else 'unknown'
        except StackError:
            result[unit+'_status']='unknown'
    return {'ok':True,'components':result,'third_party_gui':'optional-not-embedded'}

def parse_feed(contents):
    if len(contents)>MAX_BYTES:raise StackError('feed troppo grande')
    entries=set(); invalid=0; excluded=0
    try:
        text = contents.decode('utf-8', 'strict')
    except UnicodeError as exc:
        raise StackError('Feed non UTF-8') from exc
    for line in text.splitlines():
        val=line.split('#',1)[0].strip()
        if not val:continue
        # Only one IP or network per line, not hostnames or shell scripts.
        if not re.fullmatch(r'[0-9a-fA-F:.\/]{3,49}',val):invalid+=1;continue
        try:net=ipaddress.ip_network(val,strict=False)
        except ValueError:invalid+=1;continue
        if not net.is_global or net.is_multicast or net.is_reserved or net.is_loopback or net.is_link_local:
            excluded+=1;continue
        if (net.version==4 and net.prefixlen<16) or (net.version==6 and net.prefixlen<48):
            excluded+=1;continue
        entries.add(str(net.network_address) if net.prefixlen==net.max_prefixlen else str(net))
        if len(entries)>MAX_ENTRIES:raise StackError('feed supera limite sicuro')
    return sorted(entries),{'unique':len(entries),'invalid':invalid,'excluded':excluded}

def validated_feed_url(url):
    if not isinstance(url, str) or len(url) > MAX_URL_LENGTH or not URL.fullmatch(url):
        raise StackError('URL HTTPS non approvato')
    u = urlsplit(url)
    if u.hostname not in ALLOWED_HOSTS or u.username is not None or u.password is not None or u.port is not None:
        raise StackError('URL HTTPS non approvato')
    return u.hostname, (u.path or '/') + ('?' + u.query if u.query else '')


def public_endpoints(host):
    # Validate the entire answer before making any connection, not just the first IP.
    infos = socket.getaddrinfo(host, 443, type=socket.SOCK_STREAM, proto=socket.IPPROTO_TCP)
    if not 1 <= len(infos) <= MAX_DNS_RESULTS:
        raise StackError('Risposta DNS vuota o eccessiva')
    endpoints = []
    seen = set()
    for family, kind, proto, _, addr in infos:
        if family not in (socket.AF_INET, socket.AF_INET6) or kind != socket.SOCK_STREAM or proto != socket.IPPROTO_TCP:
            raise StackError('Destinazione DNS non valida')
        if len(addr) != (2 if family == socket.AF_INET else 4) or addr[1] != 443 or '%' in addr[0] or (family == socket.AF_INET6 and addr[3] != 0):
            raise StackError('Destinazione DNS non valida')
        ip = ipaddress.ip_address(addr[0])
        if (ip.version != (4 if family == socket.AF_INET else 6) or not ip.is_global
                or ip.is_multicast or ip.is_reserved or ip.is_loopback or ip.is_link_local
                or ip.is_unspecified or getattr(ip, 'ipv4_mapped', None) is not None):
            raise StackError('Destinazione non pubblica')
        item = (family, addr)
        if item not in seen:
            seen.add(item)
            endpoints.append(item)
    return endpoints


def remaining(deadline):
    seconds = deadline - time.monotonic()
    if seconds <= 0:
        raise StackError('Timeout download feed')
    return seconds


def connect_feed(host, endpoints, deadline):
    context = ssl.create_default_context()
    context.minimum_version = ssl.TLSVersion.TLSv1_2
    for family, addr in endpoints:
        sock = socket.socket(family, socket.SOCK_STREAM, socket.IPPROTO_TCP)
        try:
            sock.settimeout(remaining(deadline))
            # Numeric sockaddr from the already validated DNS response. No second DNS lookup.
            sock.connect(addr)
            sock.settimeout(remaining(deadline))
            return context.wrap_socket(sock, server_hostname=host)
        except (OSError, ssl.SSLError):
            sock.close()
        except BaseException:
            sock.close()
            raise
    raise StackError('Connessione TLS al feed non riuscita')


def download(url):
    host, target = validated_feed_url(url)
    deadline = time.monotonic() + DOWNLOAD_TIMEOUT
    try:
        endpoints = public_endpoints(host)
        with connect_feed(host, endpoints, deadline) as tls:
            tls.settimeout(remaining(deadline))
            # The URL grammar permits ASCII request-target characters only, no CR/LF.
            request = (f'GET {target} HTTP/1.1\r\nHost: {host}\r\n'
                       'User-Agent: IPTM-security-stack/1.0\r\n'
                       'Accept-Encoding: identity\r\nConnection: close\r\n\r\n')
            tls.sendall(request.encode('ascii'))
            tls.settimeout(remaining(deadline))
            with http.client.HTTPResponse(tls) as response:
                response.begin()
                if response.status != 200:
                    raise StackError('HTTP ' + str(response.status) + ': redirect non consentito')
                enc = response.headers.get_all('Content-Encoding', [])
                if enc and (len(enc) != 1 or enc[0].strip().lower() != 'identity'):
                    raise StackError('Codifica risposta non supportata')
                lengths = response.headers.get_all('Content-Length', [])
                transfers = response.headers.get_all('Transfer-Encoding', [])
                if transfers and (len(transfers) != 1 or transfers[0].strip().lower() != 'chunked' or lengths):
                    raise StackError('Framing HTTP ambiguo')
                expected = None
                if lengths:
                    if len(lengths) != 1 or not re.fullmatch(r'[0-9]{1,10}', lengths[0].strip()):
                        raise StackError('Content-Length non valido')
                    expected = int(lengths[0])
                    if expected > MAX_BYTES:
                        raise StackError('Dimensione feed eccessiva')
                contents = bytearray()
                while True:
                    tls.settimeout(remaining(deadline))
                    chunk = response.read1(min(65536, MAX_BYTES + 1 - len(contents)))
                    if not chunk:
                        break
                    contents.extend(chunk)
                    if len(contents) > MAX_BYTES:
                        raise StackError('Dimensione feed eccessiva')
                if expected is not None and len(contents) != expected:
                    raise StackError('Risposta feed incompleta')
                remaining(deadline)
                return bytes(contents)
    except (OSError, http.client.HTTPException, ValueError) as exc:
        raise StackError('Download feed non riuscito: ' + type(exc).__name__) from exc


def pending_import():
    from command_transport import read_private_json
    try:
        return read_private_json(BASE / 'crowdsec-import-pending.json', limit=MAX_BYTES+65536)
    except (OSError, ValueError, UnicodeError) as exc:
        raise StackError('Journal importazione CrowdSec non verificabile: intervento amministrativo richiesto') from exc


def require_import_ready():
    if pending_import() is not None:
        raise StackError('Importazione CrowdSec precedente con esito incerto: verificare le decisioni e il journal prima di una nuova importazione')


def stage_feed(payload):
    require_import_ready()
    if not isinstance(payload,dict) or set(payload)-{'urls','duration','reason','local_files'}:
        raise StackError('schema feed inatteso')
    urls=payload.get('urls',[]);files=payload.get('local_files',[])
    if not isinstance(urls,list) or not isinstance(files,list) or len(urls)+len(files)<1 or len(urls)+len(files)>MAX_FEED_SOURCES:
        raise StackError('scegliere 1..8 feed')
    duration=payload.get('duration','4h')
    if duration not in ('1h','4h','12h','24h','48h'):raise StackError('durata non supportata')
    reason=payload.get('reason','iptm-feed')
    if not isinstance(reason,str) or not re.fullmatch(r'[a-z0-9_-]{3,32}',reason):raise StackError('etichetta non valida')
    entries=set();sources=[];totals={'invalid':0,'excluded':0}
    for url in urls:
        validated_feed_url(url)
        vals,stats=parse_feed(download(url));sources.append(url);entries.update(vals)
        if len(entries)>MAX_ENTRIES:raise StackError('troppe voci')
        for k in totals:totals[k]+=stats[k]
    for path in files:
        if not isinstance(path,str):raise StackError('percorso importazione non valido')
        base=pathlib.Path('/var/lib/iptables-manager/imports')
        p=pathlib.Path(path)
        if not p.is_absolute() or '..' in p.parts or p.parent != base:
            raise StackError('file fuori area importazioni')
        raw,_=read_root_file(base,p.name,max_bytes=MAX_BYTES)
        vals,stats=parse_feed(raw);sources.append(path);entries.update(vals)
        if len(entries)>MAX_ENTRIES:raise StackError('troppe voci')
        for k in totals:totals[k]+=stats[k]
    if not entries:raise StackError('nessun indirizzo pubblico valido')
    if len(entries)>MAX_ENTRIES:raise StackError('troppe voci')
    state={'type':'crowdsec-feed','created':time.time(),'revision':secrets.token_hex(16),'duration':duration,'reason':reason,
           'sources':sources,'values':sorted(entries),'stats':totals}
    digest=state['digest']=plan_digest(state)
    write_json(PLAN,state)
    return {'ok':True,'sha256':digest,'total':len(entries),'sources':sources,'sample':sorted(entries)[:12],**totals,
            'expires_seconds':TTL,'applied':False}

def crowd_apply(digest):
    from command_transport import durable_unlink, durable_replace
    require_import_ready()
    p=read_plan()
    if p.get('type')!='crowdsec-feed' or p.get('digest')!=digest:raise StackError('SHA piano diverso')
    if shutil.which('cscli') is None:raise StackError('cscli mancante')
    if not re.fullmatch('[a-f0-9]{64}',digest):raise StackError('hash non valido')
    # CSV explicitly carries scope, to avoid misinterpreting CIDRs as IPv4 values.
    f=tempfile.NamedTemporaryFile(mode='w',suffix='.csv',dir=BASE,delete=False)
    path=f.name
    try:
        os.fchmod(f.fileno(),0o600)
        f.write('duration,reason,scope,type,value\n')
        for item in p['values']:
            f.write(','.join([p['duration'],p['reason'],'range' if '/' in item else 'ip','ban',item])+'\n')
        f.flush();os.fsync(f.fileno());f.close()
        pending = BASE / 'crowdsec-import-pending.json'
        journal = {'state':'outcome-unknown', 'attempted_at':time.time(), 'plan':p}
        # Persist an exclusive recovery marker BEFORE invoking the external writer.
        durable_replace(pending, json.dumps(journal, sort_keys=True, allow_nan=False).encode(), create_only=True)
        try:
            result=run(['cscli','decisions','import','-i',path,'--format','csv'],timeout=90)
            count=len(p['values'])
            completed={k:v for k,v in p.items() if k!='values'}
            completed.update(applied_at=time.time(), count=count)
            write_json(BASE/'last-import.json',completed)
            # Invalidate the approval durably before allowing a subsequent import.
            durable_unlink(PLAN)
            durable_unlink(pending)
        except Exception as exc:
            raise StackError('Esito importazione CrowdSec non garantito: verificare decisioni e journal; ripetizione automatica bloccata') from exc
        return {'ok':True,'count':count,'result':result.stdout[-600:]}
    finally:
        f.close()
        pathlib.Path(path).unlink(missing_ok=True)

def suricata_pending():
    from command_transport import read_private_json
    try:
        return read_private_json(BASE/'suricata-pending.json', limit=65536)
    except (OSError,ValueError,UnicodeError) as exc:
        raise StackError('Journal Suricata non verificabile: recupero amministrativo richiesto') from exc


def require_suricata_ready():
    if suricata_pending() is not None:
        raise StackError('Aggiornamento Suricata con esito incerto: verificare snapshot e journal prima di proseguire')


def su_run(args, timeout):
    # CLI stderr may include subscription parameters or private URLs.
    if args[0]=='suricata-update':
        args=[args[0],'--data-dir',str(SU_RULES.parent),'--suricata-conf',str(SU_CONFIG/'suricata.yaml'),*args[1:]]
    try:
        result=run(args,timeout=timeout,check=False)
    except (StackError,OSError,ValueError) as exc:
        raise StackError('Comando Suricata non completato') from exc
    if result.returncode:raise StackError('Comando Suricata fallito')
    return result


def verify_suricata_layout():
    # Ensure the default merged rules file actually participates in the test.
    # Nonstandard layouts are outside this transaction's recovery scope.
    result=su_run(['suricata','--dump-config','-c',str(SU_CONFIG/'suricata.yaml')],20)
    paths=[]; rules=[]
    for line in result.stdout.splitlines():
        match=re.fullmatch(r'default-rule-path\s*=\s*(.+)',line)
        if match:paths.append(match[1])
        match=re.fullmatch(r'rule-files\.[0-9]+\s*=\s*(.+)',line)
        if match:rules.append(match[1])
    if paths!=[str(SU_RULES)] or not any(x in ('suricata.rules',str(SU_RULES/'suricata.rules')) for x in rules):
        raise StackError('Configurazione Suricata non compatibile con snapshot del ruleset standard')


def enabled_sources():
    # The upstream command prints separate sections for configured URLs, local
    # files and named enabled sources. Never match substrings or expose URLs.
    result=su_run(['suricata-update','list-enabled-sources'],20)
    if len(result.stdout)>256*1024:
        raise StackError('Stato fonti Suricata non verificabile')
    names=set(); section=None
    for line in result.stdout.splitlines():
        if not line.strip():continue
        if line=='Enabled sources:':section='named';continue
        if line=='Local files/directories:' or (line.startswith('From ') and line.endswith(':')):
            section='other';continue
        if not line.startswith(' - ') or section is None:
            raise StackError('Formato inventario sorgenti Suricata non riconosciuto')
        if section=='named':
            name=line[3:]
            if not re.fullmatch(r'[A-Za-z0-9][A-Za-z0-9_.-]{0,95}(?:/[A-Za-z0-9][A-Za-z0-9_.-]{0,95})?',name) or name in names:
                raise StackError('Inventario sorgenti Suricata ambiguo')
            names.add(name)
            if len(names)>SU_MAX_FILES:raise StackError('Troppe sorgenti Suricata')
    return names


def suricata_sources():
    if not shutil.which('suricata-update'):raise StackError('suricata-update mancante')
    return {'ok':True,'sources':'\n'.join(sorted(enabled_sources())), 'pending':suricata_pending() is not None}


def stage_suricata(payload):
    require_suricata_ready()
    if not isinstance(payload,dict) or set(payload)!={'source','enabled'} or type(payload['enabled']) is not bool:
        raise StackError('schema sorgente non valido')
    if not isinstance(payload['source'],str) or not SOURCE.fullmatch(payload['source']):
        raise StackError('nome fonte non valido')
    p={'type':'suricata-source','created':time.time(),'revision':secrets.token_hex(16),'source':payload['source'],'enabled':payload['enabled']}
    digest=p['digest']=plan_digest(p)
    write_json(PLAN,p)
    return {'ok':True,'sha256':digest,'operation':'enable-source' if payload['enabled'] else 'disable-source',
            'source':payload['source'],'applied':False}


def snapshot_suricata():
    """Private bounded snapshot of default rules, named source files and config.

    This is recovery evidence, not a promise of atomic external rollback.
    Fail before mutation on unrecognised layout, missing primary rules or unsafe
    entries. Preserve metadata in manifest; never disclose source credentials.
    """
    from command_transport import durable_replace
    root=BASE/'suricata-backups'
    fd=trusted_directory(root,create=True,private=True)
    try:
        with os.scandir(fd) as entries:
            for count, _ in enumerate(entries,1):
                if count>=SU_MAX_GENERATIONS:raise StackError('Limite snapshot Suricata: archiviazione amministrativa richiesta')
    finally:os.close(fd)
    generation=secrets.token_hex(16)
    target=root/generation
    fd=trusted_directory(target,create=True,private=True);os.close(fd)
    manifest={}; total=0; count=0
    try:
        for label, directory, optional in (('rules',SU_RULES,False),('sources',SU_SOURCES,True),('config',SU_CONFIG,False)):
            try:fd=trusted_directory(directory)
            except FileNotFoundError:
                if optional:continue
                raise
            dest=target/label
            try:
                dfd=trusted_directory(dest,create=True,private=True);os.close(dfd)
                with os.scandir(fd) as entries:
                    for entry in entries:
                        count+=1
                        if count>SU_MAX_FILES:raise StackError('Troppi elementi nello snapshot Suricata')
                        name=entry.name
                        # Config may contain unrelated subdirectories; the
                        # backup covers top-level config files only.
                        if label=='config' and entry.is_dir(follow_symlinks=False):continue
                        if not re.fullmatch(r'[A-Za-z0-9_.-]{1,200}',name) or name in ('.','..'):
                            raise StackError('Nome file Suricata non supportato')
                        data,meta=read_root_file(directory,name,max_bytes=SU_MAX_RULE_BYTES if label=='rules' else 2*1024*1024)
                        total+=len(data)
                        if total>SU_MAX_TOTAL:raise StackError('Snapshot Suricata troppo grande')
                        durable_replace(dest/name,data,create_only=True)
                        manifest[label+'/'+name]={'sha256':hashlib.sha256(data).hexdigest(),'size':len(data),
                            'mode':stat.S_IMODE(meta.st_mode),'uid':meta.st_uid,'gid':meta.st_gid}
            finally:os.close(fd)
        if 'rules/suricata.rules' not in manifest or not manifest['rules/suricata.rules']['size'] or 'config/suricata.yaml' not in manifest:
            raise StackError('Layout Suricata non supportato o ruleset iniziale assente')
        write_json(target/'manifest.json',{'schema':1,'created':time.time(),'files':manifest})
        return generation
    except Exception:
        # Incomplete generations cannot be mistaken for completed backups:
        # they lack a manifest; retain them rather than recursively deleting.
        raise


def suricata_transaction(plan=None):
    from command_transport import durable_replace, durable_unlink
    require_suricata_ready()
    if not shutil.which('suricata-update') or not shutil.which('suricata'):
        raise StackError('Suricata e suricata-update obbligatori')
    # Refuse unsafe configuration and rule paths before invoking the engine.
    read_root_file(SU_CONFIG,'suricata.yaml',max_bytes=2*1024*1024)
    read_root_file(SU_RULES,'suricata.rules',max_bytes=SU_MAX_RULE_BYTES)
    previous=enabled_sources()
    verify_suricata_layout()
    # An already-invalid baseline cannot be relied on for recovery.
    su_run(['suricata','-T','--init-errors-fatal','-c',str(SU_CONFIG/'suricata.yaml')],100)
    generation=snapshot_suricata()
    if enabled_sources()!=previous:raise StackError('Stato sorgenti cambiato prima del journal')
    pending=BASE/'suricata-pending.json'
    journal={'schema':1,'state':'outcome-unknown','created':time.time(),'backup':generation,
             'source':plan['source'] if plan else None,'enabled':plan['enabled'] if plan else None,
             'digest':plan['digest'] if plan else None,'previous_enabled':sorted(previous)}
    durable_replace(pending,json.dumps(journal,sort_keys=True,allow_nan=False).encode(),create_only=True)
    try:
        expected=set(previous)
        if plan:
            name=plan['source'];enabled=plan['enabled']
            if (name in previous)!=enabled:
                su_run(['suricata-update','enable-source' if enabled else 'disable-source',name],50)
            if enabled:expected.add(name)
            else:expected.discard(name)
        if enabled_sources()!=expected:raise StackError('Stato sorgenti inatteso')
        su_run(['suricata-update','--no-reload','--output',str(SU_RULES)],150)
        if enabled_sources()!=expected:raise StackError('Stato sorgenti cambiato durante aggiornamento')
        # Validate the resulting on-disk configuration, never auto-reload.
        data,_=read_root_file(SU_RULES,'suricata.rules',max_bytes=SU_MAX_RULE_BYTES)
        if not data:raise StackError('Ruleset generato vuoto')
        verify_suricata_layout()
        su_run(['suricata','-T','--init-errors-fatal','-c',str(SU_CONFIG/'suricata.yaml')],100)
        current,_=read_root_file(SU_RULES,'suricata.rules',max_bytes=SU_MAX_RULE_BYTES)
        if hashlib.sha256(current).digest()!=hashlib.sha256(data).digest():raise StackError('Ruleset cambiato durante validazione')
        write_json(BASE/'suricata-last.json',{'schema':1,'backup':generation,'completed':time.time(),'digest':journal['digest'],
            'rules_sha256':hashlib.sha256(data).hexdigest(),'reload':'manual'})
        if plan:durable_unlink(PLAN)
        durable_unlink(pending)
    except Exception as exc:
        # Never blindly invert an operation or replace files potentially
        # changed by an external writer. Keep recovery evidence and block retry.
        raise StackError('Esito Suricata incerto: snapshot '+generation+' conservato; nessun reload IPTM, recupero amministrativo richiesto') from exc
    return {'ok':True,'validated':True,'reload':'manual','source':journal['source'],'backup':generation}


def suricata_apply(digest):
    require_suricata_ready()
    p=read_plan()
    if p.get('type')!='suricata-source' or not hmac.compare_digest(p['digest'],digest):raise StackError('SHA sorgente diverso')
    return suricata_transaction(p)


ATOM_DEB = 'suricata-atom-amd64.deb'
ATOM_SHA = 'de46a6f0eab4efccd420ef574bc042e03a0204de3ed160d6c9404e5262eeae41'
ATOM_VERSION = '1:8.0.8-1~bpo13+2+atom3'
ATOM_DIST = pathlib.Path('/usr/local/lib/iptables-manager/suricata-atom/dist') / ATOM_DEB
SU_INSTALL = BASE/'install'
APT_OPTIONS = ['--no-remove','--no-install-recommends','-o','Dpkg::Options::=--force-confold',
               '-o','APT::Get::AllowUnauthenticated=false','-o','Acquire::AllowInsecureRepositories=false',
               '-o','DPkg::Lock::Timeout=30']


def su_command(args, *, timeout=20, optional=False):
    env = {'LC_ALL':'C','PATH':'/usr/sbin:/usr/bin:/sbin:/bin','DEBIAN_FRONTEND':'noninteractive',
           'NEEDRESTART_MODE':'l'}
    result = capture(args, timeout=timeout, env=env, stdout_limit=2*1024*1024, stderr_limit=65536)
    if result.returncode:
        if optional:return ''
        raise StackError('Comando '+args[0]+' fallito: '+(result.stderr or result.stdout)[-240:])
    return result.stdout.strip()


def debian_suricata():
    """Require a Debian archive that APT regards as authenticated."""
    try:
        import apt
    except ImportError as exc:
        raise StackError('La verifica dei repository Debian richiede python3-apt') from exc
    cache = apt.Cache()
    try:
        if 'suricata' not in cache:raise StackError('Indice APT mancante: aggiornare gli indici Debian')
        for version in cache['suricata'].versions:
            origins = [o for o in version.origins if o.archive != 'now']
            if (origins and all(o.trusted and o.origin == 'Debian' and o.component == 'main' for o in origins)
                    and any(o.archive not in ('experimental','unstable') and 'backports' not in o.archive for o in origins)
                    and re.fullmatch(r'[0-9][A-Za-z0-9.+:~-]{0,100}',version.version)):
                return version.version
    finally:
        cache.close()
    raise StackError('Nessuna versione Suricata autenticata da Debian main negli indici APT')


def su_inventory():
    output = su_command(['dpkg-query','-W','-f=${Status}\t${Version}','suricata'],optional=True)
    if output.startswith('install ok installed\t'):
        version = output.split('\t',1)[1]
        return ('custom' if version==ATOM_VERSION else 'debian', version)
    if output and not output.startswith('deinstall ok config-files'):
        raise StackError('Stato DPKG incompleto o pacchetto in hold')
    return ('manual' if shutil.which('suricata') else 'absent','')


def su_package_plan(output, target, *, allow_change=False):
    steps = []
    for line in output.splitlines():
        if line.startswith(('Remv ','Purg ')):
            raise StackError('APT propone rimozioni: installazione annullata')
        if not line.startswith(('Inst ','Conf ')):continue
        parts = line.split()
        if len(parts)<3:raise StackError('Piano APT non riconosciuto')
        if line.startswith('Inst ') and parts[2].startswith('[') and not (allow_change and parts[1].split(':')[0]=='suricata'):
            raise StackError('APT propone aggiornamenti di altri pacchetti')
        steps.append(line)
    if not any(re.match(r'^Inst suricata(?::[a-z0-9]+)? (?:\[[^\]]+\] )?\('+re.escape(target)+r'(?: |\))',line) for line in steps):
        raise StackError('Il piano APT non contiene la versione richiesta')
    if len(steps)>300:raise StackError('Piano APT eccessivo')
    return steps


def su_custom(data=None):
    from command_transport import read_regular, durable_replace
    dest = SU_INSTALL/ATOM_DEB
    if data is None:
        source = dest if dest.exists() else ATOM_DIST
        try:data = read_regular(source,owner=0,limit=6*1024*1024)
        except FileNotFoundError as exc:raise StackError('Caricare il DEB Atom3 dalla cartella suricata-atom/dist') from exc
    if hashlib.sha256(data).hexdigest()!=ATOM_SHA:
        raise StackError('SHA-256 del DEB diverso dalla build Atom3 del progetto')
    if not dest.exists() or read_regular(dest,owner=0,limit=6*1024*1024)!=data:
        durable_replace(dest,data,mode=0o600)
    for field,expected in [('Package','suricata'),('Version',ATOM_VERSION),('Architecture','amd64')]:
        if su_command(['dpkg-deb','-f',str(dest),field])!=expected:
            raise StackError('Metadati del pacchetto custom inattesi')
    return str(dest)


def su_config_hash():
    from command_transport import read_regular
    if not os.path.lexists(SU_CONFIG):return None
    if SU_CONFIG.is_symlink() or not SU_CONFIG.is_dir():raise StackError('Percorso configurazione non sicuro')
    files = {}
    total = 0
    for path in [SU_CONFIG,*sorted(SU_CONFIG.rglob('*'))]:
        st = path.lstat()
        if st.st_uid or st.st_mode & 0o022 or path.is_symlink():
            raise StackError('Configurazione Suricata non protetta: richiesta verifica da console')
        name = path.relative_to(SU_CONFIG).as_posix()
        if path.is_dir():files[name] = 'dir'
        else:
            total += st.st_size
            if len(files)>SU_MAX_FILES or total>SU_MAX_TOTAL:raise StackError('Configurazione troppo grande')
            raw = read_regular(path,owner=0,limit=SU_MAX_RULE_BYTES,allow_empty=True)
            if path.suffix in ('.yaml','.yml') and re.search(rb'(?mi)^\s*copy-mode:\s*["\']?ips\b',raw):
                raise StackError('IPS inline: usare la console locale')
            files[name] = hashlib.sha256(raw).hexdigest()
    return plan_digest({'configuration':files})


def su_install_guard():
    if su_command(['dpkg','--audit']):raise StackError('DPKG non coerente')
    if (BASE/'suricata-pending.json').exists():raise StackError('Aggiornamento delle regole in sospeso')
    if su_command(['systemctl','is-active','suricata.service'],optional=True) or su_command(['pgrep','-x','suricata'],optional=True):
        raise StackError('Suricata in esecuzione: pianificare una finestra di manutenzione')
    state = su_command(['systemctl','show','suricata.service','-p','LoadState','-p','ActiveState','-p','DropInPaths'])
    if not ('ActiveState=inactive' in state and ('LoadState=loaded' in state or 'LoadState=not-found' in state)
            and 'DropInPaths=' in state.splitlines()):
        raise StackError('Unità personalizzata, mascherata o in transizione')
    for cmd in (['iptables-save'],['ip6tables-save'],['nft','list','ruleset']):
        if shutil.which(cmd[0]) and re.search(r'(?i)\b(?:NFQUEUE|queue)\b',su_command(cmd)):
            raise StackError('Code IPS rilevate: usare la console locale')
    if any(os.path.lexists(p) for p in ('/usr/local/bin/suricata','/usr/local/sbin/suricata',
                                         '/etc/systemd/system/suricata.service','/usr/local/etc/suricata')):
        raise StackError('Installazione personalizzata: usare il setup di migrazione da console')


def su_target(source, data=None):
    if source=='debian':
        version = debian_suricata()
        return version,'suricata='+version
    if source!='custom':raise StackError('Sorgente non valida')
    if su_command(['dpkg','--print-architecture'])!='amd64' or 'VERSION_CODENAME=trixie' not in pathlib.Path('/etc/os-release').read_text().splitlines():
        raise StackError('Atom3 richiede Debian/DietPi Trixie amd64')
    return ATOM_VERSION, su_custom(data)


def su_simulate(package, version, change):
    return su_package_plan(su_command(['apt-get','-s',*APT_OPTIONS,'install',package]),version,allow_change=change)


def su_install_plan(source, data=None):
    if (SU_INSTALL/'pending.json').exists():raise StackError('Installazione interrotta: controllare il journal da console')
    if data is not None and source!='custom':raise StackError('Il DEB è ammesso solo per Atom3')
    su_install_guard()
    old,previous = su_inventory()
    if old=='manual':raise StackError('Migrazione manuale richiesta')
    version,package = su_target(source,data)
    if version==previous:raise StackError('Versione già installata')
    if previous and su_target(old)[0]!=previous:
        raise StackError('Pacchetto precedente non reperibile per il ripristino')
    if previous and su_command(['systemctl','is-enabled','suricata.service'],optional=True):
        raise StackError('Per cambiare sorgente arrestare e disabilitare prima il servizio da console')
    steps = su_simulate(package,version,bool(previous))
    plan = {'created_at':int(time.time()),'revision':secrets.token_hex(16),'source':source,
            'previous':previous,'origin':old,'target':version,'config':su_config_hash(),
            'commands_summary':steps,'deb_sha256':ATOM_SHA if source=='custom' else '',
            'warnings':['Servizio lasciato fermo: configurare interfaccia e regole prima dell’avvio.',
                        'Il rollback conserva le dipendenze aggiunte.']}
    plan['sha256'] = plan_digest(plan)
    write_json(SU_INSTALL/'plan.json',plan)
    return {'ok':True,'plan':plan}


def su_change_package(version, package, steps, previous):
    """Only alter the selected package, never run a generic dependency repair."""
    args = ['apt-get',*APT_OPTIONS,'-y']
    if previous:args.append('--allow-downgrades')
    su_command([*args,'--download-only','install',package],timeout=300)
    if su_simulate(package,version,bool(previous))!=steps:
        raise StackError('Piano APT modificato durante il download')
    su_install_guard()
    su_command(['systemctl','mask','--runtime','suricata.service'])
    try:
        su_command([*args,'--no-download','install',package],timeout=360)
        if su_inventory()[1]!=version:raise StackError('Versione installata inattesa')
        if su_command(['systemctl','is-active','suricata.service'],optional=True):
            raise StackError('Servizio attivo inaspettatamente')
    finally:
        su_command(['systemctl','unmask','--runtime','suricata.service'])
    if su_command(['systemctl','is-enabled','suricata.service'],optional=True):
        su_command(['systemctl','disable','suricata.service'])
    info = su_command(['/usr/bin/suricata','-V'])
    configs = [p for p in (SU_CONFIG/'suricata.yaml',SU_CONFIG/'suricata/suricata.yaml') if p.is_file()]
    if len(configs)!=1:raise StackError('Configurazione mancante o ambigua')
    su_command(['/usr/bin/suricata','-T','-c',str(configs[0])],timeout=100)
    return info[:140]


def su_install_apply(digest):
    from command_transport import read_private_json, durable_unlink
    path = SU_INSTALL/'plan.json'
    plan = read_private_json(path,limit=131072)
    if (not plan or plan.pop('sha256',None)!=digest or plan_digest(plan)!=digest or
            not 0<=time.time()-plan['created_at']<=TTL or (SU_INSTALL/'pending.json').exists()):
        raise StackError('Piano cambiato, scaduto o journal pendente')
    su_install_guard()
    version,package = su_target(plan['source'])
    if (su_inventory()!=(plan['origin'],plan['previous']) or su_config_hash()!=plan['config']
            or version!=plan['target'] or su_simulate(package,version,bool(plan['previous']))!=plan['commands_summary']):
        raise StackError('Stato cambiato: rigenerare anteprima')
    backup = time.strftime('%Y%m%d-%H%M%S',time.gmtime())+'-'+secrets.token_hex(3)
    folder = SU_INSTALL/backup
    folder.mkdir(mode=0o700)
    if plan['config'] is not None:
        shutil.copytree(SU_CONFIG,folder/'etc-suricata',symlinks=True)
        if su_config_hash()!=plan['config']:raise StackError('Configurazione cambiata durante il backup')
    record = dict(plan,backup_id=backup)
    write_json(folder/'before.json',record)
    write_json(SU_INSTALL/'pending.json',record)
    durable_unlink(path)
    try:
        info = su_change_package(version,package,plan['commands_summary'],plan['previous'])
        record['after'] = su_config_hash()
        write_json(SU_INSTALL/'last.json',record)
        durable_unlink(SU_INSTALL/'pending.json')
    except Exception as exc:
        raise StackError('Verificare da console il journal e il backup '+backup+': '+str(exc)[:200]) from exc
    return {'ok':True,'backup_id':backup,'version':info,'source':plan['source'],'config_test_ok':True}


def su_install_rollback(backup):
    from command_transport import read_private_json, durable_unlink
    if not re.fullmatch('[0-9]{8}-[0-9]{6}-[a-f0-9]{6}',backup):raise StackError('Backup non valido')
    last = read_private_json(SU_INSTALL/'last.json',limit=131072)
    if not last or last['backup_id']!=backup or (SU_INSTALL/'pending.json').exists():
        raise StackError('Backup superato o transazione in sospeso')
    su_install_guard()
    if su_inventory()[1]!=last['target'] or su_config_hash()!=last['after']:
        raise StackError('Configurazione modificata dopo l’installazione: ripristino manuale richiesto')
    folder = SU_INSTALL/backup
    if last['previous']:
        version,package = su_target(last['origin'])
        if version!=last['previous']:raise StackError('Versione precedente non disponibile')
        steps = su_simulate(package,version,True)
    write_json(SU_INSTALL/'pending.json',dict(last,rollback=True))
    if last['previous']:
        su_change_package(version,package,steps,last['target'])
    else:
        su_command(['dpkg','--remove','suricata'],timeout=150)
        if su_inventory()[0]!='absent':raise StackError('Rimozione Suricata incompleta')
    if last['config'] is not None and su_config_hash()!=last['config']:
        restored = SU_CONFIG.with_name('.iptm-suricata-'+backup)
        shutil.copytree(folder/'etc-suricata',restored,symlinks=True)
        if SU_CONFIG.exists():SU_CONFIG.rename(SU_CONFIG.with_name('.iptm-after-'+backup))
        restored.rename(SU_CONFIG)
        if su_config_hash()!=last['config']:raise StackError('Controllare il ripristino della configurazione')
    durable_unlink(SU_INSTALL/'last.json')
    durable_unlink(SU_INSTALL/'pending.json')
    return {'ok':True,'backup_id':backup}


def su_install(args):
    from command_transport import read_private_json
    os.close(trusted_directory(SU_INSTALL,create=True,private=True))
    if args==['status']:
        old,version = su_inventory()
        last = read_private_json(SU_INSTALL/'last.json',limit=131072)
        pending = read_private_json(SU_INSTALL/'pending.json',limit=131072)
        known = (SU_INSTALL/ATOM_DEB).is_file() or ATOM_DIST.is_file()
        return {'ok':True,'origin':old,'version':version,'custom':{'available':known,'sha256':ATOM_SHA},
                'pending':pending.get('backup_id') if pending else None,
                'backups':[last['backup_id']] if last and not pending else []}
    if args==['plan']:
        raw = sys.stdin.buffer.read(6*1024*1024+1)
        if raw.startswith(b'!<arch>\n'):return su_install_plan('custom',raw)
        if len(raw)>1024:raise StackError('DEB o richiesta non validi')
        obj = strict_json_loads(raw)
        if type(obj) is not dict or set(obj)!={'source'}:raise StackError('Opzioni non consentite')
        return su_install_plan(obj['source'])
    if len(args)==2 and args[0]=='apply':return su_install_apply(args[1])
    if len(args)==2 and args[0]=='rollback':return su_install_rollback(args[1])
    raise StackError('Operazione installazione non valida')


def main(argv):
    check_root();safe_dir()
    from command_transport import domain_lock
    with domain_lock(LOCK):
        if argv[:1]==['suricata-install']:return su_install(argv[1:])
        if argv and argv[0] in ('suricata-refresh','suricata-stage','suricata-apply') and os.path.lexists(SU_INSTALL/'pending.json'):
            raise StackError('Installazione Suricata in sospeso: verificare il journal')
        if argv==['status']:return inventory()
        if argv==['suricata-sources']:return suricata_sources()
        if argv==['suricata-refresh']:return suricata_transaction()
        if argv in (['crowdsec-stage'],['suricata-stage']):
            contents=sys.stdin.buffer.read(8193)
            if len(contents)>8192:raise StackError('JSON troppo grande')
            obj=strict_json_loads(contents)
            return stage_feed(obj) if argv[0]=='crowdsec-stage' else stage_suricata(obj)
        if len(argv)==2 and argv[0] in ('crowdsec-apply','suricata-apply'):
            if not re.fullmatch(r'[a-f0-9]{64}',argv[1]):raise StackError('hash errato')
            return crowd_apply(argv[1]) if argv[0]=='crowdsec-apply' else suricata_apply(argv[1])
        if argv==['plan']:
            p=read_plan();return {k:v for k,v in p.items() if k!='values'}
        raise StackError('comando sconosciuto')
def coordinated_main(args):
    from command_transport import driver_admission, transaction_gate
    if args[:1]==['suricata-install'] and args[1:]!=['status']:
        with transaction_gate():return main(args)
    with driver_admission('security_stack',args):
        return main(args)

if __name__=='__main__':
    try:print(json.dumps(coordinated_main(sys.argv[1:]),ensure_ascii=False))
    except (StackError,ValueError,KeyError,OSError,subprocess.SubprocessError) as e:
        print(json.dumps({'ok':False,'error':str(e)},ensure_ascii=False));sys.exit(1)
