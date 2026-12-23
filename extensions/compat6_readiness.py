#!/usr/bin/env python3
"""IPTM 7.1.12: non-invasive diagnostics adapted from IPTM 6.11.3.

Concepts adopted from IPTM6 acceptance, external_checks, suricata_inspect
and legacy_audit. This is NOT the IPTM6 root worker and deliberately has no
mutation APIs. The report is local evidence, not proof of LAN/WAN reachability.
"""

from command_transport import capture, read_private_json
import json
import os
import pathlib
import shutil
import socket
import struct
import subprocess
import sys
import time

SERVICES=(('pihole-FTL','Pi-hole FTL'),('unbound','Unbound'),('dnscrypt-proxy','DNSCrypt-Proxy (servizio)'),('dnscrypt-proxy.socket','DNSCrypt-Proxy (socket)'),('crowdsec','CrowdSec'),('suricata','Suricata'),('iptm-mailguard','MailGuard'),('iptm-mailguard-web','MailGuard web'),('iptm-rspamd','Rspamd dedicato'),('iptm-rspamd-redis','Redis MailGuard'),('iptm-iot-discovery','Discovery IoT'))
TX_PATHS=(('/var/lib/iptm-network-runtime/transaction.json','Rete'),
          ('/var/lib/iptm-qos-engine/active.json','QoS'),
          ('/var/lib/iptm-sqm-uplink/state.json','SQM uplink'),
          ('/var/lib/iptm-sqm-reconcile/state.json','SQM reconcile'))
TERMINAL={'confirmed','rolled-back','restored','completed','recovered','cancelled'}
MARKERS=(('/var/lib/iptm-update-recovery/pending.json','Aggiornamento'),
         ('/var/lib/iptables-manager/pending.json','Firewall IPv4 (percorso predefinito)'),
         ('/var/lib/iptm/ipv6-control/pending.json','Firewall IPv6'),
         ('/var/lib/iptables-manager/backups/dns-guard/pending.json','DNS Guard (percorso predefinito)'))

def cmd(argv,seconds=1.5):
    """Fixed binary and argument arrays only; no shell. No raw logs released."""
    try:
        p=capture(argv, timeout=seconds, stdout_limit=24000)
        return p.returncode,p.stdout[:24000]
    except (OSError, subprocess.TimeoutExpired):return None,''

def unit_name(unit):
    return unit if unit.endswith('.socket') else unit+'.service'

def service(unit):
    rc,out=cmd(['/usr/bin/systemctl','is-active',unit_name(unit)],1.3)
    state=out.strip()
    return True if rc==0 and state=='active' else False if state in ('inactive','failed') else None

def services_status(units):
    """One systemctl invocation instead of a sequential probe per service.

    Exit code 3 merely means one or more units are inactive: parse *all* lines.
    If an older systemctl returns unexpected output, use the original checks.
    """
    rc,out=cmd(['/usr/bin/systemctl','is-active',*(unit_name(u) for u in units)],2.0)
    # A timed-out batch must not fan out into N more timed-out commands.
    if rc is None:return dict.fromkeys(units, None)
    lines=out.strip().splitlines()
    known={'active','inactive','failed','activating','deactivating','reloading','unknown'}
    if rc in (0,3,4) and len(lines)==len(units) and all(x.strip() in known for x in lines):
        return dict(zip(units,(True if x.strip()=='active' else False if x.strip() in ('inactive','failed') else None for x in lines),strict=True))
    return {u:service(u) for u in units}

def ipv6_disabled():
    root=pathlib.Path('/proc/sys/net/ipv6/conf')
    if not root.is_dir():return None
    try:
        flags=[]
        for f in root.glob('*/disable_ipv6'):
            if f.parent.name in ('all','default'):continue
            if f.is_symlink():continue
            flags.append(f.read_text().strip()=='1')
        if not flags:return None
        return all(flags)
    except (OSError,ValueError):return None

def transactions():
    found=[]
    for name,label in MARKERS:
        try:
            pathlib.Path(name).lstat()
        except FileNotFoundError:
            continue
        except OSError:
            found.append(label+': stato non verificabile')
        else:
            found.append(label+': journal presente')
    for name,label in TX_PATHS:
        try:
            doc=read_private_json(name,limit=1024*1024)
            if doc is None:continue
            states=[doc[k] for k in ('state','status') if k in doc]
            if not states or any(type(x) is not str for x in states) or len(set(states))!=1:
                found.append(label+': stato non verificabile')
            elif states[0] not in TERMINAL:
                found.append(label+': transazione non conclusa o stato sconosciuto')
        except (ValueError,OSError,UnicodeError,TypeError):
            found.append(label+': journal non verificabile')
    return found

def udp_dns(port):
    """Controlled DNS A query to localhost; only check reply ID/QR. No user data."""
    packet=struct.pack('!HHHHHH',0x4C62,0x0100,1,0,0,0)+b'\x07example\x03org\x00'+struct.pack('!HH',1,1)
    sock=socket.socket(socket.AF_INET,socket.SOCK_DGRAM)
    try:
        import secrets
        packet=secrets.token_bytes(2)+packet[2:]
        sock.settimeout(.35);sock.connect(('127.0.0.1',port));sock.send(packet);raw=sock.recv(1024)
        return len(raw)>=12 and raw[:2]==packet[:2] and bool(raw[2]&0x80) and not bool(raw[2]&0x02) and not (raw[3]&0x0f) and raw[4:6]==b'\x00\x01' and raw[12:len(packet)]==packet[12:]
    except OSError:return False
    finally:sock.close()

def host_resource_report(proc=pathlib.Path('/proc')):
    values={}
    seen=set()
    try:
        with (proc/'meminfo').open() as f:
            for line in f.read(16384).splitlines():
                key,sep,raw=line.partition(':')
                if key in ('MemTotal','MemAvailable','SwapTotal','SwapFree'):
                    fields=raw.split()
                    if key in seen:
                        values.pop(key,None)
                        continue
                    seen.add(key)
                    if len(fields)==2 and fields[0].isascii() and fields[0].isdigit() and len(fields[0])<=13 and fields[1]=='kB':
                        value=int(fields[0])
                        if value<=10**12:values[key]=value
    except OSError:pass
    def pressure(kind,mode):
        try:
            with (proc/'pressure'/kind).open() as f:
                rows=f.read(4096).splitlines()
            row=next(x for x in rows if x.startswith(mode+' '))
            v=float(next(x[6:] for x in row.split() if x.startswith('avg10=')))
            return v if 0<=v<=100 else None
        except (OSError,ValueError,StopIteration):return None
    available=values.get('MemAvailable')
    total=values.get('MemTotal')
    swap_total=values.get('SwapTotal');swap_free=values.get('SwapFree')
    if available is not None and total is not None and available>total:available=None
    swap_used=swap_total-swap_free if swap_total is not None and swap_free is not None and swap_free<=swap_total else None
    cpu=pressure('cpu','some');memory=pressure('memory','full');io=pressure('io','full')
    flags=[]
    if available is not None and available<131072:flags.append('RAM critica')
    elif available is not None and available<524288:flags.append('RAM ridotta')
    if memory is not None and memory>=2:flags.append('Pressione memoria')
    if cpu is not None and cpu>=25:flags.append('Contesa CPU')
    if io is not None and io>=5:flags.append('Attesa I/O')
    return {'available_kib':available,'total_kib':total,'swap_used_kib':swap_used,'cpu_psi':cpu,'memory_psi':memory,'io_psi':io,'warnings':flags}

def boot_identity():
    try:
        value = pathlib.Path('/proc/sys/kernel/random/boot_id').read_text().strip()
        return value if len(value)==36 else None
    except (OSError, UnicodeError):
        return None


def report():
    started=int(time.time()); boot=boot_identity()
    checks=[]; dns_samples={}; nfqueue=None
    def add(group,title,state,detail):
        checks.append({'group':group,'title':title,'status':state,'detail':detail})
    status=services_status([key for key,_ in SERVICES]+['iptm-guard'])
    for unit,title in SERVICES:
        on=status[unit]
        # Stopped is not necessarily an error: all components are optional.
        add('Servizi',title,'ok' if on else 'info' if on is False else 'warn',
            'Unità attiva' if on else 'Non attivo (può essere intenzionale)' if on is False else 'Stato non leggibile')
    resources=host_resource_report()
    def mib(k):return str(resources[k]//1024)+' MiB' if resources[k] is not None else 'non disponibile'
    def psi(k):return format(resources[k],'.2f')+'%' if resources[k] is not None else 'non disponibile'
    add('Risorse host','RAM e swap','warn' if resources['warnings'] else 'info',
        'RAM disponibile: '+mib('available_kib')+' / '+mib('total_kib')+'; swap utilizzato: '+mib('swap_used_kib'))
    add('Risorse host','Pressione CPU, memoria e I/O','warn' if resources['warnings'] else 'info',
        'PSI avg10: CPU some '+psi('cpu_psi')+', memoria full '+psi('memory_psi')+', I/O full '+psi('io_psi')+'. '+('; '.join(resources['warnings']) or 'Nessuna soglia osservata')+'. Nessun servizio arrestato.')
    ipt=shutil.which('iptables-save')
    hooks=None
    filter_rules=[]
    if ipt:
        rc,data=cmd([ipt,'-t','filter'],2.0)
        if rc==0:
            filter_rules=[line for line in data.splitlines() if line.startswith('-A ')]
            refs=[line for line in filter_rules if 'crowdsec' in line.lower()]
            hooks=len(refs)
            add('Protezione','Regole iptables leggibili','ok','Tabella filter acquisita; nessuna modifica eseguita')
        else:add('Protezione','Regole iptables leggibili','warn','iptables-save non ha restituito dati verificabili')
    else:add('Protezione','Regole iptables leggibili','warn','iptables-save non trovato')
    cscli=shutil.which('cscli'); bouncers=None
    if cscli:
        rc,out=cmd([cscli,'bouncers','list','-o','json'],2.0)
        if rc==0:
            try:
                parsed=json.loads(out)
                if isinstance(parsed,list):bouncers=len(parsed)
                elif isinstance(parsed,dict) and isinstance(parsed.get('items'),list):bouncers=len(parsed['items'])
            except (ValueError,TypeError):pass
    if status['crowdsec'] is True:
        if hooks and bouncers is not None and bouncers>0:
            add('Protezione','CrowdSec: integrazione firewall','ok',f'Bouncer registrati: {bouncers}; riferimenti iptables: {hooks}. Blocco effettivo non provato')
        elif hooks:
            add('Protezione','CrowdSec: integrazione firewall','info','Riferimenti iptables presenti; registrazione bouncer non verificata')
        else:
            add('Protezione','CrowdSec: integrazione firewall','warn','Servizio attivo, ma collegamento a iptables non dimostrato. Controlla il bouncer')
    elif cscli:
        add('Protezione','CrowdSec: integrazione firewall','info','CLI disponibile; CrowdSec non risulta attivo')
    su=shutil.which('suricata-update'); sc=shutil.which('suricata')
    if sc:
        if hooks is None:add('Protezione','Suricata IPS','info','Non è possibile verificare le regole NFQUEUE')
        else:
            inline=any('NFQUEUE' in line for line in filter_rules)
            nfqueue=inline
            add('Protezione','Suricata IPS','info','NFQUEUE visibile in filter: '+('sì' if inline else 'no')+'. Non certifica l’enforcement inline')
        if su:
            rc,out=cmd([su,'list-enabled-sources'],2.0)
            add('Protezione','Suricata: fonti firme','ok' if rc==0 else 'info',
                'Elenco fonti consultabile' if rc==0 else 'Comando non disponibile in questa installazione')
        else:add('Protezione','Suricata: fonti firme','info','suricata-update non installato')
    v6=ipv6_disabled()
    add('Rete','IPv6 sulle interfacce','info',
        'Disabilitato sulle interfacce rilevate' if v6 is True else
        'Almeno una interfaccia mantiene IPv6' if v6 is False else 'Stato IPv6 non determinabile')
    for unit,port in (('pihole-FTL',53),('unbound',5335)):
        if status[unit] is True:
            response=udp_dns(port)
            dns_samples[unit]=response
            add('DNS',('Pi-hole' if unit=='pihole-FTL' else 'Unbound')+' · DNS locale',
                'ok' if response else 'info','Risposta DNS su 127.0.0.1:'+str(port) if response else
                'Nessuna risposta dal loopback:'+str(port)+'; il servizio può ascoltare su un altro IP/porta')
    pending=transactions()
    add('Ripristino','Transazioni locali','warn' if pending else 'ok',
        '; '.join(pending) if pending else 'Nessuna transazione sospesa rilevata nei registri controllati; percorsi personalizzati non inclusi')
    add('Ripristino','Protezione di rete','info',
        'IPTM guard attivo' if status['iptm-guard'] else 'Controllare lo stato del watchdog quando si applicano modifiche al firewall')
    counts={kind:sum(r['status']==kind for r in checks) for kind in ('ok','warn','info')}
    completed=int(time.time())
    # Typed observations from this same report, not a second set of probes.
    # No unit output, configuration, addresses or journal contents exported.
    evidence={'schema':1,'boot_id':boot if boot==boot_identity() else None,
              'started':started,'completed':completed,'services':status,
              'dns_loopback':dns_samples,'crowdsec_refs':hooks,
              'bouncer_count':bouncers,'nfqueue':nfqueue,
              'pending_count':len(pending),
              'resources':{k:resources[k] for k in ('available_kib','total_kib','swap_used_kib','cpu_psi','memory_psi','io_psi')}}
    return {'ok':True,'mode':'READ_ONLY','origin':'IPTM 6.11.3: acceptance, external_checks, suricata_inspect',
            'evidence':evidence,
            'checks':checks,'counts':counts,
            'limits':'Controlli locali: non dimostrano raggiungibilità LAN/WAN, blocco reale IPS, correttezza dei DNS dei client o possibilità di rollback dopo riavvio. Nessuna modifica applicata.'}

def main(argv):
    if argv!=['report']:raise ValueError('Comando non supportato')
    if os.geteuid()!=0:raise PermissionError('Root richiesto')
    print(json.dumps(report(),ensure_ascii=False,separators=(',',':')))

if __name__=='__main__':
    try:main(sys.argv[1:])
    except (ValueError,PermissionError,OSError) as error:
        print(json.dumps({'ok':False,'error':str(error)[:140]}));sys.exit(1)
