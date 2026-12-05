#!/usr/bin/env python3
"""IPTM rules.v4 static policy audit and in-memory draft hardening.

No root commands, files, iptables calls, network access, or writes.
Only recognises ipsave text; opaque and unknown lines remain byte-identical.
Run: python3 rules_optimizer.py audit|harden|conservative < rules.v4
"""
from __future__ import annotations
import hashlib
import ipaddress
import json
import re
import shlex
import sys
from collections import defaultdict
from bisect import bisect_left
from functools import cached_property
from dataclasses import dataclass

MAX_INPUT = 2 * 1024 * 1024
MAX_RULES = 20000
MAX_LINES = 30000
MAX_FINDINGS = 200
MAX_CHANGES = 200
MANAGED_BEGIN = re.compile(r'^# >>> IPTM:([a-zA-Z0-9_.-]+)(?:\s|$)')
MANAGED_END = re.compile(r'^# <<< IPTM:([a-zA-Z0-9_.-]+)$')
MAC_RX = re.compile(r'(?i)^([0-9a-f]{2}:){5}[0-9a-f]{2}$')

@dataclass
class R:
    index: int
    table: str
    chain: str
    section: str
    text: str
    tokens: list[str]
    target: str

    def option(self, *names):
        for x in names:
            try:
                i = self.tokens.index(x)
                if i + 1 < len(self.tokens):
                    return self.tokens[i + 1]
            except ValueError:
                continue
        return ''

    def negated(self, *names):
        return any(t in names and ((i>0 and self.tokens[i-1]=='!') or (i+1<len(self.tokens) and self.tokens[i+1]=='!')) for i,t in enumerate(self.tokens))

    @cached_property
    def port_ranges(self):
        """Closed intervals, never materialize every port in a range."""
        names = ('--dport', '--dports', '--destination-port', '--destination-ports')
        raw = self.option(*names)
        if not raw or self.negated(*names):
            return ()
        ranges = []
        for item in raw.split(','):
            if not re.fullmatch(r'[0-9]{1,5}(?::[0-9]{1,5})?', item):
                return ()
            lo, _, hi = item.partition(':')
            a, b = int(lo), int(hi or lo)
            if not 0 <= a <= b <= 65535:
                return ()
            ranges.append((a,b))
        return tuple(merge_ranges(ranges))

    def has_port(self, port):
        return any(a <= port <= b for a,b in self.port_ranges)

    def has_port_condition(self):
        return bool(self.option('--dport','--dports','--destination-port','--destination-ports'))

    def source(self):
        return self.option('-s', '--source')

    def proto(self):
        return self.option('-p', '--protocol')

    def mac(self):
        return self.option('--mac-source').lower()

    def unrestricted(self):
        # Destination narrowing is NOT a source restriction: SSH on the WAN
        # address remains reachable from the Internet. 0/0 is no restriction.
        iface = self.option('-i', '--in-interface')
        if iface and '+' not in iface and not self.negated('-i','--in-interface'):
            return False
        if self.option('--mac-source','--src-range') and not self.negated('--mac-source','--src-range'):
            return False
        source = self.source()
        if self.negated('-s','--source'):
            return True
        if not source or source == 'anywhere':
            return True
        try:
            return any(ipaddress.ip_network(v, strict=False).prefixlen == 0 for v in source.split(','))
        except ValueError:
            return True


def merge_ranges(ranges):
    merged=[]
    for lo,hi in sorted(ranges):
        if merged and lo <= merged[-1][1]+1:
            merged[-1]=(merged[-1][0], max(hi,merged[-1][1]))
        else:
            merged.append((lo,hi))
    return merged


def parse(text):
    if not isinstance(text,str) or not text.strip() or len(text.encode('utf-8')) > MAX_INPUT or re.search(r'[\x00-\x08\x0b\x0c\x0e-\x1f\x7f]',text):
        raise ValueError('File assente, troppo grande o non testuale')
    lines = text.splitlines(keepends=True)
    if len(lines)>MAX_LINES:
        raise ValueError('Troppe righe')
    rules=[]; table=''; section=''; chains=defaultdict(set); warnings=[]; tables=set(); tags=set()
    for i,raw in enumerate(lines):
        line=raw.strip()
        if not line: continue
        if line.startswith('*'):
            name=line[1:]
            if table or name in tables or name not in ('raw','mangle','nat','filter','security'):
                raise ValueError(f'Tabella non valida alla riga {i+1}')
            table=name; tables.add(name)
        elif line=='COMMIT':
            if not table or section: raise ValueError(f'COMMIT o sezione incompleta alla riga {i+1}')
            table=''
        elif line.startswith('# >>> IPTM:'):
            m=MANAGED_BEGIN.match(line)
            if not table or section or not m or (table,m.group(1)) in tags:
                raise ValueError(f'Marcatore di apertura non valido alla riga {i+1}')
            section=m.group(1);tags.add((table,section))
        elif line.startswith('# <<< IPTM:'):
            m=MANAGED_END.match(line)
            if not section or not m or m.group(1)!=section:
                raise ValueError(f'Marcatore di chiusura non valido alla riga {i+1}')
            section=''
        elif line.startswith('#'):
            continue
        elif table and line.startswith(':'):
            m=re.fullmatch(r':([A-Za-z0-9_.:-]{1,28}) (ACCEPT|DROP|-) \[\d+:\d+\]',line)
            if not m or m.group(1) in chains[table]: raise ValueError(f'Catena non valida alla riga {i+1}')
            chains[table].add(m.group(1))
            if table=='filter' and m.group(1) in ('INPUT','FORWARD') and m.group(2)=='ACCEPT':
                warnings.append({'id':'DEFAULT_ACCEPT','severity':'critical','message':'Policy permissiva: '+m.group(1),'lines':[i+1],'resolution':'manual'})
        elif table and re.match(r'^(?:\[\d+:\d+\]\s+)?-A\s',line):
            if len(rules)>=MAX_RULES: raise ValueError('Troppe regole')
            text_rule=re.sub(r'^\[\d+:\d+\]\s+','',line)
            tok=shlex.split(text_rule,posix=True)
            if len(tok)<2 or tok[1] not in chains[table]: raise ValueError(f'Catena non dichiarata alla riga {i+1}')
            # Values of known opaque text options must not be interpreted as switches.
            semantic=[]; j=0
            while j<len(tok):
                if tok[j] in ('--comment','--string','--hex-string','--log-prefix','--nflog-prefix','--ulog-prefix') and j+1<len(tok):
                    j+=2;continue
                semantic.append(tok[j]);j+=1
            target=next((semantic[j+1] for j in range(len(semantic)-1) if semantic[j] in ('-j','--jump','-g','--goto')),'')
            rules.append(R(i,table,tok[1],section,text_rule,semantic,target))
        else:
            raise ValueError(f'Riga non riconosciuta: {i+1}')
    if table or section or 'filter' not in tables or not {'INPUT','FORWARD','OUTPUT'} <= chains['filter']:
        raise ValueError('Tabelle o catene obbligatorie incomplete')
    return lines,rules,chains,tables,warnings


def cidr_nets(rules):
    nets = {}
    for r in rules:
        if r.negated('-s','--source') or r.section not in ('lockout', 'ssh-acc', 'lan-tcp', 'dns-redir', 'nat-masq'):
            continue
        for val in r.source().split(','):
            if not val:
                continue
            try:
                net = ipaddress.ip_network(val, strict=False)
                if isinstance(net, ipaddress.IPv4Network) and net.is_private and net.prefixlen >= 8:
                    nets[net]=None
            except ValueError:
                pass
    return list(nets)


def analyze(original):
    lines, rules, chains, tables, warnings = parse(original)
    findings = list(warnings)
    changes = []
    removed = set()
    section_rules = defaultdict(list)
    by_chain = defaultdict(list)
    for r in rules:
        section_rules[(r.table, r.section)].append(r)
        by_chain[(r.table, r.chain)].append(r)
    lan = cidr_nets(rules)

    def report(id, sev, message, rs=(), fix='manual', extra=None):
        if len(findings) >= MAX_FINDINGS: return
        linesp = sorted({r.index+1 for r in rs})[:20]
        rec = {'id':id, 'severity':sev,'message':message,'lines':linesp,'resolution':fix}
        if extra:
            rec['details'] = extra
        findings.append(rec)

    # Stateful extensions, raw hooks and managed section order cannot be
    # rewritten from an offline text dump without topology and kernel evidence.
    old_ssh = [r for r in section_rules[('filter','ssh-acc')]
               if r.chain == 'INPUT' and r.proto() == 'tcp' and
               ('-m recent' in r.text or '-m connlimit' in r.text) and
               '--ctstate' not in r.tokens]
    if old_ssh:
        report('SSH_ESTABLISHED_RATE_LIMIT','critical',
               'Limite SSH anche su sessioni aperte: rigenerare dalla configurazione e verificare le nuove connessioni.',old_ssh)

    # Generated SSH rules without source/interface restrictions can expose remote administration.
    open_ssh = [r for r in by_chain[('filter','INPUT')] if r.target == 'ACCEPT'
                and r.proto() == 'tcp' and (r.has_port(22) or not r.has_port_condition()) and r.unrestricted()]
    physical_ssh = [r for r in by_chain[('filter','INPUT')]
                    if r.target == 'ACCEPT' and r.proto() == 'tcp' and r.has_port(22)
                    and not r.source() and r.option('-i','--in-interface')
                    and not r.option('-i','--in-interface').startswith(('lo','wg','tun','tailscale','zt'))]
    if physical_ssh:
        report('SSH_INTERFACE_ONLY','high',
            'SSH autorizzato in base alla sola interfaccia fisica: su WAN o Single-NIC può essere raggiungibile da reti non fidate.',
            physical_ssh,'manual')
    if open_ssh:
        report('SSH_GLOBAL','critical','SSH TCP/22 senza ambito di origine affidabile.',open_ssh)
    broad_lan = [r for r in by_chain[('filter','INPUT')] if r.section=='lan-tcp' and r.target=='ACCEPT'
                 and r.proto()=='tcp' and not r.has_port_condition()]
    if broad_lan:
        report('LAN_ANY_TCP','critical','TCP dalla LAN senza limite di porta: circoscrivere i servizi.',broad_lan)
    docker_ports = [r for r in by_chain[('filter','INPUT')] if r.section=='apps' and 'IPTM-app:docker' in r.text
                    and r.target=='ACCEPT' and r.proto()=='tcp' and (r.has_port(2375) or r.has_port(2376))]
    if docker_ports:
        report('DOCKER_API','critical','Apertura API Docker TCP/2375 o 2376: verificare accesso amministrativo.',docker_ports)
    docker_host = [r for r in by_chain[('filter','INPUT')] if r.section in ('docker-net','svc-in-b','svc-in-a')
                   and r.target=='ACCEPT' and r.proto()=='' and r.source() and r.source().startswith('172.16.')]
    if docker_host:
        report('DOCKER_BROAD_HOST','high','Una subnet Docker può accedere a tutte le porte dell’host.',docker_host,'manual')
        # Preserve to avoid interrupting legitimate host-container communication.

    # Build port unions once per protocol.  No per-port expansion or
    # Cartesian product of raw rules and INPUT rules. Overlap is advisory only.
    for proto in ('tcp','udp'):
        allows=[r for r in by_chain[('filter','INPUT')] if r.target=='ACCEPT' and r.proto()==proto and r.port_ranges]
        union=merge_ranges(v for r in allows for v in r.port_ranges)
        ends=[b for a,b in union]
        conflicts=[]
        for r in by_chain[('raw','PREROUTING')]:
            if r.target!='DROP' or r.proto()!=proto: continue
            for lo,hi in r.port_ranges:
                j=bisect_left(ends,lo)
                if j<len(union) and union[j][0]<=hi:
                    conflicts.append(r);break
        if conflicts:
            report('RAW_FILTER_CONFLICT','high',f'Possibile sovrapposizione raw DROP / INPUT ACCEPT ({proto}); verificare interfacce e sorgenti. Nessun blocco rimosso.',conflicts+allows[:3])
    # A strictly unconditional terminal verdict shadows subsequent rules.
    for (table,chain), group in by_chain.items():
        for i,r in enumerate(group):
            if i+1<len(group) and re.fullmatch(r'-A [A-Za-z0-9_.:-]{1,28} -j (?:ACCEPT|DROP|REJECT)',r.text):
                report('TERMINAL_SHADOW','high','Verdetto terminale incondizionato: regole successive irraggiungibili nella stessa catena.',[r]+group[i+1:i+4]);break
    # Reverse scan: retain only the nearest restrictive rules, linear in rule count.
    later=[]
    for r in reversed(by_chain[('filter','FORWARD')]):
        if r.target in ('DROP','REJECT','LOG-DROP') and r.proto() and r.has_port_condition():
            later=([r]+later)[:3]
        elif r.target=='ACCEPT' and r.option('-o') and not r.has_port_condition() and later:
            report('FORWARD_SHADOW','high','ACCEPT di transito anticipato: verificare sovrapposizione con blocchi successivi.',[r]+later)
            break

    # Report generated dot block before unconditional LAN/WG outbound ACCEPT in FORWARD.
    dot_section = [r for r in section_rules[('filter','dot')] if r.chain=='FORWARD' and r.target in ('DROP','REJECT')]
    preemptive = [r for r in by_chain[('filter','FORWARD')] if r.target=='ACCEPT'
                  and r.section in ('lan-out','svc-fwd','wg-fwd')]
    dot_early = bool(dot_section and preemptive and min(r.index for r in dot_section)>min(r.index for r in preemptive))
    if dot_early:
        report('DOT_SHADOW','high','Il blocco DoT/853 arriva dopo un ACCEPT di transito.',dot_section+preemptive[:2],'manual')

    # IPTM-MAC-FWD is a first-match terminal gate; a second FORWARD policy is not always redundant.
    chainjump={r.mac() for r in by_chain[('filter','FORWARD')] if r.target=='IPTM-MAC-FWD' and MAC_RX.fullmatch(r.mac())}
    chaininput={r.mac() for r in by_chain[('filter','INPUT')] if r.target=='IPTM-MAC-IN' and MAC_RX.fullmatch(r.mac())}
    dnsnat={r.mac() for r in by_chain[('nat','PREROUTING')] if r.target=='DNAT' and MAC_RX.fullmatch(r.mac())}
    policy={r.mac() for r in by_chain[('filter','FORWARD')] if r.section.startswith('iot-') and MAC_RX.fullmatch(r.mac())}
    for id, got in [('IOT_FWD_MISSING', policy-chainjump), ('IOT_INPUT_MISSING',policy-chaininput),('IOT_DNAT_MISSING',policy-dnsnat)]:
        if got:
            report(id,'high' if id=='IOT_FWD_MISSING' else 'medium',
                'Alcuni MAC IoT hanno policy FORWARD ma non appartengono al gruppo '+{'IOT_FWD_MISSING':'isolamento forte','IOT_INPUT_MISSING':'controlli INPUT','IOT_DNAT_MISSING':'DNS DNAT'}[id]+'.',
                [r for r in by_chain[('filter','FORWARD')] if r.mac() in got][:4], 'manual',{'mac':sorted(got)})
    if policy & chainjump:
        report('IOT_DUAL_POLICY','medium','Policy IoT per MAC in FORWARD coesiste con il salto IPTM-MAC-FWD: possibile sovrapposizione (non sempre equivalente).',
            [r for r in by_chain[('filter','FORWARD')] if r.mac() in policy & chainjump][:4],'manual')

    appnames={}
    for r in by_chain[('filter','INPUT')]:
        if 'IPTM-app:' in r.text:
            m=re.search(r'IPTM-app:([\w-]+)',r.text)
            if m:
                appnames.setdefault(m.group(1),set()).add((r.proto(), r.port_ranges))
    dnsprofiles={'adguard','pihole','unbound','dnsmasq'} & set(appnames)
    if len(dnsprofiles)>1:
        report('DNS_PROFILES','medium','Profili DNS sovrapposti: il firewall non dimostra che i programmi siano tutti in ascolto.',
               [r for r in by_chain[('filter','INPUT')] if any('IPTM-app:'+p in r.text for p in dnsprofiles)][:4], 'manual',{'profiles':sorted(dnsprofiles)})

    # Broad structural hazards: report only, do not rewrite custom rules or
    # invent routing/interface identities from an offline iptables-save file.
    global_raw = [r for r in by_chain[('raw','PREROUTING')]
                  if r.target == 'DROP' and r.proto() in ('tcp','udp')
                  and not r.option('-i','--in-interface')]
    if global_raw:
        report('RAW_ALL_INTERFACES','high',
               'Filtro raw applicato su tutte le interfacce: può bloccare LAN, discovery o servizi prima di INPUT/FORWARD.',
               global_raw[:5], 'manual')
    global_snat = [r for r in by_chain[('nat','POSTROUTING')]
                   if r.target in ('MASQUERADE','SNAT') and not r.source()
                   and r.option('-j','--jump') != 'RETURN']
    if global_snat:
        report('GLOBAL_SNAT','high',
               'NAT senza subnet di origine: valutare Docker, WireGuard, hairpin NAT e traffico locale.',
               global_snat[:5], 'manual')
    generic_host = [r for r in by_chain[('filter','INPUT')]
                    if r.target == 'ACCEPT' and r.proto() in ('tcp','udp')
                    and not r.has_port_condition() and r.section != 'spi-in'
                    and not r.option('--ctstate') and r.option('-i') != 'lo']
    if generic_host:
        report('HOST_PROTOCOL_ALL_PORTS','critical',
               'Tutte le porte TCP/UDP vengono consentite a una sorgente; preferire accessi per porta e interfaccia.',
               generic_host[:5], 'manual')
    broad_forward = [r for r in by_chain[('filter','FORWARD')]
                     if r.target == 'ACCEPT' and not r.option('-o','--out-interface')
                     and not r.option('-d','--destination') and not r.has_port_condition()
                     and (r.source() or r.option('-i'))]
    if broad_forward:
        report('FORWARD_UNBOUNDED','high',
               'FORWARD senza destinazione e interfaccia di uscita può consentire transiti tra reti non previsti.',
               broad_forward[:5], 'manual')
    # Direct host SNAT with a same-interface DNS DNAT can be intentional hairpin NAT.
    hostmasq=[r for r in by_chain[('nat','POSTROUTING')] if r.section.startswith('cust-') and r.target=='MASQUERADE' and r.source()]
    if hostmasq:
        report('SINGLE_NIC_SNAT','medium','MASQUERADE per singoli client sulla stessa interfaccia: controllare NAT hairpin e percorsi LAN↔LAN.',hostmasq[:3],'manual')

    # Source-only LAN rules do not authenticate the ingress network on a
    # shared physical NIC: require topology/rp_filter review rather than
    # inventing an interface rule that might lock out remote administrators.
    lan_trust = [r for r in by_chain[('filter','INPUT')] if r.target=='ACCEPT' and
                 r.source() and not r.option('-i','--in-interface') and
                 r.section in ('lockout','svc-in-a','apps','ssh-acc')]
    if lan_trust:
        report('SOURCE_TRUST_NO_INTERFACE','medium',
            'Eccezioni per IP sorgente senza controllo dell’interfaccia: su Single-NIC verificare spoofing LAN/WAN e gateway.',
            lan_trust[:3], 'manual')
    fw_wide = [r for r in by_chain[('filter','FORWARD')] if r.target=='ACCEPT' and
               r.section in ('lan-out','svc-fwd','wg-fwd') and not r.has_port_condition() and
               (r.source() or r.option('-i','--in-interface'))]
    if fw_wide:
        report('FORWARD_WIDE_ACCEPT','medium',
            'Transito esteso verso WAN/VPN: le regole DROP che lo seguono potrebbero non essere raggiunte.',
            fw_wide[:3], 'manual')

    # A few combinations require system state that an offline rules file cannot prove.
    vpnwide=[r for r in by_chain[('filter','INPUT')] if r.target=='ACCEPT' and
             r.option('-i') in ('wg0','tun0','tailscale0') and not r.has_port_condition()]
    if vpnwide:
        report('VPN_HOST_ANY','medium','La VPN può raggiungere ogni porta dell’host: usare policy granulari se la VPN include client non fidati.',vpnwide,'manual')
    alg=[r for r in by_chain[('raw','PREROUTING')] if r.target=='CT' and r.option('--helper') in ('ftp','sip','tftp')]
    if alg:
        report('ALG_CONNTRACK','medium','Helper FTP/SIP/TFTP in raw senza limiti di rete: mantenerli solo se necessari.',alg[:3],'manual')
    bld=[r for r in by_chain[('filter','OUTPUT')] if r.target=='IPTM-BLD']
    if bld:
        report('OUTPUT_BLOCKLIST','info','Le liste di uscita possono bloccare DNS, aggiornamenti e servizi locali: verificare le esclusioni e gli ipset attivi.',bld,'manual')
    if any(r.target=='DNAT' and r.option('--to-destination').startswith('192.168.') for r in by_chain[('nat','PREROUTING')]):
        report('DNS_REDIR_ROUTING','medium','DNAT verso DNS locale: verificare indirizzo del resolver, percorso di ritorno e regole OUTPUT/INPUT.',(),'manual')
    if any(r.proto()=='udp' and r.target in ('DROP','REJECT') and r.has_port(443) for r in by_chain[('filter','FORWARD')]):
        report('DOH_QUIC_SCOPE','info','Bloccare QUIC/DoT non impedisce in assoluto DoH via HTTPS TCP/443 e non copre automaticamente IPv6.',(),'manual')
    
    # management allow earlier than inspections (private LAN excepted from blacklist).
    lockout = section_rules[('filter','lockout')]
    sshacc = section_rules[('filter','ssh-acc')]
    if lockout and sshacc and min(r.index for r in sshacc) > min(r.index for r in lockout):
        report('SSH_RATE_SHADOW','high','Il permesso di gestione SSH precede le regole connlimit/recent, rendendole inefficaci sui client autorizzati.',lockout[:2]+sshacc[:2],'manual')

    # Only remove consecutive, byte-identical, unconditional managed DROP
    # rules in the same section and chain. No unknown/stateful match, counters,
    # comment, goto, interposed rule, or cross-table movement is eligible.
    previous=None
    for r in rules:
        if (previous is not None and r.index==previous.index+1 and r.section and
                (r.table,r.chain,r.section,r.text)==(previous.table,previous.chain,previous.section,previous.text) and
                re.fullmatch(r'-A [A-Za-z0-9_.:-]{1,28} -j DROP',r.text) and
                lines[r.index].strip()==r.text and lines[previous.index].strip()==previous.text and
                len(changes)<MAX_CHANGES):
            removed.add(r.index)
            changes.append({'action':'remove','line':r.index+1,'reason':'DROP terminale incondizionato consecutivo identico'})
        previous=r
    if changes:
        report('EXACT_DUPLICATE','low',f'{len(changes)} DROP terminali consecutivi identici rimovibili.',(), 'automatic')
    report('IPV6_SCOPE','info','Analizzare separatamente rules.v6 e le policy kernel IPv6.')
    report('L2_BOUNDARY','info','L’isolamento MAC vale solo per traffico che attraversa IPTM.')
    candidate=''.join(raw for idx,raw in enumerate(lines) if idx not in removed)
    new_rules=len(rules)-len(removed)
    if changes:
        if len(parse(candidate)[1])!=new_rules:
            raise ValueError('Incoerenza della bozza proposta')
    settings_patch={}

    return {'ok':True,'source_sha256':hashlib.sha256(original.encode()).hexdigest(),
            'original_rules':len(rules),'new_rules':new_rules,
            'original_bytes':len(original.encode()),'new_bytes':len(candidate.encode()),
            'changes':changes,'findings':findings,'settings_patch':settings_patch,
            'draft':candidate,'lan_nets':list(map(str,lan)),
            'warnings':['Le modifiche non vengono applicate al kernel. Le impostazioni IPTM possono rigenerare le sezioni gestite.',
                        'Le decisioni sui MAC mancanti, servizi in ascolto, VPN e Docker richiedono inventario locale.']}


def main():
    mode=sys.argv[1] if len(sys.argv)>1 else 'audit'
    if mode not in ('audit','harden','conservative'):
        print(json.dumps({'ok':False,'error':'Modalità non supportata'}));return 2
    data=sys.stdin.buffer.read(MAX_INPUT+1)
    if len(data)>MAX_INPUT or b'\0' in data:
        print(json.dumps({'ok':False,'error':'File non supportato o troppo grande'}));return 2
    try:
        source=data.decode('utf-8')
        if not source.strip():
            raise ValueError('Formato iptables-save non riconosciuto')
        result=analyze(source)
        if mode=='audit':
            result['draft']=source
            result['changes']=[]
            result['new_rules']=result['original_rules']
            result['new_bytes']=result['original_bytes']
            result['settings_patch']={}
        if mode=='conservative':
            # Never modify source text in conservative mode: audit-only (no policy changes).
            result['draft']=source
            result['changes']=[]
            result['new_rules']=result['original_rules']
            result['new_bytes']=result['original_bytes']
            result['settings_patch']={}
        print(json.dumps(result,ensure_ascii=False))
        return 0
    except Exception as exc:
        print(json.dumps({'ok':False,'error':'Analisi interrotta: '+str(exc)},ensure_ascii=False))
        return 1

if __name__=='__main__':
    sys.exit(main())
