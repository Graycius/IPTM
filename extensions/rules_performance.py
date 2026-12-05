#!/usr/bin/env python3
"""Bounded, read-only cost and compatibility audit of generated iptables-save rules.

This is not a benchmark and never silently weakens a filter. It suggests an
operator-verified configuration change, not a kernel or rules-file edit.
"""
from __future__ import annotations
from collections import Counter
import json
import sys
from rules_optimizer import parse, MAX_INPUT, MAX_LINES

MAX_BYTES = MAX_INPUT

class AuditError(ValueError):
    pass


def analyze(raw: str) -> dict:
    if not isinstance(raw, str) or not raw or len(raw.encode('utf-8')) > MAX_BYTES or '\x00' in raw:
        raise AuditError('Rules assenti, troppo grandi o non testuali')
    try:
        _, rules, _, _, _ = parse(raw)
    except ValueError as exc:
        raise AuditError(str(exc)) from exc
    stats=Counter(); chain_hits=Counter(); checks=[]; seen=set(); duplicates=[]; duplicate_total=0
    for r in rules:
        tok=r.tokens; target=r.target
        stats['rules']+=1
        chain_hits[f'{r.table}/{r.chain}']+=1
        key=(r.table,r.text)
        if key in seen:
            duplicate_total+=1
            if len(duplicates)<20:duplicates.append(r.index+1)
        seen.add(key)
        if target in ('LOG','NFLOG','ULOG'):stats['logging']+=1
        if '--match-set' in tok:stats['ipset_lookups']+=1
        if 'hashlimit' in tok:stats['hashlimit']+=1
        if 'recent' in tok:stats['recent']+=1
        if target in ('NFQUEUE','QUEUE'):stats['userspace_queue']+=1
        if target=='TCPMSS':stats['tcp_mss']+=1
        if r.proto()=='udp' and r.has_port(443) and target=='DROP':stats['quic_block']+=1
        if 'string' in tok or 'layer7' in tok:stats['payload_inspection']+=1
        if target=='TARPIT':stats['tarpit']+=1
        rate=r.option('--hashlimit-above')
        if rate and any(unit in rate.lower() for unit in ('kb/s','mb/s')) and target in ('DROP','REJECT'):stats['rate_drops']+=1
        if r.chain in ('INPUT','FORWARD','OUTPUT') and target=='LOG':stats['hot_path_logs']+=1
        if r.table=='filter' and '--tcp-flags' in tok and target=='LOG-DROP':stats['tcp_flag_drop']+=1
    def add(code,level,title,detail,action,benefit):
        checks.append({'id':code,'priority':level,'title':title,'detail':detail,'recommendation':action,'security_tradeoff':benefit})
    if stats['rate_drops']:
        add('rate-drops','alto','Limiti di banda basati su DROP',
            'Il dropping di traffico oltre un limite può causare retransmission TCP, latenza e bassa velocità.',
            'Se CAKE gestisce la banda, disattivare bw_on dopo aver verificato i limiti realmente voluti.',
            'I limiti possono essere una policy deliberata per singolo host; conservarli dove necessari.')
    if stats['quic_block']:
        add('quic','alto','Blocco UDP 443 (QUIC/HTTP3)',
            'Può ritardare l’apertura di siti e video quando il fallback a TCP non è immediato.',
            'Valutare quic_block=0, salvo espressa esigenza anti-bypass.',
            'Se QUIC viene usato per aggirare controlli TLS/DNS, il blocco ha una funzione di sicurezza.')
    if stats['userspace_queue']:
        add('nfqueue','alto','Queue in userspace',
            'NFQUEUE può creare un collo di bottiglia quando il demone IDS/IPS non smaltisce i pacchetti.',
            'Verificare le statistiche IPS e profili fail-open/fail-closed prima di modificare.',
            'L’ispezione IPS potrebbe essere necessaria: non rimuovere automaticamente.')
    if stats['logging']>=15:
        add('logging','medio','Numerose regole di logging',
            'LOG/NFLOG può sovraccaricare CPU e disco sotto scansione o picchi.',
            'Misurare e limitare la frequenza dei messaggi, conservando gli eventi necessari per audit.',
            'Meno log riduce tracciabilità e auditing; non disabilita i DROP stessi.')
    if stats['ipset_lookups']>=24:
        add('ipsets','medio','Molte verifiche IPSet per pacchetto',
            'Ogni lookup è normalmente efficiente, ma decine di controlli e log in catene sempre percorse possono pesare.',
            'Consolidare liste equivalenti e privilegiare set source/dest appropriati. Non disabilitare liste di sicurezza senza misure.',
            'L’accorpamento richiede controllo di collisioni, aggiornamento e copertura delle blacklist.')
    if stats['tcp_flag_drop']>=5:
        add('tcpflags','medio','Regole TCP flag aggiuntive',
            'Controlli legacy duplicati rispetto a conntrack INVALID possono aumentare i confronti senza migliorare il filtraggio reale.',
            'Usare il solo INVALID con LOG limitato quando i test confermano la stessa protezione.',
            'Non rimuovere controlli anti-scan necessari su servizi pubblici.')
    if stats['tarpit']:
        add('tarpit','medio','TARPIT',
            'Richiede gestione di connessioni sospette e può caricare conntrack o kernel.',
            'Preferire un DROP se TARPIT non è giustificato da un’esigenza provata.',
            'Il TARPIT può avere un effetto deterrente limitato.')
    if duplicates:
        add('duplicates','basso','Regole testualmente duplicate',
            f'{duplicate_total} possibili duplicati alle righe: '+', '.join(map(str,duplicates[:8])),
            'Valutare una singola occorrenza dopo verifica dell’ordine delle catene.',
            'Duplicati in catene diverse non devono essere unificati alla cieca.')
    if not checks:
        add('normal','basso','Nessun anti-pattern evidente',
            'La sola analisi statica non misura RTT, throughput, kernel CPU o interferenze.',
            'Confrontare contatori iptables, CPU, p95 RTT e traffico prima/dopo, senza cambiare le policy.',
            'Nessuna modifica automatica di sicurezza.')
    return {'ok':True,'read_only':True,'counts':dict(stats),'top_chains':chain_hits.most_common(10),
            'findings':checks,'notes':['Un numero alto di regole non prova da solo un rallentamento.',
            'CAKE influisce su qdisc, non è una regola iptables.','Nessun profilo viene modificato dall’audit.']}


def main():
    payload=sys.stdin.buffer.read(MAX_BYTES+1)
    if len(payload)>MAX_BYTES:raise AuditError('Rules troppo grandi')
    return analyze(payload.decode('utf-8'))

if __name__=='__main__':
    try:print(json.dumps(main(),ensure_ascii=False))
    except (AuditError,UnicodeError) as exc:
        print(json.dumps({'ok':False,'error':str(exc)},ensure_ascii=False));sys.exit(1)
