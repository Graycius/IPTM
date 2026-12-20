#!/usr/bin/env python3
"""Genietto verifica ricorrente: eseguita da iptm-genietto.timer.
Solo lettura, nessuna mutazione di firewall o caselle di posta.
Scrive i risultati in /var/lib/iptables-manager/genietto-state.json
per la consultazione dalla pagina Advisor.
"""
import json, os, sys, time
from pathlib import Path

ROOT = Path('/usr/local/lib/iptables-manager')
DATA = Path('/var/lib/iptables-manager')
STATE_FILE = DATA / 'genietto-state.json'
WEB_JSON = Path('/etc/iptables-manager.web.json')

sys.path.insert(0, str(ROOT / 'genietto'))
from planner import Snapshot, plan
from domain_plans import CATALOGS, domain_snapshot, review, revalidate


def load_web_json():
    try:
        return json.loads(WEB_JSON.read_text())
    except (OSError, ValueError):
        return {}


def collect_facts(domain, web):
    """Raccoglie fatti di configurazione disponibili senza I/O privilegiato."""
    facts = {}
    s = web.get('settings', {}) if isinstance(web.get('settings'), dict) else {}
    # Fatti di base sempre valutabili
    facts['https_enabled'] = bool(web.get('https_enabled'))
    facts['firewall_spi'] = bool(s.get('spi'))
    facts['anti_lockout'] = bool(s.get('lockout_on'))
    facts['crowdsec'] = bool(s.get('crowdsec'))
    facts['ui_nets_restricted'] = bool(s.get('ui_nets'))
    facts['ssh_limited'] = bool(s.get('ssh_limit') or s.get('ssh_acc'))
    facts['portscan_detected'] = bool(s.get('portscan'))
    facts['icmp_limited'] = bool(s.get('icmp_limit'))
    facts['final_drop'] = bool(s.get('final_drop'))
    return facts


def run_check(domain, web):
    facts = collect_facts(domain, web)
    snapshot = domain_snapshot(domain, '1' * 64, '2' * 64, facts)
    res = review(domain, '1' * 64, '2' * 64, facts)
    return {
        'domain': domain,
        'ready': res.get('ready', False),
        'reason': res.get('reason', ''),
        'preselected': res.get('preselected', ()),
        'order': res.get('order', []),
        'rows': res.get('rows', []),
        'facts': facts,
    }


def main():
    now = int(time.time())
    web = load_web_json()
    result = {'checked_at': now, 'domains': {}}
    overall_ok = True
    for domain in ('iptm', 'mailguard'):
        try:
            result['domains'][domain] = run_check(domain, web)
            if not result['domains'][domain]['ready']:
                overall_ok = False
        except Exception as exc:  # noqa: BLE001
            result['domains'][domain] = {'error': str(exc)[:200], 'ready': False}
            overall_ok = False
    result['overall_ok'] = overall_ok
    result['summary'] = 'Genietto: verifica completata.' if overall_ok else 'Genietto: verifica incompleta, esaminare i dettagli.'

    DATA.mkdir(parents=True, exist_ok=True)
    DATA.chmod(0o700)
    tmp = DATA / '.genietto-state.tmp'
    tmp.write_text(json.dumps(result, sort_keys=True, ensure_ascii=True, separators=(',', ':')) + '\n')
    os.replace(tmp, STATE_FILE)
    print(result['summary'])


if __name__ == '__main__':
    main()
