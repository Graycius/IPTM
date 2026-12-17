#!/usr/bin/env python3
"""Offline Python -> PHP contract QA. All host/service probes are mocked."""
import argparse
import importlib
import json
from pathlib import Path
import subprocess
import sys
from unittest.mock import patch

parser = argparse.ArgumentParser(description=__doc__)
parser.add_argument('source_dir', type=Path, help='Extracted QA sources, not an installed system')
args = parser.parse_args()
root = args.source_dir.resolve()
sys.path.insert(0, str(root / 'extensions'))
readiness = importlib.import_module('compat6_readiness')
php_module = root / 'modules/42_policy_review.php'
assert php_module.is_file()
php_code = r'''
require $argv[1];
function h($v) {return htmlspecialchars((string)$v, ENT_QUOTES|ENT_SUBSTITUTE, 'UTF-8');}
$x=json_decode(stream_get_contents(STDIN),true,512,JSON_THROW_ON_ERROR);
$l=iptm_genietto_live_dependencies($x['report'],[],$x['boot'],$x['now']);
$m=iptm_genietto_system_model([],[],[],[],$x['boot'],$x['now']);
$m['local_service_coverage']=iptm_genietto_local_service_coverage($l);
echo json_encode(['live'=>$l,'coverage'=>$m['local_service_coverage'],'html'=>iptm_genietto_system_ui($m)],JSON_THROW_ON_ERROR);
'''
resources = dict(available_kib=None,total_kib=None,swap_used_kib=None,cpu_psi=None,memory_psi=None,io_psi=None,warnings=[])
units = [name for name, _ in readiness.SERVICES]+['iptm-guard']
dns_names=['pihole-FTL','unbound','dnscrypt-proxy','dnscrypt-proxy.socket']
cases = [
    ('pihole_unbound', dict(zip(dns_names,['active','active','inactive','inactive'])), [53,5335], True, 'same'),
    ('pihole_dnscrypt_socket', dict(zip(dns_names,['active','inactive','inactive','active'])), [53], True, 'same'),
    ('all_resolver_units_active', dict(zip(dns_names,['active','active','active','active'])), [53,5335], True, 'same'),
    ('transitional_units', dict(zip(dns_names,['active','activating','unknown','reloading'])), [53], True, 'same'),
    ('stale_report', dict(zip(dns_names,['active','active','inactive','active'])), [53,5335], False, 'same'),
    ('different_boot', dict(zip(dns_names,['active','active','inactive','active'])), [53,5335], False, 'other'),
]
results=[]
for name, fixture, expected_ports, expected_valid, consumer_boot in cases:
    states={u:fixture.get(u,'unknown') for u in units}
    def command(argv, seconds=1.5):
        assert argv[:2]==['/usr/bin/systemctl','is-active'], argv
        assert argv[2:]==[readiness.unit_name(u) for u in units], argv
        return 3, '\n'.join(states[u] for u in units)+'\n'
    with patch.object(readiness,'cmd',side_effect=command) as command_mock, \
         patch.object(readiness,'host_resource_report',return_value=resources), \
         patch.object(readiness.shutil,'which',return_value=None), \
         patch.object(readiness,'ipv6_disabled',return_value=None), \
         patch.object(readiness,'udp_dns',return_value=True) as dns_mock, \
         patch.object(readiness,'transactions',return_value=[]), \
         patch.object(readiness,'boot_identity',return_value='same'), \
         patch.object(readiness.time,'time',side_effect=[1000,1002]):
        report=readiness.report()
    assert command_mock.call_count==1, name
    assert [c.args[0] for c in dns_mock.call_args_list]==expected_ports, name
    proc=subprocess.run(['php','-r',php_code,str(php_module)],input=json.dumps({'report':report,'boot':consumer_boot,'now':1063 if name=='stale_report' else 1003}),text=True,capture_output=True,check=True,timeout=10)
    observed=json.loads(proc.stdout)
    assert observed['live']['valid'] is expected_valid, name
    wanted={'active':0,'inactive':0,'unknown':0}
    for unit in dns_names:
        raw=states[unit] if expected_valid else 'unknown'
        wanted[raw if raw in ('active','inactive') else 'unknown']+=1
    assert observed['coverage']['dns']==wanted,(name,observed['coverage']['dns'],wanted)
    assert not observed['live']['findings'],name
    assert 'non disponibilità dei servizi' in observed['html'],name
    if expected_valid:
        for unit in dns_names:
            raw=states[unit]
            assert observed['live']['services'][unit]['state']==(raw if raw in ('active','inactive') else 'unknown'),(name,unit)
    results.append({'scenario':name,'valid':expected_valid,'dns_units':wanted,'systemctl_calls_mocked':1,'dns_ports_mocked':expected_ports,'findings':0,'result':'PASS'})
print(json.dumps({'scope':'Synthetic Python-to-PHP contract, no system calls to services or network; scenario names describe unit fixtures only, not verified DNS forwarding topology.','passed':len(results),'results':results},indent=2))
