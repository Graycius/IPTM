#!/usr/bin/env python3
"""Offline contract QA: actual Advisor coverage producer and pure PHP renderer.
No live probes, credentials, network calls or installed-system writes.
"""
import argparse
import importlib
import json
from pathlib import Path
import subprocess
import sys

p=argparse.ArgumentParser(description=__doc__)
p.add_argument('source_dir',type=Path)
p.add_argument('--module',type=Path)
a=p.parse_args(); root=a.source_dir.resolve()
sys.path.insert(0,str(root/'extensions'))
producer=importlib.import_module('operator_insights')
module=(a.module or root/'modules/42_policy_review.php').resolve()
php=r'''require $argv[1];
function h($v){return htmlspecialchars((string)$v,ENT_QUOTES|ENT_SUBSTITUTE,'UTF-8');}
$x=json_decode(stream_get_contents(STDIN),true,512,JSON_THROW_ON_ERROR);
$m=iptm_genietto_system_model([],[],$x['report'],[],$x['boot'],$x['now'],$x['coverage']);
echo json_encode(['coverage'=>$m['advisor_coverage']??null,'vpn'=>$m['nodes']['vpn']['evidence'],'fresh'=>$m['observer_current'],'html'=>iptm_genietto_system_ui($m)],JSON_THROW_ON_ERROR);'''
now=1700000000; boot='fixture'; areas=['firewall','vpn','iot','docker','dns','qos','ids','resources']
base={'boot_id':boot,'updated':now,'areas':[]}
checks=[]
def check(name,condition):
    checks.append((name,bool(condition)))
def consume(report,summary=None,when=now,consumer_boot=boot):
    if summary is None:summary=producer.advisor_coverage(report)
    proc=subprocess.run(['php','-r',php,str(module)],input=json.dumps({'report':report,'coverage':summary,'now':when,'boot':consumer_boot}),text=True,capture_output=True,check=True,timeout=10)
    return json.loads(proc.stdout)
# Actual producer's aggregate state is preserved independently of health.
fixtures=[
 ('none selected',[],{},'not_selected'),
 ('VPN baseline only',['vpn'],{'firewall_samples':1,'firewall_baseline':True},'missing'),
 ('VPN partial',['vpn'],{'firewall_samples':1,'flow_samples':1},'partial'),
 ('VPN sampled',['vpn'],{'firewall_samples':1,'journal_samples':3,'flow_samples':3},'sampled'),
 ('IoT partial',['iot'],{'firewall_samples':1,'flow_samples':3,'isolated_samples':1,'neighbour_unavailable':1},'partial'),
 ('DNS missing',['dns'],{},'missing'),
 ('DNS partial',['dns'],{'flow_samples':2},'partial'),
 ('DNS sampled',['dns'],{'flow_samples':3},'sampled'),
 ('QoS sampled',['qos'],{'qos_samples':3},'sampled'),
 ('IDS sampled',['ids'],{'ids_samples':1},'sampled'),
 ('Resources partial',['resources'],{'conntrack_samples':3},'partial'),
 ('Resources sampled',['resources'],{'conntrack_samples':3,'memory_samples':3},'sampled'),
 ('Docker partial',['docker'],{'isolated_samples':1},'partial'),
 ('Firewall sampled',['firewall'],{'firewall_samples':1,'journal_samples':3,'flow_samples':3},'sampled'),
]
for label,selection,values,state in fixtures:
    report={**base,'areas':selection,**values}; summary=producer.advisor_coverage(report); got=consume(report,summary)
    expected={row['area']:row['state'] for row in summary['areas']}
    check(label+' producer fixture',expected[selection[0] if selection else 'firewall']==state)
    check(label+' exact cross-language states',got['coverage']==expected)
    check(label+' visible section and caveat','Copertura delle fonti Advisor' in got['html'] and 'non stato dei servizi' in got['html'])
    if label=='VPN baseline only':check('baseline not live sample',got['vpn']=='unknown')
    if label=='VPN sampled':check('actual VPN sample retained',got['vpn']=='sampled')
report={**base,'areas':['dns'],'flow_samples':3}; good=producer.advisor_coverage(report)
for label,summary in [
 ('malformed root',{}),('not a list',{'areas':{'x':{'area':'dns','state':'sampled'}}}),
 ('malformed state',{'areas':[{'area':'dns','state':True}]}),('unknown area',{'areas':[{'area':'foreign','state':'sampled'}]}),
 ('duplicate rows',{'areas':[{'area':'dns','state':'sampled'},{'area':'dns','state':'sampled'}]}),
 ('selected mismatch',{'areas':[{'area':'dns','state':'not_selected'}]}),('unselected mismatch',{'areas':[{'area':'vpn','state':'sampled'}]}),
 ('too many rows',{'areas':[{'area':'dns','state':'sampled'}]*9}),('malformed row',{'areas':[None]})]:
    got=consume(report,summary);check(label,got['coverage']==[] and 'Copertura delle fonti Advisor' not in got['html'])
for label,when,consumer in [('stale',now+301,boot),('future',now-1,boot),('other boot',now,'other')]:
    got=consume(report,good,when,consumer);check(label+' not displayed',got['coverage']==[] and not got['fresh'] and 'Copertura delle fonti Advisor' not in got['html'])
for name,ok in checks:print(('PASS ' if ok else 'FAIL ')+name)
passed=sum(ok for _,ok in checks);print(f'TOTAL PASS={passed} FAIL={len(checks)-passed}');sys.exit(0 if passed==len(checks) else 1)
