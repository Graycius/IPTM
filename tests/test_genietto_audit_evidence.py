#!/usr/bin/env python3
"""Cross-language evidence binding, conservative correlation and stale rejection."""
import copy,json,subprocess,unittest
from unittest.mock import patch
import test_genietto_routing as t
import test_genietto_ipv6 as v
op=t.op
BOOT='00000000-0000-0000-0000-000000000001';NOW=1800000000

def php(data,full=False):
    script='require $argv[1]."/modules/03_rule_generation.php"; require $argv[1]."/modules/42_policy_review.php"; $x=json_decode(stream_get_contents(STDIN),true,64,JSON_THROW_ON_ERROR); '
    script+=('echo json_encode(iptm_genietto_full_audit($x["draft"],[], $x["live"],null,[],[],$x["sim"],null,$x["boot"],$x["now"]), JSON_THROW_ON_ERROR);' if full else 'echo json_encode(["digest"=>iptm_genietto_simulation_digest($x["live"]),"evidence"=>iptm_genietto_simulation_evidence($x["sim"],$x["live"],$x["draft"],$x["family"],$x["boot"],$x["now"])], JSON_THROW_ON_ERROR);')
    p=subprocess.run(['php','-r',script,str(t.ROOT)],input=json.dumps(data).encode(),capture_output=True,check=True,timeout=10)
    return json.loads(p.stdout)

def sample(family=4):
    case=t if family==4 else v
    live=t.LIVE if family==4 else v.FILTER;draft=case.DRAFT;packet=case.PACKET;ips=case.IPS
    result=op.simulate_pair(live,draft,packet,{},ips)
    routes=op.route_hypotheses(packet,result,runner=case.route_response)
    packets={side:dict(packet,chain=r['chain'],out=r['out']) for side,r in routes.items()}
    result.update(op.simulate_routed_pair({'simulate_routed':packets,'rules':live,'draft':draft,'evidence':{},'local_ips':ips,'nonether':[]}))
    result['routing']={'advisory_only':True,'mode':'auto-ingress','paths':routes}
    result['policy_identity']={'schema':1,'family':family,'live':op.simulation_policy_digest(live),'draft':op.simulation_policy_digest(draft),'boot':BOOT}
    result['updated']=NOW-5
    return {'sim':result,'live':live,'draft':draft,'family':family,'boot':BOOT,'now':NOW}

class EvidenceTests(unittest.TestCase):
    def test_digest_agrees_and_ignores_only_counters_comments(self):
        x=sample();x['live']='# Generated 12:34\n'+x['live'].replace('[0:0]','[12:1234]').replace('-A INPUT','[2:123] -A INPUT')
        result=php(x);self.assertEqual(result['digest'],x['sim']['policy_identity']['live']);self.assertEqual(op.simulation_policy_digest(x['live']),result['digest']);self.assertEqual(result['evidence']['state'],'sampled')
        x['live']=x['live'].replace('--dport 443','--dport 444');self.assertEqual(php(x)['evidence']['state'],'stale_or_unavailable')
    def test_both_families_exact_and_translation_change(self):
        for family in (4,6):
            with self.subTest(family=family):
                x=sample(family);r=php(x)['evidence'];self.assertEqual(r,{'state':'sampled','before':'accept','after':'accept','path_changed':True,'translation_changed':True})
    def test_missing_stale_reboot_future_and_wrong_family(self):
        for modify in (lambda x:x.update(boot='different'),lambda x:x.update(now=NOW+301),lambda x:x.update(now=NOW-10),lambda x:x.update(family=6),lambda x:x.update(draft=None),lambda x:x['sim'].pop('policy_identity')):
            x=sample();modify(x);self.assertEqual(php(x)['evidence']['state'],'stale_or_unavailable')
    def test_unknown_and_manual_not_correlated(self):
        for mutate,expected in [(lambda s:s['routing'].update(mode='declared'),'manual_only'),(lambda s:s['draft']['filter'].update(verdict='unknown'),'unknown'),(lambda s:s['draft']['post'].update(verdict='unknown'),'unknown'),(lambda s:s['routing']['paths']['draft'].update(status='unknown'),'unknown')]:
            x=sample();mutate(x['sim']);self.assertEqual(php(x)['evidence']['state'],expected)
    def test_actual_full_audit_reports_path_differences_not_actions(self):
        x=sample();report=php(x,full=True);self.assertEqual(report['simulation_state'],'sampled');rows=report['groups']['Percorsi'];self.assertTrue(any('traduzione' in r['title'] for r in rows));self.assertTrue(all(r['id'].startswith('GEN-') for r in rows));self.assertEqual(rows,php(x,full=True)['groups']['Percorsi']);self.assertNotIn('selected',rows[0]);x['now']+=301;report=php(x,full=True);self.assertNotIn('Percorsi',report['groups'])
    def test_icmpv6_unrelated_to_tcp(self):
        live=v.FILTER.replace('-A INPUT -s','-A INPUT -p ipv6-icmp -m icmp6 --icmpv6-type 135 -j ACCEPT\n-A INPUT -s',1)
        self.assertEqual(op.simulate_path(live,v.PACKET,{},v.IPS)['filter']['verdict'],'accept')
    def test_simulation_collector_sets_same_boot_identity(self):
        saved=[]
        def collector(args,*rest):return ('ok',t.LIVE) if args[0]=='/usr/sbin/iptables-save' else t.route_response(args,*rest)
        def worker(a,**kw):return op.simulate_routed_pair(a) if 'simulate_routed' in a else op.simulate_pair(a['rules'],a['draft'],a['simulate'],a['evidence'],a['local_ips'],a['nonether'])
        with patch.object(op,'bounded_output',side_effect=collector),patch.object(op,'read_draft',return_value=t.DRAFT),patch.object(op,'current_local_ips',return_value=t.IPS),patch.object(op,'current_nonether',return_value=['wg0']),patch.object(op,'sample_ipsets',return_value={}),patch.object(op,'isolated_sample',side_effect=worker),patch.object(op,'asave',side_effect=lambda n,v:saved.append(v)),patch.object(op,'advisor_boot_id',return_value=BOOT):
            op.simulate_manual(dict(t.PACKET,chain='AUTO',confirm=True))
        x=sample();x['sim']=saved[0];x['now']=saved[0]['updated'];self.assertEqual(php(x)['evidence']['state'],'sampled')
if __name__=='__main__':unittest.main(verbosity=2)
