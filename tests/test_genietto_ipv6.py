#!/usr/bin/env python3
"""IPv6 path comparison, capability degradation, input and family isolation."""
import json,unittest
from unittest.mock import patch
import test_genietto_routing as t
op=t.op
PACKET={'chain':'INPUT','src':'2001:db8:1::2','dst':'2001:db8:1::1','proto':'tcp','sport':40000,'port':443,'in':'bond0','out':''}
IPS=['2001:db8:1::1']
FILTER='''*filter
:INPUT DROP [0:0]
:FORWARD DROP [0:0]
:OUTPUT ACCEPT [0:0]
-A INPUT -s 2001:db8:1::/64 -d 2001:db8:1::1/128 -i bond0 -p tcp --dport 443 -j ACCEPT
-A FORWARD -i bond0 -o wg0 -d 2001:db8:2::8/128 -p tcp --dport 8443 -j ACCEPT
COMMIT
'''
NAT=t.NAT.format(rules='-A PREROUTING -p tcp --dport 443 -j DNAT --to-destination [2001:db8:2::8]:8443\n')
DRAFT=NAT+FILTER

def route_response(args,limit,timeout):
    assert args[:5]==['/usr/sbin/ip','-j','-6','route','get']
    assert args[6:14]==['from',PACKET['src'],'iif','bond0','ipproto','tcp','sport','40000']
    dst=args[5]
    if dst==PACKET['dst']:
        assert args[14:16]==['dport','443'];return 'ok',json.dumps([{'type':'local','dst':'2001:0db8:0001::1','dev':'lo'}])
    assert dst=='2001:db8:2::8' and args[14:16]==['dport','8443'];return 'ok',json.dumps([{'dst':dst,'dev':'wg0'}])

class IPv6Tests(unittest.TestCase):
    def test_validate_normalize_and_reject_mixed_families(self):
        p=op.simulation_packet(dict(PACKET,src='2001:0DB8:0001:0:0:0:0:2',confirm=True));self.assertEqual(p,PACKET)
        for src in ('192.0.2.1','fe80::1%bond0','bad','::1\n','-j'):
            with self.subTest(src=src),self.assertRaises(ValueError):op.simulation_packet(dict(PACKET,src=src,confirm=True))
    def test_filter_without_nat_table(self):
        result=op.simulate_path(FILTER,PACKET,{},IPS);self.assertEqual(result['pre']['verdict'],'unchanged');self.assertEqual(result['filter']['verdict'],'accept')
        self.assertEqual(op.simulate_path(FILTER,dict(PACKET,src='2001:db8:3::2'),{},IPS)['filter']['verdict'],'drop')
    def test_dnat_with_port_ipv6(self):
        result=op.simulate_pair(FILTER,DRAFT,PACKET,{},IPS);self.assertEqual(result['draft']['translated_dst'],'2001:db8:2::8');self.assertEqual(result['draft']['translated_port'],8443)
        routes=op.route_hypotheses(PACKET,result,runner=route_response);self.assertEqual(routes['draft']['chain'],'FORWARD');self.assertEqual(routes['live']['family'],6)
    def test_nat_address_only_and_unsupported_ranges(self):
        text=NAT.replace('[2001:db8:2::8]:8443','2001:db8:2::8')+FILTER
        result=op.simulate_path(text,PACKET,{},IPS);self.assertEqual(result['translated_port'],443)
        for target in ('[2001:db8:2::8]:443-444','2001:db8:2::8-2001:db8:2::9','192.0.2.1','[fe80::1%wg0]:443'):
            with self.subTest(target=target):
                result=op.simulate_path(NAT.replace('[2001:db8:2::8]:8443',target)+FILTER,PACKET,{},IPS);self.assertEqual(result['pre']['verdict'],'unknown')
    def test_filter_ipset_unknown_and_sample(self):
        rules=FILTER.replace('-s 2001:db8:1::/64','-m set --match-set TEST6 src')
        self.assertEqual(op.simulate_path(rules,PACKET,{},IPS)['filter']['verdict'],'unknown')
        self.assertEqual(op.simulate_path(rules,PACKET,{'TEST6|'+PACKET['src']:True},IPS)['filter']['verdict'],'accept')
        self.assertEqual(op.simulate_path(rules,PACKET,{'TEST6|'+PACKET['src']:False},IPS)['filter']['verdict'],'drop')
        scenario='INPUT|2001:db8:1::2|2001:db8:1::1|tcp|443|bond0|'
        self.assertEqual(op._ipset_probe_pairs(rules,{scenario:1},family=6),[('TEST6',PACKET['src'])]);self.assertEqual(op._ipset_probe_pairs(rules,{scenario:1}),[])
    def test_incomplete_filter_and_nat_fail_closed(self):
        for text in ('','*filter\n:INPUT ACCEPT [0:0]\n',NAT+'*filter\n', '*nat\n:PREROUTING ACCEPT [0:0]\n'+FILTER):
            with self.subTest(text=text):
                result=op.simulate_path(text,PACKET,{},IPS);self.assertEqual(result['filter']['verdict'],'unknown');self.assertEqual(op.routing_hypothesis(PACKET,result,runner=lambda *a:self.fail('query'))['status'],'unknown')
    def test_full_auto_pipeline_uses_only_v6_snapshots(self):
        saved=[]
        def collector(args,*rest):
            if args[0]=='/usr/sbin/ip6tables-save':return 'ok',FILTER
            self.assertNotEqual(args[0],'/usr/sbin/iptables-save');return route_response(args,*rest)
        def worker(a,**kw):return op.simulate_routed_pair(a) if 'simulate_routed' in a else op.simulate_pair(a['rules'],a['draft'],a['simulate'],a['evidence'],a['local_ips'],a['nonether'])
        with patch.object(op,'bounded_output',side_effect=collector),patch.object(op,'read_draft6',return_value=DRAFT),patch.object(op,'read_draft',side_effect=AssertionError('IPv4 draft')),patch.object(op,'current_local_ips6',return_value=IPS),patch.object(op,'current_local_ips',side_effect=AssertionError('IPv4 topology')),patch.object(op,'current_nonether',return_value=['wg0']),patch.object(op,'sample_ipsets',return_value={}) as sets,patch.object(op,'isolated_sample',side_effect=worker),patch.object(op,'asave',side_effect=lambda n,v:saved.append(v)):
            self.assertTrue(op.simulate_manual(dict(PACKET,chain='AUTO',confirm=True))['ok']);self.assertEqual(sets.call_args.kwargs,{'family':6})
        result=saved[0];self.assertEqual(result['draft']['filter']['verdict'],'accept');self.assertEqual(result['live']['filter']['verdict'],'accept');self.assertEqual(result['routing']['coverage'],'current-kernel-ipv6-new-tuple-bounded-raw-mangle')
    def test_unavailable_ipv6_never_falls_back_to_ipv4(self):
        for response in (('unavailable',''),('ok','')):
            with patch.object(op,'bounded_output',return_value=response) as collect,patch.object(op,'isolated_sample',side_effect=AssertionError('worker')),patch.object(op,'asave',side_effect=AssertionError('write')):
                with self.assertRaisesRegex(ValueError,'IPv6'):op.simulate_manual(dict(PACKET,chain='AUTO',confirm=True))
                self.assertEqual(collect.call_args.args[0],['/usr/sbin/ip6tables-save','-c'])
    def test_no_v4_address_predicate_in_v6(self):
        result=op.simulate_path(FILTER.replace('2001:db8:1::/64','192.0.2.0/24'),PACKET,{},IPS);self.assertEqual(result['filter']['verdict'],'unknown')
if __name__=='__main__':unittest.main(verbosity=2)
