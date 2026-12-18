#!/usr/bin/env python3
"""Tests against IPTM's actual simulator, with synthetic kernel lookup responses.
No network operations or privileged mutations; only temporary fixture state.
"""
import json
import pathlib
import sys
import unittest
from unittest.mock import patch

ROOT=pathlib.Path(__file__).resolve().parents[1]
# In GitHub this is extensions/; standalone QA uses candidate/extensions/.
if not (ROOT/'extensions').is_dir(): ROOT=ROOT/'candidate'
sys.path.insert(0,str(ROOT/'extensions'))
import operator_insights as op

NAT='''*nat
:PREROUTING ACCEPT [0:0]
:INPUT ACCEPT [0:0]
:OUTPUT ACCEPT [0:0]
:POSTROUTING ACCEPT [0:0]
{rules}COMMIT
'''
FILTER='''*filter
:INPUT DROP [0:0]
:FORWARD DROP [0:0]
:OUTPUT ACCEPT [0:0]
-A INPUT -i bond0 -p tcp --dport 443 -j ACCEPT
-A FORWARD -i bond0 -o wg0 -p tcp --dport 8443 -j ACCEPT
COMMIT
'''
LIVE=NAT.format(rules='')+FILTER
DRAFT=NAT.format(rules='-A PREROUTING -p tcp --dport 443 -j DNAT --to-destination 198.51.100.8:8443\n')+FILTER
PACKET={'chain':'INPUT','src':'192.0.2.2','dst':'192.0.2.1','proto':'tcp','sport':40000,'port':443,'in':'bond0','out':''}
IPS=['192.0.2.1']

def route_response(args,limit,timeout):
    assert args[:5]==['/usr/sbin/ip','-j','-4','route','get']
    assert args[-4:]==['mark','0','tos','0']
    assert args[6:14]==['from','192.0.2.2','iif','bond0','ipproto','tcp','sport','40000']
    assert limit==16384 and timeout<=1.5
    dst=args[5]
    if dst=='192.0.2.1':
        assert args[14:16]==['dport','443']
        return 'ok',json.dumps([{'type':'local','dst':dst,'dev':'lo'}])
    assert dst=='198.51.100.8' and args[14:16]==['dport','8443']
    return 'ok',json.dumps([{'dst':dst,'dev':'wg0'}])

class RoutingTests(unittest.TestCase):
    def test_dnat_uses_translated_tuple(self):
        preview=op.simulate_pair(LIVE,DRAFT,PACKET,{},IPS)
        routes=op.route_hypotheses(PACKET,preview,runner=route_response)
        self.assertEqual(routes['live']['chain'],'INPUT')
        self.assertEqual(routes['draft']['chain'],'FORWARD')
        self.assertEqual(routes['draft']['out'],'wg0')
        self.assertFalse(routes['draft']['matches_declared'])
        self.assertTrue(routes['live']['matches_declared'])
    def test_same_destination_reuses_query(self):
        result=op.simulate_pair(LIVE,LIVE,PACKET,{},IPS)
        calls=[]
        def runner(*args):calls.append(args);return route_response(*args)
        self.assertEqual(len(op.route_hypotheses(PACKET,result,runner=runner)),2)
        self.assertEqual(len(calls),1)
    def test_invalid_or_unsupported_route_is_unknown(self):
        result=op.simulate_pair(LIVE,'',PACKET,{},IPS)['live']
        for status,raw in [('truncated','[]'),('unavailable',''),('ok','[]'),('ok','{}'),('ok','broken'),('ok','[{"dst":"192.0.2.1","dev":"lo","type":"blackhole"}]'),('ok','[{"dst":"192.0.2.1","dev":"lo","nhid":1}]'),('ok','[{"dst":"192.0.2.9","dev":"lo"}]'),('ok','[{"dst":"192.0.2.1","dev":"lo;bad"}]')]:
            with self.subTest(status=status,raw=raw):
                self.assertEqual(op.routing_hypothesis(PACKET,result,runner=lambda *a:(status,raw))['status'],'unknown')
    def test_no_query_for_unknown_nat_missing_port_or_output(self):
        result=op.simulate_pair(LIVE,'',PACKET,{},IPS)['live']
        cases=[(PACKET,{'pre':{'verdict':'unknown'}}),(dict(PACKET,sport=None),result),(dict(PACKET,chain='OUTPUT',**{'in':'','out':'bond0'}),result)]
        for packet,preview in cases:
            self.assertEqual(op.routing_hypothesis(packet,preview,runner=lambda *a:self.fail('unexpected route query'))['status'],'unknown')
    def test_unsafe_tuple_rejected_before_kernel_query(self):
        result=op.simulate_pair(LIVE,'',PACKET,{},IPS)['live']
        for packet in (dict(PACKET,src='-bad'),dict(PACKET,proto='-bad'),dict(PACKET,**{'in':'bad;arg'})):
            self.assertEqual(op.routing_hypothesis(packet,result,runner=lambda *a:self.fail('unexpected route query'))['status'],'unknown')
    def test_end_to_end_auto_and_declared(self):
        for auto in (True,False):
            with self.subTest(auto=auto):
                saved=[];calls=[]
                def collector(args,*rest):
                    if args[0]=='/usr/sbin/iptables-save':return 'ok',LIVE
                    return route_response(args,*rest)
                def worker(d,**kw):
                    calls.append(d)
                    if 'simulate_routed' in d:return op.simulate_routed_pair(d)
                    return op.simulate_pair(d['rules'],d['draft'],d['simulate'],d['evidence'],d['local_ips'],d['nonether'])
                with patch.object(op,'bounded_output',side_effect=collector),patch.object(op,'read_draft',return_value=DRAFT),patch.object(op,'current_local_ips',return_value=IPS),patch.object(op,'current_nonether',return_value=['wg0']),patch.object(op,'sample_ipsets',return_value={}),patch.object(op,'isolated_sample',side_effect=worker),patch.object(op,'asave',side_effect=lambda n,v:saved.append(v)):
                    self.assertTrue(op.simulate_manual(dict(PACKET,chain='AUTO' if auto else 'INPUT',confirm=True))['ok'])
                self.assertEqual(len(calls),2 if auto else 1)
                r=saved[0];self.assertTrue(r['routing']['advisory_only'])
                self.assertEqual(r['live']['filter']['verdict'],'accept')
                self.assertEqual(r['draft']['filter']['verdict'],'accept' if auto else 'unknown')
                self.assertEqual(r['routing']['paths']['draft']['chain'],'FORWARD')
                self.assertEqual(r['packet']['chain'],'AUTO' if auto else 'INPUT')
    def test_auto_unknown_never_returns_preview_accept(self):
        saved=[]
        def collector(args,*rest):return ('ok',LIVE) if args[0]=='/usr/sbin/iptables-save' else ('unavailable','')
        def worker(d,**kw):return op.simulate_pair(d['rules'],d['draft'],d['simulate'],d['evidence'],d['local_ips'],d['nonether'])
        with patch.object(op,'bounded_output',side_effect=collector),patch.object(op,'read_draft',return_value=LIVE),patch.object(op,'current_local_ips',return_value=IPS),patch.object(op,'current_nonether',return_value=[]),patch.object(op,'sample_ipsets',return_value={}),patch.object(op,'isolated_sample',side_effect=worker),patch.object(op,'asave',side_effect=lambda n,v:saved.append(v)):
            op.simulate_manual(dict(PACKET,chain='AUTO',confirm=True))
        for side in ('live','draft'):
            self.assertEqual(saved[0][side]['filter']['verdict'],'unknown')
            self.assertEqual(saved[0][side]['post']['verdict'],'unknown')
    def test_auto_refuses_declared_egress(self):
        with patch.object(op,'bounded_output',side_effect=AssertionError('unexpected command')):
            with self.assertRaises(ValueError):op.simulate_manual(dict(PACKET,chain='AUTO',out='wg0',confirm=True))
    def test_different_nat_replay_invalidates_route(self):
        saved=[]
        def collector(args,*rest):return ('ok',LIVE) if args[0]=='/usr/sbin/iptables-save' else route_response(args,*rest)
        def worker(d,**kw):
            if 'simulate_routed' in d:
                rows=op.simulate_routed_pair(d);rows['draft']['translated_port']=444;return rows
            return op.simulate_pair(d['rules'],d['draft'],d['simulate'],d['evidence'],d['local_ips'],d['nonether'])
        with patch.object(op,'bounded_output',side_effect=collector),patch.object(op,'read_draft',return_value=DRAFT),patch.object(op,'current_local_ips',return_value=IPS),patch.object(op,'current_nonether',return_value=[]),patch.object(op,'sample_ipsets',return_value={}),patch.object(op,'isolated_sample',side_effect=worker),patch.object(op,'asave',side_effect=lambda n,v:saved.append(v)):
            op.simulate_manual(dict(PACKET,chain='AUTO',confirm=True))
        self.assertEqual(saved[0]['routing']['paths']['draft']['status'],'unknown')
        self.assertEqual(saved[0]['draft']['filter']['verdict'],'unknown')

if __name__=='__main__':unittest.main(verbosity=2)
