#!/usr/bin/env python3
"""Read-only paired Conntrack replay tests; no live kernel/network writes."""
import json,pathlib,sys,unittest
from unittest.mock import patch
ROOT=pathlib.Path(__file__).resolve().parents[1]
sys.path.insert(0,str(ROOT/'extensions'))
import operator_insights as op

A='192.0.2.10';B='192.0.2.20';C='198.51.100.8';D='198.51.100.9'
CT=f'tcp 6 300 ESTABLISHED src={A} dst={B} sport=40000 dport=443 src={C} dst={D} sport=8443 dport=50000 [ASSURED] mark=123 use=1\n'
REQUEST=dict(chain='CT_EXISTING',src=A,dst=B,sport=40000,port=443,proto='tcp',**{'in':'bond0','out':'','reply_in':'wg0'},confirm=True)
BASE='*filter\n:INPUT DROP [0:0]\n:FORWARD DROP [0:0]\n:OUTPUT ACCEPT [0:0]\n'
LIVE=BASE+'-A FORWARD -m conntrack --ctstate ESTABLISHED -j ACCEPT\nCOMMIT\n'
DRAFT=BASE+'-A FORWARD -m conntrack --ctstate ESTABLISHED --ctdir ORIGINAL --ctorigdst '+B+' --ctorigdstport 443 -j ACCEPT\nCOMMIT\n'

def route(args,limit,timeout):
    assert args[:5]==['/usr/sbin/ip','-j','-4','route','get']
    assert args[-4:]==['mark','0','tos','0']
    dest=args[5]
    if dest==C:
        assert args[6:16]==['from',A,'iif','bond0','ipproto','tcp','sport','40000','dport','8443'];dev='wg0'
    else:
        assert dest==A and args[6:16]==['from',C,'iif','wg0','ipproto','tcp','sport','8443','dport','40000'];dev='bond0'
    return 'ok',json.dumps([{'dst':dest,'dev':dev}])

class Stateful(unittest.TestCase):
    def original(self,req=REQUEST):return op.simulation_packet(dict({k:v for k,v in req.items() if k!='reply_in'},chain='INPUT'))
    def test_exact_paired_binding_and_reverse_nat(self):
        b=op.existing_conntrack_binding(CT,self.original());p=op.existing_conntrack_packets(b,{'original':'bond0','reply':'wg0'})
        self.assertEqual((p['original']['translated_dst'],p['original']['translated_port'],p['original']['post_src'],p['original']['post_sport']),(C,8443,D,50000))
        self.assertEqual((p['reply']['translated_dst'],p['reply']['translated_port'],p['reply']['post_src'],p['reply']['post_sport']),(A,40000,B,443))
        for q in p.values():self.assertTrue(q['dnat'] and q['snat']);self.assertEqual(q['ct_state'],'ESTABLISHED')
    def test_unavailable_ambiguous_unreplied_nonzero_zone_and_wrong_tuple(self):
        for raw in ('',CT*2,CT.replace('[ASSURED]','[UNREPLIED]'),CT.replace('ESTABLISHED','SYN_SENT'),CT.replace('use=1','zone=12 use=1'),CT.replace('sport=40000','sport=40001'),CT.replace(f'src={C}', 'src=bad')):
            with self.subTest(raw=raw):
                with self.assertRaises(ValueError):op.existing_conntrack_binding(raw,self.original())
    def test_ipv6_udp_and_no_nat(self):
        a='2001:db8::1';b='2001:db8::2';req=dict(REQUEST,src=a,dst=b,proto='udp',port=53)
        raw=f'udp 17 20 src={a} dst={b} sport=40000 dport=53 src={b} dst={a} sport=53 dport=40000 [ASSURED] mark=0\n'
        bound=op.existing_conntrack_binding(raw,self.original(req));p=op.existing_conntrack_packets(bound,{'original':'bond0','reply':'wg0'})
        self.assertEqual(bound['family'],6);self.assertFalse(p['original']['dnat'] or p['reply']['snat'])
    def test_state_and_direction_not_inferred_for_new(self):
        p=self.original();p.update(chain='FORWARD',out='wg0',direction='ORIGINAL')
        self.assertEqual(op.replay_filter(op.filter_snapshot(LIVE),p)['verdict'],'drop')
        p.update(ct_state='ESTABLISHED',direction='REPLY')
        self.assertEqual(op.replay_filter(op.filter_snapshot(LIVE),p)['verdict'],'accept')
        self.assertEqual(op.replay_filter(op.filter_snapshot(DRAFT),p)['verdict'],'drop')
    def run_pipeline(self,raw=LIVE,draft=DRAFT,route_func=route):
        calls=[];saved=[]
        def collector(args,limit,timeout):
            calls.append(args)
            if args[0]=='/usr/sbin/conntrack':
                self.assertEqual(args,['/usr/sbin/conntrack','-L','-f','ipv4','-p','tcp','--orig-src',A,'--orig-dst',B,'--sport','40000','--dport','443','--zone','0']);self.assertEqual(limit,65536);return 'ok',CT
            if args[0]=='/usr/sbin/iptables-save':return 'ok',raw
            return route_func(args,limit,timeout)
        with patch.object(op,'bounded_output',side_effect=collector),patch.object(op,'read_draft',return_value=draft),patch.object(op,'current_local_ips',return_value=['192.0.2.1',D]),patch.object(op,'current_nonether',return_value=['wg0']),patch.object(op,'sample_ipsets',return_value={}),patch.object(op,'isolated_sample',side_effect=lambda d,**kw:op.existing_conntrack_replay(d)),patch.object(op,'asave',side_effect=lambda n,v:saved.append(v)),patch.object(op,'advisor_boot_id',return_value='boot-fixture'):
            self.assertEqual(op.simulate_manual(dict(REQUEST)),{'ok':True})
        return saved[0],calls
    def test_end_to_end_and_same_binding_across_changed_nat(self):
        # NAT rules of the candidate do not reinterpret an existing connection.
        changed_nat='*nat\n:PREROUTING ACCEPT [0:0]\n:INPUT ACCEPT [0:0]\n:OUTPUT ACCEPT [0:0]\n:POSTROUTING ACCEPT [0:0]\n-A PREROUTING -p tcp -j DNAT --to-destination 203.0.113.9\nCOMMIT\n'
        r,calls=self.run_pipeline(draft=changed_nat+DRAFT);self.assertEqual(r['mode'],'ct-existing-forward')
        self.assertEqual(r['policy_identity']['boot'],'boot-fixture')
        self.assertEqual(len([c for c in calls if c[0]=='/usr/sbin/ip']),2)
        for direction in ('original','reply'):
            self.assertEqual(r['stateful']['live'][direction]['filter']['verdict'],'accept')
            self.assertEqual(r['stateful']['live'][direction]['post']['verdict'],'observed-binding')
            self.assertEqual(r['stateful']['live'][direction]['translated_dst'],r['stateful']['draft'][direction]['translated_dst'])
        self.assertEqual(r['stateful']['draft']['original']['filter']['verdict'],'accept')
        self.assertEqual(r['stateful']['draft']['reply']['filter']['verdict'],'drop')
    def test_route_unknown_invalidates_both_directions(self):
        def broken(args,limit,timeout):
            if args[5]==A:return 'ok',json.dumps([{'type':'local','dst':A,'dev':'lo'}])
            return route(args,limit,timeout)
        r,_=self.run_pipeline(route_func=broken)
        for side in ('live','draft'):
            for direction in ('original','reply'):self.assertEqual(r['stateful'][side][direction]['filter']['verdict'],'unknown')
    def test_opaque_connmark_does_not_invent_packet_mark(self):
        mangle='*mangle\n:PREROUTING ACCEPT [0:0]\n:INPUT ACCEPT [0:0]\n:FORWARD ACCEPT [0:0]\n:OUTPUT ACCEPT [0:0]\n:POSTROUTING ACCEPT [0:0]\n-A PREROUTING -j CONNMARK --restore-mark\nCOMMIT\n'
        r,calls=self.run_pipeline(draft=mangle+DRAFT)
        for direction in ('original','reply'):self.assertEqual(r['stateful']['draft'][direction]['filter']['verdict'],'unknown')
        self.assertEqual(len([c for c in calls if c[0]=='/usr/sbin/ip']),2)
    def test_invalid_operands_rejected_before_collection(self):
        with patch.object(op,'bounded_output',side_effect=AssertionError('unexpected collection')):
            for req in (dict(REQUEST,reply_in='wg0;bad'),dict(REQUEST,sport=None),dict(REQUEST,out='wg0'),dict(REQUEST,src='-bad'),dict(REQUEST,mac='aa:bb:cc:dd:ee:ff')):
                with self.assertRaises(ValueError):op.simulate_manual(req)

if __name__=='__main__':unittest.main(verbosity=2)
