#!/usr/bin/env python3
"""Pure ingress pipeline regression using actual candidate runtime and mocked route lookup."""
import json,unittest
from unittest.mock import patch
import test_genietto_routing as t
op=t.op
RAW='''*raw
:PREROUTING ACCEPT [0:0]
:OUTPUT ACCEPT [0:0]
{rules}COMMIT
'''
MANGLE='''*mangle
:PREROUTING ACCEPT [0:0]
:INPUT ACCEPT [0:0]
:FORWARD ACCEPT [0:0]
:OUTPUT ACCEPT [0:0]
:POSTROUTING ACCEPT [0:0]
{rules}COMMIT
'''
def rules(*lines):return '\n'.join(lines)+'\n'
def mangle(*lines):return MANGLE.format(rules=rules(*lines))
def raw(*lines):return RAW.format(rules=rules(*lines))
def simulate(text,packet=t.PACKET):return op.simulate_path(text,packet,{},t.IPS)
class MetadataTests(unittest.TestCase):
    def test_numeric_mark_and_dscp_before_route_and_filter(self):
        live=mangle('-A PREROUTING -i bond0 -j MARK --set-xmark 0x20/0xff', '-A PREROUTING -m mark --mark 0x20/0xff -j DSCP --set-dscp 46')+t.LIVE.replace('-A INPUT -i bond0','-A INPUT -m mark --mark 0x20/0xff -m dscp --dscp 46 -i bond0')
        sample=simulate(live);self.assertEqual(sample['routing_input'],{'mark':32,'tos':184});self.assertEqual(sample['filter']['verdict'],'accept')
        def lookup(args,limit,timeout):
            self.assertEqual(args[-4:],['mark','32','tos','0xb8']);return 'ok',json.dumps([{'type':'local','dst':t.PACKET['dst'],'dev':'lo'}])
        route=op.routing_hypothesis(t.PACKET,sample,runner=lookup);self.assertEqual((route['mark'],route['tos'],route['status']),(32,184,'sampled'))
    def test_separate_routing_lookup_when_only_mark_changes(self):
        draft=mangle('-A PREROUTING -j MARK --set-xmark 0x2/0xff')+t.LIVE
        sample=op.simulate_pair(t.LIVE,draft,t.PACKET,{},t.IPS);calls=[]
        def lookup(args,*a):
            mark=int(args[-3]);calls.append(mark);return 'ok',json.dumps([{'type':'local' if mark==0 else 'unicast','dst':t.PACKET['dst'],'dev':'lo' if mark==0 else 'wg0'}])
        routes=op.route_hypotheses(t.PACKET,sample,runner=lookup)
        self.assertEqual(calls,[0,2]);self.assertEqual(routes['draft']['chain'],'FORWARD')
    def test_mark_masks_tos_and_negation(self):
        text=mangle('-A PREROUTING -j MARK --set-mark 0x34','-A PREROUTING -j MARK --set-xmark 0x8/0xf','-A PREROUTING -m mark ! --mark 0x38 -j MARK --set-mark 0x1','-A PREROUTING -j TOS --set-tos 0x10/0xff','-A PREROUTING -m tos --tos 0x10/0xff -j DSCP --set-dscp 10')+t.LIVE
        self.assertEqual(simulate(text)['routing_input'],{'mark':0x38,'tos':40})
    def test_user_chain_return(self):
        text=mangle('-A PREROUTING -j CUSTOM','-A PREROUTING -j MARK --set-xmark 0x2/0x2','-A CUSTOM -j MARK --set-xmark 0x1/0x1','-A CUSTOM -j RETURN','-A CUSTOM -j MARK --set-mark 0x10').replace(':PREROUTING',':CUSTOM - [0:0]\n:PREROUTING',1)+t.LIVE
        self.assertEqual(simulate(text)['routing_input']['mark'],3)
    def test_raw_notrack_and_connmark_fail_closed(self):
        for prefix in (raw('-A PREROUTING -j NOTRACK'),raw('-A PREROUTING -j CT --notrack'),mangle('-A PREROUTING -j CONNMARK --restore-mark'),mangle('-A PREROUTING -j TPROXY --on-port 1234')):
            with self.subTest(prefix=prefix):
                sample=simulate(prefix+t.LIVE);self.assertNotIn('routing_input',sample);self.assertEqual(sample['filter']['verdict'],'unknown');self.assertEqual(op.routing_hypothesis(t.PACKET,sample,runner=lambda *a:self.fail('query'))['status'],'unknown')
    def test_incomplete_table_and_cycle(self):
        cycle=mangle('-A PREROUTING -j LOOP','-A LOOP -j LOOP').replace(':PREROUTING',':LOOP - [0:0]\n:PREROUTING',1)
        for prefix in ('*mangle\n:PREROUTING ACCEPT [0:0]\n',cycle,mangle('-A PREROUTING -j MARK --set-mark 0x100000000')):
            self.assertEqual(simulate(prefix+t.LIVE)['filter']['verdict'],'unknown')
    def test_nonmatching_mark_rule_does_not_change_metadata(self):
        text=mangle('-A PREROUTING -i wg0 -j MARK --set-mark 0x1','-A PREROUTING -p udp -j MARK --set-mark 0x2')+t.LIVE
        self.assertEqual(simulate(text)['routing_input'],{'mark':0,'tos':0})
    def test_raw_drop_does_not_attribute_to_filter(self):
        sample=simulate(raw('-A PREROUTING -p tcp -j DROP')+t.LIVE)
        self.assertEqual(sample['metadata']['raw']['status'],'blocked');self.assertEqual(sample['filter']['verdict'],'unknown')
    def test_after_routing_mark_before_filter(self):
        text=mangle('-A INPUT -j MARK --set-mark 0x55')+t.LIVE.replace('-A INPUT -i bond0','-A INPUT -m mark --mark 0x55 -i bond0')
        result=simulate(text);self.assertEqual(result['routing_input']['mark'],0);self.assertEqual(result['metadata']['mangle_filter']['mark'],85);self.assertEqual(result['filter']['verdict'],'accept')
    def test_postrouting_not_supported_never_invents_nat(self):
        packet=dict(t.PACKET,chain='FORWARD',dst='198.51.100.8',port=8443,out='wg0')
        result=simulate(mangle('-A POSTROUTING -j CONNMARK --save-mark')+t.LIVE,packet)
        self.assertEqual(result['filter']['verdict'],'accept');self.assertEqual(result['post']['verdict'],'unknown');self.assertEqual(result['metadata']['mangle_post']['status'],'unknown')
    def test_raw_conntrack_not_assumed(self):
        result=simulate(raw('-A PREROUTING -m conntrack --ctstate ESTABLISHED -j DROP')+t.LIVE)
        self.assertEqual(result['metadata']['raw']['status'],'unknown')
    def test_no_ipv4_metadata_assumption_for_output(self):
        result=simulate(t.LIVE,dict(t.PACKET,chain='OUTPUT',**{'in':'','out':'bond0'}))
        self.assertNotIn('routing_input',result)
        self.assertEqual(op.routing_hypothesis(dict(t.PACKET,chain='OUTPUT',**{'in':'','out':'bond0'}),result)['status'],'unknown')
    def test_local_output_raw_and_mangle_cannot_be_ignored(self):
        packet=dict(t.PACKET,chain='OUTPUT',**{'in':'','out':'bond0'})
        for table in (raw('-A OUTPUT -j DROP'),mangle('-A OUTPUT -j MARK --set-mark 7')):
            with self.subTest(table=table):
                result=simulate(table+t.LIVE,packet)
                self.assertEqual(result['filter']['verdict'],'unknown')
                self.assertEqual(result['pre']['verdict'],'unknown')
        result=simulate(mangle('-A POSTROUTING -j DROP')+t.LIVE,packet)
        self.assertEqual(result['filter']['verdict'],'accept')
        self.assertEqual(result['post']['verdict'],'unknown')
        self.assertEqual(result['metadata']['mangle_post']['status'],'unknown')
        result=simulate(mangle('')+t.LIVE,packet)
        self.assertEqual(result['filter']['verdict'],'accept')
if __name__=='__main__':unittest.main(verbosity=2)
