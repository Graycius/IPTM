#!/usr/bin/env python3
"""Offline Genietto regression tests. No host configuration changes."""
import copy
import pathlib
import sys
import unittest
ROOT=pathlib.Path(__file__).resolve().parents[1]
sys.path.insert(0,str(ROOT/'extensions'))
import operator_insights as a

class Genietto(unittest.TestCase):
    def report(self):
        return {'areas':['firewall','dns','resources','qos']}
    def sample(self,r,n=100,u=0,d=10,du=0,mem=700,ct=100,cap=1000,backlog=False):
        a.native_sample(r,dict(available_mb=mem,conntrack_count=ct,conntrack_max=cap),(n,u,d,du),backlog)
    def test_normal(self):
        r=self.report()
        for _ in range(20):self.sample(r)
        self.assertEqual(a.native_correlations(r),[])
    def test_joint_diagnosis(self):
        r=self.report()
        for _ in range(5):self.sample(r,u=10,du=8,mem=150,ct=850)
        titles=[x['title'] for x in a.native_correlations(r)]
        self.assertIn('DNS e pressione Conntrack concomitanti',titles)
        self.assertIn('Pressione simultanea su memoria e Conntrack',titles)
    def test_missing_breaks_run(self):
        r=self.report()
        for _ in range(6):
            self.sample(r,u=10,du=8,mem=150,ct=850)
            a.native_sample(r,{},None,None)
        self.assertEqual(a.native_correlations(r),[])
    def test_no_false_correlation(self):
        r=self.report()
        for _ in range(5):self.sample(r,u=10,du=8)
        for _ in range(5):self.sample(r,mem=150,ct=850)
        self.assertNotIn('DNS e pressione Conntrack concomitanti',[x['title'] for x in a.native_correlations(r)])
    def test_baseline_and_outliers(self):
        r=self.report()
        for _ in range(12):self.sample(r)
        for _ in range(5):self.sample(r,n=400,backlog=True)
        b=r['native_intelligence']['baseline']['flow_count']
        self.assertEqual(b['mean'],100)
        self.assertEqual(b['held'],5)
        titles=[x['title'] for x in a.native_correlations(r)]
        self.assertIn('Variazione persistente rispetto al profilo appreso',titles)
        self.assertIn('Code QoS durante variazioni del traffico',titles)
    def test_small_dns_sample_unknown(self):
        r=self.report()
        for _ in range(10):self.sample(r,u=1,d=1,du=1)
        self.assertEqual(r['native_intelligence']['signals']['dns_persistent']['valid'],0)
    def test_scope_and_legacy(self):
        r={'areas':['dns']}
        for _ in range(6):self.sample(r,du=8,u=10,mem=150,ct=850)
        self.assertEqual(len(a.native_correlations(r)),1)
        self.assertEqual(a.native_correlations({'areas':['dns']}),[])
    def test_checkpoint_roundtrip(self):
        import json
        r=self.report()
        for _ in range(12):self.sample(r)
        restored=json.loads(json.dumps(r))
        self.sample(r,n=400);self.sample(restored,n=400)
        self.assertEqual(r,restored)
    def test_unknown_qos_is_not_normal(self):
        r=self.report()
        for _ in range(12):self.sample(r)
        a.native_sample(r,{},(400,0,10,0),None)
        self.assertEqual(r['native_intelligence']['signals']['qos_flow']['streak'],0)

if __name__=='__main__':unittest.main(verbosity=2)
