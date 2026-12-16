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

class Memory(unittest.TestCase):
    def report(self):
        r={'status':'complete','started':100,'updated':200,'areas':['dns','resources']}
        for _ in range(6):
            a.native_sample(r,dict(available_mb=150,conntrack_count=850,conntrack_max=1000),(100,8,10,8))
        return r
    def test_save_and_feedback_idempotence(self):
        r=self.report();token=a.native_memory_token(r)
        doc=a.native_memory_record({},r,dict(action='save',token=token),300)
        doc=a.native_memory_record(doc,r,dict(action='feedback',token=token,signal='dns_conntrack',rating='useful'),301)
        doc=a.native_memory_record(doc,r,dict(action='feedback',token=token,signal='dns_conntrack',rating='not_useful'),302)
        rows=a.native_memory_rows(doc,302)
        self.assertEqual(len(rows),1)
        self.assertEqual(a.native_memory_summary(rows)['dns_conntrack'],dict(sessions=1,observed=1,useful=0,not_useful=1))
        self.assertEqual(a.native_memory_rows(doc,300+a.NATIVE_MEMORY_TTL+1),[])
    def test_invalid_or_stale(self):
        r=self.report();token=a.native_memory_token(r)
        with self.assertRaises(ValueError):a.native_memory_record({},r,dict(action='save',token='x'),300)
        with self.assertRaises(ValueError):a.native_memory_record({},r,dict(action='feedback',token=token,signal='unknown',rating='useful'),300)
        r['status']='running'
        with self.assertRaises(ValueError):a.native_memory_record({},r,dict(action='save',token=token),300)
    def test_retention_and_privacy(self):
        r=self.report();doc={}
        for i in range(40):
            r['updated']=200+i;r['private']='192.168.1.1'
            doc=a.native_memory_record(doc,r,dict(action='save',token=a.native_memory_token(r)),300+i)
        self.assertEqual(len(doc['sessions']),32)
        self.assertNotIn('192.168.1.1',str(doc))
        self.assertNotIn('private',str(doc))
    def test_unknown_not_normal(self):
        r=self.report();r['native_intelligence']['signals']['dns_conntrack']['valid']=0
        self.assertNotIn('dns_conntrack',a.native_memory_outcomes(r))

class Advanced(unittest.TestCase):
    def test_forecast(self):
        r={'areas':['resources']}
        for i in range(6):a.native_trend(r,dict(available_mb=400-i*20,conntrack_count=500+i*40,conntrack_max=1000),100+i*60)
        self.assertEqual(r['native_trend']['memory']['forecast_minutes'],3)
        self.assertEqual(r['native_trend']['conntrack']['forecast_minutes'],2)
        a.native_trend(r,{},600)
        self.assertFalse(a.native_extra_recommendations(r))
    def test_trend_gap_and_capacity(self):
        r={'areas':['resources']}
        for i in range(5):a.native_trend(r,dict(available_mb=400-i*20,conntrack_count=500+i*40,conntrack_max=1000),100+i*60)
        a.native_trend(r,dict(available_mb=300,conntrack_count=700,conntrack_max=2000),600)
        self.assertFalse(a.native_extra_recommendations(r))
    def test_device_learning(self):
        r={'areas':['iot']};mac='00:11:22:33:44:55'
        for i in range(1,14):
            r['samples']=i;a.native_device_sample(r,{'devices':{mac:{'flows':2 if i<=10 else 30}}})
        self.assertEqual(len(a.native_extra_recommendations(r)),1)
        self.assertEqual(r['native_devices'][mac]['mean'],2)
        r['samples']=14
        self.assertFalse(a.native_extra_recommendations(r))
    def test_comparison(self):
        old=Memory().report();doc=a.native_memory_record({},old,dict(action='save',token=a.native_memory_token(old)),300)
        new={'status':'complete','started':400,'updated':500,'areas':['dns','resources']}
        for _ in range(6):a.native_sample(new,dict(available_mb=700,conntrack_count=100,conntrack_max=1000),(100,0,10,0))
        rows=a.native_memory_rows(doc,500)
        self.assertEqual(a.native_compare_sessions(rows,new)['dns_conntrack'],'improved')
        self.assertEqual(a.native_compare_sessions(rows,old),{})

if __name__=='__main__':unittest.main(verbosity=2)
