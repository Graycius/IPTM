#!/usr/bin/env python3
"""Offline regression for explicit session-scoped Genietto features."""
import pathlib
import sys
import unittest
from unittest.mock import patch

ROOT=pathlib.Path(__file__).resolve().parents[1]
sys.path.insert(0,str(ROOT/'extensions'))
import operator_insights as a

class Genietto7033(unittest.TestCase):
    def report(self, **kw):
        r=dict(status='complete',started=100,updated=200,areas=['dns','resources'])
        for _ in range(6):
            a.native_sample(r,dict(available_mb=150,conntrack_count=850,conntrack_max=1000),(100,8,10,8))
        r.update(kw)
        return r

    def test_resource_guard_default_off_and_strict_opt_in(self):
        for value in (None,False,1,'true'):
            r=dict(protect_resources=value)
            for _ in range(10):
                self.assertFalse(a.native_resource_guard(r,{'available_mb':10}))
            self.assertNotIn('critical_memory_streak',r)

    def test_resource_guard_requires_consecutive_valid_samples(self):
        r={'protect_resources':True}
        for sample in ({'available_mb':127},{'available_mb':127},{},
                       {'available_mb':127},{'available_mb':127},{'available_mb':128},
                       {'available_mb':127},{'available_mb':127},{'available_mb':True},
                       {'available_mb':127},{'available_mb':127},{'available_mb':-1},
                       {'available_mb':127},{'available_mb':127}):
            self.assertFalse(a.native_resource_guard(r,sample))
        self.assertTrue(a.native_resource_guard(r,{'available_mb':127}))
        self.assertEqual(r['critical_memory_streak'],3)

    def test_memory_default_off_or_unfinished(self):
        for r in (self.report(),self.report(auto_memory=1),self.report(auto_memory=True,status='stopped'),
                  self.report(auto_memory=True,status='running'),dict(auto_memory=True,status='complete')):
            with patch.object(a,'aload') as load,patch.object(a,'asave') as save:
                self.assertFalse(a.native_auto_memory(r))
                load.assert_not_called();save.assert_not_called()

    def test_memory_only_aggregate_and_idempotent(self):
        r=self.report(auto_memory=True,private='192.168.1.1')
        with patch.object(a,'aload',return_value={}),patch.object(a,'asave') as save:
            self.assertTrue(a.native_auto_memory(r))
            name,doc=save.call_args.args
            self.assertEqual(name,'native-memory.json')
            self.assertEqual(len(doc['sessions']),1)
            self.assertNotIn('192.168.1.1',str(doc))
            self.assertNotIn('private',str(doc))
        with patch.object(a,'aload',return_value=doc),patch.object(a,'asave') as save:
            self.assertTrue(a.native_auto_memory(r))
            self.assertEqual(save.call_args.args[1],doc)

if __name__=='__main__':unittest.main(verbosity=2)
