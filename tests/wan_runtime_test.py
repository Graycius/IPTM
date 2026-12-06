import importlib.util
import pathlib
import sys
import types
import unittest
from unittest.mock import patch

root=pathlib.Path(__file__).resolve().parents[1]
sys.path.insert(0,str(root/'extensions'))
import network_runtime as m

class WanTest(unittest.TestCase):
    def test_hysteresis(self):
        row=m.wan_probe_observation(None,False)
        self.assertIsNone(row['healthy'])
        row=m.wan_probe_observation(row,False)
        row=m.wan_probe_observation(row,False)
        self.assertFalse(row['healthy'])
        row=m.wan_probe_observation(row,True)
        self.assertFalse(row['healthy'])
        row=m.wan_probe_observation(row,True)
        self.assertTrue(row['healthy'])
        self.assertEqual(m.wan_health_status({'a':row,'b':{'healthy':False}}),'degraded')
    def test_total_outage_does_not_mutate_selector(self):
        boot='test-boot';state={'status':'confirmed','version':m.VERSION,'boot_id':boot,'token':'token'}
        wan={'source':'lan0','mode':'balanced','uplinks':[{'interface':'eth0','gateway':'192.0.2.1','weight':1},{'interface':'eth1','gateway':'198.51.100.1','weight':1}]}
        history={};calls=[]
        def read(path):
            if path==m.STATE:return state
            if path==m.PLAN:return {'wan':wan}
            return dict(history)
        def write(path,doc):history.update(doc)
        def run(argv,**kwargs):
            calls.append(argv)
            if argv[0]=='ping':return types.SimpleNamespace(returncode=1,stdout='')
            return types.SimpleNamespace(returncode=0,stdout='-A IPTM5_SELECT -j '+m.PICK_A+'\n')
        with patch.object(m,'read_doc',read),patch.object(m,'write_doc',write),patch.object(m,'boot_id',lambda:boot),patch.object(m,'require_root',lambda:None),patch.object(m,'run',run):
            self.assertEqual(m.health_check()['status'],'probing')
            self.assertEqual(m.health_check()['status'],'probing')
            result=m.health_check()
            self.assertEqual(result['status'],'unreachable')
            self.assertFalse(result['switched'])
            self.assertTrue(all(c[0]=='ping' or '-S' in c for c in calls))
    def test_commands(self):
        step={'source':'lan0','mode':'balanced','uplinks':[{'interface':'eth0','gateway':'192.0.2.1','weight':1},{'interface':'eth1','gateway':'198.51.100.1','weight':1}]}
        cmds=m.route_commands(step)
        self.assertTrue(any('--dst-type' in x and 'LOCAL' in x for x,_ in cmds))
        self.assertTrue(any('NEW,ESTABLISHED,RELATED' in x and '--restore-mark' in x for x,_ in cmds))
        self.assertTrue(all(not y or 'flush' not in y for _,y in cmds))
if __name__=='__main__':unittest.main()
