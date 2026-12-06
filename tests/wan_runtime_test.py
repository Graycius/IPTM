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
    def test_source_preferences(self):
        uplinks=[{'interface':'eth0','gateway':'192.0.2.1','weight':1},{'interface':'eth1','gateway':'198.51.100.1','weight':1}]
        pref=[{'host':'192.168.10.2','interface':'eth1'}]
        rules=m.new_flow_selection('lan0',uplinks,'failover',preferences=pref)
        self.assertIn('192.168.10.2/32',rules[0])
        self.assertIn('0x02000000/0xff000000',rules[0])
        self.assertIn('0x01000000/0xff000000',rules[1])
        rules=m.new_flow_selection('lan0',uplinks,'failover',['eth0'],preferences=pref)
        self.assertEqual(len(rules),1)
        self.assertNotIn('-s',rules[0])
        import ipaddress
        nets=[ipaddress.IPv4Network('192.168.10.0/24')]
        self.assertEqual(m.wan_preferences(pref,uplinks,source_networks=nets),pref)
        with self.assertRaises(m.NetworkError):m.wan_preferences(pref+pref,uplinks)
        with self.assertRaises(m.NetworkError):m.wan_preferences(pref,uplinks,source_networks=[ipaddress.IPv4Network('192.168.20.0/24')])
        with self.assertRaises(m.NetworkError):m.wan_preferences(pref,uplinks,local_addresses={'192.168.10.2'})
    def test_reservations(self):
        def probe(argv,**kw):
            return types.SimpleNamespace(returncode=0,stdout='[]',stderr='')
        with patch.object(m,'run',probe),patch.object(m,'cmd_json',return_value=[]):
            m.check_wan_reservations({})
        for rules in ([{'priority':12012}],[{'table':221}],[{'fwmark':'0x1000000','fwmask':'0xff000000'}]):
            with patch.object(m,'run',probe),patch.object(m,'cmd_json',return_value=rules):
                with self.assertRaises(m.NetworkError):m.check_wan_reservations({})
        with patch.object(m,'run',probe),patch.object(m,'cmd_json',return_value=[{'priority':101,'fwmark':'0x20','fwmask':'0xff'}]):
            m.check_wan_reservations({})
    def test_commands(self):
        step={'source':'lan0','mode':'balanced','uplinks':[{'interface':'eth0','gateway':'192.0.2.1','weight':1},{'interface':'eth1','gateway':'198.51.100.1','weight':1}]}
        cmds=m.route_commands(step)
        self.assertTrue(any('--dst-type' in x and 'LOCAL' in x for x,_ in cmds))
        self.assertTrue(any('NEW,ESTABLISHED,RELATED' in x and '--restore-mark' in x for x,_ in cmds))
        self.assertTrue(all(not y or 'flush' not in y for _,y in cmds))
if __name__=='__main__':unittest.main()
