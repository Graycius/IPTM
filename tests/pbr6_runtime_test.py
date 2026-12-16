import pathlib,sys,types,unittest
from unittest.mock import patch
sys.path.insert(0,str(pathlib.Path(__file__).resolve().parents[1]/'extensions'))
import network_runtime as m

def live():
    return {'links':[{'ifname':'lan0','ifindex':2,'address':'02:00:00:00:00:01'},{'ifname':'wan0','ifindex':3,'address':'02:00:00:00:00:02'},{'ifname':'wan1','ifindex':4,'address':'02:00:00:00:00:03'}],
            'addresses':[{'ifname':'lan0','addr_info':[{'family':'inet6','local':'2001:db8:1::1','prefixlen':64}]},{'ifname':'wan1','addr_info':[{'family':'inet6','local':'fe80::1','prefixlen':64}]}],
            'default':[{'dev':'wan0','gateway':'192.0.2.1'}],'default6':[{'dev':'wan0','gateway':'fe80::1'}]}
def policy():
    return {'source':'2001:db8:1::2/128','lan':'lan0','wan':'wan1','gateway':'fe80::2','table':300,'priority':13000}

class Test(unittest.TestCase):
    def test_validate_and_reverse(self):
        step=m.validate_pbr6([policy()],live())[0]
        self.assertEqual(step['source'],'2001:db8:1::2/128')
        commands=m.pbr6_commands(step)
        self.assertEqual(len(commands),5)
        for f,r in commands:self.assertEqual(f[:3]+['del']+f[4:],r)
        self.assertTrue(any('suppress_prefixlength' in f for f,r in commands))
        self.assertTrue(any('prohibit' in f for f,r in commands))
    def test_reject(self):
        for delta in ({'source':'2001:db8:9::2/128'},{'source':'2001:db8:1::1/128'},{'gateway':'fe80::1'},{'wan':'lan0'},{'priority':13998},{'table':254}):
            with self.assertRaises(m.NetworkError):m.validate_pbr6([dict(policy(),**delta)],live())
        with self.assertRaises(m.NetworkError):m.validate_pbr6([policy(),dict(policy(),table=301,priority=13002)],live())
    def test_foreign_rules(self):
        steps=m.validate_pbr6([policy()],live())
        base=[{'priority':0,'src':'all','table':'local'},{'priority':32766,'src':'all','table':'main'}]
        with patch.object(m,'pbr6_table_rows',return_value=[]),patch.object(m,'cmd_json',return_value=base):m.check_pbr6_reservations(steps)
        with patch.object(m,'pbr6_table_rows',return_value=[]),patch.object(m,'cmd_json',return_value=base+[{'priority':1000,'src':'all','table':'100'}]):
            with self.assertRaises(m.NetworkError):m.check_pbr6_reservations(steps)
    def test_full_stage_validation(self):
        plan=m.validate_config({'schema':1,'pbr6':[policy()]},live())
        self.assertEqual(plan['steps'][0]['kind'],'pbr6')
if __name__=='__main__':unittest.main()
