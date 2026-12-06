import pathlib,sys,types,unittest
from unittest.mock import patch
sys.path.insert(0,str(pathlib.Path(__file__).resolve().parents[1]/'extensions'))
import network_runtime as m
def live():
    return {'links':[{'ifname':'wan0'},{'ifname':'lan0'}],'addresses':[{'ifname':'wan0','addr_info':[{'family':'inet','local':'192.0.2.1','prefixlen':24}]},{'ifname':'lan0','addr_info':[{'family':'inet','local':'198.51.100.1','prefixlen':24}]}],'default':[{'dev':'wan0','gateway':'192.0.2.2'}],'default6':[]}
def profile():return {'address':'192.0.2.99','wan':'wan0','downstream':'lan0','upstream_peer':'192.0.2.2'}
class Test(unittest.TestCase):
    def test_validate(self):
        step=m.validate_proxyarp([profile()],live())[0]
        self.assertEqual(step['kind'],'proxyarp')
        self.assertEqual(m.proxyarp_commands(step)[0][0],['ip','-4','neigh','add','proxy','192.0.2.99','dev','wan0'])
        for delta in ({'address':'192.0.2.255'},{'address':'192.0.2.1'},{'address':'203.0.113.1'},{'upstream_peer':'192.0.2.99'},{'downstream':'wan0'}):
            with self.assertRaises(m.NetworkError):m.validate_proxyarp([dict(profile(),**delta)],live())
    def test_preflight_route(self):
        step=m.validate_proxyarp([profile()],live())
        def run(*a,**kw):return types.SimpleNamespace(returncode=0,stdout='1\n',stderr='')
        with patch.object(m,'run',run),patch.object(m,'proxyarp_entries',return_value=set()),patch.object(m,'cmd_json',return_value=[{'dev':'lan0'}]):
            m.check_proxyarp_reservations(step)
        with patch.object(m,'run',run),patch.object(m,'proxyarp_entries',return_value=set()),patch.object(m,'cmd_json',return_value=[{'dev':'wan0'}]):
            with self.assertRaises(m.NetworkError):m.check_proxyarp_reservations(step)
        with patch.object(m,'run',run),patch.object(m,'proxyarp_entries',return_value={'192.0.2.99'}):
            with self.assertRaises(m.NetworkError):m.check_proxyarp_reservations(step)
if __name__=='__main__':unittest.main()
