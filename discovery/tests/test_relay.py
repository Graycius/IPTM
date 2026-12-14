import importlib.util, pathlib, socket, unittest
from unittest.mock import Mock, patch
p=pathlib.Path(__file__).resolve().parents[1]/'src/relay.py'
spec=importlib.util.spec_from_file_location('relay',p)
r=importlib.util.module_from_spec(spec);spec.loader.exec_module(r)

class Isolation(unittest.TestCase):
    def test_real_loopback_binding(self):
        with socket.socket(socket.AF_INET,socket.SOCK_DGRAM) as s:
            r.bind_device(s,'lo')
            self.assertEqual(s.getsockopt(socket.SOL_SOCKET,socket.SO_BINDTODEVICE,16).rstrip(b'\0'),b'lo')
    def test_binding_mismatch_fails(self):
        s=Mock();s.getsockopt.return_value=b'eth0\0'
        with self.assertRaises(OSError):r.bind_device(s,'wg0')
    def test_listener_never_binds_after_failure(self):
        s=Mock();s.getsockopt.return_value=b''
        with patch.object(r.socket,'socket',return_value=s),self.assertRaises(OSError):r.listener('wg0',5353,'224.0.0.251',1)
        s.bind.assert_not_called();s.close.assert_called_once()
    def test_listener_preserves_multicast(self):
        s=Mock();s.getsockopt.return_value=b'wg0\0'
        with patch.object(r.socket,'socket',return_value=s):self.assertIs(r.listener('wg0',5353,'224.0.0.251',1),s)
        s.bind.assert_called_once_with(('224.0.0.251',5353))
    def test_explicit_destinations(self):
        for addr,group in [('10.8.0.1','224.0.0.251'),('255.255.255.255',None),('192.168.1.255',None)]:
            s=Mock();s.getsockopt.return_value=b'wg0\0'
            with patch.object(r.socket,'socket',return_value=s):
                self.assertIs(r.listener('wg0',5353,group,7,addr),s)
            s.bind.assert_called_once_with((addr,5353))
        with self.assertRaises(ValueError):r.listener('wg0',5353,None,7,'0.0.0.0')
    def test_reject_wrong_interface_peer_or_destination(self):
        relay=object.__new__(r.Relay);relay.wg_idx=7;relay.peers={'10.8.0.2'}
        relay.cfg={'wg_ip':'10.8.0.1'};s=object()
        relay.listeners={s:(5353,'mdns','224.0.0.251',2.5)}
        for packet in [(b'query',('10.8.0.2',10000),8,'224.0.0.251'),(b'query',('10.8.0.3',10000),7,'224.0.0.251'),(b'query',('10.8.0.2',10000),7,'192.168.1.1')]:
            with patch.object(r,'receive',return_value=packet),patch.object(r,'upstream') as upstream:
                relay.handle_query(s);upstream.assert_not_called()
    def test_config(self):
        cfg={'wg':'wg0','lan':'bond0','wg_ip':'10.8.0.1','lan_ip':'192.168.1.1','network':'192.168.1.0/24','peers':['10.8.0.2'],'broadcast_ports':[]}
        self.assertEqual(r.config(cfg)[1],frozenset(['10.8.0.2']))
        for c in ({'peers':[]},{'peers':['192.168.1.2']},{'lan':'wg0'},{'network':'0.0.0.0/0'}):
            with self.assertRaises(ValueError):r.config(dict(cfg,**c))
    def test_invalid_queries(self):
        self.assertIsNone(r.query('mdns',b''))
        self.assertIsNone(r.query('ssdp',b'NOTIFY * HTTP/1.1\r\n\r\n'))
if __name__=='__main__':unittest.main(verbosity=2)
