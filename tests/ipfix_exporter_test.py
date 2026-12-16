import pathlib,sys,struct,unittest
sys.path.insert(0,str(pathlib.Path(__file__).resolve().parents[1]/'extensions'))
import ipfix_receiver as r
import ipfix_exporter as e
class ExporterTest(unittest.TestCase):
    def test_exact_counters_and_close(self):
        a=b'[DESTROY] ipv4 2 tcp 6 TIME_WAIT src=192.0.2.1 dst=198.51.100.1 sport=1234 dport=443 packets=8 bytes=18446744073709551615 src=198.51.100.1 dst=192.0.2.1 sport=443 dport=1234 packets=9 bytes=99'
        tid,record=e.event_record(a,4,123)
        self.assertEqual(tid,260)
        self.assertEqual(struct.unpack('!QQ',record[-16:]),(2**64-1,8))
        rx=r.Receiver();peer=('127.0.0.1',12345)
        rx.receive(e.template_message(0,1,123),peer,123)
        rx.receive(e.message(tid,record,0,1,123),peer,123)
        self.assertEqual(rx.report(123)['minutes'][0][1:],[2,1,0,0,1])
    def test_v6_missing_and_invalid(self):
        a=b'[DESTROY] ipv6 10 udp 17 src=2001:db8::1 dst=2001:db8::2 sport=123 dport=53 src=2001:db8::2 dst=2001:db8::1 sport=53 dport=123'
        self.assertEqual(e.event_record(a,6,123)[0],263)
        for bad in (a.replace(b'DESTROY',b'NEW'),a.replace(b'dport=53',b'dport=99999'),a.replace(b'ipv6',b'ipv4'),a.replace(b'src=2001:db8::2',b'bad=x')):
            self.assertIsNone(e.event_record(bad,6,123))
if __name__=='__main__':unittest.main()
