import pathlib,sys,json,unittest
from datetime import datetime,timezone
sys.path.insert(0,str(pathlib.Path(__file__).resolve().parents[1]/'extensions'))
import operator_insights as m

def evt(ip,stamp):
    return json.dumps({'event_type':'alert','src_ip':ip,'timestamp':stamp}).encode()
def alert(scope,ip,start='2026-01-01T10:00:00Z',stop='2026-01-01T10:02:00Z'):
    return {'source':{'scope':scope,'value':ip,'range':'192.0.2.0/24'},'start_at':start,'stop_at':stop}

class CorrelationTest(unittest.TestCase):
    def test_scope_and_time(self):
        now=datetime(2026,1,1,11,tzinfo=timezone.utc).timestamp()
        a=[alert('Ip','192.0.2.1'),alert('Range','2001:db8::/32'),alert('Ip','192.0.2.2',stop='2026-01-01T10:02:00')]
        e=[evt('192.0.2.1','2026-01-01T10:06:59Z'),evt('192.0.2.1','2026-01-01T10:07:01Z'),evt('192.0.2.2','2026-01-01T10:01:00Z'),evt('2001:db8::1','2026-01-01T11:00:00+0100'),evt('192.0.2.1','2026-01-01T10:01:00')]
        r=m.correlate_alerts(e,a,now)
        self.assertEqual(r['suricata_matched'],2)
        self.assertEqual(r['crowdsec_matched'],2)
        self.assertEqual(r['excluded_crowdsec'],1)
        self.assertNotIn('192.0.2.',json.dumps(r))
        self.assertNotIn('2001:db8',json.dumps(r))
    def test_unavailable(self):
        self.assertFalse(m.correlate_alerts([],None,1000)['available'])
        self.assertIsNone(m.utc_timestamp('2026-01-01T10:00:00'))
        self.assertEqual(m.correlate_alerts([],[],1000)['suricata_matched'],0)
if __name__=='__main__':unittest.main()
