import pathlib,sys,struct,unittest,socket
sys.path.insert(0,str(pathlib.Path(__file__).resolve().parents[1]/'extensions'))
import flow_interop as m

def packset(sid,data):
    data+=bytes((-len(data))%4)
    return struct.pack('!HH',sid,4+len(data))+data

def v10(*sets,seq=0,domain=7):
    raw=b''.join(sets);return struct.pack('!HHIII',10,16+len(raw),0,seq,domain)+raw

def v9(*sets,count=1,seq=0):
    return struct.pack('!HHIIII',9,count,0,0,seq,7)+b''.join(sets)

def template(sid,tid,fields):
    return packset(sid,struct.pack('!HH',tid,len(fields))+b''.join(fields))

class Test(unittest.TestCase):
    def test_ipfix_enterprise_variable(self):
        r=m.Collector();p=('127.0.0.1',1000)
        t=template(2,450,[struct.pack('!HHI',0x8001,4,42),struct.pack('!HH',2,65535)])
        r.receive(v10(t),p,100);r.receive(v10(packset(450,b'ABCD\x02xy')),p,101)
        self.assertEqual(r.report(101)['minutes'][0][1:],[2,1,0,0]);self.assertNotIn('ABCD',str(r.report(101)))
        with self.assertRaises(ValueError):r.receive(v10(packset(450,b'ABCD\xff\0\x01z'),seq=1),p,102)
        self.assertEqual(r.report(102)['minutes'][0][1:],[2,1,0,0])
    def test_v9_independent_sequence(self):
        r=m.Collector();p=('127.0.0.1',1000);t=template(0,256,[struct.pack('!HH',8,4)])
        r.receive(v9(t,seq=0xffffffff),p,100);r.receive(v9(packset(256,b'ABCD'),seq=0),p,101);r.receive(v9(packset(256,b'WXYZ'),seq=2),p,102)
        self.assertEqual(r.report(102)['minutes'][0][1:],[3,0,2,1])
        with self.assertRaises(ValueError):r.receive(v10(packset(256,b'ABCD')),p,103)
        with self.assertRaises(ValueError):r.receive(v9(packset(256,b'ABCD'),count=2),p,103)
    def test_expiry_session_and_bad_templates(self):
        r=m.Collector();p=('127.0.0.1',1000);t=template(2,450,[struct.pack('!HH',8,4)]);r.receive(v10(t),p,100)
        for peer,now in [(('127.0.0.1',1001),101),(p,701),(('192.0.2.1',1000),101)]:
            with self.assertRaises(ValueError):r.receive(v10(packset(450,b'ABCD')),peer,now)
        with self.assertRaises(ValueError):r.receive(v10(template(2,451,[struct.pack('!HH',8,1)])),p,101)
        self.assertEqual(len(r.sessions),1)
    def test_udp_and_history(self):
        r=m.Collector()
        with socket.socket(socket.AF_INET,socket.SOCK_DGRAM) as server,socket.socket(socket.AF_INET,socket.SOCK_DGRAM) as client:
            server.bind(('127.0.0.1',0));server.settimeout(2)
            client.sendto(v10(template(2,256,[struct.pack('!HH',8,4)]),packset(256,b'ABCD')),server.getsockname());data,peer=server.recvfrom(8192);r.receive(data,peer,100)
        report=r.report(100);new=m.Collector();new.load(report,100);self.assertEqual(new.report(100),report)
        with self.assertRaises(ValueError):new.load(dict(report,minutes=[[60,1,2,3,4],[60,1,2,3,4]]),100)
        self.assertEqual(new.report(100),report);self.assertEqual(new.report(90000)['minutes'],[])
if __name__=='__main__':unittest.main()
