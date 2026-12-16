import pathlib,struct,sys,unittest,socket
sys.path.insert(0,str(pathlib.Path(__file__).resolve().parents[1]/'extensions'))
import ipfix_receiver as m

def msg(sid,data,seq=0,domain=1):
    data+=b'\0'*((-len(data))%4)
    return struct.pack('!HHIIIHH',10,20+len(data),123,seq,domain,sid,4+len(data))+data

def template(tid):
    f=m.TEMPLATES[tid]
    return msg(2,struct.pack('!HH',tid,len(f))+b''.join(struct.pack('!HH',*x) for x in f))

class Test(unittest.TestCase):
    def test_templates_records_and_expiry(self):
        r=m.Receiver()
        peer=('127.0.0.1',55000)
        r.receive(template(256),peer,100)
        row=bytes(12)+b'\x06'+bytes(20)
        r.receive(msg(256,row),peer,101)
        r.receive(msg(256,row,seq=3),peer,102)
        self.assertEqual(r.report(102)['minutes'][0][1:],[3,2,0,1,0])
        self.assertEqual(r.report(90000)['minutes'],[])
        with self.assertRaises(ValueError):r.receive(msg(256,row),peer,1000)
    def test_invalid_is_atomic(self):
        r=m.Receiver()
        for bad in (b'',template(256)[:-1],msg(256,bytes(33)),msg(2,b'\x01\x00\x00\x01\x00\x08\x00\x01')):
            with self.assertRaises(ValueError):r.receive(bad,('127.0.0.1',1),100)
        self.assertFalse(r.domains)
        with self.assertRaises(ValueError):r.receive(template(256),('192.0.2.1',1),100)
    def test_actual_udp_and_missing(self):
        r=m.Receiver()
        with socket.socket(socket.AF_INET,socket.SOCK_DGRAM) as server,socket.socket(socket.AF_INET,socket.SOCK_DGRAM) as client:
            server.bind(('127.0.0.1',0));server.settimeout(2)
            for raw in (template(259),msg(259,bytes(36)+b'\x11'+bytes(4))):
                client.sendto(raw,server.getsockname())
                data,peer=server.recvfrom(8192);r.receive(data,peer,100)
        self.assertEqual(r.report(100)['minutes'][0][1:],[2,1,1,0,0])
if __name__=='__main__':unittest.main()
