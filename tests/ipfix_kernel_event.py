"""Read real DESTROY events for known loopback UDP flows in a disposable netns."""
import os,pathlib,selectors,socket,subprocess,sys,time
sys.path.insert(0,str(pathlib.Path(__file__).resolve().parents[1]/'extensions'))
import ipfix_exporter as e
import ipfix_receiver as r

def exercise(family):
    domain=socket.AF_INET if family==4 else socket.AF_INET6
    address='127.0.0.1' if family==4 else '::1'
    proc=subprocess.Popen([e.BIN,'-E','-f',f'ipv{family}','-e','DESTROY','-o','extended'],stdout=subprocess.PIPE,stderr=subprocess.PIPE,bufsize=0)
    try:
        # Give ctnetlink listener time to subscribe, then create a known tuple.
        time.sleep(1)
        if proc.poll() is not None:raise RuntimeError('conntrack event subscription failed')
        with socket.socket(domain,socket.SOCK_DGRAM) as srv,socket.socket(domain,socket.SOCK_DGRAM) as cli:
            srv.bind((address,0));srv.settimeout(2)
            cli.bind((address,0));cli.sendto(b'iptm-test',srv.getsockname());srv.recvfrom(128)
            sport=cli.getsockname()[1];dport=srv.getsockname()[1]
            subprocess.run([e.BIN,'-D','-f',f'ipv{family}','-p','udp','-s',address,'-d',address,'--sport',str(sport),'--dport',str(dport)],check=True,stdout=subprocess.DEVNULL,stderr=subprocess.PIPE,timeout=4)
            buf=b'';deadline=time.monotonic()+5
            with selectors.DefaultSelector() as sel:
                sel.register(proc.stdout,selectors.EVENT_READ)
                while time.monotonic()<deadline:
                    if not sel.select(max(0,deadline-time.monotonic())):break
                    chunk=os.read(proc.stdout.fileno(),4096)
                    if not chunk:break
                    buf+=chunk
                    if len(buf)>65536:raise RuntimeError('oversize events')
                    while b'\n' in buf:
                        line,buf=buf.split(b'\n',1)
                        rec=e.event_record(line,family,int(time.time()))
                        if not rec:continue
                        tid,data=rec
                        import struct
                        offset=8 if family==4 else 32
                        if struct.unpack_from('!HH',data,offset)!=(sport,dport):continue
                        rx=r.Receiver();peer=('127.0.0.1',12345);now=int(time.time())
                        rx.receive(e.template_message(0,1,now),peer,now)
                        rx.receive(e.message(tid,data,0,1,now),peer,now)
                        assert rx.report(now)['minutes'][0][-1]==1
                        print(f'PASS IPv{family} kernel DESTROY parsed and counted')
                        return
            raise RuntimeError(f'no parseable IPv{family} DESTROY event')
    finally:
        if proc.poll() is None:proc.terminate()
        try:proc.wait(timeout=2)
        except subprocess.TimeoutExpired:proc.kill();proc.wait()
if __name__=='__main__':
    for family in (4,6):exercise(family)
