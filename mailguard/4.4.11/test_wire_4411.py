#!/usr/bin/env python3
"""Real TLS and stdlib imaplib against a deterministic local protocol peer."""
import argparse, contextlib, socket, ssl, subprocess, tempfile, threading, time, zipfile
from pathlib import Path
import test_runtime_4411 as fixture
def require(v,msg):
    if not v:raise AssertionError(msg)
def reject(fn,types):
    try:fn()
    except types:return
    raise AssertionError('Expected protocol refusal')
class Peer:
    def __init__(self,context,mode='normal'):
        self.context=context;self.mode=mode;self.commands=[]
        self.listener=socket.socket();self.listener.bind(('127.0.0.1',0));self.listener.listen(1);self.listener.settimeout(4)
        self.port=self.listener.getsockname()[1]
        self.thread=threading.Thread(target=self.run,daemon=True);self.thread.start()
    def run(self):
        try:
            raw,_=self.listener.accept()
            with raw,self.context.wrap_socket(raw,server_side=True) as conn,conn.makefile('rb') as stream:
                conn.settimeout(4)
                conn.sendall(b'* OK MailGuard test peer\r\n')
                while True:
                    line=stream.readline(16384)
                    if not line:return
                    self.commands.append(line.decode('ascii','replace').strip())
                    tag,command,*args=line.strip().split()
                    cmd=command.upper()
                    if cmd==b'CAPABILITY':
                        out=b'* CAPABILITY IMAP4rev1 UIDPLUS MOVE\r\n'+tag+b' OK capability\r\n'
                    elif cmd==b'LOGIN':out=tag+b' OK authenticated\r\n'
                    elif cmd==b'LIST':
                        if self.mode=='slow':time.sleep(1)
                        out=b'* LIST (\\HasNoChildren \\Junk) "/" Spam\r\n'+tag+b' OK list\r\n'
                    elif cmd==b'EXAMINE':
                        out=b'* 1 EXISTS\r\n* OK [UIDVALIDITY 17] valid\r\n* OK [UIDNEXT 102] next\r\n'+tag+b' OK [READ-ONLY] examined\r\n'
                    elif cmd==b'UID' and args[0].upper()==b'SEARCH':
                        out=b'* SEARCH 101\r\n'+tag+b' OK search\r\n'
                    elif cmd==b'UID' and args[0].upper()==b'FETCH':
                        if self.mode=='oversize':
                            conn.sendall(b'* 1 FETCH (UID 101 BODY[]<0> {2097153}\r\n');return
                        payload=b'From: fixture@example.org\r\nSubject: sample\r\n\r\n'
                        out=b'* 1 FETCH (UID 101 BODY[]<0> {'+str(len(payload)).encode()+b'}\r\n'+payload+b')\r\n'+tag+b' OK fetch\r\n'
                    elif cmd==b'LOGOUT':
                        conn.sendall(b'* BYE closing\r\n'+tag+b' OK logout\r\n');return
                    else:out=tag+b' BAD unsupported\r\n'
                    conn.sendall(out)
        except (OSError,ssl.SSLError):pass
        finally:self.listener.close()
    def close(self):
        self.listener.close();self.thread.join(5)
def main():
    p=argparse.ArgumentParser();p.add_argument('--package',type=Path,required=True);a=p.parse_args()
    with tempfile.TemporaryDirectory(prefix='mg443-wire-') as td:
        root=Path(td)
        with zipfile.ZipFile(a.package) as z:
            for n in ('mailguard.py','mailguard_modules316.zip'):(root/n).write_bytes(z.read(n))
        m=fixture.load(root/'mailguard.py')
        key=root/'key.pem';cert=root/'cert.pem'
        subprocess.run(['openssl','req','-x509','-newkey','rsa:2048','-nodes','-days','1','-subj','/CN=localhost','-addext','subjectAltName=DNS:localhost','-keyout',str(key),'-out',str(cert)],check=True,capture_output=True,timeout=15)
        server=ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER);server.load_cert_chain(cert,key)
        trusted=ssl.create_default_context(cafile=str(cert))
        peer=Peer(server)
        try:
            reject(lambda:m.BoundedIMAP('localhost',peer.port,ssl_context=ssl.create_default_context(),timeout=3),(ssl.SSLError,))
        finally:peer.close()
        for mode in ('normal','oversize','slow'):
            peer=Peer(server,mode)
            marker=m.BROWSE_CONTEXT.set(True);deadline=m.BROWSE_DEADLINE.set(time.monotonic()+5)
            client=None
            try:
                client=m.BoundedIMAP('localhost',peer.port,ssl_context=trusted,timeout=3)
                m.ok(client.login('fixture','fixture'))
                if mode=='slow':
                    m.BROWSE_DEADLINE.set(time.monotonic()+0.2)
                    start=time.monotonic()
                    reject(client.list,(TimeoutError,m.imaplib.IMAP4.abort,OSError))
                    require(time.monotonic()-start<2,'absolute command budget')
                    continue
                m.ok(client.list());m.ok(client.select('Spam',readonly=True))
                require(m.response_int(client,'UIDVALIDITY')==17 and m.response_int(client,'UIDVALIDITY')==17,'real stdlib UIDVALIDITY non-consuming')
                require(m.ok(client.uid('SEARCH',None,'UID','101'))==[b'101'],'actual UID search')
                for verb,args in [('SELECT',('Spam',)),('UID',('MOVE','101','Trash')),('UID',('FETCH','101','(RFC822)')),('STORE',('1','+FLAGS','(\\Seen)'))]:
                    reject(lambda v=verb,a=args:client._command(v,*a),(ValueError,))
                if mode=='oversize':
                    reject(lambda:client.uid('FETCH','101','(UID BODY.PEEK[]<0.524288>)'),(ValueError,))
                else:
                    data=m.ok(client.uid('FETCH','101','(UID BODY.PEEK[]<0.524288>)'))
                    require(any(isinstance(x,tuple) and b'Subject: sample' in x[1] for x in data),'actual literal parsed')
            finally:
                if client:
                    with contextlib.suppress(Exception):client.shutdown()
                m.BROWSE_CONTEXT.reset(marker);m.BROWSE_DEADLINE.reset(deadline);peer.close()
            require(not any(' MOVE ' in x or ' STORE ' in x or ' SELECT ' in x or '(RFC822)' in x for x in peer.commands),'mutation never transmitted')
    print('Real TLS/IMAP: certificate rejection, EXAMINE, UIDVALIDITY, literal parsing, read-only gate, oversized literal and absolute timeout passed',flush=True)
if __name__=='__main__':main()
