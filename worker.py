"""Un processo per operazione. Nessun PIN in argv, log o file."""
import json,sys
def main():
    try:
        req=json.loads(sys.stdin.buffer.readline(1024*1024))
        cmd=req['command']
        if cmd=='scan':
            import bridge_client
            from middleware import scan
            result=(bridge_client.scan if bridge_client.uses_bridge(req['module']) else scan)(req['module'])
        elif cmd=='ping':
            import struct
            result={'bits':struct.calcsize('P')*8}
        elif cmd=='sign':
            from pdf_engine import sign_pdf
            result=sign_pdf(req)
        elif cmd=='verify':
            from pdf_engine import verify
            result=verify(req['source'],req.get('roots',[]),req.get('online',False))
        else: raise ValueError('Operazione sconosciuta')
        response={'ok':True,'result':result}
    except Exception as e:
        response={'ok':False,'error':type(e).__name__}
    sys.stdout.write(json.dumps(response,ensure_ascii=True)+'\n'); sys.stdout.flush()
if __name__=='__main__': main()
