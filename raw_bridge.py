"""Minimal PKCS#11 signing bridge. No PDF engine or obsolete crypto dependency."""
import base64, hashlib, json, os, struct, sys
from pathlib import Path
import middleware as mw
import PyKCS11 as P
from runtime_guard import read_request,error_code

def b64(data): return base64.b64encode(bytes(data)).decode('ascii')
def unb64(s): return base64.b64decode(s,validate=True)
def load(path):
    path=mw.check_module(path)
    if os.name=='nt':
        import ctypes
        if not ctypes.windll.kernel32.SetDefaultDllDirectories(0x00001000):
            raise OSError('Secure DLL search unavailable')
        global dll_dir
        dll_dir=os.add_dll_directory(str(Path(path).parent))
    lib=P.PyKCS11Lib(); lib.load(path); return lib
def ref(lib,slot):
    t=lib.getTokenInfo(slot)
    serial=str(t.serialNumber).strip().encode()
    return {'slot':int(slot),'serial':serial.hex(),'label':str(t.label).strip(),'model':str(t.model).strip()}
def certs(s):
    out=[]
    for obj in s.findObjects([(P.CKA_CLASS,P.CKO_CERTIFICATE)]):
        try:
            cid,der=s.getAttributeValue(obj,[P.CKA_ID,P.CKA_VALUE])
            if not cid or not der: continue
            der=bytes(der)
            if len(der)>128*1024: continue
            out.append({'id':bytes(cid).hex(),'der':b64(der),'fingerprint':hashlib.sha256(der).hexdigest(),'label':''})
        except (P.PyKCS11Error,TypeError,ValueError): continue
    return out
def scan(lib):
    rows=[]
    for slot in lib.getSlotList(tokenPresent=True):
        try:
            row={'token':ref(lib,slot),'reader':str(lib.getSlotInfo(slot).slotDescription).strip(),'certs':[],'note':''}
            s=lib.openSession(slot)
            try: row['certs']=certs(s)
            finally: s.closeSession()
        except P.PyKCS11Error: continue
        rows.append(row)
    return rows
def raw_sign(lib,req):
    matches=[slot for slot in lib.getSlotList(tokenPresent=True) if ref(lib,slot)==req['token']]
    if len(matches)!=1: raise ValueError('Token absent or ambiguous')
    slot=matches[0]
    info=lib.getTokenInfo(slot)
    if info.flags & P.CKF_USER_PIN_LOCKED: raise ValueError('PIN locked')
    protected=bool(req.get('protected'))
    if protected and not info.flags & P.CKF_PROTECTED_AUTHENTICATION_PATH: raise ValueError('No protected PIN path')
    pin=None if protected else req.pop('pin',None)
    if not protected and (not isinstance(pin,str) or not pin): raise ValueError('PIN required')
    data=unb64(req['data'])
    if len(data)>65536: raise ValueError('Signed attributes exceed limit')
    alg=req['algorithm']
    mechs=lib.getMechanismList(slot)
    if alg=='rsa':
        if 'CKM_SHA256_RSA_PKCS' in mechs:
            mech=P.CKM_SHA256_RSA_PKCS; payload=data
        elif 'CKM_RSA_PKCS' in mechs:
            mech=P.CKM_RSA_PKCS
            payload=bytes.fromhex('3031300d060960864801650304020105000420')+hashlib.sha256(data).digest()
        else: raise ValueError('RSA SHA256 mechanism unavailable')
        keytype=P.CKK_RSA
    elif alg=='ecdsa':
        if 'CKM_ECDSA' not in mechs: raise ValueError('ECDSA mechanism unavailable')
        mech=P.CKM_ECDSA; payload=hashlib.sha256(data).digest(); keytype=P.CKK_EC
    else: raise ValueError('Algorithm unsupported')
    s=lib.openSession(slot); logged=False
    def matching_cert():
        return [c for c in certs(s) if c['id']==req['cert']['id'] and c['fingerprint']==req['cert']['fingerprint']]
    try:
        # Bind the actual public certificate before consuming a PIN attempt.
        if len(matching_cert())!=1: raise ValueError('Certificate missing or changed')
        s.login(pin); logged=True; pin=None
        if ref(lib,slot)!=req['token'] or len(matching_cert())!=1: raise ValueError('Token changed')
        keys=s.findObjects([(P.CKA_CLASS,P.CKO_PRIVATE_KEY),(P.CKA_ID,list(bytes.fromhex(req['cert']['id']))),(P.CKA_KEY_TYPE,keytype),(P.CKA_SIGN,True)])
        if len(keys)!=1: raise ValueError('Signing key missing or ambiguous')
        # Exactly one signing call. No automatic alternate mechanism or PIN retry.
        signature=bytes(s.sign(keys[0],list(payload),P.Mechanism(mech,None)))
        if not signature: raise ValueError('Empty signature')
        return {'signature':b64(signature)}
    finally:
        if logged:
            try: s.logout()
            except P.PyKCS11Error: pass
        s.closeSession()
def main():
    try:
        req=read_request(sys.stdin.buffer)
        cmd=req['command']
        if cmd=='ping': result={'bits':struct.calcsize('P')*8,'backend':'PyKCS11'}
        elif cmd in ('scan','sign'):
            lib=load(req['module'])
            result=scan(lib) if cmd=='scan' else raw_sign(lib,req)
        else: raise ValueError('Unknown command')
        out={'ok':True,'result':result}
    except Exception as e: out={'ok':False,'error':error_code(e)}
    sys.stdout.write(json.dumps(out,ensure_ascii=True)+'\n'); sys.stdout.flush()
if __name__=='__main__': main()
