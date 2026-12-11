"""Broker locale, autorizzazione esplicita del codice dei driver."""
import hashlib, json, os, struct, tempfile
from pathlib import Path
VERSION='0.9.0'
BASE=Path(os.environ.get('LOCALAPPDATA', str(Path.home()/'.local/share')))/'UniversalPDFSign'
CONFIG=BASE/'providers.json'
KNOWN={
'atosscapipkcs11.dll':'Difesa ATe/CMD','opensc-pkcs11.dll':'OpenSC',
'bit4xpki.dll':'Bit4id','bit4ipki.dll':'Bit4id','bit4opki.dll':'Bit4id',
'bit4p11.dll':'Bit4id','idprimepkcs11.dll':'Thales','etpkcs11.dll':'SafeNet',
'asepkcs.dll':'Athena','incryptoki2.dll':'ST/Incard','cvp11.dll':'PKCS#11','aetpkss1.dll':'SafeSign','aetpkss1_64.dll':'SafeSign','asepkcs64.dll':'Athena','bit4xpki64.dll':'Bit4id','bit4ipki64.dll':'Bit4id','bit4opki64.dll':'Bit4id','stpkcs11.dll':'ST/Incard','siecap11.dll':'Siemens','gclib.dll':'Gemalto','wdpkcs.dll':'Watchdata','ykcs11.dll':'Yubico','libykcs11.dll':'Yubico','safedive.dll':'SafeDive','safedivep11.dll':'SafeDive','libp11.dll':'PKCS#11','cryptoki.dll':'PKCS#11','pkcs11.dll':'PKCS#11','cmp11.dll':'PKCS#11','onepin-opensc-pkcs11.dll':'OpenSC','bit4tpki.dll':'Bit4id','bit4xpk.dll':'Bit4id','si_pkcs11.dll':'Siemens','cardos_pkcs11.dll':'CardOS','cvp11_m4.dll':'PKCS#11','ipmpkilc.dll':'PKCS#11','sadaptor.dll':'PKCS#11','libeTPkcs11.dll'.lower():'SafeNet'}
def sha256(path):
    with open(path,'rb') as f: return hashlib.file_digest(f,'sha256').hexdigest()
def pe_bits(path):
    with open(path,'rb') as f:
        if f.read(2)!=b'MZ': raise ValueError('Modulo PE non valido')
        f.seek(60); off=struct.unpack('<I',f.read(4))[0]
        if off>16*1024*1024: raise ValueError('Header PE anomalo')
        f.seek(off)
        if f.read(4)!=b'PE\0\0': raise ValueError('Header PE non valido')
        machine=struct.unpack('<H',f.read(2))[0]
        if machine not in (0x14c,0x8664): raise ValueError('Architettura non supportata')
        return 32 if machine==0x14c else 64
def candidates():
    if os.name!='nt': return []
    win=Path(os.environ.get('SystemRoot',r'C:\Windows'))
    roots=[win/'System32',win/'SysWOW64']
    for k in ('ProgramFiles','ProgramFiles(x86)','ProgramW6432'):
        if os.environ.get(k):
            roots += [Path(os.environ[k])/n for n in ('OpenSC Project','OpenSC','Bit4id','Aruba','InfoCert','Namirial','SafeNet','Thales','Gemalto','Athena','IDEMIA','Oberthur','STMicroelectronics','Atos','Atos Worldline','Eviden','Ministero della Difesa','Ministero Della Difesa - S.M.D.','Poste Italiane','InfoCamere','Intesi Group','Actalis','AET Europe','SafeSign','Uanataca','Yubico','Watchdata','Feitian','Giesecke+Devrient','Tinexta InfoCert','Yubico PIV Tool','SafeNet Authentication Client','HID Global','Digital DNA','ArubaSign','GoSign','FirmaCerta','PosteCert')]
    try:
        import winreg
        brands=('opensc','bit4id','atos','cmd api','smart card api','smartcard','smart card','aruba','infocert','namirial','safenet','thales','gemalto','athena','idemia','oberthur','incard','actalis','infocamere','intesi','safesign','uanataca','yubico','watchdata','feitian','giesecke')
        for view in (winreg.KEY_WOW64_64KEY,winreg.KEY_WOW64_32KEY):
            try:
                with winreg.OpenKey(winreg.HKEY_LOCAL_MACHINE,r'SOFTWARE\Microsoft\Windows\CurrentVersion\Uninstall',0,winreg.KEY_READ|view) as key:
                    for i in range(winreg.QueryInfoKey(key)[0]):
                        try:
                            with winreg.OpenKey(key,winreg.EnumKey(key,i)) as sub:
                                name=str(winreg.QueryValueEx(sub,'DisplayName')[0]).lower()
                                if not any(b in name for b in brands): continue
                                loc=str(winreg.QueryValueEx(sub,'InstallLocation')[0]).strip('" ')
                                if loc:
                                    p=Path(loc)
                                    if p.is_absolute() and p.drive and p.parent!=p: roots.append(p)
                        except OSError: continue
            except OSError: continue
    except ImportError: pass
    rows={}
    for root in dict.fromkeys(roots):
        if not root.is_dir(): continue
        for folder,dirs,files in os.walk(root,followlinks=False):
            if root.parent==win or len(Path(folder).relative_to(root).parts)>=5: dirs[:]=[]
            for n in files:
                if n.lower() not in KNOWN: continue
                try:
                    p=Path(folder,n).resolve(strict=True)
                    rows[str(p).casefold()]={'path':str(p),'name':KNOWN[n.lower()],'bits':pe_bits(p)}
                except (OSError,ValueError,struct.error): pass
    return sorted(rows.values(),key=lambda x:(x['name'],x['path']))
def approved():
    if not CONFIG.exists(): return []
    if CONFIG.stat().st_size>2*1024*1024: raise ValueError('Registro provider troppo grande')
    rows=json.loads(CONFIG.read_text(encoding='utf-8'))
    if not isinstance(rows,list) or any(not isinstance(x,dict) or not all(isinstance(x.get(k),str) for k in ('path','sha256','name')) for x in rows): raise ValueError('Registro provider non valido')
    if len(rows)>256 or len({x['path'].casefold() for x in rows})!=len(rows): raise ValueError('Registro provider duplicato o troppo grande')
    if any(len(x['sha256'])!=64 or any(c not in '0123456789abcdef' for c in x['sha256']) for x in rows): raise ValueError('Digest provider non valido')
    return rows
def save(rows):
    if len(rows)>256: raise ValueError('Limite di 256 middleware registrati')
    BASE.mkdir(parents=True,exist_ok=True)
    fd,tmp=tempfile.mkstemp(dir=BASE,prefix='providers-',suffix='.tmp')
    try:
        with os.fdopen(fd,'w',encoding='utf-8') as f: json.dump(rows,f,indent=2); f.flush(); os.fsync(f.fileno())
        os.replace(tmp,CONFIG)
    finally:
        if os.path.exists(tmp): os.unlink(tmp)
def approve(path):
    p=Path(path).resolve(strict=True)
    if p.suffix.lower() not in ('.dll','.so','.dylib'): raise ValueError('Modulo PKCS#11 non valido')
    if os.name=='nt': pe_bits(p)  # x86 and x64 are routed to matching workers
    row={'path':str(p),'sha256':sha256(p),'name':KNOWN.get(p.name.lower(),p.name)}
    save([x for x in approved() if x['path'].casefold()!=str(p).casefold()]+[row])
    return row
def remove(path):
    save([x for x in approved() if x['path'].casefold()!=path.casefold()])
def check_module(path):
    p=Path(path).resolve(strict=True)
    row=next((x for x in approved() if x['path'].casefold()==str(p).casefold()),None)
    if not row or sha256(p)!=row['sha256']: raise ValueError('Driver non autorizzato o modificato')
    if os.name=='nt' and pe_bits(p)!=struct.calcsize('P')*8: raise ValueError('Architettura incompatibile')
    return str(p)
_dll_dir=None
def load_module(path):
    import pkcs11
    path=check_module(path)
    if os.name=='nt':
        import ctypes
        if not ctypes.windll.kernel32.SetDefaultDllDirectories(0x00001000): raise OSError('Ricerca DLL sicura non disponibile')
        global _dll_dir
        _dll_dir=os.add_dll_directory(str(Path(path).parent))
    return pkcs11.lib(path)
def token_ref(token):
    serial=token.serial
    if isinstance(serial,str): serial=serial.encode()
    return {'slot':int(token.slot.slot_id),'serial':bytes(serial).hex(),'label':str(token.label).strip(),'model':str(token.model).strip()}
def choose_token(lib,ref):
    rows=[t for t in lib.get_tokens() if token_ref(t)==ref]
    if len(rows)!=1: raise ValueError('Dispositivo rimosso, sostituito o ambiguo')
    return rows[0]
def cert_info(der):
    from cryptography import x509
    from cryptography.hazmat.primitives.asymmetric import rsa,ec
    from datetime import datetime,timezone
    c=x509.load_der_x509_certificate(der); reasons=[]
    try:
        if not c.extensions.get_extension_for_class(x509.KeyUsage).value.content_commitment: reasons.append('KeyUsage non consente contentCommitment')
    except x509.ExtensionNotFound: reasons.append('KeyUsage assente')
    try:
        if c.extensions.get_extension_for_class(x509.BasicConstraints).value.ca: reasons.append('Certificato CA')
    except x509.ExtensionNotFound: pass
    if not c.not_valid_before_utc<=datetime.now(timezone.utc)<=c.not_valid_after_utc: reasons.append('Certificato scaduto o non ancora valido')
    key=c.public_key()
    if not isinstance(key,(rsa.RSAPublicKey,ec.EllipticCurvePublicKey)): reasons.append('Algoritmo non supportato')
    elif isinstance(key,rsa.RSAPublicKey) and key.key_size<2048: reasons.append('RSA debole')
    elif isinstance(key,ec.EllipticCurvePublicKey) and key.key_size<256: reasons.append('EC debole')
    return {'subject':c.subject.rfc4514_string(),'issuer':c.issuer.rfc4514_string(),'expires':c.not_valid_after_utc.isoformat(),'fingerprint':hashlib.sha256(der).hexdigest(),'eligible':not reasons,'reasons':reasons}
def certificates(session):
    from pkcs11 import Attribute,ObjectClass
    rows=[]
    for obj in session.get_objects({Attribute.CLASS:ObjectClass.CERTIFICATE}):
        try:
            cid=bytes(obj[Attribute.ID]); der=bytes(obj[Attribute.VALUE])
            if len(der)>128*1024 or len(cid)>4096: continue
            info=cert_info(der)
            if not cid: info['eligible']=False; info['reasons'].append('ID assente')
            rows.append(dict(info,id=cid.hex(),label=str(obj[Attribute.LABEL])))
        except Exception: continue
    return rows
def scan(path):
    rows=[]
    for t in load_module(path).get_tokens():
        row={'token':token_ref(t),'certs':[],'note':'','reader':str(getattr(t.slot,'slot_description','')).strip()}
        try:
            with t.open() as s: row['certs']=certificates(s)
        except Exception as e: row['note']=type(e).__name__
        rows.append(row)
    return rows
