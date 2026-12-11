"""Firma incrementale; mai sovrascrivere l'originale."""
import asyncio, hashlib, io, os, tempfile, uuid
from pathlib import Path
from urllib.parse import urlparse
from middleware import load_module,choose_token,certificates
MAX_PDF=128*1024*1024
def source_bytes(path,expected):
    with open(path,'rb') as f: data=f.read(MAX_PDF+1)
    if len(data)>MAX_PDF or not data.startswith(b'%PDF-'): raise ValueError('PDF non valido o troppo grande')
    if hashlib.sha256(data).hexdigest()!=expected: raise ValueError('Documento modificato dopo conferma')
    return data
def publish(tmp,dest):
    if os.name=='nt': os.rename(tmp,dest)
    else: os.link(tmp,dest); os.unlink(tmp)
def tsa_url(url):
    u=urlparse(url)
    if u.scheme!='https' or not u.hostname or u.username or u.password or u.fragment: raise ValueError('TSA HTTPS senza credenziali obbligatoria')
    return url
def validation_context(roots=(),online=False,strict=False):
    from pyhanko_certvalidator import ValidationContext
    from pyhanko.keys import load_certs_from_pemder
    anchors=list(load_certs_from_pemder(list(roots))) if roots else []
    return ValidationContext(trust_roots=anchors,allow_fetching=online,revocation_mode='hard-fail' if strict else 'soft-fail')
def status(sig,ctx):
    from pyhanko.sign.validation import validate_pdf_signature,async_validate_pdf_timestamp
    if sig.sig_object.get('/Type')=='/DocTimeStamp':
        return asyncio.run(async_validate_pdf_timestamp(sig,validation_context=ctx))
    return validate_pdf_signature(sig,signer_validation_context=ctx,ts_validation_context=ctx)
def check_signatures(reader,ctx):
    for sig in reader.embedded_signatures:
        st=status(sig,ctx)
        if not st.intact or not st.valid or getattr(st,'docmdp_ok',None) is False: raise ValueError('Firma precedente alterata o modifiche non ammesse')
def verify(path,roots=(),online=False):
    from pyhanko.pdf_utils.reader import PdfFileReader
    reports=[]
    with open(path,'rb') as f:
        if os.fstat(f.fileno()).st_size>MAX_PDF: raise ValueError('PDF troppo grande')
        reader=PdfFileReader(f,strict=True)
        for sig in reader.embedded_signatures:
            try:
                # The cryptographic result is independent from trust/revocation availability.
                st=status(sig,validation_context(roots,False,False))
                row={'field':sig.field_name,'intact':st.intact,'valid':st.valid,'trusted':None,'docmdp_ok':getattr(st,'docmdp_ok',None),'details':'Integrità crittografica. Fiducia non conclusiva offline: revoche non verificate.'}
                if online:
                    try:
                        verified=status(sig,validation_context(roots,True,True))
                        row.update(trusted=bool(verified.trusted),details=verified.pretty_print_details())
                    except Exception as e:
                        row['details']='Fiducia non conclusiva: '+type(e).__name__
                reports.append(row)
            except Exception as e: reports.append({'field':sig.field_name,'error':type(e).__name__,'details':'Verifica crittografica non conclusiva'})
    return reports
def field_spec(name,reader,position=None):
    from pyhanko.sign.fields import SigFieldSpec
    if position is None: return SigFieldSpec(sig_field_name=name)
    page,*box=position
    if not isinstance(page,int) or page<0 or len(box)!=4 or not all(isinstance(x,int) for x in box): raise ValueError('Posizione non valida')
    x1,y1,x2,y2=box
    if min(x1,y1)<0 or x2<=x1 or y2<=y1: raise ValueError('Rettangolo non valido')
    page_ref,_=reader.find_page_for_modification(page)
    obj=page_ref.get_object()
    def inherited(key):
        node=obj; seen=set()
        for _ in range(64):
            if key in node: return node[key]
            parent=node.raw_get('/Parent') if '/Parent' in node else None
            if parent is None: return None
            ident=(getattr(parent,'idnum',None),getattr(parent,'generation',None))
            if ident in seen: raise ValueError('Albero pagine ciclico')
            seen.add(ident); node=parent.get_object()
        raise ValueError('Albero pagine troppo profondo')
    media=inherited('/MediaBox')
    if media is None: raise ValueError('MediaBox assente')
    bounds=[float(x) for x in media]
    if x1<bounds[0] or y1<bounds[1] or x2>bounds[2] or y2>bounds[3]: raise ValueError('Posizione fuori pagina')
    cropbox=inherited('/CropBox')
    if cropbox is not None:
        crop=[float(x) for x in cropbox]
        if x1<crop[0] or y1<crop[1] or x2>crop[2] or y2>crop[3]: raise ValueError('Posizione fuori area visibile')
    return SigFieldSpec(sig_field_name=name,on_page=page,box=tuple(box))
def sign_pdf(req):
    from pkcs11 import Attribute,ObjectClass,PROTECTED_AUTH
    from asn1crypto import x509
    from pyhanko.pdf_utils.incremental_writer import IncrementalPdfFileWriter
    from pyhanko.pdf_utils.reader import PdfFileReader
    from pyhanko.sign import signers,fields
    from pyhanko.sign.pkcs11 import PKCS11Signer
    from pyhanko.sign.timestamps import HTTPTimeStamper
    source=Path(req['source']).resolve(strict=True); dest=Path(req['dest']).absolute()
    if dest.exists() or dest.resolve()==source or dest.suffix.lower()!='.pdf': raise ValueError('Destinazione non valida o esistente')
    data=source_bytes(source,req['sha256']); profile=req['profile']; roots=req.get('roots',[])
    if profile not in ('B-B','B-T','B-LT','B-LTA'): raise ValueError('Profilo sconosciuto')
    longterm=profile in ('B-LT','B-LTA')
    if longterm and (not roots or not req.get('online')): raise ValueError('LT/LTA richiede ancore di fiducia e autorizzazione alla rete')
    tsa=HTTPTimeStamper(tsa_url(req['tsa']),timeout=25) if profile!='B-B' else None
    ctx=validation_context(roots,req.get('online',False),True) if longterm else None
    reader=PdfFileReader(io.BytesIO(data),strict=True)
    if reader.security_handler is not None: raise ValueError('PDF cifrato non supportato')
    check_signatures(reader,validation_context(roots))
    prior=len(reader.embedded_signatures); name='UniversalSig_'+uuid.uuid4().hex
    writer=IncrementalPdfFileWriter(io.BytesIO(data),strict=True)
    spec=field_spec(name,writer,req.get('position'))
    from contextlib import contextmanager
    import bridge_client
    @contextmanager
    def signer_context():
        if bridge_client.uses_bridge(req['module']):
            yield bridge_client.signer(req)
            return
        token=choose_token(load_module(req['module']),req['token'])
        pin=PROTECTED_AUTH if req.get('protected') else req.pop('pin',None)
        if pin is None or pin=='': raise ValueError('PIN assente')
        with token.open(user_pin=pin) as session:
            selected=[c for c in certificates(session) if c['id']==req['cert']['id'] and c['fingerprint']==req['cert']['fingerprint'] and c['eligible']]
            if len(selected)!=1: raise ValueError('Certificato ambiguo o non idoneo')
            cid=bytes.fromhex(selected[0]['id'])
            certs=list(session.get_objects({Attribute.CLASS:ObjectClass.CERTIFICATE,Attribute.ID:cid}))
            matches=[bytes(c[Attribute.VALUE]) for c in certs if hashlib.sha256(bytes(c[Attribute.VALUE])).hexdigest()==selected[0]['fingerprint']]
            if len(matches)!=1 or len(list(session.get_objects({Attribute.CLASS:ObjectClass.PRIVATE_KEY,Attribute.ID:cid})))!=1: raise ValueError('Chiave o certificato ambiguo')
            leaf=x509.Certificate.load(matches[0]); pool=[]
            for obj in session.get_objects({Attribute.CLASS:ObjectClass.CERTIFICATE}):
                try:
                    ca=x509.Certificate.load(bytes(obj[Attribute.VALUE]))
                    if ca.ca: pool.append(ca)
                except Exception: continue
            chain=[]; current=leaf
            for _ in range(12):
                candidates=[c for c in pool if c.subject==current.issuer and c.dump()!=current.dump() and c not in chain]
                if len(candidates)!=1: break
                current=candidates[0]; chain.append(current)
                if current.subject==current.issuer: break
            yield PKCS11Signer(session,signing_cert=leaf,key_id=cid,ca_chain=chain,other_certs_to_pull=(),embed_roots=False)
    tmp=None
    try:
        with signer_context() as signer:
            meta=signers.PdfSignatureMetadata(field_name=name,md_algorithm='sha256',subfilter=fields.SigSeedSubFilter.PADES,embed_validation_info=longterm,use_pades_lta=profile=='B-LTA',validation_context=ctx,signer_key_usage={'non_repudiation'})
            fd,tmp=tempfile.mkstemp(prefix='.universal-',suffix='.pdf',dir=str(dest.parent))
            with os.fdopen(fd,'w+b') as out:
                signers.PdfSigner(meta,signer,timestamper=tsa,new_field_spec=spec).sign_pdf(writer,output=out)
                out.flush(); os.fsync(out.fileno())
        with open(tmp,'rb') as f:
            if f.read(len(data))!=data: raise ValueError('Aggiornamento non incrementale')
            f.seek(0); signed=PdfFileReader(f,strict=True)
            signatures=signed.embedded_signatures
            if len(signatures)!=prior+(2 if profile=='B-LTA' else 1): raise ValueError('Numero firme inatteso')
            for sig in signatures:
                st=status(sig,validation_context(roots,False))
                if not st.intact or not st.valid or getattr(st,'docmdp_ok',None) is False: raise ValueError('Verifica post-firma fallita')
                if sig.field_name==name and profile!='B-B':
                    ts=st.timestamp_validity
                    if ts is None or not ts.valid or not ts.intact: raise ValueError('Marca temporale non integra')
        publish(tmp,dest); tmp=None
        return {'path':str(dest),'sha256':hashlib.sha256(dest.read_bytes()).hexdigest(),'note':'Integrità controllata. Qualifica eIDAS non attestata.'}
    finally:
        req.pop('pin',None)
        if tmp is not None:
            try: os.unlink(tmp)
            except FileNotFoundError: pass
