"""Bounded native update format; imported by unprivileged UI and privileged installer."""
import ast, hashlib, io, json, re, stat, zipfile
from pathlib import Path
from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PublicKey
from cryptography.exceptions import InvalidSignature
PUBLIC_KEY=Path(__file__).with_name("publisher.pub")
MAX_ZIP=262144
MAX_CODE=524288
SCHEMA=2

def digest(data): return hashlib.sha256(data).hexdigest()
def unique(pairs):
    out={}
    for key,value in pairs:
        if key in out: raise ValueError('Chiave JSON duplicata')
        out[key]=value
    return out

def version(v):
    if not isinstance(v,str) or not re.fullmatch(r'(?:0|[1-9][0-9]{0,3})(?:\.(?:0|[1-9][0-9]{0,3})){2}',v): raise ValueError('Versione non valida')
    return tuple(map(int,v.split('.')))

def code_version(data):
    tree=ast.parse(data.decode('utf-8'))
    values=[n.value.value for n in tree.body if isinstance(n,ast.Assign) and len(n.targets)==1 and isinstance(n.targets[0],ast.Name) and n.targets[0].id=='VERSION' and isinstance(n.value,ast.Constant)]
    if len(values)!=1: raise ValueError('Versione codice assente')
    version(values[0]); return values[0]

def parse(raw,expected,current):
    if not isinstance(expected,str) or not re.fullmatch('[a-f0-9]{64}',expected) or digest(raw)!=expected: raise ValueError('SHA-256 non corrispondente')
    if not 0<len(raw)<=MAX_ZIP: raise ValueError('ZIP troppo grande')
    with zipfile.ZipFile(io.BytesIO(raw)) as z:
        entries=z.infolist()
        if len(entries)!=2 or {x.filename for x in entries}!={'manifest.json','mailguard.py'}: raise ValueError('Inventario ZIP non consentito')
        for x in entries:
            limit=4096 if x.filename=='manifest.json' else MAX_CODE
            if x.is_dir() or x.flag_bits&1 or x.file_size>limit or x.compress_type not in (zipfile.ZIP_STORED,zipfile.ZIP_DEFLATED) or stat.S_IFMT(x.external_attr>>16) not in (0,stat.S_IFREG): raise ValueError('Componente ZIP non valido')
        manifest_raw=z.read('manifest.json')
        if z.comment:
            if len(z.comment)!=64: raise ValueError('Firma non valida')
            try: Ed25519PublicKey.from_public_bytes(PUBLIC_KEY.read_bytes()).verify(z.comment,manifest_raw)
            except (InvalidSignature,OSError,ValueError) as exc: raise ValueError('Firma produttore non valida') from exc
        manifest=json.loads(manifest_raw,object_pairs_hook=unique)
        code=z.read('mailguard.py')
    if not isinstance(manifest,dict) or set(manifest)!={'format','schema','version','sha256'} or manifest['format']!='mailguard-native' or type(manifest['schema']) is not int or manifest['schema']!=SCHEMA or manifest['sha256']!={'mailguard.py':digest(code)}: raise ValueError('Manifest non valido')
    if version(manifest['version'])<=version(current) or code_version(code)!=manifest['version']: raise ValueError('Versione non superiore o incoerente')
    return manifest['version'],code
