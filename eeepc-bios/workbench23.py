class Bits:
 def __init__(self,b):self.b=b;self.i=0
 def get(self,n):
  if self.i+n>len(self.b)*8:raise ValueError('EOF')
  x=0
  for _ in range(n):x=x*2+((self.b[self.i//8]>>(7-self.i%8))&1);self.i+=1
  return x
class Huff:
 def __init__(self,ls=None,const=None):
  self.const=const;self.t={};self.max=0
  if const is not None:return
  code=0
  for k in range(1,17):
   code<<=1
   for i,x in enumerate(ls):
    if x==k:
     if code>=1<<k:raise ValueError('overfull tree')
     self.t[k,code]=i;code+=1;self.max=k
  if not self.t:raise ValueError('empty tree')
 def dec(self,r):
  if self.const is not None:return self.const
  v=0
  for k in range(1,self.max+1):
   v=v*2+r.get(1)
   if (k,v) in self.t:return self.t[k,v]
  raise ValueError('bad code')
def pt(r,nn,nb,special):
 n=r.get(nb)
 if n==0:
  c=r.get(nb)
  if c>=nn:raise ValueError('pt constant')
  return Huff(const=c)
 if n>nn:raise ValueError('pt count')
 ls=[]
 while len(ls)<n:
  c=r.get(3)
  if c==7:
   while r.get(1):
    c+=1
    if c>16:raise ValueError('pt length')
  ls.append(c)
  if len(ls)==special:ls.extend([0]*r.get(2))
 if len(ls)>nn:raise ValueError('pt overflow')
 return Huff(ls)
def ct(r,p):
 n=r.get(9)
 if n==0:
  c=r.get(9)
  if c>=510:raise ValueError('c constant')
  return Huff(const=c)
 if n>510:raise ValueError('c count')
 ls=[]
 while len(ls)<n:
  c=p.dec(r)
  if c<=2:ls.extend([0]*(1 if c==0 else r.get(4)+3 if c==1 else r.get(9)+20))
  else:ls.append(c-2)
 if len(ls)>n:raise ValueError('c overflow')
 return Huff(ls)
def decode(b,size,pbits=4,np=14):
 r=Bits(b);out=bytearray();block=0
 while len(out)<size:
  if not block:
   block=r.get(16)
   if not block:raise ValueError('zero block')
   p=pt(r,19,5,3);c=ct(r,p);p=pt(r,np,pbits,-1)
  block-=1;v=c.dec(r)
  if v<256:out.append(v)
  else:
   n=v-253;d=p.dec(r);d=0 if d==0 else (1<<(d-1))+r.get(d-1);d+=1
   if d>len(out) or len(out)+n>size:raise ValueError(('invalid match',len(out),d,n,r.i))
   for _ in range(n):out.append(out[-d])
 return bytes(out)

import argparse, hashlib, json, os, re, struct, tempfile, zipfile
from pathlib import Path
SIZE=524288
EXPECTED='a6852d4866d1598e940d4e6ee15f98893b08df96320633f094dba9c71b9ce541'
NAMES={0x11:'Microcode',0xa2:'OEM a2',8:'Interface',0x30:'OEM information',0xfc:'OEM fc',0xc:'ROM ID',0x1b:'SLAB',0x20:'PCI ROM',4:'Setup Client',0x21:'Multilanguage',0xe:'Logo',0x18:'Display manager',0x19:'Font',0x1a:'Small logo',6:'DMI Data',0x80:'Image Info'}
PAT=re.compile(rb'advanced|restore on ac power loss|power management|wake.?on.?lan|wakeup|overclock|fan control|cpu configuration|memory frequency|after power failure|ac power',re.I)
def digest(b):return hashlib.sha256(b).hexdigest()
def readrom(path):
 p=Path(path).expanduser()
 if p.suffix.lower()=='.zip':
  with zipfile.ZipFile(p) as z:
   entries=[i for i in z.infolist() if not i.is_dir()]
   if len(entries)!=1 or entries[0].file_size!=SIZE or not entries[0].filename.lower().endswith('.rom'):raise ValueError('ZIP ROM non valido')
   b=z.read(entries[0])
 else:
  with p.open('rb') as f:b=f.read(SIZE+1)
 if len(b)!=SIZE or b[0x63fea:0x63ff6]!=b'AMIBIOSC0800' or b'1001PX' not in b[0x15710:0x15758]:raise ValueError('Formato/modello non riconosciuto')
 return b
def modules(b):
 off=0x63fea;lo,hi=struct.unpack_from('<HH',b,off+18);off=(hi<<4)+lo-0x80000
 seen=set();end=0
 for _ in range(128):
  if off in seen or not end<=off<=len(b)-20:raise ValueError('Catena moduli non valida')
  seen.add(off);lo,hi,c,mid,flag,real,cs,es=struct.unpack_from('<HHHBBIII',b,off)
  compressed=not bool(flag&128)
  if not compressed:
   cs=c if c not in (0,65535) else struct.unpack_from('<I',b,off-8)[0];es=cs
  start=off+(20 if compressed else 12);end=start+cs
  if not 0<cs<=SIZE or not 0<es<=2*1024*1024 or end>len(b):raise ValueError('Dimensioni modulo non valide')
  raw=b[start:end];out=decode(raw,es) if compressed else raw
  if len(out)!=es:raise ValueError('Lunghezza decompressa errata')
  name=f'{mid:02x}_{off:05x}'
  yield dict(id=f'0x{mid:02x}',name=NAMES.get(mid,'OEM'),file=name,header=off,offset=start,packed=cs,expanded=es,compressed=compressed,sha256=digest(out)),raw,out
  if lo==65535 and hi==65535:return
  if lo==65535 or hi==65535:raise ValueError('Terminatore ambiguo')
  off=(hi<<4)+lo-0x80000
 raise ValueError('Troppi moduli')
def scan(b):
 hits=[]
 for m in re.finditer(rb'[\x20-\x7e]{4,}',b):
  if PAT.search(m.group()):hits.append({'offset':m.start(),'text':m.group()[:240].decode('ascii')})
 return hits
def write(p,b):
 with Path(p).open('xb') as f:f.write(b)
def extract(b,parent):
 records=list(modules(b));dest=Path(tempfile.mkdtemp(prefix='audit1201-',dir=parent));hits=[]
 for m,raw,out in records:
  write(dest/(m['file']+'.packed'),raw);write(dest/(m['file']+'.bin'),out)
  hits.extend(dict(h,module=m['file']) for h in scan(out))
 report={'sha256':digest(b),'matches_supplied_rom':digest(b)==EXPECTED,'size':len(b),'modules':[m for m,_,_ in records],'settings_text_only':hits,'flash_ready':False,'note':'Offset dei testi relativi ai moduli decompressi; nessun checksum AMI convalidato.'}
 write(dest/'report.json',(json.dumps(report,indent=2,ensure_ascii=False)+'\n').encode());print('Rapporto:',dest/'report.json');print('Moduli:',len(records),'Stringhe:',len(hits));return dest,report
def editmodule(b,mid,off,old,new,path):
 if digest(b)!=EXPECTED:raise ValueError('Editor consentito solo sulla ROM di riferimento')
 for m,raw,out in modules(b):
  if m['file']!=mid:continue
  if not old or len(old)!=len(new) or old==new or off<0 or off+len(old)>len(out) or out[off:off+len(old)]!=old:raise ValueError('Byte/offset non corrispondenti')
  changed=out[:off]+new+out[off+len(old):];write(path,changed)
  print('Modulo sperimentale, NON una ROM flashabile. SHA256:',digest(changed));return
 raise ValueError('Modulo non trovato')
def audit():
 print('EEE PC 1001PX Workbench 2.3 - offline')
 for k in ('product_name','bios_version'):
  p=Path('/sys/class/dmi/id')/k
  if p.exists():print(k,p.read_text().strip())
 p=Path('/proc/cmdline')
 if p.exists():print('iomem=relaxed attivo:', 'iomem=relaxed' in p.read_text().split())
 print('Nessun accesso SPI, MTD, EC, GRUB o AFULNX.')
def selftest():
 # A one-symbol LH5 block (three literal A symbols).
 bits='0000000000000011'+'00000'+'00000'+'000000000'+format(65,'09b')+'0000'+'0000'
 data=int(bits+'0'*((-len(bits))%8),2).to_bytes((len(bits)+7)//8,'big')
 assert decode(data,3)==b'AAA'
 try:decode(b'',1)
 except ValueError:pass
 else:raise AssertionError('EOF accettato')
 print('SELFTEST decoder OK')
def main():
 os.umask(0o077);p=argparse.ArgumentParser();p.add_argument('rom',nargs='?');p.add_argument('--self-test',action='store_true');p.add_argument('--extract',action='store_true');p.add_argument('--out',default='.');a=p.parse_args()
 if a.self_test:selftest();return
 audit();rom=a.rom or input('Percorso ZIP/ROM 1201: ').strip();b=readrom(rom)
 if digest(b)!=EXPECTED:print('ATTENZIONE: hash diverso dalla ROM allegata; solo analisi.')
 if a.extract:extract(b,a.out);return
 while True:
  print('\n1 Estrai e analizza tutti i moduli\n2 Cerca impostazioni\n3 Modifica copia di un modulo\n4 Autotest\n0 Esci')
  try:
   c=input('Scelta: ').strip()
   if c=='0':return
   if c=='1':extract(b,a.out)
   elif c=='2':
    for m,raw,out in modules(b):
     for h in scan(out):print(m['file'],hex(h['offset']),h['text'])
   elif c=='3':editmodule(b,input('ID file modulo (es. 04_56890): '),int(input('Offset modulo: '),0),bytes.fromhex(input('Byte originali: ')),bytes.fromhex(input('Byte nuovi: ')),input('Nuovo file modulo: '))
   elif c=='4':selftest()
  except (ValueError,OSError) as e:print('STOP:',e)
if __name__=='__main__':
 try:main()
 except (ValueError,OSError,EOFError,KeyboardInterrupt,zipfile.BadZipFile) as e:raise SystemExit('STOP: '+str(e))
