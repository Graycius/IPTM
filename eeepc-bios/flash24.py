#!/usr/bin/env python3
"""Eee PC 1001PX Workbench 2.4: offline audit, guarded external flash."""
import argparse, hashlib, json, os, re, shutil, subprocess, sys, tempfile
from pathlib import Path
import workbench23 as wb

ALLOWED = {'0x04', '0x21', '0x1b'}
WARNING = re.compile(r'\b(?:warning|untested|unsupported|unknown laptop|failed|error|unsafe)\b', re.I)

def sha(b): return hashlib.sha256(b).hexdigest()
def fail(s): raise ValueError(s)
def raw(p):
    p=Path(p)
    if not p.is_file(): fail('File ROM non trovato')
    with p.open('rb') as f: b=f.read(wb.SIZE+1)
    if len(b)!=wb.SIZE: fail('Dump fisico richiesto: esattamente 512 KiB')
    return b

def compare(base, candidate):
    old=list(wb.modules(base)); new=list(wb.modules(candidate))
    def key(m): return (m['id'],m['header'],m['offset'],m['packed'],m['expanded'],m['compressed'])
    if [key(x[0]) for x in old]!=[key(x[0]) for x in new]: fail('Layout moduli diverso: richiede validazione specializzata')
    changed=[]; covered=bytearray(wb.SIZE)
    for (m,r,b),(n,s,c) in zip(old,new):
        if r==s and b==c: continue
        if m['id'] not in ALLOWED: fail('Modulo protetto modificato: '+m['file'])
        if b==c: fail('Modifica compressa senza modifica del contenuto: '+m['file'])
        changed.append(m['file'])
        start=m['offset']; end=start+m['packed']; covered[start:end]=b'\1'*(end-start)
    outside=[i for i,(a,b) in enumerate(zip(base,candidate)) if a!=b and not covered[i]]
    # Header/checksum changes are reported, NOT assumed to be safe.
    return {'base':sha(base),'candidate':sha(candidate),'changed_modules':changed,
            'changed_bytes':sum(a!=b for a,b in zip(base,candidate)),
            'outside_payload_count':len(outside),'outside_payload_first':[hex(i) for i in outside[:64]],
            'tail_unchanged':base[0x64000:]==candidate[0x64000:],
            'checksum_ami_validated':False,'flash_certified':False}

def audit(basepath, candpath):
    b=wb.readrom(basepath); c=wb.readrom(candpath)
    r=compare(b,c); print(json.dumps(r,indent=2)); return r

def dmi(k):
    try: return (Path('/sys/class/dmi/id')/k).read_text().strip()
    except OSError: return ''

def status():
    print('Workbench 2.4 - Debian')
    print('Host:',dmi('sys_vendor'),dmi('product_name'),'BIOS',dmi('bios_version'))
    print('Kernel:',os.uname().release,'flashrom:',shutil.which('flashrom'))
    print('iomem=relaxed:', 'iomem=relaxed' in Path('/proc/cmdline').read_text().split())
    print('SPI:',[p.name for p in Path('/sys/bus/spi/devices').glob('*')])
    print('MTD:',[p.name for p in Path('/dev').glob('mtd[0-9]*')])
    print('SPI interno 1001PX: non abilitato (probe fallito, protezione EC).')
    print('AFULNX: compatibilita con kernel 6.12 non dimostrata; non eseguito.')

def flash_command(chip,*args):
    if not re.fullmatch(r'[A-Za-z0-9][A-Za-z0-9 ._+/()\-]{0,100}',chip): fail('Nome chip non valido')
    return ['flashrom','-p','ch341a_spi','-c',chip,*map(str,args)]

def check_output(rc,txt):
    if rc!=0 or WARNING.search(txt): fail('flashrom errore/avviso: STOP; conservare log')

def invoke(d, chip, tag, *args):
    cmd=flash_command(chip,*args)
    exe=next((str(p) for p in (Path('/usr/sbin/flashrom'),Path('/usr/bin/flashrom')) if p.is_file()),None)
    if not exe: fail('flashrom di sistema non trovato')
    cmd[0]=exe
    r=subprocess.run(cmd,stdout=subprocess.PIPE,stderr=subprocess.STDOUT,text=True,errors='replace')
    log=d/(tag+'.log'); log.write_text(r.stdout); print(r.stdout,flush=True)
    check_output(r.returncode,r.stdout)

def guard():
    if os.geteuid()!=0: fail('Accesso hardware richiede root')
    if '1001PX' in dmi('product_name').upper() or '1001PX' in dmi('board_name').upper(): fail('Il 1001PX deve essere SPENTO; usare un altro host Debian')
    if not shutil.which('flashrom'): fail('Installare flashrom: apt install flashrom')
    if not sys.stdin.isatty(): fail('Richiesto terminale interattivo locale')
    print('Solo chip del 1001PX identificato fisicamente e collegato a CH341A compatibile.')
    print('Target spento, alimentatore e batteria scollegati; tensione/pinout verificati. Non alimentare la scheda da due fonti.')
    if input('Digitare TARGET SPENTO E CHIP VERIFICATO: ')!='TARGET SPENTO E CHIP VERIFICATO': fail('Annullato')

def readpair(chip,parent):
    d=Path(tempfile.mkdtemp(prefix='spi1001px-',dir=parent)); print('Log e backup:',d,flush=True)
    for i in (1,2): invoke(d,chip,'read'+str(i),'-r',d/('dump'+str(i)+'.rom'))
    b=raw(d/'dump1.rom')
    if b!=raw(d/'dump2.rom') or len(set(b))<16: fail('Dump differenti o non plausibili')
    wb.readrom(d/'dump1.rom'); list(wb.modules(b))
    (d/'sha256.txt').write_text(sha(b)+'  dump1.rom\n'+sha(b)+'  dump2.rom\n')
    print('Doppia lettura identica:',sha(b)); return d,b

def write_verified(a):
    # Both pre-approved hashes are mandatory; no implicit approval from structural checks.
    base=raw(a.base); cand=raw(a.candidate)
    if sha(base)!=a.base_sha or sha(cand)!=a.candidate_sha: fail('Hash approvati non corrispondenti')
    wb.readrom(a.base); wb.readrom(a.candidate); report=compare(base,cand)
    if not report['changed_modules'] or not report['tail_unchanged']: fail('Nessuna modifica Setup o coda ROM modificata')
    if report['outside_payload_count']: fail('Modifiche fuori dai payload Setup: validazione AMI non disponibile, scrittura bloccata')
    print(json.dumps(report,indent=2)); guard()
    print('La verifica strutturale NON certifica i checksum AMI o il funzionamento del BIOS.')
    if input('Solo dopo verifica indipendente della ROM, digitare ROM AMI VERIFICATA: ')!='ROM AMI VERIFICATA': fail('Annullato')
    d,current=readpair(a.chip,a.out)
    if current!=base: fail('Il chip non corrisponde al dump di riferimento; nessuna scrittura')
    target=d/'candidate.rom'; target.write_bytes(cand)
    if input('Copiare i due dump su altro supporto. Digitare SCRIVI '+a.candidate_sha+': ')!='SCRIVI '+a.candidate_sha: fail('Annullato')
    program(d,a.chip,target,cand)

def program(d,chip,target,expected):
    invoke(d,chip,'write','-w',target)
    invoke(d,chip,'verify','-v',target)
    invoke(d,chip,'postread','-r',d/'post.rom')
    if raw(d/'post.rom')!=expected: fail('Lettura finale diversa; non accendere il target')
    print('Scrittura e verifica byte per byte completate. Avvio BIOS non collaudato.')

def restore(a):
    source=Path(a.backup); b=raw(source/'dump1.rom')
    if b!=raw(source/'dump2.rom') or sha(b)!=a.base_sha: fail('Backup non identici o hash errato')
    wb.readrom(source/'dump1.rom'); list(wb.modules(b)); guard()
    print('Ripristino SOLO del dump originale dello stesso chip fisico, identificato manualmente.')
    if input('Digitare RIPRISTINA '+a.base_sha+': ')!='RIPRISTINA '+a.base_sha: fail('Annullato')
    d=Path(tempfile.mkdtemp(prefix='restore1001px-',dir=a.out)); print('Log:',d,flush=True)
    target=d/'originale.rom'; target.write_bytes(b); program(d,a.chip,target,b)

def selftest(rom):
    wb.selftest(); b=wb.readrom(rom)
    assert sha(b)==wb.EXPECTED and len(list(wb.modules(b)))==17
    assert compare(b,b)['changed_bytes']==0
    assert flash_command('W25X40','-r','x')==['flashrom','-p','ch341a_spi','-c','W25X40','-r','x']
    for rc,txt in ((1,'failed'),(0,'WARNING: untested'),(0,'unknown laptop')):
        try: check_output(rc,txt)
        except ValueError: pass
        else: raise AssertionError('Errore hardware accettato')
    check_output(0,'VERIFIED.')
    with tempfile.TemporaryDirectory() as d:
        p=Path(d)/'short.rom'; p.write_bytes(b'abc')
        try: raw(p)
        except ValueError: pass
        else: raise AssertionError('ROM corta accettata')
    # The same ROM with a byte altered in a protected module must be refused.
    m=next(wb.modules(b))[0]; c=bytearray(b); c[m['offset']]^=1
    try: compare(b,bytes(c))
    except ValueError: pass
    else: raise AssertionError('Modulo protetto accettato')
    print('SELFTEST 2.4 OK (ROM originale, 17 moduli, guardie; nessun hardware)')

def main():
    os.umask(0o077); p=argparse.ArgumentParser(description=__doc__); sub=p.add_subparsers(dest='cmd',required=True)
    sub.add_parser('status')
    s=sub.add_parser('self-test'); s.add_argument('rom')
    s=sub.add_parser('compare'); s.add_argument('base'); s.add_argument('candidate')
    s=sub.add_parser('backup'); s.add_argument('--chip',required=True); s.add_argument('--out',default='.')
    s=sub.add_parser('write'); s.add_argument('--chip',required=True); s.add_argument('--out',default='.'); s.add_argument('--base',required=True); s.add_argument('--candidate',required=True); s.add_argument('--base-sha',required=True); s.add_argument('--candidate-sha',required=True)
    s=sub.add_parser('restore'); s.add_argument('--chip',required=True); s.add_argument('--out',default='.'); s.add_argument('--backup',required=True); s.add_argument('--base-sha',required=True)
    a=p.parse_args()
    if a.cmd=='status': status()
    elif a.cmd=='self-test': selftest(a.rom)
    elif a.cmd=='compare': audit(a.base,a.candidate)
    elif a.cmd=='backup': guard(); readpair(a.chip,a.out)
    elif a.cmd=='write': write_verified(a)
    elif a.cmd=='restore': restore(a)
if __name__=='__main__':
    try: main()
    except (ValueError,OSError,EOFError,KeyboardInterrupt) as e: print('STOP:',e,file=sys.stderr); sys.exit(1)
