#!/usr/bin/env python3
"""Eee PC 1001PX BIOS Workbench 2.2 - Debian; no SPI writes."""
import hashlib, json, os, re, shutil, subprocess, sys, tempfile
from pathlib import Path
SIZE=524288
KEYS=("1001PX","AMIBIOS","Advanced","Chipset","Restore on AC Power Loss","AC Power Loss","Wake on LAN","Wake-on-LAN","Power Management","Fan Control","Overclock","CPU Configuration","Memory Frequency")
def sha(b): return hashlib.sha256(b).hexdigest()
def read(p):
    with Path(p).open("rb") as f: b=f.read(SIZE+1)
    if len(b)!=SIZE or len(set(b))<16: raise ValueError("ROM non plausibile o diversa da 512 KiB; conservare per analisi separata")
    return b
def save(p,b):
    with Path(p).open("xb") as f:
        f.write(b); f.flush(); os.fsync(f.fileno())
def js(p,d): save(p,(json.dumps(d,indent=2,ensure_ascii=False)+"\n").encode())
def show(d): print(json.dumps(d,indent=2,ensure_ascii=False))
def ident():
    d={}
    for k in ("sys_vendor","product_name","product_version","board_vendor","board_name","board_version","bios_vendor","bios_version","bios_date"):
        try: d[k]=(Path("/sys/class/dmi/id")/k).read_text().strip()
        except OSError: d[k]="non disponibile"
    return d
def model(d):
    return ("asus" in d.get("sys_vendor","").lower() or "asustek" in d.get("board_vendor","").lower()) and bool(re.search(r"(?<![A-Z0-9])1001PX(?![A-Z0-9])",d.get("product_name","").upper()))
def audit():
    d=ident(); d.update(kernel=os.uname().release,arch=os.uname().machine,modello_riconosciuto=model(d),flashrom=shutil.which("flashrom"),uefi=Path("/sys/firmware/efi").exists())
    try: d["os_release"]=Path("/etc/os-release").read_text()
    except OSError: pass
    d["iomem_relaxed"]=relaxed(); return d
def inspect(b):
    h={}
    for k in KEYS:
        for enc in ("ascii","utf-16le"):
            matches=[m.start() for m in re.finditer(re.escape(k.encode(enc)),b,re.I)]
            if matches: h[k+" "+enc]={"numero":len(matches),"offset":[hex(i) for i in matches[:50]]}
    return {"size":len(b),"sha256":sha(b),"sum8_informativa":sum(b)%256,"stringhe":h,"limite":"Stringhe non sono offset di configurazione. Moduli compressi e checksum AMI non validati."}
def pair(a,b):
    a,b=read(a),read(b)
    if a!=b: raise ValueError("Backup differenti: STOP")
    return a
def edit(a,off,old,new):
    if type(off)!=int or off<0 or not old or len(old)!=len(new) or off+len(old)>len(a) or old==new or a[off:off+len(old)]!=old: raise ValueError("Offset, lunghezza o byte originali non validi")
    return a[:off]+new+a[off+len(old):]
def patch(a,b):
    if len(a)!=len(b) or a==b: raise ValueError("Dimensione diversa o nessuna modifica")
    edits=[]; i=0
    while i<len(a):
        if a[i]==b[i]: i+=1; continue
        start=i
        while i<len(a) and a[i]!=b[i]: i+=1
        edits.append({"offset":start,"old":a[start:i].hex(),"new":b[start:i].hex()})
    return {"format":"eee-rom-v2","size":len(a),"base":sha(a),"target":sha(b),"edits":edits}
def apply(a,p):
    if p.get("format")!="eee-rom-v2" or p.get("size")!=len(a) or p.get("base")!=sha(a) or not isinstance(p.get("edits"),list) or not p["edits"]: raise ValueError("Patch incompatibile")
    out=bytearray(a); end=0
    for e in p["edits"]:
        i=e["offset"]; old=bytes.fromhex(e["old"]); new=bytes.fromhex(e["new"])
        if type(i)!=int or i<end or not old or len(old)!=len(new) or old==new or i+len(old)>len(a) or a[i:i+len(old)]!=old: raise ValueError("Modifica non valida o sovrapposta")
        out[i:i+len(old)]=new; end=i+len(old)
    out=bytes(out)
    if sha(out)!=p.get("target"): raise ValueError("Hash finale errato")
    return out
def loadpatch(p):
    with Path(p).open("rb") as f: b=f.read(32*1024*1024+1)
    if len(b)>32*1024*1024: raise ValueError("Patch troppo grande")
    return json.loads(b)
def backup(dest):
    if not model(ident()): raise ValueError("DMI non riconosciuto come ASUS 1001PX")
    if os.geteuid()!=0: raise ValueError("Lettura hardware richiede root; riavviare esplicitamente con sudo")
    exe=next((str(p) for p in (Path("/usr/sbin/flashrom"),Path("/usr/bin/flashrom")) if p.is_file()),None)
    if not exe: raise ValueError("Installare flashrom con apt install flashrom")
    if not relaxed(): raise ValueError("Per questo errore NM10 usare opzione 10, riavviare e verificare iomem=relaxed; nessun tentativo SPI automatico.")
    print("RISCHIO: anche lettura/probing SPI puo bloccare EC, ventola o alimentazione. Non procedere su gateway in servizio. Serve recupero hardware esterno. Nessun force.")
    if not sys.stdin.isatty() or input("Digitare RISCHIO LETTURA per continuare: ")!="RISCHIO LETTURA": raise ValueError("Annullato")
    d=Path(dest).absolute(); d.mkdir(mode=0o700,exist_ok=False)
    js(d/"identita.json",ident())
    for i in (1,2):
        f=d/f"originale{i}.rom"; l=d/f"lettura{i}.log"
        with l.open("xb") as log:
            r=subprocess.run([exe,"-p","internal","-r",str(f)],stdout=log,stderr=subprocess.STDOUT,check=False)
        msg=l.read_text(errors="replace"); print(msg)
        if r.returncode or re.search(r"warning|untested|unsupported|not supported|force_I_want_a_brick|unsafe|not working",msg,re.I): raise ValueError("Errore/avviso flashrom. STOP; conservare log.")
        read(f)
    b=pair(d/"originale1.rom",d/"originale2.rom"); js(d/"backup.json",inspect(b))
    print("Backup identici:",sha(b),"- copiarli su un altro supporto. Non garantisce scrittura sicura.")
def selftest():
    a=bytes(range(256))*(SIZE//256)
    b=edit(a,16,b"\x10\x11",b"\x99\x98"); p=patch(a,b)
    assert apply(a,p)==b
    assert apply(b,patch(b,a))==a
    def rejects(fn,*args):
        try: fn(*args)
        except (ValueError,OSError): return
        raise AssertionError("Mancato rifiuto")
    rejects(edit,a,-1,b"x",b"y")
    rejects(edit,a,SIZE,b"x",b"y")
    rejects(edit,a,16,b"x",b"y")
    rejects(edit,a,16,b"\x10",b"yy")
    rejects(apply,b,p)
    q=dict(p,target="bad"); rejects(apply,a,q)
    q=dict(p,edits=p["edits"]*2); rejects(apply,a,q)
    assert model({"sys_vendor":"ASUSTeK","product_name":"1001PX"})
    assert not model({"sys_vendor":"ASUS","product_name":"1001PXD"})
    assert not model({"sys_vendor":"HP","product_name":"1001PX"})
    assert "Advanced ascii" in inspect(a[:20]+b"Advanced"+a[28:])["stringhe"]
    with tempfile.TemporaryDirectory() as d:
        x,y,z=(Path(d)/n for n in ("x","y","z"))
        save(x,a); save(y,a); assert pair(x,y)==a
        rejects(save,x,b); save(z,b); rejects(pair,x,z)
    print("SELFTEST OK: patch, rollback offline, limiti, hash, DMI, scansione, file e backup.")

BOOT_ID="eeepc-bios-iomem-once"
BOOT_DIR=Path("/boot/grub")
CUSTOM=BOOT_DIR/"custom.cfg"
ENV=BOOT_DIR/"grubenv"
MARK="# EEEPC BIOS WORKBENCH 2.2 sha256="
def relaxed():
    return "iomem=relaxed" in Path("/proc/cmdline").read_text().split()
def run_grub(*args):
    exe=next((str(Path(d)/args[0]) for d in ("/usr/sbin","/usr/bin","/sbin","/bin") if (Path(d)/args[0]).is_file()),None)
    if not exe: raise ValueError("Comando assente: "+args[0])
    r=subprocess.run([exe,*map(str,args[1:])],capture_output=True,text=True,check=True)
    return r.stdout.strip()
def entry(cfg,kernel,cmdline):
    if not re.search(r"(?m)^\s*save_env next_entry\s*$",cfg) or not re.search(r"(?m)^\s*source\s+.*custom\.cfg",cfg):
        raise ValueError("GRUB non supporta next_entry o custom.cfg")
    roots=[x for x in cmdline.split() if x.startswith("root=")]
    if len(roots)!=1: raise ValueError("Root del kernel non univoca")
    m=re.search(r"(?ms)^menuentry [^\n]+\{\n(.*?)^\}",cfg)
    if not m: raise ValueError("Voce Debian principale non riconosciuta")
    lines=m.group(1).splitlines()
    linux=[i for i,l in enumerate(lines) if re.match(r"\s*linux\s+",l)]
    init=[l for l in lines if re.match(r"\s*initrd\s+",l)]
    if len(linux)!=1 or len(init)!=1: raise ValueError("Kernel/initrd non univoci")
    i=linux[0]; line=lines[i]; tokens=line.split()
    if not tokens[1].endswith("/vmlinuz-"+kernel) or not any(t.endswith("/initrd.img-"+kernel) for t in init[0].split()[1:]) or roots[0] not in tokens:
        raise ValueError("Voce GRUB non corrisponde al kernel/root in esecuzione")
    if any(t.startswith("iomem=") for t in tokens) or "\\" in line or "recovery" in tokens or "single" in tokens:
        raise ValueError("Parametri esistenti non compatibili")
    if any(re.match(r"\s*(configfile|chainloader|source|menuentry|submenu)\b",l) for l in lines): raise ValueError("Voce complessa non supportata")
    lines[i:i+1]=['\tif [ " return input(s+": ").strip()
def menu():
    while True:
        print("\nEEE PC 1001PX BIOS WORKBENCH 2.2\n1 Diagnosi DMI (sicura)\n2 Backup SPI interno (RISCHIO, opzionale)\n3 Analizza ROM\n4 Verifica due backup\n5 Modifica copia ROM\n6 Confronta ROM e crea patch\n7 Applica patch\n8 Crea patch inversa\n9 Autotest\n10 Prepara avvio GRUB iomem una tantum\n11 Annulla/rimuovi avvio temporaneo\n0 Esci")
        try:
            c=ask("Scelta")
            if c=="0": return
            if c=="1": show(audit())
            elif c=="2": backup(ask("Nuova cartella backup"))
            elif c=="3": show(inspect(read(ask("ROM"))))
            elif c=="4": print("SHA256:",sha(pair(ask("Dump 1"),ask("Dump 2"))))
            elif c=="5":
                a=read(ask("ROM originale")); i=int(ask("Offset es. 0x1234"),0); old=bytes.fromhex(ask("Byte originali hex")); new=bytes.fromhex(ask("Byte nuovi hex")); b=edit(a,i,old,new); p=patch(a,b)
                out=Path(ask("Nuova ROM")); pj=Path(ask("Nuova patch JSON"))
                if out.resolve()==pj.resolve() or out.exists() or pj.exists(): raise ValueError("Destinazioni non distinte o esistenti")
                save(out,apply(a,p)); js(pj,p); print("Candidato sperimentale, NON pronto per flash.")
            elif c in ("6","8"):
                a=read(ask("ROM originale")); b=read(ask("ROM modificata"))
                p=patch(a,b) if c=="6" else patch(b,a)
                show({"base":p["base"],"target":p["target"],"intervalli":len(p["edits"]),"byte":sum(len(e["old"])//2 for e in p["edits"])})
                js(ask("Nuova patch JSON"),p)
            elif c=="7":
                a=read(ask("ROM originale")); p=loadpatch(ask("Patch JSON")); save(ask("Nuova ROM"),apply(a,p)); print("Candidato sperimentale, NON pronto per flash.")
            elif c=="9": selftest(); boot_selftest()
            elif c=="10": prepare_iomem()
            elif c=="11": cleanup_iomem()
        except (ValueError,OSError,TypeError,KeyError,AttributeError,subprocess.CalledProcessError) as e: print("STOP:",e,file=sys.stderr)
def main():
    os.umask(0o077)
    if len(sys.argv)==2 and sys.argv[1]=="--self-test": selftest(); boot_selftest()
    elif len(sys.argv)==2 and sys.argv[1]=="--audit": show(audit())
    elif len(sys.argv)==3 and sys.argv[1]=="--backup": backup(sys.argv[2])
    elif len(sys.argv)==1: show(audit()); menu()
    else: raise ValueError("Uso: python3 workbench.py [--self-test | --audit | --backup CARTELLA]")
if __name__=="__main__":
    try: main()
    except (ValueError,OSError,TypeError,KeyError,AttributeError,subprocess.CalledProcessError,EOFError,KeyboardInterrupt) as e: print("STOP:",e,file=sys.stderr); sys.exit(1)
+'{boot_once}" = true ]; then',line+" iomem=relaxed",'\telse',line,'\tfi']
    lines=[l for l in lines if l.strip()!="savedefault"]
    return "menuentry 'EEE PC BIOS - iomem (una tantum)' --id "+BOOT_ID+" {\n"+"\n".join(lines)+"\n}\n"
def owned(data):
    head,sep,body=data.partition(b"\n")
    return bool(sep and head==MARK.encode()+sha(body).encode() and body.startswith(b"menuentry 'EEE PC BIOS - iomem (una tantum)' --id "+BOOT_ID.encode()+b" {"))
def next_entry():
    items=run_grub("grub-editenv",ENV,"list").splitlines()
    return next((s.split("=",1)[1] for s in items if s.startswith("next_entry=")),"")
def root_guard():
    if os.geteuid()!=0 or not model(ident()): raise ValueError("Richiesti root e ASUS 1001PX riconosciuto")
    for p in (BOOT_DIR,BOOT_DIR/"grub.cfg",ENV):
        if p.is_symlink() or not p.exists() or p.stat().st_uid!=0: raise ValueError("GRUB non standard: "+str(p))
def prepare_iomem():
    root_guard()
    if relaxed(): raise ValueError("iomem=relaxed gia attivo; non programmare altri avvii")
    if CUSTOM.exists() or CUSTOM.is_symlink(): raise ValueError("custom.cfg gia presente; nessuna sovrascrittura. Se creato dal programma usare opzione 11.")
    if next_entry(): raise ValueError("Esiste gia un avvio programmato")
    if run_grub("grub-probe","--target=fs",BOOT_DIR)!="ext2" or run_grub("grub-probe","--target=abstraction",BOOT_DIR):
        raise ValueError("Richiesto GRUB su ext2/3/4 senza LVM/RAID/cifratura")
    cfg=(BOOT_DIR/"grub.cfg").read_text()
    body=entry(cfg,os.uname().release,Path("/proc/cmdline").read_text()).encode()
    data=MARK.encode()+sha(body).encode()+b"\n"+body
    print("Preparazione avvio temporaneo; nessuna scrittura BIOS. Richiede manutenzione, rete esterna scollegata, monitor e tastiera locali. Il kernel avviato avra protezioni MMIO ridotte.")
    if not sys.stdin.isatty() or input("Digitare PREPARA IOMEM: ")!="PREPARA IOMEM": raise ValueError("Annullato")
    with tempfile.TemporaryDirectory() as d:
        p=Path(d)/"custom.cfg"; save(p,data); run_grub("grub-script-check",p)
    save(CUSTOM,data)
    try:
        run_grub("grub-reboot",BOOT_ID)
        if next_entry()!=BOOT_ID: raise ValueError("GRUB non ha registrato next_entry")
        os.sync()
    except Exception:
        if next_entry()==BOOT_ID: run_grub("grub-editenv",ENV,"unset","next_entry")
        if CUSTOM.exists() and CUSTOM.read_bytes()==data: CUSTOM.unlink()
        raise
    print("Avvio preparato. Riavvia MANUALMENTE con monitor locale. Dopo avvio verificare opzione 1; dopo backup usare opzione 11 e riavviare normalmente.")
def cleanup_iomem():
    root_guard()
    if CUSTOM.is_symlink(): raise ValueError("custom.cfg e un link: STOP")
    if not CUSTOM.exists() or not owned(CUSTOM.read_bytes()): raise ValueError("Nessuna voce creata dal programma o file modificato: non rimuovo")
    n=next_entry()
    if n and n!=BOOT_ID: raise ValueError("Altro avvio programmato: non modifico")
    if n==BOOT_ID: run_grub("grub-editenv",ENV,"unset","next_entry")
    CUSTOM.unlink(); os.sync()
    print("Voce temporanea rimossa. Se iomem=relaxed e attivo, riavviare normalmente per ripristinare la protezione.")
def boot_selftest():
    cfg="save_env next_entry\nsource $prefix/custom.cfg\nmenuentry 'Debian' {\n linux /boot/vmlinuz-test root=UUID=a ro quiet\n initrd /boot/initrd.img-test\n}\n"
    b=entry(cfg,"test","BOOT_IMAGE=/boot/vmlinuz-test root=UUID=a ro").encode()
    assert b.count(b"iomem=relaxed")==1 and b"boot_once" in b and owned(MARK.encode()+sha(b).encode()+b"\n"+b)
    assert not owned(MARK.encode()+sha(b).encode()+b"\n"+b+b"x")
    for bad in (cfg.replace("vmlinuz-test","vmlinuz-other"),cfg.replace("root=UUID=a","root=UUID=b"),cfg.replace("quiet","iomem=strict"),cfg.replace("save_env next_entry",""),cfg.replace("source $prefix/custom.cfg","")):
        try: entry(bad,"test","root=UUID=a")
        except ValueError: continue
        raise AssertionError("GRUB non valido accettato")
    print("SELFTEST GRUB OK (fixture sintetiche, nessun accesso a /boot)")

def ask(s): return input(s+": ").strip()
def menu():
    while True:
        print("\nEEE PC 1001PX BIOS WORKBENCH 2.2\n1 Diagnosi DMI (sicura)\n2 Backup SPI interno (RISCHIO, opzionale)\n3 Analizza ROM\n4 Verifica due backup\n5 Modifica copia ROM\n6 Confronta ROM e crea patch\n7 Applica patch\n8 Crea patch inversa\n9 Autotest\n0 Esci")
        try:
            c=ask("Scelta")
            if c=="0": return
            if c=="1": show(audit())
            elif c=="2": backup(ask("Nuova cartella backup"))
            elif c=="3": show(inspect(read(ask("ROM"))))
            elif c=="4": print("SHA256:",sha(pair(ask("Dump 1"),ask("Dump 2"))))
            elif c=="5":
                a=read(ask("ROM originale")); i=int(ask("Offset es. 0x1234"),0); old=bytes.fromhex(ask("Byte originali hex")); new=bytes.fromhex(ask("Byte nuovi hex")); b=edit(a,i,old,new); p=patch(a,b)
                out=Path(ask("Nuova ROM")); pj=Path(ask("Nuova patch JSON"))
                if out.resolve()==pj.resolve() or out.exists() or pj.exists(): raise ValueError("Destinazioni non distinte o esistenti")
                save(out,apply(a,p)); js(pj,p); print("Candidato sperimentale, NON pronto per flash.")
            elif c in ("6","8"):
                a=read(ask("ROM originale")); b=read(ask("ROM modificata"))
                p=patch(a,b) if c=="6" else patch(b,a)
                show({"base":p["base"],"target":p["target"],"intervalli":len(p["edits"]),"byte":sum(len(e["old"])//2 for e in p["edits"])})
                js(ask("Nuova patch JSON"),p)
            elif c=="7":
                a=read(ask("ROM originale")); p=loadpatch(ask("Patch JSON")); save(ask("Nuova ROM"),apply(a,p)); print("Candidato sperimentale, NON pronto per flash.")
            elif c=="9": selftest()
        except (ValueError,OSError,TypeError,KeyError,AttributeError) as e: print("STOP:",e,file=sys.stderr)
def main():
    os.umask(0o077)
    if len(sys.argv)==2 and sys.argv[1]=="--self-test": selftest()
    elif len(sys.argv)==2 and sys.argv[1]=="--audit": show(audit())
    elif len(sys.argv)==3 and sys.argv[1]=="--backup": backup(sys.argv[2])
    elif len(sys.argv)==1: show(audit()); menu()
    else: raise ValueError("Uso: python3 workbench.py [--self-test | --audit | --backup CARTELLA]")
if __name__=="__main__":
    try: main()
    except (ValueError,OSError,TypeError,KeyError,AttributeError,EOFError,KeyboardInterrupt) as e: print("STOP:",e,file=sys.stderr); sys.exit(1)
