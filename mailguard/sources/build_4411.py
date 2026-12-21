#!/usr/bin/env python3
"""Package the single canonical native module tree; no previous release or patch generator."""
import argparse, hashlib, io, json, stat, zipfile
from pathlib import Path
VERSION='4.4.11'
PREFIX='mailguard_modules316/'
NAMES=('__init__.py','u01_runtime.py','u02_storage.py','u03_rspamd.py','u04_local_rules.py','u05_antivirus.py','u06_scoring.py','u07_oauth_transport.py','u08_imap_protocol.py','u09_scan_inbox.py','u10_scan_extra.py','u11_scheduler.py','u12_dashboard.py','u13_accounts.py','u14_security_updates.py','u15_http.py','u16_imap_pool.py','u17_quarantine.py','u18_oauth_wizard.py','u19_training.py','u20_diagnostics.py','u21_professional.py','u22_reconciliation.py','u23_entrypoint.py')
def require(v,msg):
    if not v:raise ValueError(msg)
def sha(b):return hashlib.sha256(b).hexdigest()
def archive(entries):
    buf=io.BytesIO()
    with zipfile.ZipFile(buf,'w',compression=zipfile.ZIP_STORED) as z:
        for name,value in sorted(entries.items()):
            i=zipfile.ZipInfo(name,(2026,12,15,0,0,0));i.create_system=3;i.external_attr=0o100644<<16
            z.writestr(i,value)
    return buf.getvalue()
def build(source_root):
    root=source_root/PREFIX
    require(root.is_dir() and not root.is_symlink(),'Sorgente nativo assente')
    require({p.name for p in root.iterdir()}==set(NAMES),'Inventario sorgenti non valido')
    mods={}
    for name in NAMES:
        p=root/name;st=p.lstat()
        require(stat.S_ISREG(st.st_mode) and st.st_size<512*1024,'Sorgente non regolare: '+name)
        data=p.read_bytes();compile(data,name,'exec');mods[PREFIX+name]=data
    require(("_mg_context316.VERSION = '"+VERSION+"'").encode() in mods[PREFIX+'u01_runtime.py'],'Versione nativa non coerente')
    module_zip=archive(mods)
    # No legacy implementation or fallback. Fail closed if module archive is absent,
    # altered or imported from a different location.
    loader=f'''#!/usr/bin/env python3
import sys as _mg_sys, hashlib as _mg_hash, stat as _mg_stat
from pathlib import Path as _mg_Path
VERSION = "{VERSION}"
_mg_package=_mg_Path(__file__).resolve().with_name('mailguard_modules316.zip')
_mg_st=_mg_package.lstat()
if not _mg_stat.S_ISREG(_mg_st.st_mode) or _mg_st.st_size>=2*1024*1024:
    raise RuntimeError('Pacchetto runtime non regolare')
if _mg_hash.sha256(_mg_package.read_bytes()).hexdigest() != '{sha(module_zip)}':
    raise RuntimeError('Pacchetto runtime non integro')
_mg_sys.path.insert(0,str(_mg_package))
try:
    import mailguard_modules316 as _mg_modules
    if _mg_modules.ABI!=316 or _mg_Path(_mg_modules.__file__).parent.parent!=_mg_package:
        raise RuntimeError('ABI o origine runtime non coerente')
    _mg_modules.bind(_mg_sys.modules[__name__])
finally:
    _mg_sys.path.remove(str(_mg_package))
if __name__ == "__main__": main()
'''.encode()
    compile(loader,'mailguard.py','exec')
    manifest={'format':'mailguard-ssh-runtime-v1','version':VERSION,'base':'native','sha256':{'mailguard.py':sha(loader),'mailguard_modules316.zip':sha(module_zip)}}
    mb=(json.dumps(manifest,sort_keys=True,indent=2)+'\n').encode()
    return archive({'manifest.json':mb,'mailguard.py':loader,'mailguard_modules316.zip':module_zip}),archive({'manifest.json':mb,'mailguard.py':loader,**mods})
def main():
    p=argparse.ArgumentParser(description=__doc__);p.add_argument('--source-root',type=Path,default=Path(__file__).resolve().parent/'src');p.add_argument('--out',type=Path,required=True);a=p.parse_args()
    runtime,source=build(a.source_root);a.out.mkdir(parents=True,exist_ok=True)
    for name,data in [('MailGuard_Rspamd_4.4.11_UPDATE_SSH.zip',runtime),('MailGuard_Rspamd_4.4.11_SOURCE.zip',source)]:
        (a.out/name).write_bytes(data);print(sha(data),name)
if __name__=='__main__':main()
