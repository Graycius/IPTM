#!/usr/bin/env python3
"""Rebuild the 4.4.13 clean RC using the pinned, previously verified archives.
No host operations. This script only assembles an archive in a new output file.
"""
import argparse, hashlib, io, json, pathlib, stat, zipfile
HERE=pathlib.Path(__file__).resolve().parent
OLD='MailGuard_Rspamd_4.4.11_SETUP_COMPLETO.zip'
COMPLETE='MailGuard_Rspamd_4.4.13_AGGIORNAMENTO_COMPLETO.zip'
RUNTIME='MailGuard_Rspamd_4.4.13_UPDATE_SSH.zip'
NAME='MailGuard_Rspamd_4.4.13_SETUP_COMPLETO_RC.zip'
OLD_SHA='d693018684c8fb95937e3b39cd0b34d39726d27694fb06ed2f7cdf998a3a99b2'
COMPLETE_SHA='ab29ea531e4528ff75a256b0bde6f4dd8d78a23f0e231961c355047e0903cf3d'
RUNTIME_SHA='66343b6540c10a2b02956626dc51ccc42cbbc6c8f198745e95720a947de40ad3'
def sha(data):return hashlib.sha256(data).hexdigest()
def need(condition,message):
    if not condition:raise ValueError(message)
def read_pinned(path,digest):
    data=path.read_bytes();need(sha(data)==digest,'Digest mismatch: '+path.name);return data
def archive(data):
    z=zipfile.ZipFile(io.BytesIO(data));need(len(z.namelist())==len(set(z.namelist())) and z.testzip() is None,'Invalid archive');return z
def build(old_path,complete_path,out):
    with archive(read_pinned(old_path,OLD_SHA)) as old, archive(read_pinned(complete_path,COMPLETE_SHA)) as complete:
        manifest=json.loads(old.read('SETUP_SHA256.json'))
        need(set(old.namelist())==set(manifest)|{'SETUP_SHA256.json'},'Old setup inventory mismatch')
        need(all(sha(old.read(n))==h for n,h in manifest.items()),'Old setup integrity mismatch')
        entries={n:old.read(n) for n in manifest if n!='MailGuard_Rspamd_4.4.11_UPDATE_SSH.zip'}
        for n in ('backup_admin.py','install_401.py','full_update.py','update_worker.py'):entries[n]=complete.read(n)
        entries[RUNTIME]=complete.read(RUNTIME)
        need(sha(entries[RUNTIME])==RUNTIME_SHA,'Runtime integrity mismatch')
    entries['setup_clean.py']=(HERE/'setup_clean.py').read_bytes()
    entries['README.md']=(HERE/'README.md').read_bytes()
    for n,b in entries.items():
        if n.endswith('.py'):compile(b,n,'exec')
    entries['SETUP_SHA256.json']=(json.dumps({n:sha(b) for n,b in sorted(entries.items())},indent=2)+'\n').encode()
    with zipfile.ZipFile(out,'x',zipfile.ZIP_DEFLATED,compresslevel=6) as z:
        for n,b in sorted(entries.items()):
            info=zipfile.ZipInfo(n,(2026,12,17,0,0,0));info.create_system=3;info.external_attr=(stat.S_IFREG|0o644)<<16;info.compress_type=zipfile.ZIP_DEFLATED;z.writestr(info,b,compresslevel=6)
    with archive(out.read_bytes()) as z:need(set(z.namelist())==set(entries) and all(z.read(n)==b for n,b in entries.items()),'Output mismatch')
    print(sha(out.read_bytes())+'  '+out.name)
def main():
    p=argparse.ArgumentParser(description=__doc__);p.add_argument('--old-setup',type=pathlib.Path,required=True);p.add_argument('--complete',type=pathlib.Path,required=True);p.add_argument('--out',type=pathlib.Path,required=True);a=p.parse_args();build(a.old_setup,a.complete,a.out)
if __name__=='__main__':main()
