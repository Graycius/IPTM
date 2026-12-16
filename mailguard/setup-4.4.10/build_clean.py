#!/usr/bin/env python3
"""Assemble clean setup using immutable 4.4.10 release payload; no mutations."""
import argparse,hashlib,json,pathlib,re,stat,zipfile
ROOT=pathlib.Path(__file__).resolve().parents[2]
HERE=pathlib.Path(__file__).resolve().parent
NAME='MailGuard_Rspamd_4.4.10_SETUP_COMPLETO.zip'
def sha(b):return hashlib.sha256(b).hexdigest()
def main():
    p=argparse.ArgumentParser();p.add_argument('--out',type=pathlib.Path,required=True);a=p.parse_args();a.out.mkdir(parents=True,exist_ok=True)
    src=ROOT/'mailguard/4.4.10';old=ROOT/'mailguard/source'
    package='MailGuard_Rspamd_4.4.10_UPDATE_SSH.zip'
    entries={n:(HERE/n).read_bytes() for n in ('setup_clean.py','INSTALLA.sh','README.md')}
    for n in (package,'backup_admin.py','full_update.py','update_worker.py'):entries[n]=(src/n).read_bytes()
    entries['install_401.py']=(ROOT/'mailguard/4.0.1/install_401.py').read_bytes()
    for n in ('update_format.py','scheduled_backup.py'):entries[n]=(old/n).read_bytes()
    # Extract the already-reviewed IMAP Lua policy and readiness probe
    # as literals; never run the historical migration/repair code.
    import ast
    tree=ast.parse((old/'config_base.py').read_text())
    for name,out in (('LUA','imap-policy.lua'),('PROBE','rspamd-probe.py')):
        values=[ast.literal_eval(n.value) for n in tree.body if isinstance(n,ast.Assign) and any(isinstance(t,ast.Name) and t.id==name for t in n.targets)]
        assert len(values)==1
        entries[out]=values[0].encode() if isinstance(values[0],str) else values[0]
    assert sha(entries[package])=='4bb8698cc2a537d08dd212b140f757821623bb3127ebf6ba111991a5e28c8ec2'
    for n,b in entries.items():
        if n.endswith('.py'):compile(b,n,'exec')
    entries['SETUP_SHA256.json']=(json.dumps({n:sha(b) for n,b in sorted(entries.items())},indent=2)+'\n').encode()
    dest=a.out/NAME
    with zipfile.ZipFile(dest,'x',compression=zipfile.ZIP_DEFLATED,compresslevel=6) as z:
        for n,b in sorted(entries.items()):
            i=zipfile.ZipInfo(n,(2026,12,16,0,0,0));i.create_system=3;i.external_attr=(stat.S_IFREG|0o644)<<16;i.compress_type=zipfile.ZIP_DEFLATED;z.writestr(i,b,compresslevel=6)
    with zipfile.ZipFile(dest) as z:assert z.testzip() is None and set(z.namelist())==set(entries)
    (a.out/(NAME+'.sha256')).write_text(sha(dest.read_bytes())+'  '+NAME+'\n')
    print(dest)
if __name__=='__main__':main()
