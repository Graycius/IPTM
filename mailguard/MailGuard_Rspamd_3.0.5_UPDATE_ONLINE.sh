#!/bin/bash
# MailGuard 3.0.5 online updater: reconstructs verified source from pinned 3.0.4.
set -euo pipefail
umask 077
if [[ ${1:-} != --verify-only && $EUID -ne 0 ]]; then echo 'Eseguire da root.' >&2; exit 1; fi
work=$(mktemp -d); trap 'rm -rf -- "$work"' EXIT
curl -fsSL --retry 3 'https://raw.githubusercontent.com/Graycius/IPTM/85a84ea53d981eac6659f36536e2670d8d2002b9/mailguard/MailGuard_Rspamd_3.0.4_UPDATE_SSH.run' -o "$work/base.run"
printf '%s  %s\n' '243ebe0dfe995853264c7c8e76afc31402b3655a41886325dd6fd4aac70e6574' "$work/base.run" | sha256sum -c -
/usr/bin/python3 -I -B - "$work" <<'PYBUILD'
import ast,base64,hashlib,io,json,pathlib,sys,tarfile,zipfile,zlib
p=pathlib.Path(sys.argv[1]); sha=lambda b:hashlib.sha256(b).hexdigest()
raw=(p/'base.run').read_bytes().split(b'\n__PAYLOAD__\n',1)[1]
with tarfile.open(fileobj=io.BytesIO(base64.b64decode(raw)),mode='r:gz') as t:
    names={'upgrade304.py','config_base.py','scheduled_backup.py','watchdog.py','update_worker.py','iptm-mailguard-watchdog.service','iptm-mailguard-watchdog.timer','zz-mailguard-backup-v292.conf','update.zip'}
    members=t.getmembers()
    if len(members)!=len(names) or {m.name for m in members}!=names or any(not m.isfile() for m in members):raise SystemExit('Payload base inatteso')
    for m in members:(p/m.name).write_bytes(t.extractfile(m).read())
with zipfile.ZipFile(p/'update.zip') as z:old_code=z.read('mailguard.py')
patches=json.loads(zlib.decompress(base64.b64decode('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')))
for src,(dst,before,after,ops) in patches.items():
    data=old_code if src=='mailguard.py' else (p/src).read_bytes()
    if sha(data)!=before:raise SystemExit('Hash base non valido: '+src)
    for pos,n,insert in reversed(ops):data=data[:pos]+base64.b64decode(insert)+data[pos+n:]
    if sha(data)!=after:raise SystemExit('Hash 3.0.5 non valido: '+dst)
    ast.parse(data)
    (p/dst).write_bytes(data)
code=(p/'mailguard.py').read_bytes()
manifest={'format':'mailguard-native','schema':2,'version':'3.0.5','sha256':{'mailguard.py':sha(code)}}
with zipfile.ZipFile(p/'update.zip','w',zipfile.ZIP_DEFLATED,compresslevel=9) as z:
    for name,data in [('manifest.json',json.dumps(manifest,separators=(',',':'),sort_keys=True).encode()),('mailguard.py',code)]:
        i=zipfile.ZipInfo(name,date_time=(2026,12,14,0,0,0));i.create_system=3;i.external_attr=0o100644<<16;i.compress_type=zipfile.ZIP_DEFLATED;z.writestr(i,data,compresslevel=9)
with zipfile.ZipFile(p/'update.zip') as z:
    if z.testzip() is not None or z.read('mailguard.py')!=code:raise SystemExit('ZIP non valido')
print('Sorgenti e ZIP MailGuard 3.0.5 ricostruiti e verificati.')
PYBUILD
if [[ ${1:-} == --verify-only ]]; then exit 0; fi
/usr/bin/python3 -I -B "$work/upgrade305.py" "$@"
