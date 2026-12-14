#!/usr/bin/python3
import base64, gzip, hashlib, io, tarfile, textwrap, zipfile
from pathlib import Path
p=Path(__file__).resolve().parent; out=Path(__import__('sys').argv[1]) if len(__import__('sys').argv)>1 else p/'dist'; z=out/'IPTM_MailGuard_Rspamd_3.0.7_UPDATE_DA_2.8.4.zip'
files={name:(p/name).read_bytes() for name in ['upgrade307.py','config_base.py','scheduled_backup.py','watchdog.py','update_worker.py','iptm-mailguard-watchdog.service','iptm-mailguard-watchdog.timer','zz-mailguard-backup-v292.conf']}; files['update.zip']=z.read_bytes()
stream=io.BytesIO()
with tarfile.open(fileobj=stream,mode='w') as t:
    for name,data in sorted(files.items()):
        info=tarfile.TarInfo(name); info.size=len(data);info.mode=0o600;info.mtime=0;t.addfile(info,io.BytesIO(data))
payload=gzip.compress(stream.getvalue(),compresslevel=9,mtime=0);h=hashlib.sha256(payload).hexdigest()
header='''#!/bin/bash
set -euo pipefail
umask 077
if [[ ${1:-} != --verify-only && $EUID -ne 0 ]]; then echo 'Eseguire da root.' >&2; exit 1; fi
work=$(mktemp -d); trap 'rm -rf -- "$work"' EXIT
line=$(awk '$0=="__PAYLOAD__"{print NR+1;exit}' "$0")
[[ -n $line ]]
tail -n +"$line" "$0" | base64 -d > "$work/payload.tar.gz"
'''+f"printf '%s  %s\\n' '{h}' \"$work/payload.tar.gz\" | sha256sum -c -\n"+'''tar --no-same-owner -xzf "$work/payload.tar.gz" -C "$work"
if [[ ${1:-} == --verify-only ]]; then
 /usr/bin/python3 -I -B - "$work" <<'PYVERIFY'
import pathlib,sys,ast,zipfile,hashlib,json
p=pathlib.Path(sys.argv[1])
for src in p.glob('*.py'): ast.parse(src.read_text())
with zipfile.ZipFile(p/'update.zip') as z:
 assert z.testzip() is None
 m=json.loads(z.read('manifest.json'));code=z.read('mailguard.py');assert m['version']=='3.0.7' and hashlib.sha256(code).hexdigest()==m['sha256']['mailguard.py'];ast.parse(code)
print('Payload, sintassi e ZIP verificati. Nessuna modifica al sistema.')
PYVERIFY
 exit 0
fi
/usr/bin/python3 -I -B "$work/upgrade307.py" "$@"
exit 0
__PAYLOAD__
'''
run=out/'MailGuard_Rspamd_3.0.7_UPDATE_SSH.run';run.write_text(header+'\n'.join(textwrap.wrap(base64.b64encode(payload).decode(),76))+'\n');run.chmod(0o755)
print(run,run.stat().st_size,hashlib.sha256(run.read_bytes()).hexdigest())
with zipfile.ZipFile(out/'MailGuard_Rspamd_3.0.7_SORGENTI.zip','w',zipfile.ZIP_DEFLATED,compresslevel=9) as zz:
    for f in sorted(p.rglob('*')):
        if f.is_file() and not (out.is_relative_to(p) and f.is_relative_to(out)) and '__pycache__' not in f.parts and f.name!='AUDIT.txt' and f.name!='TEST_RESULTS.txt' and f.name!='patch293.py': zz.write(f,str(f.relative_to(p)))
    zz.write(p/'AUDIT.txt','AUDIT.txt')
    zz.writestr('TEST_RESULTS.txt','\n'.join(f.read_text() for f in (Path('/tmp/mg307-all.log'),Path('/tmp/mg307-ui.log')) if f.exists()))
