#!/bin/sh
set -eu
umask 077
export PATH=/usr/sbin:/usr/bin:/sbin:/bin
[ "$(id -u)" -eq 0 ] || { echo 'Eseguire da shell root.' >&2; exit 1; }
for c in curl sha256sum mktemp python3; do command -v "$c" >/dev/null || { echo "Comando mancante: $c" >&2; exit 1; }; done
D=$(mktemp -d)
trap 'rm -rf -- "$D"' EXIT
trap 'exit 130' INT
trap 'exit 143' TERM
cd "$D"
curl --proto '=https' --tlsv1.2 -fsSL --retry 3 --connect-timeout 15 --max-time 120 'https://raw.githubusercontent.com/Graycius/IPTM/028cab45f4380e2fe876b8146f0996c5e29c0d8d/eeepc-bios/runtime-1.1.0.bundle.b64' -o bundle.b64
printf '%s  %s\n' '94d8b3da8cd0e2eae455b621555edf3d5372cedd58afc80b35b9a9f921c26e9a' bundle.b64 | sha256sum -c -
/usr/bin/python3 - <<'PY'
import base64, hashlib, json, lzma
from pathlib import Path
expected={'eeepc-runtime.py':'0a0126a46f6a7a01193a6b417c075a9c9ef0175725eb63b8e24393be26f8073d','test_runtime.py':'3d545beb3f601a77e09ae3d297c6ed473c8aac74938496d5a4c6fee16cec3b57'}
raw=base64.b64decode(Path('bundle.b64').read_bytes().strip(),validate=True)
obj=json.loads(lzma.decompress(raw,memlimit=128*1024*1024))
if not isinstance(obj,dict) or set(obj)!=set(expected):raise SystemExit('Manifest non valido')
for name,h in expected.items():
    b=obj[name].encode('utf-8')
    if hashlib.sha256(b).hexdigest()!=h:raise SystemExit('Hash non valido: '+name)
    with Path(name).open('xb') as f:f.write(b)
print('Sorgenti verificati')
PY
/usr/bin/python3 test_runtime.py
/usr/bin/python3 eeepc-runtime.py install
