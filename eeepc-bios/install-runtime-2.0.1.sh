#!/bin/bash
set -euo pipefail
umask 077
export PATH=/usr/sbin:/usr/bin:/sbin:/bin
case "${1:-install}" in install|--check) ;; *) exit 2;; esac
if [[ ${1:-install} == install ]]; then [[ $(id -u) == 0 ]] || { echo 'Eseguire da root' >&2; exit 1; }; fi
D=$(mktemp -d)
trap 'rm -rf -- "$D"' EXIT
trap 'exit 130' INT
trap 'exit 143' TERM
if [[ ${1:-install} == --check && $# == 2 ]]; then cp -- "$2" "$D/base.run"; else
 curl --proto '=https' --tlsv1.2 -fsSL --retry 3 --connect-timeout 20 --max-time 180 'https://raw.githubusercontent.com/Graycius/IPTM/e7c582d59e057c8378d84da898a220a1fe21d7e4/eeepc-bios/EEEPC_1001PX_Runtime_Control_2.0.0.run' -o "$D/base.run"
fi
cd "$D"
printf '%s  %s\n' a5c981beac75924e7019f5d92f1a76ff39ad2348d8165e887d8d30f42c8053ba base.run | sha256sum -c -
/usr/bin/python3 - <<'PY'
import base64, hashlib, json, lzma
from pathlib import Path
raw=base64.b64decode(b''.join(Path('base.run').read_bytes().split(b'\n__PAYLOAD__\n',1)[1].split()),validate=True)
assert hashlib.sha256(raw).hexdigest()=='b08f815a52b9f8580a46d59408ce7ee7efd74ba4ee0d0c6bc4467a0d7e54bf16'
obj=json.loads(lzma.decompress(raw,memlimit=128*1024*1024))
expected={'eeepc-runtime.py':'7de849230987d3b7bee49abbac836989f44108ef7cffcb4bbc39ec7602152c88','test_runtime.py':'3d545beb3f601a77e09ae3d297c6ed473c8aac74938496d5a4c6fee16cec3b57','test_v2.py':'5eb9d9e94bf7ce3bc000fc2df41d8318bdeb8fc160e599fd32cb0cc6df5147e0'}
assert set(obj)==set(expected)
for n,h in expected.items():
 assert hashlib.sha256(obj[n].encode()).hexdigest()==h,n

def replace(s,old,new):
 if s.count(old)!=1: raise RuntimeError('Contesto patch non univoco')
 return s.replace(old,new,1)
s=obj['eeepc-runtime.py']
s=replace(s,"VERSION='2.0.0'","VERSION='2.0.1'")
s=replace(s,"}[p]),'Versione o unita non riconosciuta:","}[p], {INST:'7de849230987d3b7bee49abbac836989f44108ef7cffcb4bbc39ec7602152c88',UNIT:'5d89b1eadab09cc9c449ff0cf2242d89d3550f6c24dee46a6f2c73476d548599'}[p]),'Versione o unita non riconosciuta:")
obj['eeepc-runtime.py']=s
s=obj['test_runtime.py']
old="""  with patch.object(m,'guard',return_value=self.ident),patch.object(m,'transaction') as t:
   with self.assertRaises(m.Stop):m.operate(type('A',(),{'cmd':'apply'})())
   t.assert_not_called()
"""
new="""  with patch.object(m,'guard',return_value=self.ident),patch.object(m,'transaction') as t,patch.object(m,'confirm') as c:
   with self.assertRaises(m.Stop):m.operate(type('A',(),{'cmd':'boot-apply'})())
   t.assert_not_called();c.assert_not_called()
 def test_paused_manual_apply(self):
  m.atomic(self.p/'paused',b'pause')
  d={'version':1,'identity':self.ident,'settings':{'camera':{'original':'0','desired':'1'}}};m.save(self.p/'profile.json',d)
  with patch.object(m,'guard',return_value=self.ident),patch.object(m,'transaction') as t,patch.object(m,'confirm') as c:
   m.operate(type('A',(),{'cmd':'apply'})());c.assert_called_once();t.assert_called_once_with({'camera':'1'},trial=m.trial_confirm)
  self.assertTrue((self.p/'paused').exists())
 def test_paused_manual_reject(self):
  m.atomic(self.p/'paused',b'pause')
  with patch.object(m,'guard',return_value=self.ident),patch.object(m,'transaction') as t,patch.object(m,'confirm',side_effect=m.Stop('Annullato')):
   with self.assertRaises(m.Stop):m.operate(type('A',(),{'cmd':'apply'})())
   t.assert_not_called()
 def test_boot_unpaused(self):
  with patch.object(m,'guard',return_value=self.ident),patch.object(m,'transaction') as t,patch.object(m,'confirm') as c:
   m.operate(type('A',(),{'cmd':'boot-apply'})());t.assert_called_once_with({});c.assert_not_called()
"""
obj['test_runtime.py']=replace(s,old,new)
for n,s in obj.items():
 with Path(n).open('x',encoding='utf-8',newline='\n') as f:f.write(s)
print('Hotfix 2.0.1: sorgenti originali verificati, patch applicata')
PY
/usr/bin/python3 test_runtime.py </dev/null
/usr/bin/python3 test_v2.py </dev/null
if [[ ${1:-install} == --check ]]; then echo 'CHECK OK - nessuna installazione'; exit 0; fi
/usr/bin/python3 eeepc-runtime.py install
