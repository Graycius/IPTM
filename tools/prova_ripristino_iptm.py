#!/usr/bin/python3 -IB
"""Collaudo locale di una copia di iptm-update-rescue.py su otto file inventati.

Usa una radice privata in /run. Non apre contenuti del gateway eccetto i due
programmi Python di IPTM. Non invoca il programma di recupero sul sistema in uso.
"""
import ast
import json
import os
from pathlib import Path
import stat
import subprocess
import sys
import tempfile

ROOT = Path('/usr/local/lib/iptables-manager')
RESCUE = ROOT/'iptm-update-rescue.py'
STATE = Path('/var/lib/iptm-update-recovery')
PHP = ('/var/www/iptables-manager.php', '/var/www/iptm/iptables-manager.php')
ENV = {'PATH':'/usr/bin:/bin', 'LC_ALL':'C'}
ACTIONS = ('stage', 'recover', 'stage2', 'commit')


def check(ok):
    if not ok:
        raise ValueError()


def source(path):
    for p in reversed(path.parents):
        m = p.lstat()
        check(stat.S_ISDIR(m.st_mode) and not m.st_uid and not m.st_mode & 0o022)
    fd = os.open(path, os.O_RDONLY | os.O_NONBLOCK | os.O_NOFOLLOW)
    with os.fdopen(fd, 'rb') as f:
        m = os.fstat(fd)
        check(stat.S_ISREG(m.st_mode) and m.st_nlink==1 and not m.st_uid and
              not m.st_mode & 0o022 and 0 < m.st_size <= 1024**2)
        raw = f.read(m.st_size+1)
        check(len(raw)==m.st_size and os.fstat(fd).st_ctime_ns==m.st_ctime_ns==path.lstat().st_ctime_ns)
        return raw


def functions(code):
    result = {}
    tree = ast.parse(code.decode('utf-8-sig'))
    for node in tree.body:
        if isinstance(node, ast.FunctionDef):
            name = node.name
        elif isinstance(node,ast.Assign) and len(node.targets)==1 and isinstance(node.targets[0],ast.Name):
            name = node.targets[0].id
        else:
            continue
        if name in {'_update_paths','_update_txn','_sync_dir','update_recovery_cli','UPDATE_COMPONENTS'}:
            check(name not in result)
            result[name] = ast.dump(node)
    return result


# The test itself is passed on stdin. The interpreter checks the isolated root
# and process restrictions before creating even a dummy file or launching a copy.
TEST = r"""
import os,sys,stat,subprocess,ctypes,json
from pathlib import Path
libc=ctypes.CDLL(None)
def isolate():
    s=os.stat('/')
    if (str(s.st_dev),str(s.st_ino))!=tuple(sys.argv[1:3]) or os.geteuid()!=0:
        return False
    if libc.prctl(39,0,0,0,0)!=1 or libc.prctl(23,21,0,0,0)!=0:
        return False
    if any(not os.statvfs(p).f_flag & os.ST_RDONLY for p in ('/usr/bin','/usr/lib','/usr/lib64')):
        return False
    return Path('/isolato').read_text()==sys.argv[3] and not Path('/etc/iptables-manager.web.json').exists()
if not isolate(): sys.exit(30)
print('isolato',flush=True)
os.umask(0o077)
root=Path('/usr/local/lib/iptables-manager')
state=Path('/var/lib/iptm-update-recovery')
journal=state/'pending.json'
web=Path(sys.argv[4])
files=[web,Path('/usr/local/sbin/iptm-helper')]+[root/('iptm-'+n+'.py') for n in
       ('maintenance','traffic-av','security','iot-warden','dns-bundle','crowdsec-audit')]
def data(i,k):
    return ('# file di collaudo IPTM %d %d\n'%(i,k)).encode()
def mode(i):
    return 0o755 if i==1 else 0o644
def write(k):
    for i,p in enumerate(files):
        if k==0:
            with p.open('xb') as f: f.write(data(i,k))
            p.chmod(mode(i))
        else:
            if not p.is_file() or p.is_symlink():sys.exit(31)
            p.write_bytes(data(i,k))
def verify(k):
    if os.path.lexists(journal):sys.exit(32)
    for i,p in enumerate(files):
        m=p.lstat()
        if not stat.S_ISREG(m.st_mode) or m.st_uid!=0 or stat.S_IMODE(m.st_mode)!=mode(i) or p.read_bytes()!=data(i,k):
            sys.exit(33)
def run(action):
    print(action,flush=True)
    name='stage' if action=='stage2' else action
    cmd=['/usr/bin/python3','-I','-B','-S',str(root/'iptm-update-rescue.py'),
         'update-recovery',name,'--state',str(state)]
    if name=='stage':cmd+=['--web',str(web)]
    with open('/tmp/log-'+action,'xb') as sink:
        res=subprocess.run(cmd,stdout=sink,stderr=sink,timeout=8)
    if res.returncode:sys.exit(34)
    if name=='stage':
        if not journal.is_file() or journal.is_symlink() or journal.stat().st_size>1048576:sys.exit(35)
        doc=json.loads(journal.read_bytes())
        if doc.get('format')=='iptm.update.v1' and doc.get('phase')=='pending':
            paths=[row['target'] for row in doc['files']]
        elif doc.get('web')==str(web) and isinstance(doc.get('files'),dict):
            paths=list(doc['files'])
        else:sys.exit(36)
        if sorted(paths)!=sorted(map(str,files)):sys.exit(37)
write(0)
verify(0)
run('stage')
write(1)
run('recover')
verify(0)
print('ripristinati',flush=True)
run('stage2')
write(2)
run('commit')
verify(2)
print('confermati',flush=True)
"""


def prepare(tmp,raw,web):
    root=Path(tmp)
    for folder in ('usr/lib','usr/lib64','usr/bin','usr/local/sbin','usr/local/lib/iptables-manager',
                   'var/lib/iptm-update-recovery','var/www','tmp','dev',str(Path(web).parent).lstrip('/')):
        (root/folder).mkdir(parents=True,exist_ok=True)
    for name in ('lib','lib64','bin'):
        (root/name).symlink_to('usr/'+name)
    nonce=os.urandom(16).hex()
    (root/'isolato').write_text(nonce)
    (root/str(RESCUE).lstrip('/')).write_bytes(raw)
    s=root.stat()
    return ['/usr/bin/python3','-I','-B','-S','-',str(s.st_dev),str(s.st_ino),nonce,web]


def execute(tmp,args):
    props=('RootDirectory='+str(tmp),'BindReadOnlyPaths=/usr/bin /usr/lib /usr/lib64',
           'NoNewPrivileges=yes','CapabilityBoundingSet=','PrivateNetwork=yes',
           'SystemCallArchitectures=native','SystemCallFilter=~socket socketpair',
           'SystemCallErrorNumber=EPERM','UMask=0077','TasksMax=6','MemoryMax=96M',
           'MemorySwapMax=0','LimitCORE=0','LimitFSIZE=4M','TimeoutStartSec=10',
           'RuntimeMaxSec=40','TimeoutStopSec=3','Nice=15')
    cmd=['/usr/bin/systemd-run','--quiet','--pipe','--wait','--collect','--service-type=exec',
         '--expand-environment=no',*['--property='+p for p in props],*args]
    return subprocess.run(cmd,input=TEST.encode(),env=ENV,capture_output=True,timeout=60)


def interpret(res):
    phases=res.stdout.splitlines()
    out={'radice_separata':phases[:1]==[b'isolato'],'ripristino_8_file':b'ripristinati' in phases,
         'conferma_8_file':False}
    expected=[b'isolato',b'stage',b'recover',b'ripristinati',b'stage2',b'commit',b'confermati']
    if not res.returncode and phases==expected:
        out.update(conferma_8_file=True, esito='ripristino e conferma riusciti su dati fittizi')
    else:
        stage=next((x for x in reversed(ACTIONS) if x.encode() in phases),'isolamento')
        out.update(esito='prova incompleta',fase=stage,codice=res.returncode)
        if not out['radice_separata']:
            for key in ('RootDirectory','BindReadOnlyPaths','CapabilityBoundingSet','SystemCallFilter',
                        'MemoryMax','LimitFSIZE','namespace','mount','CHROOT','EXEC'):
                if key.encode() in res.stderr:
                    out['indicatore']=key
                    break
    return out


def main():
    report={'scopo':'Prova del recupero su file fittizi. Nessun aggiornamento.'}
    try:
        check(os.geteuid()==0 and len(sys.argv)==1)
        (web,)=[p for p in PHP if os.path.lexists(p)]
        report['loader']=web
        check(not os.path.lexists(STATE/'pending.json'))
        raw=source(RESCUE)
        try:
            a=functions(raw)
            report['logica_dinamica_come_manutenzione']=len(a)==5 and a==functions(source(ROOT/'iptm-maintenance.py'))
        except (OSError,ValueError,SyntaxError,RecursionError):
            report['logica_dinamica_come_manutenzione']='non verificata'
        os.umask(0o077)
        with tempfile.TemporaryDirectory(dir='/run',prefix='iptm-prova-') as tmp:
            args=prepare(tmp,raw,web)
            report.update(interpret(execute(tmp,args)))
        report['nessuna_transazione_rilevata_alla_fine']=not os.path.lexists(STATE/'pending.json')
    except (OSError,ValueError,subprocess.SubprocessError) as exc:
        report.update(esito='prova non conclusa',tipo=type(exc).__name__)
    print(json.dumps(report,indent=2,ensure_ascii=False))


if __name__=='__main__':
    main()
