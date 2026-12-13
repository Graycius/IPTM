#!/bin/bash
# MailGuard 1.1.0 + local IPTM RC50 (6.99.50) application catalog hotfix
set -euo pipefail
umask 077
[[ $EUID -eq 0 ]] || { echo 'Eseguire da root.' >&2; exit 1; }
mode=install
if [[ $# -gt 0 ]]; then mode=$1; fi
[[ $# -le 1 ]] || exit 2
case "$mode" in install|--catalog-only|--check|--rollback-catalog) ;; *) exit 2;; esac
for cmd in python3 php; do command -v "$cmd" >/dev/null || { echo "Comando mancante: $cmd" >&2; exit 1; }; done
work=$(mktemp -d)
trap 'rm -rf -- "$work"' EXIT
cat > "$work/catalog.py" <<'PY'
import ctypes, fcntl, hashlib, json, os, re, shutil, stat, subprocess, sys, tempfile, time
from pathlib import Path
BASE=Path('/usr/local/lib/iptables-manager/web/releases')
MODULE='modules/15_apps_services.php'
MANIFEST='native-manifest.json'
LOADER=Path(os.environ.get('IPTM_LOADER','/var/www/iptm/iptables-manager.php'))
LOCK=Path('/run/iptm-software-update.lock')
ANCHOR="        // --- DB / app ---\n"
OLD="['mysql','redis','wg_easy','webmin','cockpit','portainer']"
NEW="['mysql','redis','wg_easy','webmin','cockpit','portainer','mailguard']"
ENTRY="""        // --- Sicurezza / posta ---
        'mailguard' => $e('IPTM MailGuard (Antispam)', 'Sicurezza', 'tcp:8443',
            ['/usr/local/sbin/mailguardctl', '/usr/local/bin/mailguardctl'],
            ['iptm-mailguard-web.service', 'iptm-mailguard.service'], [], 'lan',
            'Pannello HTTPS. Solo reti autorizzate; per WireGuard usare le regole VPN dedicate. Nessuna apertura automatica.'),
"""
def require(ok, message):
    if not ok: raise RuntimeError(message)
def secure(path, directory=False):
    st=path.lstat()
    require(st.st_uid==0 and not st.st_mode & 0o022 and
        (stat.S_ISDIR(st.st_mode) if directory else stat.S_ISREG(st.st_mode) and st.st_nlink==1),
        'Percorso non protetto: '+str(path))
    return st
def ancestors(path):
    require(path.is_absolute() and '..' not in path.parts,'Percorso non assoluto o non sicuro')
    for p in reversed(path.parents): secure(p,True)
def unique(pairs):
    out={}
    for k,v in pairs:
        require(k not in out,'Chiave JSON duplicata')
        out[k]=v
    return out
def load(path):
    secure(path)
    require(path.stat().st_size<=4*1024*1024,'JSON troppo grande')
    return json.loads(path.read_text(encoding='utf-8'),object_pairs_hook=unique)
def digest(path):
    return hashlib.sha256(path.read_bytes()).hexdigest()
def release(root,version):
    secure(root,True)
    meta=load(root/MANIFEST)
    require(isinstance(meta,dict) and set(meta)=={'version','sha256'} and meta['version']==version and isinstance(meta['sha256'],dict),'Manifest native non compatibile')
    hashes=meta['sha256']
    actual=set()
    for path in root.rglob('*'):
        if path.is_dir() and not path.is_symlink(): secure(path,True); continue
        secure(path)
        key=path.relative_to(root).as_posix()
        if key==MANIFEST: continue
        actual.add(key)
        require(key in hashes and hashes[key]==digest(path),'Release non integra: '+key)
    require(actual==set(hashes) and MODULE in actual,'Manifest incompleto')
    return meta
def active():
    ancestors(LOADER); secure(LOADER)
    require(LOADER.name=='iptables-manager.php' and LOADER.stat().st_size<=2*1024*1024,'Loader non riconosciuto')
    pat=r"""define\s*\(\s*['"]IPTM_RELEASE_DIR['"]\s*,\s*['"](/usr/local/lib/iptables-manager/web/releases/([0-9]+\.[0-9]+\.[0-9]+))['"]\s*\)"""
    matches=re.findall(pat,LOADER.read_text(encoding='utf-8'))
    require(len(matches)==1,'Release attiva non identificata dal loader')
    path,version=matches[0]
    require(version=='6.99.50','Richiesta IPTM RC50 (6.99.50); rilevata '+version+'. Nessuna modifica.')
    root=Path(path); ancestors(root)
    return root,version
def patch(text):
    if "'mailguard' =>" in text:
        require(text.count(ENTRY)==1 and text.count(NEW)==1,'Profilo MailGuard esistente differente: non sovrascrivo')
        return text
    require(text.count(ANCHOR)==1 and text.count(OLD)==1 and 'function app_catalog(' in text and 'function apps_rules(' in text,'Catalogo IPTM non compatibile: nessuna modifica')
    return text.replace(ANCHOR,ENTRY+ANCHOR,1).replace(OLD,NEW,1)
def lint_test(file):
    subprocess.run(['php','-l',str(file)],check=True,timeout=30)
    code=r"""
function iptm_trusted_lan_nets(string $s):string{return $s;}
function iptm_management_nets(array $s):array{return explode(',', $s['mgmt_nets']);}
function ok($b,$m){if(!$b){fwrite(STDERR,$m.PHP_EOL);exit(1);}}
require $argv[1];
$a=app_catalog()['mailguard']??[];
ok(($a['ports']??'')==='tcp:8443' && ($a['scope']??'')==='lan','catalogo');
ok(in_array('iptm-mailguard-web.service',$a['units'],true),'rilevamento');
ok(apps_rules([])===[],'apertura implicita');
ok(apps_rules(['apps'=>['mailguard'],'lan_nets'=>''])===[],'LAN assente');
$r=apps_rules(['apps'=>['mailguard'],'lan_nets'=>'192.168.10.0/24']);
ok(count($r)===1 && str_contains($r[0],'-s 192.168.10.0/24 ') && str_contains($r[0],'-p tcp --dport 8443 ') && str_contains($r[0],'--ctstate NEW -j ACCEPT') && str_contains($r[0],'IPTM-app:mailguard'),'regola LAN');
$r=apps_rules(['apps'=>['mailguard'],'lan_nets'=>'192.168.10.0/24','mgmt_nets'=>'192.168.10.5/32']);
ok(count($r)===1 && str_contains($r[0],'-s 192.168.10.5/32 '),'scope amministrativo');
echo "Test catalogo e generazione regole: OK\n";
"""
    subprocess.run(['php','-d','display_errors=stderr','-r',code,'--',str(file)],check=True,timeout=30)
def no_pending():
    for path in (
        '/var/lib/iptm-update-recovery/pending.json',
        '/var/lib/iptables-manager/pending.json',
        '/var/lib/iptables-manager/backups/dns-guard/pending.json',
        '/var/lib/iptm/ipv6-control/pending.json'):
        p=Path(path)
        require(not p.exists() and not p.is_symlink(),'Transazione pendente: '+path)
def exchange(a,b):
    fn=getattr(ctypes.CDLL(None,use_errno=True),'renameat2',None)
    require(fn is not None,'Scambio atomico non disponibile')
    fn.argtypes=[ctypes.c_int,ctypes.c_char_p,ctypes.c_int,ctypes.c_char_p,ctypes.c_uint]
    fn.restype=ctypes.c_int
    if fn(-100,os.fsencode(a),-100,os.fsencode(b),2)!=0:
        n=ctypes.get_errno(); raise OSError(n,os.strerror(n))
    fd=os.open(a.parent,os.O_RDONLY|os.O_DIRECTORY)
    try: os.fsync(fd)
    finally: os.close(fd)
def flush_tree(root):
    for p in root.rglob('*'):
        if p.is_file():
            fd=os.open(p,os.O_RDONLY|os.O_NOFOLLOW)
            try: os.fsync(fd)
            finally: os.close(fd)
    dirs=[p for p in root.rglob('*') if p.is_dir()]
    for p in sorted(dirs,key=lambda p:len(p.parts),reverse=True)+[root]:
        fd=os.open(p,os.O_RDONLY|os.O_DIRECTORY)
        try: os.fsync(fd)
        finally: os.close(fd)
def main(mode):
    no_pending()
    root,version=active()
    meta=release(root,version)
    original=(root/MODULE).read_text(encoding='utf-8')
    changed=patch(original)
    print('Release IPTM attiva: '+version,flush=True)
    if mode=='--rollback-catalog':
        require(changed==original,'Il catalogo attivo non contiene questo hotfix')
        candidates=[]
        for backup in BASE.glob('.mailguard-before-'+version+'-*'):
            try:
                old=release(backup,version)
                if old['sha256'].keys()!=meta['sha256'].keys(): continue
                diff={k for k in old['sha256'] if old['sha256'][k]!=meta['sha256'][k]}
                if diff=={MODULE} and patch((backup/MODULE).read_text(encoding='utf-8'))==original:
                    candidates.append(backup)
            except (OSError,ValueError,RuntimeError): continue
        require(len(candidates)==1,'Backup univoco e compatibile non trovato')
        no_pending(); exchange(root,candidates[0])
        print('Catalogo originale ripristinato. Non sono state modificate le regole firewall attive.')
        return
    if changed==original:
        lint_test(root/MODULE)
        print('MailGuard gia presente nel catalogo.')
        return
    if mode=='--check':
        with tempfile.TemporaryDirectory() as td:
            p=Path(td)/'catalog.php'; p.write_text(changed,encoding='utf-8'); lint_test(p)
        print('Preflight compatibilita: OK. Nessuna modifica.')
        return
    candidate=BASE/('.mailguard-before-'+version+'-'+str(time.time_ns()))
    swapped=False
    try:
        shutil.copytree(root,candidate,symlinks=False)
        release(candidate,version)
        (candidate/MODULE).write_text(changed,encoding='utf-8')
        meta['sha256'][MODULE]=digest(candidate/MODULE)
        (candidate/MANIFEST).write_text(json.dumps(meta,sort_keys=True),encoding='utf-8')
        release(candidate,version); lint_test(candidate/MODULE); flush_tree(candidate)
        no_pending()
        require(active()==(root,version),'Loader modificato durante la preparazione')
        release(root,version)
        require((root/MODULE).read_text(encoding='utf-8')==original,'Catalogo modificato nel frattempo')
        exchange(root,candidate); swapped=True
        try: release(root,version); lint_test(root/MODULE)
        except Exception:
            exchange(root,candidate); swapped=False; raise
        print('Catalogo aggiornato. Backup originale: '+str(candidate))
    finally:
        if not swapped and candidate.exists():
            # If exchange failed after the rename, preserve both trees rather than remove evidence.
            if (candidate/MODULE).is_file() and (candidate/MODULE).read_text(encoding='utf-8')==original:
                print('Backup conservato per sicurezza: '+str(candidate),file=sys.stderr)
            else: shutil.rmtree(candidate)
try:
    ancestors(LOCK)
    fd=os.open(LOCK,os.O_CREAT|os.O_RDWR|os.O_NOFOLLOW|os.O_CLOEXEC,0o600)
    st=os.fstat(fd)
    require(st.st_uid==0 and stat.S_ISREG(st.st_mode) and st.st_nlink==1 and not st.st_mode&0o022,'Lock software non protetto')
    fcntl.flock(fd,fcntl.LOCK_EX|fcntl.LOCK_NB)
    main(sys.argv[1])
except Exception as e:
    print('ERRORE catalogo IPTM: '+str(e),file=sys.stderr)
    sys.exit(1)
PY
if [[ "$mode" == --rollback-catalog ]]; then
  python3 "$work/catalog.py" "$mode"; exit
fi
python3 "$work/catalog.py" --check
if [[ "$mode" == --check ]]; then exit; fi
if [[ "$mode" == install ]]; then
  command -v curl >/dev/null
  curl --proto '=https' --tlsv1.2 -fsSL --retry 3 'https://raw.githubusercontent.com/Graycius/IPTM/efd2fecd1cf1b43484f52184c3be40d7af19a7e8/mailguard/IPTM_MailGuard_1.1.0.run' -o "$work/mailguard.run"
  printf '%s  %s\n' '030bc333f63a837c78e168b2debeb151cf07bfbac9c51046016f5955e26640c4' "$work/mailguard.run" | sha256sum -c -
  bash "$work/mailguard.run" --verify
  MAILGUARD_HTTPS_PORT=8443 bash "$work/mailguard.run"
fi
python3 "$work/catalog.py" apply
printf '\nIPTM: Porte software -> IPTM MailGuard (Antispam) -> Salva selezione -> Applica firewall.\n'
printf 'Nessuna apertura automatica WAN, nessuna modifica delle regole in esecuzione.\n'
