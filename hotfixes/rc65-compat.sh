#!/bin/bash
set -Eeuo pipefail
export LC_ALL=C
umask 077
die(){ printf 'ERRORE: %s\n' "$*" >&2; exit 1; }
[[ $EUID = 0 ]] || die 'Richiesto root'
[[ $(/usr/local/sbin/iptm-helper version) = 6.99.65 ]] || die 'Hotfix riservato alla RC65'
exec 9>/run/lock/iptm-rc65-compat-hotfix.lock
flock -n 9 || die 'Hotfix gia in corso'
D=/usr/local/lib/iptables-manager/web/releases/6.99.65/modules
[[ -d $D ]] || die 'Directory RC65 assente'
B=$(mktemp -d /root/iptm-rc65-compat-backup-XXXXXXXX)
echo "Backup: $B"
python3 - "$D" "$B" <<'PY'
import os,sys,stat,subprocess,tempfile,shutil
from pathlib import Path
d,b=map(Path,sys.argv[1:])
def trusted(p):
    for q in [p,*p.parents]:
        s=q.lstat()
        if stat.S_ISLNK(s.st_mode) or s.st_uid or s.st_mode & 0o022:
            raise SystemExit(f'Percorso non protetto: {q}')
    if not p.is_file(): raise SystemExit(f'File non regolare: {p}')
    if p.stat().st_nlink!=1: raise SystemExit(f'Hard link inatteso: {p}')
p1=d/'01_core_utilities.php'
p2=d/'28_system_monitoring.php'
for p in (p1,p2): trusted(p)
texts=[p.read_text(encoding='utf-8') for p in (p1,p2)]
marker1="    if ($cmd==='compat') $deadline=60.0; // RC65 compatibility hotfix"
marker2="[$c, $o, $e] = priv('compat', null, $args);"
if marker1 in texts[0] and marker2 in texts[1]:
    print('Hotfix gia applicato'); sys.exit(0)
if marker1 in texts[0] or marker2 in texts[1]:
    raise SystemExit('Hotfix parziale o sorgente differente: nessuna modifica')
def once(s,a,c):
    if s.count(a)!=1: raise SystemExit('Firma del sorgente inattesa: '+a[:110])
    return s.replace(a,c,1)
a="    if ($cmd==='ipset-info') $deadline=45.0;"
t1=once(texts[0],a,marker1+'\n'+a)
a="[$c, $o] = priv('compat', null, $args); $r = ['ok' => $c === 0,"
t2=once(texts[1],a,marker2+" $r = ['ok' => $c === 0, 'exit' => $c, 'error' => trim((string)$e),")
a="    $r = compat_report($txt); if (!$r['ok']) return '<div class=card><h3>Compatibilità iptables-legacy</h3><p class=mut>Verifica non disponibile (helper/sudo?).</p></div>';"
new="""    $r = compat_report($txt);
    if (!$r['ok']) {
        $code = (int)($r['exit'] ?? -1);
        $reason = $code === 124 ? 'Timeout del controllo di compatibilità (60 s).' : ($code === 127 ? 'Comando non disponibile.' : 'Controllo non completato.');
        $detail = substr((string)($r['error'] ?? ''), 0, 400);
        return '<div class=card><h3>Compatibilità iptables-legacy</h3><p class="msg warn">'.h($reason).' Codice: '.h((string)$code).'</p>'.($detail !== '' ? '<p class=mut>'.h($detail).'</p>' : '').'</div>';
    }"""
t2=once(t2,a,new)
paths=(p1,p2)
staged=[]
committed=[]
def stage(p,content):
    fd,n=tempfile.mkstemp(prefix='.rc65-compat-',suffix='.php',dir=p.parent)
    os.close(fd)
    q=Path(n)
    try:
        shutil.copy2(p,q)
        s=p.stat()
        os.chown(q,s.st_uid,s.st_gid)
        with q.open('wb') as f:
            f.write(content); f.flush(); os.fsync(f.fileno())
        subprocess.run(['/usr/bin/php','-l',str(q)],check=True)
        return q
    except BaseException:
        q.unlink(missing_ok=True)
        raise
try:
    for p,t in zip(paths,(t1,t2)):
        original=p.read_bytes()
        dest=b/p.name
        shutil.copy2(p,dest)
        os.chown(dest,p.stat().st_uid,p.stat().st_gid)
        staged.append((p,stage(p,t.encode('utf-8')),original))
    for p,q,original in staged:
        trusted(p)
        if p.read_bytes()!=original: raise RuntimeError('File modificato durante preparazione: '+str(p))
    for p,q,original in staged:
        os.replace(q,p)
        committed.append(p)
    for p in paths: subprocess.run(['/usr/bin/php','-l',str(p)],check=True)
except BaseException:
    for p in reversed(committed):
        q=stage(p,(b/p.name).read_bytes())
        os.replace(q,p)
    raise
finally:
    for p,q,_ in staged: q.unlink(missing_ok=True)
print('Timeout compat: 60 secondi. Codice di errore e diagnostica visibili.')
PY
echo '=== Diagnostica IPv6 (nessuna modifica) ==='
if grep -Eq '(^|[[:space:]])ipv6\.disable=1([[:space:]]|$)' /proc/cmdline || [[ $(cat /sys/module/ipv6/parameters/disable 2>/dev/null || true) = 1 ]]; then
  if [[ ! -s /proc/net/if_inet6 ]]; then echo 'IPv6 disabilitato esplicitamente a livello kernel'; else echo 'IPv6: segnali incoerenti, verificare'; fi
else
  echo 'Disabilitazione globale IPv6 non confermata: verificare separatamente'
fi
echo '=== Stato finale ==='
/usr/local/sbin/iptm-helper version
echo 'Nessuna modifica a helper, sudoers, firewall o servizi.'
echo 'Ricaricare la pagina Sistema. Se OPcache non rivalida, verificare PHP-FPM.'
echo "Backup: $B"
echo "Ripristino manuale: cp -a -- '$B/01_core_utilities.php' '$B/28_system_monitoring.php' '$D/'"
