#!/bin/bash
set -Eeuo pipefail
export LC_ALL=C
umask 077
[[ $EUID = 0 ]] || exit 1
[[ $(dpkg-query -W -f='${Version}' suricata) = '1:8.0.8-1~bpo13+2+atom2' ]] || { echo 'Build Atom2 non rilevata'; exit 1; }
exec 9>/run/lock/suricata-atom-install.lock
flock -n 9 || { echo 'Migrazione in corso'; exit 1; }
RUN=$(mktemp -d /root/suricata-atom-backups/rules-fix-XXXXXXXX)
exec > >(tee -a "$RUN/report.log") 2>&1
echo "Backup e report: $RUN"
python3 - "$RUN" <<'PY'
import os,re,sys,stat,shutil,tempfile
from pathlib import Path
base=Path(sys.argv[1])
files=[Path('/var/lib/suricata/rules/suricata.rules'),Path('/usr/share/suricata/rules/dns-events.rules'),Path('/usr/share/suricata/rules/ipsec-events.rules')]
fix={2240004:('dns.not_a_request','dns.not_request'),2240005:('dns.not_a_response','dns.not_response'),2224006:('ike.weak_crypto_nodh','ike.weak_crypto_no_dh'),2224007:('ike.weak_crypto_noauth','ike.weak_crypto_no_auth')}
plans=[]
for p in files:
    if not p.is_file() or p.resolve()!=p: raise SystemExit(f'File non standard: {p}')
    before=p.read_bytes()
    out=[]
    n=0
    for line in before.splitlines(keepends=True):
        m=re.search(rb'\bsid:\s*(\d+)\s*;',line)
        if m and int(m[1]) in fix:
            old,new=map(str.encode,fix[int(m[1])])
            pat=rb'(\bapp-layer-event:\s*)'+re.escape(old)+rb'(\s*;)'
            line,count=re.subn(pat,lambda m:m[1]+new+m[2],line)
            if count:
                line=re.sub(rb'(\brev:\s*)2(\s*;)',rb'\g<1>3\g<2>',line)
                n+=count
        out.append(line)
    after=b''.join(out)
    if n: plans.append((p,before,after,n))
for p,before,after,n in plans:
    dest=base/p.relative_to('/')
    dest.parent.mkdir(parents=True,exist_ok=True)
    shutil.copy2(p,dest)
def replace(p,data,src):
    fd,tmp=tempfile.mkstemp(prefix='.atom-fix-',dir=p.parent)
    try:
        with os.fdopen(fd,'wb') as f:
            f.write(data); f.flush(); os.fsync(f.fileno())
        shutil.copystat(src,tmp)
        st=src.stat()
        os.chown(tmp,st.st_uid,st.st_gid)
        os.replace(tmp,p)
    finally:
        if os.path.exists(tmp): os.unlink(tmp)
done=[]
try:
    for p,before,after,n in plans:
        if p.read_bytes()!=before: raise RuntimeError(f'File cambiato durante la preparazione: {p}')
        replace(p,after,p)
        done.append((p,before))
        print(f'{p}: {n} firme aggiornate')
except BaseException:
    for p,before in reversed(done):
        replace(p,before,base/p.relative_to('/'))
    raise
print('Totale modifiche:',sum(x[3] for x in plans))
PY
echo '=== SERVIZIO ==='
systemctl show suricata.service -p ActiveState -p SubState -p MainPID -p NRestarts -p Result -p ExecMainStatus -p TasksCurrent -p MemoryCurrent -p MemoryPeak -p ExecStart
PID=$(systemctl show -p MainPID --value suricata.service)
if [[ $PID =~ ^[1-9][0-9]*$ && -d /proc/$PID ]]; then
    grep -E '^(Name|State|Threads|VmRSS|VmSwap):' "/proc/$PID/status" || true
    ps -L -p "$PID" -o pid,tid,comm,stat,pcpu || true
fi
echo '=== LOG SURICATA ==='
journalctl -u suricata.service -b -n 50 --no-pager || true
for P in /var/log/suricata/suricata.log /var/log/suricata/stats.log; do
    if [[ -f $P ]]; then echo "=== $P ==="; tail -n 45 "$P"; fi
done
echo '=== CRASH E OOM ==='
journalctl -k -b --no-pager | grep -Ei 'suricata|segfault|out of memory|oom-kill' | tail -n 35 || true
if command -v coredumpctl >/dev/null; then coredumpctl --no-pager info /usr/bin/suricata 2>&1 | tail -n 65 || true; fi
echo '=== CONFIGURAZIONE RISORSE ==='
/usr/bin/suricata -c /etc/suricata/suricata/suricata.yaml --dump-config > "$RUN/effective-config.txt" 2>&1 || true
grep -E '^(mpm-algo|spm-algo|detect\.profile|detect\.sgh-mpm-context|detect\.sgh-mpm-caching|runmode|threading\.detect-thread-ratio|threading\.set-cpu-affinity|max-pending-packets|flow\.memcap|stream\.memcap|stream\.reassembly\.memcap|default-rule-path|rule-files)' "$RUN/effective-config.txt" || true
free -h
echo '=== FINE ==='
echo 'Firme corrette su disco. Nessun reload o restart effettuato; modifiche non ancora validate dal motore.'
echo "Report: $RUN/report.log"
