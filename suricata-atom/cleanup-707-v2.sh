#!/bin/bash
set -Eeuo pipefail
export LC_ALL=C
umask 077
die(){ echo "ERRORE: $*" >&2; exit 1; }
[[ $EUID = 0 ]] || die 'Richiesto root'
exec 9>/run/lock/suricata-atom-install.lock
flock -n 9 || die 'Altra procedura Suricata in corso'
STATUS=$(dpkg-query -W -f='${Status}' suricata 2>/dev/null) || die 'Pacchetto Suricata non registrato'
echo "Stato DPKG: $STATUS"
case "$STATUS" in
  'install ok installed'|'hold ok installed') ;;
  *) die "Stato DPKG non valido: $STATUS";;
esac
[[ -z $(dpkg --audit) ]] || die 'DPKG: anomalie rilevate; nessuna bonifica'
apt-get check

V=$(dpkg-query -W -f='${Version}' suricata)
[[ $V = '1:8.0.8-1~bpo13+2+atom2' ]] || die "Versione inattesa: $V"
/usr/bin/suricata -V
systemctl is-active --quiet suricata.service || die 'IDS non attivo: bonifica rinviata'
PID=$(systemctl show -p MainPID --value suricata.service)
[[ $PID =~ ^[1-9][0-9]*$ && $(readlink "/proc/$PID/exe") = /usr/bin/suricata ]] || die 'Eseguibile attivo non conforme'
BASE=/root/suricata-atom-backups
ORIG="$BASE/unmanaged-20261209T140408Z-MvD87F"
[[ -s $ORIG/old-binary && -s $ORIG/config.tar.gz ]] || die 'Backup originale non trovato: non procedo'
RUN=$(mktemp -d "$BASE/cleanup-707-XXXXXXXX")
mkdir "$RUN/quarantine"
exec > >(tee -a "$RUN/report.log") 2>&1
echo "Report: $RUN"
echo "Backup 7.0.7 mantenuto: $ORIG"
CFG=/etc/suricata/suricata/suricata.yaml
RULES=/var/lib/suricata/rules/suricata.rules
sha256sum /usr/bin/suricata "$CFG" "$RULES" > "$RUN/protected.sha256"
systemctl cat suricata.service > "$RUN/unit.txt"
systemctl show suricata.service -p ExecStart -p ExecStartPre -p ExecStop -p DropInPaths -p EnvironmentFiles >> "$RUN/unit.txt"
dpkg -L suricata > "$RUN/package-files.txt"
OLDHASH=$(sha256sum "$ORIG/old-binary" | awk '{print $1}')
live_ref(){
  python3 - "$1" <<'PY'
import os,sys
p=sys.argv[1]
def matches(s):
    return s==p or s.startswith(p+'/') or s==p+' (deleted)'
for name in os.listdir('/proc'):
    if not name.isdigit(): continue
    root='/proc/'+name
    for item in ('exe','cwd','root'):
        try:
            if matches(os.readlink(root+'/'+item)): sys.exit(0)
        except OSError: pass
    try:
        for fd in os.listdir(root+'/fd'):
            try:
                if matches(os.readlink(root+'/fd/'+fd)): sys.exit(0)
            except OSError: pass
    except OSError: pass
    try:
        with open(root+'/maps',errors='replace') as f:
            for line in f:
                a=line.rstrip().split(None,5)
                if len(a)==6 and matches(a[5]): sys.exit(0)
    except OSError: pass
sys.exit(1)
PY
}
referenced(){
  grep -Fq -- "$1" "$RUN/unit.txt" && return 0
  local d rc
  for d in /etc/suricata /etc/systemd/system /etc/default /etc/cron.d /etc/crontab /usr/local/sbin; do
    [[ -e $d ]] || continue
    rc=0
    grep -rIFq -- "$1" "$d" 2>/dev/null || rc=$?
    [[ $rc = 1 ]] || return 0
  done
  return 1
}
quarantine(){
  local p="$1" dst="$RUN/quarantine$1"
  [[ -e $p && ! -L $p && $(realpath -e "$p") = "$p" ]] || return 0
  if dpkg-query -S "$p" >/dev/null 2>&1 || dpkg-query -S "$p/*" >/dev/null 2>&1; then echo "PRESERVATO (DPKG): $p"; return 0; fi
  if referenced "$p" || live_ref "$p"; then echo "PRESERVATO (riferimento o uso): $p"; return 0; fi
  if [[ $(stat -c %d "$p") != $(stat -c %d "$RUN") ]]; then echo "PRESERVATO (filesystem diverso): $p"; return 0; fi
  [[ $(systemctl show -p MainPID --value suricata.service) = "$PID" ]] || die 'PID cambiato'
  mkdir -p "$(dirname "$dst")"
  [[ ! -e $dst && ! -L $dst ]] || die 'Destinazione gia esistente'
  mv -T -- "$p" "$dst"
  printf '%s\t%s\n' "$p" "$dst" >> "$RUN/moved.tsv"
  echo "QUARANTENA: $p"
}
echo '=== Copie binarie 7.0.7 identiche al backup ==='
for P in /usr/local/bin/suricata /usr/local/sbin/suricata /usr/sbin/suricata; do
  [[ -f $P && ! -L $P && $(realpath -e "$P") = "$P" ]] || continue
  if [[ $(sha256sum "$P" | awk '{print $1}') = "$OLDHASH" ]]; then quarantine "$P"; else echo "PRESERVATO (versione non provata): $P"; fi
done
echo '=== Sorgenti e archivi della release 7.0.7 ==='
for D in /root /usr/local/src /usr/src /tmp /var/tmp; do
  [[ -d $D ]] || continue
  P="$D/suricata-7.0.7"
  if [[ -d $P && ! -L $P && -f $P/src/suricata.c && -f $P/configure.ac ]] && grep -Eq 'AC_INIT.*7\.0\.7' "$P/configure.ac"; then
    # A source tree may hold custom changes. Archive by rename, never delete.
    quarantine "$P"
  fi
  for P in "$D/suricata-7.0.7.tar.gz" "$D/suricata-7.0.7.tar.xz"; do
    [[ -f $P && ! -L $P ]] || continue
    # An archive name alone is not evidence of its contents.
    echo "ARCHIVIO DA VERIFICARE: $P"
  done
done
echo '=== Inventario residui non rimossi ==='
for D in /usr/local /opt /usr/src /root; do
  [[ -d $D ]] || continue
  find "$D" -maxdepth 3 -path "$BASE" -prune -o -iname '*suricata*' -print 2>/dev/null || true
done
echo '=== Verifica finale ==='
sha256sum -c "$RUN/protected.sha256"
systemctl is-active --quiet suricata.service
[[ $(systemctl show -p MainPID --value suricata.service) = "$PID" ]] || die 'PID cambiato durante bonifica'
dpkg-query -W suricata
apt-get check
echo 'File spostati in quarantena (nessuna cancellazione definitiva):'
if [[ -f $RUN/moved.tsv ]]; then cat "$RUN/moved.tsv"; else echo 'Nessun residuo identificabile con certezza'; fi
echo 'Configurazione, firme, servizio e backup 7.0.7 preservati.'
echo "Report: $RUN/report.log"
