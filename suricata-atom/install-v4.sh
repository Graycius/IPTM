#!/bin/bash
set -Eeuo pipefail
export LC_ALL=C NEEDRESTART_MODE=l
umask 077
die(){ echo "ERRORE: $*" >&2; exit 1; }
[[ $EUID = 0 ]] || die 'Richiesto root'
. /etc/os-release
[[ $ID = debian && ${VERSION_CODENAME:-} = trixie && $(dpkg --print-architecture) = amd64 ]] || die 'Richiesto Debian 13 amd64'
if [[ $(dpkg-query -W -f='${Status}' suricata 2>/dev/null || true) = 'install ok installed' ]]; then
  V=$(dpkg-query -W -f='${Version}' suricata)
  if [[ $V = '1:8.0.8-1~bpo13+2+atom2' ]]; then echo 'Atom2 gia installato'; /usr/bin/suricata -V; exit 0; fi
  die "Installazione DPKG gia presente ($V): questa procedura migra solo la versione manuale"
fi
exec 9>/run/lock/suricata-atom-install.lock
flock -n 9 || die 'Migrazione gia in corso'
[[ -z $(dpkg --audit) ]] || die 'DPKG incoerente'
apt-get check
BASE=/root/suricata-atom-backups
install -d -m 700 "$BASE"
RUN=$(mktemp -d "$BASE/unmanaged-$(date -u +%Y%m%dT%H%M%SZ)-XXXXXX")
exec > >(tee -a "$RUN/report.log") 2>&1
echo "Report: $RUN"
cd "$RUN"
UNIT=suricata.service
OLD=''
ACTIVE=no
HASUNIT=no
ENABLED=$(systemctl is-enabled "$UNIT" 2>/dev/null || true)
FRAGMENT=$(systemctl show -p FragmentPath --value "$UNIT" 2>/dev/null || true)
if [[ -n $FRAGMENT ]]; then
  HASUNIT=yes
  systemctl cat "$UNIT" > unit.before
  systemctl show "$UNIT" -p ExecStart -p DropInPaths -p User -p Group > exec.before
fi
PID=$(systemctl show -p MainPID --value "$UNIT" 2>/dev/null || true)
if systemctl is-active --quiet "$UNIT"; then
  ACTIVE=yes
  [[ $PID =~ ^[1-9][0-9]*$ ]] || die 'MainPID non identificato'
  OLD=$(readlink -f "/proc/$PID/exe")
  mapfile -d '' -t ARGS < "/proc/$PID/cmdline"
  printf '%s\n' "${ARGS[@]}" > cmdline.before
  [[ ${ARGS[0]} = "$OLD" || ${ARGS[0]} = suricata ]] || die 'Percorso processo non standard'
else
  OLD=$(command -v suricata || true)
  [[ -z $OLD ]] || OLD=$(readlink -f "$OLD")
  ARGS=()
fi
if [[ -z $OLD ]]; then
  for P in /usr/local/bin/suricata /usr/local/sbin/suricata /usr/bin/suricata /usr/sbin/suricata; do
    if [[ -x $P ]]; then OLD=$(readlink -f "$P"); break; fi
  done
fi
if [[ -n $OLD ]]; then
  case "$OLD" in /usr/local/bin/suricata|/usr/local/sbin/suricata|/usr/bin/suricata|/usr/sbin/suricata) ;; *) die "Eseguibile non standard: $OLD";; esac
  [[ -f $OLD && -x $OLD ]] || die 'Eseguibile precedente non valido'
  if dpkg-query -S "$OLD" >/dev/null 2>&1; then die 'Eseguibile gestito da altro pacchetto'; fi
  echo "Installazione manuale rilevata: $OLD"
  "$OLD" -V > version.before 2>&1 || true
  cat version.before
  cp -a "$OLD" old-binary
  if [[ $HASUNIT = yes ]]; then
    grep -Fq "$OLD" exec.before || die 'ExecStart non corrisponde al vecchio binario'
    # Only ordinary single ExecStart with a direct executable is supported.
    [[ $(grep -o 'path=' exec.before | wc -l) = 1 ]] || die 'ExecStart multiplo o non standard'
  fi
else
  echo 'Nessun eseguibile precedente rilevato'
  [[ $HASUNIT = no ]] || die 'Unita esistente senza eseguibile: verifica necessaria'
fi
# Do not operate on a running instance outside the expected service.
while read -r P; do
  [[ -z $P || ( $ACTIVE = yes && $P = "$PID" ) ]] || die "Altra istanza Suricata PID $P"
done < <(pgrep -x suricata || true)
CFG=''
for ((i=1;i<${#ARGS[@]};i++)); do
  case "${ARGS[i]}" in
    -c|--config) CFG=${ARGS[i+1]:-};;
    --config=*) CFG=${ARGS[i]#*=};;
    -S*|-s*|--set*|--include*|--plugin*|-F*|--dpdk*|--af-xdp*|--netmap*) die 'Argomenti personalizzati richiedono test specifico';;
  esac
done
if [[ $HASUNIT = yes ]] && grep -Eq -- '(^|[ =])(-S|-s|--set|--include|--plugin|--dpdk|--af-xdp|--netmap)' exec.before; then die 'ExecStart personalizzato non gestibile automaticamente'; fi
if [[ -z $CFG && $HASUNIT = yes ]]; then
  CFG=$(sed -nE 's/.*argv\[\]=[^;]*[[:space:]]-c[[:space:]]+([^[:space:];]+).*/\1/p' exec.before | head -n1)
fi
if [[ -z $CFG ]]; then
  CAND=()
  for P in /etc/suricata/suricata.yaml /etc/suricata/suricata/suricata.yaml /usr/local/etc/suricata/suricata.yaml; do [[ ! -f $P ]] || CAND+=("$P"); done
  (( ${#CAND[@]} <= 1 )) || die 'Due configurazioni presenti: impossibile scegliere automaticamente'
  CFG=${CAND[0]:-}
fi
if [[ -n $CFG ]]; then
  case "$CFG" in
    /etc/suricata/suricata.yaml|/etc/suricata/suricata/suricata.yaml|/usr/local/etc/suricata/suricata.yaml) ;;
    *) die "YAML non standard: $CFG";;
  esac
  [[ $(realpath -e -- "$CFG") = "$CFG" ]] || die "Percorso YAML con collegamenti simbolici: $CFG"
  [[ -f $CFG && ! -L $CFG ]] || die 'YAML non valido'
  echo "Configurazione preservata: $CFG"
  sha256sum "$CFG" > yaml.before.sha256
elif [[ -n $OLD || $HASUNIT = yes ]]; then
  die 'Configurazione precedente non individuata'
fi
INLINE=0
for C in iptables-save ip6tables-save; do
  if command -v "$C" >/dev/null; then "$C" > "$C.txt" || die "Lettura $C fallita"; if grep -Eq -- '-j NFQUEUE' "$C.txt"; then INLINE=1; fi; fi
done
if command -v nft >/dev/null; then nft list ruleset > nft.txt || die 'Lettura nft fallita'; if grep -Eq '(^|[[:space:]])queue([[:space:]]|$)' nft.txt; then INLINE=1; fi; fi
for D in /etc/suricata /usr/local/etc/suricata; do
  if [[ -d $D ]] && grep -REiq '^[[:space:]]*copy-mode:.*ips' "$D" --include='*.yaml' --include='*.yml'; then INLINE=1; fi
done
if grep -Eq -- '(^|[[:space:]])(-q[0-9]*|--nfq)' unit.before exec.before cmdline.before 2>/dev/null; then INLINE=1; fi
if (( INLINE )); then [[ $(tty </dev/tty 2>/dev/null || true) =~ ^/dev/tty[0-9]+$ ]] || die 'IPS inline: usare console locale durante manutenzione'; fi
URL=https://github.com/Graycius/IPTM/releases/download/suricata-8.0.8-atom2
curl -fsSL --proto '=https' --proto-redir '=https' "$URL/suricata-atom-amd64.deb" -o new.deb
curl -fsSL --proto '=https' --proto-redir '=https' "$URL/SHA256SUMS" -o release.sha256
HASH=$(awk '$2=="suricata-atom-amd64.deb" {print $1}' release.sha256)
[[ $HASH =~ ^[a-f0-9]{64}$ ]] || die 'Checksum non valido'
printf '%s  new.deb\n' "$HASH" | sha256sum -c -
[[ $(dpkg-deb -f new.deb Package) = suricata && $(dpkg-deb -f new.deb Version) = '1:8.0.8-1~bpo13+2+atom2' && $(dpkg-deb -f new.deb Architecture) = amd64 ]] || die 'Metadati DEB inattesi'
if dpkg-deb -f new.deb Depends | grep -Ei 'librte-|dpdk'; then die 'Dipendenze DPDK'; fi
echo 'Dipendenze del nuovo DEB:'
depends=$(dpkg-deb -f new.deb Depends)
printf '%s\n' "$depends"
if grep -Eq 'libhwloc15 \(>= 2\.(1[3-9]|[2-9][0-9])' <<<"$depends"; then die 'Dipendenza hwloc non compatibile'; fi
# Backup every existing package file that is not already owned by another package,
# plus configuration/rules and the existing unit. Never remove source directories.
mkdir extracted
dpkg-deb -x new.deb extracted
PATHS=()
for P in etc/suricata usr/local/etc/suricata usr/local/share/suricata usr/local/var/lib/suricata var/lib/suricata etc/default/suricata etc/systemd/system/suricata.service etc/systemd/system/suricata.service.d; do
  [[ ! -e /$P && ! -L /$P ]] || PATHS+=("$P")
done
[[ -z $OLD ]] || PATHS+=("${OLD#/}")
if [[ -n $FRAGMENT && -f $FRAGMENT ]]; then PATHS+=("${FRAGMENT#/}"); fi
while IFS= read -r -d '' P; do
  P=${P#extracted/}
  if [[ -e /$P || -L /$P ]]; then PATHS+=("$P"); fi
done < <(find extracted \( -type f -o -type l \) -print0)
if (( ${#PATHS[@]} )); then printf '%s\0' "${PATHS[@]}" | tar --null --acls --xattrs --numeric-owner -C / -czf config.tar.gz -T -; else tar -czf config.tar.gz --files-from /dev/null; fi
sha256sum config.tar.gz new.deb > backup.sha256
A=(--no-remove --no-install-recommends -o Dpkg::Options::=--force-confold -o DPkg::Lock::Timeout=60)
apt-get -s "${A[@]}" install "$RUN/new.deb" | tee plan.txt
if grep -q '^Remv ' plan.txt || awk '/^Inst / && $2 !~ /^suricata(:amd64)?$/ && $3 ~ /^\[/ {bad=1} END {exit !bad}' plan.txt; then die 'Il piano aggiorna altri pacchetti: interrotto'; fi
apt-get "${A[@]}" -y --download-only install "$RUN/new.deb"
apt-get -s "${A[@]}" install "$RUN/new.deb" > plan-final.txt
diff -u <(grep -E '^(Inst|Conf|Remv) ' plan.txt) <(grep -E '^(Inst|Conf|Remv) ' plan-final.txt) || die 'Piano cambiato'
# Temporarily suppress package-triggered service starts, preserving existing policy.
POL=/usr/sbin/policy-rc.d
POLNEW=no
if [[ -e $POL || -L $POL ]]; then
  RC=0; "$POL" suricata start >/dev/null 2>&1 || RC=$?
  [[ $RC = 101 ]] || die 'policy-rc.d esistente non blocca avvio Suricata'
else
  POLNEW=yes
fi
restore(){ tar --acls --xattrs --numeric-owner -C / -xzf "$RUN/config.tar.gz"; }
rollback(){
  RC=$?; trap - EXIT INT TERM
  (( RC != 0 )) || exit 0
  set +e
  echo "ERRORE: tentativo ripristino installazione precedente"
  systemctl stop "$UNIT" 2>/dev/null
  if dpkg-query -W suricata >/dev/null 2>&1; then dpkg --remove suricata; fi
  restore; R=$?
  if [[ $POLNEW = yes ]]; then rm -f "$POL"; fi
  systemctl daemon-reload
  if [[ $ENABLED = enabled ]]; then systemctl enable "$UNIT"; fi
  if [[ $ACTIVE = yes ]]; then systemctl start "$UNIT"; S=$?; else S=0; fi
  (( R == 0 && S == 0 )) || echo "ROLLBACK INCOMPLETO: $RUN"
  echo "Backup: $RUN"
  exit "$RC"
}
trap rollback EXIT
trap 'exit 130' INT
trap 'exit 143' TERM
if [[ $POLNEW = yes ]]; then
  (set -o noclobber; printf '#!/bin/sh\nexit 101\n' > "$POL")
  chmod 755 "$POL"
fi
if [[ $ACTIVE = yes ]]; then systemctl stop "$UNIT"; fi
apt-get "${A[@]}" -y install "$RUN/new.deb"
systemctl stop "$UNIT"
/usr/bin/suricata -V
# Restore prior config, not the previous /usr/bin/suricata or vendor unit.
for P in etc/suricata usr/local/etc/suricata usr/local/share/suricata usr/local/var/lib/suricata var/lib/suricata etc/default/suricata etc/systemd/system/suricata.service etc/systemd/system/suricata.service.d; do
  for Q in "${PATHS[@]}"; do
    if [[ $Q = "$P" ]]; then tar --acls --xattrs --numeric-owner -C / -xzf config.tar.gz "$P"; break; fi
  done
done
if [[ $HASUNIT = yes && $FRAGMENT != /etc/systemd/system/suricata.service ]]; then
  mkdir -p old-unit
  tar -C old-unit -xzf config.tar.gz "${FRAGMENT#/}"
  install -m 0644 "old-unit/${FRAGMENT#/}" /etc/systemd/system/suricata.service
fi
CFG=${CFG:-/etc/suricata/suricata.yaml}
if [[ -f yaml.before.sha256 ]]; then sha256sum -c yaml.before.sha256 || die "Configurazione originale alterata"; fi
mkdir test
systemd-run --wait --pipe --collect -p MemoryMax=768M -p CPUQuota=50% -p RuntimeMaxSec=15min -- /usr/bin/suricata -T --init-errors-fatal -c "$CFG" -l "$RUN/test" 2>&1 | tee config-test.txt
if [[ -n $OLD && $OLD != /usr/bin/suricata ]]; then
  # The old executable is in the private backup; preserve the service path.
  TMP="$OLD.atom-new.$$"
  ln -s /usr/bin/suricata "$TMP"
  mv -Tf "$TMP" "$OLD"
fi
if [[ $POLNEW = yes ]]; then rm -f "$POL"; fi
systemctl daemon-reload
if [[ $HASUNIT = no ]]; then
  systemctl disable "$UNIT"
  echo 'Installazione senza unita precedente: servizio lasciato disabilitato e fermo per configurazione interfaccia.'
else
  if [[ $ENABLED = enabled ]]; then systemctl enable "$UNIT"; elif [[ $ENABLED = disabled ]]; then systemctl disable "$UNIT"; fi
  if [[ $ACTIVE = yes ]]; then
    systemctl start "$UNIT"
    for _ in 1 2 3; do sleep 10; systemctl is-active --quiet "$UNIT"; done
    P=$(systemctl show -p MainPID --value "$UNIT")
    [[ $(readlink -f "/proc/$P/exe") = /usr/bin/suricata ]] || die 'Il servizio non usa il nuovo eseguibile'
  fi
fi
[[ -z $(dpkg --audit) ]]
apt-get check
trap - EXIT INT TERM
echo "Suricata Atom installata. Configurazione: $CFG"
/usr/bin/suricata -V
echo "Backup: $RUN"
echo 'Verificare log EVE, CrowdSec e traffico. Nessuna modifica diretta a IPTM.'
