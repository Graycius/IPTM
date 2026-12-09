#!/bin/bash
set -Eeuo pipefail
export LC_ALL=C NEEDRESTART_MODE=l
umask 077
die(){ printf 'ERRORE: %s\n' "$*" >&2; exit 1; }
[[ $EUID = 0 ]] || die 'Eseguire come root'
. /etc/os-release
[[ $ID = debian && ${VERSION_CODENAME:-} = trixie && $(dpkg --print-architecture) = amd64 ]] || die 'Richiesto Debian 13 amd64'
exec 9>/run/lock/suricata-atom-install.lock
flock -n 9 || die 'Migrazione gia in corso'
UNIT=suricata.service
CFG=/etc/suricata/suricata/suricata.yaml
OLD=$(dpkg-query -W -f='${Version}' suricata) || die 'Suricata non installata tramite DPKG'
STATUS=$(dpkg-query -W -f='${Status}' suricata)
case "$STATUS" in
  'install ok installed') HELD=no ;;
  'hold ok installed') HELD=yes ;;
  *) die "Stato DPKG non valido: $STATUS" ;;
esac
printf 'Stato DPKG: %s (hold: %s)\n' "$STATUS" "$HELD"
NEW='1:8.0.8-1~bpo13+2+atom3'
printf 'Versione precedente: %s\nVersione target: %s\n' "$OLD" "$NEW"
[[ $OLD != "$NEW" ]] || { echo 'Build Atom gia installata'; exit 0; }
[[ $OLD == '1:8.0.8-1~bpo13+2+atom2' ]] || die 'Richiesto atom2 installato'
[[ -z $(systemctl show "$UNIT" -p DropInPaths --value) ]] || die 'Rimuovere prima override diagnostici: checksum/atom-test'
dpkg --compare-versions "$NEW" gt "$OLD" || die 'Downgrade non consentito'
[[ $(readlink -f "$(command -v suricata)") = /usr/bin/suricata ]] || die 'Installazione non standard'
[[ -f $CFG && ! -L $CFG && ! -L /etc/suricata ]] || die 'YAML non standard'
[[ -z $(dpkg --audit) ]] || die 'DPKG incoerente'
apt-get check
BASE=/root/suricata-atom-backups
install -d -m 700 "$BASE"
RUN=$(mktemp -d "$BASE/run-$(date -u +%Y%m%dT%H%M%SZ)-XXXXXX")
echo "Report e backup: $RUN"
exec > >(tee -a "$RUN/report.log") 2>&1
ACTIVE=yes
systemctl is-active --quiet "$UNIT" || die 'Suricata non attivo'
systemctl cat "$UNIT" > "$RUN/unit.before"
PID=$(systemctl show -p MainPID --value "$UNIT")
if [[ $ACTIVE = yes ]]; then
  [[ $PID =~ ^[1-9][0-9]*$ && $(readlink -f "/proc/$PID/exe") = /usr/bin/suricata ]] || die 'Processo non standard'
  tr '\0' '\n' < "/proc/$PID/cmdline" > "$RUN/cmdline.before"
fi
systemctl show "$UNIT" -p ExecStart -p FragmentPath -p DropInPaths > "$RUN/exec.before"
# Refuse custom config or rules arguments rather than silently testing the wrong config.
if grep -E -- '(^|[ =])(-S|-s|--set|--include|--plugin|--config=)' "$RUN/exec.before" >/dev/null; then die 'Argomenti personalizzati: verifica manuale richiesta'; fi
if [[ $ACTIVE = yes ]]; then
  mapfile -d '' -t ARGS < "/proc/$PID/cmdline"
  for ((i=1;i<${#ARGS[@]};i++)); do
    case "${ARGS[i]}" in
      -c) [[ ${ARGS[i+1]:-} = "$CFG" ]] || die 'YAML personalizzato';;
      --config=*) [[ ${ARGS[i]#*=} = "$CFG" ]] || die 'YAML personalizzato';;
      -S*|-s*|--set*|--include*|--plugin*|-F*|--dpdk*|--af-xdp*|--netmap*) die 'Opzioni personalizzate';;
    esac
  done
fi
INLINE=0
for cmd in iptables-save ip6tables-save; do
  if command -v "$cmd" >/dev/null; then "$cmd" > "$RUN/$cmd.txt" || die "Lettura $cmd fallita"; grep -Eq -- '-j NFQUEUE' "$RUN/$cmd.txt" && INLINE=1; fi
done
if command -v nft >/dev/null; then nft list ruleset > "$RUN/nft.txt" || die 'Lettura nft fallita'; grep -Eq '(^|[[:space:]])queue([[:space:]]|$)' "$RUN/nft.txt" && INLINE=1; fi
if grep -REq '^[[:space:]]*copy-mode:[[:space:]]*["'\'']?ips' /etc/suricata --include='*.yaml' --include='*.yml'; then INLINE=1; fi
if grep -Eq -- '(^|[[:space:]])(-q[0-9]*|--nfq)' "$RUN/unit.before" "$RUN/exec.before" "${RUN}/cmdline.before" 2>/dev/null; then INLINE=1; fi
if (( INLINE )); then [[ $(tty </dev/tty 2>/dev/null || true) =~ ^/dev/tty[0-9]+$ ]] || die 'IPS inline: usare console locale, in manutenzione'; fi
URL=https://github.com/Graycius/IPTM/releases/download/suricata-8.0.8-atom3
cd "$RUN"
curl --fail --silent --show-error --location --proto '=https' --proto-redir '=https' "$URL/suricata-atom-amd64.deb" -o new.deb || die 'DEB non ancora pubblicato o download fallito'
curl --fail --silent --show-error --location --proto '=https' --proto-redir '=https' "$URL/SHA256SUMS" -o release.sha256
HASH=$(awk '$2=="suricata-atom-amd64.deb" {print $1}' release.sha256)
[[ $HASH =~ ^[a-f0-9]{64}$ ]] || die 'Checksum non valido'
printf '%s  new.deb\n' "$HASH" | sha256sum -c -
[[ $(dpkg-deb -f new.deb Package) = suricata && $(dpkg-deb -f new.deb Version) = "$NEW" && $(dpkg-deb -f new.deb Architecture) = amd64 ]] || die 'Metadati DEB inattesi'
if dpkg-deb -f new.deb Depends | grep -Ei 'librte-|dpdk'; then die 'Dipendenze DPDK rilevate'; fi
# Require exact old package for rollback.
mkdir old
for p in /var/cache/apt/archives/suricata_*.deb; do
  [[ -f $p ]] || continue
  if [[ $(dpkg-deb -f "$p" Version) = "$OLD" && $(dpkg-deb -f "$p" Architecture) = amd64 ]]; then cp "$p" old/old.deb; break; fi
done
if [[ ! -f old/old.deb ]]; then
  OLDURL=https://github.com/Graycius/IPTM/releases/download/suricata-8.0.8-atom2
  curl --fail --silent --show-error --location --proto '=https' --proto-redir '=https' "$OLDURL/suricata-atom-amd64.deb" -o old/old.deb
  curl --fail --silent --show-error --location --proto '=https' --proto-redir '=https' "$OLDURL/SHA256SUMS" -o old/release.sha256
  OLDHASH=$(awk '$2=="suricata-atom-amd64.deb" {print $1}' old/release.sha256)
  [[ $OLDHASH =~ ^[a-f0-9]{64}$ ]] || die 'Checksum atom2 non valido'
  printf '%s  old/old.deb\n' "$OLDHASH" | sha256sum -c -
fi
[[ $(dpkg-deb -f old/old.deb Version) = "$OLD" && $(dpkg-deb -f old/old.deb Package) = suricata ]] || die 'Backup DEB non valido'
PATHS=(etc/suricata)
for p in etc/default/suricata etc/systemd/system/suricata.service etc/systemd/system/suricata.service.d var/lib/suricata; do
  [[ ! -e /$p && ! -L /$p ]] || PATHS+=("$p")
done
tar --acls --xattrs --numeric-owner -C / -czf config.tar.gz "${PATHS[@]}"
sha256sum config.tar.gz old/old.deb new.deb > backup.sha256
mkdir old-extract
 dpkg-deb -x old/old.deb old-extract
cmp -s old-extract/usr/bin/suricata /usr/bin/suricata || die 'Il DEB atom2 non corrisponde al binario installato'
rm -rf old-extract
A=(--no-remove --no-install-recommends -o Dpkg::Options::=--force-confold -o DPkg::Lock::Timeout=60)
if [[ $HELD = yes ]]; then A+=(--allow-change-held-packages); fi
apt-get -s "${A[@]}" install "$RUN/new.deb" | tee plan.txt
if grep -q '^Remv ' plan.txt || awk '/^(Inst|Conf) / && $2 !~ /^suricata(:amd64)?$/ {bad=1} END {exit !bad}' plan.txt; then die 'Piano modifica altri pacchetti installati: interrotto'; fi
apt-get "${A[@]}" -y --download-only install "$RUN/new.deb"
apt-get -s "${A[@]}" install "$RUN/new.deb" > plan-final.txt
diff -u <(grep -E '^(Inst|Conf|Remv) ' plan.txt) <(grep -E '^(Inst|Conf|Remv) ' plan-final.txt) || die 'Piano cambiato'
[[ $(dpkg-query -W -f='${Version}' suricata) = "$OLD" ]] || die 'Versione cambiata'
restore_selection(){
  if [[ $HELD = yes ]]; then
    apt-mark hold suricata
  else
    apt-mark unhold suricata
  fi
}
restore(){ tar --acls --xattrs --numeric-owner -C / -xzf "$RUN/config.tar.gz"; }
rollback(){
  rc=$?; trap - EXIT INT TERM
  (( rc != 0 )) || exit 0
  set +e
  echo 'ERRORE: tentativo di rollback'
  systemctl stop "$UNIT"
  apt-get "${A[@]}" --allow-downgrades -y install "$RUN/old/old.deb"; a=$?
  restore; b=$?
  restore_selection; h=$?
  systemctl daemon-reload
  if [[ $ACTIVE = yes ]]; then systemctl start "$UNIT"; c=$?; else systemctl stop "$UNIT"; c=$?; fi
  (( a == 0 && b == 0 && c == 0 && h == 0 )) || echo "ROLLBACK INCOMPLETO: $a/$b/$c/$h"
  echo "Backup: $RUN"
  exit "$rc"
}
trap rollback EXIT
trap 'exit 130' INT
trap 'exit 143' TERM
systemctl stop "$UNIT"
apt-get "${A[@]}" -y install "$RUN/new.deb"
systemctl stop "$UNIT"
restore
systemctl daemon-reload
/usr/bin/suricata -V
mkdir test
systemd-run --wait --pipe --collect -p MemoryMax=768M -p CPUQuota=100% -p RuntimeMaxSec=30min -- /usr/bin/suricata -T --init-errors-fatal -c "$CFG" -l "$RUN/test" 2>&1 | tee config-test.txt
if [[ $ACTIVE = yes ]]; then
  LOG=/var/log/suricata/suricata.log
  systemctl start "$UNIT"
  PID=$(systemctl show -p MainPID --value "$UNIT")
  [[ $PID =~ ^[1-9][0-9]*$ ]] || die 'PID assente'
  READY=0
  for ((i=0;i<180;i++)); do
    systemctl is-active --quiet "$UNIT" || die 'Servizio non attivo'
    [[ $(systemctl show -p MainPID --value "$UNIT") == "$PID" ]] || die 'Crash durante avvio'
    if grep -F "[$PID - Suricata-Main]" "$LOG" | grep -F 'Engine started.' >/dev/null; then READY=1; break; fi
    sleep 10
  done
  (( READY )) || die 'Avvio IDS non confermato'
  PID=$(systemctl show -p MainPID --value "$UNIT")
  [[ $PID =~ ^[1-9][0-9]*$ && $(readlink -f "/proc/$PID/exe") = /usr/bin/suricata ]]
  tr '\0' '\n' < "/proc/$PID/cmdline" > cmdline.after
  diff -u cmdline.before cmdline.after || die 'Comando di avvio cambiato'
fi
[[ -z $(dpkg --audit) ]]
apt-get check
[[ $(dpkg-query -W -f='${Version}' suricata) = "$NEW" ]] || die 'Versione finale inattesa'
restore_selection
trap - EXIT INT TERM
echo "Aggiornamento completato. Backup: $RUN"
echo 'Verificare traffico, log EVE e CrowdSec per almeno 48 ore. Nessuna modifica diretta a IPTM.'
