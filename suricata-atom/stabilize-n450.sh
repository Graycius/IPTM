#!/bin/bash
set -Eeuo pipefail
export LC_ALL=C
umask 077
die(){ printf 'ERRORE: %s\n' "$*" >&2; exit 1; }
[[ $EUID = 0 ]] || die 'Richiesto root'
[[ $(dpkg-query -W -f='${Version}' suricata) = '1:8.0.8-1~bpo13+2+atom2' ]] || die 'Richiesto Atom2'
exec 9>/run/lock/suricata-atom-install.lock
flock -n 9 || die 'Altra procedura in corso'
UNIT=suricata.service
BIN=/usr/bin/suricata
CFG=/etc/suricata/suricata/suricata.yaml
LOG=/var/log/suricata/suricata.log
DIR=/etc/systemd/system/suricata.service.d
DROP="$DIR/90-atom-n450-trial.conf"
RUN=$(mktemp -d /root/suricata-atom-backups/stability-XXXXXXXX)
exec > >(tee -a "$RUN/report.log") 2>&1
echo "Report: $RUN"
[[ -f $CFG && -f $LOG ]] || die 'Configurazione o log non trovato'
[[ ! -e $DROP && ! -L $DROP ]] || die "Profilo gia presente: $DROP"
systemctl is-active --quiet "$UNIT" || die 'Servizio non attivo: non procedo con questo trial'
PID=$(systemctl show -p MainPID --value "$UNIT")
[[ $PID =~ ^[1-9][0-9]*$ ]] || die 'PID non valido'
mapfile -d '' -t ARGS < "/proc/$PID/cmdline"
[[ ${#ARGS[@]} = 5 && ${ARGS[0]} = "$BIN" && ${ARGS[1]} = -i && ${ARGS[2]} = bond0 && ${ARGS[3]} = -c && ${ARGS[4]} = "$CFG" ]] || die 'Comando di avvio diverso da quello verificato nel report'
systemctl cat "$UNIT" > "$RUN/unit.before"
"$BIN" -c "$CFG" --dump-config > "$RUN/config.before"
if grep -Eiq '^[[:space:]]*[^=]*copy-mode[[:space:]]*=[[:space:]]*(ips|tap)([[:space:]]|$)' "$RUN/config.before"; then die 'Modalita inline/tap rilevata'; fi
for C in iptables-save ip6tables-save; do
  if command -v "$C" >/dev/null; then "$C" > "$RUN/$C.txt"; if grep -q -- '-j NFQUEUE' "$RUN/$C.txt"; then die 'NFQUEUE rilevata: trial automatico non applicabile'; fi; fi
done
if command -v nft >/dev/null; then nft list ruleset > "$RUN/nft.txt"; if grep -Eq '(^|[[:space:]])queue([[:space:]]|$)' "$RUN/nft.txt"; then die 'Coda nft rilevata: trial automatico non applicabile'; fi; fi
grep -Fq "[$PID - Suricata-Main]" "$LOG" || die 'Log del processo attuale non identificato'
grep -F "[$PID - Suricata-Main]" "$LOG" | grep -F 'Setting engine mode to IDS mode' >/dev/null || die 'Modalita IDS non confermata'
OPTS=(--runmode single --set detect.profile=low --set detect.sgh-mpm-context=single)
"$BIN" -c "$CFG" "${OPTS[@]}" --dump-config > "$RUN/config.trial"
grep -E '^(runmode|detect.profile|detect.sgh-mpm-context|mpm-algo|spm-algo) = ' "$RUN/config.trial" || true
grep -qx 'detect.profile = low' "$RUN/config.trial" || die 'Override profile non applicato'
grep -qx 'detect.sgh-mpm-context = single' "$RUN/config.trial" || die 'Override MPM non applicato'
sha256sum "$CFG" /var/lib/suricata/rules/suricata.rules > "$RUN/input.sha256"
systemctl show "$UNIT" -p MemoryCurrent -p MemoryPeak -p TasksCurrent -p NRestarts > "$RUN/before.txt"
cat "$RUN/before.txt"
free -h
CHANGED=no
rollback(){
  RC=$?
  trap - EXIT INT TERM
  if (( RC != 0 )) && [[ $CHANGED = yes ]]; then
    set +e
    echo 'Trial fallito: ripristino comando originale e tentativo di riavvio IDS'
    systemctl stop "$UNIT"
    rm -f -- "$DROP"
    systemctl daemon-reload
    systemctl start "$UNIT"
    R=$?
    if (( R != 0 )); then echo 'ATTENZIONE: riavvio originale fallito'; fi
    echo "Report: $RUN"
  fi
  exit "$RC"
}
trap rollback EXIT
trap 'exit 130' INT
trap 'exit 143' TERM
CHANGED=yes
echo 'Arresto temporaneo del solo IDS; nessun secondo motore in RAM'
systemctl stop "$UNIT"
mkdir -m 700 "$RUN/test"
systemd-run --wait --pipe --collect -p MemoryMax=768M -p RuntimeMaxSec=20min -- "$BIN" -T --init-errors-fatal -c "$CFG" -l "$RUN/test" "${OPTS[@]}" 2>&1 | tee "$RUN/test.log"
grep -Fq 'Configuration provided was successfully loaded' "$RUN/test.log" || die 'Test non confermato'
if grep -Ei 'doesn.t have event|rules failed' "$RUN/test.log" | grep -vE '(^|[^0-9])0 rules failed' >/dev/null; then die 'Avvisi sulle firme non risolti'; fi
sha256sum -c "$RUN/input.sha256"
install -d -m 0755 "$DIR"
( set -o noclobber; printf '[Service]\nExecStart=\nExecStart=/usr/bin/suricata -i bond0 -c /etc/suricata/suricata/suricata.yaml --runmode single --set detect.profile=low --set detect.sgh-mpm-context=single\n' > "$DROP" )
chmod 0644 "$DROP"
systemctl daemon-reload
systemd-analyze verify "$UNIT"
systemctl start --no-block "$UNIT"
NEWPID=''
READY=no
for ((i=0;i<120;i++)); do
  P=$(systemctl show -p MainPID --value "$UNIT")
  if [[ $P =~ ^[1-9][0-9]*$ ]]; then
    if [[ -z $NEWPID ]]; then NEWPID=$P; elif [[ $P != "$NEWPID" ]]; then die 'Riavvio inatteso durante trial'; fi
    if grep -F "[$P - Suricata-Main]" "$LOG" | grep -F 'Engine started' >/dev/null && systemctl is-active --quiet "$UNIT"; then READY=yes; break; fi
  elif [[ -n $NEWPID ]]; then die 'Processo terminato durante avvio'; fi
  if systemctl is-failed --quiet "$UNIT"; then die 'Avvio fallito'; fi
  sleep 10
done
[[ $READY = yes ]] || die 'Engine started non confermato'
echo "Motore inizializzato: PID $NEWPID"
for ((i=0;i<12;i++)); do
  sleep 10
  systemctl is-active --quiet "$UNIT" || die 'Servizio non attivo durante osservazione'
  [[ $(systemctl show -p MainPID --value "$UNIT") = "$NEWPID" ]] || die 'PID cambiato durante osservazione'
done
systemctl show "$UNIT" -p MemoryCurrent -p MemoryPeak -p TasksCurrent -p NRestarts > "$RUN/after.txt"
cat "$RUN/after.txt"
grep -F "[$NEWPID - Suricata-Main]" "$LOG" | tail -n 30 || true
if [[ -f /var/log/suricata/stats.log ]]; then tail -n 100 /var/log/suricata/stats.log | grep -E 'capture.kernel|decoder.pkts|detect.alert|memcap.pressure|tcp.invalid_checksum' || true; fi
free -h
sha256sum -c "$RUN/input.sha256"
trap - EXIT INT TERM
echo 'Trial applicato; monitoraggio iniziale superato, non prova di stabilita a lungo termine.'
echo "Per ripristinare: rm -f $DROP; systemctl daemon-reload; systemctl restart $UNIT"
echo "Report: $RUN/report.log"
