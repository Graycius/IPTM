#!/bin/bash
set -Eeuo pipefail
export LC_ALL=C NEEDRESTART_MODE=l
umask 077
die(){ printf 'ERRORE: %s\n' "$*" >&2; exit 1; }
[[ $EUID = 0 ]] || die 'Eseguire come root'
exec 9>/run/lock/suricata-atom-diagnostic.lock
flock -n 9 || die 'Diagnostica gia in corso'
VER='1:8.0.8-1~bpo13+2+atom3'
BIN=/usr/bin/suricata
UNIT=suricata.service
LOG=/var/log/suricata/suricata.log
URL=https://github.com/Graycius/IPTM/releases/download/suricata-8.0.8-atom3
ROOT=/root/suricata-atom-debug
install -d -m 700 "$ROOT"
RUN=$(mktemp -d "$ROOT/run-XXXXXXXX")
echo "Rapporto: $RUN/backtrace.txt"
[[ $(dpkg-query -W -f='${Version}' suricata) = "$VER" ]] || die 'Richiesto Atom3'
[[ $(dpkg-query -W -f='${Architecture}' suricata) = amd64 ]] || die 'Richiesta architettura amd64'
[[ $(dpkg-query -W -f='${Status}' suricata) =~ ^(hold|install)\ ok\ installed$ ]] || die 'Stato DPKG non valido'
[[ -z $(dpkg --audit) ]] || die 'DPKG incoerente'
for c in readelf curl dpkg-deb sha256sum flock awk; do
  command -v "$c" >/dev/null || die "Comando mancante: $c"
done
apt-get check
FREE_K=$(df -Pk "$RUN" | awk 'END {print $4}')
(( FREE_K >= 1048576 )) || die 'Spazio disco inferiore a 1 GiB'
echo '===== DOWNLOAD SIMBOLI ESATTI ATOM3 ====='
cd "$RUN"
for f in SHA256SUMS suricata-atom-dbgsym-amd64.deb; do
  curl -fsSL --retry 3 --proto '=https' --proto-redir '=https' "$URL/$f" -o "$f" || die "Download fallito: $f"
done
HASH=$(awk '$2=="suricata-atom-dbgsym-amd64.deb" {print $1}' SHA256SUMS)
[[ $HASH =~ ^[a-f0-9]{64}$ ]] || die 'SHA256 non presente o ambiguo'
printf '%s  suricata-atom-dbgsym-amd64.deb\n' "$HASH" | sha256sum -c -
DBG=suricata-atom-dbgsym-amd64.deb
[[ $(dpkg-deb -f "$DBG" Package) = suricata-dbgsym ]] || die 'Pacchetto debug inatteso'
[[ $(dpkg-deb -f "$DBG" Version) = "$VER" ]] || die 'Versione simboli errata'
[[ $(dpkg-deb -f "$DBG" Architecture) = amd64 ]] || die 'Architettura simboli errata'
mkdir symbols
dpkg-deb -x "$DBG" symbols
BUILDID=$(readelf -n "$BIN" | awk '/Build ID:/ {print $3; exit}')
[[ $BUILDID =~ ^[0-9a-f]{40,64}$ ]] || die 'Build ID binario assente'
DEBUGDIR="$RUN/symbols/usr/lib/debug"
DEBUGFILE="$DEBUGDIR/.build-id/${BUILDID:0:2}/${BUILDID:2}.debug"
[[ -f $DEBUGFILE ]] || die 'Simboli non corrispondenti al Build ID'
[[ $(readelf -n "$DEBUGFILE" 2>/dev/null | awk '/Build ID:/ {print $3; exit}') = "$BUILDID" ]] || die 'Build ID debug diverso'
printf 'Build ID verificato: %s\n' "$BUILDID"
if ! command -v gdb >/dev/null; then
  echo '===== SIMULAZIONE INSTALLAZIONE GDB ====='
  apt-get -s --no-remove --no-install-recommends install gdb | tee apt-plan.txt
  if grep -q '^Remv ' apt-plan.txt || awk '/^Inst / && $3 ~ /^\[/ {bad=1} END {exit !bad}' apt-plan.txt; then
    die 'APT richiede rimozioni o aggiornamenti di pacchetti esistenti'
  fi
  apt-get -y --no-remove --no-install-recommends install gdb
fi
echo '===== CONTROLLO RISORSE ====='
free -h
cat /proc/pressure/memory
MEM=$(awk '/^MemAvailable:/ {print $2}' /proc/meminfo)
(( MEM >= 262144 )) || die 'RAM disponibile inferiore a 256 MiB: nessun attach'
if awk '/^full / {split($2,a,"="); if(a[2]>2) bad=1} END {exit !bad}' /proc/pressure/memory; then
  die 'Pressione memoria elevata: nessun attach'
fi
systemctl is-active --quiet "$UNIT" || die 'Servizio non attivo'
PID=$(systemctl show "$UNIT" -p MainPID --value)
[[ $PID =~ ^[1-9][0-9]*$ && -e /proc/$PID/exe ]] || die 'PID non valido'
[[ /proc/$PID/exe -ef "$BIN" ]] || die 'Il processo non esegue il binario installato'
[[ $(awk '/^TracerPid:/ {print $2}' "/proc/$PID/status") = 0 ]] || die 'Processo gia sotto debugger'
grep -F "[$PID - Suricata-Main]" "$LOG" | grep -F 'Engine started.' >/dev/null || die 'Avvio effettivo IDS non confermato'
[[ $(systemctl show "$UNIT" -p MainPID --value) = "$PID" ]] || die 'PID cambiato'
{
  date -Is
  dpkg-query -W -f='${Version} ${Status}\n' suricata
  printf 'Build ID: %s\nPID: %s\n' "$BUILDID" "$PID"
  systemctl show "$UNIT" -p ExecStart -p MainPID -p NRestarts -p MemoryCurrent -p TasksCurrent
  free -h
} > context.txt
export ATOM_PID="$PID"
cat > capture.gdb <<'GDB'
set pagination off
set confirm off
set print frame-arguments none
set print entry-values no
python
import os
import gdb
pid = int(os.environ["ATOM_PID"])
fatal = {"SIGSEGV", "SIGBUS", "SIGILL", "SIGABRT", "SIGFPE"}
stop_signal = None
def stopped(event):
    global stop_signal
    stop_signal = event.stop_signal if isinstance(event, gdb.SignalEvent) else None
def attempt(command):
    try:
        gdb.execute(command)
    except gdb.error as exc:
        print("GDB:", command, str(exc), flush=True)
gdb.events.stop.connect(stopped)
try:
    gdb.execute("attach %d" % pid)
    gdb.execute("handle SIGSEGV SIGBUS SIGILL SIGABRT SIGFPE stop print pass")
    gdb.execute("handle SIGUSR1 SIGUSR2 SIGPIPE SIGALRM SIGTERM nostop noprint pass")
    stop_signal = None
    print("ATOM3_DEBUG_ATTACHED: IDS ripreso; in ascolto del prossimo crash.", flush=True)
    gdb.execute("continue")
    if stop_signal in fatal:
        print("ATOM3_FATAL_SIGNAL=" + stop_signal, flush=True)
        for command in ["bt 32", "info symbol $pc", "x/i $pc", "p $_siginfo",
                        "info registers", "info sharedlibrary", "thread apply all bt 16"]:
            attempt(command)
        print("ATOM3_BACKTRACE_COMPLETE", flush=True)
    else:
        print("ATOM3_NO_FATAL_SIGNAL: nessun crash confermato in questa sessione.", flush=True)
finally:
    if gdb.selected_inferior().pid:
        attempt("detach")
    gdb.events.stop.disconnect(stopped)
end
GDB
echo '===== ATTACH GDB ====='
echo 'L’attach puo sospendere brevemente la cattura. CTRL+C termina la prova.'
echo 'Non riavviare Suricata e non avviare altri test IDS durante questa sessione.'
set +e
gdb -q -nx -nh --batch \
  -iex 'set debuginfod enabled off' \
  -iex "set debug-file-directory $DEBUGDIR:/usr/lib/debug" \
  -x "$RUN/capture.gdb" "$BIN" 2>&1 | tee "$RUN/backtrace.txt"
RC=${PIPESTATUS[0]}
set -e
echo "GDB exit: $RC"
echo "Report: $RUN/backtrace.txt"
if grep -q '^ATOM3_FATAL_SIGNAL=' "$RUN/backtrace.txt"; then
  echo 'Crash intercettato: condividere il backtrace dopo verifica dati riservati.'
else
  echo 'Nessun crash fatale confermato o debugger interrotto.'
fi
systemctl show "$UNIT" -p ActiveState -p MainPID -p NRestarts
exit "$RC"
