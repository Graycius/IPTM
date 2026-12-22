#!/usr/bin/env bash
# Verifica COMPLETA e in SOLA LETTURA di IPTM, MailGuard, Genietto, CrowdSec e Suricata.
# Non modifica servizi, file, regole o stato. Uso: sudo bash verifica-completa.sh
# Ogni controllo stampa [OK] / [WARN] / [FAIL]; esce 1 se ci sono FAIL.
set -u
ok=0; warn=0; fail=0
ok()   { ok=$((ok+1));   printf '[OK]   %s\n' "$*"; }
warn() { warn=$((warn+1)); printf '[WARN] %s\n' "$*"; }
fail() { fail=$((fail+1)); printf '[FAIL] %s\n' "$*"; }
cmd()  { command -v "$1" >/dev/null 2>&1; }
[ "$(id -u)" -eq 0 ] || { echo 'Eseguire come root (sudo).' >&2; exit 1; }

unit_state() { systemctl is-active "$1" 2>/dev/null; }
check_service() {
  local u=$1 s; s=$(unit_state "$u")
  case $s in active) ok "servizio $u attivo";; failed) fail "servizio $u in failed";;
             *) warn "servizio $u: ${s:-sconosciuto}";; esac
}
check_timer() {
  local u=$1
  systemctl is-enabled "$u" >/dev/null 2>&1 && ok "timer $u abilitato" || warn "timer $u non abilitato"
  [ "$(unit_state "$u")" = active ] && ok "timer $u attivo" || warn "timer $u non attivo"
}
check_oneshot() {
  local u=$1 r s
  r=$(systemctl show "$u" -p Result --value 2>/dev/null); s=$(systemctl show "$u" -p ExecMainStatus --value 2>/dev/null)
  [ "$r" = success ] && ok "$u: ultima esecuzione riuscita (exit ${s:-0})" || fail "$u: ultima esecuzione $r (exit ${s:-?})"
}
check_json() {
  python3 - "$1" <<'PY'
import json, sys
json.load(open(sys.argv[1]))
PY
}

echo '== Sistema =='
for mp in / /var /usr/local; do
  [ -d "$mp" ] || continue
  used=$(df -P "$mp" | awk 'NR==2{gsub("%","",$5); print $5}')
  [ -n "$used" ] || { warn "spazio $mp non leggibile"; continue; }
  [ "$used" -ge 90 ] && fail "spazio $mp al ${used}%" || { [ "$used" -ge 80 ] && warn "spazio $mp al ${used}%" || ok "spazio $mp al ${used}%"; }
done
ok "memoria disponibile: $(awk '/MemAvailable/{printf "%d MiB", $2/1024}' /proc/meminfo) · carico: $(cut -d' ' -f1-3 /proc/loadavg)"
[ -e /proc/device-tree/model ] && ok "modello: $(tr -d '\0' </proc/device-tree/model)"
ok "kernel: $(uname -r) · uptime: $(uptime -p 2>/dev/null || uptime)"

echo '== Servizi e timer =='
for u in lighttpd.service; do check_service "$u"; done
for u in iptm-mailguard-update.timer iptm-mailguard-backup.timer iptm-mailguard-cert.timer iptm-mailguard-watchdog.timer iptm-genjetto.timer; do
  systemctl cat "$u" >/dev/null 2>&1 && check_timer "$u"
done
check_oneshot iptm-mailguard-update.service
check_oneshot iptm-genietto.service
failed_units=$(systemctl --failed --no-legend --plain 2>/dev/null | awk '{print $1}')
[ -z "$failed_units" ] && ok 'nessuna unità in failed' || fail "unità in failed: $(echo "$failed_units" | tr '\n' ' ')"

echo '== IPTM =='
if [ -x /usr/local/sbin/iptm-helper ]; then
  v=$(timeout 10 /usr/local/sbin/iptm-helper version 2>&1 | head -1)
  [ $? -eq 0 ] && ok "iptm-helper: ${v}" || fail "iptm-helper version: ${v}"
  timeout 10 /usr/local/sbin/iptm-helper ping >/dev/null 2>&1 && ok 'iptm-helper ping risponde' || fail 'iptm-helper ping non risponde'
else fail 'iptm-helper assente in /usr/local/sbin'; fi
[ -r /var/lib/iptables-manager/settings.json ] && check_json /var/lib/iptables-manager/settings.json && ok 'settings.json valido' || fail 'settings.json assente o invalido'
[ -r /etc/iptables/rules.v4 ] && ok '/etc/iptables/rules.v4 presente' || warn '/etc/iptables/rules.v4 assente'
if cmd iptables-save; then
  rules=$(iptables-save 2>/dev/null); n=$(printf '%s\n' "$rules" | grep -c '^\-A ')
  ok "regole IPv4 attive: $n"
  printf '%s\n' "$rules" | grep -q 'IPTM-PS' && ok 'catena IPTM-PS presente' || warn 'catena IPTM-PS assente'
  printf '%s\n' "$rules" | grep -q 'IPTM-BAN' && ok 'catena IPTM-BAN presente' || warn 'catena IPTM-BAN assente'
  printf '%s\n' "$rules" | grep -q 'CROWDSEC' && ok 'catena CrowdSec presente' || warn 'catena CrowdSec assente'
fi
if cmd ipset; then ok "ipset definiti: $(ipset list -n 2>/dev/null | wc -l)"; fi
if [ -r /etc/iptables/rules.v4 ] && cmd iptables-restore; then
  timeout 20 iptables-restore --test </etc/iptables/rules.v4 2>/dev/null && ok 'rules.v4 supera iptables-restore --test' || warn 'rules.v4 non supera iptables-restore --test'
fi
if cmd ss; then
  ss -ltn 2>/dev/null | grep -qE ':(80|8080)\b' && ok 'web IPTM in ascolto (80/8080)' || warn 'web IPTM non in ascolto su 80/8080'
  ss -ltn 2>/dev/null | grep -q ':8787\b' && ok 'web MailGuard in ascolto (8787)' || warn 'web MailGuard non in ascolto su 8787'
fi

echo '== MailGuard =='
if [ -r /var/lib/iptm-mailguard-update/backup-index-v410.json ]; then
  check_json /var/lib/iptm-mailguard-update/backup-index-v410.json && ok 'backup-index valido' || fail 'backup-index invalido'
  python3 - <<'PY'
import json
d = json.load(open('/var/lib/iptm-mailguard-update/backup-index-v410.json'))
print('[OK]   MailGuard installata:', d.get('version'), '· copie:', len(d.get('copies') or []), '·', d.get('status', ''))
PY
else warn '/var/lib/iptm-mailguard-update/backup-index-v410.json assente'; fi
[ -e /var/lib/iptm-mailguard-update/update-request.json ] && warn 'richiesta in coda (update-request.json presente)' || ok 'nessuna richiesta in coda'
[ -r /var/lib/iptm-mailguard-update/full-status430.json ] && { check_json /var/lib/iptm-mailguard-update/full-status430.json && ok "stato aggiornamento: $(cat /var/lib/iptm-mailguard-update/full-status430.json)"; } || warn 'full-status430.json assente'
K=/usr/local/lib/iptm-mailguard-backup/known4411.json
if [ -f "$K" ]; then sz=$(stat -c %s "$K"); [ "$sz" -le 65536 ] && ok "registro versioni ${sz} byte (limite 65536)" || fail "registro versioni ${sz} byte, oltre il limite"; fi
if cmd curl; then
  h=$(curl -fsS --max-time 5 http://127.0.0.1:8787/health-local 2>/dev/null)
  [ $? -eq 0 ] && ok "health-local: ${h:0:80}" || warn 'health-local non risponde'
fi

echo '== Genietto =='
if [ -r /var/lib/iptables-manager/settings.json ]; then
  python3 - <<'PY'
import json
d = json.load(open('/var/lib/iptables-manager/settings.json'))
g = d.get('genietto') or {}
print('[OK]   componenti:', ', '.join(f"{k}={'on' if g.get(k, 1) else 'off'}" for k in ('advice', 'review', 'audit', 'cache')))
PY
fi
systemctl show iptm-genietto.service -p Result -p InactiveEnterTimestamp --value 2>/dev/null | paste -sd' ' - | sed 's/^/[OK]   ultima analisi: /'
st=$(find /var/lib/iptables-manager -maxdepth 2 -name '*genietto*' 2>/dev/null | head -5)
[ -n "$st" ] && ok "stato Genietto: $(echo "$st" | tr '\n' ' ')" || warn 'nessun file di stato Genietto'

echo '== CrowdSec =='
if cmd cscli; then
  ok "CrowdSec: $(cscli version 2>/dev/null | head -1)"
  check_service crowdsec.service
  check_service crowdsec-firewall-bouncer.service
  cmd crowdsec && { timeout 60 crowdsec -t >/dev/null 2>&1 && ok 'crowdsec -t: configurazione valida' || fail 'crowdsec -t: configurazione non valida'; }
  ok "decisioni attive: $(cscli decisions list -o raw 2>/dev/null | wc -l)"
  cscli collections list 2>/dev/null | grep -qi suricata && ok 'collezione suricata presente' || warn 'collezione crowdsecurity/suricata assente'
  [ -f /etc/crowdsec/acquis.d/iptm-suricata.yaml ] && ok 'acquisizione IPTM installata' || warn 'acquisizione IPTM non installata'
  [ -f /etc/crowdsec/scenarios/iptm-sni-block.yaml ] && ok 'scenario iptm/sni-block installato' || warn 'scenario iptm/sni-block non installato'
else warn 'CrowdSec non installato'; fi

echo '== Suricata =='
if cmd suricata; then
  check_service suricata.service
  E=/var/log/suricata/eve.json
  if [ -f "$E" ]; then
    age=$(( $(date +%s) - $(stat -c %Y "$E") ))
    [ "$age" -lt 3600 ] && ok "eve.json aggiornato ${age}s fa ($(stat -c %s "$E") byte)" || warn "eve.json fermo da ${age}s"
  else warn 'eve.json assente'; fi
  grep -c 'IPTM_SNI_MONITOR' /etc/suricata/rules/local.rules 2>/dev/null | sed 's/^/[OK]   righe del blocco SNI IPTM: /'
else warn 'Suricata non installato'; fi

echo "== Riepilogo: $ok OK, $warn avvisi, $fail mancanti =="
[ "$fail" -eq 0 ]
