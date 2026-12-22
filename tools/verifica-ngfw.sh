#!/usr/bin/env bash
# Verifica in sola lettura delle impostazioni NGFW/IDS/CrowdSec di IPTM.
# Non modifica regole, servizi o file. Uso: sudo bash tools/verifica-ngfw.sh
set -u
S=/var/lib/iptables-manager/settings.json
ok=0; warn=0; bad=0
r_ok(){ ok=$((ok+1)); printf '[OK]         %s\n' "$*"; }
r_warn(){ warn=$((warn+1)); printf '[ATTENZIONE] %s\n' "$*"; }
r_bad(){ bad=$((bad+1)); printf '[MANCA]      %s\n' "$*"; }

[ "$(id -u)" -eq 0 ] || { echo 'Eseguire come root (sudo).' >&2; exit 1; }
[ -r "$S" ] || { echo "Impostazioni non leggibili: $S" >&2; exit 1; }

vals=$(python3 - "$S" <<'PY'
import json, sys
d = json.load(open(sys.argv[1]))
for k in ['dos','conn_limit','udp_rl','web_rl','lan_flood','lan_cl','portscan','svc_ban',
          'arp_protect','dns_rebind','glob_new_limit','guest_on','quarantine_vlan','geo_on','crowdsec']:
    print(f'{k}={int(bool(d.get(k)))}')
print('iot_policies=' + str(len(d.get('iot_policies') or [])))
print('blocklists=' + str(len(d.get('blocklists') or [])))
print('v6_on=' + str(int(bool((d.get('v6') or {}).get('on')))))
PY
) || { echo 'Lettura impostazioni fallita.' >&2; exit 1; }
get(){ printf '%s\n' "$vals" | sed -n "s/^$1=//p"; }

rules=$(iptables-save 2>/dev/null || true)
check_rule(){ # etichetta pattern impostazione-correlata
  local label="$1" pat="$2" set="$3"
  if printf '%s\n' "$rules" | grep -q -- "$pat"; then r_ok "$label: regola attiva"
  elif [ "$set" = 1 ]; then r_bad "$label: impostazione attiva ma nessuna regola trovata"
  else r_warn "$label: disattivato"; fi
}

echo '== Firewall (iptables) =='
check_rule 'Anti SYN flood'      'hashlimit-name synflood' "$(get dos)"
check_rule 'Limite connessioni'   'connlimit-mask 32'       "$(get conn_limit)"
check_rule 'Limite UDP'           'hashlimit-name udpflood'  "$(get udp_rl)"
check_rule 'Limite web WAN'       'hashlimit-name webrl'     "$(get web_rl)"
check_rule 'Limite per client'    'hashlimit-name lanflood'  "$(get lan_flood)"
check_rule 'Port scan'            'IPTM-PS'                  "$(get portscan)"
check_rule 'Ban servizi'          'IPTM-BAN'                 "$(get svc_ban)"
check_rule 'Limite globale nuovi' 'hashlimit-name globnew'   "$(get glob_new_limit)"
[ "$(get arp_protect)" = 1 ] && r_warn 'ARP protect attivo: verifica manuale (arptables/nft)' || r_warn 'ARP protect disattivato'
[ "$(get dns_rebind)" = 1 ] && r_warn 'Anti DNS rebinding attivo: verifica la configurazione DNS' || r_warn 'Anti DNS rebinding disattivato'
echo "Ospiti isolati: $(get guest_on) · Quarantena VLAN: $(get quarantine_vlan) · Policy IoT: $(get iot_policies) · GeoIP: $(get geo_on) · IPv6: $(get v6_on)"

echo '== CrowdSec =='
if command -v cscli >/dev/null; then
  r_ok 'cscli presente'
  systemctl is-active --quiet crowdsec && r_ok 'agent crowdsec attivo' || r_bad 'agent crowdsec non attivo'
  systemctl is-active --quiet crowdsec-firewall-bouncer && r_ok 'bouncer attivo' || r_bad 'bouncer non attivo'
  [ -f /etc/crowdsec/acquis.d/iptm-suricata.yaml ] && r_ok 'acquisizione IPTM installata' || r_warn 'acquisizione IPTM non installata'
  [ -f /etc/crowdsec/scenarios/iptm-sni-block.yaml ] && r_ok 'scenario iptm/sni-block installato' || r_warn 'scenario iptm/sni-block non installato'
  cscli scenarios list 2>/dev/null | grep -qi 'iptm' && r_ok 'scenario caricato da CrowdSec' || r_warn 'scenario non elencato da cscli'
  n=$(cscli decisions list -o raw 2>/dev/null | wc -l); echo "Decisioni attive: $n"
  cscli collections list 2>/dev/null | grep -qi 'suricata' && r_ok 'collezione suricata presente' || r_warn 'collezione crowdsecurity/suricata assente'
else
  r_warn 'CrowdSec non installato'
fi

echo '== Suricata / IDS =='
if command -v suricata >/dev/null; then
  systemctl is-active --quiet suricata && r_ok 'suricata attivo' || r_bad 'suricata non attivo'
  E=/var/log/suricata/eve.json
  if [ -f "$E" ]; then r_ok "eve.json presente ($(stat -c %s "$E") byte)"; else r_bad 'eve.json assente'; fi
  grep -c 'IPTM_SNI_MONITOR' /etc/suricata/rules/local.rules 2>/dev/null | sed 's/^/Regole SNI IPTM nel blocco locale: /'
else
  r_warn 'Suricata non installato'
fi

echo "== Riepilogo: $ok OK, $warn avvisi, $bad mancanti =="
exit 0
