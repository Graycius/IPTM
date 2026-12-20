#!/bin/bash
# Conservative decommission: never remove firewall/QoS rules, packages,
# data, or recovery agents. Disable the management endpoint and its sudo grant.
set -euo pipefail
export PATH=/usr/sbin:/usr/bin:/sbin:/bin
[[ $EUID -eq 0 ]] || { echo 'root richiesto' >&2; exit 1; }
[[ ${1:-} == --disable-ui && $# -eq 1 ]] || { echo 'Uso: sudo bash uninstall.sh --disable-ui' >&2; exit 2; }
[[ -f /var/lib/iptm-install/installed.json && ! -L /var/lib/iptm-install/installed.json ]] || { echo 'Installazione non riconosciuta' >&2; exit 1; }
[[ ! -e /var/lib/iptm-update-recovery/pending.json && ! -L /var/lib/iptm-update-recovery/pending.json ]] || { echo 'Aggiornamento pendente: recuperarlo prima' >&2; exit 1; }
[[ ! -e /var/lib/iptables-manager/pending.json && ! -L /var/lib/iptables-manager/pending.json ]] || { echo 'Firewall pendente: recuperarlo prima' >&2; exit 1; }
umask 077
exec 9>>/run/iptm-clean-install.lock
flock -n 9
exec 8>>/run/iptm-software-update.lock
flock -n 8
[[ ! -e /var/lib/iptm-update-recovery/pending.json && ! -L /var/lib/iptm-update-recovery/pending.json && ! -e /var/lib/iptables-manager/pending.json && ! -L /var/lib/iptables-manager/pending.json ]] || { echo 'Transazione pendente: recuperarla prima' >&2; exit 1; }
web_user=www-data
if [[ -f /etc/iptm-lighttpd/lighttpd.conf && ! -L /etc/iptm-lighttpd/lighttpd.conf ]]; then
  web_user=iptm-web
else
  [[ -f /etc/apache2/sites-available/iptm.conf && ! -L /etc/apache2/sites-available/iptm.conf ]] || { echo 'Virtual host non riconosciuto' >&2; exit 1; }
fi
if [[ -e /etc/sudoers.d/iptm || -L /etc/sudoers.d/iptm ]]; then
  [[ ! -L /etc/sudoers.d/iptm ]] && cmp -s /etc/sudoers.d/iptm <(printf '# IPTM helper only; dedicated %s account required.\n%s ALL=(root) NOPASSWD: /usr/local/sbin/iptm-helper\n' "$web_user" "$web_user") || { echo 'Sudoers modificato: intervento amministrativo richiesto' >&2; exit 1; }
fi
if [[ -e /var/lib/iptm-https/active.json || -e /etc/systemd/system/iptm-https.service || -L /etc/systemd/system/iptm-https.service ]]; then
  echo 'Disattivare prima il listener HTTPS dalla pagina Aggiornamenti via HTTP o da console.' >&2
  exit 1
fi
if [[ $web_user == iptm-web ]]; then
  systemctl disable --now iptm-lighttpd.service
else
  a2dissite iptm
  apache2ctl configtest
  systemctl reload apache2.service
fi
if [[ -f /etc/sudoers.d/iptm ]]; then rm -- /etc/sudoers.d/iptm; fi
visudo -c
echo 'UI disattivata. Regole, configurazioni, pacchetti, watchdog e recovery conservati.'
