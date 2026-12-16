#!/bin/bash
set -euo pipefail
export DEBIAN_FRONTEND=noninteractive
# Runs only in the ephemeral Debian 13 systemd test container.
test -d /run/systemd/system
mkdir -p /root/test-setup
unzip -q /input/MailGuard_Rspamd_4.4.11_SETUP_COMPLETO.zip -d /root/test-setup
cd /root/test-setup
bash INSTALLA.sh --verify-only
bash INSTALLA.sh --apply --rspamd-ui
systemctl is-active iptm-mailguard.service iptm-mailguard-web.service iptm-rspamd.service iptm-rspamd-redis.service iptm-mailguard-update.timer
test "$(curl -fsS http://127.0.0.1:8787/health-local)" = 'MAILGUARD 4.4.11'
test "$(curl -fsS http://127.0.0.1:8787/health-worker-local)" = 'WORKER OK'
# Real login over the installed reverse proxy, no credential output.
python3 - <<'PY'
import http.client,http.cookies,re,urllib.parse
from pathlib import Path
p=Path('/etc/iptm-mailguard/access.txt').read_text().split('Password: ')[1].strip()
h=http.client.HTTPConnection('127.0.0.1',8443,timeout=10)
h.request('GET','/')
r=h.getresponse();body=r.read().decode();assert r.status==200 and 'Accedi al pannello' in body
cookie=http.cookies.SimpleCookie(r.getheader('Set-Cookie'));c='; '.join(k+'='+v.value for k,v in cookie.items())
csrf=re.search(r'name="csrf" value="([^"]+)"',body).group(1)
h.request('POST','/login',body=urllib.parse.urlencode(dict(username='admin',password=p,csrf=csrf)),headers={'Content-Type':'application/x-www-form-urlencoded','Cookie':c})
r=h.getresponse();r.read();assert r.status==303,r.status
cookie=http.cookies.SimpleCookie(r.getheader('Set-Cookie'));c='; '.join(k+'='+v.value for k,v in cookie.items())
for path,heading in (('/operations','Esiti delle operazioni'),('/advisor','Percorso di apprendimento nativo'),('/training','Spam e addestramento'),('/quarantine','Quarantena')):
    h.request('GET',path,headers={'Cookie':c})
    r=h.getresponse();body=r.read().decode();assert r.status==200 and heading in body,(path,r.status)
print('Login reale via proxy e pagine operative: OK')
PY
# Running the fresh installer twice must fail without modifying the DB.
before=$(sha256sum /var/lib/iptm-mailguard/mailguard.sqlite3)
if bash INSTALLA.sh --apply --rspamd-ui; then echo 'Reinstall accepted'; exit 1; fi
test "$before" = "$(sha256sum /var/lib/iptm-mailguard/mailguard.sqlite3)"
# Update worker, root registry and backup are exercised on the installed host.
mailguard-backup lista
systemctl start iptm-mailguard-update.service
systemctl start iptm-mailguard-backup.service
test -n "$(find /var/backups/iptm-mailguard -name SHA256SUMS.json -print -quit)"
systemctl restart iptm-mailguard.service iptm-mailguard-web.service
for i in $(seq 1 30); do if test "$(curl -fsS http://127.0.0.1:8787/health-worker-local 2>/dev/null || true)" = 'WORKER OK'; then break; fi; sleep 1; done
test "$(curl -fsS http://127.0.0.1:8787/health-worker-local)" = 'WORKER OK'
test "$(curl -fsS http://127.0.0.1:8443/ | grep -c 'Accedi al pannello')" -gt 0
echo 'Fresh Debian 13 systemd integration passed.'
