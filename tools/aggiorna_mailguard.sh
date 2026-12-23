#!/usr/bin/env bash
# Aggiorna MailGuard scaricando da shell il pacchetto ufficiale
# AGGIORNAMENTO_COMPLETO dalla release GitHub, con i controlli che bloccavano
# l'aggiornamento 4.4.17 -> 4.4.18:
#   - registro known4411.json oltre il limite (1024 byte nei pacchetti vecchi;
#     4.4.19+ usa 64 KiB). Se supera il limite viene ricompattato, con backup.
#   - lock rimasti dopo un'operazione interrotta (/run/iptm-software-update.lock,
#     /run/lock/iptm-mailguard-retention.lock);
#   - unita' systemd in stato failed;
#   - marker di manutenzione, richieste pendenti o guard di backup orfani.
# Le riparazioni possibili sono attive per default, con backup; --no-fix-registry
# e --no-fix-markers le disattivano.
# Prima dell'installazione crea un backup di stato, configurazione e registro.
#
# Uso:
#   sudo bash tools/aggiorna_mailguard.sh [--version X.Y.Z] [--yes]
#        [--no-fix-registry] [--no-fix-markers] [--dry-run] [--keep]
#        [--resolve HOST:IP]
#
# Senza --version usa l'ultima release mailguard-v* pubblicata su GitHub.
# --resolve forza l'IP di un host (es. github.com o objects.githubusercontent.com)
# quando il DNS risolve un indirizzo che non risponde; ripetibile.
# Senza --resolve, se github.com non risponde lo script prova in automatico
# gli edge noti 140.82.112.3, 140.82.113.3 e 140.82.114.3.
set -Eeuo pipefail
umask 077

REPO=Graycius/IPTM
VERSION=
ASSUME_YES=0
FIX_REGISTRY=1
FIX_MARKERS=1
DRY_RUN=0
KEEP=0
RESOLVE=()
# Edge GitHub noti che rispondono quando il DNS restituisce un IP irraggiungibile.
EDGE_IPS=(140.82.112.3 140.82.113.3 140.82.114.3)

APP_DIR=/opt/iptm-mailguard
CONFIG_DIR=/etc/iptm-mailguard
STATE=/var/lib/iptm-mailguard
UPDATE_ROOT=/var/lib/iptm-mailguard-update
INSTALL_DIR=/usr/local/lib/iptm-mailguard-backup
BACKUP_ROOT=/var/backups/iptm-mailguard
SHARED_LOCK=/run/iptm-software-update.lock
RETENTION_LOCK=/run/lock/iptm-mailguard-retention.lock
BACKUP_GUARD=/run/iptm-mailguard-backup-v311.json

say() { printf '%s\n' "$*"; }
die() { printf 'ERRORE: %s\n' "$*" >&2; exit 1; }
on_error() {
    local rc=$?
    printf 'ERRORE (exit %s) al comando: %s\n' "$rc" "$BASH_COMMAND" >&2
    exit "$rc"
}
trap on_error ERR

usage() {
    sed -n '2,/^set /p' "$0" | sed '$d' | sed 's/^# \{0,1\}//'
}

while [ "$#" -gt 0 ]; do
    case "$1" in
        --version) [ "$#" -ge 2 ] || die "--version richiede un valore"; VERSION=$2; shift 2 ;;
        --yes) ASSUME_YES=1; shift ;;
        --fix-registry) FIX_REGISTRY=1; shift ;;
        --no-fix-registry) FIX_REGISTRY=0; shift ;;
        --fix-markers) FIX_MARKERS=1; shift ;;
        --no-fix-markers) FIX_MARKERS=0; shift ;;
        --dry-run) DRY_RUN=1; shift ;;
        --keep) KEEP=1; shift ;;
        --resolve) [ "$#" -ge 2 ] || die "--resolve richiede HOST:IP"; RESOLVE+=("$2"); shift 2 ;;
        -h|--help) usage; exit 0 ;;
        *) die "Argomento non riconosciuto: $1 (usa --help)" ;;
    esac
done

[ "$(id -u)" -eq 0 ] || die "Esegui come root: sudo bash $0"
for tool in curl unzip sha256sum flock python3 systemctl; do
    command -v "$tool" >/dev/null 2>&1 || die "Strumento richiesto non trovato: $tool"
done

CURL_ARGS=(--connect-timeout 8 --retry 2 --retry-delay 2)
if curl --help all 2>/dev/null | grep -F -- '--retry-all-errors' >/dev/null; then
    CURL_ARGS+=(--retry-all-errors)
fi
AUTO_EDGE=1
for entry in "${RESOLVE[@]}"; do
    host=${entry%%:*}
    ip=${entry#*:}
    [ -n "$host" ] && [ -n "$ip" ] && [ "$host" != "$entry" ] ||
        die "--resolve attende HOST:IP, ricevuto: $entry"
    [ "$host" = github.com ] && AUTO_EDGE=0
    CURL_ARGS+=(--resolve "$host:443:$ip")
done

WORK=$(mktemp -d /var/tmp/mailguard-update.XXXXXX)
cleanup() {
    local rc=$?
    if [ "$KEEP" -eq 0 ] && [ "$rc" -eq 0 ]; then
        rm -rf -- "$WORK"
    else
        say "Directory di lavoro conservata: $WORK"
    fi
}
trap cleanup EXIT

resolve_version() {
    [ -n "$VERSION" ] && return 0
    local json
    say "Cerco l'ultima release MailGuard pubblicata su GitHub..."
    json=$(curl -fsS "${CURL_ARGS[@]}" --max-time 30 \
        -H 'Accept: application/vnd.github+json' -H 'User-Agent: mailguard-updater' \
        "https://api.github.com/repos/$REPO/releases?per_page=100") ||
        die "Release GitHub non raggiungibili: indica --version X.Y.Z"
    VERSION=$(printf '%s' "$json" | python3 -c '
import json, sys
best = None
for item in json.load(sys.stdin):
    tag = item.get("tag_name", "")
    if not tag.startswith("mailguard-v"):
        continue
    value = tag[len("mailguard-v"):]
    parts = value.split(".")
    if parts and all(part.isdigit() for part in parts):
        key = tuple(int(part) for part in parts)
        if best is None or key > best[0]:
            best = (key, value)
print(best[1] if best else "")
')
    [ -n "$VERSION" ] || die "Nessuna release mailguard-v* trovata: indica --version X.Y.Z"
    say "Ultima release MailGuard: $VERSION"
}

host_ips() {
    local host=$1
    [ "$host" = github.com ] && printf '%s\n' "${EDGE_IPS[@]}"
    python3 - "$host" 2>/dev/null <<'PY' | tr -d '\r' || true
import socket
import sys

try:
    infos = socket.getaddrinfo(sys.argv[1], 443, family=socket.AF_INET)
except OSError:
    sys.exit(0)
for ip in sorted({info[4][0] for info in infos}):
    print(ip)
PY
}

host_alive() {
    local host=$1 ip=$2 code
    code=$(curl -s -o /dev/null -w '%{http_code}' --connect-timeout 6 --max-time 12 \
        --resolve "$host:443:$ip" "https://$host/" 2>/dev/null || true)
    [ -n "$code" ] && [ "$code" != 000 ]
}

probe_host() {
    local host=$1 host_ip
    for host_ip in $(host_ips "$host"); do
        if host_alive "$host" "$host_ip"; then
            CURL_ARGS+=(--resolve "$host:443:$host_ip")
            say "Uso --resolve $host:443:$host_ip"
            return 0
        fi
    done
    say "Nessun IP raggiungibile per $host: prova manualmente con --resolve $host:443:IP"
    return 1
}

download() {
    local base="https://github.com/$REPO/releases/download/mailguard-v$VERSION"
    local url="$base/RELEASE_SHA256SUMS.txt" host
    ZIP="MailGuard_Rspamd_${VERSION}_AGGIORNAMENTO_COMPLETO.zip"
    say "Scarico l'elenco checksum dalla release mailguard-v$VERSION..."
    rm -f -- "$WORK/RELEASE_SHA256SUMS.txt"
    if ! curl -fsSL "${CURL_ARGS[@]}" --max-time 120 \
        -o "$WORK/RELEASE_SHA256SUMS.txt" "$url"; then
        say "Connessione a GitHub non riuscita: cerco un edge raggiungibile..."
        for host in github.com release-assets.githubusercontent.com; do
            if [ "$host" != github.com ] || [ "$AUTO_EDGE" -eq 1 ]; then
                probe_host "$host" || true
            fi
        done
        rm -f -- "$WORK/RELEASE_SHA256SUMS.txt"
        curl -fsSL "${CURL_ARGS[@]}" --max-time 120 \
            -o "$WORK/RELEASE_SHA256SUMS.txt" "$url" || true
    fi
    grep -qF "$ZIP" "$WORK/RELEASE_SHA256SUMS.txt" 2>/dev/null ||
        die "Download dell'elenco checksum fallito: controlla rete/DNS verso github.com (puoi forzare l'IP con --resolve github.com:443:IP)"
    say "Scarico $ZIP..."
    curl -fL "${CURL_ARGS[@]}" --max-time 900 \
        -o "$WORK/$ZIP" "$base/$ZIP" ||
        die "Download del pacchetto fallito: controlla rete/DNS verso github.com e objects.githubusercontent.com; con un IP raggiungibile ripeti con --resolve github.com:443:IP"
}

verify() {
    local expected actual
    expected=$(awk -v name="$ZIP" '$2 == name { print $1 }' "$WORK/RELEASE_SHA256SUMS.txt")
    [ "${#expected}" -eq 64 ] || die "Checksum ufficiale assente per $ZIP"
    actual=$(sha256sum "$WORK/$ZIP" | awk '{ print $1 }')
    [ "$expected" = "$actual" ] || die "Checksum non corrispondente: atteso $expected, ottenuto $actual"
    unzip -tq "$WORK/$ZIP" >/dev/null || die "Archivio ZIP danneggiato"
    say "Checksum e archivio verificati: $actual"
}

preflight() {
    local available processes

    available=$(df -Pk /var/tmp | awk 'NR == 2 { print $4 }')
    [ "${available:-0}" -ge 300000 ] || die "Spazio libero insufficiente in /var/tmp (${available} KB, servono 300 MB)"

    processes=$(pgrep -af 'full_update|install_44|mailguard-backup' || true)
    if [ -n "$processes" ]; then
        say "Attendo la fine delle operazioni MailGuard in corso..."
        local waited=0
        while [ "$waited" -lt 120 ] && pgrep -f 'full_update|install_44|mailguard-backup' >/dev/null; do
            sleep 5
            waited=$((waited + 5))
        done
        pgrep -f 'full_update|install_44|mailguard-backup' >/dev/null &&
            die "Operazione MailGuard ancora in corso dopo 120 s: riprova piu' tardi"
    fi

    TIMER_WAS_ACTIVE=$(systemctl is-active iptm-mailguard-update.timer 2>/dev/null || true)
    systemctl stop iptm-mailguard-update.timer 2>/dev/null || true
    systemctl reset-failed iptm-mailguard-update.service 2>/dev/null || true

    free_lock "$SHARED_LOCK"
    free_lock "$RETENTION_LOCK"

    local registry="$INSTALL_DIR/known4411.json" limit=1024 size
    unzip -p "$WORK/$ZIP" backup_admin.py > "$WORK/backup_admin.py" ||
        die "backup_admin.py assente nel pacchetto"
    if grep -q 'st_size<=65536' "$WORK/backup_admin.py"; then
        limit=65536
        say "Il pacchetto contiene il limite registro corretto (64 KiB)."
    else
        say "Il pacchetto usa ancora il limite registro di 1024 byte."
    fi
    if [ -f "$registry" ]; then
        size=$(stat -c %s "$registry")
        if [ "$size" -gt "$limit" ]; then
            [ "$FIX_REGISTRY" -eq 1 ] ||
                die "Registro $registry di $size byte oltre il limite $limit: usa la 4.4.19 o ripeti con --fix-registry"
            cp -a "$registry" "$WORK/known4411.json.bak"
            python3 - "$registry" <<'PY'
import json
import sys

path = sys.argv[1]
with open(path, encoding="utf-8") as stream:
    data = json.load(stream)
with open(path, "w", encoding="utf-8", newline="") as stream:
    stream.write(json.dumps(data, separators=(",", ":")))
PY
            size=$(stat -c %s "$registry")
            [ "$size" -le "$limit" ] ||
                die "Registro ancora $size byte dopo la compattazione (limite $limit): aggiorna alla 4.4.19"
            say "Registro compattato: $size byte (backup in $WORK/known4411.json.bak)."
        else
            say "Registro known4411.json: $size byte (limite $limit)."
        fi
    fi

    local markers=() marker
    while IFS= read -r marker; do
        [ -n "$marker" ] && markers+=("$marker")
    done < <(find "$STATE" "$UPDATE_ROOT" "$INSTALL_DIR" -maxdepth 2 -name 'maintenance*' -print 2>/dev/null || true)
    for marker in "$BACKUP_GUARD" "$UPDATE_ROOT/pending.json" "$STATE/update-request.json"; do
        if [ -e "$marker" ]; then markers+=("$marker"); fi
    done
    if [ "${#markers[@]}" -gt 0 ]; then
        if [ "$FIX_MARKERS" -eq 1 ]; then
            mkdir -p "$WORK/markers"
            for marker in "${markers[@]}"; do
                cp -a "$marker" "$WORK/markers/"
                rm -rf -- "$marker"
                say "Rimosso marker o richiesta orfana: $marker"
            done
        else
            say "ATTENZIONE: marker di manutenzione o richieste pendenti presenti:"
            printf '  %s\n' "${markers[@]}"
            say "  Ripeti con --fix-markers se nessun aggiornamento e' in corso."
        fi
    fi
    if compgen -G "$INSTALL_DIR/admin-txn*" >/dev/null; then
        say "ATTENZIONE: transazione amministrativa interrotta in $INSTALL_DIR:"
        say "  controlla 'mailguard-backup stato' prima di procedere."
    fi
    systemctl list-units --failed 'iptm-*' --no-legend 2>/dev/null || true
}

free_lock() {
    local lock=$1
    [ -e "$lock" ] || return 0
    if flock -n "$lock" true 2>/dev/null; then
        say "Rimuovo lock inattivo: $lock"
        rm -f -- "$lock"
    else
        die "Lock attivo: $lock (attendere la fine dell'operazione)"
    fi
}

backup() {
    local stamp backup existing=() path
    stamp=$(date +%Y%m%d-%H%M%S)
    backup="$BACKUP_ROOT/pre-update-$stamp-$VERSION.tar.gz"
    if [ ! -d "$BACKUP_ROOT" ]; then
        mkdir -p -- "${BACKUP_ROOT%/*}"
        mkdir -m 0700 -- "$BACKUP_ROOT"
    fi
    for path in "$STATE" "$CONFIG_DIR" "$UPDATE_ROOT" "$INSTALL_DIR" "$APP_DIR"; do
        [ -e "$path" ] && existing+=("${path#/}")
    done
    [ "${#existing[@]}" -gt 0 ] || die "Nessun dato MailGuard da salvare"
    tar -C / -czf "$backup" --ignore-failed-read "${existing[@]}" 2>/dev/null || true
    [ -s "$backup" ] || die "Backup non creato"
    say "Backup creato: $backup"
}

confirm() {
    [ "$ASSUME_YES" -eq 1 ] && return 0
    [ -t 0 ] || die "Conferma richiesta: usa --yes in esecuzione non interattiva"
    local answer
    read -r -p "Procedo con l'aggiornamento a MailGuard $VERSION? [s/N] " answer
    case "$answer" in
        s|S|si|Si|SI) ;;
        *) die "Annullato." ;;
    esac
}

installed_version() {
    grep -oE 'VERSION *= *"[0-9]+\.[0-9]+\.[0-9]+"' "$APP_DIR/mailguard.py" 2>/dev/null |
        head -n 1 | grep -oE '[0-9]+\.[0-9]+\.[0-9]+' || true
}

resolve_version
download
verify
preflight
backup
say ""
say "Pacchetto: $WORK/$ZIP"
say "Installazione: $APP_DIR (versione attuale: $(installed_version || echo '?'))"
confirm
[ "$DRY_RUN" -eq 1 ] && { say "Dry run: nessuna installazione eseguita."; exit 0; }

FAILED=0
mkdir -p "$WORK/pkg" || { say "ERRORE: impossibile creare $WORK/pkg"; FAILED=1; }
if [ "$FAILED" -eq 0 ] && ! unzip -q "$WORK/$ZIP" -d "$WORK/pkg"; then
    say "ERRORE: estrazione del pacchetto fallita"
    FAILED=1
fi
if [ "$FAILED" -eq 0 ] && ! ( cd "$WORK/pkg" && bash INSTALLA.sh --apply ); then
    say "ERRORE: installazione fallita; consulta 'mailguardctl logs'"
    FAILED=1
fi

[ "$TIMER_WAS_ACTIVE" = active ] && systemctl start iptm-mailguard-update.timer 2>/dev/null || true
say ""
say "Versione installata: $(installed_version || echo '?')"
if [ "$(installed_version)" != "$VERSION" ]; then
    say "ATTENZIONE: la versione installata non coincide con $VERSION; controlla 'mailguardctl status'."
    FAILED=1
fi
systemctl is-active --quiet iptm-mailguard.service || say "ATTENZIONE: iptm-mailguard.service non attivo; esegui 'mailguardctl status'."
if [ "$FAILED" -ne 0 ]; then
    say "Aggiornamento NON completato."
    exit 1
fi
say "Aggiornamento completato."
