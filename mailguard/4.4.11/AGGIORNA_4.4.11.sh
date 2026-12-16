#!/bin/bash
set -euo pipefail
umask 077
if [ "$(id -u)" -ne 0 ]; then echo "Eseguire come root." >&2; exit 1; fi
VERSION=4.4.11
BASE="https://github.com/Graycius/IPTM/releases/download/mailguard-v$VERSION"
PKG="MailGuard_Rspamd_4.4.11_AGGIORNAMENTO_COMPLETO.zip"
TMP=$(mktemp -d)
trap 'rm -rf -- "$TMP"' EXIT
cd "$TMP"
curl --proto '=https' --proto-redir '=https' -fLsS --retry 3 --connect-timeout 15 --max-time 180 "$BASE/RELEASE_SHA256SUMS.txt" -o SHA256SUMS.txt
curl --proto '=https' --proto-redir '=https' -fLsS --retry 3 --connect-timeout 15 --max-time 180 "$BASE/$PKG" -o "$PKG"
awk -v f="$PKG" '$2 == f && length($1)==64 && $1 ~ /^[0-9a-f]+$/ {print}' SHA256SUMS.txt > verifica.txt
test "$(wc -l < verifica.txt)" -eq 1
sha256sum -c verifica.txt
python3 - "$PKG" <<'PY'
import pathlib,sys,stat,zipfile
with zipfile.ZipFile(sys.argv[1]) as z:
    infos=z.infolist()
    assert len(infos)<=100 and len({i.filename for i in infos})==len(infos)
    assert sum(i.file_size for i in infos)<16*1024*1024
    for i in infos:
        p=pathlib.PurePosixPath(i.filename)
        assert not p.is_absolute() and '..' not in p.parts and '\\' not in i.filename and not i.is_dir()
        assert stat.S_IFMT(i.external_attr>>16) in (0,stat.S_IFREG)
    assert z.testzip() is None
    z.extractall('setup')
PY
cd setup
python3 install_4411.py --verify-only
bash INSTALLA.sh
grep -E "^VERSION *= *['\"]4[.]4[.]11['\"]" /opt/iptm-mailguard/mailguard.py
systemctl is-active iptm-mailguard.service
echo "MailGuard 4.4.11: installazione e controllo servizio completati."
