#!/usr/bin/env bash
# Common verification for the standalone QA updaters; never applies an update.
set -euo pipefail

version="${1:?MailGuard version required}"
out="${2:?Package directory required}"
case "$version" in
    4.4.13|4.4.14|4.4.15|4.4.16|4.4.17|4.4.18|4.4.19|4.4.20|4.4.21|4.4.22) ;;
    *) echo "Unsupported QA updater version: $version" >&2; exit 2 ;;
esac
compact="${version//./}"
archive="MailGuard_Rspamd_${version}_AGGIORNAMENTO_COMPLETO.zip"
direct="MailGuard_${version}_AGGIORNAMENTO_DIRETTO_QA.sh"
args=()
if [ "$version" != 4.4.13 ]; then
    digest="$(awk -v n="$archive" '$2==n {print $1}' "$out/RELEASE_SHA256SUMS.txt")"
    args=(--expected-sha256 "$digest")
fi
/usr/bin/python3 -B "tools/build_mailguard_${compact}_direct.py" \
    --package "$out/$archive" --out "$out/$direct" \
    --source-commit "$(git rev-parse HEAD)" "${args[@]}"
bash -n "$out/$direct"
bash "$out/$direct" --verify-only
tampered="$(mktemp "$RUNNER_TEMP/tampered-mailguard.XXXXXXXX")"
trap 'rm -f -- "$tampered"' EXIT
/usr/bin/python3 - "$out/$direct" "$tampered" "$compact" <<'PY'
import sys
from pathlib import Path

source = Path(sys.argv[1]).read_text()
anchor = f"<<'MAILGUARD_ARCHIVE_{sys.argv[3]}'\n"
index = source.index(anchor) + len(anchor)
Path(sys.argv[2]).write_text(source[:index] + ('A' if source[index] != 'A' else 'B') + source[index + 1:])
PY
if bash "$tampered" --verify-only; then
    echo 'Corrupt payload accepted' >&2
    exit 1
fi
