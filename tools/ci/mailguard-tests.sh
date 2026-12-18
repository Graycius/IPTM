#!/usr/bin/env bash
set -euo pipefail
/usr/bin/python3 -B tests/test_mailguard_4413.py --expected-version 4.4.14 --package "$RUNNER_TEMP/mailguard/MailGuard_Rspamd_4.4.14_UPDATE_SSH.zip"
PLAYWRIGHT_BROWSERS_PATH="$RUNNER_TEMP/mg-chromium" "$RUNNER_TEMP/mg-ui-venv/bin/python" -B tests/test_mailguard_4413_ui.py --expected-version 4.4.14 --package "$RUNNER_TEMP/mailguard/MailGuard_Rspamd_4.4.14_UPDATE_SSH.zip" --browser --output "$RUNNER_TEMP/mg-browser"
out="$RUNNER_TEMP/mailguard"
work="$RUNNER_TEMP/mailguard-lock"
/usr/bin/python3 -m zipfile -e "$out/MailGuard_Rspamd_4.4.14_AGGIORNAMENTO_COMPLETO.zip" "$work"
/usr/bin/python3 -B tests/test_mailguard_4414_setup.py "$out/MailGuard_Rspamd_4.4.14_SETUP_COMPLETO.zip"
sudo -n /usr/bin/python3 -B tests/test_mailguard_4414_lock.py "$work"
sudo -n /usr/bin/python3 -B tests/test_mailguard_4414_deploy.py "$work"
archive=MailGuard_Rspamd_4.4.14_AGGIORNAMENTO_COMPLETO.zip
digest="$(awk -v n="$archive" '$2==n {print $1}' "$out/RELEASE_SHA256SUMS.txt")"
direct=MailGuard_4.4.14_AGGIORNAMENTO_DIRETTO_QA.sh
/usr/bin/python3 -B tools/build_mailguard_4414_direct.py --package "$out/$archive" --expected-sha256 "$digest" --out "$out/$direct" --source-commit "$(git rev-parse HEAD)"
bash -n "$out/$direct"
bash "$out/$direct" --verify-only
python3 - "$out/$direct" "$RUNNER_TEMP/tampered-mailguard-4414.sh" <<'PY'
import sys,pathlib
s=pathlib.Path(sys.argv[1]).read_text()
anchor="<<'MAILGUARD_ARCHIVE_4414'\n"
i=s.index(anchor)+len(anchor)
pathlib.Path(sys.argv[2]).write_text(s[:i]+('A' if s[i]!='A' else 'B')+s[i+1:])
PY
if bash "$RUNNER_TEMP/tampered-mailguard-4414.sh" --verify-only; then echo 'Corrupt payload accepted' >&2; exit 1; fi

(cd "$out" && sha256sum -c RELEASE_SHA256SUMS.txt)
git diff --exit-code
