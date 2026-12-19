#!/usr/bin/env bash
set -euo pipefail
/usr/bin/python3 -B tests/test_mailguard_4413.py --expected-version 4.4.15 --package "$RUNNER_TEMP/mailguard/MailGuard_Rspamd_4.4.15_UPDATE_SSH.zip"
PLAYWRIGHT_BROWSERS_PATH="$RUNNER_TEMP/mg-chromium" "$RUNNER_TEMP/mg-ui-venv/bin/python" -B tests/test_mailguard_4413_ui.py --expected-version 4.4.15 --package "$RUNNER_TEMP/mailguard/MailGuard_Rspamd_4.4.15_UPDATE_SSH.zip" --browser --output "$RUNNER_TEMP/mg-browser"
out="$RUNNER_TEMP/mailguard"
work="$RUNNER_TEMP/mailguard-lock"
/usr/bin/python3 -m zipfile -e "$out/MailGuard_Rspamd_4.4.15_AGGIORNAMENTO_COMPLETO.zip" "$work"
/usr/bin/python3 -B tests/test_mailguard_4415_setup.py "$out/MailGuard_Rspamd_4.4.15_SETUP_COMPLETO.zip"
sudo -n /usr/bin/python3 -B tests/test_mailguard_4415_lock.py "$work"
sudo -n /usr/bin/python3 -B tests/test_mailguard_4415_deploy.py "$work"
bash tools/ci/mailguard-direct-test.sh 4.4.15 "$out"

(cd "$out" && sha256sum -c RELEASE_SHA256SUMS.txt)
git diff --exit-code
