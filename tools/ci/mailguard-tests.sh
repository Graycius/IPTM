#!/usr/bin/env bash
set -euo pipefail
/usr/bin/python3 -B tests/test_mailguard_4413.py --expected-version 4.4.21 --package "$RUNNER_TEMP/mailguard/MailGuard_Rspamd_4.4.21_UPDATE_SSH.zip"
PLAYWRIGHT_BROWSERS_PATH="$RUNNER_TEMP/mg-chromium" "$RUNNER_TEMP/mg-ui-venv/bin/python" -B tests/test_mailguard_4413_ui.py --expected-version 4.4.21 --package "$RUNNER_TEMP/mailguard/MailGuard_Rspamd_4.4.21_UPDATE_SSH.zip" --browser --output "$RUNNER_TEMP/mg-browser"
out="$RUNNER_TEMP/mailguard"
/usr/bin/python3 -B tests/test_mailguard_4420_updater.py 4.4.20 "$out" 4.4.21
bash tools/ci/mailguard-direct-test.sh 4.4.21 "$out"
(cd "$out" && sha256sum -c RELEASE_SHA256SUMS.txt)
git diff --exit-code
