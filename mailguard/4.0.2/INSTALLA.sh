#!/bin/bash
set -euo pipefail
cd -- "$(dirname -- "${BASH_SOURCE[0]}")"
exec python3 install_402.py --apply --base-package BASE_401.zip --package MailGuard_Rspamd_4.0.2_UPDATE_SSH.zip
