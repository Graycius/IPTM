#!/bin/bash
set -euo pipefail
cd -- "$(dirname -- "${BASH_SOURCE[0]}")"
exec python3 install_403_from401.py --apply --base-package BASE_402.zip --package MailGuard_Rspamd_4.0.3_UPDATE_SSH.zip
