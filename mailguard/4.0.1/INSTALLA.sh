#!/bin/sh
set -eu
CDPATH=''
dir=$(cd -- "$(dirname -- "$0")" && pwd)
exec python3 "$dir/install_401.py" --apply --base-package "$dir/BASE_317.zip" --package "$dir/MailGuard_Rspamd_4.0.1_UPDATE_SSH.zip"
