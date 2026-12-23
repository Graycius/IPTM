#!/usr/bin/env bash
set -euo pipefail
umask 077
exec /usr/bin/python3 -I -B "$(dirname -- "$0")/aggiorna_mailguard.py" "$@"
