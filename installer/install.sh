#!/bin/bash
set -euo pipefail
export PATH=/usr/sbin:/usr/bin:/sbin:/bin
HERE=$(CDPATH='' cd -- "$(dirname -- "$0")" && pwd -P)
if [[ ${EUID} -ne 0 && ! ( $# -eq 1 && ${1:-} == --verify-only ) ]]; then echo 'Eseguire con sudo bash install.sh' >&2; exit 1; fi
command -v python3 >/dev/null || { echo 'Python 3.11+ richiesto: sudo apt-get install python3' >&2; exit 1; }
exec /usr/bin/python3 -I -B "$HERE/setup/install.py" "$@"
