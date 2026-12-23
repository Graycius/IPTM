#!/bin/sh
set -eu
cd "$(dirname "$0")"
exec python3 -B install_4421.py "$@"
