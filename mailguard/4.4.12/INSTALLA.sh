#!/bin/sh
set -eu
cd "$(dirname "$0")"
exec python3 -B install_4412.py "$@"
