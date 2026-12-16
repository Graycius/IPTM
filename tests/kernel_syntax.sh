#!/bin/bash
set -euo pipefail
# All restore operations run in a newly-created network namespace.
# No live gateway is used. Syntax validation only, not a traffic test.
work=$(mktemp -d)
trap 'rm -rf "$work"' EXIT
php tests/kernel_fixture.php 4 > "$work/ipv4.rules"
php tests/kernel_fixture.php 6 > "$work/ipv6.rules"
parent=$(readlink /proc/self/ns/net)
sudo unshare --net -- bash -euo pipefail -c '
  test "$(readlink /proc/self/ns/net)" != "$1"
  ip link set lo up
  iptables-restore --test < "$2"
  ip6tables-restore --test < "$3"
  echo "OK: generated quarantine, time ceilings and NAT syntax in isolated kernel namespace"
' _ "$parent" "$work/ipv4.rules" "$work/ipv6.rules"
