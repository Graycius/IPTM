#!/bin/bash
set -euo pipefail
parent=$(readlink /proc/self/ns/net)
sudo unshare --net -- bash -euo pipefail -s -- "$parent" "$PWD" <<'LAB'
test "$(readlink /proc/self/ns/net)" != "$1"
cd "$2"
ip link set lo up
# Load conntrack hooks and enable accounting only within this test namespace.
iptables -A OUTPUT -p udp -m conntrack --ctstate NEW,ESTABLISHED -j ACCEPT
ip6tables -A OUTPUT -p udp -m conntrack --ctstate NEW,ESTABLISHED -j ACCEPT
sysctl -qw net.netfilter.nf_conntrack_acct=1
python3 -B tests/ipfix_kernel_event.py
LAB
