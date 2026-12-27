#!/bin/bash
set -euo pipefail
# All links and sysctls exist only in the outer disposable network namespace.
# The separate mount namespace prevents netns mount propagation to the runner.
work=$(mktemp -d)
trap 'rm -rf "$work"' EXIT
php tests/kernel_fixture.php 4 > "$work/ipv4.rules"
php tests/kernel_fixture.php 6 > "$work/ipv6.rules"
parent=$(readlink /proc/self/ns/net)
sudo unshare --mount --propagation private --net -- bash -euo pipefail -s -- "$parent" "$work" <<'LAB'
test "$(readlink /proc/self/ns/net)" != "$1"
work=$2
ns_a="iptm-a-$$"; ns_b="iptm-b-$$"; ns_q="iptm-q-$$"
cleanup(){ for n in "$ns_a" "$ns_b" "$ns_q"; do ip netns del "$n" 2>/dev/null || true; done; }
trap cleanup EXIT
ip link set lo up
sysctl -qw net.ipv4.ip_forward=1 net.ipv6.conf.all.forwarding=1
for n in "$ns_a" "$ns_b" "$ns_q"; do ip netns add "$n"; ip -n "$n" link set lo up; done
ip link add eth1 type bridge
ip addr add 192.168.1.1/24 dev eth1
ip -6 addr add 2001:db8:1::1/64 dev eth1 nodad
ip link set eth1 up
for spec in "a:$ns_a:20" "b:$ns_b:10"; do
 IFS=: read -r tag ns host <<< "$spec"
 ip link add "v$tag" type veth peer name "p$tag"
 ip link set "v$tag" master eth1
 ip link set "v$tag" up
 ip link set "p$tag" netns "$ns"
 ip -n "$ns" addr add "192.168.1.$host/24" dev "p$tag"
 ip -n "$ns" -6 addr add "2001:db8:1::$host/64" dev "p$tag" nodad
 ip -n "$ns" link set "p$tag" up
 ip -n "$ns" route add default via 192.168.1.1
 ip -n "$ns" -6 route add default via 2001:db8:1::1
done
# Separate routed ingress using the exact interface name of generated policy.
ip link add eth1.20 type veth peer name pq
ip addr add 192.168.20.1/24 dev eth1.20
ip -6 addr add 2001:db8:20::1/64 dev eth1.20 nodad
ip link set eth1.20 up
ip link set pq netns "$ns_q"
ip -n "$ns_q" link set pq address 02:ab:00:00:00:01
ip -n "$ns_q" addr add 192.168.20.2/24 dev pq
ip -n "$ns_q" -6 addr add 2001:db8:20::2/64 dev pq nodad
ip -n "$ns_q" link set pq up
ip -n "$ns_q" route add default via 192.168.20.1
ip -n "$ns_q" -6 route add default via 2001:db8:20::1
# Real canonicalization and partial-restore regression in this disposable
# namespace. Use the single-NIC and WireGuard-shaped fixture from the unit tests;
# no rules on the runner are changed. This does not start systemd or real WireGuard.
python3 -B - <<'PY_BOOT'
import subprocess, sys
sys.path[:0] = ['extensions', 'tests']
from firewall_boot_health_test import SAVED
from firewall_recovery import boot_health
def restore():
    subprocess.run(['iptables-restore', '--wait', '10', '--test'], input=SAVED, check=True)
    subprocess.run(['iptables-restore', '--wait', '10'], input=SAVED, check=True)
def observed():
    return subprocess.check_output(['iptables-save'])
restore()
assert not boot_health(SAVED, observed(), '4'), 'saved syntax must match canonical kernel state'
subprocess.run(['iptables', '-t', 'nat', '-F'], check=True)
assert any('nat/' in reason for reason in boot_health(SAVED, observed(), '4')), 'lost NAT hidden by filter'
restore()
assert not boot_health(SAVED, observed(), '4'), 'restored NAT must be verified'
# The following unrelated fixture must not inherit these custom NAT chains.
subprocess.run(['iptables', '-t', 'nat', '-F'], check=True)
subprocess.run(['iptables', '-t', 'nat', '-X'], check=True)
print('PASS: actual kernel NAT loss detected; canonical saved restore verified.')
PY_BOOT
# Install generated policies (only here). INPUT is allowed for local NDP.
iptables-restore < "$work/ipv4.rules"
ip6tables-restore < "$work/ipv6.rules"
iptables -P INPUT ACCEPT
ip6tables -P INPUT ACCEPT
# Hairpin must not implicitly grant forwarding.
if ip netns exec "$ns_a" ping -n -c1 -W1 192.0.2.10; then exit 1; fi
iptables -A FORWARD -i eth1 -o eth1 -j ACCEPT
ip netns exec "$ns_a" ping -n -c2 -W2 192.0.2.10
# Explicitly permit the routed path only after the generated quarantine hook.
iptables -A FORWARD -i eth1.20 -o eth1 -j ACCEPT
iptables -A FORWARD -i eth1 -o eth1.20 -j ACCEPT
ip6tables -A FORWARD -i eth1.20 -o eth1 -j ACCEPT
ip6tables -A FORWARD -i eth1 -o eth1.20 -j ACCEPT
ip netns exec "$ns_q" ping -n -c2 -W2 192.168.1.10
ip netns exec "$ns_q" ping -6 -n -c2 -W2 2001:db8:1::10
ip -n "$ns_q" link set pq down
ip -n "$ns_q" link set pq address 02:ab:00:00:00:02
ip -n "$ns_q" link set pq up
if ip netns exec "$ns_q" ping -n -c1 -W1 192.168.1.10; then exit 1; fi
if ip netns exec "$ns_q" ping -6 -n -c1 -W1 2001:db8:1::10; then exit 1; fi
echo 'PASS: actual isolated hairpin ICMP; no automatic forwarding grant; dual-stack quarantine permitted and denied sources.'
LAB
