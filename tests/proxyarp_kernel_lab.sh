#!/bin/bash
set -euo pipefail
parent=$(readlink /proc/self/ns/net)
sudo unshare --mount --propagation private --net -- bash -euo pipefail -s -- "$parent" "$PWD" <<'LAB'
test "$(readlink /proc/self/ns/net)" != "$1"
cd "$2"
a="iptm-proxy-a-$$";b="iptm-proxy-b-$$"
trap 'ip netns del "$a" 2>/dev/null || true;ip netns del "$b" 2>/dev/null || true' EXIT
ip netns add "$a";ip netns add "$b"
ip link set lo up
ip link add wan0 type veth peer name pa
ip link add lan0 type veth peer name pb
ip link set pa netns "$a";ip link set pb netns "$b"
ip addr add 192.0.2.1/24 dev wan0
ip addr add 198.51.100.1/24 dev lan0
ip link set wan0 up;ip link set lan0 up
ip -n "$a" link set lo up;ip -n "$a" link set pa up;ip -n "$a" addr add 192.0.2.2/24 dev pa
ip -n "$b" link set lo up;ip -n "$b" link set pb up;ip -n "$b" addr add 198.51.100.2/24 dev pb
ip -n "$b" addr add 192.0.2.99/32 dev lo
ip -n "$b" route add default via 198.51.100.1
ip route add default via 192.0.2.2
ip route add 192.0.2.99/32 via 198.51.100.2 dev lan0
sysctl -qw net.ipv4.ip_forward=1 net.ipv4.conf.all.proxy_arp=0 net.ipv4.conf.wan0.proxy_arp=0 net.ipv4.conf.wan0.proxy_arp_pvlan=0
if ip netns exec "$a" ping -n -c1 -W1 192.0.2.99;then exit 1;fi
python3 -B - "$a" <<'PY'
import sys,subprocess
sys.path.insert(0,'extensions')
import network_runtime as m
step=m.validate_proxyarp([{'address':'192.0.2.99','wan':'wan0','downstream':'lan0','upstream_peer':'192.0.2.2'}],m.get_live())[0]
m.check_proxyarp_reservations([step])
forward,undo=m.proxyarp_commands(step)[0]
subprocess.run(forward,check=True)
try:
    assert '192.0.2.99' in m.proxyarp_entries('wan0')
    subprocess.run(['ip','netns','exec',sys.argv[1],'ping','-n','-c','2','-W','2','192.0.2.99'],check=True)
finally:subprocess.run(undo,check=True)
assert '192.0.2.99' not in m.proxyarp_entries('wan0')
subprocess.run(['ip','-n',sys.argv[1],'neigh','flush','dev','pa'],check=True)
assert subprocess.run(['ip','netns','exec',sys.argv[1],'ping','-n','-c','1','-W','1','192.0.2.99']).returncode!=0
print('PASS: routed proxy ARP with real Ethernet neighbor discovery and exact rollback')
PY
LAB
