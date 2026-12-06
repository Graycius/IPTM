#!/bin/bash
set -euo pipefail
work=$(mktemp -d)
trap 'rm -rf "$work"' EXIT
# Render the real application compiler's fragments, never a hand-written test config.
php -r '
require "modules/40_multinic_pages.php";
$p=iptm_plan_vrrp(["family"=>4,"interface"=>"lan0","node_a"=>"192.0.2.2","node_b"=>"192.0.2.3","vip"=>"192.0.2.1/24","vrid"=>71]);
foreach($p["rows"] as $i=>$row)file_put_contents($argv[1]."/".$i.".conf",$row[1]);
' "$work"
parent=$(readlink /proc/self/ns/net)
sudo unshare --mount --propagation private --net -- bash -euo pipefail -s -- "$parent" "$work" <<'LAB'
test "$(readlink /proc/self/ns/net)" != "$1"
work=$2
ns_a="iptm-ha-a-$$";ns_b="iptm-ha-b-$$"
a='';b=''
cleanup(){
  for p in "$a" "$b";do if [[ -n "$p" ]];then kill "$p" 2>/dev/null || true;wait "$p" 2>/dev/null || true;fi;done
  for n in "$ns_a" "$ns_b";do ip netns del "$n" 2>/dev/null || true;done
}
trap cleanup EXIT
ip link add labbr type bridge
ip link set labbr up
for spec in "a:$ns_a:2" "b:$ns_b:3";do
 IFS=: read -r tag ns host <<< "$spec"
 ip netns add "$ns";ip -n "$ns" link set lo up
 ip link add "v$tag" type veth peer name "p$tag"
 ip link set "v$tag" master labbr;ip link set "v$tag" up
 ip link set "p$tag" netns "$ns"
 ip -n "$ns" link set "p$tag" name lan0
 ip -n "$ns" addr add "192.0.2.$host/24" dev lan0
 ip -n "$ns" link set lan0 up
done
# Separate PID files and foreground processes, isolated namespaces.
ip netns exec "$ns_a" keepalived -t -f "$work/0.conf"
ip netns exec "$ns_b" keepalived -t -f "$work/1.conf"
ip netns exec "$ns_a" keepalived -n -l -P -f "$work/0.conf" -p "$work/a.pid" -r "$work/ar.pid" -c "$work/ac.pid" -b "$work/ab.pid" >"$work/a.log" 2>&1 & a=$!
ip netns exec "$ns_b" keepalived -n -l -P -f "$work/1.conf" -p "$work/b.pid" -r "$work/br.pid" -c "$work/bc.pid" -b "$work/bb.pid" >"$work/b.log" 2>&1 & b=$!
has_vip(){ ip -n "$1" -4 -o addr show dev lan0 | grep -q ' 192\.0\.2\.1/24 '; }
for i in {1..20};do
 if has_vip "$ns_a" && ! has_vip "$ns_b";then break;fi
 sleep 1
done
if ! has_vip "$ns_a" || has_vip "$ns_b";then cat "$work/a.log" "$work/b.log";exit 1;fi
# Simulated loss of active node's link, not an orderly stop.
ip -n "$ns_a" link set lan0 down
for i in {1..20};do
 if has_vip "$ns_b";then break;fi
 sleep 1
done
if ! has_vip "$ns_b";then cat "$work/a.log" "$work/b.log";exit 1;fi
ip -n "$ns_a" link set lan0 up
sleep 5
if has_vip "$ns_a" || ! has_vip "$ns_b";then cat "$work/a.log" "$work/b.log";exit 1;fi
echo 'PASS: Keepalived real IPv4 VIP takeover on link failure, no preemption on recovery, isolated namespaces.'
LAB
