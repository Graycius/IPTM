#!/bin/bash
set -euo pipefail
parent=$(readlink /proc/self/ns/net)
sudo unshare --net -- bash -euo pipefail -s -- "$parent" "$PWD" <<'LAB'
test "$(readlink /proc/self/ns/net)" != "$1"
cd "$2"
ip link set lo up
sysctl -qw net.ipv6.conf.all.forwarding=1
for d in lan0 wan0 wan1 int0;do ip link add "$d" type dummy;ip link set "$d" up;done
ip -6 addr add 2001:db8:1::1/64 dev lan0 nodad
ip -6 addr add 2001:db8:2::1/64 dev wan0 nodad
ip -6 addr add fe80::10/64 dev wan0 nodad
ip -6 addr add 2001:db8:3::1/64 dev wan1 nodad
ip -6 addr add fe80::11/64 dev wan1 nodad
ip -6 addr add 2001:db8:4::1/64 dev int0 nodad
ip -6 route add default via fe80::2 dev wan0
python3 -B - <<'PY'
import sys,json,subprocess
sys.path.insert(0,'extensions')
import network_runtime as m
step={'kind':'pbr6','source':'2001:db8:1::2/128','lan':'lan0','wan':'wan1','gateway':'fe80::3','table':300,'priority':13000}
def run(cmd):return subprocess.check_output(cmd,text=True)
def route(dst,src='2001:db8:1::2'):
    return json.loads(run(['ip','-j','-6','route','get',dst,'from',src,'iif','lan0']))[0]
m.check_pbr6_reservations([step])
commands=m.pbr6_commands(step)
done=[]
try:
    for forward,undo in commands:
        run(forward);done.insert(0,undo)
    assert route('2001:db8:ffff::1')['dev']=='wan1'
    assert route('2001:db8:4::2')['dev']=='int0'
    assert route('2001:db8:ffff::1','2001:db8:1::3')['dev']=='wan0'
    # Drop only the dedicated default, leaving the prohibit rule intact.
    run(commands[1][1]);done.remove(commands[1][1])
    p=subprocess.run(['ip','-6','route','get','2001:db8:ffff::1','from','2001:db8:1::2','iif','lan0'],capture_output=True)
    assert p.returncode!=0, 'unexpected main default fallback'
    assert route('2001:db8:4::2')['dev']=='int0'
finally:
    for undo in done:run(undo)
assert route('2001:db8:ffff::1')['dev']=='wan0'
assert not any(13000<=int(x['priority'])<=13002 for x in json.loads(run(['ip','-j','-6','rule','show'])))
print('PASS: IPv6 PBR kernel lookups, internal preservation, prohibit fallback, exact rollback')
PY
LAB
