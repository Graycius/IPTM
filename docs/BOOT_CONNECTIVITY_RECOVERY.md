# IPTM: intermittent LAN/VPN connectivity after reboot

## Scope and evidence

A single-NIC gateway can have LAN and Internet egress on the same interface.
The reported generated IPv4 policy permits new LAN TCP/UDP Internet sessions
via IPTM-LAN-EGRESS and explicitly permits the configured WireGuard peer.
It also has scoped MASQUERADE and DNS DNAT. Static rules alone therefore do not
prove that the outage is caused by a deny rule. Other peers require their own
explicit policies; do not broaden them automatically.

The previous boot guard compared total rule counts and INPUT policy. It could
accept a partial restore with missing NAT or FORWARD chain rules, or refuse to
recover when a successful cold-kernel save had no filter table. A full automatic
restore after Docker had initialized could remove Docker runtime chains.
These are independently reproducible defects; the host-specific cause is
not established until a failing boot has been observed.

The fix checks table/chain/target counts, filter policies and critical IPv4 NAT
selectors. A missing filter table requires a separate complete policy-only
observation. This is structural verification, **not** semantic equivalence of
all rules. Restore remains guarded by the shared Apply lock and pending
transaction check, IPSet reconstruction, and successful native restore tests.
The guard is ordered ahead of Docker only when both units are scheduled;
it refuses automatic full repair if Docker runtime chains or an active daemon
are observed. Invalid/unreadable states fail closed, and no broad ACCEPT,
DNS bypass or IPSet placeholder is created. The two families are pre-tested
before writes but separate kernel table commits are not a cross-family atomic
transaction. A failed runtime restore is reported rather than silently
applying an unrelated previous backup.

The existing, byte-for-byte recognized guard unit is migrated after the update
commits. A disabled or missing unit is not enabled by an upgrade, and custom
units/drop-ins are preserved. The explicit setup opt-in still installs/enables
the guard without starting it. Its 15-minute timeout is an upper bound for
existing bounded IPSet recovery operations; healthy checks normally finish much
faster. Never use a repeated automatic retry to flush rules under Docker.

## Capture during the next failed boot (root console/SSH, read only)

Run this **before** restarting or reapplying firewall configuration, and again
after connectivity recovers. No private WireGuard keys are printed.

```bash
date -Is
uptime
systemctl --failed --no-pager
systemctl show iptm-guard.service iptm-ipset.service netfilter-persistent.service docker.service \
  -p Id -p ActiveState -p SubState -p Result -p After -p Before -p ExecMainStatus
journalctl -b -u iptm-guard.service -u iptm-ipset.service -u netfilter-persistent.service \
  -u docker.service -u pihole-FTL.service -u unbound.service -u dnscrypt-proxy.service \
  --no-pager -n 250
sysctl net.ipv4.ip_forward net.ipv4.conf.all.rp_filter
# Substitute the actual local resolver address (the following is a documentation address).
DNS_IP=192.0.2.165
ip -4 address show
ip -4 route show
ip -4 rule show
iptables -V
iptables -w 5 -nvL FORWARD
iptables -w 5 -t nat -nvL
iptables -w 5 -nvL IPTM-LAN-EGRESS
iptables -w 5 -nvL IPTM-WGP-FW
iptables -w 5 -nvL IPTM-BL
iptables -w 5 -nvL IPTM-BLD
ss -lntup '( sport = :53 )'
if command -v dig >/dev/null; then
  dig @"$DNS_IP" example.org +time=2 +tries=1
  dig @"$DNS_IP" example.org +tcp +time=2 +tries=1
fi
journalctl -k -b --no-pager -n 150
```

If the machine has already rebooted, inspect the previous boot with
`journalctl -b -1 -u iptm-guard.service -u netfilter-persistent.service -u iptm-ipset.service -u docker.service --no-pager`
(and equivalent resolver units). Persistent logs must be available.

From affected LAN and authorized VPN clients, compare TCP reachability to a
known external IP with a normal DNS query and an HTTPS request. If IP traffic
works while DNS fails, check resolver binding and upstream availability before
changing firewall policy. If traffic by IP also fails, inspect forward/NAT
counters, default route, client gateway and kernel forwarding. Check for an
unexpected legacy/nft backend or another service replacing the rules; never
flush rules or open FORWARD broadly to diagnose this remotely.

## Validation before release

The mocked tests cover healthy and partial snapshots, missing NAT/DNS selectors,
unverified observations, IPv6, Docker ownership and exact-unit migration.
The existing CI network-namespace lab also exercises actual iptables-save
canonicalization and simulated NAT loss. Run a separate real Debian/DietPi
test with cold boots (at least five), real LAN/WireGuard HTTP(S) and UDP/TCP
DNS, IPv6 where configured, blocked peer/SMTP/DoT/QUIC and IoT/Docker isolation.
This remains mandatory before changing production or publishing a release.
