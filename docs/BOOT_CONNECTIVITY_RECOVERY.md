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

## QoS and firewall ordering

When scheduled together, the units run in this order:
`netfilter-persistent.service` → `iptm-guard.service` → `iptm-qos-policy-restore.service`.
The policy unit also waits directly for netfilter if the guard is disabled.
The guard orders older QoS units too, including installations where an absent
live DSCP chain has deferred the policy migration. Ordering alone does not
enable another service or guarantee that it succeeded.

This avoids competing for the xtables lock during IPv4 restore and prevents a
later guard repair from replacing the QoS `mangle` chain. On an affected host,
exit status 4 is consistent with resource contention; check the journal for
the actual error. After reboot, compare `ExecMainStartTimestampMonotonic`,
`ExecMainExitTimestampMonotonic` and `Result` with `systemctl show` for the
three units. For an active DSCP profile, check its chain and `POSTROUTING`
reference with `iptables -t mangle -S`. Avoid restarting netfilter on a live
gateway to test ordering.

## Startup and DNS

The early DNSCrypt rollback service keeps its original ordering. The firewall
guard runs before Docker and the CrowdSec firewall bouncer. If runtime chains
already exist and a repair is required, automatic restore stops. A complete
live IPSet inventory is validated once under lock. Missing sets still require
a valid cache and a fresh verification after publication.

On completion, the recognized guard queues a separate, non-blocking systemd
unit after the firewall, network-online and participating resolver/runtime
jobs. It does not start disabled resolvers. The observer never reloads services,
changes firewall policy or sends probes to external resolvers directly.
It records the last five distinct boots in a root-only file, including service
results, elapsed oneshot times, IPv4 forwarding, default route, firewall
structure and separate UDP/TCP results. It tests loopback and the first locally
owned IPv4 DNS redirection target. These local checks cannot prove remote
client reachability. A Gravity block triggers one alternative name on the
same resolver and transport. Two blocked names give an inconclusive result.

### Explicit repair for duplicate Unbound root zones

An upgrade never changes the selected upstream. For an existing managed
Pi-hole → Unbound → DNSCrypt stack, confirm the desired profile and reapply
**layered** in DNS settings on a test host, with console access. This may
restart Unbound. The driver parks a recognized single DietPi root DoT file
as dietpi-dot.conf.iptm-disabled, outside the *.conf include. It retains the
standard CA bundle when present. It refuses unknown directives, conflicting
backups and customized managed fragments. A remaining duplicate, even with
exit code zero, aborts the change. Verify DNSSEC AD on the new Unbound path,
Pi-hole resolution on both transports and a single root in list_forwards.
Leaving layered restores the parked file when removing the managed forward.
On a failed transaction the helper attempts to restore the prior configuration,
which can include the original duplicate. Check the result before retrying.
Never remove a custom zone or enable a public DNS fallback automatically.

## Capture during the next failed boot

Before any restart, run as root. The first command shows at most five compact
records. The second filters service errors without kernel packet logs.

~~~bash
python3 - <<'PY'
import json
with open('/var/lib/iptm-boot-health/boots.json') as f:
    for r in json.load(f)['boots'][:5]:
        print(r['utc'], *(f'{k}={r.get(k,"-")}' for k in
              ('forward','route4','rules4','config','53','dnat','5335','5053','iptm-ipset_ms')))
PY
journalctl -b --no-pager -o cat -u iptm-guard -u iptm-boot-health \
  -u iptm-ipset -u netfilter-persistent -p warning -n 6 | cut -c1-160
~~~

Compare real clients from the LAN and authorized VPN. For each, test TCP
connectivity by known reachable external IP, a DNS query to the router over
both UDP and TCP and HTTPS by name. If only DNS fails, compare listener and
upstream results. If the IP also fails, inspect routing and NAT/FORWARD
counters during a new connection. An inactive successful oneshot is expected.
A single successful boot cannot establish the cause of an intermittent outage.

## Validation before production deployment

The mocked tests cover healthy and partial snapshots, missing NAT/DNS selectors,
unverified observations, IPv6, Docker ownership and exact-unit migration.
The existing CI network-namespace lab also exercises actual iptables-save
canonicalization and simulated NAT loss. Run a separate real Debian/DietPi
test with cold boots (at least five), real LAN/WireGuard HTTP(S) and UDP/TCP
DNS, IPv6 where configured, blocked peer/SMTP/DoT/QUIC and IoT/Docker isolation.
These physical tests have not been performed for 7.1.13. A successful CI
build does not establish that the intermittent failure has been resolved on
a particular gateway. Keep the prior configuration and an independent
console available during the field test.
