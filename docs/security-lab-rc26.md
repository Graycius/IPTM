# RC26 — Security lab (development branch)

This change adds an administrator-only, read-only batch to Firewall → Analisi pacchetti. Select the WAN interface, a representative external source, the WAN interface address and explicitly allowed TCP/UDP services. Optional private/ULA source checks are for untrusted WANs only. The batch traces the draft; no packets are sent and no privileges are invoked by the batch. Results are static, not evidence of exposure on the live gateway. Dynamic predicates and incomplete tables yield INDETERMINATO; an illustrative ACCEPT against an expected block remains visible. The digest identifies the tested draft.

Regression: `php installer/setup/test_security_lab.php`. Requires PHP and a source checkout. Not a signed or packaged release. Native update manifest and ZIP packaging have not been regenerated. Kernel namespace tests, actual IPSet, routing, conntrack, fragmentation, IDS/IPS, Docker and live recovery remain outstanding.

## Synthetic kernel fixture

On a disposable Linux VM with iproute2, iptables, ipset and Python 3, run `sudo python3 installer/setup/test_security_namespace.py`. It starts a fresh network namespace, checks that the namespace inode differs and that only loopback is present, and tests fixed local TCP/UDP acceptance and denial for both IP families and an IPSet source match. Exit 0 means every fixture check passed, 1 means a failure/error, 2 means incomplete. It does not import the gateway's draft or contact any external IP. It does not certify kernel behavior of the complete IPTM policy. No privileged web endpoint is added.

## Transit and anti-spoofing checks
The web batch also supports FORWARD with explicit ingress, egress, source and destination; choose the expected allowed services for each directed path. It can compare IoT, LAN, WAN and VPN paths without assuming their topology. Same-interface paths are uncertain (no L2 guarantee). For source-spoof checks use a configured allowed service as a positive control; without one a drop is not proof of source filtering. No network traffic is emitted. The module is now listed in the loader's missing-file preflight. The installed release manifest and ZIP still require regeneration before deployment.

The synthetic namespace also checks a source-filter positive control on a reachable service and real kernel hash:mac staging, swap and rollback membership. MAC membership checks do not test Ethernet frame forwarding or L2 isolation.

## Destination port coverage
Optional interval analysis partitions ports 1–65535 for each of TCP and UDP under a fixed synthetic NEW tuple and source port 49152. It only claims modeled coverage for a strict filter-only subset. Unsupported rules, NAT, dynamic modules, ambiguous paths or exceeded budgets yield no complete coverage. This is not a port scan or kernel proof.

The batch implementation has been consolidated into the existing numbered packet-tracer module, preserving the RC25 native parser's 43-module invariant. No update validator restrictions were relaxed. The release version and manifest have not yet been bumped or rebuilt.

The source-guard test now requires an actually accepted static positive control, not merely a declared exception. The kernel fixture checks TCP sessions established before a synthetic allow-rule removal, and fresh connections to the same listening service afterward, in IPv4 and IPv6. This is not a full conntrack state-space proof.
