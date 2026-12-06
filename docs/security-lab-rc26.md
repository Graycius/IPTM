# RC26 — Security lab (development branch)

This change adds an administrator-only, read-only batch to Firewall → Analisi pacchetti. Select the WAN interface, a representative external source, the WAN interface address and explicitly allowed TCP/UDP services. Optional private/ULA source checks are for untrusted WANs only. The batch traces the draft; no packets are sent and no privileges are invoked by the batch. Results are static, not evidence of exposure on the live gateway. Dynamic predicates and incomplete tables yield INDETERMINATO; an illustrative ACCEPT against an expected block remains visible. The digest identifies the tested draft.

Regression: `php installer/setup/test_security_lab.php`. Requires PHP and a source checkout. Not a signed or packaged release. Native update manifest and ZIP packaging have not been regenerated. Kernel namespace tests, actual IPSet, routing, conntrack, fragmentation, IDS/IPS, Docker and live recovery remain outstanding.

## Synthetic kernel fixture

On a disposable Linux VM with iproute2, iptables, ipset and Python 3, run `sudo python3 installer/setup/test_security_namespace.py`. It starts a fresh network namespace, checks that the namespace inode differs and that only loopback is present, and tests fixed local TCP/UDP acceptance and denial for both IP families and an IPSet source match. Exit 0 means every fixture check passed, 1 means a failure/error, 2 means incomplete. It does not import the gateway's draft or contact any external IP. It does not certify kernel behavior of the complete IPTM policy. No privileged web endpoint is added.
