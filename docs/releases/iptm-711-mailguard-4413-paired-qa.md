# IPTM 7.1.1 + MailGuard 4.4.13 — paired QA

The integrated candidate combines the full, disjoint source changes of PR #76
(`ef2cb9bc2ad6adcd8d6206586a853aadffb1c1d4`) and PR #77 (`7a37f538950531f75f3a18a2d34f612cabd3741f`) against
`6f674f0c83a1820a8848ee7cf5fac8ee54cbabb9`. No native manifest member, MailGuard runtime module,
historical release ZIP, HTTP transport, dependency or LDAP data is changed
by this consolidation. The additional changes are tests, a read-only package
integrity verifier, CI wiring and documentation.

## Verified independent candidates

- IPTM run 49925754106: build, kernel regression, native tests, HTTP, Chromium.
- IPTM run 49925754074: CodeQL gate passed.
- MailGuard run 49995123233: build, SQLite/HTTP concurrency, Chromium desktop
  and mobile, previous web updater, package integrity.
- MailGuard run 49995123348: CodeQL gate passed; 37 individually reviewed
  findings, zero new/moved findings, zero open alerts reported by the API.

The combined tree must repeat all relevant gates. The integration step builds
both candidates on that same checkout, verifies the 129 native members, the
29 MailGuard modules and exact common core against source, then runs the real
paired advisory adapter regression with MailGuard 4.4.13. The existing
4.4.12 regression is retained. The generic and MailGuard CodeQL audits retain
all queries; only the byte-identical historical installer finding is carried
forward by explicit hash verification.

## Release gate

QA success is not a production certificate. Do not publish these artifacts
as a stable release or apply them on the live gateway before physical
DietPi/Atom N450 validation, connectivity and rollback, real IMAP/Rspamd/Redis,
service correlation and measured resource/latency checks. The complete
stateful digital twin and exhaustive WCAG assessment are not claimed.
Existing main and released assets are deliberately unchanged.

## Declared service impact extension

The new IPv4 FILTER comparison derives scoped TCP SYN/UDP NEW/ORIGINAL regions from explicit managed grant sections in either policy. It distinguishes management, DNS, WireGuard, DHCP/discovery, MailGuard/Rspamd, software and transit grants. Exact IPTM app metadata is normalized for verdict-only modeling; no generated rule changes. Both sides are compared under the common partition, with concrete representative counterexamples and separate unknown and pending coverage. A bounded round-robin scheduler considers at most 64 grants, 50,000 work units by default and a cooperative 750 ms time budget. Unknown target/match, broad grants and unmodeled dependencies remain unknown. Scope counts may overlap and are not counts of real packets or service availability.

The report is shown in explicit live-vs-draft audit and guided preview. A modeled loss in a declared management grant blocks guided trial; any modeled scoped difference blocks an equivalence-only proposal. The existing preflight, authorization, revalidation, native test and rollback remain in force. The comparison is rerun at trial preflight; no automatic permit, route change or service probe is made. It does not certify DNS availability, provider IMAP, actual NAT/routing, dynamic IPSet, L2, QoS or IPv6 service continuity. The new tests and five existing PHP suites passed locally; full CI of this revision is required.

## Dual-stack service comparison and dependency findings

IPv6 service scopes are derived from direct rule predicates (the IPv6 generator has different markers), not guessed from IPv4 sections. SSH is attributed only with the explicit configured IPv6 LAN/interface and port; WireGuard uses the configured tunnel/listener and interface, DNS the declared port, DHCPv6 the explicit transport pair. Generic ports are not attributed to an application without a tag. Broad scoped NEW forwarding grants are projected over TCP SYN/UDP; other protocols, indirect/custom-chain grants and implicit ACCEPT policies are counted outside coverage. Exact generated ICMPv6 hop-limit/echo and IPTM6-SSH recent matches keep their statically necessary predicate but their verdict is UNKNOWN within that subset, so unrelated transport classes are not masked. Unsupported dynamic matches are not silently removed from the model. IPv6 scope results are read-only; existing IPv6 apply, native tests and rollback remain separate. IPv4 guided trial guards are unchanged.

Known FILTER differences now feed the problem groups as revision-bound advisory findings with priority, witness, expected outcome and direct dependency checks from the typed system model. Configured flags and sampled observations never imply a demonstrated outage or authorization; no change is automatically compiled from a loss/gain without a supported, selected native action. Each family is evaluated once per explicit audit, with the existing work and cooperative time limits. Local validation: seven PHP suites, including 80 previous and 32 independent IPv6 policy pairs, manifest (129), all native PHP/Python syntax, original 7.1.0 package parser and 34 offline setup tests. New full CI is required; real hardware, ICMPv6 reachability, actual service paths/NAT/conntrack and exhaustive WCAG remain unverified. MailGuard candidate unchanged.

## Local operational dependency correlation

Genietto can explicitly request the existing compatibility readiness report. It reuses the same probes (including the existing optional local DNS queries, which can update resolver caches); no new command or resident service is introduced. The typed snapshot separates unit status, DNS reply, CrowdSec references and registrations, NFQUEUE and local transaction markers. The consumer requires the same boot, valid timestamps, a capture of at most 30 seconds and age of at most 60 seconds. Missing or malformed values remain unknown; inactive optional components are not declared failures. Only valid service FILTER comparisons are associated, and the report explicitly disclaims causal attribution, provider availability and end-to-end reachability. No trial authorization, configuration or mailbox operations are performed by this feature.

The local tests exercise the real report producer with mocked service probes and the actual PHP consumer, including rejection of stale/malformed observations, grouping, and revision-bound identifiers. Full CI is still required. Physical gateway, DNSCrypt and WireGuard availability, full stateful paths, and provider tests remain unverified.

## Executable manual union optimizations

The existing selectable manual-only ACCEPT redundancy planner now also proves coverage by multiple surviving earlier rules along one dimension (port intervals, connection state or positive IPv4 source/destination prefixes). All other predicates must independently cover the candidate. A managed block or unsupported/side-effecting rule remains a barrier. Essential ports remain excluded; no selected deletion serves as evidence for another deletion. A shared bounded budget, prior-list cap and at most 16 witnesses per proposal prevent unbounded work. The native candidate generator, stale snapshot checks, explicit selection, audit, backup, native syntax test and trial/rollback are unchanged. The UI lists all proof witnesses. The local tests cover partial gaps, managed blocks, chain isolation, protected ports, stale selections and 120 independently evaluated port policies (164 redundant rules in synthetic fixtures). This is not a claim of end-to-end equivalence or measured performance improvement.
