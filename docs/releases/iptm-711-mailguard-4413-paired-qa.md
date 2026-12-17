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
