# System assurance — IPTM 7.0.31, MailGuard 4.4.4, Genietto 1.0.0
Baseline: fe6b7b13f25f1887b2ecadea66a0390f011e9236. Released application commit eeb3e0368ec20dc9d9bd1c81678c5fca71ff77d3. Previous paired CI 49740987284 and publication 49741335538 succeeded. The audit branch was initially non-distributable; the fixes were subsequently versioned, rebuilt, tested and published as IPTM 7.0.32 and MailGuard 4.4.5 with Genietto Core 1.0.1. MailGuard 4.4.6 adds recovery/resume hardening. See [delivery status](../releases/delivery-status-2026-12-16.md).

| Finding | Severity | Evidence | Candidate mitigation |
|---|---|---|---|
| A01 | Medium | Temporary runtime ownership previously written after systemd-run; timeout can leave an unowned short-lived unit | Persist ownership before launch; retain uncertain marker, check stop |
| A02 | Medium | Broker does not check persistent IPTM update recovery marker | Refuse inference if pending recovery |
| A03 | Medium | Core treats truthy non-boolean evidence as positive and accepts some invalid training fields | Strict typed evidence, bounded finite moments, fail-closed neighbor validation |
| A04 | Medium | Root result writer can produce >8192 bytes with escaped Unicode, rejected by web reader | UTF-8 bounded envelope |
| A05 | Low | Root timer operation included in generic web helper dispatcher | Reject non-root sudo origin for broker operation |
| A06 | Medium residual | Global nonblocking software lock held while optional inference runs; admin requests may be refused for up to bounded broker duration | Keep explicit resource precedence; redesign with a separately verified transaction protocol if necessary |
| A07 | Low residual | Consent may be revoked after root has consumed a valid aggregate-only request | No mutation; stop future requests, in-flight inference may finish |
| A08 | Unknown | Code scanning API unavailable through current connector | Check open CodeQL alerts directly in GitHub |
| A09 | Unknown | Physical host, provider accounts, runtime RAM/CPU and network failover not available | Test on isolated real gateway with backup; never claim certification |

Scope: active source inventory (129 IPTM manifest members, MailGuard 4.4.4 canonical modules and tooling, Genietto), syntax, existing regression and fault-injection suites, browser accessibility, root installer, authenticated HTTP, TLS/IMAP fixture, integrity and rollback. Historical packages not comprehensively re-audited; no external pentest, formal safety proof or NASA certification.
