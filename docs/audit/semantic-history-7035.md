# IPTM 7.0.35 — historical private corpus regression

Candidate source tested: `a963eafd34c3261ec58d897e18e15984e56efdfc`. [Full GitHub CI](https://github.com/Graycius/IPTM/actions/runs/49795326608) succeeded independently. This report records a local offline regression against operator-provided exports; no original rules, IP addresses, MAC addresses, comments, filenames, hashes of private data, or settings are published.

## Results (aggregate)
- 11 distinct retrieved exports: 10 with raw/mangle/filter/nat tables, 1 filter-only.
- 2,797 rules structurally indexed by the candidate, no parse rejection.
- 2,679 filter rules: 1,720 modeled by the read-only shadow analyzer, 959 not modeled; 262 modeled rules involve symbolic IPSet predicates (subset of the modeled count).
- 176 reported potential overlaps and 40 reported static shadows; 2 exports reached the existing report limit. Counts are per snapshot and not distinct live problems. These findings are advisory, not an automatic deletion plan.
- 9 exports have no eligible generated late WireGuard grant blocks; no automatic proposal.
- 2 recent exports (385 and 235 rules) each contain 2 narrower generated terminal FORWARD accepts covered by the broader grants in the same contiguous run. Simulated results: 383 and 233 rules respectively. Reverse flow grant retained.
- Both candidate deletion sets pass the exact indexed-ruleset verifier. Other tables and other filter chains are identical. Re-analysis is idempotent. Unselected deletion, changed INPUT policy and deletion of a separate guard are rejected.
- Originals unchanged. No kernel changes, no privileged commands, no firewall auto-application.

## Reproduction and limits
The local harness ran the actual candidate PHP sections for the index, predicate parser and inclusion algebra, shadow analysis, and semantic plan/verification. These copied sections were checked against the GitHub source before execution. It constructs the predicted deletion in memory; it does not regenerate the operator's complete settings or emulate dynamic kernel state. The repository provides `php security/test_semantic_history_7035.php /path/to/private-export.v4 ...` for repeating the same checks from a local checkout. Do not commit the input exports.

The corpus contains all complete IPv4 exports and the filter-only export recovered from the searched file library/conversation for 5–16 December 2026. Other referenced inline pastes and complete IPv6 dumps were not recovered as full source, and diagnostics without a complete restorable table are excluded. The tests do not certify all historical data, current IPSet membership, actual traffic, full settings-based preflight or physical N450. The existing administrative trial and watchdog remain mandatory. No change to MailGuard, DNS, QoS, IoT policy, or autonomous firewall authority is proposed by this test.
