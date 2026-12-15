# MailGuard 4.0.3 — Security, Reliability & Performance

Cumulative offline upgrade from exact official 4.0.2. No IPTM/Suricata changes; fixed resource management retained. No new runtime dependencies.

- Non-consuming UIDVALIDITY reads for actual Python imaplib, validation of conflicting and out-of-range metadata, strict fail-closed behavior.
- Authorized confirmed malware and configured phishing policy take priority over restored false positives; ordinary protected false positives remain protected. Existing explicit opt-in malware policy preserved.
- Unicode IMAP SEARCH uses protocol literals when UTF8=ACCEPT is not enabled. Unsupported provider charsets fail closed.
- Action-specific bulk selection, pending-message indicators and list labels, native action selector, return to Spam after submission.
- Register and enqueue in one transaction, account-scoped pending query/index, bounded queue admission, page-scoped training queries, shorter global policy-lock hold for trash preflight. Existing uncertain MOVE journal and reconciliation preserved.
- No permanent deletion or fallback EXPUNGE. Cestino requires supported MOVE and unique provider folder.
- Existing HTTP administration remains a residual transport risk: use WireGuard or trusted isolated administrative network. No external API or cloud.

## Install

Pause manual queue and finish active operations. Extract the complete upgrade to a private directory and run `bash INSTALLA.sh` as root. Installer reconstructs and checks package, backs up application and DB, drains, validates service/proxy health and rolls back on failure. No manual SHA entry.

CI covers simulated provider and systemd, actual stdlib response behavior, SQLite, package integrity and existing regression. Not a real-provider penetration test, physical Atom benchmark or WCAG certification. Published as prerelease.
