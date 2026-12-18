# IPTM 7.1.1 + MailGuard 4.4.13 — RC1

Runtime source: b8036f94b5f43adc0cd2a9f8a514c458111a61aa. CI merge checkout: 14e62df8cb943a66474060f289223cd3674866f8 (same tree). All nine checks on that runtime revision passed.

This branch freezes the candidate and adds the clean MailGuard 4.4.13 installer sources, derived from the published 4.4.11 clean setup and the exact 4.4.13 full update archive. The new clean installer has passed offline archive, syntax, verification-only and corruption rejection checks; it has not been installed in a real Debian/DietPi system or on the physical gateway. The previous CI does not cover this new installer commit.

| Candidate asset | SHA-256 |
| --- | --- |
| IPTM_7.1.1_UPDATE_ATOM_N450.zip | 000ac10c9b515501a036ca99f9985a4b8beb4536dcf7c261a53d81568534c280 |
| IPTM_7.1.1_SETUP_COMPLETO_ATOM_N450.zip | ded31a949bf352ebc9f19ec578aea9dc9406d3097eab93e220c30c33db831a86 |
| MailGuard_4.4.13_AGGIORNAMENTO_DIRETTO_RC.sh | 720da284492e0bb86a2e44b9764c1f1a859ca829bd2a8694aa2b50b3911eb14e |
| MailGuard_Rspamd_4.4.13_SETUP_COMPLETO_RC.zip | 734a46c08e7e8848fbb2ff98a1e8b4f4d269f8bf46d9d3337abe7851311a2fbc |

IPTM keeps its internal version 7.1.1: existing same-version installations are reinstallation candidates, not a numerically newer upgrade. Do not circumvent the native updater checks. Runtime build artifacts are available under Actions runs 50130071043 and 50130071071. The fresh MailGuard ZIP is reproducible with the pinned input archives and the builder in mailguard/setup-4.4.13-rc1.

No production certification. Physical connectivity, rollback, IMAP/Rspamd/Redis, DNS and resource tests remain release gates. Preserve historical packages and backups. No destructive purge or stable release.
