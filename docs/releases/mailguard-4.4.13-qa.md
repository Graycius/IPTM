# MailGuard 4.4.13 — candidato QA

Baseline: MailGuard 4.4.12. Nessuna modifica alle release storiche, al database SQLite, al core condiviso, alle API del provider o al supporto HTTP.

Correzioni: sostituzione atomica della sessione di login; controllo di scadenza e identità dopo il body; snapshot coerente delle restrizioni istituzionali; uso della guardia MOVE per gli apprendimenti pendenti; astensione del classificatore in caso di etichette conflittuali; esclusione dei timestamp futuri; supporto del precedente runtime nella verifica del rollback.

I 32 file del candidato sono disponibili in mailguard/4.4.13. Gli archivi non sono ancora pubblicati: la pipeline li ricostruisce fuori dal checkout, verifica i digest esatti di runtime e sorgenti e il contratto del precedente updater web, esegue il preflight --verify-only e la regressione HTTP/SQLite. L'assenza del registro RELEASE_SHA256SUMS.txt nella cartella sorgente è deliberata: non la identifica come release completa.

Collaudo fisico, IMAP/Rspamd/Redis reali, rollback con systemd, accessibilità integrale e benchmark Atom N450 restano necessari. Non installare questo candidato sul sistema di produzione prima di tali verifiche.

## Verifiche aggiuntive

Il gate dedicato CodeQL usa tutte le query Python security-extended sull'intero checkout. Mantiene l'inventario già revisionato e verifica byte per byte l'identità delle copie dell'installer storico (marker di manutenzione vuoto, già esaminato alla riga 466). Ogni altra nuova segnalazione blocca il gate e rimane nel SARIF. Nessuna esclusione o soppressione.

Il nuovo test UI usa un runtime estratto dal pacchetto, SQLite temporaneo e password sintetica con verifica scrypt reale. Verifica accesso HTTP, CSRF, cookie, stati vuoti, lingua/landmark, escape delle etichette delle caselle e assenza di modifiche alla simulazione, per Panoramica, Advisor, Operazioni e Ottimizzazione. Questi controlli HTTP/HTML sono passati localmente; Chromium locale è bloccato dalla policy dell'ambiente. La pipeline esegue anche le prove Chromium desktop/mobile e apertura del dettaglio con tastiera, con screenshot. Non equivale a un audit WCAG completo né a un collaudo con provider.

## Standalone delivery

The build_mailguard_4413_direct.py tool wraps the exact reviewed complete archive in a Bash file with an embedded payload. It verifies the pinned archive digest, strict inventory, CRC, size and regular-file-only entries before extracting into a private temporary directory. Default invocation without a mode displays usage and exits; --verify-only runs the unchanged native installer verification without installing; --apply is explicit and root-only, uses the native locks, preflight, backup, health check and rollback. No remote download, new runtime dependency, or change to HTTP configuration. The CI verifies the script syntax, native 48-check preflight and corruption rejection. No live apply is performed in CI.
