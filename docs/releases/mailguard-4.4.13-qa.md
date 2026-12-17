# MailGuard 4.4.13 — candidato QA

Baseline: MailGuard 4.4.12. Nessuna modifica alle release storiche, al database SQLite, al core condiviso, alle API del provider o al supporto HTTP.

Correzioni: sostituzione atomica della sessione di login; controllo di scadenza e identità dopo il body; snapshot coerente delle restrizioni istituzionali; uso della guardia MOVE per gli apprendimenti pendenti; astensione del classificatore in caso di etichette conflittuali; esclusione dei timestamp futuri; supporto del precedente runtime nella verifica del rollback.

I 32 file del candidato sono disponibili in mailguard/4.4.13. Gli archivi non sono ancora pubblicati: la pipeline li ricostruisce fuori dal checkout, verifica i digest esatti di runtime e sorgenti e il contratto del precedente updater web, esegue il preflight --verify-only e la regressione HTTP/SQLite. L'assenza del registro RELEASE_SHA256SUMS.txt nella cartella sorgente è deliberata: non la identifica come release completa.

Collaudo fisico, IMAP/Rspamd/Redis reali, rollback con systemd, accessibilità integrale e benchmark Atom N450 restano necessari. Non installare questo candidato sul sistema di produzione prima di tali verifiche.
