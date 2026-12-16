# Revisione e pulizia del repository — 16 dicembre 2026

Base verificata: a3087f0a9b31cd1e1873d0540b422e497e2d0c43 (IPTM 7.0.32, MailGuard 4.4.6, Genietto 1.0.1).

Inventario Git: 1314 file tracciati, 55 gruppi di blob identici, 17 file .pyc generati presenti per errore (versioni MailGuard 4.0.0, 4.0.1, 4.4.4–4.4.6). Rimossi solo i 17 bytecode; aggiunte regole .gitignore e un controllo riproducibile. I duplicati storici possono essere richiesti dagli installer e dalle prove di compatibilità; mantenuti. Nessun archivio storico, release, manifest o sorgente operativo rimosso o rinominato.

## Revisione del codice e ottimizzazione

- Loader IPTM: risorse statiche con allowlist, ETag e cache di rivalidazione; mantenuti i controlli di integrità e il lazy parsing del modello sulle pagine read-only già verificate.
- Installer: builder estrae solo i membri coperti dal manifest; riusa i test di setup e non installa automaticamente add-on. Non deduplicare versioni storiche a costo di perdere riproducibilità.
- MailGuard: moduli canonici, compilazione verificata, cache punteggi per epoca, pool IMAP, indici coda e recupero con ticket persistente. Le query e i blocchi di sicurezza sono conservati. Il nuovo controllo evita bytecode tracciato, scansiona solo i membri nativi e i sorgenti correnti e verifica le impronte una volta per file.
- Genietto: sorgente canonico senza I/O, identità verificata nei due runtime. Non introdurre demone o database comune.
- Workflow di documentazione: acquisizione Chromium con dati sintetici e privilegi operativi disabilitati; nessuna modifica al codice distribuito. Python non scrive bytecode nel repository.

Non sono dichiarati miglioramenti misurati di CPU/RAM sul gateway, né riscritture del runtime: modifiche funzionali richiedono nuova versione, regressioni e benchmark. Questo è un audit mirato dei confini, inventario e strumenti di manutenzione; non una revisione semantica esaustiva di ogni riga storica. Restano aperti clean-install corrente MailGuard, collaudo fisico e penetration test indipendente. Nessuna modifica delle release pubblicate.

## Consolidamento della manutenzione — candidato IPTM 7.0.35

Snapshot immutabile precedente: [7ff17b4b8757f7af789e3a2db948e99ca87c8e01](https://github.com/Graycius/IPTM/tree/7ff17b4b8757f7af789e3a2db948e99ca87c8e01). [Validazione candidata superata](https://github.com/Graycius/IPTM/actions/runs/49868191611).

Rimossi dal ramo candidato 76 workflow di importazione, materializzazione e pubblicazione storici e 36 strumenti superati o duplicati del processo di sviluppo. Le definizioni rimangono recuperabili nello snapshot; non vengono cancellati tag, release o cronologia. Riduzione lorda dei file rimossi: 601775 byte. Le pipeline correnti verificano senza riscrivere sorgenti o ripubblicare versioni già esistenti: mantenuti i test IPTM, Genietto, CodeQL, MailGuard (incluse tutte le basi di migrazione e il setup in Debian 13) e Suricata Atom3. Il test CodeQL di regressione storico è trasferito nel controllo di integrità. Nessuna query CodeQL viene soppressa.

Conservati integralmente i 129 componenti del manifest IPTM, tutti gli archivi e sorgenti MailGuard, i percorsi legacy di aggiornamento, gli installer operativi, gli add-on, i test di regressione, le prove di audit e i lavori di roadmap non ancora materializzati. Le vecchie ricette di build richiedono il checkout corrispondente; usare lo snapshot per quelle archiviate. Non si dichiara una riduzione dell'uso CPU/RAM sul gateway, né una pulizia della cronologia Git.

Verifica locale: integrità del pacchetto candidato (129/129); tre archivi MailGuard 4.4.11 conformi alle impronte pubblicate; 24 moduli identici all'archivio sorgente e compilabili; rebuild byte-identico di runtime e sorgenti; verifica-only con 48 test sintetici. Nessuna regola o servizio operativo modificato. La validazione delle nuove pipeline su runner GitHub rimane separata.

### File archiviati nello snapshot precedente

- `.github/workflows/assurance-publish-7032-445.yml`
- `.github/workflows/assurance-release.yml`
- `.github/workflows/codeql-remediation.yml`
- `.github/workflows/genietto-110-paired.yml`
- `.github/workflows/genietto-core.yml`
- `.github/workflows/genietto-publish-7031-444.yml`
- `.github/workflows/import-iptm-6020.yml`
- `.github/workflows/import-iptm-native.yml`
- `.github/workflows/iptm-7028-clean-setup.yml`
- `.github/workflows/iptm-7029-resume.yml`
- `.github/workflows/iptm-7033-browser.yml`
- `.github/workflows/iptm-7033-genietto.yml`
- `.github/workflows/iptm-7034-accessibility-fix.yml`
- `.github/workflows/iptm-727-import-publish.yml`
- `.github/workflows/iptm-728-import-publish.yml`
- `.github/workflows/iptm-publish-7033.yml`
- `.github/workflows/iptm-semantic-7035.yml`
- `.github/workflows/iptm-semantic-final-7035.yml`
- `.github/workflows/mailguard-317.yml`
- `.github/workflows/mailguard-318.yml`
- `.github/workflows/mailguard-319.yml`
- `.github/workflows/mailguard-320.yml`
- `.github/workflows/mailguard-321.yml`
- `.github/workflows/mailguard-322.yml`
- `.github/workflows/mailguard-323.yml`
- `.github/workflows/mailguard-324.yml`
- `.github/workflows/mailguard-400.yml`
- `.github/workflows/mailguard-401.yml`
- `.github/workflows/mailguard-402.yml`
- `.github/workflows/mailguard-403-direct-401.yml`
- `.github/workflows/mailguard-403-retention.yml`
- `.github/workflows/mailguard-403.yml`
- `.github/workflows/mailguard-410.yml`
- `.github/workflows/mailguard-411.yml`
- `.github/workflows/mailguard-420.yml`
- `.github/workflows/mailguard-430-codeql.yml`
- `.github/workflows/mailguard-430-import.yml`
- `.github/workflows/mailguard-430.yml`
- `.github/workflows/mailguard-431-import.yml`
- `.github/workflows/mailguard-431.yml`
- `.github/workflows/mailguard-432.yml`
- `.github/workflows/mailguard-433.yml`
- `.github/workflows/mailguard-434.yml`
- `.github/workflows/mailguard-435.yml`
- `.github/workflows/mailguard-436.yml`
- `.github/workflows/mailguard-437.yml`
- `.github/workflows/mailguard-438.yml`
- `.github/workflows/mailguard-440.yml`
- `.github/workflows/mailguard-441.yml`
- `.github/workflows/mailguard-4410-priority.yml`
- `.github/workflows/mailguard-4410-publish.yml`
- `.github/workflows/mailguard-442.yml`
- `.github/workflows/mailguard-443.yml`
- `.github/workflows/mailguard-446-publish.yml`
- `.github/workflows/mailguard-446-recovery.yml`
- `.github/workflows/mailguard-447-learning.yml`
- `.github/workflows/mailguard-447-publish.yml`
- `.github/workflows/mailguard-448-exact-resume.yml`
- `.github/workflows/mailguard-448-publish.yml`
- `.github/workflows/mailguard-449-publish.yml`
- `.github/workflows/mailguard-449-worklists.yml`
- `.github/workflows/mailguard-clean-4410.yml`
- `.github/workflows/mailguard-clean-449-publish.yml`
- `.github/workflows/mailguard-clean-449.yml`
- `.github/workflows/mailguard-clean-publish.yml`
- `.github/workflows/mailguard-clean-setup.yml`
- `.github/workflows/project-handbook-7034-4411.yml`
- `.github/workflows/project-handbook.yml`
- `.github/workflows/publish-genietto-110.yml`
- `.github/workflows/publish-iptm-6040.yml`
- `.github/workflows/publish-iptm-6041.yml`
- `.github/workflows/release-major.yml`
- `.github/workflows/release-rc5012.yml`
- `.github/workflows/suricata-atom.yml`
- `.github/workflows/suricata-atom2.yml`
- `.github/workflows/system-assurance.yml`
- `installer/build_setup_7028.py`
- `installer/build_setup_7029.py`
- `installer/build_setup_7030.py`
- `installer/build_setup_7031.py`
- `installer/build_setup_7032.py`
- `installer/build_setup_7033.py`
- `security/audit_current_inventory.py`
- `security/build_native_7029.py`
- `security/build_native_7030.py`
- `security/build_native_7031.py`
- `security/build_native_7032.py`
- `security/build_native_7033.py`
- `security/finalize_semantic_7035.py`
- `security/fix_7034_accessibility.py`
- `security/genietto_110_candidate.py`
- `security/genietto_compaction_7035.php`
- `security/genietto_full_audit_7035.php`
- `security/genietto_review_7035.php`
- `security/patch_advisor_resume_7029.py`
- `security/prepare_assurance_release.py`
- `security/prepare_full_audit_7035.py`
- `security/prepare_genietto_110.py`
- `security/prepare_genietto_7030.py`
- `security/prepare_genietto_7033.py`
- `security/prepare_genietto_core.py`
- `security/prepare_mailguard_4410.py`
- `security/prepare_mailguard_446.py`
- `security/prepare_mailguard_447.py`
- `security/prepare_mailguard_448.py`
- `security/prepare_mailguard_449.py`
- `security/prepare_semantic_7035.py`
- `security/semantic_grants_7035.php`
- `tools/import_iptm_727.py`
- `tools/import_iptm_728.py`
- `tools/test_iptm_7033_browser.py`
- `tools/test_iptm_7035_semantic_browser.py`
