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
