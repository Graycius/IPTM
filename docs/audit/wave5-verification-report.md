# Wave 5 — Verifica integrata IPTM e MailGuard

**21 dicembre 2026 · Baseline `cc59874` · Sorgenti integrati `55419c7` · PR [#96](https://github.com/Graycius/IPTM/pull/96)**

Il confronto con la baseline conferma lo stesso insieme di **129 componenti
nativi IPTM**, inclusi **43 moduli PHP e 10 controller**. Tutti i digest
SHA-256 coincidono con i blob Git. Nessun percorso tracciato della baseline
è stato eliminato. La distinta [CycloneDX](sbom.cdx.json) comprende 200 voci:
include anche MailGuard, i pacchetti Suricata e le dipendenze esterne.

## Evidenze di integrazione

| Area | PR integrate in `main` | Risultato verificato |
|---|---|---|
| Updater | #90, #91 | Feed Ed25519 disabilitato inizialmente; verifiche e consenso per ZIP senza firma. HTTPS lighttpd opzionale e anteprima Suricata. |
| Accesso | #92, #99 | Esempi IPTM tramite header. In MailGuard attivazione TOTP facoltativa su HTTPS, sessioni intermedie, scadenza, limite tentativi, rifiuto del riuso e disattivazione protetta. |
| Genietto | #93, #97 | Il timer usa un worker presente nell'archivio. I test coprono lo staging, la lettura delle impostazioni, la sostituzione del report e la separazione delle evidenze MailGuard. |
| Interfaccia | #94, #98 | Dialogo unico, riapertura Ctrl+K, tastiera, ricerca, annullamento locale e validazione inline in Chromium. Storico espandibile in MailGuard. |
| Dati e distribuzione | #95 | Inventario riproducibile, segnaposto disabilitati, guide e controlli offline. |

La prima esecuzione della #96 su `510b1d6` falliva durante lo staging
dell'installer (`PosixPath.encode`). Il riallineamento alla Wave 4 ha incluso
le correzioni dell'installer e i digest della UI consolidata. La PR di verifica
aggiunge i controlli inventariali e il test CSP; l'esito relativo a ciascun
commit è disponibile nei [check della #96](https://github.com/Graycius/IPTM/pull/96/checks).

## Controlli ripetibili

| Comando o evidenza | Esito |
|---|---|
| `python -B tools/check_repository.py` | Inventario, bytecode tracciato (0), core condiviso e archivio storico MailGuard 4.4.12 verificati anche su Windows. Solo per i sorgenti storici con CRLF viene verificata l'identità tra blob nell'indice Git e contenuto LF dello ZIP. |
| `python -B tools/sync_wave.py` | Blocchi incorporati e 129 digest coerenti. |
| `python -B tools/generate_sbom.py` | Distinta riprodotta senza rete. |
| `python -B tests/wave1_totp_test.py` | Tre test del gestore HTTP con SQLite in memoria; il test isola la persistenza dei segreti. |
| `python -B tests/wave2_advice_test.py` | Adattatori deterministici; comando non privilegiato eseguito in Linux CI. |
| `python -B tests/wave3_ui_test.py` | `IPTM UI OK` in Chromium sulla pagina di prova con gli asset effettivi. |
| `python -B tests/wave4_inventory_test.py` | Verifiche SBOM e rifiuto del dominio segnaposto se abilitato. |
| `python -B tests/wave5_csp_test.py` | I due script MailGuard controllati superano `node --check` e i loro hash sono autorizzati dalla CSP della risposta. Controllo sintattico separato sui 12 JavaScript IPTM. |
| [Tests della #95](https://github.com/Graycius/IPTM/actions/runs/50737397919) e [audit](https://github.com/Graycius/IPTM/actions/runs/50737397811) | Passati `regression`, `genietto`, `iptm`, `mailguard`, `trixie`, `packages / packages` e `audit`. Il job dei pacchetti verifica anche l'archivio QA MailGuard 4.4.16 contro i sorgenti. |

## Provenienza e limiti

- `git grep` sui percorsi di aggiornamento di IPTM e MailGuard ha individuato
  l'elenco dei domini rifiutati dal feed. I riferimenti GitHub per Zapret,
  cataloghi DNS, liste di terzi e provenienza di llama.cpp sono separati
  dal controllo di versione dei due prodotti.
- Il confronto con `cc59874` non mostra modifiche a `mailguard/4.4.15/`,
  ai builder 4.4.15, al verificatore della coppia 7.1.2/4.4.15, agli script di
  aggiornamento 7.1.4/7.1.5, ai test Advisor storici, a `release.yml` o alla
  richiesta di pubblicazione MailGuard 4.4.15. ZIP locali e backup dei branch
  sono stati controllati per presenza, senza modificarli.
- Il test UI usa un ambiente minimo. I job opzionali legacy e Suricata dedicati
  sono stati saltati nella CI ordinaria. Non sono stati collaudati un host
  fisico DietPi, un servizio di posta reale o un feed di produzione.
- Le matrici [IPTM](parity-matrix-iptm.md) e [MailGuard](parity-matrix-mailguard.md)
  descrivono i consolidamenti. I controlli documentano i flussi esercitati;
  il conteggio dei componenti da solo non certifica la parità funzionale.
  Il nuovo triage è consultivo e usa dati locali aggregati. Non esegue azioni
  sul firewall o sulle caselle. Il timer è predisposto dal nuovo setup IPTM;
  sui sistemi già installati occorre verificarne la presenza.

Per l'attivazione del feed servono un dominio HTTPS e una chiave pubblica
verificata separatamente. Vedere [guida operativa](../UPDATE_FEED.md) e
[gestione dei dati](../SUPPLY_CHAIN_SBOM.md).

## Integrazione dopo la verifica della #96

Sul merge `ccfcb8c` sono passati [Tests](https://github.com/Graycius/IPTM/actions/runs/50739532313),
[Integrity](https://github.com/Graycius/IPTM/actions/runs/50739531776),
[Security](https://github.com/Graycius/IPTM/actions/runs/50739531536) e
[CodeQL](https://github.com/Graycius/IPTM/actions/runs/50739531595).
La successiva integrazione M-17 aggiunge la revisione facoltativa nel browser.
`python -B tests/wave2_thread_test.py` ha verificato in Chrome, con dati
sintetici, la separazione tra caselle, le contraddizioni, le proposte simulate,
l'azzeramento e l'assenza del testo originale nel JSON. Il controllo CSP
è passato e due build indipendenti del runtime 4.4.16 hanno prodotto SHA-256
`350f9f315934dafe7afbe6153d16d09fc2fb4990acd7b99301ff1d379e970c27`.
Il test copre il comportamento delle regole. L'accuratezza del rilevamento
su messaggi reali non è stata misurata.
