# IPTM e MailGuard — registro degli interventi su main

Base: `40e0c3444f63b18c9db0350c6cfa14d53bf590d9`. Lavoro autorizzato direttamente su `main`.
Per riprendere: leggere questo file, eseguire `git status -sb` e `git log --oneline 40e0c34..HEAD`, verificare anche il diff locale. Ripartire dalla prima voce aperta. Aggiornare qui esiti, limiti e prossima operazione a ogni blocco.

## Checklist

- [ ] P1 CLI `tools/aggiorna_mailguard.sh`: simulazione e annullamento senza modifiche, niente ricerca release GitHub, provenienza indipendente, backup con inventario verificato, lock stabili, timer ripristinato. Test con directory temporanee e servizi simulati.
- [ ] P1 MailGuard: autorizzazione del pacchetto indipendente dalla coda web prima dell'esecuzione privilegiata. Test di rifiuto, compatibilità, correzione launcher (4.4.20 invoca `install_4419.py`), documentazione.
- [ ] P2 IPTM: allineare `code` TOTP nelle due viste, eliminare iscrizioni scadute, test.
- [ ] P2 processi: `proc_open` assente, bootstrap, timeout e risultato export DNS, limite copia SQLite, compilazioni locali.
- [ ] P3: portabilità test installer, duplicazione `sha`, link nei due README, SECURITY, matrici di parità, controllo permanente dei link e delle sorgenti.
- [ ] QA: manifest e SBOM, controlli archivi contro sorgenti, regressioni Linux e grafiche, misure scheduler SQLite, interfacce e timeout su Atom N450.
- [ ] Preparare candidati IPTM 7.1.12 e MailGuard 4.4.21. Esistono 14 differenze post-release su 129 file IPTM. Conservare tag e archivi pubblicati; non riutilizzare la versione per codice differente.

## Vincoli e verifiche

Nessun deploy, modifica a DB o servizi reali, pubblicazione release, cancellazione distruttiva o spostamento tag. Nessun segreto nel repository. Documentare le sostituzioni nelle matrici di parità. Nessuna ricerca di aggiornamenti basata su release, tag, commit o manifest GitHub. Separare i test locali Windows dalle verifiche POSIX.

Comandi di base: `python -B tools/check_repository.py`, `python -B tests/release_retention_test.py`, `python -B tests/wave4_inventory_test.py`, `git diff --check`.

## Diario

- Base verificata: `main` pulito, stesso commit su `origin/main`. Iniziare dalla CLI. L'installer nativo gestisce già il timer sotto lock; evitare una seconda gestione in conflitto.
