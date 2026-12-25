# IPTM e MailGuard — registro degli interventi su main

Base: `40e0c3444f63b18c9db0350c6cfa14d53bf590d9`. Lavoro autorizzato direttamente su `main`.
Per riprendere: leggere questo file, eseguire `git status -sb` e `git log --oneline 40e0c34..HEAD`, verificare anche il diff locale. Ripartire dalla prima voce aperta. Aggiornare qui esiti, limiti e prossima operazione a ogni blocco.

## Checklist

- [x] P1 CLI `tools/aggiorna_mailguard.sh` e `.py`: simulazione e annullamento senza modifiche, versione e impronta esplicite, backup verificato, lock stabili, timer gestito dall'installer.
- [x] P1 MailGuard 4.4.21: autorizzazione dal file privato di root, doppio controllo prima della coda e dell'estrazione, launcher, registro setup e documentazione. Compatibilità verificata in CI Linux.
- [x] P2 IPTM: allineare `code` TOTP nelle due viste, eliminare iscrizioni scadute, test.
- [x] P2 processi: `proc_open` assente, bootstrap, timeout e risultato export DNS, limite copia SQLite, compilazioni locali. Prove POSIX in CI.
- [x] P3: portabilità test installer, duplicazione `sha` risolta nel candidato, link nei due README, SECURITY, matrici di parità, controllo permanente dei link e delle sorgenti.
- [x] QA: manifest e SBOM, controlli archivi contro sorgenti, regressioni Linux e grafiche.
- [x] Collaudo accettato il 24 dicembre 2026 per IPTM 7.1.12 e MailGuard 4.4.21. Per queste versioni le misure aggiuntive su Atom N450 sono facoltative.
- [x] Preparati candidati IPTM 7.1.12 e MailGuard 4.4.21, con verifica dei sei ZIP in `tools/ci/packages.sh`. Conservati tag e archivi pubblicati.

## Vincoli e verifiche

Nessun deploy, modifica a DB o servizi reali, cancellazione distruttiva o spostamento tag. Le pubblicazioni richiedono autorizzazione esplicita. Nessun segreto nel repository. Documentare le sostituzioni nelle matrici di parità. Nessuna ricerca di aggiornamenti basata su release, tag, commit o manifest GitHub. Separare i test locali Windows dalle verifiche POSIX.

Comandi di base: `python -B tools/check_repository.py`, `python -B tests/release_retention_test.py`, `python -B tests/wave4_inventory_test.py`, `git diff --check`.

## Misure facoltative su Atom N450

Su host Linux di prova isolato con le dipendenze del [workflow Tests](../../.github/workflows/tests.yml), annotare CPU, memoria, storage, versione di sistema, Python, SQLite, PHP e Chromium e commit. Usare il candidato generato dallo stesso checkout e solo i dati temporanei dei test. Ripetere tre volte, con carico comparabile, e conservare le righe `QA_TIMING`:

1. `python3 -B tests/test_mailguard_4413.py --expected-version 4.4.21 --package /tmp/mailguard-build/MailGuard_Rspamd_4.4.21_UPDATE_SSH.zip` misura la decisione dello scheduler, inclusi apertura e chiusura SQLite. Verifica gli intervalli restituiti di 30 e 1 s.
2. Eseguire i test Chromium `tests/test_genietto_routing_browser.py` e `tests/test_mailguard_4413_ui.py` con le opzioni del workflow e di [mailguard-tests.sh](../../tools/ci/mailguard-tests.sh). I tempi comprendono `page.goto` fino a `DOMContentLoaded` su loopback, una visita per pagina a 390 e 1280 px. Mediana e p95 descrivono l’insieme delle pagine a ciascuna larghezza.
3. Eseguire `python3 -B tests/dns_deadline_test.py`, `python3 -B tests/atom_build_deadline_test.py` e `php tests/iptm_process_test.php` con `proc_open` attivo. Confrontare tempi e limiti ridotti, verificare ripresa dopo errore. Prima di confermare i limiti di produzione misurare anche una compilazione rappresentativa e un export DNS di prova sul dispositivo.

## Diario

- 25 dicembre 2026 — Pubblicata su autorizzazione dell’utente la versione stabile [MailGuard 4.4.22](https://github.com/Graycius/IPTM/releases/tag/mailguard-v4.4.22). Il tag `mailguard-v4.4.22` punta a `ce0273d99969aa78b602ab120f59b5e91b01ae92`. Il workflow [Release](https://github.com/Graycius/IPTM/actions/runs/51844190231) ha verificato e pubblicato gli archivi della build CI. Riscaricati gli allegati: `RELEASE_SHA256SUMS.txt` verificato con `sha256sum -c`; AGGIORNAMENTO_COMPLETO `1abb22900a403256b9aae7e07d4a0465fbf067299eca19d53bb451622759dfdb`, SETUP_COMPLETO `6322d91dfb285ca8ae1a971866bd968b92a47ff82a6136299093f13309a7353d`, SOURCE `c917dee77bf976afc51c4bff861b57e5fe3873115005cdc514bf5085159dc742`, UPDATE_SSH `1cab64fa930e503bab5e0d8569bd97b287c1ee0a0b1363e3b984332e1caa67e7`. I quattro archivi hanno membri e contenuti identici alla build QA locale in `build_output/mailguard/4.4.22/`; SOURCE e UPDATE_SSH coincidono anche nei byte, mentre AGGIORNAMENTO_COMPLETO e setup differiscono solo per la compressione zlib della CI. Validazione su DietPi non eseguita; nessun deploy.

- 24 dicembre 2026 — Candidato MailGuard 4.4.22 in parità con IPTM: caricamento locale dello ZIP AGGIORNAMENTO_COMPLETO (max 8 MiB) con sola conferma esplicita e SHA-256 facoltativo, senza /etc/iptm-mailguard-update.sha256, APPROVAL o uthorize(). Aggiunte le sorgenti ricostruibili in mailguard/sources/INDEX.json (32 file), 	ools/build_mailguard_4422_qa.py, 	ools/build_mailguard_4422_direct.py, 	ools/verify_iptm_712_mailguard_4422_pair.py e 	ests/mailguard_local_upload_test.py; aggiornati test di catena updater, UI, adattatore Genietto, workflow e documentazione. Archivi QA in uild_output/mailguard/4.4.22/: UPDATE_SSH 1cab64fa930e503bab5e0d8569bd97b287c1ee0a0b1363e3b984332e1caa67e7, SOURCE c917dee77bf976afc51c4bff861b57e5fe3873115005cdc514bf5085159dc742, AGGIORNAMENTO_COMPLETO 6f2ece3699c5f98f0881695e2ee5981efd5e88ee372000f88be840632d376212, SETUP_COMPLETO_QA 2081347b56758a683b7fbefa154b0eddc81e1c20fa4dcdbe5a9543528ec5f3a3. Verifiche locali Windows superate: 	ests/mailguard_local_upload_test.py, 	ests/release_retention_test.py, 	ests/mailguard_approval_test.py, 	ests/mailguard_installer_timeout_test.py, 	ests/wave4_inventory_test.py, security/test_genietto_common.py, doppia build e gate 	ools/check_repository.py. La catena POSIX/updater e il setup QA restano verificati in CI Linux. Nessuna release, tag o deploy.

- 24 dicembre 2026 — Pubblicate su autorizzazione dell’utente le versioni stabili [IPTM 7.1.12](https://github.com/Graycius/IPTM/releases/tag/v7.1.12) e [MailGuard 4.4.21](https://github.com/Graycius/IPTM/releases/tag/mailguard-v4.4.21). Entrambi i tag puntano a `ceab60ba36ad18d1da0f2fab969a0af7827703cc`. I workflow [IPTM](https://github.com/Graycius/IPTM/actions/runs/51510957783) e [MailGuard](https://github.com/Graycius/IPTM/actions/runs/51511048606) hanno verificato gli allegati dopo la pubblicazione. Gli SHA-256 dei sei ZIP coincidono con la build accettata `72554ac`. Gli archivi storici in `build_output/` restano invariati. Nessun deploy.

- 24 dicembre 2026 — Su indicazione dell’utente, il collaudo di **IPTM 7.1.12** e **MailGuard 4.4.21** (build `72554ac`) è accettato e il piano è chiuso. Le misure disponibili provengono dalla CI Linux e dalle prove locali Windows; non sono stati acquisiti dati da un Atom N450 fisico. La decisione riguarda queste due versioni e lascia invariati i limiti di produzione. La pubblicazione delle release resta separata.

- `67e4c59` — allineamento con la [build QA `72554ac`](https://github.com/Graycius/IPTM/actions/runs/51450812395). Tra i due commit cambia solo questo registro. Recuperati in locale `iptm-packages`, `mailguard-packages` e `paired-integrity` dalla stessa esecuzione. Verificati i digest degli artefatti, i sei ZIP con `tools/ci/check_packages.py` e i 129 file del setup IPTM contro il checkout. Copia di laboratorio: `IPTM-MailGuard-QA-72554ac/`, con `paired-integrity.json` e `SHA256SUMS.txt`. Gli archivi pubblicati in `build_output/` restano invariati.

  Kit locale separato `IPTM-QA-N450-72554ac.zip` (SHA-256 `ff584c409ef804c1aa75669587557bd90a360b197c80646575d2a93e061481b8`): 150 file identici al commit della build, runtime MailGuard 4.4.21 identico a `UPDATE_SSH`, istruzioni e strumento di raccolta. Controllate le impronte e la lettura delle nove misure della CI, inclusi cinque casi di dati errati o mancanti. Per le misure facoltative su N450 Linux isolato seguire `LEGGIMI.md` del kit, raccogliere `n450-utente.json` e `n450-iptm.json` (tre ripetizioni per fase) e completare le prove di compilazione ed export DNS sopra indicate.

- `72554ac`: [Tests](https://github.com/Graycius/IPTM/actions/runs/51450812395), [Integrity](https://github.com/Graycius/IPTM/actions/runs/51450812497), [Security](https://github.com/Graycius/IPTM/actions/runs/51450812380) e [CodeQL](https://github.com/Graycius/IPTM/actions/runs/51450810582) superati. Sei job di test eseguiti con successo; tre legacy e tre Suricata opzionali esclusi. GitHub segnala che alcune azioni dichiarano Node.js 20 e vengono eseguite con Node.js 24.

  | Prova sul runner Linux | Campioni | Mediana (ms) | p95 (ms) |
  |---|---:|---:|---:|
  | IPTM, 390 px | 60 | 71,517 | 171,283 |
  | IPTM, 1280 px | 60 | 85,027 | 196,361 |
  | MailGuard, 390 px | 20 | 11,751 | 28,069 |
  | MailGuard, 1280 px | 20 | 13,053 | 15,678 |
  | Scheduler a riposo | 50 | 0,512 | 0,556 |
  | Scheduler con cartella in attesa | 50 | 0,526 | 0,563 |

  Scadenze ridotte, una prova ciascuna (limite → durata totale): SQLite 100 → 100,9 ms; gruppo di compilazione 200 → 202,2 ms; processo PHP 500 → 774,5 ms. `run()` verifica la scadenza tra attese `stream_select` fino a 150 ms e concede altri 150 ms dopo SIGTERM. Il tempo misurato comprende la chiusura. Nessuna modifica ai limiti di produzione sulla base dei tempi del runner.

- `4352966` documentazione. Aggiunte misure `QA_TIMING` ai test isolati. Su Windows, AMD A9-9410, Python 3.14.11 e SQLite 3.50.4: 50 chiamate `account_delay` per stato nel runtime 4.4.21, mediana/p95 10,166/12,630 ms a riposo e 10,875/13,373 ms con cartella in attesa. Database temporaneo reale, moduli POSIX e import Fernet simulati; nessuna casella reale. Cinque prove con database DNS bloccato e scadenza ridotta a 100 ms: 459,3–709,2 ms. La scadenza viene controllata tra i passi di SQLite, quindi può essere superata. Queste misure non sono una certificazione N450.

- `855d8ec`: Integrity, Security e CodeQL superati. Nella [CI Linux](https://github.com/Graycius/IPTM/actions/runs/51447475011) passano `regression`, `trixie`, `genietto`, `iptm`, `packages` e `mailguard`, inclusi Chromium desktop/mobile e catena 4.4.15–4.4.20 verso 4.4.21. Esclusi i sei job opzionali legacy e Suricata. `tests/markdown_links_test.py` ha riprodotto i 12 link interrotti e passa dopo le correzioni. Integrity lo esegue anche per modifiche alla sola documentazione. Le guide segnalano i problemi di `register_4417` e `install_4419.py` negli ZIP 4.4.20, conservati invariati. Prossimo: misurare scheduler, pagine e timeout in laboratorio.

- [Audit 51445930385](https://github.com/Graycius/IPTM/actions/runs/51445930385): i rilievi 35 e 36 riguardano `test_insecure_ancestor` in una directory temporanea, permessi 0775 respinti e 0755 ammessi. La guardia POSIX ha spostato le righe 111/113 a 116/118. Confronto aggiornato solo per quelle due posizioni, vincolato allo SHA-256 del file. Inventario storico invariato.

- `4260ae2`: nella [CI Linux](https://github.com/Graycius/IPTM/actions/runs/51445930248) superati regressione, Genietto e Trixie. Corretti due test obsoleti: le pagine usano ora la vera funzione `run()` con `proc_open` disabilitato dal server PHP di prova. L’adattatore Genietto accetta anche la 4.4.21 e continua a richiedere la corrispondenza tra manifest e runtime.

- `e6c3f54` processi. Verifiche locali: parser nativo 7.1.12 (129 file), 6 test sugli archivi precedenti, doppia build MailGuard 4.4.21, ShellCheck, actionlint, inventario CycloneDX (201 voci). La CI verifica anche l’updater IPTM 7.1.11 da `ec9e917`. Prossimo: verificare gli esiti Linux e correggere i collegamenti.

- `e2c3fc7` TOTP. PHP senza `proc_open` e SQLite con lock esclusivo e successiva rilettura superati. Su Windows il test installer si ferma prima degli import POSIX; i test pipe e gruppi di processi richiedono Linux. I limiti di compilazione sono provvisori fino al collaudo N450.

- `a8fa807` candidato MailGuard. Test PHP `tests/iptm_enrollment_test.php` superato: scadenza esclusiva, rimozione dalla sessione e nome del campo nelle due viste. Prossimo: processi e DNS.

- Base verificata: `main` pulito, stesso commit su `origin/main`. Iniziare dalla CLI. L'installer nativo gestisce già il timer sotto lock; evitare una seconda gestione in conflitto.
- `f22214d` registra il piano. CLI: `python -B tests/mailguard_cli_test.py` (3 superati, 1 GNU tar riservato a Linux), `bash -n` e ShellCheck OK. WSL assente. Prossimo: autorizzazione web e candidati separati. Anche `mailguard/setup/setup_clean.py:234` invoca `register_4417` invece della funzione della release; correggere nel candidato.
- `51d077c` CLI. `tests/mailguard_approval_test.py`: 3 test superati inclusa revoca in `apply`. `python -B tools/build_mailguard_4421_qa.py --out <nuova-directory-esterna>`: quattro ZIP riproducibili su Windows; ricostruita anche la 4.4.20. Le sorgenti 4.4.21 sono in `mailguard/sources/INDEX.json`. Prossimo: TOTP e processi, poi collegare i candidati alla CI Linux.
