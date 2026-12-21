# FASE 1 — Audit multidimensionale P0–P3 (IPTM / MailGuard / Genietto)

**Baseline:** commit `1c6a6f5` — branch `build/iptm-716-mailguard-4417` — 21/12/2026  
**Perimetro:** 7 assi dell'audit, severità P0–P3, solo analisi statica e verifica locale.  
**Metodo:** lettura mirata di file, `git grep`, esecuzione di gate/test Python, verifica CRC/SHA-256 degli ZIP e ispezione del contenuto degli artifact. Nessuna modifica a sistemi, database, deploy o release GitHub. Nessun segreto, credenziale o chiave in chiaro.  
**Stato delle modifiche:** la pulizia del repository è già commessa e pushata in `1c6a6f5`; questo audit è read-only e propone correzioni successive.

---

## 0. Verdetto

- **Nessuna regressione P0 nei prodotti correnti.** L'updater corrente MailGuard 4.4.17 non contiene più l'ORIGIN GitHub hardcoded e usa un feed firmato Ed25519 oppure un upload verificato con SHA-256; il rollback fail-closed; `update_backup.php` richiede conferme esplicite per HTTP non verificato e ZIP senza firma; il TOTP è collegato a login/`/security`; il setup supporta lighttpd con HTTPS opzionale; le leggi di SSRF sono attive. Nessun segreto trovato.
- **La pulizia di `1c6a6f5` ha introdotto regressioni di verifica, non di funzionalità dei prodotti.** Le workflow CI referenziano versioni MailGuard rimosse (`F-01`, P1), il gate `tools/check_repository.py` non riesce a trovare un archivio completo (`F-02`, P1) e due test locali falliscono per marker corrotto/path storici (`F-03`/`F-04`, P2).
- **Bloccante per PR/merge:** `F-01` e `F-02`. Senza correzioni, la CI sul branch è rossa e il gate di igiene del repository non gira.
- **`build_output/` non è tracciato da Git** (`F-07`, P2): i 16 ZIP esistono e sono verificati, ma il commit `1c6a6f5` non li include nonostante il messaggio; i link del README li riferiscono. Vanno aggiunti o pubblicati altrove.

---

## 1. Matrice sintesi

| ID | Asse | Severità | Finding | Stato | Bloccante |
| --- | --- | --- | --- | --- | --- |
| F-01 | 7 — Verifica | P1 | Workflow CI referenziano `mailguard/4.0.1`, `4.4.11`, `4.4.12`, `4.4.13` rimossi | Risolto: workflow su artifact 4.4.17 e materializzazione da 602eb4e | Sì |
| F-02 | 7 — Verifica | P1 | `tools/check_repository.py` non trova alcun archivio completo: manca `RELEASE_SHA256SUMS.txt` in tutte le versioni mantenute | Risolto: `RELEASE_SHA256SUMS.txt` in `build_output` + `archives_for()` | Sì |
| F-03 | 6 — Documentazione/verifica | P2 | `security/test_genietto_common.py`: marker `BEGIN GENIETTO CORE` corrotto in `operator_insights.py` e path `4.4.11` rimosso | Risolto: test su `mailguard/sources` 4.4.11 | No (locale) |
| F-04 | 7 — Verifica | P2 | Test/builder storici puntano a versioni rimosse (`test_genietto_runtime_adapters.py`, `setup-4.4.10/4.4.11`, `build_major.py`, `capture_docs_7034_4411.py`) | Risolto: path correnti o `--source-root` storico esplicito | No |
| F-05 | 6 — Documentazione | P3 | Link rotti in `README.md` e `docs/SCREENSHOTS.md` verso `4.4.10`/`4.4.11` | Risolto: link ai blob `602eb4e` | No |
| F-06 | 6 — Documentazione | P3 | Baseline degli audit documentali non allineati a `1c6a6f5` (`cc59874`) e matrici a `602eb4e` | Parziale: le baseline restano documenti storici | No |
| F-07 | 2/7 — Distribuzione | P2 | `build_output/` (16 ZIP, 65,6 MB) non tracciato: il messaggio di commit lo dichiara ma non lo contiene | Chiuso per la delivery in `e2a9fd0` | No |

**Legenda:** P0 = blocco sicurezza/funzionalità attiva; P1 = verifica/CI o delivery compromessa; P2 = test/tooling rotti o non eseguibili; P3 = documentazione/igiene.

---

## 2. Findings dettagliati

### F-01 (P1) — Le workflow CI referenziano versioni MailGuard rimosse

**Posizione:**
- `.github/workflows/tests.yml:136` — `security/test_genietto_runtime_adapters.py --package mailguard/4.4.12/MailGuard_Rspamd_4.4.12_UPDATE_SSH.zip`.
- `.github/workflows/tests.yml:221-229` — `git diff ... -- mailguard/4.4.11`, `cd mailguard/4.4.11 && sha256sum -c RELEASE_SHA256SUMS.txt`, `mailguard/setup-4.4.11/build_clean.py` e test di staging.
- `.github/workflows/tests.yml:269-304` — job `legacy-runtime` (solo `workflow_dispatch`) con `mailguard/4.4.11/*` e i pacchetti `4.0.1`–`4.4.10`.
- `.github/workflows/current-security-audit.yml:86-111` — legge `mailguard/4.0.1/install_401.py`, `mailguard/4.4.12/install_401.py`, `mailguard/4.4.13/install_401.py` e i confronti con `4.4.14`–`4.4.16`.

**Evidenza:** `1c6a6f5` elimina le directory `mailguard/4.0.1`, `4.4.11`, `4.4.12`, `4.4.13` (e altre fino a `4.4.10`). Le workflow non sono state aggiornate. Il job “Routing metadata” di `tests.yml` fallisce al primo comando mancante; il job “Verify published release unchanged” fallisce su `git diff` e su `cd mailguard/4.4.11`; il job di audit CodeQL fallisce sui `read_bytes()` di file inesistenti. Il job `legacy-runtime` è manuale ma resta rotto.

**Impatto:** la CI non può dimostrare la integrazione delle versioni storiche né il confronto con l'inventario revisito. Non è una regressione del prodotto, ma la perdita della capacità di verifica automatica del passaggio tra versioni.

**Correzione proposta:** portare le workflow alle fonti consolidate:
- per `4.4.15`–`4.4.17`, usare gli ZIP in `build_output/mailguard/<version>/` (una volta tracciati) o ricostruirli dai builder;
- per `4.4.11`–`4.4.13`, ricostruire gli archivi da `mailguard/sources/` + `INDEX.json` con i builder storici, oppure convertire i job legacy in `workflow_dispatch` con una step di ricostruzione esplicita;
- aggiornare `current-security-audit.yml` a confrontare le copie identificate in `mailguard/sources/` (o ricostruite) invece di directory rimosse, mantenendo gli hash bindati.

### F-02 (P1) — Il gate `tools/check_repository.py` non esegue

**Posizione:** `tools/check_repository.py:22-25` richiede, per ogni candidato, `mailguard/<ver>/RELEASE_SHA256SUMS.txt` e `src/mailguard_modules316/u06_scoring.py`; `main` chiama `latest_mailguard()` alla riga 98. Nessuna directory mantenuta `4.4.14`–`4.4.17` contiene `RELEASE_SHA256SUMS.txt` (verificato con uno script di enumerazione). L'ultima candidata disponibile era `mailguard/4.4.12`, confermata in `HEAD~1`, rimossa in `1c6a6f5`.

**Evidenza:** esecuzione locale:

```
RuntimeError: No complete native MailGuard release
  File "tools/check_repository.py", line 98, in main
    mg=latest_mailguard()
```

**Impatto:** il gate di igiene (inventory 129, PHP 43/10, core condiviso, drift runtime) non gira affatto. La CI dei pacchetti perde il controllo di coerenza tra sorgenti e archivi.

**Correzione proposta:** estendere il gate per accettare archivi esterni:
- generare `build_output/mailguard/<ver>/RELEASE_SHA256SUMS.txt` con i nomi e gli hash esatti dei tre ZIP per versione (`UPDATE_SSH`, `SOURCE`, `AGGIORNAMENTO_COMPLETO`), oppure
- modificare `latest_mailguard()`/`verify_mailguard()` per usare `build_output/mailguard/<ver>` quando la directory di checkout non contiene gli archivi, mantenendo il vincolo dell'insieme esatto di tre file e il confronto con i sorgenti.

Non è necessariale reintrodurre le directory storiche: le fonti uniche in `mailguard/sources/` permettono la ricostruzione.

### F-03 (P2) — `security/test_genietto_common.py` fallisce localmente

**Posizione:** `security/test_genietto_common.py:29-33` e `extensions/operator_insights.py:1452`.

**Evidenza:**
1. Il marker `BEGIN` in `operator_insights.py:1452` è corrotto: i code point sono `U+20AC` (€) + `U+201D` (”) invece di `U+2014` (—). Il test esegue `split('# BEGIN GENIETTO CORE — generated, do not edit\n', 1)` e ottiene `IndexError` perché il marker esatto non esiste.
2. Il test punta a `mailguard/4.4.11/src/mailguard_modules316/u06_scoring.py`, directory rimossa.

Controlli di contesto: il contenuto tra i marker in `operator_insights.py` è identico a `genietto/core.py` (4773 byte) e gli embedding in `4.4.14`–`4.4.17` sono identici; quindi il problema è il marker e il path, non la deriva del core.

**Impatto:** il test di identità del core condiviso è rosso in locale; se aggirato con un path vuoto, si perde la garanzia contro la drift.

**Correzione proposta:** ripristinare il code point em dash alla riga 1452 e aggiornare il test a `mailguard/4.4.17/.../u06_scoring.py` (o a una copia ricostruita da `sources/`), mantenendo il confronto byte-exact con `genietto/core.py`. Verificare con `python -B security/test_genietto_common.py`.

### F-04 (P2) — Test e builder storici puntano a versioni rimosse

**Posizione:**
- `security/test_genietto_runtime_adapters.py:19` (`mailguard/4.4.11`) e `:174` (fixture `mailguard/4.0.1/test_runtime_401.py`).
- `mailguard/setup-4.4.10/build_clean.py:10,14` (`mailguard/4.4.10`, `mailguard/4.0.1`).
- `mailguard/setup-4.4.11/build_clean.py:10,14` (`mailguard/4.4.11`, `mailguard/4.0.1`).
- `security/build_major.py:55-63,92-94` (`mailguard/3.1.7`, `mailguard/4.0.0`).
- `tools/capture_docs_7034_4411.py:127,134` (`mailguard/4.4.11`).

**Evidenza:** le directory citate sono state rimosse in `1c6a6f5`; i builder restano nel repo ma non riescono a partire. Non tutti sono invocati dalla CI: `build_major.py` e `capture_docs_7034_4411.py` sono strumenti di build/raccolta storici, mentre il test degli adapter è nel job “Routing metadata”.

**Impatto:** strumenti di ricreazione storica e test di adapter non eseguibili. Il rischio è che un future build usi un path già rimosso senza avviso.

**Correzione proposta:** aggiornare i path a `mailguard/sources/` + `INDEX.json` (ricostruzione) oppure marcare esplicitamente gli strumenti come storici con guard che fallisce con messaggio chiaro. Per il test degli adapter, usare il runtime 4.4.17 ricostruito o il ZIP `build_output`.

### F-05 (P3) — Link documentali rotti

**Posizione:** `README.md:253` → `mailguard/4.4.11/README.md`; `README.md:257` → `mailguard/4.4.10/README.md`; `README.md:378` → `mailguard/4.4.11/ACCESSIBILITY_4411.json`; `docs/SCREENSHOTS.md:35` → `mailguard/4.4.11/ACCESSIBILITY_4411.json`.

**Evidenza:** le directory e i report non esistono più; le note storiche restano valide ma i relativi link sono morti.

**Correzione proposta:** rimandare a `mailguard/sources/` (per i file) oppure trasformare il link in nota storica senza path morto, conservando il testo.

### F-06 (P3) — Baseline documentali non allineate

**Posizione:** `docs/audit/audit-7-axes-p0-p3.md:3` e `docs/audit/wave5-verification-report.md:3` usano il baseline `cc59874`; le matrici di parità usano `602eb4e`, mentre `HEAD` è `1c6a6f5`.

**Impatto:** la provenienza degli audit non corrisponde più al commit di consolidamento; difficile ricostruire lo stato di partenza.

**Correzione proposta:** aggiornare le righe di baseline a `1c6a6f5` e annotare che `1c6a6f5` include consolidamento/pulizia, con i commit intermedi utili per il tracing.

### F-07 (P2) — `build_output/` non tracciato

**Posizione (baseline `1c6a6f5`):** working tree `?? build_output/`; `git ls-files build_output` restituisce 0 file. Il messaggio di `1c6a6f5` dichiara la creazione dei ZIP, ma il commit non li contiene.

**Evidenza:** 16 ZIP, ~65,6 MB, tutti con CRC OK e SHA-256 coerenti con `SHA256SUMS.txt` (verifica rilanciata: tutte le voci `OK`). Il README li linka come download.

**Impatto:** gli artefatti non erano distribuiti dal ramo/PR; su un altro checkout i link del README erano morti. Il messaggio di commit era inesatto rispetto al contenuto.

**Stato:** chiuso per la parte delivery in `e2a9fd0` (`chore(build_output): aggiungi artefatti ZIP ...`), che traccia i 16 ZIP, i tre `SHA256SUMS.txt` e il report. Resta la scelta tra Git e pubblicazione su release GitHub; il messaggio di `1c6a6f5` va letto insieme al follow-up.

**Correzione proposta/eseguita:** commit separato `chore(build_output): artefatti ZIP e checksum` (eseguito in `e2a9fd0`); se in futuro si preferisce non tenere binari nel repository, pubblicare su release GitHub e aggiornare il README.

---

## 3. Cosa è verificato sano (evidence delle correzioni precedenti)

| Area | Evidence attuale | Esito |
| --- | --- | --- |
| Updater MailGuard senza ORIGIN GitHub | `mailguard/4.4.17/full_update.py:64-82,237-294` (feed Ed25519, `package_url`/`sha256`, upload `upload_sha256`); ispezione dell'artifact `AGGIORNAMENTO_COMPLETO` → nessun `ORIGIN=`/`releases/download` | OK |
| Rollback/firma | `extensions/native_update.py:616-700,1370+,1843-1860` — firma eseguita, `allow_unsigned` esplicito; docstring fail-closed | OK |
| Conferme update web | `actions/update_backup.php:300-302` (HTTP), `:358-361` (unsigned) | OK |
| TOTP collegato | `mailguard/4.4.17/.../u14_security_updates.py:19-62` e `u15_http.py:366-413` (login → `/otp`, `/security` con password + HTTPS) | OK |
| HTTPS lighttpd opzionale | `installer/setup/install.py:249-260,414-419` | OK |
| SSRF/URL | `modules/01_core_utilities.php:51-126` (IP sicuri, pin DNS, redirect revalidati) | OK |
| API header-only | `git grep YOUR_TOKEN` su `modules/26_health_dns_qos_pages.php` → 0 match | OK |
| Suricata | `installer/setup/install.py:298-303` e `installer/build_setup_7035.py:76-79` | OK |
| LF-safe nel gate | `tools/check_repository.py:14-21` (`archived_source_matches`) | OK come meccanismo; il gate fallisce per dati (F-02) |
| Artifact ZIP | 16 file, CRC 0 errori, tutte le voci `SHA256SUMS.txt` `OK`; manifest 7.1.6 = 7.1.6; 4.4.17 aggiornamento = 33 entry | OK |
| Segreti | `git grep` su `BEGIN ... PRIVATE KEY`, `AKIA...`, `ghp_...` → 0 match | OK |

**Nota storica:** le versioni `4.4.14`/`4.4.15` e i file in `mailguard/sources/` conservano ancora `ORIGIN` GitHub perché sono riproduzioni storiche di updater precedenti. Il percorso attivo `4.4.17` non li usa. Se la richiesta “rimuovi definitivamente” si intende anche sulle fonti storiche, va deciso: scrubberli romperebbe la ricostruzione/esatta equivalenza delle versioni passate. Questa è una decisione di policy, non un difetto del codice corrente.

---

## 4. Verifiche eseguite e esiti

| Comando/evidenza | Esito | Note |
| --- | --- | --- |
| `python -B tools/check_repository.py` | **FAIL** | `No complete native MailGuard release` (F-02) |
| `python -B security/test_genietto_common.py` | **FAIL/ERROR** | marker corrotto + path 4.4.11 (F-03) |
| `python -B security/test_genietto_assurance.py`, `..._broker.py`, `test_native_genietto.py` | **ERROR** | `ModuleNotFoundError: fcntl` — ambiente Windows, modulo POSIX; su CI Linux sono previsti |
| Verifica CRC/SHA dei 16 ZIP | **OK** | 0 CRC failure; tutte le voci dei tre `SHA256SUMS.txt` corrispondono |
| Ispezione artifact 4.4.17 | **OK** | `full_update.py` senza ORIGIN; `UPDATE_SSH` con 3 entry attese |
| `git grep` segreti | **OK** | 0 match |
| Test PHP/HTTP | non eseguiti localmente | `php` non presente in ambiente Windows; demandati a CI Linux |
| CI su `1c6a6f5` | non eseguita in questa sessione | attese F-01/F-02 rosse finché non corrette |

---

## 5. Rischio residuo e limiti

- Nessun collaudo su appliance fisica DietPi, host di posta reale, feed di produzione o traffico reale; i test sono unit/integrazione isolati e CI.
- PHP non è installato localmente: i test PHP sono stati demandati a CI, non eseguiti qui.
- Il gate `check_repository.py` è rosso per l'assenza di archivi completi; non è un problema di sorgenti IPTM (inventory 129 non ancora verificato in questa run) ma del data set delle versioni.
- Le directory storiche `4.4.14`–`4.4.17` sono mantenute; le precedenti sono rimosse ma rappresentate in `mailguard/sources/` (615 file unici + `INDEX.json`). La ricostruzione è possibile, ma non è stata eseguita automaticamente.
- `build_output/` è locale/untracked: la verificabilità su altro checkout dipende dal commit/push successivo.
- Il job `legacy-runtime` è manuale: la sua rottura non blocca la CI su PR, ma rende impossibile la regressione storica on demand.

---

## 6. Azioni proposte (non applicate, in attesa di conferma)

1. **A1 — Portare la CI alle fonti consolidate (F-01).** Aggiornare `tests.yml` e `current-security-audit.yml` a usare `build_output/mailguard/<ver>` per 4.4.15–4.4.17 e ricostruire 4.4.11–4.4.13 da `mailguard/sources/` + `INDEX.json` (o marcate come legacy con ricostruzione esplicita). Verificare con `act`/CI prima del merge.
2. **A2 — Rendere eseguibile il gate (F-02).** Aggiungere `RELEASE_SHA256SUMS.txt` per versione in `build_output/mailguard/<ver>` e estendere `check_repository.py` per usarlo, mantenendo l'insieme esatto di tre ZIP e il confronto con i sorgenti.
3. **A3 — Ripulire test/tooling (F-03/F-04).** Ripristinare il marker em dash, puntare i test a 4.4.17 o alle sorgenti consolidate, aggiornare i builder storici o marcarli come non eseguibili; mantenere i hash bindati.
4. **A4 — Documentazione (F-05/F-06).** Sostituire i link morti con path in `sources/`/note storiche e allineare le baseline agli audit a `1c6a6f5`.
5. **A5 — Delivery (F-07) — avviato.** `build_output/` è stato tracciato in `e2a9fd0` (16 ZIP + checksum + report). Resta la scelta se mantenere i binari in Git o pubblicarli su release GitHub; in quel caso aggiornare il README e la provenance di `1c6a6f5`.
6. **A6 — Re-verifica.** Rilanciare `check_repository.py`, i test Python, la verifica CRC/SHA e la CI; registrare l'esito in un report di follow-up (Wave 6/Fase 1 chiusa).

Tutte le azioni sono non distruttive: usano file preservati in `mailguard/sources/` e artifact verificati. Non richiedono modifiche a DB, deploy o release pubblicate.

---

## 7. Sintesi delle rimozioni e delle preservazioni

- Rimossi in `1c6a6f5`: 38 directory MailGuard storiche (`3.1.7`–`4.4.13`, compresi `4.0.0`–`4.4.13` ecc.) e 38 file in `releases/` non appartenenti alle ultime 3 versioni.
- Preservati: `mailguard/4.4.14`–`4.4.17`, `mailguard/setup-4.4.9/4.4.10/4.4.11/4.4.13-rc1`, `mailguard/source`, `mailguard/sources/` con 615 file unici + `INDEX.json`, e tutti i ZIP delle ultime 3 versioni in `build_output/`.
- Nessuna funzionalità dei prodotti correnti è rimossa o depotenziata; le rimozioni sono directory storiche/pacchetti e sono documentate nella matrice di parità.
- I vecchini updater con ORIGIN GitHub restano solo in copie storiche (`4.4.14`/`4.4.15` e `sources/`), non nel percorso attivo 4.4.17.

---

## 8. Appendice — mappa rapida file:line

- `.github/workflows/tests.yml`: 136, 221-229, 269-304.
- `.github/workflows/current-security-audit.yml`: 86-111.
- `tools/check_repository.py`: 22-25, 98.
- `security/test_genietto_common.py`: 29-33; `extensions/operator_insights.py`: 1452.
- `security/test_genietto_runtime_adapters.py`: 19, 174.
- `mailguard/setup-4.4.10/build_clean.py`: 10, 14; `mailguard/setup-4.4.11/build_clean.py`: 10, 14.
- `security/build_major.py`: 55-63, 92-94; `tools/capture_docs_7034_4411.py`: 127, 134.
- `README.md`: 253, 257, 378; `docs/SCREENSHOTS.md`: 35.
- `mailguard/4.4.17/full_update.py`: 64-82, 237-294; `extensions/native_update.py`: 616-700, 1843-1860; `actions/update_backup.php`: 300-302, 358-361; `u15_http.py`: 366-413; `installer/setup/install.py`: 249-260, 298-303, 414-419; `modules/01_core_utilities.php`: 51-126.

---

## 9. Follow-up retention (21/12/2026)

Applicata la finestra delle ultime tre versioni: IPTM 7.1.4-7.1.6, MailGuard 4.4.15-4.4.17, Genietto corrente, IoT Discovery 1.0.1/1.0.2, Suricata Atom3/Atom2. Rimossi `mailguard/4.4.14`, `setup-4.4.9/10/11/13-rc1`, `source/`, i 50 file sciolti 1.x-3.x e i residui del setup 4.4.6; le versioni precedenti restano ricostruibili da `mailguard/sources/INDEX.json` e dalla cronologia Git. Setup 4.4.17 ricostruito con fine riga LF da `mailguard/setup/`. Verifiche sul host: `tools/check_repository.py` passa (`tracked 1143`), `tests/release_retention_test.py` 4/4, `security/test_genietto_common.py` 4/4, `security/test_codeql_fixes.py` 7/7, `tests/mailguard_feed_timeout_test.py` 5/5. I test POSIX-only restano demandati a Linux CI.
