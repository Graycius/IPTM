# Report di consolidamento del repository IPTM

**Data:** 23/12/2026  
**Base:** `main` al commit `5ba121a`. Correzioni verificate su `fix/release-inventory` al commit `0dceb98`.

**Finestra supportata:** IPTM 7.1.11, MailGuard 4.4.20 (solo le ultime versioni complete), Genietto corrente, IoT Discovery 1.0.1/1.0.2, Suricata Atom3 con rollback Atom2.

---

## 1. Sorgenti MailGuard consolidati

`mailguard/sources/` conserva i sorgenti storici. Il builder QA 4.4.20 usa `mailguard/4.4.20/` e `mailguard/setup/`.

- `INDEX.json` mappa le versioni su percorso originale, percorso consolidato e SHA-256.
- I file `retention/`, `source/` e `src/` sono conservati nelle rispettive sottodirectory.
- L'indice contiene 1.264 riferimenti per 45 versioni. Con il checkout LF, 161 hash coincidono direttamente e 1.103 coincidono solo ricostruendo i fine riga CRLF. L'indice storico è rimasto invariato.
- Per 4.4.18, 4.4.19 e 4.4.20 tutti i 96 riferimenti coincidono byte per byte sia con i sorgenti consolidati sia con le directory di versione. Il test di aggiornamento da 4.4.16 usa il codice pubblicato al commit `cc598745`.

---

## 2. Versioni mantenute

| Prodotto | Versioni mantenute | Dove |
|---|---|---|
| IPTM | **7.1.11** | `build_output/iptm/7.1.11/`, manifest nativo 7.1.11 |
| MailGuard | **4.4.20** | `mailguard/4.4.20/` e `build_output/mailguard/4.4.20/` |
| Genietto | corrente | `genietto/` (nessuna directory per versione) |
| IoT Discovery | 1.0.2, 1.0.1 | `discovery/` |
| Suricata | Atom3 + rollback Atom2 | `suricata-atom/` |

Gli ZIP di IPTM 7.1.9/7.1.10 e MailGuard 4.4.18/4.4.19 sono stati rimossi da `build_output/`. Le directory `mailguard/4.4.18/` e `mailguard/4.4.19/` restano disponibili per i test di compatibilità.

---

## 3. Rimozioni di questo passaggio

Rimosse le versioni fuori finestra e i relativi residui:

- `build_output/iptm/7.1.9/` e `build_output/iptm/7.1.10/` (2 ZIP ciascuna)
- `build_output/mailguard/4.4.18/` e `build_output/mailguard/4.4.19/` (4 ZIP + checksum ciascuna)
- `mailguard/setup-4.4.10/` e `mailguard/setup-4.4.11/` (vuote, solo `__pycache__`)
- 9 directory `__pycache__/` sparse nel checkout
- Directory `backups/` (untracked, temporanea)

La pulizia ha preservato `suricata-atom/`, `discovery/` e il codice applicativo. La correzione successiva riguarda i test, il workflow, l'inventario IPTM e questo report.

---

## 4. Artefatti attuali

### `build_output/iptm/7.1.11/`

| Archivio | SHA-256 |
|---|---|
| `IPTM_7.1.11_SETUP_COMPLETO_ATOM_N450.zip` | `b2acc04376ab3638988daa011892ad37a4ecdc3c95651c71ec77c058214c2e09` |
| `IPTM_7.1.11_UPDATE_ATOM_N450.zip` | `21a29d42feec1f91e4cbe13cf637cf95a44b496895d27fcca0f9f7deab82afc0` |

### `build_output/mailguard/4.4.20/`

| Archivio | SHA-256 |
|---|---|
| `MailGuard_Rspamd_4.4.20_AGGIORNAMENTO_COMPLETO.zip` | `781b2bac6b8b2f2f25216efc8631dc82113cb6b3fbf9f850b9374852cbb39055` |
| `MailGuard_Rspamd_4.4.20_SETUP_COMPLETO_QA.zip` | `93909cdd72d7a9acba918cd41e878c3c5c0d28fe7ea6ee076daf84de2a8efe52` |
| `MailGuard_Rspamd_4.4.20_SOURCE.zip` | `f33fb17ae9a4d706a9378f667b3069cbcb581ea16d802f9031136720b72dd931` |
| `MailGuard_Rspamd_4.4.20_UPDATE_SSH.zip` | `f8b292cc0f6e94c2fce0c2c5fd886636321e51c4a3d254cfc99e0cb9aa80cced` |

Ogni percorso è relativo alla directory del proprio inventario. Gli inventari generale, IPTM, MailGuard e MailGuard 4.4.20 contengono rispettivamente 6, 2, 4 e 4 voci. `RELEASE_SHA256SUMS.txt` include i 3 ZIP MailGuard destinati al rilascio ed esclude il setup QA.

---

## 5. Verifiche eseguite

| Controllo | Esito |
|---|---|
| `python -B tools/check_repository.py` | passa: `tracked 1188`, `iptm 7.1.11`, `native_members 129`, `mailguard_archived 4.4.20`, `mailguard 4.4.20`, `bytecode_tracked 0`, `core_identical true`, `current_runtime_source_identical true` |
| Sintassi YAML workflow (5 file) | tutti validi (`build.yml`, `current-security-audit.yml`, `release.yml`, `repository-integrity.yml`, `tests.yml`) |
| `sha256sum -c` sui cinque inventari | 19/19 voci valide per 6 ZIP distinti |
| `python -B tests/release_retention_test.py -v` | 6/6 test superati su Windows e Linux, inclusi CRC, percorsi e rifiuto di voci obsolete, errate, mancanti o duplicate |
| `tools/build_mailguard_4420_qa.py` in directory temporanea su Windows | 4/4 ZIP ricostruiti identici a quelli distribuiti |
| `python -B security/test_genietto_common.py` | 4 test OK |
| `python -B security/test_codeql_fixes.py` | 7 test OK |
| Ricerca di credenziali in chiaro durante la pulizia | Nessuna corrispondenza segnalata dal controllo `grep` iniziale. La verifica era limitata ai pattern cercati. |
| File tracciati `__pycache__`/`.pyc`/`.pyo` | 0 |

**Linux:** [GitHub Actions – Tests, esecuzione 51350528777](https://github.com/Graycius/IPTM/actions/runs/51350528777) su `0dceb98`: superati `regression`, `genietto`, `trixie`, `iptm`, `packages / packages` e `mailguard`. Esclusi per configurazione i tre job storici e i tre job di build/verifica Suricata.

Il builder ha verificato offline l'aggiornamento alla 4.4.20 da ciascuna versione dalla 4.4.15 alla 4.4.19. `tools/ci/mailguard-tests.sh` ha ripetuto il controllo dalla 4.4.19 sugli artefatti della CI. Il job IPTM ha eseguito i test degli adattatori Genietto con l'unico ZIP `UPDATE_SSH` in `build_output/mailguard/`.

Per ripetere il controllo sull'archivio distribuito, dalla radice del repository su Linux:

```bash
python3 -B tests/test_mailguard_4420_updater.py 4.4.19 build_output/mailguard/4.4.20
```

---

## 6. Limiti

- Nessun collaudo su gateway fisico, host di posta reale o feed di produzione.
- I test PHP non sono stati eseguiti localmente (`php` non disponibile).
- I test POSIX richiedono Linux. GitHub Actions segnala la deprecazione di Node.js 20 per le azioni di checkout e trasferimento degli artefatti, eseguite con Node.js 24.
- Alcuni strumenti storici (`security/build_major.py`, `tools/capture_docs_7034_4411.py`, builder QA 4.4.15/4.4.16) richiedono un albero storico materializzato da Git; non sono invocati dalla CI corrente.

---

## 7. Commit

- `a9f8008` — cleanup: rimosse versioni penultime da `build_output` e residui
- `7d21aa1` — fix(sha): corretto percorso SHA256SUMS per ZIP 7.1.11 e 4.4.20
- `e7d3255` — corretti l'inventario IPTM e i test di conservazione delle versioni
- `0dceb98` — attivati i test per modifiche a `build_output/**` e aggiornata la selezione del runtime MailGuard
