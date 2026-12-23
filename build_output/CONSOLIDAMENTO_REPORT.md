# Report di consolidamento del repository IPTM

**Data:** 23/12/2026  
**Branch:** `main` (allineato a `origin/main`)  
**Finestra supportata:** IPTM 7.1.11, MailGuard 4.4.20 (solo le ultime versioni complete), Genietto corrente, IoT Discovery 1.0.1/1.0.2, Suricata Atom3 con rollback Atom2.

---

## 1. Sorgenti MailGuard consolidati

`mailguard/sources/` è l'unica fonte per ricostruire le versioni MailGuard.

- `INDEX.json` mappa le versioni su percorso originale, percorso consolidato e SHA-256.
- I file `retention/`, `source/` e `src/` sono conservati nelle rispettive sottodirectory.
- Ogni versione è ricostruibile da `mailguard/sources/INDEX.json` o recuperabile dalla cronologia Git.

---

## 2. Versioni mantenute

| Prodotto | Versioni mantenute | Dove |
|---|---|---|
| IPTM | **7.1.11** | `build_output/iptm/7.1.11/`, manifest nativo 7.1.11 |
| MailGuard | **4.4.20** | `mailguard/4.4.20/` e `build_output/mailguard/4.4.20/` |
| Genietto | corrente | `genietto/` (nessuna directory per versione) |
| IoT Discovery | 1.0.2, 1.0.1 | `discovery/` |
| Suricata | Atom3 + rollback Atom2 | `suricata-atom/` |

Le versioni penultime (IPTM 7.1.9/7.1.10, MailGuard 4.4.18/4.4.19) sono state rimosse da `build_output/` e il relativo `SHA256SUMS.txt` è stato aggiornato. Gli archivi supportati sono solo in `build_output/`.

---

## 3. Rimozioni di questo passaggio

Rimosse le versioni fuori finestra e i relativi residui:

- `build_output/iptm/7.1.9/` e `build_output/iptm/7.1.10/` (2 ZIP ciascuna)
- `build_output/mailguard/4.4.18/` e `build_output/mailguard/4.4.19/` (4 ZIP + checksum ciascuna)
- `mailguard/setup-4.4.10/` e `mailguard/setup-4.4.11/` (vuote, solo `__pycache__`)
- 9 directory `__pycache__/` sparse nel checkout
- Directory `backups/` (untracked, temporanea)

**Non toccati:** `suricata-atom/`, `discovery/`, e tutto il codice corrente (genietto, extensions, modules, actions, security, tests, tools, runtime, loader, installer, crowdsec, assets, config, docs, .github).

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

I file `SHA256SUMS.txt` di `build_output/` e `build_output/mailguard/` contengono gli stessi hash con percorsi relativi.

---

## 5. Verifiche eseguite

| Controllo | Esito |
|---|---|
| `python -B tools/check_repository.py` | passa: `tracked 1188`, `iptm 7.1.11`, `native_members 129`, `mailguard_archived 4.4.20`, `mailguard 4.4.20`, `bytecode_tracked 0`, `core_identical true`, `current_runtime_source_identical true` |
| Sintassi YAML workflow (5 file) | tutti validi (`build.yml`, `current-security-audit.yml`, `release.yml`, `repository-integrity.yml`, `tests.yml`) |
| Verifica hash SHA256SUMS (10 archivi) | tutti e 10 OK contro i file effettivi |
| `python -B security/test_genietto_common.py` | 4 test OK |
| `python -B security/test_codeql_fixes.py` | 7 test OK |
| Segreti/credenziali/chiavi in chiaro | nessuno trovato (grep negativo) |
| File tracciati `__pycache__`/`.pyc`/`.pyo` | 0 |

I test che richiedono `fcntl`, `pwd`, `grp` o `os.O_DIRECTORY` (catena updater MailGuard, checkpoint Advisor) non sono eseguibili su Windows. L'esecuzione autoritativa resta il runner Linux CI.

---

## 6. Limiti

- Nessun collaudo su gateway fisico, host di posta reale o feed di produzione.
- I test PHP non sono stati eseguiti localmente (`php` non disponibile).
- `tools/ci/mailguard-tests.sh` va verificato su Linux dopo il riordino.
- Alcuni strumenti storici (`security/build_major.py`, `tools/capture_docs_7034_4411.py`, builder QA 4.4.15/4.4.16) richiedono un albero storico materializzato da Git; non sono invocati dalla CI corrente.

---

## 7. Commit

- `a9f8008` — cleanup: rimosse versioni penultime da `build_output` e residui
- `7d21aa1` — fix(sha): corretto percorso SHA256SUMS per ZIP 7.1.11 e 4.4.20

Entrambi pushati su `origin/main`. Working tree pulito, `main` == `origin/main`.
