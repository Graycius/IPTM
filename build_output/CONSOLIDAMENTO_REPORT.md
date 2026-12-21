# Report di consolidamento del repository IPTM

**Data:** 21/12/2026
**Branch:** `build/iptm-716-mailguard-4417`
**Finestra supportata:** IPTM 7.1.4–7.1.6, MailGuard 4.4.15–4.4.17, Genietto corrente, IoT Discovery 1.0.1/1.0.2, Suricata Atom3 con rollback Atom2.

---

## 1. Sorgenti MailGuard consolidati

`mailguard/sources/` è l'unica fonte per ricostruire le versioni MailGuard.

- 616 file unici (ogni SHA-256 salvato una volta) più `INDEX.json`.
- `INDEX.json` mappa 42 versioni (3.1.7 → 4.4.17) su percorso originale, percorso consolidato e SHA-256.
- I file `retention/`, `source/` e `src/` sono conservati nelle rispettive sottodirectory.

## 2. Versioni mantenute

| Prodotto | Versioni mantenute | Dove |
|---|---|---|
| IPTM | 7.1.6, 7.1.5, 7.1.4 | `build_output/iptm/`, manifest nativo 7.1.6 |
| MailGuard | 4.4.17, 4.4.16, 4.4.15 | `mailguard/<versione>/` e `build_output/mailguard/` |
| Genietto | corrente | `genietto/` (nessuna directory per versione) |
| IoT Discovery | 1.0.2, 1.0.1 | `discovery/` |
| Suricata | Atom3 + rollback Atom2 | `suricata-atom/` |

Oltre alla finestra, le versioni precedenti restano ricostruibili da `mailguard/sources/INDEX.json` e recuperabili dalla cronologia Git. La directory `releases/` è vuota; gli archivi supportati sono in `build_output/`.

## 3. Rimozioni di questo passaggio

Rimosse le versioni fuori finestra e i relativi residui:

- `mailguard/4.4.14` (identica a 4.4.15 per i file tracciati, dopo il confronto `git diff --no-index`);
- `mailguard/setup-4.4.9`, `setup-4.4.10`, `setup-4.4.11`, `setup-4.4.13-rc1`;
- `mailguard/source` (sorgente storico 3.x);
- 50 file sciolti in `mailguard/` (installer e pacchetti 1.x–3.x);
- `mailguard/setup/build_clean.py`, `integration.sh`, `test_clean.py` (residui del setup 4.4.6);
- `tools/build_mailguard_4414_qa.py`, `tools/build_mailguard_4414_direct.py`, `tools/verify_iptm_712_mailguard_4414_pair.py` e i test `test_mailguard_4414_*`.

Ogni contenuto rimosso era già tracciato: il recupero è possibile da Git. Un backup ZIP delle versioni meno recenti è stato creato in `C:\Users\vito\AppData\Local\Temp\opencode\retention-backup-20261221.zip` (1.046.387 byte). Il backup è temporaneo; la cronologia Git è la copia durevole.

## 4. Codice integrato o aggiornato

- `mailguard/setup/` contiene ora i sorgenti canonici 4.4.17 con fine riga LF: `INSTALLA.sh`, `README.md`, `setup_clean.py`, `scheduled_backup.py`, `update_format.py`, `imap-policy.lua`, `rspamd-probe.py`.
- `tools/build_mailguard_4417_qa.py` legge direttamente `mailguard/setup/` con SHA-256 attesi, senza dipendere da ZIP preesistenti o dal template 4.4.13.
- Il setup 4.4.17 è stato ricostruito senza CRLF nei file testuali.
- `.gitattributes` forza LF per `mailguard/setup`, `mailguard/sources`, i `.run` di Discovery e i `.patch`.

## 5. Artefatti 4.4.17

`build_output/mailguard/4.4.17/`:

| Archivio | SHA-256 |
|---|---|
| `MailGuard_Rspamd_4.4.17_AGGIORNAMENTO_COMPLETO.zip` | `c049337ee03db2d501d8379586789c63697034429ab9bca3aabae1b5b77c9f8a` |
| `MailGuard_Rspamd_4.4.17_SETUP_COMPLETO.zip` | `a9f7f305d4cd2ac34a6b1c559ece9b1816a0ecfe0a34f60507264b1d75b3cf09` |
| `MailGuard_Rspamd_4.4.17_SOURCE.zip` | `f5a7fb1ca2ee9a28bf5bd4f55cac43cb67cf411aa7203c25bdff0718a4508a78` |
| `MailGuard_Rspamd_4.4.17_UPDATE_SSH.zip` | `2c20b0b2398862eb9302a419d7fa9f7cc8229741adc0bf534a04fc7a53fc962e` |

Gli ZIP 4.4.15 e 4.4.16 restano quelli pubblicati, con `RELEASE_SHA256SUMS.txt` per la verifica. IPTM 7.1.4–7.1.6 restano in `build_output/iptm/` con `SHA256SUMS.txt`.

## 6. Correzioni ai checksum

- `discovery/SHA256SUMS.txt` e `SHA256SUMS_1.0.2.txt` sono allineati agli hash LF dei `.run` (`706ee501…` per 1.0.1, `d6303281…` per 1.0.2).
- `suricata-atom/dist/SHA256SUMS.txt` corrisponde ai byte dei `.deb`, dello ZIP e della patch.

## 7. Verifiche eseguite

| Controllo | Esito |
|---|---|
| `python -B tools/check_repository.py` | passa: `tracked 1143`, `iptm 7.1.6`, `native_members 129`, `mailguard 4.4.17`, `core_identical true` |
| `python -B tests/release_retention_test.py` | 4 test OK: finestra versioni, inventari SHA-256, ZIP validi, setup LF coerente |
| `python -B security/test_genietto_common.py` | 4 test OK |
| `python -B security/test_codeql_fixes.py` | 7 test OK sui sorgenti 4.4.17 |
| `python -B tests/mailguard_feed_timeout_test.py` | 5 test OK |
| `python -B tools/generate_sbom.py --write` | SBOM CycloneDX rigenerato |

I test che richiedono `fcntl`, `pwd`, `grp` o `os.O_DIRECTORY` (catena updater MailGuard, checkpoint Advisor) non sono eseguibili su Windows. L'esecuzione autoritativa resta il runner Linux CI.

## 8. Limiti

- Nessun collaudo su gateway fisico, host di posta reale o feed di produzione.
- I test PHP non sono stati eseguiti localmente (`php` non disponibile).
- `tools/ci/mailguard-tests.sh` va verificato su Linux dopo il riordino.
- Alcuni strumenti storici (`security/build_major.py`, `tools/capture_docs_7034_4411.py`, builder QA 4.4.15/4.4.16) richiedono un albero storico materializzato da Git; non sono invocati dalla CI corrente.
