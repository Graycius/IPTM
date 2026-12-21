# Report di Consolidamento Repository IPTM
**Data:** 21/12/2026  
**Branch:** `build/iptm-716-mailguard-4417` (commit `602eb4e`, 1 commit ahead of origin)  
**Ultime versioni:** IPTM 7.1.6, MailGuard 4.4.17

---

## 1. Consolidamento sorgenti MailGuard (NON distruttivo)

**Creato:** `mailguard/sources/`  
**File unici preservati:** 615 (ogni hash SHA256 salvato una sola volta)  
**File su disco:** 616 (615 sorgenti + `INDEX.json`)  
**Dimensione totale:** ~6,9 MB  
**File cancellati:** 0 (nessuna rimozione effettuata)

### Struttura `mailguard/sources/`
```
mailguard/sources/
├── INDEX.json                          # Mappa ogni versione (3.1.7 → 4.4.17) ai file usati
├── install_401.py                      # Condiviso da 4.0.1, 4.4.12–4.4.15
├── update_worker.py                    # Condiviso da 4.1.0–4.4.15
├── INSTALLA_*.sh                       # Per versione
├── build_*.py                          # Per versione
├── install_*.py                        # Per versione
├── backup_admin_*.py                   # Per versione
├── full_update_*.py                    # Per versione
├── src/mailguard_modules316/           # 24 moduli, per epoca/versione
│   ├── __init__.py                     # Condiviso
│   ├── u01_runtime.py                  # Condiviso
│   └── u23_entrypoint.py               # Condiviso
├── config_base.py                      # Da mailguard/source/
├── scheduled_backup.py                 # Da mailguard/source/
├── update_format.py                    # Da mailguard/source/
├── imap-policy.lua                     # Da mailguard/source/fixtures/
├── rspamd-probe.py                     # Da mailguard/source/fixtures/
└── ...
```

### INDEX.json
Mappa ciascuna delle 42 versioni ai file sorgenti che utilizza, con percorso sorgente, percorso in `sources/` e SHA256. Permette di ricostruire qualsiasi versione storica anche dopo la rimozione delle directory per versione.

---

## 2. ZIP creati per le ultime 3 versioni

**Directory di output:** `C:\Users\vito\IPTM\build_output/`  
**Totale ZIP:** 16  
**Dimensione totale:** ~65,6 MB  
**Tutti i ZIP verificati:** CRC OK, SHA256 corrispondente alle release GitHub pubblicate

### IPTM (3 versioni)

| Versione | File | Tipo | SHA256 (primi 16 char) |
|---|---|---|---|
| 7.1.6 (ultima) | `IPTM_7.1.6_SETUP_COMPLETO_ATOM_N450.zip` | Setup completo | `8c84ada4543f2dde` |
| 7.1.6 (ultima) | `IPTM_7.1.6_UPDATE_ATOM_N450.zip` | Aggiornamento | `85a81808c29cc1bd` |
| 7.1.5 (backup 1) | `IPTM_7.1.5_UPDATE_ATOM_N450.zip` | Aggiornamento | `19c8f1d6e59daeda` |
| 7.1.4 (backup 2) | `IPTM_7.1.4_SETUP_COMPLETO_ATOM_N450.zip` | Setup completo | `7337bed89c893b33` |
| 7.1.4 (backup 2) | `IPTM_7.1.4_UPDATE_ATOM_N450.zip` | Aggiornamento | `32196103234a05db` |

Nota: IPTM 7.1.5 pubblica solo l'aggiornamento (nessun setup ufficiale, come da documentazione esistente).

### MailGuard (3 versioni)

| Versione | File | Tipo | SHA256 (primi 16 char) |
|---|---|---|---|
| 4.4.17 (ultima) | `MailGuard_Rspamd_4.4.17_SETUP_COMPLETO.zip` | Setup completo | `fa92da9e018b208a` |
| 4.4.17 (ultima) | `MailGuard_Rspamd_4.4.17_SOURCE.zip` | Sorgenti | `77cedf5f675eeaf5` |
| 4.4.17 (ultima) | `MailGuard_Rspamd_4.4.17_UPDATE_SSH.zip` | Runtime | `49df7202ce7b961c` |
| 4.4.17 (ultima) | `MailGuard_Rspamd_4.4.17_AGGIORNAMENTO_COMPLETO.zip` | Aggiornamento completo | `667d23205cc8aae1` |
| 4.4.16 (backup 1) | `MailGuard_Rspamd_4.4.16_AGGIORNAMENTO_COMPLETO.zip` | Aggiornamento completo | `d8c0834841679049` |
| 4.4.16 (backup 1) | `MailGuard_Rspamd_4.4.16_SOURCE.zip` | Sorgenti | `5b439dce6f577a52` |
| 4.4.16 (backup 1) | `MailGuard_Rspamd_4.4.16_UPDATE_SSH.zip` | Runtime | `77c9780506573837` |
| 4.4.15 (backup 2) | `MailGuard_Rspamd_4.4.15_SETUP_COMPLETO.zip` | Setup completo | `21f8341d5fff8ad9` |
| 4.4.15 (backup 2) | `MailGuard_Rspamd_4.4.15_SOURCE.zip` | Sorgenti | `b883ca8314bf16ad` |
| 4.4.15 (backup 2) | `MailGuard_Rspamd_4.4.15_UPDATE_SSH.zip` | Runtime | `18b254bc4b4d734b` |
| 4.4.15 (backup 2) | `MailGuard_Rspamd_4.4.15_AGGIORNAMENTO_COMPLETO.zip` | Aggiornamento completo | `a6d120728e7ee7aa` |

Checksum completi in:
- `build_output/iptm/SHA256SUMS.txt`
- `build_output/mailguard/SHA256SUMS.txt`
- `build_output/SHA256SUMS.txt` (complessivo)

---

## 3. Cosa NON è stato fatto (richiede conferma esplicita)

Le seguenti operazioni sono distruttive e NON sono state eseguite:

| Operazione | Cosa verrebbe rimosso | Motivazione |
|---|---|---|
| Rimozione versioni MailGuard vecchie | `mailguard/3.1.7` … `mailguard/4.4.13` (38 directory) | Mantieni solo 4.4.14, 4.4.15, 4.4.16, 4.4.17 (ultima + 3 backup) |
| Pulizia `releases/` | ZIP storici (RC25, RC50.x, 7.0.x, IOT_DISCOVERY, MailGuard 3.2.4/4.0.0) | Mantieni solo le ultime 3 versioni di setup/update |
| Rimozione `mailguard/setup-*` vecchi | `setup-4.4.9`, `setup-4.4.10`, `setup-4.4.11`, `setup-4.4.13-rc1` | Mantieni solo `setup/` e i template necessari |

**Nessuno di questi file è stato toccato.** Il consolidamento in `mailguard/sources/` garantisce che tutti i 615 file unici siano preservati anche dopo una eventuale rimozione.

---

## 4. Prossimi passi possibili

1. **Aggiornare documentazione** (README.md, parity matrices) per riflettere 7.1.6 e 4.4.17 come ultime versioni
2. **Rimuovere versioni MailGuard vecchie** (3.1.7 → 4.4.13) — richiede conferma esplicita
3. **Pulire `releases/`** — richiede conferma esplicita
4. **Commit e push** su `build/iptm-716-mailguard-4417` o `main`
5. **FASE 1** — audit multidimensionale P0-P3 con file:line evidence

---

## 5. Note di sicurezza

- Nessun segreto, credenziale o chiave in chiaro introdotto
- Nessun sistema di verifica aggiornamenti basato su scraping/diff GitHub aggiunto
- Tutte le modifiche sono tracciabili e reversibili (git disponibile, branch dedicato)
- I ZIP pubblicati su GitHub restano immutati (nessuna modifica a release esistenti)
