# IPTM MailGuard 3.1.8 — ripristino per blocchi

Candidato cumulativo per installazioni esistenti di MailGuard 3.1.6 ufficiale, 3.1.6 R6 (con backup originale verificabile) e 3.1.7 verificata. Non modifica IPTM, firewall, Rspamd o credenziali.

## Comportamento
- Massimo cinque messaggi consecutivi della stessa casella, lotto, azione e UIDVALIDITY, purché la casella sia abilitata e la politica di ripresa automatica lo consenta.
- Sospende le scansioni della singola casella una volta per blocco, salva flag e revisione precedenti in SQLite, e mantiene l'account lease. Le altre caselle restano schedulate; i lock di sicurezza per singolo messaggio restano intatti.
- Riusa la connessione IMAP se revisioni, configurazione, protezione ed esito del MOVE sono confermati. Nessuna ripetizione automatica di azioni remote incerte.
- Ripristina lo stato precedente solo al termine di un blocco sicuro (anche in caso di pausa prima del messaggio successivo). Il budget di 120 secondi è controllato tra messaggi, non interrompe un MOVE già avviato.
- Se UID/protezione non confermati, timeout, crash o variazione di configurazione, ferma il blocco e richiede verifica. I messaggi ancora in attesa restano in coda. La sezione Operazioni mostra il blocco e consente di chiudere una verifica **solo dopo conferma esplicita e assenza di intenti incerti**, lasciando il filtro in pausa; l'amministratore può quindi riattivarlo manualmente.
- Gli altri miglioramenti della 3.1.7 sono mantenuti.

## Installer
```bash
python3 install_318.py --verify-only
sudo python3 install_318.py --apply
```
Lo script autonomo scarica esclusivamente la base 3.1.7 da commit immutabile, ne verifica il SHA-256, ricostruisce nativamente il runtime e verifica i due digest pubblicati dal CI. Esegue 96 test sintetici/compilazione prima di arrestare i servizi, crea backup SQLite/runtime, controlla worker e proxy web e ripristina i file precedenti se l'avvio fallisce. Non ripristina automaticamente il database. Usare a coda ferma quando possibile. Non caricare il ZIP tramite la vecchia UI. Non è un installer da zero.

Per riproduzione offline dalla base ZIP verificata:
```bash
python3 install_318.py --build-only --base-package ../3.1.7/MailGuard_Rspamd_3.1.7_UPDATE_SSH.zip --out ./dist
python3 test_batch_318.py --package ./dist/MailGuard_Rspamd_3.1.8_UPDATE_SSH.zip
```

## Verifiche e pacchetti
[GitHub Actions — run 49393241178](https://github.com/Graycius/IPTM/actions/runs/49393241178).
[Artefatto con ZIP di aggiornamento, sorgenti nativi, installer e test](https://github.com/Graycius/IPTM/actions/runs/49393241178/artifacts/16808169077) (può richiedere accesso a GitHub e scade secondo la retention di Actions; la build rimane riproducibile dal repository).

- 96 test sintetici (48 per modalità), 25 sorgenti compilati.
- 88 controlli del runtime reale con IMAP simulato (44 per modalità), inclusi 5 ripristini con apprendimento sulla stessa connessione, una sola revisione, secondo blocco, UID ignoto, timeout MOVE, recupero dopo riavvio, pause, revisione concorrente, CSRF/Host e conferma esplicita.
- SHA-256 UPDATE: `fadd9d968b3bb7b8b0f4d5e344f45bac86ee15181c740e892eb1b7c1b6066aa4`
- SHA-256 SOURCE: `00ad26ffe3a2e67403cae5b977679e4f549d05ef0ab1cafec107b7544e280841`

I tempi reali dipendono da IMAP e Rspamd; non ancora misurati sul DietPi. Il CI non prova Gmail reale, Rspamd o systemd sul server. Nessun recupero automatico degli esiti storici incerti. I file precedenti restano disponibili. Il runtime generato comprende 24 moduli, fallback monolitico e manifest; il template è un sorgente di build, non va eseguito direttamente.
