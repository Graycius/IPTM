# IPTM MailGuard 3.1.7 — aggiornamento SSH

**Candidato alla verifica di rilascio, non ancora certificato su DietPi/Gmail.** Sviluppato dal payload ufficiale 3.1.6 (commit 492f1d19b2ecca666639c7c3a84942044d425c3b) e dalla R6. Il runtime comprende il loader e tutte le 24 unità Python. L'ABI interna 316 e il nome dell'archivio sono mantenuti per compatibilità; la versione applicativa è 3.1.7.

## Contenuto
- `MailGuard_Rspamd_3.1.7_UPDATE_SSH.zip`: pacchetto con manifest e i due file applicativi; **non caricare nella vecchia UI di aggiornamento**, che accetta soltanto un file Python e il suo manifest.
- `MailGuard_Rspamd_3.1.7_SOURCE.zip` e `source/`: sorgenti del runtime, inclusa la versione monolitica di fallback.
- `install_317.py`: verifica SHA-256, inventario/CRC, compilazione, regressioni sintetiche in entrambe le modalità; applicazione solo da root con `--apply`.
- `SHA256SUMS.txt`: digest dei pacchetti.

## Modifiche
- R6 integrata nelle unità native: COPYUID, recupero Gmail con X-GM-MSGID, controllo RAM, motivazioni di errore e tempi.
- Riutilizzo della connessione dopo ripristino soltanto a destinazione confermata, senza intenti aperti e con revisione successiva e configurazione invariata. Nessun retry automatico dopo azione remota incerta.
- Priorità operazioni manuali, pausa/ripresa persistente con autenticazione e CSRF preesistenti, progressione e velocità in Operazioni.
- Link Rspamd basati sull'Host autorizzato della richiesta, senza modifiche al firewall.
- Manutenzione visibile al servizio; backup SQLite e dei file; verifica motore, worker e proxy 8443; rollback dei file, mai ripristino automatico del database.

## Verifica e aggiornamento
```bash
python3 install_317.py --verify-only --package MailGuard_Rspamd_3.1.7_UPDATE_SSH.zip
sudo python3 install_317.py --apply --package MailGuard_Rspamd_3.1.7_UPDATE_SSH.zip
```
Senza `--package` l'installer scarica da un commit immutabile e controlla il digest. Supportate 3.1.6 ufficiale e R6 con backup originale verificabile. Nessuna nuova installazione da zero in questo pacchetto. Il comando non reinstalla Rspamd, non modifica IPTM e non cancella la coda. Se rimane un intento di mutazione, si interrompe senza aggiornare. Preferire una finestra con coda vuota.

## Limiti
Gli esiti storici incerti e gli UID di destinazione non noti non vengono ripetuti o associati in base a oggetto/mittente. Occorre riconciliazione verificata in Diagnostica o nel client. Nessuna rimozione indiscriminata dei lock di sicurezza. Prestazioni reali, scansione storica, funzionamento OAuth, interfaccia su DietPi e regressioni IMAP complete richiedono collaudo operativo. L'installer non è un installatore per server vuoto; gli altri componenti della 3.1.6 rimangono in uso. Non presentare come rilascio stabile prima dei risultati.

## Verifiche aggiuntive
- `build_317.py --out /tmp/mg317-build`: riproduzione deterministica degli ZIP.
- `smoke_317.py`: avvio isolato del runtime, prova HTTP e controlli CSRF/Host/pause/resume senza collegarsi alla posta reale.
- `audit_queue.py`: inventario in sola lettura degli esiti incerti e dei ripristini con UID non noto; nessun retry o MOVE.
- L'installer sospende e riattiva il timer watchdog durante la sostituzione del runtime per evitare restart concorrenti.

## Esito CI
[Run 49390751931](https://github.com/Graycius/IPTM/actions/runs/49390751931): riproduzione esatta SHA-256 di entrambi gli ZIP, 25 sorgenti compilati, 96 casi sintetici (48 per modalità) e 28 controlli del runtime/HTTP isolato (14 per modalità) superati. Non è un test contro caselle reali né una prova di systemd su DietPi.

> Nota di manutenzione: i sorgenti Python presenti su `main` includono le successive correzioni CodeQL. Per ricostruire byte per byte gli archivi originali 3.1.7, usare il commit immutabile `834668bbe256b6ab0e7954ab503f3589a9669101`. Gli archivi e i digest storici non sono stati sostituiti. Per il runtime aggiornato usare la 3.2.4 o successiva.
