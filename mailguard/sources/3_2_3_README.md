# IPTM MailGuard 3.2.3 — riferimenti IMAP obsoleti

Aggiornamento cumulativo della 3.2.2, direttamente installabile anche sulla 3.2.1 e sulle precedenti basi supportate. Nessuna modifica alle configurazioni IPTM, LDAP, Rspamd, HTTP o alle dipendenze installate.

## Correzioni
- Se FETCH non conferma l'UID durante il controllo preliminare, esegue UID SEARCH esatto nella cartella già selezionata e verifica UIDVALIDITY prima e dopo. Solo una risposta valida e vuota permette di classificare l'UID come assente. Se SEARCH conferma l'UID, il controllo FETCH rigoroso rimane invariato. Nessuna inferenza da oggetto, mittente o UID di altre cartelle.
- L'assenza confermata aggiorna esclusivamente il riferimento locale di quarantena, purché identità della casella, revisione e assenza di intenti bloccanti siano confermate. Stato Non presente (sincronizzato), senza cancellazione di email, riferimenti o apprendimenti. Una nuova osservazione verificata può ripristinare lo stato disponibile.
- Diagnostica > Riferimenti IMAP locali: verifica in sola lettura per casella, massimo 50 UID appartenenti alla stessa cartella e UIDVALIDITY per ciclo. Verifica periodica opportunistica ogni 10 minuti per casella attiva, senza forzare la scansione quando il server è occupato; manuale anche a filtro in pausa. Nessun recupero automatico degli UID di una cartella diversa. Una UIDVALIDITY cambiata non prova l'assenza del messaggio e conserva i riferimenti.
- Operazioni: gli errori storici FETCH riferiti ad apprendimenti con riferimento ora non disponibile sono segnalati come tali. I singoli task e il loro risultato originale rimangono nel registro; nessuna ripetizione automatica, fusione distruttiva o cancellazione.
- L'avviso relativo ai ripristini con UID ignoto conta soltanto le identità non ancora verificate manualmente. Il totale storico resta in Diagnostica. Una conferma manuale non certifica l'UID di destinazione.

## Installazione
Mettere in pausa la coda manuale e attendere la conclusione delle operazioni in corso. Eseguire come root:
```bash
python3 install_323.py --apply
```
Il pacchetto completo include la base verificata per l'installazione offline:
```bash
bash INSTALLA.sh
```
Non richiede upgrade delle librerie. Backup e rollback verificato del runtime. Supporta installazioni esistenti, non server vuoti. L'aggiornamento web HTTP preesistente rimane disponibile; lo ZIP nativo qui fornito è per l'installer SSH.

## Verifiche
[CI di riferimento](https://github.com/Graycius/IPTM/actions/runs/49407285358): 96 test sintetici, 308 verifiche runtime/HTTP, 6 scenari deployment/rollback simulati, 25 sorgenti compilati. Totale 410 verifiche e scenari. Test della distinzione tra UID assente e FETCH incoerente, SEARCH malformata, UIDVALIDITY diversa, integrità storico e contatori, verifica con filtro in pausa. IMAP/systemd simulati, SQLite reale. Non sono stati verificati direttamente Gmail, PEC o Rspamd in produzione.

SHA-256 UPDATE: `5f19450909e590f1c1a590ba9ce951ac745fc2c50306ad87546aa628db0d17c9`
SHA-256 SOURCE: `af46766acb0c8cf769a93c1a61ec24e639193f932586d03e87af9e42f8ddece4`

I dati storici senza identificativo globale Gmail non possono essere ricostruiti in modo affidabile. Non si introduce un parser permissivo né si ripete automaticamente l'apprendimento fallito. Il recupero dei rifiuti preventivi preesistente resta disponibile. Per riferimenti assenti si conserva il registro; i duplicati storici rimangono distinti per audit. Il controllo massivo procede per gruppi, non con una scansione illimitata in una richiesta web. Candidato al collaudo operativo.
