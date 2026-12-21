# MailGuard 4.0.2 — Addestra e gestisci Spam

Aggiornamento offline da MailGuard 4.0.1 ufficiale. IPTM, Suricata, configurazioni, credenziali, database e risorse fisse non vengono modificati.

- Addestra apre direttamente la cartella Spam configurata del provider; resta disponibile anche in pausa.
- Consultazione paginata, ricerca IMAP server-side su mittente, dominio, oggetto o data (AAAA-MM-GG, data interna IMAP). Massimo 50.000 UID per ricerca, 20 intestazioni per pagina; per testo non ASCII serve il supporto UTF-8 del provider.
- Ripristino in INBOX, ripristino con apprendimento non spam, apprendimento spam/non spam, inserimento e rimozione whitelist/blacklist per indirizzo o dominio.
- Ripristina + whitelist e Impara spam + blacklist: regola e coda sono registrate atomicamente; l'operazione IMAP/Rspamd successiva ha il proprio esito in Operazioni. Nessun riaddestramento automatico opposto a una classificazione precedente.
- Le regole sono per casella, sostituiscono solo la regola professionale opposta per la stessa voce e non cambiano le liste statiche. La whitelist richiede mittente autenticato e mantiene i controlli antivirus configurati.
- Rimozione reversibile nel Cestino del provider (cartella speciale IMAP `\\Trash` univoca, supporto MOVE, evidenza e UID verificabili). Nessun EXPUNGE o eliminazione definitiva; gli esiti incerti bloccano ulteriori mutazioni della casella.
- La consultazione non segna come letto. Non è necessario installare nuovi servizi o dipendenze. Restrizioni sulle caselle istituzionali conservate.
- Le liste richiedono l'assenza di operazioni manuali pendenti della stessa casella. I messaggi oltre 25 MiB non sono addestrabili o spostabili nel Cestino tramite questo percorso; rimane disponibile il solo ripristino con i limiti preesistenti.

## Installazione

Completare le operazioni in corso e mettere in pausa la coda manuale. Scaricare il pacchetto AGGIORNAMENTO_COMPLETO, estrarlo in una directory privata e lanciare da root:

```bash
bash INSTALLA.sh
```

L'installer ricostruisce e confronta il runtime con la base ufficiale inclusa, verifica automaticamente gli hash e la sintassi, esegue i controlli sintetici, usa il drenaggio e il backup della 4.0.1, verifica motore e proxy e ripristina i file precedenti in caso di errore. Non richiede di digitare un SHA-256. È un aggiornamento della 4.0.1, non un setup per host vuoto. 

Collaudi CI con SQLite reale, IMAP e systemd simulati; nessuna prova sul DietPi reale o sui provider Gmail/PEC reali. Distribuzione prerelease.
