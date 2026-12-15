# MailGuard 4.1.1 — Consultazione IMAP indipendente

Correzione mirata della 4.1.0. Installazione cumulativa da 4.0.1, 4.0.2, 4.0.3 o 4.1.0 ufficiale, senza passaggi intermedi. Runtime monolitico e modulare verificati.

Spam, INBOX, ricerca, anteprima e scelta cartelle utilizzano un unico slot IMAP interattivo dedicato, non condiviso con il pool dei worker. La consultazione è in sola lettura (EXAMINE, FETCH PEEK, nessun MOVE, STORE o EXPUNGE); il socket viene chiuso all'uscita. Nessun aumento dei worker fissi. Timeout per connessione di 10 s e per singolo comando interattivo di 15 s; DNS, TLS, rinnovo OAuth e più comandi consecutivi possono richiedere più tempo. Non promette un tempo massimo per l'intera richiesta.

Il preflight Spam e la registrazione delle azioni in coda non acquisiscono più il lease di scansione; rispettano il lock globale di politica, transazioni SQLite, revisione e UIDVALIDITY. MOVE, ripristino, cestino e apprendimento continuano a essere eseguiti dai worker serializzati, con journal e verifiche. La consultazione non interrompe la scansione; un'operazione già in corso può ritardare la registrazione della coda. Backup coordinati, aggiornamenti, RAM insufficiente, rinnovi OAuth concorrenti o una seconda consultazione possono ancora impedire temporaneamente l'accesso.

Tre copie di aggiornamento riconosciute, backup e rollback applicativo conservati. Nessun intervento su IPTM, Suricata, Redis o Rspamd; nessuna gestione adattiva.

Installazione da root: estrarre il pacchetto completo in directory privata, eseguire `bash INSTALLA.sh`. Prima mettere in pausa la coda manuale e attendere le operazioni attive. Nessuno SHA manuale.

Prerelease: test HTTP locale con IMAP simulato, filesystem e SQLite reali, systemd simulato. Non collaudato sui provider reali o sul DietPi fisico.