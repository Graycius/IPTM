# MailGuard 4.0.3 — Retention 3 / rollback

Aggiornamento unico da 4.0.1 e 4.0.2 ufficiali, oppure integrazione sulla 4.0.3 già installata. Runtime 4.0.3 invariato. Eseguire `bash INSTALLA.sh` da root.

Dopo un aggiornamento sano, vengono conservate le ultime tre copie riconosciute di aggiornamento (formato /root/mailguard-pre-NNN-AAAAMMGG-HHMMSS-microsecondi), ordinate per data. Non vengono cancellati backup ordinari, copie estranee, incomplete, con permessi non sicuri o inventario non riconosciuto. Se una delle copie da conservare è corrotta o una manutenzione è in corso, la pulizia è sospesa. Nessuna cancellazione in caso di aggiornamento fallito. Le copie incomplete possono quindi lasciare più di tre directory fisiche, segnalate al gestore.

Comandi permanenti:
```bash
mailguard-backup lista
mailguard-backup pulisci
mailguard-backup rollback 1 --conferma
```

Per rollback, scegliere 1, 2 o 3 dall'elenco attuale. Sono supportati soltanto runtime ufficiali 4.0.1–4.0.3 e destinazioni strettamente precedenti alla versione attuale. Copie di versioni anteriori possono essere conservate ma non vengono applicate automaticamente. Prima del rollback mettere in pausa tutte le caselle, terminare o annullare la coda manuale e risolvere eventuali intenti incerti. I servizi vengono arrestati e verificati con lo stesso motore transazionale. Viene creata una copia preventiva e applicata la retention solo dopo esito positivo. Il database attuale, la posta sul provider e l'apprendimento Rspamd non vengono riportati indietro; le caselle restano in pausa. Nessun ripristino automatico della posta o ripetizione di MOVE. Il rollback non è una procedura di disaster recovery del database.

Gestione esclusivamente da SSH (root); nessuna nuova porta, servizio o timer. Gli aggiornamenti effettuati con questo installer applicano automaticamente la retention; per installer precedenti usare il comando pulisci a servizio sano. Test con filesystem e SQLite reali, systemd simulato; nessun test sul DietPi fisico.
