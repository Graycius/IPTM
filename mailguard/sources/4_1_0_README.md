# MailGuard 4.1.0 — Consolidamento

Aggiornamento cumulativo diretto dalla 4.0.1, 4.0.2 o 4.0.3 ufficiale. Nessuna installazione intermedia, nessun SHA da inserire. L'installer verifica il runtime di partenza e ricostruisce quello di destinazione; conserva database, credenziali, coda e configurazione. Non modifica IPTM, Suricata, CrowdSec, Redis o Rspamd. Gestione delle risorse fissa.

## Uso

- **Spam e addestramento** nel menu principale: apri direttamente la cartella Spam del provider per ogni casella, oppure INBOX. La cartella configurata mancante produce un errore esplicito, non un passaggio silenzioso a INBOX. Quarantena è il registro locale.
- Cerca mittente, oggetto, dominio o data; seleziona i messaggi, scegli una delle azioni compatibili e conferma. La conferma dopo POST torna alla cartella e ai filtri di origine. Whitelist registrata non significa autenticazione DKIM confermata. La blacklist operativa prevale sulla protezione storica dei falsi positivi solo se analisi e politica antivirus lo consentono. 
- **Impostazioni e strumenti → Aggiornamenti**: inventario comune con SSH, dimensione, fino a tre copie riconosciute, pulizia e rollback con conferma esplicita. Il worker root dedicato accetta solamente azioni fisse e copie per identità stabile. Gli ZIP arbitrari caricati da browser non vengono eseguiti. Per un nuovo aggiornamento completo eseguire il pacchetto ufficiale da SSH. Il worker può applicare il runtime ufficiale predisposto da root; la 4.1.0 è predisposta come possibilità di ripristino dopo un downgrade. Le vecchie UI non espongono il nuovo inventario; dopo rollback usa da SSH `mailguard-backup installa --conferma` per tornare alla 4.1.0 predisposta.
- Da SSH: `mailguard-backup lista`, `mailguard-backup pulisci`, `mailguard-backup rollback 1 --conferma`. Prima del rollback tutte le caselle in pausa, coda vuota e intenti risolti. Ripristino applicativo, non rewind del database o della posta. Copie incomplete, non riconosciute e vecchie copie monofile legacy non eliminate automaticamente.
- Il pannello HTTP non cifra le credenziali in transito; utilizzarlo soltanto su rete amministrativa fidata o WireGuard, mai WAN.

## Installazione
Mettere in pausa la coda manuale e attendere le operazioni attive. Estrarre il pacchetto completo in una directory privata e lanciare da root:

```bash
bash INSTALLA.sh
```

Verificare il menu Spam e la pagina Aggiornamenti dopo il nuovo login. Il timer updater esistente viene riutilizzato; non sono aggiunte porte o nuovi servizi. L'installer conserva una copia privata del precedente worker root.

## Collaudo
Test automatizzati su monolite e moduli, HTTP reale locale con IMAP simulato, SQLite e filesystem reali; systemd e provider simulati. La release resta prerelease: nessuna certificazione WCAG, CodeQL, penetration test di produzione, benchmark Atom N450 o convalida su DietPi fisico.