# MailGuard 4.3.0 — Sorgente nativo e interfaccia

Aggiornamento cumulativo diretto dalla 4.0.1, 4.0.2, 4.0.3, 4.1.0, 4.1.1 e 4.2.0 ufficiali. Nessun aggiornamento intermedio né SHA manuale. Non interviene su IPTM, Suricata, CrowdSec, Redis o Rspamd. Limiti di risorse fissi.

- La directory `src/mailguard_modules316` è ora il sorgente applicativo canonico, modificabile direttamente. La build non dipende da uno ZIP storico e non applica patch testuali. Il launcher contiene soltanto verifica di integrità, caricamento dei moduli e avvio. Un archivio dei moduli assente o alterato impedisce l'avvio. Il nome ABI 316 resta per compatibilità con installazione e rollback.
- Spam e addestramento: selezione multipla reale, contatore accessibile, azioni compatibili per singola riga; la selezione è preservata e riproponibile dopo un conflitto pre-mutation. La validazione lato server resta vincolante. Il fallback senza JavaScript mantiene la selezione manuale. La cache rimane limitata e le anteprime parziali.
- Pannello: risposta HTTP 503 esplicita per saturazione, intestazioni di sicurezza, stile tabella e focus da tastiera migliorati. I test includono Chromium e axe sulle pagine campione, non sono una certificazione integrale WCAG.
- Aggiornamenti: il registro persistente non viene azzerato in migrazione; una richiesta precedente interrotta impedisce la nuova installazione. L'inventario non propone copie con database corrotto. Si conservano massimo tre versioni distinte riconosciute e copie non integre per recupero. Rollback applicativo anche a servizio fermo nelle condizioni previste. Nuovi pacchetti completi restano installabili da SSH, le operazioni web usano il ponte root con azioni limitate e runtime predisposto. Non eseguire ZIP arbitrari caricati da una sessione HTTP.
- Il pannello HTTP non cifra le credenziali: utilizzare esclusivamente rete amministrativa affidabile o WireGuard, mai WAN. Le prove su DietPi fisico, Gmail e PEC reali, il disaster recovery completo e il penetration test di produzione rimangono distinti dai test automatizzati.

Installazione: mettere in pausa la coda manuale e attendere le operazioni attive. Estrarre il pacchetto completo in una directory privata e avviare da root:

```bash
bash INSTALLA.sh
```

Per gli aggiornamenti e il ripristino: `mailguard-backup lista`, `mailguard-backup stato`, `mailguard-backup pulisci`, `mailguard-backup rollback 1 --conferma`, `mailguard-backup installa --conferma`.

La release è una prerelease: regressione nativa, HTTP locale e filesystem/SQLite reali, provider e systemd simulati. Il report axe è conservato nel repository. La riorganizzazione elimina la duplicazione del motore, ma non costituisce una riscrittura semantica integrale del filtro antispam o di tutte le pagine.