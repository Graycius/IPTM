# IPTM MailGuard 3.2.2 — revisione cumulativa di sicurezza e affidabilità

Base: MailGuard 3.2.1, commit 0a64a8071adc68104c82d1aece101defff1ead92. Il pacchetto contiene il runtime nativo (loader, fallback monolitico e 24 moduli), manifest, installatore SSH, sorgenti, test e report audit. La release è candidata al collaudo operativo.

## Installazione su MailGuard esistente

Mettere in pausa la coda manuale e attendere la conclusione delle operazioni in corso. Eseguire come root:
```bash
python3 install_322.py --apply
```

Per l'archivio completo scaricato da Actions, estrarre in una directory e lanciare `bash INSTALLA.sh`. L'installer offline usa la base 3.1.7 inclusa, verifica i digest della catena cumulativa e confronta lo ZIP finale con la build riproducibile. Supportate 3.1.6 ufficiale e R6 con backup originale verificabile, 3.1.7, 3.1.8, 3.1.9, 3.2.0 e 3.2.1. Nessuna installazione di dipendenze o modifica a IPTM, LDAP, Rspamd e proxy configurato. Non è un installatore per un server vuoto.

Il supporto HTTP e gli endpoint esistenti non vengono rimossi e non viene imposto HTTPS all'interfaccia. Il download automatico della base da GitHub usa il trasporto già previsto. L'archivio runtime SSH non va caricato nel vecchio endpoint web di aggiornamento: il formato web preesistente non è stato modificato. HTTP resta non cifrato: utilizzare LAN amministrativa fidata o WireGuard, senza esposizione WAN.

## Correzioni

- Unifica la distinzione tra intenti di apprendimento pendenti e incertezze già archiviate; conserva le evidenze e non blocca indefinitamente le operazioni estranee.
- Impedisce la riattivazione di una casella con intenti o blocchi irrisolti. La riparazione delle credenziali e la selezione delle cartelle restano disponibili, mantenendo la casella in pausa.
- Convalida il payload prima della presa in carico; identità, azioni e UID non validi non lasciano task in corso. Il recupero automatico esclude le identità con incertezze di apprendimento, anche archiviate, e conserva i collegamenti ai task sostitutivi.
- Una revisione storica vale soltanto per l'identità esatta. Se un ID SQLite è riutilizzato per un altro messaggio, la nuova verifica è possibile, la vecchia conferma è respinta e l'evento di audit rimane.
- Un'ispezione locale incompleta o segnali malformati non autorizzano MOVE automatico basato sullo score o blacklist. Resta rispettata la politica esplicita di malware confermato dall'antivirus. Protezione esatta e policy AV restano prioritarie.
- Rifiuta Origin esplicitamente opaca (`null`) nei POST; mantiene Host, Origin, CSRF, limiti richieste e CSP. Nessun obbligo HTTPS.
- I risultati delle azioni di Diagnostica sono mostrati dopo il redirect; tabella multipla 3.2.1 preservata.
- Indici per intenti e legami di recupero; backup prima del cambio runtime; in caso di rollback, verifica di entrambi i servizi precedenti. Se il ripristino non supera gli health check, conserva la manutenzione e non riavvia il watchdog automaticamente.

## Test e sorgenti

[CI di riferimento](https://github.com/Graycius/IPTM/actions/runs/49403499221): 96 test sintetici, 274 controlli del runtime reale con IMAP simulato (137 per modalità), 6 scenari di installazione/rollback simulati con file e SQLite reali, 25 sorgenti compilati. Migrazione e idempotenza schema verificate su SQLite reale. [Report audit](AUDIT.md).

Riproduzione offline:
```bash
python3 install_322.py --build-only --base-package ../3.1.7/MailGuard_Rspamd_3.1.7_UPDATE_SSH.zip --out ./dist
python3 test_runtime_322.py --package ./dist/MailGuard_Rspamd_3.2.2_UPDATE_SSH.zip
python3 test_deployment_322.py ../3.1.7/MailGuard_Rspamd_3.1.7_UPDATE_SSH.zip
```

SHA-256 UPDATE: `b8e2301c1b0fa83a3056e094798ed9acb97b85ddde3a10fcf73ea7aff4e02698`
SHA-256 SOURCE: `7bd151011e4b3fb06109cb6357b271e594141b1e8e399f5ef038537e6c2472bf`

I test non attestano un pentest dinamico completo su DietPi, la resa del browser reale, il comportamento Gmail/PEC/Rspamd in produzione, la conformità integrale WCAG o un inventario CVE delle dipendenze installate. Nessuna garanzia di assenza di bug. Consultare AUDIT.md.
