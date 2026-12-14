# MailGuard 4.0.1 — risorse fisse

Aggiornamento cumulativo diretto dalla 4.0.0 e dalle precedenti basi supportate. La gestione adattiva introdotta nelle versioni 3.2.0–4.0.0 è rimossa dal runtime monolitico e modulare: nessun profilo dinamico, nessuna variazione da PSI CPU/memoria/I/O, RAM o swap.

Configurazione fissa: 2 worker scansione, 2 slot IDLE, lotti fino a 24 UID, cache memoria 128 voci. Prefetch disponibile con i limiti preesistenti di dimensione e sicurezza. Resta esclusivamente il blocco preventivo di emergenza quando la RAM disponibile o il margine cgroup (se limitato) è inferiore a 128 MiB; non cambia i parametri e non interrompe mutazioni IMAP in corso. Le statistiche risorse rimangono informative. Nessuna modifica alle risorse di altri servizi.

Mettere in pausa la coda manuale e attendere la fine delle operazioni in corso. Eseguire `bash INSTALLA.sh` nel pacchetto completo o `python3 install_401.py --apply`. Backup, rollback, account, database, HTTP, credenziali e protezioni esistenti conservati. IPTM 7.0.0 rimane invariato. Release candidata; nessuna prova operativa sul DietPi reale. Non è un setup MailGuard per host vuoto.

[Collaudo](https://github.com/Graycius/IPTM/actions/runs/49415634132): 96 test sintetici, 388 controlli runtime/HTTP, 6 scenari deployment/rollback. IMAP/systemd simulati, SQLite reale.

SHA-256 UPDATE: `820dc40796f2a4a937ac759fce8a8d19138c0b03cc12d9896b355684f984c316`
SHA-256 SOURCE: `6560bb3c9e54ec64ac6af70ae5e8c0c358a626d1842024a058a05c19a1d905f3`
