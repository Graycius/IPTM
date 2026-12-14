# MailGuard 4.0.1 — risorse fisse

Aggiornamento cumulativo diretto dalla 4.0.0 e dalle precedenti basi supportate. La gestione adattiva introdotta nelle versioni 3.2.0–4.0.0 è rimossa dal runtime monolitico e modulare: nessun profilo dinamico, nessuna variazione da PSI CPU/memoria/I/O, RAM o swap.

Configurazione fissa: 2 worker scansione, 2 slot IDLE, lotti fino a 24 UID, cache memoria 128 voci. Prefetch disponibile con i limiti preesistenti di dimensione e sicurezza. Resta esclusivamente il blocco preventivo di emergenza quando la RAM disponibile o il margine cgroup (se limitato) è inferiore a 128 MiB; non cambia i parametri e non interrompe mutazioni IMAP in corso. Le statistiche risorse rimangono informative. Nessuna modifica alle risorse di altri servizi.

Mettere in pausa la coda manuale e attendere la fine delle operazioni in corso. Eseguire `bash INSTALLA.sh` nel pacchetto completo o `python3 install_401.py --apply`. Backup, rollback, account, database, HTTP, credenziali e protezioni esistenti conservati. IPTM 7.0.0 rimane invariato. Release candidata; nessuna prova operativa sul DietPi reale. Non è un setup MailGuard per host vuoto.
