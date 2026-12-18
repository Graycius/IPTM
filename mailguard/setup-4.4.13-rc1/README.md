# MailGuard 4.4.13 RC — setup da zero

Candidato derivato dal setup 4.4.11 pubblicato e dal runtime 4.4.13 esatto del commit b8036f94. Solo Debian 13 / DietPi Trixie amd64, ambiente di prova pulito. Non è un aggiornamento e non sovrascrive una installazione esistente. Mantiene le protezioni e le verifiche del setup precedente. Non modifica IPTM o firewall.

Verifica offline: estrarre in una directory nuova e usare `bash INSTALLA.sh --verify-only`. Nessun apply sul gateway di produzione prima del collaudo reale. La modalità apply del setup è conservata, ma non è stata esercitata per questo candidato.
