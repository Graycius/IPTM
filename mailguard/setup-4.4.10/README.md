# MailGuard 4.4.10 — setup autonomo

Setup nuovo, non aggiornamento. Solo Debian 13 / DietPi Trixie amd64 con systemd e APT funzionante. Usa il runtime 4.4.10 già pubblicato, senza ripassare da versioni antiche. Non sovrascrive una installazione MailGuard o Rspamd preesistente; non modifica IPTM, firewall, DNS, WireGuard o Redis condiviso. Il setup installa le dipendenze Debian se mancanti; rifiuta piani APT con rimozioni/upgrade di pacchetti già installati. La porta 8787 rimane loopback. Rspamd e Redis dedicati usano socket Unix. Il controller Rspamd TCP è solo loopback; WebUI esterna opt-in con ACL e protezione header.

1. Scaricare ZIP e SHA-256 dalla release `mailguard-v4.4.10-setup1`. Il runtime 4.4.10 è incluso: nessuna versione intermedia necessaria.
2. Estrarre in una nuova directory privata (non riutilizzare una directory con file aggiunti).
3. `bash INSTALLA.sh --verify-only`.
4. `sudo bash INSTALLA.sh --apply --bind 192.168.1.1 --allow 192.168.1.10/32` (esempio: sostituire IP reali). Senza bind usa solo loopback. Per la WebUI Rspamd autorizzata aggiungere `--rspamd-ui`.
5. `sudo mailguardctl password`; aprire http://IP_GATEWAY:8443 e accedere come admin. Non pubblicare HTTP su WAN.
6. Aggiungere caselle con il wizard, partire in simulazione. Protezione AI autonoma è opt-in. Non viene configurato nessun account reale.
7. `sudo mailguardctl status`; verificare servizio, aggiornamenti, backup giornaliero e scansione. Non ripetere l'installazione se è interrotta: i file e i log vengono conservati e le unità dedicate arrestate.

Il setup non installa ClamAV, non abilita automaticamente discovery o un modello generativo. I dati e le credenziali iniziali sono privati, la password non appare nei log. Le dipendenze APT possono richiedere Internet; gli archivi applicativi sono inclusi. Nessun collaudo fisico dichiarato. Le versioni runtime e update storiche non vengono modificate.
