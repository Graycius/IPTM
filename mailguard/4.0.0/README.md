# MailGuard 4.0.0 — consolidamento candidato

Aggiornamento diretto cumulativo dalle basi 3.1.6 ufficiale/R6 verificabile e 3.1.7–3.2.4. Conserva database, quarantena, addestramento, policy, account e cursori. Nessuna modifica LDAP, firewall, dipendenze o supporto HTTP.

Il profilo adattivo di MailGuard considera ora, oltre a RAM/cgroup/PSI memoria, la pressione CPU some avg10 (>=25%) e I/O full avg10 (>=5%). Riduce nuovi worker e dimensioni dei lotti, disabilita prefetch sotto contesa, non termina operazioni in corso e non modifica Suricata, CrowdSec, Redis o Rspamd. Diagnostica mostra i motivi. Le soglie sono prudenziali, non un limite rigido di memoria o garanzia di prestazioni.

Installazione: mettere in pausa la coda manuale e usare `bash INSTALLA.sh` nel pacchetto completo (oppure `python3 install_400.py --apply`). Installer per installazioni esistenti, con backup e rollback. Il setup MailGuard su host senza backend Rspamd/Redis non è ancora implementato. Gli aggiornamenti HTTP preesistenti non vengono rimossi; il nuovo ZIP è nel formato nativo SSH.

Versione candidata: non certificata su DietPi, Gmail, PEC o Rspamd reali. Rimangono da completare la prova operativa, il controllo degli alert CodeQL, il setup autonomo da zero, la riconciliazione Gmail persistente tra etichette con identità verificata e l'ottimizzazione misurata sul gateway. Non sostituisce le protezioni di mutazione e identità preesistenti.
