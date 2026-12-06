# Undicesima tranche post-RC25

Storico locale amministrativo delle associazioni IP/MAC osservate: manuale, massimo 12 campioni, intervallo minimo 5 minuti, conservazione 7 giorni al nuovo salvataggio e limite 2 MiB. Cancellazione esplicita, lock, audit e scrittura atomica. Non registra nomi o payload, esclude link-local IPv6 senza scope. Assenza dal campione non dimostra disconnessione. Nessuna quarantena automatica.

Confronto CrowdSec/Suricata dual-stack con CIDR, limite di input e indicizzazione per prefisso; non attesta contemporaneità, efficacia dei ban o causalità. Test offline; nessuna nuova policy applicata. Nessun pacchetto aggiornato.
