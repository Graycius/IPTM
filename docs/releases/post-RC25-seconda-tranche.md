# Seconda tranche post-RC25

- Connessioni: filtri lato server IPv4/IPv6, IP esatto canonico, protocollo, porta, stato, paginazione del campione prima del taglio; riepiloghi non filtrati esplicitati.
- Versioni: confronto strutturale per tabella/catena, posizione della prima differenza, policy e numero di regole, ordine e duplicati preservati; rifiuto sintassi non modellata, dump incompleti.
- Deriva: confronto amministrativo facoltativo di persistente, bozza e dump kernel per entrambe le famiglie, solo lettura.
- La RC25 possiede già API read-only, TOTP, ruoli, Prometheus, GeoIP/FQDN, chiusura connessioni e storico backup. Non duplicarli.
- Non sono implementati in questa tranche scheduler policy, storico flussi persistente, PBR/multi-WAN operativo, NAT avanzato, automazioni mutanti, HA o rigenerazione dei pacchetti.
- Test: php tests/lab_decision_test.php; php tests/advanced_readonly_test.php. Eseguire anche lint dei moduli modificati, suite originale e collaudo DietPi. Nessun aggiornamento nativo generato.
