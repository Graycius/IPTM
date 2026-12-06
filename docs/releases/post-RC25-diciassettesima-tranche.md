# Diciassettesima tranche post-RC25

Diagnostica amministrativa del routing per IP IPv4/IPv6 con sorgente, ingresso, mark e selettori TCP/UDP facoltativi: interrogazione kernel ip route get, argv validato, limiti di tempo e output, nessun invio di pacchetti o configurazione PBR. Non attesta connettività, firewall o mark effettiva.

Analisi facoltativa delle due tuple conntrack TCP/UDP: differenze compatibili con SNAT/DNAT, normalizzazione IPv6, filtro su tutti gli endpoint, contatori decimali esatti e assenza distinta da zero. Campione limitato, nessun archivio o collector NetFlow/IPFIX. Test unitari offline; nessuna distribuzione.
