# Terza tranche post-RC25

Inventario NAT IPv4/IPv6 su bozza o kernel nella pagina inoltro porte; il target indicativo non è una prova di raggiungibilità. Diagnostica route e RPDB nella pagina Interfacce, preserva i dettagli multipath e i selettori. API conns distingue lettura non disponibile da campione vuoto; total è null se non disponibile (cambio di contratto documentato, da verificare sui client).

Workflow di regressione dedicato al ramo, non pubblica release. Nessun comando mutante, nessuna nuova policy applicata. Non implementa ancora configurazione PBR, multi-WAN, failover, nuovi NAT o automazioni. Manifest e pacchetti RC25 non rigenerati.
