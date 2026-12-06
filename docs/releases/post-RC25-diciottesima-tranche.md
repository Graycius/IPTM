# Diciottesima tranche post-RC25

NAT statico IPv4 1:1 per massimo 32 coppie di host su WAN dedicata; DNAT in ingresso per indirizzo esterno, SNAT in uscita per host interno e direzione originale, esclusioni LAN. Richiede indirizzo esterno già instradato verso IPTM; non assegna IP, non gestisce proxy ARP o hairpin 1:1, non genera ACCEPT. Rifiuta host locali, duplicazioni, sovrapposizioni LAN e destinazioni già usate da port forwarding/DMZ attivi. Precedenza e contenuto della bozza verificati prima dell'applicazione; nessuna modifica automatica del kernel. Conntrack esistente non cancellato. Non attesta connettività, indirizzi assegnati dal provider o policy esterne; collaudo kernel necessario. Nessun pacchetto aggiornato.

Verifica aggiuntiva: inventario IPv4 completo da iproute2 (anche interfacce escluse dalla UI), rifiuto indirizzi di rete/broadcast convenzionali e dati incompleti. Il requisito di instradamento upstream rimane da verificare sul gateway.
