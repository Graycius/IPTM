# Quinta tranche post-RC25

Centro operativo: storico amministrativo manuale con massimo 6 campioni e 2000 regole per campione, intervallo minimo 60 secondi, scrittura atomica privata con lock, audit e CSRF del controller esistente. Salvataggio delle impronte SHA-256 delle regole con occorrenza duplicato, non UUID persistenti; confronto degli ultimi due campioni soltanto per stesso boot e stesso ordine. Reset rilevati esclusi, reset invisibili possibili. Gauge di occupazione conntrack senza indirizzi o payload.

Non è un collector periodico, non registra flussi conclusi, non identifica l'ultimo istante effettivo di utilizzo di una regola. Solo IPv4. Nessuna modifica firewall. Nessun pacchetto rigenerato. Test offline aggiunti al workflow, collaudo host necessario.
