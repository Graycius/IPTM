# IPTM — remediation CodeQL (14 segnalazioni)

Perimetro: alert #2, #4–#16 forniti dal manutentore, ramo main al commit 83d4a11280d85eb2cdb7929f8972787178bd29b2. Il connettore GitHub non espone l'API code-scanning/alerts; gli identificativi e i percorsi sono quelli comunicati dall'utente, verificati sui sorgenti. Non si dichiara che GitHub abbia già contrassegnato gli alert come Fixed.

| Alert | Sorgente | Correzione |
|---|---|---|
| #4, #5, #15, #16 | mailguard/source/mailguard.py e mailguard/3.1.7/source/mailguard.py, unità OAuth/wizard | Sostituzione regex email con validazione lineare, limite 254 caratteri, un solo @, controllo caratteri e lati non vuoti. |
| #6, #14 | copie di mailguard.py e unità HTTP | Redirect relativi a destinazioni esplicite, query ricodificata, niente CR/LF/controlli/backslash, header codificato; token cookie limitati a formato URL-safe. |
| #8, #9, #10, #11 | migrate.py, rspamd_password.py, update_worker.py | TLSVersion.TLSv1_2 come minimo esplicito, verifica certificati/hostname mantenuta, ramo HTTP invariato. |
| #7 | migrate.py | Probe porte su tutti gli indirizzi IPv4 assegnati, con socket simultanei e senza wildcard. Configurazione Lighttpd e ACL preesistenti non modificate. |
| #12 | discovery/src/relay.py | Socket distinti per IP WireGuard, multicast e destinazioni broadcast; risposte dal socket unicast con porta originale. SO_BINDTODEVICE, IP_PKTINFO, peer, destinazioni e rate limit invariati. |
| #13 | extensions/pihole_credentials.py | Separazione del percorso di status pubblico (solo presenza/mtime) dall'input segreto; risposte fisse save/clear; nessun testo di eccezioni/credenziali. |
| #2 | extensions/root_privileges.py | Schema di output esplicito con contatori, flag booleani, basename limitato, numeri di riga e warning ammessi. Nessun testo sudoers, comando, argomento o stdout di subprocess. |

## Compatibilità e distribuzione

Le correzioni del runtime MailGuard sono anche integrate nella release cumulativa **3.2.4**, sia nel fallback monolitico sia nei moduli nativi. Le copie di sorgente storiche presenti su main sono corrette per evitare di mantenere il codice segnalato. Gli ZIP/RUN precedentemente pubblicati restano immutati, per non invalidare i digest e le basi degli aggiornamenti cumulativi. Per riprodurre esattamente il vecchio archivio 3.1.7 usare il commit originario 834668bbe256b6ab0e7954ab503f3589a9669101, non i sorgenti storici modificati su main.

L'installer 3.2.4 aggiorna solo il runtime MailGuard, non distribuisce automaticamente estensioni IPTM, helper di migrazione/aggiornamento o relay discovery sul sistema. I sorgenti corretti di questi componenti sono inclusi separatamente nel pacchetto CI; eventuale installazione richiede la normale procedura del componente e verifica della versione installata. Non sovrascrivere helper/manifest di una release diversa. Il precedente RUN discovery 1.0.1 non è stato rigenerato. Nessun cambio a LDAP, firewall, dipendenze o supporto HTTP.

## Verifiche

[CI di riferimento](https://github.com/Graycius/IPTM/actions/runs/49408827052): 96 test sintetici, 380 controlli runtime/HTTP, 6 scenari deployment/rollback, 6 test sorgenti, 8 test relay. I test runtime utilizzano IMAP/systemd simulati, SQLite reale. Le correzioni socket relay sono testate con mock di binding e verifica reale del vincolo loopback; non sono un collaudo end-to-end con WireGuard e dispositivi IoT. Le verifiche TLS confermano minimo e certificate validation, non un handshake reale con tutti i provider.

Non sono stati disabilitati CodeQL, query o controlli di sicurezza; nessuna soppressione o dismissal degli alert. Il controllo finale dello stato degli alert spetta alla nuova scansione CodeQL su main. L'analisi dei dati di flusso originali degli alert non è accessibile via connettore.
