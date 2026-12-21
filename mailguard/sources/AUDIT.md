# Audit MailGuard 3.2.2

## Perimetro e metodo
Revisione del ramo MailGuard in uso (3.2.1), delle unità native della base 3.1.7 e delle trasformazioni cumulative 3.1.8–3.2.1, del runtime/installer risultante, degli schemi e dei principali percorsi applicativi. I 25 sorgenti vengono ricostruiti integralmente e compilati; le correzioni sono applicate sia nel runtime modulare sia nel fallback monolitico. Nessuna revisione distruttiva LDAP, nessuna sostituzione di librerie legacy, nessun cambio al firewall o agli endpoint HTTP esistenti. Non si dichiara audit completo dell'intero repository IPTM, dei vecchi installer storici o dell'host di produzione.

| Gravità | Evidenza | Correzione | Verifica |
|---|---|---|---|
| Alta | 3.1.8–3.2.1: batch_uncertain e selezione scheduler bloccavano ogni learn_intent, mentre ack-learn archivia l'incertezza conservando l'intento | Predicato coerente con archiviazione e blocco per singola identità; applicato anche a pool, MOVE e snapshot installer | Intento non archiviato blocca; archivio non blocca altri task; nessuna cancellazione |
| Alta | mutate/credentials/folders_save potevano riabilitare una casella con blocco irrisolto | Transizioni di attivazione negate, riparazione configurazione consentita in pausa | SQLite con schema reale, intenti conservati |
| Alta | manual_step prevalidava solo ID casella; payload troncato poteva essere preso in carico prima della validazione completa | Verifica di struttura, tipo, UIDVALIDITY, UID e azione prima del claim | Payload malformato finisce in Da verificare, task valido continua |
| Alta | policy_decision consentiva soglia/blacklist anche con INCOMPLETE | Esito prudenziale, salvo politica esplicita di malware AV confermato | Test positivi e negativi, segnali malformati e protezione |
| Media | INSERT OR IGNORE in legacy_review_v320 impediva nuova verifica se SQLite riciclava id | UPSERT condizionato all'identità; controllo di stamp e audit idempotente | Identità nuova, stamp obsoleto e doppia conferma |
| Media | Recupero poteva selezionare identità con apprendimento archiviato; retention poteva eliminare task sostitutivo | Esclusione identità incerte e protezione record di collegamento; indici mirati | Prove di recupero e conservazione |
| Media | valid_origin accettava Origin null | Rifiuto di origine opaca; compatibilità con HTTP legittimo e CSRF preesistente | HTTP simulato con richieste valide e invalide |
| Media | POST Diagnostica non mostrava il risultato dopo redirect, eccetto riconciliazione | Notifica sessione monouso, escapata dal layout esistente | Regressioni HTTP, compilazione |
| Alta | Rollback controllava solo avvio del servizio senza verificare versione/worker/proxy | Health check versione precedente, marker mantenuti se esito insano, watchdog lasciato in pausa | Fault injection su file e SQLite reali, systemd simulato |

## Risultati automatici
- 96 verifiche sintetiche, 274 controlli runtime/HTTP, 6 scenari deployment: 376 verifiche/scenari superati nel CI di riferimento.
- Tutti i 25 sorgenti compilati, inventario/CRC/SHA-256 verificati, pacchetti ricostruibili.
- Suite cumulativa: restore a blocchi, pause, recovery, idempotenza, errori IMAP simulati, UID ignoti, Gmail, profilo risorse, richieste HTTP, CSRF, conferma bulk, schema SQLite reale.
- Deployment simulato: aggiornamento e idempotenza, rollback sano, rollback non sano con manutenzione, concorrenza manutenzione, rifiuto base alterata.
- Nessun test eseguito contro caselle reali o dati di produzione.

## Rischi e verifiche residue
- HTTP senza cifratura: credenziali e cookie richiedono rete amministrativa fidata o VPN. Il vincolo di supporto HTTP è mantenuto.
- Le librerie e i pacchetti effettivamente installati su DietPi non sono inventariati né sottoposti a scansione CVE in questo collaudo; nessuna modifica alle loro versioni.
- Non è stato eseguito un pentest di rete in produzione, un benchmark reale su Atom N450, un audit WCAG con browser e tecnologie assistive, una prova di perdita alimentazione fisica o integrazione reale OAuth/Gmail/Rspamd/systemd.
- Gli UID storici privi di evidenze non vengono ricostruiti per deduzione. Non si ripetono MOVE o apprendimenti incerti.
- I nuovi ZIP nativi sono per l'installer SSH; il formato aggiornamento HTTP storico rimane invariato. Installazione da zero richiede il pacchetto di base originario.
- Candidato al collaudo operativo; i risultati non costituiscono garanzia assoluta di sicurezza o correttezza.
