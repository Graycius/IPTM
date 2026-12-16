# Genietto 2.0 — sviluppo congiunto IPTM e MailGuard

## Stato
Prototipo sorgente del pianificatore, dei cataloghi, della memoria consultiva e della traccia filter. Non distribuito nei runtime e non installabile come aggiornamento. Base IPTM 7.0.35 candidato collaudato, MailGuard 4.4.11, core 1.1.0 invariato. Le versioni 7.1.0 e la successiva MailGuard saranno assegnate alla build finale, non a questo prototipo.

## Contratto comune
- `genietto/planner.py`: snapshot immutabile con dominio, identificatore opaco di ambito, revisione e fatti booleani/ignoti; selezioni esplicite, dipendenze, conflitti, cicli, ordine e motivazione dei blocchi. Massimo 128 proposte, 256 fatti, 32 riferimenti per lista.
- `genietto/domain_plans.py`: cataloghi separati. Preselezione soltanto IPTM per equivalenza dimostrata con tutte le guardie soddisfatte. In MailGuard nessuna preselezione o nuova autorizzazione di spostamento. Fatti mancanti o non validi non sono evidenza positiva.
- `genietto/filter_trace.py`: percorso in catene filter già normalizzate, salti, ritorni, policy, primo target terminale; predicati/target ignoti, cicli e limiti producono UNKNOWN. Non simula ancora NAT, conntrack, routing, ipset dinamici o tutti i target.
- `genietto/feedback.py`: massimo 128 eventi, finestra 90 giorni, rigetto di eventi duplicati o ambiti estranei, separazione revisione corrente/storica. Cautela per fallimento, rollback o correzione ham; nessuna modifica automatica di soglie, guardie o etichette.

Nessun I/O, processo residente, accesso ai database, testo dei messaggi, segreti o nuovo privilegio nel nucleo. I fatti devono essere prodotti lato server dagli adattatori fidati. Il risultato del pianificatore non è un token di autorizzazione né una prova di equivalenza del kernel.

## Integrazione e collaudo
1. Acquisitori reali, snapshot e parser con limiti espliciti, rete e posta separate.
2. IPTM: digital twin di interfacce, routing, NAT, conntrack, DNS, WireGuard, IoT, QoS e componenti dinamici; copertura e simulazione con UNKNOWN, prova differenziale e preflight/trial già esistente.
3. MailGuard: lettura dei soli indicatori Rspamd e IMAP consentiti, segregazione per casella, identità UIDVALIDITY/UID e revisioni, veti ham/whitelist, riconciliazione MOVE, consenso e simulazione. Mantenere budget, soglie, addestramento esplicito, priorità coda e classificazione già collaudati; nessun attraversamento dei dati tra domini.
4. Adattatori nei due runtime, centro proposte e diff, feedback persistente opzionale con retention e checkpoint. Correlazione dei servizi e misure prima/dopo. Nessuna persistenza nel prototipo.
5. Confezionare release distinte dallo stesso sorgente canonico, regressioni dei due prodotti e verifiche su hardware reale/provider. Verificare che gli aggiornamenti indipendenti e il rollback rimangano compatibili.

CI `genietto-2-paired.yml`: test sintetici del nuovo codice e regressioni dei runtime precedenti; non certifica l'integrazione dei nuovi algoritmi nella produzione.

## Secondo incremento: adattatori di runtime
- `genietto/runtime_adapters.py` riutilizza direttamente `simulation_packet` e `simulate_path` dell'IPTM 7.0.35 per confrontare al massimo 12 scenari IPv4 NEW, prima e dopo, con un limite di 512 KiB per ruleset. Distingue regressione, percorso inatteso, traduzione modificata, possibile miglioramento e risultato ignoto. Un campione invariato non costituisce prova di equivalenza o collaudo di tutti i servizi.
- MailGuard: usa `learning_rows_v447` e revisione della singola casella nella stessa transazione SQLite in sola lettura. Rileva addestramento insufficiente, conflitti, casella in pausa/simulazione, incompatibilità, budget esaurito e riconciliazione in corso. Non produce autorizzazioni per il MOVE né prova UIDVALIDITY, whitelist o veto ham del singolo messaggio.
- Identificatori opachi di scope e revisione con HMAC locale, non inclusione di indirizzi, messaggi, nomi caselle o credenziali nell'output. Chiave e raccolta delle evidenze sono responsabilità del futuro adattatore installato.
- `security/test_genietto_runtime_adapters.py` esercita le API reali di entrambe le versioni con dump sintetici e database MailGuard temporaneo. Nessun accesso a gateway o provider. Il workflow congiunto esegue questi test oltre alle regressioni già previste.
- I nuovi adattatori sono importabili in ambiente di sviluppo e collaudo. Non sono ancora inclusi negli archivi installabili né esposti nelle interfacce operative. Restano da realizzare l'integrazione nel processo applicativo, le acquisizioni autorizzate, la persistenza e l'interfaccia, senza cambiare i sorgenti storici.
