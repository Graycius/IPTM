## 6.0.41 — Fix calibrazione CAKE

- Corregge il comando `tc`: `unlimited` è un'opzione autonoma, non un valore di `bandwidth`.
- Verifica entrambe le root prima della modifica; modifica soltanto il rate, mantiene IFB e opzioni CAKE; ripristino originale verificato anche per unità Gbit.
- Messaggio UI coerente con la sospensione temporanea e con il watchdog. Nessuna modifica alle regole firewall.

# IPTM 6.0.40 — Registro esplicito delle fasi firewall

- Integra selettivamente il refactoring proposto nella 6.0.39 sulla base verificata 6.0.38. Registro di identificatori esatti e famiglie dinamiche delimitate, costanti simboliche, nessun fallback silenzioso per identificatori generati sconosciuti nelle catene principali IPv4 e DOCKER-USER. Fase calcolata una sola volta per sezione durante la normalizzazione.
- Ordine delle fasi note invariato, incluse regole personalizzate (80), zone gestite (55) e priorità interne. Le catene figlie conservano ancore e priorità originali. Nessuna riscrittura del generatore IPv6 o del backend di rollback della 6.0.38.
- Versione e build allineate nei componenti nativi; manifest rigenerato. La 6.0.39 allegata non viene distribuita come aggiornamento autonomo.
- Test offline; nessuna certificazione kernel o installazione reale DietPi.

# IPTM 6.0.38 — Recupero firewall a watchdog scaduto

- Corretto il blocco del pulsante di rollback dopo la scadenza del watchdog: non usa più il comando restore riservato ad Apply con timer attivo. Recupero manuale e automatico condividono il backend che legge esclusivamente lo snapshot della transazione corrispondente; test nativo prima del restore. Il lock è acquisito dal backend, non contemporaneamente dal chiamante PHP.
- Journal e snapshot letti tramite descrittori, rifiuto di link/FIFO/file non protetti, verifica identità della transazione e dello snapshot (hash nei nuovi journal). Il journal viene rimosso soltanto dopo esito positivo del restore e controllo identità, con sincronizzazione directory. Il watchdog precedente non agisce su transazioni differenti. Segnalazioni separate per eventuali DROP CrowdSec non riconciliati e post-ripristino incompleto.
- Nessuna modifica alle regole persistenti di avvio da questo percorso; nessuna apertura automatica SSH o disattivazione delle protezioni Apply. Native Update richiede ancora la chiusura del journal prima dell'installazione: su 6.0.37 già bloccata utilizzare dalla console il comando privilegiato rollback-run con famiglia e txid del journal corrente. Non cancellare pending.json manualmente.
- Test offline con filesystem e lock reali, comandi netfilter simulati. Nessun collaudo kernel o installazione sul gateway.

# IPTM 6.0.37 — UI condivisa, sicurezza e accessibilità

- CSP script con nonce per risposta; rimosso unsafe-inline dagli script e convertiti gli handler HTML. Gli stili inline restano consentiti. Eliminato il reinserimento delle pagine HTML via fetch; sette viste tornano al rendering server completo, con possibile maggior TTFB. Nessuna modifica delle rotte o dei ruoli lato server. Login/setup HTML semantico, feedback persistente, navigazione e controlli da tastiera migliorati.
- Rimosso il salvataggio delle selezioni operative nel browser; resta il tema. Anteprima Pi-hole con abort e controllo revisione, nessuna copia implicita delle credenziali tra form. Recupero download Anti-DPI esplicito, unione senza sovrascrittura automatica, token in header, offset e dimensioni verificati anche lato backend. Polling diagnostico sospeso quando la pagina è nascosta, interruzione richieste all'uscita e conservazione dei dettagli aperti. Filtri di tabelle in sola lettura indicizzati, form e template semplificati, correzioni di focus e layout condivise.
- Test statici e di contratto dati su file temporanei e regressioni backend. Navigazione Chromium bloccata dalla policy dell'ambiente (ERR_BLOCKED_BY_ADMINISTRATOR), suite browser fornita ma non superata. Nessuna certificazione WCAG, verifica visiva completa, misura Core Web Vitals o deploy DietPi. Nessun aggiornamento dipendenze; supporto Native Update HTTP mantenuto.

# IPTM 6.0.36 — sicurezza aggiornamenti Suricata

- Unificati aggiornamento ordinario e modifica approvata delle sorgenti. Inventario nominativo mediante list-enabled-sources, senza corrispondenza per sottostringa né esposizione delle URL configurate. Verifica del percorso regole e del ruleset effettivamente incluso mediante --dump-config; test con --init-errors-fatal prima e dopo aggiornamento. Percorsi standard Debian richiesti; layout non riconosciuto rifiutato.
- Snapshot privato di file regolari delle directory regole, sorgenti e configurazioni di primo livello, manifest SHA-256 e metadati, limiti 64 MiB/512 elementi/20 generazioni. Nessuna cancellazione automatica delle generazioni. Journal durevole esclusivo prima della mutazione. Controllo dell'inventario nominativo e digest del ruleset prima/dopo il test. Nessun reload automatico; esito incerto conserva journal e snapshot. Non ripristina automaticamente file o configurazioni esterne: recupero amministrativo da console, verifica delle sorgenti e di tutti i file effettivamente interessati, test nativo e archiviazione del journal solo dopo riconciliazione. Snapshot non globale, modifiche esterne non coordinate e file inclusi da altre directory fuori perimetro.
- Eliminato percorso di modifica diretta delle sorgenti; comando storico rifiutato. Aggiornamento ordinario passa dal driver e dal lock software. Operazioni dedicate di configurazione e servizio bloccate con journal pendente, come riavvio tramite tool-svc e post-hook nominativo; installatore controlla presenza del journal all'avvio, ma non partecipa integralmente alla nuova transazione. Nessuna garanzia contro systemd, timer o amministratori esterni. Sessione di approvazione invalidata dopo tentativo; timeout web 600 s per applicazione/aggiornamento. Supporto HTTP Native Update, firewall, QoS, LDAP e dipendenze inalterati. Test offline e filesystem temporanei; nessun collaudo Suricata reale.

# IPTM 6.0.35 — sicurezza feed e importazioni CrowdSec

- Download feed già HTTPS: una sola risoluzione DNS per sorgente, verifica di tutti gli endpoint e connessione numerica senza nuova risoluzione; hostname originale per SNI, certificato e Host. Nessun proxy o redirect. Limiti URL, risposte DNS, tempo delle operazioni e dimensione; rifiuto di framing ambiguo, compressione non richiesta, risposta troncata con lunghezza dichiarata e feed non UTF-8. Il timeout DNS e la lettura delle intestazioni non sono una deadline assoluta; le route/NAT dell'host restano fuori dal controllo del downloader.
- Importazione CrowdSec: journal esclusivo e sincronizzato prima del comando esterno; annullamento durevole dell'approvazione prima della rimozione del journal. Un esito incerto blocca nuove importazioni e anteprime. Dopo verifica indipendente delle decisioni, l'amministratore root deve archiviare il journal e invalidare l'eventuale piano obsoleto; nessun rollback indiscriminato. Stato privato: /var/lib/iptm-security-stack/crowdsec-import-pending.json. Non rimuovere il journal mentre un'importazione IPTM è in corso.
- Limite aggregato delle voci verificato dopo ogni sorgente. Controller web: tipi e dimensione input, invalidazione dell'approvazione di sessione dopo ogni tentativo, indicazione UI del blocco in caso di esito incerto.
- Native Update HTTP, firewall, QoS, LDAP e dipendenze inalterati. Test offline; nessuna connessione HTTPS esterna o importazione CrowdSec reale effettuata; necessario collaudo DietPi. Il rollback Suricata non è stato riscritto in questa release.

# IPTM 6.0.34 — integrità piani e affidabilità dei report

- CrowdSec e Suricata: digest dell'intero piano con revisione casuale univoca; rigenerare le anteprime storiche. JSON rigoroso e importazioni locali tramite descrittori verificati. Proxy ambientali disabilitati solo per il download dei feed già HTTPS; Native Update HTTP invariato.
- Riepiloghi operativi: campioni dichiarati, struttura JSON rigorosa, conteggi non disponibili distinti da zero, file EVE con proprietario e percorso verificati, righe parziali escluse, aggregazione oraria UTC.
- Connessioni per dispositivo: inventario vicini indisponibile non presentato come vuoto, associazioni IP/MAC ambigue escluse, campione limitato esplicito, classificazione per porta non applicativa.
- Nessuna modifica alle regole firewall attive, LDAP o dipendenze; collaudo DietPi non eseguito.

# IPTM 6.0.33 — recupero firewall e osservabilità privilegiata

- Riscrittura del preparatore rollback: validazione di tabelle, catene, direttive, limiti e riferimenti IPSet; inventario interrogato al primo riferimento. Solo DROP CrowdSec diretti, positivi e a singolo set assente possono essere esclusi; le regole composte con dipendenze mancanti bloccano il recupero. Test nativo obbligatorio a valle.
- Audit sudoers riscritto: letture da descrittori verificati, budget di scansione, continuazioni, include non risolti e troncamento espliciti. Nessuna modifica di sudoers; scansione testuale non equivale a verifica dei privilegi effettivi.
- Osservatore Suricata e socket riscritto: finestre limitate, file regolari senza link, verifica identità durante lettura, eventi JSON rigorosi, esclusione delle righe EVE incomplete, conteggio per socket senza doppio conteggio del nome. Campioni storici, non inventario o enforcement L7.
- Nessuna modifica diretta a firewall, LDAP, dipendenze o supporto HTTP. Nessun test nativo DietPi o verifica reale dei privilegi effettivi; collaudo necessario prima dell'uso in produzione.

# IPTM 6.0.32 — inventario di rete, DHCP e recupero firewall

- Inventario dei file di rete: letture da descrittori verificati, controllo proprietari, antenati, link, modifiche concorrenti e limiti di enumerazione. I file non verificabili rendono incompleto l’inventario, anziché sparire silenziosamente. Riferimenti alle interfacce calcolati una sola volta e indicizzati.
- Snapshot di rete: allowlist dei percorsi, manifest JSON rigoroso, controllo dimensioni e hash, nuova scansione prima della pubblicazione, staging privato e fsync delle directory. Nessun ripristino automatico della configurazione delle NIC.
- Rescue IPv4: controllo strutturale snapshot, manifest e dimensioni; controllo identità sudo e TTY per restore, compatibilità del salvataggio automatico prima di Applica. Prima di ogni mutazione, salvataggio verificato dello stato precedente. Se restore fallisce, tentativo di riapplicazione delle precedenti regole; merge IPSet non atomico, nessun flush automatico. Conservati fino a 20 snapshot pre-rescue; archiviazione manuale richiesta oltre il limite. Rotazione last-good non elimina la precedente generazione prima del fsync.
- Trasporto processi: input limit esplicito, solo rescue utilizza il limite di 32 MiB anziché quello ordinario di 16 MiB. DHCP: parsing JSON/TOML rigoroso, allow_in_pool booleano, lock e backup root-private, limite payload CLI, nessun output FTL grezzo negli errori revisionati. Vecchi backup conservati.
- HTTP e dipendenze inalterati, LDAP non modificato. Test offline e simulazioni; nessun collaudo DietPi, kernel, FTL o browser reale. Le operazioni rescue e DHCP non sono transazioni atomiche rispetto a processi esterni.

# IPTM 6.0.31 — confini di manutenzione firewall

- Analisi runtime dual-stack in sola lettura: nessuna cancellazione per posizione, nessuna reinserzione concorrente; il comando legacy apply è rifiutato. Una catena con prefisso IPTM non prova la proprietà.
- Diagnosi SSH legacy in sola lettura: nessuna inserzione ACCEPT prima dei blocchi. Il vecchio comando repair conserva l’interfaccia ma non modifica il kernel; eccezioni storiche segnalate, non rimosse automaticamente.
- Pulizia bozza limitata a DROP incondizionati consecutivi identici fuori dai blocchi gestiti e, su richiesta, regole manuali disattivate. Segnalazioni di incompatibilità, catene orfane, LOG, shadow rules e target obsoleti solo consultive.
- Validazione struttura e marcatori; anteprima legata all’impronta della bozza, tipizzazione delle categorie. La scansione delle regioni e l’indice delle catene attive sono lineari; rimozioni in un unico passaggio per tabella. Sessione conserva solo esempi limitati.
- Nessuna modifica delle regole attive durante l’aggiornamento; HTTP, LDAP e dipendenze inalterati. Test offline; collaudo DietPi, rollback e browser non eseguiti.

# IPTM 6.0.30 — retention, rotazione archivi e integrità del recupero

- Retention: JSON rigoroso e stato sconosciuto/non verificabile bloccante; protezione IPv6, SQM e Pi-hole bind aggiunta; puntatori report ambigui proteggono la categoria.
- Cancellazione privilegiata: solo sotto antenati controllati da root; verifica identità completa, descrittori no-follow, hardlink e mount differenti esclusi. Le directory web/group-writable sono conservate, anche se contengono backup scaduti. Nessun chmod automatico.
- Nomi automatici di snapshot e import DNS circoscritti; rotazione legacy solo per file DNS riconosciuti, senza percorso ricorsivo inutilizzato.
- Budget: ranghi precalcolati, set di candidati, un solo ordinamento globale; sottrazione preventiva dei backup già selezionati per età. Scansioni limitate anche per nomi non corrispondenti e alberi complessivi; massimo 500 cancellazioni per ciclo.
- Logrotate: configurazioni non riconosciute conservate e non eseguite dal worker retention; file di unità systemd letti con limite e no-follow.
- Nessuna modifica alle regole firewall, LDAP, dipendenze o supporto HTTP. Nessuna cancellazione reale sul gateway. Non certificato per la produzione; test offline su fixture temporanee.

# IPTM 6.0.29 — confini privilegiati, DNS e recupero Pi-hole

- Trasporto processi: un successo con input non interamente trasmesso non è più accettato; controllo JSON depth-first a memoria ausiliaria proporzionale alla profondità.
- Pi-hole: chiave privata verificata sul descrittore, creazione durevole ed esclusiva, ciphertext limitato e senza symlink; GnuPG con home temporanea. Nessuna credenziale nel report.
- API Pi-hole: JSON rigoroso, validazione ID e sessione, risposte incomplete rifiutate; compensazione REST per richieste tentate con marcatore univoco. Nessuna garanzia di atomicità con client esterni.
- Nuovi backup Unbound in /var/lib/iptm-unbound-hardening e snapshot REST in /var/lib/iptm-pihole-api, root-private; backup storici conservati.
- Unbound: include esatto, lettura limitata, stato servizio verificabile, rollback con modo e gruppo conservati, nessuna sovrascrittura automatica in caso di modifica esterna rilevata.
- Diagnostica: letture bounded e no-follow, rifiuto FIFO/hardlink, JSON rigoroso, tabella IPv6 procfs letta invece di usare st_size.
- Nessun aggiornamento dipendenze o LDAP, HTTP conservato. Test offline e GnuPG reale su file temporanei; kernel, Pi-hole e Unbound reali non collaudati.

# IPTM 6.0.28 — integrità QoS/DSCP

- SHA dei piani DSCP e CAKE ricalcolato prima dell’applicazione; validazione timestamp, schema e topologia. Rigenerare piani della release precedente.
- Rifiuto di priorità DSCP contrastanti su selettori CIDR sovrapposti nella stessa direzione (nuovi piani). Profili storici non riscritti.
- Verifica hook DSCP su tutta la tabella mangle, inclusi goto; lettura privata limitata e JSON rigoroso per ingress e staging.
- Separazione commit e pulizia post-commit DSCP; nessun flush della vecchia catena in pulizia ordinaria, conservazione se proprietà incerta. In caso di pubblicazione con durabilità incerta viene richiesto controllo manuale.
- Validazione tipi e limiti dei report comparativi, senza certificazione delle misure.
- Nessun deploy reale; HTTP e dipendenze inalterati.

# IPTM 6.0.27 — revisione conservativa degli analizzatori

- Nessuna rimozione automatica dei blocchi raw per una sovrapposizione con INPUT.
- Nessun riordino automatico delle sezioni o modifica delle autorizzazioni SSH/Docker.
- Deduplicazione limitata ai DROP incondizionati consecutivi identici, interni alla stessa sezione; regole stateful, manuali e con contatori espliciti conservate.
- Intervalli di porta compatti, limiti anticipati e ricerca sovrapposizioni per unione di intervalli.
- Inventario dinamico conservativo per tabella, molteplicità e identità testuale.
- Audit web in sola lettura per default; validazione strutturale e impronta del sorgente prima di salvare una bozza.
- Audit costi tokenizzato; nessuna modifica automatica di sicurezza.
- HTTP e dipendenze inalterati. Nessun collaudo kernel o gateway reale.

# IPTM 6.0.26 — terzo audit generatore (cumulativo dalla 6.0.20)

- I divieti espliciti dei servizi precedono le aperture generiche, SSH/anti-lockout e i permessi di zona; le eccezioni di controllo restano anteriori. L'ordine interno ai gruppi è conservato; lo stato vuoto continua a significare NEW. Verificare attentamente l'accesso amministrativo.
- DNS/DHCP/SSH: risoluzione alias prima della separazione delle porte riservate, inclusi intervalli e SSH personalizzato. DNS senza sorgente (anche alias universale) limitato a LAN fidate; altre porte mantenute. Nessun aggiornamento HTTP rimosso.
- IoT VLAN/MAC: rivalutazione delle connessioni ESTABLISHED in direzione ORIGINAL prima dello SPI, secondo i criteri di zona. Le risposte conntrack sono conservate, senza cancellazione globale delle entry. Per MAC IPv6 il blocco riguarda ESTABLISHED e RELATED anche in direzione REPLY. NDP MAC richiede hop limit 255. Non è una revoca bidirezionale completa delle VLAN né una protezione L2.
- IPv6: merge deterministico dei blocchi gestiti, marcatori e chiusure di catena verificati, sovrapposizioni zona/MAC rifiutate. Validazione dei tipi, limite prefissi e porta WAN WireGuard esplicita.
- Il controllo applicazione rifiuta bozze IoT riconosciute come precedenti senza la nuova fase; rigenerare IPv4 e IPv6 prima dell'applicazione. Le regole attive restano invariate durante l'aggiornamento.
- I riferimenti diretti ai set CrowdSec non vengono più rimossi quando il set è assente: inventario non disponibile o set mancante blocca il tentativo; verificare il bouncer e rigenerare la bozza. Non usare Forza per aggirare il controllo.
- HTTP e aggiornamento HTTP mantenuti, nessun obbligo HTTPS, LDAP/dipendenze invariati, IPTM 7 escluso. Nessun collaudo kernel o certificazione di produzione. Le fixture sono esclusivamente di laboratorio.

---

# IPTM 6.0.25 — secondo audit del generatore (cumulativo dalla 6.0.20)

- Isolamento IPv4 e controlli di uscita prima di ESTABLISHED/RELATED.
- Eccezioni SMTP limitate alla catena di filtro, senza ACCEPT terminale; sorgenti e ingressi verificati.
- Egress vincolato a LAN e uscita configurate; reti locali escluse dal solo filtro Internet.
- Ospiti: catena di isolamento separata, eccezioni RETURN, autorizzazioni successive ai servizi espliciti. CGNAT e link-local protetti.
- Regole esplicite FORWARD prima del permesso generale LAN/Internet; ordine interno delle regole di servizio mantenuto.
- I permessi INPUT non disattivano automaticamente il filtro raw della WAN.
- Conservazione della policy OUTPUT scelta dall'amministratore.
- Validazione di impostazioni critiche e collisioni delle catene log-drop; DMZ limitata ai protocolli TCP/UDP.
- IPv6: CrowdSec configurato ma non verificabile blocca la compilazione; modalità host senza permessi di transito WireGuard.
- I form INPUT/FORWARD conservano ACCEPT/DROP/REJECT e stati espliciti; il controller rifiuta azioni mancanti o non valide.
- Revoche esplicite ESTABLISHED/RELATED separate dai nuovi flussi e valutate prima dello SPI.
- ACL: risoluzione alias dalla configurazione candidata, rifiuto di client/range/servizi/giorni/finestre non validi, limite espansione, termine temporale inclusivo corretto, KMP per confronto testuale nel singolo pacchetto e blocchi prima dello SPI. L'offset UTC resta fissato alla generazione e richiede rigenerazione dopo il cambio DST.

Nessun aggiornamento dipendenze, nessuna modifica LDAP, HTTP mantenuto, nessuna introduzione IPTM 7. Le configurazioni attive non sono modificate durante l'audit. Le verifiche offline non certificano la compatibilità del kernel o la continuità del gateway reale. Le eccezioni di segmentazione non prevalgono su un isolamento esplicito tra subnet. Il filtro egress può ora bloccare anche sessioni già attive. I blocchi raw mantengono precedenza sui servizi pubblicati sulla WAN: controllare eventuali conflitti in preflight. Una policy OUTPUT DROP richiede permessi espliciti di uscita. 

---

# IPTM 6.0.24 — audit generatore firewall (cumulativo dalla 6.0.20)

- Lista IP/FQDN: eccezioni ai feed, non permessi globali. Rigenerare e verificare le policy di servizio prima di applicare. Le vecchie sezioni globali sono rifiutate dal controllo IPv4.
- Anti-spoof loopback e blocchi espliciti IP, feed, IoT/MAC, DoT e QUIC anticipati rispetto a SPI. Rimosso RETURN prematuro in DOCKER-USER.
- DNAT e hairpin: vincolo porta originale e intersezione sorgenti; niente masquerade generico per il solo servizio destinazione.
- Servizi: validazione campi e alias, SSH protetto anche con alias, limiti di espansione. Equivalenza conservativa: ordine e duplicati conservati; differenze sintattiche possono richiedere verifica manuale.
- IPv6: prefissi non universali, interfacce esplicite, permessi LAN e Internet WireGuard indipendenti. Il nuovo Internet VPN IPv6 va abilitato espressamente. ND e DHCPv6 conservati.
- Il pacchetto non applica automaticamente le nuove regole. Rigenerare le bozze IPv4 e IPv6 e verificare le differenze con rollback; aggiornamento HTTP invariato, nessuna modifica LDAP o dipendenze.
- Verifiche offline mirate; non certificato su kernel DietPi. Nessuna garanzia di copertura WAF/L7 o compliance.

# IPTM 6.0.23 — revisione cumulativa dalla 6.0.20

- Mantenuta la linea IPTM 6, schema impostazioni 46. Nessuna migrazione a un altro motore.
- Native Update: manifest rigoroso, snapshot limitati, protezione del caricamento web e delle reinstallazioni; verifica coerenza build. HTTP e firma facoltativa conservati.
- Journal transazionali: stati non riconosciuti, documenti ambigui e marker non regolari impediscono nuove applicazioni. Nessuna cancellazione automatica delle prove pendenti.
- Account locali e impostazioni: lettura verificata, protezione revisioni, ultimo amministratore obbligatorio, rifiuto schema futuro. Nessuna modifica LDAP.
- Bozze IPv4/IPv6: letture limitate e protezione dai collegamenti; errori distinti dall’assenza; chiusura del lock anche in caso di acquisizione fallita.
- Rilevamento ACL locale: gestione compatibile del codice uscita dei processi PHP.
- Nessuna modifica delle dipendenze o del generatore di regole, a parte i controlli di lettura/schema impostazioni. Nessun aggiornamento automatico applicato al gateway reale.

## 6.0.20 — Correzione pacchetto Native Update

- Allineati helper, loader, bootstrap, build, percorsi runtime e manifest alla stessa release.
- Verificato il pacchetto con il parser Native Update della 6.0.18 e della nuova release; nessun allentamento dei controlli.
- Conservate le modifiche di rete della 6.0.19.

## 6.0.19 — Rilevamento ingressi LAN e VLAN

- Normalizzato il nome delle interfacce VLAN con suffisso @parent nell’inventario IPv4.
- Verifica aggiuntiva delle route IPv4 connesse e delle reti instradate tramite LAN dedicata; escluse route predefinite, multipath e interfacce esterne.
- Associazioni esplicite non valide non ripiegano su un ingresso alternativo.
- Avvisi di compilazione deduplicati; aggiornate le indicazioni nella pagina WAN, LAN e NAT.
- Conservato il vincolo interfaccia + sorgente e il rollback.

## 6.0.18 — Revisione mirata VPN, DNS e gestione peer

- Validazione uniforme delle reti peer: escluse subnet /0 e interfacce VPN coincidenti con LAN, WAN o esterne; nessun fallback implicito a wg0 per impostazioni non valide.
- LAN verso VPN vincolata anche alla destinazione peer. Verifica DNS con indirizzi locali ambigui; profili DNS gestiti da IPTM proposti solo per wg0 con regole DNS compilabili. Controllo del nuovo IP peer prima dell’applicazione della bozza esplicitato nella UI.
- Allocazione IP dei nuovi peer basata sugli AllowedIPs configurati e attivi, senza sovrascrivere file client esistenti. Rimozione limitata al blocco Peer identificato dal marcatore e dalla chiave pubblica, conservando peer esterni successivi.
- Identificazione del server IPTM anche prima della creazione del primo peer; marcatore esplicito per nuovi server. Messaggio in caso di profilo non disponibile.
- Verifica offline: 512 combinazioni del generatore, test mirati delle reti VPN e DNS, parser allocazione/rimozione peer, sintassi e manifest. Nessun test sul kernel, Pi-hole o WireGuard reale.

## 6.0.17 — Allineamento controlli UI e DNS VPN

- Toolbar condivisa per gruppi di azioni e moduli in riga; campi e pulsanti allineati, avvisi su righe distinte, adattamento mobile. Corretti esplicitamente i controlli di applicazione IPv4 e IPv6; conservata la semantica delle celle delle tabelle e la visibilità dei moduli nascosti.
- Opzione DNS IPv4 VPN: usa il resolver esplicito o il DNS locale delle impostazioni generali. Autorizzazione limitata a interfaccia VPN, reti peer e TCP/UDP 53 verso un singolo resolver locale o su LAN verificata. Nessuna modifica automatica alle autorizzazioni esistenti, nessuna apertura WAN aggiuntiva.
- Profili client IPTM: DNS corrente e rotta host nei tunnel selettivi, variante di profilo/QR per client esistenti senza alterare il file originale. Per profili esterni DietPi viene mostrata la configurazione da riportare sul client. WireGuard non dispone di una funzione di push DNS.
- Verifica offline: 512 combinazioni del compilatore, DNS VPN locale e inoltrato, single-NIC, destinazioni non valide, profili full/split e conservazione originali. Chromium: 12 configurazioni di larghezza/tema su markup rappresentativo e CSS reale. Non verificati il kernel, Pi-hole o i client effettivi.

## 6.0.16 — Completamento guidato VPN WireGuard

- Rilevamento per interfaccia della porta UDP e degli AllowedIPs IPv4 dei peer, dalla configurazione attiva o dai file WireGuard quando inattiva. Nessuna chiave privata esposta dal nuovo rilevamento.
- Pulsante Completa campi mancanti: preserva i valori presenti, propone le destinazioni LAN configurate per inoltro selettivo solo con porte indicate. Pulsante separato per adottare la porta rilevata. Nessun invio automatico né modifica alle autorizzazioni.
- Escluse rotte predefinite, prefissi pubblici non puntuali, sovrapposizioni VPN e reti ospiti dalle destinazioni suggerite. Nessun troncamento silenzioso oltre i limiti del compilatore. La LAN globale resta configurabile in Indirizzamento e NAT.
- Test offline del compilatore (512 combinazioni), suggerimenti e generazione regole VPN; prova dei controlli in Chromium con modulo simulato. Nessun test sul gateway reale.

## 6.0.15 — Revisione logica dell’interfaccia

- Registro dei 62 percorsi allineato ai rispettivi handler; elenco comune delle 7 pagine asincrone, con caricamento integrale alternativo e controllo della risposta HTML autenticata.
- Stato bozza distinto IPv4/IPv6, confronto IPv6 con il file persistito, stato non verificabile esplicito; link alla famiglia pertinente.
- Applicazione IPv4 e IPv6 separata; rimosso l’editor IPv6 duplicato dalla pagina IPv4. Controlli di conferma e rollback centralizzati nella barra transazione. Scadenza senza ricaricamenti in ciclo; nuove prove disabilitate durante la transazione.
- Backup con etichetta e pulizia spostati nello storico insieme alle versioni, download, confronto e ripristino; collegamento da Importa/Esporta. Selezione dei backup idonei allineata alle protezioni del controller.
- Corrette le sessioni delle pagine che consumano report e gli avvisi di migrazione; redirect dei moduli senza parametri di trasporto del frammento.
- Pulsanti POST amministrativi disabilitati nella vista sola lettura, mantenendo ricerca, filtri locali, uscita e gestione personale; autorizzazione server invariata.
- Protezione client contro invii POST nativi ripetuti; ripulita la memorizzazione delle selezioni, senza salvataggi globali su pulsanti estranei.
- Corrette etichette ingannevoli della dashboard: bozza allineata non equivale a regole attive, opzioni obsolete non elevano il livello dichiarato.
- Test offline: corrispondenza menu/handler, stati IPv6 e percorso di prova, fallback pagine complete, renderer con Chromium e ruoli simulati. Nessun test sul gateway reale.

## 6.0.14 — Revisione estetica e responsive della console

- Tema chiaro e scuro neutro, componenti più compatti, eliminata la fascia decorativa a gradiente, contrasto e focus coerenti. Mantenuti i colori funzionali per azioni e stati.
- Testata: ricerca con nome accessibile, uscita sempre disponibile anche su smartphone, stato bozza persistente, barra configurazione più concisa; avviso anti-lockout non sovrapposto alla testata.
- Un solo indice pieghevole per pagina, aggiornato anche dopo il caricamento dei frammenti; identificativi univoci. Rimosso il secondo generatore dell’indice.
- Tabelle: regioni navigabili da tastiera, filtri con identificativi univoci, correzione degli stili mobili che interferivano con gli inventari a schede e le zone. Le colonne delle tabelle ampie restano consultabili tramite scorrimento locale. Nessuna modifica alle righe editabili o ai form POST.
- Pulizia CSS conservativa: rimosse regole identiche o vuote e due override mobili in conflitto. Mantenuti gli stili specifici delle singole funzionalità.
- Verifica offline con renderer reale e dati simulati: 6 larghezze (320–1440 px), tema chiaro/scuro, ricerca, navigazione mobile, filtro, indice. Non testato sul gateway DietPi.
- Nessuna modifica funzionale a compilatore, firewall, DNS, QoS, autenticazione, rollback o aggiornamento HTTP. Allineati i riferimenti alla release.

## 6.0.13 — Fusione selettiva delle correzioni Claude

- Conservati i moduli firewall della 6.0.12: verifica ingressi, NAT DNS atomico, DMZ vincolata, DHCP, policy, single-NIC, validazione IPv6 e ancore personalizzate.
- Integrate le modifiche di 42 moduli Python: normalizzazione sysctl, cause delle eccezioni, segnalazioni rollback, rimozione import/variabili inutilizzati e zip con lunghezze garantite.
- Download backup: sanitizzazione del nome Content-Disposition, senza modifica alla validazione del percorso.
- Policy del proxy esplicito (solo modulo preesistente): il rollback segnala anche gli esiti non-zero del servizio e conserva l'errore originale; nessuna attivazione di servizi.
- Nessuna modifica alle policy firewall o alla modalità di aggiornamento HTTP. Verifiche offline, non sul gateway.

## 6.0.12 — Revisione, correzione e pulizia

- Compilatore IPv4: verifica ingressi LAN e DHCP, esclusione WAN CGNAT/riservate da anti-spoof/rpfilter, correzione delle fasi dei salti WAN single-NIC.
- DNS: DNAT LAN vincolato a ingresso identificato; errore atomico con bozza precedente intatta se ingresso non verificabile; verifica del ripristino effettivo delle sezioni DNS/DoT.
- DMZ: permesso DNAT vincolato a WAN; nessuna apertura automatica senza WAN valida. Corrette ancore rk delle opzioni personalizzate fuori dalle catene filter gestite.
- Importazione: policy INPUT/FORWARD lette dalle dichiarazioni effettive, non inferite dal nucleo conntrack sempre emesso. Corretto il riconoscimento delle catene terminali per tabella.
- Rimosse ramificazioni irraggiungibili SYNPROXY/TARPIT/NOTRACK e duplicati SSH; conservate chiavi legacy per compatibilità. Allineate etichette UI/import, validazione porte IPv6 e normalizzazione settings.
- Test offline: 512 combinazioni IPv4 con rigenerazione idempotente; casi mirati DNS, single-NIC, ancore, policy importate e preservazione zone IPv6. Nessun test sul kernel del gateway.

## 6.0.11 — Compilatore firewall a fasi

- INPUT/FORWARD: loopback, INVALID in filter, RELATED/ESTABLISHED, anti-spoof WAN verificata, controllo di rete, nuovi flussi e policy. Liste IP gestite solo su NEW.
- Rimosse le vecchie euristiche TCP flags e INVALID in raw; rpfilter loose limitato alle WAN IPv4 distinte e verificate. Permessi IPv4 gestiti vincolati a ingressi noti; nessun permesso generico Docker 172.16.0.0/12.
- REJECT per divieti LAN/zone verificate; DROP WAN. ICMP di controllo/PMTU mantenuto salvo INVALID. Policy INPUT/FORWARD DROP con final_drop o SPI; OUTPUT ACCEPT. Se entrambe le opzioni sono spente, preservate le policy IPv4 esistenti. Snapshot rollback richiede tutte e tre le policy.
- Modello di base IPv4/IPv6 condiviso e pianificatore zone comune per famiglia. La rigenerazione IPv6 conserva i blocchi zona/MAC riconosciuti e rifiuta quelli ambigui; rigenerare entrambe le bozze prima di applicare. Le impostazioni IPv6 e le transazioni rimangono distinte; regole manuali e servizi esterni non sono riscritti automaticamente.
- Verifiche locali PHP/Python e compilazione sintetica; nessun test kernel o applicazione live in questo ambiente. Usare preflight e rollback temporizzato sul dispositivo.

## 6.0.10 — Hardening helper e perimetro web

- Hook post-apply solo come eseguibili di root in `/usr/local/lib/iptables-manager/hooks/` (niente symlink, niente interpreti di sistema, stdin su `/dev/null`, ambiente pulito).
- `restore` e `restore6` dal canale web partono solo se il timer `iptm-rollback-<txid>` è attivo. Il salvataggio del file di boot non è vincolato al timer.
- `maintenance` via sudo accetta solo preflight, cataloghi, audit e `sysctl-apply --file -`. `pihole-import` solo i due `gravity.db`; `update-recovery` solo `/var/lib/iptm-update-recovery`.
- Download `traffic-ca` riservato agli amministratori. Senza `ALLOWED_NETS` la console non apre più tutto il RFC1918: loopback e prefissi privati/CGNAT letti dalle interfacce (IPv6 solo ULA).
- L'installer legge la radice del repository 6.0.10 e crea la directory degli hook. La firma Ed25519 resta quella della 6.0.8: gli ZIP non firmati sono ancora accettati.

## 6.0.9 — Verifiche di sicurezza e integrità

- Ripristinati i controlli obbligatori di sicurezza nelle operazioni firewall IPv4/IPv6 e nelle impostazioni.
- Pi-hole: unione non distruttiva delle prenotazioni DHCP, backup e verifica del ripristino.
- Manifest riallineato ai sorgenti e riferimenti della release aggiornati. Compatibilità HTTP invariata.

## 6.0.8 — Aggiornamenti HTTP senza firma obbligatoria

- ZIP non firmati ammessi anche con chiave Ed25519 configurata. Le firme presenti vengono verificate quando la chiave attendibile è disponibile; firme malformate o non valide non vengono accettate.
- Invariati SHA-256 esterno per HTTP, controlli di integrità del manifest e protezioni dell’updater.
- Nessuna modifica alle policy firewall della 6.0.7.

## 6.0.7 — Hardening gestione, reset, VPN e IPv6

- Reti amministrative distinte dalle LAN di transito; fallback automatico solo per una subnet non ambigua, non ospiti/isolata. In presenza di più LAN configurare esplicitamente i CIDR amministrativi in Sicurezza. Applicazione bloccata se la rete amministrativa non è determinabile.
- Reset minimo conserva topologia, mappa ingressi, policy guest/IoT/isolamento, impostazioni SSH e VPN; non apre mai gestione globale. Se manca una rete amministrativa, annulla il reset prima di salvare le nuove impostazioni.
- Isolamento e blocklist destinazioni valutati prima di SPI; rete ospiti non beneficia più di un ACCEPT generico ESTABLISHED prima dell'isolamento. Le eccezioni esplicite restano gestite.
- WireGuard IPv4: accesso completo esplicito vincolato alle reti peer configurate, LAN e WAN. Verificare wg_net. Nessuna variazione automatica alle regole live durante l'aggiornamento.
- IPv6: ingressi di gestione vincolati all'interfaccia, NDP/RA distinti, errori ICMPv6 essenziali conservati, limite echo non aggirabile da ACCEPT generico, DoT prima di SPI, prefissi peer VPN espliciti. La parità completa delle policy multi-zona IPv6 richiede ancora configurazione e collaudo dedicati.
- HTTP resta disponibile. SHA-256 esterno attendibile obbligatorio per download HTTP. Supporto Ed25519 con chiave pubblica root-pinned `/etc/iptm-update-ed25519.pub`: dopo provisioning tutti i nuovi aggiornamenti devono essere firmati. Senza chiave, compatibilità con gli aggiornamenti precedenti. Nessuna chiave di terzi viene installata automaticamente.
- Revisione bozza: segnalazione reti amministrative ambigue e ingressi non verificati.
- Collaudi statici e generazione offline; nessuna certificazione di traffico reale, CAKE o prestazioni su DietPi.

## 6.0.6 — Ordine delle regole aziendali, profilo minimo, IPv6

- Ordine FORWARD: isolamento tra reti, rete ospiti e blocklist in uscita sono ora valutati subito dopo `ESTABLISHED` e **prima** dei permessi di uscita e dei port-forward. Prima potevano essere aggirati (LAN/SERVER/ospiti verso un host DMZ pubblicato, ospiti verso reti private raggiungibili dalla WAN, IP presenti in una blocklist in uscita). Verificato con traffico reale tra network namespace; il contenuto dei ruleset resta identico, cambia solo l'ordine.
- `blockping` ora precede la regola ICMP limitata: con `icmp_limit` attivo il ping dalla WAN restava invece accettato.
- Profilo minimo: con NAT attivo imposta `lan_out_fwd`, così la LAN non perde Internet dopo il reset.
- IPv6: neighbor discovery sempre accettato (anche con `icmp` disattivato); i DROP anti-bogon precedono gli ICMPv6 opzionali; rimosso un `INVALID` duplicato.
- IPv4: rimossa la regola duplicata `--tcp-flags FIN,SYN FIN,SYN` (identica a `SYN,FIN SYN,FIN`).
- Limite noto, non modificato: l'anti-lockout concede la gestione (SSH/UI) a tutte le reti in `lan_nets`; una rete DMZ o SERVER inserita in `lan_nets` può quindi raggiungere l'amministrazione del firewall.

