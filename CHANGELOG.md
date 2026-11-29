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

