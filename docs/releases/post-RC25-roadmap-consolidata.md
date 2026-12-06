# IPTM 7.0.0 RC27 (6.99.27) — elaborato cumulativo di sviluppo e collaudo

**Stato: release candidata, non stabile.** Il presente documento riunisce le funzionalità realizzate, i pacchetti e le prove, con i requisiti residui espliciti. Nessuna modifica al gateway di produzione. Non equivale alla chiusura dell'intera roadmap.

## Interventi effettivi

- PBR IPv4: campo opzionale `wan.preferences` nel piano console esistente, massimo 64 host LAN esatti, con WAN preferita e fallback alla strategia di base quando indisponibile. Il selettore conserva i mark conntrack esistenti. Non modifica automaticamente i permessi firewall. Esempio: `"preferences": [{"host":"192.168.10.2","interface":"eth1"}]` all'interno di `wan`. Applicare solo attraverso il ciclo stage/trial/confirm già previsto. Non è PBR IPv6, non attesta l'identità MAC e non è una configurazione UI.
- Vault portabile: `tools/iptm_bundle_vault.py`, da usare con age installato sul client, per cifrare il bundle JSON già esportabile dalla UI, conservare il file cifrato su supporto o filesystem remoto montato, decifrare su client di recupero. Chiave privata separata, niente passphrase HTTP, nessun overwrite, file 0600, scrittura atomica su FS che supporta hardlink. Questo strumento client è distinto dal nuovo worker schedulato descritto sotto; nessuno dei due costituisce un backup integrale dello stato host. Il JSON decifrato deve passare il validatore di importazione IPTM. Esempi: `age-keygen -o identity.txt`; `python3 tools/iptm_bundle_vault.py encrypt config.json /percorso/backup.age --recipient age1...`; `python3 tools/iptm_bundle_vault.py decrypt backup.age restored.json --identity identity.txt`. Conservare identity.txt separatamente, mai sul gateway remoto. Verificare il ripristino su istanza indipendente.
- CI: regressioni PHP/Python, sintassi shell, prove kernel isolate, cifratura e decifratura con age reale, test installer e recovery. Il builder produce update nativo, setup e sorgenti versionati; lo snapshot git separato resta un archivio di sviluppo non installabile.

- Quarantena preventiva VLAN: whitelist esplicita MAC su VLAN esistente distinta da gestione/WAN/VPN, DROP per transito in ingresso dei MAC non approvati anche prima dello SPI. Configurazione web, controllo doppio stack e integrità in Apply/confirm; non è NAC 802.1X, non blocca INPUT o traffico L2. Nessun dispositivo classificato automaticamente dalla cache. Collaudo VLAN reale necessario.

- Correlazione temporale: Suricata EVE e CrowdSec alert JSON, sorgente esatta o CIDR esplicito (non il range ASN), intervallo dichiarato con tolleranza ±300 s, ultimi 24 h. Report aggregato senza indirizzi/payload, campioni limitati, nessuna deduzione di causalità o ban effettivo. Riferimento schema: https://docs.crowdsec.net/docs/local_api/notification_plugins/intro/ .

- Esportazione manuale IPFIX v10 da Connessioni: template IPv4/IPv6 e contatori unsigned64 esatti, accounting mancante distinto con template separato, sequenze e messaggi limitati. Solo tuple originali TCP/UDP attive, senza record di chiusura o delta, nessun invio remoto. File contiene IP e porte, accesso admin auditato. Riferimenti: https://www.rfc-editor.org/rfc/rfc7011.html e https://www.iana.org/assignments/ipfix .

- Hairpin NAT 1:1 facoltativo: solo LAN primaria e host direttamente connesso, DNAT su ingresso LAN e MASQUERADE vincolato alla destinazione originale conntrack; nessun ACCEPT. Proxy ARP non modificato. Test di sintassi e di traffico ICMP in namespace Linux isolati, senza traffico verso reti esterne.

## Matrice residua e criteri di chiusura

| Area | Stato reale / criterio di chiusura |
|---|---|
| NAT 1:1 hairpin e proxy ARP | Hairpin LAN primaria e Proxy ARP routed selettivo implementati; NAT 1:1 on-link senza route downstream, ulteriori topologie e prove host aperti |
| NetFlow/IPFIX | Ricevitore UDP continuo locale + exporter DESTROY IPv4/IPv6 opt-in, aggregati 24h separati per chiusure. Template generici, NetFlow v9, interoperabilità esterna e test eventi reali sul gateway aperti |
| Quarantena automatica | Implementata come limite preventivo FORWARD su VLAN dedicata, allowlist MAC esplicita, nessun ACCEPT, verifica IPv6; identità forte, accesso locale e isolamento L2 richiedono ulteriori controlli e test host |
| Identificativi regole | UUID v4 persistenti manuali IPv4 e UUID v5 deterministici per espansioni esatte generate IPv4/IPv6; ID gruppi ACL, import attivo e metadata bozza. Non recuperabili dal dump kernel privo di commenti e non stabili dopo modifica semantica |
| Contatori automatici per regola | Raccolta IPv4/IPv6 nel timer dedicato, 6 campioni/famiglia, massimo 24 ore e 2 MiB; verifica boot/layout/reset; collaudo del timer reale aperto |
| Correlazione temporale | Implementato confronto aggregato tra alert EVE e CrowdSec JSON con intervallo esplicito; verifica ban effettivo e collaudo con log reali restano aperti |
| PBR | Preferenze host IPv4 console, verifica riserve RPDB al boot; PBR IPv6 statico root stage/apply/confirm con tre regole, preserve main e prohibit; GUI produce piano JSON. Failover dinamico IPv6, interazione NAT/QoS e collaudo DietPi aperti |
| Automazioni | Ripristino tipizzato opt-in dei soli servizi di osservazione IPTM, cooldown, max 3 intenti/ora per unità, journal durevole; azioni firewall/quarantena/rete automatizzate ancora aperte |
| Backup remoto cifrato | Timer giornaliero opt-in su mount remoto NFS/CIFS/SSHFS verificato, bundle portabile age con chiave pubblica; montaggio/autenticazione del server e ripristino su host reale da collaudare |
| IPv6 PD | Pianificatore web /64, ID stabili, collisioni e frammenti networkd DHCPv6-PD/RA; attivazione, lease reali, rinnovo e transazione firewall ancora aperti |
| HA VRRP | Generazione validata di due frammenti Keepalived v3 IPv4/IPv6; attivazione, fencing, sync config/conntrack e collaudo due nodi aperti |
| UI/UX | Aperto: test browser mobile/accessibilità, form, tabelle, navigazione, guide |
| Architettura | Aperto: integrazione moduli, audit privilegi, ownership, manifest e migrazioni |
| DietPi | Aperto: install/update/rollback/power loss e traffico IPv4/IPv6 reali |
| Distribuzione | Update nativo da RC25, setup pulito e sorgenti versionati; parser RC25 e verify-only verificati in CI. Installazione reale e merge ancora aperti |

Non dichiarare 7.0.0 stabile fino alla chiusura dei criteri e a collaudi riproducibili su host indipendente. I test unitari non sono una certificazione del kernel. Nessun aggiornamento del gateway eseguito.

## Raccolta automatica per regola

Il timer dedicato acquisisce snapshot tramite iptables-save -c e ip6tables-save -c, senza mutazioni. Archivio root 0600 per famiglia, lock e sostituzione durevole, massimo 2000 regole/campione e 6 campioni; esclusione campioni oltre 24 ore alla lettura e al nuovo salvataggio, confronto solo stesso boot/layout. Contatori unsigned64 esatti. UI amministratore in Operazioni / Storico. Identità tramite impronta e occorrenza, non UUID; non rileva tutti i reset transitori. Il timer e la distribuzione del driver sul gateway non sono stati collaudati.

## Distribuzione candidata RC26

Il builder `tools/build_rc26.py` crea un albero di distribuzione 6.99.27 a partire dal checkout, rigenera manifest e SHA-256, compone update nativo da RC25, setup pulito e sorgenti versionati. Il parser originale RC25 verifica il nuovo archivio e l'installer è sottoposto a verify-only e ai test di staging/recovery. Il ramo di sviluppo conserva il sorgente base RC25; la versione è stampata nell'albero di distribuzione, non in main. I timer aggregate e counter sono ora distinti e condividono il generatore delle unità fra setup e postinstall; i timer non applicano policy e rispettano il cambio release. L'installazione reale su DietPi non è verificata.

La pipeline include inoltre un test di traffico ICMP in namespace isolati: verifica hairpin IPv4 senza concessione FORWARD implicita e transito IPv4/IPv6 consentito o negato secondo la whitelist VLAN. Il test usa un ingresso veth con il nome dell'interfaccia VLAN, non verifica tagging 802.1Q o switching L2 reale. Non è un collaudo DietPi.

## Backup remoto cifrato giornaliero (opt-in)

Il timer `iptm-portable-backup.timer` è installato ma NON abilitato. Installare il pacchetto OS `age`, creare la chiave privata sul client di recupero con `age-keygen`, conservare la chiave privata offline, predisporre un filesystem remoto autenticato in `/mnt/iptm-backup`, quindi creare `/etc/iptm-portable-backup.json` root:root 0600 contenente esclusivamente `{"recipient":"age1...","mount_source":"nas:/backup"}` (sorgente esatta del mount). Abilitare con `sudo systemctl enable --now iptm-portable-backup.timer`; controllo manuale con `sudo systemctl start iptm-portable-backup.service` e `journalctl -u iptm-portable-backup.service`. Il worker non accetta URL o comandi, rifiuta mount assente/diverso o locale e non scrive plaintext su disco. I bundle contengono impostazioni e bozza/persistente IPv4/IPv6; non sono un'immagine del sistema o backup dei demoni. Le bozze possono contenere dati sensibili. Nessuna cancellazione automatica; raggiunti 365 archivi il worker rifiuta nuove copie. Mount deve supportare hardlink e fsync e consentire la scrittura al servizio. Ripristino: decifrare sul client con la chiave privata e importare da Configurazione IPTM, verificando la bozza prima di applicare. Test automatico usa age reale e PHP; trasporto remoto e coerenza con traffico reale non collaudati.

Verifica snapshot backup: usa il lock condiviso `request-transaction.lock` già esistente (nessuna creazione root nella directory web), esclude il journal di staging reale, rilegge i file per rilevare modifiche durante l'acquisizione, verifica proprietari e permessi degli antenati. Una configurazione non ancora salvata o senza lock web viene rifiutata. I test su file reali verificano anche il rifiuto della transazione pendente.

## Identità individuale delle regole manuali

L'editor IPv4 assegna UUID v4 alle regole manuali al primo salvataggio, conserva l'identità in modifica/spostamento/toggle e genera un nuovo UUID in duplicazione. I metadati sono commenti esterni alla sintassi kernel; import delle regole attive li conserva, import delle disattivate segue il comportamento preesistente. Corretto lo spostamento attraverso blocchi generati e la duplicazione all'interno di un blocco. La RC27 assegna inoltre UUID v5 deterministici alle espansioni generate IPv4 e IPv6, mantenendo gli ID di sezione. Un dump iptables-save privo di commenti non recupera gli UUID. Non sono autorizzazioni né chiavi di matching live.

## Consegna unica e verifica

L'artifact `IPTM-RC27-candidate-packages` della pipeline contiene:

- `IPTM_7.0.0_RC27_UPDATE_DA_RC25_RC26.zip`: aggiornamento nativo, per RC25/RC26; parser RC25 verificato;
- `IPTM_7.0.0_RC27_SETUP_COMPLETO.zip`: setup pulito Debian 12/13 amd64;
- `IPTM_7.0.0_RC27_SORGENTI.zip`: sorgenti distribuiti e strumento vault;
- `ROADMAP.md`: questo elaborato;
- `SHA256.txt`: impronte dei tre ZIP;
- `BUILD_INFO.txt`: commit sorgente, versione e verifiche del builder.

Controllare le impronte contro l'artifact SHA-256 separato e una fonte GitHub attendibile prima di usare i pacchetti. In una directory con i tre ZIP: `sha256sum -c SHA256.txt`. Per il setup, estrarre in una directory di laboratorio e usare `bash install.sh --verify-only`. Nessun pacchetto deve essere applicato al gateway operativo prima di prova su host isolato con accesso console, backup ripristinabile e piano di rollback. I risultati della pipeline sono pubblicati nella sezione Actions del repository per il commit indicato in BUILD_INFO.txt.

## Ricevitore IPFIX locale continuo (RC27)

Servizio `iptm-ipfix.service`, installato ma disabilitato. Avvio esplicito: `sudo systemctl enable --now iptm-ipfix.service`. Ascolta solo UDP 127.0.0.1:4739; accetta esclusivamente i template v10 256–259 del formato snapshot IPTM, con cache template per porta sorgente/dominio (massimo 32, scadenza 10 minuti), limite 8192 byte e 200 datagrammi/s. Conserva soltanto conteggi per minuto, record privi di accounting e discontinuità di sequenza per 24 ore in DATA_DIR. Non memorizza indirizzi, porte, byte di payload o datagrammi. Il mittente deve inviare messaggi IPFIX individuali (non l'intero file concatenato in un datagramma), stesso socket per template/dati. I test includono ricezione UDP reale su loopback. Non è un collector universale, non garantisce consegna UDP e non genera eventi di fine flusso. Il servizio non è ancora testato su DietPi.

### Export automatico degli eventi di chiusura

`iptm-ipfix-export.service` (opt-in) avvia due listener conntrack `-E -f ipv4/ipv6 -e DESTROY -o extended`; non abilita accounting né modifica sysctl. Invia solo a loopback, template 260–263, contatori originali totali se disponibili, senza contatori altrimenti. Limite 100 eventi/s, template rinnovati ogni 30 secondi; perdite kernel, buffer UDP e riavvio restano possibili. Il ricevitore conserva il numero di chiusure separato dai campioni. Avvio: `sudo systemctl enable --now iptm-ipfix-export.service` (richiede il ricevitore); per persistenza indipendente abilitare anche `iptm-ipfix.service`. Nessun invio remoto. Fonte del formato CLI: https://netfilter.org/projects/conntrack-tools/conntrack-manpage.html. Test parser/contatori/compatibilità con il ricevitore; il listener ctnetlink sul gateway non è collaudato. Non è contabilità fiscale o certificata.

## Pianificatore di rete e protezione RPDB (RC27)

In Rete / Multi-NIC: calcolo /64 da prefisso delegato globale /32–/64, ID sottorete esadecimali univoci e gateway candidato; due frammenti VRRP Keepalived v3 unicast (BACKUP/nopreempt, priorità 150/100, nessuno script) con verifica IP distinti e subnet; piano statico PBR IPv6 con tabella e priorità riservate. Questi sono candidati di sola lettura, NON funzioni di attivazione. Il runtime WAN IPv4 verifica tutte le tabelle 220–222, priorità 12010–12012 e RPDB che usano il byte alto dei mark, sia in apply sia in recovery al boot. Non certifica nftables/tc esterni. Test di validazione, senza installare Keepalived o un client PD.

## Prove kernel estese

La CI prova eventi conntrack DESTROY reali IPv4/IPv6 generati in un namespace isolato e li passa al parser/exporter e ricevitore. Una seconda prova avvia due processi Keepalived con i frammenti prodotti dal pianificatore web, su due namespace e bridge virtuale: elezione, perdita link primaria, acquisizione VIP IPv4 e ritorno senza preemption. Nessuna prova di conntrack sync, fencing, VIP WAN o failover IPv6. Riferimento sintassi: https://keepalived.org/documentation/keepalived-conf/ .

## Automazioni operative tipizzate (RC27)

Il timer facoltativo `iptm-observer-recovery.timer` ripristina solo unità di monitoraggio IPTM presenti nella allowlist e già abilitate, se risultano inactive/failed. Configurazione root:root 0600 in `/etc/iptm-observer-recovery.json`, es. `{"schema":1,"services":["iptm-ipfix.service","iptm-ipfix-export.service"],"cooldown_seconds":600}`. Avvio esplicito: `sudo systemctl enable --now iptm-observer-recovery.timer`. Intento persistito prima dell'azione, massimo 3 tentativi per unità in un'ora, blocco su orologio arretrato, verifica abilitazione prima del restart. Nessuna shell, servizio arbitrario, firewall o configurazione di rete modificati. La dicitura `restarted` attesta l'accettazione della richiesta systemd, non il successo del processo; verificare lo stato reale e `journalctl -u iptm-observer-recovery.service`. Non è il motore generale di azioni mutanti con rollback. Test unitari del controllo e del journal; esecuzione reale systemd su DietPi non collaudata.

La prima prova HA aveva fallito per un PID file BFD condiviso tra i due processi del laboratorio, non per un difetto dimostrato del protocollo. Il laboratorio ora separa anche PID checker/BFD; l'esito finale va letto nel run CI del commit consegnato.

## PBR IPv6 statico transazionale

Il piano web PBR6 produce JSON per il runtime console già protetto: `schema:1`, array `pbr6` di massimo otto profili. Sorgente globale/ULA /48–/128 entro prefisso LAN live, gateway WAN on-link, NIC distinte esistenti, tabelle 300–399, tre priorità 13000–13999 non sovrapposte. Prima di apply e recovery verifica che nessuna policy precedente possa aggirare la selezione. Route e regole hanno tag protocollo locale 242. La prima regola usa main con suppress_prefixlength 0 per mantenere rotte specifiche; la seconda usa la tabella dedicata e la terza prohibit evita il fallback alla default main se il lookup fallisce. Inversi esatti nel journal e watchdog esistente; fallimento delete IPv6 verificato e segnalato. Non è un rilevatore di guasti WAN, non applica NAT66 e non garantisce connettività del prefisso sorgente su altro ISP. La GUI è solo generatore, l'attivazione resta console. La prova in namespace usa route lookup reali e verifica rollback; non è traffico reale o test riavvio DietPi.

## Proxy ARP selettivo routed

Il piano web `proxyarp` genera il JSON per il runtime root console (massimo 32 entry). Il target e il peer devono essere host della stessa subnet WAN di default; downstream distinto e preesistente. Prima di apply/boot il kernel deve mostrare forwarding attivo, nessuna entry già esistente e route unicast verso il downstream per il target con ingresso WAN dal peer dichiarato. Il runtime aggiunge esclusivamente `ip neigh add proxy` per l'host e registra l'inverso esatto nel journal. Nessun sysctl globale, alias, route o permesso firewall viene aggiunto. Se la route è on-link sulla WAN, l'operazione è rifiutata: non tutte le topologie NAT 1:1 possono usare proxy neighbour Linux. Test reale con ARP e ICMP in namespace e rimozione dell'entry. Il runtime non può coordinare agenti esterni che modifichino contemporaneamente gli stessi oggetti kernel; serve proprietà esclusiva della configurazione durante trial e recovery.

## Identità delle espansioni generate e frammenti PD

UUID v5 derivati da famiglia, tabella, sezione, testo esatto e occorrenza. Rigenerazione invariata conserva gli ID; duplicati hanno occorrenze distinte. Le nuove regole IPv6 generate ricevono commenti di metadati senza modificare il testo delle regole. Gli UUID non sono aggiunti come match kernel, quindi un dump live privo di commenti non conserva identità; modifiche semantiche cambiano ID. I profili PD ora comprendono frammenti systemd-networkd `PrefixDelegationHint`, `DHCPPrefixDelegation`, `UplinkInterface`, `SubnetId`, `Assign`, `Announce`, `Token`, da integrare manualmente nel gestore esistente. Riferimento Debian Trixie: https://manpages.debian.org/trixie/systemd/systemd.network.5.en.html. Non attivano DHCPv6 o RA sul gateway e non gestiscono automaticamente il rinnovo del firewall.
