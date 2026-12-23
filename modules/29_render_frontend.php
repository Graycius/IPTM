<?php
// ===================== RENDER =====================
function iptm_page_description(string $page): string {
    static $descriptions = [
        'status'=>'Controlla se la rete funziona e scegli cosa fare.',
        'rulesaudit'=>'Individua regole doppie o in conflitto prima di cambiarle.',
        'apps'=>'Controlla quali programmi possono ricevere connessioni.',
        'manual'=>'Rivedi le regole che non sono gestite dalle impostazioni.',
        'attacks'=>'Consulta i tentativi di accesso sospetti.',
        'performance'=>'Trova regole costose e controlla le prestazioni.',
        'tracer'=>'Verifica in modo indicativo se una connessione viene permessa.',
        'advise'=>'Esamina i suggerimenti prima di modificare la configurazione.',
        'system'=>'Controlla e gestisci i servizi installati.',
        'history'=>'Consulta le versioni salvate e i backup.',
        'search'=>'Cerca indirizzi, porte e altre informazioni nelle regole.',
        'retention'=>'Scegli per quanto tempo conservare backup e registri.',
        'import'=>'Importa una configurazione firewall esistente.',
        'progs'=>'Controlla quali programmi sono installati e quelli disponibili.',
        'admin'=>'Gestisci utenti, password e notifiche.',
        'guide'=>'Leggi le istruzioni passo passo.',
            'stats'=>'Traffico, regole e andamento della rete.',
        'conns'=>'Connessioni attive e azioni disponibili.',
        'devices'=>'Dispositivi riconosciuti e relative policy.',
        'monitor'=>'Controlli del traffico e degli eventi.',
        'zones'=>'Accesso e isolamento dei dispositivi.',
        'topology'=>'Mappa interattiva delle reti e dei dispositivi.',
        'dns'=>'Impostazioni dei resolver DNS locali.',
        'unbound'=>'Configurazione e controlli di Unbound.',
        'piholelists'=>'Liste di blocco e autorizzazioni DNS.',
        'piholehealth'=>'Stato e raggiungibilità di Pi-hole.',
        'dnsaudit'=>'Verifica delle impostazioni di privacy DNS.',
        'dnsguard'=>'Configura DNSCrypt, Unbound e Anti-DPI.',
        'security'=>'Opzioni di protezione del firewall.',
        'rules'=>'Elenco delle regole e relativo ordine.',
        'rule'=>'Aggiungi o modifica una regola.',
        'chains'=>'Gestisci le catene del firewall.',
        'access'=>'Permessi di accesso a dispositivi e servizi.',
        'raw'=>'Modifica manuale delle regole in bozza.',
        'setup'=>'Indirizzi, routing e NAT.',
        'forward'=>'Inoltra porte verso i servizi della LAN.',
        'router'=>'Configurazione dei servizi di rete.',
        'vpn'=>'Stato e impostazioni della VPN.',
        'multinic'=>'Gestisci schede, indirizzi, VLAN e DHCP.',
        'v6convert'=>'Converti le regole IPv4 in IPv6.',
        'sqm'=>'Velocità, priorità e calibrazione CAKE.',
        'v6'=>'Configura e applica la bozza IPv6 con rollback.',
        'crowdsec'=>'Rilevamento e blocco delle minacce.',
        'ips'=>'Controlli del motore Suricata.',
        'lists'=>'Scegli quali indirizzi malevoli bloccare: liste pronte o personalizzate.',
        'harden'=>'Parametri di protezione del kernel.',
        'avscan'=>'Strumenti e scansioni antivirus.',
        'traffic'=>'Analisi del traffico cifrato.',
        'operations'=>'Stato dei processi e controlli principali.',
        'deviceinsights'=>'Attività dei dispositivi della rete.',
        'log'=>'Eventi rilevati dal firewall.',
        'diag'=>'Errori, controlli e risultati dei test.',
        'advisor'=>'Analisi passiva e consigli del motore IA.',
        'impact'=>'Confronta gli effetti delle regole.',
        'postcheck'=>'Verifica lo stato dopo un’applicazione.',
        'health'=>'Controlla salute e accessibilità del sistema.',
        'apply'=>'Verifica e applica la bozza IPv4 con rollback.',
        'config'=>'Esporta, importa o ripristina un backup.',
        'update'=>'Installa e verifica gli aggiornamenti.',
    ];
    return $descriptions[$page]??'Impostazioni e informazioni disponibili.';
}

/** Same entry point on every page. All destinations are existing GET routes. */
function iptm_page_help(string $page, array $pages):string {
    static $tips=[
        'manual'=>['Riconosci le regole inserite a mano prima di cambiare l’ordine. Salva una copia delle regole che vuoi conservare.','config','Salva una copia'],
        'update'=>['Scegli lo ZIP di aggiornamento IPTM. Verifica la versione e conserva una copia della configurazione prima di installarlo.','config','Apri i backup'],
        'status'=>['Se sei al primo accesso, controlla quali reti e interfacce sono state riconosciute. Se la rete è già configurata, verifica gli avvisi.','setup','Controlla la rete'],
        'health'=>['Parti dai controlli in errore. Verifica un servizio alla volta e ripeti il controllo dopo la modifica.','system','Controlla i servizi'],
        'dnsaudit'=>['Segui il percorso di una richiesta dal dispositivo al resolver. Controlla prima il punto in cui si interrompe.','dns','Verifica il resolver'],
        'piholehealth'=>['Se i siti non si aprono, controlla che Pi-hole sia attivo e raggiunga il DNS a monte.','dnsaudit','Controlla il percorso DNS'],
        'zones'=>['Raggruppa prima i dispositivi con le stesse esigenze. Assicurati che il computer di gestione resti raggiungibile.','devices','Identifica i dispositivi'],
        'topology'=>['Individua la connessione a Internet e la rete locale. Controlla se i dispositivi compaiono sulla rete prevista.','devices','Vedi i dispositivi'],
        'config'=>['Esporta una copia prima di importare modifiche. Confronta le impostazioni da sostituire e conserva una via di accesso locale.','history','Controlla le versioni'],
        'retention'=>['Controlla la data dell’ultima copia utilizzabile. Riduci la conservazione solo dopo aver salvato i dati importanti.','config','Esporta una copia'],
        'stats'=>['Scegli un intervallo e confrontalo con il traffico normale. Un picco da solo non identifica un problema.','traffic','Esamina il traffico'],
        'search'=>['Cerca prima un indirizzo IP o una porta. Apri la regola e verifica sia l’origine sia la destinazione.','tracer','Simula una connessione'],
        'postcheck'=>['Prova l’accesso alla console, la navigazione e il DNS da un altro dispositivo prima di confermare le modifiche.','health','Controlla i servizi'],
        'impact'=>['Verifica quali dispositivi potrebbero perdere accesso. Controlla prima la connessione che stai usando per amministrare IPTM.','tracer','Prova una connessione'],
        'operations'=>['Prima di riprovare, controlla se il comando è ancora in corso e quando si è concluso l’ultimo tentativo.','log','Consulta gli eventi'],
        'deviceinsights'=>['Confronta l’attività con quella abituale del dispositivo. Verifica il proprietario prima di limitarne la rete.','devices','Apri l’elenco'],
        'attacks'=>['Verifica frequenza e origine degli eventi prima di decidere un blocco. Un tentativo respinto non indica un accesso riuscito.','log','Vedi gli eventi'],
        'log'=>['Riproduci il problema una sola volta e cerca gli eventi dello stesso minuto. Nascondi i dati privati prima di condividere il registro.','diag','Apri la diagnostica'],
        'diag'=>['Annota la funzione che non risponde e l’ora. Inizia dai controlli di lettura prima di riavviare servizi.','health','Controlla lo stato'],
        'advisor'=>['Leggi quali dati supportano il suggerimento e quali informazioni mancano. Simula le modifiche prima di applicarle.','impact','Valuta le conseguenze'],
        'setup'=>['Identifica la scheda collegata a Internet e quella locale. Tieni aperta una console indipendente prima di cambiare indirizzi.','topology','Guarda la mappa'],
        'dns'=>['Scegli il servizio che riceve le richieste dei dispositivi. Controlla indirizzo e porta del servizio a cui le inoltra.','dnsaudit','Controlla la catena DNS'],
        'dnsguard'=>['Prova prima la risoluzione dei nomi. Attiva una protezione alla volta e ricontrolla i siti che usi spesso.','dnsaudit','Verifica il DNS'],
        'unbound'=>['Controlla l’indirizzo e la porta di ascolto. Pi-hole deve inoltrare le richieste alla stessa destinazione.','dns','Controlla gli inoltri'],
        'piholelists'=>['Aggiungi una lista alla volta. Se un sito smette di funzionare, verifica quale dominio viene bloccato.','piholehealth','Verifica Pi-hole'],
        'security'=>['Controlla chi può accedere alla console prima di irrigidire la protezione. Esamina le modifiche prima di applicarle.','rulesaudit','Rivedi le regole'],
        'crowdsec'=>['Controlla quali eventi causano il blocco e verifica di poter ancora accedere dalla rete di gestione.','attacks','Controlla gli eventi'],
        'forward'=>['Usa questa pagina solo per pubblicare un servizio verso Internet. Per un programma sul DietPi accessibile dalla rete locale usa Porte dei programmi.','apps','Apri le porte locali'],
        'access'=>['Scegli prima il dispositivo. Verifica giorni e orari e controlla che resti possibile gestire la rete.','devices','Riconosci il dispositivo'],
        'admin'=>['Crea un account personale e verifica il nuovo accesso prima di rimuovere quello attuale.','log','Verifica gli accessi'],
        'router'=>['Distingui i servizi del router dai programmi installati sul DietPi. Per un’app locale puoi partire dal catalogo.','apps','Trova un programma'],
        'import'=>['Salva la configurazione corrente. Importa una copia alla volta e leggi le differenze prima di confermare.','config','Crea un backup'],
        'conns'=>['Identifica indirizzo, porta e programma. Una connessione in corso può restare attiva dopo una modifica alle regole.','search','Cerca la regola'],
        'devices'=>['Confronta indirizzo e nome con quelli del dispositivo. Verifica l’identità prima di bloccarlo.','access','Configura i permessi'],
        'ips'=>['Inizia osservando gli avvisi. Attiva un blocco solo dopo aver controllato gli eventi legittimi.','attacks','Esamina gli avvisi'],
        'history'=>['Controlla data e versione della copia. Salva anche lo stato attuale prima di tornare indietro.','config','Esporta lo stato attuale'],
        'tracer'=>['Inserisci origine, destinazione e porta della connessione desiderata. Verifica poi il risultato sul dispositivo reale.','search','Cerca le regole coinvolte'],
        'lists'=>['Controlla l’origine delle liste e le eccezioni. Un’intera area geografica può comprendere anche servizi necessari.','impact','Valuta i blocchi'],
        'sqm'=>['Misura la velocità senza altri download. Parti da un limite prudente e confronta la latenza durante il carico.','traffic','Controlla il traffico'],
        'performance'=>['Individua le regole più usate. Confronta le prestazioni prima e dopo una sola modifica.','rulesaudit','Controlla i duplicati'],
        'v6'=>['Verifica quali indirizzi IPv6 sono pubblici. Controlla accesso amministrativo e servizi prima di applicare le regole IPv6.','postcheck','Prova la connettività'],
        'v6convert'=>['Controlla manualmente gli indirizzi convertiti e le regole che non hanno un equivalente diretto.','v6','Controlla IPv6'],
        'harden'=>['Leggi il valore in uso e la modifica proposta. Seleziona un parametro per volta e annota il valore precedente.','health','Controlla il sistema'],
        'advise'=>['Risolvi per primi i problemi che impediscono la connessione. Leggi la motivazione prima di seguire un suggerimento.','health','Controlla la rete'],
        'system'=>['Controlla se il servizio è attivo. Un riavvio può interrompere le connessioni che dipendono da quel servizio.','health','Verifica dopo la modifica'],
        'progs'=>['Verifica quali programmi sono già presenti. Per consentire l’accesso a un programma installato apri il catalogo delle porte.','apps','Scegli le porte'],
        'apps'=>['Cerca il programma o la porta, seleziona la voce e salva la bozza. Le regole cambiano quando le applichi. Per Bitwarden cerca Vaultwarden.','apply','Rivedi la bozza'],
        'vpn'=>['Verifica il tunnel e le reti raggiungibili. Prova prima l’accesso da un singolo dispositivo esterno.','tracer','Verifica il percorso'],
        'multinic'=>['Dai un nome alle interfacce e associa ogni rete alla scheda corretta. Evita reti sovrapposte.','topology','Controlla la mappa'],
        'monitor'=>['Scegli quali dati raccogliere. Verifica lo spazio disponibile e per quanto tempo vuoi conservarli.','retention','Controlla la conservazione'],
        'avscan'=>['Scegli un percorso limitato e verifica l’aggiornamento delle firme. Esamina il risultato prima di rimuovere file.','log','Controlla il registro'],
        'traffic'=>['Confronta dispositivi e intervalli di tempo. Verifica quali connessioni generano traffico prima di impostare limiti.','conns','Vedi le connessioni'],
        'rule'=>['Scegli chi deve raggiungere quale servizio. Specifica solo il protocollo e la porta necessari, poi controlla l’ordine delle regole.','rules','Rivedi le regole'],
        'chains'=>['Segui i passaggi tra gruppi di regole. Controlla i riferimenti esistenti prima di rimuovere una catena.','rules','Controlla i riferimenti'],
        'raw'=>['Questa vista è per chi conosce la sintassi di iptables. Per una modifica guidata usa il modulo delle regole.','rule','Crea una regola guidata'],
        'apply'=>['Controlla la bozza e tieni pronta una console indipendente. Verifica l’accesso da un altro dispositivo prima di confermare.','impact','Verifica l’impatto'],
        'guide'=>['Parti dalla rete locale. Salva una copia prima di regolare i permessi e prova ogni modifica separatamente.','setup','Verifica la rete'],
        'rules'=>['Leggi le regole in ordine. Una regola precedente può decidere il risultato prima che venga raggiunta quella selezionata.','tracer','Simula una connessione'],
        'rulesaudit'=>['Verifica se le regole segnalate coprono davvero lo stesso traffico. Salva una copia prima di rimuovere duplicati.','config','Crea una copia'],
        'genietto'=>['Scegli quali componenti mostrare. Sono preferenze di visualizzazione: non cambiano regole, autorizzazioni o l\'analisi periodica in sola lettura.','rulesaudit','Apri Genietto'],
    ];
    if(!isset($tips[$page]))return '';
    [$tip,$target,$label]=$tips[$page];
    $link=isset($pages[$target])?'<a href="?p='.h($target).'">'.h($label).'</a>':'';
    return '<details class="iptm-task-help"><summary>Come si usa questa pagina?</summary><div><p>'.h($tip).'</p>'.$link.'</div></details>';
}

// Navigation follows the network: uplink -> local segments -> resolution -> policy -> operations.
// Stable ?p= routes and POST action names stay unchanged to preserve bookmarks and forms.
$MENU = [
    'overview' => ['Stato', ['status'=>'Stato generale','topology'=>'Mappa della rete','stats'=>'Statistiche','conns'=>'Connessioni','monitor'=>'Monitoraggio','log'=>'Registro eventi','deviceinsights'=>'Attività dispositivi']],
    'uplink' => ['Rete', ['setup'=>'Indirizzamento e NAT','multinic'=>'Interfacce e VLAN','forward'=>'Porte inoltrate']],
    'dns' => ['DNS', ['dns'=>'Resolver DNS','piholelists'=>'Filtri Pi-hole','dnsguard'=>'DNS protetto','piholehealth'=>'Salute Pi-hole','unbound'=>'Unbound','dnsaudit'=>'Audit DNS']],
    'firewall' => ['Firewall', ['security'=>'Protezione firewall','rules'=>'Regole','rule'=>'Nuova regola','chains'=>'Catene','rulesaudit'=>'Analizza rules.v4','raw'=>'Editor regole','manual'=>'Conversione manuale','v6convert'=>'Conversione IPv6','tracer'=>'Analisi pacchetti','impact'=>'Impatto regole','search'=>'Ricerca regole','import'=>'Importa regole']],
    'vpn' => ['VPN', ['vpn'=>'VPN e tunnel']],
    'qos' => ['QoS', ['sqm'=>'Qualità del traffico','performance'=>'Prestazioni firewall']],
    'protection' => ['Sicurezza', ['crowdsec'=>'CrowdSec','ips'=>'Suricata','lists'=>'Liste e GeoIP','harden'=>'Hardening','avscan'=>'Antivirus','traffic'=>'Analisi HTTPS','attacks'=>'Attacchi','advise'=>'Consigli','genietto'=>'Configurazione Genietto']],
    'clients' => ['Dispositivi', ['devices'=>'Dispositivi','zones'=>'Zone e isolamento','access'=>'Permessi di accesso']],
    'services' => ['Servizi', ['router'=>'Routing e servizi','apps'=>'Servizi e porte','system'=>'Servizi di sistema','progs'=>'Programmi']],
    'system' => ['Sistema', ['update'=>'Aggiornamenti','config'=>'Backup e ripristino','history'=>'Versioni e backup','retention'=>'Pulizia','admin'=>'Account e utenti','operations'=>'Operazioni','diag'=>'Diagnostica','advisor'=>'Analisi intelligente','health'=>'Salute sistema','guide'=>'Guida']],
    'apply' => ['Applica', ['apply'=>'Applica firewall IPv4','v6'=>'Firewall IPv6','postcheck'=>'Controllo dopo applicazione']],
];
$MENU_LABELS = [
    'status'=>'Situazione della rete',
    'topology'=>'Mappa dei dispositivi',
    'stats'=>'Consumo e statistiche',
    'conns'=>'Connessioni aperte',
    'monitor'=>'Controlla eventi e traffico',
    'multinic'=>'Schede di rete, VLAN e DHCP',
    'setup'=>'Collegamento Internet e rete locale',
    'router'=>'Servizi del gateway',
    'sqm'=>'Velocità e priorità',
    'performance'=>'Prestazioni del firewall',
    'vpn'=>'Accesso da remoto (VPN)',
    'forward'=>'Raggiungi servizi interni da Internet',
    'v6'=>'Protezione IPv6',
    'v6convert'=>'Converti regole in IPv6',
    'devices'=>'Dispositivi collegati',
    'zones'=>'Isola dispositivi e reti',
    'access'=>'Chi può accedere e quando',
    'deviceinsights'=>'Attività dei dispositivi',
    'apps'=>'Porte dei programmi',
    'dns'=>'Risoluzione dei siti (DNS)',
    'piholelists'=>'Blocca pubblicità e domini',
    'dnsguard'=>'DNS cifrato e Anti-DPI',
    'piholehealth'=>'Verifica Pi-hole',
    'unbound'=>'Resolver Unbound',
    'dnsaudit'=>'Controlla privacy DNS',
    'security'=>'Scegli le protezioni',
    'rules'=>'Regole firewall',
    'rule'=>'Aggiungi una regola',
    'chains'=>'Catene firewall',
    'rulesaudit'=>'Controlla regole esistenti',
    'crowdsec'=>'Blocchi automatici CrowdSec',
    'ips'=>'Rilevamento minacce Suricata',
    'lists'=>'Indirizzi e liste di blocco',
    'harden'=>'Protezione del sistema Linux',
    'avscan'=>'Antivirus',
    'traffic'=>'Analizza traffico HTTPS',
    'attacks'=>'Tentativi di attacco',
    'raw'=>'Editor tecnico delle regole',
    'manual'=>'Importa regole manuali',
    'apply'=>'Controlla e applica IPv4',
    'operations'=>'Centro operativo',
    'diag'=>'Trova e risolvi problemi',
    'log'=>'Registro eventi',
    'health'=>'Controlla salute e sicurezza',
    'update'=>'Aggiorna IPTM',
    'config'=>'Salva o recupera configurazione',
    'postcheck'=>'Verifica dopo applicazione',
    'tracer'=>'Simula una connessione',
    'impact'=>'Confronta le configurazioni',
    'advise'=>'Consigli di configurazione',
    'system'=>'Servizi del sistema',
    'history'=>'Storico e backup',
    'search'=>'Cerca nelle regole',
    'retention'=>'Conservazione e pulizia dati',
    'import'=>'Importa regole esistenti',
    'progs'=>'Programmi disponibili',
    'admin'=>'Utenti e accesso',
    'guide'=>'Guida passo passo',
];
// These are navigation-only shortcuts. They do not introduce new POST
// actions or alternate versions of existing workflows.
// Search synonyms are for discovery only, not separate actions or routes.
$MENU_ALIASES = [
    'apps'=>'software porte programmi aprire porta locale Bitwarden Vaultwarden 8001 Navidrome Gitea DietPi',
    'multinic' => 'network fabric dual lan wan bridge bonding vlan switch rete interfacce secondo dhcp',
    'setup' => 'nat interfacce legacy route router lan wan',
    'sqm' => 'cake traffic shaping qos bandwidth upload download speedtest calibrazione velocità',
    'performance'=>'prestazioni velocita audit overhead regole firewall iptables CAKE RTT sicurezza DNS',
    'dnsguard' => 'antidpi anti-dpi zapret dnscrypt tls dot doh privacy',
    'dns' => 'pihole pi-hole ftl dhcp dnscrypt unbound',
    'piholelists' => 'adlist whitelist regex rethinkdns importazione',
    'piholehealth' => 'pihole ftl diagnostica salute web 8089',
    'rules' => 'iptables nat firewall catene regole ipv4',
    'rule' => 'nuova regola iptables',
    'ips' => 'suricata intrusion detection ips ids',
    'crowdsec' => 'bouncer firewall log eventi blocchi',
    'vpn' => 'wireguard wg0 openvpn tunnel',
    'update' => 'versione release zip web aggiornamento rollback',
    'config' => 'backup export import ripristino impostazioni',
    'health' => 'iptm guard systemd dietpi servizi salute',
    'diag' => 'errori http 500 timeout log helper',
];
/* Stable in-package line icons: no CDN, no font requests, accessible text stays in links. */
function iptm_svg_icon(string $name): string {
    static $icons = [
        'overview'=>'<rect x="3" y="3" width="7" height="7" rx="1"/><rect x="14" y="3" width="7" height="7" rx="1"/><rect x="3" y="14" width="7" height="7" rx="1"/><rect x="14" y="14" width="7" height="7" rx="1"/>',
        'network'=>'<rect x="2" y="3" width="20" height="7" rx="2"/><rect x="2" y="14" width="20" height="7" rx="2"/><path d="M6 6.5h.01M6 17.5h.01M10 6.5h8M10 17.5h8"/>',
        'clients'=>'<rect x="2" y="3" width="20" height="14" rx="2"/><path d="M8 21h8M12 17v4"/>',
        'dns'=>'<circle cx="12" cy="12" r="9"/><path d="M3 12h18M12 3a17 17 0 0 1 0 18M12 3a17 17 0 0 0 0 18"/>',
        'shield'=>'<path d="M12 22s8-4 8-10V5l-8-3-8 3v7c0 6 8 10 8 10Z"/><path d="m9 12 2 2 4-4"/>',
        'settings'=>'<circle cx="12" cy="12" r="3"/><path d="M19.4 15a1.8 1.8 0 0 0 .4 2l-2.8 2.8a1.8 1.8 0 0 0-2-.4 1.8 1.8 0 0 0-1 1.7h-4A1.8 1.8 0 0 0 9 19.4a1.8 1.8 0 0 0-2 .4l-2.8-2.8a1.8 1.8 0 0 0 .4-2A1.8 1.8 0 0 0 3 14H2v-4h1a1.8 1.8 0 0 0 1.6-1 1.8 1.8 0 0 0-.4-2L7 4.2a1.8 1.8 0 0 0 2 .4A1.8 1.8 0 0 0 10 3V2h4v1a1.8 1.8 0 0 0 1 1.6 1.8 1.8 0 0 0 2-.4L19.8 7a1.8 1.8 0 0 0-.4 2 1.8 1.8 0 0 0 1.6 1h1v4h-1a1.8 1.8 0 0 0-1.6 1Z"/>',
        'chart'=>'<path d="M3 3v18h18M7 16v-5M12 16V7M17 16V4"/>',
        'search'=>'<circle cx="11" cy="11" r="7"/><path d="m16 16 5 5"/>',
        'connections'=>'<circle cx="6" cy="7" r="3"/><circle cx="18" cy="17" r="3"/><path d="M8.5 9.5 15 15M14 7h7v7"/>',
        'wifi'=>'<path d="M3 9a14 14 0 0 1 18 0M6 12a9 9 0 0 1 12 0M9 15a5 5 0 0 1 6 0"/><circle cx="12" cy="19" r="1"/>',
        'devices'=>'<rect x="4" y="3" width="16" height="18" rx="2"/><path d="M8 7h8M8 12h8M8 17h8"/>',
        'zones'=>'<rect x="3" y="3" width="8" height="8" rx="1"/><rect x="13" y="3" width="8" height="8" rx="1"/><rect x="3" y="13" width="8" height="8" rx="1"/><rect x="13" y="13" width="8" height="8" rx="1"/>',
        'access'=>'<circle cx="9" cy="7" r="4"/><path d="M2 21v-3a7 7 0 0 1 14 0v3M18 7v8m-3-3h6"/>',
        'lock'=>'<rect x="4" y="10" width="16" height="11" rx="2"/><path d="M8 10V7a4 4 0 0 1 8 0v3M12 15v2"/>',
        'rule'=>'<path d="M8 6h13M8 12h13M8 18h13M3 6h.01M3 12h.01M3 18h.01"/>',
        'tools'=>'<path d="M14 4a6 6 0 0 0-6 7l-5 5a3 3 0 0 0 4 4l5-5a6 6 0 0 0 8-8l-4 4-4-4 4-4Z"/>',
        'activity'=>'<path d="M2 12h4l3-8 6 16 3-8h4"/>',
        'check'=>'<path d="m4 12 5 5L20 6"/>',
        'download'=>'<path d="M12 3v13m-5-5 5 5 5-5M4 17v4h16v-4"/>',
        'swap'=>'<path d="M3 7h18m-5-4 5 4-5 4M21 17H3m5-4-5 4 5 4"/>',
        'layers'=>'<path d="m12 2 10 6-10 6L2 8l10-6Zm-10 10 10 6 10-6M2 16l10 6 10-6"/>',
        'pulse'=>'<path d="M3 12h4l3-7 4 14 3-7h4"/>',
        'arrow'=>'<path d="M5 12h14m-6-6 6 6-6 6"/>',
        'logout'=>'<path d="M10 17l5-5-5-5m5 5H3m10-9h7v18h-7"/>',
        'circle'=>'<circle cx="12" cy="12" r="9"/>',
    ];
    $path=$icons[$name] ?? $icons['circle'];
    return '<svg class="iptm-svg-icon" viewBox="0 0 24 24" aria-hidden="true" focusable="false">'.$path.'</svg>';
}
$IPTM_NAV_ICONS = [
    'status'=>'overview','topology'=>'network','stats'=>'chart','conns'=>'connections','monitor'=>'activity',
    'multinic'=>'network','setup'=>'connections','router'=>'network','sqm'=>'activity','vpn'=>'lock',
    'forward'=>'arrow','v6'=>'dns','v6convert'=>'swap','devices'=>'clients','zones'=>'zones',
    'access'=>'access','deviceinsights'=>'activity','apps'=>'devices','dns'=>'dns','piholelists'=>'rule',
    'dnsguard'=>'lock','piholehealth'=>'pulse','unbound'=>'dns','dnsaudit'=>'check','security'=>'shield',
    'rules'=>'rule','rule'=>'rule','chains'=>'layers','crowdsec'=>'shield',
    'ips'=>'shield','apply'=>'check','operations'=>'settings','diag'=>'pulse','update'=>'download',
    'config'=>'download','log'=>'rule','genietto'=>'pulse','health'=>'pulse','retention'=>'tools','admin'=>'access',
];
foreach($MENU as $menuGroup)foreach($menuGroup[1] as $menuRoute=>$originalLabel)$MENU_ALIASES[$menuRoute]=trim(($MENU_ALIASES[$menuRoute]??'').' '.$originalLabel);
$menu_link = static function (string $route, string $label, bool $active=false, bool $parent=false) use (&$MENU_ALIASES, $IPTM_NAV_ICONS): string {
    return '<a class="iptm-nav-link'.($active?' on':'').'" href="?p='.rawurlencode($route).'"'.
           ($active?($parent?' aria-current="location"':' aria-current="page"'):'').' title="'.h(iptm_page_description($route)).'"'.
           ' data-route="'.h($route).'" data-label="'.h(strtolower($label.' '.($MENU_ALIASES[$route] ?? ''))).'">'.
           '<span class="iptm-nav-icon" aria-hidden="true">'.iptm_svg_icon($IPTM_NAV_ICONS[$route] ?? 'circle').'</span>'.
           '<span>'.h($label).'</span></a>';
};
$IPTM_PAGE_HANDLERS = [
    'manual' => 'pg_manual',
    'update' => 'iptm_page_update',
    'status' => 'pg_status', 'health' => 'pg_health',
    'dnsaudit' => 'pg_dnsaudit', 'piholehealth' => 'pg_piholehealth',
    'zones' => 'pg_zones', 'topology' => 'pg_topology',
    'config' => 'pg_config', 'retention' => 'pg_retention',
    'stats' => 'pg_stats',
    'search' => 'pg_search',
    'postcheck' => 'pg_postcheck',
    'impact' => 'pg_impact',
    'operations' => 'pg_security_operations',
    'deviceinsights' => 'pg_device_insights',
    'attacks' => 'pg_attacks',
    'log' => 'pg_log', 'diag' => 'pg_diag', 'advisor'=>'pg_advisor',
    'setup' => 'pg_setup',
    'dns' => 'pg_dns', 'dnsguard' => 'pg_dns_guard', 'unbound' => 'pg_unbound_hardening',
    'piholelists' => 'pg_pihole_lists',
    'security' => 'pg_security',
    'crowdsec' => 'pg_crowdsec',
    'forward' => 'pg_forward',
    'access' => 'pg_access',
    'admin' => 'pg_admin',
    'router' => 'pg_router',
    'import' => 'pg_import',
    'conns' => 'pg_conns',
    'devices' => 'pg_devices',
    'ips' => 'pg_ips',
    'history' => 'pg_history',
    'tracer' => 'pg_tracer',
    'lists' => 'pg_lists',
    'sqm' => 'pg_sqm', 'performance' => 'pg_performance',
    'v6' => 'pg_v6', 'v6convert' => 'pg_v6convert',
    'harden' => 'pg_harden',
    'genietto' => 'pg_genietto_config',
    'advise' => 'pg_advise',
    'system' => 'pg_system',
    'progs' => 'pg_progs',
    'apps' => 'pg_apps',
    'vpn' => 'pg_vpn',
    'multinic' => 'pg_multinic',
    'monitor' => 'pg_monitor',
    'avscan' => 'pg_avscan',
    'traffic' => 'pg_traffic',
    'rule' => 'pg_rule',
    'chains' => 'pg_chains',
    'raw' => 'pg_raw',
    'apply' => 'pg_apply',
    'guide' => 'pg_guide',
    'rules' => 'pg_rules',
    'rulesaudit' => 'pg_rulesaudit',
];

// A single workspace per related family; old route names remain valid deep links.
$IPTM_WORKSPACES = [
    'devices'=>['topology'=>'Mappa','deviceinsights'=>'Attività','zones'=>'Zone e isolamento','access'=>'Permessi di accesso'],
    'stats'=>['conns'=>'Connessioni','monitor'=>'Monitoraggio'],
    'log'=>['attacks'=>'Tentativi di attacco'],
    'setup'=>['multinic'=>'Interfacce e VLAN','forward'=>'Porte inoltrate'],
    'dns'=>['piholelists'=>'Filtri Pi-hole','dnsguard'=>'DNS protetto e Anti-DPI','piholehealth'=>'Salute Pi-hole','unbound'=>'Hardening Unbound','dnsaudit'=>'Audit DNS'],
    'security'=>['lists'=>'Liste IP e GeoIP','harden'=>'Protezione Linux'],
    'rules'=>['rule'=>'Nuova / modifica regola','chains'=>'Catene','raw'=>'Editor tecnico','operations'=>'Regole attive','search'=>'Ricerca globale'],
    'rulesaudit'=>['manual'=>'Conversione manuale','impact'=>'Impatto','performance'=>'Prestazioni','tracer'=>'Simula connessione'],
    'import'=>['v6convert'=>'Conversione IPv6'],
    'crowdsec'=>['ips'=>'Suricata','avscan'=>'Antivirus','traffic'=>'Analisi HTTPS'],
    'router'=>['apps'=>'Porte dei programmi'],
    'config'=>['history'=>'Versioni e registro operazioni','retention'=>'Conservazione'],
    'health'=>['diag'=>'Diagnostica','advise'=>'Consigli','system'=>'Inventario kernel'],
    'apply'=>['v6'=>'IPv6','postcheck'=>'Controlli dopo applicazione'],
];
// Workspace names differ from the current view title: one entry per family.
$IPTM_WORKSPACE_LABELS = ['devices'=>'Dispositivi e accessi','log'=>'Eventi e attacchi','security'=>'Protezione e liste','crowdsec'=>'Rilevamento minacce','router'=>'Accessi e servizi locali','rulesaudit'=>'Analisi e simulazione','config'=>'Backup e conservazione'];
$IPTM_WORKSPACE_ROOT_LABELS = ['devices'=>'Dispositivi','log'=>'Registro eventi','security'=>'Policy firewall','crowdsec'=>'CrowdSec','router'=>'Regole di accesso','rulesaudit'=>'Analisi regole','config'=>'Backup configurazione','apply'=>'IPv4'];
$IPTM_WORKSPACE_PARENT=[];
foreach($IPTM_WORKSPACES as $root=>$children) foreach($children as $child=>$label) $IPTM_WORKSPACE_PARENT[$child]=$root;
$requestedPage = $_GET['p'] ?? 'status';
if (!is_string($requestedPage)) $requestedPage = 'status';
if ($requestedPage==='safeplan') go('p=health#health-policy');
if ($requestedPage==='operations' && ($_GET['t']??null)==='events') {
    $q=is_string($_GET['q']??null)?substr($_GET['q'],0,80):'';
    go(http_build_query(['p'=>'log','q'=>$q],'','&',PHP_QUERY_RFC3986));
}
$oldRoutes=['zero'=>'setup','wizard'=>'rule','upgrade-wizard'=>'update'];
if(isset($oldRoutes[$requestedPage])) {
    $dest=$oldRoutes[$requestedPage];
    $query=['p'=>$dest];
    if($requestedPage==='wizard') foreach(['t','c'] as $k) if(is_string($_GET[$k]??null)&&preg_match('/^[A-Za-z0-9_.:-]{1,28}$/D',$_GET[$k])) $query[$k]=$_GET[$k];
    go(http_build_query($query,'','&',PHP_QUERY_RFC3986));
}
// Retired laboratory URLs return to the original, read-only tracer.
if ($requestedPage==='tracer' && array_key_exists('lab',$_GET)) go('p=tracer');
// Previous onboarding state is session-only; do not touch stored settings.
unset($_SESSION['iptm47_wizard'],$_SESSION['iptm_dns_wizard_plan'],$_SESSION['iptm_dns_wizard_retry'],$_SESSION['iptm_feature_migration_preview']);
$pages = []; $pageLabel = 'Stato generale';
foreach ($MENU as $g => [$gl, $sb]) foreach ($sb as $k => $l) {
    $pages[$k] = $g;
    if ($k === $requestedPage) $pageLabel = $MENU_LABELS[$k] ?? $l;
}
$p = $requestedPage; if (!isset($pages[$p], $IPTM_PAGE_HANDLERS[$p])) { $p = 'status'; $pageLabel = $MENU['overview'][1]['status']; } $workspace=$IPTM_WORKSPACE_PARENT[$p]??$p; $grp = $pages[$workspace];
// The menu has only canonical entries; descendants are reachable via local navigation.
$IPTM_FULL_MENU=$MENU;
// In menu filtering, searching for a subsection also locates its parent.
foreach($IPTM_WORKSPACES as $root=>$children) foreach($children as $child=>$label) {
    $MENU_ALIASES[$child]=trim(($MENU_ALIASES[$child]??'').' '.$label);
    $MENU_ALIASES[$root]=trim(($MENU_ALIASES[$root]??'').' '.($MENU_LABELS[$root]??'').' '.($MENU_LABELS[$child]??'').' '.$MENU_ALIASES[$child]);
}
foreach($MENU as &$menuEntry) foreach(array_keys($menuEntry[1]) as $route) if(isset($IPTM_WORKSPACE_PARENT[$route])) unset($menuEntry[1][$route]);
unset($menuEntry);
foreach($MENU as $key=>$entry) if(!$entry[1]) unset($MENU[$key]);
// A missing settings file never blocks diagnostics, import or emergency recovery.
$mod = $draftTxt !== rules_live();
echo '<!doctype html><html lang="it" data-theme="auto"><head><meta charset="utf-8"><meta name="viewport" content="width=device-width,initial-scale=1"><meta name="color-scheme" content="light dark"><title>'.h($pageLabel).' · IPTM</title><script nonce="'.h(iptm_csp_nonce()).'">document.documentElement.classList.add("js");</script><link rel="stylesheet" href="?iptm_asset=app.css&amp;v=' . APP_VERSION . '"></head><body class="iptm-console" data-iptm-role="'.h($_SESSION['role'] ?? 'viewer').'" data-iptm-page="'.h($p).'">';
echo '<a class="skip-link" href="#main-content">Vai al contenuto</a><a class="skip-link skip-navigation" href="#primary-menu">Vai alla navigazione</a>';
// One navigation tree, one page header and a persistent transaction entry point.
$GROUP_ICONS = ['overview'=>'overview','uplink'=>'network','dns'=>'dns','firewall'=>'shield','vpn'=>'lock','qos'=>'activity','protection'=>'shield','clients'=>'clients','services'=>'devices','system'=>'settings','apply'=>'check'];
$admin = ($_SESSION['role'] ?? '') === 'admin';
echo '<header class="top iptm-masthead navbar" role="banner"><div class="iptm-masthead-left">';
echo '<button id="burger" class="s sm nav-toggle iptm-icon-button" type="button" aria-controls="side" aria-expanded="false" aria-label="Apri il menu di navigazione">☰</button>';
echo '<a href="?p=status" class="iptm-logo" aria-label="IPTM · Panoramica"><span class="iptm-logo-glyph">'.iptm_svg_icon('shield').'</span><span class="iptm-logo-word">IPTM</span></a><span class="iptm-version">'.h(preg_match('/^6\.99\.([0-9]+(?:\.[0-9]+)?)$/D',APP_VERSION,$releaseMatch) ? '7.1.11 RC'.$releaseMatch[1].' ('.APP_VERSION.')' : APP_VERSION).'</span></div>';
echo '<div class="iptm-masthead-center"><button class="iptm-command-open" type="button" id="iptm-open-search" aria-label="Cerca una funzione" aria-haspopup="dialog" aria-controls="iptm-command">'.iptm_svg_icon('search').'<span>Cerca</span><kbd>Ctrl K</kbd></button></div>';
$headerPending = pending();
$v6State = iptm_ui_v6_draft_state();
$draftLabel = $headerPending ? (($headerPending['status'] ?? '') === 'recovery_required' ? 'Ripristino necessario' : 'Bozza in prova IPv'.($headerPending['fam'] ?? '?')) : ('IPv4 '.($mod ? 'modificata' : 'allineata').' · IPv6 '.($v6State==='changed'?'modificata':($v6State==='unknown'?'non verificabile':'allineata')));
$draftShort = $headerPending ? (($headerPending['status'] ?? '') === 'recovery_required' ? 'Ripristino' : 'In prova') : (($mod || $v6State==='changed') ? 'Bozza' : ($v6State==='unknown'?'Da verificare':'Allineata'));
$draftClass = $headerPending ? (($headerPending['status'] ?? '') === 'recovery_required' ? 'recovery' : 'trial') : (($mod || $v6State!=='clean') ? 'changed' : 'clean');
$draftRoute = ($headerPending ? (string)($headerPending['fam'] ?? '4')==='6' : (!$mod && $v6State!=='clean')) ? 'v6' : 'apply';
echo '<div class="iptm-masthead-actions"><a id="iptm-draft-state" class="iptm-draft-state '.h($draftClass).'" href="?p='.h($draftRoute).'" title="'.h($draftLabel).'" aria-label="'.h($draftLabel).'"><span aria-hidden="true" class="iptm-draft-dot"></span><span class="iptm-draft-long">'.h($draftLabel).'</span><span class="iptm-draft-short" aria-hidden="true">'.h($draftShort).'</span></a><button id="theme" class="s sm iptm-icon-button" type="button" aria-label="Cambia tema">🌗</button><div class="iptm-account">'.h(me()).($admin?' · Admin':' · Lettura').'</div>';
echo '<form method="post" class="iptm-logout"><input type="hidden" name="csrf" value="'.h($_SESSION['csrf']).'"><input type="hidden" name="action" value="logout"><button type="submit" class="s sm iptm-logout-button" aria-label="Esci" title="Esci"><span class="iptm-logout-label">Esci</span><span class="iptm-logout-icon" aria-hidden="true">'.iptm_svg_icon('logout').'</span></button></form></div></header>';
echo '<div id="iptm-global-wait" role="status" aria-live="polite" hidden class="iptm-global-wait"><span class="iptm-wait-spinner" aria-hidden="true"></span> Elaborazione in corso…</div>';
echo '<div class="layout iptm57-layout" id="app-layout"><aside id="side" aria-label="Navigazione principale"><button type="button" id="iptm-drawer-close" class="s sm iptm-drawer-close">Chiudi navigazione</button><div class="iptm-nav-caption">Aree di configurazione</div>';
echo '<div class="side-search"><label class="sr-only" for="ms">Filtra le funzioni</label><span class="iptm-side-search-symbol" aria-hidden="true">⌕</span><input type="search" id="ms" placeholder="Cerca nel menu" autocomplete="off" aria-controls="primary-menu" aria-describedby="msResults"><output id="msResults" class="iptm-nav-results" role="status"></output></div>';
echo '<nav class="primary-nav" aria-label="Sezioni di IPTM"><div id="primary-menu" tabindex="-1" class="nav">';
foreach ($MENU as $g=>[$gl,$sub]) {
    echo '<details class="mg mg-'.h($g).($grp===$g?' iptm-area-current':'').'" data-iptm-nav-group="'.h($g).'"><summary class="gt"><span class="iptm-group-icon">'.iptm_svg_icon($GROUP_ICONS[$g]).'</span><span>'.h($gl).'</span></summary><div class="iptm-area-links">';
    // All routes remain reachable even without JavaScript, including advanced tools.
    foreach ($sub as $route=>$label) echo $menu_link($route,$IPTM_WORKSPACE_LABELS[$route]??$MENU_LABELS[$route]??$label,$route===$workspace,$route!==$p);
    echo '</div></details>';
}
echo '</div></nav></aside>';
echo '<div id=iptm-secondary-index hidden>';
foreach($IPTM_WORKSPACES as $root=>$children) foreach($children as $route=>$label) echo $menu_link($route,$MENU_LABELS[$route]??$label,false);
echo '</div>';
echo '<button type="button" id="navBackdrop" class="nav-backdrop" tabindex="-1" aria-hidden="true" aria-label="Chiudi navigazione" hidden></button>';
echo '<main id="main-content" class="wrap2 container-fluid" tabindex="-1" aria-label="Contenuto principale">';
echo '<div class="iptm-content-topline"><div class="iptm-page-path" role="navigation" aria-label="Percorso corrente"><a href="?p=status">IPTM</a><span aria-hidden="true">/</span><span>'.h($MENU[$grp][0]).'</span></div><span class="iptm-access-label">'.($admin?'Amministrazione':'Sola lettura').'</span></div>';
echo '<div class="iptm-section-heading"><div class="iptm-heading-copy"><h1>'.h($pageLabel).'</h1><p class="iptm-view-description">'.h(iptm_page_description($p)).'</p></div></div>';
echo iptm_page_help($p,$pages);
if(isset($IPTM_WORKSPACES[$workspace])) {
    $tabs=[$workspace=>($IPTM_WORKSPACE_ROOT_LABELS[$workspace]??$MENU_LABELS[$workspace]??$workspace)]+$IPTM_WORKSPACES[$workspace];
    echo '<nav class="iptm58-workspace" aria-label="Funzioni della sezione">';
    foreach($tabs as $route=>$label) echo '<a class="'.($p===$route?'on':'').'" href="?p='.h($route).'"'.($p===$route?' aria-current="page"':'').'>'.h($label).'</a>';
    echo '</nav>';
}
echo flashes();
if(iptm_stage_journal_pending()){
    echo '<div class="msg warn" role="alert">Transazione di configurazione interrotta: modifiche bloccate fino al recupero. Le regole attive non vengono modificate.';
    if($admin)echo '<form method="post">'.fh('p=status').'<input type="hidden" name="action" value="configuration_recover"><button type="submit" class="btn">Recupera configurazione</button></form>';
    echo '</div>';
}
if ($admin && !is_file(DATA_DIR . '/settings.json') && $p==='status') echo '<div class="msg warn">Impostazioni non ancora salvate. <a href="?p=setup">Configura rete e NAT</a> oppure <a href="?p=import">importa le regole esistenti</a>. Il firewall attivo resta invariato.</div>';
echo iptm_notice_target($p,$_GET['fix']??null);
// The authenticated GET has already consumed flash messages. Release its
// session lock before expensive rendering/privileged read-only operations.
// Keep it for pages intentionally staging a session-backed preview.
if (($_SERVER['REQUEST_METHOD'] ?? '') === 'GET'
    && !in_array($p, ['zones','apply','avscan'], true)
    && empty($_SESSION['settings_migrated'])
    && session_status() === PHP_SESSION_ACTIVE) session_write_close();
$rf = DATA_DIR . '/post-update-reset.flag';
if (is_file($rf) && !reset_notice_is_dismissed()) {
    $rfRaw = trim((string)@file_get_contents($rf, false, null, 0, 256));
    $rfWhen = preg_match('/reset=(\d{8})-(\d{6})/', $rfRaw, $rfM) ? $rfM[1] . '-' . $rfM[2] : '';
    $explicit=(bool)preg_match('/^reason=factory_reset reset=(\d{8}-\d{6}) version=\d+(?:\.\d+)+(?: id=\1-[a-f0-9]{8})?$/D',$rfRaw);
    echo '<div class="msg ' . ($explicit ? 'ok' : 'warn') . '" data-iptm-layout="ui-95a2fb7219"><b>'
        . ($explicit ? 'Reset da zero eseguito' : 'Origine del reset non verificata')
        . ($rfWhen !== '' ? ' il ' . h($rfWhen) : '') . '</b><br>'
        . ($explicit ? 'Il reset esplicito ha azzerato le impostazioni e le bozze. Le regole attive sono rimaste invariate.'
                     : 'Verifica le impostazioni e le regole attive prima di procedere.')
        . ' Backup in <code>data/backups/</code>.<br>'
        . 'Prossimo passo: <a href="?p=setup"><b>Impostazioni di rete</b></a> per ricostruire la configurazione.'
        . '<form method=post style="display:inline;margin-left:12px">' . fh('p=status') . '<input type=hidden name=action value=dismiss_reset_flag><button class="s sm">Nascondi</button></form></div>';
}
if ($pd = $headerPending) {
    $healthTrial = iptm_health_policy_marker_read() !== null;
    $trialBack = (string)($pd['fam'] ?? '4')==='6' ? 'p=v6' : 'p=apply';
    $recover = ($pd['status'] ?? '') === 'recovery_required';
    echo '<div class="banner iptm-transaction-banner" role="region" aria-label="Stato applicazione firewall">';
    if ($recover) echo '<b>⚠ Ripristino firewall necessario.</b> Il watchdog è scaduto o lo stato è incompleto. Non applicare nuove regole finché il recupero non è verificato.';
    elseif (!empty($pd['preparing'])) echo '<b>⏳ Inizializzazione CrowdSec e IPSet.</b> Il watchdog di sicurezza è attivo. Il conto alla rovescia di conferma inizierà dopo i test.';
    else echo '<b>⏳ Regole in prova (anti-lockout).</b> Ripristino tra <b id=cd data-until=' . (int)$pd['until'] . '>…</b> s.';
    if ($admin && !$recover && (int)($pd['until'] ?? 0)>time() && ($pd['health_ok'] ?? false) === true && !$healthTrial) echo '<form method=post data-iptm-layout="ui-ab79ea2b85">' . fh($trialBack) . '<input type=hidden name=action value=confirm><button class=g>✔ Conferma e salva</button></form>';
    elseif ($admin && !$recover && (int)($pd['until'] ?? 0)>time() && ($pd['health_ok'] ?? false) === true && $healthTrial) echo '<a class="btn g" href="?p=health#health-policy">Conferma nella pagina Salute</a>';
    if (!$recover && ($pd['health_ok'] ?? false) !== true) echo '<strong>Test non validati: conferma bloccata.</strong>';
    if ($admin && !$healthTrial && empty($pd['invalid'])) echo '<form method=post data-iptm-layout="ui-ab79ea2b85">' . fh($trialBack) . '<input type=hidden name=action value=revert><input type=hidden name=recovery_txid value="'.h($pd['txid']??'').'"><button class=d>↩ Ripristina regole precedenti</button></form>';
    elseif ($admin && !$healthTrial) echo '<p>Journal non valido: recupero da console necessario. Non cancellare pending.json.</p>';
    elseif ($admin) echo '<a class="btn d" href="?p=health#health-policy">Ripristina da Salute</a>';
    echo '</div>';
}

echo '<section class="iptm-page-body iptm-view-' . h($p) . '" id="iptm-page-body" aria-label="Funzioni ' . h($pageLabel) . '">';
// Explicit registry keeps legacy ?p= routes stable while consolidating dispatch.
// Only listed handlers are callable; request parameters never become PHP callables.
$handler = $IPTM_PAGE_HANDLERS[$p];
$handler();
echo '</section>';
echo '</main></div><dialog id="iptm-command" class="iptm-command" aria-label="Ricerca rapida"><div class="iptm-command-top"><span aria-hidden="true">⌕</span><input id="iptm-command-input" type="search" autocomplete="off" placeholder="Cerca funzione o pagina…" aria-label="Cerca"><button type="button" id="iptm-command-close" class="iptm-icon-button" aria-label="Chiudi ricerca">✕</button></div><div class="iptm-command-caption"><span>Apri una funzione</span><output id="iptm-command-count" aria-live="polite"></output></div><div id="iptm-command-results" class="iptm-command-results" role="listbox" aria-label="Risultati ricerca"></div><div class="iptm-command-bottom"><span>↑ ↓ naviga</span><span>Invio apri</span><span>Esc chiudi</span></div></dialog><script nonce="'.h(iptm_csp_nonce()).'">window.MODEL=' . (in_array($p, ['rules','rule','chains','raw','tracer','search','apply'], true) ? model_json() : '{}') . ';window.FH=' . json_encode(fh('p=rules'), JSON_HEX_TAG | JSON_HEX_AMP) . ';</script>';
foreach (['firewall.js', 'rules.js', 'wizard.js', 'forms.js', 'interface.js', 'diagnostics.js', 'domains.js', 'topology.js', 'charts.js', 'console.js', 'networkui.js', 'preferences.js'] as $asset) {
    echo '<script src="?iptm_asset='.rawurlencode($asset).'&amp;v='.h(APP_VERSION).'"></script>';
}
echo '</body></html>';
