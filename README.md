# IPTM · Firewall, rete e sicurezza della posta

IPTM (IPTables Manager) è una console web per amministrare un gateway Linux: firewall, indirizzamento, NAT, WireGuard, DNS, protezioni, qualità del traffico e diagnostica. MailGuard è il servizio IMAP antispam associato; Genietto è il nucleo nativo di analisi e apprendimento condiviso. I prodotti possono essere aggiornati separatamente.

**Ambiente di riferimento:** DietPi/Debian amd64, anche su sistemi a risorse contenute come Intel Atom N450. Non è un sistema operativo, un server di posta SMTP o una distribuzione firewall autonoma.

| Componente | Versione | Download |
| --- | --- | --- |
| IPTM | **7.1.6** | [Aggiornamento 7.1.6](build_output/iptm/7.1.6/IPTM_7.1.6_UPDATE_ATOM_N450.zip) · [Setup completo 7.1.6](build_output/iptm/7.1.6/IPTM_7.1.6_SETUP_COMPLETO_ATOM_N450.zip) · Setup da zero: [7.1.4](build_output/iptm/7.1.4/IPTM_7.1.4_SETUP_COMPLETO_ATOM_N450.zip) |
| MailGuard | **4.4.17** | [Setup completo 4.4.17](build_output/mailguard/4.4.17/MailGuard_Rspamd_4.4.17_SETUP_COMPLETO.zip) · [Aggiornamento completo 4.4.17](build_output/mailguard/4.4.17/MailGuard_Rspamd_4.4.17_AGGIORNAMENTO_COMPLETO.zip) · [Sorgenti 4.4.17](build_output/mailguard/4.4.17/MailGuard_Rspamd_4.4.17_SOURCE.zip) · Setup da zero: [4.4.15](build_output/mailguard/4.4.15/MailGuard_Rspamd_4.4.15_SETUP_COMPLETO.zip) |
| Genietto | **2.0** | Pianificatore e adattatori condivisi; nucleo di apprendimento 1.1.0 preservato |
| Suricata Atom3 | 8.0.8 | [Setup Debian 13](https://github.com/Graycius/IPTM/releases/tag/suricata-8.0.8-atom3-setup) |
| IoT Discovery | 1.0.2 | [Relay opzionale](https://github.com/Graycius/IPTM/releases/tag/v7.0.0) |

**Hai già installato il programma?** Scarica il solo ZIP di aggiornamento del prodotto interessato. I pacchetti di setup servono per la prima installazione. Le release **7.1.6** e **4.4.17** includono sia setup che aggiornamento: per un host pulito usa l'ultimo setup pubblicato (IPTM **7.1.6** o MailGuard **4.4.17**) oppure le versioni precedenti **7.1.4** / **4.4.15** e poi applica l'aggiornamento.

[Installazione congiunta da zero](docs/INSTALLATION.md) · [Installazione IPTM](#installazione-iptm-da-zero) · [Primo avvio](#prima-configurazione-e-collaudo) · [Guida IPTM](#guida-operativa-iptm) · [MailGuard](#mailguard) · [Genietto AI](#genietto-ai-core) · [Add-on](#componenti-opzionali) · [Aggiornamenti](#aggiornamenti-e-ripristino) · [Backup esterno e recupero](docs/RECOVERY.md) · [Sviluppo](#sorgenti-build-e-controlli)

## Novità di IPTM 7.1.6 e MailGuard 4.4.17

Nella pagina **Analisi intelligente** di IPTM, la sezione **Azioni pronte** collega i risultati rilevati (DNS, VPN, IDS, Docker, traffico bloccato) alle protezioni già previste dal prodotto, quando risultano applicabili e non ancora attive. Nulla è preselezionato né eseguito da solo: ogni azione si può preparare in bozza oppure preparare e provare con ritorno automatico, e la prova richiede una conferma esplicita verificata anche dal server. La pagina **Consigli** offre lo stesso percorso «Salva e prova con ritorno automatico» con conferma.

MailGuard 4.4.16 mostra sotto i risultati dell'Advisor eventuali azioni pronte già previste dall'amministrazione (pausa o ripresa della coda manuale, verifica di recupero, controllo rapido del database), ciascuna da avviare solo dal pulsante e con conferma ove richiesta; durante la manutenzione non ne viene offerta alcuna. Restano le correzioni al coordinamento degli aggiornamenti della linea 4.4.15: pubblicazione dello stato web non bloccante, attesa limitata sui lock, chiusura delle richieste mai avviate solo dopo conferma systemd e riavvio del timer con tentativi limitati. Nessun aggiornamento interrotto viene ripetuto automaticamente.

Aggiornamento e setup condividono la stessa build: MailGuard passa alla versione 4.4.17. La release 7.1.6 pubblica sia il pacchetto di setup completo che l'aggiornamento IPTM; la release 4.4.17 include setup, sorgenti, runtime SSH e aggiornamento completo. Per un host pulito restano disponibili il setup IPTM 7.1.4 e il setup MailGuard 4.4.15, da aggiornare subito dopo. [IPTM 7.1.6](build_output/iptm/7.1.6/) · [MailGuard 4.4.17](build_output/mailguard/4.4.17/)

Evidenze storiche delle release 7.1.4 e 4.4.15 (non riferite a 7.1.5/4.4.16): [IPTM 7.1.4](https://github.com/Graycius/IPTM/actions/runs/50388480914) · [MailGuard 4.4.15](https://github.com/Graycius/IPTM/actions/runs/50462703538) · [Modifiche 7.1.4/4.4.15](https://github.com/Graycius/IPTM/pull/80)

Le verifiche automatiche coprono i pacchetti e le interfacce. La compatibilità con ciascun gateway fisico, i provider IMAP e i dispositivi N450 dipende dalla configurazione locale. Conserva un backup e un accesso da console.

## Architettura

![Schema dell'architettura IPTM](docs/images/architecture.svg)

Il browser dialoga con il frontend PHP di IPTM. Il codice della release è separato dai dati scrivibili; le operazioni privilegiate passano attraverso l'helper. La generazione delle regole, le verifiche di configurazione e l'applicazione con rollback sono distinte. MailGuard usa un worker IMAP, SQLite e Rspamd; il suo runtime Python è separato. Genietto fornisce algoritmi comuni ai due adattatori, non un processo residente aggiuntivo. Il broker generativo locale è facoltativo e consultivo.

| Area | Cosa permette di fare |
| --- | --- |
| Firewall IPv4/IPv6 | Regole, catene, IPSet, alias, importazione, ricerca, verifica precedenze e prove con rollback |
| Rete | Indirizzamento, NAT, interfacce/VLAN, inoltro porte, inventario, topologia, zone IoT; configurare DHCP e integrazioni secondo la topologia |
| WireGuard | Configurazione per peer, accessi espliciti Internet/LAN/router, porte per applicazione, discovery opt-in |
| QoS | CAKE bidirezionale, IFB, DSCP, profili, calibrazione, controllo code e latenza |
| DNS | Pi-hole, Unbound, DNSCrypt e diagnostica di risoluzione e privacy |
| Sicurezza | CrowdSec, Suricata, liste e GeoIP, anti-spoofing, hardening, diagnostica e integrazioni antivirus |
| Sistema | Backup, ripristino, retention, aggiornamenti transazionali, osservatori, IPFIX e salute del gateway |
| MailGuard | Rspamd, analisi IMAP, quarantena/spam, addestramento, whitelist/blacklist, antivirus opzionale e riconciliazione |
| Genietto | Statistica incrementale, correlazioni, previsione prudente, memoria valutazioni, classificazione supervisionata |

Non tutte le integrazioni sono installate dal setup IPTM; le funzioni che dipendono da servizi o capacità kernel richiedono componenti presenti e configurati. Un controllo non misurabile non prova che una funzione sia sicura o disponibile.

## Schermate reali

Le immagini sottostanti provengono dal codice web IPTM 7.0.34 e MailGuard 4.4.11, acquisito con Chromium in un ambiente isolato. Si tratta di schermate reali dell'applicazione con dati di test, non mockup grafici né immagini di un gateway in produzione. Per IPTM le operazioni privilegiate sono disabilitate; i valori eventualmente mostrati non sono misure di un gateway reale. Le schermate di errore del backend, se presenti, illustrano la modalità degradata.

### IPTM — primo accesso e gestione

![IPTM — prima configurazione](docs/images/screenshots/iptm-setup.png)

![IPTM — accesso amministratore](docs/images/screenshots/iptm-login.png)

![IPTM — gestione regole](docs/images/screenshots/iptm-rules.png)

![IPTM — analisi intelligente](docs/images/screenshots/iptm-advisor.png)

### MailGuard — protezione posta

![MailGuard — dashboard caselle](docs/images/screenshots/mailguard-dashboard-desktop.png)

![MailGuard — addestramento e cartella spam](docs/images/screenshots/mailguard-spam-desktop.png)

![MailGuard — protezione AI](docs/images/screenshots/mailguard-advisor-autonomous-desktop.png)

![MailGuard — quarantena](docs/images/screenshots/mailguard-quarantine-desktop.png)

![MailGuard — selezione multipla degli esiti](docs/images/screenshots/mailguard-operations-selected-desktop.png)

![MailGuard — archivio degli esiti](docs/images/screenshots/mailguard-operations-archive-desktop.png)

[Guida e riproduzione delle schermate](docs/SCREENSHOTS.md).

## Installazione IPTM da zero

### 1. Preparare il sistema

Usare un host dedicato con Debian 12/13 amd64 o DietPi basato su queste versioni, systemd, accesso amministrativo, repository APT funzionanti e console locale. Il setup richiede PHP 8.1 o successivo, Apache/mod_php con mpm_prefork, Python 3 e gli strumenti di rete. Il setup installa le dipendenze APT necessarie; non è un pacchetto offline completo di tutte le dipendenze. Il runtime generativo incluso richiede glibc >= 2.38; il motore nativo no. Non usare il setup su un'installazione IPTM già presente.

Prima di procedere, annotare indirizzi LAN/WAN, gateway, DNS, interfacce e rete del PC amministrativo. Conservare un accesso console, soprattutto se l'host svolge già il ruolo di gateway.

~~~bash
cat /etc/os-release
uname -m
ip -br address
ip route
free -h
sudo apt-get update
sudo apt-get install -y curl unzip ca-certificates
~~~

Verificare che l'architettura sia x86_64 e scegliere un indirizzo IP privato realmente assegnato alla macchina. Se necessario, configurare la rete persistente con gli strumenti della propria distribuzione prima di installare IPTM.

### 2. Scaricare e verificare il setup

Scaricare il setup 7.1.4, ultimo setup pubblicato: la release 7.1.5 contiene solo il pacchetto di aggiornamento. Dopo il setup, aggiornare alla 7.1.5 come indicato in [Aggiornamenti e ripristino](#aggiornamenti-e-ripristino).

~~~bash
mkdir -p "$HOME/iptm-installazione"
cd "$HOME/iptm-installazione"
curl -fL --retry 3 'https://github.com/Graycius/IPTM/releases/download/v7.1.4/IPTM_7.1.4_SETUP_COMPLETO_ATOM_N450.zip' -o IPTM_7.1.4_SETUP_COMPLETO_ATOM_N450.zip
unzip IPTM_7.1.4_SETUP_COMPLETO_ATOM_N450.zip -d iptm-setup
cd iptm-setup
bash install.sh --verify-only
~~~

Continuare soltanto con verifiche positive. L'impronta esterna è facoltativa per il flusso nativo, ma la verifica automatica interna rimane obbligatoria. Un checksum non costituisce da solo una firma indipendente del distributore.

### 3. Installare con accesso LAN (senza tunnel)

Sostituire gli indirizzi dell'esempio con quelli reali: 192.168.1.1 è l'IP del gateway; 192.168.1.10 è il PC amministrativo autorizzato. L'ACL /32 limita l'accesso a quel singolo IPv4.

~~~bash
sudo bash install.sh --bind 192.168.1.1 --allow 192.168.1.10/32 --port 8081
~~~

Aprire `http://192.168.1.1:8081/iptables-manager.php` dal PC autorizzato. Il setup senza argomenti usa invece il solo loopback. La porta 8080 è quella predefinita dell'installer; in questo esempio si usa `--port 8081` per lasciare libera la 8080, richiesta dal motore generativo gestito facoltativo di IPTM. Genietto nativo non richiede un server HTTP AI. Verificare che le porte siano libere. **HTTP non cifra credenziali o sessioni**: usare una rete amministrativa fidata, VPN o un trasporto cifrato, mai pubblicare il pannello su WAN.

### 4. Creare l'amministratore

~~~bash
sudo cat /var/lib/iptables-manager/setup-token.txt
~~~

Nella schermata di prima configurazione inserire il codice di setup e una password lunga, confermare, poi accedere come `admin`. Non condividere token e password. Il setup non applica automaticamente una nuova policy firewall o QoS, non avvia il relay e non installa MailGuard/Suricata.

### 5. Verificare che l'installazione sia raggiungibile

~~~bash
sudo systemctl is-active apache2
curl -fsS 'http://127.0.0.1:8081/iptables-manager.php?iptm_health=1'
sudo /usr/local/sbin/iptm-helper version
~~~

Il controllo di salute del setup deve restituire la versione 7.1.4; dopo l'aggiornamento alla 7.1.5 restituisce 7.1.5. Se la porta è stata personalizzata, adattare anche il comando curl. Il pannello locale non sostituisce una verifica di raggiungibilità dal PC autorizzato.

## Prima configurazione e collaudo

1. **Rete → Indirizzamento e NAT:** verificare la topologia (una o più interfacce, rete LAN, uscita WAN, subnet e gateway); non presumere che eth0 o bond0 abbiano lo stesso ruolo su tutti gli host.
2. **Rete → Interfacce e VLAN:** dichiarare solo le interfacce reali e le VLAN necessarie. Verificare rotte e ritorno.
3. **Firewall → Protezione firewall / Regole:** definire le reti di amministrazione, SSH e i servizi strettamente necessari; controllare precedenza, loopback, conntrack, anti-spoof e policy finali.
4. **DNS → Resolver DNS:** configurare l'effettivo resolver locale; provare risoluzione e navigazione.
5. Salvare la configurazione e creare una copia in **Sistema → Backup e ripristino**.
6. Usare **Applica → Applica firewall IPv4** con prova protetta e rollback. Tenere aperta una console indipendente. Prima di confermare, verificare accesso amministrativo, LAN, DNS, navigazione e VPN; se falliscono, lasciare intervenire il rollback e correggere la bozza. IPv6 va verificato separatamente.
7. Attivare QoS, IDS e altri servizi soltanto dopo aver collaudato la connettività di base.

![Schema del processo di prova firewall](docs/images/firewall-workflow.svg)

## Guida operativa IPTM

### Firewall, NAT e applicazioni

Usare **Firewall → Nuova regola / Regole / Analizza rules.v4** per inserire permessi espliciti, verificare i duplicati e controllare l'impatto. **Rete → Porte inoltrate** gestisce gli inoltri, che richiedono sia NAT sia regole di forwarding. Non trasformare una regola di accesso locale in un'apertura globale. Se Docker o altri servizi installano regole proprie, verificare anche la politica effettiva del kernel.

### WireGuard e dispositivi IoT

Configurare il tunnel e i peer, quindi in IPTM selezionare il peer e i permessi necessari per navigazione, accesso LAN e servizi locali. Usare indirizzi per peer, non aperture generiche. Testare un client via VPN, DNS, download e applicazioni IoT. Alcune app richiedono discovery broadcast/multicast: il relay opzionale ha limiti precisi e non è un bridge L2. Non ampliare le regole soltanto per ottenere un discovery funzionante.

### DNS e protezioni

Pi-hole, Unbound e DNSCrypt sono servizi distinti. Configurare il resolver scelto, verificare query UDP/TCP, DNS dei client VPN e risoluzione dopo riavvio. La presenza dei servizi non significa che siano già protetti da tutte le regole. CrowdSec e Suricata vanno verificati con le rispettive pagine e servizi; non attivare blocchi o IPS senza conoscere il percorso di rete.

### QoS

Aprire **QoS → Qualità del traffico**, selezionare le interfacce e misurare la banda reale. Impostare valori coerenti con il collo di bottiglia, verificare CAKE/IFB e latenza con traffico concorrente. Non scegliere valori universali: dipendono da linea, CPU e topologia. Su CPU lente verificare anche saturazione e throughput.

![Schema CAKE/IFB](docs/images/qos.svg)

### Diagnostica e manutenzione

Le pagine **Sistema → Diagnostica**, **Salute sistema**, **Analisi intelligente**, **Versioni e backup** e **Pulizia** consentono di consultare gli esiti, eseguire verifiche e gestire le copie. Non cancellare manualmente journal o file di recovery. Le prove in namespace e le simulazioni non sostituiscono il traffico reale o il test di rollback.

## MailGuard

MailGuard è un filtro IMAP centralizzato: legge e classifica messaggi nelle caselle del provider e, quando autorizzato, li sposta nella cartella spam o esegue azioni richieste dall'utente. Non sostituisce il provider, non è un MTA, non elimina definitivamente la posta in autonomia. Rspamd rimane il motore antispam principale; Redis conserva i dati specialistici del motore. Le credenziali e il database locale rimangono separati da IPTM.

### Installazione e prerequisiti

**Installazione da zero.** Il [setup autonomo 4.4.15](build_output/mailguard/4.4.15/MailGuard_Rspamd_4.4.15_SETUP_COMPLETO.zip) è l'ultimo setup pubblicato e include MailGuard; la release 4.4.17 include sia setup che aggiornamento. Richiede un host compatibile privo di MailGuard e Rspamd. IPTM si installa separatamente. Per scaricare le dipendenze devono essere disponibili i repository APT. Dopo il setup, aggiorna alla 4.4.17 come descritto sotto.

~~~bash
mkdir -p "$HOME/mailguard-setup" && cd "$HOME/mailguard-setup"
curl -fL --retry 3 'https://github.com/Graycius/IPTM/releases/download/mailguard-v4.4.15/MailGuard_Rspamd_4.4.15_SETUP_COMPLETO.zip' -o MailGuard_Rspamd_4.4.15_SETUP_COMPLETO.zip
unzip MailGuard_Rspamd_4.4.15_SETUP_COMPLETO.zip -d setup
cd setup
bash INSTALLA.sh --verify-only
~~~

Proseguire solo dopo verifiche positive. Esempio LAN, adattare gli IP al proprio gateway e PC amministrativo:

~~~bash
sudo bash INSTALLA.sh --apply --bind 192.168.1.1 --allow 192.168.1.10/32
sudo mailguardctl password
sudo mailguardctl status
~~~

Aprire `http://192.168.1.1:8443`, accedere come admin con la password iniziale e aggiungere le caselle. Il default senza bind è loopback; aggiungere `--rspamd-ui` solo se si desidera il pannello Rspamd su porta 11334 nella rete autorizzata. HTTP non cifra le credenziali: non esporre a WAN. [Guida setup 4.4.15](docs/INSTALLATION.md) · [Test storico della 4.4.11 in container](https://github.com/Graycius/IPTM/actions/runs/49790728199). Il gateway fisico e l'accesso LAN effettivo restano da collaudare.

### Aggiornamento di una base compatibile

In **Operazioni** sospendi la coda e attendi la fine delle attività. Conserva un backup di configurazioni e database. Per passare da 4.4.12 scarica lo [ZIP di aggiornamento completo 4.4.17](build_output/mailguard/4.4.17/MailGuard_Rspamd_4.4.17_AGGIORNAMENTO_COMPLETO.zip), estrailo in una nuova directory privata ed esegui `sudo bash INSTALLA.sh --apply` dalla directory estratta. Verifica la versione e riprendi la coda se era attiva.

Da 4.4.14, per le versioni successive, apri **Aggiornamenti → Aggiorna da file**. Seleziona lo ZIP ufficiale `AGGIORNAMENTO_COMPLETO` 4.4.17 con il nome originale, fino a 8 MiB. Conferma e usa **Aggiorna stato**. Il server confronta il pacchetto con la copia ufficiale. [Uso senza Internet](build_output/mailguard/4.4.17/README.md). Dalla 4.4.15 puoi anche estrarre lo ZIP in una directory privata vuota ed eseguire `sudo bash INSTALLA.sh --apply` da SSH.

### Configurazione delle caselle

1. Aprire il pannello all'indirizzo e porta configurati (tipicamente 8443, secondo lo schema HTTP/HTTPS dell'installazione). Non aprire la porta su Internet.
2. Aggiungere una casella nel wizard; usare host IMAP, autenticazione e TLS richiesti dal provider. Per OAuth2 utilizzare una configurazione autorizzata; non è garantita la compatibilità con tutti i provider o con account aziendali.
3. Rilevare la cartella spam e selezionare INBOX e altre cartelle autorizzate. Le cartelle aggiuntive sono per analisi; la modalità attiva riguarda INBOX.
4. Iniziare in simulazione. Esaminare i sospetti, correggere falsi positivi, verificare le liste di mittenti e l'efficacia di Rspamd.
5. Attivare il filtro dal cursore attuale soltanto dopo la verifica. Il riesame completo è una scelta separata e può essere lungo.
6. In **Addestramento** selezionare la cartella spam e i messaggi, scegliere Impara spam/non spam, ripristino o azioni compatibili. In **Quarantena** verificare gli esiti. Le azioni pericolose o incompatibili non vengono rese disponibili per selezioni miste.

### Recupero automatico e ripresa

La verifica ogni 60 secondi, a coda manuale non sospesa e quando il worker può operare, tenta il recupero di una casella per turno. Gli apprendimenti incerti sono isolati, non ripetuti; il MOVE è riconciliato in sola lettura. Dalla 4.4.6 il controller conserva una richiesta persistente di ripresa: quando la coda residua termina, ripristina la modalità originaria **se autorizzata** e se lo stato è ancora coerente. Dalla 4.4.8, un addestramento interrotto e isolato non cambia la modalità originale: analisi e spostamento reale tornano attivi se erano attivi, simulazione se era simulazione. Un MOVE realmente incerto mantiene la richiesta di ripresa e blocca la riattivazione fino alla riconciliazione. Un ripristino senza UID di destinazione e senza protezione accertata non viene ripetuto; richiede verifica. La pausa volontaria e il cambio di configurazione prevalgono. Il registro perso in una versione precedente non può essere ricostruito: riattivare una volta dalla dashboard dopo la verifica della coda. Non azzerare SQLite né il cursore.

## Genietto AI Core

[Supervisione obbligatoria e verifica firewall](docs/genietto-supervisione.md) · [Architettura comune](docs/genietto-common-core.md) · [Broker IPTM/MailGuard](docs/genietto-mailguard-core.md) · [Sorgente canonico](genietto/core.py)

La stessa libreria nativa è incorporata nei due runtime. È codice deterministico senza dipendenze AI obbligatorie e senza ulteriore demone. Le strategie comuni gestiscono evidenze, statistiche incrementali, anomalie e classificazione; le decisioni e i dati rimangono nei rispettivi domini. La memoria di rete e l'addestramento per casella non vengono uniti.

### Analisi intelligente IPTM

Aprire **Sistema → Analisi intelligente**, scegliere ambiti e durata, avviare osservazione. Se desiderato, autorizzare la ripresa dopo riavvio. Leggere risultati, copertura, evidenze e proposte; memorizzare le sessioni concluse e valutare l'utilità delle proposte. Il motore rileva correlazioni e può formulare previsioni limitate; non prova causalità, non cambia autonomamente regole firewall e non identifica tutti gli attacchi. Nessun modello esterno è necessario.

La seconda opinione è opzionale: il pannello permette di gestire il runtime locale compatibile e modelli GGUF. Rispettare disponibilità di RAM e compatibilità della CPU. Il broker può rinviare la richiesta se il gateway è occupato. Non scaricare o avviare modelli senza consenso; non confondere un LLM con l'apprendimento nativo.

### Protezione AI MailGuard

Aprire **Analisi intelligente → Abilita protezione AI**. Per autorizzare spostamenti aggiuntivi, usare il consenso separato **Abilita spostamento autonomo AI**. Addestrare con esempi confermati spam/non spam. Il classificatore usa firme distinte isolate per casella (massimo 1000 esempi, 90 giorni; almeno 10 distinti per classe, tre firme spam simili, nessun ham vicino e riscontro Rspamd). Può intervenire entro due punti sotto soglia, rispettando politiche, falsi positivi, veti e limite persistente di 25 tentativi AI aggiuntivi al giorno UTC per casella. Rspamd ordinario non è soggetto a tale limite. Non si auto-addestra sulle proprie previsioni. In simulazione non sposta messaggi; le caselle istituzionali e i casi non compatibili restano protetti. Il broker generativo riceve solo indicatori aggregati, non corpo email, credenziali o firme di addestramento.



### Centro apprendimento nativo (dalla 4.4.7)

Aprire **Analisi intelligente** oppure **Spam e addestramento**. Confermare esempi di entrambe le classi, controllare la copertura (minimo 10 firme distinte per classe) e gli eventuali conflitti; seguire le proposte per casella. Le rilevazioni giornaliere aggregate, raccolte quando la protezione AI è attiva, consentono il confronto con i giorni precedenti e scadono dopo 30 giorni. Non sono misure di precisione. Nessuna modifica automatica di soglia, consenso o modalità.

La seconda opinione è facoltativa. Per Ollama (11434) o server compatibile (8000) già attivo sullo stesso host, premere **Rileva modelli**, selezionare un modello dal menu e autorizzare l'invio dei soli indicatori aggregati. Non vengono scaricati modelli e il server deve essere fidato e configurato per l'inferenza locale. Se non ci sono modelli disponibili, usare il motore nativo; IPTM viene collegato mediante il broker esistente. Genietto non richiede Ollama.



### Genietto 1.1.0 (MailGuard 4.4.11)

Evidenze distinte per firma e digest, rifiuto delle etichette discordanti e dei campioni fuori validità, veto ham preservato. Nessun cambiamento alle autorizzazioni antispam. [Note della versione](https://github.com/Graycius/IPTM/blob/602eb4e/mailguard/4.4.11/README.md).

### Priorità operazioni manuali (4.4.10)

La scansione automatica cede il turno alla coda manuale idonea della stessa casella tra messaggi, senza interrompere MOVE o transazioni già avviate. Le altre caselle proseguono; cursori, pausa, veti AI e gestione degli esiti incerti rimangono invariati. [Note della versione](https://github.com/Graycius/IPTM/blob/602eb4e/mailguard/4.4.10/README.md).

### Liste da trattare e pulizia esiti (4.4.9)

Le viste operative di Quarantena, sospetti e Spam del provider nascondono i messaggi con azioni confermate e classificazioni già registrate. **Archivio già trattati** e **Mostra anche già trattati** permettono di consultarli e usare le azioni compatibili. Il totale e la paginazione IMAP rimangono quelli della cartella remota; il filtro viene applicato alla pagina corrente. Non si presume che un'azione storica senza evidenza sia stata eseguita. Gli esiti realmente incerti restano in Diagnostica.

In **Operazioni → Esiti delle operazioni**, scegliere uno stato (Completato, Annullato, Da verificare) e **Ripulisci stato** per archiviare cumulativamente gli esiti, anche per prefisso lotto se filtrato. In alternativa selezionare fino a 50 righe per volta per archiviare, annullare le sole attese o recuperare i rifiuti preventivi verificabili; il recupero richiede coda in pausa. L'archivio consente di riportare le righe nel registro. L'archiviazione non cambia gli stati, non rimuove le evidenze IMAP, non cancella messaggi e non azzera l'apprendimento. Le normali politiche di retention restano attive.

## Componenti opzionali

### Suricata 8.0.8 Atom3

Il pacchetto è destinato a Debian 13 amd64; non è un binario universale né una prova di stabilità sul N450. Scaricare lo [ZIP setup](https://github.com/Graycius/IPTM/releases/download/suricata-8.0.8-atom3-setup/Suricata_8.0.8_Atom3_DietPi_SETUP_COMPLETO.zip) e il file SHA-256 dalla [release](https://github.com/Graycius/IPTM/releases/tag/suricata-8.0.8-atom3-setup), verificare l'impronta ed estrarre in una directory privata.

~~~bash
bash INSTALLA.sh --verify-only
sudo bash INSTALLA.sh --apply
~~~

Per una nuova installazione il servizio rimane fermo fino alla configurazione dell'interfaccia. Per migrazioni e Atom2 seguire i vincoli del [README Suricata](suricata-atom/README.md). Verificare YAML, regole e interfaccia prima di avviare; IPS inline richiede console e percorso di rollback.

### Relay IoT Discovery 1.0.2

Preparare prima le autorizzazioni WireGuard e verificare che la LAN privata sia direttamente connessa. Il relay è un proxy IPv4 di mDNS, SSDP, WS-Discovery e broadcast UDP espliciti; non inoltra annunci spontanei, IPv6/Matter o traffico L2. Massimo 8 peer e 4 porte broadcast aggiuntive. Esempio da adattare:

~~~bash
curl -fL --retry 3 'https://github.com/Graycius/IPTM/releases/download/v7.0.0/IPTM_IOT_DISCOVERY_1.0.2.run' -o IPTM_IOT_DISCOVERY_1.0.2.run
printf '%s  %s\n' 'd63032812be6b608c5f67d0811757fceec81e1257cb85ff07e6f71914c0ba63f' 'IPTM_IOT_DISCOVERY_1.0.2.run' | sha256sum -c -
bash IPTM_IOT_DISCOVERY_1.0.2.run --verify-only
sudo bash IPTM_IOT_DISCOVERY_1.0.2.run --check --wg wg0 --lan bond0 --network 192.168.1.0/24 --peer 10.8.0.2
sudo bash IPTM_IOT_DISCOVERY_1.0.2.run --wg wg0 --lan bond0 --network 192.168.1.0/24 --peer 10.8.0.2
~~~

Eseguire l'installazione solo dopo esito positivo di tutti i controlli; usare le proprie interfacce, LAN e IP peer /32. Per aggiornare un relay 1.0.0/1.0.1, salvare la configurazione e seguire il percorso di rimozione verificato (non sovrascrivere). Per modifiche/rimozione e limiti consultare [audit relay](discovery/AUDIT.txt) e [guida storica](https://github.com/Graycius/IPTM/blob/a3087f0a9b31cd1e1873d0540b422e497e2d0c43/README.md#relay-iot-discovery-102--installazione-e-configurazione).

## Aggiornamenti e ripristino

### Aggiornare IPTM alla 7.1.6

1. Salvare una copia della configurazione e predisporre la console di emergenza.
2. Concludere trial, operazioni Advisor e transazioni pendenti.
3. Scaricare lo [ZIP nativo 7.1.6](build_output/iptm/7.1.6/IPTM_7.1.6_UPDATE_ATOM_N450.zip) o lo [ZIP setup completo 7.1.6](build_output/iptm/7.1.6/IPTM_7.1.6_SETUP_COMPLETO_ATOM_N450.zip).
4. Aprire **Sistema → Aggiornamenti**, selezionare lo ZIP nativo e confermare. Se la vecchia interfaccia mostra un campo facoltativo per l’impronta, lasciarlo vuoto.
5. Verificare versione, accesso SSH, LAN, DNS, VPN, IoT, QoS e integrazioni. Usare **Versioni e backup** se è necessario il rollback, senza forzare transazioni pendenti.

Su DietPi con pannello in `/var/www/iptables-manager.php` e versioni 7.1.2, 7.1.3, 7.1.4 o 7.1.5 puoi usare lo [script da console](tools/aggiorna_iptm_715.py) come root dopo il backup. Prima concludi le prove firewall, i trasferimenti di modelli e le elaborazioni IA. Lo script scarica lo ZIP e mette in pausa il solo osservatore Advisor se attivo e dotato di un punto di ripresa. Dopo il tentativo di installazione prova a riprendere la stessa sessione dal tempo salvato, anche in caso di errore, purché non resti una transazione pendente. Se la ripresa non è confermata, controlla **Advisor → Riprendi analisi interrotta**. Dopo l’aggiornamento lo script verifica i driver e ripete il salvataggio IPSet. Può ricaricare il servizio PHP o Lighttpd se la pagina locale mostra ancora una vecchia versione. Non conferma nuove regole. Con IPTM già aggiornato ripete i controlli e il salvataggio.

Gli aggiornatori 7.1.0, 7.1.2, 7.1.3, 7.1.4 e 7.1.5 leggono direttamente il pacchetto 7.1.6. Per basi più vecchie consultare le [release storiche](https://github.com/Graycius/IPTM/releases).

### Backup e sicurezza operativa

Conservare copie di configurazione e dati su supporto separato e protetto, controllare che siano ripristinabili. MailGuard mantiene le ultime tre copie valide per il rollback applicativo; ciò non sostituisce backup del database e delle credenziali. Non copiare database SQLite in uso con metodi che ignorano il WAL. Non modificare permessi privilegiati, timer, file manifest o journal per aggirare un errore. Un'installazione reale deve essere collaudata dopo ogni aggiornamento. Seguire la [procedura di backup esterno e recupero](docs/RECOVERY.md).

## Sorgenti, build e controlli

| Percorso | Contenuto |
| --- | --- |
| `loader/`, `modules/`, `actions/`, `assets/` | UI e controller IPTM (PHP, CSS, JS) |
| `runtime/`, `extensions/` | Helper e moduli operativi Python/Bash, runtime locale opzionale |
| `native-manifest.json` | Inventario con hash dei 129 componenti nativi |
| `installer/`, `security/` | Builder, setup, strumenti di verifica e test |
| `genietto/` | Core di apprendimento, pianificatore e adattatori canonici |
| `mailguard/4.4.17/src/mailguard_modules316/` | Runtime MailGuard corrente, modulare |
| `mailguard/4.4.17/` | Sorgenti, builder e installer della versione corrente. Gli ZIP sono in `build_output/mailguard/4.4.17/`. |
| `mailguard/sources/` | Sorgenti unici consolidati di tutte le versioni MailGuard (3.1.7 → 4.4.17) con `INDEX.json` per ricostruzione |
| `tools/build_mailguard_4417_qa.py` | Generazione del setup autonomo e dello ZIP di aggiornamento MailGuard 4.4.17 |
| `tools/build_iptm_712_qa.py` | Generazione del ZIP setup e update nativo IPTM 7.1.6 |
| `build_output/` | ZIP di installazione e aggiornamento per le ultime 3 versioni di IPTM (7.1.6, 7.1.5, 7.1.4) e MailGuard (4.4.17, 4.4.16, 4.4.15) con SHA256SUMS |
| `tests/` | Regressioni recuperate dalla PR #3, incluso kernel in namespace |
| `discovery/`, `suricata-atom/` | Add-on e test dedicati: IoT Discovery 1.0.1/1.0.2, Suricata Atom3 con rollback Atom2 |
| `releases/` | Directory per asset di release locali; gli archivi supportati sono in `build_output/` |
| `docs/`, `.github/workflows/` | Guide, audit e pipeline |

La struttura mantiene solo le ultime tre versioni per prodotto: IPTM 7.1.4–7.1.6, MailGuard 4.4.15–4.4.17, Genietto corrente, IoT Discovery 1.0.1/1.0.2 e Suricata Atom3/Atom2. Gli ZIP sono in `build_output/`; le versioni precedenti restano ricostruibili da `mailguard/sources/INDEX.json` e recuperabili dalla cronologia Git. Non rimuovere file coperti da manifest o usati da test senza creare e collaudare una nuova release. [Revisione e pulizia](docs/audit/repository-hygiene-2026-12-16.md) · [Snapshot precedente](https://github.com/Graycius/IPTM/tree/7ff17b4b8757f7af789e3a2db948e99ca87c8e01).

Esempi su una macchina di sviluppo, **non sul gateway operativo**:

~~~bash
python3 -B tools/check_repository.py
python3 -B security/test_genietto_common.py
python3 -B security/test_genietto_assurance.py
python3 -B security/test_genietto_broker.py
python3 -B security/test_native_genietto.py
python3 -B tools/build_iptm_712_qa.py --out /tmp/iptm-build
python3 -B tools/build_mailguard_4417_qa.py --out /tmp/mailguard-build
python3 -B tools/check_repository.py --mailguard-4417-dir /tmp/mailguard-build
~~~

Il builder del setup IPTM esegue anche test isolati con privilegi: usare un runner effimero, non una macchina di produzione. I builder storici sono vincolati alle versioni corrispondenti. I generatori degli aggiornatori autonomi QA MailGuard 4.4.13, 4.4.14, 4.4.15 e 4.4.16 condividono ora `tools/build_mailguard_direct.py` e il test `tools/ci/mailguard-direct-test.sh`. I comandi precedenti restano utilizzabili da un checkout del repository; gli script QA generati non fanno parte delle release pubbliche.

### Note MailGuard 4.4.17

I sorgenti in `mailguard/4.4.17/` aggiungono sotto i risultati dell'Advisor le azioni pronte già previste dall'amministrazione (pausa o ripresa della coda manuale, verifica di recupero, controllo rapido del database), ciascuna da avviare solo dal pulsante e con conferma ove richiesta; durante la manutenzione non vengono offerte. Restano le correzioni al coordinamento degli aggiornamenti della linea 4.4.16: lo stato web non blocca un job già registrato, i lock hanno attesa limitata, una richiesta mai avviata scade solo dopo conferma systemd e il timer preesistente viene riattivato con tentativi limitati. Nessun aggiornamento interrotto viene ripetuto automaticamente. La pubblicazione stabile è affidata al workflow Release.

### Sviluppo e pubblicazione su GitHub

Nella scheda [Actions](https://github.com/Graycius/IPTM/actions) sono disponibili cinque workflow. Per prepararli manualmente seleziona il nome e poi **Run workflow**.

| Workflow | Funzione |
|---|---|
| [Integrity](.github/workflows/repository-integrity.yml) | Verifica manifest, sintassi e controlli di sicurezza di base su ogni PR verso `main` e su ogni modifica di `main` esclusa la sola richiesta di release (verificata da Release). |
| [Security](.github/workflows/current-security-audit.yml) | Esegue CodeQL per Python e confronta i risultati con le segnalazioni già esaminate. |
| [Tests](.github/workflows/tests.yml) | Esegue le regressioni IPTM, Genietto e MailGuard sui cambiamenti al codice e richiama Build. In avvio manuale seleziona `legacy` per aggiungere i laboratori storici MailGuard 4.4.11 e 4.4.13. |
| [Build](.github/workflows/build.yml) | Con `products` prepara i due pacchetti IPTM e i cinque file MailGuard. Con `suricata-setup` o `suricata-deb` esegue solo la preparazione manuale selezionata. |
| [Release](.github/workflows/release.yml) | Da `main`, scegli `iptm` o `mailguard`. Lascia `publish` disattivato per vedere tag e file senza pubblicare. |

Per una nuova versione aggiorna i sorgenti, il manifest, i builder, i test di compatibilità e i riferimenti in `tools/ci/`. Aggiorna i link di download e le note di versione. Il workflow ricava il tag dai pacchetti verificati. Non occorre creare uno YAML per ogni versione. Dopo aver integrato il codice e verificato la CI, usa un commit separato che modifica solo `.github/release-request.json`: questo evita avvii duplicati dei workflow autonomi, mentre Release esegue integralmente Integrity, Security, Tests e Build sul commit finale. Le modifiche miste non saltano i controlli autonomi.

Per pubblicare, avvia **Release** con `publish` attivo oppure, dopo esplicita autorizzazione, integra in `main` una modifica al file `.github/release-request.json` con il solo prodotto e la versione da pubblicare. Il trigger automatico parte soltanto se la richiesta cambia nel commit finale, valida il tag richiesto contro quello ricavato dai pacchetti e non viene attivato dai normali aggiornamenti del codice. Ogni esecuzione ripete i controlli, usa gli archivi di quella stessa esecuzione e pubblica un solo prodotto. Il lavoro con permesso di scrittura rifiuta tag già esistenti e commit superati su `main`, poi riscarica e confronta gli allegati. Per IPTM il tag è `vX.Y.Z`, per MailGuard è `mailguard-vX.Y.Z`. Gli ZIP Suricata rimangono artefatti manuali. [Configurazione precedente alla pulizia](https://github.com/Graycius/IPTM/tree/c2aa1cbc804c79f6bb191b0514cff5ae0b288fae/.github/workflows).

## Verifiche e limiti

- [Correzione delle segnalazioni CodeQL #8–#11 e #17–#28](docs/audit/codeql-remediation-2026-12-16.md): fixture senza token su disco, contesti TLS espliciti e protezione header HTTP nei sorgenti storici. Le release operative non sono state modificate.

- [Audit sistemico](docs/audit/system-assurance-2026-12-16.md), [stato consegna](docs/releases/delivery-status-2026-12-16.md), [changelog](CHANGELOG.md).
- Evidenze storiche delle release 7.1.4 e 4.4.15 (non riferite a 7.1.5/4.4.16): [IPTM 7.1.4](https://github.com/Graycius/IPTM/actions/runs/50388480914) · [MailGuard 4.4.15](https://github.com/Graycius/IPTM/actions/runs/50462703538) · [Modifiche 7.1.4/4.4.15](https://github.com/Graycius/IPTM/pull/80)
- [CI IPTM 7.0.34](https://github.com/Graycius/IPTM/actions/runs/49789866453): integrità, parser 7.0.29, setup e regressioni.
- [CI MailGuard 4.4.11](https://github.com/Graycius/IPTM/actions/runs/49789197910): runtime, IMAP/TLS locale e simulato, installer, recupero, browser e accessibilità.
- [Setup MailGuard 4.4.11 su Debian 13](https://github.com/Graycius/IPTM/actions/runs/49790728199): installazione effettiva, login, pagine operative, Rspamd/Redis, backup e riavvio.
- [Regressioni IPTM RC37 recuperate](https://github.com/Graycius/IPTM/actions/runs/49765197269): 56 casi Python, 2 suite PHP e 4 laboratori kernel; nessun runtime storico reintrodotto.
- [Schermate correnti](https://github.com/Graycius/IPTM/actions/runs/49789866453): cattura reale Chromium con dati sintetici.
- [Report accessibilità MailGuard](https://github.com/Graycius/IPTM/blob/602eb4e/mailguard/4.4.11/ACCESSIBILITY_4411.json): controlli axe-core sulle schermate campionate, non certificazione WCAG.

Non è stata effettuata un penetration test indipendente, una prova di carico prolungata sul gateway fisico o un collaudo con tutti i provider. Gli alert CodeQL devono essere verificati separatamente. Le immagini CI non sono evidenza di un'installazione di produzione. Nessuna garanzia di prestazioni o compatibilità universale.

Per problemi allegare versione, descrizione riproducibile, log redatti e stato di eventuali transazioni. Non pubblicare password, token, indirizzi privati sensibili, messaggi o configurazioni complete non redatte.

[Release](https://github.com/Graycius/IPTM/releases) · [Issues](https://github.com/Graycius/IPTM/issues) · [Documentazione precedente](https://github.com/Graycius/IPTM/blob/a3087f0a9b31cd1e1873d0540b422e497e2d0c43/README.md)

### Verifica di sicurezza corrente

[Revisione integrale dei 37 risultati CodeQL](docs/audit/codeql-7034-4411-full-review.md) · [Audit CodeQL e permessi](docs/audit/current-codeql-7034-4411.md) · [Test di supervisione e confini operativi](security/test_supervised_boundary.py). Nessuna modifica firewall autonoma; i pacchetti già pubblicati restano immutati.
