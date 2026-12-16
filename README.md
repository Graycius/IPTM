# IPTM — Firewall & QoS Manager

Console web per gateway DietPi/Debian: firewall IPv4/IPv6, WireGuard, reti LAN/VLAN, DNS e QoS CAKE/IFB.

## Versioni e download

**Versioni correnti pubblicate:** IPTM 7.0.32 (aggiornamento diretto dalla 7.0.29), MailGuard 4.4.6 e Genietto AI Core 1.0.1. [Audit](docs/audit/system-assurance-2026-12-16.md) · [Verifiche IPTM](https://github.com/Graycius/IPTM/actions/runs/49743750861) · [Verifiche MailGuard](https://github.com/Graycius/IPTM/actions/runs/49750498479) · [Pubblicazione MailGuard](https://github.com/Graycius/IPTM/actions/runs/49750878483). Prerelease pubblicate; nessun collaudo fisico dichiarato.

[Stato di consegna e attività residue](docs/releases/delivery-status-2026-12-16.md).

**Genietto AI Core 1.0.0** — candidati verificati IPTM 7.0.31 e MailGuard 4.4.4. [Architettura comune](docs/genietto-common-core.md) · [Collaudo congiunto](https://github.com/Graycius/IPTM/actions/runs/49740987284). [Pubblicazione completata](https://github.com/Graycius/IPTM/actions/runs/49741335538). Prerelease pubblicate; nessun deployment automatico o collaudo sul gateway fisico.

| Componente | Versione | Stato |
|---|---|---|
| IPTM | **7.0.32** | [Release](https://github.com/Graycius/IPTM/releases/tag/v7.0.32) · [ZIP diretto da 7.0.29](https://github.com/Graycius/IPTM/releases/download/v7.0.32/IPTM_7.0.32_UPDATE_DA_7.0.29_ATOM_N450.zip) |
| IPTM | 7.0.31 | [Prerelease](https://github.com/Graycius/IPTM/releases/tag/v7.0.31) · [Aggiornamento](https://github.com/Graycius/IPTM/releases/download/v7.0.31/IPTM_7.0.31_UPDATE_ATOM_N450.zip) · [Setup](https://github.com/Graycius/IPTM/releases/download/v7.0.31/IPTM_7.0.31_SETUP_COMPLETO_ATOM_N450.zip) |
| IPTM | 7.0.29 | [Prerelease pubblicata](https://github.com/Graycius/IPTM/releases/tag/v7.0.29) · [PR #46 integrata](https://github.com/Graycius/IPTM/pull/46) |
| IPTM | 7.0.28 | [Prerelease pubblicata](https://github.com/Graycius/IPTM/releases/tag/v7.0.28) · [PR #43 integrata](https://github.com/Graycius/IPTM/pull/43) |
| IPTM | 7.0.27 | [Prerelease precedente](https://github.com/Graycius/IPTM/releases/tag/v7.0.27) |
| IPTM | 7.0.0 | [Release pubblicata e setup storico](https://github.com/Graycius/IPTM/releases/tag/v7.0.0) |
| MailGuard | **4.4.6** | [Release](https://github.com/Graycius/IPTM/releases/tag/mailguard-v4.4.6) · [Aggiornamento](https://github.com/Graycius/IPTM/releases/download/mailguard-v4.4.6/MailGuard_Rspamd_4.4.6_AGGIORNAMENTO_COMPLETO.zip) |
| MailGuard | 4.4.5 | [Release](https://github.com/Graycius/IPTM/releases/tag/mailguard-v4.4.5) · [Aggiornamento](https://github.com/Graycius/IPTM/releases/download/mailguard-v4.4.5/MailGuard_Rspamd_4.4.5_AGGIORNAMENTO_COMPLETO.zip) |
| MailGuard | 4.4.4 | [Prerelease](https://github.com/Graycius/IPTM/releases/tag/mailguard-v4.4.4) · [Aggiornamento completo](https://github.com/Graycius/IPTM/releases/download/mailguard-v4.4.4/MailGuard_Rspamd_4.4.4_AGGIORNAMENTO_COMPLETO.zip) |
| MailGuard | 4.4.3 | [Prerelease pubblicata](https://github.com/Graycius/IPTM/releases/tag/mailguard-v4.4.3) · [Guida e aggiornamento SSH](mailguard/README.md) |
| Suricata | 8.0.8 Atom3 | [Setup dedicato](https://github.com/Graycius/IPTM/releases/tag/suricata-8.0.8-atom3-setup) |
| IoT Discovery | 1.0.2 | [Add-on opzionale](https://github.com/Graycius/IPTM/releases/tag/v7.0.0) |

### IPTM 7.0.29 — ripresa opzionale dell'analisi

In **Sistema → Analisi intelligente** selezionare la casella di ripresa automatica dopo il riavvio (disattivata per default). Il worker riprende da checkpoint compatibile, preserva i campioni e la durata residua; nessuna richiesta IA esterna viene avviata automaticamente. La ripresa manuale è disponibile per sessioni interrotte della nuova versione.

| Pacchetto | Base | Download |
|---|---|---|
| Aggiornamento nativo | 7.0.28 verificata | [ZIP](https://github.com/Graycius/IPTM/releases/download/v7.0.29/IPTM_7.0.29_UPDATE_ATOM_N450.zip) |
| Setup completo | Host pulito DietPi/Debian amd64 | [ZIP](https://github.com/Graycius/IPTM/releases/download/v7.0.29/IPTM_7.0.29_SETUP_COMPLETO_ATOM_N450.zip) |

[Guida e limiti](docs/releases/7.0.29.md) · [CI di pubblicazione](https://github.com/Graycius/IPTM/actions/runs/49661158891). 6 test mirati, 34 test setup/recovery e 129 componenti verificati; reboot reale del gateway ancora da collaudare. SHA-256 esterno facoltativo, verifica interna obbligatoria. Per basi più vecchie seguire prima il percorso 7.0.28.

### IPTM 7.0.28 — aggiornamenti

Gli archivi seguenti sono disponibili nella prerelease ufficiale v7.0.28. I sorgenti nativi sono integrati in `main`; la verifica finale di pubblicazione è riuscita. [GitHub Actions](https://github.com/Graycius/IPTM/actions/runs/49658598307).

| Pacchetto | Base di partenza | Download |
|---|---|---|
| **Setup completo IPTM** | Host pulito DietPi/Debian amd64 | [ZIP](https://github.com/Graycius/IPTM/releases/download/v7.0.28/IPTM_7.0.28_SETUP_COMPLETO_ATOM_N450.zip) |
| Aggiornamento nativo | 7.0.17–7.0.27 | [ZIP](https://github.com/Graycius/IPTM/releases/download/v7.0.28/IPTM_7.0.28_UPDATE_ATOM_N450.zip) |
| Aggiornamento cumulativo | 7.0.8 | [ZIP](https://github.com/Graycius/IPTM/releases/download/v7.0.28/IPTM_7.0.28_CUMULATIVO_DA_7.0.8_ATOM_N450.zip) |
| Ponte 7.0.17 | 7.0.8 | [ZIP](https://github.com/Graycius/IPTM/releases/download/v7.0.28/IPTM_7.0.17_BRIDGE_DA_7.0.8.zip) |
| Impronte SHA-256 | Verifica esterna facoltativa | [Checksum](https://github.com/Graycius/IPTM/releases/download/v7.0.28/IPTM_7.0.28_SHA256SUMS.txt) |

[Documentazione 7.0.28](https://github.com/Graycius/IPTM/blob/64de73f969c0af8a8cbf2afe3c36f8dc034838cb/docs/releases/7.0.28.md) · [Importazione CI](https://github.com/Graycius/IPTM/actions/runs/49658321723) · [Validazione CI](https://github.com/Graycius/IPTM/actions/runs/49658475246).

Da 7.0.17–7.0.27: backup e console di emergenza, quindi caricare lo ZIP nativo nella pagina aggiornamenti IPTM. Da 7.0.8: estrarre il cumulativo e installare prima il ponte 7.0.17, poi il nativo 7.0.28. Non usare il setup per host pulito come aggiornamento. L'updater precedente può ancora richiedere l'impronta al primo passaggio.

### Prima installazione 7.0.28 (host pulito)

Il nuovo setup viene costruito dal manifest dei 129 componenti, senza modificare il runtime nativo. Verifica automatica dell'archivio e 34 test isolati di setup e recovery superati; [PR #44](https://github.com/Graycius/IPTM/pull/44) · [CI di pubblicazione](https://github.com/Graycius/IPTM/actions/runs/49659714966).

~~~bash
unzip IPTM_7.0.28_SETUP_COMPLETO_ATOM_N450.zip -d iptm-setup
cd iptm-setup
bash install.sh --verify-only
sudo bash install.sh
~~~

Eseguire l'installazione soltanto dopo esito positivo della verifica. Per accesso LAN senza tunnel, usare `sudo bash install.sh --bind IP_PRIVATO --allow RETE_CIDR` sostituendo i valori con indirizzo locale e rete di amministrazione autorizzata. Non esporre HTTP a Internet. SHA-256 esterno facoltativo ([file checksum](https://github.com/Graycius/IPTM/releases/download/v7.0.28/IPTM_7.0.28_SETUP_COMPLETO_ATOM_N450.zip.sha256)); verifica interna automatica obbligatoria. Il motore IA locale incluso richiede glibc >= 2.38; il motore nativo non ne dipende. Add-on e policy non si attivano automaticamente. Il collaudo fisico resta necessario.

### Novità della 7.0.28

- Analisi intelligente: risultati e guida operativa in primo piano, copertura per ambito, distinzione tra nessuna anomalia osservata e dati insufficienti; aggiornamento automatico prudente. Proposte ordinate per confidenza, dettagli avanzati separati. Seconda opinione IA facoltativa.

- SHA-256 manuale facoltativo negli aggiornamenti web e da console, nei download/upload AI e nei percorsi Zapret interessati. Se fornito viene verificato; i controlli automatici di integrità restano attivi. HTTP senza checksum esterno non autentica il distributore e richiede conferma di provenienza.
- Advisor con motore nativo, runtime locale llama.cpp per Atom N450, gestione modelli GGUF e binari alternativi; nessuna attivazione automatica delle integrazioni. Il binario è stato verificato in ambiente virtuale e sandbox; il collaudo fisico resta necessario. Il runtime incluso richiede GLIBC 2.38 o successiva (non disponibile su Debian 12 standard).
- Aggiornamenti transazionali, recovery e gestione delle copie precedenti; nessuna modifica automatica alle policy firewall, WireGuard, DNS, QoS o blacklist.
- Importazione e verifica CI completate: 129 componenti, 125 controlli sintattici e controllo dei parser nativi. Collaudi completi di sicurezza, accessibilità, blackout e stabilità sul gateway ancora aperti.

### MailGuard 4.4.3 — Audit affidabilità e sicurezza AI

Prerelease pubblicata, aggiornamento cumulativo autonomo delle installazioni ufficiali dalla 4.0.1 alla 4.4.2. Non è un setup per host pulito. Limiti di risorse fissi, paginazione 100–1000, rollback applicativo e conservazione delle ultime tre copie valide.

| Pacchetto | Download |
|---|---|
| Installer di aggiornamento completo | [ZIP](https://github.com/Graycius/IPTM/releases/download/mailguard-v4.4.3/MailGuard_Rspamd_4.4.3_AGGIORNAMENTO_COMPLETO.zip) |
| Runtime SSH | [ZIP](https://github.com/Graycius/IPTM/releases/download/mailguard-v4.4.3/MailGuard_Rspamd_4.4.3_UPDATE_SSH.zip) |
| Sorgenti | [ZIP](https://github.com/Graycius/IPTM/releases/download/mailguard-v4.4.3/MailGuard_Rspamd_4.4.3_SOURCE.zip) |
| Impronte SHA-256 | [Checksum](https://github.com/Graycius/IPTM/releases/download/mailguard-v4.4.3/RELEASE_SHA256SUMS.txt) |

Protezione nativa adattiva e classificatore supervisionato locale, addestrato dai feedback confermati, con spostamento autonomo facoltativo e riscontri Rspamd. Seconda opinione locale tramite IPTM senza SSH. Recupero automatico degli apprendimenti non confermati e dei lotti interrotti recuperabili, senza ripetere operazioni incerte né riattivare il filtro. Accodamento delle operazioni spam anche durante spostamenti precedenti, verifica degli esiti incerti prima dell'esecuzione, MOVE multiplo Gmail fino a 20 UID per cestino e ripristino semplice su caselle già sospese; addestramento a turni e liste mittente/dominio differibili. Nessun SHA da inserire manualmente nel flusso ufficiale; verifica automatica tramite repository e HTTPS. MailGuard non viene aggiornato dal pacchetto nativo IPTM.

[Guida corrente e Bash automatico](mailguard/README.md) · [Release](https://github.com/Graycius/IPTM/releases/tag/mailguard-v4.4.3) · [PR #57](https://github.com/Graycius/IPTM/pull/57) · [Test](https://github.com/Graycius/IPTM/actions/runs/49737835177) · [Pubblicazione](https://github.com/Graycius/IPTM/actions/runs/49737991672). Test automatici superati; collaudo operativo con provider reali ancora necessario.

### Archivio 7.0.0 e installazione iniziale

| Pacchetto storico | Download |
|---|---|
| Installer completo IPTM per host pulito | [ZIP](https://github.com/Graycius/IPTM/releases/download/v7.0.0/IPTM_7.0.0_SETUP_COMPLETO.zip) |
| Aggiornamento da RC50.12 | [ZIP](https://github.com/Graycius/IPTM/releases/download/v7.0.0/IPTM_7.0.0_UPDATE_DA_RC50.12.zip) |
| Sorgenti e add-on | [ZIP](https://github.com/Graycius/IPTM/releases/download/v7.0.0/IPTM_7.0.0_SORGENTI.zip) |
| Relay IoT Discovery 1.0.2 | [RUN](https://github.com/Graycius/IPTM/releases/download/v7.0.0/IPTM_IOT_DISCOVERY_1.0.2.run) · [ZIP](https://github.com/Graycius/IPTM/releases/download/v7.0.0/IPTM_IOT_DISCOVERY_1.0.2.zip) |
| Suricata 8.0.8 Atom3 — setup DietPi | [ZIP](https://github.com/Graycius/IPTM/releases/download/suricata-8.0.8-atom3-setup/Suricata_8.0.8_Atom3_DietPi_SETUP_COMPLETO.zip) |
| Impronte SHA-256 storiche | [Checksum](https://github.com/Graycius/IPTM/releases/download/v7.0.0/IPTM_7.0.0_SHA256SUMS.txt) |

Il setup storico contiene componenti MailGuard superati: per installazioni MailGuard esistenti usare gli aggiornamenti separati previsti dalla relativa guida. Il nuovo setup completo 7.0.28 è disponibile nella prerelease corrente; non è un aggiornamento e non include installazioni automatiche degli add-on. Non è stato dichiarato un percorso diretto da 7.0.0 a 7.0.28. [Criteri di rilascio 7.0.0](docs/releases/7.0.0.md) · [Rapporto sicurezza](security/CODEQL-REMEDIATION.md).

![Architettura](docs/images/architecture.svg)

## Sicurezza e integrazioni — note storiche 7.0.0

- Integrità di rete e servizi: rilevazione delle unità MailGuard, Rspamd, Redis dedicato e Discovery; RAM, swap e PSI CPU/memoria/I/O. Nessuna modifica ai servizi.
- Il profilo adattivo di MailGuard 4.0.0 appartiene allo storico: la 4.4.3 usa limiti di risorse fissi.

- TLS 1.2 minimo esplicito nei download HTTPS dei feed, senza indebolire la verifica dei certificati.
- Risposta pubblica credenziali Pi-hole con campi consentiti e messaggi d'errore fissi; audit sudoers con solo metadati.
- Relay: verifica del vincolo kernel alla specifica interfaccia prima del bind multicast; lock installer protetto anche contro hardlink.
- Nessuna modifica alle regole firewall attive, alla politica discovery, ai peer WireGuard, QoS o MailGuard. Il relay è facoltativo e non parte con l'aggiornamento.
- [Valutazione CodeQL](docs/security/RC50.11.md). Gli alert non vengono chiusi automaticamente.

## Funzioni

| Area | Funzionalità |
|---|---|
| Firewall | Regole IPv4/IPv6, alias, IPSet, analisi precedenza, snapshot e prova con rollback |
| Rete | LAN, VLAN, DHCP, topologia, inventario, diagnostica |
| WireGuard | Wizard per peer, accesso esclusivo IPv4 Internet/LAN/router, porte per applicazione, discovery opt-in |
| QoS | CAKE bidirezionale, IFB, DSCP, profili e calibrazione |
| DNS | Pi-hole, Unbound, controlli DNS e diagnostica |
| Sicurezza | CrowdSec, Suricata, feed, anti-spoofing, diagnostica |
| Manutenzione | Backup, retention, osservatori, IPFIX e aggiornamenti nativi |
| Advisor (7.0.27) | Analisi assistita, motore nativo, AI locale e connettori configurabili |

![Prova firewall](docs/images/firewall-workflow.svg)

![QoS](docs/images/qos.svg)

## Installazione su sistema pulito — setup storico 7.0.0

DietPi/Debian 12 o 13 x86_64, systemd, Python 3.11+, Apache/mod_php, PHP 8.1+, accesso root, repository APT e console/SSH. Host dedicato; non sovrascrive una precedente installazione. Le dipendenze non sono incluse offline.

Scaricare setup e file checksum nella stessa cartella; verificare prima di estrarre:

~~~bash
grep '  IPTM_7.0.0_SETUP_COMPLETO.zip$' IPTM_7.0.0_SHA256SUMS.txt | sha256sum -c - &&
unzip IPTM_7.0.0_SETUP_COMPLETO.zip -d iptm-setup &&
cd iptm-setup &&
bash install.sh --verify-only &&
sudo bash install.sh
~~~

Il setup usa per default HTTP su 127.0.0.1:8080. Da un client usare un tunnel SSH:
~~~bash
ssh -L 8080:127.0.0.1:8080 UTENTE@IP_DIETPI
~~~
Aprire http://127.0.0.1:8080/iptables-manager.php. Per accesso LAN scegliere esplicitamente bind e ACL (esempio da adattare): sudo bash install.sh --bind 192.168.1.1 --allow 192.168.1.10/32.
Il codice iniziale si legge con sudo cat /var/lib/iptables-manager/setup-token.txt.
HTTP non cifra credenziali o sessioni: non esporre IPTM su Internet. Il setup non applica nuove policy firewall o shaping; le integrazioni esterne richiedono configurazione.

## Aggiornamento storico da RC50.12 a 7.0.0

Verificare che sia installata 6.99.50.12, salvare backup e completare eventuali prove o update pendenti. Scaricare il Native Update e verificare:

~~~bash
printf '%s  %s\n' '1c2ae7194e3886b798ed724dfcf64b9b038be0d3ed63d41401e73896ff60e4b5' 'IPTM_7.0.0_UPDATE_DA_RC50.12.zip' | sha256sum -c -
~~~

Caricare lo ZIP nella pagina aggiornamenti IPTM. Non usare il setup completo. Verificare versione, SSH, DHCP, DNS, LAN, VPN, IoT, QoS e CrowdSec prima di applicare nuove policy. Nessun aggiornamento diretto da altre basi è dichiarato collaudato. SHA-256 verifica integrità, non autenticità dell'autore.

## Relay IoT Discovery 1.0.2 — installazione e configurazione

Il relay è un proxy IPv4 di mDNS, SSDP, WS-Discovery e broadcast UDP opzionali. Una LAN privata RFC1918 direttamente connessa, massimo 8 peer, massimo 4 porte broadcast aggiuntive. Risposte unicast al solo peer richiedente; niente annunci spontanei, IPv6/Matter, L2 o AP/BLE. DynamicUser, nessuna capability, limite 48 MiB. Socket distinti per IP WireGuard, multicast e broadcast; vincolo kernel di interfaccia verificato prima del bind.

### 1. Preparare il firewall

Nel wizard WireGuard selezionare il peer IPv4, attivare modalità esclusiva, LAN TCP/UDP completa e Discovery IoT. Salvare, verificare e applicare con prova protetta. Sul server il peer deve avere AllowedIPs /32 e rotta via interfaccia VPN; il client deve inviare discovery nel tunnel. Non aggiungere reti multicast agli AllowedIPs lato server. Verificare con ip -4 addr show, ip -4 route show e sudo wg show wg0 allowed-ips. Non aprire porte generiche. Il relay non aggira INPUT/OUTPUT.

### 2. Scaricare e verificare

~~~bash
umask 077
mkdir -p ~/iptm-discovery && cd ~/iptm-discovery
curl -fL --retry 3 'https://github.com/Graycius/IPTM/releases/download/v7.0.0/IPTM_IOT_DISCOVERY_1.0.2.run' -o IPTM_IOT_DISCOVERY_1.0.2.run &&
printf '%s  %s\n' 'd63032812be6b608c5f67d0811757fceec81e1257cb85ff07e6f71914c0ba63f' 'IPTM_IOT_DISCOVERY_1.0.2.run' | sha256sum -c - &&
bash IPTM_IOT_DISCOVERY_1.0.2.run --verify-only
~~~

Se è già installato il relay 1.0.0 o 1.0.1, salvare la configurazione root in una directory privata e arrestarlo/rimuoverlo prima di installare 1.0.2. Il nuovo installer riconosce il formato di ownership v1: sudo bash IPTM_IOT_DISCOVERY_1.0.2.run --remove. Non sovrascrive installazioni preesistenti. Se la rimozione rifiuta file modificati, non forzarla.

### 3. Verificare e installare

Esempio: sostituire wg0, bond0, rete e IP peer con i propri valori.

~~~bash
sudo bash IPTM_IOT_DISCOVERY_1.0.2.run --check --wg wg0 --lan bond0 --network 192.168.1.0/24 --peer 10.8.0.2
sudo bash IPTM_IOT_DISCOVERY_1.0.2.run --wg wg0 --lan bond0 --network 192.168.1.0/24 --peer 10.8.0.2
~~~

Eseguire il secondo comando soltanto se il primo riesce. Ripetere --peer IP per altri peer autorizzati. Per broadcast proprietari usare --broadcast-port PORTA solo con specifica autorizzazione UDP locale. L'installer verifica rotte, peer /32, indirizzi, regole IPTM attive e range UDP 62090–62097, poi avvia e abilita soltanto il servizio relay. Non modifica sysctl, DNS, routing, WireGuard, QoS o firewall.

### 4. Diagnostica e rimozione

~~~bash
systemctl status iptm-iot-discovery.service --no-pager
journalctl -u iptm-iot-discovery.service -n 80 --no-pager
sudo cat /etc/iptm-discovery/config.json
~~~

Per modificare rete o peer arrestare e rimuovere il relay, aggiornare i permessi IPTM e reinstallare con nuovi parametri. Non modificare direttamente config.json. Per rimuovere:

~~~bash
sudo systemctl disable --now iptm-iot-discovery.service
sudo bash IPTM_IOT_DISCOVERY_1.0.2.run --remove
~~~

Disabilitare anche il flag Discovery IoT e applicare con prova protetta. Prima di downgrade a RC50.9 o precedente rimuovere il campo discovery mentre si usa una versione compatibile. Le autorizzazioni manuali preesistenti restano separate. Android può non inviare multicast nel tunnel; le app possono rifiutare risposte proxy. Non utilizzare il relay su LAN che contengono dispositivi non autorizzati alla discovery.

## Test e limiti

[Test installer](installer/setup/TEST_SETUP.log) · [Audit relay](discovery/AUDIT.txt). Verifica manifest, compatibilità parser, sintassi e test offline; nessuna installazione end-to-end su DietPi/Android reale. CodeQL non copre PHP/Bash; non si dichiara certificazione di sicurezza o di compatibilità. L'analisi statica non sostituisce un collaudo di routing, kernel, firewall, rollback, CAKE e servizi esterni.

## Struttura

actions/, modules/, assets/, extensions/, runtime/, loader/: sorgenti nativi; installer/: setup e test; discovery/: relay opzionale; releases/: archivi; mailguard/: progetto indipendente invariato.

## Storico MailGuard — versioni precedenti

Le versioni in questa sezione sono conservate per consultazione; per gli aggiornamenti correnti fare riferimento alla 4.3.2.

### IPTM MailGuard 3.1.7 — aggiornamento SSH

Nuovo pacchetto cumulativo del runtime MailGuard, separato dal firewall IPTM. [Sorgenti, installer, ZIP e istruzioni](mailguard/3.1.7/README.md).

Integra R6, recupero UID Gmail, riuso IMAP con verifica della revisione della casella, pausa/ripresa della coda, link Rspamd LAN/VPN e ripristino del proxy web. Per installazioni 3.1.6 originali e R6: usare esclusivamente l'installer SSH con verifica di integrità, backup e controllo dei due servizi. Gli ZIP non sono compatibili con il vecchio caricamento web. [Verifica CI](https://github.com/Graycius/IPTM/actions/runs/49390751931): 96 test sintetici, 28 controlli runtime/HTTP isolati, riproducibilità degli archivi. Candidato al rilascio, collaudo operativo DietPi/Gmail ancora richiesto. Non sostituisce automaticamente gli installer precedenti né modifica IPTM.

### MailGuard 3.1.8 — ripristini a blocchi

[Installazione SSH, pacchetti e risultati di verifica](mailguard/3.1.8/README.md). Candidata cumulativa: sospensione e ripresa controllata della singola casella per gruppi fino a cinque messaggi, riuso IMAP, registro durevole e gestione prudente degli esiti incerti. Nessuna modifica IPTM. Test automatici superati con IMAP simulato; collaudo sul DietPi ancora richiesto.

### MailGuard 3.1.9 — recupero sicuro e blocco selettivo delle caselle

[Installer SSH, pacchetti, verifica e istruzioni di recupero](mailguard/3.1.9/README.md). Candidata cumulativa: mantiene in attesa le operazioni delle caselle con intenti incerti; recupera, su conferma esplicita, i soli rifiuti preventivi compatibili senza cancellare lo storico. Le operazioni realmente incerte non vengono ripetute automaticamente. Nessuna modifica IPTM.

### MailGuard 3.2.0 — scansione adattiva e Gmail

[Installer SSH, pacchetti e verifica](mailguard/3.2.0/README.md). Candidata cumulativa: profilo di risorse adattivo, riuso cache Gmail in sola lettura, recupero UID dopo MOVE automatico, ripristini a blocchi anche con filtro già sospeso e revisione assistita dello storico. Nessuna modifica IPTM. Test automatici con IMAP simulato superati; collaudo operativo DietPi ancora richiesto.

### MailGuard 3.2.1 — tabella ripristini storici

[Installer SSH, pacchetti e test](mailguard/3.2.1/README.md). Selezione multipla fino a 100 righe per registrare la verifica manuale dei ripristini con UID ignoto. Nessuna modifica remota alla posta o ai filtri.

### MailGuard 3.2.2 — audit cumulativo

[Progetto, installatore SSH, sorgenti, test e audit](mailguard/3.2.2/README.md). Revisione delle transizioni, intenti di apprendimento, recupero, verifiche storiche, policy di spostamento e rollback. Supporto HTTP conservato; nessun cambio LDAP, IPTM o dipendenze. Candidata al collaudo operativo.

### MailGuard 3.2.3 — riconciliazione riferimenti IMAP

[Installer SSH, pacchetti e documentazione](mailguard/3.2.3/README.md). Distingue UID assenti verificati da FETCH incoerenti, conserva lo storico, verifica i riferimenti locali in sola lettura e corregge il contatore UID ignoti. Candidato al collaudo operativo.

### MailGuard 3.2.4 e remediation CodeQL

[MailGuard 3.2.4: installazione e pacchetti](mailguard/3.2.4/README.md) · [Interventi sui 14 alert del repository](security/CODEQL-REMEDIATION.md). Validazione email lineare, header HTTP sicuri, minimo TLS 1.2 dove TLS è già in uso, bind discovery su destinazioni esplicite e output pubblici limitati. Supporto HTTP invariato. Gli alert devono essere rivalutati dalla scansione CodeQL.


### MailGuard 4.0.0 — consolidamento candidato

[Installer SSH, pacchetti e documentazione](mailguard/4.0.0/README.md). Cumulativo fino alla 3.2.4, preserva le protezioni e aggiunge il profilo risorse. Non è un setup MailGuard autonomo da zero.


### Suricata 8.0.8 Atom N450

[Setup, pacchetti DEB, sorgenti delle modifiche e istruzioni](suricata-atom/README.md) · [Release dedicata](https://github.com/Graycius/IPTM/releases/tag/suricata-8.0.8-atom3-setup). Add-on separato, non attivato automaticamente da IPTM. Build Atom3 preesistente, backup Atom2 incluso; candidato al collaudo sul gateway reale.
