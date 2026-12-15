# IPTM — Firewall & QoS Manager

## IPTM 7.0.27

Candidato al collaudo controllato (Atom N450). [Release e download](https://github.com/Graycius/IPTM/releases/tag/v7.0.27) · [Documentazione](docs/releases/7.0.27.md). MailGuard e gli altri add-on non sono sostituiti dall'aggiornamento nativo.


Console web per gateway DietPi/Debian: firewall IPv4/IPv6, WireGuard, reti LAN/VLAN, DNS e QoS CAKE/IFB.

## Download — IPTM 7.0.0 / MailGuard 4.0.1

**MailGuard corrente: 4.0.1 (risorse fisse).** [Pacchetti e aggiornamento](https://github.com/Graycius/IPTM/releases/tag/mailguard-v4.0.1) · [Documentazione](mailguard/4.0.1/README.md). La versione 4.0.0 inclusa nello ZIP storico IPTM 7.0.0 è superata per MailGuard; usare l'aggiornamento separato 4.0.1. IPTM 7.0.0 invariato.


Versioni numeriche finali, pubblicate come candidate al collaudo operativo. Add-on separati, non attivati automaticamente. [Perimetro e criteri per il rilascio stabile](docs/releases/7.0.0.md).

| Pacchetto | Download |
|---|---|
| Installer completo IPTM per host pulito | [Download](https://github.com/Graycius/IPTM/releases/download/v7.0.0/IPTM_7.0.0_SETUP_COMPLETO.zip) |
| Aggiornamento nativo da RC50.12 | [Download](https://github.com/Graycius/IPTM/releases/download/v7.0.0/IPTM_7.0.0_UPDATE_DA_RC50.12.zip) |
| Sorgenti e add-on | [Download](https://github.com/Graycius/IPTM/releases/download/v7.0.0/IPTM_7.0.0_SORGENTI.zip) |
| MailGuard 4.0.0 aggiornamento completo | [Download](https://github.com/Graycius/IPTM/releases/download/v7.0.0/MailGuard_Rspamd_4.0.0_AGGIORNAMENTO_COMPLETO.zip) |
| MailGuard 4.0.0 runtime SSH | [Download](https://github.com/Graycius/IPTM/releases/download/v7.0.0/MailGuard_Rspamd_4.0.0_UPDATE_SSH.zip) |
| Relay IoT Discovery 1.0.2 | [Download](https://github.com/Graycius/IPTM/releases/download/v7.0.0/IPTM_IOT_DISCOVERY_1.0.2.run) |
| Relay IoT Discovery ZIP | [Download](https://github.com/Graycius/IPTM/releases/download/v7.0.0/IPTM_IOT_DISCOVERY_1.0.2.zip) |
| Suricata 8.0.8 Atom3 — setup DietPi | [Download](https://github.com/Graycius/IPTM/releases/download/suricata-8.0.8-atom3-setup/Suricata_8.0.8_Atom3_DietPi_SETUP_COMPLETO.zip) |
| Impronte SHA-256 | [Download](https://github.com/Graycius/IPTM/releases/download/v7.0.0/IPTM_7.0.0_SHA256SUMS.txt) |

[Release](https://github.com/Graycius/IPTM/releases/tag/v7.0.0) · [Rapporto sicurezza](security/CODEQL-REMEDIATION.md)

![Architettura](docs/images/architecture.svg)

## Novità e sicurezza

- Integrità di rete e servizi: rilevazione delle unità MailGuard, Rspamd, Redis dedicato e Discovery; RAM, swap e PSI CPU/memoria/I/O. Nessuna modifica ai servizi.
- MailGuard 4.0.0 limita le nuove scansioni in caso di contesa CPU o I/O, senza interrompere mutazioni IMAP già avviate.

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

![Prova firewall](docs/images/firewall-workflow.svg)

![QoS](docs/images/qos.svg)

## Installazione su sistema pulito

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

## Aggiornamento da RC50.12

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

## IPTM MailGuard 3.1.7 — aggiornamento SSH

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
