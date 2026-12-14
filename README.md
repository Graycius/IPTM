# IPTM — Firewall & QoS Manager

**Console web per la gestione di firewall Linux, rete e qualità del servizio.**

IPTM riunisce in un'unica interfaccia gli strumenti di amministrazione di un gateway basato su DietPi o Debian. Permette di preparare, analizzare e applicare configurazioni firewall IPv4 e IPv6, gestire le reti locali e configurare lo shaping del traffico tramite CAKE.

[![Versione IPTM](https://img.shields.io/badge/IPTM-7.0.0--RC50.10-blue)](https://github.com/Graycius/IPTM/releases/tag/v7.0.0-RC50.10-full)

## Download — 7.0.0 RC50.10

Versione interna: `6.99.50.10` · 14 dicembre 2026 · Release candidata.

| Pacchetto | Utilizzo | Download |
| --- | --- | --- |
| Setup completo | Prima installazione su DietPi/Debian pulito | [ZIP · 2,55 MB](https://github.com/Graycius/IPTM/releases/download/v7.0.0-RC50.10-full/IPTM_7.0.0_RC50.10_SETUP_COMPLETO.zip) |
| Aggiornamento nativo | Installazione esistente RC50.9 | [ZIP · 1,27 MB](https://github.com/Graycius/IPTM/releases/download/v7.0.0-RC50.10-full/IPTM_RC50.10_UPDATE_DA_RC50.9.zip) |
| Sorgenti completi | Codice applicativo, installer e documentazione | [ZIP · 2,55 MB](https://github.com/Graycius/IPTM/releases/download/v7.0.0-RC50.10-full/IPTM_7.0.0_RC50.10_SORGENTI.zip) |
| SHA-256 | Impronte dei tre archivi | [TXT](https://github.com/Graycius/IPTM/releases/download/v7.0.0-RC50.10-full/IPTM_RC50.10_COMPLETO_SHA256SUMS.txt) |

[Release completa](https://github.com/Graycius/IPTM/releases/tag/v7.0.0-RC50.10-full) · [Cronologia](CHANGELOG.md) · [Segnala un problema](https://github.com/Graycius/IPTM/issues)

> Per aggiornare un'installazione esistente usare il Native Update, non il setup completo. Il relay IoT separato non è incluso.

![Schema dell'architettura IPTM: console web, backend, helper, kernel e integrazioni](docs/images/architecture.svg)

*Diagrammi funzionali illustrativi; non sono screenshot dell'interfaccia.*

## Novità della RC50.10

La distribuzione completa sincronizza il ramo `main`, i 127 componenti del manifest nativo, l'installer e i tre archivi pubblicati.

| Area | Modifiche consolidate |
| --- | --- |
| WireGuard | Configurazione per singolo peer IPv4 in modalità esclusiva, su scelta esplicita. Le autorizzazioni generiche VPN vengono rimosse al salvataggio e soppresse durante la compilazione quando è attiva la modalità esclusiva; i profili legacy restano disponibili. |
| Wizard VPN | Scelte Internet, LAN e servizi del router; catalogo software con spunte TCP/UDP e destinazioni, eccezioni manuali. NAT Internet per host se il MASQUERADE generico è attivo. |
| Discovery IoT | Supporto IPv4 facoltativo per mDNS, SSDP e WSD, limitato ai peer autorizzati e alle LAN direttamente connesse previste. Richiede modalità esclusiva e accesso LAN completo. Il relay separato non è fornito in questa release: la sola opzione firewall non inoltra automaticamente il multicast. |
| Manutenzione | Migrazione controllata delle unità riconosciute, rollback e rimozione manuale delle release non referenziate con alternativa verificata. |
| MailGuard | Catalogo amministrativo LAN con porte TCP 8443 e 11334; abilitazione esplicita, senza apertura automatica. MailGuard è distribuito separatamente. |
| Continuità rete | Correzioni cumulative DHCP/IoT, WAN/LAN condivisa e coesistenza CrowdSec durante le prove protette, nei limiti descritti nel changelog. |

L'aggiornamento non applica automaticamente nuove regole firewall né avvia un relay. Il supporto discovery è IPv4 e non garantisce il funzionamento di tutte le applicazioni IoT. L'inoltro IPv6 per peer con WAN/LAN condivisa resta non supportato.

## Funzionalità

| Area | Descrizione |
| --- | --- |
| Firewall IPv4 e IPv6 | Generazione guidata delle regole, alias e IPSet, regole manuali, analisi della precedenza e importazione delle configurazioni. |
| Applicazione protetta | Bozze separate per famiglia IP, snapshot, finestra di conferma e recupero delle regole precedenti. |
| Reti e dispositivi | Inventario delle interfacce, topologia, gestione di reti e zone, VLAN, configurazione DHCP e strumenti di diagnosi. |
| QoS / SQM | Shaping bidirezionale con CAKE e IFB, profili di banda, priorità DSCP, misure e calibrazione. |
| DNS | Configurazione e diagnostica DNS, integrazioni Pi-hole e Unbound, controlli delle policy. |
| Sicurezza | Integrazioni CrowdSec e Suricata, gestione controllata delle sorgenti e delle importazioni, report e diagnostica. |
| VPN | WireGuard, profili individuali, permessi Internet/LAN/router e discovery IPv4 opzionale. |
| Osservabilità | Contatori, osservatori aggregati e strumenti IPFIX, secondo disponibilità e configurazione. |
| Manutenzione | Backup, retention, verifiche del sistema, gestione software e aggiornamenti nativi da interfaccia web. |

Le integrazioni dipendono dalla presenza e dalla configurazione dei servizi esterni; non sono tutte obbligatorie.

## Firewall: dalla bozza all'applicazione

![Ciclo firewall: bozza, validazione, applicazione, conferma o recupero](docs/images/firewall-workflow.svg)

La configurazione candidata viene mantenuta separata dalle regole attive. I controlli del generatore aiutano a identificare conflitti e problemi di precedenza; l'applicazione protetta conserva lo stato precedente e offre un percorso di recupero. Le regole IPv4 e IPv6 sono gestite separatamente.

## QoS: CAKE e IFB

![Schema dello shaping bidirezionale CAKE: upload su WAN e download tramite IFB](docs/images/qos.svg)

Il motore QoS configura lo shaping per upload e download e consente di impostare i parametri CAKE, le priorità e i profili di banda. La calibrazione può sospendere temporaneamente il limite di banda; il ripristino è parte del flusso di misura. Il supporto effettivo dipende dal kernel, dai driver e dalle interfacce.

## Requisiti

- DietPi basato su Debian 12/13 oppure Debian 12/13 x86_64, host dedicato, accesso amministrativo e systemd.
- Python 3.11+, PHP 8.1+, Apache con mod_php e mpm_prefork; strumenti Linux per rete e firewall.
- Supporto kernel per Netfilter, iptables e, per il QoS bidirezionale, CAKE e IFB.
- Connessione ai repository APT per la prima installazione delle dipendenze.
- Accesso di emergenza alla console o tramite SSH prima di modificare le regole del gateway.

## Installazione su sistema pulito

Versione corrente candidata: **7.0.0 RC50.10 (6.99.50.10)**. Scaricare il [pacchetto completo](releases/IPTM_7.0.0_RC50.10_SETUP_COMPLETO.zip) e controllare le [impronte SHA256](releases/IPTM_RC50.10_COMPLETO_SHA256SUMS.txt). Il pacchetto è destinato alla prima installazione su un sistema pulito.

```bash
grep '  IPTM_7.0.0_RC50.10_SETUP_COMPLETO.zip
cd iptm-setup
bash install.sh --verify-only && sudo bash install.sh
```

Per impostazione predefinita il setup ascolta su 127.0.0.1:8080. Accedere da un client tramite tunnel SSH (`ssh -L 8080:127.0.0.1:8080 UTENTE@IP_DIETPI`) e aprire `http://127.0.0.1:8080/iptables-manager.php`. In alternativa, per abilitare l'accesso dalla LAN, specificare l'indirizzo di gestione e la rete autorizzata. Esempio da adattare alla configurazione effettiva del gateway:

```bash
sudo bash install.sh --bind 192.168.1.1 --allow 192.168.1.0/24
```

Aprire nel browser `http://192.168.1.1:8080/iptables-manager.php` e utilizzare il codice monouso di configurazione iniziale, disponibile sulla console del server:

```bash
sudo cat /var/lib/iptables-manager/setup-token.txt
```

L'installatore predispone i componenti applicativi, le dipendenze via APT, i permessi e i servizi di supporto. Non incorpora i pacchetti DEB delle dipendenze e non costituisce un installer offline. Durante il setup non vengono applicate nuove regole firewall o modificati i parametri di shaping.

> **Sicurezza della gestione:** l'interfaccia usa HTTP. Limitare l'accesso a una rete di amministrazione fidata o utilizzare un tunnel protetto; non esporre la console direttamente a Internet. HTTP non garantisce riservatezza o autenticità del trasporto.

## Aggiornamento da RC50.9

1. Verificare che la versione installata sia `6.99.50.9`.
2. Salvare configurazioni e backup; completare eventuali prove firewall o aggiornamenti pendenti.
3. Scaricare l'[aggiornamento nativo](https://github.com/Graycius/IPTM/releases/download/v7.0.0-RC50.10-full/IPTM_RC50.10_UPDATE_DA_RC50.9.zip) e il file SHA-256.
4. Verificare l'archivio con il comando seguente.
5. Caricare lo ZIP nella pagina di aggiornamento software IPTM; controllare l'esito e la versione.
6. Verificare SSH, DNS, DHCP, LAN, VPN, IoT, QoS e CrowdSec prima di applicare nuove policy. Usare la procedura protetta di prova e conferma.

```bash
printf '%s  %s\n' '5ff9e20027a73a4adb59492f4231297af551821d6ca6cdf7ac44d5d2db969091' 'IPTM_RC50.10_UPDATE_DA_RC50.9.zip' | sha256sum -c -
```

Per altre versioni di partenza non si dichiara un percorso di migrazione diretto verificato. SHA-256 controlla l'integrità, non l'autenticità dell'autore.

## Configurazione WireGuard per singolo peer

Per limitare un dispositivo VPN, selezionare il peer e attivare esplicitamente la modalità esclusiva, quindi scegliere Internet, reti LAN e servizi del router necessari. Le porte dei programmi e le eventuali eccezioni manuali devono corrispondere alle esigenze reali. Il client deve avere AllowedIPs e routing coerenti con le destinazioni; l'accesso Internet necessita inoltre di inoltro e NAT appropriati. Salvare, controllare le regole generate e usare la prova con rollback prima della conferma.

La discovery locale richiede un meccanismo di relay dedicato, quando necessario, oltre alle autorizzazioni firewall; l'abilitazione del campo discovery non è un sostituto del relay. Non estendere indiscriminatamente gli accessi alla VPN.

### Diagnostica dopo l'aggiornamento

Se la preparazione degli IPSet fallisce con una contesa del lock (codice 75 o errore di risorsa temporaneamente non disponibile):

1. Verificare dalla console lo stato delle operazioni pendenti e del recupero.
2. Non cancellare manualmente i lock, i journal o gli insiemi già referenziati dalle regole attive.
3. Attendere la conclusione delle operazioni concorrenti prima di avviare una nuova prova dalla console web.
4. Se l'errore persiste, raccogliere la diagnostica della fase effettivamente fallita e aprire una segnalazione.

Un probe riuscito in namespace isolato dimostra soltanto il comportamento verificato dal test sintetico; non certifica la preparazione degli insiemi sull'host, le policy complete o il rollback del gateway.

## Struttura del progetto

```text
actions/       Controller delle operazioni web
assets/        CSS e JavaScript
extensions/    Motori Python e integrazioni
loader/        Entrypoint PHP
modules/       Moduli applicativi e viste
runtime/       Helper e strumenti di esecuzione
docs/images/   Diagrammi della documentazione
installer/    Installatore, archivio nativo e verifiche offline
releases/      Archivi RC50.10 e impronte SHA-256
mailguard/     Distribuzione MailGuard separata
```

## Verifiche della distribuzione

| Controllo | Esito |
| --- | --- |
| Manifest nativo | 127/127 componenti corrispondenti |
| Controlli sintattici applicativi | 125: 54 PHP, 58 Python, 12 JavaScript, 1 Bash |
| Test offline installer e recovery | 34/34 superati |
| ZIP e SHA-256 | Tutti e tre gli archivi verificati |

Risultati: [GitHub Actions](https://github.com/Graycius/IPTM/actions/runs/49376193154) · [Rapporto test installer](installer/setup/TEST_SETUP.log) · [Commit distribuzione completa](https://github.com/Graycius/IPTM/commit/bed936c2cd4d1900e6d208383a3342ff5e1ddc15).

Il collaudo ha usato test offline e staging simulato: non è stata effettuata un'installazione reale su DietPi.

## Sicurezza e limiti

IPTM opera su configurazioni di sistema privilegiate. I controlli di input, le autorizzazioni, gli snapshot, i journal e i lock riducono i rischi delle operazioni gestite, ma non garantiscono l'atomicità rispetto a modifiche effettuate da programmi esterni.

Restano da verificare sul sistema reale la coesistenza dei servizi esterni, il recupero dopo interruzioni e la compatibilità kernel. La segmentazione VLAN dispone di strumenti di pianificazione e trial L2, ma non costituisce provisioning coordinato completo di DHCP, routing, firewall e switch. L'anti-spoofing L3 non autentica le sorgenti sulla stessa LAN; l'analisi semantica non dimostra l'equivalenza di tutte le policy dinamiche.

Il software non sostituisce un collaudo sul gateway effettivo. Prima dell'uso in produzione verificare compatibilità del kernel, routing, accesso amministrativo, ripristino IPv4/IPv6, shaping e coesistenza con i servizi installati. La classificazione per porte e DSCP non costituisce riconoscimento applicativo Layer 7. Non è dichiarata una certificazione WCAG o di sicurezza.

## Versioni e assistenza

Le release e gli archivi di distribuzione sono disponibili nella sezione [Releases](https://github.com/Graycius/IPTM/releases). Le modifiche tecniche sono riportate nel [CHANGELOG](CHANGELOG.md).

Per segnalazioni e problemi utilizzare [Issues](https://github.com/Graycius/IPTM/issues), indicando versione, piattaforma, passaggi riproducibili e diagnostica priva di credenziali o altri dati riservati.
 IPTM_RC50.10_COMPLETO_SHA256SUMS.txt | sha256sum -c - && \
unzip IPTM_7.0.0_RC50.10_SETUP_COMPLETO.zip -d iptm-setup
cd iptm-setup
bash install.sh --verify-only
sudo bash install.sh
```

Per abilitare l'accesso dalla LAN, specificare l'indirizzo di gestione e la rete autorizzata. Esempio da adattare alla configurazione effettiva del gateway:

```bash
sudo bash install.sh --bind 192.168.1.1 --allow 192.168.1.0/24
```

Aprire nel browser `http://192.168.1.1:8080/iptables-manager.php` e utilizzare il codice monouso di configurazione iniziale, disponibile sulla console del server:

```bash
sudo cat /var/lib/iptables-manager/setup-token.txt
```

L'installatore predispone i componenti applicativi, le dipendenze via APT, i permessi e i servizi di supporto. Non incorpora i pacchetti DEB delle dipendenze e non costituisce un installer offline. Durante il setup non vengono applicate nuove regole firewall o modificati i parametri di shaping.

> **Sicurezza della gestione:** l'interfaccia usa HTTP. Limitare l'accesso a una rete di amministrazione fidata o utilizzare un tunnel protetto; non esporre la console direttamente a Internet. HTTP non garantisce riservatezza o autenticità del trasporto.

## Aggiornamenti

I tre ZIP hanno scopi distinti: aggiornamento nativo da RC50.9, setup completo per host pulito e sorgenti. I link in apertura puntano ai pacchetti RC50.10. Non caricare il setup come aggiornamento web. Salvare la configurazione e risolvere eventuali transazioni pendenti prima dell'update. SHA-256 verifica integrità, non autenticità.

### Diagnostica dopo l'aggiornamento

Se la preparazione degli IPSet fallisce con una contesa del lock (codice 75 o errore di risorsa temporaneamente non disponibile):

1. Verificare dalla console lo stato delle operazioni pendenti e del recupero.
2. Non cancellare manualmente i lock, i journal o gli insiemi già referenziati dalle regole attive.
3. Attendere la conclusione delle operazioni concorrenti prima di avviare una nuova prova dalla console web.
4. Se l'errore persiste, raccogliere la diagnostica della fase effettivamente fallita e aprire una segnalazione.

Un probe riuscito in namespace isolato dimostra soltanto il comportamento verificato dal test sintetico; non certifica la preparazione degli insiemi sull'host, le policy complete o il rollback del gateway.

## Struttura del progetto

```text
actions/       Controller delle operazioni web
assets/        CSS e JavaScript
extensions/    Motori Python e integrazioni
loader/        Entrypoint PHP
modules/       Moduli applicativi e viste
runtime/       Helper e strumenti di esecuzione
docs/images/   Diagrammi della documentazione
installer/    Installatore, archivio nativo e verifiche offline
releases/     Archivi RC50.10 e impronte SHA256
```

## Sicurezza e limiti

IPTM opera su configurazioni di sistema privilegiate. I controlli di input, le autorizzazioni, gli snapshot, i journal e i lock riducono i rischi delle operazioni gestite, ma non garantiscono l'atomicità rispetto a modifiche effettuate da programmi esterni.

Restano da verificare sul sistema reale la coesistenza dei servizi esterni, il recupero dopo interruzioni e la compatibilità kernel. La segmentazione VLAN dispone di strumenti di pianificazione e trial L2, ma non costituisce provisioning coordinato completo di DHCP, routing, firewall e switch. L'anti-spoofing L3 non autentica le sorgenti sulla stessa LAN; l'analisi semantica non dimostra l'equivalenza di tutte le policy dinamiche.

Il software non sostituisce un collaudo sul gateway effettivo. Prima dell'uso in produzione verificare compatibilità del kernel, routing, accesso amministrativo, ripristino IPv4/IPv6, shaping e coesistenza con i servizi installati. La classificazione per porte e DSCP non costituisce riconoscimento applicativo Layer 7. Non è dichiarata una certificazione WCAG o di sicurezza.

## Versioni e assistenza

Le release e gli archivi di distribuzione sono disponibili nella sezione [Releases](https://github.com/Graycius/IPTM/releases). Le modifiche tecniche sono riportate nel [CHANGELOG](CHANGELOG.md).

Per segnalazioni e problemi utilizzare [Issues](https://github.com/Graycius/IPTM/issues), indicando versione, piattaforma, passaggi riproducibili e diagnostica priva di credenziali o altri dati riservati.
