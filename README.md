# IPTM — Firewall & QoS Manager

**Console web per la gestione di firewall Linux, rete e qualità del servizio.**

IPTM riunisce in un'unica interfaccia gli strumenti di amministrazione di un gateway basato su DietPi o Debian. Permette di preparare, analizzare e applicare configurazioni firewall IPv4 e IPv6, gestire le reti locali e configurare lo shaping del traffico tramite CAKE.

[Setup completo RC50.10](releases/IPTM_7.0.0_RC50.10_SETUP_COMPLETO.zip) · [Aggiornamento RC50.9 → RC50.10](releases/IPTM_RC50.10_UPDATE_DA_RC50.9.zip) · [Sorgenti RC50.10](releases/IPTM_7.0.0_RC50.10_SORGENTI.zip) · [SHA-256](releases/IPTM_RC50.10_COMPLETO_SHA256SUMS.txt) · [Cronologia](CHANGELOG.md)

![Schema dell'architettura IPTM: console web, backend, helper, kernel e integrazioni](docs/images/architecture.svg)

*Diagrammi funzionali illustrativi; non sono screenshot dell'interfaccia.*

## Versione corrente — 7.0.0 RC50.10 (6.99.50.10)

Release candidata del 14 dicembre 2026. Sorgenti e manifest allineati byte per byte alla distribuzione nativa verificata. Include i profili WireGuard per peer, il wizard semplificato, le correzioni di retention e rollback e il supporto opzionale alla discovery IPv4; il relay separato non è incluso. Le policy attive non sono applicate automaticamente dall'aggiornamento. Consultare il CHANGELOG per i limiti e le modifiche.

## Funzionalità

| Area | Descrizione |
| --- | --- |
| Firewall IPv4 e IPv6 | Generazione guidata delle regole, alias e IPSet, regole manuali, analisi della precedenza e importazione delle configurazioni. |
| Applicazione protetta | Bozze separate per famiglia IP, snapshot, finestra di conferma e recupero delle regole precedenti. |
| Reti e dispositivi | Inventario delle interfacce, topologia, gestione di reti e zone, VLAN, configurazione DHCP e strumenti di diagnosi. |
| QoS / SQM | Shaping bidirezionale con CAKE e IFB, profili di banda, priorità DSCP, misure e calibrazione. |
| DNS | Configurazione e diagnostica DNS, integrazioni Pi-hole e Unbound, controlli delle policy. |
| Sicurezza | Integrazioni CrowdSec e Suricata, gestione controllata delle sorgenti e delle importazioni, report e diagnostica. |
| VPN | Strumenti di integrazione e configurazione WireGuard. |
| Manutenzione | Backup, retention, verifiche del sistema, gestione software e aggiornamenti nativi da interfaccia web. |

Le integrazioni dipendono dalla presenza e dalla configurazione dei servizi esterni; non sono tutte obbligatorie.

## Firewall: dalla bozza all'applicazione

![Ciclo firewall: bozza, validazione, applicazione, conferma o recupero](docs/images/firewall-workflow.svg)

La configurazione candidata viene mantenuta separata dalle regole attive. I controlli del generatore aiutano a identificare conflitti e problemi di precedenza; l'applicazione protetta conserva lo stato precedente e offre un percorso di recupero. Le regole IPv4 e IPv6 sono gestite separatamente.

## QoS: CAKE e IFB

![Schema dello shaping bidirezionale CAKE: upload su WAN e download tramite IFB](docs/images/qos.svg)

Il motore QoS configura lo shaping per upload e download e consente di impostare i parametri CAKE, le priorità e i profili di banda. La calibrazione può sospendere temporaneamente il limite di banda; il ripristino è parte del flusso di misura. Il supporto effettivo dipende dal kernel, dai driver e dalle interfacce.

## Requisiti

- Sistema DietPi/Debian x86_64 con accesso amministrativo e systemd.
- Apache, PHP, Python 3 e strumenti Linux per la gestione di rete e firewall.
- Supporto kernel per Netfilter, iptables e, per il QoS bidirezionale, CAKE e IFB.
- Connessione ai repository APT per la prima installazione delle dipendenze.
- Accesso di emergenza alla console o tramite SSH prima di modificare le regole del gateway.

## Installazione su sistema pulito

Versione corrente candidata: **7.0.0 RC50.10 (6.99.50.10)**. Scaricare il [pacchetto completo](releases/IPTM_7.0.0_RC50.10_SETUP_COMPLETO.zip) e controllare le [impronte SHA256](releases/IPTM_RC50.10_COMPLETO_SHA256SUMS.txt). Il pacchetto è destinato alla prima installazione su un sistema pulito.

```bash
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
