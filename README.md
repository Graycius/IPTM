# IPTM — Firewall & QoS Manager

**Console web per la gestione di firewall Linux, rete e qualità del servizio.**

IPTM riunisce in un'unica interfaccia gli strumenti di amministrazione di un gateway basato su DietPi o Debian. Permette di preparare, analizzare e applicare configurazioni firewall IPv4 e IPv6, gestire le reti locali e configurare lo shaping del traffico tramite CAKE.

[Scarica RC25 — setup completo](releases/IPTM_7.0.0_RC25_SETUP_COMPLETO.zip) · [Aggiornamento RC23/RC24 → RC25](releases/IPTM_7.0.0_RC25_UPDATE_DA_RC23_RC24.zip) · [Sorgenti RC25 (ZIP GitHub)](https://github.com/Graycius/IPTM/archive/924f74d35d7206a130b0c60d104ceb4429690061.zip) · [Cronologia delle versioni](CHANGELOG.md) · [Segnala un problema](https://github.com/Graycius/IPTM/issues)

![Schema dell'architettura IPTM: console web, backend, helper, kernel e integrazioni](docs/images/architecture.svg)

*Diagrammi funzionali illustrativi; non sono screenshot dell'interfaccia.*

## Versione corrente — 7.0.0 RC25 (6.99.25)

Release candidata del 6 dicembre 2026. La RC25 consolida le modifiche RC23–RC24 e corregge la gestione della contesa durante la preparazione degli IPSet.

| Area | Novità |
| --- | --- |
| IPSet MAC e blacklist | Attesa monotona fino a 90 secondi per il lock di pubblicazione, snapshot e cache; controllo delle transazioni pendenti prima e dopo l'acquisizione. Nessun retry delle operazioni mutanti. |
| Diagnostica e recovery | Distinzione tra esito del probe in namespace e preparazione effettiva sull'host; codice 75 per contesa persistente; timeout PHP coordinati e budget snapshot corretto. |
| Anti-spoofing IPv4/IPv6 | Analisi delle tabelle di routing non predefinite, sovrapposizioni e multipath; verifica dei vincoli e della precedenza prima di applicazione e conferma. |
| Analisi semantica | Copertura conservativa mediante unioni di intervalli di porte, stati conntrack e flag TCP; evidenze per riga e segnalazione dei predicati non modellati. Nessuna eliminazione automatica delle regole. |
| Concorrenza | Lock protetti delle bozze IPv4/IPv6, controlli del journal e delle revisioni prima della conferma. |

L'aggiornamento non applica automaticamente nuove policy firewall. Per la cronologia completa consultare il [CHANGELOG](CHANGELOG.md).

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

Versione corrente candidata: **7.0.0 RC25 (6.99.25)**. Scaricare il [pacchetto completo](releases/IPTM_7.0.0_RC25_SETUP_COMPLETO.zip) e controllare le [impronte SHA256](releases/IPTM_7.0.0_RC25_SHA256.txt). Il pacchetto è destinato alla prima installazione su un sistema pulito.

```bash
unzip IPTM_7.0.0_RC25_SETUP_COMPLETO.zip -d iptm-setup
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

La distribuzione distingue tre archivi:

| Pacchetto | Utilizzo |
| --- | --- |
| `UPDATE_DA_*.zip` | Aggiornamento nativo tramite la console di un'installazione esistente compatibile. |
| [Sorgenti RC25 (ZIP GitHub)](https://github.com/Graycius/IPTM/archive/924f74d35d7206a130b0c60d104ceb4429690061.zip) | Snapshot dei sorgenti e dei file tracciati del repository, fissato al commit RC25 con README aggiornato; comprende anche i pacchetti presenti nel repository. |
| `SETUP_COMPLETO.zip` | Prima installazione su un sistema pulito. |

Per la RC25 è disponibile il [Native Update cumulativo da 6.99.23/6.99.24](releases/IPTM_7.0.0_RC25_UPDATE_DA_RC23_RC24.zip). Non utilizzare il pacchetto di prima installazione come aggiornamento web.

Prima di aggiornare, salvare le configurazioni e completare eventuali transazioni di recupero pendenti. Il manifest Native Update verifica la coerenza e le impronte dei file; non equivale a una firma digitale dell'autore. Non utilizzare archivi non verificati.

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
releases/     Archivi RC25 e impronte SHA256
```

## Sicurezza e limiti

IPTM opera su configurazioni di sistema privilegiate. I controlli di input, le autorizzazioni, gli snapshot, i journal e i lock riducono i rischi delle operazioni gestite, ma non garantiscono l'atomicità rispetto a modifiche effettuate da programmi esterni.

Restano da verificare sul sistema reale la coesistenza dei servizi esterni, il recupero dopo interruzioni e la compatibilità kernel. La segmentazione VLAN dispone di strumenti di pianificazione e trial L2, ma non costituisce provisioning coordinato completo di DHCP, routing, firewall e switch. L'anti-spoofing L3 non autentica le sorgenti sulla stessa LAN; l'analisi semantica non dimostra l'equivalenza di tutte le policy dinamiche.

Il software non sostituisce un collaudo sul gateway effettivo. Prima dell'uso in produzione verificare compatibilità del kernel, routing, accesso amministrativo, ripristino IPv4/IPv6, shaping e coesistenza con i servizi installati. La classificazione per porte e DSCP non costituisce riconoscimento applicativo Layer 7. Non è dichiarata una certificazione WCAG o di sicurezza.

## Versioni e assistenza

Le release e gli archivi di distribuzione sono disponibili nella sezione [Releases](https://github.com/Graycius/IPTM/releases). Le modifiche tecniche sono riportate nel [CHANGELOG](CHANGELOG.md).

Per segnalazioni e problemi utilizzare [Issues](https://github.com/Graycius/IPTM/issues), indicando versione, piattaforma, passaggi riproducibili e diagnostica priva di credenziali o altri dati riservati.
