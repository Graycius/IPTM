# Genietto — supervisione amministrativa obbligatoria

Decisione di progetto: Genietto IPTM è un motore consultivo. Osservazione, statistiche incrementali, memoria aggregata, priorità delle evidenze e proposte sono consentite; il motore non modifica automaticamente regole, blacklist, IPSet, NAT, WireGuard, DNS, QoS o servizi. Non dispone di un percorso di applicazione autonomo, neppure se è selezionato un modello generativo. I risultati non autorizzano nuove regole e non costituiscono prova di raggiungibilità o causalità.

## Flusso operativo
1. Avviare l'osservazione dagli ambiti scelti; la ripresa al boot e la memorizzazione automatica sono consensi separati, non autorizzazioni a modificare il firewall.
2. Leggere copertura, evidenze, priorità e proposta. Se una sorgente è assente o la configurazione è cambiata, ripetere la verifica.
3. Verificare la configurazione vigente, confrontare con l'eventuale bozza e usare la simulazione di sola lettura.
4. L'amministratore modifica esplicitamente la configurazione solo dopo la verifica e avvia la normale prova protetta IPTM, con backup, conferma e rollback già previsti dal dominio. Verificare SSH, DNS, LAN, WireGuard e dispositivi IoT prima di confermare una policy.
5. Confrontare una nuova osservazione con quella precedente. Il confronto non dimostra causalità.

La protezione facoltativa delle risorse può soltanto fermare l'osservatore; non disabilita servizi né modifica le regole. Il core condiviso non esegue I/O. MailGuard conserva separatamente le modalità di filtraggio e consenso antispam già autorizzate; questa decisione non cambia la loro semantica.

## Criterio di regressione
Ogni evoluzione Genietto deve mantenere la separazione fra analisi e applicazione. Nessun comando o proposta del modello può essere interpretato come una richiesta di esecuzione. Le release 7.0.34 / 4.4.11 sono prerelease, con collaudi automatici e laboratori isolati; non rappresentano una verifica fisica o una certificazione di sicurezza/accessibilità.

Il controllo di regressione [test_supervised_boundary.py](../security/test_supervised_boundary.py) verifica ad ogni push main e PR che le operazioni Advisor esposte restino nella lista esplicita, senza introdurre nuove operazioni di applicazione. [Esecuzione verificata](https://github.com/Graycius/IPTM/actions/runs/49791785104). Non sostituisce la revisione del codice o il collaudo fisico.
