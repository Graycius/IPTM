# Idee di integrazione da software comparabili

Data: 2026-12-22. Solo proposte: nessuna autorità nuova, nessuna azione automatica.
Criterio: aumentare la capacità di decidere dell'operatore, non spostare potere
al browser, a un modello o a un servizio esterno.

## IPTM

### Open source

- **OPNsense / pfSense** - aliases con contatori di hit per regola e log live
  filtrabile. Idea: mostrare nella tabella delle regole quanti pacchetti ha
  colpito ciascuna, con drill-down sulle connessioni. Utile, costo medio.
- **OPNsense / pfSense** - NAT reflection esplicita e alias di rete riusabili
  nei form. Idea: esporre in modo chiaro l'hairpin NAT già gestito da
  `11_firewall_transaction.php`. Utile, costo basso.
- **AdGuard Home / Pi-hole** - blocklist per client, liste regex, query log con
  retention su database e top client/domini. Idea: liste per dispositivo e
  filtri salvati nella pagina Liste, riusando il modello blocklists esistente.
  Utile, costo medio (la retention dei log è già in IPTM).
- **CrowdSec** - scenari behaviorali e "bouncer" separati. Idea: mostrare per
  ogni decisione CrowdSec lo scenario che l'ha generata accanto alla blacklist,
  come evidenza per Genietto. Molto utile, costo basso.
- **Fail2ban** - jail per servizio con filtri dichiarativi. Idea: vista unica
  "chi è stato bloccato e perché" per SSH/web/IPTM. Utile, costo basso.
- **VyOS** - commit-confirm (equivalente al trial IPTM), diff di
  configurazione e export/import validato. Idea: pagina diff impostazioni
  prima/dopo con export JSON firmato dallo schema. Utile, costo medio.
- **OpenWrt (sqm-scripts)** - wizard di shaping per interfaccia. IPTM ha già
  CAKE/IFB con calibrazione; resta utile un riepilogo per direzione.
- **Netdata** - anomaly detection su metriche locali. Idea: alimentare
  Genietto con soglie storiche locali, senza servizi esterni. Costo alto.
- **ntopng** - top talkers e DPI. Idea: riprendere solo l'elenco dei primi N
  client per volume nella vista connessioni, già contata.

### Closed source (ispirazione)

- **MikroTik RouterOS** - "safe mode" (rollback se la sessione si chiude):
  IPTM ha il watchdog di conferma, ma non per ogni pagina: estendere il
  modello di conferma alle azioni distruttive rimanenti. Utile, costo medio.
- **UniFi** - mappa topologia e per-client insights. IPTM ha già il grafo
  Genietto e la topologia: valorizzare l'identità del client nell'elenco.
- **Fortinet / Sophos** - log di sicurezza unificato con "chi, cosa, perché".
  Idea: un solo registro consultabile, non più pagine log separate.

## MailGuard

### Open source

- **Rspamd WebUI** - per ogni messaggio, simboli e contributo di punteggio.
  Idea: "Perché è spam?" nella quarantena con i simboli che hanno pesato.
  Molto utile, costo basso (i dati Rspamd sono già disponibili).
- **Mailcow / Mailu / iRedMail** - gestione DKIM, quote, admin per dominio,
  digest della quarantena. Idea: digest giornaliero con link monouso di
  rilascio e gestione chiavi DKIM. Utile, costo medio.
- **Proxmox Mail Gateway** - tracking center con ricerca messaggi e
  release/deliver/delete dalla quarantena. Idea: ricerca salvata e azioni
  combinate (rilascia + whitelist mittente). Utile, costo basso.
- **SpamAssassin / Amavis** - apprendimento bayesiano per utente e
  quarantena. MailGuard ha già il training: esporre l'effetto ("cosa ha
  imparato").

### Closed source (ispirazione)

- **Proofpoint / Barracuda** - impersonation protection, report DMARC
  aggregati, URL time-of-click. Sensato il report DMARC aggregato in sola
  lettura; il rewriting URL è invasivo e va escluso per ora.
- **Proxmox MG** - vista "coda e ritardi" con causa per messaggio. Utile.

## Genietto

- **OPA / Rego** - esportare le policy come codice leggibile per audit
  esterni. Idea: export YAML/Rego delle sole decisioni, senza autorità.
- **Sistemi esperti classici** - spiegazioni "perché no" con il fatto mancante
  più vicino alla soglia (contafore come "manca 1 evidenza su 4"). IPTM ora
  mostra copertura e regressioni: il passo successivo è "cosa cambierebbe".
- **Strumenti di diff** - confronto tra due analisi con evidenza delle nuove
  proposte e di quelle risolte (già registrato in `genietto-state.json`).
- **Playbook** - trasformare N consigli approvati in una bozza verificata
  (esiste già per le regole manuali): estendere lo stesso flusso ad altre
  categorie che hanno un percorso di prova sicuro.

## Ordine suggerito

1. "Perché è spam?" in MailGuard e scenario CrowdSec in IPTM (basso costo).
2. Contatori di hit per regola IPTM e digest della quarantena MailGuard.
3. Diff/export delle impostazioni IPTM e "cosa cambierebbe" in Genietto.
4. Anomaly detection locale solo se c'è una base di misura affidabile.

## Genietto come parte comune (architettura)

Stato attuale: `genietto/` è la fonte unica e MailGuard incorpora una copia
congelata; il gate impone che sia identica byte per byte. Conseguenza: ogni
modifica a Genietto richiede una ricostruzione e una release MailGuard.

Obiettivo: una sola copia installata e un solo numero di versione per entrambi.

1. **Identità**: `GENIETTO_VERSION` (semver) e `GENIETTO_ABI` in un punto solo;
   i manifest di IPTM e MailGuard registrano versione e ABI richiesti.
2. **Installazione condivisa**: `/usr/local/lib/genietto/<versione>/` posseduta
   da root con `current` aggiornato atomicamente; IPTM e MailGuard la mettono in
   `sys.path` e verificano versione/ABI all'avvio.
3. **MailGuard smette di incorporarla**: una sola release MailGuard per adottare
   la parte comune; l'installer la richiede e il rollback resta per pacchetto.
4. **Aggiornamento**: un solo pacchetto Genietto aggiorna entrambi, senza release
   MailGuard per i soli cambi a Genietto.

Rischi e mitigazioni: nuovo confine di fiducia condiviso da due servizi →
directory root-owned, hash e versione verificati all'import; aggiornamento
mentre i servizi girano → `current` atomico e ABI esplicita; version skew → un
prodotto che rifiuta la nuova ABI continua con la precedente finché non viene
aggiornato, e MailGuard mantiene la copia incorporata come fallback finché la
release non adotta la parte comune.
