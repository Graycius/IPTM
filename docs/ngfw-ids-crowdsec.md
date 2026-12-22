# Controllo traffico senza certificati: modello IDS + CrowdSec

Stato: analisi e piano. Data: 2026-12-22.

## Premessa

Il modello scelto è: **Suricata resta IDS** e non applica blocchi; **CrowdSec**
legge i log (EVE JSON, DNS di Pi-hole, log di sistema) e produce decisioni;
il **bouncer CrowdSec** le applica con ipset/nftables/iptables già agganciati
alle catene di IPTM. Così il costo di ispezione resta quello di Suricata, e il
blocco è una decisione IP presa fuori dal percorso caldo dei pacchetti.

## Cosa esiste già (verificato nel repository)

- Suricata installabile e aggiornabile da IPTM: piano con conferma, backup,
  rollback, verifica `suricata -T` (`actions/security.php`, helper
  `suricata-install`, `suricata-apply`).
- CrowdSec integrato: bouncer iptables/nftables/ipset, set e decisioni,
  importazione decisioni via `cscli`, installazione/rimozione collezioni,
  abilitazione/disabilitazione scenari, vista ecosistema con anteprima e
  conferma (`actions/security.php`, `security-stack`).
- Acquisizione: `etc/crowdsec/acquis.yaml` è tra i file di configurazione noti
  (`extensions/host_config_backup.py`, `extensions/network_audit.py`);
  `cscli metrics` è citato nella diagnostica.
- DNS: redirect verso Pi-hole, blocco DoT, blocco QUIC con eccezioni,
  Pi-hole/DNSCrypt per il filtraggio per dominio.
- SNI/TLS: regole Suricata generate in `local.rules` con modalità alert o drop
  ed eccezioni (`actions/dns.php`, `modules/31_features_pages.php`); eventi
  EVE letti dalla UI (`extensions/dns_tls_guard.py`); guard DNS/TLS con
  pinning dei resolver.
- Altro: anti-DPI (zapret/nfqws), QoS, WireGuard, strategia IoT con blocco
  QUIC, bogon, rate limit SSH, hardening del kernel.

## Cosa si può integrare (senza certificati sui client)

### A. Acquisizione dei dati
- `acquis.d` gestito da IPTM per `eve.json` di Suricata (tipo `suricata`) e
  per i log DNS di Pi-hole, con rotazione e sola lettura.
- Verifica con `crowdsec -t` e `cscli metrics` prima di dichiarare l'esito.
- Un solo punto di verità per i file generati, con backup e rollback.

### B. Rilevazione
- Collezione CrowdSec per Suricata e scenari IPTM dedicati: hit SNI verso
  domini bloccati, JA3/JA4 noti, tentativi DoH/DoT, flood DNS, scansioni.
- Le regole SNI generate devono avere metadati stabili (`classtype`,
  `metadata`) per essere riconosciute dagli scenari.
- JA3/JA4 in Suricata (alert) → scenario CrowdSec.
- Arricchimento paese/ASN e allowlist (LAN, amministratore, IoT fidati).

### C. Applicazione
- Bouncer già presente; durate dei ban configurabili, cap, whitelist e reset.
- Quarantena: VLAN ospiti senza uscita salvo Pi-hole, finché un operatore non
  approva il dispositivo.
- Eccezioni per IP statici IoT e per l'accesso amministrativo.

### D. Feedback e osservabilità
- Dashboard decisioni/alert (`extensions/operator_insights.py`), metriche
  CrowdSec, pagina Genietto con analisi consultiva dei ban e dei falsi
  positivi probabili.
- Storico: quanti ban, quali scenari, quali allowlist hanno assorbito i falsi
  positivi.

## Limiti da dichiarare

- Senza MITM non si ispeziona il contenuto HTTPS: SNI, JA3, DNS sono metadati.
- Con ECH anche l'SNI può essere opaco.
- CrowdSec banna l'IP sorgente che ha generato l'alert, non il dominio: il
  blocco per dominio resta affidato a DNS/Pi-hole e alle regole SNI.
- CrowdSec non è un antivirus dei download.
- Una regola Suricata valida non dimostra che il traffico attraversi l'host.

## Piano di implementazione

1. Acquisizione EVE/Pi-hole gestita da IPTM (helper + file + test su Linux CI).
2. Regole SNI con metadati stabili e scenario CrowdSec IPTM installato come
   asset locale.
3. Allowlist predefinite (LAN, admin) e pagina "CrowdSec · regole IPTM".
4. JA3/JA4 e scenari DoH/DoT.
5. Metriche, dashboard e analisi consultiva di Genietto.

Ogni passo segue il modello attuale: anteprima, conferma, backup, verifica,
rollback; i test POSIX girano su Linux CI, non su Windows.
