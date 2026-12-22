# Piano di integrazioni funzionali per un WAF in IPTM

Stato: piano, nessuna implementazione. Data: 2026-12-22.

## Obiettivo

Aggiungere a IPTM un Web Application Firewall per i servizi HTTP/HTTPS esposti
tramite il router, con ispezione L7, rilevamento, blocco, eccezioni motivate e
log leggibili. L'autoprotezione della UI IPTM è un obiettivo successivo, non
iniziale: un errore lì bloccherebbe l'amministrazione.

Vincoli di progetto: IPTM è un router/firewall Debian con UI PHP, helper
privilegiato, iptables, Suricata, CrowdSec, Pi-hole e QoS; deve restare usabile
su hardware modesto (classe Atom N450, 2 GB). Ogni modifica al traffico segue il
modello attuale: configurazione generata, verifica, trial, rollback automatico.
Nessun segreto nei log e nessuna modifica distruttiva senza conferma.

## Architettura proposta

```
client -> iptables DNAT/redirect -> proxy HTTP (nginx o HAProxy)
        -> motore WAF (Coraza o ModSecurity + OWASP CRS)
        -> eventuale CrowdSec AppSec (decisioni HTTP)
        -> upstream dichiarato
```

- **Motore**: Coraza (Go, OWASP, compatibile CRS, leggero) come prima scelta;
  ModSecurity v3 + OWASP CRS come riferimento e fallback. Il confronto si fa
  nella Fase 0 con misure reali su hardware modesto.
- **Proxy**: nginx (maturo, pacchetti Debian, limiti e rate limiting) davanti al
  motore; HAProxy con SPOE come alternativa se si vuole separare il frontend.
- **Integrazione CrowdSec**: la piattaforma è già in IPTM. Il componente AppSec
  HTTP aggiunge scenari sulle richieste e condivide le decisioni con i ban IP
  esistenti; il WAF è il punto di enforcement.
- **Instradamento**: per ogni servizio si dichiara host, upstream e porta. IPTM
  ascolta sulla porta dedicata e la regola di forward punta al proxy; le
  eccezioni tornano all'upstream diretto. L'intercettazione trasparente
  (TPROXY) è una evoluzione, non l'MVP.
- **TLS**: nella prima fase il WAF vede solo HTTP o HTTPS terminato
  dall'upstream. La terminazione TLS con ACME o certificati caricati arriva in
  Fase 4, perché richiede gestione certificati e HSTS.

## Fasi

### Fase 0 - Ricognizione e prova di fattibilità
- Inventario dei servizi HTTP inoltrati e di quelli con certificati.
- Misura di RAM/CPU con Coraza e con ModSecurity su traffico sintetico.
- Verifica dei pacchetti Debian disponibili (nginx, libmodsecurity3,
  modsecurity-crs, dipendenze Coraza).
- Criterio di uscita: una richiesta SQLi di test viene rilevata con meno del 5%
  di CPU a 10 Mbps e meno di 100 MB di RAM aggiuntiva.

### Fase 1 - MVP in sola osservazione (detect-only)
- Servizio `iptm-waf` gestito dall'helper, con watchdog indipendente come
  firewall e QoS.
- Pagina **WAF** (gruppo Sicurezza): elenco servizi protetti, toggle, modalità
  Off/Detect/Block (default Detect), upstream, paranoia level (1-4), soglia di
  anomalia.
- Log JSONL strutturato: timestamp, host, IP client, ASN/paese, metodo, path
  normalizzato, rule id, severità, score, azione, user agent. Niente cookie,
  Authorization o password.
- Retention dei log affidata al retention manager esistente.
- Nessun blocco: solo contatori ed evidenze.

### Fase 2 - Blocco e eccezioni
- Passaggio a Block per singolo servizio, con conferma esplicita, trial di
  10 minuti e rollback automatico se il servizio non risponde o la UI perde
  l'accesso.
- **Eventi recenti**: dettaglio della richiesta (con header sensibili ridatti),
  spiegazione della regola e pulsante "Aggiungi eccezione" precompilato
  (host/path/rule), con revisione e conferma.
- Allowlist: IP/CIDR, host, path, parametro; scadenza opzionale; ogni eccezione
  è motivata e registrata nell'audit.
- Anomaly scoring CRS, override per regola (disabilita, severità, tag).
- Pannello CrowdSec: decisioni HTTP correlate e ban IP condivisi.

### Fase 3 - Ruleset gestiti e intelligence
- Ruleset: CRS base più regole IPTM per le applicazioni note (Pi-hole,
  Rspamd UI, pannelli dei servizi protetti).
- **Virtual patching**: regole per CVE note dei servizi esposti, con metadati
  CVE e riferimento.
- Rate limiting per IP/URL e risposta 429; challenge semplice per bot sospetti.
- Feed di reputazione condivisi con Suricata/CrowdSec.
- Integrazione Genietto consultiva: analisi dei log WAF, regole più colpite,
  probabili falsi positivi e proposte di eccezione. Genietto propone, l'utente
  decide.

### Fase 4 - TLS e autoprotezione della UI
- Terminazione TLS con ACME (lego o certbot) o certificati caricati; HSTS;
  redirect 80 -> 443.
- WAF davanti alla UI IPTM solo dopo un mese di Detect stabile, con procedura di
  bypass di emergenza documentata.
- mTLS opzionale per l'accesso amministrativo.

## Modello dati e azioni

- Impostazioni: `waf: {enabled, mode, services: [{id, host, upstream, tls,
  paranoia, threshold, mode}], exceptions: [...], retention_days, log_level}`,
  con schema versionato e default sicuri.
- Log: `/var/log/iptm-waf/*.jsonl`, ruotati dal retention manager.
- Azioni con conferma: `waf_apply`, `waf_service_save`, `waf_mode_set`,
  `waf_exception_add`, `waf_exception_remove`; ogni cambio che tocca il
  traffico passa da trial e rollback.

## UI

- Pagina WAF con: stato del motore, tabella servizi (modo, upstream, eventi
  recenti), eventi filtrabili per host/azione/regola, eccezioni, impostazioni e
  pulsante "Applica con verifica".
- Messaggi espliciti: cosa significa Detect, cosa succede passando a Block,
  come annullare (rollback automatico), cosa non è coperto.
- Accessibilità: tabelle con caption, form con label, stati con `role=status`,
  focus visibile, nessun colore come unica informazione.

## Sicurezza

- Proxy con utente dedicato, porte non privilegiate e redirect iptables.
- Configurazioni solo da template interni; upstream validati (niente SSRF
  verso indirizzi arbitrari: default loopback/reti interne dichiarate).
- Limiti header/body, timeout, connessioni per IP (anti slowloris e abuso).
- Header del client filtrati; `X-Forwarded-For` gestito solo dal proxy.
- Fail-open di default (se il WAF cade il traffico torna diretto), fail-closed
  scelta esplicita per servizio.
- Log senza segreti; eccezioni con scadenza e audit.

## Test

- Unit: generazione configurazione, validazione servizi/eccezioni, ridazione log.
- Integrazione (Linux CI): corpus CRS di attacchi noti e corpus di richieste
  legittime per i falsi positivi.
- Regressione: servizi non abilitati invariati; rollback su configurazione
  invalida; fail-open verificato.
- Prestazioni: throughput, RAM e CPU con 1/10/100 connessioni.

## Ispirazione dai prodotti noti

Software libero:
- **ModSecurity + OWASP CRS**: paranoia level, anomaly scoring, rule id,
  semantica delle eccezioni.
- **Coraza**: motore embeddabile e leggero, compatibile CRS.
- **BunkerWeb**: default sicuri e configurazione per sito, esperienza pronta
  all'uso.
- **NAXSI**: apprendimento e whitelist delle eccezioni.
- **CrowdSec AppSec**: decisioni condivise fra livelli HTTP e IP.

Prodotti commerciali (ispirazione funzionale e di interfaccia):
- **Cloudflare WAF**: managed ruleset con override per regola, eventi di
  sicurezza con richiesta dettagliata, security level, rate limiting, bot score.
- **AWS WAF**: rule group, count vs block, sampled requests, regole basate sul
  tasso.
- **Imperva, F5, FortiWeb, Barracuda**: learning mode, virtual patching,
  liste di eccezioni, analytics degli attacchi e reportistica.
- **Akamai, Sucuri**: dashboard eventi e protezione chiavi in mano.

## Rischi e mitigazioni

| Rischio | Mitigazione |
|---|---|
| Risorse limitate sull'hardware più debole | Coraza, limiti connessioni, default Detect, misura in Fase 0 |
| Falsi positivi che rompono un servizio | Detect-only, paranoia 1, eccezioni testate, corpus legittimo |
| Lockout della UI amministrativa | WAF sulla UI solo in Fase 4, bypass documentato |
| Complessità TLS | rinviata alla Fase 4 con ACME |
| Superficie di attacco del proxy | utente dedicato, config generata, aggiornamenti, no segreti |
| Divergenza documento/runtime | stessa disciplina degli altri servizi: fonte unica, build verificata |

## Criteri di accettazione

- Detect-only per 30 giorni su almeno un servizio reale senza falsi positivi
  bloccanti.
- Block con trial e rollback automatico verificati.
- Nessuna modifica al traffico dei servizi non WAF.
- RAM aggiuntiva < 100 MB e CPU < 5% a 10 Mbps HTTP.
- `check_repository` e test verdi; documentazione e matrice di parità aggiornate.
