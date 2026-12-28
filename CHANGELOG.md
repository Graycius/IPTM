# Modifiche in attesa di rilascio

- Il ripristino QoS DSCP attende netfilter e la guardia IPTM all’avvio. L’ordine vale anche per le unità QoS precedenti quando la guardia viene aggiornata. La migrazione conserva le unità personalizzate. [Verifica dopo il riavvio](docs/BOOT_CONNECTIVITY_RECOVERY.md#qos-and-firewall-ordering).

# IPTM 7.1.13 — 27 dicembre 2026

- La guardia di avvio verifica il percorso LAN e WireGuard, i selettori NAT e le catene FORWARD prima del ripristino. Evita di sovrascrivere le regole attive di Docker e CrowdSec.
- Ridotte le letture IPSet quando tutti i set richiesti sono già disponibili. Gestito il caso di kernel senza IPv6.
- Il profilo DNS a tre livelli gestisce il conflitto con la zona radice DoT di DietPi quando si riapplica il profilo. Backup privati e ripristino in caso di errore.
- Diagnostica degli ultimi cinque avvii con test separati UDP e TCP. Il blocco di un dominio da parte di Pi-hole viene distinto da un timeout.
- Il collaudo di rete fisica resta a carico dell’ambiente di installazione. Vedere la [guida di verifica](docs/BOOT_CONNECTIVITY_RECOVERY.md).

# IPTM 7.1.12 — candidato QA

- Corretto il campo di disattivazione 2FA nella pagina Sicurezza; eliminazione delle chiavi temporanee scadute.
- Export DNS cifrato: controllo dell'esito prima del download, limite di tempo per lo snapshot SQLite e gestione di `proc_open` disabilitato.
- Tempi massimi per la configurazione e la compilazione locale su Atom.
- Verifica abbinata con il candidato MailGuard 4.4.21. Gli archivi precedenti rimangono invariati.

# IPTM 7.1.12

- L'avviso di reset non è più attribuito a un aggiornamento: indica l'azione esplicita e la data.
- Il setup di primo accesso è rifiutato quando esiste già una configurazione (settings.json): non può sovrascrivere impostazioni e utenti.
- File dati illeggibili o non validi (settings.json, users.json) mostrano una pagina diagnostica con proprietario, permessi, comandi di correzione e ripristino dai backup.

# IPTM 7.1.10

- `raw_invalid` ora aggiunge davvero il DROP dei pacchetti INVALID nella tabella raw prima del tracking, invece di limitarsi a un avviso; il DROP in filter resta come difesa in profondità.
- Aggiornate le descrizioni dell'opzione nella UI e nell'import delle regole.

# IPTM 7.1.9

- Gestore della lista bianca IP nella vista CrowdSec Allowlist (IPTM + decisioni allow separate).
- SNI: resolver DoH noti, alert JA3/JA4, modalità DROP con eccezioni e metadata per CrowdSec.
- Riepilogo TLS/SNI per client e tabella delle regole IPTM scattate; limite ai metadata EVE.
- Installazione e rimozione degli asset IPTM per CrowdSec da UI e helper.
- Pagina Genietto: configurazione dei componenti e guida d'uso.

# IPTM 7.1.8

- Aggiornamenti solo da file: rimossi il feed firmato e la verifica della firma Ed25519. Resta l'upload dello ZIP con SHA-256 atteso facoltativo.
- Rimossi anche il download da URL e le chiavi pubbliche di aggiornamento.

# IPTM 7.1.7

- Interfaccia più semplice: liste di blocco consigliate preselezionate, preset ampliati, chiave API IA incollabile con riconoscimento del fornitore, indice della pagina riparato e testi più chiari.
- Aggiornamento e setup condividono la stessa build. MailGuard resta alla versione 4.4.18.

# IPTM 7.1.6

Aggiornamenti verificati, HTTPS lighttpd opzionale, Suricata, Genietto e interfaccia aggiornata.

# IPTM 7.1.5 · Azioni pronte dall’analisi dell’Advisor

- Nella pagina Analisi intelligente la sezione **Azioni pronte** collega i risultati rilevati (DNS, VPN, IDS, Docker, traffico bloccato) alle protezioni già previste da IPTM, quando risultano applicabili e non ancora attive. Nulla è preselezionato né eseguito da solo.
- Ogni azione si può preparare in bozza oppure preparare e provare con ritorno automatico. La prova richiede una conferma esplicita, ora verificata anche dal server.
- La pagina Consigli offre lo stesso percorso «Salva e prova con ritorno automatico» con conferma.
- Aggiornamento e setup condividono la stessa build. MailGuard passa alla versione 4.4.16.

# IPTM 7.1.4 · Persistenza IPSet e direzione delle liste

- La conferma ignora le sole voci del registro assenti dal kernel e inutilizzate. Le regole IPv4 e IPv6 e le dipendenze degli aggregati restano vincolanti.
- Togliendo Attiva e salvando la bozza, Ingresso e Uscita restano deselezionati. Una lista attiva richiede una direzione esplicita.
- Spamhaus ha [unito EDROP a DROP](https://www.spamhaus.org/resource-hub/network-security/spamhaus-drop-and-edrop-to-become-a-single-list/). EDROP resta visibile se già attiva. Nessuna migrazione automatica delle regole.
- Aggiornamento e setup condividono la stessa build. MailGuard rimane alla versione 4.4.14.

# IPTM 7.1.3 · candidato per il collaudo DietPi

- Nuova versione per aggiornare la 7.1.2 senza sostituire i file della release attiva.
- Guida in ogni vista, ricerca per programma e porta, profilo Vaultwarden (Bitwarden) sulla porta TCP 8001 limitato alla LAN.
- Il pannello invia lo ZIP direttamente al programma di installazione. Non occorre inserire codici o scaricare altri file.
- Genietto continua a rispettare i limiti di memoria e le operazioni in corso.

# IPTM 7.1.2 - candidato correttivo

- Identita numerica nuova per aggiornare 7.1.1 senza riparare la release attiva.
- Manifest e percorsi allineati; controlli del Native Update invariati.
- Solo collaudo isolato, nessuna certificazione di produzione.

# IPTM 7.1.1 — revisione di affidabilità (QA)

- Autenticazione: contatori IP e account separati; account inesistenti non consumano lo spazio dei contatori account. Una sola verifica costosa per richiesta di autenticazione.
- Simulatore: OUTPUT locale non produce verdetti downstream quando raw/mangle OUTPUT non sono modellabili; mangle POSTROUTING esplicitamente indeterminato se non banale.
- Audit: bozza IPv6 analizzata indipendentemente da una simulazione precedente, confronto con il kernel e riscontro di divergenza.
- Pulizia manuale Genietto: registro di intento obbligatorio prima della modifica della bozza, backup e rollback invariati.
- HTTP e aggiornamento HTTP invariati; nessuna modifica LDAP, dipendenza o pacchetto storico. Collaudo fisico ancora richiesto.

# IPTM 7.1.1 — persistenza consultiva Genietto (QA)

- Checkpoint FILTER facoltativo su disco, autenticato e legato al codice, account, impostazioni e policy; riuso dopo nuovo preflight identico anche dopo riavvio, scadenza fissa 24 ore. Slot unico cancellabile. Non conserva autorizzazioni al trial.
- Budget temporale cooperativo tra regioni e misurazione del tempo per passata; il budget di operazioni resta attivo. Un controesempio FILTER blocca le ottimizzazioni dichiarate equivalenti.
- Confronto consultivo di una connessione esistente TCP ESTABLISHED / UDP ASSURED in zona zero, IPv4/IPv6, entrambi i versi FORWARD: riuso binding DNAT/SNAT e lookup corrente con mark/TOS ipotetici, non inferisce nuove traduzioni.
- Nessun nuovo demone; non è una simulazione stateful completa né un benchmark del gateway.

# IPTM 7.1.1 — estensione Genietto, candidato QA

- Piano ragionato per problema: riscontri, proposte native, singole opzioni e gruppi, dipendenza anti-lockout e verifica dei servizi.
- Ridondanze manuali individuali o per catena: solo copertura plain ACCEPT dimostrata; revisione esatta, test nativo, backup e bozza; nessuna modifica automatica.
- Confronto simbolico FILTER IPv4/IPv6 per classi di equivalenza, con controesempi, UNKNOWN e budget; ripresa manuale della stessa anteprima web, legata al boot. L'anteprima delle opzioni native resta IPv4.
- Modello consultivo di dipendenze del gateway con distinzione impostazioni, fotografie, campioni e misure. Non dimostra lo stato completo dei servizi o il percorso reale stateful.
- Core MailGuard pubblicato invariato. Candidato non collaudato sul gateway fisico.

# IPTM 7.1.1 — candidato QA locale

- Simulazione AUTO ingresso IPv4/IPv6: lookup delle tabelle attuali dopo DNAT per attivo e bozza separatamente.
- Replay limitato raw/mangle: MARK, TOS e DSCP numerici, con mark e TOS iniziali ipotizzati a zero; target non modellati e fotografie incomplete restano UNKNOWN.
- Audit consultivo: correlazione del campione AUTO recente solo con digest di entrambe le policy e stesso boot; identificativi delle evidenze.
- Nessun cambiamento autonomo di regole, route o servizi; nessun processo residente aggiuntivo.
- Non pubblicato: collaudo fisico e suite CI integrale ancora necessari.

# IPTM 7.1.0 — candidato QA Genietto 2.0

- Riutilizzo delle fotografie NAT/filter e dei risultati consultivi.
- Ripresa facoltativa con il timer esistente; nessun nuovo demone.
- Evidenze correnti, trial e rollback restano obbligatori.
- Candidato non pubblicato; collaudo fisico ancora necessario.

### Genietto: percorso unico semplificato

- Un solo accesso dall’Advisor, scelte raggruppate prima dei dettagli, riscontri e copertura espandibili. La verifica resta separata dal trial; configurazione avanzata preservata.
- Modifiche di policy bloccate se la rigenerazione iniziale non coincide con la bozza o se il confronto ordinato non è integralmente disponibile.

### Estensione audit Genietto (candidato)

- Report per problema: evidenze, proposta, risultato atteso, vincoli e collegamento alla configurazione. Confronto bozza/kernel, IPv6 se disponibile, NAT, topologia, prestazioni e osservazioni.
- Gruppi selezionabili di compattazione per servizi, software, discovery e DNS oltre a WireGuard; eliminazioni solo in sezioni gestite e con prova conservativa. Nessuna modifica automatica del firewall.

## 7.0.35 — Genietto, ridondanze semantiche supervisionate

- Analisi di inclusione conservativa delle autorizzazioni IPv4 WireGuard generate; preselezione delle opzioni dimostrabili, bozza verificata, trial e rollback espliciti. Nessuna applicazione autonoma.
- Rifiuto di differenze estranee alla sola eliminazione provata; hash della bozza candidata verificato nuovamente prima del trial.

## 7.0.34 — Genietto Core 1.1.0

- Priorità consultiva delle evidenze ricorrenti, solo da memoria locale già salvata. Confidenza, firewall, QoS e DNS invariati.
- Validazione conservativa del nucleo comune; nessuna azione automatica nuova.

## 7.0.33 — Genietto, candidato

- Memoria aggregata automatica a fine osservazione, solo con consenso per sessione.
- Protezione facoltativa dell'osservatore sotto pressione RAM critica; nessuna modifica a firewall o servizi.
- Ripresa dopo boot invariata e separatamente autorizzata; guida locale semplificata.

## 7.0.32 — Genietto Core 1.0.1, system assurance

- Recupero avvio temporaneo, blocco con aggiornamento pendente, confine root e validazione rigorosa delle evidenze.

## 7.0.32 — Genietto Core

- Broker consultivo MailGuard, nessuna modifica al provider selezionato, modello temporaneo e lock comune.

## 7.0.32 - Genietto: intelligenza nativa

- Apprendimento incrementale, correlazioni, memoria locale facoltativa, feedback, proiezioni condizionali e profili dispositivi; nessuna modifica automatica del firewall.

## 7.0.32 - Ripresa facoltativa osservazione dopo il boot

- Checkpoint temporali e statistici, ripresa manuale o automatica autorizzata per sessione; nessuna richiesta IA automatica.

## 7.0.32 - Analisi intelligente: risultati e copertura

- Risultati nativi in evidenza, guida operativa, raccomandazioni ordinate per confidenza, dettagli tecnici secondari e aggiornamento automatico prudente della schermata durante attività.
- Distingue assenza di proposte, sorgenti mancanti, campioni parziali e raccolta interrotta. Copertura per ambito e nuovi contatori memoria/Conntrack; rapporti precedenti leggibili senza inventare metriche.
- Nessuna modifica automatica al firewall, blacklist, VPN, QoS, DNS o servizi; seconda opinione IA sempre esplicita e facoltativa.

## 7.0.27 - SHA-256 manuale facoltativo

- Aggiornamenti URL e console, modelli GGUF, runtime AI e Zapret: impronta esterna facoltativa. Se fornita deve corrispondere.
- HTTP senza impronta richiede conferma esplicita di provenienza; manifest, hash interni, digest catalogo e protezioni transazionali invariati.
- Nessuna modifica alle regole firewall.

## 7.0.26 - Validazione versione Native Update

- Identificatori numerici canonici, componenti limitate a cinque cifre e rifiuto delle versioni con zeri iniziali.
- Nessuna modifica funzionale al generatore firewall, alle blacklist, al motore AI o alle configurazioni dei servizi.
- Il passaggio alla 7.0.26 usa il worker precedente; la validazione piu rigorosa opera nelle transazioni successive.

## 7.0.25 — Rollback cache and supply-chain assurance

- Registrazione dello ZIP di rollback soltanto dopo commit riuscito; errore di cache post-commit separato dall'esito dell'aggiornamento.
- Lettura privata, limitata e senza link degli archivi locali; verifica della versione interna prima del rollback.
- Pulizia automatica: verifica aggiuntiva contro mount/bind mount, enumerazione limitata per la verifica forzata.
- Nessuna modifica alle regole firewall, blacklist, runtime Atom o limiti hardware. L'updater corretto protegge le transazioni successive alla sua installazione.

## 7.0.24 — Update durability and fault-injection assurance

- Native updater: sincronizzazione dei file e delle directory immutable prima della pubblicazione e prima del cambio loader/helper; sincronizzazione delle directory coinvolte nella rename/exchange.
- Se il commit restituisce errore dopo la scomparsa del journal, conserva la release pubblicata e segnala esito incerto invece di scambiarla con una precedente non più recuperabile.
- Nessuna modifica alle regole firewall, blacklist, runtime Atom o limiti hardware. L'updater corretto protegge le transazioni successive alla sua installazione; il passaggio da una versione precedente è eseguito dall'updater già installato.

## 7.0.23 — Assurance hardening

- GGUF: controllo intestazione v2/v3, conteggi e dimensioni minime; verifica anche sul file copiato. Modelli preesistenti non validi rimangono rimovibili, ma non avviabili. Non costituisce validazione integrale dei tensori o certificazione del modello.
- Upload: annullamento anche senza archivio modelli valido; verifica spazio su filesystem distinti. Cambio configurazione bloccato durante osservazione/richiesta/upload; importazione console coordinata con tutti i processi Advisor.
- Osservazione: finestre journal includono la parte frazionaria dell’ultimo secondo. Recupero UI quando lo stato non è disponibile.
- Runtime gestito: ulteriori restrizioni systemd. Il collaudo di queste nuove proprietà sul gateway resta necessario.
- Nessuna modifica al generatore firewall, alle blacklist, ai limiti RAM/CPU o al binario Atom incluso.

## 7.0.22 — Selettore IA sempre visibile

- Configurazione IA all’inizio della pagina, menu non più nascosto in un riquadro chiuso o durante le attività. Salvataggio sospeso durante attività incompatibili, con indicazione del motivo.
- Catalogo locale, importazione GGUF e binario, provider e protocolli invariati.

## 7.0.21 — Gestione motore locale accessibile

- Pannello locale prima dei rapporti, indipendente dal provider selezionato. Catalogo e importazioni sempre visibili; operazioni incompatibili disabilitate con motivo e controlli di arresto/annullamento.
- Installazione e ripristino esplicito del runtime Atom incluso; caricamento browser di runtime ELF amd64 fidati con controllo strutturale e SHA-256, staging privato, sostituzione atomica senza esecuzione durante l'importazione. Nessuna modifica ai modelli installati.
- Upload GGUF a blocchi, nome suggerito dal file, catalogo selezionabile, preparazione Q4 in un clic e download personalizzato. Mantiene limiti di risorse e soglia RAM per avvio; nessuna apertura firewall o modifica blacklist.
- Test offline backend e browser (risposte HTTP simulate), non installazione fisica sul gateway. Un binario esterno deve rispettare le opzioni del server e la CPU; l'integrità non ne certifica la compatibilità o l'affidabilità.

## 7.0.20 — Consolidamento e audit di regressione

- Gestione transazionale degli upload GGUF a blocchi: stato esplicito, annullamento anche di metadati corrotti/orfani, permessi verificati, blocco delle operazioni incompatibili e di Native Update in presenza di upload incompleti (dal nuovo updater). Nessuna esposizione di token di upload o digest atteso nello stato UI.
- Correzione del catalogo diagnostico: 14 opzioni complesse (8 tipi) verificate tramite i validatori PHP effettivi su fixture fisse positive e negative, senza interagire con il kernel.
- Rifiuto del parere IA su osservazioni senza alcuna fonte valida; mantenuta l'autorizzazione esplicita sul riepilogo. Messaggi HTTP JSON coerenti su errori di autorizzazione, CSRF, concorrenza e upload.
- Procedura cumulativa da 7.0.8 con transazione ponte 7.0.17 e transazione finale, oppure diretta da 7.0.17/18/19; istruzioni console corrette. Fermare attività IA e annullare eventuali upload incompleti prima di aggiornare dalla versione precedente.
- Nessuna modifica al generatore firewall, alle blacklist, al runtime Atom o alla politica delle firme. Audit offline e test mirati, non certificazione del kernel o del gateway reale.

## 7.0.19 — Advisor configurazione guidata

- Tre percorsi: nativo, modello gestito, servizio remoto; campi adattivi e azione di preparazione del modello consigliato.
- Aggiunta di modelli GGUF da file browser a blocchi (1 MiB, SHA-256 atteso, 256 MiB/file) o URL HTTPS Hugging Face diretto con digest (128 MiB). Nessun caricamento di codice eseguibile.
- Connettori generici IPv4 privato/loopback per API compatibile OpenAI o Ollama con porta configurabile e chiave Bearer legata alla destinazione. Nessun redirect o proxy, consenso e anteprima invariati.
- Nessuna modifica alle blacklist, ai generatori firewall o al binario Atom. Nessun avvio automatico; limiti risorse invariati.

## 7.0.18

- Cumulative upgrade from 7.0.8 using two validated native transactions in one console bundle; old ZIP parser cannot accept ELF.
- Encrypted host configuration backup includes only validated non-secret Advisor configuration; older host inventories remain readable.
- Include Docker-only sessions in Conntrack sampling; preserve all firewall policies.
- Record completed GGUF and systemd smoke tests in runtime notices. No automatic model startup or change to blacklists.

## 7.0.17 — Advisor: osservazione e confronto avanzati

- Bounded read-only IPv4 hash:ip/hash:net IPSet membership probes; unsupported set types, predicates and targets remain unknown. No list mutations. Manual hypothetical NEW packet comparison between live and draft: known fixed DNAT/SNAT, original tuples, filter chains and MASQUERADE label. Operator supplies post-routing interfaces and filter hook; no full routing/raw/mangle/IPv6 simulation or guarantee of reachability.
- Conntrack NAT observations and bounded per-neighbour/MAC sample profiles, local only. Sample parsing and replay in a fixed unprivileged UID/GID 65534 child, no supplementary groups, no capabilities, no new privileges. Collector still owns journal aggregation and timing; observation inherits resource and network restrictions. CAP_NET_RAW retained only in the privileged collector for iptables-legacy reads.
- Local backup/restore of nonsecret provider configuration. Fixed GGUF catalog, explicit admin UI or root-console download, HTTPS restricted to official HF domain suffixes, pinned SHA-256, size/time/storage bounds, no proxy or automatic startup. No credentials in backup; no system-wide backup integration. Download unit participates in update/rollback busy checks.
- Real Q4_K_M inference/authentication passed with the exact bundled runtime under QEMU qemu64 (run 49605552333, VmHWM 216076 KiB). Independent Linux fixture passed HTTPS model retrieval, isolated legacy firewall/IPSet reads with CAP_NET_RAW, UID/capability separation, authenticated inference and systemd resource caps (run 49607899641). Q5_K_M and physical Atom N450 not inference-tested. Models not bundled. No policy generation, NAT, blacklist, GeoIP or firewall changes; no new permanent daemon.

## 7.0.16 — Advisor: percorso filter IPv4 conservativo

- Replay INPUT/FORWARD/OUTPUT for observed IPv4 log tuples, hypothetical NEW/ORIGINAL, following known user chains, RETURN and base policies with bounded traversal. Unknown predicates/targets (including IPSet membership, NAT tuples, MAC and TCP flags) remain unknown. No historical causality or reachability proof. Local-only evidence, no new export fields.
- Same runtime and resource limits; no policy generation, NAT, blacklist or firewall changes. No real host test, full NAT simulation or proposal application.

## 7.0.15 — Advisor: replay limitato delle guardie VPN e copertura delle fonti

- Read-only replay of observed VPN tuples as hypothetical NEW IPv4 TCP/UDP packets inside the three managed peer guard chains; unknown predicates/jumps fail to unknown, RETURN is not ACCEPT for the full firewall. No automatic changes, no NAT/IPSet/CrowdSec simulation, no historical causality claim.
- iptables-save -c snapshots, stable structural digest excluding counters, terminal DROP deltas only across comparable snapshots; reset detection is best effort. Local coverage diagnostics, no additional exported fields. Only observe firewall when relevant areas selected.
- Same bundled runtime and resource limits; no change to blacklist, firewall generator, NAT or security policy. Target-host validation and separate privileged collector remain pending.

## 7.0.14 — Intelligent Advisor Hardened

- Analisi strutturale conservativa delle forme note generate da IPTM: scope LAN Docker verificato, ordine INPUT e salti MAC diretti, tuple Conntrack IPv4. Non è un interprete completo delle regole o una prova della raggiungibilità effettiva. Campioni EVE periodici e indicazione di dati parziali; nessun payload.
- Riepilogo IA visibile prima dell’invio, consenso vincolato a digest di dati e motore, nuovo consenso se cambiano; nessun segreto o identificativo nel riepilogo. Interruzione esplicita della richiesta locale; una richiesta già trasmessa non può essere ritirata. HTTP per inserimento chiavi resta disponibile, non cifrato.
- llama-server gestito con chiave temporanea via systemd LoadCredential, modalità offline, interfaccia web e proxy MCP disabilitati; strumenti generativi non abilitati. Conservato esattamente il binario 7.0.13. Nessun avvio automatico; verifica effettiva della sandbox e inferenza GGUF sul gateway ancora necessarie.
- Limite modelli 8 file / 512 MiB complessivi, riserva spazio 128 MiB durante importazione, rimozione amministrativa esplicita. Scadenza rapporti inattivi dopo 14 giorni alla successiva apertura Advisor, non cancellazione periodica in background.
- Lock condiviso con Native Update; blocco delle successive migrazioni e rollback quando una delle tre unità Advisor è attiva. Prima di installare 7.0.14 arrestare manualmente tutte le attività Advisor (il parser 7.0.13 non contiene il nuovo preflight). Politica firme invariata, nessuna nuova chiave richiesta.
- Sandbox osservazione con AF_INET per lettura iptables-legacy, mantenendo IPAddressDeny=any, divieto bind e limiti di memoria; il worker conserva CAP_NET_ADMIN per letture, separazione raccoglitore/analizzatore non completa. Nessun cambiamento del generatore firewall, delle blacklist o delle policy di rete.

## 7.0.13 — Runtime llama.cpp Atom N450 incluso

- Includes the exact tested GitHub Actions artifact executable, upstream commit ca09e073df9866eed711ddaa029a3d1dd7ca34d0, run 49596683632; SHA-256 9e82ad45828321baa850cc571de05b6c5e5f43d692d1632f399d5347de39ba87. CPU-only x86-64 baseline, no AVX/AVX2/FMA/F16C/BMI2/SSE4; Wuffs architecture-specific code and miniaudio AVX2 disabled. Disassembly audit and QEMU restricted CPU --version/--help passed. A CPUID-gated audio LZCNT path remains. Dynamically links system C/C++ runtime; GLIBC_2.38 required. No real N450 or GGUF inference test.
- Requires the 7.0.12 bridge parser. Optional admin install via System > Analisi intelligente > Motore locale gestito > Installa motore Atom incluso. No auto-start or model download; GGUF weights must be imported separately. No firewall, blacklist, VPN, NAT, DNS or CrowdSec changes.

## 7.0.12 — Bridge Native Update per runtime Atom

- Supporto strettamente limitato ai due membri opzionali `extensions/llama_server.bin` (ELF amd64, massimo 32 MiB) e `extensions/llama_notices.txt`, solo dalla 7.0.13; obbligatori insieme, hash nel manifest; limite ordinario invariato, nessuna esecuzione automatica. Il limite di trasporto web di 8 MiB non cambia. Importazione amministrativa esplicita, senza percorso o digest controllato dal browser, riuso della copia atomica esistente. Nessun modello o runtime incorporato in questa release ponte.
- Compilatore: esclusioni Wuffs e miniaudio oltre ai flag CPU. Non sostituisce un collaudo del binario reale. Nessuna modifica alle regole firewall, blacklist, DNS, NAT, WireGuard o CrowdSec.

## 7.0.11 — Advisor Atom and optional API keys

- Admin-only POST save, replace and delete API keys with existing CSRF validation, explicit warning and confirmation, no secret echo or argv transmission. HTTP is not encrypted and allows interception/modification of credentials or session; prefer a trusted SSH/WireGuard tunnel. Root-private 0600 store unchanged (not encrypted at rest). External APIs use TLS and existing consent/aggregate-only prompts. Do not enable HTTP request-body or sudo stdin logging for credential submission.
- Optional guided llama.cpp build from administrator-verified local source, non-root, single compilation job, conservative x86-64 baseline and Atom tuning, disabling AVX/AVX2/AVX512/SSE4/FMA/F16C/BMI2, CPU variants, accelerators and automatic dependency fetches. Compile command audit and --version test on build host; not a certification of all target instructions. Source tarball could not be retrieved in packaging environment; real llama.cpp binary and model weights are not bundled. No automatic APT or network installation. The compiler profile was tested on a small C program, not llama.cpp itself.
- Interactive root-console import of explicitly verified amd64 ELF runtime and GGUF models (SHA-256, bounds, no symlinks, atomic replacement). Web UI shows installed model IDs, permits selecting and starting a transient loopback-only llama-server as DynamicUser with requested 512 MiB memory, no swap, one thread, 50% one-core quota, 30-minute cap. Refuse start below 768 MiB available, reject port conflicts and simultaneous native observation. Remote LAN Ollama/llama server support remains optional. Longer timeout and shorter local response limit. Systemd enforcement and actual inference require a target-host test; no third-party binary has been executed by IPTM tests.
- Native observation records an initial live firewall snapshot from the control process if available before entering its restricted worker; if subsequent reads fail, report explicitly labels baseline-only firewall evidence. Six-hour default retained. No automatic observation or model installation. No changes to firewall generator, blacklist, CrowdSec, WireGuard, DNS, NAT or IoT policies.

## 7.0.10 — IPTM Intelligent Advisor

- New admin-only System > Analisi intelligente page, native read-only observation from conntrack snapshots, firewall rules, bounded kernel journal windows, resource counters, qdisc snapshots and a final bounded Suricata EVE sample. Incremental flow statistics and explicit confidence, local destination evidence, configuration links, no automatic changes. Observation sources may be missing or partial; not a full packet trace, DNS resolver audit or semantic firewall proof.
- Optional fixed-endpoint HTTPS Groq, Gemini, Mistral, OpenRouter (free model identifiers only), OpenAI adapters; quotas and privacy depend on the provider. Optional Ollama and llama.cpp server, IPv4 loopback or trusted RFC1918, selected model already installed; no automatic installation or model pull. Manual GGUF import instructions. No provider request without explicit consent; synthetic connection test separate from report review.
- Root-only interactive SSH API key entry, mode 0600 outside web settings. Stored unencrypted on disk; never include keys in report or log. External prompts contain bounded aggregate counts and ports only, not IPs, MACs, domains, raw logs or configuration. Provider responses are untrusted escaped text. TLS verification, no redirects or proxy inheritance. Local HTTP links are not encrypted; use trusted host/network.
- Bounded transient systemd workers, no persistent daemon, observation network denied, 128 MiB memory and 10% single-CPU quota requested for workers. Local LLM admission requires 768 MiB available on loopback; model server resources are not controlled by IPTM. One report retained until replacement or administrator clear. No changes to firewall generator, blacklist, CrowdSec, WireGuard, DNS, NAT or IoT settings. No live gateway or real provider trial performed by offline packaging.

# IPTM 7.0.9 — 2026-12-15

Aggiornamento dalla 7.0.8. Composizione guidata della policy Docker dedicata: sorgenti LAN verificate e peer IPv4 esclusivi già salvati, pubblicazioni rilevate, passaggio esplicito da inherit, aggiunta senza cancellare righe esistenti. Nessuna autorizzazione INPUT creata. Correzione del collegamento dalla pagina router in modalità dedicata. Compilazione delle sole autorizzazioni Docker effettivamente selezionate in modalità dedicata, unione degli intervalli adiacenti/sovrapposti senza ampliare l’insieme delle porte e conservando esclusione API TCP 2375/2376. Eccezioni UDP discovery e relay per MAC tramite il meccanismo preesistente: solo preparazione del campo, nessun ACCEPT aggiunto, limite 12. Diagnosi statica IoT ampliata; avviso sul conflitto tra discovery e isolamento locale. Preset facoltativo per limitare LOG-DROP a 20/sec burst 40; nessun cambiamento ai valori già salvati o ai log blacklist. Nessuna modifica automatica ai profili, al filtro reverse LAN, ai blocchi DoT/QUIC, alle blacklist, al blocco geografico, a CrowdSec, a NAT o DNS. Verificare le porte Docker anche da LAN e applicare con trial. Non è una prova della disponibilità cloud Dreame.

---

# IPTM 7.0.8 — 2026-12-15

Aggiornamento dalla 7.0.7. Internet TCP/UDP completo per singolo peer IPv4: scelta in evidenza e pulsante dedicato in modalità esclusiva, con visualizzazione separata della configurazione caricata e delle porte scelte nel modulo. Nessuna migrazione automatica o modifica di peer esistenti, LAN, gateway, Docker o cloud exceptions. Utilizza il generatore già presente (range espliciti 1:65535 per TCP e UDP); rimangono i limiti sulle reti private, le autorizzazioni NEW e la precedenza delle restrizioni globali. Correzione SMTP: in modalità esclusiva TCP 25 nel profilo (anche tutti i protocolli) non genera più una deroga implicita al filtro SMTP; rimangono valide le eccezioni esplicite egress_allow. La modalità compatibilità è invariata. Diagnosi delle porte 13267/TCP, 9266/TCP e 9253/UDP senza attribuzione automatica a un'applicazione. Blacklist e geo-block invariati: nessuna eccezione, modifica di set o bypass. NAT, DNS, IoT, CrowdSec e WireGuard invariati. Salvare e applicare con trial da LAN; la disponibilità effettiva dei servizi cloud rimane da verificare.

---

# IPTM 7.0.7 — 2026-12-15

Aggiornamento da 7.0.6. Preset espliciti IPv4 per smartphone e Dreame TCP 19973, con variante MQTT 1883 non cifrato. Pulsante per aggiungere solo 19973 senza sostituire le porte esistenti. Eccezioni cloud IPv4: peer, indirizzo pubblico singolo, protocollo, porta singola; massimo 64; richiedono modalità esclusiva e Internet attivo. Passano per guardia e autorizzazioni tardive, non derogano ai blocchi globali o alle blacklist. Rimozione inclusa nel piano di revoca conntrack mirato già esistente (limiti e servizi esclusi invariati). Diagnosi log porta 19973. Nessuna modifica automatica ai profili salvati, a NAT, DNS, MTU, isolamento MAC IoT, Docker, CrowdSec, relay, blacklist o WireGuard. IP cloud dinamici: eventuali eccezioni vanno verificate; il profilo generale non è una whitelist di applicazioni. Collaudo gateway e browser necessario.

---

# IPTM 7.0.6 — 2026-12-15

Aggiornamento nativo da 7.0.5. Nessuna modifica automatica ai profili salvati, a Docker, IPSet, blacklist, NAT, DNS o MTU.

- VPN esclusiva IPv4: REJECT immediato per nuove richieste TCP/UDP 853 locali non autorizzate se il blocco DoT è attivo. Eccezioni e porte locali esplicitamente autorizzate conservate; non modifica l'autorizzazione dei flussi. Blocchi globali FORWARD invariati.
- Wizard: profilo smartphone con 5222 e MQTT TLS; preset IoT esplicito con MQTT 1883 non cifrato, avvertimento, pulsante aggiunta 5222 senza sostituzione delle altre porte. Il preset selezionato evita UDP 443 se il blocco globale QUIC IPv4 prevale. Nessuna riscrittura su caricamento. UDP 80 non aperta.
- Eventi firewall: riepilogo dei DROP WireGuard IPv4 per peer, percorso e porta, con indicazioni non vincolanti; campione storico limitato, nessuna attribuzione certa alle app e nessuna modifica automatica.
- Ottimizzazioni esistenti: stato configurato e percorso collaudo IPSet isolato più visibili; chiarimento separazione Docker e link dalla pagina VPN. Nessuna attivazione automatica; i feed devono essere popolati prima di aggregarli.
- Non introduce nuovi processi residenti, non riduce i limiti di log globali e non modifica revoca conntrack, CrowdSec, relay IoT o MailGuard. Nessuna promessa di prestazioni o stabilità senza prova sul gateway.

Verifiche offline: 33 assert PHP su guardie, integrità, rigenerazione, diagnosi eventi e combinazioni con ottimizzazioni facoltative; lint dei sorgenti e validazione del pacchetto nativo. Nessuna prova del kernel o del browser reale in questo ambiente.

---

# IPTM 7.0.5 — 2026-12-15

Aggiornamento cumulativo nativo da 7.0.4; nessuna modifica automatica alle autorizzazioni Docker, alle selezioni delle porte Internet o ai profili IoT.

- Revoca mirata IPv4 TCP/UDP per peer esclusivi: confronta ultima configurazione confermata e nuova, solo dopo commit persistente, annullamento verificato del watchdog e conferma della revisione. Identifica la tupla originale; distingue router, LAN, Internet, reverse e DNAT verso subnet bridge Docker osservate. Nessun flush. Esclude SSH, DNS/DHCP, WireGuard, IPv6, zone conntrack non standard, NAT/topologia ambigui e altre tuple non classificabili. Richiede conntrack, massimo 32 eliminazioni e budget temporale; esito riportato nella UI. Non promette revoca di ogni sessione stabilita, né impedisce ogni possibile riapertura di una connessione in direzione inversa. Se necessario usare la gestione singola delle connessioni. Non revoca automaticamente per modifiche a policy globali o passaggio alla modalità legacy. Nessuna cancellazione in prova.
- SSH esclusivo: solo il peer che seleziona la porta SSH entra nel percorso dedicato recent/connlimit; rimosso il secondo ACCEPT generico, bloccati nuovi TCP SSH senza SYN. Integrità e precedenza verificate; SSH LAN invariato.
- Rimossi REJECT delle porte basse irraggiungibili dopo il limite esclusivo VPN e copie EGRESS irraggiungibili in DKR-PRE quando entrambe le interfacce sono non-bridge. Filtri FORWARD ordinari e Docker in uscita conservati.
- DNS Docker IPv4 facoltativo: autorizza TCP/UDP 53 dalle reti Docker al resolver LAN locale verificato e rifiuta DNS diretto dai bridge verso WAN. Configurare il resolver dei container prima di attivare. Non riscrive NAT; non copre il resolver embedded tramite host OUTPUT, DoH, driver alternativi o IPv6. Disabilitato di default; controllo di integrità e precedenza.
- Blacklist IPv4 facoltativa con esclusioni limitate a reti locali configurate/connesse e indirizzi tecnici. Le reti private remote non esenti possono essere bloccate dai feed bogon. Modalità precedente conservata di default; verifica esatta delle catene gestite in modalità locale. CrowdSec e blocco manuale indipendenti.
- Avviso esplicito quando TCP 25 è selezionata dal peer nonostante filtro SMTP; blocchi ulteriori restano attivi. Mantiene l'ordine DoT/QUIC esistente.
- NAT LAN/VPN, redirect DNS LAN/VPN e MSS invariati. Nessun cambiamento ai servizi CrowdSec, WireGuard, Suricata, relay discovery o MailGuard.

Verifica offline: 79 assert su configurazioni sintetiche, compilazione, rigenerazione, integrità e selezione delle tuple, inclusi i 42 test di regressione 7.0.4. Collaudo dinamico iptables/conntrack, continuità IoT e verifica prolungata sul gateway da eseguire; nessun test reale dichiarato. Applicare mediante trial da LAN e confermare solo dopo le verifiche di accesso.

---

# IPTM 7.0.4 — revisione incrementale 2026-12-15

- Base nativa 7.0.3 verificata. Mantiene configurazione, NAT, DNS, MSS e rollback.
- VPN: avvisi per peer sui conflitti DoT/QUIC sulle porte inoltrate, senza nuove eccezioni.
- Docker: elenco dedicato di sorgenti e porte pubblicate, distinto dai servizi INPUT. `inherit` conserva la compatibilità 7.0.3, campo vuoto nega nuove connessioni esterne ai bridge. Sorgente: IP di un peer esclusivo oppure CIDR esatto di una LAN verificata. Formato `sorgente|TCP|UDP`, `-` = nessuna porta. Nessuna apertura automatica. Il passaggio alla modalità dedicata richiede la selezione esplicita di tutte le porte Docker necessarie.
- Docker: rilevamento UI dei bridge non standard dai salti DOCKER-BRIDGE; inclusione esplicita di bridge Linux verificati, con controlli sulle interfacce fidate. Non copre automaticamente ogni driver o variazione runtime.
- IPSet MAC: riutilizzo degli stessi set immutabili per gruppi Docker, incluso isolamento DNAT; verifica di integrità, preparazione e recupero preesistenti. Opt-in invariato. Nessuna conversione automatica su hardware non collaudato.
- Restano da verificare sul gateway reale: permessi revocati nelle sessioni esistenti, altri driver Docker, DNS container, esclusioni blacklist, isolamento L2 e riduzione delle regole SSH/EGRESS. Non eseguire flush conntrack. Nessuna modifica alle policy globali DoT/QUIC/SMTP.
- Verifiche locali: test del compilatore con topologia sintetica, sintassi e manifest; non costituiscono test kernel o collaudo prolungato.

## 7.0.3 — Candidato di collaudo, 2026-12-15

- Docker: tuple DNAT centralizzate in DKR-IN, niente copie WGP-FW; ingresso solo da bridge standard, indirizzi LAN verificati e indirizzo WireGuard con peer sulla rete direttamente connessa. WAN esclusa.
- Percorso single NIC bond/eth/en: evitare doppia valutazione dei profili sul transito fisico; fallback per interfacce non riconosciute. CrowdSec non modificato.
- Docker: gruppi MAC deny-only compatti, ripristino salti blacklist e filtro egress originale dei container (DoT/QUIC/SMTP secondo impostazioni globali); nessuna nuova autorizzazione implicita.
- UI: selezione esplicita porta pubblicata e origine amministrativa LAN, genera riga servizio da salvare; nessuna ereditarietà dei permessi VPN. I servizi locali selezionati nel peer valgono anche per la corrispondente porta pubblicata.
- WireGuard: REJECT DoT/QUIC prima dello scarto terminale, eccezioni individuali preservate; TCP 5222 nei preset selezionabili, nessuna migrazione automatica; UI segnala precedenza dei blocchi.
- Test offline: 24 verifiche su modello sintetico, inclusi generazione/rigenerazione, integrità, blocco manomissioni, IPSet MAC opzionale, blacklist e DNS. Nessun test kernel/namespace o browser effettivo.
- Limiti: collaudare Portainer LAN/VPN, IoT, trial e rollback, riavvio Docker/CrowdSec e stabilità; driver Docker non standard, revoca sessioni stabilite, blacklist private e duplicazione CrowdSec non completamente revisionati.

# IPTM 7.0.2 — 2026-12-15 — candidato verificato offline

- Profilo VPN individuale: mostra le porte di gestione configurate e quelle pubblicate da Docker rilevate nel NAT; le spunte non modificano i permessi senza salvataggio esplicito. Riepilogo completo delle porte. Nessun indirizzo o porta del cliente codificato nel generatore.
- Bridge Docker standard (docker+, br-+): guardia preventiva DOCKER-USER con tuple DNAT originali e sorgenti LAN/peer verificate, DROP finale per nuove connessioni non autorizzate. Nessun ACCEPT Docker generato; la decisione finale resta al runtime Docker. Le autorizzazioni locali per porta del gateway valgono anche per eventuali pubblicazioni Docker sulla stessa porta. Non eredita permessi Internet generici. API Docker 2375/2376 non traslate.
- Protezioni FORWARD selezionate replicate sui bridge standard; verifica integrità della bozza, ordine delle guardie e rifiuto di riferimenti runtime obsoleti. Divieti INPUT espliciti o locali personalizzati sospendono le nuove autorizzazioni Docker esterne al bridge. Eventuali servizi Docker LAN/WAN prima aperti solo da Docker non sono autorizzati automaticamente; aggiungere un permesso LAN specifico per la porta host, o spuntarla per il peer. Le pubblicazioni WAN e i driver/bridge personalizzati richiedono policy dedicate.
- IoT: isolamento LAN/VPN sui flussi ORIGINAL, preservando la possibilità di risposta a richieste autorizzate; quarantena e blocco totale FORWARD invariati. Compatibilità compattazione MAC e IPSet.
- Deduplica eccezioni multicast e CIDR NAT/ceiling; logging VPN/Docker limitato quando abilitato; eccezione SMTP individuale coerente con le porte Internet del peer. Il blocco QUIC/DoT globale resta prioritario; nessuna apertura automatica.
- IPv6, DNS, QoS, CrowdSec, servizi MailGuard/Suricata, configurazioni e schema persistente invariati. Nessun riavvio del firewall introdotto dall'archivio. Rigenerare e applicare tramite trial da LAN, preservando il runtime; verificare nuovamente Docker/CrowdSec dopo riavvio e reboot.
- Limiti: non revoca connessioni ESTABLISHED già ammesse, non implementa un nuovo controllo egress generale dei container, non cambia le esclusioni private delle blacklist, non replica tutti i controlli personalizzati/temporali sui bridge. Non è un audit completo del kernel o dei driver Docker. Test offline del modello e del pacchetto, non collaudo operativo DietPi.

## 7.0.1 — candidato al collaudo VPN, 2026-12-15

- Profili WireGuard esclusivi: grant generici espliciti rimossi.
- Selettore servizi locali e sincronizzazione del profilo.
- Guardia WireGuard in DOCKER-USER; nessuna apertura automatica.
- Nessuna modifica automatica di NAT, DNS, policy IoT o servizi.
- Richiede collaudo operativo; non costituisce release stabile.

## 7.0.0 — candidato al collaudo operativo, 2026-12-14

- Consolida RC50.12 e le relative correzioni di sicurezza.
- Integrità di rete e servizi: stato MailGuard, Rspamd, Redis dedicato, Discovery e pressione host PSI.
- MailGuard 4.0.0: riduzione adattiva di nuovi lotti sotto contesa CPU o I/O.
- Nessun cambio automatico alla policy firewall, LDAP, dipendenze o HTTP.
- Versione numerica finale; pubblicazione prerelease fino al collaudo operativo.

## 7.0.0 RC50.12 (6.99.50.12) — 2026-12-14

- Security: explicit public IPC for Pi-hole and sudoers reports.
- Optional discovery 1.0.2 with specific destination sockets.
- MailGuard 3.2.4 update distributed separately; no automatic installation.
- HTTP, firewall policy, WireGuard and dependency versions unchanged.

## 7.0.0 RC50.11 (6.99.50.11)
- Security stack: TLS 1.2 minimum explicitly set, certificate and hostname verification retained (CodeQL #3).
- Pi-hole credentials: explicit public response allowlist and fixed failure message; no secret values or raw exceptions (CodeQL #1).
- Sudoers audit: sanitized fixed failure message; candidate rule metadata only, never raw sudoers lines (CodeQL #2).
- No changes to firewall generator, active rules, QoS, WireGuard permissions, discovery policy or MailGuard. Optional IoT Discovery 1.0.1 strengthens interface binding verification; no automatic installation.

## 7.0.0 RC50.10 (6.99.50.10)
- Explicit optional 11th IPv4 peer field for discovery, no implicit activation. Dedicated mDNS/SSDP/WSD INPUT grants only for opted-in peers and multicast destinations or tunnel local address; narrow LAN response ports 62090–62097 on the directly connected authorized LAN router IP. Full private LAN scope and exclusive mode required. Separate opt-in unprivileged relay installed via SSH. No service starts or live firewall changes during native update. IPv4 only; no universal multicast support.

## 7.0.0 RC50.9 (6.99.50.9)
- Explicit opt-in exclusive IPv4 per-device WireGuard grants after existing security guards, with generic VPN permissions cleared on save and suppressed during compilation. Existing profiles remain legacy until selected. Per-host Internet NAT when generic MASQUERADE is enabled. Compact wizard with Internet/LAN/router choices and manual/catalog exceptions. IPv6 remains separately managed with mandatory guard. No automatic live firewall change.

## 7.0.0 RC50.8 (6.99.50.8)
- Complete rollback cleanup: explicit migration of canonical observation, IPFIX, notification, backup and retention units, with protected backup, controlled pause and restoration of active observation workers/timers. Inactive exact-template migration also supports newer-to-older versions. Preserve unknown units, transactions, running oneshots and external dependencies.
- Explicit removal of unreferenced future release when a verified alternative older rollback ZIP remains, with fingerprint/revalidation. No automatic deletion or firewall/DNS/VPN/QoS restart.

## 7.0.0 RC50.7 (6.99.50.7)
- Editor WireGuard: schede programmi con spunte TCP/UDP per destinazione, stato Porte software separato e filtro; sincronizzazione con valori reali, duplicati e intervalli, nessun accesso aggiunto automaticamente. Rimossi esempi numerici dai placeholder e preset impliciti nei nuovi peer manuali.

## 7.0.0 RC50.6 (6.99.50.6)
- Migrazione esplicita e postinstall delle unita riconosciute anche da release numericamente superiori; conservati controlli, lock, backup e rollback. Pulizia automatica invariata; rimozione manuale di release superiori solo integre, non referenziate e con ZIP verificato.
- Editor peer: rilevamento host AllowedIPs della interfaccia configurata, scelta LAN configurate e porte dal catalogo software per ambito. Nessun permesso aggiunto automaticamente. Liste profilo suddivise in gruppi multiport, limiti globali invariati.

## 7.0.0 RC50.5 (6.99.50.5) — aggiornamento da RC50.2 originale
- Ricostruzione dalla RC50.2 allegata, SHA-256 dcc0e67c2d907676e4f99e1ecfe6295978b20ea8f6e255c0734f4abbc0ce6ca2; nessuna RC intermedia richiesta.
- MailGuard: catalogo amministrativo LAN TCP 8443 e 11334. Nessuna apertura automatica; abilitazione esplicita e perimetro originale preservato.
- WireGuard: limiti TCP/UDP Internet per peer IPv4/IPv6; profili legacy a 8 campi preservati, 10 campi opzionali, preset Web/Android/Android + IoT. Nessun ACCEPT aggiunto dalle guardie. Separazione reti locali mantenuta anche con WAN condivisa. Verifica preflight su HTTPS se autorizzato, altrimenti su una porta TCP/UDP dichiarata; le protezioni generali prevalgono sulle porte opzionali. Nessuna applicazione automatica delle regole; le sessioni stabilite non cambiano.
- IPv6 con WAN/LAN condivisa resta non supportato per l’inoltro per peer (vincolo RC50.2); nessuna disattivazione automatica. Test sul gateway necessario.

## 7.0.0 RC50.2 (6.99.50.2) — Login
- Base esclusiva RC50.1; riquadro di accesso centrato, campi a larghezza piena, layout responsive, CSS isolato. Autenticazione e generazione firewall invariate.

## 7.0.0 RC50.1 (6.99.50.1) — MailGuard
- Base esclusiva RC50 (6.99.50), nessun codice delle RC successive.
- Nuovo profilo IPTM MailGuard nel catalogo Porte software: TCP 8443, rilevamento tramite mailguardctl o unità systemd, scope amministrativo IPv4. Nessuna abilitazione automatica; accesso VPN tramite regole dedicate.
- Adeguamento riferimenti e validatori di versione per la revisione a quattro componenti; schema e logica delle altre applicazioni invariati.
- Il setup MailGuard è distribuito separatamente. Non modifica IPTM; il pacchetto nativo non installa MailGuard.

## 7.0.0 RC50 (6.99.50) — Tuya Device ID
- Validazione distinta, moduli separati, telemetria da inventario, UID facoltativo per lettura singola.

## 7.0.0 RC49 (6.99.49) - Tuya HTTP UI
- Admin-only configuration, explicit HTTP risk acknowledgement, atomic private storage, authentication test and removal. Cloud HTTPS unchanged.

## 7.0.0 RC48 (6.99.48) — EGRESS e LOG/DROP

- Riduce le esclusioni EGRESS di destinazione eliminando soltanto reti o host completamente inclusi in un'altra esclusione nello stesso blocco RETURN; nessun ampliamento degli indirizzi autorizzati. Non modifica gli ingressi, le porte o le eccezioni SMTP.
- Con logging feed IPv4 attivo e almeno tre liste non aggregate per direzione, ogni match IPSet salta a una catena terminale dedicata: LOG con 5/min e burst 10 condivisi per direzione, quindi DROP incondizionato. Contatori dei match per lista, prefisso IPTM-BL e blacklist individuali conservati. Minore granularità di logging; nessuna modifica al bouncer CrowdSec, a LOG-DROP generale o ai log finali.
- Verifica contenuto e riferimenti delle catene condivise, rifiuta collisioni con regole manuali, rigenerazione transazionale. Le bozze preesistenti non vengono automaticamente applicate o migrate; rigenerare e collaudare con watchdog.
- Collaudo statico e fixture sintetiche, non certificazione del kernel o del gateway reale.

## 7.0.0 RC47 (6.99.47) — Single-NIC, VPN, DHCP, IoT

- DHCP IPv4 su ingressi verificati: tuple UDP 67/68 prima dei salti alle blacklist feed IPTM; controlli anti-spoof, sospensioni e blocchi espliciti conservati.
- NAT generico per sorgente e uscita Internet autorizzata, escluso wg0; NAT per zona esplicito conservato. Eccezione al solo blocco SMTP per peer WireGuard autorizzati.
- Rimozione conservativa ACCEPT generati ridondanti e limiti SSH senza ingresso verificato.
- Setup: sospensione logica IPv4 di interfacce/reti secondarie (configurazione originaria conservata; nessun link down), aggregazione MAC opzionale. Validazione precedenze e membership MAC immutabile.
- Comando web amministrativo per disabilitare ICMP Redirect IPv4 persistenti, con backup e rollback sysctl; nomi interfaccia convenzionali.
- Conserva coesistenza CrowdSec RC46, policy IoT, watchdog e conferma con rollback. Test statici e fixture sintetiche; collaudo kernel e rete reale richiesto.

## 7.0.0 RC46 (6.99.46) — coesistenza CrowdSec durante Apply

- Snapshot schema 4: ammette esclusivamente aggiunte di DROP su set CrowdSec sorgente, nella catena filter/CROWDSEC_CHAIN già esistente, con bouncer iptables attivo verificato all’avvio prova e alla conferma. La baseline originale, gli agganci, tutte le altre catene e le policy restano verificati. Non accetta rimozioni, sostituzioni o target diversi; le regole dinamiche non vengono copiate nel file di avvio.
- Conserva la correzione IoT/DHCP RC44 e il watchdog. Ripristinare ogni prova pendente e avviarne una nuova. Collaudo sintetico, non verifica del gateway reale.

## 7.0.0 RC45 (6.99.45) — conferma firewall e diagnosi drift

- Impronta completa invariata; diagnosi delle catene cambiate (aggiunta, rimozione, policy, numero o ordine delle regole). I nomi sono limitati e non vengono salvati contenuti delle regole nel journal diagnostico.
- Dopo una divergenza transitoria, fino a quattro riletture a 300 ms: servono due corrispondenze consecutive con la baseline originale; nessun rinnovo della baseline o eccezione per servizi esterni. Divergenza persistente, errore di lettura o scadenza bloccano la conferma.
- Mantiene la correzione DHCP/IoT RC44. Non modifica compilatori, regole o watchdog. Non identifica automaticamente il processo responsabile né risolve modifiche persistenti non autorizzate.

## 7.0.0 RC44 (6.99.44) — continuità IoT, base 6.0.20

- Cumulativo RC43; recupera il riconoscimento DHCP delle LAN con route dirette univoche, già considerato da RC26, anche con indirizzo locale /32 esterno al prefisso dei client. Le route via gateway e quelle ambigue non autorizzano nuove interfacce. Mantiene i filtri WAN/VPN e le tuple esatte INPUT/OUTPUT UDP 67/68.
- Compilatori isolamento IPv4/IPv6 preservati; diagnostica e Tuya RC43 mantenute. Nessun ACCEPT globale, apertura WAN, disattivazione delle protezioni o Apply automatico aggiunto.
- Compatibilità strutturale con il parser 6.0.20; non è una certificazione del gateway o del campanello. Connettività reale e migrazione runtime da collaudare prima di Apply.

## 7.0.0 RC43 (6.99.43) — Tuya without repeated QR

- Direct authorized device ID query without UID, filtered battery and Wi-Fi telemetry when provided; no local keys retained. Existing authorization still required for cloud access.
- Local before/after comparison of DHCP and neighbor observations with consistent sources, no active scanning. Manual durable device ID/MAC binding in settings; never used to generate firewall rules.
- Admin-only actions; no cloud writes or automatic firewall openings.

## 7.0.0 RC42 (6.99.42) — Tuya Cloud inventory

- Administrator-only, CSRF-protected manual read-only inventory of a linked Tuya/Smart Life UID. Signed HTTPS requests, fixed regional endpoints, cursor pagination, no raw response or token retention. Cloud data is stored only in the authenticated session; the API secret can be supplied over HTTPS or provisioned in the PHP service environment (IPTM_TUYA_REGION, IPTM_TUYA_CLIENT_ID, IPTM_TUYA_CLIENT_SECRET, IPTM_TUYA_UID).
- Local MAC candidates from DHCP/ARP/NDP and existing inventory, manual diagnostic selection; no claim that cloud IP identifies the LAN device. No device commands or firewall changes. No real cloud or target-host integration test without credentials.

## 7.0.0 RC41 (6.99.41) — IoT continuity and regression diagnostics

- Preserve JSON boolean switches and normalized case-variant MAC local exceptions; conflicting duplicates do not widen isolation exceptions.
- DHCP: preserve verified shared LAN/WAN even with a stale external interface entry; exclude additional distinct Internet uplinks from DHCP rules.
- Single-device diagnostics: resolve a unique observed MAC for an IP-only query, expose ambiguity, and report cloud/IoT port configuration hints (including Tuya TLS/MQTT), without claiming a packet verdict or opening ports automatically.
- No automatic firewall application, no WAN inbound opening, no cloud-wide allowlist. Hardware, actual cloud traffic, updater activation and runtime migration require target testing.

## 7.0.0 RC40 (6.99.40) — DHCP continuity

- DHCP IPv4: combine known LAN/VLAN interfaces, exclude explicit external and VPN interfaces, validate shared uplink against local subnet.
- Generate precise INPUT and OUTPUT UDP 67/68 tuples without requiring NEW; retain existing security restrictions and settings.
- No automatic firewall apply or change to DHCP service/pools.

# RC39 (6.99.39) - diagnostica IoT globale

- Rapporto unico per tutti i dispositivi configurati o osservati: MAC, IPv4/IPv6, lease, storico locale, filtri ed eccezioni.
- Conserva diagnosi per singolo MAC/IP; acquisizione globale degli snapshot e inventario IPSet senza chiamate ripetute per dispositivo. Limiti e omissioni espliciti.
- Solo amministratore, sola lettura. Nessuna modifica alle policy.

# RC38 (6.99.38) - diagnosi regressione IoT

- Rapporto diagnostico amministratore in Zone e isolamento: lease, ARP/NDP, routing, listener DNS/DHCP, servizi, IPSet e regole attive/persistenti. Nessuna mutazione dalla diagnostica.
- Corregge lo shadowing della funzione di ricerca nel menu laterale.
- I compilatori IoT mantengono le stesse regole dei profili comparati con RC27. La causa della regressione sul gateway non è ancora identificata.

# RC37 (6.99.37) - adozione protetta servizi QoS persistenti

- Completa il passaggio del watchdog con una migrazione indipendente per i servizi accessori con riferimenti a release differenti.
- Adozione postinstall delle unità QoS inattive riconosciute, con stati stabili verificati sotto lock del motore e della policy. Nessuna cancellazione dello stato o mutazione di qdisc/firewall.
- Rifiuto di prove, recovery, topologie non verificate e personalizzazioni; backup unità e rollback della pubblicazione.

# RC36 (6.99.36) - ciclo nativo unita systemd

- Riconciliazione verificata di osservatori, notifiche e retention; nessuna attivazione implicita.
- Inventario lifecycle delle 36 unita; protezione watchdog e personalizzazioni.
- Migrazioni attive o non riconoscibili rinviate, nessuna cancellazione cieca.

# RC35 (6.99.35) — ciclo di vita dei timer helper

- Modelli nativi per devices, fqdn, lists e watch: adozione verificata delle coppie esistenti, preservando byte, pianificazione e abilitazione; coppie completamente assenti installate inattive.
- Controlli del frammento systemd effettivo, argv, drop-in e transazioni; nessun avvio, stop o riavvio dei timer helper. Ripristino delle sole nuove unità se la verifica fallisce.
- Migrazione dei tre servizi accessori QoS ufficiali e inattivi se non esistono journal di proprietà; verifica del modello completo e dei drop-in anche durante handoff.
- Failover WAN legacy distinto: conservato fino al passaggio verificato al nuovo runtime.

# RC34 (6.99.34) — bonifica e catalogo completo

- Catalogazione delle quattro coppie helper devices, fqdn, lists e watch; ruoli distinti delle 36 unità segnalate.
- Riferimenti a release obsolete: migrazione conservativa dei guard ufficiali inattivi con backup e rollback; unità personalizzate preservate.
- Protezione dei backup software ancora referenziati e scansione dei percorsi systemd aggiuntivi.

# RC33 (6.99.33) — revisione UI condivisa e collaudo di rendering

- Navigazione, ricerca multi-parola, indice sezioni, etichette e aiuti, tabelle, notifiche, schermata accesso.
- Conversione manuale: esclusione delle opzioni non configurabili dall’analisi ipotetica e errore leggibile senza conversione quando la configurazione base non è valida.
- Nessuna modifica alle autorizzazioni, alla conferma o al watchdog.

# RC32 (6.99.32) — catalogo unità, bonifica e interfaccia

- Catalogo condiviso dei servizi osservazione e inventario separato delle unità supportate.
- Evitata riacquisizione del lock software nel postinstall nativo; bridge legacy separato.
- Anteprima bonifica completa, conferma monouso, gestione rinvii e layout accessibile.
- Conservate le protezioni RC30/RC31. Nessun collaudo DietPi reale.

# RC31 (6.99.31) — NAT zone, riscontro kernel e backup configurazioni host

- Hairpin 1:1 multizona opt-in per reti connesse esplicitamente associate; nessun ACCEPT implicito.
- Riscontro positivo IPSet CrowdSec per IP singolo, distinto dall’effettiva applicazione del ban.
- Contatori: rifiuto snapshot filter incompleti e normalizzazione dell’enumerazione indipendente.
- Archivio cifrato di configurazioni host selezionate con inventario e verifica in sola lettura; CLI root, non immagine host.
- Mantiene le correzioni Apply/Watchdog RC30; aggiornamento da RC30. Collaudo DietPi e criteri residui aperti.

# RC30 (6.99.31) — correzione transazione firewall

- Lock Apply/Confirm unificato e protetto, diagnostica distinta per contesa e permessi; riparazione in-place del vecchio lock root vuoto, solo se libero e senza pending. Il guard non crea più il lock come root e non lo tronca.
- Snapshot kernel completo e stabile dopo servizi post-Apply; ordine per catena e policy preservati, contatori e ordine di enumerazione indipendente ignorati. Due letture in conferma, ultima prima della persistenza; nessun rinnovo del riferimento in conferma.
- Finestra di preparazione protetta anche per Fail2ban e servizi/hook post-Apply configurati. Rifiuto conservativo di modifiche reali e journal legacy. Watchdog indipendente invariato.
- Update cumulativo da RC27/RC28/RC29. Nessun collaudo DietPi reale.

# RC29 (6.99.29) — candidata interoperabilità e retention

- Ricevitore locale IPFIX v10/NetFlow v9 separato, template ordinari e contatori aggregati.
- Retention remota opt-in con lettura di ritorno della nuova copia e protezione delle sette più recenti.
- Pianificatore rinumerazione IPv6 PD con lifetime e transizione, non attivazione.
- Nessuna applicazione automatica delle policy; collaudo DietPi e roadmap integrale ancora aperti.

# RC28 (6.99.28) — candidate di consolidamento

- Contatori automatici: risoluzione delle impronte verso le regole live solo quando boot e layout coincidono; indicazione dell'intervallo osservato; dati delle regole non archiviati. Conservazione storico in caso di orologio arretrato.
- Recupero osservatori: rifiuto journal malformati e risposte systemd ambigue.
- Centro operativo: tabella amministrativa di stato delle unità di osservazione, IPFIX, backup e recupero; nessuna azione mutante.
- Test aggiuntivi di regressione. Nessun deploy né chiusura dei collaudi host.

# RC27 (6.99.27) - cumulative development candidate

See docs/releases/post-RC25-roadmap-consolidata.md. Not a stable 7.0.0 release.

## 6.99.25 — IPTM 7.0.0 RC25

- IPSet: attesa monotona limitata a 90 secondi sul lock di pubblicazione per preparazione MAC/aggregati, snapshot e cache; controllo pending durante l’attesa e dopo l’acquisizione. Nessun retry di operazioni mutanti; preservati lock, watchdog e insiemi già attivi. Verifica MAC in conferma con finestra di acquisizione di 8 secondi.
- Separazione della diagnostica del collaudo namespace riuscito dagli errori reali della preparazione host; codice 75 per contesa persistente, messaggi specifici per fase. Timeout PHP coordinati con probe, lock e snapshot. Correzione del budget snapshot che iniziava prima dell’acquisizione del lock.
- Update da 6.99.23/6.99.24; nessuna applicazione automatica delle policy.

## 6.99.24 — IPTM 7.0.0 RC24

- Anti-spoofing: inventario IPv4/IPv6 delle tabelle di routing non predefinite, rilevazione di percorsi sovrapposti e multipath, verifica dei vincoli espliciti prima di Apply/Confirm; rifiuto di protezioni mancanti o precedute da autorizzazioni non verificate. Conservazione dei salti verso catene di solo blocco dimostrabili. WAN IPv6 pubblica distinta verificata senza confondere ULA e uplink misti.
- Analisi semantica: prova conservativa di oscuramento mediante unione di intervalli porte, stati conntrack o flag TCP, evidenze per riga e diagnostica dettagliata delle regole non modellate. Nessuna eliminazione automatica; i predicati dinamici non costituiscono prova statica.
- Aggiornamento dalla versione tecnica 6.99.23 (RC23); nessuna applicazione automatica. Collaudo offline.

## 6.99.23 — IPTM 7.0.0 RC23

- Analisi semantica: prefissi di interfaccia con wildcard, MAC negati, alias state; motivi di esclusione, risoluzione contestuale di salti dimostrabili e barriere conservative per target opachi. Nessuna rimozione automatica.
- Architettura: lock delle bozze IPv4/IPv6 uniformati a lock protetti con timeout; scritture e rimozioni dirette bloccate in presenza del journal, ricontrollo del journal sotto tutti i lock e timeout monotono. Apply e conferma condividono la verifica delle policy gestite; confronto revisione impostazioni per entrambi i protocolli, blocco conferma su modifiche concorrenti. Gli errori di pulizia successivi al commit non causano un rollback delle sole impostazioni.
- Correzione lettura checkbox IPSet mancante; nessun cambiamento alla pubblicazione live dei set.
- Aggiornamento cumulativo RC14. Nessuna applicazione automatica.

## 6.99.22 — IPTM 7.0.0 RC22

- OUTPUT IPv4/IPv6: eccezioni TCP e UDP indipendenti, mantenimento eccezioni comuni, filtro traffico INVALID/UNTRACKED, verifica precedenza e integrità prima della prova e della conferma anche con Forza. Nessun ACCEPT implicito.
- Reset minimo conserva le restrizioni OUTPUT. Il form IPv6 rifiuta revisioni obsolete e testo di tipo non valido.
- Analisi semantica: complemento stati conntrack di base, nessuna inferenza sui flag NAT.
- Aggiornamento cumulativo RC14; rigenerare le bozze con filtri OUTPUT prima di applicare. Nessuna applicazione automatica.

## 6.99.21 — IPTM 7.0.0 RC21

- Profili individuali IPv6 con editor strutturato, indirizzi canonici, validazione prefissi e porte, limiti INPUT/FORWARD, guardia per nuove connessioni anche con profili IPv4 attivi sulla stessa interfaccia durante generazione/applicazione IPv6. Nessun ACCEPT implicito. Controllo integrità prima di applicare e confermare. Preflight IPv4 verifica la guardia IPv6 live se IPv6 è disponibile; confronto canonico delle regole controllate.
- Blocchi QUIC/DoT IPv6 estesi ai prefissi peer VPN; autorizzazione LAN verso VPN IPv6 esplicita, subordinata alle restrizioni individuali.
- Form IPv6: rifiuto invii incompleti e tipi non validi, conferma esplicita disattivazione profili.
- Analisi semantica: RETURN come terminazione locale della catena; ulteriori protocolli esatti senza inferenze sulle relative estensioni.
- Aggiornamento cumulativo dalla RC14. Nessuna applicazione automatica; profili IPv6 richiedono generazione e prova IPv6 separate. Collaudo offline.

## 6.99.20 — IPTM 7.0.0 RC20

- Anti-spoofing IPv4: controllo delle sovrapposizioni in entrambe le direzioni, anche per mappe esplicite; diagnostica dei vincoli esclusivi non generati.
- Analisi semantica: IPSet simbolici a singola dimensione, inclusioni e intersezioni condizionate separate dai riscontri statici; nessuna prova del contenuto dei set. Rifiuto dei predicati non supportati.
- Laboratorio pacchetti: commenti esclusi dai predicati, negazione TCP flags e ICMP, confronto tipo/codice ICMP, controllo intervalli, policy anche nelle altre tabelle, NFLOG/ULOG non terminali.
- Cumulativo dalla RC14. Nessuna applicazione automatica; test offline. Provisioning VLAN completo, profili IPv6, analisi esaustiva e collaudo kernel non completati.

## 6.99.19 — IPTM 7.0.0 RC19

- Matrice VLAN IPv4: default di zona rispettato anche tra VLAN distinte della stessa zona; precedenza override espliciti; predicati NEW per coppia in/out e subnet, anteprima soltanto. Validazione gateway, DHCP e tipi non scalari.
- Trial console L2: inventario dettagliato, controllo VID/parent duplicati, alias di proprietà nella creazione, verifica parent e VID prima di rimozione/conferma, addrgenmode none, retry di rollback incompleto su expire/boot-recover. Nessun provisioning DHCP/routing/firewall coordinato.
- Aggiornamento cumulativo dalla RC14. Test offline e simulati, nessun collaudo kernel reale; roadmap non completata.

## 6.99.18 — IPTM 7.0.0 RC18

- Ottimizzazione IPv4 facoltativa dei gruppi IoT già compatti mediante hash:mac con identità legata ai membri. Pubblicazione tramite staging e rename; insiemi precedenti immutati. Integrità e precedenza verificate prima della prova e dopo integrazione runtime; verifica membri prima della conferma; recovery e cache con impronta.
- Collaudo sintetico Ethernet in namespace isolato obbligatorio per attivazione MAC; nessuna modifica automatica al firewall, nessun bypass Forza. Regole non compatte e IPv6 invariate. Nessuna rimozione automatica dei gruppi storici.
- Aggiornamento cumulativo diretto dalla RC14. Test offline/simulati; collaudo DietPi e altri requisiti roadmap ancora aperti.

## 6.99.17 — IPTM 7.0.0 RC17

- Blacklist IPv4: aggregazione facoltativa per direzione, list:set con nomi immutabili legati alla composizione, pubblicazione mediante staging/rename senza mutare insiemi già referenziati, integrità e precedenza verificate, probe di traffico in namespace isolato obbligatorio. Tutti i feed membri devono essere popolati. Logging condiviso per direzione.
- Cache IPSet di avvio e candidata: verifica tipo/famiglia/dipendenze, persistenza atomica prima del trial, ripristino ordinato, nessun placeholder vuoto inventato. Guard rifiuta restore non verificabile; non genera una policy di emergenza.
- Modulo Liste: controllo completezza e revisione, compilazione prima del salvataggio.
- Aggiornamento cumulativo diretto dalla RC14 (include RC15 e RC16). Test offline e simulati; nessuna certificazione kernel DietPi. Conversione MAC e altri requisiti roadmap ancora aperti.

## 6.99.16 — IPTM 7.0.0 RC16

- Recovery IPSet: acquisizione live sotto lock, validazione hash:mac e aggregati list:set con dipendenze persistenti, ordine foglie prima degli aggregati; rifiuto di membri esterni, tipi e famiglie incompatibili.
- Include integralmente RC15 e aggiornabile direttamente da RC14. Conversione live e provisioning VLAN non abilitati; test offline, nessuna applicazione automatica.

## 6.99.15 — IPTM 7.0.0 RC15

- Analisi statica: complemento CIDR IPv4/IPv6, flag TCP, ICMP, catene terminali dopo LOG/NFLOG; copertura e limiti distinti dalle segnalazioni. Vista IPv6 dedicata.
- Worker notifiche: validazione esplicita anche con Python -O, contatori persistenti indicativi di coda, saturazione, consegna, retry e scadenza. Nessun segreto nelle statistiche.
- Non completa la roadmap: IPSet operativi, VLAN, recovery globale e collaudo kernel/browser restano aperti. Nessuna modifica automatica del firewall.

## 6.99.14 — IPTM 7.0.0 RC14

- Journal persistente per staging configurazione/bozze, rollback verificato per hash, recupero amministrativo esplicito, conservazione esatta dell’assenza di file.
- Staging coordinato anche per profili, import, reset, opzioni personalizzate, IPv6, IoT e zone nei percorsi modificati. Nessuna modifica alle regole live.
- Analisi semantica estesa alla negazione di interfacce esatte e al complemento delle porte. Restano esclusi predicati dinamici e altre negazioni.
- Test offline: non certifica recovery dopo guasto elettrico, kernel reale o coesistenza servizi.

## 6.99.13 — RC13 (2026-12-06)

- Correzioni mirate audit RC12: normalizzazione IPv6/recent/ICMP, profili VPN espliciti, moduli completi, tipi POST, reset con backup e compensazione, lock impostazioni limitato, analisi statica conntrack e goto.
- Non costituisce chiusura della roadmap RC14–24. Nessuna applicazione automatica delle policy.

## 7.0.0 RC12 (6.99.12) — Editor peer e verifiche policy
- Editor WireGuard IPv4 a schede: campi separati, aggiunta/rimozione, interruttori Internet e LAN→peer, scorciatoia DNS, conferma rimozione ultimo profilo. Formato persistente invariato, validazione server invariata, fallback testuale senza JavaScript.
- Anti-spoof IPv4 su subnet dichiarate direttamente connesse e non ambigue, anche senza mappa esplicita; IPv6 per prefissi globali/ULA verificati su LAN e VPN, con flag bogon. Nessuna autenticazione di sorgente L2, nessuna modifica sysctl.
- Analisi statica di multiport, MAC, commenti e salti verso catene con verdetto terminale immediato. Copertura parziale esplicitata; nessuna rimozione automatica delle regole.
- Nessuna applicazione o conferma automatica delle policy.

## 7.0.0 RC11 (6.99.11) — NAT, anti-spoofing, OUTPUT e pianificazione IPSet/VLAN
- NAT IPv4 per subnet/uscita esplicita, opzionale; reti locali escluse e nessun MASQUERADE implicito per zone non elencate. Mappa vuota conserva la configurazione precedente.
- Anti-spoofing per associazioni verificate anche su ingressi imprevisti; non autentica la sorgente sulla stessa LAN.
- Filtri host OUTPUT IPv6 opzionali TCP/UDP con eccezioni host, senza modificare la policy di default. Rigenerare e collaudare IPv6 separatamente.
- Analisi strutturale delle catene per tabella, salti/goto, correzione gestione goto nel laboratorio statico, import CRLF per espansione IoT.
- Anteprima candidati hash:mac e aggregati list:set distinti per direzione; collaudo amministrativo in namespace anonimo con swap e rollback sintetici. Nessuna conversione degli insiemi operativi: persistenza, recovery e integrazione con i feed non ancora completati.
- Matrice IPv4 di segmentazione VLAN ricavata dalla bozza salvata; nessun provisioning automatico di indirizzi, firewall, DHCP o switch. Trial L2 esistente invariato.
- Test offline, nessun collaudo del kernel o del sistema DietPi reale; nessuna applicazione o conferma automatica delle policy.

## 7.0.0 RC10 (6.99.10) — Limiti individuali WireGuard IPv4
- Profili facoltativi per IP peer, fino a 32: porte locali TCP/UDP, destinazioni LAN e porte inoltrate, uscita Internet, transito LAN verso peer. Nessun ACCEPT implicito; intersezione con le autorizzazioni esistenti. Peer non elencati e nuove connessioni non previste vengono bloccati.
- Guardia INPUT/FORWARD prima di SPI e dei permessi generali; validazione delle associazioni e controllo della presenza, precedenza e integrità delle catene prima di applicare (anche con Forza, anche dopo preservazione runtime). Preflight navigazione limitato ai peer con Internet previsto. Sessioni ESTABLISHED/RELATED preservate; IPv6 non coperto dai nuovi profili. Verificare AllowedIPs sul server WireGuard.
- Nessuna migrazione automatica dei permessi, nessuna applicazione o conferma automatica delle policy.

## 7.0.0 RC9 (6.99.9) — Eccezioni selettive QUIC e DoT
- Eccezioni distinte IPv4/IPv6 per IP host esatti, massimo 16 per protocollo e famiglia; nessuna regola ACCEPT o RETURN implicita. Il complemento di prefisso conserva il blocco per tutti gli altri indirizzi; ingressi IPv4 verificati prima di generare eccezioni. Limite di espansione con rifiuto esplicito.
- Validazione del recupero DoT rispetto alle eccezioni configurate; nessuna rimozione automatica delle protezioni. Le policy IoT, MAC e blacklist restano indipendenti. Le eccezioni IP non autenticano un dispositivo.
- Campi dedicati nelle pagine Base/NAT/DNS e Sicurezza; per IPv6 rigenerare separatamente la bozza. Restano i vincoli preesistenti di topologia IPv6.
- Nessuna applicazione o conferma automatica delle policy.

## 7.0.0 RC8 (6.99.8) — Isolamento IoT e anti-spoof
- Eccezioni locali per MAC e protocollo, 12 porte aggiuntive per TCP/UDP: esclusioni dal solo DROP IoT, nessuna autorizzazione implicita. Salvataggio amministrativo in bozza IPv4, rigenerazione IPv6 separata. Validazione stretta e conservazione della quarantena.
- Compattazione INPUT per gruppi identici, espansione verificata; gruppi non riconosciuti rimangono estesi. Nessuna dipendenza IPSet aggiunta.
- Anti-spoof facoltativo per associazioni subnet/interfaccia esplicite e direttamente connesse, solo interfacce osservate, loopback escluso. Non impedisce spoofing sullo stesso segmento.
- Avviso NAT WireGuard riclassificato come informazione e omesso se NAT disattivato.
- Nessuna applicazione o conferma automatica. Restano da sviluppare profili peer completi, IPSet aggregati, VLAN, eccezioni globali QUIC/DoT e collaudo kernel/browser.

## 7.0.0 RC7 (6.99.7) — Topologia e diagnostica
- Validazione coerente della mappa ingressi Single-NIC, con verifica di subnet direttamente connesse sulla WAN condivisa; VLAN/VPN esplicite; rifiuto delle associazioni esterne, mancanti o sovrapposte.
- Uscite Internet separate da NAT: internet_ifs opzionale, default WAN dichiarata. Il NAT non autorizza il transito; le VPN remote richiedono policy esplicite. Per più uplink, indicare le uscite Internet nel nuovo campo.
- Preflight senza obbligo implicito LAN→wg0, con verifica dell'ingresso per reti sotto FORWARD protetto; nessuna modifica alle protezioni MAC o alle conferme.
- Diagnostica ICMP Redirect di sola lettura (all/default/interfacce configurate); rilevamento stato non disponibile.
- Notifiche del generatore in anomalie, rischi, protezioni e ottimizzazioni; accorpamento permessi VPN e duplicati, correzioni guidate mirate.
- Nessuna modifica automatica del firewall o sysctl. Non certifica la rete reale, l'isolamento L2 o IPv6. Profili per singolo peer, eccezioni granulari DoT/QUIC e automazione VLAN non introdotti in questa release.

## 7.0.0 RC6 (6.99.6) — Prova guidata e controllo transazioni
- Prova guidata: rifiuti di preflight espliciti, token condiviso con watchdog, nessuna conferma automatica nemmeno quando le regole coincidono; verifica dello stato e del proprietario prima della conferma.
- Revisione bozza: rilevamento dei conflitti, compensazione prima dell’avvio soltanto per una bozza ancora di proprietà della prova; preservazione del journal quando lo stato è incerto.
- Preflight sulle impostazioni candidate: NAT su wg non impone un percorso LAN tramite VPN; verifica dei peer autorizzati e validazione Internet-only anche con WAN/LAN condivise.
- Filtri OUTPUT IPv4 opzionali per porte TCP/UDP e destinazioni escluse: disattivati per default, eccezioni RETURN, nessuna modifica automatica della policy.
- Grafo statico delle catene filter: rileva cicli potenziali e catene irraggiungibili; non simula tutti i verdetti netfilter.
- Limiti: log PHP dell’host non disponibile, collaudo con adattatore privilegiato simulato; nessun test kernel/DietPi reale. Profili VPN individuali completi, VLAN automatiche, aggregazione feed, anti-spoof avanzato e simulazione integrale ancora incompleti.

## 7.0.0 RC5 (6.99.5) — Generatore e semantica policy
- Rilevamento WAN/LAN con stesso nome anche quando single_nic non è selezionato. Avvisi su traffico L2, redirect ICMP e isolamento MAC/IPv6.
- ALG solo con server IPv4 espliciti e ingressi LAN verificati; IGMP vincolato all’interfaccia modem; mDNS globale ridotto a sorgenti LAN.
- WireGuard: niente grant generico LAN-out da/verso wg; grant host generici limitati ai peer configurati; handshake su ingressi WAN/LAN espliciti; opzione Internet-only su interfaccia condivisa con esclusioni locali. Il profilo completo già attivo resta esplicito, non è un nuovo profilo individuale per peer.
- IoT: isolamento TCP/UDP INPUT in direzione originale prima di SPI (DNS/DHCP esclusi dalla restrizione, non autorizzati automaticamente); filtri selettivi IPv6 durante rigenerazione esplicita IPv6, non applicati automaticamente.
- Compattazione dei gruppi MAC FORWARD solo se il validatore di espansione ricostruisce esattamente il ruleset originale; fallback esteso su incertezza. Esclusioni blacklist ridondanti eliminate.
- Profili software sensibili limitati alle reti amministrative quando impostate esplicitamente; regole di servizio personalizzate da verificare. NAT wg esplicitamente configurato preservato con avviso.
- Analisi statica aggiornata per ALG, discovery, listener VPN e topologia condivisa. Nessuna modifica automatica alle policy, ai sysctl o ai permessi dell’host.
- Non include separazione VLAN automatica, profili WireGuard individuali, aggregazione IPSet feed, policy OUTPUT avanzata o simulazione completa intercatena. Verifiche kernel/DietPi necessarie.

## 7.0.0 RC4 (6.99.4) — Diagnostica e ammissione driver
- Diagnostica precisa del percorso rifiutato, controllo degli antenati dall’alto verso il basso, rifiuto hard link e comando driver-check in sola lettura.
- Controlli uniformati per updater, rollback, recovery e alcuni percorsi runtime precedentemente diretti. Nessun allentamento dei permessi e nessuna modifica automatica ai percorsi di sistema.
- Non è nota la causa effettiva del rifiuto sull’host utente; se i permessi sono realmente insicuri è necessario ripristinarli in modo controllato.

## 7.0.0 RC3 (6.99.3) — 2026-12-05

- Worker notifiche non privilegiato, coda limitata e retry; verifica destinazioni HTTPS pubbliche e pin DNS/TLS.
- Lock identità con attesa limitata, prenotazione tentativi prima della verifica password, controllo identità prima del dispatch.
- Setup token con scadenza, audit con fsync e registrazione preventiva per azioni sensibili selezionate.
- Collaudo offline; non certificato su DietPi, nessuna migrazione SQLite o riscrittura del firewall.

## 7.0.0 RC2 — versione tecnica 6.99.2

- Audit: append controllato su file regolare a singolo link, verifica identità e permessi, creazione esclusiva.
- Notifiche: disabilitata espansione URL curl nei percorsi PHP e helper.

## 7.0.0 RC1 — versione tecnica 6.99.1
- Release candidata, non stabile; versione numerica compatibile con il Native Update precedente e inferiore a 7.0.0.
- Diagnostica recovery: journal illeggibili, stati sconosciuti o conflittuali e marker pendenti non sono più trattati come assenza di problemi.
- Collaudo host reale, integrazioni e regressione completa ancora necessari.

## 6.0.80 — Recovery firewall
- Verifica identità journal, lock e snapshot prima delle fasi di recovery; nessuna modifica alle policy.
- Test offline con iniezione di errori nei comandi di ripristino.
- Collaudo host reale ancora necessario.

## 6.0.79 — Regressioni offline
- Release di verifica: nessuna modifica funzionale alle policy.
- Suite esterna ripetibile: sintassi, manifest, compatibilità dei parser, regressioni firewall e validazione archivi alterati.
- Collaudo host reale ancora necessario.

## 6.0.78 — Inventario e stato dipendenze
- Corretto rilevamento dpkg: residual-config non equivale a installato (Suricata, CrowdSec, servizi, unattended-upgrades).
- Inventario statico delle dipendenze dichiarate; Bootstrap CSS 5.3.6 MIT con avviso incorporato.
- Pacchetti opzionali monitorati: fail2ban, python3-systemd, crowdsec, crowdsec-firewall-bouncer, crowdsec-firewall-bouncer-iptables, ipset, suricata, wireguard-tools, qrencode, vnstat, tcpdump, conntrack, xtables-addons-common, xtables-addons-dkms, psad, arpwatch, unattended-upgrades, apt-listchanges, auditd, lynis, unbound, dns-root-data, bind9-dnsutils, dnscrypt-proxy, clamav, clamav-freshclam, clamav-daemon, clamdscan, debsums, aide, needrestart.
- Runtime richiesti o utilizzati: PHP, Python 3, Bash, systemd, iptables/ip6tables, iproute2, sudo, curl; versioni effettive da rilevare sull’host.
- Nessuna rimozione automatica legacy: mantenuti i percorsi di migrazione e recupero; nessuna verifica CVE live.

## 6.0.77 — Performance diagnostica
- Classifica regole con un solo ordinamento stabile; estrazione limitata delle liste e delle regole senza hit.
- Equivalenza verificata offline; nessuna modifica alle policy.

## 6.0.76 — Accessibilità navigazione
- Menu mobile con chiusura esplicita, isolamento del contenuto e ripristino focus.
- Collegamenti di salto coerenti, Escape circoscritto alla navigazione, rimozione scorciatoia a carattere singolo.
- Rispetto della preferenza di movimento ridotto.
- Non costituisce certificazione WCAG.

## 6.0.75 — UI/UX tabelle
- Filtro tabelle: preserva righe inizialmente nascoste, esclude tabelle con azioni e ricerca il contenuto corrente.
- Pulsante azzera filtro, griglia strumenti responsive e focus visibile sui contenitori.
- Revisione visiva mirata; non costituisce collaudo di tutte le viste.

## 6.0.74 — Backup e retention
- Backup con etichetta atomici, nome univoco e compatibile con il lettore, permessi 0600.
- Lettura backup con verifica inode, dimensione e permessi; pulizia manuale sotto lock apply, protezione delle dieci copie per famiglia.
- Export portabile: esclusione campi superiori sconosciuti e URL con credenziali userinfo. Non costituisce anonimizzazione completa.
- Collaudo restore reale e cifratura backup locali non inclusi.

## 6.0.73 — Persistenza
- Scrittura atomica PHP: rifiuto destinazioni speciali, link e permessi non sicuri; controllo directory temporanea e revisione del target.
- Snapshot impostazioni tramite lettura verificata e pubblicazione atomica; aggiornamento copia precedente senza scrittura in-place.
- Controlli stat non in cache nella rotazione; migrazione SQLite e collaudo concorrenza globale non inclusi.

## 6.0.72 — Stack sicurezza
- Anteprima e staging CrowdSec: limiti coerenti, esclusione reti troppo ampie e riservate, confronto guardie per famiglia.
- Suricata EVE: lettura bounded su descrittore non simbolico, rifiuto file speciali, esclusione righe incomplete, gestione severità non finita.
- IoT: controllo proprietà e permessi delle directory superiori prima della dismissione.
- Nessuna modifica automatica delle policy; test servizi reali necessari.

## 6.0.71 — QoS e recovery
- Ripristino CAKE al boot: validazione completa del profilo e del nome IFB, rispetto del proprietario QoS esterno.
- Inventario IFB fail-closed in anteprima; validazione porte ingress e conflitti DSCP persistenti.
- Nessuna modifica automatica alle policy; collaudo kernel necessario.

## 6.0.70 — Validazione DNS
- Rifiuto IP multicast, riservati e bootstrap non testuali; timeout interi rigorosi.
- Probe curl senza configurazione utente e senza espansione URL; dig senza .digrc.
- Unbound: rifiuto controllato file vuoti/non gestiti e verifica configurazione anche senza modifiche.
- Nessuna modifica automatica al firewall; collaudo DNS reale necessario.

## 6.0.69 — Preflight rete
- Inventario dual-stack per proteggere NIC con indirizzi IPv6 e route predefinite IPv6.
- Rifiuto VLAN duplicate sullo stesso parent/tag, protezione parent VLAN esistenti, conflitti tra slave proposti e zone, DHCP o uplink.
- Digest del piano include ifindex e route IPv6; masquerade rimane vincolato alla route IPv4.
- Nessuna modifica al generatore Docker/WireGuard; collaudo kernel necessario.

## 6.0.68
- Read-only policy review: static containment, partial opposite-verdict overlaps, explicit unsupported coverage; no changes to firewall rules.

## 6.0.67 — Validazione e generazione firewall IPv4/IPv6
- Rifiuto degli indicatori servizio non booleani prima della normalizzazione (evita perdita silenziosa di restrizioni).
- Espansione esplicita delle alternative sorgente/destinazione nei servizi IPv4, con limite di 16384 regole per compilazione della lista.
- Validazione degli indicatori IPv6 e verifica di famiglia inet6 e tipo hash:ip/hash:net nei set CrowdSec selezionati.
- Nessuna applicazione live automatica; rigenerazione e verifica della bozza richieste. Collaudo kernel e DietPi ancora necessario.

## 6.0.66 — Confine dei driver privilegiati
- Centralizzata ammissione per 59 entrypoint Python exec: percorso IPTM ammesso, root, file regolare e antenati non scrivibili da gruppo/altri, no symlink.
- Interprete di sistema esplicito, isolamento dalle impostazioni Python ereditate e dal sito utente, import locali mantenuti.
- Non modifica sudoers, ruoli OS o policy firewall; separazione dei privilegi per dominio ancora da completare.

## 6.0.65 — Preflight aggiornamento
- Budget spazio per filesystem prima dello staging, inclusi runtime, backup e archivio; riserva 16 MiB.
- Limiti distinti e nominati: web 8 MiB, locale 18 MiB, espanso 18 MiB; formato legacy invariato.
- Errore di pulizia post-commit riportato separatamente per gli aggiornamenti eseguiti dal nuovo motore.
- Recovery reale e fault injection ancora da collaudare.

## 6.0.64 — Audit e notifiche
- Prova notifiche senza salvataggio o modifica contatori; esito HTTP verificato per canale.
- Timeout ridotti, curlrc disabilitato, validazione URL e registrazione errori senza segreti.
- Audit dei fallimenti del controller e sanitizzazione dei campi.
- Restano aperti worker asincrono, isolamento destinazioni di rete, atomicità tra impostazioni e file runtime, audit immutabile.

## 6.0.63 — Sicurezza web: identità e sessioni
- Scadenza assoluta sessioni (8 ore predefinite, ABS_SESSION_SECS), revoca dopo modifica credenziali/ruolo/2FA, nuovo accesso richiesto dopo upgrade.
- Setup serializzato e nuovo token a 128 bit; archivio utenti CAS conservato.
- Password richiesta per attivazione TOTP e reset amministrativo. Limitazione per account oltre a IP, messaggio credenziali uniforme.
- Segnalazione scrittura audit fallita; nessuna modifica alle policy firewall.

- Statistiche: griglie esplicite a due colonne responsive, Conntrack a larghezza piena, tabelle con intestazioni e numeri allineati; scorrimento solo nella tabella connessioni. Un solo campione conntrack per vista con parser IPv4/IPv6 comune.
- Sicurezza: restrizione ui_nets prima della API; TOTP con registrazione dell'intervallo tramite CAS utenti e rifiuto del riuso, password e codice per disattivare, niente reset del proprio secondo fattore mediante azione amministrativa. Il POST storico save_file non può più scrivere il file di boot senza prova.
- Blacklist personalizzate: ID preesistenti conservati per la stessa sorgente, nuovo identificativo non posizionale per nuove sorgenti o URL cambiati. Nessuna migrazione automatica di configurazioni.
- Interventi iniziali dell'audit 6.0.61; non equivalgono a chiusura dell'intera roadmap. Persistenza coordinata, recovery al boot, worker e collaudo kernel restano aperti.

- Applica IPv4: comando esistente regen_now spostato prima del riepilogo bozza, con etichetta esplicita Rigenera tutte le regole. Conserva regole manuali e non applica il firewall; IPv6 rimane separato. Rifiuta rigenerazione se mancano impostazioni o se il firewall ha una transazione pendente.
- Palette comune blu petrolio e ardesia chiara/scura, senza modifica dei colori semantici di errore e successo. Layout responsive del comando.

- Accorpate le voci correlate in 21 aree operative principali (58 route invariate): accessi/dispositivi, eventi/attacchi, protezione/liste, minacce, servizi e simulazione. La navigazione locale mantiene i link originali.
- Rimosso il doppio comando di installazione nelle righe Programmi; un solo accesso VPN in Programmi; recupero del file salvato solo in Applica, con stesso requisito di assenza delle regole attive. Il salvataggio dei moduli non ripete il collegamento Applica.
- Allineamento comune di campi, etichette, aiuto, azioni, tab, riquadri e tabelle; eliminazione dei contenitori di scorrimento duplicati quando già presenti; layout responsive Bootstrap locale conservato. Nessuna modifica alle policy o ai motori.
- Barre operative non flottanti in tutte le viste: impedita la copertura di righe e campi. Azioni Programmi raccolte nella colonna dedicata.

### Notifiche inline e Anti-DPI persistente con un solo comando
- Notifiche nella pagina, tutte leggibili senza JavaScript, nessuna posizione fissa, timer o scorrimento interno; conservate indicazioni di correzione.
- Anti-DPI: un solo comando di abilitazione o disabilitazione; motore e profilo in dettagli tecnici. Enable verifica profilo e prerequisiti, avvia servizio e catena, verifica localmente e abilita persistenza prima di confermare la transazione. Watchdog indipendente 300 s per nuova attivazione; annulla persistenza e catena su errore o interruzione prima della conferma. Nessuna prova reale client automatica. Disabilita rimuove la persistenza e arresta il servizio. Restano necessari motore installato e profilo salvato.
- Conservate le configurazioni e il generatore firewall. Nessuna migrazione o modifica automatica di profilo.

Deduplicazione delle viste: 31 ingressi principali e 27 sottoviste native, un solo registro eventi e parser condiviso; dati vnStat centralizzati, piano sicurezza storico reindirizzato a Health, comandi CrowdSec/Suricata centralizzati. Nessun cambio a generatore, IPSet, QoS o watchdog.

# IPTM 6.0.57 — Interfaccia Bootstrap, navigazione per aree

- Nuova struttura orizzontale in undici aree, menu a scomparsa su smartphone. 59 rotte originali senza wizard, nessun editor aggiuntivo; rimosse scorciatoie e indice di pagina duplicati. Bootstrap 5.3.6 CSS incorporato localmente (MIT), senza CDN, HTMX, Alpine o dipendenze JavaScript aggiuntive. Gli stili specialistici precedenti sono conservati in un layer di compatibilità.
- Interruttori condivisi Abilitato/Disabilitato, contratto POST invariato, parametri subordinati dimostrabili visibili solo quando pertinenti, valori conservati; accesso ai dettagli e campi non booleani mantenuto. Salvataggio nativo e conferma firewall separati. Nessun autosave privilegiato, nessuna migrazione delle impostazioni.
- Motori firewall, DNS, NAT, QoS, IPSet, CrowdSec e rollback invariati salvo versione/build. Nessun collaudo operativo DietPi o riscrittura individuale esaustiva delle 59 viste.

## 6.0.56 — Perimetro viste 6.0.41, senza wizard

- Conserva esclusivamente le 59 rotte originali non-wizard della 6.0.41. Eliminato il laboratorio policy introdotto in 6.0.46, incluso il generatore candidato e l'azione POST dedicata. I vecchi URL del laboratorio tornano al tracer originale come funzione consultiva; la simulazione IPv4/IPv6 e le notifiche guidate restano miglioramenti di viste esistenti.
- Conservato il validatore di compatibilità dei gruppi IoT compatti precedentemente salvati: non crea nuove regole. Nessuna cancellazione automatica delle bozze, delle policy o dei dati.
- Conferma e recupero firewall, autenticazione, aggiornamenti, correzioni IPSet e attese CrowdSec invariate. I file storici richiesti dal formato Native Update restano presenti ma senza wizard.

## 6.0.54 — Configurazione per attività

- Wizard semplice riscritto: riepilogo rete, elenco di aree apribili su richiesta e conferma esplicita unica. Il percorso dettagliato usa il catalogo esistente e conserva tutti i moduli originali. Una conferma in blocco non costituisce collaudo dei servizi.
- Guida campo per campo apribile su richiesta, revisione dopo il modulo, niente barra flottante; suggerimento esplicito della scheda condivisa. Nessuna modifica automatica di rete o firewall.
- Navigazione e titoli per attività, home con accessi rapidi, form di rete in tre gruppi, testi di sicurezza e azioni di salvataggio più chiari; mantenute le viste tecniche e gli handler originali.
- Controlli di conclusione e di snapshot conservati, incluso blocco con transazione pendente. Nessun cambiamento a generatore, backend firewall, IPSet, timeout CrowdSec o QoS.

# IPTM 6.0.53 — CrowdSec e IPSet su hardware lento

- Attesa circoscritta a 180 secondi per i nomi IPSet CrowdSec già referenziati, prima della prova e nel recupero, soltanto quando il bouncer è attivo/in avvio. Nessuna creazione fittizia, nessun riavvio implicito durante l'attesa; la presenza dei nomi non certifica l'importazione di tutte le decisioni. Timeout inventario e acquisizione aumentati, lock e limiti di dimensione conservati.
- Per prove che coinvolgono CrowdSec, watchdog iniziale indipendente con margine di inizializzazione di 600 s oltre al tempo scelto. Dopo restore, post-apply, selftest e verifica delle dipendenze runtime, secondo timer indipendente per la conferma, senza superare il limite originario. In caso di errore rilevato viene tentato un timer di recupero anticipato. Entrambi i timer usano lo stesso identificativo e sono verificati in cancellazione; il watchdog iniziale rimane come rete di sicurezza. Se il processo si interrompe prima del timer anticipato, può essere necessario attendere il watchdog iniziale (massimo 1200 s). Nessuna conferma automatica.
- Riavvii CrowdSec fino a 300 s per comando, preparazione dei feed locali fino a 300 s; limiti distinti nel trasporto PHP e nel recupero. Non modifica TimeoutStartSec/TimeoutStopSec del servizio esterno; un job systemd può rimanere attivo dopo la scadenza del client e richiedere verifica amministrativa. Il server HTTP/proxy può avere propri limiti.
- Nessuna modifica al generatore, alle policy, alle configurazioni esistenti o al contenuto delle blacklist. Test offline e simulazioni, nessun collaudo con CrowdSec/kernel/systemd reale.

# IPTM 6.0.52 — compatibilità IPSet Spamhaus EDROP

- Corregge l'incompatibilità fra il nome storico del preset `bl_spamhaus_edrop` e la grammatica dei nomi gestiti. Lo stesso nome esatto è ammesso nella preparazione, sincronizzazione, pubblicazione dei feed, controllo delle nuove liste e recupero delle dipendenze. I nomi personalizzati non vengono ampliati. Nessun cambio del nome o del contenuto dei set già configurati.
- Validazione dell'intero batch IPSet prima dell'esecuzione con numero della prima riga rifiutata, controllo degli errori del validatore e verifica della coppia swap. Le operazioni dirette di flush/destroy sui set attivi restano vietate. Nessun bypass, nessuna nuova policy. L'effettiva disponibilità del feed storico EDROP non è verificata; se una sorgente non è disponibile il caricamento può ancora essere rinviato.
- Test locali del contratto PHP/Bash/Python, senza modifiche al firewall del sistema di collaudo.

# IPTM 6.0.51 — aggiornamenti IPSet e rollback indipendenti

- Download blacklist e risoluzioni FQDN separati dalla pubblicazione locale. Staging con nome univoco, swap/rename soltanto dopo esito positivo, lock di scrittura condiviso e verifica di assenza di una transazione firewall prima del commit. Limite di quattro download concorrenti. In caso di errore di una sorgente o di caricamento viene mantenuto il set precedente; una lista senza elementi accettabili non viene pubblicata. Il pulsante di aggiornamento avvia un job systemd separato.
- Gli esiti di ipset-load non vengono più ignorati. Per le nuove liste dinamiche referenziate, il preflight rifiuta l'applicazione se l'inventario non è leggibile o il set non è ancora popolato. Il tempo di conferma inizia dopo acquisizione e verifiche. La persistenza delle liste non sostituisce la copia precedente se uno dei set registrati manca o non è salvabile.
- Prima del watchdog viene salvato un archivio privato e limitato delle dipendenze persistenti gestite IPTM (hash:net/hash:ip con opzioni supportate), legato a famiglia, txid e SHA-256 dello snapshot delle regole. Quando possibile viene riutilizzato il rescue IPv4 verificato, evitando un secondo dump globale. Al rollback sono ricreati soltanto i set mancanti da una copia verificata; staging e rename dopo caricamento integrale. Nessuna regola viene eliminata, neanche i DROP CrowdSec; dipendenze esterne o non recuperabili richiedono il proprietario del set. Il journal viene rimosso soltanto dopo test e ripristino riusciti. Per journal IPv4 precedenti si può usare il rescue last-good se le regole corrispondono, senza garanzia che rappresenti l'esatto istante di salvataggio dei membri.
- Il rollback ripristina le regole e le dipendenze gestite mancanti; non sovrascrive i membri dei set esistenti, non è una transazione globale IPSet, non ricostruisce decisioni esterne scadute e non cambia i servizi di boot. Lock cooperativi dei processi IPTM, non degli amministratori o dei bouncer esterni. Nessun cambiamento al generatore IPv4/IPv6, alle policy, a NAT, QoS, wizard o HTTP. Test offline con filesystem e lock reali, comandi kernel simulati; collaudo sul gateway necessario.

## 6.0.50 — Notifiche con correzione guidata

- Collega gli avvisi riconosciuti del generatore agli editor originali (rete/ingresso, SSH, servizi, VPN, DNS, policy WAN). Mostra indicazioni specifiche, evidenzia il campo o la tabella e apre le sezioni chiuse. Nessun valore modificato o invio automatico; i salvataggi e i controlli nativi rimangono invariati.
- Limita a due i popup iniziali, dà priorità agli errori, mantiene il richiamo di tutti gli avvisi della pagina e limita l'altezza del pannello su mobile. Le note puramente informative note al catalogo sono mostrate come avvisi, senza alterare la severità nell'audit.
- Nessuna modifica al generatore, alle policy o al preflight. Avvisi non riconosciuti conservati senza suggerimenti inventati. Test offline e browser su fixture, non gateway reale.

# IPTM 6.0.49 — Native UI

- Riscrittura della struttura visiva comune: palette unica, navigazione responsive, barra di stato, ricerca e componenti nativi CSS Grid/Flexbox. Eliminati i selettori obsoleti del layout comune e consolidate le variabili di tema; conservati gli stili specifici delle funzioni.
- Controller JavaScript unico per navigazione, filtro e ricerca rapida; il wizard non gestisce più il menu e il modulo accessibilità non duplica il controllo del drawer. PHP renderizza gli asset da una sola lista, mantenendo ordine, URL e azioni native.
- Nessuna nuova libreria, CDN, runtime Node o migrazione. Generatore firewall, autorizzazioni, impostazioni, backend privilegiato e setup conservati. La riscrittura riguarda il livello comune UI, non tutti i motori di dominio o tutte le singole viste.
- Test di laboratorio su shell PHP con dati simulati, Chromium e regressioni applicative; installazione reale DietPi non certificata.

## 6.0.48 — Configurazione iniziale rapida

- Modalità semplice: cinque aree raggruppano il catalogo completo di viste, schede e catene. Scelte di mantenimento in blocco esplicite, distinte dalla revisione puntuale; collegamenti a tutte le configurazioni native e ritorno al percorso avanzato. Un gruppo non esaminato non è dichiarato collaudato.
- Modulo breve rete/NAT/DNS con salvataggio parziale nativo, suggerimenti locali e nessun Apply automatico. I parametri non presenti restano ai valori nativi; su prima installazione è necessario salvare i dati effettivi. Le altre modifiche usano i moduli originali.
- Conferma del riepilogo associata alle impronte delle impostazioni e delle bozze IPv4/IPv6 e al catalogo; riconferma se cambiano. Il passaggio alla modalità avanzata riapre le voci mantenute in blocco. Nessun cambiamento alle policy, alla generazione o al preflight. Stato sessione, non transazione globale; non verifica configurazioni esterne.

# IPTM 6.0.47 — Configurazione guidata estesa alle viste native

- Sostituisce il wizard iniziale a profilo ridotto con un percorso di revisione delle 61 viste operative, schede fisse e catene IPv4 effettivamente presenti nella bozza. Due modalità di presentazione sullo stesso modulo originale; navigatore dei campi, spiegazioni, suggerimenti locali e anteprima scalare dei validatori IPTM su richiesta. Nessun nuovo profilo, nessuna migrazione delle impostazioni, nessuna modifica automatica del firewall.
- Progressione in sessione autenticata con scelta esplicita per passaggio, stati rinviati/non pertinenti distinti, ripresa, hash delle impostazioni e bozze, riepilogo ed export nativo. Il wizard non copia credenziali né invia dati a servizi esterni; le operazioni native mantengono le proprie validazioni e possono modificare il sistema soltanto se eseguite esplicitamente dall’amministratore. Non è una transazione unica per tutti i servizi e non è una certificazione di riuscita dei salvataggi.
- Controlli scalari consultivi: formati, dipendenze WAN/LAN, NAT, DNS, accesso amministrativo, rete ospiti, MAC e VPN. I moduli nativi restano autoritativi anche per tabelle e profili esterni; non vengono modificati generatore, preflight Apply, DNS, NAT, QoS, watchdog o regole. Le modalità condividono tutti i campi disponibili nel contesto della vista; funzioni condizionali si sbloccano tramite i controlli nativi. Nessuna certificazione su un gateway reale.

## 6.0.46 — Laboratorio conservativo delle policy

- Base 6.0.45 (6.0.41 conservativa). Generatori IPv4/IPv6, configurazioni, migrazioni e preflight di continuità non modificati per impostazione predefinita. Il simulatore dual-stack è separato dalle decisioni di Apply.
- Laboratorio in Packet tracer: confronto ordinato per catena, policy e multiset delle regole; confronto kernel/bozza, indicatori IPv4/IPv6, diagnosi SSH incompleto, DNS locale/remoto e hairpin, porte in ascolto e aperture candidate. Nessuna garanzia di raggiungibilità o equivalenza generale.
- Opzioni tutte disattivate: compattazione dei soli gruppi MAC legacy con predicati DROP statici identici; eliminazione delle sole RETURN CIDR certamente coperte in blocchi gestiti. La compattazione è verificata con espansione strutturale e riconoscimento ristretto nel guard IoT. Contatori per regola diversi. Nessun IPSet MAC esterno.
- Anteprime facoltative: direzione IoT IPv4 sui blocchi destinazione legacy; IPv6 con prefisso e ingresso espliciti, senza rimuovere blocchi assoluti; INPUT MAC con eccezioni RETURN per DNS/DHCP/NDP; restringimento dei profili catalogo IPv4 e del grant INPUT WireGuard riconosciuto; anti-spoof fra interfacce; delimitazione aperture generiche mDNS/WireGuard e helper ALG; blocco amministrativo indipendente dai feed. Non costituiscono una riscrittura completa delle policy, non annullano automaticamente altre aperture e non sono impostazioni persistenti del generatore. IPv6 applicazioni, profili WireGuard FORWARD completi e parità semantica integrale restano aperti.
- Amministratore: conferma esplicita, hash della sorgente e del candidato, rigenerazione server-side, controllo revisione e test nativo prima di salvare solo la bozza. Applica/rollback restano distinti; la rigenerazione può ripristinare i blocchi gestiti. Preflight LAN→WAN storico non indebolito; il laboratorio presenta il confronto dei suoi esiti, non corregge la semantica del gate per VPN selettive. Nessun collaudo sul kernel DietPi effettivo.

## 6.0.45 — Ripartenza conservativa dalla 6.0.41

- Base applicativa 6.0.41, non 6.0.42–6.0.44. Nessuna modifica funzionale a generazione, ordine delle regole, policy, NAT, DNS, WireGuard, IoT, QoS, preflight, Apply o rollback. Nessuna migrazione delle impostazioni introdotte dalle release intermedie.
- Ripristina notifiche flash temporanee con chiusura, pausa e richiamo. Gli avvisi strutturali restano persistenti.
- Estende la revisione consultiva delle ombre per predicati statici semplici (CIDR IPv4/IPv6, porte e interfacce). Nessuna rimozione o riscrittura automatica. L'analisi non è esaustiva.
- Le criticità di sicurezza già presenti nella 6.0.41 rimangono: l'aggiornamento non pretende di risolverle modificando le policy. Test offline e notifiche isolate in Chromium; nessun collaudo del gateway reale.

## 6.0.41 — Fix calibrazione CAKE

- Corregge il comando `tc`: `unlimited` è un'opzione autonoma, non un valore di `bandwidth`.
- Verifica entrambe le root prima della modifica; modifica soltanto il rate, mantiene IFB e opzioni CAKE; ripristino originale verificato anche per unità Gbit.
- Messaggio UI coerente con la sospensione temporanea e con il watchdog. Nessuna modifica alle regole firewall.

# IPTM 6.0.40 — Registro esplicito delle fasi firewall

- Integra selettivamente il refactoring proposto nella 6.0.39 sulla base verificata 6.0.38. Registro di identificatori esatti e famiglie dinamiche delimitate, costanti simboliche, nessun fallback silenzioso per identificatori generati sconosciuti nelle catene principali IPv4 e DOCKER-USER. Fase calcolata una sola volta per sezione durante la normalizzazione.
- Ordine delle fasi note invariato, incluse regole personalizzate (80), zone gestite (55) e priorità interne. Le catene figlie conservano ancore e priorità originali. Nessuna riscrittura del generatore IPv6 o del backend di rollback della 6.0.38.
- Versione e build allineate nei componenti nativi; manifest rigenerato. La 6.0.39 allegata non viene distribuita come aggiornamento autonomo.
- Test offline; nessuna certificazione kernel o installazione reale DietPi.

# IPTM 6.0.38 — Recupero firewall a watchdog scaduto

- Corretto il blocco del pulsante di rollback dopo la scadenza del watchdog: non usa più il comando restore riservato ad Apply con timer attivo. Recupero manuale e automatico condividono il backend che legge esclusivamente lo snapshot della transazione corrispondente; test nativo prima del restore. Il lock è acquisito dal backend, non contemporaneamente dal chiamante PHP.
- Journal e snapshot letti tramite descrittori, rifiuto di link/FIFO/file non protetti, verifica identità della transazione e dello snapshot (hash nei nuovi journal). Il journal viene rimosso soltanto dopo esito positivo del restore e controllo identità, con sincronizzazione directory. Il watchdog precedente non agisce su transazioni differenti. Segnalazioni separate per eventuali DROP CrowdSec non riconciliati e post-ripristino incompleto.
- Nessuna modifica alle regole persistenti di avvio da questo percorso; nessuna apertura automatica SSH o disattivazione delle protezioni Apply. Native Update richiede ancora la chiusura del journal prima dell'installazione: su 6.0.37 già bloccata utilizzare dalla console il comando privilegiato rollback-run con famiglia e txid del journal corrente. Non cancellare pending.json manualmente.
- Test offline con filesystem e lock reali, comandi netfilter simulati. Nessun collaudo kernel o installazione sul gateway.

# IPTM 6.0.37 — UI condivisa, sicurezza e accessibilità

- CSP script con nonce per risposta; rimosso unsafe-inline dagli script e convertiti gli handler HTML. Gli stili inline restano consentiti. Eliminato il reinserimento delle pagine HTML via fetch; sette viste tornano al rendering server completo, con possibile maggior TTFB. Nessuna modifica delle rotte o dei ruoli lato server. Login/setup HTML semantico, feedback persistente, navigazione e controlli da tastiera migliorati.
- Rimosso il salvataggio delle selezioni operative nel browser; resta il tema. Anteprima Pi-hole con abort e controllo revisione, nessuna copia implicita delle credenziali tra form. Recupero download Anti-DPI esplicito, unione senza sovrascrittura automatica, token in header, offset e dimensioni verificati anche lato backend. Polling diagnostico sospeso quando la pagina è nascosta, interruzione richieste all'uscita e conservazione dei dettagli aperti. Filtri di tabelle in sola lettura indicizzati, form e template semplificati, correzioni di focus e layout condivise.
- Test statici e di contratto dati su file temporanei e regressioni backend. Navigazione Chromium bloccata dalla policy dell'ambiente (ERR_BLOCKED_BY_ADMINISTRATOR), suite browser fornita ma non superata. Nessuna certificazione WCAG, verifica visiva completa, misura Core Web Vitals o deploy DietPi. Nessun aggiornamento dipendenze; supporto Native Update HTTP mantenuto.

# IPTM 6.0.36 — sicurezza aggiornamenti Suricata

- Unificati aggiornamento ordinario e modifica approvata delle sorgenti. Inventario nominativo mediante list-enabled-sources, senza corrispondenza per sottostringa né esposizione delle URL configurate. Verifica del percorso regole e del ruleset effettivamente incluso mediante --dump-config; test con --init-errors-fatal prima e dopo aggiornamento. Percorsi standard Debian richiesti; layout non riconosciuto rifiutato.
- Snapshot privato di file regolari delle directory regole, sorgenti e configurazioni di primo livello, manifest SHA-256 e metadati, limiti 64 MiB/512 elementi/20 generazioni. Nessuna cancellazione automatica delle generazioni. Journal durevole esclusivo prima della mutazione. Controllo dell'inventario nominativo e digest del ruleset prima/dopo il test. Nessun reload automatico; esito incerto conserva journal e snapshot. Non ripristina automaticamente file o configurazioni esterne: recupero amministrativo da console, verifica delle sorgenti e di tutti i file effettivamente interessati, test nativo e archiviazione del journal solo dopo riconciliazione. Snapshot non globale, modifiche esterne non coordinate e file inclusi da altre directory fuori perimetro.
- Eliminato percorso di modifica diretta delle sorgenti; comando storico rifiutato. Aggiornamento ordinario passa dal driver e dal lock software. Operazioni dedicate di configurazione e servizio bloccate con journal pendente, come riavvio tramite tool-svc e post-hook nominativo; installatore controlla presenza del journal all'avvio, ma non partecipa integralmente alla nuova transazione. Nessuna garanzia contro systemd, timer o amministratori esterni. Sessione di approvazione invalidata dopo tentativo; timeout web 600 s per applicazione/aggiornamento. Supporto HTTP Native Update, firewall, QoS, LDAP e dipendenze inalterati. Test offline e filesystem temporanei; nessun collaudo Suricata reale.

# IPTM 6.0.35 — sicurezza feed e importazioni CrowdSec

- Download feed già HTTPS: una sola risoluzione DNS per sorgente, verifica di tutti gli endpoint e connessione numerica senza nuova risoluzione; hostname originale per SNI, certificato e Host. Nessun proxy o redirect. Limiti URL, risposte DNS, tempo delle operazioni e dimensione; rifiuto di framing ambiguo, compressione non richiesta, risposta troncata con lunghezza dichiarata e feed non UTF-8. Il timeout DNS e la lettura delle intestazioni non sono una deadline assoluta; le route/NAT dell'host restano fuori dal controllo del downloader.
- Importazione CrowdSec: journal esclusivo e sincronizzato prima del comando esterno; annullamento durevole dell'approvazione prima della rimozione del journal. Un esito incerto blocca nuove importazioni e anteprime. Dopo verifica indipendente delle decisioni, l'amministratore root deve archiviare il journal e invalidare l'eventuale piano obsoleto; nessun rollback indiscriminato. Stato privato: /var/lib/iptm-security-stack/crowdsec-import-pending.json. Non rimuovere il journal mentre un'importazione IPTM è in corso.
- Limite aggregato delle voci verificato dopo ogni sorgente. Controller web: tipi e dimensione input, invalidazione dell'approvazione di sessione dopo ogni tentativo, indicazione UI del blocco in caso di esito incerto.
- Native Update HTTP, firewall, QoS, LDAP e dipendenze inalterati. Test offline; nessuna connessione HTTPS esterna o importazione CrowdSec reale effettuata; necessario collaudo DietPi. Il rollback Suricata non è stato riscritto in questa release.

# IPTM 6.0.34 — integrità piani e affidabilità dei report

- CrowdSec e Suricata: digest dell'intero piano con revisione casuale univoca; rigenerare le anteprime storiche. JSON rigoroso e importazioni locali tramite descrittori verificati. Proxy ambientali disabilitati solo per il download dei feed già HTTPS; Native Update HTTP invariato.
- Riepiloghi operativi: campioni dichiarati, struttura JSON rigorosa, conteggi non disponibili distinti da zero, file EVE con proprietario e percorso verificati, righe parziali escluse, aggregazione oraria UTC.
- Connessioni per dispositivo: inventario vicini indisponibile non presentato come vuoto, associazioni IP/MAC ambigue escluse, campione limitato esplicito, classificazione per porta non applicativa.
- Nessuna modifica alle regole firewall attive, LDAP o dipendenze; collaudo DietPi non eseguito.

# IPTM 6.0.33 — recupero firewall e osservabilità privilegiata

- Riscrittura del preparatore rollback: validazione di tabelle, catene, direttive, limiti e riferimenti IPSet; inventario interrogato al primo riferimento. Solo DROP CrowdSec diretti, positivi e a singolo set assente possono essere esclusi; le regole composte con dipendenze mancanti bloccano il recupero. Test nativo obbligatorio a valle.
- Audit sudoers riscritto: letture da descrittori verificati, budget di scansione, continuazioni, include non risolti e troncamento espliciti. Nessuna modifica di sudoers; scansione testuale non equivale a verifica dei privilegi effettivi.
- Osservatore Suricata e socket riscritto: finestre limitate, file regolari senza link, verifica identità durante lettura, eventi JSON rigorosi, esclusione delle righe EVE incomplete, conteggio per socket senza doppio conteggio del nome. Campioni storici, non inventario o enforcement L7.
- Nessuna modifica diretta a firewall, LDAP, dipendenze o supporto HTTP. Nessun test nativo DietPi o verifica reale dei privilegi effettivi; collaudo necessario prima dell'uso in produzione.

# IPTM 6.0.32 — inventario di rete, DHCP e recupero firewall

- Inventario dei file di rete: letture da descrittori verificati, controllo proprietari, antenati, link, modifiche concorrenti e limiti di enumerazione. I file non verificabili rendono incompleto l’inventario, anziché sparire silenziosamente. Riferimenti alle interfacce calcolati una sola volta e indicizzati.
- Snapshot di rete: allowlist dei percorsi, manifest JSON rigoroso, controllo dimensioni e hash, nuova scansione prima della pubblicazione, staging privato e fsync delle directory. Nessun ripristino automatico della configurazione delle NIC.
- Rescue IPv4: controllo strutturale snapshot, manifest e dimensioni; controllo identità sudo e TTY per restore, compatibilità del salvataggio automatico prima di Applica. Prima di ogni mutazione, salvataggio verificato dello stato precedente. Se restore fallisce, tentativo di riapplicazione delle precedenti regole; merge IPSet non atomico, nessun flush automatico. Conservati fino a 20 snapshot pre-rescue; archiviazione manuale richiesta oltre il limite. Rotazione last-good non elimina la precedente generazione prima del fsync.
- Trasporto processi: input limit esplicito, solo rescue utilizza il limite di 32 MiB anziché quello ordinario di 16 MiB. DHCP: parsing JSON/TOML rigoroso, allow_in_pool booleano, lock e backup root-private, limite payload CLI, nessun output FTL grezzo negli errori revisionati. Vecchi backup conservati.
- HTTP e dipendenze inalterati, LDAP non modificato. Test offline e simulazioni; nessun collaudo DietPi, kernel, FTL o browser reale. Le operazioni rescue e DHCP non sono transazioni atomiche rispetto a processi esterni.

# IPTM 6.0.31 — confini di manutenzione firewall

- Analisi runtime dual-stack in sola lettura: nessuna cancellazione per posizione, nessuna reinserzione concorrente; il comando legacy apply è rifiutato. Una catena con prefisso IPTM non prova la proprietà.
- Diagnosi SSH legacy in sola lettura: nessuna inserzione ACCEPT prima dei blocchi. Il vecchio comando repair conserva l’interfaccia ma non modifica il kernel; eccezioni storiche segnalate, non rimosse automaticamente.
- Pulizia bozza limitata a DROP incondizionati consecutivi identici fuori dai blocchi gestiti e, su richiesta, regole manuali disattivate. Segnalazioni di incompatibilità, catene orfane, LOG, shadow rules e target obsoleti solo consultive.
- Validazione struttura e marcatori; anteprima legata all’impronta della bozza, tipizzazione delle categorie. La scansione delle regioni e l’indice delle catene attive sono lineari; rimozioni in un unico passaggio per tabella. Sessione conserva solo esempi limitati.
- Nessuna modifica delle regole attive durante l’aggiornamento; HTTP, LDAP e dipendenze inalterati. Test offline; collaudo DietPi, rollback e browser non eseguiti.

# IPTM 6.0.30 — retention, rotazione archivi e integrità del recupero

- Retention: JSON rigoroso e stato sconosciuto/non verificabile bloccante; protezione IPv6, SQM e Pi-hole bind aggiunta; puntatori report ambigui proteggono la categoria.
- Cancellazione privilegiata: solo sotto antenati controllati da root; verifica identità completa, descrittori no-follow, hardlink e mount differenti esclusi. Le directory web/group-writable sono conservate, anche se contengono backup scaduti. Nessun chmod automatico.
- Nomi automatici di snapshot e import DNS circoscritti; rotazione legacy solo per file DNS riconosciuti, senza percorso ricorsivo inutilizzato.
- Budget: ranghi precalcolati, set di candidati, un solo ordinamento globale; sottrazione preventiva dei backup già selezionati per età. Scansioni limitate anche per nomi non corrispondenti e alberi complessivi; massimo 500 cancellazioni per ciclo.
- Logrotate: configurazioni non riconosciute conservate e non eseguite dal worker retention; file di unità systemd letti con limite e no-follow.
- Nessuna modifica alle regole firewall, LDAP, dipendenze o supporto HTTP. Nessuna cancellazione reale sul gateway. Non certificato per la produzione; test offline su fixture temporanee.

# IPTM 6.0.29 — confini privilegiati, DNS e recupero Pi-hole

- Trasporto processi: un successo con input non interamente trasmesso non è più accettato; controllo JSON depth-first a memoria ausiliaria proporzionale alla profondità.
- Pi-hole: chiave privata verificata sul descrittore, creazione durevole ed esclusiva, ciphertext limitato e senza symlink; GnuPG con home temporanea. Nessuna credenziale nel report.
- API Pi-hole: JSON rigoroso, validazione ID e sessione, risposte incomplete rifiutate; compensazione REST per richieste tentate con marcatore univoco. Nessuna garanzia di atomicità con client esterni.
- Nuovi backup Unbound in /var/lib/iptm-unbound-hardening e snapshot REST in /var/lib/iptm-pihole-api, root-private; backup storici conservati.
- Unbound: include esatto, lettura limitata, stato servizio verificabile, rollback con modo e gruppo conservati, nessuna sovrascrittura automatica in caso di modifica esterna rilevata.
- Diagnostica: letture bounded e no-follow, rifiuto FIFO/hardlink, JSON rigoroso, tabella IPv6 procfs letta invece di usare st_size.
- Nessun aggiornamento dipendenze o LDAP, HTTP conservato. Test offline e GnuPG reale su file temporanei; kernel, Pi-hole e Unbound reali non collaudati.

# IPTM 6.0.28 — integrità QoS/DSCP

- SHA dei piani DSCP e CAKE ricalcolato prima dell’applicazione; validazione timestamp, schema e topologia. Rigenerare piani della release precedente.
- Rifiuto di priorità DSCP contrastanti su selettori CIDR sovrapposti nella stessa direzione (nuovi piani). Profili storici non riscritti.
- Verifica hook DSCP su tutta la tabella mangle, inclusi goto; lettura privata limitata e JSON rigoroso per ingress e staging.
- Separazione commit e pulizia post-commit DSCP; nessun flush della vecchia catena in pulizia ordinaria, conservazione se proprietà incerta. In caso di pubblicazione con durabilità incerta viene richiesto controllo manuale.
- Validazione tipi e limiti dei report comparativi, senza certificazione delle misure.
- Nessun deploy reale; HTTP e dipendenze inalterati.

# IPTM 6.0.27 — revisione conservativa degli analizzatori

- Nessuna rimozione automatica dei blocchi raw per una sovrapposizione con INPUT.
- Nessun riordino automatico delle sezioni o modifica delle autorizzazioni SSH/Docker.
- Deduplicazione limitata ai DROP incondizionati consecutivi identici, interni alla stessa sezione; regole stateful, manuali e con contatori espliciti conservate.
- Intervalli di porta compatti, limiti anticipati e ricerca sovrapposizioni per unione di intervalli.
- Inventario dinamico conservativo per tabella, molteplicità e identità testuale.
- Audit web in sola lettura per default; validazione strutturale e impronta del sorgente prima di salvare una bozza.
- Audit costi tokenizzato; nessuna modifica automatica di sicurezza.
- HTTP e dipendenze inalterati. Nessun collaudo kernel o gateway reale.

# IPTM 6.0.26 — terzo audit generatore (cumulativo dalla 6.0.20)

- I divieti espliciti dei servizi precedono le aperture generiche, SSH/anti-lockout e i permessi di zona; le eccezioni di controllo restano anteriori. L'ordine interno ai gruppi è conservato; lo stato vuoto continua a significare NEW. Verificare attentamente l'accesso amministrativo.
- DNS/DHCP/SSH: risoluzione alias prima della separazione delle porte riservate, inclusi intervalli e SSH personalizzato. DNS senza sorgente (anche alias universale) limitato a LAN fidate; altre porte mantenute. Nessun aggiornamento HTTP rimosso.
- IoT VLAN/MAC: rivalutazione delle connessioni ESTABLISHED in direzione ORIGINAL prima dello SPI, secondo i criteri di zona. Le risposte conntrack sono conservate, senza cancellazione globale delle entry. Per MAC IPv6 il blocco riguarda ESTABLISHED e RELATED anche in direzione REPLY. NDP MAC richiede hop limit 255. Non è una revoca bidirezionale completa delle VLAN né una protezione L2.
- IPv6: merge deterministico dei blocchi gestiti, marcatori e chiusure di catena verificati, sovrapposizioni zona/MAC rifiutate. Validazione dei tipi, limite prefissi e porta WAN WireGuard esplicita.
- Il controllo applicazione rifiuta bozze IoT riconosciute come precedenti senza la nuova fase; rigenerare IPv4 e IPv6 prima dell'applicazione. Le regole attive restano invariate durante l'aggiornamento.
- I riferimenti diretti ai set CrowdSec non vengono più rimossi quando il set è assente: inventario non disponibile o set mancante blocca il tentativo; verificare il bouncer e rigenerare la bozza. Non usare Forza per aggirare il controllo.
- HTTP e aggiornamento HTTP mantenuti, nessun obbligo HTTPS, LDAP/dipendenze invariati, IPTM 7 escluso. Nessun collaudo kernel o certificazione di produzione. Le fixture sono esclusivamente di laboratorio.

---

# IPTM 6.0.25 — secondo audit del generatore (cumulativo dalla 6.0.20)

- Isolamento IPv4 e controlli di uscita prima di ESTABLISHED/RELATED.
- Eccezioni SMTP limitate alla catena di filtro, senza ACCEPT terminale; sorgenti e ingressi verificati.
- Egress vincolato a LAN e uscita configurate; reti locali escluse dal solo filtro Internet.
- Ospiti: catena di isolamento separata, eccezioni RETURN, autorizzazioni successive ai servizi espliciti. CGNAT e link-local protetti.
- Regole esplicite FORWARD prima del permesso generale LAN/Internet; ordine interno delle regole di servizio mantenuto.
- I permessi INPUT non disattivano automaticamente il filtro raw della WAN.
- Conservazione della policy OUTPUT scelta dall'amministratore.
- Validazione di impostazioni critiche e collisioni delle catene log-drop; DMZ limitata ai protocolli TCP/UDP.
- IPv6: CrowdSec configurato ma non verificabile blocca la compilazione; modalità host senza permessi di transito WireGuard.
- I form INPUT/FORWARD conservano ACCEPT/DROP/REJECT e stati espliciti; il controller rifiuta azioni mancanti o non valide.
- Revoche esplicite ESTABLISHED/RELATED separate dai nuovi flussi e valutate prima dello SPI.
- ACL: risoluzione alias dalla configurazione candidata, rifiuto di client/range/servizi/giorni/finestre non validi, limite espansione, termine temporale inclusivo corretto, KMP per confronto testuale nel singolo pacchetto e blocchi prima dello SPI. L'offset UTC resta fissato alla generazione e richiede rigenerazione dopo il cambio DST.

Nessun aggiornamento dipendenze, nessuna modifica LDAP, HTTP mantenuto, nessuna introduzione IPTM 7. Le configurazioni attive non sono modificate durante l'audit. Le verifiche offline non certificano la compatibilità del kernel o la continuità del gateway reale. Le eccezioni di segmentazione non prevalgono su un isolamento esplicito tra subnet. Il filtro egress può ora bloccare anche sessioni già attive. I blocchi raw mantengono precedenza sui servizi pubblicati sulla WAN: controllare eventuali conflitti in preflight. Una policy OUTPUT DROP richiede permessi espliciti di uscita. 

---

# IPTM 6.0.24 — audit generatore firewall (cumulativo dalla 6.0.20)

- Lista IP/FQDN: eccezioni ai feed, non permessi globali. Rigenerare e verificare le policy di servizio prima di applicare. Le vecchie sezioni globali sono rifiutate dal controllo IPv4.
- Anti-spoof loopback e blocchi espliciti IP, feed, IoT/MAC, DoT e QUIC anticipati rispetto a SPI. Rimosso RETURN prematuro in DOCKER-USER.
- DNAT e hairpin: vincolo porta originale e intersezione sorgenti; niente masquerade generico per il solo servizio destinazione.
- Servizi: validazione campi e alias, SSH protetto anche con alias, limiti di espansione. Equivalenza conservativa: ordine e duplicati conservati; differenze sintattiche possono richiedere verifica manuale.
- IPv6: prefissi non universali, interfacce esplicite, permessi LAN e Internet WireGuard indipendenti. Il nuovo Internet VPN IPv6 va abilitato espressamente. ND e DHCPv6 conservati.
- Il pacchetto non applica automaticamente le nuove regole. Rigenerare le bozze IPv4 e IPv6 e verificare le differenze con rollback; aggiornamento HTTP invariato, nessuna modifica LDAP o dipendenze.
- Verifiche offline mirate; non certificato su kernel DietPi. Nessuna garanzia di copertura WAF/L7 o compliance.

# IPTM 6.0.23 — revisione cumulativa dalla 6.0.20

- Mantenuta la linea IPTM 6, schema impostazioni 46. Nessuna migrazione a un altro motore.
- Native Update: manifest rigoroso, snapshot limitati, protezione del caricamento web e delle reinstallazioni; verifica coerenza build. HTTP e firma facoltativa conservati.
- Journal transazionali: stati non riconosciuti, documenti ambigui e marker non regolari impediscono nuove applicazioni. Nessuna cancellazione automatica delle prove pendenti.
- Account locali e impostazioni: lettura verificata, protezione revisioni, ultimo amministratore obbligatorio, rifiuto schema futuro. Nessuna modifica LDAP.
- Bozze IPv4/IPv6: letture limitate e protezione dai collegamenti; errori distinti dall’assenza; chiusura del lock anche in caso di acquisizione fallita.
- Rilevamento ACL locale: gestione compatibile del codice uscita dei processi PHP.
- Nessuna modifica delle dipendenze o del generatore di regole, a parte i controlli di lettura/schema impostazioni. Nessun aggiornamento automatico applicato al gateway reale.

## 6.0.20 — Correzione pacchetto Native Update

- Allineati helper, loader, bootstrap, build, percorsi runtime e manifest alla stessa release.
- Verificato il pacchetto con il parser Native Update della 6.0.18 e della nuova release; nessun allentamento dei controlli.
- Conservate le modifiche di rete della 6.0.19.

## 6.0.19 — Rilevamento ingressi LAN e VLAN

- Normalizzato il nome delle interfacce VLAN con suffisso @parent nell’inventario IPv4.
- Verifica aggiuntiva delle route IPv4 connesse e delle reti instradate tramite LAN dedicata; escluse route predefinite, multipath e interfacce esterne.
- Associazioni esplicite non valide non ripiegano su un ingresso alternativo.
- Avvisi di compilazione deduplicati; aggiornate le indicazioni nella pagina WAN, LAN e NAT.
- Conservato il vincolo interfaccia + sorgente e il rollback.

## 6.0.18 — Revisione mirata VPN, DNS e gestione peer

- Validazione uniforme delle reti peer: escluse subnet /0 e interfacce VPN coincidenti con LAN, WAN o esterne; nessun fallback implicito a wg0 per impostazioni non valide.
- LAN verso VPN vincolata anche alla destinazione peer. Verifica DNS con indirizzi locali ambigui; profili DNS gestiti da IPTM proposti solo per wg0 con regole DNS compilabili. Controllo del nuovo IP peer prima dell’applicazione della bozza esplicitato nella UI.
- Allocazione IP dei nuovi peer basata sugli AllowedIPs configurati e attivi, senza sovrascrivere file client esistenti. Rimozione limitata al blocco Peer identificato dal marcatore e dalla chiave pubblica, conservando peer esterni successivi.
- Identificazione del server IPTM anche prima della creazione del primo peer; marcatore esplicito per nuovi server. Messaggio in caso di profilo non disponibile.
- Verifica offline: 512 combinazioni del generatore, test mirati delle reti VPN e DNS, parser allocazione/rimozione peer, sintassi e manifest. Nessun test sul kernel, Pi-hole o WireGuard reale.

## 6.0.17 — Allineamento controlli UI e DNS VPN

- Toolbar condivisa per gruppi di azioni e moduli in riga; campi e pulsanti allineati, avvisi su righe distinte, adattamento mobile. Corretti esplicitamente i controlli di applicazione IPv4 e IPv6; conservata la semantica delle celle delle tabelle e la visibilità dei moduli nascosti.
- Opzione DNS IPv4 VPN: usa il resolver esplicito o il DNS locale delle impostazioni generali. Autorizzazione limitata a interfaccia VPN, reti peer e TCP/UDP 53 verso un singolo resolver locale o su LAN verificata. Nessuna modifica automatica alle autorizzazioni esistenti, nessuna apertura WAN aggiuntiva.
- Profili client IPTM: DNS corrente e rotta host nei tunnel selettivi, variante di profilo/QR per client esistenti senza alterare il file originale. Per profili esterni DietPi viene mostrata la configurazione da riportare sul client. WireGuard non dispone di una funzione di push DNS.
- Verifica offline: 512 combinazioni del compilatore, DNS VPN locale e inoltrato, single-NIC, destinazioni non valide, profili full/split e conservazione originali. Chromium: 12 configurazioni di larghezza/tema su markup rappresentativo e CSS reale. Non verificati il kernel, Pi-hole o i client effettivi.

## 6.0.16 — Completamento guidato VPN WireGuard

- Rilevamento per interfaccia della porta UDP e degli AllowedIPs IPv4 dei peer, dalla configurazione attiva o dai file WireGuard quando inattiva. Nessuna chiave privata esposta dal nuovo rilevamento.
- Pulsante Completa campi mancanti: preserva i valori presenti, propone le destinazioni LAN configurate per inoltro selettivo solo con porte indicate. Pulsante separato per adottare la porta rilevata. Nessun invio automatico né modifica alle autorizzazioni.
- Escluse rotte predefinite, prefissi pubblici non puntuali, sovrapposizioni VPN e reti ospiti dalle destinazioni suggerite. Nessun troncamento silenzioso oltre i limiti del compilatore. La LAN globale resta configurabile in Indirizzamento e NAT.
- Test offline del compilatore (512 combinazioni), suggerimenti e generazione regole VPN; prova dei controlli in Chromium con modulo simulato. Nessun test sul gateway reale.

## 6.0.15 — Revisione logica dell’interfaccia

- Registro dei 62 percorsi allineato ai rispettivi handler; elenco comune delle 7 pagine asincrone, con caricamento integrale alternativo e controllo della risposta HTML autenticata.
- Stato bozza distinto IPv4/IPv6, confronto IPv6 con il file persistito, stato non verificabile esplicito; link alla famiglia pertinente.
- Applicazione IPv4 e IPv6 separata; rimosso l’editor IPv6 duplicato dalla pagina IPv4. Controlli di conferma e rollback centralizzati nella barra transazione. Scadenza senza ricaricamenti in ciclo; nuove prove disabilitate durante la transazione.
- Backup con etichetta e pulizia spostati nello storico insieme alle versioni, download, confronto e ripristino; collegamento da Importa/Esporta. Selezione dei backup idonei allineata alle protezioni del controller.
- Corrette le sessioni delle pagine che consumano report e gli avvisi di migrazione; redirect dei moduli senza parametri di trasporto del frammento.
- Pulsanti POST amministrativi disabilitati nella vista sola lettura, mantenendo ricerca, filtri locali, uscita e gestione personale; autorizzazione server invariata.
- Protezione client contro invii POST nativi ripetuti; ripulita la memorizzazione delle selezioni, senza salvataggi globali su pulsanti estranei.
- Corrette etichette ingannevoli della dashboard: bozza allineata non equivale a regole attive, opzioni obsolete non elevano il livello dichiarato.
- Test offline: corrispondenza menu/handler, stati IPv6 e percorso di prova, fallback pagine complete, renderer con Chromium e ruoli simulati. Nessun test sul gateway reale.

## 6.0.14 — Revisione estetica e responsive della console

- Tema chiaro e scuro neutro, componenti più compatti, eliminata la fascia decorativa a gradiente, contrasto e focus coerenti. Mantenuti i colori funzionali per azioni e stati.
- Testata: ricerca con nome accessibile, uscita sempre disponibile anche su smartphone, stato bozza persistente, barra configurazione più concisa; avviso anti-lockout non sovrapposto alla testata.
- Un solo indice pieghevole per pagina, aggiornato anche dopo il caricamento dei frammenti; identificativi univoci. Rimosso il secondo generatore dell’indice.
- Tabelle: regioni navigabili da tastiera, filtri con identificativi univoci, correzione degli stili mobili che interferivano con gli inventari a schede e le zone. Le colonne delle tabelle ampie restano consultabili tramite scorrimento locale. Nessuna modifica alle righe editabili o ai form POST.
- Pulizia CSS conservativa: rimosse regole identiche o vuote e due override mobili in conflitto. Mantenuti gli stili specifici delle singole funzionalità.
- Verifica offline con renderer reale e dati simulati: 6 larghezze (320–1440 px), tema chiaro/scuro, ricerca, navigazione mobile, filtro, indice. Non testato sul gateway DietPi.
- Nessuna modifica funzionale a compilatore, firewall, DNS, QoS, autenticazione, rollback o aggiornamento HTTP. Allineati i riferimenti alla release.

## 6.0.13 — Fusione selettiva delle correzioni Claude

- Conservati i moduli firewall della 6.0.12: verifica ingressi, NAT DNS atomico, DMZ vincolata, DHCP, policy, single-NIC, validazione IPv6 e ancore personalizzate.
- Integrate le modifiche di 42 moduli Python: normalizzazione sysctl, cause delle eccezioni, segnalazioni rollback, rimozione import/variabili inutilizzati e zip con lunghezze garantite.
- Download backup: sanitizzazione del nome Content-Disposition, senza modifica alla validazione del percorso.
- Policy del proxy esplicito (solo modulo preesistente): il rollback segnala anche gli esiti non-zero del servizio e conserva l'errore originale; nessuna attivazione di servizi.
- Nessuna modifica alle policy firewall o alla modalità di aggiornamento HTTP. Verifiche offline, non sul gateway.

## 6.0.12 — Revisione, correzione e pulizia

- Compilatore IPv4: verifica ingressi LAN e DHCP, esclusione WAN CGNAT/riservate da anti-spoof/rpfilter, correzione delle fasi dei salti WAN single-NIC.
- DNS: DNAT LAN vincolato a ingresso identificato; errore atomico con bozza precedente intatta se ingresso non verificabile; verifica del ripristino effettivo delle sezioni DNS/DoT.
- DMZ: permesso DNAT vincolato a WAN; nessuna apertura automatica senza WAN valida. Corrette ancore rk delle opzioni personalizzate fuori dalle catene filter gestite.
- Importazione: policy INPUT/FORWARD lette dalle dichiarazioni effettive, non inferite dal nucleo conntrack sempre emesso. Corretto il riconoscimento delle catene terminali per tabella.
- Rimosse ramificazioni irraggiungibili SYNPROXY/TARPIT/NOTRACK e duplicati SSH; conservate chiavi legacy per compatibilità. Allineate etichette UI/import, validazione porte IPv6 e normalizzazione settings.
- Test offline: 512 combinazioni IPv4 con rigenerazione idempotente; casi mirati DNS, single-NIC, ancore, policy importate e preservazione zone IPv6. Nessun test sul kernel del gateway.

## 6.0.11 — Compilatore firewall a fasi

- INPUT/FORWARD: loopback, INVALID in filter, RELATED/ESTABLISHED, anti-spoof WAN verificata, controllo di rete, nuovi flussi e policy. Liste IP gestite solo su NEW.
- Rimosse le vecchie euristiche TCP flags e INVALID in raw; rpfilter loose limitato alle WAN IPv4 distinte e verificate. Permessi IPv4 gestiti vincolati a ingressi noti; nessun permesso generico Docker 172.16.0.0/12.
- REJECT per divieti LAN/zone verificate; DROP WAN. ICMP di controllo/PMTU mantenuto salvo INVALID. Policy INPUT/FORWARD DROP con final_drop o SPI; OUTPUT ACCEPT. Se entrambe le opzioni sono spente, preservate le policy IPv4 esistenti. Snapshot rollback richiede tutte e tre le policy.
- Modello di base IPv4/IPv6 condiviso e pianificatore zone comune per famiglia. La rigenerazione IPv6 conserva i blocchi zona/MAC riconosciuti e rifiuta quelli ambigui; rigenerare entrambe le bozze prima di applicare. Le impostazioni IPv6 e le transazioni rimangono distinte; regole manuali e servizi esterni non sono riscritti automaticamente.
- Verifiche locali PHP/Python e compilazione sintetica; nessun test kernel o applicazione live in questo ambiente. Usare preflight e rollback temporizzato sul dispositivo.

## 6.0.10 — Hardening helper e perimetro web

- Hook post-apply solo come eseguibili di root in `/usr/local/lib/iptables-manager/hooks/` (niente symlink, niente interpreti di sistema, stdin su `/dev/null`, ambiente pulito).
- `restore` e `restore6` dal canale web partono solo se il timer `iptm-rollback-<txid>` è attivo. Il salvataggio del file di boot non è vincolato al timer.
- `maintenance` via sudo accetta solo preflight, cataloghi, audit e `sysctl-apply --file -`. `pihole-import` solo i due `gravity.db`; `update-recovery` solo `/var/lib/iptm-update-recovery`.
- Download `traffic-ca` riservato agli amministratori. Senza `ALLOWED_NETS` la console non apre più tutto il RFC1918: loopback e prefissi privati/CGNAT letti dalle interfacce (IPv6 solo ULA).
- L'installer legge la radice del repository 6.0.10 e crea la directory degli hook. La firma Ed25519 resta quella della 6.0.8: gli ZIP non firmati sono ancora accettati.

## 6.0.9 — Verifiche di sicurezza e integrità

- Ripristinati i controlli obbligatori di sicurezza nelle operazioni firewall IPv4/IPv6 e nelle impostazioni.
- Pi-hole: unione non distruttiva delle prenotazioni DHCP, backup e verifica del ripristino.
- Manifest riallineato ai sorgenti e riferimenti della release aggiornati. Compatibilità HTTP invariata.

## 6.0.8 — Aggiornamenti HTTP senza firma obbligatoria

- ZIP non firmati ammessi anche con chiave Ed25519 configurata. Le firme presenti vengono verificate quando la chiave attendibile è disponibile; firme malformate o non valide non vengono accettate.
- Invariati SHA-256 esterno per HTTP, controlli di integrità del manifest e protezioni dell’updater.
- Nessuna modifica alle policy firewall della 6.0.7.

## 6.0.7 — Hardening gestione, reset, VPN e IPv6

- Reti amministrative distinte dalle LAN di transito; fallback automatico solo per una subnet non ambigua, non ospiti/isolata. In presenza di più LAN configurare esplicitamente i CIDR amministrativi in Sicurezza. Applicazione bloccata se la rete amministrativa non è determinabile.
- Reset minimo conserva topologia, mappa ingressi, policy guest/IoT/isolamento, impostazioni SSH e VPN; non apre mai gestione globale. Se manca una rete amministrativa, annulla il reset prima di salvare le nuove impostazioni.
- Isolamento e blocklist destinazioni valutati prima di SPI; rete ospiti non beneficia più di un ACCEPT generico ESTABLISHED prima dell'isolamento. Le eccezioni esplicite restano gestite.
- WireGuard IPv4: accesso completo esplicito vincolato alle reti peer configurate, LAN e WAN. Verificare wg_net. Nessuna variazione automatica alle regole live durante l'aggiornamento.
- IPv6: ingressi di gestione vincolati all'interfaccia, NDP/RA distinti, errori ICMPv6 essenziali conservati, limite echo non aggirabile da ACCEPT generico, DoT prima di SPI, prefissi peer VPN espliciti. La parità completa delle policy multi-zona IPv6 richiede ancora configurazione e collaudo dedicati.
- HTTP resta disponibile. SHA-256 esterno attendibile obbligatorio per download HTTP. Supporto Ed25519 con chiave pubblica root-pinned `/etc/iptm-update-ed25519.pub`: dopo provisioning tutti i nuovi aggiornamenti devono essere firmati. Senza chiave, compatibilità con gli aggiornamenti precedenti. Nessuna chiave di terzi viene installata automaticamente.
- Revisione bozza: segnalazione reti amministrative ambigue e ingressi non verificati.
- Collaudi statici e generazione offline; nessuna certificazione di traffico reale, CAKE o prestazioni su DietPi.

## 6.0.6 — Ordine delle regole aziendali, profilo minimo, IPv6

- Ordine FORWARD: isolamento tra reti, rete ospiti e blocklist in uscita sono ora valutati subito dopo `ESTABLISHED` e **prima** dei permessi di uscita e dei port-forward. Prima potevano essere aggirati (LAN/SERVER/ospiti verso un host DMZ pubblicato, ospiti verso reti private raggiungibili dalla WAN, IP presenti in una blocklist in uscita). Verificato con traffico reale tra network namespace; il contenuto dei ruleset resta identico, cambia solo l'ordine.
- `blockping` ora precede la regola ICMP limitata: con `icmp_limit` attivo il ping dalla WAN restava invece accettato.
- Profilo minimo: con NAT attivo imposta `lan_out_fwd`, così la LAN non perde Internet dopo il reset.
- IPv6: neighbor discovery sempre accettato (anche con `icmp` disattivato); i DROP anti-bogon precedono gli ICMPv6 opzionali; rimosso un `INVALID` duplicato.
- IPv4: rimossa la regola duplicata `--tcp-flags FIN,SYN FIN,SYN` (identica a `SYN,FIN SYN,FIN`).
- Limite noto, non modificato: l'anti-lockout concede la gestione (SSH/UI) a tutte le reti in `lan_nets`; una rete DMZ o SERVER inserita in `lan_nets` può quindi raggiungere l'amministrazione del firewall.

