# Audit Tecnico sui 7 Assi (P0–P3) — IPTM / MailGuard / Genietto

Data baseline: 2026-12-20 · Commit: `cc59874` (`main`)

## 1. Sicurezza updater e supply chain
- **P0 (IPTM)**: `extensions/native_update.py` esegue `verify_publisher_signature()` solo se `require_publisher=True`, ma ritorna silenziosamente `False` se lo ZIP è privo di firma o manca `/etc/iptm-update-ed25519.pub`. `rollback_local_release` chiama `parse_package(archive, sha)` senza `require_publisher`.
- **P0 (MailGuard)**: `mailguard/4.4.16/full_update.py` impone `ORIGIN='https://github.com/Graycius/IPTM/releases/download/'` e confronto byte-per-byte con release GitHub o copia locale. Dipendenza rigida da GitHub da rimuovere definitivamente.
- **P1 (IPTM)**: `actions/update_backup.php` accetta HTTP con `confirm_http_unverified` ma non richiede conferma esplicita `confirm_unsigned` per archivi privi di firma Ed25519 verificata; inoltre il messaggio in `modules/01_core_utilities.php:120` dichiara erroneamente un SHA-256 verificato obbligatorio per HTTP.
- **P2 (Supply chain)**: mancanza di manifest SBOM/policy unificata feed e chiave pubblica segnaposto documentata.

## 2. Trasporto, accesso e API
- **P1 (IPTM API)**: snippet Home Assistant/Prometheus in `modules/26_health_dns_qos_pages.php:1848-1871` mostra `?token=YOUR_TOKEN` in query string (rischio leakage in log/referer/proxy).
- **P1 (MailGuard 2FA)**: `totp`, `verify_totp` (con `last_counter` anti-replay) e `otp_page` esistono in `u14_security_updates.py` ma non sono collegati a `/login` né configurabili da `/security`.
- **P1 (HTTPS lighttpd)**: l'host reale usa lighttpd + PHP su Debian/DietPi Trixie senza HTTPS; `installer/setup/install.py` supporta solo Apache e blocca lighttpd. Serve abilitazione HTTPS opzionale, non distruttiva, con backup e rollback.

## 3. Funzionalità IPS / Integrazioni
- **P2 (Suricata)**: il pacchetto custom `suricata-atom/` (`suricata-atom-amd64.deb`, rollback `atom2`, `SHA256SUMS.txt`) non è installabile dal pannello IPTM né affiancato alla scelta dei repository Debian ufficiali (`apt`).

## 4. Genietto / AI e governance decisionale
- **P1**: mancano helper strutturati multi-step per verifica vincoli/contraddizioni, memoria di sessione mirata, citazione evidenze interne e dry-run unificato per le azioni AI richieste su IPTM (diagnosi, anomalie/trend, simulazione impatto, report esecutivi, patch con conferma, automazioni) e MailGuard (triage/rischi, risposta sicura, BEC/phishing, regole quarantena/allowlist proposte, sintesi thread, audit export).
- **Vincolo architetturale**: `genietto/core.py` e i 4 file `CORE_FILES` (`planner.py`, `domain_plans.py`, `runtime_adapters.py`, `mailguard_panel.py`) devono restare byte-identici ai bundle embedded in `operator_insights.py`, `u06_scoring.py` e `mailguard/4.4.16/build_4416.py`. Nuove capacità AI vanno aggiunte in moduli dedicati senza alterare la firma ABI 1.

## 5. UI / UX e accessibilità
- **P2**: aggiungere banner aggiornamenti non invasivo (da cache locale, zero fetch sincroni al caricamento pagina), vista primaria essenziale con preset sicuri, disclosure progressiva (`<details>` / Avanzate / Esperto), validazione inline e stati errore strutturati con recupero/undo.
- **P3**: uniformare design token CSS tra IPTM (`assets/app.css`) e MailGuard (`u12_dashboard.py`), mantenendo intatti gli hash CSP.

## 6. Dati, integrità e documentazione
- **P2**: normalizzazione fine-riga LF nei check locali (`core.autocrlf=true` causa falsi mismatch su `CHANGELOG.md` e `runtime/iptm-helper` in Windows); documentare configurazione feed, chiave pubblica segnaposto, procedura HTTPS lighttpd Trixie, installazione Suricata Debian vs custom, API header-only, 2FA MailGuard e policy backup/supply chain.

## 7. Verifica e rilasciabilità
- **P2**: `php` non è presente in ambiente locale Windows; i test PHP/HTTP e i laboratori kernel restano demandati a CI Linux (`ubuntu-24.04`). Tutti i controlli Python/JS/JSON/manifest vengono verificati localmente e nei test automatici aggiunti per ogni Wave.
