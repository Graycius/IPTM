# Revisione viste IPTM e MailGuard

Data: 2026-12-22. Metodo: inventario statico del codice attivo. Su Windows non
è disponibile un browser: nessuna modifica HTML è stata fatta senza una prova
automatica.

## Navigazione IPTM (`modules/29_render_frontend.php`)

- 11 gruppi, 59 voci di menu, 59 handler in `$IPTM_PAGE_HANDLERS`.
- Nessun duplicato, nessuna voce senza handler, nessun handler fuori menu.
- Gruppi: overview 7, uplink 3, dns 6, firewall 12, vpn 1, qos 2,
  protection 8, clients 3, services 4, system 10, apply 3.

## Navigazione MailGuard (4.4.19)

- 23 voci, 22 uniche (`/` è home e dashboard), tutte risolte nelle route di
  `u15_http.py`.
- Route non in menu: login, logout, otp, oauth, wizard (flussi), più
  `/accounts/bulk`, `/quarantine/bulk`, `/training/preview` (endpoint).
- Unico falso positivo dell'analisi: `/etc/iptm-mailguard/rspamd-password`
  non è una route.

## Vista Genietto IPTM (`?p=rulesaudit`)

Aree di interazione: consigli semantici, revisione della policy, audit
completo, conversione manuale, dipendenze operative, import di `rules.v4`.

Verifica delle due aree sulle ridondanze:

- `iptm_genietto_semantic_ui` (`modules/42_policy_review.php:682-695`) prepara
  una bozza con prova di copertura per regole ACCEPT di concessione.
- `iptm_policy_review_ui` (`modules/42_policy_review.php:502-517`) esegue
  l'analisi statica IPv4 con tabella di riscontri e shadow evidence.

Sono complementari, non duplicate: nessuna fusione. L'ordine della pagina è
consigli → revisione → audit completo, con navigazione per ancore.

## Proposte

- IPTM: mantenere una vista per compito; usare la barra di navigazione come
  indice e i dettagli espandibili invece di nuove pagine.
- MailGuard: nessuna modifica al runtime senza una nuova release; le proposte
  vanno accodate alla prossima.
- Entrambi: niente nuove viste se il contenuto può stare in una sezione
  `details` della vista esistente.
