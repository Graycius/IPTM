# MailGuard 3.2.1 — verifica storica multipla

Aggiornamento cumulativo della 3.2.0. In Diagnostica > Ripristini storici con UID ignoto: tabella compatta con casella, mittente, oggetto, cartella e UIDVALIDITY/UID, checkbox per riga, selezione totale delle righe visualizzate, contatore e conferma unica. Fino a 100 record non verificati per schermata; dopo il salvataggio appaiono i successivi. Nessuna selezione predefinita.

La conferma registra esclusivamente la verifica manuale nel client, non prova un UID di destinazione. Transazione atomica con controllo identità, idempotenza e protezione CSRF/Host/Origin; nessuna modifica a posta, filtro o apprendimento. Il limite HTTP di 103 campi vale per questa azione (100 righe + 3 campi); le altre azioni mantengono il limite 64. La selezione totale usa uno script con hash CSP esplicito, senza allentare la policy.

## Installazione
Mettere in pausa la coda manuale e usare `python3 install_321.py --apply` da root. Aggiornamento dalla 3.2.0 e dalle precedenti basi supportate; backup e controllo servizi come nella 3.2.0. Non caricare lo ZIP nella vecchia UI. Non è un installer da zero.

## Verifiche
[CI](https://github.com/Graycius/IPTM/actions/runs/49401812806): 96 test sintetici, 218 controlli runtime/HTTP con IMAP simulato, 25 sorgenti compilati. Verifica di 73 righe nella stessa richiesta HTTP, conferma, atomicità, autenticazione, CSRF, origin e idempotenza. Nessun test browser grafico o sul DietPi reale.
[Archivi verificati](https://github.com/Graycius/IPTM/actions/runs/49401812806/artifacts/16813571205) (retention Actions). Riproduzione: `python3 install_321.py --build-only --base-package ../3.1.7/MailGuard_Rspamd_3.1.7_UPDATE_SSH.zip --out ./dist`.

SHA-256 UPDATE: `83f07e8ae2463d3b830a8e221117fa9679d362f08b9cca6ee0e4c5d585d9c5a7`
SHA-256 SOURCE: `e90aef0868f8486b28def27e6cbccf0fcb5800fec74056fa358450e4c45b75f0`
