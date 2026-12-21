# IPTM MailGuard 3.1.9 — recupero sicuro delle operazioni

Candidata cumulativa basata sulla build verificata 3.1.8. Supporta aggiornamenti dalla 3.1.6 ufficiale, R6 con backup originale verificabile, 3.1.7 e 3.1.8 ufficiali. Non modifica IPTM, firewall, Rspamd o credenziali.

## Novità

- I task delle caselle con MOVE incerto, quarantena con esito incerto, intenti di apprendimento pendenti o blocco in revisione restano in attesa. Le altre caselle possono proseguire. Il controllo è presente sia nella selezione sia nella presa in carico.
- Operazioni mostra il numero di task in attesa di verifica della casella, gli esiti preventivi da valutare e gli esiti storici già riaccodati.
- Il recupero richiede coda in pausa, nessun task o blocco attivo e conferma esplicita. Il pulsante **Valuta e riaccoda** crea nuovi task per al massimo 200 identità distinte, con lotti fino a 50 elementi e blocchi di esecuzione fino a 5 email. Conserva integralmente i vecchi risultati e registra il collegamento al nuovo task in `recovery_v319`.
- Recupera solo il rifiuto preventivo noto: «Esiste uno spostamento incerto nella casella; verifica dal client». Esclude precedenti esiti incompatibili, timeout, errori generici, identità o configurazioni cambiate, duplicati incompatibili e messaggi non disponibili. Ripristina senza riaddestrare se l'apprendimento ham è confermato dal registro locale. In caso di ambiguità non crea il task.
- Nessun MOVE o apprendimento viene effettuato dal pulsante di recupero. Il worker verifica nuovamente identità e UIDVALIDITY IMAP dopo la ripresa della coda.
- I registri originali rimangono nel conteggio storico Da verificare; le righe recuperate sono contrassegnate come riaccodate, non come nuove anomalie.

## Aggiornamento

```bash
python3 install_319.py --verify-only
sudo python3 install_319.py --apply
```

L'installer scarica da un commit immutabile la base 3.1.7, ricostruisce e controlla i digest della 3.1.8 e quelli della 3.1.9. Verifica compilazione, regressioni sintetiche e integrità del pacchetto, crea backup SQLite/runtime, controlla worker e proxy e ripristina i file precedenti se l'avvio fallisce. Non ripristina automaticamente il database. Tenere la coda in pausa durante l'aggiornamento. Non caricare il ZIP dalla vecchia UI. Non è un installer da zero.

## Dopo l'aggiornamento

1. Aprire Operazioni.
2. Lasciare la coda in pausa.
3. In Recupero operazioni selezionare la conferma e premere Valuta e riaccoda.
4. Controllare il risultato; soltanto dopo premere Riprendi coda.
5. Le operazioni non recuperabili richiedono verifica in Diagnostica e nel client. Non eliminare gli intenti a mano.

## Verifiche

[CI run 49397037817](https://github.com/Graycius/IPTM/actions/runs/49397037817): 96 test sintetici, 130 controlli del runtime/HTTP con IMAP simulato, 25 sorgenti compilati. Include la suite cumulativa 3.1.8 e nuovi test di blocco selettivo, recupero idempotente, deduplicazione, ripristino senza nuovo apprendimento e autorizzazione HTTP.

[Pacchetti e installer](https://github.com/Graycius/IPTM/actions/runs/49397037817/artifacts/16812351381) — l'artefatto può richiedere login e scade secondo la retention di Actions. La build rimane riproducibile con `python3 install_319.py --build-only --base-package ../3.1.7/MailGuard_Rspamd_3.1.7_UPDATE_SSH.zip --out ./dist`.

SHA-256 UPDATE: `7cb3aca115974514f2ee4d58c4fefbde2703df7be960af3628bc32781ace0a8d`
SHA-256 SOURCE: `b146558030a6bcab604037e3d8b8e60e696899f7bc04ceb72706176713babadd`

I risultati del collaudo non certificano la latenza, l'effettiva presenza dei messaggi o il comportamento di Gmail/Rspamd e systemd sul DietPi. Nessuna riconciliazione automatica dei vecchi esiti incerti e degli UID ignoti; la diagnostica preesistente rimane disponibile. Il numero di rifiuti preventivi non equivale al numero effettivamente recuperabile. La coda rimane sospesa fino a conferma dell'utente.
