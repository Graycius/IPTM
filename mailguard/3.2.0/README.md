# IPTM MailGuard 3.2.0 — scansione adattiva e Gmail

Candidato cumulativo, derivato dagli archivi verificati 3.1.7–3.1.9. Supporta aggiornamenti dalla 3.1.6 ufficiale, R6 con backup originale verificabile, 3.1.7, 3.1.8 e 3.1.9. Non modifica IPTM, firewall, Rspamd, credenziali, soglie, cartelle selezionate o scelta di attivazione del filtro.

## Novità

- Profilo adattivo di scansione: usa MemAvailable, eventuale limite cgroup e pressione memoria Linux PSI full avg10. Con meno di 128 MiB effettivi non avvia nuovi lavori; sotto 512 MiB o con PSI full avg10 >= 2% limita la scansione a un worker e lotti da 8 UID, senza prefetch. Su host fino a 3 GiB, al massimo due worker di scansione e lotti fino a 24 UID; con risorse adeguate, su host maggiori, massimo quattro worker e lotti da 64. I lavori già avviati non vengono terminati. Queste sono soglie prudenziali, non limiti rigidi di RSS o garanzie di assenza di OOM. Il pannello Diagnostica mostra profilo, swap e PSI.
- Cache X-GM-MSGID Gmail in sola lettura: durata massima per i risultati per identità Gmail estesa da 10 a 30 minuti; convalida provider, identità, dimensione, account, revisione ed epoca del modello. Controllo dell'epoca anche prima di registrare il risultato cached di una cartella aggiuntiva. Nessun uso della cache per autorizzare MOVE del filtro attivo, nessuna scorciatoia se antivirus attivo, regole temporanee o casella istituzionale. Cache in memoria ridotta in condizioni di risorse scarse.
- MOVE automatici Gmail: se COPYUID non è disponibile o non coincide con la validità della destinazione, ricerca del messaggio tramite X-GM-MSGID nella cartella spam verificata; richiede una sola corrispondenza e conferma UID e X-GM-MSGID. Prima di continuare torna in INBOX e verifica UIDVALIDITY. In caso di timeout o errore non ripete MOVE.
- Ripristino a blocchi anche per caselle già sospese. La configurazione precedente viene mantenuta: se era in pausa non è attivata automaticamente. Nuovi esiti distinguono filtro attivo ripristinato, simulazione ripristinata e filtro già in pausa. Nessuna riattivazione se ci sono intenti incerti. I blocchi restano da massimo cinque email.
- Recupero 3.1.9 esteso alle caselle in pausa, senza riabilitarle. Coda in pausa e conferma esplicita restano obbligatorie.
- Diagnostica: nuova sezione per i ripristini storici con UID ignoto, mostra fino a 20 record non ancora controllati, con metadati decifrati soltanto nell'interfaccia amministrativa (se disponibili). Registra una dichiarazione di verifica nel client, **non** inventa la destinazione, non modifica la protezione, non effettua MOVE o apprendimento, non riattiva il filtro. Gli esiti incerti preesistenti restano consultabili. La verifica automatica dei vecchi UID privi di evidenze non è possibile.
- Velocità residua: le stime vengono sospese quando la casella è in pausa; nessuna stima artificiale di completamento.

## Installazione SSH

```bash
python3 install_320.py --verify-only
sudo python3 install_320.py --apply
```

Tenere la coda manuale in pausa e attendere la conclusione degli intenti attivi. L'installer ricostruisce la 3.2.0 da una base immutabile con SHA-256 dei pacchetti intermedi e finali fissati, verifica compilazione e regressioni sintetiche, crea backup SQLite/runtime, controlla worker e proxy 8443 e ripristina i file precedenti se l'avvio fallisce. Non ripristina automaticamente il database. Non caricare il ZIP dalla vecchia UI. Non è un installer da zero.

Per il caso Gmail in pausa: completare il recupero con Operazioni > Valuta e riaccoda, riprendere la coda manuale, e verificare gli esiti. Dopo la conclusione e il controllo in Diagnostica, scegliere esplicitamente **Attiva dal cursore attuale** se si desidera riattivare il filtro automatico; non scegliere Riesamina INBOX se non si vuole ricominciare lo storico. Le cartelle aggiuntive sono opzionali; su sistemi piccoli mantenere INBOX e ridurre le etichette sovrapposte se non servono.

## Pacchetti e verifiche

[CI run 49400101573](https://github.com/Graycius/IPTM/actions/runs/49400101573): 96 test sintetici, 192 controlli runtime/HTTP con IMAP simulato, 25 sorgenti compilati. Include i test 3.1.8–3.1.9 e nuove prove su profilo adattivo, blocchi con casella in pausa, cache Gmail isolata per account/revisione/epoca, verifica destinazione con ritorno in INBOX, verifica manuale storica senza mutazioni remote.

[Pacchetti ZIP e sorgenti](https://github.com/Graycius/IPTM/actions/runs/49400101573/artifacts/16813222707). L'artefatto CI può richiedere login e scade secondo la retention di Actions. La build rimane riproducibile:
```bash
python3 install_320.py --build-only --base-package ../3.1.7/MailGuard_Rspamd_3.1.7_UPDATE_SSH.zip --out ./dist
python3 test_runtime_320.py --package ./dist/MailGuard_Rspamd_3.2.0_UPDATE_SSH.zip
```

SHA-256 UPDATE: `385d78276f1b48d64d3ceed49d6b8b580d663ab67897ec8c9df0b467b1665f94`
SHA-256 SOURCE: `17b9db0f31fad41dcae434a5968fae6cda4a781b5bb324219e312d48d8405638`

I test non certificano la latenza, la riduzione di RAM/swap, la presenza dei messaggi reali o il comportamento di systemd/Gmail/Rspamd sul DietPi. Il numero di worker è adattivo e il throughput effettivo va misurato. Il recupero automatico degli errori storici generici e degli UID ignoti senza evidenze resta escluso per sicurezza. Nessuna modifica automatica delle cartelle selezionate. Il nuovo testo di stato si applica ai nuovi ripristini: eventuali messaggi storici restano nel registro.
