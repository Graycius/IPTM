# IPTM 7.1.3 e MailGuard 4.4.14 · candidato in collaudo

La PR #79 prepara un rilascio coordinato. Gli artefatti servono alle prove.
La pubblicazione stabile, l'aggiornamento automatico e l'installazione sul
gateway richiedono ancora le verifiche di seguito.

## Percorso di aggiornamento dalla 7.1.2

Lo ZIP Native Update propone la 7.1.3. Caricalo dalla pagina Aggiornamenti
sul clone di prova con la 7.1.2. Lascia disattivata la reinstallazione forzata.
Il nuovo codice usa una cartella di versione separata. Dopo il passaggio
controlla la versione di applicazione e helper, l’accesso alla console,
lo stato del firewall e la risoluzione dei nomi. Non usare il setup per
aggiornare il sistema esistente.

## Come usare i due pannelli

- In IPTM apri **Porte dei programmi** e cerca **Bitwarden** o **8001**.
  Se usi Vaultwarden con la porta standard, controlla la LAN indicata e
  seleziona il profilo. Salva la bozza, poi verifica le regole e applicale.
  Il riconoscimento del programma da solo non apre porte.
- In **Aggiornamenti** carica lo ZIP del singolo prodotto. IPTM usa il file
  Native Update, MailGuard usa AGGIORNAMENTO_COMPLETO. Non occorrono
  codici da incollare o file di controllo esterni. I controlli interni del
  formato e le copie di sicurezza restano attivi.
- MailGuard 4.4.14 introduce il selettore per le versioni successive.
  Per la prima transizione dalla 4.4.12 su un clone isolato usare il
  programma di installazione completo. In seguito il pannello usa la
  release ufficiale su GitHub o lo ZIP predisposto da root sul server
  come descritto in `mailguard/4.4.14/README.md`.

## Prove riproducibili

Usare un runner di prova isolato con le dipendenze indicate nei workflow
`iptm-711-qa.yml` e `mailguard-4414-qa.yml`. I nomi storici dei file
rimangono compatibili con i collegamenti esistenti. Entrambi i prodotti
devono provenire dallo stesso checkout pulito, con lo storico di Git.

- `tools/build_iptm_712_qa.py` verifica i 129 componenti, il parser
  precedente e l'identità tra aggiornamento e archivio incorporato nel setup.
  Ripete la build e confronta i byte. Il log integrale dei test di installazione
  resta a fianco del setup, così il tempo di esecuzione non cambia lo ZIP.
- `tools/build_mailguard_4414_qa.py` produce due volte runtime, sorgenti,
  aggiornamento completo e setup QA. Il setup riusa cinque componenti
  del setup 4.4.11 e il modello 4.4.13 RC1 verificati con SHA-256. Usa
  runtime, registro e strumenti amministrativi 4.4.14. Una sola copia della
  configurazione del proxy è destinata a root e al gruppo www-data con modo 0640.
  Le installazioni esistenti conservano la configurazione precedente.
- `RELEASE_SHA256SUMS.txt` elenca i tre ZIP del formato di aggiornamento
  ufficiale. Gli updater 4.4.12 e 4.4.13 leggono l'inventario e l'archivio
  tramite un trasporto simulato. `SHA256SUMS.txt` copre anche il setup QA
  e, nel workflow MailGuard, lo script diretto. Nessun file viene pubblicato.
- `tools/verify_iptm_712_mailguard_4414_pair.py` controlla i sei archivi,
  i manifest, la provenienza comune, i 29 moduli MailGuard e il nucleo condiviso.
- I test della transazione partono dal runtime effettivo 4.4.12. Usano file,
  lock e SQLite temporanei con systemd e controlli di salute simulati. Verificano
  il ripristino dopo un errore, il rollback del solo codice con conservazione
  dei dati più recenti e il rifiuto di operazioni pendenti o interrotte.
  Una richiesta al worker resta in coda se uno dei due lock è occupato.
  L'installer manuale può attendere fino a 45 secondi prima della transazione.

## Prima della promozione

- [ ] Associare i risultati CI e gli hash dei pacchetti al commit effettivo
  della prova. Ripetere i controlli in caso di modifica.
- [ ] Verificare su Debian 13 / DietPi amd64 isolato installazione, gruppi,
  permessi effettivi, backup recuperabile, systemd, timer e riavvio.
  Riprodurre il problema del worker e verificare il ciclo seguente al rinvio.
- [ ] Provare con console di ripristino indipendente il rollback della
  connettività del gateway, DNS, accesso amministrativo, WireGuard e regole
  effettivamente in uso. Verificare le risorse sull'hardware di destinazione.
- [ ] Convalidare il servizio con caselle IMAP di prova e provider reali,
  senza operazioni in sospeso. Il rollback del codice conserva il database
  corrente e non annulla operazioni già effettuate sul provider.
- [ ] Completare la verifica dei permessi sul sistema in uso. Per gli
  add-on opzionali Discovery e Zapret2 restano da valutare la riservatezza
  della configurazione e dell'elenco di domini con gli account reali dei servizi.
- [ ] Dopo il collaudo, preparare e verificare la pubblicazione delle versioni
  stabili e l'aggiornamento tramite i canali ufficiali.

## Collaudo del worker con protezioni systemd esistenti

- Ripetere le prove con la directory degli strumenti in sola lettura,
  `ProtectSystem=strict`, `ProtectHome=yes` e un lock condiviso locale
  preesistente in `/run`. Verificare che il lock locale sia disponibile
  anche dopo il riavvio e che nessuna cartella di sistema sia stata aperta
  in scrittura per aggirare il problema.
- Provare la richiesta ufficiale su una macchina isolata. Attendere che
  il worker termini, poi controllare avvio del servizio separato, stato,
  salute della nuova versione e ripristino. La prova della prenotazione
  da sola non convalida il download o l'installazione.
- Controllare i registri privati in `/var/lib/iptm-mailguard-update/worker-private-v1`
  e quelli storici tramite `mailguard-backup stato`. Una richiesta incompleta
  o due lavori attivi devono impedire una seconda installazione. Un vecchio
  lavoro mantiene il proprio registro e la propria autorizzazione.
- Con gli strumenti in sola lettura verificare il rifiuto delle tre operazioni
  locali da web prima della manutenzione. Pulizia, installazione predisposta e
  rollback richiedono la console amministrativa in questo ambiente.
- Un worker 4.4.12 già bloccato non può aggiornarsi da solo. Provare il passaggio
  con l'installer manuale sulla copia del sistema e controllare i dati conservati.
