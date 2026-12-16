## MailGuard 4.4.3 — paginazione configurabile

Selettori da 100 a 1000 elementi, a passi di 100; preferenze persistenti; consultazione IMAP a blocchi; limiti operativi invariati. Aggiornamento cumulativo con rollback del solo codice e conservazione delle ultime tre copie. Candidata: distribuire dopo i test della 4.4.3.

# MailGuard 4.4.3 — Sorgente nativo e interfaccia

Aggiornamento cumulativo diretto dalla 4.0.1, 4.0.2, 4.0.3, 4.1.0, 4.1.1, 4.2.0 4.3.0, 4.3.1, 4.3.2, 4.3.3, 4.3.4, 4.3.5, 4.3.6, 4.3.7 e 4.3.8 ufficiali. Nessun aggiornamento intermedio né SHA manuale. Non interviene su IPTM, Suricata, CrowdSec, Redis o Rspamd. Limiti di risorse fissi.

- La directory `src/mailguard_modules316` è ora il sorgente applicativo canonico, modificabile direttamente. La build non dipende da uno ZIP storico e non applica patch testuali. Il launcher contiene soltanto verifica di integrità, caricamento dei moduli e avvio. Un archivio dei moduli assente o alterato impedisce l'avvio. Il nome ABI 316 resta per compatibilità con installazione e rollback.
- Spam, INBOX, quarantena, caselle, cartelle da controllare e diagnostica: selezione immediata, senza scegliere prima un’azione. Barre delle azioni sopra le righe, persistenti durante lo scorrimento, selezione fino al limite operativo (50 messaggi, 20 riesami diagnostici, 100 verifiche storiche), contatore e stato delle azioni incompatibili. Le selezioni non vengono cancellate dal cambio di azione. Conferma esplicita e controlli server invariati. Senza JavaScript restano utilizzabili le singole caselle di selezione e i pulsanti nativi; il selettore generale è mostrato soltanto quando il relativo script è disponibile.
- Pannello: risposta HTTP 503 esplicita per saturazione, intestazioni di sicurezza, stile tabella e focus da tastiera migliorati. I test includono Chromium e axe sulle pagine campione, non sono una certificazione integrale WCAG.
- Aggiornamenti: il registro persistente non viene azzerato in migrazione; una richiesta precedente interrotta impedisce la nuova installazione. L'inventario non propone copie con database corrotto. Si conservano massimo tre versioni distinte riconosciute e copie non integre per recupero. Rollback applicativo anche a servizio fermo nelle condizioni previste. Nuovi pacchetti completi ufficiali dal formato nativo (dalla 4.4.3): in Aggiornamenti inserisci la versione pubblicata e conferma. Il worker root scarica ZIP e SHA256 esclusivamente dal repository Graycius/IPTM con HTTPS verificato, con redirect limitati ai server di distribuzione GitHub, e avvia l'installer in una unità systemd separata. Il browser non può fornire URL, codice o SHA. La fiducia è nel repository ufficiale e nel TLS; non è una firma indipendente del pacchetto. Il download richiede accesso a GitHub, e i futuri pacchetti devono rispettare il contratto nativo. Per aggiornamenti offline resta SSH. Non vengono eseguiti ZIP arbitrari caricati da una sessione HTTP. In caso di interruzione, consultare mailguard-backup stato; annulla-update --conferma annulla soltanto richieste orfane con runtime sano e nessuna manutenzione in corso. Test download/orchestrazione simulati; nessuna release futura reale disponibile al collaudo.
- Il pannello HTTP non cifra le credenziali: utilizzare esclusivamente rete amministrativa affidabile o WireGuard, mai WAN. Le prove su DietPi fisico, Gmail e PEC reali, il disaster recovery completo e il penetration test di produzione rimangono distinti dai test automatizzati.

Installazione: mettere in pausa la coda manuale e attendere le operazioni attive. Estrarre il pacchetto completo in una directory privata e avviare da root:

```bash
bash INSTALLA.sh
```

Per gli aggiornamenti e il ripristino: `mailguard-backup lista`, `mailguard-backup stato`, `mailguard-backup pulisci`, `mailguard-backup rollback 1 --conferma`, `mailguard-backup installa --conferma`.

La release è una prerelease: regressione nativa, HTTP locale e filesystem/SQLite reali, provider e systemd simulati, TLS/IMAP locale reale, CodeQL security-extended sui sorgenti nativi. Il report axe è conservato nel repository. La riorganizzazione elimina la duplicazione del motore, ma non costituisce una riscrittura semantica integrale del filtro antispam o di tutte le pagine.
## Aggiornamento diretto da SSH

Da root, dopo aver messo in pausa la coda manuale e verificato che non siano in corso operazioni:

```bash
bash <<'BASH'
set -euo pipefail
BASE=https://raw.githubusercontent.com/Graycius/IPTM/main/mailguard/4.4.3
PKG=MailGuard_Rspamd_4.4.3_AGGIORNAMENTO_COMPLETO.zip
TMP=$(mktemp -d)
trap 'rm -rf "$TMP"' EXIT
cd "$TMP"
curl -fLsS "$BASE/RELEASE_SHA256SUMS.txt" -o SHA256SUMS.txt
curl -fLsS "$BASE/$PKG" -o "$PKG"
awk -v f="$PKG" '$2 == f' SHA256SUMS.txt > verifica.txt
test -s verifica.txt
sha256sum -c verifica.txt
python3 -m zipfile -e "$PKG" setup
cd setup
python3 install_443.py --verify-only
bash INSTALLA.sh
BASH
```

[Pacchetto completo](https://github.com/Graycius/IPTM/releases/download/mailguard-v4.4.3/MailGuard_Rspamd_4.4.3_AGGIORNAMENTO_COMPLETO.zip) · [Runtime SSH](https://github.com/Graycius/IPTM/releases/download/mailguard-v4.4.3/MailGuard_Rspamd_4.4.3_UPDATE_SSH.zip) · [Sorgenti](https://github.com/Graycius/IPTM/releases/download/mailguard-v4.4.3/MailGuard_Rspamd_4.4.3_SOURCE.zip).

L'installer completo è un aggiornamento cumulativo per installazioni esistenti, non un setup autonomo da zero. Verificare su DietPi il funzionamento delle caselle reali dopo l'aggiornamento. Le preferenze di paginazione sono del pannello amministrativo e sono salvate per sezione nel database. I limiti dei batch restano separati dalla visualizzazione.

## Correzione cestino Gmail

Verifica preventiva di presenza UID, fallback in sola lettura tramite X-GM-MSGID e impronta esatta se COPYUID non è utilizzabile; nessun MOVE ripetuto. Gli intenti storici rimangono da riconciliare in Diagnostica; non riaccodare indiscriminatamente gli esiti incerti. La riconciliazione verificata aggiorna anche l'ultima voce di coda corrispondente. Non è confermata la causa esatta degli errori storici senza log del server.

## Aggiornamento con intenti cestino pendenti

La 4.4.3 consente l'aggiornamento in avanti da 4.3.2/4.3.3/4.3.4/4.3.5 anche con intenti `trash` durevoli, se la casella è in pausa, l'identità e l'evidenza coincidono e non esistono operazioni in corso, apprendimenti incerti o altri esiti senza intento. La verifica è in sola lettura prima e dopo l'arresto del servizio. Non cancella né ripete alcuna operazione IMAP. Gli altri casi e il rollback mantengono il blocco prudenziale.

## Prestazioni cestino

Connessione IMAP riutilizzata per le operazioni cestino; turno di massimo 20 messaggi e 15 secondi fra un messaggio e il successivo. LIST condiviso tra rilevamento Spam/Cestino e una sola selezione scrivibile della sorgente. La verifica del singolo UID e il journal durevole restano obbligatori: non vengono inviati MOVE multi-UID, né eliminata l'impronta integrale, perché il registro supporta un solo intento per casella. La riconciliazione verificata di un cestino su una casella già sospesa non cambia la revisione; i vecchi task con revisioni obsolete richiedono una nuova selezione. Limiti di risorse invariati. Nessun benchmark su DietPi fisico.

## Cestino Gmail veloce

Solo per imap.gmail.com con MOVE e X-GM-EXT-1: blocchi fino a 20 UID, lettura cumulativa degli identificativi Gmail senza download di corpi o allegati, verifica della sorgente e della destinazione e journal persistente per ogni task. Nessun EXPUNGE o ripetizione automatica. Se una parte del lotto resta incerta, riconciliare in Diagnostica; gli aggiornamenti futuri e il rollback rifiutano un lotto multiplo non risolto. Altri provider e richieste singole usano il percorso conservativo. Nessuna misurazione su Gmail reale o DietPi fisico.

## Operazioni Spam e addestramento 4.4.3

Le richieste di ripristino/cestino possono essere accodate durante un MOVE precedente; l'esecuzione rimane sospesa finché gli esiti incerti non sono riconciliati. Le regole mittente/dominio e le azioni combinate possono essere differite in coda, con verifica dei messaggi e aggiornamento atomico delle regole. Il ripristino semplice Gmail usa MOVE multiplo fino a 20 UID su caselle già sospese e conserva la protezione dal riclassificare i messaggi. L'addestramento usa turni fino a 10 messaggi senza alterare la semantica Bayes o saltare il download necessario; il ripristino con addestramento conserva il percorso verificato individuale. Gli altri provider conservano il percorso compatibile. Le richieste con revisione non più valida non sono riattivate senza conferma. L'installer ammette gli intenti Gmail trash-batch integri dalla 4.3.6, senza cancellarli. Nessun benchmark su provider reale.

## Recupero automatico 4.4.3

Ogni 60 secondi il worker manuale può controllare una casella con esiti pendenti. Gli apprendimenti incerti con evidenza coerente vengono isolati (impronta conservata, nessun nuovo addestramento, nessuna dichiarazione di successo); le richieste indipendenti possono proseguire. I MOVE sono riconciliati in sola lettura ove dimostrabili. Un controller di ripristino in revisione viene liberato solo senza intenti/esiti incerti residui, casella in pausa e revisione invariata. Le attività fallite conservano il proprio esito; il filtro non viene riattivato. Gli esiti non dimostrabili o incoerenti restano in Diagnostica. L'upgrade da 4.3.7 conserva anche gli intenti Bayes validi non ancora archiviati; nessun azzeramento del database. I test su provider reali restano necessari.

## Protezione AI: un solo clic

Aprire la Panoramica e premere **Abilita protezione AI**. Non occorrono SSH, credenziali inserite a mano o riavvii del servizio. L'impostazione è persistente. Le prossime analisi delle caselle compatibili usano il filtro nativo adattivo già esistente al posto della modalità di osservazione; modalità esplicite off, caselle istituzionali e protezioni dei falsi positivi restano rispettate. Rspamd rimane il motore principale. Non si modificano lo stato pausa/simulazione/attivo, le revisioni delle caselle o gli intenti.

Quando la coda manuale è libera e c'è RAM disponibile, il worker automatico prepara una richiesta di sola diagnostica con contatori aggregati. Il worker root già utilizzato per gli aggiornamenti usa il server llama.cpp IPTM su loopback, con autenticazione interna e senza consegnare la chiave al browser o a MailGuard. Se il modello è spento, tenta l'avvio tramite il helper IPTM soltanto se esiste un modello selezionabile in sicurezza (modello ricordato o singolo modello installato all'abilitazione) e le risorse lo consentono. Rispetta l'arresto esplicito di IPTM; nessun download automatico, nessun runtime duplicato. Nessun testo delle email, mittente, oggetto o credenziale nel prompt. Intervallo minimo 15 minuti; il risultato è consultivo e non viene utilizzato per eseguire MOVE, cambiare soglie o classificare una singola email. Se il backend non è disponibile o occupato, la protezione nativa continua. Il pulsante Disabilita interrompe nuove richieste e ripristina le politiche precedenti; non arresta il server condiviso.

L'aggiornamento dalla 4.4.2 può essere richiesto dalla WebUI in Impostazioni e strumenti → Aggiornamenti → Scarica e installa versione ufficiale, versione 4.4.3, con conferma. Nessun SHA da inserire manualmente. Il motore IPTM reale e il timer del gateway fisico richiedono ancora collaudo operativo.


## Addestramento AI e spostamento autonomo 4.4.3

Aprire Analisi intelligente → Abilita spostamento autonomo AI. È un consenso separato dal semplice Advisor. Gli esempi confermati tramite Impara spam, Impara non spam e correzione vengono riutilizzati automaticamente dal classificatore nativo supervisionato: firme SimHash con chiave per casella, fino a 1000 esempi, ultimi 90 giorni; almeno 10 firme distinte per ciascuna classe e almeno tre esempi spam vicini senza alcun esempio ham vicino. Il risultato non è una probabilità calibrata. Per uno spostamento aggiuntivo sotto soglia occorrono anche evidenze Rspamd e uno scarto massimo di 2 punti; veto su whitelist, ham, protezione del ripristino, analisi incompleta e antivirus richiesto. Solo caselle con modalità adattiva (osservazione resa adattiva dalla protezione AI), non istituzionali. Solo il normale filtro INBOX già attivo può effettuare MOVE verso Spam; in simulazione resta candidato, le caselle sospese non vengono riattivate. Il registro conserva la motivazione e il percorso di recupero esistente. Correzioni e modifiche invalidano i verdetti in cache; niente apprendimento automatico dalle proprie previsioni, niente cancellazione definitiva. Disabilitare la protezione AI disattiva anche lo spostamento autonomo. Nessun contenuto inviato al motore generativo, che rimane Advisor consultivo. È un classificatore locale leggero, non un fine-tuning di llama.cpp. Test sintetici, efficacia reale da misurare sul corpus dell'utente.

## Audit di affidabilità 4.4.3

Correzioni mirate dopo revisione del percorso AI, registri di recupero, cache e broker locale. Nuovo limite di sicurezza persistente: 25 tentativi AI aggiuntivi per casella/giorno UTC (anche se il MOVE resta incerto); il filtro ordinario Rspamd non è limitato. La prenotazione è nella stessa transazione dell'intento MOVE, con consenso corrente, casella attiva, politica compatibile e protezione istituzionale. In simulazione non si consuma il limite. Le prove addestrate scadono e la classe è ricalcolata dopo feedback anche senza firma di campagna. Veto esplicito sugli esiti antivirus non confermati. Firma campagna calcolata una sola volta per valutazione, al massimo 4 MiB di MIME; Rspamd/AV e protezioni ordinarie continuano per le email più grandi. Marker di recupero MOVE compatibile anche con i log della 4.4.2. Il broker periodico non riavvia più un modello IPTM fermato. L'interfaccia distingue caselle sospese, simulazione, addestramento e limite residuo. Sono limiti prudenziali, non una certificazione NASA, un pentest indipendente o un benchmark sul DietPi. Il fine-tuning generativo resta escluso.
