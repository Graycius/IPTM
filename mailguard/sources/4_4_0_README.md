## MailGuard 4.4.0 — paginazione configurabile

Selettori da 100 a 1000 elementi, a passi di 100; preferenze persistenti; consultazione IMAP a blocchi; limiti operativi invariati. Aggiornamento cumulativo con rollback del solo codice e conservazione delle ultime tre copie. Candidata: distribuire dopo i test della 4.4.0.

# MailGuard 4.4.0 — Sorgente nativo e interfaccia

Aggiornamento cumulativo diretto dalla 4.0.1, 4.0.2, 4.0.3, 4.1.0, 4.1.1, 4.2.0 4.3.0, 4.3.1, 4.3.2, 4.3.3, 4.3.4, 4.3.5, 4.3.6, 4.3.7 e 4.3.8 ufficiali. Nessun aggiornamento intermedio né SHA manuale. Non interviene su IPTM, Suricata, CrowdSec, Redis o Rspamd. Limiti di risorse fissi.

- La directory `src/mailguard_modules316` è ora il sorgente applicativo canonico, modificabile direttamente. La build non dipende da uno ZIP storico e non applica patch testuali. Il launcher contiene soltanto verifica di integrità, caricamento dei moduli e avvio. Un archivio dei moduli assente o alterato impedisce l'avvio. Il nome ABI 316 resta per compatibilità con installazione e rollback.
- Spam, INBOX, quarantena, caselle, cartelle da controllare e diagnostica: selezione immediata, senza scegliere prima un’azione. Barre delle azioni sopra le righe, persistenti durante lo scorrimento, selezione fino al limite operativo (50 messaggi, 20 riesami diagnostici, 100 verifiche storiche), contatore e stato delle azioni incompatibili. Le selezioni non vengono cancellate dal cambio di azione. Conferma esplicita e controlli server invariati. Senza JavaScript restano utilizzabili le singole caselle di selezione e i pulsanti nativi; il selettore generale è mostrato soltanto quando il relativo script è disponibile.
- Pannello: risposta HTTP 503 esplicita per saturazione, intestazioni di sicurezza, stile tabella e focus da tastiera migliorati. I test includono Chromium e axe sulle pagine campione, non sono una certificazione integrale WCAG.
- Aggiornamenti: il registro persistente non viene azzerato in migrazione; una richiesta precedente interrotta impedisce la nuova installazione. L'inventario non propone copie con database corrotto. Si conservano massimo tre versioni distinte riconosciute e copie non integre per recupero. Rollback applicativo anche a servizio fermo nelle condizioni previste. Nuovi pacchetti completi ufficiali dal formato nativo (dalla 4.4.0): in Aggiornamenti inserisci la versione pubblicata e conferma. Il worker root scarica ZIP e SHA256 esclusivamente dal repository Graycius/IPTM con HTTPS verificato, con redirect limitati ai server di distribuzione GitHub, e avvia l'installer in una unità systemd separata. Il browser non può fornire URL, codice o SHA. La fiducia è nel repository ufficiale e nel TLS; non è una firma indipendente del pacchetto. Il download richiede accesso a GitHub, e i futuri pacchetti devono rispettare il contratto nativo. Per aggiornamenti offline resta SSH. Non vengono eseguiti ZIP arbitrari caricati da una sessione HTTP. In caso di interruzione, consultare mailguard-backup stato; annulla-update --conferma annulla soltanto richieste orfane con runtime sano e nessuna manutenzione in corso. Test download/orchestrazione simulati; nessuna release futura reale disponibile al collaudo.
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
BASE=https://raw.githubusercontent.com/Graycius/IPTM/main/mailguard/4.4.0
PKG=MailGuard_Rspamd_4.4.0_AGGIORNAMENTO_COMPLETO.zip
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
python3 install_440.py --verify-only
bash INSTALLA.sh
BASH
```

[Pacchetto completo](https://github.com/Graycius/IPTM/releases/download/mailguard-v4.4.0/MailGuard_Rspamd_4.4.0_AGGIORNAMENTO_COMPLETO.zip) · [Runtime SSH](https://github.com/Graycius/IPTM/releases/download/mailguard-v4.4.0/MailGuard_Rspamd_4.4.0_UPDATE_SSH.zip) · [Sorgenti](https://github.com/Graycius/IPTM/releases/download/mailguard-v4.4.0/MailGuard_Rspamd_4.4.0_SOURCE.zip).

L'installer completo è un aggiornamento cumulativo per installazioni esistenti, non un setup autonomo da zero. Verificare su DietPi il funzionamento delle caselle reali dopo l'aggiornamento. Le preferenze di paginazione sono del pannello amministrativo e sono salvate per sezione nel database. I limiti dei batch restano separati dalla visualizzazione.

## Correzione cestino Gmail

Verifica preventiva di presenza UID, fallback in sola lettura tramite X-GM-MSGID e impronta esatta se COPYUID non è utilizzabile; nessun MOVE ripetuto. Gli intenti storici rimangono da riconciliare in Diagnostica; non riaccodare indiscriminatamente gli esiti incerti. La riconciliazione verificata aggiorna anche l'ultima voce di coda corrispondente. Non è confermata la causa esatta degli errori storici senza log del server.

## Aggiornamento con intenti cestino pendenti

La 4.4.0 consente l'aggiornamento in avanti da 4.3.2/4.3.3/4.3.4/4.3.5 anche con intenti `trash` durevoli, se la casella è in pausa, l'identità e l'evidenza coincidono e non esistono operazioni in corso, apprendimenti incerti o altri esiti senza intento. La verifica è in sola lettura prima e dopo l'arresto del servizio. Non cancella né ripete alcuna operazione IMAP. Gli altri casi e il rollback mantengono il blocco prudenziale.

## Prestazioni cestino

Connessione IMAP riutilizzata per le operazioni cestino; turno di massimo 20 messaggi e 15 secondi fra un messaggio e il successivo. LIST condiviso tra rilevamento Spam/Cestino e una sola selezione scrivibile della sorgente. La verifica del singolo UID e il journal durevole restano obbligatori: non vengono inviati MOVE multi-UID, né eliminata l'impronta integrale, perché il registro supporta un solo intento per casella. La riconciliazione verificata di un cestino su una casella già sospesa non cambia la revisione; i vecchi task con revisioni obsolete richiedono una nuova selezione. Limiti di risorse invariati. Nessun benchmark su DietPi fisico.

## Cestino Gmail veloce

Solo per imap.gmail.com con MOVE e X-GM-EXT-1: blocchi fino a 20 UID, lettura cumulativa degli identificativi Gmail senza download di corpi o allegati, verifica della sorgente e della destinazione e journal persistente per ogni task. Nessun EXPUNGE o ripetizione automatica. Se una parte del lotto resta incerta, riconciliare in Diagnostica; gli aggiornamenti futuri e il rollback rifiutano un lotto multiplo non risolto. Altri provider e richieste singole usano il percorso conservativo. Nessuna misurazione su Gmail reale o DietPi fisico.

## Operazioni Spam e addestramento 4.4.0

Le richieste di ripristino/cestino possono essere accodate durante un MOVE precedente; l'esecuzione rimane sospesa finché gli esiti incerti non sono riconciliati. Le regole mittente/dominio e le azioni combinate possono essere differite in coda, con verifica dei messaggi e aggiornamento atomico delle regole. Il ripristino semplice Gmail usa MOVE multiplo fino a 20 UID su caselle già sospese e conserva la protezione dal riclassificare i messaggi. L'addestramento usa turni fino a 10 messaggi senza alterare la semantica Bayes o saltare il download necessario; il ripristino con addestramento conserva il percorso verificato individuale. Gli altri provider conservano il percorso compatibile. Le richieste con revisione non più valida non sono riattivate senza conferma. L'installer ammette gli intenti Gmail trash-batch integri dalla 4.3.6, senza cancellarli. Nessun benchmark su provider reale.

## Recupero automatico 4.4.0

Ogni 60 secondi il worker manuale può controllare una casella con esiti pendenti. Gli apprendimenti incerti con evidenza coerente vengono isolati (impronta conservata, nessun nuovo addestramento, nessuna dichiarazione di successo); le richieste indipendenti possono proseguire. I MOVE sono riconciliati in sola lettura ove dimostrabili. Un controller di ripristino in revisione viene liberato solo senza intenti/esiti incerti residui, casella in pausa e revisione invariata. Le attività fallite conservano il proprio esito; il filtro non viene riattivato. Gli esiti non dimostrabili o incoerenti restano in Diagnostica. L'upgrade da 4.3.7 conserva anche gli intenti Bayes validi non ancora archiviati; nessun azzeramento del database. I test su provider reali restano necessari.

## Analisi intelligente 4.4.0

Aprire Analisi intelligente dalla navigazione avanzata o dalla panoramica. Il motore nativo osserva soltanto contatori di caselle, coda, intenti, errori, RAM, salute worker, feedback ham/spam e campagne già registrate; propone verifiche senza cambiare configurazione, avviare IMAP o richiedere modelli. L'analisi è istantanea, non un monitor storico. La seconda opinione è facoltativa, esplicitamente autorizzata per ogni richiesta, solo con coda manuale libera e RAM sufficiente. Nessun contenuto, oggetto, mittente, account o credenziale entra nel prompt. Risposte testuali, non eseguibili. Nessuna IA nel percorso Rspamd.

IPTM: avviare da IPTM il modello locale già installato (llama.cpp, 127.0.0.1:8080, un solo slot). Per autorizzare il collegamento, creare da root un drop-in systemd dedicato, dopo avere sospeso la coda e verificato l'assenza di operazioni in corso:

```bash
test -s /var/lib/iptm-advisor/local-api.key
install -d -m 0700 /etc/iptm-mailguard-advisor
install -m 0600 -o root -g root /var/lib/iptm-advisor/local-api.key /etc/iptm-mailguard-advisor/api.key
install -d -m 0755 /etc/systemd/system/iptm-mailguard.service.d
printf '[Service]\nLoadCredential=iptm-advisor-api:/etc/iptm-mailguard-advisor/api.key\n' > /etc/systemd/system/iptm-mailguard.service.d/90-advisor-credential.conf
systemctl daemon-reload
systemctl restart iptm-mailguard.service
```

La credenziale resta gestita da systemd, non viene letta direttamente dal percorso IPTM né mostrata nel pannello. La copia root privata evita che l'arresto del modello IPTM (che può cancellare la chiave originale) impedisca l'avvio di MailGuard. Quando IPTM ruota la chiave, ripetere il collegamento in condizioni sicure per ricaricarla; non riavviare durante operazioni in corso. Per disabilitare, rimuovere soltanto il drop-in dedicato e la copia privata, quindi daemon-reload e riavvio controllato. Non rendere il file IPTM leggibile al servizio. Nessun modello o runtime duplicato, nessun avvio automatico da MailGuard. Alternative solo su loopback: API compatibile sulla porta 8000, Ollama sulla 11434 con modello locale esplicito; non sono supportati endpoint remoti. La soglia di ammissione è 256 MiB disponibili per IPTM già avviato, 768 MiB per alternative; non modifica i limiti fissi di scansione. Non sono ancora integrati classificazione IA del singolo messaggio, osservazione storica o stima dei falsi positivi: l'Advisor è diagnostico e mostra soltanto feedback già registrato. Test con backend simulato, non benchmark sul gateway.
