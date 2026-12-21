# Inventario software e dati operativi

[`audit/sbom.cdx.json`](audit/sbom.cdx.json) è una distinta statica CycloneDX 1.5.
Le 129 voci del manifest IPTM comprendono i moduli PHP e i controller.
La distinta elenca anche il setup IPTM, i sorgenti e gli strumenti di MailGuard
4.4.16, i due DEB Suricata e le provenienze di Bootstrap e llama.cpp.
La versione del sistema operativo e quelle dei pacchetti APT dipendono
dall'host: le dipendenze esterne sono indicate come opzionali rispetto
all'insieme dei profili. Per verificare un host usare anche l'inventario dpkg.

## Controllo riproducibile

1. Da un checkout Git eseguire `python -B tools/sync_wave.py` e
   `python -B tools/generate_sbom.py`. Le due verifiche operano offline.
2. Se cambiano i componenti, controllare provenienza, licenze, variazione degli
   hash e corrispondenza tra sorgenti e pacchetti. Per il server di inferenza
   vedere `extensions/llama_notices.txt`; i modelli sono separati.
3. Soltanto dopo la revisione eseguire `python -B tools/generate_sbom.py --write`
   e includere il diff dell'inventario nella PR. Il generatore rifiuta discrepanze
   rispetto al manifest IPTM e ai checksum dichiarati dei DEB.

La distinta descrive i file di questo ramo. Gli ZIP già pubblicati conservano
i propri checksum. L'inventario non autentica un download e non sostituisce
le verifiche delle firme, i test di installazione o il registro degli aggiornamenti.

## Dati e accesso

| Dato | Ambito e conservazione | Regola operativa |
|---|---|---|
| Aggiornamenti | Solo upload locale dello ZIP; SHA-256 atteso facoltativo | Verifica di versione, struttura e integrità nel worker; nessuna chiave o feed da distribuire. Vedi [Aggiornamenti](UPDATE_FEED.md). |
| Genietto IPTM | Ultimo report locale, sostituito a ogni ciclo; la UI lo scarta dopo 30 minuti o se cambiano le impostazioni | `iptm-genietto.timer` nelle nuove installazioni; controllare `systemctl status iptm-genietto.timer`. Il report descrive le impostazioni salvate. Per le regole attive usare simulazione e prova con rollback. |
| Advisor MailGuard | Triage per casella sulla lettura del pannello; nessuna copia aggiuntiva del messaggio | Verificare evidenze mancanti, conflitti e simulazione prima di autorizzare azioni. Nessun contenuto inviato a un modello dal triage. |
| Sessioni e TOTP | Sessione intermedia in memoria per 10 minuti; segreto MailGuard cifrato nel database dopo la conferma | [Attivazione e disattivazione](../SECURITY.md). Escludere QR, password e token da report e ticket. |
| Backup e log | Retention configurata sul sistema; i backup possono contenere dati sensibili | Limitare accessi e copie, verificare ripristino in isolamento e oscurare indirizzi, messaggi e identificatori prima di condividere diagnostica. |

## Genietto: revisione di una conversazione

1. In MailGuard aprire `/advisor`, scegliere una casella nel **Percorso di
   apprendimento nativo** e aprire **Riesamina una conversazione in locale**.
   La funzione richiede JavaScript e una casella con evidenze disponibili.
2. Inserire fino a 20 estratti anonimizzati in ordine cronologico, uno per riga
   (8.000 caratteri in tutto). Togliere nomi, indirizzi, dati finanziari, link
   e credenziali. Usare un browser fidato senza estensioni di scrittura online.
3. **Sintetizza e simula** indica gli argomenti per messaggio (M1, M2…),
   i segnali di rischio e le verifiche mancanti. Una richiesta di variazione
   del pagamento può indicare una frode aziendale (BEC). Verificarla usando
   un recapito già noto. La ricerca per parole chiave può ignorare rischi o
   generare falsi allarmi. La bozza è un modello da rivedere manualmente.
4. Le proposte restano nella scheda. Nessun messaggio viene inviato o spostato.
   L'export JSON facoltativo contiene categorie, esiti e riferimenti ai controlli.
   Conservarlo come dato operativo riservato. L'applicazione non invia gli estratti
   al server e azzera il campo con **Azzera**, all'uscita dalla pagina o tramite
   un timer di inattività di dieci minuti. Il file scaricato resta sul dispositivo.

Guide: [HTTPS lighttpd](HTTPS_LIGHTTPD_TRIXIE.md) · [Suricata](SURICATA_INSTALL.md).
