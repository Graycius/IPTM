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
| Feed | Cache privata e stato ridotto per pannello; validità massima locale 1 ora | [Configurazione e scadenza](UPDATE_FEED.md). Distribuire la chiave pubblica separatamente. |
| Genietto IPTM | Ultimo report locale, sostituito a ogni ciclo; la UI lo scarta dopo 30 minuti o se cambiano le impostazioni | `iptm-genietto.timer` nelle nuove installazioni; controllare `systemctl status iptm-genietto.timer`. Il report descrive le impostazioni salvate. Per le regole attive usare simulazione e prova con rollback. |
| Advisor MailGuard | Triage per casella sulla lettura del pannello; nessuna copia aggiuntiva del messaggio | Verificare evidenze mancanti, conflitti e simulazione prima di autorizzare azioni. Nessun contenuto inviato a un modello dal triage. |
| Sessioni e TOTP | Sessione intermedia in memoria per 10 minuti; segreto MailGuard cifrato nel database dopo la conferma | [Attivazione e disattivazione](../SECURITY.md). Escludere QR, password e token da report e ticket. |
| Backup e log | Retention configurata sul sistema; i backup possono contenere dati sensibili | Limitare accessi e copie, verificare ripristino in isolamento e oscurare indirizzi, messaggi e identificatori prima di condividere diagnostica. |

Guide: [HTTPS lighttpd](HTTPS_LIGHTTPD_TRIXIE.md) · [Suricata](SURICATA_INSTALL.md).
