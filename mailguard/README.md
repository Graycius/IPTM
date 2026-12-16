# MailGuard — protezione IMAP centralizzata

**Versione corrente: 4.4.10**, con Genietto Core 1.0.1. [Release](https://github.com/Graycius/IPTM/releases/tag/mailguard-v4.4.10) · [Guida integrata IPTM/MailGuard](../README.md#mailguard) · [Changelog della versione](4.4.10/README.md).

![Dashboard MailGuard reale in CI](../docs/images/screenshots/mailguard-dashboard-desktop.png)

## Installazione e aggiornamento

Sono disponibili due pacchetti distinti: [setup autonomo per host pulito Debian 13 / DietPi amd64](https://github.com/Graycius/IPTM/releases/tag/mailguard-v4.4.9-setup1), verificato in container systemd reale ([guida passo passo](setup-4.4.9/README.md) · [installazione da zero nel manuale principale](../README.md#installazione-e-prerequisiti)), e aggiornamento cumulativo per base ufficiale 4.0.1–4.4.9 già funzionante. Il setup installa direttamente la 4.4.9, da cui è possibile aggiornare alla 4.4.10. Il setup rifiuta installazioni MailGuard/Rspamd esistenti. Non usare il pacchetto di aggiornamento su host vuoto. 

### Prima installazione

[Scarica il setup autonomo 4.4.9](https://github.com/Graycius/IPTM/releases/download/mailguard-v4.4.9-setup1/MailGuard_Rspamd_4.4.9_SETUP_COMPLETO.zip) · [Guida congiunta](../docs/INSTALLATION.md). Su Debian 13/DietPi Trixie amd64, scaricare ed estrarre in una directory nuova, verificare e installare con IP e ACL reali:

~~~bash
bash INSTALLA.sh --verify-only
sudo bash INSTALLA.sh --apply --bind 192.168.1.1 --allow 192.168.1.10/32
sudo mailguardctl password
sudo mailguardctl status
~~~

Aprire `http://192.168.1.1:8443`. Aggiungere le caselle con il wizard; iniziare in simulazione. La verifica del setup comprende Rspamd, Redis, proxy, backup e riavvio in container Debian 13; [evidenza CI](https://github.com/Graycius/IPTM/actions/runs/49770575642). Non esporre HTTP sulla WAN.

### Aggiornamento di una installazione esistente

1. Mettere in pausa la coda manuale e attendere la fine delle operazioni in corso.
2. Salvare un backup verificabile, incluse configurazioni e database.
3. In WebUI aprire **Impostazioni e strumenti → Aggiornamenti → Scarica e installa versione ufficiale**, digitare 4.4.10 e confermare. In alternativa, da root:

~~~bash
curl -fLsS --retry 3 --proto '=https' --proto-redir '=https' https://github.com/Graycius/IPTM/releases/download/mailguard-v4.4.10/AGGIORNA_4.4.10.sh -o /root/AGGIORNA_4.4.10.sh && bash /root/AGGIORNA_4.4.10.sh
~~~

4. Verificare versione e servizio; riprendere la coda se era attiva. Non aggirare i controlli se il setup rileva intenti incompatibili.
5. Se la base non è compatibile consultare la documentazione della specifica release; non sovrascrivere l'installazione.

[ZIP completo](https://github.com/Graycius/IPTM/releases/download/mailguard-v4.4.10/MailGuard_Rspamd_4.4.10_AGGIORNAMENTO_COMPLETO.zip) · [Runtime](https://github.com/Graycius/IPTM/releases/download/mailguard-v4.4.10/MailGuard_Rspamd_4.4.10_UPDATE_SSH.zip) · [Sorgenti](https://github.com/Graycius/IPTM/releases/download/mailguard-v4.4.10/MailGuard_Rspamd_4.4.10_SOURCE.zip) · [Checksum](https://github.com/Graycius/IPTM/releases/download/mailguard-v4.4.10/RELEASE_SHA256SUMS.txt).

## Uso quotidiano

Aggiungere le caselle tramite wizard, rilevare Spam, scegliere le cartelle e iniziare in simulazione. Attivare il filtro INBOX dal cursore corrente quando si è verificato il comportamento; il riesame completo è separato. Usare **Addestramento** per selezionare e classificare messaggi del provider, **Quarantena** per verificare e ripristinare, **Operazioni** per la coda, **Diagnostica** per gli esiti incerti.

![Addestramento reale in CI](../docs/images/screenshots/mailguard-spam-desktop.png)

Il percorso Gmail compatibile supporta MOVE multipli fino a 20 UID per cestino e ripristino semplice su caselle già sospese. Le operazioni con addestramento e i fallback conservano controlli di identità e protezione. La coda accetta richieste compatibili; non ripete automaticamente operazioni con esito incerto. Non c'è cancellazione definitiva automatica.

## Genietto e recupero

![Pannello AI reale in CI](../docs/images/screenshots/mailguard-advisor-autonomous-desktop.png)

La protezione AI nativa e il consenso allo spostamento autonomo sono separati. Rspamd rimane principale; il classificatore supervisionato usa feedback confermati per casella e si astiene se non ha evidenze. Limite di 25 tentativi AI aggiuntivi al giorno UTC per casella, nessun consumo in simulazione. Per la seconda opinione aggregata usare IPTM 7.0.33; non è necessaria per l'antispam nativo.

Il recupero ogni 60 secondi non ripete Bayes o MOVE incerti. Dalla 4.4.6 si conserva la richiesta di ripresa del filtro durante il recupero della coda: ripristina la modalità precedente se autorizzata, con revisione coerente e nessun intento bloccante. Dalla 4.4.8, un addestramento interrotto e isolato non cambia la modalità originale: analisi e spostamento reale tornano attivi se erano attivi, simulazione se era simulazione. Un MOVE realmente incerto mantiene la richiesta di ripresa e blocca la riattivazione fino alla riconciliazione. Un ripristino senza UID di destinazione e senza protezione accertata non viene ripetuto; richiede verifica. La pausa volontaria e il cambio di configurazione prevalgono. Per lotti già isolati nelle versioni precedenti la modalità precedente può essere perduta: riattivare una volta dalla dashboard dopo il controllo, senza azzerare il cursore.



### Centro apprendimento nativo (dalla 4.4.7)

Aprire **Analisi intelligente** oppure **Spam e addestramento**. Confermare esempi di entrambe le classi, controllare la copertura (minimo 10 firme distinte per classe) e gli eventuali conflitti; seguire le proposte per casella. Le rilevazioni giornaliere aggregate, raccolte quando la protezione AI è attiva, consentono il confronto con i giorni precedenti e scadono dopo 30 giorni. Non sono misure di precisione. Nessuna modifica automatica di soglia, consenso o modalità.

La seconda opinione è facoltativa. Per Ollama (11434) o server compatibile (8000) già attivo sullo stesso host, premere **Rileva modelli**, selezionare un modello dal menu e autorizzare l'invio dei soli indicatori aggregati. Non vengono scaricati modelli e il server deve essere fidato e configurato per l'inferenza locale. Se non ci sono modelli disponibili, usare il motore nativo; IPTM viene collegato mediante il broker esistente. Genietto non richiede Ollama.



### Priorità operazioni manuali (4.4.10)

La scansione automatica cede il turno alla prima operazione manuale idonea della stessa casella prima del prossimo messaggio, senza interrompere un MOVE, un apprendimento o una transazione in corso. Le altre caselle proseguono. Restano invariati i controlli di identità, i cursori, il consenso AI e il divieto di ripetizione delle mutazioni incerte. [Note della versione](4.4.10/README.md).

### Liste da trattare e pulizia esiti (4.4.9)

Le viste operative di Quarantena, sospetti e Spam del provider nascondono i messaggi con azioni confermate e classificazioni già registrate. **Archivio già trattati** e **Mostra anche già trattati** permettono di consultarli e usare le azioni compatibili. Il totale e la paginazione IMAP rimangono quelli della cartella remota; il filtro viene applicato alla pagina corrente. Non si presume che un'azione storica senza evidenza sia stata eseguita. Gli esiti realmente incerti restano in Diagnostica.

In **Operazioni → Esiti delle operazioni**, scegliere uno stato (Completato, Annullato, Da verificare) e **Ripulisci stato** per archiviare cumulativamente gli esiti, anche per prefisso lotto se filtrato. In alternativa selezionare fino a 50 righe per volta per archiviare, annullare le sole attese o recuperare i rifiuti preventivi verificabili; il recupero richiede coda in pausa. L'archivio consente di riportare le righe nel registro. L'archiviazione non cambia gli stati, non rimuove le evidenze IMAP, non cancella messaggi e non azzera l'apprendimento. Le normali politiche di retention restano attive.

![Selezione esiti](../docs/images/screenshots/mailguard-operations-selected-desktop.png)

![Archivio esiti](../docs/images/screenshots/mailguard-operations-archive-desktop.png)

## Sviluppo e limiti

[Sorgenti](4.4.10/src/mailguard_modules316/) · [Test](https://github.com/Graycius/IPTM/actions/runs/49786456439) · [Report accessibilità](4.4.10/ACCESSIBILITY_4410.json). I test di integrazione locale, SQLite, IMAP/TLS, rollback e browser sono superati; il collaudo con provider e DietPi reali resta necessario. Le schermate sono reali con dati di prova. Non pubblicare il pannello HTTP su WAN.

[Documentazione storica completa](https://github.com/Graycius/IPTM/blob/a3087f0a9b31cd1e1873d0540b422e497e2d0c43/mailguard/README.md).
