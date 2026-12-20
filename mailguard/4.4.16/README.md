# MailGuard 4.4.16

Per aggiornare una versione compatibile estrai lo ZIP completo in una directory privata vuota. Conserva un backup, sospendi la coda e attendi la fine delle operazioni. Esegui `sudo bash INSTALLA.sh --apply` dalla directory estratta. Controlla la versione e riprendi la coda se era attiva.

Il worker può prendere il lock esclusivo su un file condiviso preesistente
in sola lettura. Il file deve essere regolare, privato e di root. Se è
occupato la richiesta resta in coda. Se manca o non è affidabile il worker
si ferma. Rimangono necessari il lock locale e la directory di stato scrivibili.

I nuovi registri delle richieste web e degli aggiornamenti completi risiedono
in `/var/lib/iptm-mailguard-update/worker-private-v1`, privata di root.
I registri precedenti vengono ancora controllati. In caso di interruzione
eseguire `mailguard-backup stato` da una console amministrativa e controllare
la transazione prima di riprendere. Non cancellare i registri a mano.

Con la cartella degli strumenti in sola lettura, il worker può prenotare
solo un aggiornamento ufficiale. Le richieste web di pulizia, installazione
locale e rollback vengono rifiutate e registrate. Usare la console
amministrativa per quelle operazioni. Il pacchetto conserva le protezioni
systemd esistenti. Il codice in uso deve già poter avviare l'aggiornamento
per installare questa versione via web.

## Aggiornamento da file

Dopo aver installato questa versione su un sistema di prova, aprire
Aggiornamenti e scegliere il pacchetto ufficiale di una versione successiva
denominato `MailGuard_Rspamd_X.Y.Z_AGGIORNAMENTO_COMPLETO.zip` (massimo 8 MiB).
Conservare il nome originale. Controllare il backup e mettere in pausa la
coda prima della conferma. La conferma mette in coda i dati. Per conoscere
l’esito usare Aggiorna stato e verificare la versione installata.

Serve solo lo ZIP. L’installatore usa direttamente il pacchetto ufficiale
via HTTPS, senza scaricare o chiedere altri file. Se scegli uno ZIP dal
computer, prima di eseguirlo controlla che corrisponda alla stessa release.
Per lavorare senza Internet, root può predisporre lo ZIP ufficiale
proveniente da una fonte attendibile in
`/usr/local/lib/iptm-mailguard-backup/` con il nome originale e permessi
0600. In quel caso il confronto avviene solo sul server.

Se i due pacchetti sono diversi l’installazione si ferma prima di aprire
l’archivio. Il kit di collaudo, il setup e il pacchetto UPDATE_SSH non sono
accettati nel selettore.

### Correzione del coordinamento aggiornamenti

La 4.4.16 rende non bloccante la pubblicazione dello stato web dopo il journal privato; attende fino a 45 secondi un lock concorrente e chiude le richieste mai avviate dopo due minuti, solo quando systemd conferma che entrambe le unità sono arrestate e non risulta una transazione incompleta. Nessun replay automatico. Il timer già attivo viene riavviato con tre tentativi limitati, senza ripetere l’installazione. Se la pagina non si aggiorna, da SSH usare `mailguard-backup stato`.
