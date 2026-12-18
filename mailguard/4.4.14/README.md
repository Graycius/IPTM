# MailGuard 4.4.14 · candidato per il collaudo

Usare su una macchina di prova isolata. La versione stabile è ancora in attesa di collaudo.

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
