# Sviluppo successivo alla RC25 — diagnostica avanzata

Prima tranche: estensione del laboratorio pacchetti indipendente, in sola lettura.
- Individuazione della regola terminale o della policy di default che ha prodotto il blocco teorico, anche nelle sottocatene.
- Impronta SHA-256 delle sorgenti della simulazione.
- Confronto facoltativo bozza/kernel, riservato agli amministratori, tramite le operazioni save/save6 già autorizzate.
- Verifica dei limiti dei dump e rifiuto dei dump incompleti; nessuna modifica delle regole o del percorso Apply.
- Esiti coincidenti non equivalgono a policy equivalenti. IPSet, conntrack dinamico e routing reale non sono attestati.

Test offline: php tests/lab_decision_test.php. Prima di distribuire, rigenerare il manifest Native Update e gli archivi, verificare sintassi PHP, regressioni della suite originale, autorizzazioni e comportamento browser/host. Questo ramo non è un aggiornamento installabile.
