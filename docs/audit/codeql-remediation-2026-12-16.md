# Correzione segnalazioni CodeQL — 16 dicembre 2026

Segnalazioni #19–#28: il token di test era sintetico ('a' ripetuta 64 volte), non una credenziale reale. I dieci test esercitano ora il lettore della credenziale tramite fixture in memoria e non scrivono un token in un file temporaneo. I controlli su percorso, flag di apertura, dimensione e assenza nel prompt/WebUI restano attivi.

Segnalazioni #8–#11: i sorgenti storici avevano già un limite minimo TLS 1.2; sono stati resi espliciti il contesto client, il limite, la verifica certificato e hostname, senza fallback TLS obsoleto. HTTP rimane distinto e limitato alle sonde locali già previste.

Segnalazioni #17–#18: il controllo degli URL relativi, della query e dei cookie esisteva già. La serializzazione degli header Location e Set-Cookie è ora difesa anche al punto di emissione; la verifica di CR/LF precede l'invio della risposta. I test verificano anche query percent-encoded.

Le release e i runtime pubblicati restano immutati. Non si disattiva alcuna query CodeQL, non si escludono i test e non si chiudono manualmente gli alert. La pipeline di verifica esegue i test sui pacchetti originali e una scansione Python security-extended completa con report SARIF; lo stato degli alert sul ramo principale dipende dal successivo scan GitHub. Non è un aggiornamento applicativo da installare.
