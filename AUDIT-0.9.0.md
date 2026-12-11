# Audit tecnico 0.9.0

## Riscontri e interventi
| Area | Riscontro | Intervento |
|---|---|---|
| ALTO – batch | durante le finestre modali il batch non era riservato e le operazioni potevano interferire | stato batch separato, pulsanti disattivati e polling sospeso |
| ALTO – PIN | percorso nativo apriva la sessione autenticata prima del nuovo controllo del certificato | verifica pubblica e flag del token prima dell'autenticazione, ripetuta durante la firma |
| ALTO – PDF | collisioni scoperte solo dopo firme precedenti; policy DocMDP 1 non bloccata preventivamente | piano di destinazioni, preflight, verifica dei vincoli e nessuna sovrascrittura |
| MEDIO – IPC | messaggi non validati e timeout con processi figli residui | framing limitato, errori privi di payload, tentativo di terminazione del processo e dei figli |
| MEDIO – registro | nessun limite e controllo dei duplicati | limite, unicità, hash e verifica delle dimensioni |
| MEDIO – rete | messaggio di consenso TSA non esplicito, solo HTTPS | HTTP/HTTPS con consenso e avviso, nessuna eliminazione di HTTP |
| MEDIO – CI | Git LFS falliva per mancanza di oggetti delle release precedenti | checkout LFS, fetch e fsck prima e dopo commit |
| BASSO – UI | annullamento batch e fiducia non conclusiva poco chiari | feedback con conteggi e stato esplicito |
 
## Perimetro e limiti
Audit statico dei moduli applicativi, broker, driver discovery, anteprima, scroll, configurazione e CI noti; prove automatiche definite nei workflow. Nessuna modifica delle dipendenze richieste e delle funzionalità esistenti. Non si dichiara pentest, certificazione, conformità eIDAS qualificata o test di hardware fisico. I driver autorizzati eseguono codice nativo con i privilegi dell'utente; il processo separato limita crash ma non isola i privilegi. La protezione da manomissione locale non è equivalente a una sandbox o a un sistema di attestation. PIN conservato temporaneamente in memoria Python, non in file o argomenti; non si garantisce azzeramento fisico. HTTP TSA non è cifrato. Validazione offline non conclusiva sulla fiducia. B-T/LT/LTA, ECDSA e middleware reali richiedono test ulteriori; firme remote e CAPI/CNG non implementate. Nessuna autorizzazione proprietaria attestata; audit transitive e GPL da completare. Installer non firmato. 
