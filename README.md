# Universal PDF Sign 0.2.0 — anteprima tecnica

Applicazione Windows autonoma, nessun WordPress, server o database. Firma locale tramite middleware PKCS#11 (incluso AtosSCAPIPKCS11.dll della Difesa, se installato e compatibile), OpenSC, Bit4id e altri moduli ufficiali. Il broker usa un processo separato per ogni operazione, non un sandbox di sicurezza. Registrare esclusivamente driver ufficiali verificati; non vengono ridistribuiti driver proprietari. Non è un software certificato.

- Firma PAdES B-B/B-T e B-LT/B-LTA sperimentali con ancore di fiducia PEM/DER esplicitamente selezionate e servizi di revoca/TSA raggiungibili. L'opzione di rete non equivale a verifica eIDAS qualificata.
- Firma visibile configurabile in punti PDF (origine inferiore sinistra), oppure invisibile; firma multipla in sequenza e batch con conferma e PIN distinti per ogni file. Nessuna riscrittura dell'originale.
- Verifica con distinzione integrità/fiducia; la mancata verifica offline non dimostra revoca o invalidità. Nessuna qualificazione automatica da nome del gestore.
- Gestori: ATe/CMD, Aruba, InfoCert, Namirial, Poste, InfoCamere, Actalis, Intesi Group e altri dispositivi PKCS#11. Ogni modello/driver deve essere collaudato. CNG/CAPI nativo, CSC remoto, DLL PKCS#11 aggregatrice per applicazioni terze, EU TSL automatica, preview integrata e installer firmato non implementati. Build x64; x86 richiede un worker compatibile e dipendenze disponibili.
- Non usare su documenti operativi prima del collaudo con hardware reale. Non sono inclusi certificati di produzione, credenziali o chiavi.

## Compilazione
Il workflow GitHub Actions sul ramo universal-pdf-sign esegue test Linux e produce eseguibili Windows x64, installer Inno Setup e SHA256. Scaricare l'artifact dalla pagina Actions solo se il run è riuscito. In locale su Windows, Python 3.12 x64 e Inno Setup: eseguire build/Build-Windows.ps1.

## Utilizzo
Registrare DLL da fonte ufficiale; selezionare il certificato di firma, uno o più PDF e il profilo. Controllare ciascun PDF prima di confermare. Non ripetere il PIN dopo un errore. Per B-T selezionare TSA HTTPS; per LT/LTA importare le ancore di fiducia appropriate e autorizzare il collegamento ai servizi di revoca. Le ancore manuali sono una scelta esplicita dell'utente, non una lista di fiducia qualificata.

Fonti: https://pki.difesa.it/ — https://github.com/OpenSC/OpenSC — https://docs.pyhanko.eu/
