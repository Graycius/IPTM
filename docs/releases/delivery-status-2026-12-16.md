# Stato di consegna — 16 dicembre 2026

## Release pubblicate e verificate
- [IPTM 7.0.32](https://github.com/Graycius/IPTM/releases/tag/v7.0.32): aggiornamento cumulativo diretto dalla 7.0.29, setup completo Atom N450, hash esterni, manifest nativo.
- [MailGuard 4.4.6](https://github.com/Graycius/IPTM/releases/tag/mailguard-v4.4.6): ZIP completo, ZIP runtime, sorgenti, SHA-256 e script Bash.
- Genietto Core 1.0.1, incorporato nei due prodotti.
- Merge verificati: PR #59, #60, #61. Il codice pubblicato non è stato alterato da questo aggiornamento documentale.

## Evidenze
- [Audit automatico](https://github.com/Graycius/IPTM/actions/runs/49742103857): success.
- [Build congiunta](https://github.com/Graycius/IPTM/actions/runs/49742491585): success.
- [Pubblicazione IPTM 7.0.32 e MailGuard 4.4.5](https://github.com/Graycius/IPTM/actions/runs/49743750861): success.
- [Regressione recupero MailGuard 4.4.6](https://github.com/Graycius/IPTM/actions/runs/49750498479): success.
- [Pubblicazione MailGuard 4.4.6](https://github.com/Graycius/IPTM/actions/runs/49750878483): success.

## PR storiche ancora aperte
Le seguenti PR sono divergenti da main e non fanno parte della consegna corrente. Non sono state unite né chiuse automaticamente: possono contenere modifiche uniche.
- #36 — importatore 7.0.26 (4 commit avanti, 196 indietro rispetto al commit di consegna).
- #26 — policy VPN/Docker 7.0.1 (2/359).
- #25 — servizi locali per peer VPN 7.0.1 (4/359).
- #3 — RC37 (52/470).
- #2 — RC27 (44/470).
- #1 — APK Android (5/470).

I conteggi sono riferiti a main 423497b00be6a7df33977bb0b14cf4b0ef8c8dbe. Prima di eventuale integrazione, confrontare funzionalmente le modifiche uniche con il codice corrente; non reintrodurre automaticamente i vecchi file.

## Limiti
Prerelease: nessuna installazione sul gateway, prova di carico fisica, pentest indipendente o certificazione. Gli alert CodeQL aperti non sono verificabili con il connector disponibile. Gli intenti residui e le modalità perdute dalle vecchie versioni di MailGuard non vengono ricostruiti arbitrariamente. Le release storiche e i rispettivi tag sono conservati.
