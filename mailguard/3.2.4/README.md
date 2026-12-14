# IPTM MailGuard 3.2.4 — hardening CodeQL

Candidato cumulativo da 3.1.6 ufficiale/R6 verificabile e release 3.1.7–3.2.3. Modifica nativa: validazione email lineare (massimo 254 caratteri), destinazioni HTTP locali consentite, ricodifica query e rifiuto dei caratteri di controllo negli header, convalida dei token cookie. Nessuna imposizione HTTPS all'interfaccia. Le funzionalità della 3.2.3 rimangono invariate.

[Report dei 14 interventi nel repository](../../security/CODEQL-REMEDIATION.md).

## Aggiornamento
Mettere in pausa la coda e attendere la fine delle operazioni in corso.
```bash
python3 install_324.py --apply
```
Il pacchetto offline contiene BASE_317.zip, lo ZIP runtime verificato, sorgenti e INSTALLA.sh. Il vecchio endpoint web HTTP resta disponibile; lo ZIP nativo è per l'installer SSH. Il pacchetto non è un installatore per server vuoti. Conserva backup, database, credenziali, quarantena e addestramento. Gli helper IPTM, il relay e gli helper di migrazione sono sorgenti separati, non sostituiti dall'installer MailGuard.

## Verifica
[CI di riferimento](https://github.com/Graycius/IPTM/actions/runs/49408827052): 96 test sintetici, 380 controlli runtime/HTTP e 6 scenari di installazione/rollback; 25 sorgenti compilati. IMAP/systemd simulati, SQLite reale. I sorgenti storici sono stati corretti, mentre gli archivi già pubblicati sono immutabili.

SHA-256 UPDATE: `60cb80334b6df0540cc193e9bbf7e8a6552d99dadf8e6735308494b705ca897a`
SHA-256 SOURCE: `d91cde5049ff39a876c2ff8417863d1fc624eee6b73f2094d9651271ac52037a`

I test non attestano la chiusura degli alert da parte di CodeQL, né il funzionamento di Gmail/Rspamd/relay in produzione. Candidato al collaudo operativo.
