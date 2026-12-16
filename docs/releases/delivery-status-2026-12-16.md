# Stato di consegna — 16 dicembre 2026

## Release correnti
- [IPTM 7.0.34](https://github.com/Graycius/IPTM/releases/tag/v7.0.34): setup completo e aggiornamento diretto dalla 7.0.29.
- [MailGuard 4.4.11](https://github.com/Graycius/IPTM/releases/tag/mailguard-v4.4.11): aggiornamento cumulativo, runtime, sorgenti e script Bash.
- [MailGuard setup diretto 4.4.11](https://github.com/Graycius/IPTM/releases/tag/mailguard-v4.4.11-setup1): installazione autonoma; non richiede versioni intermedie.
- Genietto Core 1.1.0 incorporato nei due prodotti.
- [Suricata Atom3 8.0.8](https://github.com/Graycius/IPTM/releases/tag/suricata-8.0.8-atom3-setup), [IoT Discovery 1.0.2](https://github.com/Graycius/IPTM/releases/tag/v7.0.0): add-on opzionali.
- [Guida installazione da zero](../INSTALLATION.md).

## Evidenze

| Verifica corrente | Risultato |
|---|---|
| [Test congiunti 7.0.34 / 4.4.11](https://github.com/Graycius/IPTM/actions/runs/49789197910) | Superata |
| [Correzioni accessibilità e rebuild IPTM](https://github.com/Graycius/IPTM/actions/runs/49789866453) | Superata |
| [Pubblicazione congiunta](https://github.com/Graycius/IPTM/actions/runs/49790728466) | Superata |
| [Setup MailGuard 4.4.11 con systemd e pubblicazione](https://github.com/Graycius/IPTM/actions/runs/49790728199) | Superata |

| [CodeQL esteso — codice pubblicato](https://github.com/Graycius/IPTM/actions/runs/49790728003) | Eseguito: 0 alert aperti API, 37 risultati SARIF revisionati individualmente |
| [Integrità e nuova regressione supervisione/permessi](https://github.com/Graycius/IPTM/actions/runs/49791785104) | Superata |

[Revisione dei 37 risultati CodeQL](../audit/codeql-7034-4411-full-review.md) · [Inventario macchina](../audit/codeql-7034-4411-inventory.json). Due punti di riservatezza locale da verificare prima di cambiare i permessi dei servizi.

### Evidenze storiche
| Verifica | Risultato |
|---|---|
| [IPTM build e setup](https://github.com/Graycius/IPTM/actions/runs/49785302333) | Superata |
| [Test recuperati da RC37](https://github.com/Graycius/IPTM/actions/runs/49765197269) | Superata |
| [MailGuard 4.4.7 apprendimento](https://github.com/Graycius/IPTM/actions/runs/49762235406) | Superata |
| [MailGuard 4.4.8 ripresa esatta](https://github.com/Graycius/IPTM/actions/runs/49764685112) | Superata |
| [MailGuard 4.4.10 runtime/aggiornamento/browser](https://github.com/Graycius/IPTM/actions/runs/49786456439) | Superata |
| [MailGuard 4.4.10 pubblicazione](https://github.com/Graycius/IPTM/actions/runs/49787170741) | Superata |
| [MailGuard 4.4.9 runtime/aggiornamento/browser](https://github.com/Graycius/IPTM/actions/runs/49767901472) | Superata |
| [Integrità repository](https://github.com/Graycius/IPTM/actions/runs/49768253382) | Superata |
| [MailGuard 4.4.10 setup systemd reale](https://github.com/Graycius/IPTM/actions/runs/49787776197) | Superata |
| [Schermate reali storiche](https://github.com/Graycius/IPTM/actions/runs/49770575400) | Superata |

## Pull request
Le PR #36, #26, #25 e #2 sono state chiuse perché obsolete o superate. La #3 è stata sostituita dal porting selettivo dei test (#65, 17 file), senza reintrodurre il runtime RC37. La #1 (Android) resta aperta: il client non è distribuito come prodotto di produzione. Le PR #63–#67 hanno introdotto setup, apprendimento, regressioni, ripresa esatta e archivio esiti. Le PR #70 e #71 hanno pubblicato IPTM 7.0.33 e MailGuard 4.4.10. La PR #72 ha pubblicato IPTM 7.0.34 e MailGuard 4.4.11 con Genietto 1.1.0. [Supervisione obbligatoria](../genietto-supervisione.md). Rami e tag storici conservati.

## Limiti
Prerelease, non certificazione. Il collaudo con provider IMAP reali, DietPi fisico, N450, accesso LAN, carico prolungato e penetration test indipendente non è stato eseguito. Le prove del setup IPTM e MailGuard sono separate; la coesistenza completa richiede collaudo reale. Gli alert CodeQL non sono dichiarati risolti senza riscontro. Gli archivi storici restano immutati.
