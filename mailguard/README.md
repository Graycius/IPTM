# MailGuard — versione corrente 4.3.7

**Prerelease pubblicata e collaudata automaticamente.** Aggiornamento cumulativo per installazioni ufficiali 4.0.1–4.3.6 (4.0.1, 4.0.2, 4.0.3, 4.1.0, 4.1.1, 4.2.0, 4.3.0–4.3.6). Non è un installatore autonomo per un host pulito. Non modifica IPTM né i servizi Rspamd, Redis, CrowdSec e Suricata.

## Download

- [Aggiornamento completo](https://github.com/Graycius/IPTM/releases/download/mailguard-v4.3.7/MailGuard_Rspamd_4.3.7_AGGIORNAMENTO_COMPLETO.zip)
- [Runtime SSH](https://github.com/Graycius/IPTM/releases/download/mailguard-v4.3.7/MailGuard_Rspamd_4.3.7_UPDATE_SSH.zip)
- [Sorgenti](https://github.com/Graycius/IPTM/releases/download/mailguard-v4.3.7/MailGuard_Rspamd_4.3.7_SOURCE.zip)
- [Impronte SHA-256](https://github.com/Graycius/IPTM/releases/download/mailguard-v4.3.7/RELEASE_SHA256SUMS.txt)

## Aggiornamento automatico da SSH

Mettere in pausa la coda manuale e verificare che non vi siano operazioni in corso. Eseguire come root:

```bash
cd /root
bash <<'BASH'
set -euo pipefail
VERSION=4.3.7
BASE="https://github.com/Graycius/IPTM/releases/download/mailguard-v$VERSION"
PKG="MailGuard_Rspamd_${VERSION}_AGGIORNAMENTO_COMPLETO.zip"
TMP=$(mktemp -d)
trap 'rm -rf "$TMP"' EXIT
cd "$TMP"
curl -fLsS --retry 3 "$BASE/RELEASE_SHA256SUMS.txt" -o SHA256SUMS.txt
curl -fLsS --retry 3 "$BASE/$PKG" -o "$PKG"
awk -v f="$PKG" '$2 == f' SHA256SUMS.txt > verifica.txt
test -s verifica.txt
sha256sum -c verifica.txt
python3 -m zipfile -e "$PKG" setup
cd setup
python3 install_437.py --verify-only
bash INSTALLA.sh
grep '^VERSION =' /opt/iptm-mailguard/mailguard.py
systemctl is-active iptm-mailguard.service
BASH
```

Nessun SHA da inserire manualmente. Il download usa HTTPS e la verifica automatica delle impronte; non costituisce una firma indipendente del distributore. Per host senza accesso Internet scaricare lo ZIP su una macchina collegata e trasferirlo sul gateway. Non esporre l'interfaccia HTTP di MailGuard a WAN.

## Operazioni nella cartella spam

| Azione | Modalità |
|---|---|
| Cestino Gmail | MOVE multiplo fino a 20 UID, senza download del corpo nel percorso veloce |
| Ripristino semplice Gmail | MOVE multiplo fino a 20 UID su casella già sospesa, con impronta esatta del contenuto e protezione degli UID di destinazione |
| Addestramento spam/non spam | Turni fino a 10 messaggi, lettura necessaria a Bayes; nessuna ripetizione di apprendimenti incerti |
| Ripristino con addestramento | Percorso individuale verificato, con gestione a lotti |
| Liste mittente/dominio e rimozioni | Aggiornamento cumulativo locale, differibile in coda |
| Azioni combinate | Regole e nuove richieste accodate con transazione locale |

Le nuove richieste compatibili possono essere accodate anche mentre un MOVE precedente è pendente. Se l'esito è realmente incerto, la relativa casella resta esclusa dall'esecuzione di nuovi MOVE fino a riconciliazione. In **Diagnostica → Operazioni da verificare**, usare la verifica IMAP in sola lettura. Non azzerare gli intenti nel database. Una revisione realmente cambiata richiede nuova selezione. Per gli altri provider e i casi non compatibili resta il percorso conservativo.

Il passaggio da 4.3.6 può conservare un lotto cestino pendente soltanto se evidenza e task sono coerenti e la casella è in pausa; altri casi incerti possono ancora bloccare l'installer. Riattivare la coda manuale dopo il controllo del servizio.

## Verifiche e limiti

- [Sorgente canonico](4.3.7/src/mailguard_modules316/) e [README incluso nella release](4.3.7/README.md).
- [Pull request #45](https://github.com/Graycius/IPTM/pull/45), merge `2d45a0503e7548a615d67195f1f85c61c052be57`.
- [Collaudo automatico riuscito](https://github.com/Graycius/IPTM/actions/runs/49660113730), [pubblicazione e verifica archivi riuscite](https://github.com/Graycius/IPTM/actions/runs/49660323154).
- [Report accessibilità](4.3.7/ACCESSIBILITY_437.json).

I test di regressione, integrazione IMAP simulata, TLS/IMAP locale, installer, browser e accessibilità sono superati; non equivalgono a un benchmark su DietPi fisico, Gmail/PEC reali o a una certificazione WCAG. Lo stato degli alert CodeQL aperti deve essere verificato separatamente.

**Precisazione sulla documentazione storica:** i paragrafi ereditati dalla 4.3.5 sul MOVE individuale descrivono il percorso precedente e il fallback, non il percorso Gmail multiplo della 4.3.7. Il divieto assoluto di aggiornamento con lotti multipli pendenti della 4.3.6 è stato sostituito dalle condizioni di compatibilità sopra descritte. I file e gli SHA della release pubblicata restano immutati.
