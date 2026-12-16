# MailGuard 4.4.6 — ripresa automatica dopo recupero

[Release](https://github.com/Graycius/IPTM/releases/tag/mailguard-v4.4.6) · [ZIP completo](https://github.com/Graycius/IPTM/releases/download/mailguard-v4.4.6/MailGuard_Rspamd_4.4.6_AGGIORNAMENTO_COMPLETO.zip) · [Test](https://github.com/Graycius/IPTM/actions/runs/49750498479) · [Pubblicazione verificata](https://github.com/Graycius/IPTM/actions/runs/49750878483). Ripristina la modalità precedente quando consentita e la coda residua è esaurita; preserva gli intenti incerti. Per i lotti già eliminati dalle versioni precedenti la modalità precedente non è ricostruibile: riattivare una volta dalla dashboard dopo verifica. Nessun aggiornamento IPTM necessario per questa correzione. Aggiornamento dalla 4.4.5: usare la WebUI (Impostazioni e strumenti → Aggiornamenti → versione ufficiale `4.4.6`) oppure il comando seguente come root. Prima di procedere, verificare che la coda non abbia operazioni in corso; l'installer mantiene le proprie verifiche e non forza gli intenti incerti. Dopo il controllo del servizio, riattivare la coda se era stata sospesa. I test automatici non equivalgono a un collaudo sul gateway fisico.

```bash
curl -fLsS --proto '=https' --proto-redir '=https' https://github.com/Graycius/IPTM/releases/download/mailguard-v4.4.6/AGGIORNA_4.4.6.sh -o /root/AGGIORNA_4.4.6.sh && bash /root/AGGIORNA_4.4.6.sh
```

---

# MailGuard — versione 4.4.5 (Genietto Core 1.0.1)

Aggiornamento cumulativo da 4.0.1–4.4.4 ufficiali, senza riaddestramento. [Release](https://github.com/Graycius/IPTM/releases/tag/mailguard-v4.4.5) · [ZIP completo](https://github.com/Graycius/IPTM/releases/download/mailguard-v4.4.5/MailGuard_Rspamd_4.4.5_AGGIORNAMENTO_COMPLETO.zip).

Aggiornamento via web: Impostazioni e strumenti → Aggiornamenti → versione ufficiale `4.4.5`. In alternativa, come root, il seguente comando scarica lo script ufficiale e lo esegue:

```bash
curl -fLsS --proto '=https' --proto-redir '=https' https://github.com/Graycius/IPTM/releases/download/mailguard-v4.4.5/AGGIORNA_4.4.5.sh -o /root/AGGIORNA_4.4.5.sh && bash /root/AGGIORNA_4.4.5.sh
```

Lo script verifica automaticamente SHA-256, inventario ZIP, runtime riproducibile, installazione e servizio; l'installer conserva backup e controlli di sicurezza. Prima dell'aggiornamento, accertarsi che non vi siano operazioni pendenti e mettere in pausa la coda manuale. Riprendere dopo controllo. Collaudo fisico non eseguito.

---

# MailGuard — aggiornamento Genietto Core 4.4.4

Prerelease 4.4.4 pubblicata e verificata su CI, aggiornamento diretto dalla 4.4.3. [Nuova versione e guida](4.4.4/README.md) · [Collaudo](https://github.com/Graycius/IPTM/actions/runs/49740987284). [Release e download](https://github.com/Graycius/IPTM/releases/tag/mailguard-v4.4.4) · [ZIP completo](https://github.com/Graycius/IPTM/releases/download/mailguard-v4.4.4/MailGuard_Rspamd_4.4.4_AGGIORNAMENTO_COMPLETO.zip).

Per aggiornare dalla 4.4.3: Impostazioni e strumenti → Aggiornamenti → Scarica e installa versione ufficiale → 4.4.4. Aggiornare IPTM a 7.0.31 prima di usare il broker condiviso. Il collaudo sul gateway fisico resta necessario. La guida sottostante riguarda la precedente 4.4.3.

## Versione precedente 4.4.3

**Prerelease pubblicata e collaudata automaticamente.** Aggiornamento cumulativo per installazioni ufficiali 4.0.1–4.4.2 (4.0.1, 4.0.2, 4.0.3, 4.1.0, 4.1.1, 4.2.0, 4.3.0–4.3.8, 4.4.0–4.4.2). Non è un installatore autonomo per un host pulito. Non modifica IPTM né i servizi Rspamd, Redis, CrowdSec e Suricata.

## Download

- [Aggiornamento completo](https://github.com/Graycius/IPTM/releases/download/mailguard-v4.4.3/MailGuard_Rspamd_4.4.3_AGGIORNAMENTO_COMPLETO.zip)
- [Runtime SSH](https://github.com/Graycius/IPTM/releases/download/mailguard-v4.4.3/MailGuard_Rspamd_4.4.3_UPDATE_SSH.zip)
- [Sorgenti](https://github.com/Graycius/IPTM/releases/download/mailguard-v4.4.3/MailGuard_Rspamd_4.4.3_SOURCE.zip)
- [Impronte SHA-256](https://github.com/Graycius/IPTM/releases/download/mailguard-v4.4.3/RELEASE_SHA256SUMS.txt)

## Aggiornamento automatico da SSH

Mettere in pausa la coda manuale e verificare che non vi siano operazioni in corso. Eseguire come root:

```bash
cd /root
bash <<'BASH'
set -euo pipefail
VERSION=4.4.3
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
python3 install_443.py --verify-only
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

## Recupero automatico

Con coda manuale non sospesa, il worker tenta il recupero a intervalli di 60 secondi, una casella per turno. Gli apprendimenti incerti coerenti sono isolati automaticamente: l'impronta e l'esito originale rimangono nel database, senza riaddestramento né dichiarazione di successo. I MOVE sono verificati in sola lettura. I lotti interrotti recuperabili sono liberati se non restano intenti incerti, la casella è in pausa e la revisione coincide. Gli altri task continuano; il filtro non viene riattivato. Non è necessario aprire Diagnostica per ogni evento recuperabile. Esiti realmente non dimostrabili o evidenze incoerenti restano da verificare. L'installer dalla 4.3.7 conserva anche gli intenti Bayes validi non ancora archiviati.

## Protezione AI e addestramento: nessun SSH

Da 4.4.2, aprire **Impostazioni e strumenti → Aggiornamenti → Scarica e installa versione ufficiale**, digitare **4.4.3** e confermare. Poi aprire **Analisi intelligente → Abilita spostamento autonomo AI**. Il consenso è separato dalla protezione AI ordinaria. Usare **Impara spam**, **Impara non spam** e le correzioni esistenti: il classificatore supervisionato locale riutilizza le firme distinte dei feedback confermati per casella (ultimi 90 giorni, fino a 1000 esempi). Richiede almeno 10 esempi distinti per classe, tre firme spam simili, nessuna firma non spam vicina e riscontri Rspamd. Può autorizzare uno spostamento sotto soglia entro due punti, nel rispetto delle protezioni, delle politiche locali e dell'antivirus obbligatorio. Solo il filtro INBOX già attivo può effettuare MOVE verso Spam; in simulazione mostra i candidati senza spostarli. Non riattiva caselle sospese, non cancella definitivamente, non si addestra sui propri esiti. La disattivazione della protezione AI disattiva anche la modalità autonoma. Il modello generativo IPTM resta consultivo e non riceve il contenuto delle email. Il classificatore non è un fine-tuning di llama.cpp. Non servono SSH né credenziali manuali. [Dettagli versione](4.4.3/README.md).

## Audit affidabilità 4.4.3

Limite persistente di 25 tentativi AI aggiuntivi per casella/giorno UTC (non limita Rspamd ordinario); il contatore non viene consumato in simulazione. Consenso verificato nella transazione di spostamento, scadenza degli esempi di apprendimento, veto antivirus, aggiornamento cache dopo ogni feedback confermato, marker di recupero compatibili con le versioni precedenti. Firma di campagna riutilizzata nella stessa valutazione e limitata a messaggi fino a 4 MiB; il filtro ordinario continua a funzionare anche oltre tale dimensione. Il broker periodico non riavvia più il modello IPTM arrestato. L'interfaccia espone addestramento e capacità residua. Test di regressione e rollback eseguiti su ambiente CI; non costituiscono certificazione NASA, pentest indipendente o collaudo del DietPi fisico.

## Verifiche e limiti

- [Sorgente canonico](4.4.3/src/mailguard_modules316/) e [README incluso nella release](4.4.3/README.md).
- [Pull request #57](https://github.com/Graycius/IPTM/pull/57), merge `60755a9e7cf371a5be3cfbd437539e9629cfff3a`.
- [Collaudo automatico riuscito](https://github.com/Graycius/IPTM/actions/runs/49737835177), [pubblicazione e verifica archivi riuscite](https://github.com/Graycius/IPTM/actions/runs/49737991672).
- [Report accessibilità](4.4.3/ACCESSIBILITY_443.json).

I test di regressione, integrazione IMAP simulata, TLS/IMAP locale, installer, browser e accessibilità sono superati; non equivalgono a un benchmark su DietPi fisico, Gmail/PEC reali o a una certificazione WCAG. Lo stato degli alert CodeQL aperti deve essere verificato separatamente.

**Precisazione sulla documentazione storica:** i paragrafi ereditati dalla 4.3.5 sul MOVE individuale descrivono il percorso precedente e il fallback, non il percorso Gmail multiplo della 4.4.3. Il divieto assoluto di aggiornamento con lotti multipli pendenti della 4.3.6 è stato sostituito dalle condizioni di compatibilità sopra descritte. I file e gli SHA della release pubblicata restano immutati.
