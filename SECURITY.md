# Criteri di sicurezza — IPTM

## Versioni supportate

| Versione | Stato | Supporto |
|---|---|---|
| 7.1.5+ | Attiva | Riceve aggiornamenti di sicurezza |
| < 7.1.5 | Non supportata | Eseguire l'aggiornamento alla versione corrente |

## Segnalazione di vulnerabilità

Non aprire issue pubbliche per problemi di sicurezza. Inviare una e-mail al
maintainer del progetto con descrizione, passi di riproduzione e, se possibile,
una patch. Le segnalazioni verranno gestite con riservatezza e riceveranno un
riscontro entro 7 giorni lavorativi.

## Autenticazione e controllo accessi

### Sessioni HTTP / HTTPS

- I cookie di sessione usano `HttpOnly`, `SameSite=Strict` e `Secure` solo su HTTPS.
- Il nome del cookie è `__Host-iptmgr` su HTTPS e `iptmgr` su HTTP. Le sessioni
  create su un trasporto non sono accettate sull'altro: al cambio di protocollo
  la sessione viene annullata e rigenerata.
- La sessione scade dopo 30 minuti di inattività o 8 ore assolute.
- Il login richiede CSRF token e limita i tentativi per indirizzo IP e per account.

### Secondo fattore (TOTP 2FA)

- Disponibile in **Amministrazione** (`?p=admin`), sezione "Autenticazione a due fattori (TOTP)".
- L'attivazione genera una chiave segreta Base32 e un URI `otpauth://` da inserire
  nell'app Authenticator (6 cifre, periodo 30 s).
- Disattivazione richiede password corrente + codice TOTP valido.
- Un amministratore può azzerare la 2FA di un altro account da **Amministrazione → Utenti**.

### Secondo fattore del pannello MailGuard 4.4.16

L'amministratore può attivarlo da `/security` su HTTPS con la password corrente.
Acquisire il QR in privato e confermare con un codice a sei cifre entro dieci
minuti su `/otp`. Conservare una copia di recupero in un gestore cifrato prima
di confermare. Evitare schermate, log o ticket contenenti il QR o il segreto.
I dati TOTP dormienti di versioni precedenti non attivano questa opzione.

Dopo l'attivazione, la sola password apre esclusivamente la verifica TOTP.
Un codice già consumato non è riutilizzabile; attendere il periodo successivo
(30 secondi). Per disattivare servono HTTPS, password e un nuovo codice.
Il cambio del fattore invalida le precedenti sessioni del pannello.

### API read-only

- Il token API si imposta da **Amministrazione → Token API** o da console.
- Il nuovo token viene mostrato una sola volta e memorizzato come digest
  SHA-256 (`sha256:v1:...`).
- Usare `Authorization: Bearer <token>`; è supportato anche l'header storico
  `X-API-Token`. Il parametro query `?token=...` è ignorato.
- Esempio Home Assistant:
  ```yaml
  - resource: https://ROUTER/iptables-manager.php?api=status
    headers:
      Authorization: !secret iptm_bearer
  ```
- Esempio Prometheus:
  ```yaml
  - scheme: https
    metrics_path: /iptables-manager.php
    params: { api: [metrics] }
    authorization:
      type: Bearer
      credentials_file: /etc/prometheus/iptm.token
    static_configs: [{ targets: ["ROUTER:443"] }]
  ```

## Aggiornamenti software

### Feed IPTM

- Il feed è sempre firmato con Ed25519. La verifica della firma è obbligatoria
  anche quando l'utente conferma l'installazione manuale.
- Configurazione iniziale disabilitata, URL placeholder
  `https://updates.example.invalid/<product>/feed.json` in attesa di dominio e
  chiave pubblica reali.
- Gli archivi senza firma vengono accettati solo previa conferma esplicita
  dell'utente (checkbox separata `confirm_unsigned`).
- Timeout di rete, TTL 3600 s, cooldown 300 s tra i controlli, scadenza massima
  documento 7 giorni, gestione offline non bloccante.
- Timer di aggiornamento attivo solo su consenso esplicito (opt-in).

### MailGuard: archivi caricati a mano

La 4.4.20 controlla struttura, versione e integrità del file caricato. Questi
controlli da soli non ne attestano la provenienza. Per passare alla versione
4.4.21 verificare prima lo SHA-256 dello ZIP completo tramite un canale fidato
indipendente, anche usando `tools/aggiorna_mailguard.sh --version 4.4.21
--package PERCORSO_ZIP --sha256 IMPRONTA`. Non eseguire un archivio se manca
un'impronta attendibile.

Dal worker 4.4.21, per gli aggiornamenti web successivi, root deve
predisporre `/etc/iptm-mailguard-update.sha256` (file regolare privato, 0600,
un solo collegamento). Contenuto: una riga con il digest indipendente di 64
cifre esadecimali minuscole, due spazi, `MailGuard_Rspamd_X.Y.Z_AGGIORNAMENTO_COMPLETO.zip`
e un LF. Il worker verifica il file prima di prenotare il lavoro e di nuovo
prima dell'estrazione. Per revocare l'autorizzazione eliminare il file prima
della seconda verifica. Rimuoverlo anche a operazione conclusa. La conferma
web e il digest fornito nella stessa richiesta non sostituiscono questo passaggio.

### Nessun controllo GitHub nel runtime

- Il runtime non effettua confronti di release, tag, commit o `package.json`
  su GitHub per decidere se aggiornare. Ogni aggiornamento si basa sul feed
  firmato o su un ZIP fornito manualmente.

### Rollback

- MailGuard conserva le ultime tre copie precedenti; il ripristino è guidato
  dalla pagina `/updates` e non modifica i dati delle caselle.
- IPTM supporta rollback della configurazione tramite bozze e restore da backup.

## HTTPS (opzionale)

- HTTPS è facoltativo. Quando attivato, usa un'istanza separata
  `iptm-https.service` con configurazione privata
  `backups/<id>/95-iptm-https.conf`, senza ricaricare il server HTTP esistente.
- supporta lighttpd + PHP CGI o PHP-FPM su Debian/DietPi Trixie.
- Rollback tramite HTTP o SSH.

## Suricata

- Installabile dai repository Debian oppure dalla build custom `suricata-atom/`.
- Il DEB Atom3 ha digest incorporato e verifica DPKG.
- Setup completo predisposto dall'installer; aggiornamenti successivi caricabili
  dal pannello IPTM. Migrazioni da sorgente e IPS inline restano da console.

## Segreti

- Nessun segreto, credenziale o chiave privata in chiaro nel codice sorgente,
  nei commit o nelle pagine UI.
- I token notifiche (Telegram, webhook) sono memorizzati in file privati (0600).
- Le credenziali di posta OAuth2 sono cifrate nel database locale.

## Conservazione delle prove storiche

- I tag, le release, i file storici, `.github/release-request.json` (mailguard
  4.4.15) e gli strumenti QA storici sono preservati e non modificati in modo
  distruttivo.
- Il workflow `Release` non è attivato dai cambiamenti di sicurezza.
