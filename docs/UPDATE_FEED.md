# Aggiornamenti tramite feed firmato (Ed25519)

## Panoramica

IPTM e MailGuard possono verificare un feed HTTPS firmato con Ed25519. Il feed è disabilitato inizialmente. Rimangono disponibili gli ZIP manuali e, per IPTM, l'URL diretto con conferme separate per HTTP e assenza di firma.

## File di configurazione

- IPTM: `/etc/iptm-update-feed.json`
- MailGuard: `/etc/mailguard-update-feed.json`

Esempio (`config/update-feed.example.json`):

```json
{
  "enabled": false,
  "channel": "stable",
  "feed_url": "https://updates.example.invalid/iptm/feed.json"
}
```

I campi sono:

| Campo | Valori | Significato |
|---|---|---|
| `enabled` | `true`/`false` | Attiva/disattiva il controllo del feed |
| `channel` | `stable`, `beta` | Canale di distribuzione |
| `feed_url` | URL HTTPS | Endpoint del feed (nessuna credenziale inclusa) |

## Chiave pubblica Ed25519

- IPTM: `/etc/iptm-update-ed25519.pub`
- MailGuard: `/etc/mailguard-update-ed25519.pub`

`config/update-ed25519.pub.example` è intenzionalmente inutilizzabile. Acquisire la chiave pubblica PEM del prodotto da un canale indipendente e confrontarne l'impronta. Installare configurazione e chiave come file regolari di root, senza scrittura per gruppo o altri. Evitare link. Per MailGuard il segnaposto disabilitato usa `/mailguard/feed.json` al posto di `/iptm/feed.json`. Sostituire il dominio prima di abilitare il controllo.

Il documento contiene `schema: 1`, `product`, `issued_at` ed `expires_at` (secondi Unix), `channels` e `signature`. Ogni canale selezionato richiede `version`, `package_url`, `sha256` esadecimale minuscolo e `size` in byte. La firma è rappresentata da 128 cifre esadecimali minuscole e copre il JSON canonico senza `signature`, secondo `feed_canonical` in `extensions/update_feed.py`.

## Firmato sempre

Ogni documento del feed è firmato con Ed25519. Una firma malformata, non valida o una chiave assente provocano il rifiuto anche con `allow-unsigned`. Il consenso agli archivi senza firma si applica esclusivamente agli ZIP privi di firma propria, mai al feed.

## Cache e stato

- IPTM: `verified.json` e `status.json` sotto `/var/lib/iptm-update-feed/`.
- MailGuard: `feed-v1/verified.json` e `feed-status.json` sotto `/var/lib/iptm-mailguard-update/`.
- Cache privata 0600; stato ridotto 0640, leggibile dal gruppo del pannello.
- TTL: 3600 secondi
- Cooldown tra controlli: 300 secondi
- Scadenza massima documento: 7 giorni

## Gestione offline

Se il feed non è raggiungibile, consultare lo stato e la data della cache. Una cache scaduta non autorizza un aggiornamento. Per un upload MailGuard senza firma servono sia il consenso esplicito sia il riscontro del digest nel feed valido o in una copia privata di root. Una firma non valida blocca comunque l'installazione.

## URL non consentiti

Il feed rifiuta:

- URL non HTTPS (HTTP, credenziali in URL, porte diverse da 443)
- Domini `.invalid`, `.local`, `.localhost`
- `github.com`, `githubusercontent.com`, `github.io` (nessun confronto con release/tag/commit)
- Indirizzi non globali o multicast

## Nessun controllo GitHub nel runtime

Il runtime non effettua confronti di release, tag, commit o `package.json` su GitHub. Ogni aggiornamento si basa sul feed firmato o su un ZIP fornito manualmente.
