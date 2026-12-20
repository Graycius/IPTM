# Aggiornamenti tramite feed firmato (Ed25519)

## Panoramica

IPTM e MailGuard ricevono aggiornamenti esclusivamente da un feed HTTPS firmato con Ed25519. Il feed non è attivo di default: occorre configurare URL, chiave pubblica e abilitarlo esplicitamente.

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

La chiave è un trust anchor indipendente dal feed: se la chiave è assente o non valida, ogni verifica fallisce.

## Firmato sempre

Ogni documento del feed è firmato con Ed25519. Una firma malformata, non valida o una chiave assente provocano il rifiuto anche con `allow-unsigned`. Il consenso agli archivi senza firma si applica esclusivamente agli ZIP privi di firma propria, mai al feed.

## Cache e stato

- Cache verificata: `/var/lib/<product>-update-feed/verified.json` (scrittura root-only, 0600)
- Proiezione web: `/var/lib/<product>-update-feed/status.json` (0640, gruppo web per IPTM; root-only per MailGuard)
- TTL: 3600 secondi
- Cooldown tra controlli: 300 secondi
- Scadenza massima documento: 7 giorni

## Gestione offline

Quando il feed non è raggiungibile, il controllo fallisce in modo non bloccante. L'ultima proiezione valida resta visibile nella UI. L'installazione da ZIP locale rimane sempre possibile.

## URL non consentiti

Il feed rifiuta:

- URL non HTTPS (HTTP, credenziali in URL, porte diverse da 443)
- Domini `.invalid`, `.local`, `.localhost`
- `github.com`, `githubusercontent.com`, `github.io` (nessun confronto con release/tag/commit)
- Indirizzi non globali o multicast

## Nessun controllo GitHub nel runtime

Il runtime non effettua confronti di release, tag, commit o `package.json` su GitHub. Ogni aggiornamento si basa sul feed firmato o su un ZIP fornito manualmente.
