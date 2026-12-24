# Aggiornamenti: solo upload locale

Il feed di aggiornamento firmato (Ed25519) e la verifica della firma degli
archivi sono stati rimossi da IPTM e MailGuard.

- IPTM: in Console → Aggiornamenti si carica un archivio ZIP (massimo 8 MiB) e,
  facoltativamente, il digest SHA-256 atteso. Il worker verifica versione,
  struttura e integrità prima di installarlo.
- MailGuard: in Aggiornamenti si carica
  `MailGuard_Rspamd_X.Y.Z_AGGIORNAMENTO_COMPLETO.zip` (massimo 8 MiB) con
  SHA-256 atteso facoltativo. Dalla 4.4.22 MailGuard non richiede più
  `/etc/iptm-mailguard-update.sha256` né conferme di root.
- Non ci sono più chiavi pubbliche da distribuire, file di configurazione del
  feed, timer di controllo né download da URL.

Le versioni precedenti che includevano il feed restano ricostruibili da
`mailguard/sources/INDEX.json` e dalla cronologia Git.
