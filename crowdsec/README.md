# CrowdSec: acquisizione Suricata e scenario SNI IPTM

In **CrowdSec → Ecosistema → Asset IPTM per CrowdSec** puoi installare o
rimuovere i due file YAML inclusi nell'helper. L'installazione è facoltativa.
Il test `tests/crowdsec_assets_test.py` confronta i file prodotti con quelli
in questa directory e simula gli errori di scrittura, verifica e riavvio.

## Modello

Suricata resta **IDS**: genera alert ed eventi EVE JSON, non blocca.
CrowdSec legge i log, applica parser e scenari e crea decisioni (ban IP).
Il bouncer CrowdSec le applica alle catene iptables/nftables/ipset di IPTM.
Così non si aggiunge carico di ispezione: il blocco è una decisione IP.

## Contenuto

- `acquis.d/iptm-suricata.yaml`: acquisizione di `/var/log/suricata/eve.json`.
- `scenarios/iptm-sni-block.yaml`: ban IP dopo alert SNI ripetuti ("IPTM SNI
  <n>"), escludendo le eccezioni.
- `whitelists/iptm-admin-whitelist.example.yaml`: esempio di esenzione per
  gateway e postazioni amministrative.

## Prerequisiti

- Suricata installato da IPTM con EVE JSON abilitato.
- CrowdSec e bouncer attivi (pagine CrowdSec di IPTM).
- Collezione `crowdsecurity/suricata` installata (da IPTM o con
  `cscli collections install crowdsecurity/suricata`).
- Controlla che `eve.json` sia acquisito una sola volta e verifica le esenzioni:
  l'IP visto da Suricata può rappresentare più dispositivi dietro NAT.
  La collezione comprende anche scenari per severità: l'esclusione delle
  eccezioni SNI riguarda solo `iptm/sni-block`.

## Installazione

Il pannello salva i file precedenti, verifica con `crowdsec -t`, tenta il
reload e, se necessario, il riavvio. Se l'attivazione fallisce, ripristina
i file e tenta un riavvio con la configurazione precedente. Se il ripristino
dei file fallisce conserva le copie residue in `/etc/crowdsec/.iptm-assets.*`.
Un arresto forzato o la perdita di alimentazione richiede verifica manuale.

In alternativa, per l'installazione manuale da root, conserva prima le copie
degli eventuali file omonimi. I comandi manuali non eseguono il rollback.

```bash
sudo install -d -m 0755 /etc/crowdsec/acquis.d /etc/crowdsec/scenarios
sudo cp crowdsec/acquis.d/iptm-suricata.yaml /etc/crowdsec/acquis.d/
sudo cp crowdsec/scenarios/iptm-sni-block.yaml /etc/crowdsec/scenarios/
sudo crowdsec -t
sudo systemctl restart crowdsec
```

Per la whitelist: copia `iptm-admin-whitelist.example.yaml` come
`/etc/crowdsec/parsers/s02-enrich/iptm-admin-whitelist.yaml` dopo aver
sostituito gli IP, poi `sudo crowdsec -t && sudo systemctl restart crowdsec`.

## Verifica

```bash
sudo cscli metrics                 # deve comparire la sorgente suricata
sudo cscli scenarios list          # iptm/sni-block abilitato
sudo cscli decisions list          # decisioni generate
sudo cscli explain --type suricata-evelogs --log '<riga EVE di alert>'
```

`cscli explain` è il controllo decisivo: mostra i campi che il parser espone
(`evt.Meta.source_ip`, `evt.Parsed.suricata_alert_signature`). Il
[parser EVE](https://github.com/crowdsecurity/hub/blob/master/parsers/s01-parse/crowdsecurity/suricata-logs.yaml)
imposta `log_type=suricata_alert` e `sub_log_type=suricata_alert_eve_json`.

In laboratorio verifica quattro alert `IPTM SNI <numero>` dallo stesso IP
in meno di 30 s. Il quarto supera la capacità di tre eventi. Una decisione
dipende dai profili, dalle whitelist e dalla modalità di simulazione.

## Taratura

- `capacity` più alta = serve più insistenza per il ban.
- `leakspeed: 30s` scarica un evento ogni 30 secondi.
- `blackhole: 15m` silenzia ulteriori attivazioni per lo stesso IP dopo il
  superamento della soglia. La durata del blocco dipende dai profili CrowdSec.
- Non whitelistare intere reti private: gli attacchi arrivano anche dalla LAN.

## Rollback

Usa **Rimuovi asset IPTM** oppure, per la rimozione manuale:

```bash
sudo rm -f /etc/crowdsec/acquis.d/iptm-suricata.yaml
sudo rm -f /etc/crowdsec/scenarios/iptm-sni-block.yaml
sudo crowdsec -t && sudo systemctl restart crowdsec
sudo cscli decisions delete --scenario iptm/sni-block   # opzionale
```

## Limiti

- Senza MITM non si ispeziona il contenuto HTTPS: SNI, JA3, DNS sono metadati.
  Con ECH anche l'SNI può essere opaco.
- CrowdSec banna l'IP sorgente che ha generato l'alert, non il dominio.
- Con le regole SNI in modalità `alert` la lista è osservata, ma questo scenario
  banna comunque chi la raggiunge: attivalo solo per liste che vuoi applicare.
- Gli asset non sono stati provati su un gateway Linux in questa sessione: la
  verifica con `crowdsec -t` e `cscli explain` sul campo è obbligatoria.
