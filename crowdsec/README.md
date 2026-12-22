# CrowdSec: acquisizione Suricata e scenario SNI IPTM

Asset pronti da copiare sul gateway. Non sono ancora installati dal payload
IPTM: l'integrazione automatica richiede una modifica all'installer e un test
su Linux.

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

## Installazione (root sul gateway)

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
sudo cscli explain --type suricata --log '<riga EVE di alert>'
```

`cscli explain` è il controllo decisivo: mostra i campi che il parser espone
(`evt.Meta.source_ip`, `evt.Meta.signature`, ...). Se i nomi differiscono,
aggiorna il `filter` dello scenario di conseguenza.

Genera traffico di prova verso un dominio in lista da un client di test e
controlla che compaia una decisione dopo 3 alert (capacity) entro 30 s
(leakspeed), con durata 15 minuti (blackhole).

## Taratura

- `capacity` più alta = serve più insistenza per il ban.
- `leakspeed` più alto = gli alert si "dimenticano" prima.
- `blackhole` = durata del ban; evita durate lunghe senza whitelist.
- Non whitelistare intere reti private: gli attacchi arrivano anche dalla LAN.

## Rollback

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
