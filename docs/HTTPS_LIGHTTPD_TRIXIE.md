# HTTPS opzionale con lighttpd + PHP su Debian/DietPi Trixie

## Panoramica

HTTPS è facoltativo. Quando attivato, IPTM usa un'istanza separata `iptm-https.service` con configurazione privata (`backups/<id>/95-iptm-https.conf`), senza ricaricare il server HTTP esistente. Il rollback avviene tramite HTTP o SSH.

## Architettura

- Apache resta il server predefinito
- lighttpd dedicato per l'istanza HTTPS, su porta 443 o 1024–65535
- PHP CGI o PHP-FPM (socket Debian)
- Worker `iptm-web` con sudo isolato per il nuovo setup lighttpd
- Certificati gestiti separatamente dal server HTTP esistente

## Configurazione gestita

L'anteprima richiede lighttpd attivo e `lighttpd-mod-openssl`. IPTM rileva
`/etc/iptm-lighttpd/lighttpd.conf` oppure `/etc/lighttpd/lighttpd.conf`.
Il listener TLS usa `/var/lib/iptm-https/backups/<id>/95-iptm-https.conf`
e `/etc/systemd/system/iptm-https.service`. Lasciare che IPTM generi i file:
il ripristino controlla la corrispondenza dell'unità prima di intervenire.

## Installazione nuova

1. Nel setup IPTM scegliere `--web-server lighttpd`. L'opzione `--https`
   richiede questo profilo. Impostare `--https-name` e, se necessario, `--https-port`.
2. Scegliere un indirizzo IPv4 di gestione esplicito, raggiungibile soltanto
   dalla rete amministrativa. Il loopback è adatto a un tunnel locale.
3. Tenere aperta una console di recupero finché PHP e l'accesso HTTPS sono verificati.

## Aggiornamento esistente

1. In **Aggiornamenti → HTTPS opzionale su lighttpd** verificare prerequisiti,
   porta libera e percorso del pannello. Un'installazione solo Apache richiede
   prima la predisposizione di lighttpd con PHP.
2. Indicare il nome DNS del certificato. Per certificati esistenti usare file
   regolari di root in `/etc/ssl/certs/` e `/etc/ssl/private/`, con chiave privata
   leggibile soltanto da root. Per un certificato autofirmato verificare
   l'impronta attraverso la console prima di considerarlo attendibile.
3. Controllare l'anteprima, conservare l'ID del backup e confermare.
   IPTM verifica la configurazione con `lighttpd -tt` e controlla la risposta via TLS.

## Rollback

- Da pagina Aggiornamenti (HTTP): disattivare HTTPS
- Da console amministrativa: `sudo /usr/local/sbin/iptm-helper lighttpd-https rollback ID_BACKUP`
  sostituendo `ID_BACKUP` con l'identificativo dell'intervento.
- Il server HTTP esistente continua a funzionare

## Verifica

```
systemctl status iptm-https.service
sudo /usr/local/sbin/iptm-helper lighttpd-https status
```

Aprire il pannello al nome DNS configurato con una catena di fiducia verificata
e ripetere l'accesso: i cookie HTTP e HTTPS sono separati.
