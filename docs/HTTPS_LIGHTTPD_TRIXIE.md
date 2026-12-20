# HTTPS opzionale con lighttpd + PHP su Debian/DietPi Trixie

## Panoramica

HTTPS è facoltativo. Quando attivato, IPTM usa un'istanza separata `iptm-https.service` con configurazione privata (`backups/<id>/95-iptm-https.conf`), senza ricaricare il server HTTP esistente. Il rollback avviene tramite HTTP o SSH.

## Architettura

- Apache resta il server predefinito
- lighttpd dedicato per l'istanza HTTPS, su porta 443
- PHP CGI o PHP-FPM (socket Debian)
- Worker `iptm-web` con sudo isolato
- Certificati gestiti separatamente dal server HTTP esistente

## Unità systemd

File: `/etc/systemd/system/iptm-https.service`

```
[Unit]
Description=IPTM listener HTTPS separato
After=network-online.target

[Service]
Type=simple
User=iptm-web
Group=iptm-web
ExecStart=/usr/sbin/lighttpd -D -f /etc/iptm-lighttpd/lighttpd.conf
Restart=on-failure
RestartSec=5
UMask=0077
NoNewPrivileges=true
ProtectSystem=strict
ProtectHome=true
PrivateTmp=true

[Install]
WantedBy=multi-user.target
```

## Configurazione lighttpd

File: `/etc/iptm-lighttpd/lighttpd.conf` (privato, in `backups/<id>/95-iptm-https.conf`)

```
server.modules = ( "mod_access", "mod_accesslog", "mod_cgi", "mod_openssl" )
server.document-root = "/var/www/iptm"
server.bind = "127.0.0.1"
server.port = 443
server.pid-file = "/run/iptm-https/lighttpd.pid"

$SERVER["socket"] == "127.0.0.1:443" {
    ssl.engine = "enable"
    ssl.pemfile = "/etc/iptm-https/cert.pem"
    ssl.ca-file = "/etc/iptm-https/ca.pem"
}

cgi.assign = ( ".php" => "/usr/bin/php-cgi" )
```

## Installazione nuova

1. Eseguire l'installer IPTM (apache predefinito)
2. Attivare HTTPS dalla pagina Aggiornamenti o da console
3. L'installer crea `iptm-https.service`, account `iptm-web`, configurazione lighttpd
4. Verificare con `systemctl status iptm-https.service`

## Aggiornamento esistente

1. Eseguire l'installer in modalità aggiornamento
2. Le configurazioni Apache esistenti sono preservate
3. L'istanza HTTPS lighttpd viene aggiunta in parallelo
4. Altri programmi esistenti non sono modificati

## Rollback

- Da pagina Aggiornamenti (HTTP): disattivare HTTPS
- Da console: `systemctl disable --now iptm-https.service`
- Il server HTTP esistente continua a funzionare

## Verifica

```
systemctl status iptm-https.service
curl -k https://127.0.0.1/iptables-manager.php?iptm_health=1
```
