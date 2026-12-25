# Uscita Proton selettiva per client (WireGuard client, solo IPv4)

IPTM può forzare i client elencati in **VPN → Client Proton** a uscire solo
da un tunnel WireGuard client (ad esempio Proton VPN, anche piano gratuito),
con kill-switch: se il tunnel cade, quei client restano offline invece di
uscire in chiaro sulla WAN. Gli altri client non sono toccati.

Funziona solo su IPv4 in questa versione. Per quei client disabilita IPv6
oppure bloccalo: un IPv6 diretto bypasserebbe il tunnel.

## 1. Tunnel su DietPi

Scarica una configurazione WireGuard dalla dashboard Proton (account
gratuito o a pagamento) per il server scelto e copiala su DietPi in
`/etc/wireguard/wg-anon1.conf` (permessi `0600`, proprietario root).
Non committare mai questo file: contiene la chiave privata.

Parti dal file scaricato e aggiungi/adatta solo queste voci:

```ini
[Interface]
Address = <Address dalla config Proton>
PrivateKey = <PrivateKey dalla config Proton>
MTU = 1380
Table = 100
PostUp = ip rule add fwmark 0x1001 lookup 100
PreDown = ip rule del fwmark 0x1001 lookup 100

[Peer]
PublicKey = <PublicKey dalla config Proton>
Endpoint = <endpoint Proton>:51820
AllowedIPs = 0&#46;0&#46;0&#46;0/0
PersistentKeepalive = 25
```

Con `Table = 100` la rotta di default del tunnel finisce nella tabella 100;
la regola `fwmark 0x1001` presente in IPTM dirige solo il traffico marcato
dei client Proton in quella tabella. L’endpoint resta raggiungibile dalla
tabella principale.

```bash
sudo chmod 600 /etc/wireguard/wg-anon1.conf
sudo systemctl enable --now wg-quick@wg-anon1
ip route get <IP-pubblico-di-prova> mark 0x1001   # atteso: dev wg-anon1 table 100
```

## 2. Selezione in IPTM

In **VPN** (pagina delle impostazioni VPN):

- **Uscita Proton selettiva**: attiva;
- **Interfaccia tunnel Proton**: `wg-anon1` (nome esatto su DietPi, distinto
  da `wg_if`, LAN e WAN);
- **Client Proton · sorgenti IPv4**: IP o prefissi LAN dei client da
  anonimizzare, separati da virgola.

Salva nella bozza, rigenera e applica (prova con rollback attivo).
IPTM genera:

- `mangle PREROUTING`: `MARK --set-mark 0x1001` per le sorgenti selezionate
  sull’ingresso LAN verificato;
- `nat POSTROUTING`: `MASQUERADE` su `wg-anon1`;
- `filter FORWARD`: `DROP` per quelle sorgenti verso ogni interfaccia
  diversa dal tunnel (kill-switch, anche verso altre LAN).

## 3. Verifiche

- Dal client marcato: IP pubblico = quello del server Proton, nessun leak
  DNS/IPv6 (test di leak dal browser del client).
- Kill-switch: `sudo systemctl stop wg-quick@wg-anon1` → il client marcato
  deve restare offline; gli altri client continuano a funzionare.
- Riavvia il tunnel: `sudo systemctl start wg-quick@wg-anon1`.

## Limiti noti

- Solo IPv4: i client marcati devono usare IPv4 (disabilita/blocca IPv6 per
  loro) e un resolver DNS le cui query escano dal tunnel.
- Le destinazioni su altre interfacce/LAN diverse dal tunnel vengono
  bloccate per quei client (stessa semantica della guardia `wg_egress`):
  i servizi su una LAN diversa non sono raggiungibili dai client marcati.
- Piano gratuito: server, velocità e limiti dipendono dal provider; il
  tunnel del gateway conta come una connessione e tutti i client marcati
  condividono quell’uscita e quella quota.
