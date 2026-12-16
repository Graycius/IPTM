# Installazione da zero — IPTM e MailGuard

Questa guida usa le release attuali, descrive separatamente setup e aggiornamenti e non attiva automaticamente una nuova policy firewall. I setup sono separati: è possibile installare soltanto IPTM, soltanto MailGuard o entrambi. Per l'installazione congiunta scegliere Debian 13/DietPi Trixie amd64. IPTM da solo supporta anche Debian 12 amd64; il runtime generativo gestito richiede glibc >= 2.38. Non usare queste procedure su un gateway già configurato: vedere gli aggiornamenti nel [README](../README.md#aggiornamenti-e-ripristino).

## 1. Preparazione
Da console amministrativa verificare sistema, rete, spazio, RAM, porte, accesso APT. Predisporre una console di recupero fisica, soprattutto prima di applicare regole firewall. Non modificare la rete di un host remoto alla cieca.

~~~bash
cat /etc/os-release
uname -m
ip -br address
ip route
free -h
df -h
sudo ss -lntup
sudo apt-get update
sudo apt-get install -y curl unzip ca-certificates
~~~

Gli esempi usano gateway 192.168.1.1 e PC amministrativo 192.168.1.10/32: sostituirli con indirizzi realmente presenti. Per più client aggiungere `--allow` espliciti. HTTP non cifra le credenziali: usare LAN amministrativa fidata o VPN e non esporre su Internet. Senza bind LAN i setup limitano l'accesso a loopback.

| Servizio | Porta / accesso consigliato |
|---|---|
| Console IPTM | 8081 (esempio; default 8080) |
| MailGuard WebUI | 8443 (HTTP nel setup) |
| MailGuard worker | 8787 solo loopback |
| Controller Rspamd | 11335 solo loopback; 11334 proxy opzionale con ACL |
| Redis dedicato e scanner Rspamd | socket Unix |
| Motore generativo IPTM facoltativo | 8080 solo loopback, riservare la porta |
| Ollama / compatibile OpenAI facoltativi per MailGuard | 11434 / 8000, solo server locali già configurati |

Genietto nativo non richiede LLM, account cloud o porte dedicate. Il setup non installa automaticamente Pi-hole, Unbound, CrowdSec, WireGuard, Suricata o ClamAV.

## 2. IPTM 7.0.33
Scaricare il [setup ufficiale](https://github.com/Graycius/IPTM/releases/tag/v7.0.33). Eseguire in una nuova directory:

~~~bash
mkdir -p "$HOME/iptm-installazione" && cd "$HOME/iptm-installazione"
curl -fL --retry 3 'https://github.com/Graycius/IPTM/releases/download/v7.0.33/IPTM_7.0.33_SETUP_COMPLETO_ATOM_N450.zip' -o IPTM_7.0.33_SETUP_COMPLETO_ATOM_N450.zip
curl -fL --retry 3 'https://github.com/Graycius/IPTM/releases/download/v7.0.33/IPTM_7.0.33_SETUP_COMPLETO_ATOM_N450.zip.sha256' -o IPTM_7.0.33_SETUP_COMPLETO_ATOM_N450.zip.sha256
sha256sum -c IPTM_7.0.33_SETUP_COMPLETO_ATOM_N450.zip.sha256
unzip IPTM_7.0.33_SETUP_COMPLETO_ATOM_N450.zip -d setup
cd setup
bash install.sh --verify-only
~~~

Solo se tutto è positivo:

~~~bash
sudo bash install.sh --bind 192.168.1.1 --allow 192.168.1.10/32 --port 8081
sudo cat /var/lib/iptables-manager/setup-token.txt
~~~

Dal PC autorizzato aprire `http://192.168.1.1:8081/iptables-manager.php`. Impostare password admin con token iniziale. Verificare:

~~~bash
sudo systemctl is-active apache2
curl -fsS 'http://127.0.0.1:8081/iptables-manager.php?iptm_health=1'
sudo /usr/local/sbin/iptm-helper version
~~~

La versione deve essere 7.0.33. Non applicare ancora una nuova policy firewall. Seguire [prima configurazione](../README.md#prima-configurazione-e-collaudo): topologia, DNS, accessi, backup, prova protetta e rollback. Se un'integrazione non è configurata non attivarla.

## 3. MailGuard — setup verificato 4.4.9 e aggiornamento alla 4.4.10
Il [setup autonomo](https://github.com/Graycius/IPTM/releases/download/mailguard-v4.4.9-setup1/MailGuard_Rspamd_4.4.9_SETUP_COMPLETO.zip) include il runtime 4.4.9. Rifiuta installazioni MailGuard/Rspamd preesistenti; non usarlo per aggiornare una base funzionante. I pacchetti APT necessari possono essere scaricati durante l'installazione.

~~~bash
cd "$HOME"
mkdir -p mailguard-installazione && cd mailguard-installazione
curl -fL --retry 3 'https://github.com/Graycius/IPTM/releases/download/mailguard-v4.4.9-setup1/MailGuard_Rspamd_4.4.9_SETUP_COMPLETO.zip' -o MailGuard_Rspamd_4.4.9_SETUP_COMPLETO.zip
curl -fL --retry 3 'https://github.com/Graycius/IPTM/releases/download/mailguard-v4.4.9-setup1/MailGuard_Rspamd_4.4.9_SETUP_COMPLETO.zip.sha256' -o MailGuard_Rspamd_4.4.9_SETUP_COMPLETO.zip.sha256
sha256sum -c MailGuard_Rspamd_4.4.9_SETUP_COMPLETO.zip.sha256
unzip MailGuard_Rspamd_4.4.9_SETUP_COMPLETO.zip -d setup
cd setup
bash INSTALLA.sh --verify-only
~~~

Solo dopo verifiche positive:

~~~bash
sudo bash INSTALLA.sh --apply --bind 192.168.1.1 --allow 192.168.1.10/32
sudo mailguardctl password
sudo mailguardctl status
curl -fsS http://127.0.0.1:8787/health-local
curl -fsS http://127.0.0.1:8787/health-worker-local
~~~

Aggiungere `--rspamd-ui` al comando di installazione se serve anche il proxy Rspamd sulla rete autorizzata. Aprire `http://192.168.1.1:8443`, accedere come admin e impostare le caselle mediante wizard. Il setup non configura caselle reali. Rilevare la cartella Spam del provider, scegliere INBOX, partire in simulazione, addestrare con esempi verificati; solo dopo passare ad Attiva dal cursore attuale. Per Genietto consultare il [manuale MailGuard](../mailguard/README.md). Verificare backup giornaliero e timer di aggiornamento. Se il setup fallisce, conservare log e dati e non ripetere forzatamente l'installazione.

Prima di attivare la scansione su account reali, aggiornare MailGuard alla 4.4.10. Da console root:

~~~bash
curl -fLsS --retry 3 --proto '=https' --proto-redir '=https' https://github.com/Graycius/IPTM/releases/download/mailguard-v4.4.10/AGGIORNA_4.4.10.sh -o /root/AGGIORNA_4.4.10.sh && bash /root/AGGIORNA_4.4.10.sh
~~~

Il setup diretto 4.4.10 è in fase di collaudo; non sostituire i link del setup verificato fino alla pubblicazione.

## 4. Componenti opzionali
- [Suricata 8.0.8 Atom3](../suricata-atom/README.md): installare dopo la rete; impostare la reale interfaccia di cattura nel YAML e verificare configurazione/regole con `suricata -T -c /percorso/reale/suricata.yaml`. Solo dopo il test avviare il servizio secondo il suo ExecStart; verificare log e risorse. Non abilitare inline IPS senza rollback e console.
- [IoT Discovery 1.0.2](../README.md#relay-iot-discovery-102): richiede WireGuard configurato e autorizzazioni per peer. Verificare topologia con `--check` prima di installare; non è un bridge L2.
- [Genietto](../README.md#genietto-ai-core): incluso, nessun download necessario. Motore generativo opzionale solo se compatibile con CPU/RAM; non attivarlo per il solo addestramento antispam.

## 5. Verifica finale
Verificare accesso LAN a entrambi i pannelli, SSH di emergenza, DNS, Internet, VPN e servizi locali prima di confermare la policy IPTM. Controllare che la scansione MailGuard parta in simulazione e che backup e timer siano attivi. Per i successivi aggiornamenti utilizzare i pacchetti specifici, non il setup. Conservare separatamente dati, configurazioni e credenziali in backup protetti. Per installazioni senza accesso Internet trasferire gli archivi verificati da un PC connesso; le dipendenze APT devono essere disponibili separatamente.

## Evidenze e limiti
[IPTM setup e parser](https://github.com/Graycius/IPTM/actions/runs/49785302333) · [MailGuard installazione Debian 13 systemd](https://github.com/Graycius/IPTM/actions/runs/49770575642) · [Schermate reali](SCREENSHOTS.md) · [Stato consegna](releases/delivery-status-2026-12-16.md).
I setup sono collaudati separatamente; non si dichiara collaudo combinato su gateway fisico, né con provider reali, né compatibilità universale. Il server HTTP locale gestito e il pannello IPTM non possono ascoltare sulla medesima porta loopback.
