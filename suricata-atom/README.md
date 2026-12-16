# Suricata 8.0.8 Atom N450 — setup integrato

Build Debian 13 (Trixie), amd64, generica x86-64, senza DPDK, con Hyperscan. Binario Atom3 già pubblicato: non è una nuova compilazione. La patch difensiva TCP non è prova di risoluzione dei crash sul dispositivo reale.

- [Release binaria Atom3 originale](https://github.com/Graycius/IPTM/releases/tag/suricata-8.0.8-atom3), commit 843f4b47ff6393f877d02a5fd3dc5f762b702ff7.
- [Release Atom2 originale](https://github.com/Graycius/IPTM/releases/tag/suricata-8.0.8-atom2), commit 447c78f40ba89ae77cf1ed50a6af7cf16a537761.
- [Setup ZIP e DEB](https://github.com/Graycius/IPTM/releases/tag/suricata-8.0.8-atom3-setup).
- Sorgenti delle modifiche, workflow di compilazione e script originali importati dal ramo suricata-atom-n450, commit dafd3aafeea5f874eb0d1af53f0737600f21edbc. Il sorgente upstream completo resta quello Debian 8.0.8; non è vendorizzato.

## Installazione
Su Debian 13 amd64, scaricare e verificare lo ZIP ufficiale prima dell'estrazione in una directory nuova:

~~~bash
mkdir -p "$HOME/suricata-setup" && cd "$HOME/suricata-setup"
curl -fL --retry 3 'https://github.com/Graycius/IPTM/releases/download/suricata-8.0.8-atom3-setup/Suricata_8.0.8_Atom3_DietPi_SETUP_COMPLETO.zip' -o Suricata_8.0.8_Atom3_DietPi_SETUP_COMPLETO.zip
curl -fL --retry 3 'https://github.com/Graycius/IPTM/releases/download/suricata-8.0.8-atom3-setup/SHA256SUMS.txt' -o SHA256SUMS.txt
grep -E '^[0-9a-f]{64}  Suricata_8\.0\.8_Atom3_DietPi_SETUP_COMPLETO\.zip
```bash
bash INSTALLA.sh --verify-only
sudo bash INSTALLA.sh --apply
```
Il setup contiene Atom3 e il DEB Atom2 esatto per rollback. Non richiede download dei due DEB; APT può aver bisogno delle dipendenze Debian dai repository configurati. Non installa librerie obsolete a versioni diverse e rifiuta piani con rimozioni o aggiornamenti di altri pacchetti secondo i controlli esistenti.

- Installazione nuova: usa la procedura derivata da install-v4; servizio lasciato disabilitato/fermo finché l'interfaccia non viene configurata.
- Migrazione manuale: tenta di mantenere YAML, unità e regole; si ferma se la configurazione non è determinabile.
- Atom2: aggiornamento conservativo tramite procedura derivata da install-atom3; richiede servizio attivo, binario precedente identico al DEB, YAML previsto (/etc/suricata/suricata/suricata.yaml), assenza di override e verifica firewall. Un'installazione divergente non viene forzata.
- Atom3: nessuna reinstallazione automatica.
- IPS inline: console locale richiesta; su letture firewall fallite si interrompe prima di modificare il servizio. Non rimuovere i controlli per forzare l'installazione.
- Backup e log sotto /root/suricata-atom-backups. Nessuna modifica diretta a IPTM, MailGuard, CrowdSec, policy firewall o rete. Non vengono attivati profili adattivi o script di bonifica/stabilizzazione automaticamente.

## Integrità
Atom3 SHA-256: `de46a6f0eab4efccd420ef574bc042e03a0204de3ed160d6c9404e5262eeae41`
Atom2 SHA-256: `7d33e139431313786c0f832229d0a74986fb5b4856811e72c8c17304f7217e86`

Il packaging verifica i digest pubblicati, metadati DEB, sintassi Bash e integrità ZIP. I report di unit test checksum, replay PCAP IPv4/IPv6 e installazione Trixie provengono dalla build originale Atom3. Nessun nuovo test di stabilità sul N450 reale o collaudo di tutte le configurazioni DietPi. Per simboli di debug, scaricare il DEB dbgsym dalla release originale.
 SHA256SUMS.txt | sha256sum -c -
unzip Suricata_8.0.8_Atom3_DietPi_SETUP_COMPLETO.zip -d setup
cd setup
~~~

Proseguire soltanto con esito positivo. Eseguire:
```bash
bash INSTALLA.sh --verify-only
sudo bash INSTALLA.sh --apply
```
Il setup contiene Atom3 e il DEB Atom2 esatto per rollback. Non richiede download dei due DEB; APT può aver bisogno delle dipendenze Debian dai repository configurati. Non installa librerie obsolete a versioni diverse e rifiuta piani con rimozioni o aggiornamenti di altri pacchetti secondo i controlli esistenti.

- Installazione nuova: usa la procedura derivata da install-v4; servizio lasciato disabilitato/fermo finché l'interfaccia non viene configurata.
- Migrazione manuale: tenta di mantenere YAML, unità e regole; si ferma se la configurazione non è determinabile.
- Atom2: aggiornamento conservativo tramite procedura derivata da install-atom3; richiede servizio attivo, binario precedente identico al DEB, YAML previsto (/etc/suricata/suricata/suricata.yaml), assenza di override e verifica firewall. Un'installazione divergente non viene forzata.
- Atom3: nessuna reinstallazione automatica.
- IPS inline: console locale richiesta; su letture firewall fallite si interrompe prima di modificare il servizio. Non rimuovere i controlli per forzare l'installazione.
- Backup e log sotto /root/suricata-atom-backups. Nessuna modifica diretta a IPTM, MailGuard, CrowdSec, policy firewall o rete. Non vengono attivati profili adattivi o script di bonifica/stabilizzazione automaticamente.

## Integrità
Atom3 SHA-256: `de46a6f0eab4efccd420ef574bc042e03a0204de3ed160d6c9404e5262eeae41`
Atom2 SHA-256: `7d33e139431313786c0f832229d0a74986fb5b4856811e72c8c17304f7217e86`

Il packaging verifica i digest pubblicati, metadati DEB, sintassi Bash e integrità ZIP. I report di unit test checksum, replay PCAP IPv4/IPv6 e installazione Trixie provengono dalla build originale Atom3. Nessun nuovo test di stabilità sul N450 reale o collaudo di tutte le configurazioni DietPi. Per simboli di debug, scaricare il DEB dbgsym dalla release originale.
