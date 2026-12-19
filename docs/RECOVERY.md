# Backup esterno e recupero di IPTM e MailGuard

Ambiente di riferimento: IPTM 7.1.4, MailGuard 4.4.15, Debian 13 / DietPi amd64. Non è un ripristino automatico dell'intero disco. Conservare una console amministrativa e un supporto distinto dal gateway. Non copiare database attivi e non inserire credenziali o chiavi private in issue, chat o repository.

## 1. Chiave di recupero (su un altro computer)

Su un PC Linux fidato, anche tramite WSL, installare `age` e generare una nuova chiave **solo se non se ne possiede già una**:

```bash
umask 077
mkdir -p "$HOME/iptm-recovery"
chmod 700 "$HOME/iptm-recovery"
age-keygen -o "$HOME/iptm-recovery/identity.txt"
age-keygen -y "$HOME/iptm-recovery/identity.txt"
```

Conservare `identity.txt` in due posti protetti, uno offline. Non inviarla al DietPi: sul server serve esclusivamente il destinatario pubblico `age1…`. Una copia cifrata senza chiave di recupero è inutilizzabile. Installare il pacchetto `age` sul DietPi tramite APT (`apt install age`), se assente.

## 2. IPTM: due copie complementari

### Configurazione portabile automatica (NAS)

Il timer integrato scrive solo su un mount remoto NFS/NFS4/CIFS/SMB3/SSHFS in `/mnt/iptm-backup`. Non usa la directory locale sottostante quando il NAS è scollegato; un disco USB non soddisfa questo vincolo. Non creare o modificare mount senza conoscere il NAS, la condivisione e le autorizzazioni.

Dopo aver montato una condivisione privata e verificato origine e tipo:

```bash
findmnt --mountpoint /mnt/iptm-backup -o SOURCE,FSTYPE,TARGET,OPTIONS
```

Come root creare `/etc/iptm-portable-backup.json` **solo se assente**, con permessi `0600`, proprietario root e contenuto del seguente formato (sostituire entrambi i valori con quelli reali):

```json
{"recipient":"age1...","mount_source":"nas:/backup"}
```

Il campo `mount_source` deve coincidere esattamente con l'origine riportata dal mount; non usare un indirizzo di esempio. Senza campi di retention non viene cancellato alcun archivio. Verificare che non vi siano configurazioni firewall in transazione e avviare:

```bash
systemctl enable --now iptm-portable-backup.timer
systemctl start iptm-portable-backup.service
systemctl show iptm-portable-backup.service -p Result -p ExecMainStatus
```

Il file `iptm-portable-*.age` contiene un'esportazione `iptm.config.v2` riconosciuta dall'importatore IPTM; le credenziali e le chiavi sensibili vengono escluse. È una copia di configurazione, non un'immagine del sistema.

### Configurazioni host (NAS, PC o USB)

L'estensione già inclusa nella 7.1.4 crea una copia cifrata di una lista esplicita di file host, incluse alcune configurazioni DNS, WireGuard e regole, più la configurazione portabile. Non include ogni file del sistema, né ogni dato applicativo. Assicurarsi che applicazione e helper siano entrambi alla 7.1.4, con nessuna transazione in corso, poi da root:

```bash
read -r -p 'Destinatario pubblico age: ' recipient
/usr/bin/python3 -E -s -B \
  /usr/local/lib/iptables-manager/web/releases/7.1.4/extensions/host_config_backup.py \
  create "$recipient"
```

Il comando stampa il percorso dell'archivio cifrato in `/var/lib/iptm/host-backups/`. Trasferire **quel file `.age`** su un supporto separato (ad esempio con SCP da un PC amministrativo). I file marcati `missing` o `refused` non sono stati copiati; il contenuto è da rivedere sul PC prima di qualsiasi ripristino. L'archivio non viene ripristinato automaticamente e non sostituisce un'immagine disco.

## 3. MailGuard: copia dei dati fuori dal gateway

Il timer `iptm-mailguard-backup.timer` crea copie locali root-only in `/var/backups/iptm-mailguard/` e conserva le ultime sette. La copia contiene SQLite acquisito tramite API di backup, uno snapshot Redis e configurazioni/chiavi incluse nell'inventario. Il rollback software è distinto dalla copia dei dati.

Se serve una copia più recente, sospendere la coda da **Operazioni**, attendere la fine delle attività e avviare `systemctl start iptm-mailguard-backup.service`. Il job può impiegare tempo e spazio disco; non arrestare Redis o i servizi per forzarlo. Se è fallito, non cancellare la copia precedente.

`tools/export_mailguard_backup.py` è uno strumento amministrativo separato, non un nuovo runtime. Copiarlo da un checkout GitHub fidato sul DietPi in un percorso root-only (`/root/export_mailguard_backup.py`). Non serve alcuna chiave privata sul gateway. Esporta la più recente directory pubblicata, non `.stage-*`; confronta l'inventario e le impronte già presenti sul backup mentre crea il tar cifrato. Non richiede impronte da digitare, e non copia i database attivi. Non installa, non elimina e non modifica servizi.

Esempio da un **PC di recupero Linux** con SSH amministrativo già configurato (sostituire `192.168.1.165` con l'indirizzo del proprio gateway):

```bash
(
  set -euo pipefail
  umask 077
  cd "$HOME/iptm-recovery"
  recipient=$(age-keygen -y identity.txt)
  [[ "$recipient" =~ ^age1[023456789acdefghjklmnpqrstuvwxyz]{58}$ ]]
  part=$(mktemp ./mailguard.XXXXXXXX.part)
  trap 'rm -f -- "$part"' EXIT
  ssh -T root@192.168.1.165 \
    "/usr/bin/python3 -I -B /root/export_mailguard_backup.py --recipient '$recipient'" > "$part"
  age -d -i identity.txt "$part" | tar -tf - >/dev/null
  # Nome univoco creato dalla directory privata; non sovrascrivere una copia precedente.
  final="${part%.part}.tar.age"
  ln -- "$part" "$final"
  echo "Backup cifrato: $final"
)
```

Il PC riceve solo dati cifrati; la chiave privata non lascia il PC. Se SSH, esportazione o decifratura falliscono, il file parziale viene scartato. La chiave viene utilizzata per controllare la decifratura e l'inventario tar senza scrivere il contenuto in chiaro su disco. Copiare poi l'archivio cifrato su un secondo supporto. Per conservare su un NAS/USB usare una directory privata sul supporto già montato e verificato; non scrivere nella directory sottostante quando il supporto è assente. Ripetere periodicamente dopo il job di backup locale.

## 4. Recupero dopo guasto (mai direttamente sul gateway attivo)

- Recuperare la chiave offline e le copie cifrate; installare le stesse versioni da GitHub su una macchina isolata. La procedura di setup è per host puliti, non per aggiornare un'installazione esistente.
- Decifrare l'esportazione portabile IPTM sul PC in una directory privata; importarla tramite il pannello nel sistema isolato. Validare la bozza, rete e rollback prima di confermare. Per l'archivio host, decifrare e ispezionare l'inventario con `host_config_backup.py inspect` prima di recuperare manualmente i soli file appropriati; le configurazioni host possono contenere segreti.
- Decifrare MailGuard in una directory privata isolata e verificare l'inventario, SQLite (`PRAGMA integrity_check` su una copia) e Redis (`redis-check-rdb`). Non importare su servizi in esecuzione. Rispettare proprietà, permessi, credenziali e impostazioni delle unità della versione installata; non sovrascrivere indiscriminatamente `/etc` o `/var/lib`. Controllare le operazioni IMAP incerte prima della riattivazione; non ripetere automaticamente spostamenti precedenti.
- Conservare anche backup del sistema operativo e altri servizi (ad esempio Vaultwarden): non sono coperti integralmente da questi strumenti. Una decifratura riuscita o un archivio valido non dimostrano un ripristino completo del gateway.

## 5. Risorse e produzione

Su host a RAM limitata preferire Genietto nativo, che non richiede un LLM, e lasciare inalterata la soglia di protezione di 768 MiB per l'avvio del modello locale. Misurare il comportamento reale prima di cambiare i limiti. Dopo ogni aggiornamento confermare la versione nel pannello, verificare accesso SSH, IPSet, DNS, protezione mail e timer. I test CI non sostituiscono il collaudo del gateway fisico.
