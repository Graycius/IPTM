# Revisione del codice attivo - 2026-12-22

Perimetro concordato: codice attivo e documentazione corrente. Esclusi gli alberi
storici delle versioni ritirate, `mailguard/sources`, `build_output`, i report di
audit datati e le release pubblicate.

## Metodo

- Inventario dei file tracciati attivi e verifica dei criteri di orfanità
  (grep dei chiamanti, riferimenti dinamici nelle pipeline, test eseguiti dalla CI).
- Lettura integrale dei componenti privilegiati o di confine: updater nativo IPTV,
  helper root, controller delle azioni, installer di setup, worker e installer
  MailGuard, gestori HTTP, planner Genietto.
- Scansioni meccaniche dei sink pericolosi su tutto il codice attivo.
- Esecuzione reale di test e gate disponibili (`check_repository.py`,
  `release_backups_test.py`); su Windows i test POSIX restano demandati alla CI Linux.

## Pulizia applicata

Commit `73af4e3` - rimossi quattro strumenti QA che puntavano ad alberi MailGuard
ritirati (`build_mailguard_4415_qa.py`, `build_mailguard_4416_qa.py`,
`verify_iptm_712_mailguard_4415_pair.py`, `verify_iptm_712_mailguard_4416_pair.py`)
e le righe `mailguard/4.4.16` di `.gitattributes`.

## Scansioni meccaniche (codice attivo)

| Classe | Esito |
|---|---|
| Python: `os.system`, `shell=True`, `eval`, `pickle.loads`, `yaml.load` | nessuna occorrenza |
| PHP: `eval`, `system`, `exec`, `unserialize`, `extract` | nessuna occorrenza |
| JavaScript: `innerHTML`, `document.write`, `eval`, `new Function` | nessuna occorrenza |
| `exec(compile(...))` | solo harness di test controllati |
| `extractall` | solo nei builder QA su ZIP prodotti internamente |

## Aree verificate senza rilievi

- `extensions/native_update.py` (1910 righe): validazione del manifest, percorsi
  ammessi, limiti di dimensione, CRC, coerenza loader/helper/bootstrap, snapshot
  immutabile, pubblicazione atomica con `renameat2(RENAME_EXCHANGE)`, journal di
  recovery, retention con protezione dei riferimenti attivi.
- `runtime/iptm-helper` (5799 righe, letto integralmente): ammissione dei driver
  solo da path root-owned sotto `/usr/local/lib/iptables-manager`, config parsata
  come dati, self-update con lunghezza e digest vincolati; ogni comando valida gli
  argomenti con regex, usa lock, timeout e rollback, e non esegue input come shell.
- `modules/22_actions_controller.php`: autorizzazione admin salvo quattro azioni
  viewer, revisione rivalidata sotto gate, nessun include dinamico non controllato.
- `modules/01_core_utilities.php`: download HTTP(S) con risoluzione DNS validata e
  pin per ogni hop, nessun redirect fidato, esecuzione sotto processo limitata e
  con timeout, scritture atomiche, reti di accesso fail-closed.
- `modules/17_common_ui_ops.php`: escaping sistematico al confine di output.
- `installer/setup/install.py`: nessuna sovrascrittura di installazioni esistenti,
  scritture `O_EXCL|O_NOFOLLOW`, verifica SHA dell'archivio nativo prima
  dell'estrazione, rollback delle sole risorse create.
- MailGuard `full_update.py`, `install_4419.py`, `backup_admin.py`: journal
  root-only, letture con `O_NOFOLLOW` e limiti, backup prima della sostituzione,
  transazione amministrativa con ripristino, registro versioni compattato a 64 KiB.
- `modules/26_health_dns_qos_pages.php` (2085 righe): rendering con escaping sistematico, prova firewall con marker e watchdog, conferma vincolata a token di sessione e scadenza, nessuna scrittura non verificata.
- `genietto/*.py` (`planner`, `core`, `filter_trace`, `feedback`, `advisory_checkpoint`, `assistant`, `domain_plans`, `iptm_ai`, `iptm_runtime_adapters`, `mailguard_ai`, `mailguard_panel`, `runtime_adapters`): funzioni pure con validazione di tipo e limiti; il solo checkpoint fa I/O, con `O_NOFOLLOW`, `dir_fd`, HMAC e replace atomico.
- MailGuard `u19_training.py` e `u21_professional.py`: parsing IMAP difensivo, transazioni SQLite parametrizzate, escaping sistematico, CSV protetto dalle formule, limiti e journal di intenzione.

## Rilievi

1. **`mailguard/4.4.19/full_update.py:210`** - il controllo `need(os.geteuid()==0, ...)`
   è in fondo a `cancel()` invece che all'inizio. I percorsi attuali lo eseguono
   comunque prima di azioni privilegiate, ma la difesa è fragile: va spostato in testa.
2. **CSP (`modules/01_core_utilities.php:36`)** - `style-src 'unsafe-inline'` è
   necessario per gli stili inline esistenti; resta un limite di hardening noto.
3. **HSTS** - nessun header `Strict-Transport-Security` nella risposta IPTM. Ha senso
   solo quando HTTPS è attivo stabilmente; da valutare.
4. **`installer/setup/install.py:2,6`** - il template dichiara "IPTM 7.0.0" e
   `VERSION='7.0.0'`: sono valori segnaposto sostituiti dal builder, ma confondono
   chi legge. Aggiungere un commento esplicito.

## Backup e retention

- Nuovo `tools/release_backups.py`: sede predefinita `backups/<prodotto>/` alla radice
  del repository (ignorata da Git, sovrascrivibile con `--root` o `IPTM_BACKUP_ROOT`).
  Ogni backup crea un archivio con nome generato e applica subito la retention:
  sempre conservati i tre più recenti per prodotto; oltre quelli, eliminati solo gli
  archivi più vecchi di 30 giorni. File estranei, symlink e directory non vengono mai toccati.
- `tests/release_backups_test.py`: 7 test, tutti verdi su Windows.
- `extensions/retention_manager.py`: la policy predefinita degli apparati passa da
  45 giorni / 10 copie a **30 giorni / 3 copie** per categoria di backup. Il campo
  resta modificabile dalla pagina Sistema -> Retention.

## Coda o rinvio

- MailGuard: aggiungere alla prossima release la retention a 30 giorni per le copie
  di aggiornamento (oggi conserva già le ultime tre versioni) e il fix del punto 1.
- Revisione completata per i componenti privilegiati o di confine (helper, updater,
  installer, controller, worker MailGuard, Genietto) e per i moduli UI `04`, `05`,
  `06`, `07`, `09`, `11`, `12`, `13`, `14`, `15`, `16`, `18`, `20`, `21`, `25`,
  `31`, `35`, `37`, `40`, oltre a quelli già citati sopra.
- Moduli UI ancora da leggere (molto grandi): `03_rule_generation.php`,
  `24_network_pages.php`, `28_system_monitoring.php`, `42_policy_review.php`.
