# Verifica CodeQL e confini operativi — 16 dicembre 2026

Perimetro: IPTM 7.0.34, MailGuard 4.4.11, Genietto Core 1.1.0; commit di pubblicazione `63581822974b057fa31ad5867c69600155de33bb`. [Scansione completa Python security-extended](https://github.com/Graycius/IPTM/actions/runs/49790728003), conclusa con successo. La scansione è in modalità report locale SARIF, senza upload a Code Scanning e senza esclusione delle query. L'API degli alert aperti ha restituito 0; la scansione estesa ha restituito 37 risultati. Questi due inventari non sono equivalenti.

| Regola | Risultati | Valutazione |
|---|---:|---|
| py/partial-ssrf | 2 | Sorgenti MailGuard storici: URL base HTTPS Thunderbird ISPDB fisso, dominio codificato nel percorso, redirect e proxy disabilitati. Non è stato osservato un controllo dell'host da parte dell'utente in questi due punti; resta da verificare la semantica del servizio remoto. |
| py/overly-permissive-file | 35 | Permessi da valutare nel contesto di proprietà, accesso di servizio e contenuto. Nessuna chiusura o soppressione automatica. |

## Riscontri sui punti attuali
- `extensions/antidpi_live.py`: unità systemd persistente, creazione esclusiva/no-follow, sostituzione atomica; il file 0644 è leggibile, non scrivibile da altri. Verificare sempre che il contenuto dell'unità non includa segreti.
- `extensions/zapret2_manager.py`: cartelle runtime 0755 e hostlist 0644 per lettura dopo il drop dei privilegi; configurazione privata distinta. La leggibilità locale delle liste domini è un rischio residuo di riservatezza da valutare sul gateway; non ridurre alla cieca i permessi rompendo il servizio.
- `installer/setup/install.py`: modalità esplicite, controlli delle directory, creazione esclusiva e no-follow, chown/fchmod. Due segnalazioni sul generico helper di creazione; non costituiscono da sole evidenza di un segreto pubblico.
- `mailguard/setup/setup_clean.py` (ex `setup-4.4.11`, ora versionato 4.4.17): tre segnalazioni su policy-rc.d e helper generici di creazione. Le credenziali e i dati amministrativi usano 0640 con gruppo del servizio, il file con password iniziale 0600, lo stato 0700. Il file policy-rc.d deve essere eseguibile; non contiene segreti.
- `discovery/src/install.py`: helper per file con modalità esplicita e creazione esclusiva/no-follow.
- Altri risultati: sorgenti/installer storici, script di build e test di permessi, compresi casi negativi intenzionali. Conservare artefatti/versioni storici; non reinterpretare i risultati come vulnerabilità confermate o archivi corretti senza ricostruzione e collaudo.

## Controlli di regressione
`security/test_supervised_boundary.py` verifica la lista consentita di operazioni Advisor nel frontend e nell'helper, l'assenza degli import I/O nel core puro, le modalità reali su file temporanei, rifiuto di sovrascrittura/symlink e i permessi dichiarati ai punti di scrittura delle credenziali nel setup MailGuard. È incluso nell'integrità del repository ad ogni push main e PR. Il test statico delle interfacce è una guardia di regressione, non una prova formale di isolamento o assenza di ogni possibile effetto collaterale.

Non modificare la policy firewall senza verifica/conferma amministrativa: [contratto di supervisione](../genietto-supervisione.md). I pacchetti già pubblicati non sono stati alterati. La revisione di tutti i 37 punti sorgente è documentata in [inventario analitico](codeql-7034-4411-full-review.md). Restano la verifica operativa dei rischi locali, test fisico su N450, prove di rete/IMAP reali e pentest indipendente.
