# MailGuard 4.0.1 → 4.0.3, aggiornamento diretto

Un solo aggiornamento, senza installare la 4.0.2. La copia della 4.0.2 inclusa è usata esclusivamente per verificare e ricostruire il runtime ufficiale 4.0.3 in memoria, non viene installata. Il programma accetta soltanto la 4.0.1 ufficiale integra o la 4.0.3 identica. Conserva credenziali, configurazioni, database e coda. Verifica automatica, backup, arresto coordinato, controllo di salute e rollback alla 4.0.1 in caso di errore.

Mettere in pausa la coda manuale e attendere la conclusione delle operazioni attive; risolvere eventuali esiti MOVE/learn incerti. Estrarre il pacchetto in una directory privata e lanciare da root:

```bash
bash INSTALLA.sh
```

Nessun SHA-256 manuale. Nessuna modifica a IPTM, Suricata, Rspamd o alla gestione fissa delle risorse. Test CI con filesystem e SQLite reali, systemd simulato; nessun test sul DietPi reale. Prerelease come la 4.0.3.
