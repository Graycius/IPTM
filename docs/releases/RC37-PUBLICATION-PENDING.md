# IPTM RC37 — preparazione della pubblicazione

**Pubblicazione incompleta: questo ramo contiene ancora la base RC27.** Non installare il codice del ramo come RC37 finché i sorgenti e i pacchetti non sono stati trasferiti e verificati.

Base remota: `4ee853981c7f936d1404dbd28449cffa7be560b7`.
Versione candidata da importare: `6.99.37` (RC37), cumulativa delle modifiche RC28–RC37. Il commit locale di preparazione contiene 100 file modificati o aggiunti, con README, codice, test, aggiornamento nativo da RC36, setup e sorgenti. Il commit locale non è ancora presente su GitHub.

SHA-256 dei pacchetti preparati localmente:

```text
40d8c7e6a28e1b1fc18c7aced52513cba2511f89b1b2872e86921ca29034487f  IPTM_7.0.0_RC37_UPDATE_DA_RC36.zip
3163bcf5e2cbf7bdf57bd342369bd1461f5788c4e9444b3994fc5f7e5353f09a  IPTM_7.0.0_RC37_SETUP_COMPLETO.zip
2ccd7a879e843095681a87d6242a6904544456e323f317dac08dda8d220588f9  IPTM_7.0.0_RC37_SORGENTI_GITHUB.zip
```

Il controllo di integrità, `install.sh --verify-only`, i 34 test dell’installer e il controllo di applicabilità della patch sono riusciti localmente. Il collaudo DietPi reale resta da eseguire. Il ramo `main` e il laboratorio di sicurezza separato non sono stati modificati.

Per completare: trasferire tutti i file dell'archivio di pubblicazione, verificare gli hash e la CI, quindi rimuovere questa nota di staging prima del merge. Nessun aggiornamento del gateway è stato eseguito.
