# Universal PDF Sign — trasferimento a repository autonomo

**Stato:** predisposto. Il nuovo repository non viene dichiarato esistente prima della creazione e della verifica degli asset.

Destinazione: `Graycius/UniversalPDFSign`, stessa visibilità del repository di origine. Si mantiene il nome del ramo `universal-pdf-sign` come ramo predefinito per non interrompere i workflow.

La procedura automatica trasferisce soltanto la cronologia del ramo dedicato, i tag `universal-pdf-sign-*`, gli oggetti Git LFS e le release con relativi asset. Controlla l'identità di tag, commit, dimensioni e SHA-256, copia le note delle release e conserva gli URL storici. Non copia gli altri progetti IPTM. Le date di pubblicazione GitHub delle nuove release non possono coincidere con le originali: le date originali sono riportate nelle note. I log delle Actions e le discussioni originali rimangono su IPTM.

## Esecuzione unica

Prerequisiti: Python 3.10+, Git, Git LFS e GitHub CLI (`gh`) autenticata come Graycius, con permessi di creazione repository e amministrazione. Non incollare token in chat.

Scaricare [migrate_universal_pdf_sign.py](../tools/migrate_universal_pdf_sign.py), quindi eseguire:

```powershell
gh auth login --scopes workflow
py -3 migrate_universal_pdf_sign.py
```

Su Linux usare `python3 migrate_universal_pdf_sign.py`. Non eseguire mentre sono in corso build del ramo originale. Il programma crea il repository se assente, disabilita temporaneamente le Actions, migra e verifica ogni asset, archivia le procedure di recupero obsolete e riabilita le Actions soltanto dopo i controlli. Il README di IPTM viene aggiornato con il collegamento effettivo alla nuova destinazione al termine.

In caso di errore, nessun sorgente o pacchetto del repository di origine viene eliminato. Il comando è progettato per riprendere una migrazione parziale senza force-push e senza sostituire asset già pubblicati; non è stato ancora provato con un repository di destinazione reale. Eventuali problemi di permessi, quote LFS o autenticazione devono essere risolti prima di ripetere l'esecuzione.

## Archivio storico

- [Sorgenti originali](https://github.com/Graycius/IPTM/tree/universal-pdf-sign)
- [Release 1.1.1](https://github.com/Graycius/IPTM/releases/tag/universal-pdf-sign-v1.1.1)
- [Ultimo workflow originale](https://github.com/Graycius/IPTM/actions/runs/49776043792)
