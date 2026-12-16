# Schermate reali e riproducibilità

Le immagini in `docs/images/screenshots/` sono catture PNG effettuate con Chromium, non render grafici. La pipeline usa il frontend PHP originale IPTM 7.0.34 (in un runner GitHub effimero, HTTP su loopback, dati temporanei, helper privilegiato sostituito da un simulatore che nega le mutazioni) e il server HTTP reale MailGuard 4.4.11 con SQLite, account e messaggi sintetici della suite browser. Il pannello IPTM non modifica la rete né avvia un'installazione. Le immagini non sono misure di un gateway fisico e non contengono credenziali reali o messaggi personali.

- IPTM: prima configurazione, login, pagina Regole, Analisi intelligente con evidenze e memoria sintetiche di prova.
- MailGuard: dashboard, protezione AI, addestramento, quarantena, selezione operazioni, archivio esiti, diagnostica e layout mobile.
- Schemi SVG in `docs/images/`: diagrammi illustrativi, non screenshot.

La pipeline [Repository hygiene and real screenshots](https://github.com/Graycius/IPTM/actions/workflows/project-handbook-7034-4411.yml) verifica l'inventario nativo e rigenera le schermate. Il test browser pubblicato non viene modificato; uno strumento aggiunge la cattura ai punti di verifica nella copia eseguita.

Riproduzione su runner effimero GitHub-hosted: `python3 -B tools/capture_docs_7034_4411.py /tmp/axe/package/axe.min.js`, con Playwright, Chromium, PHP CLI, cryptography e axe-core installati come nel workflow. Non eseguire su gateway reale. Il processo di cattura IPTM rifiuta ambienti non CI e installazioni preesistenti. Per aggiornare le immagini a una nuova versione, aggiornare i riferimenti e ripetere i test; non sovrascrivere le release storiche.

## Galleria completa

| IPTM | MailGuard |
|---|---|
| [Prima configurazione](images/screenshots/iptm-setup.png) | [Login](images/screenshots/mailguard-login-desktop.png) |
| [Login](images/screenshots/iptm-login.png) | [Panoramica](images/screenshots/mailguard-dashboard-desktop.png) |
| [Regole firewall](images/screenshots/iptm-rules.png) | [Protezione AI](images/screenshots/mailguard-advisor-desktop.png) |
| [Analisi intelligente](images/screenshots/iptm-advisor.png) | [Consenso autonomo](images/screenshots/mailguard-advisor-autonomous-desktop.png) |
|  | [Selezione caselle](images/screenshots/mailguard-dashboard-selected.png) |
|  | [Addestramento](images/screenshots/mailguard-spam-desktop.png) |
|  | [Quarantena](images/screenshots/mailguard-quarantine-desktop.png) |
|  | [Diagnostica](images/screenshots/mailguard-diagnostics-desktop.png) |
|  | [Selezione cartelle](images/screenshots/mailguard-folders-desktop.png) |
|  | [Spam su mobile](images/screenshots/mailguard-spam-mobile.png) |
|  | [Aggiornamenti su mobile](images/screenshots/mailguard-updates-mobile.png) |

|  | [Selezione esiti](images/screenshots/mailguard-operations-selected-desktop.png) |
|  | [Archivio esiti](images/screenshots/mailguard-operations-archive-desktop.png) |

[Collaudo e cattura della versione corrente](https://github.com/Graycius/IPTM/actions/runs/49789866453).


[Report axe-core IPTM](images/screenshots/IPTM_ACCESSIBILITY_7034.json) (4 pagine × 2 dimensioni) · [Report MailGuard](../mailguard/4.4.11/ACCESSIBILITY_4411.json) (13 stati). Nessuna violazione automatizzata nei campioni finali; non equivale a conformità WCAG integrale.
