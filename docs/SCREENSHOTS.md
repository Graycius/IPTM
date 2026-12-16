# Schermate reali e riproducibilità

Le immagini in `docs/images/screenshots/` sono catture PNG effettuate con Chromium, non render grafici. La pipeline usa il frontend PHP originale IPTM 7.0.32 (in un runner GitHub effimero, HTTP su loopback, dati temporanei, helper privilegiato sostituito da un simulatore che nega le mutazioni) e il server HTTP reale MailGuard 4.4.6 con SQLite, account e messaggi sintetici della suite browser. Il pannello IPTM non modifica la rete né avvia un'installazione. Le immagini non sono misure di un gateway fisico e non contengono credenziali reali o messaggi personali.

- IPTM: prima configurazione, login, pagina Regole, Analisi intelligente con stato vuoto di prova.
- MailGuard: dashboard, protezione AI, addestramento, quarantena, diagnostica e layout mobile.
- Schemi SVG in `docs/images/`: diagrammi illustrativi, non screenshot.

La pipeline [Repository hygiene and real screenshots](https://github.com/Graycius/IPTM/actions/workflows/project-handbook.yml) verifica l'inventario nativo e rigenera le schermate. Il test browser pubblicato non viene modificato; uno strumento aggiunge la cattura ai punti di verifica nella copia eseguita.

Riproduzione su runner effimero GitHub-hosted: `python3 -B tools/capture_docs.py /tmp/axe/package/axe.min.js`, con Playwright, Chromium, PHP CLI, cryptography e axe-core installati come nel workflow. Non eseguire su gateway reale. Il processo di cattura IPTM rifiuta ambienti non CI e installazioni preesistenti. Per aggiornare le immagini a una nuova versione, aggiornare i riferimenti e ripetere i test; non sovrascrivere le release storiche.
