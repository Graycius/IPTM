MailGuard Rspamd 3.0.8 Professional — correzione scansione e componenti ClamAV
Aggiornamento cumulativo diretto dalla 2.8.4, 2.9.0–2.9.3 e 3.0.0–3.0.5 ufficiali.
Native Update: ZIP nel pannello /updates, applicazione sola. Per configurare componenti di sistema usare SSH come root.
  bash MailGuard_Rspamd_3.0.8_UPDATE_SSH.run                  # nessuna installazione APT; ClamAV spento
  bash MailGuard_Rspamd_3.0.8_UPDATE_SSH.run --av-light       # pacchetti mancanti + abilita solo clamscan
  bash MailGuard_Rspamd_3.0.8_UPDATE_SSH.run --av-daemon      # pacchetti mancanti + avvio clamd (molta RAM)
  bash MailGuard_Rspamd_3.0.8_UPDATE_SSH.run --av-off           # disabilita entrambe le modalita senza disinstallare
  bash MailGuard_Rspamd_3.0.8_UPDATE_SSH.run --qr             # installa zbar-tools, se mancante; combinabile
  bash MailGuard_Rspamd_3.0.8_UPDATE_SSH.run --verify-only    # verifica senza modifiche
Clamscan carica le firme per ogni invocazione: una scansione alla volta, nessuna soglia RAM applicativa, timeout 120 s. Se non può essere eseguito il risultato e' errore, non pulito. Nessun fallback in caso di socket esistente ma non accessibile. Le modalita sono esclusive; nessuna attivazione automatica da socket o marker legacy. Nessuna attestazione di firme aggiornate. Le caselle istituzionali mantengono le protezioni precedenti.
La UI Diagnostica mostra i componenti disponibili, il PING e la causa dei tentativi di analisi. Non esegue APT dalla UI. Non resettare i cursori: dopo tre tentativi specifici il messaggio viene registrato per riesame, resta nella cartella originale e la scansione prosegue.
Se l'aggiornamento SSH si interrompe durante le modifiche root, rieseguire lo stesso installer con gli stessi argomenti: la manutenzione resta attiva fino a collaudo completato. Non cancellare i marker manualmente.
Password, caselle, cron, firewall/IPTM e impostazioni precedenti invariati. Per test: python -m unittest discover -p 'test_*.py'; python test_ui.py con Chromium e Playwright. Leggere AUDIT.txt e AUDIT_303.txt.

Quote locali CPU/RAM e affinità: override dedicato con installer SSH. Restano i limiti ereditati, del kernel e di protocollo. Il demone evita il ricaricamento delle firme ad ogni email; attivarlo esplicitamente con --av-daemon. Nessun benchmark sul gateway.

Con ClamAV spento, Rspamd rimane operativo; le politiche che richiedono un esito antivirus pulito non vengono indebolite. Lo ZIP Native non abilita ClamAV. Il demone eventualmente usato da IPTM non viene fermato.

Profilo Adattiva: predefinito per caselle nuove (in simulazione); le caselle esistenti conservano la politica. Ottimizzazione antispam > regole avanzate > Adattiva; confermare il riesame in simulazione. Dopo la verifica dei campioni, usare Riesamina INBOX e sposta lo spam se si desidera applicare il nuovo filtro alla posta già presente. Non disabilitare un requisito antivirus senza scelta esplicita. Il profilo usa segnali corroborati e feedback locale, non chiama nuovi servizi esterni.

Recovery connessioni: automatico per DNS, rete, IMAP, TLS e autenticazione; il pulsante Riprova connessione ora anticipa un tentativo in attesa, non interrompe la scansione in corso. Diagnostica mostra il prossimo tentativo. Nessuna modifica DNS, firewall o credenziali, nessun bypass TLS, nessuna ripetizione automatica di MOVE incerti. Per guasti persistenti del resolver usare la diagnostica di sistema.
