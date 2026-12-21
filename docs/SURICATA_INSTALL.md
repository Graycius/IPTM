# Installazione Suricata

## Opzioni disponibili

Suricata può essere installata in due modi:

1. **Dai repository Debian** (`apt install suricata`) — via pannello IPTM
2. **Dalla build custom `suricata-atom/`** — DEB Atom3 con digest incorporato

## Build custom Atom3

- Artefatto: `suricata-atom/dist/suricata-atom-amd64.deb`
- Dimensione: 5.071.956 byte
- SHA-256: `de46a6f0eab4efccd420ef574bc042e03a0204de3ed160d6c9404e5262eeae41`
- Rollback Atom2: `7d33e139431313786c0f8f832229d0a74986fb5b4856811e72c8c17304f7217e86`

## Installazione da pannello IPTM

1. Aprire la pagina Suricata (`?p=ips`) e la sezione **Installa o cambia sorgente Suricata**.
2. Selezionare i repository Debian oppure la build Atom3. Per la build personalizzata
   caricare il DEB verificato o usare la copia locale predisposta da root.
3. Controllare versione, sorgente precedente, simulazione APT e possibilità di ripristino.
   Per un cambio sorgente pianificare prima una finestra di manutenzione: il servizio
   deve essere fermo e disabilitato. Non procedere su un IPS inline in produzione.
4. Confermare il piano verificato. Il servizio rimane fermo fino alla configurazione
   di interfaccia, HOME_NET e regole. Il rollback può lasciare dipendenze aggiuntive.

## Installazione da console

```
# Dalla radice del repository, verifica offline dei file distribuiti
cd suricata-atom/dist
sha256sum -c SHA256SUMS.txt
dpkg-deb --field suricata-atom-amd64.deb Package Version Architecture
```

Confrontare il digest con una fonte attendibile indipendente. La versione
prevista è `1:8.0.8-1~bpo13+2+atom3` per amd64. Per la procedura assistita
da console consultare `suricata-atom/setup/INSTALLA.sh` e la guida del pacchetto.

## Migrazioni

- Migrazione da sorgente: solo da console
- IPS inline: solo da console
- Rollback Atom2: disponibile come copia precedente

## Sicurezza

- Digest atteso fissato in `extensions/security_stack.py`, costante `ATOM_SHA`
- Repository Debian autenticati e controllo della versione installata
- Nessuna installazione automatica: richiede conferma esplicita
