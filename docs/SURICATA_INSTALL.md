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

1. Aprire la pagina Aggiornamenti o Sicurezza
2. Selezionare "Installa Suricata dai repository Debian" oppure "Carica build custom Atom3"
3. Confermare l'operazione con il checkbox di conferma
4. Il setup predispone le unità systemd e verifica il DPKG digest

## Installazione da console

```
# Dal repository Debian
apt install suricata

# Dalla build custom Atom3 (con verifica digest)
dpkg --verify suricata-atom-amd64.deb
dpkg -i suricata-atom-amd64.deb
```

## Migrazioni

- Migrazione da sorgente: solo da console
- IPS inline: solo da console
- Rollback Atom2: disponibile come copia precedente

## Sicurezza

- Digest incorporato nel DEB Atom3
- Verifica DPKG obbligatoria prima dell'installazione
- Nessuna installazione automatica: richiede conferma esplicita
