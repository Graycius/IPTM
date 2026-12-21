# MailGuard 4.4.4 — Genietto Core (candidato)

Aggiornamento dalla 4.4.3 senza migrazione del classificatore o del DB. La seconda opinione usa esclusivamente il broker IPTM 7.0.31; con IPTM precedente resta nativa. Nessuna lettura della chiave llama.cpp, nessuna configurazione IPTM sovrascritta, nessun accesso diretto al runtime. Gli aggiornamenti e rollback usano anche il lock software condiviso. I limiti e i veti della 4.4.3 restano intatti. Pacchetti candidati, non distribuire prima dei test congiunti.

Documentazione delle funzioni precedenti: ../4.4.3/README.md.
