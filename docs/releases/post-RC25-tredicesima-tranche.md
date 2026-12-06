# Tredicesima tranche post-RC25

ACL IPv6 di transito LAN, 32 criteri, finestre UTC settimanali e date opzionali. Sorgente unicast globale/ULA compresa nei prefissi LAN, TCP/UDP e porte esplicite. DROP prima dello SPI, controllo di integrità della bozza in Apply/confirm; conferma esplicita per modifica criterio esistente. Non concede accesso, non attesta identità del client né blocca L2 o servizi sul router; applicazione tramite prova ordinaria. Non è revoca delle autorizzazioni temporanee. Test offline; collaudo kernel necessario.
