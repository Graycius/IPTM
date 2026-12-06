# Quarta tranche post-RC25

ACL IPv4: modalità oraria UTC esplicita, data inizio e fine UTC opzionali. L'estremo finale esclusivo viene convertito nel datestop inclusivo di xt_time. Le ACL precedenti mantengono il comportamento locale con offset alla compilazione. La scadenza termina una restrizione, non autorizza il traffico. L'operatore deve rigenerare e applicare la bozza tramite il percorso ordinario; nessuna modifica automatica del firewall. Non è uno scheduler generale né una revoca di permessi ACCEPT.

Inventario dispositivi: osservazioni IP/MAC ambigue, IPv6 normalizzato, esclusi link-local IPv6 privi di scope affidabile. Non dimostra spoofing. Elenco dei dispositivi non classificati, collegamento alle policy esistenti; non abilita la quarantena automatica.

Test predisposti; nessun esito CI attestato, nessun pacchetto aggiornato. Riferimento xt_time: https://man7.org/linux/man-pages/man8/iptables-extensions.8.html.
