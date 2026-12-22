<?php
function pg_v6convert(): void {
    $result=$_SESSION['v6_convert']??null;
    iptm_view_start('Prepara una conversione','Indica le corrispondenze IPv4/IPv6. NAT IPv4, ICMPv4, moduli e target incompatibili non vengono convertiti automaticamente. Nessuna modifica live.');
    $admin=($_SESSION['role']??'viewer')==='admin';
    if($admin)iptm_view_form('v6convert','ipv4_convert_preview');else echo '<fieldset disabled><legend>Anteprima disponibile agli amministratori</legend>';
    echo '<label for="iptm-v4-source">Regole IPv4</label><textarea id="iptm-v4-source" name="source_v4" rows="10" maxlength="131072" placeholder="*filter&#10;:INPUT ACCEPT [0:0]&#10;-A INPUT -p tcp --dport 22 -j ACCEPT&#10;COMMIT"></textarea><label for="iptm-v6-map">Mappatura indirizzi (una rete per riga)</label><textarea id="iptm-v6-map" name="address_map" rows="4" maxlength="8192" placeholder="192.168.1.0/24 = fd00:1::/64"></textarea>';
    if($admin)iptm_view_submit('Genera anteprima');else echo '</fieldset>';iptm_view_end();
    if(!is_array($result))return;
    $skipped=array_filter((array)($result['skipped']??[]),'is_string');
    iptm_view_start('Esito della conversione');
    echo '<p>'.(int)($result['converted']??0).' regole convertite · '.count($skipped).' scartate.</p>';
    if($skipped) echo '<p class="msg warn">Conversione parziale: non applicare senza revisione.</p><details open><summary>Regole scartate</summary><pre>'.iptm_view_text(implode("\n",$skipped),'').'</pre></details>';
    echo '<label for="iptm-v6-result">Anteprima ip6tables-restore</label><textarea id="iptm-v6-result" rows="12" readonly>'.iptm_view_text($result['text']??'','').'</textarea><p>Controlla la sintassi e le regole scartate prima di usare l’editor IPv6.</p>'.iptm_view_link('v6','Apri IPv6');iptm_view_end();
}

function pg_unbound_hardening(): void {
    iptm_view_start('Profili Unbound','Protegge la privacy del resolver senza cambiare porte, upstream o Pi-hole. Il backend verifica la sintassi, salva un backup e tenta il rollback in caso di errore.');
    iptm_view_table(['Profilo','Comportamento'],[['Bilanciato','Minimizzazione QNAME e DNSSEC con compatibilità elevata'],['Restrittivo','Minimizzazione rigorosa; possibili domini incompatibili'],['Compatibile','Evita impostazioni restrittive']],'Confronto dei profili');
    if(($_SESSION['role']??'viewer')==='admin'){
        iptm_view_form('unbound','dns_unbound_harden');
        echo '<label for="iptm-unbound-profile">Profilo da applicare</label><select id="iptm-unbound-profile" name="unbound_profile"><option value="balanced">Bilanciato</option><option value="strict">Restrittivo</option><option value="compatible">Compatibile</option></select>';
        iptm_view_submit('Verifica e applica hardening');
    } else echo '<p class="mut">Modifiche riservate agli amministratori.</p>';
    iptm_view_end();iptm_view_start('Parametri gestiti','Identità/versione nascoste, harden-glue, harden-dnssec-stripped, QNAME minimization, riduzione risposte e disattivazione log query/risposte. DNSSEC richiede un trust anchor valido.');
    echo iptm_view_link('dnsaudit','Verifica DNS e privacy');iptm_view_end();
}

function pg_device_insights(): void {
    $j=iptm_view_probe('device-insights');
    iptm_view_start('Connessioni per dispositivo','Statistiche dei flussi visti dal router, non byte, richieste DNS o applicazioni. Il traffico L2 può non essere osservabile.');
    if(empty($j['ok'])) {iptm_view_error('Conntrack o inventario IP non disponibile.');iptm_view_end();return;}
    echo '<p>Fonte: '.iptm_view_text($j['source']??null).' · '.(int)($j['neighbours']??0).' dispositivi · '.(int)($j['connections']??0).' flussi.</p>';
    if(!empty($j['partial'])) echo '<p class="msg warn">Campione di connessioni IPv4: massimo 1 MB, 3.500 righe e 40 dispositivi. Le porte non identificano il protocollo applicativo.</p>';
    $devices=iptm_view_rows($j['devices']??[]);
    echo '<div class="iptm-table-scroll" role="region" aria-label="Connessioni tracciate" tabindex="0"><table><caption>Connessioni tracciate</caption><thead><tr><th scope="col">Client IPv4</th><th scope="col">MAC</th><th scope="col">Flussi</th><th scope="col">TCP/UDP/Altro</th><th scope="col">Porta 53/853 TCP/443</th></tr></thead><tbody>';
    foreach(array_slice($devices,0,40) as $d)echo '<tr><td>'.iptm_ip_html((string)($d['ip']??'')).'</td><td>'.iptm_view_text($d['mac']??null).'</td><td>'.(int)($d['connections']??0).'</td><td>'.(int)($d['tcp']??0).'/'.(int)($d['udp']??0).'/'.(int)($d['other_protocol']??0).'</td><td>'.(int)($d['dns']??0).'/'.(int)($d['dot']??0).'/'.(int)($d['https']??0).'</td></tr>';
    if(!$devices)echo '<tr><td colspan="5">Nessun dispositivo restituito.</td></tr>';echo '</tbody></table></div>';
    if(count($devices)>40)echo '<p class="mut">Mostrati 40 dispositivi su '.count($devices).'.</p>';
    echo iptm_view_link('zones','Gestisci le zone');iptm_view_end();
}

function pg_dns_guard(): void {
    $admin = ($_SESSION['role']??'viewer')==='admin';
    [$rc,$out,$err]=priv('dns-guard',null,['status']);
    $state=$rc===0?json_decode($out,true):null;
    $guardVerified=is_array($state)&&!empty($state['ok'])&&is_array($state['result']??null);
    $state=$guardVerified?$state['result']:[];
    $recommended=(array)($state['recommended_presets']??[]);
    if(!empty($state['obsolete_doh_option'])) {
        echo '<div class="card"><h3>DNSCrypt: parametro non compatibile con la versione installata</h3>';
        echo '<p>È presente <code>doh_check_cert_hashes_on_connect</code>, assente in DNSCrypt 2.1.8. La riparazione rimuove soltanto questa direttiva, crea un backup e avvia un rollback temporizzato.</p>';
        if($admin) echo '<form method="post">'.fh('p=dnsguard').'<input type="hidden" name="action" value="dnscrypt_compat_repair"><button class="g">Ripara compatibilità DNSCrypt</button></form>';
        echo '</div>';
    }

    $initial=(array)($_SESSION['dns_guard_fields']??[]);
    $primary=(string)($initial['primary_stamp']??$recommended['primary_stamp']??'');
    $secondary=(string)($initial['secondary_stamp']??$recommended['secondary_stamp']??'');
    $bootstrap=implode("\n",(array)($initial['bootstrap']??[]));
    $timeout=(int)($initial['timeout']??5);
    $ready=$_SESSION['dns_guard_ready']??null;
    $canApply=$admin && is_array($ready) && (int)($ready['until']??0)>=time();
    echo '<div class=hero><h2>DNS e TLS · resilienza e privacy</h2><p>Controlla i servizi e configura DNSCrypt, TLS/SNI e Anti-DPI. Per scegliere il percorso dei resolver usa la pagina DNS.</p></div>';
    if(!$guardVerified)echo '<p class="msg warn">Diagnostica avanzata non disponibile: '.h(substr(trim($err?:$out),0,350)).'. Nessun servizio viene considerato assente.</p>';
    echo '<p><a class="btn s" href="?p=dns#dns-architecture">Configura percorso DNS</a></p>';
    [$z2rc,$z2out]=priv('zapret2',null,['status']);
    $z2=$z2rc===0?json_decode($z2out,true):null;
    if(!is_array($z2) || empty($z2['ok']))$z2=[];
    $z2state=empty($z2['ok'])?'stato non verificabile (helper/permessi)':(!empty($z2['installed'])?'installato (IPTM)':(!empty($z2['external_detected'])?'rilevato esternamente (non gestito)':'non rilevato'));
    echo '<details class="card iptm-dns-fold" id="dns-components"><summary><b>Dettagli componenti rilevati</b> · DNSCrypt, Suricata e Zapret</summary><div class="iptm-dns-fold-content"><p>DNSCrypt-proxy: <b>'.(!$guardVerified?'non verificato':(!empty($state['dnscrypt_installed'])?'installato':'non rilevato')).'</b> · Suricata: <b>'.(!$guardVerified?'non verificato':(!empty($state['suricata_installed'])?'installato':'non rilevato')).'</b> · Zapret2/nfqws2: <b>'.h($z2state).'</b> · Zapret classico/nfqws: <b>'.(!$guardVerified?'non verificato':(!empty($state['anti_dpi_installed'])?'rilevato':'non rilevato')).'</b></p>';
    echo '<p class=mut>Stato IPTM: <b>'.(!empty($state['configured_by_iptm'])?'profilo DNSCrypt gestito presente':'profilo non ancora attivato').'</b>. Pi-hole, Unbound e le loro porte non vengono modificati. Per l’attivazione serve DNSCrypt-proxy installato e già attivo.</p>';
    echo '<p class=mut>Proposta: '.h($recommended['primary_name']??'Quad9').' + '.h($recommended['secondary_name']??'RESTENA').'. Fonte: <a href="https://github.com/DNSCrypt/dnscrypt-resolvers" target="_blank" rel="noopener noreferrer">catalogo ufficiale DNSCrypt</a>. I pin possono cambiare; la raggiungibilità sarà verificata durante l’applicazione. Le dichiarazioni di privacy dei fornitori non costituiscono certificazione no-log.</p></div></details>';
    // Root-owned independent systemd rollback, not a PHP-session countdown.
    $tx=(array)($state['transaction']??[]);
    if (($tx['state']??'')==='pending') {
        echo '<div class="card"><h3>DNSCrypt in prova · rollback automatico</h3>';
        echo '<p>Rimangono <b>'.max(0,(int)($tx['seconds_remaining']??0)).' secondi</b> prima del ripristino automatico. Verifica DNS e Pi-hole da un client LAN e conserva l’accesso console.</p>';
        if ($admin) {
            echo '<form method=post>'.fh('p=dnsguard').'<input type=hidden name=action value=dns_guard_confirm><button class=g>Conferma definitivamente DNS</button></form>';
            echo '<form method=post>'.fh('p=dnsguard').'<input type=hidden name=action value=dns_guard_revert><button class=d>Ripristina subito DNS precedente</button></form>';
        }
        echo '</div>';
    }
    [$evrc,$evout,$everr]=priv('dns-guard',null,['events']);
    $sniState=$evrc===0?json_decode($evout,true):null;$sniState=is_array($sniState)?($sniState['result']??[]):[];
    echo '<details class="card iptm-dns-fold" id="dns-tls-events"><summary><b>Eventi TLS/SNI osservati</b> · diagnostica facoltativa</summary><div class="iptm-dns-fold-content">';
    if (empty($sniState['available'])) echo '<p class=mut>Non sono disponibili eventi TLS nel file EVE. Verifica che Suricata registri gli handshake TLS.</p>';
    elseif (empty($sniState['events'])) echo '<p class=mut>Nessun SNI TLS in chiaro trovato nel campione disponibile.</p>';
    else {echo '<div class=iptm-table-scroll><table><thead><tr><th>Quando</th><th>Client</th><th>Server</th><th>SNI osservato</th></tr></thead><tbody>';
       foreach ((array)$sniState['events'] as $event)echo '<tr><td>'.h($event['timestamp']??'').'</td><td>'.h($event['source']??'').'</td><td>'.h($event['destination']??'').'</td><td>'.h($event['sni_visible']??'').'</td></tr>';
       echo '</tbody></table></div>';
    }
    if (!empty($sniState['summary'])) {
        echo '<h3>Riepilogo per client</h3><div class=iptm-table-scroll><table><thead><tr><th>Client</th><th>Handshake</th><th>SNI più visti</th></tr></thead><tbody>';
        foreach ((array)$sniState['summary'] as $row) {
            $names=[];
            foreach ((array)($row['snis']??[]) as $item) $names[]=($item['sni']??'').' ('.(int)($item['count']??0).')';
            echo '<tr><td>'.h($row['source']??'').'</td><td>'.(int)($row['count']??0).'</td><td>'.h(implode(', ',$names)).'</td></tr>';
        }
        echo '</tbody></table></div>';
    }
    if (!empty($sniState['alerts'])) {
        echo '<h3>Regole IPTM scattate</h3><div class=iptm-table-scroll><table><thead><tr><th>Quando</th><th>Client</th><th>Regola</th><th>Obiettivo</th></tr></thead><tbody>';
        foreach ((array)$sniState['alerts'] as $row) echo '<tr><td>'.h($row['timestamp']??'').'</td><td>'.h($row['source']??'').'</td><td>'.h($row['signature']??'').'</td><td>'.h($row['target']??'').'</td></tr>';
        echo '</tbody></table></div>';
    }
    echo '<p class=mut>Questa tabella legge soltanto i metadati TLS già registrati. Con ECH l’SNI visibile può essere un nome pubblico, non il dominio effettivo.</p></div></details>';
    echo '<details class="card iptm-dns-fold" id="dns-sni-live"><summary><b>TLS/SNI reale · Suricata IDS</b> · attiva regole di osservazione</summary><div class="iptm-dns-fold-content">';
    echo '<p>Genera regole <code>tls</code> reali in <code>local.rules</code>, verifica con <code>suricata -T</code> e ricarica Suricata. Non installa CA e non intercetta il contenuto TLS. In modalità <code>alert</code> osserva soltanto; in modalità <code>drop</code> blocca le connessioni solo se Suricata è in IPS inline. Con ECH il nome effettivo può non essere visibile.</p>';
    if($admin) {
        echo '<form method="post">'.fh('p=dnsguard').'<input type="hidden" name="action" value="dns_sni_activate">';
        echo '<label class="fl">Domini TLS/SNI da osservare (uno per riga, max 40)<textarea name="sni_live_domains" rows="3" maxlength="8192" required>'.h(implode("\n",(array)($initial['sni_domains']??[]))).'</textarea></label>';
        echo '<label class="fl">Politica<select name="sni_live_mode"><option value="alert">Segnala (nessun blocco)</option><option value="drop">Blocca (DROP, solo con IPS inline)</option></select></label>';
        echo '<label class="fl">Eccezioni da non bloccare (uno per riga, max 20)<textarea name="sni_live_except" rows="2" maxlength="4096"></textarea></label>';
        echo '<label><input type="checkbox" name="sni_live_doh" value="1"> Aggiungi i resolver cifrati noti (DoH) alla lista</label>';
        echo '<label class="fl">Fingerprint JA3 da segnalare (uno per riga, 32 caratteri esadecimali, max 20)<textarea name="sni_live_ja3" rows="2" maxlength="4096"></textarea></label>';
        echo '<label class="fl">Fingerprint JA4 da segnalare (uno per riga, formato t13d1516h2_..., max 20)<textarea name="sni_live_ja4" rows="2" maxlength="4096"></textarea></label>';
        echo '<label><input type="checkbox" name="confirm_sni_drop" value="1"> Confermo che in modalità DROP le connessioni TLS verso i domini elencati verranno scartate quando l\'IPS è inline.</label>';
        echo '<button class="g">Attiva regole SNI reali</button></form>';
        echo '<form method="post">'.fh('p=dnsguard').'<input type="hidden" name="action" value="dns_sni_disable"><button class="s">Rimuovi regole SNI IPTM</button></form>';
    }
    echo '<p class="mut">Gli alert diventano visibili dopo traffico TLS effettivamente osservato dalla tua interfaccia Suricata. Una regola valida non dimostra che il traffico attraversi questo host.</p></div></details>';
    echo '<details class="card iptm-dns-fold" id="dns-resolver-advanced"><summary><b>Resolver cifrati e failover</b> · configurazione avanzata DNSCrypt</summary><div class="iptm-dns-fold-content"><form method=post>'.fh('p=dnsguard');
    echo '<p class=mut>Il profilo viene controllato automaticamente durante Applica. IP e impronte dei certificati provengono dal catalogo DNSCrypt.</p>';
    echo '<label class=fl>Primario · Quad9 Secure (DNSSEC e protezione malware)<textarea name=primary_stamp rows=2 maxlength=2048 placeholder="sdns://...">'.h($primary).'</textarea></label>';
    echo '<label class=fl>Secondario · RESTENA (DoH, senza filtraggio)<textarea name=secondary_stamp rows=2 maxlength=2048 placeholder="sdns://...">'.h($secondary).'</textarea></label>';
    echo '<label class=fl>Bootstrap facoltativo (gli stamp includono già IP, nessun DNS non cifrato obbligatorio)<textarea name=bootstrap rows=2 maxlength=256 placeholder="Uno per riga, se necessario">'.h($bootstrap).'</textarea></label>';
    echo '<label class=fl>Timeout resolver (2–15 secondi)<input type=number name=timeout min=2 max=15 value="'.max(2,min(15,$timeout)).'"></label>';
    echo '<div class=iptm-form-actions><button type=submit name=action value=dns_guard_preview class=s>Controllo facoltativo</button></div>';
    echo '<p class=mut>Applica esegue direttamente i controlli di sintassi e raggiungibilità DNS, con backup e rollback automatico.</p>';
    echo '<div class=iptm-form-actions><button class=g type=submit name=action value=dns_guard_apply>Applica DNSCrypt con verifica e rollback</button></div>';
    echo '<details class="iptm-dns-inline"><summary>Ispezione TLS/SNI · anteprima opzionale</summary><label class=fl>Domini da rilevare, uno per riga<textarea name=sni_domains rows=3 maxlength=4096 placeholder="example.org">'.h(implode("\n",(array)($initial['sni_domains']??[]))).'</textarea></label>';
    echo '<label class=fl>Politica<select name=sni_mode><option value=alert'.(($initial['sni_mode']??'alert')==='alert'?' selected':'').'>Segnala (nessun blocco)</option><option value=drop'.(($initial['sni_mode']??'alert')==='drop'?' selected':'').'>Proponi DROP (solo se IPS inline attivo)</option></select></label>';
    echo '<p class=mut>La lettura riguarda solo l’SNI presente in chiaro nel ClientHello TLS. ECH può nascondere il dominio reale; TLS/QUIC non riconosciuto non viene inventato.</p></details>';
    echo '<p class="mut">Anti-DPI si configura in un unico posto: <a href="#dns-zapret-manager">gestisci Anti-DPI</a>. Questa sezione DNSCrypt non ripete le hostlist.</p>';
    echo '</form></div></details>';
    echo '<details class="card iptm-dns-fold" id="dns-zapret-manager" open><summary><b>Anti-DPI selettivo</b> · abilita o disabilita</summary>';
    pg_zapret_manager();
    echo '</details>';
    $last=$_SESSION['dns_guard_preview']??null;
    if(is_array($last)) {
       echo '<details class="card iptm-dns-fold"><summary><b>Ultima anteprima avanzata</b> · nessuna modifica applicata</summary><pre class=iptm-guard-preview>'.h(json_encode($last,JSON_PRETTY_PRINT|JSON_UNESCAPED_UNICODE|JSON_UNESCAPED_SLASHES)).'</pre></details>';
    }
}

/** Optional nfqws: install a verified upstream tarball and save an inert config. */
function pg_zapret_manager(): void {
    $admin=($_SESSION['role']??'viewer')==='admin';
    $engine=(string)($_GET['zapret_engine']??'zapret2');
    if (!in_array($engine,['zapret2','classic'],true))$engine='zapret2';
    $cmd=$engine==='zapret2'?'zapret2':'zapret';
    [$rc,$out,$err]=priv($cmd,null,['status']);
    $state=$rc===0?json_decode($out,true):null;
    if(!is_array($state))$state=[];
    $statusVerified=$rc===0 && !empty($state['ok']);
    $cfg=is_array($state['configuration']??null)?$state['configuration']:[];
    echo '<div class="card"><h3>Anti-DPI · Zapret2 e versione classica</h3>';
    echo '<p class="mut">I due motori mantengono binari e configurazioni separati. Predefinito: Zapret2/nfqws2. Abilita usa il profilo salvato, verifica i prerequisiti e attiva anche al riavvio.</p>';
    echo '<p><a class="btn s" href="?p=dnsguard&amp;zapret_engine=zapret2">'.($engine==='zapret2'?'● ':'').'Zapret2 · nfqws2</a> ';
    echo '<a class="btn s" href="?p=dnsguard&amp;zapret_engine=classic">'.($engine==='classic'?'● ':'').'Classico · nfqws</a></p>';
    $managed=!empty($state['installed']);
    $external=!$managed && !empty($state['external_detected']);
    $installLabel=!$statusVerified?'stato non verificabile (helper/permessi)':($managed?'installato e gestito da IPTM':($external?'rilevato esternamente (non ancora gestito da IPTM)':'non rilevato'));
    echo '<p><b>'.h($engine).'</b>: <b>'.h($installLabel).'</b> '.h((string)($state['installed_version']??''));
    echo ' · Profilo '.(!empty($state['configured'])?'salvato':'assente').'</p>';
    if($external)echo '<p class="mut">Il motore esterno non è usato automaticamente: installalo dal gestore IPTM o importa un binario verificato prima dell’attivazione.</p>';
    if($statusVerified && !$managed)echo '<p class="mut">Il controllo operativo richiede il binario gestito: '.h((string)($state['managed_binary']??'')).'.</p>';
    if(!$admin){echo '</div>';return;}
    $h='<input type="hidden" name="zapret_engine" value="'.h($engine).'">';
    [$liveRc,$liveOut]=run([BIN_SUDO,'-n',HELPER,'anti-dpi-live','status'],null,20.0,4096);
    $live=$liveRc===0?json_decode($liveOut,true):null;
    if(!is_array($live)||empty($live['ok']))$live=['state'=>'unavailable'];
    $mode=$live['state']??'unavailable';
    $persist=!empty($live['persistent']);
    $active=in_array($mode,['pending','confirmed','degraded'],true);
    $enabled=$mode==='confirmed' && $persist;
    $same=($live['engine']??$engine)===$engine && (!$persist||($live['persistent_engine']??$engine)===$engine);
    $canEnable=$statusVerified && $managed && !empty($state['configured']) && $same && ($mode==='inactive'||($mode==='confirmed'&&!$persist));
    $op=($active||$persist)&&!$canEnable?'stop':'enable';
    $label=$op==='stop'?'Disabilita Anti-DPI':'Abilita Anti-DPI';
    echo '<div class="card"><p><b>Stato:</b> '.h($enabled?'Attivo · avvio automatico':($mode==='unavailable'?'Non verificabile':($mode==='degraded'?'Attivazione incompleta':($active?'Attivo senza conferma di persistenza':($persist?'Avvio automatico configurato · non attivo':'Disabilitato'))))).'</p>';
    if($active)echo '<p>Motore in uso: '.h((string)($live['engine']??'')).'</p>';
    if($mode==='unavailable')echo '<p class="mut">Stato non verificabile: riprova dopo il controllo del servizio.</p>';
    elseif($canEnable||$op==='stop')echo '<form method="post">'.fh('p=dnsguard').$h.'<input type="hidden" name="action" value="antidpi_live"><input type="hidden" name="antidpi_op" value="'.$op.'"><button class="'.($op==='stop'?'d':'g').'">'.h($label).'</button></form>';
    else echo '<button disabled>Abilita Anti-DPI</button><p class="mut">Serve un motore installato e un profilo salvato.</p>';
    echo '<p class="mut">Abilita esegue i controlli locali e salva l’avvio automatico. Se un controllo fallisce, annulla la nuova attivazione. La navigazione dei client non è verificabile dal gateway. Disabilita arresta il servizio e annulla l’avvio automatico.</p></div>';
    echo '<details'.(!$managed||empty($state['configured'])?' open':'').'><summary>Motore e profilo · impostazioni tecniche</summary><h4>Installazione motore</h4>';
    echo '<form method="post">'.fh('p=dnsguard').$h.'<input type="hidden" name="action" value="zapret_manage"><input type="hidden" name="zapret_op" value="latest"><button class="s">Cerca ultima release '.h($engine).'</button></form>';
    $candidate=$_SESSION['iptm_zapret_latest_'.$engine]??null;
    if(is_array($candidate) && (int)($candidate['at']??0)>=time()-600) {
        echo '<p>Versione disponibile: <b>'.h((string)$candidate['tag']).'</b> · <code>'.h((string)$candidate['url']).'</code></p>';
        echo '<p class="mut">'.(empty($candidate['sha256'])?'Digest GitHub non fornito: calcolato dopo HTTPS; non garantisce autenticità del publisher.':'Digest pubblicato dalla release GitHub.').'</p>';
        echo '<form method="post">'.fh('p=dnsguard').$h.'<input type="hidden" name="action" value="zapret_manage"><input type="hidden" name="zapret_op" value="install-latest">';
        echo '<input type="hidden" name="zapret_tag" value="'.h((string)$candidate['tag']).'">';
        echo '<button>Installa '.h($engine).' '.h((string)$candidate['tag']).'</button></form>';
    }
    if($engine==='classic') {
        echo '<details><summary>Installazione classica manuale, URL + SHA-256</summary><form method="post">'.fh('p=dnsguard').$h.'<input type="hidden" name="action" value="zapret_manage"><input type="hidden" name="zapret_op" value="install">';
        echo '<label class="fl">URL HTTPS ufficiale<input name="zapret_url" required maxlength="240"></label><label class="fl">SHA-256 indipendente (facoltativo)<input name="zapret_sha256" pattern="[a-f0-9]{64}"></label><button>Installa binario classico</button></form></details>';
    }
    echo '<h4>Profilo Anti-DPI</h4>';
    echo '<form method="post">'.fh('p=dnsguard').$h.'<input type="hidden" name="action" value="zapret_manage"><input type="hidden" name="zapret_op" value="configure">';
    echo '<label class="fl">Interfaccia WAN<input name="zapret_wan" pattern="[A-Za-z0-9_.:-]{1,15}" required value="'.h((string)($cfg['wan_if']??'')).'"></label>';
    echo '<label class="fl">Reti client IPv4 private (una per riga)<textarea name="zapret_clients" rows="3" maxlength="2048" required>'.h(implode("\n",(array)($cfg['clients']??[]))).'</textarea></label>';
    echo '<label class="fl">Domini (uno per riga)<textarea name="zapret_domains" rows="9" required data-antidpi-profile-domains>'.h(implode("\n",(array)($cfg['domains']??[]))).'</textarea></label>';
    echo '<label class="fl">Numero NFQUEUE<input type="number" name="zapret_queue" min="100" max="999" value="'.(int)($cfg['queue']??200).'"></label>';
    echo '<label class="fl">Profilo descrittivo (nessuna conversione automatica dei parametri nfqws1)<select name="zapret_strategy"><option value="multisplit"'.(($cfg['strategy']??'')==='multisplit'?' selected':'').'>multisplit</option><option value="fake"'.(($cfg['strategy']??'')==='fake'?' selected':'').'>fake</option></select></label>';
    echo '<button data-antidpi-profile-save>Salva profilo '.h($engine).'</button></form>';
    pg_antidpi_internet_sources($engine,!empty($state['configured']));
    echo '</details></div>';
}

/** One import workflow: curated services, TXT/hosts and online collections. */
function pg_antidpi_internet_sources(string $engine, bool $configured=false): void {
    [$rc,$out,$err]=priv('anti-dpi-sources',null,['status',$engine]);
    $state=$rc===0?json_decode($out,true):null;
    if(!is_array($state)||empty($state['ok']))$state=['state'=>'unavailable','catalog'=>[]];
    $catalog=is_array($state['catalog']??null)?$state['catalog']:[];
    $ready=($state['state']??'')!=='unavailable';
    echo '<details class="iptm-dns-inline iptm-import-unico" id="antidpi-import-unico" open><summary><b>Importazione domini · unica</b> · servizi noti, TXT e liste online</summary>';
    echo '<p class="mut">Importa domini nel profilo e salva le impostazioni. La pagina non viene ricaricata durante i download. Nessuna regola NFQUEUE viene applicata.</p>';
    if(!$configured)echo '<p class="mut">Non hai ancora un profilo salvato: puoi importare ugualmente. Completa WAN e reti client nel modulo sopra, quindi conferma l’anteprima; il profilo sarà creato insieme alla lista.</p>';
    if(($state['state']??'')==='unavailable')echo '<p class="msg warn">Helper per le liste non raggiungibile: verifica il log e i permessi prima di avviare l’importazione.</p>';
    echo '<form method="post" id="iptm-antidpi-unified-import" data-antidpi-unified>'.fh('p=dnsguard');
    echo '<input type="hidden" name="action" value="antidpi_sources"><input type="hidden" name="source_op" value="start"><input type="hidden" name="zapret_engine" value="'.h($engine).'"><input type="hidden" name="source_draft" value="">';
    echo '<h4>1. Seleziona servizi e raccolte</h4><details open><summary>Servizi noti · selezione multipla</summary>';
    echo '<p class="ops"><button type="button" class="s" data-antidpi-all="known">Seleziona tutti i servizi</button> <button type="button" class="s" data-antidpi-none="known">Deseleziona tutti</button> <span data-antidpi-count="known" role="status"></span></p>';
    echo '<div data-antidpi-known class="iptm-domain-services"></div><p class="mut">Servizi pubblici dimostrativi, non necessariamente soggetti a DPI.</p></details>';
    echo '<details open><summary>Raccolte online · Italia / Europa / globali</summary>';
    echo '<p class="ops"><button type="button" class="s" data-antidpi-all="online">Seleziona tutte le raccolte</button> <button type="button" class="s" data-antidpi-none="online">Deseleziona tutte</button> <span data-antidpi-count="online" role="status"></span></p>';
    foreach($catalog as $src){
        if(!is_array($src))continue;
        $id=(string)($src['id']??'');
        if(!preg_match('/^(?:it|global|fr|de|es|gb|nl|be|agcom_archive)$/D',$id))continue;
        echo '<label class="iptm-domain-source"><input type="checkbox" name="source_ids[]" value="'.h($id).'"> <b>'.h((string)($src['name']??$id)).'</b> <small>'.h((string)($src['note']??'')).'</small></label>';
    }
    echo '<p class="mut">Le raccolte OONI/Citizen Lab sono cataloghi di test, non prove di blocco. Le selezioni dei flag sono ricordate su questo browser, anche riaprendo la pagina.</p></details>';
    echo '<label class="fl">File locali TXT / hosts (anche multipli)<input type="file" data-antidpi-file accept=".txt,.list,.hosts,text/plain" multiple></label>';
    echo '<label class="fl">Domini incollati (facoltativi)<textarea name="source_local" rows="3"  placeholder="esempio.org · uno per riga, oppure URL, oppure righe hosts"></textarea></label>';
    echo '<h4>Modalità di importazione</h4><label class="fl">Modalità<select name="source_mode"><option value="merge">Unisci con il profilo, senza duplicati</option><option value="replace">Sostituisci tutta la hostlist (irreversibile senza backup)</option></select></label>';
    echo '<p class="mut" data-antidpi-import-info role="status" aria-live="polite">Scarica prima tutte le raccolte selezionate. Il pulsante di anteprima sarà disponibile soltanto quando ciascun download sarà terminato. Nessun limite numerico di domini; limite tecnico di 16 MiB per proteggere la memoria del gateway.</p>';
    echo '<button type="submit" class="s"'.($ready?'':' disabled').'>Scarica tutte le raccolte e inserisci i domini</button>';
    echo '<progress data-antidpi-progress hidden value="0" max="1" aria-label="Download raccolte Anti-DPI"></progress>';
    echo '<div data-antidpi-download-report role="status" aria-live="polite"></div>';
    echo '<button type="button" class="g" data-antidpi-next hidden>Prosegui: controlla e salva il profilo</button></form>'; 
    if(($state['state']??'')==='running' || ($state['state']??'')==='queued') {
        echo '<p class="mut">Un download precedente risulta ancora attivo: questa pagina può recuperarne lo stato senza interromperlo.</p>';
    }
    echo '<p class="mut">Se Anti-DPI è già attivo o persistente, arrestalo prima di modificare l’hostlist. Non scaricare liste durante l’applicazione di regole.</p></details>';
}
