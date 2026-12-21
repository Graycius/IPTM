<?php
// ===================== v2: PAGINE =====================
function sel(string $n, array $o, string $cur = '', string $extra = ''): string {
    $h = '<select name="' . h($n) . '" ' . $extra . '>'; foreach ($o as $k => $v) { $val = is_int($k) ? $v : $k; $h .= '<option value="' . h($val) . '"' . ((string)$val === $cur ? ' selected' : '') . '>' . h($v) . '</option>'; } return $h . '</select>';
}
function tile(string $l, string $v, string $sub = '', string $cls = ''): string { return '<article class="tile ' . $cls . '"><h3 class=l>' . h($l) . '</h3><div class=v>' . $v . '</div><div class=l>' . $sub . '</div></article>'; }
function blk_btn(string $ip, string $back): string {
    if (!v_ok('ip', $ip) || $ip === '' || preg_match('/^(10\.|192\.168\.|127\.|172\.(1[6-9]|2\d|3[01])\.)/', $ip)) return '';
    return '<form method=post style="display:inline">' . fh($back) . '<input type=hidden name=action value=block_ip><input type=hidden name=ip value="' . h($ip) . '"><button class="s sm" title="Aggiungi ai blocchi manuali">⛔</button></form>';
}
function svc_state(string $u): array {   // [inst, active, enabled] dei servizi aggiuntivi, via helper (veloce: niente apt)
    static $m = null;
    if ($m === null) { $m = []; [$c, $o] = priv('svc-state'); if ($c === 0) foreach (explode("\n", trim($o)) as $l) { $x = preg_split('/\s+/', trim($l)); if (count($x) >= 4) $m[$x[0]] = ['inst' => $x[1] === 'yes', 'active' => $x[2], 'enabled' => $x[3]]; } }
    return $m[$u] ?? ['inst' => false, 'active' => '', 'enabled' => ''];
}
function dash_form(string $act, string $label, string $cls = '', array $f = []): string {   // piccolo modulo a un pulsante
    $x = ''; foreach ($f as $k => $v) $x .= '<input type=hidden name=' . h($k) . ' value="' . h($v) . '">';
    return '<form method=post class=inl>' . fh('p=status') . '<input type=hidden name=action value=' . h($act) . '>' . $x . '<button class="' . h($cls) . '">' . h($label) . '</button></form>';
}

/** Minimal, read-only privileged query through the command whitelist. */
function iptm_security_read(string $action): array {
    [$rc,$o]=priv('security',null,[$action]);
    $j=json_decode($o,true);
    return $rc===0 && is_array($j) ? $j : ['ok'=>false,'error'=>'Diagnosi non disponibile'];
}
/** Read-only inventory: a failed lookup must never be interpreted as "Warden absent". */
function iptm_warden_state(): array {
    [$rc,$out] = priv('iot-warden',null,['inventory']);
    $json=json_decode($out,true);
    return $rc===0 && is_array($json) && !empty($json['ok']) ? $json : ['ok'=>false,'error'=>'Inventario IoT Warden non disponibile'];
}
/** Scrub ONLY the two exact legacy chains from an iptables-save model. Never touch running rules. */
function iptm_warden_scrub_model(array $model): array {
    $targets=['IOT_DNS','IOT_FW']; $removed=0;
    foreach ($model as &$table) {
        if (($table['k']??'')!=='table') continue;
        $new=[];
        foreach ((array)($table['items']??[]) as $it) {
            $drop=false;
            if (($it['t']??'')==='chain') $drop=in_array($it['n']??'', $targets, true);
            elseif (($it['t']??'')==='rule') {
                $raw=(string)($it['r']??'');
                $drop=in_array(rchain($raw),$targets,true)
                    || (bool)preg_match('/(?:^|\s)-(?:j|g)\s+(?:IOT_DNS|IOT_FW)(?:\s|$)/',$raw);
            } elseif (($it['t']??'')==='c') {
                $raw=(string)($it['x']??'');
                if ($raw!=='' && $raw[0]!=='#' && preg_match('/\bIOT_(?:DNS|FW)\b/',$raw))
                    throw new RuntimeException('Riga iptables non riconosciuta contenente una catena Warden: rimozione manuale richiesta.');
            }
            if ($drop) $removed++; else $new[]=$it;
        }
        $table['items']=$new;
    }
    unset($table);
    return [$model,$removed];
}
function pg_config(): void {
    $admin=($_SESSION['role']??'')==='admin';
    iptm_view_start('Esporta la configurazione','Salva reti, impostazioni IPTM e bozze IPv4/IPv6. Il JSON v2 non include credenziali o chiavi e non sostituisce un backup del sistema.');
    if($admin) echo '<div class="iptm-workspace-actions"><a class="btn g" href="?dl=config-bundle">Scarica configurazione JSON</a></div>';
    else echo '<p class="mut">Esportazione riservata agli amministratori.</p>';
    iptm_view_end();
    iptm_view_start('Importa in bozza','Supporta i formati v1 e v2. Nessuna regola viene applicata automaticamente.');
    if($admin){
        echo '<form method="post" enctype="multipart/form-data" class="iptm-classic-form iptm-workspace-form">'.fh('p=config').'<input type="hidden" name="action" value="config_bundle_import">';
        echo '<label for="iptm-config-file">File di configurazione JSON</label><input id="iptm-config-file" type="file" name="config" accept=".json,application/json" required><progress max="100" class="iptm-progress" hidden></progress><span role="status" class="mut"></span>';
        iptm_view_submit('Importa e verifica');
    } else echo '<p class="mut">Importazione riservata agli amministratori.</p>';
    echo '<p>Passaggio successivo: '.iptm_view_link('apply','Controlla e applica la bozza').'</p>';
    iptm_view_end();
}

function pg_dnsaudit(): void {
    $report=iptm_security_read('dns-audit');
    iptm_view_start('Resolver e servizi','Verifica in sola lettura. Non modifica porte, servizi o regole.');
    if(empty($report['ok'])) {iptm_view_error('Diagnosi DNS non disponibile.');iptm_view_end();return;}
    $rows=[];
    foreach((array)($report['services']??[]) as $name=>$state) $rows[]=[$name,$state];
    iptm_view_table(['Servizio','Stato'],$rows,'Servizi DNS');
    $resolvers=array_filter((array)($report['host_resolver']??[]),'is_string');
    echo '<p>Resolver del router: <code>'.iptm_view_text(implode(', ',$resolvers)).'</code></p>';
    iptm_view_end();
    iptm_view_start('Risultati e limiti');
    $rows=[];foreach(iptm_view_rows($report['findings']??[]) as $f)$rows[]=[strtoupper((string)($f['level']??'info')),$f['message']??null];
    iptm_view_table(['Livello','Osservazione'],$rows,'Audit privacy');
    echo '<p class="mut">'.iptm_view_text($report['limits']??null).'</p><div class="iptm-workspace-actions">'.iptm_view_link('piholehealth','Verifica Pi-hole').iptm_view_link('dnsguard','Impostazioni DNS protetto').'</div>';
    iptm_view_end();
}

function pg_piholehealth(): void {
    $report=iptm_security_read('pihole-health');
    iptm_view_start('Raggiungibilità locale','Distingue i controlli eseguiti sul DietPi dalle prove che richiedono un client LAN.');
    if(empty($report['ok'])) {iptm_view_error('Diagnosi non disponibile: '.(string)($report['error']??'helper/sudo non raggiungibile'));iptm_view_end();return;}
    $rows=[];
    foreach(iptm_view_rows($report['checks']??[]) as $r){
        $state=match($r['status']??null){'ok'=>'OK','error'=>'Da correggere',default=>'Da verificare dalla LAN'};
        $rows[]=[$r['name']??null,$state,$r['detail']??null];
    }
    iptm_view_table(['Controllo','Stato','Dettaglio'],$rows,'Verifiche Pi-hole');
    echo '<p>'.iptm_view_text($report['summary']??null).'</p>';
    foreach((array)($report['warnings']??[]) as $w)echo '<p class="msg warn">'.iptm_view_text($w).'</p>';
    iptm_view_end();
    iptm_view_start('Prova da un dispositivo LAN','Sostituisci IP_DIETPI con il vero indirizzo del server. Le porte devono corrispondere alla configurazione effettiva.');
    echo '<pre>dig @IP_DIETPI example.org A
curl -I http://IP_DIETPI:8089/admin/
curl -k -I https://IP_DIETPI:8489/admin/</pre><p>Un esito locale positivo non prova che il client possa raggiungere il servizio.</p><div class="iptm-workspace-actions">'.iptm_view_link('dnsaudit','Audit DNS').iptm_view_link('apply','Verifica regole INPUT').'</div>';
    iptm_view_end();
}

function iptm_health_policy_catalog(): array {
    return [
        'semantic_wg_input4'=>['Compatta autorizzazioni locali VPN','basso','Solo copertura statica; contatori per regola cambiano',false],
        'semantic_wg_forward4'=>['Compatta inoltro VPN','basso','Solo copertura statica; guardie iniziali invariate',false],
        'semantic_apps4'=>['Compatta porte software','basso','Solo inclusione provata nella stessa sezione',false],
        'semantic_discovery4'=>['Compatta discovery LAN / ICMP','basso','Solo inclusione provata nella stessa sezione',false],
        'semantic_services_in4'=>['Compatta servizi locali','basso','Solo inclusione provata nella stessa sezione',false],
        'semantic_services_fw4'=>['Compatta servizi inoltrati','basso','Solo inclusione provata nella stessa sezione',false],
        'semantic_dns_in4'=>['Compatta DNS e servizi VPN locali','basso','Solo inclusione provata nella stessa sezione',false],
        'semantic_dns_fw4'=>['Compatta DNS VPN inoltrato','basso','Solo inclusione provata nella stessa sezione',false],
        'spi' => ['Firewall stateful SPI', 'alto', 'DROP INPUT/FORWARD; richiede accesso LAN verificabile', true],
        'antispoof' => ['Anti-spoofing origine/ingresso', 'alto', 'Verifica loopback, ingressi e rotte alternative; non autentica i dispositivi sullo stesso segmento' , true],
        'invalid' => ['Scarta pacchetti INVALID', 'medio', 'Attenzione a VPN e traffico asimmetrico', true],
        'icmp_limit' => ['Limite ICMP', 'basso', 'Mantiene disponibili ICMP e diagnostica', true],
        'dos' => ['Protezione SYN flood', 'medio', 'Dipende dal supporto xt_recent / kernel', true],
        'ssh_limit' => ['Limite tentativi SSH', 'medio', 'Verificare la porta di gestione', true],
        'final_drop' => ['Scarto finale', 'alto', 'Richiede anti-lockout LAN e accesso di emergenza', true],
        'lockout_on' => ['Accesso gestione dalla LAN', 'basso', 'Protegge le porte di gestione definite in Setup', true],
        'conn_limit' => ['Limite connessioni', 'medio', 'Possibili effetti su app ad alta concorrenza', false],
        'web_rl' => ['Rate limit web', 'alto', 'Verifica reverse proxy e WAN/LAN condivise', false],
        'amp_block' => ['Anti-amplificazione', 'medio', 'Verifica DNS, NTP e servizi LAN', false],
        'portscan' => ['Protezione port scan', 'alto', 'Può bloccare client legittimi su interfacce condivise', false],
    ];
}
function iptm_health_policy_selected(mixed $input): array {
    if (!is_array($input) || count($input) > 32) throw new RuntimeException('Selezione opzioni non valida.');
    $catalog = iptm_health_policy_catalog(); $selected=[];
    foreach ($input as $key) {
        if (!is_string($key) || !array_key_exists($key, $catalog))
            throw new RuntimeException('Opzione non autorizzata nel preflight.');
        $selected[$key]=true;
    }
    return array_keys($selected);
}
function iptm_health_policy_candidate(array $original, array $selected): array {
    $candidate=$original;
    foreach (iptm_health_policy_catalog() as $k => $_) $candidate[$k]=in_array($k,$selected,true)?1:0;
    $notes=[]; $candidate=iptm_safe_settings($candidate,$notes);
    $blocked=[];
    foreach ($selected as $key) if (empty($candidate[$key])) $blocked[]=$key;
    return [$candidate,$notes,$blocked];
}
function iptm_health_policy_preview(array $original, array $selected, string $originalDraft, bool $genietto=false, bool $geniettoReview=false): array {
    [$candidate,$notes,$blocked]=iptm_health_policy_candidate($original,$selected);
    $errors=[];
    if (empty($original['lan_nets']) && (!empty($candidate['spi']) || !empty($candidate['final_drop'])))
        $errors[]='Rete LAN non configurata: non attivare DROP/SPI prima di definire il CIDR in Setup.';
    if ((!empty($candidate['spi']) || !empty($candidate['final_drop'])) && empty($candidate['lockout_on']))
        $errors[]='Anti-lockout LAN obbligatorio con SPI e scarto finale.';
    if ($blocked) $errors[]='Opzioni rifiutate per proteggere la rete: '.implode(', ',$blocked).'. Disattivale e ripeti.';
    if ((!empty($candidate['spi']) || !empty($candidate['final_drop'])) && !empty($candidate['lan_nets']) && !iptm_management_nets($candidate))
        $errors[]='Reti amministrative non univoche: definiscile in Sicurezza prima del preflight.';
    $model=parse_rules($originalDraft);
    $warnings=regen($model,$candidate); $txt=ser($model);
    if($genietto){
        $a=$original;$b=$candidate;
        foreach(iptm_semantic_grant_flags() as $flag=>$_){unset($a[$flag],$b[$flag]);}
        if($a!==$b||!iptm_genietto_semantic_verify($originalDraft,$txt,$selected))
            $errors[]='Genietto: rigenerazione non equivalente alla sola rimozione verificata. Riallinea la bozza o ripeti analisi; nessuna modifica.';
    }
    if($geniettoReview){
        if(!iptm_genietto_review_validate($original,$candidate,$selected)||empty(iptm_genietto_review_diff($originalDraft,$txt)['available']))
            $errors[]='Genietto: impostazioni non autorizzate o differenze non interamente verificabili.';
        try{
            $baseline=parse_rules($originalDraft);regen($baseline,$original);
            if(iptm46_index(ser($baseline))!==iptm46_index($originalDraft))
                $errors[]='Genietto: bozza iniziale non allineata alle impostazioni correnti. Verifica e rigenera prima di riprovare.';
        }catch(Throwable $e){$errors[]='Genietto: impossibile verificare la bozza iniziale.';}
    }
    if (strlen($txt)>2097152 || trim($txt)==='') $errors[]='Bozza di regole non valida o troppo grande.';
    $unsafe=iptm_reject_unsafe_rules($txt); if ($unsafe!=='') $errors[]=$unsafe;
    if (!$errors) {
        $pf=apply_preflight($txt,$candidate);
        if (($pf['block']??'')!=='') $errors[]=(string)$pf['block'];
        $warnings=array_merge($warnings,(array)($pf['warn']??[]));
        [$rc,$out,$err]=priv('test',$txt);
        if ($rc!==0) $errors[]='iptables-restore --test non superato: '.herr(substr($out.$err,0,600));
    }
    $serviceCompare=[];
    if(($genietto||$geniettoReview)&&!$errors){
        $serviceCompare=iptm_genietto_service_compare($originalDraft,$txt);
        if(!empty($serviceCompare['management_loss']))$errors[]='Genietto: perdita FILTER nelle autorizzazioni di gestione dichiarate. Trial bloccato.';
        elseif($genietto&&!empty($serviceCompare['changed']))$errors[]='Genietto: variazione FILTER nei servizi dichiarati incompatibile con ottimizzazione equivalente.';
    }
    return ['candidate'=>$candidate,'txt'=>$txt,'errors'=>$errors,'warnings'=>array_merge($notes,$warnings),
        'service_compare'=>$serviceCompare,
        'blocked'=>$blocked,'changed'=>array_keys(array_filter(iptm_health_policy_catalog(),
            fn($k)=>!empty($candidate[$k])!==!empty($original[$k]),ARRAY_FILTER_USE_KEY))];
}
function iptm_health_policy_marker(): string { return DATA_DIR.'/health-policy-commit.json'; }
function iptm_health_policy_marker_read(): ?array {
    $f=iptm_health_policy_marker();
    try { $raw=iptm_read_local_state($f,2048); } catch(Throwable $e) {return ['invalid'=>true];}
    if ($raw===null) return null;
    $x=json_decode($raw,true);
    return is_array($x) && is_string($x['token']??null) && in_array($x['status']??null,['starting','pending'],true) && preg_match('/^[a-f0-9]{32}$/D',$x['token']) ? $x : ['invalid'=>true];
}
function iptm_health_policy_marker_matches(?array $marker,string $token,string $status): bool {
    return is_array($marker) && empty($marker['invalid']) && preg_match('/^[a-f0-9]{32}$/D',$token)===1
        && is_string($marker['token']??null) && hash_equals($token,$marker['token']) && ($marker['status']??'')===$status;
}
function iptm_health_policy_clear_marker(string $token): bool {
    $marker=iptm_health_policy_marker_read();
    if (!iptm_health_policy_marker_matches($marker,$token,'starting')&&!iptm_health_policy_marker_matches($marker,$token,'pending')) return false;
    return @unlink(iptm_health_policy_marker());
}
/** Called only when no journal exists; do not overwrite concurrent draft edits. */
function iptm_health_policy_abort_unstarted(string $token,array $state): bool {
    if (pending()!==null || !iptm_health_policy_marker_matches(iptm_health_policy_marker_read(),$token,'starting')) return false;
    try {
        $current=get_draft();
        if (!hash_equals(hash('sha256',(string)$state['original_draft']),hash('sha256',$current)) && !iptm_health_policy_restore_draft($state)) return false;
        return iptm_health_policy_clear_marker($token);
    } catch(Throwable $e) {return false;}
}
function iptm_health_policy_restore_draft(array $p): bool {
    $saved=(string)($p['original_draft']??'');
    if ($saved==='') return false;
    // Only replace the trial draft. Never overwrite another user's intervening edits.
    $actual=get_draft();
    if (!hash_equals((string)($p['trial_hash']??''),hash('sha256',$actual))) return false;
    return put_draft($saved);
}
function pg_health_policy(): void {
    $ro=($_SESSION['role']??'')!=='admin'; $S=S_get(); $cat=iptm_health_policy_catalog();
    $preview=$_SESSION['health_policy_preview']??null;
    $active=$_SESSION['health_policy_active']??null;
    $pd=pending(); $marker=iptm_health_policy_marker_read();
    echo '<section id="health-policy" class="card" data-iptm-layout="ui-063a3b197d"><h2>Preflight &amp; Commit · Sicurezza del sistema</h2>';
    echo '<p>Configura e prova le protezioni dalla pagina <b>Sistema → Salute DietPi</b>. La procedura prepara una bozza modificabile, esegue un test reale di sintassi con iptables-restore, applica con watchdog e richiede una conferma entro il timeout scelto. <b>QoS e CAKE non vengono modificati.</b></p>';
    // Emergency path is explicit and works even if the session that created
    // the policy trial was lost. It never overrides the kernel restore test.
    if (!$ro && is_array($pd) && empty($pd['invalid']) &&
        ($pd['status']??'')==='recovery_required' &&
        preg_match('/^[a-f0-9]{32}$/D',(string)($pd['txid']??''))) {
        echo '<div class="msg warn"><b>Recupero manuale assistito (transazione scaduta)</b><p>Se «Ripristina da Salute» non funziona, puoi ritentare il rollback anche senza la sessione della prova originaria. Non disattiva il watchdog e non ignora set CrowdSec assenti, lock o snapshot non validi. Serve console di recupero indipendente dalla LAN.</p>';
        echo '<form method="post">'.fh('p=health').'<input type="hidden" name="action" value="health_recovery_retry"><input type="hidden" name="recovery_txid" value="'.h((string)$pd['txid']).'">';
        echo '<button class="d" type="submit">Ritenta recupero protetto</button></form>';
        echo '<p>Se fallisce il test iptables-restore o mancano IPSet, lo stato rimane pendente. Non usare «Forza Apply» per aggirare l’errore.</p></div>';
    }
    if ($marker!==null && $pd) {
        $seconds=max(0,(int)$pd['until']-time());
        echo '<div class="msg warn"><b>Firewall in prova</b> · rollback programmato tra <strong id="iptm-health-seconds" data-until="'.(int)$pd['until'].'">'.$seconds.' s</strong>. Verifica da un secondo dispositivo: accesso IPTM, SSH, Pi-hole, DNS, HTTPS, navigazione e VPN.</div>';
        if (!$ro) {
            $owns=is_array($active) && !empty($active['txid']) && !empty($marker['token']) && hash_equals((string)$active['txid'],(string)$marker['token']) && hash_equals((string)$active['txid'],(string)($pd['txid']??''));
            echo '<div class=ops>';
            if ($owns && $seconds>0 && empty($pd['invalid']) && ($pd['health_ok']??false)===true && ($marker['status']??'')==='pending')
                echo '<form method=post>'.fh('p=health').'<input type=hidden name=action value=health_policy_confirm><button class=g>Conferma definitivamente</button></form>';
            else echo '<span class=mut>Conferma disponibile soltanto dopo test riusciti, nella sessione che ha avviato la prova e prima della scadenza. In caso di errore usa Ripristina.</span>';
            echo '<form method=post>'.fh('p=health').'<input type=hidden name=action value=health_policy_revert><button class=d>Ripristina subito</button></form></div>';
        }
        echo '<p class=mut>Se il browser perde la connessione, non confermare da un’altra pagina: il watchdog deve poter ripristinare il firewall precedente. Un timeout non dimostra da solo che il recupero sia riuscito.</p>';

        echo '</section>';return;
    }
    if ($marker!==null && !$pd) {
        echo '<div class="msg warn">Una prova precedente non è più pendente. Il watchdog potrebbe essere intervenuto: verifica lo stato effettivo del kernel prima di un’altra modifica.</div>';
        if (!$ro) echo '<form method=post>'.fh('p=health').'<input type=hidden name=action value=health_policy_revert><button class=s>Archivia la prova conclusa e ripristina la bozza se ancora intatta</button></form>';
    }
    if (!empty($pd)) {echo '<div class="msg warn">Altra transazione firewall già aperta: completa o ripristina la modifica prima di usare questo modulo.</div></section>';return;}
    $selected=is_array($preview) && isset($preview['selected']) && is_array($preview['selected']) ? $preview['selected'] : array_keys(array_filter($cat,fn($r,$k)=>!empty($r[3])||(isset(iptm_semantic_grant_flags()[$k])&&!empty($S[$k])),ARRAY_FILTER_USE_BOTH));
    if (!$ro) {
        $guided=is_array($preview)&&(!empty($preview['genietto'])||!empty($preview['genietto_review']));
        if($guided)echo '<p><a href="?p=rulesaudit&amp;genietto_audit=1#genietto-full-audit">Torna alle proposte Genietto</a></p><details><summary>Configurazione avanzata manuale</summary>';
        echo '<form method=post id="iptm-health-policy-form">'.fh('p=health').'<input type=hidden name=action value=health_policy_preview>';
        echo '<div class="ops"><button type=submit class=s name=preset value=restrictive>Profilo restrittivo · verifica</button><button type=submit class=s name=preset value=current>Impostazioni correnti · verifica</button></div>';
        echo '<table><thead><tr><th>Protezione</th><th>Rischio</th><th>Attiva nella bozza</th><th>Stato attuale / effetto</th></tr></thead><tbody>';
        foreach($cat as $k=>[$label,$risk,$hint,$default]) {
            $checked=in_array($k,$selected,true);$current=!empty($S[$k]);
            echo '<tr><td><b>'.h($label).'</b></td><td>'.h($risk).'</td><td><label><input type=checkbox data-suggest="'.($default?'1':'0').'" data-current="'.($current?'1':'0').'" name="sec_flags[]" value="'.h($k).'"'.($checked?' checked':'').'> '.($checked?'In proposta':'Opzionale').'</label></td><td class=mut>'.($current?'Attiva':'Disattiva').' · '.h($hint).'</td></tr>';
        }
        echo '</tbody></table><p class=mut>Le opzioni pericolose (SYNPROXY, rpfilter rigido, NOTRACK e filtri WAN non sicuri) restano escluse dal backend. Prima di abilitare DROP o SPI definisci la LAN in Setup; una simulazione non può provare la connettività del browser remoto.</p>';
        echo '<div class=ops><button class=g>1. Verifica bozza, compatibilità e rischio</button></div></form>';
        if($guided)echo '</details>';
    } else echo '<p class=mut>La modifica della policy richiede un account amministratore.</p>';
    if(!$ro&&$marker===null)echo '<form method="post">'.fh('p=health').'<input type="hidden" name="action" value="health_policy_preview"><input type="hidden" name="preset" value="genietto-symbolic-clear"><button class="s" type="submit">Cancella checkpoint Genietto locale (slot condiviso)</button></form>';
    if (is_array($preview) && $marker===null) {
        echo '<div class="card" data-iptm-layout="ui-c53ea1da23"><h3>Risultato preflight della proposta</h3>';
        if(($preview['genietto']??false)===true){
            echo '<p>Bozza Genietto: verifica limitata alla rimozione delle autorizzazioni semanticamente coperte. Nessuna modifica delle altre opzioni; trial e conferma restano espliciti.</p>';
            echo '<details><summary>Differenze proposte · regole eliminate e regole conservate</summary>';
            foreach((array)($preview['semantic_proofs']??[]) as $p)foreach((array)($p['proofs']??[]) as $row)
                echo '<p>Rimuovere <code>'.h($row['removed']).'</code><br>Coperta da <code>'.h($row['covered_by']).'</code></p>';
            echo '</details>';
        }
        if(($preview['genietto_review']??false)===true){
            echo '<p>Bozza Genietto con modifiche di policy esplicitamente selezionate: i verdetti possono cambiare. Verifica prima di avviare il trial.</p>';
            foreach((array)($preview['review_rows']??[]) as $row)echo '<p><b>'.h($row['label']).'</b> · '.h($row['expected']).' · '.h($row['risk']).'</p>';
            echo iptm_genietto_review_diff_ui((array)($preview['review_diff']??[]));
        }
        if(($preview['genietto']??false)||($preview['genietto_review']??false))echo iptm_genietto_symbolic_ui((array)($preview['symbolic_compare']??[]));
        echo iptm_genietto_service_ui((array)($preview['service_compare']??[]));
        if(!empty($preview['symbolic_restored']))echo '<p>Frontiera FILTER consultiva ripresa da disco dopo un nuovo preflight; nessuna autorizzazione ripristinata.</p>';
        if(!empty($preview['symbolic_persist'])&&is_array($preview['symbolic_checkpoint']??null))echo '<p>Checkpoint locale attivo; riutilizzabile per non oltre 24 ore dalla prima passata con la stessa bozza e impostazioni. Nessun riavvio automatico.</p>';
        if(!$ro&&empty($preview['errors'])&&is_array($preview['symbolic_checkpoint']??null))echo '<form method="post">'.fh('p=health').'<input type="hidden" name="action" value="health_policy_preview"><input type="hidden" name="preset" value="genietto-symbolic-resume"><button class="s" type="submit">Continua analisi simbolica (stessa fotografia)</button></form>';
        foreach ((array)($preview['errors']??[]) as $e) echo '<p class="msg err">'.h($e).'</p>';
        foreach (array_slice((array)($preview['warnings']??[]),0,12) as $e) echo '<p class="mut">⚠ '.h($e).'</p>';
        if (empty($preview['errors'])) {
            echo '<p class="msg ok">Preflight e test iptables superati al momento della verifica. '.count($preview['changed']??[]).' opzioni modificate. Nessuna regola caricata nel kernel.</p>';
            echo '<details><summary>Opzioni cambiate rispetto alle impostazioni esistenti</summary><p>'.h(implode(', ',(array)($preview['changed']??[]))?:'Nessuna opzione differente').'</p></details>';
            if (!$ro) echo '<form method=post class=ops>'.fh('p=health').'<input type=hidden name=action value=health_policy_trial>'
                .'<label>Ripristina se non confermo entro <input name=secs type=number min=30 max=600 value=120 required data-iptm-layout="ui-7e2b8e250b"> secondi</label>'
                .'<button class=g>2. Applica in prova con rollback</button></form>';
        } else echo '<p class=mut>Correggi la selezione e ripeti il preflight. Non è possibile applicare la bozza.</p>';
        echo '</div>';
    }
    echo '<p class=mut>Impostazioni salvate e regole attive vengono modificate definitivamente solo dopo la conferma. Le altre funzioni di sistema (DNS, Suricata, CrowdSec, IPv6, sysctl) sono sottoposte a controlli separati e non sono attivate da questa procedura.</p>';
    echo '<div class=ops><a class="btn s" href="?p=security">Policy dettagliata</a><a class="btn s" href="?p=apply">Diff regole e ripristino</a><a class="btn s" href="?p=piholehealth">Diagnostica Pi-hole</a><a class="btn s" href="?p=dnsaudit">Audit DNS</a></div></section>';
}
// IPTM 4: pg_health moved to modules/36_health_pages.php (loaded before POST controller).
/** Remove one complete owned block; malformed or duplicate markers are not repaired silently. */
function iptm_v6_strip_block(string $text,string $name): string {
    $start='# IPTM6-'.$name.'-START';$end='# IPTM6-'.$name.'-END';
    $a=substr_count($text,$start);$b=substr_count($text,$end);
    if($a===0&&$b===0)return $text;
    if($a!==1||$b!==1)throw new RuntimeException('Marcatori IPv6 duplicati o incompleti: '.$name);
    $result=preg_replace('~(?ms)^'.preg_quote($start,'~').'\n.*?^'.preg_quote($end,'~').'(?:\n|$)~','',$text,1,$count);
    if(!is_string($result)||$count!==1)throw new RuntimeException('Blocco IPv6 non valido: '.$name);
    return $result;
}
function iptm_v6_filter_positions(array $lines): array {
    $tables=array_keys($lines,'*filter',true);
    if(count($tables)!==1)throw new RuntimeException('Serve una sola tabella IPv6 filter.');
    $start=$tables[0];$end=null;$lastChain=null;$seenRule=false;$chains=[];
    for($i=$start+1;$i<count($lines);$i++) {
        $line=$lines[$i];
        if($line==='COMMIT'){$end=$i;break;}
        if(preg_match('/^:([A-Za-z0-9_.:-]+) (?:ACCEPT|DROP|-) \[\d+:\d+\]$/D',$line,$m)) {
            if($seenRule||isset($chains[$m[1]]))throw new RuntimeException('Dichiarazioni IPv6 filter non valide.');
            $chains[$m[1]]=true;$lastChain=$i;continue;
        }
        if(str_starts_with($line,'-A ')){$seenRule=true;continue;}
        if($line!==''&&!str_starts_with($line,'#'))throw new RuntimeException('Direttiva IPv6 filter non riconosciuta.');
    }
    if($end===null||$lastChain===null||!isset($chains['INPUT'],$chains['FORWARD'],$chains['OUTPUT']))throw new RuntimeException('Tabella IPv6 filter incompleta.');
    $marker=array_keys($lines,'# IPTM6-ZONE-INSERT',true);
    if(count($marker)!==1||$marker[0]<=$lastChain||$marker[0]>=$end)throw new RuntimeException('Rigenera prima la bozza IPv6 con il nuovo scheletro.');
    $spi=[];
    foreach(['INPUT','FORWARD'] as $chain) {
        $indices=array_keys($lines,'-A '.$chain.' -m conntrack --ctstate RELATED,ESTABLISHED -j ACCEPT',true);
        if(count($indices)!==1||$indices[0]<=$lastChain||$indices[0]>=$marker[0])throw new RuntimeException('SPI IPv6 non riconosciuto: rigenerare la bozza.');
        $spi[]=$indices[0];
    }
    return [$lastChain+1,min($spi),$marker[0]+1];
}
function iptm_zone_v6_merge(string $current, string $iface, array $rules, string $wan = ''): string {
    if(!iptm_policy_interface($iface)||($wan!==''&&(!iptm_policy_interface($wan)||$wan===$iface)))throw new RuntimeException('Interfacce IPv6 zona non valide.');
    if(strlen($current)>2097152||!$rules||count($rules)>110)throw new RuntimeException('Regole IPv6 zona non valide.');
    $current=str_replace("\r\n","\n",$current);
    if(str_contains($current,'# IPTM6-MAC-'))throw new RuntimeException('Policy MAC IPv6 già presente: rimuoverla in modo controllato.');
    foreach(['ZONE','ZONE-CHAINS','ZONE-EARLY'] as $block)$current=iptm_v6_strip_block($current,$block);
    if(str_contains($current,'IPTM6-IOT-'))throw new RuntimeException('Vecchie regole IPTM6-IOT non riconosciute.');
    $last=[];$rows=[];
    foreach($rules as $rule) {
        if(!is_string($rule)||!preg_match('~^-A (IPTM6-IOT-(?:IN|FWD))(?: [-!a-zA-Z0-9_:/. ,]+)? -j (?:ACCEPT|DROP|REJECT(?: --reject-with icmp6-adm-prohibited)?)$~D',$rule,$m))throw new RuntimeException('Regola IPv6 zona non riconosciuta.');
        $chain=$m[1];$last[$chain]=$rule;
        // The early hook handles only original-direction ESTABLISHED packets. Permit
        // them only under the same exact conditions as newly authorized packets.
        if(str_ends_with($rule,'-j ACCEPT')&&str_contains($rule,'--ctstate NEW')) {
            if(!preg_match('/--ctstate NEW(?:,ESTABLISHED)? -j ACCEPT$/D',$rule))throw new RuntimeException('Stato policy IPv6 zona non valido.');
            $rule=preg_replace('/--ctstate NEW(?:,ESTABLISHED)? -j ACCEPT$/D','--ctstate NEW,ESTABLISHED -j ACCEPT',$rule);
        }
        $rows[]=$rule;
    }
    foreach(['IPTM6-IOT-IN','IPTM6-IOT-FWD'] as $chain)if(!preg_match('/^-A '.preg_quote($chain,'/').' -j (?:DROP|REJECT(?: --reject-with icmp6-adm-prohibited)?)$/D',$last[$chain]??''))throw new RuntimeException('Catena IPv6 zona senza chiusura restrittiva.');
    $lines=explode("\n",$current);[$defsAt,$spiAt,$normalAt]=iptm_v6_filter_positions($lines);
    $normal=['# IPTM6-ZONE-START'];$early=['# IPTM6-ZONE-EARLY-START'];
    if($wan!=='') {
        $normal[]="-A FORWARD -i $wan -o $iface -m conntrack --ctstate NEW -j DROP";
        $early[]="-A FORWARD -i $wan -o $iface -m conntrack --ctstate ESTABLISHED --ctdir ORIGINAL -j DROP";
    }
    $normal[]="-A FORWARD -o $iface -m conntrack --ctstate NEW -j REJECT --reject-with icmp6-adm-prohibited";
    $early[]="-A FORWARD -o $iface -m conntrack --ctstate ESTABLISHED --ctdir ORIGINAL -j REJECT --reject-with icmp6-adm-prohibited";
    foreach(['INPUT'=>'IN','FORWARD'=>'FWD'] as $chain=>$suffix) {
        $normal[]="-A $chain -i $iface -j IPTM6-IOT-$suffix";
        $early[]="-A $chain -i $iface -m conntrack --ctstate ESTABLISHED --ctdir ORIGINAL -j IPTM6-IOT-$suffix";
    }
    $normal=array_merge($normal,$rows,['# IPTM6-ZONE-END']);$early[]='# IPTM6-ZONE-EARLY-END';
    array_splice($lines,$normalAt,0,$normal);array_splice($lines,$spiAt,0,$early);
    array_splice($lines,$defsAt,0,['# IPTM6-ZONE-CHAINS-START',':IPTM6-IOT-IN - [0:0]',':IPTM6-IOT-FWD - [0:0]','# IPTM6-ZONE-CHAINS-END']);
    return implode("\n",$lines);
}

/** Managed, replay-safe IPv6 MAC rules, with early established-flow revocation. */
function iptm_mac_v6_merge(string $current, array $rules): string {
    if(strlen($current)>2097152||!$rules||count($rules)>256)throw new RuntimeException('Bozza IPv6 o piano MAC non valido.');
    $current=str_replace("\r\n","\n",$current);
    if(str_contains($current,'# IPTM6-ZONE-START')||str_contains($current,'IPTM6-IOT-'))throw new RuntimeException('Esiste una policy IPv6 per zona.');
    foreach(['MAC','MAC-EARLY'] as $block)$current=iptm_v6_strip_block($current,$block);
    $rows=[];$early=['# IPTM6-MAC-EARLY-START'];
    foreach($rules as $rule) {
        if(!is_string($rule)||!preg_match('/^-A (?:INPUT|FORWARD) -i ([A-Za-z0-9_.:-]{1,15}) -m mac --mac-source (?:[a-f0-9]{2}:){5}[a-f0-9]{2} (?:-p ipv6-icmp --icmpv6-type (?:133|135|136)(?: -m hl --hl-eq 255)? -j ACCEPT|-j REJECT)$/D',$rule,$m)||!iptm_policy_interface($m[1]))throw new RuntimeException('Regola MAC IPv6 fuori elenco consentito.');
        if(str_ends_with($rule,'-j ACCEPT')&&!str_contains($rule,'--hl-eq'))$rule=str_replace(' -j ACCEPT',' -m hl --hl-eq 255 -j ACCEPT',$rule);
        $rows[]=$rule;
        // MAC mode explicitly blocks IPv6 regardless of which endpoint initiated the flow.
        $early[]=str_replace('--ctstate ESTABLISHED --ctdir ORIGINAL','--ctstate ESTABLISHED,RELATED',iptm_zone_established_rule($rule));
    }
    $early[]='# IPTM6-MAC-EARLY-END';
    $lines=explode("\n",$current);[, $spiAt,$normalAt]=iptm_v6_filter_positions($lines);
    array_splice($lines,$normalAt,0,array_merge(['# IPTM6-MAC-START'],$rows,['# IPTM6-MAC-END']));
    array_splice($lines,$spiAt,0,$early);
    return implode("\n",$lines);
}

/** Preserve the saved managed zone or MAC policy when regenerating the base. */
function iptm_v6_preserve_managed(string $old, string $new, string $wan=''): string {
    $old=str_replace("\r\n","\n",$old);
    if(str_contains($old,'IPTM6-IOT-')&&str_contains($old,'# IPTM6-MAC-'))throw new RuntimeException('Policy IPv6 zona e MAC sovrapposte: nessuna modifica.');
    // Validate all owned block boundaries before taking the preserved rows.
    foreach(['ZONE','ZONE-CHAINS','ZONE-EARLY','MAC','MAC-EARLY'] as $name)iptm_v6_strip_block($old,$name);
    if(str_contains($old,'IPTM6-IOT-')) {
        if(!preg_match('/(?ms)^# IPTM6-ZONE-START\n(.*?)^# IPTM6-ZONE-END\s*$/m',$old,$m)||!preg_match('/(?m)^-A INPUT -i ([A-Za-z0-9_.:-]{1,15}) -j IPTM6-IOT-IN$/',$m[1],$i))throw new RuntimeException('Zona IPv6 precedente non riconosciuta: nessuna modifica.');
        $rows=array_values(preg_grep('/^-A IPTM6-IOT-(?:IN|FWD) /',explode("\n",$m[1])));
        if(!$rows)throw new RuntimeException('Zona IPv6 priva di regole.');
        foreach($rows as &$rule)if(str_ends_with($rule,'-j ACCEPT')&&!str_contains($rule,'ipv6-icmp')&&!str_contains($rule,'--sport 546 --dport 547'))$rule=iptm_new_rule($rule);unset($rule);
        return iptm_zone_v6_merge($new,$i[1],$rows,$wan);
    }
    if(str_contains($old,'# IPTM6-MAC-START')) {
        if(!preg_match('/(?ms)^# IPTM6-MAC-START\n(.*?)^# IPTM6-MAC-END\s*$/m',$old,$m))throw new RuntimeException('Policy MAC IPv6 precedente non riconosciuta: nessuna modifica.');
        return iptm_mac_v6_merge($new,array_values(array_filter(explode("\n",$m[1]))));
    }
    return $new;
}

// IPTM 4: pg_zones moved to modules/35_iot_zones_pages.php (loaded before POST controller).
/** One concise network navigation on the dashboard; route IDs stay unchanged. */
function iptm_dashboard_network_links(): void {
    $links = [
        ['multinic', '01', 'Interfacce'],
        ['zones', '02', 'Zone'],
        ['dns', '03', 'DNS'],
        ['access', '04', 'Accessi'],
        ['security', '05', 'Firewall'],
        ['apply', '06', 'Applica'],
    ];
    echo '<h2 class="dh iptm-flow-title">Gestisci la rete</h2><nav class="iptm-network-flow" aria-label="Gestisci la rete">';
    foreach ($links as [$route, $number, $label]) {
        echo '<a href="?p='.h($route).'" aria-label="'.h($label).'">'
           . '<span class="iptm-flow-number" aria-hidden="true">'.h($number).'</span>'
           . '<span class="iptm-flow-label">'.h($label).'</span>'
           . '<span class="iptm-flow-chevron" aria-hidden="true">›</span></a>';
    }
    echo '</nav>';
}

function pg_status() {
    global $draftTxt, $M; $S = S_get(); $L = live_state(4.0); $if = sys_ifaces();
    // No historical sampling, full statistics or slow external service probes during the dashboard fragment.
    $bk = 'verificabile in Rilevamento sistema';
    $fw = trim((string)@file_get_contents('/proc/sys/net/ipv4/ip_forward')); $cc = (int)@file_get_contents('/proc/sys/net/netfilter/nf_conntrack_count'); $cm = max(1, (int)@file_get_contents('/proc/sys/net/netfilter/nf_conntrack_max'));
    $warn = []; $mod = $draftTxt !== rules_live(); // expensive rule generation belongs in the Rules page
    $pin = $L['ok'] ? ($L['pol']['INPUT'] ?? '?') : 'n/d'; $pfw = $L['ok'] ? ($L['pol']['FORWARD'] ?? '?') : 'n/d'; $closed = $pin === 'DROP';
    $nrules = $L['ok'] ? count($L['rules']) : 0;
    if (!empty($S['stealth'])) $secLvl = 'Molto restrittivo';
    elseif (!empty($S['ident']) || !empty($S['multicast']) || !empty($S['portscan'])) $secLvl = 'Rigoroso';
    elseif (!empty($S['icmp_limit']) && !empty($S['dos'])) $secLvl = 'Consigliato';
    else $secLvl = 'Base';
    $lvlTxt = ['Base' => 'solo le regole essenziali', 'Consigliato' => 'protezione bilanciata per casa e ufficio', 'Rigoroso' => 'più restrittivo: blocca anche scansioni e tentativi sospetti', 'Molto restrittivo' => 'profilo stealth e anti-flood'][$secLvl];
    $hv = 'verifica in Programmi'; $pn = pending();
    // Leave CrowdSec / Suricata / systemd state checks to their dedicated pages.

    // ---- cosa richiede attenzione (ordine = priorità)
    $I = [];
    if (!empty($_SESSION['settings_migrated'])) {
        $mig = $_SESSION['settings_migrated']; unset($_SESSION['settings_migrated']);
        $I[] = ['ok', 'Impostazioni migrate automaticamente dallo schema ' . (int)$mig['from'] . ' allo schema ' . (int)$mig['to']
            . ' (app ' . APP_VERSION . '). Backup in data/backups/settings.migrate-*.json.'
            . (empty($mig['log']) ? '' : ' Dettagli: ' . implode('; ', array_slice($mig['log'], 0, 6))), ''];
    }
    if (!$L['ok']) $I[] = ['warn', 'Stato firewall non disponibile. Non significa che sia spento.', '<a class="btn s" href="?p=system">Diagnostica firewall</a>'];
    if ($pn) $I[] = ['bad', 'Transazione firewall in corso: consulta la barra di stato in alto.', ''];
    $adm_ok = ($_SESSION['role'] ?? 'viewer') !== 'viewer';
    if ($L['ok'] && $nrules === 0) $I[] = ['bad', "Nessuna regola attiva: firewall non filtrante.", '<a class=btn href="?p=apply">Apri applicazione e recupero firewall</a>'];
    elseif ($L['ok'] && !$closed) $I[] = ['warn', "Ingressi consentiti (INPUT = " . $pin . ").", '<a class=btn href="?p=security">Impostazioni di protezione</a>'];
    if ($mod && !$pn) $I[] = ['warn', "Modifiche non applicate.", '<a class=btn href="?p=apply">Rivedi e applica</a>'];
    // Full watch-status is intentionally not part of the low-latency Dashboard.
    $verdict = 'ok'; foreach ($I as $x) { if ($x[0] === 'bad') { $verdict = 'bad'; break; } if ($x[0] === 'warn') $verdict = 'warn'; }
    $hd = ['ok' => ['✅', 'Nessun avviso in questa verifica', 'Controllo rapido, non un collaudo completo.'], 'warn' => ['⚠️', 'C\'è qualcosa da sistemare', 'Controlla gli avvisi.'], 'bad' => ['⛔', 'Serve un intervento', 'Controlla gli avvisi.']][$verdict];
    // ---- 1) stato in sintesi: 4 riquadri
    $pct = round($cc * 100 / $cm, 1);
    $wan = ($S['wan_if'] ?? '') !== '' ? 'WAN ' . $S['wan_if'] : 'WAN non impostata'; $lan = ($S['lan_nets'] ?? '') !== '' ? ' · LAN ' . $S['lan_nets'] : '';
    echo '<section class="tiles iptm-dashboard-metrics" aria-label="Indicatori principali firewall">'
        . tile('Firewall', $L['ok'] ? ($closed ? 'Attivo' : 'Aperto') : 'n/d', $L['ok'] ? ($nrules . ' regole · ' . ($closed ? 'ingresso chiuso di default' : 'ingresso aperto')) : 'verifica runtime non disponibile', $closed ? 'ok' : 'warn')
        . tile('Bozza IPv4', $mod ? 'Da applicare' : 'Allineata', $mod ? '<a href="?p=apply">rivedi e applica →</a>' : 'la bozza coincide con il file su disco', $mod ? 'warn' : 'ok')
        . tile('Connessioni', number_format($cc), '<div class=bar role=progressbar aria-label="Utilizzo del connection tracking" aria-valuemin="0" aria-valuemax="100" aria-valuenow="' . min(100, $pct) . '"><i aria-hidden="true" style="width:' . min(100, $pct) . '%"></i></div>' . $pct . '% di ' . number_format($cm))
        . tile('Rete', $fw === '1' ? 'Router attivo' : 'Solo host', h($wan . $lan) . ' · ' . count($if) . ' interfacce', $fw === '1' ? 'ok' : '')
        . '</section>';

    echo '<div class="hero iptm-dashboard-health ' . $verdict . '"><div class=hico aria-hidden="true">' . $hd[0] . '</div><div><h2>' . h($hd[1]) . '</h2><p>' . h($hd[2]) . '</p><p class=mut>Livello «' . h($secLvl) . '» (' . h($lvlTxt) . ') · ' . ($L['ok'] ? $nrules . ' regole attive · ingresso ' . ($closed ? 'chiuso di default' : 'aperto') : 'runtime da verificare') . '</p></div></div>';
    if ($I) { echo '<h2 class="dh iptm-alert-title" id=attention-title>Avvisi</h2><ul class=issues aria-labelledby=attention-title>'; foreach ($I as [$lv, $t, $a]) echo '<li class="iss ' . $lv . '"><span>' . h($t) . '</span><span class=iact>' . $a . '</span></li>'; echo '</ul>'; }


    // ---- dettagli tecnici (richiudibili)
    echo '<details class=card><summary><b>Dettagli tecnici</b> <span class=mut></span></summary>';
    echo '<p class=mut>Versione: app <code>' . h(APP_VERSION) . '</code> · build <code>' . h(APP_BUILD) . '</code> · helper <code>' . h($hv) . '</code> · policy INPUT/FORWARD: <code>' . h($pin . ' / ' . $pfw) . '</code> · backend iptables: <code>' . h($bk) . '</code></p>';
    echo '<h3>Interfacce</h3><table><tr><th>Nome</th><th>Indirizzi IPv4</th></tr>'; foreach ($if as $n => $a) echo '<tr><td><b>' . h($n) . '</b></td><td>' . h(implode(', ', $a) ?: '—') . '</td></tr>'; echo '</table>';
    if ($L['ok']) {
        $r = $L['rules']; usort($r, fn($a, $b) => $b['p'] <=> $a['p']);
        echo '<h3>Regole più usate</h3><div data-iptm-layout="scroll"><table><tr><th>Pacchetti</th><th>Byte</th><th>Tabella</th><th>Regola</th></tr>';
        foreach (array_slice($r, 0, 10) as $x) echo '<tr><td>' . number_format($x['p']) . '</td><td>' . hb($x['b']) . '</td><td>' . h($x['t']) . '</td><td><code style="display:block">' . h($x['r']) . '</code></td></tr>'; echo '</table></div>';
    }
    echo '</details>';
}

function iptm_page_update(): void {   // distribuzione nativa modulare
    $ro = ($_SESSION['role'] ?? 'viewer') === 'viewer'; [, $hv] = priv('version'); $hv = trim($hv) ?: '?';
    $bk = glob(DATA_DIR . '/iptables-manager.php.bak-*') ?: []; rsort($bk);
    echo '<div class=card><h2>Aggiornamento completo da web</h2><p>Versione installata: applicazione <code>' . h(APP_VERSION) . '</code> · build <code>' . h(APP_BUILD) . '</code> · helper <code>' . h($hv) . '</code>.</p>';
    [$fc, $fo] = priv('update-feed', null, ['status']);
    $feed = ($fc === 0) ? (json_decode($fo, true) ?: []) : [];
    echo '<section class="card iptm-feed-panel"><h3>Feed ufficiale HTTPS firmato (Ed25519)</h3>';
    if (empty($feed['configured'])) {
        echo '<p class="mut">Feed disattivato. Installa la chiave pubblica in <code>/etc/iptm-update-ed25519.pub</code> e configura il dominio HTTPS. Upload e URL diretti restano disponibili.</p>';
        if (!empty($feed['error'])) echo '<p class="msg err">' . h((string)$feed['error']) . '</p>';
    } else {
        $fState = (string)($feed['state'] ?? 'sconosciuto');
        echo '<p>Stato: <b>' . h($fState) . '</b> · canale: <code>' . h((string)($feed['channel'] ?? 'stable')) . '</code>';
        if (!empty($feed['version'])) echo ' · ultima versione vista: <code>' . h((string)$feed['version']) . '</code>';
        if (!empty($feed['signed'])) echo ' · <span class="b b-ACCEPT">firma Ed25519 verificata</span>';
        echo '</p>';
        if (!empty($feed['error'])) echo '<p class="msg warn">Controllo offline o non riuscito (non bloccante): ' . h((string)$feed['error']) . '</p>';
        if (!$ro && !empty($feed['available']) && !empty($feed['version'])) {
            echo '<p>' . h((string)($feed['summary'] ?? '')) . '</p><p>ZIP: ' . (int)$feed['size'] . ' byte · SHA-256 <code>' . h($feed['sha256']) . '</code></p>'
                . '<p>Prima di procedere controlla i backup locali qui sotto. Il ripristino resta disponibile da questa pagina.</p>'
                . '<form method="post" action="?p=update" class="ops">' . fh('p=update')
                . '<input type="hidden" name="action" value="update_feed_install">'
                . '<input type="hidden" name="feed_version" value="' . h((string)$feed['version']) . '">'
                . '<input type="hidden" name="feed_digest" value="' . h($feed['sha256']) . '">'
                . '<label><input type="checkbox" name="confirm_unsigned" value="1"> Accetto anche uno ZIP privo di firma propria se il digest coincide con il feed firmato.</label>'
                . '<label><input type="checkbox" name="confirm_feed_install" value="1" required> Confermo download verificato dal feed ufficiale e installazione guidata di <code>' . h((string)$feed['version']) . '</code></label>'
                . ' <button class="g" type="submit">Installa dal feed ufficiale</button></form>';
        }
    }
    if (!$ro) {
        echo '<form method="post" action="?p=update" class="ops">' . fh('p=update')
            . '<input type="hidden" name="action" value="update_feed_check">'
            . '<button class="s" type="submit">Controlla feed ufficiale ora</button></form>';
        echo '<details><summary>Configura feed ufficiale HTTPS e chiave pubblica</summary>'
            . '<form method="post" action="?p=update" class="iptm-classic-form">' . fh('p=update')
            . '<input type="hidden" name="action" value="update_feed_config_save">'
            . '<label><input type="checkbox" name="feed_enabled" value="1"' . (!empty($feed['configured']) ? ' checked' : '') . '> Abilita il controllo orario del feed HTTPS. L’installazione richiede sempre conferma.</label>'
            . '<label class="fl"><span>URL feed HTTPS</span><input name="feed_url" type="url" maxlength="1024" value="' . h((string)($feed['feed_url'] ?? 'https://updates.example.invalid/iptm/feed.json')) . '"></label>'
            . '<label class="fl"><span>Canale</span><select name="feed_channel"><option value="stable">stable</option><option value="beta"' . (($feed['channel'] ?? '') === 'beta' ? ' selected' : '') . '>beta</option></select></label>'
            . '<p class="mut">La chiave pubblica Ed25519 deve trovarsi in <code>/etc/iptm-update-ed25519.pub</code> (proprietario root, non scrivibile da altri). Nessuna chiave privata viene salvata.</p>'
            . '<button class="s" type="submit">Salva configurazione feed</button></form></details>';
    }
    echo '</section>';
    echo '<p class=mut>Scegli lo ZIP <strong>Native Update</strong> del progetto, senza estrarlo. IPTM prepara una copia di sicurezza prima di installarlo. Le firme Ed25519 presenti vengono verificate in modo rigoroso (fail-closed); gli archivi non firmati richiedono conferma esplicita.</p>';
    if ($ro) echo '<div class="msg err">Account in sola lettura.</div>';
    else echo '<form method=post action="?p=update" enctype="multipart/form-data" class="iptm-classic-form">' . fh('p=update') . '<input type=hidden name=action value=update_apply>'
        . '<label class=fl><span>ZIP installabile: Native Update (max 8 MiB; PHP: ' . h(ini_get('upload_max_filesize')) . ')</span><input type=file name=pkg accept=".zip" required></label>'
        . '<p class=mut><b>Non caricare</b> il Kit completo, Sorgenti e test, README o uno ZIP che contiene altri ZIP. Se hai scaricato il Kit, estrailo sul computer e seleziona soltanto l’archivio Native Update.</p>'
        . '<label><input type=checkbox name=confirm_unsigned value=1> Ho verificato la provenienza e accetto anche uno ZIP <b>privo di firma Ed25519</b>.</label>'
        . '<label><input type=checkbox name=force value=1> Forza reinstallazione della stessa versione <b>o downgrade</b> a una release precedente (verifica backup e regole attive)</label>'
        . '<p><button class=g type=submit >Installa pacchetto completo</button></p></form>';
    if (!$ro) echo '<details class=card><summary><b>Scarica aggiornamento via HTTP / HTTPS</b></summary>'
        . '<p class=mut>Incolla il collegamento diretto allo ZIP. Preferisci HTTPS. L’aggiornamento via HTTP resta temporaneamente supportato per reti locali fidate.</p>'
        . '<form method=post action="?p=update" class="iptm-classic-form">' . fh('p=update')
        . '<input type=hidden name=action value=update_url_apply>'
        . '<label class=fl><span>URL HTTP o HTTPS dello ZIP (max 8 MiB)</span><input name=package_url type=url maxlength=1500 placeholder="http://server.lan/releases/IPTM.zip" required></label>'
        . '<label><input type=checkbox name=confirm_http_unverified value=1> Se uso HTTP, confermo di conoscere la provenienza e accetto il rischio di modifiche durante il trasferimento.</label>'
        . '<label><input type=checkbox name=confirm_unsigned value=1> Se lo ZIP è <b>non firmato</b>, confermo esplicitamente l’installazione.</label>'
        . '<label><input type=checkbox name=force value=1> Forza stessa versione o <b>downgrade</b> (richiede conferma esplicita)</label>'
        . '<p><button class=g type=submit >Scarica e installa</button></p></form></details>';
        // Local release rollback (keep last three on disk after prune).
    [$rlc, $rlo] = priv('release-list');
    $localReleases = [];
    $localDetails = [];
    if ($rlc === 0) {
        $decoded = json_decode($rlo, true);
        if (is_array($decoded) && !empty($decoded['releases']) && is_array($decoded['releases'])) {
            $localReleases = array_values(array_filter($decoded['releases'], static fn($v) => is_string($v) && preg_match('/^\d+(?:\.\d+){1,3}$/D', $v)));
        }
        if (is_array($decoded) && !empty($decoded['details']) && is_array($decoded['details'])) {
            foreach ($decoded['details'] as $row) {
                if (is_array($row) && isset($row['version']) && is_string($row['version'])) $localDetails[$row['version']] = $row;
            }
        }
    }
    echo '<div class="card"><h3>Archivi locali di ripristino</h3>';
    echo '<p class="mut">Sono elencati fino a tre archivi completi verificati. La pulizia conserva la release attiva, il ripristino precedente e le versioni ancora utilizzate.</p>';
    if (!$localReleases) {
        echo '<p class="mut">Nessuna release locale elencabile.</p>';
    } else {
        echo '<table class="tbl"><tr><th>Versione</th><th>Firma</th><th></th></tr>';
        foreach ($localReleases as $ver) {
            $current = ($ver === APP_VERSION);
            $sig = (string)($localDetails[$ver]['signature'] ?? 'unknown');
            echo '<tr><td><code>'.h($ver).'</code>'.($current ? ' <span class="b b-ACCEPT">attiva</span>' : '').'</td><td><span class="mut">'.h($sig).'</span></td><td>';
            if ($sig === 'invalid') {
                echo '<span class="msg err">Firma non verificabile: controlla la chiave e lo ZIP.</span>';
            } elseif (!$ro && !$current) {
                echo '<form method="post" class="ops" data-iptm-confirm="Ripristinare questa release? Verranno usati force e un journal di recovery.">'
                    . fh('p=update')
                    . '<input type="hidden" name="action" value="release_rollback">'
                    . '<input type="hidden" name="target_version" value="'.h($ver).'">'
                    . ($sig !== 'verified' ? '<label><input type="checkbox" name="confirm_unsigned" value="1"> Conferma ripristino non firmato</label> ' : '')
                    . '<button class="s" type="submit">Ripristina questa versione</button></form>';
            } elseif ($current) {
                echo '<span class="mut">in uso</span>';
            }
            echo '</td></tr>';
        }
        echo '</table>';
    }
    echo '</div>';
    // Optional non-destructive HTTPS enablement for lighttpd + PHP (Debian/DietPi Trixie)
    [$hc, $ho] = priv('lighttpd-https', null, ['status']);
    $hs = ($hc === 0) ? (json_decode($ho, true) ?: []) : [];
    echo '<div class="card" id="lighttpd-https"><h3>HTTPS opzionale su lighttpd (Debian/DietPi Trixie)</h3>';
    echo '<p class="mut">IPTM avvia un’istanza lighttpd separata (<code>iptm-https.service</code>) con il solo pannello PHP. Il servizio HTTP ' . h($hs['service'] ?? 'lighttpd') . ' resta attivo con la configurazione originale. Con un certificato autofirmato verifica l’impronta da console prima di accedere.</p>';
    echo '<p>lighttpd: <b>' . (!empty($hs['lighttpd_installed']) ? 'rilevato' : 'assente') . '</b> · mod_openssl: <b>' . (!empty($hs['mod_openssl_available']) ? 'disponibile' : 'assente') . '</b> · HTTPS IPTM: <b>' . (!empty($hs['iptm_https_enabled']) ? 'attivo' : 'disattivato') . '</b></p>';
    if (!$ro) {
        $bind = (string)($_SERVER['SERVER_ADDR'] ?? '127.0.0.1');
        echo '<form method="post" action="?p=update" class="iptm-classic-form">' . fh('p=update')
            . '<input type="hidden" name="action" value="lighttpd_https_plan">'
            . '<label class="fl"><span>IPv4 locale di gestione</span><input name="https_bind" value="' . h($bind) . '" maxlength="15" required></label>'
            . '<label class="fl"><span>Hostname / CN certificato</span><input name="https_hostname" value="iptm.local" maxlength="250" required></label>'
            . '<label class="fl"><span>Porta HTTPS</span><input name="https_port" type="number" min="1" max="65535" value="443"></label>'
            . '<label class="fl"><span>Modalità certificato</span><select name="https_mode"><option value="self-signed">Autofirmato locale (ECDSA P-256)</option><option value="existing-cert">Certificato/chiave esistenti su disco</option></select></label>'
            . '<label class="fl"><span>Percorso certificato (solo se esistenti)</span><input name="https_cert_path" placeholder="/etc/ssl/certs/iptm.crt"></label>'
            . '<label class="fl"><span>Percorso chiave privata chmod 600 (solo se esistenti)</span><input name="https_key_path" placeholder="/etc/ssl/private/iptm.key"></label>'
            . '<p><button class="s" type="submit">Genera anteprima HTTPS (dry-run)</button></p></form>';
        $hplan = $_SESSION['iptm_https_plan'] ?? null;
        if (is_array($hplan) && !empty($hplan['sha256'])) {
            echo '<div class="msg ok"><b>Anteprima pronta</b> — SHA-256: <code>' . h((string)$hplan['sha256']) . '</code></div>';
            echo '<pre>' . h((string)($hplan['snippet'] ?? '')) . '</pre>';
            echo '<form method="post" action="?p=update">' . fh('p=update')
                . '<input type="hidden" name="action" value="lighttpd_https_apply">'
                . '<input type="hidden" name="plan_sha256" value="' . h((string)$hplan['sha256']) . '">'
                . '<label><input type="checkbox" name="confirm_https_apply" value="1" required> Confermo backup, test <code>lighttpd -tt</code> e abilitazione HTTPS</label>'
                . ' <button class="g" type="submit">Applica HTTPS su lighttpd</button></form>';
        }
        if (!empty($hs['backups']) && !empty($_SERVER['HTTPS']) && strtolower((string)$_SERVER['HTTPS']) !== 'off') {
            echo '<p>Per disattivare HTTPS usa il pannello HTTP sulla rete di gestione oppure la console SSH. In questo modo la procedura di ripristino resta raggiungibile.</p>';
        } elseif (!empty($hs['backups']) && is_array($hs['backups'])) {
            echo '<details><summary>Rollback HTTPS lighttpd</summary>';
            foreach ($hs['backups'] as $bid) {
                if (!is_string($bid)) continue;
                echo '<form method="post" class="ops">' . fh('p=update')
                    . '<input type="hidden" name="action" value="lighttpd_https_rollback">'
                    . '<input type="hidden" name="backup_id" value="' . h($bid) . '">'
                    . '<code>' . h($bid) . '</code> <label><input type=checkbox name=confirm_rollback value=1 required> Ho accesso HTTP o console e confermo la disattivazione TLS di IPTM.</label> <button class="s" type="submit">Ripristina backup</button></form>';
            }
            echo '</details>';
        }
    }
    echo '</div>';

echo '<p class=mut>Installazioni precedenti al multi-NIC: nessuna seconda scheda richiesta per installare l’aggiornamento; configurazione WAN, DHCP, indirizzi IP e firewall conservati. Gli updater modulari supportano solo il formato nativo e verificano la unità di recupero prima di confermare il risultato. Le release successive utilizzano un archivio nativo e il journal di recovery. Nessuna regola firewall viene cambiata aprendo questa pagina.</p></div>';
    echo '<div class="card"><h3>Pulizia cartella web/releases</h3><p>Rimuove esclusivamente release obsolete verificate e non referenziate; conserva almeno le tre più recenti, la release attiva e i ripristini noti. Non cancella gli ZIP, le configurazioni o le directory non riconosciute.</p><p><a class="btn s" href="?p=update&amp;release_preview=1">Calcola anteprima pulizia release</a></p>';
    if(($_GET['release_preview']??'')==='1'){
        [$rc,$out,$err]=priv('release-cleanup',null,['preview']);$r=$rc===0?json_decode($out,true):null;
        if(!is_array($r))echo '<p class="msg err">'.h($err?:$out).'</p>';
        else{
            echo '<p>Eliminabili: '.count((array)($r['candidates']??[])).' · protette: '.count((array)($r['preserved']??[])).'</p>';
            foreach((array)($r['candidates']??[]) as $v)echo '<p>Eliminabile: <code>'.h($v).'</code></p>';
            foreach((array)($r['preserved']??[]) as $v)echo '<p>Conservata: <code>'.h($v).'</code> · '.h($r['reasons'][$v]??'riferimento o controllo non superato').'</p>';
            foreach((array)($r['unknown_preserved']??[]) as $v)echo '<p>Directory non riconosciuta conservata: <code>'.h($v).'</code></p>';
            foreach(array_merge((array)($r['errors']??[]),empty($r['reason'])?[]:[$r['reason']]) as $e)echo '<p class="msg warn">'.h($e).'</p>';
            if(!$ro&&!empty($r['candidates'])&&empty($r['errors'])&&empty($r['reason']))echo '<form method="post">'.fh('p=update').'<input type="hidden" name="action" value="release_cleanup_run"><label><input type="checkbox" name="release_cleanup_confirm" value="1" required> Confermo la rimozione delle release obsolete (nuova verifica al momento della pulizia)</label><p><button class="d">Pulisci directory release</button></p></form>';
        }
    }
    echo '<h4>Migrazione riferimenti dopo aggiornamento o rollback</h4><p class="mut">Migra le unità systemd IPTM riconosciute anche dopo rollback. Le unità di recupero DNS/QoS devono essere inattive; per osservazioni, IPFIX, notifiche, backup e retention la migrazione può sospendere temporaneamente i timer e i soli processi di telemetria già attivi, ripristinandone lo stato precedente. I job oneshot in corso devono terminare. Le configurazioni QoS persistenti possono essere adottate se i servizi sono inattivi, il watchdog è aggiornato e le proprietà CAKE/IFB e DSCP sono verificate. Le unità personalizzate, gli altri processi attivi, le dipendenze esterne e i journal di recupero restano protetti. Se una prova è in corso, ripeti l’analisi dopo il suo esito. Dopo la migrazione ricalcola la pulizia.</p><p><a class="btn s" href="?p=update&amp;release_migrate_preview=1">Analizza unità da migrare</a></p>';
    if(($_GET['release_migrate_preview']??'')==='1'){
        [$mr,$mo,$me]=priv('release-cleanup',null,['migrate-preview']);$mp=$mr===0?json_decode($mo,true):null;
        if(!is_array($mp)||!isset($mp['rows'],$mp['sha256']))echo '<p class="msg err">'.h($me?:$mo).'</p>';
        else{
            $migratable=0;
            echo '<div class="table-wrap"><table><thead><tr><th>Unità</th><th>Release</th><th>Stato</th></tr></thead><tbody>';
            foreach($mp['rows'] as $row){if(!empty($row['allowed']))$migratable++;echo '<tr><td>'.h($row['unit']??'').'</td><td>'.h($row['from']??'—').'</td><td>'.h($row['reason']??'').'</td></tr>';}
            echo '</tbody></table></div>';
            if($migratable&&!$ro)echo '<form method="post">'.fh('p=update').'<input type="hidden" name="action" value="release_cleanup_run"><input type="hidden" name="release_cleanup_mode" value="migrate"><input type="hidden" name="release_plan_sha256" value="'.h($mp['sha256']).'"><label><input type="checkbox" name="release_cleanup_confirm" value="1" required> Confermo la migrazione delle '.$migratable.' unità idonee, con backup e possibile breve pausa dei servizi di osservazione/IPFIX (nessun riavvio di DNS, VPN, firewall o QoS).</label><p><button type="submit">Migra unità idonee</button></p></form>';
        }
    }
    echo '<h4>Bonifica copie helper obsolete</h4><p class="mut">Le copie IPTM di backup possono contenere riferimenti a vecchie release. Archivia soltanto copie riconosciute, non richiamate dai servizi o processi, in una directory privata di root. Nessuna modifica all’helper in uso.</p><p><a class="btn s" href="?p=update&amp;release_archive_preview=1">Analizza copie helper obsolete</a></p>';
    if(($_GET['release_archive_preview']??'')==='1'){
        [$ar,$ao,$ae]=priv('release-cleanup',null,['archive-preview']);$ap=$ar===0?json_decode($ao,true):null;
        if(!is_array($ap)||!isset($ap['rows'],$ap['sha256']))echo '<p class="msg err">'.h($ae?:$ao).'</p>';
        else{
            $archivable=0;
            echo '<div class="table-wrap"><table><thead><tr><th>File</th><th>Versione</th><th>Stato</th></tr></thead><tbody>';
            foreach($ap['rows'] as $row){if(!empty($row['allowed']))$archivable++;echo '<tr><td>'.h($row['file']??'').'</td><td>'.h($row['version']??'—').'</td><td>'.h($row['reason']??'').(!empty($row['references'])?'<details><summary>Riferimenti</summary><ul><li>'.implode('</li><li>',array_map('h',(array)$row['references'])).'</li></ul></details>':'').'</td></tr>';}
            echo '</tbody></table></div>';
            if($archivable&&!$ro)echo '<form method="post">'.fh('p=update').'<input type="hidden" name="action" value="release_cleanup_run"><input type="hidden" name="release_cleanup_mode" value="archive"><input type="hidden" name="release_plan_sha256" value="'.h($ap['sha256']).'"><label><input type="checkbox" name="release_cleanup_confirm" value="1" required> Confermo l’archiviazione delle '.$archivable.' copie helper idonee.</label><p><button type="submit">Archivia copie helper idonee</button></p></form>';
        }
    }
    echo '<h4>Rimozione forzata per selezione</h4><p class="mut">Supera la retention delle release recenti e consente di rimuovere anche directory incomplete. Le release attive e referenziate restano protette. Dopo un rollback è possibile rimuovere esplicitamente una release superiore non referenziata se rimane almeno uno ZIP di ripristino verificato (della release stessa se integra, oppure di una versione inferiore a quella attiva). Le directory non sicure restano protette. Gli ZIP e le configurazioni non vengono cancellati.</p><p><a class="btn s" href="?p=update&amp;release_force_preview=1">Seleziona release da rimuovere</a></p>';
    if(($_GET['release_force_preview']??'')==='1') {
        [$rc,$out,$err]=priv('release-cleanup',null,['select-preview']);$plan=$rc===0?json_decode($out,true):null;
        if(!is_array($plan)||!isset($plan['rows'],$plan['sha256']))echo '<p class="msg err">'.h($err?:$out).'</p>';
        else {
            echo '<form method="post">'.fh('p=update').'<input type="hidden" name="action" value="release_cleanup_run"><input type="hidden" name="release_cleanup_mode" value="selected"><input type="hidden" name="release_plan_sha256" value="'.h($plan['sha256']).'"><div class="table-wrap"><table><thead><tr><th>Seleziona</th><th>Versione</th><th>Dimensione</th><th>Stato</th></tr></thead><tbody>';
            $eligible=0;
            foreach($plan['rows'] as $row){$v=(string)($row['version']??'');$can=!empty($row['allowed'])&&!$ro;if($can)$eligible++;
                echo '<tr><td>'.($can?'<input type="checkbox" name="release_versions[]" value="'.h($v).'" aria-label="Seleziona release '.h($v).'">':'—').'</td><td><code>'.h($v).'</code></td><td>'.(!empty($row['allowed'])?h(number_format(((int)$row['bytes'])/1048576,2)).' MiB':'—').'</td><td>'.h($row['reason']??'').(!empty($row['archive'])?' · ZIP di ripristino verificato':'').(!empty($row['references'])?'<details><summary>Riferimenti rilevati</summary><ul><li>'.implode('</li><li>',array_map('h',(array)$row['references'])).'</li></ul></details>':'').'</td></tr>';
            }
            echo '</tbody></table></div>';
            if($eligible)echo '<p class="msg warn">Rimozione definitiva delle sole directory selezionate. Seleziona esplicitamente ogni versione.</p><label><input type="checkbox" name="release_cleanup_confirm" value="1" required> Confermo la rimozione forzata delle release selezionate.</label><p><button type="submit" class="d">Rimuovi selezionate</button></p>';
            echo '</form>';
        }
    }
    echo '</div>';
    [$cr, $co, $ce] = priv('upgrade-cleanup', null, ['report']);
    $clean = $cr === 0 ? json_decode($co, true) : null;
    echo '<div class="card"><h3>Pulizia automatica post-aggiornamento</h3>';
    echo '<p class="mut">Durante ogni aggiornamento IPTM identifica le unità obsolete non più utilizzate, archivia le originali e ritira le unità inattive riconosciute. I servizi necessari, attivi o personalizzati non vengono interrotti: il rapporto evidenzia gli eventuali interventi non sicuri.</p>';
    if (is_array($clean) && !empty($clean['ok'])) {
        echo '<p>Ultimo controllo: <b>'.h((string)($clean['state']??'non eseguito')).'</b></p>';
        $ret = (array)($clean['retired']??[]);
        $arc = (array)($clean['archived']??[]);
        $pre = (array)($clean['preserved']??[]);
        $converted = (array)($clean['converted']??[]);
        echo '<p>Unità ritirate: '.count($ret).' · copie archiviate: '.count($arc).' · configurazioni convertite: '.count($converted).' · componenti protetti: '.count($pre).'</p>';
        if (!empty($clean['reason'])) echo '<p class="mut">Rinvio: '.h((string)$clean['reason']).'</p>';
        $reasons=(array)($clean['preserved_reasons']??[]);
        $supported=(array)($clean['current']??[]);
        if($supported){echo '<p class="mut">'.count($supported).' unità supportate conservate; non sono residui da eliminare.</p>';foreach($supported as $unit)unset($reasons[$unit]);}
        if ($reasons) {
            echo '<details class="iptm-cleanup-residuals"><summary>Unità ancora necessarie o non ritirabili ('.count($reasons).')</summary><ul>';
            foreach (array_slice($reasons,0,48,true) as $unit=>$why) echo '<li><code>'.h((string)$unit).'</code> — '.h((string)$why).'</li>';
            echo '</ul></details>';
        }
        if (!empty($clean['snapshot'])) echo '<p class="mut">Snapshot protetto: <code>'.h((string)$clean['snapshot']).'</code></p>';
    } else echo '<p class="mut">Nessun rapporto disponibile; il primo aggiornamento nativo genera il rapporto.</p>';
    echo '<p><a class="btn s" href="?p=update&amp;cleanup_preview=1">Anteprima bonifica software e servizi</a></p>';
    if (($_GET['cleanup_preview']??'')==='1') {
        [$cc,$oo,$ee]=priv('upgrade-cleanup',null,['scan']);$plan=$cc===0?json_decode($oo,true):null;
        if (!is_array($plan)||empty($plan['ok'])) echo '<p class="msg err">'.h($ee?:$oo).'</p>';
        else {
            $count=iptm_cleanup_plan_view($plan);
            if (!empty($plan['blocked'])) { /* shared rendering explains the blocker */ }
            elseif (!$ro && $count>0 && preg_match('/^[a-f0-9]{64}$/D',(string)($plan['sha256']??''))) echo '<form method="post" class="iptm-cleanup-actions">'.fh('p=update&cleanup_preview=1').'<input type="hidden" name="cleanup_sha256" value="'.h($plan['sha256']).'"><label><input type="checkbox" name="cleanup_confirm" value="1" required> Confermo la bonifica e il backup dei componenti elencati</label><button type="submit" class="d" name="action" value="upgrade_cleanup_run">Esegui bonifica verificata</button></form>';
            else echo '<p>Nessun intervento confermabile.</p>';
        }
    }
    echo '</div>';
    echo '<div class=card><h3>Configurazione di avvio (non toccata dagli aggiornamenti)</h3><p class=mut>Per cambiarla crea <code>' . h(WEB_CONF) . '</code>, ad esempio <code>{"ALLOWED_NETS":["192.168.1.0/24"],"ROLLBACK_SECS":120}</code>. Chiavi ammesse: ALLOWED_NETS, ALLOWED_NETS6, ROLLBACK_SECS, MIN_PW, IDLE_SECS, DATA_DIR, RULES_FILE, HELPER, BIN_IP, BIN_SUDO. Se ALLOWED_NETS manca, la console accetta solo loopback e i prefissi privati o CGNAT presenti sulle interfacce (IPv6: solo ULA, non fe80 e non tutto fc00::/7). Se ip non è eseguibile, resta solo il loopback. Prima di ogni aggiornamento viene salvata anche una copia di impostazioni, utenti e bozza in <code>' . h(DATA_DIR) . '/backups/pre-update-*</code>.</p><table>'
        . '<tr><td>File personalizzato</td><td>' . (is_file(WEB_CONF) ? '✔ presente' : 'non presente (valori predefiniti)') . '</td></tr>'
        . '<tr><td>ALLOWED_NETS</td><td><code>' . h(implode(', ', ALLOWED_NETS)) . '</code></td></tr><tr><td>ROLLBACK_SECS</td><td>' . ROLLBACK_SECS . '</td></tr><tr><td>IDLE_SECS</td><td>' . IDLE_SECS . '</td></tr><tr><td>MIN_PW</td><td>' . MIN_PW . '</td></tr><tr><td>DATA_DIR</td><td><code>' . h(DATA_DIR) . '</code></td></tr></table></div>';
    if ($bk) { echo '<div class=card><h3>Copie della versione precedente</h3><p class=mut>Per tornare indietro via SSH: copia il file scelto in <code>' . h((string)($_SERVER['SCRIPT_FILENAME'] ?? '/var/www/html/iptables-manager.php')) . '</code>.</p><ul>'; foreach (array_slice($bk, 0, 3) as $f) echo '<li><code>' . h($f) . '</code></li>'; echo '</ul></div>'; }
}

function pg_manual() {   // analisi delle regole manuali: conversione verificata in opzioni esistenti o nuove opzioni personalizzate
    global $M; $S = S_get();
    try { $A = manual_analyze($M, $S); } catch (RuntimeException $e) {
        iptm_view_start('Regole manuali: analisi e conversione'); iptm_view_error('Analisi non disponibile: '. $e->getMessage());
        echo '<p>Verifica i parametri della bozza. Nessuna conversione è stata eseguita.</p><a class="btn s" href="?p=security">Controlla protezioni</a> <a class="btn s" href="?p=rules">Consulta regole</a>'; iptm_view_end(); return;
    } $ro = ($_SESSION['role'] ?? 'viewer') === 'viewer'; $R = $A['rules'];
    $by = fn(string $c) => array_filter($R, fn($r) => $r['cat'] === $c); $nOpt = count($A['opts']) ? array_sum(array_map(fn($o) => count($o['rows']), $A['opts'])) : 0;
    $rowsOpt = $by('option'); $clean = $by('clean'); $keep = $by('keep'); $ex = array_filter($A['groups'], fn($g) => $g['exact']); $nEx = array_sum(array_map(fn($g) => count($g['rows']), $ex));
    echo '<div class=card><h2>Regole manuali: analisi e conversione</h2>';
    if (!$A['total']) echo '<p>✅ Non ci sono regole manuali: tutto il firewall è gestito da opzioni.</p>';
    else echo '<p>Nella bozza ci sono <b>' . $A['total'] . '</b> regole scritte a mano (fuori dai blocchi gestiti). <b>' . ($nOpt + count($rowsOpt)) . '</b> si possono sostituire con opzioni già presenti, <b>' . $nEx . '</b> diventare nuove opzioni personalizzate, <b>' . count($clean) . '</b> eliminare perché inutili, <b>' . count($keep) . '</b> restano manuali.</p>'
        . '<p class=mut>Ogni proposta è <b>provata</b>: la bozza viene rigenerata e il comportamento confrontato con quello attuale. Le voci «esatte» non cambiano il comportamento del firewall. Nulla viene applicato finché non premi <b>Applica</b>.</p>';
    if (!empty($A['partial'])) echo '<div class="msg err">Analisi parziale: troppe regole per verificarle tutte in pochi secondi. <b>Converti le voci esatte proposte</b>, poi ricarica: l\'analisi riparte sulle restanti. Docker/CrowdSec/IOT restano manuali di proposito.</div>' . '<p><form method=post>' . fh('p=manual') . '<input type=hidden name=action value=manual_convert_exact_all><button class=g>🔁 Converti tutte le esatte di questo passaggio</button></form></p>';
    if ($A['drift']) echo '<div class="msg err">I blocchi generati nella bozza non coincidono con le impostazioni (modificati a mano?): la conversione li rigenera dalle impostazioni.</div>';
    if (!$ro && $A['total']) {
        echo '<form method=post>' . fh('p=manual') . '<input type=hidden name=action value=manual_convert>';
        echo '<p><button type=button class=s data-iptm-bulk="manual-on">Seleziona tutto</button> <button type=button class=s data-iptm-bulk="manual-off">Nessuna</button></p>';
        if ($A['opts'] || $rowsOpt) {
            echo '<h3>Sostituibili con opzioni già presenti</h3><table>';
            foreach ($A['opts'] as $o) echo '<tr><td><input type=checkbox class=mcb name="sel[]" value="' . h($o['id']) . '" checked></td><td><b>Opzione «' . h(implode(' · ', $o['titles'])) . '»</b> <small class=mut>(' . h($o['opt']) . ')</small><br><small class=mut>sostituisce ' . count($o['rows']) . ' regole: ' . h(implode(' ; ', array_slice($o['rows'], 0, 3))) . (count($o['rows']) > 3 ? ' …' : '') . '</small></td><td><span class="b b-ACCEPT">esatta</span></td></tr>';
            foreach ($rowsOpt as $r) echo '<tr><td><input type=checkbox class=mcb name="sel[]" value="' . h($r['key']) . '" checked></td><td><code>' . h($r['raw']) . '</code></td><td>' . h($r['why']) . ' <span class="b b-ACCEPT">esatta</span></td></tr>';
            echo '</table>';
        }
        if ($A['groups']) {
            echo '<h3>Da trasformare in nuove opzioni personalizzate</h3><p class=mut>Diventano opzioni con un nome, attivabili e disattivabili come le altre. Puoi rinominarle.</p>';
            foreach ($A['groups'] as $g) {
                echo '<div class=card data-iptm-layout="ui-735cd1f81a"><label><input type=checkbox class=mcb name="sel[]" value="' . h($g['id']) . '"' . ($g['exact'] ? ' checked' : '') . '> <b>Crea opzione</b></label> <input name="cname[' . h($g['id']) . ']" value="' . h($g['name']) . '" maxlength=60 data-iptm-layout="ui-45435946ea"> '
                    . ($g['exact'] ? '<span class="b b-ACCEPT">esatta</span>' : '<span class="b b-DROP">non equivalente</span> <small class=mut>l\'ordine di valutazione cambierebbe: selezionabile solo con «forza»</small>') . '<pre data-iptm-layout="ui-9724a43609">' . h(implode("\n", array_map(fn($r) => $r['t'] . ' ' . $r['raw'], $g['rows']))) . '</pre></div>';
            }
        }
        if ($clean) { echo '<h3>Da eliminare (nessun effetto)</h3><table>'; foreach ($clean as $r) echo '<tr><td><input type=checkbox class=mcb name="sel[]" value="' . h($r['key']) . '" checked></td><td><code>' . h($r['raw']) . '</code></td><td>' . h($r['why']) . '</td></tr>'; echo '</table>'; }
        if ($keep) { echo '<h3>Restano manuali</h3><table>'; foreach ($keep as $r) echo '<tr><td>🔒</td><td><code>' . h($r['raw']) . '</code></td><td>' . h($r['why']) . '</td></tr>'; echo '</table>'; }
        echo '<p><label><input type=checkbox name=force value=1> forza anche se il comportamento cambia (poi controlla le differenze in «Applica»)</label></p><p><button class=g>🔁 Converti le voci selezionate nella bozza</button></p></form>';
    }
    echo '</div>';
    if ($A['findings']) {
        echo '<div class=card><h3>Controlli di qualità sulle regole manuali</h3><table>'; $ic = ['bad' => '⛔', 'warn' => '⚠️', 'info' => 'ℹ️'];
        foreach ($A['findings'] as [$r, $lv, $tx]) echo '<tr><td>' . $ic[$lv] . '</td><td><code>' . h($r['t'] . ' ' . $r['raw']) . '</code></td><td>' . h($tx) . '</td></tr>';
        echo '</table></div>';
    }
    $co = $S['custom_opts'] ?? [];
    echo '<div class=card><h3>Opzioni personalizzate (' . count($co) . ')</h3>';
    if (!$co) echo '<p class=mut>Nessuna ancora. Si creano dall\'analisi qui sopra o inserendo direttamente le regole.</p>';
    else {
        echo '<table>';
        foreach ($co as $c) {
            $f = fn(string $act, string $lbl, string $cls = 's', string $cf = '') => '<form method=post style="display:inline">' . fh('p=manual') . '<input type=hidden name=action value=' . $act . '><input type=hidden name=id value="' . h($c['id']) . '"><button class="' . $cls . '"' . ($cf ? '' : '') . '>' . $lbl . '</button></form> ';
            echo '<tr><td>' . (!empty($c['on']) ? '<span class="b b-ACCEPT">attiva</span>' : '<span class="b b-jump">spenta</span>') . '</td><td><b>' . h($c['name']) . '</b><br><small class=mut>' . count($c['rules'] ?? []) . ' regole · posizione: ' . h(str_starts_with((string)$c['an'], 'rk:') ? 'dopo la regola precedente' : ['top' => 'in cima', 'est' => 'dopo le connessioni stabilite', 'end' => 'in fondo'][$c['an']] ?? $c['an']) . '</small><details><summary>regole</summary><pre data-iptm-layout="ui-092af903b2">' . h(implode("\n", array_map(fn($r) => $r['t'] . ' ' . $r['r'], $c['rules'] ?? []))) . '</pre></details></td><td>'
                . ($ro ? '' : $f('copt_toggle', !empty($c['on']) ? 'Spegni' : 'Attiva') . $f('copt_unmanage', 'Riporta a manuali', 's', 'Le regole tornano manuali e l\\\'opzione sparisce. Continuare?') . $f('copt_delete', 'Elimina', 'd', 'Eliminare l\\\'opzione e le sue regole dalla bozza?')) . '</td></tr>';
        }
        echo '</table>';
    }
    if (!$ro) echo '<details><summary>➕ Crea una nuova opzione inserendo le regole</summary><form method=post class=row>' . fh('p=manual') . '<input type=hidden name=action value=copt_add>'
        . '<label class=fl><span>Nome</span><input name=name required maxlength=60 placeholder="es. Accesso Plex dalla LAN"></label>'
        . '<label class=fl><span>Posizione</span><select name=an><option value=end>in fondo (prima della regola finale)</option><option value=est>dopo le connessioni stabilite</option><option value=top>in cima</option></select></label>'
        . '<label class=fl data-iptm-layout="ui-f11255a2fc"><span>Regole (una per riga: «-A INPUT …» oppure «nat -A PREROUTING …»)</span><textarea name=rules rows=5 required data-iptm-layout="ui-32ced6304d" placeholder="-A INPUT -s 192.168.1.0/24 -p tcp --dport 32400 -j ACCEPT"></textarea></label>'
        . '<button class=g>Crea opzione</button></form></details>';
    echo '</div>';
}

/** Offline, non-authoritative IP context: no DNS, whois or geolocation queries. */
function iptm_ip_context_label(string $ip, array $lanCidrs = [], array $known = []): string {
    $addr = explode('/', trim($ip), 2)[0];
    if (!filter_var($addr, FILTER_VALIDATE_IP)) return 'Indirizzo non valido';
    $v4 = filter_var($addr, FILTER_VALIDATE_IP, FILTER_FLAG_IPV4) !== false;
    $lan = false;
    foreach ($lanCidrs as $cidr) {
        if (!is_string($cidr) || !str_contains($cidr, '/')) continue;
        [$net, $mask] = explode('/', $cidr, 2);
        if (!ctype_digit($mask) || (int)$mask > ($v4 ? 32 : 128)) continue;
        $a = @inet_pton($addr); $n = @inet_pton($net);
        if ($a === false || $n === false || strlen($a) !== strlen($n)) continue;
        $bits = (int)$mask; $bytes = intdiv($bits, 8); $rest = $bits % 8;
        if (substr($a, 0, $bytes) === substr($n, 0, $bytes)
            && (!$rest || ((ord($a[$bytes]) ^ ord($n[$bytes])) & (255 << (8-$rest))) === 0)) { $lan = true; break; }
    }
    $row = $known[$addr] ?? null;
    if (is_array($row) && !empty($row['mac'])) $lan = true;
    if ($lan) {
        $vendor = trim((string)($row['vendor'] ?? ''));
        $vendor = ($vendor !== '' && strtolower($vendor) !== 'sconosciuto') ? $vendor : 'vendor non presente nel database';
        $name = trim((string)($row['name'] ?? ''));
        return 'LAN · '.(trim((string)($row['kind']??''))!==''?(['iot'=>'IoT','trusted'=>'Dispositivo fidato','guest'=>'Ospite','unknown'=>'Non classificato'][$row['kind']]??'Dispositivo').' · ':'').$vendor.($name !== '' ? ' · '.$name : '');
    }
    if ($v4) {
        // Compare packed prefixes: reliable on 32-bit DietPi/i386 too.
        $packed=inet_pton($addr);
        $matches=static function (string $network, int $bits) use ($packed): bool {
            $bytes=inet_pton($network); $whole=intdiv($bits,8); $rest=$bits%8;
            return $bytes!==false && substr($packed,0,$whole)===substr($bytes,0,$whole)
                && (!$rest || ((ord($packed[$whole])^ord($bytes[$whole])) & (255 << (8-$rest)))===0);
        };
        if ($matches('127.0.0.0',8)) return 'Loopback locale';
        if ($matches('169.254.0.0',16)) return 'Link-local IPv4';
        if ($matches('10.0.0.0',8) || $matches('172.16.0.0',12) || $matches('192.168.0.0',16)) return 'Rete privata · fuori dalle LAN configurate';
        if ($matches('100.64.0.0',10)) return 'Indirizzo CGNAT del provider';
        if ($matches('224.0.0.0',4)) return 'Indirizzo multicast/riservato';
        if ($matches('192.0.2.0',24) || $matches('198.51.100.0',24) || $matches('203.0.113.0',24)) return 'Indirizzo di documentazione';
        return 'Internet · vendor non identificabile da IP';
    }
    $bytes = inet_pton($addr);
    if ($addr === '::1') return 'Loopback locale IPv6';
    if ((ord($bytes[0]) & 0xfe) === 0xfc) return 'IPv6 privato ULA · fuori dalle LAN configurate';
    if (ord($bytes[0]) === 0xfe && (ord($bytes[1]) & 0xc0) === 0x80) return 'IPv6 link-local';
    if (ord($bytes[0]) === 0xff) return 'IPv6 multicast';
    return 'Internet IPv6 · vendor non identificabile da IP';
}
/** Resolve vendors only from local ARP/lease and the existing offline IEEE OUI DB. */
function iptm_ip_context_inventory(): array {
    static $cache=null;
    if ($cache !== null) return $cache;
    $cache=[];
    $classes=(array)(S_get()['iot_devices']??[]);
    $inventory=iptm_security_read('mac-inventory');
    $vendors=[];
    foreach ((array)($inventory['devices'] ?? []) as $d) {
        if (!is_array($d)) continue;
        $vendor=(string)($d['vendor'] ?? '');
        foreach ((array)($d['addresses'] ?? []) as $ip) {
            if (is_string($ip) && filter_var($ip, FILTER_VALIDATE_IP)) $cache[$ip]=['mac'=>(string)($d['mac']??''),'vendor'=>$vendor,'kind'=>$classes[strtolower((string)($d['mac']??''))]??'unknown'];
        }
        $mac=strtolower((string)($d['mac']??''));
        if (preg_match('/^(?:[0-9a-f]{2}:){5}[0-9a-f]{2}$/D', $mac)) $vendors[$mac]=$vendor;
    }
    foreach (devices() as $d) {
        $ip=(string)($d['ip']??''); $mac=strtolower((string)($d['mac']??''));
        if (!filter_var($ip, FILTER_VALIDATE_IP)) continue;
        $cache[$ip]=['mac'=>$mac,'vendor'=>$vendors[$mac]??($cache[$ip]['vendor']??''),'name'=>(string)($d['name']??''),'kind'=>$classes[$mac]??'unknown'];
    }
    return $cache;
}
function iptm_ip_html(string $ip, string $port=''): string {
    $ip=trim($ip);
    if ($ip==='') return '<span class=mut>non rilevato</span>';
    static $lan=null;
    if ($lan===null) {
        $setting=S_get(); $nets=$setting['lan_nets']??''; $lan=is_array($nets)?$nets:(preg_split('/[\s,;]+/',trim((string)$nets)) ?: []);
    }
    // Only private/local addresses need a MAC vendor lookup; public IP never goes online.
    $context=iptm_ip_context_label($ip,$lan,[]);
    if (!str_starts_with($context,'Internet') && !str_starts_with($context,'Indirizzo di documentazione')) {
        $context=iptm_ip_context_label($ip,$lan,iptm_ip_context_inventory());
    }
    return '<span class="iptm-ip-context"><code>'.h($ip.$port).'</code><small>'.h($context).'</small></span>';
}

function pg_conns() {
    [$c, $o, $e] = priv('conns'); echo '<div class=card><h2>Connessioni attive</h2>';
    if ($c) { echo '<p class=mut>Non leggibili (serve il modulo nf_conntrack): ' . h($e) . '</p></div>'; return; }
    if(($_SESSION['role']??'viewer')==='admin'){
        echo '<p><a class="btn s" href="?dl=ipfix-snapshot">Esporta campione IPFIX v10</a> <span class="mut">Contiene IP e porte delle tuple originali TCP/UDP. Trasferire solo su rete di gestione fidata. Non è uno storico continuo e non sommare contatori di campioni successivi.</span></p>';
        echo '<details><summary>Ricevitore IPFIX locale (facoltativo)</summary>';
        try{
            $raw=iptm_read_local_state(DATA_DIR.'/ipfix-receiver.json',262144,true);
            $report=$raw===null?null:json_decode($raw,true,32,JSON_THROW_ON_ERROR);
            if(!is_array($report)||!in_array($report['format']??null,['iptm-ipfix-summary-v1','iptm-ipfix-summary-v2'],true)||!is_int($report['at']??null)||!is_array($report['minutes']??null))throw new RuntimeException();
            $age=time()-$report['at'];echo '<p>Ultimo aggiornamento: '.h(date('c',$report['at'])).'. '.($age<0||$age>90?'Dati non recenti: servizio non verificato.':'Dati recenti; non prova di recapito completo.').'</p>';
            $rows=[];foreach(array_slice($report['minutes'],-60) as $r){if(is_array($r)&&in_array(count($r),[5,6],true)&&count(array_filter($r,'is_int'))===count($r))$rows[]=[date('H:i',(int)$r[0]),$r[1],$r[2],$r[3],$r[4],$r[5]??0];}
            if($rows)iptm_view_table(['Ora locale','Messaggi','Record','Senza accounting','Discontinuità sequenza','Record chiusura'],$rows,'Ultimi 60 intervalli osservati');
        }catch(Throwable $e){echo '<p>Ricevitore non disponibile o non abilitato.</p>';}
        echo '<p class="mut">UDP 127.0.0.1:4739, template snapshot IPTM 256–259 e chiusure 260–263, aggregati per minuto per 24 ore. Nessun IP o porta archiviati. UDP locale non autenticato; discontinuità non equivalgono a perdita certa. Attivazione da console; Il servizio exporter separato può osservare le chiusure conntrack; non è accounting garantito.</p></details>';
        echo '<details><summary>Ricevitore interoperabile IPFIX / NetFlow v9</summary>';
        try {
            $raw=iptm_read_local_state(DATA_DIR.'/flow-interop.json',262144,true);
            $report=$raw===null?null:json_decode($raw,true,32,JSON_THROW_ON_ERROR);
            if(!is_array($report)||($report['format']??null)!=='iptm-flow-interop-v1'||!is_int($report['at']??null)||!is_array($report['minutes']??null))throw new RuntimeException();
            $age=time()-$report['at'];echo '<p>Ultimo aggiornamento: '.h(date('c',$report['at'])).'. '.($age<0||$age>90?'Dati non recenti.':'Dati recenti; consegna non garantita.').'</p>';
            $rows=[];foreach(array_slice($report['minutes'],-60) as $r){if(is_array($r)&&array_is_list($r)&&count($r)===5&&count(array_filter($r,'is_int'))===5&&min($r)>=0)$rows[]=[date('H:i',$r[0]),$r[1],$r[2],$r[3],$r[4]];}
            if($rows)iptm_view_table(['Ora locale','Messaggi','Record IPFIX','Record NetFlow v9','Discontinuità'],$rows,'Ultimi 60 intervalli interoperabili');
        }catch(Throwable $e){echo '<p>Ricevitore interoperabile non disponibile o non abilitato.</p>';}
        echo '<p class="mut">UDP locale 127.0.0.1:4740, servizio separato facoltativo. Solo template dati ordinari, aggregati per minuto; nessun indirizzo o payload conservato. Non è contabilità, non espone una porta WAN.</p></details>';
        echo '<details'.(($_GET['tuple_audit']??null)==='1'?' open':'').'><summary>Analisi tuple originali e risposte (NAT)</summary><form method="get" class="ops"><input type="hidden" name="p" value="conns"><input type="hidden" name="tuple_audit" value="1"><label>Filtra IP in entrambe le tuple <input name="tuple_ip" maxlength="80" value="'.h(is_string($_GET['tuple_ip']??'')?substr($_GET['tuple_ip']??'',0,80):'').'"></label><button>Analizza campione</button></form>';
        if(($_GET['tuple_audit']??null)==='1'){
            try{
                $ip=$_GET['tuple_ip']??'';if(!is_string($ip)||strlen($ip)>80)throw new InvalidArgumentException('Filtro IP non valido.');
                $r=iptm_flow_tuple_observations($o,trim($ip));
                echo '<p>'.(int)$r['matched'].' tuple complete corrispondenti su '.(int)$r['valid'].' TCP/UDP valide; '.(int)$r['translated'].' con differenze di traduzione, '.(int)$r['unknown'].' con byte non disponibili, '.(int)$r['skipped'].' righe TCP/UDP incomplete o non interpretabili.</p>';
                if($r['rows'])iptm_view_table(['Protocollo','Origine','Destinazione','Origine risposta','Destinazione risposta','Differenza compatibile con NAT','Byte originale','Byte risposta'],$r['rows'],'Prime 100 tuple');
                echo '<p class="mut">Confronto delle tuple del campione conntrack, non attribuzione certa a una regola NAT. Non comprende flussi già scaduti e non archivia dati.</p>';
            }catch(Throwable $e){iptm_view_error('Analisi tuple non disponibile: filtro o campione non valido.');}
        }
        echo '</details>';
    }
    $cn = conn_parse($o);
    try{$filters=iptm_conn_filters($_GET);$filtered=iptm_conn_filtered($cn,$filters);}catch(InvalidArgumentException $e){iptm_view_error($e->getMessage());echo '<p><a href="?p=conns">Azzera filtri</a></p></div>';return;}
    $by = []; $src = []; foreach ($cn as $x) { $by[$x['proto'] . ($x['state'] ? '/' . $x['state'] : '')] = ($by[$x['proto'] . ($x['state'] ? '/' . $x['state'] : '')] ?? 0) + 1; $src[$x['src']] = ($src[$x['src']] ?? 0) + 1; } arsort($by); arsort($src); $tb = []; foreach ($cn as $x) $tb[$x['src']] = ($tb[$x['src']] ?? 0) + (int)$x['bytes']; arsort($tb);
    echo '<p class=mut>' . count($cn) . ' connessioni. ' . implode(' · ', array_map(fn($k, $v) => h($k) . ' <b>' . $v . '</b>', array_keys($by), $by)) . '</p><div class=iptm-stat-sources><div class=card><h3>Origini più attive</h3><table class=iptm-conns-summary><thead><tr><th scope=col>Dispositivo / origine</th><th scope=col>Conn.</th><th scope=col>Azioni</th></tr></thead><tbody>';
    foreach (array_slice($src, 0, 8, true) as $k => $v) echo '<tr><td>' . iptm_ip_html((string)$k) . '</td><td>' . $v . '</td><td>' . blk_btn($k, 'p=conns') . '</td></tr>'; echo '</tbody></table></div><div class=card><h3>Più traffico (origine)</h3><table class=iptm-conns-summary><thead><tr><th scope=col>Dispositivo / origine</th><th scope=col>Traffico</th></tr></thead><tbody>'; foreach (array_slice($tb, 0, 8, true) as $k => $v) echo '<tr><td>' . iptm_ip_html((string)$k) . '</td><td>' . hb((int)$v) . '</td></tr>'; echo '</tbody></table><p class=mut>Richiede la contabilità conntrack (Hardening kernel).</p></div></div>
<form method=get class="iptm-workspace-form"><input type=hidden name=p value=conns><div class=row>' . '<label class=fl><span>Famiglia</span>'.sel('ct_family',[''=>'Tutte','4'=>'IPv4','6'=>'IPv6'],$filters['family']).'</label>' . '<label class=fl><span>IP origine o destinazione</span><input name=ct_ip value="'.h($filters['ip']).'"></label><label class=fl><span>Protocollo</span><input name=ct_proto value="'.h($filters['proto']).'"></label><label class=fl><span>Porta</span><input name=ct_port inputmode=numeric value="'.h($filters['port']).'"></label><label class=fl><span>Stato</span><input name=ct_state value="'.h($filters['state']).'"></label></div><div class=ops><button type=submit>Filtra campione</button><a class="btn s" href="?p=conns">Azzera</a></div></form><p class=mut>'.(int)$filtered['total'].' corrispondenze su '.count($cn).' righe lette; non costituisce un conteggio garantito dell’intera tabella kernel. I riepiloghi sopra riguardano il campione non filtrato.</p><div class="iptm-conns-scroll" data-iptm-layout="scroll" role="region" aria-label="Elenco connessioni" tabindex="0"><table id="ctab" class="iptm-conns-table"><colgroup><col class="ct-proto"><col class="ct-state"><col class="ct-source"><col class="ct-dest"><col class="ct-traffic"><col class="ct-ttl"><col class="ct-actions"></colgroup><thead><tr><th scope=col>Proto</th><th scope=col>Stato</th><th scope=col>Origine</th><th scope=col>Destinazione</th><th scope=col>Traffico</th><th scope=col>TTL</th><th scope=col>Azioni</th></tr></thead><tbody>';
    foreach ($filtered['rows'] as $x) echo '<tr><td data-label="Proto" class="ct-proto">' . h($x['proto']) . '</td><td data-label="Stato" class="ct-state">' . h($x['state']) . '</td><td data-label="Origine" class="ct-source">' . iptm_ip_html((string)$x['src'], $x['sport'] !== '' ? ':'.$x['sport'] : '') . '</td><td data-label="Destinazione" class="ct-dest">' . iptm_ip_html((string)$x['dst'], $x['dport'] !== '' ? ':'.$x['dport'] : '') . '</td><td data-label="Traffico" class="ct-traffic">' . hb($x['bytes']) . '</td><td data-label="TTL" class="ct-ttl">' . h((string)$x['ttl']) . 's</td><td data-label="Azioni" class="ct-actions"><div class="ops iptm-conns-actions">
<form method=post>' . fh('p=conns') . '<input type=hidden name=action value=conn_kill>' . implode('', array_map(fn($k) => '<input type=hidden name=' . $k . ' value="' . h($x[$k]) . '">', ['proto', 'src', 'dst', 'sport', 'dport'])) . '<button class="s sm" title="Chiudi questa connessione" aria-label="Chiudi questa connessione">Chiudi</button></form>' . blk_btn($x['src'], 'p=conns') . '</div></td></tr>';
    echo '</tbody></table></div>';
    $params=['ct_family'=>$filters['family'],'ct_ip'=>$filters['ip'],'ct_proto'=>$filters['proto'],'ct_port'=>$filters['port'],'ct_state'=>$filters['state']];
    echo '<nav class=ops aria-label="Pagine connessioni"><span>Pagina '.(int)$filtered['page'].' di '.(int)$filtered['pages'].'</span>';
    foreach([-1=>'Precedente',1=>'Successiva'] as $delta=>$label){$next=$filtered['page']+$delta;if($next>=1&&$next<=$filtered['pages'])echo '<a class="btn s" href="?'.h(http_build_query(['p'=>'conns','ct_page'=>$next]+$params)).'">'.h($label).'</a>';}
    echo '</nav></div>';
}
/**
 * One logical device per MAC across IEEE/neighbor inventory and DHCP/ARP leases.
 * Never merge distinct MACs merely because a stale DHCP lease reuses an IP.
 * MAC-less records remain separate IP rows (no inferred vendor or classification).
 * Pure: suitable for regression tests without kernel/privileged commands.
 */
function iptm_devices_unified(array $inventory, array $network, array $classifications): array {
    $rows = [];
    $mac_key = static function ($raw): string {
        if (!is_string($raw)) return '';
        $mac = strtolower(str_replace('-', ':', trim($raw)));
        if (!preg_match('/^(?:[0-9a-f]{2}:){5}[0-9a-f]{2}$/D', $mac)) return '';
        if ($mac === '00:00:00:00:00:00' || (hexdec(substr($mac, 0, 2)) & 1)) return '';
        return $mac;
    };
    $ensure = static function (string $key, string $mac) use (&$rows): void {
        if (!isset($rows[$key])) $rows[$key] = [
            'mac' => $mac, 'ips' => [], 'names' => [], 'interfaces' => [],
            'states' => [], 'vendor' => '', 'iot_vendor_hint' => false,
            'locally_administered' => false, 'has_inventory' => false,
        ];
    };
    $append = static function (array &$items, $value): void {
        if (!is_string($value)) return;
        $value = trim($value);
        if ($value !== '' && !in_array($value, $items, true)) $items[] = $value;
    };
    foreach ($inventory as $item) {
        if (!is_array($item)) continue;
        $mac = $mac_key($item['mac'] ?? null);
        if ($mac === '') continue;
        $key = 'mac:' . $mac;
        $ensure($key, $mac);
        $row = &$rows[$key];
        foreach ((array)($item['addresses'] ?? []) as $ip) $append($row['ips'], $ip);
        foreach ((array)($item['interfaces'] ?? []) as $interface) $append($row['interfaces'], $interface);
        $row['vendor'] = is_string($item['vendor'] ?? null) ? trim($item['vendor']) : '';
        $row['iot_vendor_hint'] = !empty($item['iot_vendor_hint']);
        $row['locally_administered'] = !empty($item['locally_administered']);
        $row['has_inventory'] = true;
        unset($row);
    }
    foreach ($network as $item) {
        if (!is_array($item)) continue;
        $ip = is_string($item['ip'] ?? null) ? trim($item['ip']) : '';
        $mac = $mac_key($item['mac'] ?? null);
        // Never invent a MAC; an unrecognized address gets its own record.
        if ($ip === '' && $mac === '') continue;
        $key = $mac !== '' ? 'mac:' . $mac : 'ip:' . $ip;
        $ensure($key, $mac);
        $row = &$rows[$key];
        $append($row['ips'], $ip);
        $append($row['names'], $item['name'] ?? '');
        $append($row['interfaces'], $item['if'] ?? '');
        $append($row['states'], $item['st'] ?? '');
        unset($row);
    }
    $classified = [];
    foreach ($classifications as $mac => $kind) {
        $key = $mac_key($mac);
        if ($key !== '' && in_array($kind, ['iot','trusted','guest','unknown'], true)) $classified[$key] = $kind;
    }
    foreach ($rows as &$row) {
        $row['kind'] = $row['mac'] !== '' ? ($classified[$row['mac']] ?? 'unknown') : 'unknown';
        // A complete MAC-only record is displayed even without DHCP/ARP data.
        sort($row['ips'], SORT_NATURAL);
    }
    unset($row);
    $rows = array_values($rows);
    usort($rows, static function (array $left, array $right): int {
        $la = $left['ips'][0] ?? ''; $ra = $right['ips'][0] ?? '';
        if ($la === '') return $ra === '' ? strcmp($left['mac'], $right['mac']) : 1;
        if ($ra === '') return -1;
        $li = filter_var($la, FILTER_VALIDATE_IP, FILTER_FLAG_IPV4) ? ip2long($la) : false;
        $ri = filter_var($ra, FILTER_VALIDATE_IP, FILTER_FLAG_IPV4) ? ip2long($ra) : false;
        if ($li !== false && $ri !== false) {
            $cmp = ($li & 0xffffffff) <=> ($ri & 0xffffffff);
            if ($cmp) return $cmp;
        }
        return strnatcasecmp($la, $ra) ?: strcmp($left['mac'], $right['mac']);
    });
    return $rows;
}

/** Compare observed claims, not device identity. A conflict can be a stale lease. */
function iptm_device_conflicts(array $rows,int $limit=100): array {
    $byIp=[];$unknown=[];$limit=max(1,min(200,$limit));
    foreach($rows as $row){
        $mac=$row['mac']??'';
        if(!is_string($mac)||!preg_match('/^(?:[0-9a-f]{2}:){5}[0-9a-f]{2}$/D',$mac))continue;
        if(($row['kind']??'unknown')==='unknown'&&count($unknown)<$limit)$unknown[]=[$mac,implode(', ',(array)($row['ips']??[])),implode(', ',(array)($row['interfaces']??[]))];
        foreach((array)($row['ips']??[]) as $ip){
            if(!is_string($ip)||!filter_var($ip,FILTER_VALIDATE_IP))continue;
            $ip=inet_ntop(inet_pton($ip));
            // Link-local IPv6 is interface-scoped; the merged inventory does not
            // reliably associate each address with its interface.
            if(str_contains($ip,':')&&str_starts_with(bin2hex(inet_pton($ip)),'fe')&&(ord(inet_pton($ip)[1])&0xc0)===0x80)continue;
            $byIp[$ip][$mac]=true;
        }
    }
    $conflicts=[];$count=0;
    foreach($byIp as $ip=>$macs)if(count($macs)>1){$count++;if(count($conflicts)<$limit)$conflicts[]=[$ip,implode(', ',array_keys($macs))];}
    return ['conflicts'=>$conflicts,'total'=>$count,'unknown'=>$unknown];
}

function pg_devices() {
    $inventory = iptm_security_read('mac-inventory');
    $state = S_get();
    $admin = (($_SESSION['role'] ?? 'viewer') === 'admin');
    $rows = iptm_devices_unified(
        !empty($inventory['ok']) ? (array)($inventory['devices'] ?? []) : [],
        devices(), (array)($state['iot_devices'] ?? [])
    );
    $classLabels = ['unknown' => 'Da riconoscere', 'iot' => 'IoT', 'trusted' => 'Fidato', 'guest' => 'Ospite'];
    $selectable = 0;
    if($admin){
        iptm_device_history_panel();
        $findings=iptm_device_conflicts($rows);
        iptm_view_start('Verifica dispositivi','Riscontri sulle osservazioni ARP, DHCP e inventario MAC: non sono prove di spoofing. Nessuna quarantena automatica.');
        echo '<p>'.(int)$findings['total'].' indirizzi associati a MAC differenti nel campione; verificare lease obsoleti e segmenti sovrapposti.</p>';
        if($findings['conflicts'])iptm_view_table(['IP','MAC osservati'],$findings['conflicts'],'Associazioni IP ambigue');
        if($findings['total']>count($findings['conflicts']))echo '<p class=mut>Elenco limitato alle prime 100 anomalie.</p>';
        if($findings['unknown'])iptm_view_table(['MAC','IP','Interfacce'],$findings['unknown'],'Dispositivi da classificare (massimo 100)');
        echo iptm_view_link('zones','Gestisci policy e quarantena');
        iptm_view_end();
    }
    echo '<div class=card><h2>Dispositivi · inventario unificato</h2>';
    echo '<p class=mut>Unica vista di cache ARP, lease DHCP e database vendor IEEE locale. La classificazione IoT è manuale; per generare policy usa <a href="?p=zones">Zone di rete</a>. Senza VLAN, il filtro protegge soltanto il traffico che attraversa DietPi.</p>';
    if (empty($inventory['ok'])) {
        echo '<div class="msg warn">Inventario MAC/vendor non disponibile: sono mostrati i dispositivi rilevati da ARP/DHCP. Il vendor non viene dedotto e le classificazioni salvate restano inalterate.</div>';
    }
    if ($admin) {
        echo '<form method=post data-iptm-layout="ui-536fa527eb">' . fh('p=devices') . '<input type=hidden name=action value=oui_update><button class=s>Aggiorna database IEEE</button><progress class=iptm-progress hidden></progress><span role=status class=mut></span></form>';
    }
    echo '<p><input id=tfilter type=search data-table="#dtab" placeholder="Filtra per IP, nome, MAC, vendor, classe o stato…" aria-label="Filtra dispositivi"></p>';
    if ($admin && array_filter($rows, static fn($x) => $x['mac'] !== '')) {
        echo '<form id=iotbulk method=post data-iptm-layout="ui-c45e284a36">' . fh('p=devices') . '<input type=hidden name=action value=iot_classify_many>';
        echo '<label>Classifica i selezionati: ' . sel('kind', $classLabels, 'unknown') . '</label> <button class=g>Salva selezione</button> '
            . '<button class=s type=button data-iptm-bulk="iot-on">Seleziona tutti</button> '
            . '<button class=s type=button data-iptm-bulk="iot-off">Nessuno</button>';
        echo '<progress class=iptm-progress hidden></progress><span role=status class=mut></span></form>';
    }
    echo '<p class=mut>' . count($rows) . ' dispositivi unificati · ' . count(array_filter($rows, static fn($x) => $x['kind'] === 'iot')) . ' classificati IoT. Se un dispositivo possiede più indirizzi, vengono mostrati nella stessa riga. I flag di filtro generano solo una bozza IPv4: verificare e applicare con rollback. I dispositivi sulla stessa rete L2 che non attraversano DietPi non vengono filtrati.</p>';
    echo '<div data-iptm-layout="scroll"><table id=dtab><tr><th>Seleziona</th><th>IP</th><th>Nome</th><th>MAC</th><th>Vendor</th><th>Classe IoT</th><th>Interfaccia</th><th>Stato</th><th>Azioni</th></tr>';
    foreach ($rows as $i => $row) {
        $mac = $row['mac']; $ips = $row['ips'];
        $canBulk = $admin && $mac !== '' && $selectable < 120;
        if ($canBulk) ++$selectable;
        $vendor = $row['vendor'] !== '' ? $row['vendor'] : '—';
        $vendorNote = $row['locally_administered'] ? ' <span class=mut title="MAC locale o randomizzato; il vendor potrebbe non essere attendibile">(MAC locale)</span>' : '';
        $hint = $row['iot_vendor_hint'] && !$row['locally_administered'] ? ' <span class="b b-jump" title="Suggerimento dal vendor: non modifica la classificazione">IoT possibile</span>' : '';
        $filterText = implode(' ', array_merge($ips, $row['names'], $row['interfaces'], $row['states'], [$mac, $vendor, $classLabels[$row['kind']] ?? $row['kind']]));
        echo '<tr data-filter="' . h($filterText) . '">';
        echo '<td>' . ($canBulk ? '<input type=checkbox class=iot-bulk-cb form=iotbulk name="macs[]" value="' . h($mac) . '" aria-label="Seleziona ' . h($mac) . '">' : '—') . '</td>';
        echo '<td>' . ($ips ? h(implode(', ', $ips)) : '—') . '</td>';
        echo '<td>' . ($row['names'] ? h(implode(', ', $row['names'])) : '—') . '</td>';
        echo '<td>' . ($mac !== '' ? '<code>' . h($mac) . '</code>' : '—') . '</td>';
        echo '<td>' . h($vendor) . $vendorNote . $hint . '</td>';
        echo '<td>';
        if ($admin && $mac !== '') {
            echo '<form method=post style="display:flex;gap:5px;align-items:center;flex-wrap:nowrap">' . fh('p=devices')
                . '<input type=hidden name=action value=iot_classify><input type=hidden name=mac value="' . h($mac) . '">'
                . sel('kind', $classLabels, $row['kind'], 'aria-label="Classe IoT di ' . h($mac) . '"')
                . '<button class="s sm">Salva</button><progress class=iptm-progress hidden></progress><span role=status class=mut></span></form>';
        } else echo $mac !== '' ? h($classLabels[$row['kind']] ?? $row['kind']) : '—';
        echo '</td>';
        echo '<td>' . ($row['interfaces'] ? h(implode(', ', $row['interfaces'])) : '—') . '</td>';
        echo '<td>' . ($row['states'] ? h(implode(', ', $row['states'])) : '—') . '</td>';
        echo '<td class=ops>';
        $target = $mac !== '' ? $mac : ($ips[0] ?? '');
        if ($target !== '') echo '<a href="?p=access&amp;add=' . h(rawurlencode($target)) . '" title="Crea restrizione di accesso" aria-label="Crea restrizione per ' . h($target) . '">🚫</a> ';
        if ($mac !== '' && $admin) echo '<form method=post style="display:inline">' . fh('p=devices')
            . '<input type=hidden name=action value=wol><input type=hidden name=mac value="' . h($mac) . '">'
            . '<button class="s sm" title="Wake-on-LAN" aria-label="Wake-on-LAN per ' . h($mac) . '">⏻</button></form>';
        echo '</td></tr>';
    }
    if (!$rows) echo '<tr><td colspan=9 class=mut>Nessun dispositivo rilevato.</td></tr>';
    echo '</table></div>';
    if ($admin && count(array_filter($rows, static fn($x) => $x['mac'] !== '')) > 120) {
        echo '<p class=mut>La modifica multipla è limitata a 120 MAC per operazione; per gli altri dispositivi usa il pulsante Salva della rispettiva riga.</p>';
    }
    echo '</div>';
}

function su_info(): array {
    return kc('suinfo', function () {
        [$c, $o] = priv('su-info');
        $r = ['installed' => false, 'version' => '', 'service' => '', 'enabled' => '', 'iface' => '', 'home_net' => '', 'rule_files' => '0', 'fast_log' => '', 'eve_log' => '', 'origin' => '', 'bin' => '', 'unit' => '', 'yaml' => '', 'log_dir' => '', 'rule_dir' => '', 'socket' => ''];
        if ($c !== 0) return $r;
        foreach (explode("\n", trim($o)) as $l) {
            $x = preg_split('/\s+/', trim($l), 2); if (count($x) < 2) continue;
            if ($x[0] === 'installed') $r['installed'] = $x[1] === 'yes';
            elseif (array_key_exists($x[0], $r)) $r[$x[0]] = $x[1];
        }
        return $r;
    });
}
function pg_ips() {
    $S = S_get(); $ro = ($_SESSION['role'] ?? 'viewer') === 'viewer'; $info = su_info();
    $tab = (string)($_GET['t'] ?? 'stato'); if (!in_array($tab, ['stato', 'avvisi', 'sorgenti', 'regole', 'stats', 'config', 'ecosistema'], true)) $tab = 'stato';
    [$eveRc,$eveOut] = priv('suricata-eve-summary');
    $eve = $eveRc === 0 ? json_decode($eveOut, true) : null;
    if (is_array($eve) && !empty($eve['available'])) {
        echo '<section class="card"><h3>Eventi EVE · riepilogo locale</h3>';
        echo '<p>Alert nell’ultima finestra letta: <b>'.(int)($eve['alerts']??0).'</b> (massimo 512 KiB, nessun indirizzo IP esposto).</p>';
        echo '<table><tr><th>SID</th><th>Severità</th><th>Occorrenze</th></tr>';
        foreach (($eve['top_signatures']??[]) as $entry) {
            if (!is_array($entry)) continue;
            echo '<tr><td>'.(int)($entry['sid']??0).'</td><td>'.(int)($entry['severity']??0).'</td><td>'.(int)($entry['count']??0).'</td></tr>';
        }
        echo '</table></section>';
    }
    if ($tab === 'stato' || $tab === 'avvisi') (function_exists('iptm_operator_insights') ? iptm_operator_insights('suricata') : null);
    echo '<div class=card><h2>Suricata (IDS/IPS)</h2><p class=mut>Gestione guidata di servizio, installazione (repository Debian oppure build custom Atom del progetto), interfaccia di cattura, sorgenti regole (suricata-update), regole avanzate, avvisi e statistiche.</p>';
    $renderSuInstaller = static function () use ($ro): void {
        if ($ro) return;
        [$ic, $io] = priv('suricata-install', null, ['status']);
        $ist = ($ic === 0) ? (json_decode($io, true) ?: []) : [];
        echo '<details class="card"' . (empty($ist['version']) || !empty($_SESSION['iptm_su_install_plan']) ? ' open' : '') . '><summary><b>Installa o cambia sorgente Suricata</b></summary>';
        echo '<p class="mut">Origine attuale: <b>' . h((string)($ist['origin'] ?? 'absent')) . '</b>';
        if (!empty($ist['debian_candidate'])) echo ' · Debian APT: <code>' . h((string)$ist['debian_candidate']) . '</code>';
        if (!empty($ist['custom']['available'])) echo ' · Atom3 presente: SHA-256 e metadati verranno verificati in anteprima.';
        echo '</p>';
        if (!empty($ist['pending'])) echo '<p class="msg err">Operazione in sospeso. Verificare da console il backup ' . h($ist['pending']) . ' prima di proseguire.</p>';
        echo '<form method="post" action="?p=ips" enctype="multipart/form-data" class="iptm-classic-form">' . fh('p=ips')
            . '<input type="hidden" name="action" value="su_install_plan">'
            . '<label class="fl"><span>Sorgente pacchetto</span><select name="suricata_source">'
            . '<option value="debian">Repository ufficiali Debian (apt)</option>'
            . '<option value="custom">Versione custom progetto (suricata-atom-amd64.deb)</option>'
            . '</select></label>'
            . '<label class="fl"><span>Solo per Atom3, se assente: suricata-atom/dist/suricata-atom-amd64.deb (Trixie amd64, max 6 MiB)</span><input type="file" name="atom_deb" accept=".deb"></label>'
            . '<p class=mut>Debian richiede indici aggiornati e python3-apt. Le migrazioni da sorgente e gli IPS inline richiedono la console locale.</p>'
            . '<button class="s" type="submit">Prepara anteprima installazione (dry-run)</button></form>';
        $plan = $_SESSION['iptm_su_install_plan'] ?? null;
        if (is_array($plan) && !empty($plan['sha256'])) {
            echo '<div class="msg ok"><b>Piano pronto (' . h((string)($plan['source'] ?? '')) . ')</b> · SHA-256 piano: <code>' . h((string)$plan['sha256']) . '</code></div>';
            echo '<p>Versione: <code>' . h($plan['target']) . '</code> · scade dopo 15 minuti.</p>';
            if (!empty($plan['deb_sha256'])) echo '<p>SHA-256 Atom3 verificato: <code>' . h($plan['deb_sha256']) . '</code></p>';
            echo '<details><summary>Pacchetti e dipendenze previsti da APT</summary><pre>' . h(implode("\n",$plan['commands_summary'])) . '</pre></details>';
            if (!empty($plan['warnings'])) echo '<ul><li>' . implode('</li><li>', array_map('h', (array)$plan['warnings'])) . '</li></ul>';
            echo '<form method="post" action="?p=ips">' . fh('p=ips')
                . '<input type="hidden" name="action" value="su_install_apply">'
                . '<input type="hidden" name="plan_sha256" value="' . h((string)$plan['sha256']) . '">'
                . '<label><input type="checkbox" name="confirm_install" value="1" required> Confermo backup di <code>/etc/suricata</code> e installazione selezionata</label>'
                . ' <button class="g" type="submit">Conferma e installa Suricata</button></form>';
        }
        if (!empty($ist['backups']) && is_array($ist['backups'])) {
            echo '<details><summary>Rollback installazione / configurazione Suricata</summary>';
            foreach ($ist['backups'] as $bid) {
                if (!is_string($bid)) continue;
                echo '<form method="post" class="ops">' . fh('p=ips')
                    . '<input type="hidden" name="action" value="su_install_rollback">'
                    . '<input type="hidden" name="backup_id" value="' . h($bid) . '">'
                    . '<code>' . h($bid) . '</code> <label><input type=checkbox name=confirm_rollback value=1 required> Confermo il ritorno alla versione precedente o la rimozione di Suricata se prima assente. Le dipendenze restano installate.</label> <button class="s" type="submit">Ripristina backup</button></form>';
            }
            echo '</details>';
        }
        echo '</details>';
    };
    if (!$info['installed']) {
        echo '<div class="msg err">Suricata non risulta installato. Puoi installarlo qui sotto scegliendo tra repository ufficiali Debian oppure la build custom del progetto, oppure da <a href="?p=progs">Strumenti → Programmi</a>.</div>';
        $renderSuInstaller();
        echo '</div>';
        return;
    }
    $renderSuInstaller();
    $pill = function ($id, $label) use ($tab) {
        return '<a class="' . ($tab === $id ? 'on' : '') . '" href="?p=ips&t=' . $id . '">' . $label . '</a>';
    };
    echo '<div class=tabs>' . $pill('stato', 'Stato') . $pill('avvisi', 'Avvisi') . $pill('sorgenti', 'Sorgenti regole') . $pill('regole', 'Regole avanzate') . $pill('stats', 'Statistiche') . $pill('config', 'Configurazione') . $pill('ecosistema', 'Integrazioni') . '</div>';

    if ($tab === 'ecosistema') {
        if(!$ro){
            echo '<section class="card"><h3>Fonti Suricata · gestione transazionale</h3><p class="mut">Prima di modificare le sorgenti viene creato uno snapshot privato. Il reload è sempre manuale. In caso di esito incerto, gli aggiornamenti IPTM sono bloccati fino al recupero amministrativo.</p>';
            echo '<form method="post">'.fh('p=ips&t=ecosistema').'<input type="hidden" name="action" value="su_source_stage">';
            echo '<label>Nome fonte (es. et/open)<input required maxlength="96" name="source_name" pattern="[A-Za-z0-9_-]+/[A-Za-z0-9_.-]+" placeholder="et/open"></label>';
            echo '<label>Operazione<select name="source_mode"><option value="enable">Abilita</option><option value="disable">Disabilita</option></select></label><button class="s">Anteprima sorgente</button></form>';
            $source=$_SESSION['iptm_suricata_source']??null;
            if(is_array($source)&&time()-(int)($source['created']??0)<900){
                $hash=(string)($source['sha256']??'');
                echo '<form method="post">'.fh('p=ips&t=ecosistema').'<input type="hidden" name="action" value="su_source_apply"><input type="hidden" name="source_sha256" value="'.h($hash).'"><p>Fonte: '.h((string)$source['source']).' · SHA-256: <code>'.h($hash).'</code></p><button class="g">Applica modifica e verifica regole</button></form>';
            }
            echo '</section>';
        }

        [$bridgeRc, $bridgeOut] = priv('integration-status');
        $bridge = $bridgeRc === 0 ? json_decode($bridgeOut, true) : null;
        if (is_array($bridge)) {
            $si = $bridge['suricata'] ?? [];
            echo '<h3>Inventario Suricata verificato</h3>';
            echo '<p>suricata-update: <b>'.(!empty($si['suricata_update'])?'rilevato':'assente').'</b> · EVE JSON: <b>'.(!empty($si['eve_present'])?'presente':'assente').'</b> · file regole: <b>'.(!empty($si['rules_present'])?'presente':'assente').'</b></p>';
            if (!empty($si['enabled_sources']) && is_array($si['enabled_sources'])) {
                echo '<details><summary>Sorgenti di regole attive</summary><pre>'.h(implode("\n", $si['enabled_sources'])).'</pre></details>';
            }
        }
        echo '<h3>Estensioni Suricata</h3><p class="mut">Le applicazioni esterne analizzano EVE JSON o curano le regole; non si sostituiscono automaticamente al processo IDS/IPS IPTM.</p>';
        echo '<table><tr><th>Progetto</th><th>Ruolo</th></tr>';
        echo '<tr><td><a target="_blank" rel="noopener noreferrer" href="https://github.com/StamusNetworks/scirius">Scirius</a></td><td>Gestione dei set di regole</td></tr>';
        echo '<tr><td><a target="_blank" rel="noopener noreferrer" href="https://github.com/jasonish/evebox">EveBox</a></td><td>Consultazione e triage degli eventi EVE JSON</td></tr>';
        echo '<tr><td><a target="_blank" rel="noopener noreferrer" href="https://github.com/dzidulajubilee/Watcher">Watcher</a></td><td>Dashboard live, eventi e avvisi</td></tr></table>';
        echo '<p class="mut">Su hardware a risorse limitate: preferire un solo consumer EVE locale e disabilitare stack pesanti. Ogni modifica alle regole richiede suricata -T e rollback.</p>';
    }

    if ($tab === 'stato') {
        $badge = fn($s) => $s === 'active' ? '<span class="b b-ACCEPT">active</span>' : '<span class="b b-DROP">' . h($s ?: '?') . '</span>';
        echo '<table><tr><th>Voce</th><th>Valore</th></tr>';
        echo '<tr><td>Servizio</td><td>' . $badge($info['service']) . ' · enabled: ' . h($info['enabled']) . '</td></tr>';
        echo '<tr><td>Versione</td><td>' . h($info['version'] ?: '—') . ' · installazione: ' . h($info['origin'] ?: '?') . ' · unit systemd: ' . h($info['unit'] ?: '?') . '</td></tr>';
        echo '<tr><td>Percorsi rilevati</td><td><code>' . h($info['yaml'] ?: '—') . '</code><br><span class=mut>log: <code>' . h($info['log_dir'] ?: '—') . '</code> · regole: <code>' . h($info['rule_dir'] ?: '—') . '</code></span></td></tr>';
        echo '<tr><td>Interfaccia (af-packet)</td><td><code>' . h($info['iface'] ?: '—') . '</code></td></tr>';
        echo '<tr><td>HOME_NET</td><td><code>' . h($info['home_net'] ?: '—') . '</code></td></tr>';
        echo '<tr><td>File regole</td><td>' . h($info['rule_files']) . '</td></tr>';
        echo '<tr><td>Log</td><td>fast.log: ' . h($info['fast_log']) . ' · eve.json: ' . h($info['eve_log']) . '</td></tr></table>';
        if (!$ro) {
            echo '<form method=post class=ops data-iptm-layout="mt10">' . fh('p=ips&t=stato') . '<input type=hidden name=action value=su_svc>';
            echo sel('act', ['restart' => 'Riavvia', 'reload' => 'Ricarica', 'start' => 'Avvia', 'stop' => 'Ferma', 'status' => 'Stato'], 'restart');
            echo ' <button class=s>Esegui</button></form>';
            echo '<form method=post class=ops>' . fh('p=ips&t=stato') . '<input type=hidden name=action value=su_update><button class=g>Aggiorna e valida regole (reload manuale)</button></form>';
            echo '<p class=mut>L\'aggiornamento scarica le regole dalle sorgenti abilitate e tenta il reload a caldo.</p>';
        }
    }

    if ($tab === 'avvisi') {
        [$c, $o] = priv('su-alerts', null, ['120']);
        $a = $c===0?ips_parse($o):[];
        if(($_SESSION['role']??'viewer')==='admin'){
            iptm_view_start('Riscontri CrowdSec / Suricata','Corrispondenze IPv4/IPv6, inclusi intervalli CIDR, fra le sorgenti degli avvisi e le decisioni restituite. Non dimostrano causalità, contemporaneità o applicazione effettiva del ban.');
            [$csRc,$csRaw]=priv('cs-decisions');
            if($c!==0||$csRc!==0)iptm_view_error('Almeno una fonte non disponibile: confronto non eseguito.');
            else{
                try{
                    $overlap=iptm_security_overlap_dual($a,iptm_cs_decision_rows($csRaw));
                    echo '<p>'.(int)$overlap['total'].' indirizzi in comune; '.(int)$overlap['excluded'].' decisioni non interpretabili come IP/CIDR. Nessuna decisione viene creata.</p>';
                    if($overlap['rows'])iptm_view_table(['IP sorgente','Avvisi Suricata','Decisioni corrispondenti'],$overlap['rows'],'Riscontri osservati (massimo 50)');
                }catch(Throwable $e){iptm_view_error('Confronto non disponibile: campione non valido o troppo grande.');}
            }
            iptm_view_end();
            iptm_view_start('Riscontro kernel per indirizzo','Verifica esplicita, in sola lettura, dei set IPSet CrowdSec e delle regole DROP/REJECT dirette. Non attesta l’attraversamento della catena, l’ordine effettivo del pacchetto o i ban nftables.');
            $checkIp=$_GET['cs_kernel_ip']??'';
            echo '<form method="get" class="ops"><input type="hidden" name="p" value="ips"><input type="hidden" name="t" value="avvisi"><label class="fl">Indirizzo IPv4 o IPv6<input name="cs_kernel_ip" maxlength="45" required value="'.h(is_string($checkIp)?substr($checkIp,0,45):'').'"></label><button type="submit" class="s">Verifica presenza</button></form>';
            if($checkIp!==''){
                try{
                    if(!is_string($checkIp)||strlen($checkIp)>45||!filter_var($checkIp,FILTER_VALIDATE_IP))throw new InvalidArgumentException('Indirizzo non valido.');
                    $inv=ipset_inventory();[$sr,$dump]=priv(str_contains($checkIp,':')?'save6':'save');
                    if(empty($inv['ok'])||$sr!==0)throw new RuntimeException('Inventario kernel non disponibile.');
                    $rows=iptm_cs_kernel_evidence($checkIp,$inv['sets'],$dump,static function($name,$ip){[$rc,$out]=priv('ipset-test',null,[$name,$ip]);return $rc===0&&trim($out)==='yes';});
                    iptm_view_table(['Set','Presenza IP','Catene con regola diretta'],$rows,'Evidenze IPSet (campione corrente)');
                    echo '<p class="mut">Non confermata include assenza, errore e variazioni concorrenti. Una presenza non certifica un ban attivo.</p>';
                }catch(Throwable $e){iptm_view_error('Verifica non disponibile: '.$e->getMessage());}
            }
            iptm_view_end();
        }
        if ($a) {
            $sg = []; $sr = [];
            foreach ($a as $x) { $sg[$x['sig']] = ($sg[$x['sig']] ?? 0) + 1; $sr[$x['src']] = ($sr[$x['src']] ?? 0) + 1; }
            arsort($sg); arsort($sr);
            echo '<div class=row><div><h3>Firme più frequenti</h3><table>';
            foreach (array_slice($sg, 0, 10, true) as $k => $v) echo '<tr><td>' . iptm_ip_html((string)$k) . '</td><td>' . $v . '</td></tr>';
            echo '</table></div><div><h3>Origini più frequenti</h3><table>';
            foreach (array_slice($sr, 0, 10, true) as $k => $v) echo '<tr><td>' . iptm_ip_html((string)$k) . '</td><td>' . $v . '</td><td>' . (filter_var($k, FILTER_VALIDATE_IP, FILTER_FLAG_IPV4) ? blk_btn($k, 'p=ips&t=avvisi') : '') . '</td></tr>';
            echo '</table></div></div>';
            echo '<h3>Ultimi avvisi</h3><div data-iptm-layout="scroll"><table><tr><th>Ora</th><th>Firma</th><th>Prio</th><th>Origine</th><th>Destinazione</th></tr>';
            foreach (array_slice($a, 0, 80) as $x) echo '<tr><td>' . h($x['t']) . '</td><td>' . h($x['sig']) . '</td><td>' . h($x['pri']) . '</td><td>' . h($x['src'] . ':' . $x['sport']) . '</td><td>' . h($x['dst'] . ':' . $x['dport']) . '</td></tr>';
            echo '</table></div>';
        } else {
            echo '<p class=mut>Nessun avviso nel log (fast.log / eve.json) oppure Suricata non sta generando alert.</p>';
            if (trim($o) !== '') echo '<pre data-iptm-layout="ui-63246f7e21">' . h($o) . '</pre>';
        }
    }

    if ($tab === 'sorgenti') {
        [$c, $o] = priv('security-stack',null,['suricata-sources']);
        $status=$c===0?json_decode($o,true):null;
        $en=is_array($status)&&($status['ok']??false)===true?(string)($status['sources']??''):'Inventario non disponibile';
        [$rc,$raw]=priv('su-sources');$av=$rc===0?substr($raw,0,12000):'Catalogo non disponibile';
        if(is_array($status)&&($status['pending']??false)===true)echo '<p class="msg err">Recupero Suricata pendente: aggiornamenti bloccati.</p>';
        echo '<p class=mut>Le modifiche delle sorgenti richiedono <a href="?p=ips&amp;t=ecosistema">anteprima e conferma in Integrazioni</a>.</p>';
        echo '<h3>Sorgenti abilitate</h3><pre>' . h($en !== '' ? $en : '(nessuna sorgente nominativa abilitata)') . '</pre>';
        echo '<h3>Sorgenti disponibili (anteprima)</h3><pre data-iptm-layout="ui-73faaab036">' . h($av !== '' ? $av : '—') . '</pre>';
    }

    if ($tab === 'regole') {
        // HOME_NET
        $hn = $info['home_net'] ?: '';
        $hn = trim($hn, '"');
        if (!$ro) {
            echo '<h3>HOME_NET</h3><p class=mut>Reti «di casa» usate dalle regole (variabile <code>$HOME_NET</code>). Esempi: <code>192.168.1.0/24</code> oppure <code>192.168.0.0/16,10.0.0.0/8</code>. Usa <code>any</code> solo se sai cosa fai.</p>';
            echo '<form method=post class=row>' . fh('p=ips&t=regole') . '<input type=hidden name=action value=su_homenet>';
            echo '<label class=fl data-iptm-layout="ui-83725d2c6e"><span>HOME_NET</span><input name=homenet value="' . h($hn !== '-' ? $hn : ($S['lan_nets'] ?? '192.168.0.0/16')) . '" placeholder="192.168.1.0/24,10.0.0.0/8"></label>';
            echo '<p class=sticky><button class=g>Salva HOME_NET e ricarica</button></p></form>';
        } else {
            echo '<p>HOME_NET: <code>' . h($hn ?: '—') . '</code></p>';
        }
        // Elenco file regole
        echo '<h3>File di regole caricati</h3>';
        [$c, $o] = priv('su-rules-list');
        $files = []; $localpath = '';
        foreach (explode("\n", trim($o)) as $l) {
            $x = preg_split('/\s+/', trim($l), 4);
            if (($x[0] ?? '') === 'file') $files[] = ['name' => $x[1] ?? '', 'lines' => (int)($x[2] ?? 0), 'active' => (int)($x[3] ?? 0)];
            if (($x[0] ?? '') === 'localpath') $localpath = $x[1] ?? '';
            if (($x[0] ?? '') === '###' && ($x[1] ?? '') === 'dir') echo '<p class=mut>Cartella: <code>' . h($x[2] ?? '') . '</code></p>';
        }
        if ($files) {
            echo '<div data-iptm-layout="scroll"><table><tr><th>File</th><th>Righe</th><th>Regole attive</th></tr>';
            foreach ($files as $f) echo '<tr><td><code>' . h($f['name']) . '</code></td><td>' . $f['lines'] . '</td><td>' . $f['active'] . '</td></tr>';
            echo '</table></div>';
        } else echo '<p class=mut>Nessun file regole trovato (esegui «Aggiorna regole» nella scheda Sorgenti).</p>';
        // local.rules
        echo '<h3>Regole locali (local.rules)</h3><p class=mut>Regole scritte da te (sintassi Suricata). Vengono testate con <code>suricata -T</code> prima del salvataggio; in caso di errore il file precedente viene ripristinato.</p>';
        [$c2, $loc] = priv('su-local-get');
        $locBody = $loc; $locFile = $localpath;
        if (preg_match('/^### path (.+)$/m', $loc, $m)) { $locFile = trim($m[1]); $locBody = preg_replace('/^### path .+\n?/', '', $loc); }
        if (!$ro) {
            echo '<form method=post>' . fh('p=ips&t=regole') . '<input type=hidden name=action value=su_local_save>';
            if ($locFile) echo '<p class=mut>File: <code>' . h($locFile) . '</code></p>';
            echo '<textarea name=local_rules rows=14 spellcheck=false placeholder="alert http $HOME_NET any -> $EXTERNAL_NET any (msg:\"esempio\"; sid:9000001; rev:1;)">' . h($locBody) . '</textarea>';
            echo '<p class=sticky><button class=g>Salva regole locali e ricarica</button></p></form>';
            echo '<details><summary>Esempi di regole</summary><pre>';
            echo h("alert http \$HOME_NET any -> \$EXTERNAL_NET any (msg:\"IPTM HTTP verso Internet\"; flow:established,to_server; sid:9000001; rev:1;)\n");
            echo h("alert dns \$HOME_NET any -> any any (msg:\"IPTM query DNS\"; dns.query; content:\".onion\"; sid:9000002; rev:1;)\n");
            echo h("drop tcp \$EXTERNAL_NET any -> \$HOME_NET 22 (msg:\"IPTM drop SSH dal WAN\"; flow:to_server; sid:9000003; rev:1;)\n");
            echo '</pre><p class=mut>SID locali: usa range 9000000–9999999 per non collidere con Emerging Threats.</p></details>';
        } else {
            echo '<pre data-iptm-layout="ui-56740a8d05">' . h($locBody) . '</pre>';
        }
        // Suppress SID
        if (!$ro) {
            echo '<h3>Sopprimi firma (SID)</h3><p class=mut>Disattiva un SID rumoroso senza toccare i file scaricati da suricata-update. Usa il numero SID dagli avvisi.</p>';
            echo '<form method=post class=row>' . fh('p=ips&t=regole') . '<input type=hidden name=action value=su_disable_sid>';
            echo '<label class=fl><span>SID</span><input name=sid pattern="[0-9]{1,10}" required placeholder="2100498" data-iptm-layout="mw140"></label>';
            echo '<p class=sticky><button class=s>Sopprimi SID</button></p></form>';
        }
        echo '<p class=mut>Dopo modifiche a HOME_NET o local.rules Suricata viene ricaricato automaticamente se è attivo. Controlla la scheda <b>Avvisi</b> e <b>Statistiche</b>.</p>';
    }

    if ($tab === 'stats') {
        [$c, $o] = priv('su-stats');
        echo '<p class=mut>Contatori via <code>suricatasc</code> (se disponibile) oppure coda di <code>stats.log</code>.</p>';
        echo '<pre data-iptm-layout="ui-1ebb464fcb">' . h(trim($o) !== '' ? $o : '—') . '</pre>';
    }

    if ($tab === 'config') {
        $ifaces = array_keys(sys_ifaces());
        if (!$ro) {
            echo '<h3>Interfaccia di cattura</h3>';
            echo '<form method=post class=ops>' . fh('p=ips&t=config') . '<input type=hidden name=action value=su_iface>';
            echo sel('iface', array_combine($ifaces, $ifaces), $info['iface'] !== '-' ? $info['iface'] : ($S['wan_if'] ?? ($ifaces[0] ?? '')));
            echo ' <button class=g>Imposta e riavvia</button></form>';
            echo '<form method=post class=ops>' . fh('p=ips&t=config') . '<input type=hidden name=action value=su_test><button class=s>Test configurazione (suricata -T)</button></form>';
        }
        [$c, $o] = priv('su-config');
        echo '<h3>Estratto suricata.yaml</h3><pre data-iptm-layout="ui-b679b81a1b">' . h(trim($o) !== '' ? $o : '—') . '</pre>';
        echo '<p class=mut>HOME_NET, regole locali e suppress SID si configurano nella scheda <a href="?p=ips&t=regole">Regole avanzate</a>. Qui interfaccia di cattura e test di validità.</p>';
    }
    echo '</div>';
}
function pg_history() {
    $admin=($_SESSION['role']??'viewer')==='admin';
    iptm_view_start('Impostazioni','Ripristina soltanto una bozza. Il firewall attivo rimane invariato.');
    $files=settings_backup_list(20);$prev=DATA_DIR.'/settings.prev.json';
    if(is_file($prev)&&!is_link($prev))array_unshift($files,$prev);
    if(!$files)echo '<p class="mut">Nessun backup impostazioni disponibile.</p>';
    foreach($files as $file){if(!is_file($file)||is_link($file))continue;$name=basename($file);echo '<div class="iptm-backup-row"><span>'.iptm_view_text($name).' · '.iptm_view_text(date('Y-m-d H:i:s',(int)filemtime($file))).'</span>';
        if($admin){iptm_view_form('history','settings_rollback',['name'=>$file===$prev?'prev':$name]);iptm_view_submit('Ripristina impostazioni','s');}echo '</div>';}
    iptm_view_end();
    iptm_view_start('Versioni delle regole','Scarica o ricarica una versione IPv4 o IPv6. La bozza corrente viene salvata prima del ripristino.');
    $bk=[];foreach(glob(DATA_DIR.'/backups/rules.v*.*')?:[] as $path){$name=basename($path);if(iptm_rules_backup_path($name)!==null)$bk[$name]=$path;}
    krsort($bk,SORT_STRING);$bk=array_slice($bk,0,100,true);$rev6=hash('sha256',v6_get());
    if(!$bk)echo '<p class="mut">Nessun backup regole disponibile.</p>';
    foreach($bk as $name=>$path){echo '<div class="iptm-backup-row"><span>'.iptm_view_text($name).' · '.number_format((int)filesize($path)).' byte</span><div class="ops">';
        echo iptm_view_link('history','Confronta',['compare'=>$name]);
        if($admin){echo '<a class="btn s" href="?dl='.h(rawurlencode($name)).'">Scarica</a>';iptm_view_form('history','restore_backup',['name'=>$name,'rev6'=>$rev6]);iptm_view_submit('Carica in bozza','s');}echo '</div></div>';}
    $compare=$_GET['compare']??null;
    if(is_string($compare)&&isset($bk[$compare])){
        echo '<h3>Confronto con la bozza corrente</h3>';
        try{$old=iptm_rules_backup_read($compare);$current=$compare[7]==='6'?v6_get():get_draft();
            // Render a single bounded comparison rather than spawning diff for every row.
            if(strlen($current)>4194304)throw new RuntimeException('Bozza oltre 4 MiB.');
            iptm_revision_render($old,$current,'Backup','Bozza');
            if($old===$current)echo '<p>Nessuna differenza nei byte.</p>';else{echo '<details open><summary>Backup</summary><pre>'.iptm_view_text(substr($old,0,65536)).'</pre></details><details><summary>Bozza attuale</summary><pre>'.iptm_view_text(substr($current,0,65536)).'</pre></details><p class="mut">Anteprime fino a 64 KiB per versione.</p>';}
        }catch(Throwable $e){iptm_view_error($e->getMessage());}}
    iptm_view_end();
    if($admin){
        iptm_rule_backup_tools();
        iptm_view_start('Deriva delle configurazioni','Confronto strutturale, in sola lettura. Le differenze possono dipendere anche da integrazioni esterne legittime.');
        echo iptm_view_link('history','Controlla IPv4',['drift'=>'4']).iptm_view_link('history','Controlla IPv6',['drift'=>'6']);
        $family=$_GET['drift']??'';
        if(in_array($family,['4','6'],true)){
            try{
                $draft=$family==='6'?v6_get():get_draft();
                [$rc,$persistent]=run([BIN_SUDO,'-n',HELPER,$family==='6'?'cat6':'cat'],null,8.0,4194305);
                [$lc,$live]=run([BIN_SUDO,'-n',HELPER,$family==='6'?'save6':'save'],null,8.0,4194305);
                if($rc!==0||$lc!==0||!is_string($persistent)||!is_string($live))throw new RuntimeException('Configurazione persistente o kernel non leggibile.');
                iptm_revision_render($persistent,$draft,'Persistente','Bozza');
                iptm_revision_render($persistent,$live,'Persistente','Kernel');
                echo '<p class=mut>Acquisizioni successive: non sono uno snapshot atomico. La bozza può coincidere con il file persistente quando non ne esiste una separata.</p>';
            }catch(Throwable $e){iptm_view_error('Confronto non disponibile: '.($e instanceof RuntimeException?$e->getMessage():'errore di acquisizione'));}
        }
        iptm_view_end();
    }
    iptm_view_start('Registro operazioni','Ultime 80 righe disponibili; nessuna modifica ai log.');
    $rows=[];$file=DATA_DIR.'/audit.log';if(is_file($file)&&!is_link($file)&&($fp=@fopen($file,'rb'))){$size=filesize($file);if($size>131072){fseek($fp,-131072,SEEK_END);fgets($fp);} $tail=stream_get_contents($fp,131072);fclose($fp);foreach(array_slice(array_reverse(explode("\n",trim((string)$tail))),0,80) as $line)if($line!=='')$rows[]=array_pad(explode("\t",$line,4),4,'');}
    iptm_view_table(['Quando','Utente','IP','Operazione'],$rows,'Operazioni recenti');iptm_view_end();
}


function impact_analyze(): array {
    global $draftTxt;
    $L = live_state();
    $out = [
        'ok' => $L['ok'],
        'pol' => $L['pol'] ?? [],
        'top_drop' => [], 'top_accept' => [], 'never' => [], 'hot' => [],
        'totals' => ['rules' => 0, 'hit' => 0, 'zero' => 0, 'drop_pkts' => 0, 'accept_pkts' => 0],
        'draft' => ['added' => 0, 'removed' => 0, 'same' => 0, 'by_chain' => []],
        'risks' => [],
    ];
    if ($L['ok']) {
        $rules = $L['rules'];
        $out['totals']['rules'] = count($rules);
        foreach ($rules as $x) {
            $out['totals']['hit'] += $x['p'] > 0 ? 1 : 0;
            $out['totals']['zero'] += $x['p'] === 0 ? 1 : 0;
            $j = 'OTHER';
            if (preg_match('/\s-j\s+(\S+)/', $x['r'], $m)) $j = $m[1];
            if (in_array($j, ['DROP', 'REJECT', 'TARPIT'], true)) $out['totals']['drop_pkts'] += $x['p'];
            if ($j === 'ACCEPT') $out['totals']['accept_pkts'] += $x['p'];
        }
        $sorted = $rules;
        usort($sorted, fn($a, $b) => $b['p'] <=> $a['p']);
        $out['hot'] = array_slice($sorted, 0, 15);
        // A single stable ranking suffices for all three top lists.
        foreach ($sorted as $x) {
            if (count($out['top_drop']) >= 12 && count($out['top_accept']) >= 10) break;
            if (count($out['top_drop']) < 12 && preg_match('/\s-j\s+(DROP|REJECT|TARPIT)\b/', $x['r'])) $out['top_drop'][] = $x;
            if (count($out['top_accept']) < 10 && preg_match('/\s-j\s+ACCEPT\b/', $x['r'])) $out['top_accept'][] = $x;
        }
        unset($sorted);
        foreach ($rules as $x) {
            if ($x['p'] === 0 && preg_match('/\s-j\s+(DROP|REJECT|ACCEPT)\b/', $x['r'])) $out['never'][] = $x;
            if (count($out['never']) >= 20) break;
        }
        // risks from live
        foreach ($out['pol'] as $ch => $pol) {
            if ($pol === 'ACCEPT' && in_array($ch, ['INPUT', 'FORWARD'], true)) {
                $out['risks'][] = "Policy $ch = ACCEPT: senza una regola finale DROP tutto il resto passa.";
            }
        }
        $open = 0;
        foreach ($rules as $x) {
            if (preg_match('/-A INPUT\b/', $x['r']) && preg_match('/-j ACCEPT/', $x['r'])
                && !preg_match('/-s |--src | -i |--in-interface /', $x['r'])
                && !preg_match('/ctstate (ESTABLISHED|RELATED)/', $x['r'])) {
                $open++;
            }
        }
        if ($open >= 3) $out['risks'][] = "Ci sono $open regole ACCEPT in INPUT senza interfaccia/sorgente: ampliano la superficie di attacco.";
    }
    // draft vs live keys
    $liveKeys = [];
    if ($L['ok']) foreach ($L['rules'] as $x) $liveKeys[rkey($x['r'])] = true;
    $draftItems = parse_rules($draftTxt);
    $draftKeys = [];
    foreach ($draftItems as $it) {
        if (($it['t'] ?? '') !== 'rule' || empty($it['on'])) continue;
        $k = rkey($it['r']);
        $draftKeys[$k] = true;
        $ch = rchain($it['r']) ?: '?';
        $out['draft']['by_chain'][$ch] = ($out['draft']['by_chain'][$ch] ?? 0) + 1;
    }
    foreach ($draftKeys as $k => $_) {
        if (isset($liveKeys[$k])) $out['draft']['same']++;
        else $out['draft']['added']++;
    }
    foreach ($liveKeys as $k => $_) {
        if (!isset($draftKeys[$k])) $out['draft']['removed']++;
    }
    if ($out['draft']['added'] + $out['draft']['removed'] > 50) {
        $out['risks'][] = 'La bozza cambia molte regole (' . $out['draft']['added'] . ' nuove, ' . $out['draft']['removed'] . ' rimosse): usa Verifica completa e Applica con rollback.';
    }
    return $out;
}

/**
 * Centro operativo: policy iptables IPv4 effettivamente lette dal kernel.
 * Filtro di sola lettura. Non identifica l'uso applicativo e non resetta i contatori.
 * I contatori sono cumulativi dal reset/ricaricamento: zero hit != regola inutile.
 */
function iptm_ops_rule_filters(array $query): array {
    $pick = static function ($k, array $allowed, string $default) use ($query): string {
        $v = $query[$k] ?? $default;
        return is_string($v) && in_array($v, $allowed, true) ? $v : $default;
    };
    $search = $query['q'] ?? '';
    if (!is_string($search)) $search = '';
    $search = substr(trim(preg_replace('/[\x00-\x1F\x7F]/', ' ', $search) ?? ''), 0, 80);
    $chain = $query['chain'] ?? '';
    if (!is_string($chain) || !preg_match('/^[A-Za-z0-9_.:-]{0,28}$/D', $chain)) $chain = '';
    return ['q' => $search, 'chain' => $chain,
        'verdict' => $pick('verdict', ['all','accept','block','other'], 'all'),
        'hit' => $pick('hit', ['all','yes','no'], 'all'),
        'table' => $pick('table', ['all','filter','nat','mangle','raw','security'], 'all'),
        'page' => max(1, min(1000, filter_var($query['page'] ?? 1, FILTER_VALIDATE_INT) ?: 1))];
}
function iptm_ops_rule_verdict(string $rule): string {
    if (preg_match('/(?:^|\s)-j\s+(?:DROP|REJECT|TARPIT)(?:\s|$)/', $rule)) return 'block';
    if (preg_match('/(?:^|\s)-j\s+ACCEPT(?:\s|$)/', $rule)) return 'accept';
    return 'other';
}
function iptm_ops_rule_rows(array $rules, array $f, int $perPage = 80): array {
    $matches = [];
    $byVerdict = ['accept' => 0, 'block' => 0, 'other' => 0];
    $unrestricted = [];
    foreach ($rules as $r) {
        if (!is_array($r)) continue;
        $raw = (string)($r['r'] ?? '');
        $table = (string)($r['t'] ?? '');
        if (!preg_match('/^-A\s+([A-Za-z0-9_.:-]{1,28})(?:\s|$)/', $raw, $m)) continue;
        $chain = $m[1];
        $packets = max(0, (int)($r['p'] ?? 0));
        $bytes = max(0, (int)($r['b'] ?? 0));
        $v = iptm_ops_rule_verdict($raw);
        ++$byVerdict[$v];
        // Warning only: broad accepted INPUT traffic can be intentional (DNS/SSH/VPN).
        // Do not classify matches as active vulnerabilities or remove automatically.
        if ($table === 'filter' && $chain === 'INPUT' && $v === 'accept'
            && !preg_match('/(?:^|\s)(?:-s|--source|-i|--in-interface)(?:\s|$)/', $raw)
            && !preg_match('/--ctstate\s+[^\s]*(?:ESTABLISHED|RELATED)/', $raw)) {
            if (count($unrestricted) < 8) $unrestricted[] = $raw;
        }
        if ($f['chain'] !== '' && $f['chain'] !== $chain) continue;
        if ($f['table'] !== 'all' && $f['table'] !== $table) continue;
        if ($f['verdict'] !== 'all' && $f['verdict'] !== $v) continue;
        if ($f['hit'] === 'yes' && $packets === 0) continue;
        if ($f['hit'] === 'no' && $packets > 0) continue;
        if ($f['q'] !== '' && stripos($raw . ' ' . $table, $f['q']) === false) continue;
        $matches[] = ['chain'=>$chain, 'table'=>$table, 'verdict'=>$v,
            'packets'=>$packets, 'bytes'=>$bytes, 'rule'=>$raw];
    }
    usort($matches, static fn($a, $b) => ($b['packets'] <=> $a['packets']) ?: strcmp($a['rule'], $b['rule']));
    $total = count($matches);
    $perPage = max(10, min(100, $perPage));
    $pages = max(1, (int)ceil($total / $perPage));
    $page = max(1, min($pages, $f['page']));
    return ['total'=>$total, 'page'=>$page, 'pages'=>$pages,
        'rows'=>array_slice($matches, ($page-1)*$perPage, $perPage),
        'verdicts'=>$byVerdict, 'review'=> $unrestricted];
}
/** Compact kernel log parser, no command execution, credentials or packet payloads. */
function iptm_ops_events(string $journal, string $q = '', int $limit = 100): array {
    $rows=iptm_log_snapshot($journal,$q)['rows'];
    return array_map(static fn($r)=>['timestamp'=>$r[0],'event'=>$r[1],'iface'=>$r[2]??'','src'=>$r[3]??'','dst'=>$r[4]??'','proto'=>$r[5]??'','port'=>$r[7]??''],array_slice($rows,0,max(1,min(200,$limit))));
}
/** Read-only status; never start, enable or reconfigure systemd units. */
function iptm_observation_units_catalog(): array {
    return [
        'iptm-aggregate.timer'=>'Osservazioni aggregate',
        'iptm-rule-counter.timer'=>'Contatori IPv4/IPv6',
        'iptm-notification.timer'=>'Notifiche',
        'iptm-ipfix.service'=>'Ricevitore IPFIX',
        'iptm-flow-interop.service'=>'Ricevitore IPFIX/NetFlow v9 interoperabile',
        'iptm-ipfix-export.service'=>'Esportatore chiusure IPFIX',
        'iptm-portable-backup.timer'=>'Backup cifrato',
        'iptm-portable-backup.service'=>'Ultima esecuzione backup',
        'iptm-observer-recovery.timer'=>'Recupero osservatori',
        'iptm-observer-recovery.service'=>'Ultima esecuzione recupero',
    ];
}
function iptm_observation_units_decode(string $raw): array {
    if(strlen($raw)>32768)throw new RuntimeException('Risposta systemd eccessiva.');
    $units=iptm_observation_units_catalog();$out=[];
    $fields=['Id','LoadState','ActiveState','UnitFileState','Result'];
    foreach(preg_split('/\r?\n\s*\r?\n/',trim($raw)) as $block){
        if(trim($block)==='')continue;
        $row=[];
        foreach(explode("\n",$block) as $line){
            $pair=explode('=',trim($line),2);if(count($pair)!==2||!in_array($pair[0],$fields,true)||isset($row[$pair[0]])||!preg_match('/^[A-Za-z0-9_.@:-]{0,80}$/D',$pair[1]))throw new RuntimeException('Proprietà systemd non valida.');
            $row[$pair[0]]=$pair[1];
        }
        $id=$row['Id']??'';if(!isset($units[$id])||isset($out[$id])||!isset($row['LoadState'],$row['ActiveState']))throw new RuntimeException('Unità inattesa o incompleta.');
        $out[$id]=$row;
    }
    $rows=[];
    foreach($units as $id=>$label){
        $u=$out[$id]??[];
        $rows[]=[$label,$id,$u['LoadState']??null,$u['ActiveState']??null,$u['UnitFileState']??null,$u['Result']??null];
    }
    return $rows;
}
function iptm_observation_units_panel(): void {
    if(($_SESSION['role']??'viewer')!=='admin')return;
    iptm_view_start('Servizi e automazioni IPTM','Stato osservato da systemd. Un timer attivo non dimostra l’esecuzione riuscita del servizio o la validità dei backup.');
    try{
        [$rc,$raw]=run(array_merge(['/usr/bin/systemctl','--no-pager','show','--property=Id,LoadState,ActiveState,UnitFileState,Result'],array_keys(iptm_observation_units_catalog())),null,6.0,32768);
        if($rc!==0||!is_string($raw)||trim($raw)==='')throw new RuntimeException('systemd non disponibile');
        iptm_view_table(['Funzione','Unità','Caricamento','Stato','Abilitazione','Esito servizio'],iptm_observation_units_decode($raw),'Unità di osservazione e recupero');
    }catch(Throwable $e){iptm_view_error('Stato delle unità non verificabile. Nessuna deduzione su disponibilità o esito.');}
    echo '<p class="mut">Le unità opzionali richiedono configurazione esplicita. Questa pagina non modifica systemd, firewall o rete.</p>';
    iptm_view_end();
}

/** Read-only firewall security operations; not the security commit or QoS console. */
function pg_security_operations(): void {
    $tab = $_GET['t'] ?? 'summary';
    if (!is_string($tab)||!in_array($tab, ['summary','policies','history','services'], true)) $tab = 'summary';
    echo '<div class="card"><h2>Centro operativo · Sicurezza</h2>';
    echo '<p class=mut>Analisi in sola lettura di regole iptables IPv4 e contatori. Nessuna applicazione, cattura o modifica della rete. I contatori possono azzerarsi dopo riavvii o ricaricamenti.</p>';
    echo '<div class=ops><a class="btn '.($tab==='summary'?'g':'s').'" href="?p=operations&amp;t=summary">Panoramica</a> '
        .'<a class="btn '.($tab==='policies'?'g':'s').'" href="?p=operations&amp;t=policies">Esplora policy</a> '
        .(($_SESSION['role']??'viewer')==='admin'?'<a class="btn s" href="?p=operations&amp;t=history">Campioni e contatori</a> <a class="btn s" href="?p=operations&amp;t=services">Servizi e automazioni</a> ':'')
        .'<a class="btn s" href="?p=log">Registro eventi</a></div></div>';
    if($tab==='history'){iptm_counter_history_panel();return;}
    if($tab==='services'){if(($_SESSION['role']??'viewer')!=='admin'){iptm_view_error('Sezione riservata agli amministratori.');return;}iptm_observation_units_panel();return;}
    $L=live_state();
    if (empty($L['ok'])) {
        echo '<div class="card msg warn">Stato delle policy non disponibile: lettura iptables-save/helper fallita. Non significa che il firewall sia disabilitato. <a href="?p=postcheck">Apri diagnosi</a>.</div>';
        return;
    }
    $rules=(array)($L['rules']??[]);
    $f=iptm_ops_rule_filters($_GET);
    $view=iptm_ops_rule_rows($rules,$f);
    $total=count($rules);
    $zero=0; $blocks=0;
    foreach($rules as $r) {if ((int)($r['p']??0)===0)++$zero; if (iptm_ops_rule_verdict((string)($r['r']??''))==='block')++$blocks;}
    echo '<div class=tiles>'.tile('Regole lette',number_format($total)).tile('Con 0 hit',number_format($zero)).tile('Azioni di blocco',number_format($blocks)).'</div>';
    if ($tab==='summary') {
        echo '<div class=card><h3>Stato delle policy</h3><p class=mut>Il contatore di una regola cresce quando un pacchetto la attraversa. Zero hit non dimostra che sia superflua. Le policy non vengono ottimizzate o rimosse automaticamente.</p>';
        $pol=(array)($L['pol']??[]);
        echo '<table><tr><th>Catena</th><th>Policy predefinita</th></tr>';
        foreach(['INPUT','FORWARD','OUTPUT'] as $chain) echo '<tr><td>'.h($chain).'</td><td>'.h($pol[$chain]??'non rilevata').'</td></tr>';
        echo '</table>';
        if ($view['review']) {
            echo '<details><summary>Regole INPUT permissive da riesaminare ('.count($view['review']).' esempi)</summary><p class=mut>Possibili eccezioni intenzionali: rilevamento indicativo, non vulnerabilità confermate.</p><ul>';
            foreach($view['review'] as $r) echo '<li><code>'.h($r).'</code></li>';
            echo '</ul></details>';
        }
        echo '<p class=ops><a class="btn s" href="?p=operations&amp;t=policies&amp;hit=no">Regole a 0 hit</a> <a class="btn s" href="?p=impact">Confronta bozza e live</a> <a class="btn s" href="?p=tracer">Simula bozza</a></p>';
        echo '<p class=mut>Il tracer usa la <b>bozza</b>, non il kernel: ipset, NAT, stato delle connessioni e regole esterne possono influire sul percorso reale.</p></div>';
        echo '<div class=card><h3>Indaga un problema</h3><div class=ops><a class="btn s" href="?p=health#health-policy">Salute e Preflight sicurezza</a> <a class="btn s" href="?p=zones">Zone e dispositivi</a> <a class="btn s" href="?p=dnsaudit">Percorso DNS</a> <a class="btn s" href="?p=log">Eventi</a> <a class="btn s" href="?p=history">Cronologia e backup</a></div></div>';
        return;
    }
    echo '<div class=card><h3>Esplora policy · iptables IPv4</h3><form method=get class=row><input type=hidden name=p value=operations><input type=hidden name=t value=policies>';
    echo '<label class=fl><span>Contiene</span><input type=search name=q maxlength=80 data-iptm-layout="ui-fa2d82fc85" value="'.h($f['q']).'" placeholder="IP, porta, commento, target"></label>';
    echo '<label class=fl><span>Catena</span><input name=chain maxlength=28 data-iptm-layout="mw140" value="'.h($f['chain']).'" placeholder="tutte"></label>';
    echo '<label class=fl><span>Tabella</span>'.sel('table',['all'=>'Tutte','filter'=>'filter','nat'=>'nat','mangle'=>'mangle','raw'=>'raw','security'=>'security'],$f['table']).'</label>';
    echo '<label class=fl><span>Verdetto</span>'.sel('verdict',['all'=>'Tutti','accept'=>'ACCEPT','block'=>'DROP/REJECT','other'=>'Altri/salti'],$f['verdict']).'</label>';
    echo '<label class=fl><span>Utilizzo</span>'.sel('hit',['all'=>'Tutte','yes'=>'Con hit','no'=>'0 hit'],$f['hit']).'</label>';
    echo '<div class=fl><span>&nbsp;</span><button class=g>Applica filtri</button></div></form>';
    echo '<p class=mut>Filtrate: '.number_format($view['total']).' · pagina '.(int)$view['page'].' di '.(int)$view['pages'].' · ordinate per pacchetti. Valori cumulativi; non sono velocità al secondo.</p>';
    echo '<div data-iptm-layout="scroll"><table><tr><th>Tabella / catena</th><th>Verdetto</th><th>Pacchetti</th><th>Byte</th><th>Regola attiva</th></tr>';
    foreach($view['rows'] as $r) echo '<tr><td>'.h($r['table']).' / '.h($r['chain']).'</td><td>'.h(strtoupper($r['verdict'])).'</td><td>'.number_format($r['packets']).'</td><td>'.hb($r['bytes']).'</td><td><code data-iptm-layout="ui-1dcaf1af29">'.h($r['rule']).'</code></td></tr>';
    echo '</table></div>';
    if (!$view['rows']) echo '<p class=mut>Nessuna regola corrispondente.</p>';
    if ($view['pages']>1) {
        echo '<div class=ops>';
        foreach ([max(1,$view['page']-1),min($view['pages'],$view['page']+1)] as $i=>$n) {
            if (($i===0 && $view['page']===1)||($i===1 && $view['page']===$view['pages'])) continue;
            $query=http_build_query(['p'=>'operations','t'=>'policies','q'=>$f['q'],'chain'=>$f['chain'],'table'=>$f['table'],'verdict'=>$f['verdict'],'hit'=>$f['hit'],'page'=>$n],'','&',PHP_QUERY_RFC3986);
            echo '<a class="btn s" href="?'.h($query).'">'.($i===0?'Precedente':'Successiva').'</a>';
        }
        echo '</div>';
    }
    echo '<p class=ops><a class="btn s" href="?p=rules">Modifica bozza regole</a> <a class="btn s" href="?p=apply">Verifica e applica</a></p></div>';
}

function pg_impact() {
    $A = impact_analyze();
    echo '<div class=card><h2>Analisi impatto regole</h2>';
    echo '<p class=mut>Panoramica su cosa stanno facendo le regole <b>attive nel kernel</b> (contatori) e su come la <b>bozza</b> cambierebbe la situazione se applicata.</p>';
    if (!$A['ok']) {
        echo '<div class="msg err">Impossibile leggere i contatori (helper/sudo). Controlla l\'installazione.</div></div>';
        return;
    }
    $t = $A['totals'];
    echo '<div class=row data-iptm-layout="ui-34311ab5e4">';
    $card = function ($label, $val, $hint = '') {
        echo '<div data-iptm-layout="ui-062af3e9ad"><div class=mut>' . h($label) . '</div><div data-iptm-layout="ui-aa698dcc74">' . h((string)$val) . '</div>' . ($hint ? '<div class=mut>' . h($hint) . '</div>' : '') . '</div>';
    };
    $card('Regole attive', number_format($t['rules']));
    $card('Con almeno 1 hit', number_format($t['hit']));
    $card('Mai usate (0 hit)', number_format($t['zero']));
    $card('Pkts DROP/REJECT', number_format($t['drop_pkts']));
    $card('Pkts ACCEPT', number_format($t['accept_pkts']));
    echo '</div>';

    if ($A['pol']) {
        echo '<h3>Policy catene filter</h3><table><tr><th>Catena</th><th>Policy</th></tr>';
        foreach ($A['pol'] as $ch => $pol) {
            $b = $pol === 'DROP' ? 'b-DROP' : ($pol === 'ACCEPT' ? 'b-ACCEPT' : 'b-jump');
            echo '<tr><td>' . h($ch) . '</td><td><span class="b ' . $b . '">' . h($pol) . '</span></td></tr>';
        }
        echo '</table>';
    }

    if ($A['risks']) {
        echo '<h3>Avvisi</h3><ul>';
        foreach ($A['risks'] as $r) echo '<li class=mut>' . h($r) . '</li>';
        echo '</ul>';
    }

    if (function_exists('chart_hbar_svg') && $A['top_drop']) {
        $hd = [];
        foreach (array_slice($A['top_drop'], 0, 10) as $x) {
            $lab = preg_replace('/^-A\s+\S+\s+/', '', $x['r'] ?? '');
            if (strlen($lab) > 42) $lab = substr($lab, 0, 40) . '…';
            $hd[] = ['label' => $lab ?: ($x['t'] ?? 'drop'), 'value' => (float)($x['p'] ?? 0)];
        }
        echo '<h3>Grafico blocchi (pacchetti)</h3>' . chart_hbar_svg($hd, ['color' => '#ef4444', 'label_w' => 180, 'max' => 10]);
    }
    echo '<h3>Blocchi più attivi (DROP / REJECT)</h3>';
    if (!$A['top_drop']) echo '<p class=mut>Nessuna regola di blocco con contatori.</p>';
    else {
        echo '<div data-iptm-layout="scroll"><table><tr><th>Pacchetti</th><th>Byte</th><th>Tab</th><th>Regola</th></tr>';
        foreach ($A['top_drop'] as $x) {
            echo '<tr><td>' . number_format($x['p']) . '</td><td>' . hb($x['b']) . '</td><td>' . h($x['t']) . '</td><td><code style="display:block;white-space:pre-wrap">' . h($x['r']) . '</code></td></tr>';
        }
        echo '</table></div>';
    }

    echo '<h3>Accept più usati</h3>';
    if (!$A['top_accept']) echo '<p class=mut>—</p>';
    else {
        echo '<div data-iptm-layout="scroll"><table><tr><th>Pacchetti</th><th>Byte</th><th>Regola</th></tr>';
        foreach ($A['top_accept'] as $x) {
            echo '<tr><td>' . number_format($x['p']) . '</td><td>' . hb($x['b']) . '</td><td><code style="display:block;white-space:pre-wrap">' . h($x['r']) . '</code></td></tr>';
        }
        echo '</table></div>';
    }

    echo '<h3>Regole mai usate (prime 20)</h3><p class=mut>Zero pacchetti dal boot o dall\'ultimo reset contatori. Possono essere redundant, troppo specifiche o semplicemente quiete.</p>';
    if (!$A['never']) echo '<p class=mut>Nessuna (o contatori non disponibili).</p>';
    else {
        echo '<div data-iptm-layout="scroll"><table><tr><th>Tab</th><th>Regola</th></tr>';
        foreach ($A['never'] as $x) {
            echo '<tr><td>' . h($x['t']) . '</td><td><code style="display:block;white-space:pre-wrap">' . h($x['r']) . '</code></td></tr>';
        }
        echo '</table></div>';
    }

    $d = $A['draft'];
    echo '<h3>Impatto della bozza (se applicata)</h3>';
    echo '<table><tr><th>Regole invariate</th><th>Nuove in bozza</th><th>Rimosse rispetto al live</th></tr>';
    echo '<tr><td>' . (int)$d['same'] . '</td><td>' . (int)$d['added'] . '</td><td>' . (int)$d['removed'] . '</td></tr></table>';
    if ($d['by_chain']) {
        arsort($d['by_chain']);
        echo '<p class=mut>Regole abilitate in bozza per catena:</p><table><tr><th>Catena</th><th>N.</th></tr>';
        foreach ($d['by_chain'] as $ch => $n) echo '<tr><td>' . h($ch) . '</td><td>' . $n . '</td></tr>';
        echo '</table>';
    }
    echo '<p class=ops data-iptm-layout="mt12"><a class="btn s" href="?p=apply">Vai ad Applica / Verifica</a> <a class="btn s" href="?p=tracer">Packet tracer</a> <a class="btn s" href="?p=rules">Elenco regole</a></p>';
    echo '</div>';
}

function pg_tracer() {
    global $M;$interfaces=sys_ifaces();$interfaces['lo']=['127.0.0.1/8','::1/128'];
    if(($_GET['family']??'4')==='6'){
        [$rc,$addresses]=run([BIN_IP,'-o','-6','addr','show'],null,3.0,1048576);
        if($rc===0)foreach(explode("\n",$addresses) as $line)if(preg_match('/^\d+:\s+([^@\s:]+)(?:@[^\s]+)?\s+inet6\s+(\S+)/',$line,$m)&&isset($interfaces[$m[1]])&&v6_prefixes_ok($m[2]))$interfaces[$m[1]][]=$m[2];
    }
    $options=[''=>'Non specificata'];foreach(array_keys($interfaces) as $name)$options[$name]=$name;
    $query=fn($key,$default='')=>is_string($_GET[$key]??null)?$_GET[$key]:$default;
    iptm_view_start('Simula un pacchetto IPv4 / IPv6','Controlla il percorso nella bozza, non nella rete attiva. Non invia pacchetti e non modifica regole.');
    echo '<form method="get" class="iptm-workspace-form"><input type="hidden" name="p" value="tracer"><div class="row">';
    echo '<label class="fl"><span>Famiglia</span><select name="family"><option value="4"'.($query('family','4')==='4'?' selected':'').'>IPv4</option><option value="6"'.($query('family','4')==='6'?' selected':'').'>IPv6</option></select></label>';
    foreach(['flow'=>['Percorso',['local'=>'Verso questo host (INPUT)','forward'=>'Attraverso il router (FORWARD)','out'=>'Da questo host (OUTPUT)'],'local'],'in'=>['Ingresso',$options,''],'out'=>['Uscita',$options,''],'proto'=>['Protocollo',['tcp'=>'TCP','udp'=>'UDP','icmp'=>'ICMP','ipv6-icmp'=>'ICMPv6'],'tcp'],'state'=>['Stato',['NEW'=>'Nuova connessione','ESTABLISHED'=>'Connessione stabilita'],'NEW'],'direction'=>['Direzione conntrack',[''=>'Automatica / sconosciuta','ORIGINAL'=>'Originale','REPLY'=>'Risposta'],'']] as $key=>[$label,$choices,$default])echo '<label class="fl"><span>'.iptm_view_text($label).'</span>'.sel($key,$choices,$query($key,$default)).'</label>';
    foreach(['src'=>['IP origine','192.168.1.50'],'dst'=>['IP destinazione','192.168.1.2'],'sport'=>['Porta origine','50000'],'dport'=>['Porta destinazione','22'],'mac'=>['MAC di ingresso (facoltativo)','02:00:00:00:00:01'],'icmp'=>['Tipo ICMP / ICMPv6','echo-request'],'hoplimit'=>['Hop limit IPv6','255']] as $key=>[$label,$ph])echo '<label class="fl"><span>'.iptm_view_text($label).'</span><input name="'.$key.'" value="'.h($query($key)).'" placeholder="'.h($ph).'"'.(in_array($key,['src','dst'],true)?' required':'').'></label>';
    $canCompare=($_SESSION['role']??'viewer')==='admin';
    if($canCompare)echo '<label class="fl"><span><input type="checkbox" name="compare_live" value="1"'.($query('compare_live')==='1'?' checked':'').'> Confronta con le regole lette dal kernel</span><small>Solo lettura: non invia pacchetti e non verifica i match dinamici.</small></label>';
    echo '</div><div class="iptm-workspace-actions"><button type="submit" class="g">Esegui simulazione</button></div></form>';iptm_view_end();
    if(!array_key_exists('src',$_GET)&&!array_key_exists('dst',$_GET))return;
    iptm_view_start('Risultato teorico');
    try {$packet=lab46_iptm_trace_input($_GET,$interfaces);$text=$packet['family']==='6'?v6_get():ser($M);if(strlen($text)>1048576||substr_count($text,"\n")>6000)throw new RuntimeException('Bozza oltre il limite della simulazione.');$model=parse_rules($text);$result=lab46_trace_packet($model,$packet);}catch(Throwable $e){iptm_view_error($e->getMessage());iptm_view_end();return;}
    $notes=array_unique((array)($result['nt']??[]));$verdict=(string)($result['verdict']??'');
    echo '<p><strong>'.iptm_view_text($notes?'Esito condizionato (non determinato con certezza)':match($verdict){'ACCEPT'=>'Accettato nella simulazione','DROP'=>'Scartato nella simulazione','REJECT'=>'Rifiutato nella simulazione',default=>'Esito non determinato'}).'</strong></p>';
    if($notes)echo '<p class="msg warn" role="status">Esito illustrativo: '.iptm_view_text($verdict).'. Non è una decisione accertata del kernel.</p>';
    $decision=iptm_lab_decision($result);
    echo '<p class="mut">Origine: bozza · SHA-256 <code>'.h(hash('sha256',$text)).'</code></p>';
    if($decision['kind']!=='none'){
        echo '<h3>Motivo del blocco simulato</h3>';
        iptm_view_table(['Tabella / catena','Origine','Regola o policy'],[[$decision['location'],$decision['kind']==='policy'?'Policy predefinita':'Regola n. '.$decision['position'],$decision['rule']]],'Decisione terminale nella simulazione');
    }elseif(!empty($result['where']))echo '<p>Decisione: '.iptm_view_text($result['where']).'</p>';
    if(!empty($result['k']['dnat']))echo '<p>DNAT: '.iptm_view_text($result['k']['d'].':'.$result['k']['dport']).'</p>';
    if(!empty($result['k']['snat']))echo '<p>SNAT: '.iptm_view_text($result['k']['snat']).'</p>';
    $rows=[];foreach($result['steps'] as [$table,$chain,$n,$rule])$rows[]=[$table.' / '.$chain,$n?:'Policy',$rule];
    iptm_view_table(['Tabella / catena','Posizione','Regola'],$rows,'Percorso simulato');
    foreach($notes as $note)echo '<p class="mut">'.iptm_view_text($note).'</p>';
    echo '<p class="mut">Routing, ipset, limiti dinamici e payload non sono completamente simulati. Verifica la connettività durante la prova reale.</p>';iptm_view_end();
    if(!$canCompare||$query('compare_live')!=='1')return;
    iptm_view_start('Confronto bozza / kernel','Confronto statico sul medesimo pacchetto. Il dump non è una prova del traffico reale e può cambiare durante la lettura.');
    try{
        [$rc,$liveText]=run([BIN_SUDO,'-n',HELPER,$packet['family']==='6'?'save6':'save'],null,8.0,1048576);
        if($rc!==0||!is_string($liveText)||trim($liveText)===''||strlen($liveText)>1048576||substr_count($liveText,"\n")>6000||!preg_match('/^\*filter\s*$/m',$liveText))throw new RuntimeException('Dump del kernel non disponibile o oltre i limiti.');
        $liveModel=parse_rules($liveText);
        if(tb($liveModel,'filter')<0)throw new RuntimeException('Tabella filter non disponibile.');
        foreach($liveModel as $block)if(($block['k']??'')==='table'&&empty($block['closed']))throw new RuntimeException('Dump del kernel incompleto.');
        $liveResult=lab46_trace_packet($liveModel,$packet);
        $liveDecision=iptm_lab_decision($liveResult);
        iptm_view_table(['Origine','Esito teorico','Decisione terminale'],[
            ['Bozza',$verdict,$decision['location']?:'Non individuata'],
            ['Kernel',$liveResult['verdict'],$liveDecision['location']?:'Non individuata']
        ],'Confronto degli esiti teorici');
        $comparison=iptm_lab_compare($result,$liveResult);
        echo '<p>'.iptm_view_text(match($comparison){'same'=>'Stesso esito teorico; non dimostra equivalenza delle policy.','different'=>'Esiti teorici differenti: verifica le regole e le integrazioni attive.',default=>'Confronto non determinato.'}).'</p>';
        echo '<p class="mut">Dump kernel · SHA-256 <code>'.h(hash('sha256',$liveText)).'</code></p>';
        if($liveDecision['kind']!=='none')iptm_view_table(['Tabella / catena','Origine','Regola o policy'],[[$liveDecision['location'],$liveDecision['kind']==='policy'?'Policy predefinita':'Regola n. '.$liveDecision['position'],$liveDecision['rule']]],'Decisione terminale nel dump');
        $liveRows=[];foreach($liveResult['steps'] as [$table,$chain,$n,$rule])$liveRows[]=[$table.' / '.$chain,$n?:'Policy',$rule];
        iptm_view_table(['Tabella / catena','Posizione','Regola'],$liveRows,'Percorso teorico nel dump kernel');
        foreach(array_unique((array)($liveResult['nt']??[])) as $note)echo '<p class="mut">'.iptm_view_text($note).'</p>';
    }catch(Throwable $e){iptm_view_error('Confronto kernel non disponibile o incompleto. La simulazione della bozza resta consultabile.');}
    iptm_view_end();
}

function pg_lists() {
    global $M;
    $S = S_get();
    $activeLists = count(array_filter($S['blocklists'] ?? [], static fn($b) => is_array($b) && !empty($b['on'])));
    // A fresh configuration starts from the recommended set, preselected in
    // inbound direction. Nothing is enabled until the operator saves the draft.
    $seedRecommended = empty($S['blocklists']);
    echo iptm_ipset_optimization_ui($S,ser($M)); [, $st] = priv('lists-status');
    $arow = fn($i, $a) => '<tr><td><input name="al[' . $i . '][name]" value="' . h($a['name'] ?? '') . '" placeholder="NAS"></td><td><input name="al[' . $i . '][items]" value="' . h($a['items'] ?? '') . '" placeholder="192.168.1.10 192.168.1.11 oppure 80,443"></td><td><label><input type=checkbox name="al[' . $i . '][del]" value=1> elimina</label></td></tr>';
    $crow = fn($i, $b) => '<tr><td><input type=hidden name="bc[' . $i . '][id]" value="' . h($b['id'] ?? '') . '"><input name="bc[' . $i . '][name]" value="' . h($b['name'] ?? '') . '" placeholder="Nome"></td><td><input name="bc[' . $i . '][url]" value="' . h($b['url'] ?? '') . '" placeholder="https://…/lista.txt"></td><td>' . iptm_direction_checkboxes('bc[' . $i . '][dir]', $b ? iptm_feed_direction_ui($b) : 'in') . '</td><td><label><input type=checkbox name="bc[' . $i . '][on]" value=1' . (!isset($b['on']) || $b['on'] ? ' checked' : '') . '> attiva</label> <label><input type=checkbox name="bc[' . $i . '][del]" value=1> elimina</label></td></tr>';
    $t = '<h3>Alias (gruppi con nome)</h3><p class=mut>Reti/IP (usabili come <code>@nome</code> in sorgente/destinazione) oppure porte (usabili come <code>@nome</code> nelle porte). Aggiornare un alias aggiorna tutte le regole che lo usano.</p><table id=altab><tr><th>Nome</th><th>Elementi</th><th></th></tr>';
    foreach ($S['aliases'] as $i => $a) $t .= $arow($i, $a); $t .= '</table><template id=altpl>' . $arow('__i__', []) . '</template><p><button type=button class=s data-tpl="#altpl" data-into="#altab">＋ Aggiungi alias</button></p>';
    $t .= '<h3>Ottimizzazione blacklist IPv4</h3>'.dd_radio($S,'bl_aggregate','Aggrega liste per direzione','Facoltativo. Un unico match per sorgenti e uno per destinazioni; limite di logging condiviso per direzione. Nessuna modifica alle whitelist o a CrowdSec. Tutti i feed membri devono essere già popolati.');
    $t .= dd_radio($S,'bl_local_only','Esclusioni blacklist limitate alle reti locali','Facoltativo: conserva reti locali connesse/configurate, loopback, link-local e multicast. Le altre reti private possono essere bloccate dai feed bogon. Modalità precedente conservata in aggiornamento.');
    $t .= dd_radio($S,'iot_ipset_mac','Compatta gruppi IoT IPv4 con IPSet MAC','Facoltativo. Solo gruppi omogenei verificati; nessuna modifica alle regole IPv6 o alla quarantena. Collaudo isolato obbligatorio.');
    $t .= '<h3>Liste di IP malevoli (aggiornate ogni giorno)</h3><p class=mut>Seleziona <b>Attiva</b> e almeno una direzione. Per disattivare una lista togli <b>Attiva</b> e salva la bozza. Conferma poi le regole del firewall. In modalità compatibile tutte le reti private e le LAN sono escluse dai feed (FireHOL Level 1 contiene anche bogon). In modalità locale sono escluse solo le reti indicate sopra. Il blocco manuale e CrowdSec sono indipendenti. Spamhaus ha unito EDROP a DROP. Se usi ancora EDROP, seleziona DROP nelle direzioni desiderate e disattiva EDROP. Verifica il caricamento di DROP prima di applicare la bozza.</p><p><strong>In parole semplici:</strong> queste liste bloccano in ingresso indirizzi noti per attacchi o malware. Non sostituiscono password forti, aggiornamenti e regole del firewall.</p><p class=ops><button type=button class="s" data-check-recommended="' . h(implode(',', BL_RECOMMENDED)) . '">★ Seleziona le liste consigliate (ingresso)</button> <span class=mut>' . (int)$activeLists . ' attive ora; rivedi le scelte e salva la bozza.</span> <span class=mut role=status data-check-recommended-status></span></p>' . ($seedRecommended ? '<p class="msg warn">Configurazione iniziale: le liste consigliate sono già selezionate in ingresso. Deseleziona quelle che non vuoi, poi salva la bozza.</p>' : '') . '<table><tr><th>Lista</th><th>Attiva</th><th>Direzione</th></tr>';
    $cur = []; foreach ($S['blocklists'] as $b) $cur[$b['id']] = $b;
    foreach (BL_PRESETS as $id => [$nm]) {
        if ($id === 'spamhaus_edrop' && empty($cur[$id]['on'])) continue;
        $recommended = in_array($id, BL_RECOMMENDED, true);
        $on = !empty($cur[$id]['on']) || ($seedRecommended && $recommended);
        $feed = $cur[$id] ?? ($on ? ['on' => 1, 'dir' => 'in'] : []);
        $t .= '<tr><td>' . h($nm) . ($recommended ? ' <span class=mut>· consigliata</span>' : '') . '</td><td><input type=checkbox name="bp[' . $id . ']" value=1' . ($on ? ' checked' : '') . '></td><td>' . iptm_direction_checkboxes('bd[' . $id . ']', iptm_feed_direction_ui($feed)) . '</td></tr>';
    }
    $t .= '</table><p class=mut>Liste personalizzate (URL http/https con un IP o CIDR per riga):</p><table id=bctab><tr><th>Nome</th><th>URL</th><th>Direzione</th><th></th></tr>'; $n = 0;
    foreach ($S['blocklists'] as $b) if (!isset(BL_PRESETS[$b['id']])) $t .= $crow($n++, $b); $t .= '</table><template id=bctpl>' . $crow('__i__', []) . '</template><p><button type=button class=s data-tpl="#bctpl" data-into="#bctab">＋ Lista personalizzata</button></p>';
    $t .= '<h3>Blocco per Paese (GeoIP)</h3>' . dd_radio($S, 'geo_on', 'Blocca i Paesi indicati', 'Liste da ipdeny.com, aggiornate ogni giorno.') . dd_in($S, 'geo_codes', 'Codici Paese', 'CN,RU', 'Codici ISO a 2 lettere separati da virgola.', '300px');
    $ch = ''; foreach (GEO_NAMES as $c => $nm) $ch .= '<a href="#" class=chip data-fill=geo_codes data-v="' . $c . '" data-add=1>' . $c . ' ' . h($nm) . '</a>';
    $t .= dd('Scelta rapida', $ch) . dd('Direzione', sel('geo_dir', ['both' => 'entrambe', 'in' => 'solo ingresso', 'out' => 'solo uscita'], $S['geo_dir']));
    $t .= '<h3>Regole per nome di dominio (FQDN)</h3><label class=fl><span>Una regola per riga: nome azione host…</span><textarea name=fqdn_rules rows=4 placeholder="social block facebook.com instagram.com&#10;aggiornamenti allow deb.debian.org">' . h($S['fqdn_rules'] ?? '') . '</textarea><small>Azione <b>block</b> (scarta il traffico in transito verso quegli host) o <b>allow</b> (esclude dalle liste IP destinazione, senza autorizzare il transito). I nomi vengono risolti ogni 1 ora in indirizzi IPv4: i siti dietro CDN condivisi possono coinvolgere altri servizi. Nome: lettere/numeri, max 12.</small></label>';
    $t .= '<h3>Lista bianca</h3><label class=fl><span>IP/reti esclusi dalle liste sorgente</span><textarea name=manual_allow rows=2 placeholder="192.0.2.10 198.51.100.0/24">' . h($S['manual_allow'] ?? '') . '</textarea><small>Eccezione alle liste IP sorgente; non autorizza servizi, non scavalca blocchi manuali, CrowdSec diretto o isolamento.</small></label>';
    $t .= '<h3>Blocco manuale</h3><label class=fl><span>IP/reti sempre bloccati</span><textarea name=manual_block rows=3 placeholder="203.0.113.7 198.51.100.0/24">' . h($S['manual_block']) . '</textarea><small>Si alimenta anche dai pulsanti ⛔ nelle pagine Log, Connessioni e IPS.</small></label>';
    echo '<div class=card><h2>Alias · Liste · GeoIP</h2>' . '<form method=post class=acc>' . fh('p=lists') . '<input type=hidden name=action value=lists_apply>' . $t . '<input type=hidden name=_lists_complete value=1><p class=sticky><button>💾 Salva e aggiorna le liste</button> <span class=mut>Il download avviene in background.</span></p></form>
<h3>Stato delle liste</h3><pre>' . h(trim($st) ?: 'Nessuna lista scaricata. Seleziona le liste consigliate qui sopra e premi «Salva e aggiorna le liste».') . '</pre><form method=post>' . fh('p=lists') . '<input type=hidden name=action value=lists_refresh><button class=s>↻ Aggiorna ora</button></form></div>';
}
// IPTM 4: pg_sqm moved to modules/34_qos_pages.php (loaded before POST controller).
function pg_v6() {
    $S = S_get(); $storedV6 = is_array($S['v6'] ?? null) ? $S['v6'] : []; $V = $storedV6 + v6_def();
    if (!array_key_exists('wg_port', $storedV6)) $V['wg_port'] = (int)($S['wg_port'] ?? 51820);
    if (!array_key_exists('wg_if', $storedV6)) $V['wg_if'] = (string)($S['wg_if'] ?? 'wg0');
    if (!preg_match('/^[A-Za-z0-9_.-]{1,15}$/D', (string)$V['wg_if'])) $V['wg_if'] = 'wg0';
    $txt = v6_get(); $v6Rev = hash('sha256', $txt); $if = array_keys(sys_ifaces()); $wgi = wg_info();
    $v6KernelDisabled = trim((string)@file_get_contents('/proc/sys/net/ipv6/conf/all/disable_ipv6')) === '1';
    $V['wg_if'] = wg_preferred_iface($wgi['ifaces'] ?? [], (string)$V['wg_if']);
    $wgIfaces = array_values(array_unique(array_merge($wgi['ifaces'] ?? [], [$V['wg_if']])));
    $wgOpts = array_combine($wgIfaces ?: ['wg0'], $wgIfaces ?: ['wg0']);
    $ck = fn($k, $l) => '<label data-iptm-layout="ui-d26a99877d"><input type=checkbox name=' . $k . ' value=1' . (!empty($V[$k]) ? ' checked' : '') . '> ' . $l . '</label>';
    [$ctlRc, $ctlOut, $ctlErr] = priv('ipv6-control', null, ['status']);
    $ctl = [];
    if ($ctlRc === 0) foreach (preg_split('/\r?\n/', $ctlOut) as $line) {
        if (preg_match('/^(state|boot_disabled|all|default|interfaces|pending|pending_mode|seconds_left|persistent)=(.*)$/D', $line, $m))
            $ctl[$m[1]] = substr($m[2], 0, 1800);
    }
    $remote = preg_replace('/^::ffff:/i', '', (string)($_SERVER['REMOTE_ADDR'] ?? ''));
    $adminV4 = ($_SESSION['role'] ?? '') === 'admin' && (bool)filter_var($remote, FILTER_VALIDATE_IP, FILTER_FLAG_IPV4);
    echo '<div class="card"><h2>Gestione IPv6 del kernel (tutte le interfacce)</h2>';
    if ($ctlRc !== 0) echo '<div class="msg warn">Stato kernel non disponibile: '. h(herr($ctlOut . $ctlErr)) .'</div>';
    else {
        $st6 = $ctl['state'] ?? 'unknown';
        echo '<p><b>Stato effettivo:</b> '.h($st6).' · <b>all:</b> '.h($ctl['all'] ?? '?')
           .' · <b>default (interfacce future):</b> '.h($ctl['default'] ?? '?')
           .' · <b>persistenza IPTM:</b> '.(!empty($ctl['persistent']) && $ctl['persistent']==='1'?'presente':'non configurata').'</p>';
        if (!empty($ctl['interfaces'])) echo '<p class="mut"><b>Interfacce attuali:</b> '.h($ctl['interfaces']).'</p>';
        if (($ctl['boot_disabled'] ?? '') === '1') echo '<div class="msg warn">IPv6 disabilitato dal boot del kernel: per riabilitarlo occorre correggere i parametri di avvio e riavviare; IPTM non li modifica automaticamente.</div>';
        if (($ctl['pending'] ?? '') === '1') {
            echo '<div class="msg warn"><b>Conferma richiesta:</b> '.h($ctl['pending_mode'] ?? '').' · circa '.(int)($ctl['seconds_left']??0).' secondi rimasti. Prova SSH, DNS e rete locale dalla connessione IPv4.</div>';
            if ($adminV4) echo '<div class="ops"><form method="post">'.fh('p=v6').'<input type="hidden" name="action" value="ipv6_kernel_confirm"><button class="g">Conferma definitivamente</button></form><form method="post">'.fh('p=v6').'<input type="hidden" name="action" value="ipv6_kernel_rollback"><button class="d">Ripristina subito IPv6 precedente</button></form></div>';
        } elseif ($adminV4) {
            echo '<p class="mut">Il controllo modifica i flag correnti <code>all</code>, <code>default</code> e ogni interfaccia; crea <code>/etc/sysctl.d/99-iptm-ipv6.conf</code> per applicarli ai riavvii e alle interfacce future. Watchdog di 120 secondi: senza conferma tenta il rollback automatico. Non cambia il backend firewall.</p>';
            echo '<form method="post">'.fh('p=v6').'<input type="hidden" name="action" value="ipv6_kernel_apply"><label class="fl"><span>Operazione</span><select name="ipv6_mode"><option value="disable">Disabilita IPv6 su tutte le interfacce</option><option value="enable">Riabilita IPv6 su tutte le interfacce</option></select></label><button class="g">Applica ora</button></form>';
        } else echo '<p class="mut">Operazione disponibile soltanto a un amministratore collegato via IPv4 e senza transazioni pendenti.</p>';
    }
    echo '</div>';
    echo '<div class=card><h2>IPv6</h2><p class=mut>Firewall IPv6 semplice (file <code>/etc/iptables/rules.v6</code>): chiuso di default, ICMPv6 consentito, servizi solo dai prefissi indicati. Per regole avanzate modifica il testo qui sotto.</p>'
       . ($v6KernelDisabled ? '<div class="msg warn" role=status>IPv6 è disabilitato nel kernel. Puoi modificare la bozza, ma l’applicazione è bloccata perché non è possibile garantire il salvataggio dello stato IPv6 per il rollback. Non riabilitare IPv6 dalla dashboard senza verificare la connettività.</div>' : '')
       . '<form method=post class=acc>' . fh('p=v6') . '<input type=hidden name=rev6 value=' . h($v6Rev) . '><input type=hidden name=action value=v6_save><h3>Opzioni</h3>' .
        dd('Modo', sel('mode', ['host' => 'Host (non inoltra)', 'router' => 'Router (inoltra LAN → WAN)'], $V['mode'])) . dd('Interfaccia LAN', sel('lan_if', array_merge(['' => '—'], array_combine($if, $if)), $V['lan_if'])) . dd('Interfaccia WAN', sel('wan_if', array_merge(['' => '—'], array_combine($if, $if)), $V['wan_if'])) .
        dd('Prefissi peer WireGuard IPv6', '<input name=wg_prefix value="' . h($V['wg_prefix'] ?? '') . '" data-iptm-layout="mw420">', 'Necessari per accesso IPv6 dal tunnel; separati da virgola.') . dd('Prefissi fidati', '<input name=lan_prefix value="' . h($V['lan_prefix']) . '" data-iptm-layout="mw420">', 'Separati da virgola (es. fe80::/10,2001:db8:1::/64). Da questi prefissi si accede ai servizi.') .
        dd('Servizi', $ck('icmp', 'ICMPv6 (necessario)') . $ck('dhcp6', 'DHCPv6 client') . $ck('ssh', 'SSH') . $ck('log', 'Log scarti') . $ck('crowdsec', 'CrowdSec IPv6') . $ck('bogon', 'Scarta ULA/documentazione dal WAN') . $ck('ssh_rl', 'Limite tentativi SSH')) . dd('WireGuard IPv6 / NAT66', $ck('wg_on', 'Consenti traffico WireGuard IPv6') . '<label class=fl><span>Interfaccia VPN</span>' . sel('wg_if', $wgOpts, (string)$V['wg_if']) . '</label><label class=fl><span>Porta UDP WireGuard</span><input name=wg_port value="' . h((string)$V['wg_port']) . '" data-iptm-layout="ui-ebb13c75de"></label>' . $ck('wg_input', 'I client raggiungono il router') . $ck('wg_lan', 'I client raggiungono la LAN') . $ck('wg_internet','WireGuard → Internet IPv6 (solo router con WAN distinta)') . $ck('wg_lan_to_vpn','LAN → peer IPv6 (limitato dai profili)'), 'Attivala se il server DietPi-WireGuard usa IPv6/NAT66 e il firewall IPv6 IPTM è attivo. La porta deve coincidere con quella del server.') . dd('Set CrowdSec IPv6', '<input name=cs_sets value="' . h($V['cs_sets']) . '" data-iptm-layout="mw420">', 'Set del bouncer (crowdsec6-blacklists-0 … -3). Devono esistere al momento dell\'applicazione.') . dd('Porta SSH', '<input name=ssh_port value="' . h($V['ssh_port']) . '" data-iptm-layout="ui-ebb13c75de">') . dd('Altre porte TCP', '<input name=ports value="' . h($V['ports']) . '" placeholder="80,443" data-iptm-layout="mw240">') .
        (iptm_wg_profiles4_enabled($S)?'<p class="msg warn">Profili IPv4 attivi: selezionare la stessa interfaccia VPN IPv6: la guardia è obbligatoria; senza peer IPv6 configurati blocca le nuove connessioni. Le sessioni esistenti non vengono interrotte.</p>':'').iptm_wg_profile_editor($V,($_SESSION['role']??'viewer')==='viewer',6,iptm_wg_profiles4_enabled($S),(array)($S['apps']??[])).
        '<fieldset><legend>Restrizioni temporali IPv6 (transito LAN)</legend><label class="fl">Un criterio per riga<textarea name="acl6_schedule" maxlength="8192" rows="5" spellcheck="false">'.h(is_string($V['acl6_schedule'])?$V['acl6_schedule']:'').'</textarea></label><p class="mut">Formato: sorgente|tcp o udp|porte|giorni|inizio|fine|data inizio UTC|data fine UTC. Giorni Mon,Tue,Wed,Thu,Fri,Sat,Sun oppure *. Date facoltative: lasciare vuoti i campi mantenendo i separatori. Esempio: <code>2001:db8:1::/64|tcp|443|Mon,Fri|20:00|23:00||</code>. Fine esclusiva, UTC. Blocca il traffico in uscita dalla sorgente anche per sessioni esistenti, non il traffico locale o L2. Non crea permessi. Verificare anche IPv4.</p><label><input type="checkbox" name="acl6_change_confirm" value="1"> Confermo eventuali modifiche ai criteri esistenti</label></fieldset>'.
        '<fieldset><legend>Limiti temporali IPv6 (permessi esistenti)</legend><label class="fl">Un criterio per riga<textarea name="time_gate6" maxlength="8192" rows="5" spellcheck="false">'.h(is_string($V['time_gate6']??'')?($V['time_gate6']??''):'').'</textarea></label><p class="mut">Formato: local o forward|host LAN|host destinazione originale|tcp o udp|porta|inizio UTC|fine UTC. Esempio: <code>forward|2001:db8:1::10|2001:db8:2::20|tcp|443|2027-01-01T08:00|2027-01-01T18:00</code>. local = INPUT e risposte OUTPUT, forward = entrambe le direzioni del transito. Fuori finestra DROP; dentro finestra nessun nuovo permesso. Non usare per il solo accesso amministrativo disponibile. Loopback escluso in modalità local, orologio corretto necessario.</p><label><input type="checkbox" name="time_gate6_confirm" value="1"> Confermo eventuali modifiche ai limiti esistenti</label></fieldset>'.
        '<p><input type=hidden name=_settings_rev value="'.h((string)($GLOBALS['_settings_read_sha']??'')).'"><input type=hidden name=_form_complete value=1><button>💾 Genera la bozza IPv6</button></p></form><h3>Regole IPv6 (bozza)</h3><form method=post>' . fh('p=v6') . '<input type=hidden name=rev6 value=' . h($v6Rev) . '><input type=hidden name=action value=v6_raw><textarea name=txt rows=18 spellcheck=false>' . h($txt) . '</textarea>' . '<div class="ops iptm-action-toolbar">' . iptm_trial_timeout_field('6') . '<button class=s>Salva testo</button>
<button class=s name=action value=v6_test>Salva e verifica sintassi</button><button class=g name=action value=v6_apply'.(($v6KernelDisabled || pending())?' disabled title="IPv6 disabilitato o transazione in corso"':'').'>Applica in prova</button><button class=d name=action value=v6_reset>Scarta bozza</button></div></form></div>';
    echo iptm_shadow_review6_ui($txt);
}
/** True if WAN and LAN share a NIC or WAN carries multiple IPv4 addresses. */
function iptm_shared_wan_lan(array $S): bool {
    $wan=(string)($S['wan_if'] ?? '');
    $wanAddrs=($wan!=='' && function_exists('sys_ifaces')) ? (sys_ifaces()[$wan] ?? []) : [];
    return !empty($S['single_nic']) || ($wan!=='' && $wan === (string)($S['lan_if'] ?? '')) || count($wanAddrs)>1;
}
/** Historical URL kept for bookmarks; the interactive workspace lives in Health. */

function pg_admin() {
    $U = users_get(); $me = $U[me()] ?? ['role' => 'viewer', 'totp' => '']; $adm = ($me['role'] ?? 'viewer') === 'admin'; $N = notify_cfg(); [, $conf] = priv('conf'); [, $bk] = priv('backend'); $bk = trim($bk);
    echo '<div class=card><h2>Il mio account (' . h(me()) . ')</h2><form method=post class=row>' . fh('p=admin') . '<input type=hidden name=action value=chpw><label class=fl><span>Password attuale</span><input type=password name=old required></label><label class=fl><span>Nuova</span><input type=password name=pw required></label><label class=fl><span>Conferma</span><input type=password name=pw2 required></label><div class=fl><span>&nbsp;</span><button>Cambia password</button></div></form></div>';
    echo '<div class=card><h3>Autenticazione a due fattori (TOTP)</h3>';
    if (!empty($me['totp'])) echo '<p>✅ Attiva. <form method=post class=ops data-iptm-layout="ui-491198ddb7">' . fh('p=admin') . '<input type=hidden name=action value=totp_off><input type=password name=old placeholder="Password attuale" aria-label="Password attuale" required data-iptm-layout="mw240"><input name=code inputmode=numeric autocomplete=one-time-code pattern="[0-9]{6}" maxlength=6 placeholder="Codice 2FA nuovo" aria-label="Codice 2FA corrente non ancora usato" required><button class=d>Disattiva 2FA</button></form></p>';
    elseif (!empty($_SESSION['totp_pend'])) { $sec = $_SESSION['totp_pend']; $uri = 'otpauth://totp/iptables-manager:' . rawurlencode(me()) . '?secret=' . $sec . '&issuer=iptables-manager';
        echo '<p>Aggiungi in un\'app (Google Authenticator, Aegis, 2FAS…) con inserimento manuale:</p><p>Chiave: <code style="display:inline;font-size:15px">' . h(trim(chunk_split($sec, 4, ' '))) . '</code></p><p class=mut>Oppure apri: <a href="' . h($uri) . '">' . h($uri) . '</a></p><form method=post class=ops data-iptm-layout="ui-491198ddb7">' . fh('p=admin') . '<input type=hidden name=action value=totp_on><input type=password name=old autocomplete=current-password aria-label="Password attuale" placeholder="Password attuale" required><input name=code placeholder="codice a 6 cifre" required data-iptm-layout="mw200" inputmode=numeric><button class=g>Conferma e attiva</button></form>'; }
    else echo '<p class=mut>Non attiva.</p><form method=post>' . fh('p=admin') . '<input type=hidden name=action value=totp_start><button>Attiva 2FA</button></form>';
    echo '</div>';
    if ($adm) {
        echo '<div class=card><h3>Utenti</h3><table><tr><th>Utente</th><th>Ruolo</th><th>2FA</th><th></th></tr>';
        foreach ($U as $n => $u) echo '<tr><td>' . h($n) . '</td><td><form method=post class=ops>' . fh('p=admin') . '<input type=hidden name=action value=user_role><input type=hidden name=user value="' . h($n) . '">' . sel('role', ['admin' => 'amministratore', 'viewer' => 'sola lettura'], $u['role'] ?? 'viewer', 'data-iptm-layout="ui-75d5f75d1a"') . '<button class="s sm">Salva</button></form></td><td>' . (!empty($u['totp']) ? '✅' : '—') . '</td><td class=ops>
<form method=post>' . fh('p=admin') . '<input type=hidden name=action value=user_reset2fa><input type=hidden name=user value="' . h($n) . '"><input type=password name=old autocomplete=current-password aria-label="Password amministratore" placeholder="Password amministratore" required><button class="s sm">Reset 2FA</button></form><form method=post>' . fh('p=admin') . '<input type=hidden name=action value=user_del><input type=hidden name=user value="' . h($n) . '"><button class="d sm">Elimina</button></form></td></tr>';
        echo '</table><form method=post class=row data-iptm-layout="mt10">' . fh('p=admin') . '<input type=hidden name=action value=user_add><label class=fl><span>Nuovo utente</span><input name=user pattern="[a-z0-9_.-]{2,20}" required></label><label class=fl><span>Ruolo</span>' . sel('role', ['viewer' => 'sola lettura', 'admin' => 'amministratore']) . '</label><label class=fl><span>Password</span><input type=password name=pw required></label><div class=fl><span>&nbsp;</span><button>Aggiungi</button></div></form></div>';
        $evs = ['apply' => 'Applicazione in prova', 'confirm' => 'Conferma / salvataggio', 'revert' => 'Annullamento manuale', 'rollback' => 'Rollback automatico', 'login' => 'Accesso riuscito', 'loginfail' => 'Tentativi di accesso falliti', 'rulehit' => 'Hit su regole monitorate', 'ct_high' => 'Conntrack elevato (≥85%, controllo legacy)', 'ct_incident'=>'Conntrack: pressione e rientro automatici (85/70%)', 'monitor_health'=>'Disponibilità monitor conntrack: interruzione e ripristino'];
        $queueDir=DATA_DIR.'/notification-queue'; $queueCount=is_dir($queueDir)&&!is_link($queueDir)?count(glob($queueDir.'/*.json')?:[]):0;
        $queueStats=[];
        if(is_dir($queueDir)&&!is_link($queueDir))foreach(['enqueue','worker'] as $owner){
            try{$raw=iptm_read_local_state($queueDir.'/'.$owner.'-stats.state',4096);$values=$raw===null?[]:json_decode($raw,true,8,JSON_THROW_ON_ERROR);
                if(is_array($values))foreach($values as $key=>$value)if(is_int($value)&&$value>=0)$queueStats[$key]=$value;
            }catch(Throwable $e){/* Telemetry must not block administration. */}
        }
        $queueLabels=['queued'=>'Accodati','full'=>'Rifiutati per coda piena','delivered'=>'Consegnati','invalid'=>'Non validi','cancelled'=>'Annullati','expired'=>'Scaduti','retry'=>'Nuovi tentativi'];
        $queueSummary=[];foreach($queueLabels as $key=>$label)$queueSummary[]=h($label).': '.(isset($queueStats[$key])?h((string)$queueStats[$key]):'—');
        [$timerRc,$timerState]=run(['/usr/bin/systemctl','is-active','iptm-notification.timer'],null,2.0,1024);
        echo '<div class=card><h3>Notifiche</h3><p class=mut>Eventi in coda: '.h($queueCount).' · Timer: '.($timerRc===0?'attivo':'non verificato / non attivo').'</p><p class="mut">'.implode(' · ',$queueSummary).'</p><p class="mut">Contatori locali indicativi dalla prima registrazione: non certificano la consegna dopo un arresto improvviso.</p><p class="muted">Gli eventi ordinari vengono accodati. Per conntrack scegliere preferibilmente un solo tipo di avviso: il nuovo monitor automatico usa due campioni consecutivi e non richiede accessi web. Nessun replay degli eventi precedenti all’attivazione. La prova verifica subito la risposta HTTP; sono consentite solo destinazioni HTTPS pubbliche sulla porta 443. Controlla il timer iptm-notification.timer se le notifiche non arrivano.</p><form method=post class=acc>' . fh('p=admin') . '<input type=hidden name=action value=notify_save>' . dd('Telegram: token del bot', '<input type=password name=tg_token value="' . h($N['tg_token']) . '" placeholder="123456:ABC…" autocomplete=off>') . dd('Telegram: chat ID', '<input name=tg_chat value="' . h($N['tg_chat']) . '" data-iptm-layout="mw200">') .
            dd('Webhook (ntfy, Gotify…)', '<input name=webhook value="' . h($N['webhook']) . '" placeholder="https://ntfy.sh/mio-topic">') .
            dd('Alert su regole firewall', '<label><input type=checkbox name=rule_on value=1' . (!empty($N['rule_on']) ? ' checked' : '') . '> Abilita monitoraggio contatori</label><br><label class=mut>Soglia pacchetti (delta tra controlli) <input name=rule_min type=number min=1 max=1000000 value="' . h((string)($N['rule_min'] ?? 20)) . '" data-iptm-layout="ui-48a49aa0a8"></label><br><label class=mut>Pattern nelle regole (virgola) <input name=rule_patterns value="' . h($N['rule_patterns'] ?? 'DROP,REJECT,IPTM-DROP') . '" data-iptm-layout="mw420" placeholder="DROP,REJECT,IPTM-DROP,CROWDSEC"></label>', 'Il timer di monitoraggio confronta i contatori iptables: se una regola che contiene uno di questi testi guadagna almeno N pacchetti, invia un alert su Telegram/webhook. Richiede il timer watch attivo (installazione standard).') . dd('Eventi', implode('', array_map(fn($k, $l) => '<label style="display:block"><input type=checkbox name="ev[]" value=' . $k . (in_array($k, $N['ev'], true) ? ' checked' : '') . '> ' . $l . '</label>', array_keys($evs), $evs))) .
            '<p class=ops data-iptm-layout="ui-491198ddb7"><button>💾 Salva</button><button class=s name=action value=notify_test>Prova senza salvare</button></p></form></div>';
        echo '<div class=card><h3>Backend iptables</h3><p>Attivo: <b>' . h($bk ?: 'n/d') . '</b> <span class=mut>(iptables-legacy è il backend prioritario)</span></p><p class=mut>Per evitare interruzioni della GUI, un cambio backend richiede una console con accesso indipendente e un piano di rollback; non è disponibile dal browser.</p></div>';
        echo '<div class=card><h3>API read-only</h3><p class=mut>Endpoint JSON per Home Assistant, script e Prometheus. Solo lettura; richiede token.</p>';
        $apiEnabled = function_exists('api_token_get') && api_token_get() !== '';
        echo '<p>Stato: <strong>' . ($apiEnabled ? 'attiva' : 'disattivata') . '</strong>. La rotazione invalida subito il token precedente.</p>'
            . '<form method=post data-iptm-confirm="Generare un nuovo token e revocare quello precedente?">' . fh('p=admin')
            . '<button class=s name=action value=api_token_gen type=submit>Genera nuovo token</button></form>'
            . '<details><summary>Imposta un token o revoca l’accesso</summary><form method=post class=acc>' . fh('p=admin') . '<input type=hidden name=action value=api_token_save>'
            . dd('Nuovo token', '<input type=password name=api_token minlength=24 maxlength=4096 placeholder="Almeno 24 caratteri casuali" autocomplete=new-password data-iptm-layout="mw420">')
            . '<label><input type=checkbox name=api_revoke value=1> Revoca il token e disabilita l’API (lascia il campo vuoto).</label>'
            . '<p class=mut>Esempi: <code>?api=status</code>  · <code>?api=decisions</code> · <code>?api=metrics</code><br>Header: <code>Authorization: Bearer …</code></p>'
            . '<p class=ops><button>Salva token</button></p></form></details></div>';

        $path = (string)($_SERVER['SCRIPT_NAME'] ?? '');
        if (!preg_match('~^/(?:[A-Za-z0-9_-]+/)*iptables-manager\.php$~D', $path)) $path = '/iptables-manager.php';
        $base = 'https://ROUTER' . $path;
        echo '<details class=card data-iptm-layout="mt8"><summary><b>Snippet Home Assistant</b> (REST sensor)</summary>';
        echo '<p class=mut>Sostituisci ROUTER con il nome del server e la porta HTTPS. In Home Assistant configura il segreto <code>iptm_bearer</code> con il valore <code>Bearer &lt;token&gt;</code>. Il token viaggia solo nell’header Authorization. Per Prometheus usa un file privato con il solo token.</p><pre data-iptm-layout="ui-5c26764056">';
        echo h("rest:\n"
            . "  - resource: {$base}?api=status\n"
            . "    headers:\n"
            . "      Authorization: !secret iptm_bearer\n"
            . "    scan_interval: 60\n"
            . "    sensor:\n"
            . "      - name: IPTM version\n"
            . "        value_template: \"{{ value_json.app }}\"\n"
            . "      - name: IPTM WAN\n"
            . "        value_template: \"{{ value_json.wan_if }}\"\n"
            . "  - resource: {$base}?api=decisions\n"
            . "    headers:\n"
            . "      Authorization: !secret iptm_bearer\n"
            . "    scan_interval: 120\n"
            . "    sensor:\n"
            . "      - name: IPTM CrowdSec decisions\n"
            . "        value_template: \"{{ value_json.count }}\"\n\n"
            . "# Prometheus scrape (opzionale):\n"
            . "#   - job_name: iptm\n"
            . "#     scheme: https\n"
            . "#     metrics_path: {$path}\n"
            . "#     params: { api: [metrics] }\n"
            . "#     authorization:\n"
            . "#       type: Bearer\n"
            . "#       credentials_file: /etc/prometheus/iptm.token\n"
            . "#     static_configs: [{ targets: [\"ROUTER:443\"] }]");
        echo '</pre><p class=mut>wg-easy: apri <b>udp/51820</b> (tunnel) e, solo LAN, <b>tcp/51821</b> (UI) da Porte software o regole manuali. node_exporter tipicamente <b>tcp/9100</b> LAN.</p></details>';
        
        echo '<div class=card><h3>Servizi riavviati dopo l\'applicazione</h3><p class=mut>Configurazione di root in <code>/etc/iptables-manager.conf</code> (<code>POST_SERVICES</code>, <code>POST_SCRIPT</code>).</p><pre>' . h(trim($conf) ?: '(file vuoto o non presente)') . '</pre></div>
<div class=card><h3>Blocchi gestiti</h3><p class=mut>Rimuove dalla bozza i blocchi generati (le impostazioni restano salvate).</p><form method=post>' . fh('p=admin') . '<input type=hidden name=action value=strip_managed><button class=d>Rimuovi blocchi gestiti</button></form></div>';
    echo '<div class=card id=minimal><h3>Reset a profilo minimo (connessione funzionante)</h3><p class=mut>Ricostruisce impostazioni e bozza con il <b>minimo indispensabile</b> per restare online e gestire il firewall: SPI (connessioni stabilite + loopback), anti-spoof, scarto invalidi, drop finale, anti-lockout, SSH e HTTP/HTTPS dalla LAN. Conserva WAN/LAN/NAT/DNS/WireGuard se gia impostati. <b>Rimuove</b> portscan, stealth, liste, forward, opzioni personalizzate e profili aggressivi. Backup automatico in <code>data/backups/</code>.</p><form method=post class=ops data-iptm-layout="ui-19678f38f5">' . fh('p=admin') . '<input type=hidden name=action value=reset_minimal><button>Solo bozza (poi Applica)</button> <a class="btn s" href="?p=apply">Apri Applica firewall</a></form></div>';
        echo '<div class=card><h3>Reset da zero</h3>
<p class=mut>Azzera <b>impostazioni</b> e <b>bozza</b> (con backup timestamped). Non tocca le regole LIVE del kernel né <code>rules.v4</code> fino a un nuovo «Applica». Usare solo se si desidera cancellare volontariamente la configurazione; non necessario dopo un aggiornamento.</p>
<form method=post>' . fh('p=admin') . '<input type=hidden name=action value=factory_reset><button class=d>Reset da zero → Configurazione rete</button></form></div>';
    }
}

function hit_cell(array $HL, string $t, string $c, string $r): string {
    $x = $HL[$t . '|' . $c . '|' . rkey($r)] ?? null; if (!$x) return ''; return $x['p'] ? '<small title="' . h(hb($x['b'])) . '"><b>' . number_format($x['p']) . '</b> pkt</small>' : '<small class=mut title="mai scattata dall\'ultimo caricamento">0</small>';
}

function iptm_revision_render(string $before,string $after,string $from,string $to): void {
    $d=iptm_revision_diff($before,$after);
    echo '<h3>'.h($from.' → '.$to).'</h3><p>'.(int)$d['changed'].' catene differenti. Il confronto esclude contatori e commenti autonomi; non prova equivalenza semantica.</p>';
    if($d['rows'])iptm_view_table(['Tabella','Catena','Policy prima','Policy dopo','Regole prima','Regole dopo','Prima posizione diversa','Prima','Dopo'],$d['rows'],'Differenze strutturali');
    if($d['truncated'])echo '<p class=mut>Mostrate le prime 200 catene differenti.</p>';
}

function iptm_counter_history_panel(): void {
    if(($_SESSION['role']??'viewer')!=='admin'){iptm_view_error('Sezione riservata agli amministratori.');return;}
    iptm_view_start('Campioni automatici IPv4 e IPv6','Ultimi sei campioni per famiglia, massimo 24 ore, 2000 regole per campione. Il timer dedicato iptm-rule-counter acquisisce soltanto impronte e contatori; nessuna modifica alle regole.');
    foreach(['4','6'] as $family){
        echo '<h3>IPv'.h($family).'</h3>';
        [$rc,$raw]=priv('counter-history',null,[$family]);
        $s=$rc===0?json_decode($raw,true):null;
        if(!is_array($s)||empty($s['available'])){echo '<p>Campioni non disponibili.</p>';continue;}
        echo '<p>Ultimo campione: '.(int)($s['age']??0).' secondi fa. Contatori diminuiti esclusi: '.(int)($s['reset']??0).'.</p>';
        $rows=[];foreach($s['samples']??[] as $r)$rows[]=[date('Y-m-d H:i:s',(int)$r[0]),$r[1],$r[2]];
        iptm_view_table(['Ora locale','Regole','Impronta layout'],$rows,'Campioni automatici');
        if(($s['status']??'')==='observed'){
            echo '<p>Intervallo osservato: '.(int)($s['interval']??0).' secondi.</p>';
            $resolved=($s['labels_status']??'')==='matched'&&is_array($s['labels']??null);
            $delta=[];foreach(iptm_view_rows($s['rows']??[]) as $row){
                $id=$row[0]??'';if(!is_string($id))continue;
                $label=$resolved?($s['labels'][$id]??[]):[];
                $delta[]=[$id,$label[0]??null,$label[1]??null,$label[2]??null,$row[1]??null,$row[2]??null];
            }
            if(!$resolved)echo '<p class=mut>Regole live non riconciliate con il campione: le impronte restano disponibili senza attribuzione.</p>';
            iptm_view_table(['Impronta / occorrenza','Tabella','Catena','Regola live (estratto)','Delta pacchetti','Delta byte'],$delta,'Ultimi due campioni');
        }
        else echo '<p>Confronto non disponibile: campioni insufficienti oppure layout/boot modificato.</p>';
    }
    echo '<p class=mut>Le regole live sono mostrate solo se boot e layout coincidono; non vengono archiviate. Impronte non equivalenti a UUID. Reset tra campioni e modifiche transitorie possono non essere rilevati. Nessun dato di flusso archiviato.</p>';
    iptm_view_end();
    iptm_view_start('Campioni manuali IPv4','Massimo sei campioni locali di contatori e occupazione conntrack; nessun indirizzo di flusso o payload archiviato. Intervallo minimo 60 secondi.');
    iptm_view_form('operations&t=history','counter_capture');iptm_view_submit('Registra campione');
    iptm_view_form('operations&t=history','counter_clear');iptm_view_submit('Azzera solo lo storico','d');
    try{
        $history=iptm_counter_history_read();$rows=[];
        foreach($history as $s)$rows[]=[date('Y-m-d H:i:s',$s['at']),count($s['rules']),$s['flows']??'Non disponibile',substr($s['layout'],0,12)];
        iptm_view_table(['Ora locale','Regole','Occupazione conntrack','Impronta ordine'],$rows,'Campioni registrati');
        if(count($history)>=2){
            $d=iptm_counter_deltas($history[count($history)-2],$history[count($history)-1]);
            if($d['status']!=='observed')echo '<p class=mut>Riavvio, ordine o tempo cambiato: confronto non valido.</p>';
            else{
                echo '<p>'.(int)$d['reset'].' contatori diminuiti, esclusi. Le differenze non attestano continuità: un reset tra campioni può non essere rilevabile.</p>';
                iptm_view_table(['Impronta regola / occorrenza','Delta pacchetti','Delta byte'],array_slice($d['rows'],0,80),'Ultimi due campioni · prime 80 regole');
            }
        }
        echo '<p class=mut>Impronta SHA-256 del testo e tabella + occorrenza duplicato: non è un UUID persistente dopo una modifica. Occupazione conntrack non equivale a flussi storici.</p>';
    }catch(Throwable $e){iptm_view_error('Storico non leggibile o non valido. L’archivio non viene sostituito automaticamente.');}
    iptm_view_end();
}

function iptm_device_history_panel(): void {
    if(($_SESSION['role']??'viewer')!=='admin')return;
    iptm_auto_device_panel();
    iptm_view_start('Storico associazioni IP/MAC','Acquisizione manuale dall’inventario MAC; massimo 12 campioni, 7 giorni al nuovo salvataggio, intervallo minimo 5 minuti. Cache e lease possono essere obsoleti. Nessuna quarantena automatica.');
    iptm_view_form('devices','device_history_capture');iptm_view_submit('Registra osservazione');
    iptm_view_form('devices','device_history_clear');
    echo '<label><input type="checkbox" name="confirm_clear" value="1" required> Confermo la cancellazione dello storico locale</label>';
    iptm_view_submit('Cancella storico','d');
    try{
        $h=iptm_device_history_read();$rows=[];
        foreach($h as $s)$rows[]=[date('Y-m-d H:i:s',$s['at']),count($s['items'])];
        iptm_view_table(['Ora locale','MAC associati a IP'],array_reverse($rows),'Campioni salvati');
        if(count($h)>=2){
            $d=iptm_device_changes($h[count($h)-2],$h[count($h)-1]);
            echo '<p>'.(int)$d['total'].' variazioni fra gli ultimi due campioni. Non osservato non significa disconnesso.</p>';
            if($d['rows'])iptm_view_table(['MAC','IP precedenti','IP successivi','Riscontro'],$d['rows'],'Variazioni (massimo 100)');
        }
    }catch(Throwable $e){iptm_view_error('Storico non disponibile o non valido.');}
    iptm_view_end();
}

function iptm_auto_device_panel(): void {
    iptm_view_start('Storico automatico cache vicini','Facoltativo, inizialmente disattivato. Un campione circa ogni ora sulla LAN dedicata, massimo 24 e 2 MiB. Nessuna scansione, nessun blocco; la cache non dimostra presenza. Attivazione o disattivazione azzera solo lo storico automatico.');
    try{
        $iface=iptm_auto_device_interface();$S=S_get();$lan=(string)($S['lan_if']??'');
        echo '<p>Acquisizione: '.($iface===''?'Disattivata':h($iface)).'</p>';
        iptm_view_form('devices','device_auto_config');
        if($iface===''){
            if(iptm_policy_interface($lan)&&$lan!==($S['wan_if']??'')&&isset(sys_ifaces()[$lan])){
                echo '<input type="hidden" name="iface" value="'.h($lan).'"><label><input type="checkbox" name="confirm_auto" value="1" required> Attivo la raccolta locale delle associazioni IP/MAC su '.h($lan).'</label>';
                iptm_view_submit('Attiva storico automatico');
            }else echo '<p class="mut">Configurare prima la LAN dedicata.</p></form>';
        }else{
            echo '<input type="hidden" name="iface" value=""><label><input type="checkbox" name="confirm_auto" value="1" required> Confermo disattivazione e cancellazione dello storico automatico</label>';
            iptm_view_submit('Disattiva e cancella','d');
        }
        if($iface!==''&&$iface!==$lan)echo '<p class="msg warn">La LAN configurata è cambiata: il worker sospende i nuovi campioni. Disattivare e riattivare sulla nuova LAN.</p>';
        $h=iptm_auto_device_history(iptm_read_local_state(DATA_DIR.'/auto-device-observations.json',2097152)??'[]');
        $h=array_values(array_filter($h,static fn($s)=>$s['at']>time()-86400&&$s['at']<=time()+60));
        $rows=[];foreach($h as $s)$rows[]=[date('Y-m-d H:i:s',$s['at']),count($s['items'])];
        if($iface!==''&&(!$h||time()-end($h)['at']>7200))echo '<p class="msg warn">Campioni recenti non disponibili. Verificare il timer iptm-aggregate.</p>';
        if($rows)iptm_view_table(['Ora locale','MAC associati'],$rows,'Campioni automatici');
        if(count($h)>=2){$d=iptm_device_changes($h[count($h)-2],$h[count($h)-1]);echo '<p>'.(int)$d['total'].' variazioni osservate; assenza dalla cache non equivale a disconnessione.</p>';if($d['rows'])iptm_view_table(['MAC','IP precedenti','IP successivi','Riscontro'],$d['rows'],'Variazioni automatiche');}
    }catch(Throwable $e){iptm_view_error('Storico automatico non disponibile o configurazione non valida.');}
    iptm_view_end();
}
