<?php
/* IPTM action domain: system. Inherits the authenticated controller scope. */
switch ($a) {
        case 'configuration_recover': {
            $back='p=status';
            iptm_stage_recover();flash('Journal di configurazione risolto. Nessuna regola attiva modificata.');break;
        }
case 'sec_preset': {
            if (($_POST['level'] ?? '') !== 'standard') {
                flash('I profili Rigoroso e Paranoico sono stati ritirati: potevano interrompere la rete su bond0.', 'err');
                $back = 'p=security'; break;
            }
            $S = S_get();
            foreach (['spi', 'antispoof', 'invalid', 'final_drop', 'dhcp_accept'] as $key) $S[$key] = 1;
            $S = iptm_safe_settings($S);
            $before = ser($M);
            $warn = regen($M,$S);
            iptm_stage_settings($S,ser($M));$rev=hash('sha256',ser($M));
            flash('Profilo di base salvato nella bozza; nessun sysctl applicato. ' . delta_msg($before, ser($M)));
            foreach ($warn as $w) flash('⚠ ' . $w, 'err');
            $back = 'p=security'; break;
        }
        case 'dns_guard_restore_disk': {
            $back='p=setup';
            // Strict validation ensures that we restore only the original
            // expected LAN DNS rules, never broad or foreign NAT/ACCEPT rules.
            try {
                [$s2,$recovered]=iptm_dns_guard_restore_plan(S_get(),rules_live());
                $m2=$M;$warnings=regen($m2,$s2);
                iptm_stage_settings($s2,ser($m2));$M=$m2;$rev=hash('sha256',ser($M));
                audit('dns_guard_restore_disk '.implode(',',$recovered));
                flash('Protezione '.implode(', ',$recovered).' ripristinata nelle impostazioni e nella bozza. Nessuna regola live modificata. Verifica il diff e applica soltanto con rollback.','ok');
                foreach($warnings as $warning)flash('⚠ '.$warning,'err');
            }catch(RuntimeException $ex){flash('Recupero DNS/DoT bloccato: '.$ex->getMessage(),'err');}
            break;
        }
        case 'settings_save': {
            if(($_POST['_form_protocol']??null)!=='1'||($_POST['_form_complete']??null)!=='1') {flash('Modulo incompleto: nessun dato modificato (limite campi PHP o invio interrotto).','err');break;}
            $sec = is_string($_POST['sec']??null)?$_POST['sec']:''; if (!isset(SEC_FIELDS[$sec])) { flash('Sezione sconosciuta.', 'err'); break; }
            $S = S_get(); $err = []; $partial = !empty($_POST['_partial']);
            $formSettings=$_POST['_settings_rev']??null;$actualSettings=$GLOBALS['_settings_read_sha']??null;
            if(!is_string($formSettings)||!is_string($actualSettings)||!hash_equals($actualSettings,$formSettings)) {flash('Impostazioni cambiate o modulo obsoleto: ricaricare prima di salvare.','err');break;}
            // Form parziali (es. CrowdSec → Firewall): aggiorna solo i campi presenti nel POST.
            // Checkbox ('b'): in form completo assenti → 0; in form parziale assenti → lasciati invariati.
            foreach (SEC_FIELDS[$sec] as $k => $t) {
                if (array_key_exists($k,$_POST) && !is_string($_POST[$k])) {$err[]=$k.' (tipo non valido)';continue;}
                if ($t === 'b') {
                    if (isset($_POST[$k])&&!in_array($_POST[$k],['0','1','on'],true)) {$err[]=$k.' (flag non valido)';continue;}
                    if ($partial && !array_key_exists($k, $_POST)) continue;
                    $S[$k] = empty($_POST[$k]) ? 0 : 1; continue;
                }
                if (!array_key_exists($k, $_POST)) continue;
                $v = $t === 'prefix' ? (string)$_POST[$k] : trim((string)$_POST[$k]);
                if ($t === 'macs') $v = strtolower(preg_replace('/[\s;]+/', ',', $v));
                if (str_starts_with($t, 'n:')) { [, $lo, $hi] = explode(':', $t); if ($v === '' || !ctype_digit($v) || (int)$v < (int)$lo || (int)$v > (int)$hi) $err[] = $k; else $S[$k] = (int)$v; continue; }
                if (!v_ok($t, $v) || ($t === 'port' && $v === '')) $err[] = $k; else $S[$k] = $v;
            }
            if ($sec === 'vpn') {
                $oldGuard=S_get();
                if((!empty($oldGuard['wg_egress4'])||!empty($oldGuard['wg_egress6']))&&
                    (($oldGuard['wg_egress4']??'')!==($S['wg_egress4']??'')||($oldGuard['wg_egress6']??'')!==($S['wg_egress6']??'')||($oldGuard['wg_if']??'')!==($S['wg_if']??''))&&($_POST['wg_egress_change_confirm']??null)!=='1')
                    $err[]='Confermare esplicitamente la modifica della restrizione uscita VPN.';
                if (!array_key_exists('wg_profiles4',$_POST)) $err[]='Campo profili VPN mancante: ricaricare il modulo.';
                $was=iptm_wg_profiles4_enabled(S_get());
                if(!empty($S['wg_profiles_direct'])){
                    $S['wg_profiles_enabled']=1;
                    $S=iptm_wg_clear_generic($S);
                }elseif(iptm_wg_direct($oldGuard)&&($_POST['wg_profiles_disable_confirm']??null)!=='1')$err[]='Confermare esplicitamente l’uscita dalla modalità esclusiva.';
                if (empty($S['wg_profiles_enabled']) && !empty($S['wg_profiles4'])) $err[]='Attivare i profili individuali oppure rimuoverli prima di disattivare.';
                if ($was && !iptm_wg_profiles4_enabled($S) && ($_POST['wg_profiles_disable_confirm']??null)!=='1') $err[]='Confermare esplicitamente il ritorno alle policy VPN generali.';
            }
            if ($sec === 'setup') {try{[$effective]=iptm47_effective_network($S);$err=array_merge($err,iptm_ingress_map_errors($effective));}catch(Throwable $e){$err[]=$e->getMessage();}}
            if (!empty($S['mac_only']) && trim((string)$S['lan_nets']) === '') { $err[] = 'LAN solo per dispositivi autorizzati: indica prima le reti LAN in Base · NAT · DNS (la regola si applica a quelle reti).'; }
            if (!empty($S['mac_only']) && trim((string)$S['mac_allow']) === '') $err[] = 'mac_allow (vuoto: tutta la LAN verrebbe bloccata)';
            if (($S['ui_nets'] ?? '') !== '' && !ip_in_nets(preg_replace('/^::ffff:/', '', $_SERVER['REMOTE_ADDR'] ?? ''), $S['ui_nets'])) $err[] = 'ui_nets (non includerebbe il tuo indirizzo: resteresti fuori)';
            if ($sec === 'fwdtable' || $sec === 'forward') {
                $rows = [];
                foreach ((array)($_POST['f'] ?? []) as $r) {
                    if (!is_array($r) || !empty($r['del'])) continue;
                    $x = ['on' => empty($r['on']) ? 0 : 1, 'name' => trim((string)($r['name'] ?? '')), 'proto' => in_array($r['proto'] ?? '', ['tcp', 'udp', 'both'], true) ? $r['proto'] : 'both',
                        'src' => trim((string)($r['src'] ?? '')), 'eport' => trim((string)($r['eport'] ?? '')), 'ip' => trim((string)($r['ip'] ?? '')), 'tport' => trim((string)($r['tport'] ?? ''))];
                    if ($x['eport'] === '' && $x['ip'] === '') continue;
                    if (!v_ok('name', $x['name']) || !v_ok('nets', $x['src']) || strpos($x['src'], ',') !== false || $x['eport'] === '' || !v_ok('ports', $x['eport']) || strpos($x['eport'], ',') !== false || $x['ip'] === '' || !v_ok('ip', $x['ip']) || !v_ok('port', $x['tport'])) { $err[] = 'riga «' . $x['name'] . '»'; continue; }
                    $rows[] = $x;
                }
                if ($sec === 'forward'){
                    $S['fwd']=$rows;
                    $raw=$_POST['nat11']??null;
                    if(!is_string($raw)||strlen($raw)>4096)$err[]='Modulo NAT 1:1 incompleto o non valido.';
                    else{
                        $raw=trim($raw);
                        $hairpin=$_POST['nat11_hairpin']??'0';
                        if(!in_array($hairpin,['0','1','2'],true))$err[]='Indicatore hairpin non valido.';
                        if((($S['nat11']??'')!==$raw||(int)($S['nat11_hairpin']??0)!==(int)$hairpin)&&($_POST['nat11_confirm']??null)!=='1')$err[]='Confermare esplicitamente la modifica NAT 1:1.';
                        $S['nat11']=$raw;$S['nat11_hairpin']=(int)$hairpin;
                        try{iptm_nat11_plan($S);}catch(Throwable $e){$err[]=$e->getMessage();}
                    }
                }
            }
            if ($sec === 'router') {
                $q=$_POST['quarantine_vlan']??null;
                if(!is_string($q)||strlen($q)>4096)$err[]='Modulo quarantena VLAN incompleto.';
                else{
                    $q=trim($q);
                    if(($S['quarantine_vlan']??'')!==$q&&($_POST['quarantine_confirm']??null)!=='1')$err[]='Confermare esplicitamente la modifica della quarantena VLAN.';
                    $S['quarantine_vlan']=$q;
                    try{iptm_quarantine_plan($S);}catch(Throwable $e){$err[]=$e->getMessage();}
                }
                $timeRaw=$_POST['time_gate4']??null;
                if(!is_string($timeRaw)||strlen($timeRaw)>8192)$err[]='Modulo limiti temporali incompleto o non valido.';
                else{
                    $timeRaw=trim($timeRaw);
                    if(!empty($S['time_gate4'])&&$S['time_gate4']!==$timeRaw&&($_POST['time_gate4_confirm']??null)!=='1')$err[]='Confermare modifica dei limiti temporali esistenti.';
                    $S['time_gate4']=$timeRaw;
                    try{iptm_time_gate4_plan($S);}catch(Throwable $e){$err[]=$e->getMessage();}
                }
                $localRaw=$_POST['time_gate_local4']??null;
                if(!is_string($localRaw)||strlen($localRaw)>8192)$err[]='Modulo limiti temporali locali incompleto o non valido.';
                else{
                    $localRaw=trim($localRaw);
                    if(!empty($S['time_gate_local4'])&&$S['time_gate_local4']!==$localRaw&&($_POST['time_gate_local4_confirm']??null)!=='1')$err[]='Confermare modifica dei limiti locali esistenti.';
                    $S['time_gate_local4']=$localRaw;
                    try{iptm_time_gate_extended($S,4);}catch(Throwable $e){$err[]=$e->getMessage();}
                }
                foreach ([['svc_in', 's_in', false], ['svc_fwd', 's_fw', true]] as [$key, $pk, $fwd]) {
                    $rows = [];
                    foreach ((array)($_POST[$pk] ?? []) as $r) {
                        if (!is_array($r) || !empty($r['del'])) continue;
                        // Preserve the submitted verdict. Unknown/missing verdicts fail closed
                        // instead of rewriting an imported DROP/REJECT as ACCEPT.
                        $bad=false;
                        foreach(['name','iif','oif','src','dst','proto','ports','ct','act'] as $field)
                            if (array_key_exists($field,$r) && !is_string($r[$field])) {$bad=true;break;}
                        if ($bad || !isset($r['act']) || !in_array($r['act'],['ACCEPT','DROP','REJECT'],true) ||
                            !in_array($r['proto']??'',['','tcp','udp','icmp','igmp'],true)) {
                            $err[]='Azione, protocollo o campi servizio non validi ('.$pk.'). Ricaricare la pagina prima di salvare.';
                            continue;
                        }
                        $x = ['on' => empty($r['on']) ? 0 : 1, 'name' => trim((string)($r['name'] ?? '')), 'iif' => trim((string)($r['iif'] ?? '')), 'src' => trim((string)($r['src'] ?? '')), 'dst' => trim((string)($r['dst'] ?? '')),
                            'proto' => $r['proto']??'', 'ports' => trim((string)($r['ports'] ?? '')), 'ct' => strtoupper(trim((string)($r['ct'] ?? ''))), 'act' => $r['act']];
                        if ($fwd) $x['oif'] = trim((string)($r['oif'] ?? '')); else $x['after'] = empty($r['after']) ? 0 : 1;
                        if ($x['iif'] . $x['src'] . $x['dst'] . $x['proto'] . $x['ports'] . $x['ct'] . ($x['oif'] ?? '') === '') continue;
                        if (!v_ok('name', $x['name']) || !v_ok('if', $x['iif']) || !v_ok('if', $x['oif'] ?? '') || !v_netal($x['src'], $S) || !v_netal($x['dst'], $S) || !(v_ok('ports', $x['ports']) || preg_match('/^@[A-Za-z][A-Za-z0-9_-]{1,24}$/D', $x['ports'])) || !v_ok('ct', $x['ct']) || ($x['ports'] !== '' && !in_array($x['proto'], ['tcp', 'udp'], true))) { $err[] = 'riga «' . $x['name'] . '» (' . $pk . ')'; continue; }
                        $rows[] = $x;
                    }
                    $S[$key] = $rows;
                }
            }
            if ($sec === 'access') {
                $rows = [];$knownAcl=iptm_acl_ids((array)($S['acl']??[]));$usedAcl=[];
                foreach ((array)($_POST['a'] ?? []) as $r) {
                    if (!is_array($r) || !empty($r['del'])) continue;
                    $bad=false;
                    foreach(['name','clients','from','to','custom','urls','time_basis','active_from','active_until'] as $field)
                        if (array_key_exists($field,$r) && !is_string($r[$field])) {$bad=true;break;}
                    foreach(['days'=>array_keys(DAYS),'svc'=>array_keys(SVC)] as $field=>$allowed)
                        if(isset($r[$field])&&(!is_array($r[$field])||array_filter($r[$field],fn($v)=>!is_string($v)||!in_array($v,$allowed,true)))) {$bad=true;break;}
                    if($bad){$err[]='Criterio ACL: campi o valori non validi.';continue;}
                    $x = ['on' => empty($r['on']) ? 0 : 1, 'name' => trim((string)($r['name'] ?? '')), 'clients' => trim((string)($r['clients'] ?? '')), 'days' => array_values(array_unique((array)($r['days'] ?? []))),
                        'from' => trim((string)($r['from'] ?? '00:00')), 'to' => trim((string)($r['to'] ?? '24:00')), 'svc' => array_values(array_unique((array)($r['svc'] ?? []))),
                        'custom' => trim((string)($r['custom'] ?? '')), 'urls' => trim((string)($r['urls'] ?? '')),
                        'time_basis'=>trim((string)($r['time_basis']??'legacy')),'active_from'=>trim((string)($r['active_from']??'')),'active_until'=>trim((string)($r['active_until']??''))];
                    try{iptm_acl_calendar($x);}catch(RuntimeException $e){$err[]=$e->getMessage();continue;}
                    if ($x['name'] === '' && $x['clients'] === '' && !$x['svc'] && $x['custom'] === '' && $x['urls'] === '') continue;   // riga vuota del form: non è un criterio
                    [, $bad] = acl_clients($x['clients'],$S);
                    if (!v_ok('name', $x['name']) || !v_ok('time', $x['from']) || !v_ok('time', $x['to']) || $bad) { $err[] = 'criterio «' . $x['name'] . '»' . ($bad ? ' (client non valido: ' . $bad[0] . ')' : ''); continue; }
                    try{$x['id']=iptm_acl_assign_id(array_key_exists('id',$r)?$r['id']:'',$knownAcl,$usedAcl);}catch(RuntimeException $e){$err[]=$e->getMessage();continue;}
                    $rows[] = $x;
                }
                $S['acl'] = $rows;
            }
            if ($err) { flash('Valori non validi, nulla salvato: ' . implode(', ', $err), 'err'); break; }
            // Sincronizza opzioni sicurezza → harden kernel (ARP / TCP Fast Open)
            if ($sec === 'security') {
                $S['harden'] = $S['harden'] ?? [];
                $S['harden']['arp_protect'] = !empty($S['arp_protect']) ? 1 : 0;
                $S['harden']['tcp_fastopen_off'] = !empty($S['tcp_fastopen_off']) ? 1 : 0;
            }
            $S = iptm_safe_settings($S);
            $cross = iptm_settings_cross_validate($S);
            if ($cross) { flash('Impostazioni incomplete o incoerenti: ' . implode('; ', $cross), 'err'); break; }
            $old = S_get(); $before = ser($M); $M2 = $M; $warn = regen($M2, $S, $sec === 'setup' && !empty($_POST['confirm_dns_guard_removal']));
            // Blocca solo se la rigenerazione TOGLIE/cambia regole senza modifiche tue; le sole aggiunte (nuove regole generate da un aggiornamento) passano e sono mostrate nel riepilogo.
            if ($S == $old && !rules_equiv(ser($M2), $before) && model_delta($before, ser($M2))[1] > 0) { flash('Annullato per proteggere le tue regole: le impostazioni salvate non corrispondono alla bozza (rigenerandola cambierebbero regole pur senza modifiche tue). Nulla è stato toccato. Riallinea da «Importa regole» (dopo «Azzera impostazioni») oppure da un backup in Storico.', 'err'); break; }
            $newDraft=ser($M2);
            iptm_stage_settings($S,$newDraft);
            $GLOBALS['_iptm_settings_committed']=true;
            $M=$M2;$rev=hash('sha256',$newDraft);
            $nSec = count(gen_sections($S)[0]);
            $summary = function_exists('iptm_settings_section_summary') ? iptm_settings_section_summary($sec, $S) : $sec;
            flash(delta_msg($before, ser($M)));
            flash('Impostazioni «' . $sec . '» salvate nella bozza (' . $nSec . ' sezioni). ' . $summary);
            foreach ($warn as $w) flash('⚠ ' . $w, 'warn');
            if ($sec === 'security') {
                $miss = []; $stt = tools_status();
                if ($GLOBALS['_iptm_tools_status_error'] ?? '') {
                    flash('Rilevamento programmi non disponibile: non è possibile stabilire quali dipendenze manchino. Controlla Strumenti → Programmi.', 'err');
                } else {
                    foreach (required_tools($S) as $tk => $why) if (empty(($stt[$tk] ?? [])['inst'])) $miss[] = (tool_defs()[$tk][0] ?? $tk) . ' (' . $why . ')';
                    if ($miss) flash('Programmi consigliati non ancora installati: ' . implode('; ', $miss) . '. Vai in Strumenti → Programmi per installarli in coda.', 'err');
                }
            }
            // Changing a UI form does not apply kernel sysctl. Use Hardening → preview/apply explicitly.
            if (!empty($_POST['apply'])) { if (apply_result(do_apply(ROLLBACK_SECS))) flash('Impostazioni applicate in prova: verifica la rete e conferma.'); $back = 'p=apply'; }
            break;
        }
        case 'settings_reset': {
            $back='p=import';S_get();
            $f=DATA_DIR.'/pre-import.rules';$previous=iptm_read_local_state($f,4194304);
            $candidate=$M;
            if($previous===null){strip_regions($candidate);$previous=ser($candidate);}else{$candidate=parse_rules($previous);}
            iptm_reset_settings_transaction($previous);
            $M=$candidate;$rev=hash('sha256',$previous);
            flash('Impostazioni azzerate e bozza ripristinata. Firewall attivo invariato.');break;
        }
        case 'backend_set': {
            // Cambiare backend dalla stessa sessione web è irreversibile se le
            // catene legacy/nft contengono regole diverse e può tagliare la GUI.
            // Soltanto da console locale/OOB con snapshot e verifica netfilter.
            flash('Cambio backend non consentito dalla UI remota: eseguirlo da console con snapshot di entrambi i backend e accesso di recupero.', 'err');
            break;
        }
        case 'strip_managed': strip_regions($M); save_model(); flash('Rimossi tutti i blocchi gestiti dalla bozza (le impostazioni restano salvate).'); break;
        case 'redirect_disable': {
            $back='p=setup';
            if(($_POST['confirm_redirect_disable']??null)!=='1'||is_file(DATA_DIR.'/pending.json')||is_link(DATA_DIR.'/pending.json')){flash('Confermare la disattivazione ICMP Redirect e concludere prima ogni prova firewall.','err');break;}
            [$rc,$out,$err]=priv('maintenance',null,['redirect-disable']);$j=json_decode($out,true);
            if($rc===0&&is_array($j)&&!empty($j['ok'])){
                $skipped=(array)($j['skipped_unsupported']??[]);
                flash('ICMP Redirect IPv4: '.(int)($j['applied']??0).' parametri applicati e persistenti.'.($skipped?' Non disponibili: '.implode(', ',$skipped):''),$skipped?'warn':'ok');
            }else flash('Disattivazione ICMP Redirect non riuscita: '.herr(trim($out.' '.$err)),'err');
            break;
        }
        case 'forward_sysctl': {
            if (empty($_POST['v'])) {
                flash('Per evitare l’isolamento di LAN/VPN, la disattivazione del forwarding è consentita solo da console locale con accesso di recupero.', 'err');
                break;
            }
            [$c, , $e] = priv('forward', null, ['1']);
            flash($c === 0 ? 'IP forwarding attivato (persistente in /etc/sysctl.d).' : 'Errore: ' . $e, $c === 0 ? 'ok' : 'err'); break;
        }
        case 'lists_apply': {
            if(($_POST['_lists_complete']??null)!=='1'||(!in_array($_POST['bl_aggregate']??null,['0','1'],true)||!in_array($_POST['iot_ipset_mac']??null,['0','1'],true))){flash('Modulo liste incompleto o obsoleto: nulla salvato. Ricaricare la pagina.','err');break;}
            $S = S_get(); $err = []; $al = []; $seen = [];
            if(isset($_POST['bl_local_only'])&&!in_array($_POST['bl_local_only'],['0','1'],true)){flash('Esclusioni blacklist non valide.','err');break;}
            if(isset($_POST['bl_local_only']))$S['bl_local_only']=(int)$_POST['bl_local_only'];
            foreach ((array)($_POST['al'] ?? []) as $r) {
                if (!is_array($r) || !empty($r['del'])) continue; $n = trim((string)($r['name'] ?? '')); $it = trim((string)($r['items'] ?? '')); if ($n === '' && $it === '') continue;
                $tk = preg_split('/[\s,;]+/', $it, -1, PREG_SPLIT_NO_EMPTY); $isP = $tk && !array_filter($tk, fn($x) => !preg_match('/^\d{1,5}(:\d{1,5})?$/D', $x));
                if (!preg_match('/^[A-Za-z][A-Za-z0-9_-]{1,24}$/D', $n) || isset($seen[$n])) { $err[] = 'alias «' . $n . '»'; continue; } $seen[$n] = 1;
                if ($isP && !v_ok('ports', implode(',', $tk))) $err[] = 'alias porte «' . $n . '»: porta, intervallo o numero elementi non valido';
                if (!$isP) foreach ($tk as $x) if (!v_ok('nets', $x) || str_contains($x, ',')) $err[] = 'alias ' . $n . ': ' . $x;
                $al[] = ['name' => $n, 'items' => implode(' ', $tk)];
            }
            $bl = [];
            foreach (BL_PRESETS as $id => [$nm, $url]) {
                $flags = iptm_feed_flags(!empty($_POST['bp'][$id]), $_POST['bd'][$id] ?? null, $nm, $err);
                $bl[] = $flags + ['id'=>$id, 'name'=>$nm, 'url'=>$url];
            }
            $existing=[]; foreach ($S['blocklists']??[] as $old) $existing[$old['id']]=$old;
            $used=[]; $k=0; foreach ((array)($_POST['bc'] ?? []) as $r) {
                if (!is_array($r) || !empty($r['del'])) continue; $url = trim((string)($r['url'] ?? '')); $nm = trim((string)($r['name'] ?? '')); if ($url === '' && $nm === '') continue;
                if (!preg_match('~^https?://[A-Za-z0-9._:/?#@&()*+,;=%\~-]{4,300}$~D', $url) || !v_ok('name', $nm)) { $err[] = 'lista «' . $nm . '»'; continue; }
                ++$k;
                $id=iptm_custom_feed_id(is_string($r['id']??null)?$r['id']:'',$url,$existing,$used);
                $flags=iptm_feed_flags(!empty($r['on']), $r['dir'] ?? null, $nm ?: 'Lista '.$k, $err);
                $bl[] = $flags + ['id'=>$id, 'name'=>$nm ?: 'lista '.$k, 'url'=>$url];
            }
            $man = preg_split('/[\s,;]+/', trim((string)($_POST['manual_block'] ?? '')), -1, PREG_SPLIT_NO_EMPTY); foreach ($man as $x) if (!v_ok('nets', $x) || str_contains($x, ',')) $err[] = 'blocco manuale: ' . $x;
            $alw = preg_split('/[\s,;]+/', trim((string)($_POST['manual_allow'] ?? '')), -1, PREG_SPLIT_NO_EMPTY); foreach ($alw as $x) if (!v_ok('nets', $x) || str_contains($x, ',')) $err[] = 'lista bianca: ' . $x;
            $fq = trim((string)($_POST['fqdn_rules'] ?? '')); $fqn = count(array_filter(preg_split('/\R/', $fq), fn($l) => trim($l) !== '')); if ($fq !== '' && count(fq_parse($fq)) !== $fqn) $err[] = 'regole FQDN (nome azione host: nome unico, block|allow)';
            $cc = strtoupper(preg_replace('/\s+/', '', (string)($_POST['geo_codes'] ?? ''))); if (!v_ok('cc', $cc)) $err[] = 'codici Paese'; $gd = in_array($_POST['geo_dir'] ?? '', ['in', 'out', 'both'], true) ? $_POST['geo_dir'] : 'both';
            if ($err) { flash('Valori non validi, nulla salvato: ' . implode(', ', $err), 'err'); break; }
            $S['aliases'] = $al; $S['blocklists'] = $bl; $S['manual_block'] = implode(' ', $man); $S['manual_allow'] = implode(' ', $alw); $S['fqdn_rules'] = $fq; $S['bl_aggregate'] = ($_POST['bl_aggregate']??'0')==='1' ? 1 : 0; $S['iot_ipset_mac'] = ($_POST['iot_ipset_mac']??'0')==='1' ? 1 : 0; $S['geo_on'] = empty($_POST['geo_on']) ? 0 : 1; $S['geo_codes'] = $cc; $S['geo_dir'] = $gd;
            $before = ser($M); $candidate=$M; $warn=regen($candidate,$S); S_put($S); if (($setError=ipsets_prepare())!=='') {flash('Impostazioni salvate; '.$setError,'err');break;} $M=$candidate; save_model(); [$listRc,$listOut,$listErr]=priv('lists-sync', lists_conf($S)); [$fqRc,$fqOut,$fqErr]=priv('fqdn-sync', implode("\n", array_map(fn($id, $q) => "fq_$id " . implode(' ', $q['hosts']), array_keys(fq_parse($fq)), fq_parse($fq))) . "\n"); flash(delta_msg($before, ser($M)));
            if ($listRc!==0 || $fqRc!==0) {flash('Configurazione salvata; sincronizzazione liste/FQDN non completata. '.herr($listErr.$fqErr.$listOut.$fqOut),'err');break;}
            flash('Salvato nella bozza. Download delle liste avviato in background; poi applica le regole.'); foreach ($warn as $w) flash('⚠ ' . $w, 'err'); break;
        }
        case 'ipset_opt_test': {
            $back='p=lists';
            if(pending()!==null){flash('Prova firewall pendente: collaudo IPSet non avviato.','err');break;}
            [$rc,$out,$err]=priv('ipset-opt-test');$data=json_decode($out,true);
            if($rc!==0||!is_array($data)||empty($data['ok'])){flash('Collaudo isolato IPSet non superato: '.herr((string)($data['error']??($err?:$out))),'err');break;}
            flash('Collaudo IPSet isolato superato: '.implode('; ',(array)$data['checks']).'. Nessuna conversione delle policy attive.','ok');break;
        }
        case 'lists_refresh': [$lc,$lo,$le]=priv('lists-refresh-start'); flash($lc===0?'Aggiornamento liste richiesto in background.':herr($le.$lo),$lc===0?'ok':'err'); break;
        case 'block_ip': {
            $ip = trim((string)($_POST['ip'] ?? '')); if ($ip === '' || !v_ok('ip', $ip)) { flash('IP non valido.', 'err'); break; }
            $S = S_get(); $cur = preg_split('/[\s,;]+/', trim($S['manual_block']), -1, PREG_SPLIT_NO_EMPTY); if (!in_array($ip, $cur, true)) $cur[] = $ip; $S['manual_block'] = implode(' ', $cur);
            S_put($S); if (($setError=ipsets_prepare())!=='') {flash('Impostazioni salvate; '.$setError,'err');break;} regen($M, $S); save_model(); flash("$ip aggiunto ai blocchi manuali (bozza). Applica per attivare la regola."); break;
        }
        case 'conn_kill': {
            try{$tuple=iptm_connection_request($_POST);}catch(InvalidArgumentException $e){flash($e->getMessage(),'err');break;}
            [$c,$o,$e]=priv('conn-kill',null,$tuple);flash($c===0?'Connessione chiusa.':herr($o.$e),$c===0?'ok':'err');break;
        }
        case 'wol': { $m = (string)($_POST['mac'] ?? ''); if (!preg_match('/^([0-9A-Fa-f]{2}:){5}[0-9A-Fa-f]{2}$/D', $m)) { flash('MAC non valido.', 'err'); break; } [$c, $o, $e] = priv('wol', null, [$m]); flash($c === 0 ? "Pacchetto Wake-on-LAN inviato a $m." : 'Errore (serve il pacchetto wakeonlan): ' . trim($o . $e), $c === 0 ? 'ok' : 'err'); break; }
        case 'regen_now': {
            $back = 'p=apply';
            if (pending() !== null) { flash('Concludi la prova o il ripristino in corso prima di rigenerare.', 'err'); break; }
            if (!is_file(DATA_DIR . '/settings.json')) { flash('Nessuna impostazione salvata: bozza invariata.', 'err'); break; }
            $before = ser($M); $S = S_get(); $warn = regen($M, $S); save_model();
            flash('Tutte le regole IPv4 gestite sono state rigenerate dalle impostazioni salvate. Firewall attivo invariato. ' . delta_msg($before, ser($M)));
            foreach ($warn as $w) flash('⚠ ' . $w, 'err');
            break;
        }
        case 'post_scan': {
            $R = dyn_report($M); $names = $R['ok'] ? array_slice(array_keys($R['chains']), 0, 12) : []; [, $sg] = priv('post-suggest', null, $names); $sv = []; $sc = [];
            foreach (explode("\n", trim($sg)) as $l) { if (str_starts_with($l, 'service ')) $sv[] = substr($l, 8); elseif (str_starts_with($l, 'script ')) $sc[] = substr($l, 7); }
            file_put_contents(DATA_DIR . '/suggest.json', json_encode(['t' => time(), 'services' => array_values(array_unique($sv)), 'scripts' => array_values(array_unique($sc))])); flash('Ricerca completata: ' . count($sv) . ' servizi e ' . count($sc) . ' script suggeriti.'); $back = 'p=apply'; break;
        }
        case 'post_set': {
            [$c, $o, $e] = priv('post-set', null, [trim((string)($_POST['services'] ?? '')), trim((string)($_POST['script'] ?? ''))]);
            flash($c === 0 ? 'Configurazione post-applicazione salvata.' : 'Non salvato: ' . trim($o . $e), $c === 0 ? 'ok' : 'err'); break;
        }
        case 'post_test': { [, $o] = priv('post'); flash("Esecuzione post-applicazione:\n" . (trim($o) ?: '(nessun servizio/script configurato)'), str_contains($o, 'FAIL') ? 'err' : 'ok'); break; }
        case 'sysctl_dedupe':
        case 'sysctl_consolidate':
        case 'sysctl_consolidate_rollback': {
            flash('Funzione sysctl legacy ritirata. Usa soltanto Hardening del kernel e Manutenzione controllata.', 'err');
            $back = 'p=harden';
            break;
        }
        case 'harden_apply': {
            $S = S_get(); $H = []; foreach (HARDEN as $id => $_) $H[$id] = empty($_POST['h'][$id]) ? 0 : 1; $H['rpf'] = in_array($_POST['rpf'] ?? '', ['0', '1', '2'], true) ? $_POST['rpf'] : '2';
            $conflicts = harden_conflicts($H);
            if ($conflicts) { flash(implode(' ', $conflicts), 'err'); break; }
            [$c, $o, $e] = sysctl_maintenance_apply_text(harden_lines($H)); if ($c === 0) { $S['harden'] = $H; S_put($S); flash('Hardening del kernel applicato.'); } else flash(herr($o . $e), 'err'); break;
        }
        case 'profile_home': case 'profile_office': case 'profile_hard': {
            $S = S_get();
            // baseline comune (SPI, anti-spoof leggero)
            $S['spi'] = 1; $S['antispoof'] = 1; $S['icmp_limit'] = 1; $S['invalid'] = 1;
            if ($a === 'profile_home') {
                $S['dos'] = 1; $S['portscan'] = 0; $S['bogon_wan'] = 0; $S['stealth'] = 0; $S['final_drop'] = 1;
                $S['ssh_limit'] = 1; $S['crowdsec'] = $S['crowdsec'] ?? 0; $S['guest_on'] = 0;
                $msg = 'Profilo Casa applicato alle impostazioni (bozza da rigenerare/salvare).';
            } elseif ($a === 'profile_office') {
                $S['dos'] = 1; $S['portscan'] = 1; $S['bogon_wan'] = 1; $S['stealth'] = 0; $S['final_drop'] = 1;
                $S['ssh_limit'] = 1; $S['web_rl'] = 1; $S['amp_block'] = 1; $S['lockout_on'] = 1;
                $msg = 'Profilo Ufficio applicato (portscan, bogon, rate-limit web).';
            } else {
                $S['dos'] = 1; $S['portscan'] = 1; $S['bogon_wan'] = 1; $S['stealth'] = 1; $S['final_drop'] = 1;
                $S['ssh_limit'] = 1; $S['web_rl'] = 1; $S['amp_block'] = 1; $S['lockout_on'] = 1;
                // Old dangerous profile fields intentionally retired in 3.9.98.
                $msg = 'Profilo avanzato convertito a policy protetta; filtri WAN e opzioni pericolose esclusi.';
            }
            $S = iptm_safe_settings($S);
            regen($M,$S);iptm_stage_settings($S,ser($M));$rev=hash('sha256',ser($M));
            audit('security profile ' . $a);
            flash($msg . ' Vai su Applica per renderlo attivo.');
            $back = 'p=security'; break;
        }
        case 'apps_save': {
            $S = S_get();
            $cat = app_catalog();
            $sel = [];
            foreach ((array)($_POST['apps'] ?? []) as $id) {
                $id = preg_replace('/[^a-z0-9_]/', '', (string)$id);
                if ($id !== '' && isset($cat[$id])) $sel[] = $id;
            }
            $S['apps'] = array_values(array_unique($sel));
            regen($M,$S);iptm_stage_settings($S,ser($M));$rev=hash('sha256',ser($M));
            audit('apps_save n=' . count($S['apps']));
            $msg = 'Porte software aggiornate: ' . count($S['apps']) . ' abilitati (bozza rigenerata).';
            if (!empty($_POST['apply'])) {
                if (apply_result(do_apply(ROLLBACK_SECS))) flash($msg . ' Applicato: conferma entro ' . ROLLBACK_SECS . ' s.');
                else flash($msg);
                $back = 'p=apply';
            } else {
                flash($msg . ' Vai su Applica per attivare.');
                $back = 'p=apps';
            }
            break;
        }
        case 'factory_reset': {
            if (is_file(DATA_DIR . '/pending.json')) {
                flash('Rollback firewall pendente: reset bloccato. Conferma o ripristina prima di modificare impostazioni e bozze.', 'err');
                break;
            }
            $ts = date('Ymd-His');
            iptm_backup_reset_files(['settings.json' => "settings.reset-$ts.json", 'draft.rules' => "draft.reset-$ts.rules", 'settings-v6.json' => "settings-v6.reset-$ts.json", 'draft6.rules' => "draft6.reset-$ts.rules"]);
            @unlink(DATA_DIR . '/settings.json'); @unlink(DATA_DIR . '/draft.rules');
            @unlink(DATA_DIR . '/settings-v6.json'); @unlink(DATA_DIR . '/draft6.rules');
            $GLOBALS['_Sc'] = null;
            @file_put_contents(DATA_DIR . '/post-update-reset.flag', 'reset=' . $ts . ' version=' . APP_VERSION . "\n");
            foreach (['settings','draft','settings-v6','draft6'] as $family) iptm_rotate_backups($family);
            audit('factory_reset (settings+bozza)');
            flash('Reset da zero completato: impostazioni e bozza azzerate (backup in data/backups/). Le regole LIVE non sono state toccate. Apri le impostazioni di rete o importa le regole esistenti per ricostruire.');
            $back = 'p=setup'; break;
        }
        case 'reset_minimal': {
            if (is_file(DATA_DIR . '/pending.json')) {
                flash('Rollback firewall pendente: reset bloccato. Conferma o ripristina prima di modificare impostazioni e bozze.', 'err');
                break;
            }
            // Reset a profilo minimo funzionante: SPI + anti-spoof + invalid + drop finale + anti-lockout + SSH/HTTP dalla LAN.
            // Conserva WAN/LAN/NAT/DNS/WG. Backup automatico. Opzionale: applica subito con rollback.
            $ts = date('Ymd-His');
            $oldS = S_get();
            iptm_backup_reset_files(['settings.json' => "settings.minimal-$ts.json", 'draft.rules' => "draft.minimal-$ts.rules"]);
            $liveSnap = '';
            [$sc, $liveOut] = priv('save');
            if ($sc === 0 && trim((string)$liveOut) !== '') {
                $liveSnap = DATA_DIR . '/backups/live.minimal-' . $ts . '.rules';
                if (!atomic_data_write($liveSnap, (string)$liveOut, 0600))
                    throw new RuntimeException('Snapshot regole live non riuscito: reset minimo annullato.');
            }
            $S = minimal_settings($oldS);
            // preserva anche notify e ruolo operativo non-firewall
            if (isset($oldS['notify'])) $S['notify'] = $oldS['notify'];
            $M = parse_rules(zero_skeleton());
            $w = regen($M, $S);
            iptm_stage_settings($S,ser($M));$rev=hash('sha256',ser($M));
            foreach (['settings','draft','live'] as $family) iptm_rotate_backups($family);
            audit('reset_minimal lan=' . ($S['lan_nets'] ?? '') . ' wan=' . ($S['wan_if'] ?? ''));
            $apply = !empty($_POST['apply']);
            if ($apply) {
                if (apply_result(do_apply(ROLLBACK_SECS))) {
                    flash('Profilo minimo applicato in prova: conferma entro ' . ROLLBACK_SECS . ' s. SPI, anti-lockout, SSH/HTTP dalla LAN. Backup in data/backups/.');
                } else {
                    // apply_result ha già fatto flash su errore/@skip; messaggio contestuale
                    flash('Profilo minimo salvato in bozza. Se l\'applicazione non e\' partita, usa Applica.');
                }
                $back = 'p=apply';
            } else {
                $msg = 'Profilo minimo pronto in bozza (SPI, invalid, anti-spoof, drop finale, anti-lockout, SSH/HTTP dalla LAN).';
                if ($w) $msg .= ' Avvisi: ' . implode('; ', $w);
                $msg .= ' Vai su «Applica» per attivarlo (le regole LIVE non sono ancora cambiate).';
                flash($msg);
                $back = 'p=apply';
            }
            break;
        }
        case 'advise_apply': {
            $back='p=advise';$S=S_get();$sel=$_POST['sel']??null;
            if(!is_array($sel)||!array_is_list($sel)||!$sel||count($sel)>256) {flash('Selezione non valida.','err');break;}
            $available=[];foreach(sys_propose($S) as $p)if(empty($p['active'])&&($p['keys']||$p['apps']))$available[$p['id']]=true;
            foreach($sel as $id)if(!is_string($id)||!isset($available[$id])){flash('Proposta non disponibile: aggiorna l’analisi.','err');break 2;}
            $sel=array_values(array_unique($sel));
            [$S2,$nKeys,$nApps]=sys_propose_apply($S,$sel);
            $S2=iptm_safe_settings($S2);$errors=iptm_settings_cross_validate($S2);
            if($errors){flash('Impostazioni incoerenti: '.implode('; ',$errors),'err');break;}
            $M2=parse_rules(get_draft());$warnings=regen($M2,$S2);$draft=ser($M2);
            iptm_stage_settings($S2,$draft);$M=$M2;$rev=hash('sha256',$draft);
            audit('advise_apply n='.count($sel));
            flash('Proposte salvate nella bozza. Nessuna modifica live prima della prova.');
            foreach($warnings as $warning)flash($warning,'warn');
            if(!empty($_POST['apply'])){apply_result(do_apply(ROLLBACK_SECS));$back='p=apply';}
            break;
        }
        case 'advisor_apply': {
            $back='p=advisor_apply';$S=S_get();$sel=$_POST['sel']??null;
            if(!is_array($sel)||!array_is_list($sel)||!$sel||count($sel)>256) {flash('Selezione non valida.','err');break;}
            $catalog=iptm_genietto_review_catalog($S);
            $available=[];foreach($catalog as $id=>$r)$available[$id]=true;
            foreach($sel as $id)if(!is_string($id)||!isset($available[$id])){flash('Proposta non disponibile: aggiorna l’analisi.','err');break 2;}
            $sel=array_values(array_unique($sel));
            $flags=[];$rows=[];
            foreach($sel as $id){$r=$catalog[$id];$rows[$id]=$r;foreach($r['flags'] as $f)$flags[$f]=true;}
            if((isset($flags['spi'])||isset($flags['final_drop'])||!empty($S['spi'])||!empty($S['final_drop']))&&empty($S['lockout_on'])&&!isset($flags['lockout_on'])){flash('Seleziona esplicitamente anche anti-lockout per SPI o scarto finale.','err');break;}
            $flagIds=array_keys($flags);
            $S2=$S;$nKeys=0;
            foreach($flagIds as $f){if(($S2[$f]??null)!==1){$S2[$f]=1;$nKeys++;}}
            $S2=iptm_safe_settings($S2);$errors=iptm_settings_cross_validate($S2);
            if($errors){flash('Impostazioni incoerenti: '.implode('; ',$errors),'err');break;}
            $M2=parse_rules(get_draft());$warnings=regen($M2,$S2);$draft=ser($M2);
            iptm_stage_settings($S2,$draft);$M=$M2;$rev=hash('sha256',$draft);
            audit('advisor_apply n='.count($sel));
            flash(count($sel).' proposte Genietto salvate nella bozza. Nessuna modifica live prima della prova.');
            foreach($warnings as $warning)flash($warning,'warn');
            if(!empty($_POST['apply'])){go('p=apply');}
            break;
        }
        case 'settings_rollback': {
            $name = trim((string)($_POST['name'] ?? 'prev'));
            $r = settings_restore_from($name === '' ? 'prev' : $name);
            flash($r['msg'], $r['ok'] ? 'ok' : 'err');
            $back = !empty($_POST['back']) ? (string)$_POST['back'] : 'p=history';
            break;
        }
        case 'test':
            if (($setError=ipsets_prepare())!=='') { flash($setError,'err'); break; } [$c, $o, $e] = priv('test', $draftTxt);
            flash($c === 0 ? '✔ La bozza è sintatticamente valida (iptables-restore --test).' : '✖ Errore: ' . trim($o . $e) . (($c === 127 || stripos($e, 'sudo') !== false || stripos($e, 'password') !== false) ? "\nHelper/sudo non configurato: esegui install-dietpi.sh (vedi Guida)." : ''), $c === 0 ? 'ok' : 'err'); break;
        
}
