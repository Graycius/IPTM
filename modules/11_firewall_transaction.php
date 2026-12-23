<?php
// ===================== v2: APPLICAZIONE E IPv6 =====================
function write_live(string $txt, string $fam = '4'): array {
    // Backup verificato, file 0600 e nome univoco anche con due richieste
    // nello stesso secondo. Mai scrivere il nuovo rules.vN se la copia fallisce.
    if (is_link(DATA_DIR . '/backups') || (!is_dir(DATA_DIR . '/backups') && !@mkdir(DATA_DIR . '/backups', 0700, true)))
        return [1, 'Directory backup regole non disponibile o non sicura'];
    if ($fam === '6') { [$rc, $cur, $err] = priv('cat6'); }
    else { $cur = rules_live(); $rc = 0; $err = ''; }
    if ($rc !== 0) return [1, 'Impossibile leggere le regole esistenti: ' . $err];
    $bootFile = $fam === '6' ? '/etc/iptables/rules.v6' : RULES_FILE;
    if (is_link($bootFile) || (is_file($bootFile) && trim($cur) === ''))
        return [1, 'Backup negato: file regole persistenti presente ma vuoto, simbolico o non leggibile'];
    if ($cur !== '') {
        $bk = DATA_DIR . '/backups/rules.v' . $fam . '.' . date('Ymd-His') . '-' . bin2hex(random_bytes(4));
        if (!atomic_data_write($bk, $cur, 0600)) return [1, 'Backup regole non riuscito, scrittura annullata'];
    }
    [$c, , $e] = priv($fam === '6' ? 'write6' : 'write', $txt);
    if ($c === 0) iptm_rotate_backups('rules.v' . $fam, 10, $bk ?? null);
    return [$c, $e];
}
function cs_chains_for(array $S, string $txt): array {   // catene su cui il bouncer deve agganciare la propria (iptables_chains)
    $ch = ['INPUT']; if (wan_ready($S) || !empty($S['nat_masq']) || $S['lan_nets'] !== '') $ch[] = 'FORWARD';
    if (!empty($S['cs_docker']) && (isset((live_dump()['chains']['filter'] ?? [])['DOCKER-USER']) || preg_match('/^:DOCKER-USER\b/m', $txt))) $ch[] = 'DOCKER-USER';
    return $ch;
}
/** An explicitly referenced external CrowdSec set must be present at apply time.
 * Do not weaken the candidate on the unverified assumption that a bouncer replaces it. */
function iptm_crowdsec_reference_error(string $txt,array $inventory): string {
    $required=[];
    foreach(parse_rules($txt) as $block)if($block['k']==='table')foreach($block['items'] as $item) {
        if($item['t']!=='rule'||!$item['on'])continue;
        if(preg_match_all('/--match-set\s+(crowdsec6?-blacklists[A-Za-z0-9_.-]*)\s+/',$item['r'],$matches))foreach($matches[1] as $set)$required[$set]=true;
    }
    if(!$required)return '';
    if(empty($inventory['ok'])||!is_array($inventory['sets']??null))return 'Inventario CrowdSec non verificabile: applicazione annullata; bozza conservata.';
    $missing=array_diff(array_keys($required),array_keys($inventory['sets']));
    return $missing?'Set CrowdSec richiesti ma assenti: '.implode(', ',$missing).'. Verifica il bouncer e rigenera se necessario; bozza conservata.':'';
}
/** Slow bouncer readiness is checked without changing any service or set. */
function iptm_wait_crowdsec_rules(string $txt,string $family): string {
    if (!preg_match('/--(?:match|add|del|map)-set\s+crowdsec6?-blacklists/',$txt)) return '';
    [$rc,$out,$err]=priv('rollback-wait-sets',str_replace("\r\n","\n",$txt),[$family]);
    return $rc===0 && trim($out)==='crowdsec=ready-names' ? '' : 'Attesa IPSet CrowdSec: '.herr($err.$out).'. Bozza conservata.';
}
function iptm_slow_crowdsec_trial(string $candidate,string $previous,array $chains,array $service,string $postServices): bool {
    return $chains || stripos($candidate.$previous,'crowdsec')!==false ||
        in_array($service['active']??'',['active','activating','reloading'],true) ||
        preg_match('/(?:^|\s)crowdsec(?:-firewall-bouncer)?(?:\.service)?(?:\s|$)/',$postServices)===1;
}
/** Do not apply a managed IoT policy compiled before the new revocation phase. */
function iptm_iot_revision_guard(string $txt,string $family,array $settings=[]): string {
    if($family==='6') {
        $txt=str_replace("\r\n","\n",$txt);
        foreach(['ZONE','MAC'] as $kind) {
            if(!str_contains($txt,'# IPTM6-'.$kind.'-START'))continue;
            if(!str_contains($txt,'# IPTM6-'.$kind.'-EARLY-START'))return 'Bozza IPv6 IoT precedente: rigenera da IPv6 prima di applicare.';
        }
        return '';
    }
    foreach(($settings['custom_opts']??[]) as $option) {
        if(empty($option['on'])||(empty($option['iptm_zone_v1'])&&empty($option['iptm_mac_v1'])))continue;
        $id=preg_replace('/[^A-Za-z0-9_.-]/','',(string)($option['id']??'x'));
        foreach(($option['rules']??[]) as $row) {
            if(($row['t']??'')!=='filter')continue;
            $chain=rchain((string)($row['r']??''));
            if(!in_array($chain,['INPUT','FORWARD'],true))continue;
            if(!str_contains($txt,'# >>> IPTM:zone-revoke-'.$id.'-'.strtolower($chain).' - '))return 'Bozza IPv4 IoT precedente o incompleta: rigenera prima di applicare.';
        }
    }
    return '';
}
/** Only a root-side probe may declare IPv6 fully disabled on the gateway.
 * Any failed/missing probe means active or unknown: fail closed.
 */
function iptm_gateway_ipv6_disabled(): bool {
    [$rc, $out] = priv('v6cap');
    return $rc === 0 && trim($out) === 'disabled';
}
/** Diagnostic metadata is display-only and must never bypass a firewall preflight. */
function iptm_v6_diagnostic(): array {
    [$rc, $out] = priv('v6diag');
    if ($rc !== 0) return ['state'=>'unknown', 'filter'=>'unknown', 'backend'=>'unknown', 'all'=>'?', 'default'=>'?'];
    $diag=[];
    foreach (explode("\n", $out) as $line) {
        if (preg_match('/^(state|filter|backend|all|default)=(.{0,120})$/D',trim($line),$m))
            $diag[$m[1]]=$m[2];
    }
    return $diag;
}
/** A suspended MAC plan is informational data, not a firewall draft. */
function iptm_mac_pending_file(): string { return DATA_DIR . '/mac-plan-suspended.json'; }
function iptm_mac_pending_read(): ?array {
    $raw=@file_get_contents(iptm_mac_pending_file());
    if (!is_string($raw) || strlen($raw)>262144) return null;
    $plan=json_decode($raw,true);
    return is_array($plan) && ($plan['schema']??null) === 1 ? $plan : null;
}
/** Mandatory guard for any attempt to activate or persist IPv4-only MAC isolation. */
function iptm_mac_ipv6_guard(): string {
    $settings = S_get();
    if (($settings['iot_strategy'] ?? '') === 'iptm_mac' &&
        ($settings['iot_ipv6_status'] ?? '') === 'gateway-disabled' &&
        !iptm_gateway_ipv6_disabled())
        return 'IPv6 è stato riabilitato o non è verificabile dopo il salvataggio della policy MAC solo IPv4. Nessuna regola applicata o salvata, anche con Forza. Rigenera la policy e verifica ip6tables oppure disabilita IPv6 in modo completo.';
    return '';
}
/** Validate selectively generated IoT filter rules before invoking privileged
 * preflight calls.  This is intentionally independent of PHP session state and
 * never mutates the live firewall or the draft.  It is a static guard, NOT an
 * alternative to iptables-restore --test or the timed rollback watchdog. */
function iptm_iot_rules_diagnose(string $txt): array {
    if(str_contains($txt,'IPTM46-I-')){
        try { if(!function_exists('iptm46_expand_compact'))throw new RuntimeException('Validatore non disponibile.');$txt=iptm46_expand_compact($txt); }
        catch(Throwable $e){return ['Gruppo IoT compatto non verificato: '.$e->getMessage()];}
    }
    $problems = []; $inFilter = false; $inIoT = false;
    foreach (preg_split('/\r?\n/', $txt) as $index => $raw) {
        $line = trim($raw);
        if ($line === '*filter') { $inFilter = true; $inIoT = false; continue; }
        if ($line === 'COMMIT') { $inFilter = false; $inIoT = false; continue; }
        if (!$inFilter) continue;
        if (preg_match('/^# >>> IPTM:(?:iot-|iot-g\\d+|cust-.*-filter-)/', $line)) $inIoT = true;
        if (preg_match('/^# <<< IPTM:(?:iot-|iot-g\\d+|cust-.*-filter-)/', $line)) $inIoT = false;
        if (!$inIoT || !str_starts_with($line, '-A ')) continue;
        if (!str_contains($line, '--mac-source')) continue;
        if (!preg_match('/(?:^|\s)--mac-source\s+((?:[a-fA-F0-9]{2}:){5}[a-fA-F0-9]{2})(?:\s|$)/D', $line)) {
            $problems[] = 'Riga '.($index+1).': MAC non valido nel filtro IoT'; continue;
        }
        if (!preg_match('/^-A\s+(?:FORWARD|INPUT)\s/', $line))
            $problems[] = 'Riga '.($index+1).': filtro MAC inserito in una catena inattesa';
        if (!preg_match('/\s-j\s+(?:DROP|REJECT|ACCEPT|IPTM-MAC-(?:FWD|IN))(?:\s|$)/', $line))
            $problems[] = 'Riga '.($index+1).': target IoT non riconosciuto';
        if (count($problems) >= 6) break;
    }
    return $problems;
}
/** Prepare a rollback candidate while preserving the unchanged original. */
function iptm_recovery_prepare(string $snapshot, string $family): array {
    if (!in_array($family,['4','6'],true)||trim($snapshot)===''||strlen($snapshot)>2097152)
        return [1,'','Snapshot di rollback non valido'];
    [$rc,$prepared,$err]=priv('rollback-prepare',$snapshot,[$family]);
    if($rc!==0||trim($prepared)==='')return [1,'','IPSet non verificabili: '.herr($err)];
    [$testRc,$out,$testErr]=priv($family==='6'?'test6':'test',$prepared);
    if($testRc!==0)return [1,'','Preflight delle vecchie regole fallito: '.herr($out.$testErr)];
    return [0,$prepared,$err];
}

function iptm_acquire_apply_lock() {
    try { return iptm_identity_lock(DATA_DIR.'/apply.lock', 2.0); }
    catch (RuntimeException $e) {
        if ($e->getMessage()==='Lock occupato') throw new RuntimeException('Firewall occupato da applicazione, ripristino o guardia di avvio. Attendere la conclusione e riprovare.');
        throw new RuntimeException('Lock firewall non accessibile o non protetto: '.$e->getMessage().'. Verificare proprietà e permessi; non eliminare apply.lock.');
    }
}
function iptm_release_apply_lock($lock): void {
    if (is_resource($lock)) {
        @flock($lock, LOCK_UN);
        @fclose($lock);
    }
}
/** Strict form validation; missing field remains compatible with older clients. */
function iptm_trial_seconds($raw = null): int {
    if ($raw === null) return max(30, min(600, ROLLBACK_SECS));
    if ((!is_int($raw) && !is_string($raw)) || !preg_match('/^[0-9]{1,3}$/D', (string)$raw) || (int)$raw < 30 || (int)$raw > 600)
        throw new RuntimeException('Timeout non valido: indicare da 30 a 600 secondi. Nessuna regola applicata.');
    return (int)$raw;
}
function iptm_trial_timeout_field(string $family): string {
    $id = 'iptm-trial-secs-'.$family;
    return '<label class="iptm-trial-timeout" for="'.$id.'"><span>Tempo per confermare (secondi)</span><input id="'.$id.'" name="secs" type="number" min="30" max="600" step="1" value="'.iptm_trial_seconds().'" required></label>';
}
/** Shared, read-only policy consistency checks: apply and commit must enforce
 * identical constraints. Runtime set contents are verified separately. */

/** Match the exact deny shape in either common iptables-save argument order. */
function iptm_vpn_guard_rule_key(string $rule,int $family): ?string {
    if(preg_match('/^-A FORWARD -s (\S+) ! -o ([A-Za-z0-9_.-]+) -j DROP$/D',$rule,$m)){$scope=$m[1];$iface=$m[2];}
    elseif(preg_match('/^-A FORWARD ! -o ([A-Za-z0-9_.-]+) -s (\S+) -j DROP$/D',$rule,$m)){$scope=$m[2];$iface=$m[1];}
    else return null;
    try{$nets=iptm_vpn_guard_scopes($scope,$family,false);if(count($nets)!==1||!iptm_policy_interface($iface))return null;return $nets[0].'|'.$iface;}catch(Throwable $e){return null;}
}
function iptm_vpn_guard_integrity(string $text,array $S,int $family): string {
    try{
        $expected=iptm_vpn_guard_plan($S,$family);
        if(!$expected)return '';
        $filter=iptm46_index($text)['filter'];$actual=$filter['FORWARD']['rules']??[];
        $pending=[];$counts=[];
        foreach($expected as $r){$k=iptm_vpn_guard_rule_key($r,$family);if($k===null)throw new RuntimeException('piano non riconoscibile');$pending[$k]=true;$counts[$k]=0;}
        foreach($actual as $r){
            $k=iptm_vpn_guard_rule_key($r,$family);
            if($k!==null&&isset($counts[$k])){$counts[$k]++;unset($pending[$k]);continue;}
            if(!$pending)continue;
            // No preceding ACCEPT, builtin RETURN, goto or unknown side effects.
            if(!preg_match('/^-A FORWARD (.+)$/D',$r,$m)||!iptm_antispoof_is_jump($m[1]))throw new RuntimeException('precedenza FORWARD non verificabile');
            $target=iptm_shadow_target($m[1]);
            if(in_array($target,['DROP','REJECT','LOG','NFLOG','ULOG'],true))continue;
            if($target!==null&&iptm_antispoof_deny_chain($target,$filter))continue;
            throw new RuntimeException('possibile bypass prima del limite uscita');
        }
        if($pending||array_filter($counts,static fn($n)=>$n!==1))throw new RuntimeException('restrizione mancante o duplicata');
        return '';
    }catch(Throwable $e){return 'Limite uscita VPN IPv'.$family.': '.$e->getMessage().'. Rigenera e verifica la bozza; nessuna applicazione.';}
}
function iptm_vpn_guard_ipv6_live(array $S): string {
    if(empty($S['wg_egress4']))return '';
    try{
        if(!iptm_vpn_guard_plan($S,6))return 'Limite uscita VPN: IPv6 richiede sorgenti esplicite corrispondenti; nessuna applicazione IPv4/abilitazione IPv6.';
        [$rc,$live]=priv('save6');
        if($rc!==0||!is_string($live)||iptm_vpn_guard_integrity($live,$S,6)!=='')return 'Limite uscita VPN: guardia IPv6 attiva non verificata. Applicare prima IPv6; nessuna applicazione IPv4/abilitazione IPv6.';
        return '';
    }catch(Throwable $e){return 'Limite uscita VPN: configurazione IPv6 non verificabile.';}
}


function iptm_time_gate4_integrity(string $text,array $S): string {
    try{
        $plan=iptm_time_gate4_plan($S);if(!$plan)return '';
        $filter=iptm46_index($text)['filter'];
        $expected=$plan['FORWARD'];unset($plan['FORWARD']);
        foreach($plan as $chain=>$rules)
            if(($filter[$chain]['policy']??null)!=='-'||($filter[$chain]['rules']??null)!==$rules)throw new RuntimeException('contenuto catena temporale non conforme');
        $pending=array_fill_keys($expected,true);$counts=array_fill_keys($expected,0);
        foreach($filter['FORWARD']['rules']??[] as $r){
            if(isset($counts[$r])){$counts[$r]++;unset($pending[$r]);continue;}
            if(!$pending)continue;
            if(!preg_match('/^-A FORWARD (.+)$/D',$r,$m)||!iptm_antispoof_is_jump($m[1]))throw new RuntimeException('precedenza non verificabile');
            $target=iptm_shadow_target($m[1]);
            if(in_array($target,['DROP','REJECT','LOG','NFLOG','ULOG'],true))continue;
            if($target!==null&&iptm_antispoof_deny_chain($target,$filter))continue;
            throw new RuntimeException('possibile bypass prima del limite temporale');
        }
        if($pending||array_filter($counts,static fn($n)=>$n!==1))throw new RuntimeException('regola mancante o duplicata');
        return '';
    }catch(Throwable $e){return 'Limiti temporali IPv4: '.$e->getMessage().'. Rigenera e verifica la bozza.';}
}


function iptm_time_gate_extended_integrity(string $text,array $S,int $family): string {
    try{
        $plan=iptm_time_gate_extended($S,$family);if(!$plan)return '';
        $filter=iptm46_index($text)['filter'];$parents=['INPUT','FORWARD','OUTPUT'];
        foreach($plan as $chain=>$rules){
            if(!in_array($chain,$parents,true)){
                if(($filter[$chain]['policy']??null)!=='-'||($filter[$chain]['rules']??null)!==$rules)throw new RuntimeException('catena temporale non conforme');
                continue;
            }
            $pending=array_fill_keys($rules,true);$counts=array_fill_keys($rules,0);
            foreach($filter[$chain]['rules']??[] as $r){
                if(isset($counts[$r])){$counts[$r]++;unset($pending[$r]);continue;}
                if(!$pending)continue;
                // Local limits explicitly exclude loopback.
                if($chain==='INPUT'&&$r==='-A INPUT -i lo -j ACCEPT')continue;
                if(!preg_match('/^-A '.preg_quote($chain,'/').' (.+)$/D',$r,$m)||!iptm_antispoof_is_jump($m[1]))throw new RuntimeException('precedenza non verificabile in '.$chain);
                $target=iptm_shadow_target($m[1]);
                if(in_array($target,['DROP','REJECT','LOG','NFLOG','ULOG'],true))continue;
                if($target!==null&&iptm_antispoof_deny_chain($target,$filter))continue;
                throw new RuntimeException('possibile bypass in '.$chain);
            }
            if($pending||array_filter($counts,static fn($n)=>$n!==1))throw new RuntimeException('regola mancante o duplicata in '.$chain);
        }
        return '';
    }catch(Throwable $e){return 'Limiti temporali estesi IPv'.$family.': '.$e->getMessage().'. Rigenera e verifica la bozza.';}
}


function iptm_quarantine_integrity(string $text,array $S,?array $links=null): string {
    try{
        $plan=iptm_quarantine_plan($S,$links);if(!$plan)return '';
        $filter=iptm46_index($text)['filter'];$child='IPTM-QUARANTINE';
        $normal=static fn($r)=>preg_replace_callback('/(--mac-source\s+)([0-9a-fA-F:]{17})(?=\s)/',static fn($m)=>$m[1].strtolower($m[2]),$r);
        $actual=$filter[$child]['rules']??[];
        if(($filter[$child]['policy']??null)!=='-'||array_map($normal,$actual)!==$plan[$child])throw new RuntimeException('catena quarantena alterata');
        $count=0;
        foreach($filter['FORWARD']['rules']??[] as $r){
            if($r===$plan['FORWARD'][0]){$count++;continue;}
            if($count)continue;
            if(!preg_match('/^-A FORWARD (.+)$/D',$r,$m)||!iptm_antispoof_is_jump($m[1]))throw new RuntimeException('precedenza non verificabile');
            $target=iptm_shadow_target($m[1]);
            if(in_array($target,['DROP','REJECT','LOG','NFLOG','ULOG'],true))continue;
            if($target!==null&&iptm_antispoof_deny_chain($target,$filter))continue;
            throw new RuntimeException('possibile bypass prima della quarantena');
        }
        if($count!==1)throw new RuntimeException('hook mancante o duplicato');
        return '';
    }catch(Throwable $e){return 'Quarantena VLAN: '.$e->getMessage().'. Rigenera e verifica la bozza.';}
}
function iptm_quarantine_ipv6_live(array $S): string {
    if(empty($S['quarantine_vlan']))return '';
    try{
        [$rc,$live]=priv('save6');
        if($rc!==0||!is_string($live)||iptm_quarantine_integrity($live,$S)!=='')return 'Quarantena VLAN: applicare prima la protezione IPv6 corrispondente; stato IPv6 non verificato.';
        return '';
    }catch(Throwable $e){return 'Quarantena VLAN: stato IPv6 non verificabile.';}
}

function iptm47_inactive_integrity(string $text,array $S): string {
    try {
        [, $ifs,$nets]=iptm47_effective_network($S);
        if(!$ifs&&!$nets)return '';
        $filter=iptm46_index($text)['filter']??[];
        foreach(['INPUT','FORWARD'] as $chain){
            $needed=[];foreach($ifs as $if){$needed[]="-A $chain -i $if -j DROP";if($chain==='FORWARD')$needed[]="-A $chain -o $if -j DROP";}
            foreach($nets as $net){$needed[]="-A $chain -s $net -j DROP";$needed[]="-A $chain -d $net -j DROP";}
            foreach($filter[$chain]['rules']??[] as $rule){
                $idx=array_search($rule,$needed,true);if($idx!==false){unset($needed[$idx]);if(!$needed)break;continue;}
                if($chain==='INPUT'&&$rule==='-A INPUT -i lo -j ACCEPT')continue;
                if(preg_match('/^-A\s+\S+\s+(.+)$/D',$rule,$m)&&in_array(iptm_shadow_target($m[1]),['DROP','REJECT','LOG','NFLOG','ULOG'],true))continue;
                throw new RuntimeException('precedenza sospensione non verificabile: '.$chain);
            }
            if($needed)throw new RuntimeException('regole sospensione mancanti: '.$chain);
        }return '';
    }catch(Throwable $e){return 'Sospensione IPv4: '.$e->getMessage().'. Rigenerare la bozza.';}
}
function iptm_managed_policy_integrity(string $text,array $S,string $family): string {
    if(!in_array($family,['4','6'],true))return 'Famiglia firewall non valida.';
    if(($bad=iptm_quarantine_integrity($text,$S))!=='')return $bad;
    if(($bad=iptm_time_gate_extended_integrity($text,$S,(int)$family))!=='')return $bad;
    if(($bad=iptm_vpn_guard_integrity($text,$S,(int)$family))!=='')return $bad;
    if(($bad=iptm_host_egress_integrity($text,$S,(int)$family))!=='')return $bad;
    if($family==='4'){
        if(($bad=iptm47_inactive_integrity($text,$S))!=='')return $bad;
        try{[$effective]=iptm47_effective_network($S);}catch(Throwable $e){return $e->getMessage();}
    }else $effective=$S;
    if(($bad=iptm_antispoof_integrity($text,$effective,(int)$family))!=='')return $bad;
    if($family==='6'){
        if(($bad=iptm_acl6_integrity($text,$S))!=='')return $bad;
        return iptm_wg6_integrity($text,$S);
    }
    foreach(['iptm_nat11_integrity','iptm_time_gate4_integrity','iptm_wg_profiles4_integrity','iptm_docker_policy_integrity','iptm_aggregate_integrity','iptm48_feed_log_integrity','iptm705_blacklist_integrity','iptm_mac_opt_integrity'] as $verify)
        if(($bad=$verify($text,$S))!=='')return $bad;
    return '';
}
/** Verify generated anti-spoof rules are present and run before
 * any unverified permit or mutation. Known VPN guard hooks are independently
 * verified by the shared managed-policy validator. */
function iptm_antispoof_is_jump(string $body): bool {
    if(str_contains($body,'\\'))return false;
    preg_match_all('/"[^"\r\n]*"|[^\s"]+/',$body,$m);
    $j=[];foreach($m[0] as $t)if(in_array($t,['-j','--jump','-g','--goto'],true))$j[]=$t;
    return count($j)===1&&in_array($j[0],['-j','--jump'],true);
}
function iptm_antispoof_deny_chain(string $chain,array $filter,array $path=[],int &$budget=512): bool {
    if(isset($path[$chain])||count($path)>=16||($filter[$chain]['policy']??'')!=='-')return false;
    $path[$chain]=true;
    foreach($filter[$chain]['rules'] as $line){
        if(--$budget<0||!preg_match('/^-A\s+\S+\s+(.+)$/D',$line,$m))return false;
        $target=iptm_shadow_target($m[1]);
        if($target===null||!iptm_antispoof_is_jump($m[1]))return false;
        if(in_array($target,['DROP','REJECT','RETURN','LOG','NFLOG','ULOG'],true))continue;
        if(!iptm_antispoof_deny_chain($target,$filter,$path,$budget))return false;
    }return true;
}
function iptm_antispoof_integrity(string $text,array $S,int $family): string {
    try{
        $expected=[];$vpn=[];
        if($family===4){
            if(empty($S['antispoof'])&&empty($S['wan_rfc1918_spoof'])&&empty($S['bogon_wan']))return '';
            $bindings=!empty($S['antispoof'])?iptm_antispoof_bindings4($S):[];
            if(!empty($S['antispoof']))foreach(iptm_lan_ingress_pairs((string)($S['lan_ingress_map']??'')) as $net=>$iface)if(($bindings[$net]??null)!==$iface)throw new RuntimeException('associazione esplicita non verificabile: '.$net.' / '.$iface);
            foreach(['INPUT','FORWARD'] as $c){
                $r=[];
                if(!empty($S['antispoof'])){
                    foreach($bindings as $net=>$iface)$r[]="-A $c ! -i $iface -s $net -j DROP";
                    foreach(iptm_external_spoof_ifaces($S,false) as $iface){$r[]="-A $c -i $iface -s 127.0.0.0/8 -j DROP";if(!empty($S['antispoof_mc']))$r[]="-A $c -i $iface -s 224.0.0.0/4 -j DROP";}
                }
                foreach(iptm_external_spoof_ifaces($S) as $iface)foreach(['10.0.0.0/8','172.16.0.0/12','192.168.0.0/16'] as $net)$r[]="-A $c -i $iface -s $net -j DROP";
                if(!empty($S['bogon_wan'])&&iptm_public_wan_verified($S))foreach(['10.0.0.0/8','127.0.0.0/8','169.254.0.0/16','172.16.0.0/12','192.168.0.0/16','224.0.0.0/3'] as $net)$r[]="-A $c -i {$S['wan_if']} -s $net -j DROP";
                if($r||!empty($S['antispoof']))$expected[$c]=array_values(array_unique(array_merge(iptm_filter_core($c,4)['antispoof-core'],$r)));
            }
            if(iptm_wg_profiles4_enabled($S))foreach(iptm_wg_profiles4_plan($S) as [$id,$c,$rules])if(in_array($c,['INPUT','FORWARD'],true))$vpn[$c]=$rules;
        }elseif($family===6){
            $V=array_replace(v6_def(),is_array($S['v6']??null)?$S['v6']:[]);
            if(empty($V['on'])||empty($V['bogon']))return '';
            if(!isset($S['v6']['wg_if']))$V['wg_if']=(string)($S['wg_if']??'wg0');
            $bindings=iptm_antispoof_bindings6_live($V);
            if(iptm_antispoof_routes(6)===null)throw new RuntimeException('inventario rotte IPv6 non disponibile');
            foreach(['INPUT','FORWARD'] as $c){$expected[$c]=iptm_filter_core($c,6)['antispoof-core'];foreach($bindings as $net=>$iface)$expected[$c][]="-A $c ! -i $iface -s $net -j DROP";if(iptm_antispoof_public6($V))foreach(['::1/128','fc00::/7','2001:db8::/32'] as $net)$expected[$c][]="-A $c -i {$V['wan_if']} -s $net -j DROP";}
            $vpn=iptm_wg6_plan($V,$S);
        }else return 'Famiglia anti-spoofing non valida.';
        if(!$expected)return '';
        $filter=iptm46_index($text)['filter'];
        foreach($expected as $c=>$rules){
            $actual=$filter[$c]['rules']??[];$pending=array_fill_keys($rules,true);
            foreach($rules as $rule)if(!in_array($rule,$actual,true))throw new RuntimeException('protezione assente in '.$c.': '.$rule);
            foreach($actual as $rule){
                if(isset($pending[$rule])){unset($pending[$rule]);if(!$pending)break;continue;}
                if(in_array($rule,$vpn[$c]??[],true))continue;
                if($rule==='-A INPUT -i lo -j ACCEPT'&&$c==='INPUT')continue;
                if(preg_match('/^-A\s+\S+\s+(.+)$/D',$rule,$m)){
                    $target=iptm_shadow_target($m[1]);
                    if(in_array($target,['DROP','REJECT','LOG','NFLOG','ULOG'],true))continue;
                    // A JUMP to a proven deny-only chain cannot bypass the guard.
                    if($target!==null&&iptm_antispoof_is_jump($m[1])&&iptm_antispoof_deny_chain($target,$filter))continue;
                }
                throw new RuntimeException('regola non verificata prima della protezione in '.$c.': '.$rule);
            }
            if($pending)throw new RuntimeException('sequenza incompleta in '.$c);
        }
        return '';
    }catch(Throwable $e){return 'Anti-spoofing: rigenerare e verificare la bozza ('.$e->getMessage().'). Nessuna applicazione, anche con Forza.';}
}
function iptm_firewall_settings_hash(): string {
    return hash('sha256',iptm_read_local_state(DATA_DIR.'/settings.json')??'');
}
function iptm_trial_settings_match(array $pending,?string $guidedHash=null): bool {
    $hash=$guidedHash??($pending['settings_hash']??null);
    return is_string($hash)&&preg_match('/^[a-f0-9]{64}$/D',$hash)&&hash_equals($hash,iptm_firewall_settings_hash());
}
function do_apply(int $secs, string $fam = '4', bool $force = false, bool $confirmDnsGuardRemoval = false, ?string $healthToken = null, ?array $candidateSettings = null): string {
    if (!in_array($fam,['4','6'],true)) return 'Famiglia firewall non valida.';
    if(iptm_stage_journal_pending())return 'Configurazione interrotta: recuperare il journal prima di applicare.';
    @set_time_limit(1500);
    $GLOBALS['apply_notes'] = [];
    unset($GLOBALS['_apply_owned_draft_sha']);
    $GLOBALS['_iptm_post_stage']='firewall:locking';
    // Serialize applies before reading pending/draft; competing POSTs must not race
    // while replacing the live kernel rules and sharing the rollback timer.
    try { $applyLock=iptm_acquire_apply_lock(); } catch (RuntimeException $e) { return $e->getMessage(); }
    $abortSlowTrial=false; $txid='';
    try {
    if(iptm_stage_journal_pending())return 'Configurazione interrotta: recuperare il journal prima di applicare.';
    $cfgAtStart=S_get();$trialSettingsHash=iptm_firewall_settings_hash();
    if(!hash_equals((string)($GLOBALS['_settings_read_sha']??''),$trialSettingsHash))return 'Impostazioni cambiate durante la richiesta: ricaricare.';
    $sx = $fam === '6' ? '6' : '';
    // A queued concurrent request can change draft.rules after the page was
    // loaded and before this apply lock was obtained. The expected SHA-256 is
    // set by get_draft()/put_draft() and never trusted from a URL parameter.
    $GLOBALS['_iptm_post_stage']='firewall:guided_marker';
    $marker=iptm_health_policy_marker_read();
    if ($marker!==null && ($healthToken===null || !iptm_health_policy_marker_matches($marker,$healthToken,'starting')))
        return 'Prova guidata presente: concludila da Salute DietPi prima di un altro Apply.';
    if ($healthToken!==null && ($fam!=='4' || $candidateSettings===null || !iptm_health_policy_marker_matches($marker,$healthToken,'starting')))
        return 'Identità della prova guidata non verificabile: nessuna regola applicata.';
    $GLOBALS['_iptm_post_stage']='firewall:draft_revision';
    if ($fam === '4') {
        $expectedDraft = $GLOBALS['_draft_read_sha'] ?? null;
        if (!is_string($expectedDraft) || !preg_match('/^[a-f0-9]{64}$/D', $expectedDraft))
            return 'Revisione bozza non disponibile: applicazione annullata.';
        $onDiskDraft = get_draft();
        if (!hash_equals($expectedDraft, hash('sha256', $onDiskDraft)))
            return 'La bozza è cambiata durante la richiesta: applicazione annullata, ricarica.';
    }
    $GLOBALS['_iptm_post_stage']='firewall:pending_check';
    if (pending() !== null) return 'Esiste un rollback pendente o incompleto: verifica lo stato da console prima di applicare altre regole.';
    // A MAC plan staged while IPv6 was disabled must not be applied after
    // IPv6 is enabled: there would be no IPv6 isolation rules in the draft.
    // This guard is mandatory, including with the 'force' checkbox.
    $GLOBALS['_iptm_post_stage']='firewall:ipv6_guard';
    if ($fam === '4' && ($ipv6Risk = iptm_mac_ipv6_guard()) !== '') return $ipv6Risk;
    if ($fam === '4' && ($ipv6Risk = iptm_wg6_live_guard($candidateSettings??S_get())) !== '') return $ipv6Risk;
    if ($fam === '6') {
        $expected6 = $GLOBALS['_v6_read_sha'] ?? null;
        $onDisk6 = v6_get();
        if (!is_string($expected6) || !hash_equals($expected6,hash('sha256',$onDisk6)))
            return 'La bozza IPv6 è cambiata o non è verificabile: applicazione annullata, ricarica.';
    }
    $txt = $fam === '6' ? $onDisk6 : $onDiskDraft; // immutable snapshot already revision-checked
    $GLOBALS['_iptm_post_stage']='firewall:iot_revision';
    if (($zoneError=iptm_iot_revision_guard($txt,$fam,$fam==='4'?($candidateSettings??S_get()):[]))!=='') return $zoneError;
    $GLOBALS['_iptm_post_stage']='firewall:crowdsec_readiness';
    if (($csWait=iptm_wait_crowdsec_rules($txt,$fam))!=='') return $csWait.' Nessuna prova avviata.';
    if (preg_match('/--match-set\s+crowdsec6?-blacklists/',$txt) && ($csError=iptm_crowdsec_reference_error($txt,ipset_inventory_raw()))!=='') return $csError;
    $GLOBALS['_iptm_post_stage']='firewall:dns_guard';
    if ($fam === '4' && !$confirmDnsGuardRemoval) {
        try {$removed=iptm_dns_guard_losses(rules_live(),$txt);}
        catch(RuntimeException $ex){return 'Confronto protezioni DNS non disponibile: '.$ex->getMessage();}
        if($removed)return 'Protezione DNS/DoT su disco mancante dalla bozza: '.implode(', ',$removed).'. Ripristina in Setup oppure conferma espressamente la rimozione nella pagina Applica. Nessuna regola live modificata.';
    }
    if ($fam === '4') {
        $GLOBALS['_iptm_post_stage']='firewall:management_scope';
        $cfg = $candidateSettings??S_get(); $cfgNotes = []; $safeCfg = iptm_safe_settings($cfg,$cfgNotes);
        if (!empty($safeCfg['lockout_on']) && !empty($safeCfg['lan_nets']) && !iptm_management_nets($safeCfg))
            return 'Rete amministrativa non univoca: impostare Reti amministrative in Sicurezza e rigenerare la bozza. Regole live invariate.';
    }
    $GLOBALS['_iptm_post_stage']='firewall:rule_safety';
    if ($fam === '4' && ($bad = iptm_reject_unsafe_rules($txt)) !== '') return $bad;
    if (($bad=iptm_managed_policy_integrity($txt,$candidateSettings??$cfgAtStart,$fam))!=='') return $bad;
    if ($fam === '4' && ($iotIssues = iptm_iot_rules_diagnose(iptm_mac_opt_expand($txt,$candidateSettings??S_get()))))
        return 'Policy IoT non applicabile: '.implode('; ', $iotIssues).'. Rigenera la bozza IoT: nessuna regola caricata.';
    if ($fam === '6' && !$force && preg_match_all('/--match-set\s+(\S+)/', $txt, $mm6)) { $inv6 = ipset_inventory(); if ($inv6['ok']) { $ms6 = array_values(array_filter(array_unique($mm6[1]), fn($x) => !isset($inv6['sets'][$x]))); if ($ms6) return 'Set ipset inesistenti nel sistema: ' . implode(', ', $ms6) . '. Il bouncer CrowdSec è avviato? (set IPv6: ' . CS_V6 . '-0 …)'; } }
    if ($fam === '4') {
        if (($macError=iptm_prepare_mac_sets($candidateSettings??S_get()))!=='') return $macError.' Nessuna prova firewall avviata.';
        if (($aggregateError=iptm_prepare_aggregates($candidateSettings??S_get()))!=='') return $aggregateError.' Nessuna prova firewall avviata.';
        $GLOBALS['_iptm_post_stage']='firewall:equivalence';
        if (!$force && $healthToken===null) {
            $cur = rules_live();
            if ($cur !== '' && rules_equiv($txt, $cur)) {
                [$runtimeCode, $runtimeText, $runtimeErr] = priv('save');
                if ($runtimeCode !== 0 || trim($runtimeText) === '')
                    return 'Impossibile verificare le regole realmente caricate nel kernel: ' . herr($runtimeErr);
                if (!rules_equiv($txt, $runtimeText))
                    return 'Le regole persistenti coincidono con la bozza, ma il kernel è diverso (Docker/CrowdSec/modifiche runtime). Nessuna modifica automatica: controlla il runtime e riprova dalla console.';
                if (array_filter(draft_sets($txt),fn($n)=>preg_match('/^(?:bl_|fq_|al_|geo_block$|iptm_manual$|iptm_allow$|iptm_mac_|iptm_bl_)/D',$n))) {
                    [$bootRc,$bootOut,$bootErr]=priv('ipset-persist-candidate',$txt,['4']);
                    if ($bootRc!==0) return 'Cache IPSet non verificata: persistenza e rimozione bozza annullate. '.herr($bootErr.$bootOut);
                }
                $wc = $txt !== $cur ? write_live($txt, '4')[0] : 0;
                if ($wc !== 0) return 'Persistenza delle regole equivalenti fallita; bozza conservata.';
                try{iptm_draft_remove_if_same($txt,'4');}catch(Throwable $e){flash('Regole confermate; bozza conservata: '.herr($e->getMessage()),'warn');}
                return '@skip';
            }
        }
        $GLOBALS['_iptm_post_stage']='firewall:chain_normalization';
        [$t2, $fx, $ms] = fix_chain_decls($txt);
        if ($ms) return 'La bozza salta a catene che non esistono né nel kernel né nella bozza: ' . implode(', ', $ms) . '. Dichiarale o rimuovi le regole (Strumenti → Rilevamento sistema).';
        if ($fx) { $txt = $t2; if (!put_draft($txt)) return 'Impossibile salvare la bozza normalizzata; applicazione annullata.'; $GLOBALS['_apply_owned_draft_sha']=hash('sha256',$txt); $GLOBALS['apply_notes'][] = ['ok', 'Dichiarate nella bozza le catene create a runtime (restano vuote finché il servizio non le ricrea): ' . implode(', ', $fx)]; }
        $inv = ipset_inventory();
        if ($inv['ok']) { $miss = sets_missing($txt, $inv['sets']); if ($miss && !$force) return 'Set ipset inesistenti nel sistema: ' . implode(', ', $miss) . '. ' . set_hint($miss, $inv['sets']) . ' Usa Strumenti → Rilevamento sistema → «Usa i set e la catena CrowdSec rilevati», oppure «forza» per ignorare.'; }
        $GLOBALS['_iptm_post_stage']='firewall:preflight';
        try { $pf = apply_preflight(iptm_mac_opt_expand($txt,$candidateSettings??S_get()),$candidateSettings); }
        catch (\Throwable $ex) {
            $incident=iptm_request_id();
            error_log('IPTM preflight '.$incident.' class='.get_class($ex).' file='.basename($ex->getFile()).':'.$ex->getLine());
            return 'Preflight firewall/IoT non disponibile (rif. '.$incident.'). Nessuna regola applicata. Controlla il log PHP e non usare «Forza» per aggirare un errore interno.';
        }
        if ($pf['block'] !== '' && (!empty(S_get()['continuity_priority']) || str_starts_with($pf['block'], 'LAN→WAN:') || !$force || str_contains($txt,'--mac-source') || str_contains($txt,'iptm_mac_v1_') || iptm_wg_profiles4_enabled($candidateSettings??S_get())))
            return $pf['block'] . ((str_contains($txt,'--mac-source')||str_contains($txt,'iptm_mac_v1_'))
                ? ' Per le policy MAC non è consentito aggirare il controllo amministrativo con «Forza».'
                : ' (Con «forza» procedi comunque.)');
        foreach ($pf['warn'] as $w) $GLOBALS['apply_notes'][] = ['err', '⚠ ' . $w];
        // Opzione: conserva catene/regole runtime (Docker, CrowdSec) nel restore
        if (!empty($_POST['preserve_runtime']) && function_exists('rules_inject_runtime')) {
            [$txt2, $added, $err] = rules_inject_runtime($txt);
            if ($err === '' && $added) {
                $txt = $txt2;
                $GLOBALS['apply_notes'][] = ['ok', 'Runtime conservato nel restore: ' . count($added) . ' elementi (Docker/CrowdSec…).'];
            } elseif ($err !== '') {
                $GLOBALS['apply_notes'][] = ['err', 'Preserve runtime: ' . $err];
            }
        }
        if (($bad=iptm_managed_policy_integrity($txt,$candidateSettings??$cfgAtStart,'4'))!=='') return $bad;
        if (($setError=ipsets_prepare())!=='') return $setError.' Nessuna prova firewall avviata.';
    }
    $GLOBALS['_iptm_post_stage']='firewall:syntax_test';
    [$c, $o, $e] = priv('test' . $sx, $txt); if ($c) return (($fam === '4' && str_contains($txt, '--mac-source')) ? 'Test iptables-restore della bozza IoT fallito: ' : 'Test fallito: ') . herr(trim($o . $e)) . ' Nessuna regola applicata. Verifica moduli xt_mac, catene e backend iptables.';
    // Never apply an IPv6 draft with OUTPUT DROP and no outbound exceptions.
    if ($fam === '6' && preg_match('/^:OUTPUT\s+DROP\b/m', $txt) &&
        !preg_match('/^-A OUTPUT\s/m', $txt))
        return 'Bozza IPv6 non sicura: OUTPUT DROP senza eccezioni di uscita. Completa la policy prima di applicarla.';
    // Fail closed: an IPv6-disabled kernel cannot furnish a valid rollback snapshot.
    if ($fam === '6' && trim((string)@file_get_contents('/proc/sys/net/ipv6/conf/all/disable_ipv6')) === '1')
        return 'IPv6 risulta disabilitato nel kernel: nessuna regola applicata. Non forzare il rollback senza uno stato IPv6 salvabile.';
    // Preserve the last reachable live IPv4 rules before replacing a policy.
    // Rescue only covers IPTM firewall access; it never toggles NetworkManager.
    if ($fam === '4') {
        [$rescueRc, $rescueOut, $rescueErr] = priv('rescue', null, ['save']);
        if ($rescueRc !== 0)
            return 'Backup di recupero non disponibile: regole non applicate. ' . herr($rescueOut . $rescueErr);
    }
    $GLOBALS['_iptm_post_stage']='firewall:rollback_snapshot';
    [$c, $live, $e] = priv('save' . $sx);
    $snapshotInvalid = $c !== 0 || trim($live) === '' ||
        !preg_match('/^\*filter\s*$/m', $live) || !preg_match('/^COMMIT\s*$/m', $live) ||
        !preg_match('/(?ms)^\*filter\s*\n(.*?)^COMMIT\s*$/', $live, $snapshotFilter);
    if (!$snapshotInvalid) foreach (['INPUT','FORWARD','OUTPUT'] as $builtin) if (!preg_match('/^:'.$builtin.'\s+(?:ACCEPT|DROP)\s+\[[0-9]+:[0-9]+\]$/m',$snapshotFilter[1])) {$snapshotInvalid=true;break;}
    if ($snapshotInvalid)
        return 'Impossibile salvare uno snapshot IPv' . $fam . ' valido per il rollback (exit ' . $c .
            ', dati ' . (trim($live) === '' ? 'vuoti' : 'presenti') . '). Regole NON applicate. '
            . herr(trim($e . "\n" . ($c !== 0 ? $live : ''))) .
            ' Controlla da SSH: ip6tables-save, ip6tables -t filter -S, ip6tables -V e /proc/sys/net/ipv6/conf/all/disable_ipv6.';
    // A backup that cannot pass iptables-restore --test is NOT a safety net.
    // Refuse the new policy BEFORE arm/start, preserving connectivity.
    if (($csWait=iptm_wait_crowdsec_rules($live,$fam))!=='') return $csWait.' Nessuna prova avviata.';
    [$safeRc,$safePrevious,$safeError]=iptm_recovery_prepare($live,$fam);
    if($safeRc!==0)return 'Preflight rollback non superato; nessuna regola applicata. '.$safeError;
    if(!hash_equals(hash('sha256',$live),hash('sha256',$safePrevious)))
        return 'Snapshot precedente non integralmente ripristinabile: nessuna prova avviata.';
    // New dynamic feeds must not be used before their first successful load.
    // Keep existing empty sets compatible; they may be intentionally empty.
    $newDynamicSets = array_values(array_filter(array_diff(draft_sets($txt),draft_sets($live)),
        fn($n)=>preg_match('/^(?:bl_[a-z0-9]{1,16}|bl_spamhaus_edrop|geo_block|fq_[a-z0-9]{1,12})$/D',$n)));
    if ($newDynamicSets) {
        $setInv=ipset_inventory_raw();
        if (!$setInv['ok']) return 'Stato delle nuove liste IPSet non verificabile: riprova dopo il caricamento. Nessuna prova avviata.';
        $unready=array_values(array_filter($newDynamicSets,fn($n)=>empty($setInv['sets'][$n]['n'])));
        if ($unready) return 'Liste IPSet nuove non ancora popolate: '.implode(', ',$unready).'. Attendi il caricamento o verifica le sorgenti in Liste; nessuna prova avviata.';
    }
    // Before arming the trial, persist verified sets used by both the old
    // boot policy and the candidate. A failed write must not become a boot
    // policy referencing sets that cannot be reconstructed after power loss.
    if (array_filter(draft_sets($txt),fn($n)=>preg_match('/^(?:bl_|fq_|al_|geo_block$|iptm_manual$|iptm_allow$|iptm_mac_|iptm_bl_)/D',$n))) {
        [$bootRc,$bootOut,$bootErr]=priv('ipset-persist-candidate',$txt,[$fam]);
        if ($bootRc!==0) return 'Cache IPSet per riavvio non verificata: nessuna prova avviata. '.herr($bootErr.$bootOut);
    }
    $rb = DATA_DIR . "/rollback$sx.rules"; $pf = DATA_DIR . '/pending.json'; $ap = DATA_DIR . "/applied$sx.rules";
    $secs = max(30, min(600, $secs));
    $csch = ($fam === '4' && !empty(S_get()['crowdsec'])) ? cs_chains_for(S_get(), $txt) : [];
    // Save complete recovery state and start an independent watchdog BEFORE
    // touching the live kernel rules; otherwise a network disconnect before
    // systemd-run leaves the administrator locked out without a rollback.
    if (!atomic_data_write($rb, $live, 0600) || !atomic_data_write($ap, $txt, 0600))
        return 'Impossibile salvare il rollback: nessuna regola caricata.';
    if(!hash_equals($trialSettingsHash,iptm_firewall_settings_hash()))return 'Impostazioni cambiate durante il preflight: nessuna prova avviata.';
    $txid = $healthToken??bin2hex(random_bytes(16)); // identificativo condiviso con il marker guidato
    [$setSnapshotRc,$setSnapshotOut,$setSnapshotErr] = priv('rollback-sets',$live,[$fam,$txid]);
    if ($setSnapshotRc !== 0) return 'Backup IPSet per rollback non verificato: nessuna prova avviata. '.herr($setSnapshotErr.$setSnapshotOut);
    $postConfig=post_conf();
    $slowTrial=iptm_slow_crowdsec_trial($txt,$live,$csch,svc_state('crowdsec-firewall-bouncer'),$postConfig['services'])
        || trim($postConfig['services'])!=='' || trim($postConfig['script'])!==''
        || in_array(svc_state('fail2ban')['active']??'',['active','activating','reloading'],true);
    // Initial independent watchdog remains armed as a fallback. Only after
    // health checks do we arm a shorter confirmation timer for the same txid.
    $initialSecs=$slowTrial ? $secs+600 : $secs;
    $pendingData = json_encode(['until' => time() + $initialSecs, 'secs' => $secs, 'fam' => $fam,
                                'preparing' => $slowTrial,
                                'txid' => $txid, 'status' => 'pending', 'health_ok' => false, 'settings_hash' => $trialSettingsHash, 'rules_hash' => hash('sha256',$txt), 'rollback_hash' => hash('sha256',$live)]);
    if (!is_string($pendingData) || !atomic_data_write($pf, $pendingData, 0600))
        return 'Impossibile registrare il rollback automatico: nessuna regola caricata.';
    $GLOBALS['_iptm_post_stage']='firewall:watchdog';
    [$watchCode, $watchOut, $watchErr] = priv('rollback-arm', null, [(string)$initialSecs, $fam, $txid]);
    if ($watchCode !== 0) {
        // systemd-run may have started a timer even when its client exits with
        // an error. Keep the txid journal so an uncertain timer is harmless
        // and cannot roll back a later transaction. Operator recovery required.
        return 'Avvio watchdog NON verificato: regole non applicate. Stato pending conservato per sicurezza; verificare e riconciliare da console prima di riprovare. ' . herr($watchOut . $watchErr);
    }
    $abortSlowTrial=$slowTrial;
    if (time() >= (int)(json_decode($pendingData, true)['until'] ?? 0))
        return 'Finestra di sicurezza scaduta durante il preflight: nessuna regola caricata; watchdog mantenuto per riconciliazione.';
    $GLOBALS['_iptm_post_stage']='firewall:restore_live';
    [$c, $o, $e] = priv('restore' . $sx, $txt, [$txid]);
    if ($c) {
        [$safeRc,$restorable]=iptm_recovery_prepare($live,$fam);
        $backCode=1; if($safeRc===0)[$backCode]=priv('restore' . $sx,$restorable,[$txid]);
        $cancelled = false;
        if ($backCode === 0) {
            [$cancelCode] = priv('rollback-cancel', null, [$txid]);
            if ($cancelCode === 0) { @unlink($pf); $cancelled = true; $abortSlowTrial=false; }
        }
        // If restore or timer cancellation failed, retain the independent watchdog.
        $recovery = $backCode !== 0 ? 'ripristino immediato non riuscito; watchdog mantenuto' :
            ($cancelled ? 'stato precedente ripristinato' : 'regole precedenti ripristinate, watchdog non verificabile');
        return 'Applicazione fallita: ' . $recovery . '. ' . herr($o . $e);
    }
    if ($csch) priv('cs-chains', null, $csch);   // dice al bouncer dove agganciarsi; lo riavvia subito dopo 'post'
    [$postCode, $po, $postErr] = priv('post');
    if ($postCode !== 0 || str_contains($po, 'FAIL'))
        $GLOBALS['apply_notes'][] = ['err', 'POST-APPLY NON COMPLETATO: servizi e script devono essere verificati. Codice ' . $postCode . '. ' . herr($po . "\n" . $postErr)];
    elseif (trim($po) !== '') $GLOBALS['apply_notes'][] = ['ok', "Servizi post-applicazione:\n" . trim($po)];
    if ($postCode===0 && !str_contains($po,'FAIL') && ($csWait=iptm_wait_crowdsec_rules($txt,$fam))!=='') return $csWait.' Ripristino automatico predisposto.';
    [$testCode, $st, $testErr] = priv('selftest');
    $bad = array_values(array_filter(explode("\n", trim($st)), fn($l) => str_starts_with(trim($l), 'FAIL')));
    if ($testCode !== 0 || $bad)
        $GLOBALS['apply_notes'][] = ['err', "Test GATEWAY incompleto:\n" . implode("\n", $bad) . ' ' . herr($testErr)];
    else
        $GLOBALS['apply_notes'][] = ['ok', 'Test GATEWAY completato.'];
    // A separate browser request must confirm a healthy trial. Never confirm
    // under the apply lock or merely because a gateway probe succeeds.
    if ($postCode !== 0 || str_contains($po, 'FAIL') || $testCode !== 0 || $bad)
        return 'Test post-applicazione fallito: conferma bloccata, rollback automatico attivo.';
    $record = json_decode($pendingData, true);
    if (time() >= (int)$record['until']) return 'Prova scaduta: rollback automatico attivo.';
    if ($slowTrial) {
        // Bouncer readiness precedes the final baseline, not the reverse.
        [$probeRc,$probeText,$probeErr]=priv('save'.$sx);
        if($probeRc!==0) return 'Snapshot runtime post-servizi non disponibile: '.herr($probeErr).' Watchdog attivo.';
        if (($csWait=iptm_wait_crowdsec_rules($probeText,$fam))!=='') return $csWait.' Ripristino automatico predisposto.';
    }
    try { $runtime=iptm_runtime_stable_snapshot($fam,(int)$record['until']); }
    catch (RuntimeException $e) { return $e->getMessage().' Watchdog attivo.'; }
    if ($slowTrial) {
        // Arm the confirmation timer only after the stable baseline exists.
        $now=time();
        if ($now+$secs >= (int)$record['until']) return 'Inizializzazione servizi post-Apply oltre il limite: ripristino automatico predisposto.';
        [$confirmArmRc,,$confirmArmErr]=priv('rollback-arm',null,[(string)$secs,$fam,$txid,'confirm']);
        if ($confirmArmRc!==0) return 'Timer di conferma non verificato: '.herr($confirmArmErr).'. Ripristino automatico predisposto.';
        $record['until']=$now+$secs;
        $record['preparing']=false;
    }
    if (time() >= (int)$record['until']) return 'Prova scaduta durante la verifica: rollback automatico attivo.';
    $record['runtime_schema']=4;
    $record['runtime_cs']=isset($runtime['cs']) && iptm_runtime_cs_active($fam) ? $runtime['cs'] : null;
    $record['runtime_hash']=$runtime['hash'];
    $record['runtime_tables']=$runtime['tables'];
    $record['runtime_chains']=$runtime['chains'];
    $record['health_ok'] = true;
    if (!atomic_data_write($pf, json_encode($record), 0600))
        return 'Impossibile registrare esito dei test: rollback automatico attivo.';
    $abortSlowTrial=false;
    $GLOBALS['apply_notes'][] = ['ok', 'Prova attiva: verifica SSH, DNS e LAN da un altro collegamento, poi conferma.'];
    return '';
    } finally {
        // A failed initialization should not leave the trial waiting for the
        // extended fallback. Never cancel the original watchdog here.
        if ($abortSlowTrial && $txid!=='') {
            try {
                $current=pending();
                if (($current['txid']??null)===$txid && ($current['health_ok']??false)!==true) {
                    priv('rollback-arm',null,['10',$fam,$txid,'abort']);
                }
            } catch (Throwable $ignored) { /* original timer remains armed */ }
        }
        iptm_release_apply_lock($applyLock);
    }
}
/** Canonical kernel snapshot: only independent table/chain enumeration and
 * counters may vary. Every policy and the exact ordered rules of each chain
 * are retained. Missing, truncated or malformed snapshots are never accepted. */
function iptm_runtime_snapshot(string $text,string $fam='4'): array {
    if ($text==='' || strlen($text)>8388608 || preg_match('/[\x00-\x08\x0b\x0c\x0e-\x1f\x7f]/',$text)) throw new RuntimeException('Snapshot runtime vuoto o non valido.');
    $tables=[];$table=null;$started=false;
    foreach(preg_split('/\r?\n/',$text) as $raw) {
        $line=trim($raw); if($line==='' || str_starts_with($line,'#')) continue;
        if (preg_match('/^\*(filter|nat|mangle|raw|security)$/D',$line,$m)) {
            if($table!==null || isset($tables[$m[1]])) throw new RuntimeException('Tabella runtime duplicata o non terminata.');
            $table=$m[1];$tables[$table]=[];$started=false;continue;
        }
        if($table===null) throw new RuntimeException('Direttiva runtime fuori tabella.');
        if($line==='COMMIT') {
            if(!$tables[$table]) throw new RuntimeException('Tabella runtime senza catene.');
            $table=null;continue;
        }
        if(preg_match('/^:([A-Za-z0-9_.:+-]{1,31})[ \t]+(ACCEPT|DROP|-)[ \t]+\[[0-9]+:[0-9]+\]$/D',$line,$m)) {
            if($started || isset($tables[$table][$m[1]])) throw new RuntimeException('Catena runtime duplicata o fuori sequenza.');
            $tables[$table][$m[1]]=['policy'=>$m[2],'rules'=>[]];continue;
        }
        $line=preg_replace('/^\[[0-9]+:[0-9]+\][ \t]+/','',$line);
        if(!preg_match('/^-A[ \t]+([A-Za-z0-9_.:+-]{1,31})(?:[ \t]+\S.*)?$/D',$line,$m) || !isset($tables[$table][$m[1]])) throw new RuntimeException('Regola runtime non interpretabile.');
        $started=true;$tables[$table][$m[1]]['rules'][]=$line;
    }
    if($table!==null || !isset($tables['filter'])) throw new RuntimeException('Snapshot runtime incompleto: manca filter o COMMIT.');
    foreach(['INPUT','FORWARD','OUTPUT'] as $name) if(!in_array($tables['filter'][$name]['policy']??null,['ACCEPT','DROP'],true)) throw new RuntimeException('Snapshot runtime privo delle catene filter obbligatorie.');
    ksort($tables,SORT_STRING);$hashes=[];$details=[];
    foreach($tables as $name=>$chains) {
        ksort($chains,SORT_STRING);$hashes[$name]=hash('sha256',serialize($chains));
        // Bound journal size. The complete table hash always covers every chain.
        if(count($chains)>512) continue;
        $details[$name]=[];
        foreach($chains as $chain=>$body) $details[$name][$chain]=['hash'=>hash('sha256',serialize($body)), 'policy'=>$body['policy'], 'count'=>count($body['rules'])];
    }
    return ['hash'=>hash('sha256',serialize($hashes)),'tables'=>$hashes,'chains'=>$details,
        'cs'=>iptm_runtime_cs_projection($tables,$fam)];
}
/** Only additive, source-IP-set DROP rules in the existing bouncer chain may
 * drift. Hash every other rule, policy, hook and table; never trust a prefix
 * of a chain name or adopt a new baseline. No runtime rule is persisted here. */
function iptm_runtime_cs_projection(array $tables,string $fam): ?array {
    if(!in_array($fam,['4','6'],true)) return null;
    $body=$tables['filter']['CROWDSEC_CHAIN']??null;
    if(!is_array($body)||$body['policy']!=='-'||count($body['rules'])>128) return null;
    $prefix=$fam==='6'?'crowdsec6-blacklists':'crowdsec-blacklists';
    $match='-m set --match-set '.$prefix.'(?:-[0-9]{1,6})? src';
    $comment='-m comment --comment "CrowdSec: [A-Za-z0-9_.:/+ -]{1,180}"';
    $pattern='~^-A CROWDSEC_CHAIN (?:'.$match.'(?: '.$comment.')?|'.$comment.' '.$match.') -j DROP$~D';
    $rules=[];
    foreach($body['rules'] as $line) {
        if(!preg_match($pattern,$line)) return null;
        $rules[]=hash('sha256',$line);
    }
    $tables['filter']['CROWDSEC_CHAIN']['rules']=[];
    ksort($tables,SORT_STRING);
    foreach($tables as &$chains) ksort($chains,SORT_STRING);
    unset($chains);
    return ['fam'=>$fam,'fixed'=>hash('sha256',serialize($tables)),'rules'=>$rules];
}
function iptm_runtime_cs_active(string $fam): bool {
    if(!in_array($fam,['4','6'],true)) return false;
    [$rc,$out]=priv('cs-status');
    if($rc!==0) return false;
    $lines=explode("\n",str_replace("\r\n","\n",trim($out)));
    return in_array('service active',$lines,true)&&in_array('mode iptables',$lines,true)
        &&in_array('chain_v'.$fam.' yes',$lines,true);
}
function iptm_runtime_cs_additive(array $pending,array $current,?callable $active=null): bool {
    if(($pending['runtime_schema']??null)!==4) return false;
    $a=$pending['runtime_cs']??null;$b=$current['cs']??null;
    if(!is_array($a)||!is_array($b)||!in_array($pending['fam']??null,['4','6'],true)
        ||($a['fam']??null)!==$pending['fam']||($b['fam']??null)!==$pending['fam']) return false;
    if(!is_string($a['fixed']??null)||!preg_match('/^[a-f0-9]{64}$/D',$a['fixed'])
        ||!is_string($b['fixed']??null)||!hash_equals($a['fixed'],$b['fixed'])) return false;
    $old=$a['rules']??null;$new=$b['rules']??null;
    if(!is_array($old)||!is_array($new)||!array_is_list($old)||!array_is_list($new)
        ||count($new)>128||count($old)>=count($new)) return false;
    foreach(array_merge($old,$new) as $h) if(!is_string($h)||!preg_match('/^[a-f0-9]{64}$/D',$h)) return false;
    // Ordered subsequence: no original deny rule may disappear or change.
    $i=0;foreach($new as $h) if(isset($old[$i])&&hash_equals($old[$i],$h)) $i++;
    if($i!==count($old)) return false;
    return ($active??'iptm_runtime_cs_active')($pending['fam'])===true;

}
function iptm_runtime_fingerprint(string $text): string {return iptm_runtime_snapshot($text)['hash'];}
function iptm_runtime_read(string $fam,int $until): array {
    if(time()>=$until) throw new RuntimeException('Prova scaduta durante la lettura runtime.');
    [$rc,$text,$err]=priv($fam==='6'?'save6':'save');
    if($rc!==0) throw new RuntimeException('Lettura runtime non riuscita: '.herr($err));
    if(time()>=$until) throw new RuntimeException('Prova scaduta durante la lettura runtime.');
    return iptm_runtime_snapshot($text,$fam);
}
function iptm_runtime_stable_snapshot(string $fam,int $until): array {
    $previous=null;
    for($i=0;$i<4;$i++) {
        $current=iptm_runtime_read($fam,$until);
        if($previous!==null && hash_equals($previous['hash'],$current['hash'])) return $current;
        $previous=$current;
        if($i<3) usleep(300000);
    }
    throw new RuntimeException('Regole runtime ancora in evoluzione dopo i servizi post-Apply. Ripristinare e verificare i gestori firewall esterni.');
}
function iptm_runtime_matches_trial(array $pending,array $current): string {
    $expected=$pending['runtime_hash']??null;
    if(!in_array($pending['runtime_schema']??null,[2,3,4],true) || !is_string($expected) || !preg_match('/^[a-f0-9]{64}$/D',$expected)) return 'Snapshot della prova assente o di versione precedente: ripristinare e avviare una nuova prova.';
    if(hash_equals($expected,$current['hash'])) return '';
    if(iptm_runtime_cs_additive($pending,$current)) return '';
    $old=is_array($pending['runtime_tables']??null)?$pending['runtime_tables']:[];$changed=[];$details=[];$more=0;
    $oldChains=is_array($pending['runtime_chains']??null)?$pending['runtime_chains']:[];
    foreach(['filter','nat','mangle','raw','security'] as $name) {
        if(($old[$name]??null)===($current['tables'][$name]??null)) continue;
        $changed[]=$name;
        $before=$oldChains[$name]??null;$after=$current['chains'][$name]??null;
        if(!is_array($before)||!is_array($after)||count($before)>512||count($after)>512) continue;
        foreach(array_unique(array_merge(array_keys($before),array_keys($after))) as $chain) {
            if(!preg_match('/^[A-Za-z0-9_.:+-]{1,31}$/D',(string)$chain)) continue;
            $a=$before[$chain]??null;$b=$after[$chain]??null;
            if($a===$b) continue;
            if(count($details)>=8){$more++;continue;}
            $reason=$a===null?'aggiunta':($b===null?'rimossa':'regole/ordine modificati');
            if(is_array($a)&&is_array($b)) {
                if(($a['policy']??null)!==($b['policy']??null)) $reason='policy modificata';
                elseif(is_int($a['count']??null)&&is_int($b['count']??null)&&$a['count']!==$b['count']) $reason='numero regole '.$a['count'].' → '.$b['count'];
            }
            $details[]=$name.'/'.$chain.' ('.$reason.')';
        }
    }
    return 'Regole runtime effettivamente cambiate durante la prova'.($changed?' (tabelle: '.implode(', ',$changed).')':'').($details?' — catene: '.implode('; ',$details).($more?' (altre '.$more.')':''):'').'. Conferma negata. Verificare CrowdSec, Docker, Fail2ban, VPN o altri gestori; ripristinare e ripetere la prova.';
}
/** Tolerate only transient drift which disappears: never adopt another baseline.
 * Following a mismatch, require two consecutive reads matching the original.
 * The caller still repeats the check immediately before writing boot rules. */
function iptm_runtime_confirm_snapshot(array $pending,string $fam,?callable $read=null,?callable $delay=null): string {
    $until=(int)($pending['until']??0);
    $read=$read??static fn()=>iptm_runtime_read($fam,$until);
    $delay=$delay??static fn()=>usleep(300000);
    $first=$read();$error=iptm_runtime_matches_trial($pending,$first);
    if($error==='') return '';
    if(!in_array($pending['runtime_schema']??null,[2,3,4],true)||!is_string($pending['runtime_hash']??null)||!preg_match('/^[a-f0-9]{64}$/D',$pending['runtime_hash'])) return $error;
    $consecutive=0;
    for($i=0;$i<4;$i++) {
        if(time()>=$until-1) return $error;
        $delay();
        $drift=iptm_runtime_matches_trial($pending,$read());
        if($drift==='') { if(++$consecutive===2) return ''; }
        else {$consecutive=0;$error=$drift;}
    }
    return $error;
}
/** Persistent configuration transaction. Never changes the running firewall. */
function iptm_stage_journal_path(): string {return DATA_DIR.'/configuration-stage.journal';}
function iptm_stage_journal_pending(): bool {
    $path=iptm_stage_journal_path();clearstatcache(true,$path);return file_exists($path)||is_link($path);
}
function iptm_stage_sync_dir(string $directory=DATA_DIR): void {
    $fp=@fopen($directory,'r');if(!$fp)throw new RuntimeException('Directory transazione non sincronizzabile.');
    try {if(!function_exists('fsync')||!@fsync($fp))throw new RuntimeException('Sincronizzazione directory fallita.');}finally{fclose($fp);}
}
function iptm_stage_limits(): array {
    return ['settings.json'=>2097152,'draft.rules'=>4194304,'draft6.rules'=>4194304,
        'settings-v6.json'=>2097152,'settings.state'=>64,'post-update-reset.flag'=>1024];
}
function iptm_stage_read(string $name): ?string {return iptm_read_local_state(DATA_DIR.'/'.$name,iptm_stage_limits()[$name],$name!=='settings.json');}
function iptm_stage_hash(?string $value): ?string {return $value===null?null:hash('sha256',$value);}
function iptm_stage_write(string $name,?string $value): void {
    $file=DATA_DIR.'/'.$name;
    if($value===null){if(iptm_stage_read($name)!==null&&!@unlink($file))throw new RuntimeException('Rimozione stato fallita: '.$name);}
    elseif(!atomic_data_write($file,$value,0600))throw new RuntimeException('Scrittura stato fallita: '.$name);
    iptm_stage_sync_dir();
    if(iptm_stage_read($name)!==$value)throw new RuntimeException('Verifica stato fallita: '.$name);
}
function iptm_stage_lock_all(): array {
    $locks=[];try{foreach(['settings.lock','draft.lock','draft6.lock'] as $name)$locks[]=iptm_identity_lock(DATA_DIR.'/'.$name);return $locks;}
    catch(Throwable $e){foreach(array_reverse($locks) as $fp)fclose($fp);throw $e;}
}
function iptm_stage_clear_journal(): void {
    if(!@unlink(iptm_stage_journal_path()))throw new RuntimeException('Journal non rimosso; recupero necessario.');
    iptm_stage_sync_dir();
}
/** Four bounded payloads (12 MiB) plus base64 and journal metadata. */
function iptm_stage_journal(): ?array {
    $raw=iptm_read_local_state(iptm_stage_journal_path(),18*1048576);
    if($raw===null)return null;
    $j=json_decode($raw,true,32,JSON_THROW_ON_ERROR);
    if(!is_array($j)||($j['schema']??null)!==1||!in_array($j['state']??null,['prepared','committed'],true)||!is_array($j['files']??null)||!isset($j['files']['settings.json'])||
        (!isset($j['files']['draft.rules']) && array_keys($j['files'])!==['settings.json','settings.state']))throw new RuntimeException('Journal non valido.');
    return $j;
}
function iptm_stage_previous_settings(): ?string {
    $journal=iptm_stage_journal();
    if ($journal===null || $journal['state']==='committed') return null;
    $record=$journal['files']['settings.json'];
    if (!is_array($record) || !array_key_exists('old',$record) || !array_key_exists('before',$record)) throw new RuntimeException('Journal non valido.');
    $old=$record['old']===null ? null : (is_string($record['old']) ? base64_decode($record['old'],true) : false);
    if ($old===false || strlen($old??'')>2097152 || iptm_stage_hash($old)!==$record['before'])
        throw new RuntimeException('Snapshot di recupero non valido.');
    return $old;
}
/** Caller holds all affected locks. Validate ALL records before rollback. */
function iptm_stage_recover_locked(): void {
    $j=iptm_stage_journal();
    if($j===null)return;
    $old=[];
    foreach($j['files'] as $name=>$r){
        if(!isset(iptm_stage_limits()[$name])||!is_array($r)||!array_key_exists('old',$r)||!array_key_exists('before',$r)||!array_key_exists('after',$r))throw new RuntimeException('Record journal non valido.');
        $v=$r['old']===null?null:(is_string($r['old'])?base64_decode($r['old'],true):false);
        if($v===false||($v!==null&&strlen($v)>iptm_stage_limits()[$name])||iptm_stage_hash($v)!==$r['before']||($r['after']!==null&&(!is_string($r['after'])||!preg_match('/^[a-f0-9]{64}$/D',$r['after']))))throw new RuntimeException('Integrità journal non valida.');
        $cur=iptm_stage_hash(iptm_stage_read($name));
        if($j['state']==='committed'?$cur!==$r['after']:($cur!==$r['before']&&$cur!==$r['after']))throw new RuntimeException('Stato concorrente inatteso: '.$name.'. Nessuna sovrascrittura.');
        $old[$name]=$v;
    }
    if($j['state']==='prepared')foreach(array_reverse($old,true) as $name=>$v){if(iptm_stage_read($name)!==$v)iptm_stage_write($name,$v);}
    iptm_stage_clear_journal();
    unset($GLOBALS['_Sc'],$GLOBALS['_settings_read_sha'],$GLOBALS['_draft_read_sha'],$GLOBALS['_v6_read_sha']);
}
function iptm_stage_recover(): void {
    $apply=iptm_acquire_apply_lock();
    try{if(pending()!==null)throw new RuntimeException('Risolvere prima la prova firewall pendente.');$locks=iptm_stage_lock_all();try{iptm_stage_recover_locked();}finally{foreach(array_reverse($locks) as $fp)fclose($fp);}}finally{iptm_release_apply_lock($apply);}
}
/** Caller holds the locks covering every affected file, including settings.lock. */
function iptm_stage_commit_locked(array $before,array $after): void {
    if (iptm_stage_journal_pending() || array_keys($before)!==array_keys($after))
        throw new RuntimeException('Transazione non disponibile.');
    $j=['schema'=>1,'state'=>'prepared','files'=>[]];
    foreach ($before as $name=>$v) {
        if (!isset(iptm_stage_limits()[$name]) || strlen($after[$name]??'')>iptm_stage_limits()[$name] ||
            iptm_stage_read($name)!==$v) throw new RuntimeException('Stato non valido o modificato: '.$name);
        $j['files'][$name]=['old'=>$v===null?null:base64_encode($v),'before'=>iptm_stage_hash($v),'after'=>iptm_stage_hash($after[$name])];
    }
    $flags=JSON_THROW_ON_ERROR|JSON_UNESCAPED_SLASHES;
    if(!atomic_data_write(iptm_stage_journal_path(),json_encode($j,$flags),0600))throw new RuntimeException('Preparazione journal fallita.');
    iptm_stage_sync_dir();
    try {
        foreach($after as $name=>$v) if ($before[$name]!==$v) iptm_stage_write($name,$v);
        $j['state']='committed';
        if(!atomic_data_write(iptm_stage_journal_path(),json_encode($j,$flags),0600))throw new RuntimeException('Commit journal fallito.');
    } catch(Throwable $e) {
        try { iptm_stage_recover_locked(); }
        catch(Throwable $recovery) { throw new RuntimeException('Transazione interrotta; recupero richiesto: '.$recovery->getMessage(),0,$e); }
        throw new RuntimeException('Transazione interrotta: '.$e->getMessage(),0,$e);
    }
    iptm_stage_sync_dir();
    iptm_stage_clear_journal();
}

function iptm_factory_reset(): void {
    $apply=iptm_acquire_apply_lock();
    $locks=[];
    try {
        $locks=iptm_stage_lock_all();
        if (pending()!==null || iptm_stage_journal_pending())
            throw new RuntimeException('Prova o transazione pendente: reset bloccato.');
        $before=[];
        foreach (array_keys(iptm_stage_limits()) as $name) $before[$name]=iptm_stage_read($name);
        if ($before['settings.json']===null) iptm_check_missing_settings();
        if (isset($GLOBALS['_settings_read_sha']) && !hash_equals($GLOBALS['_settings_read_sha'],hash('sha256',$before['settings.json']??'')))
            throw new RuntimeException('Impostazioni cambiate: ricaricare.');
        $ts=date('Ymd-His');
        $suffix=$ts.'-'.bin2hex(random_bytes(4));
        $mapping=[];
        foreach (['settings.json','draft.rules','settings-v6.json','draft6.rules'] as $name) {
            [$base,$ext]=explode('.',$name);
            $mapping[$name]="$base.reset-$suffix.$ext";
        }
        iptm_backup_reset_files($mapping);
        foreach ($mapping as $name=>$copy) {
            if ($before[$name]!==null && iptm_read_local_state(DATA_DIR.'/backups/'.$copy,iptm_stage_limits()[$name],true)!==$before[$name])
                throw new RuntimeException('Backup reset non verificato: '.$name);
        }
        iptm_stage_sync_dir(DATA_DIR.'/backups');
        $after=array_fill_keys(array_keys($before),null);
        $after['settings.state']="factory_reset\n";
        $after['post-update-reset.flag']="reason=factory_reset reset=$ts version=".APP_VERSION." id=$suffix\n";
        iptm_stage_commit_locked($before,$after);
        unset($GLOBALS['_Sc'],$GLOBALS['_settings_read_sha'],$GLOBALS['_draft_read_sha'],$GLOBALS['_v6_read_sha']);
        foreach ($mapping as $name=>$copy)
            iptm_rotate_backups(explode('.',$name)[0],10,DATA_DIR.'/backups/'.$copy);
    } finally {
        foreach(array_reverse($locks) as $fp) fclose($fp);
        iptm_release_apply_lock($apply);
    }
}
/** Called with apply.lock held. All old bytes are preserved, including absence. */
function iptm_stage_transaction(?array $settings,string $draft4,?string $draft6=null): void {
    if(iptm_stage_journal_pending())throw new RuntimeException('Recuperare prima la transazione di configurazione.');
    if(pending()!==null||trim($draft4)==='')throw new RuntimeException('Prova pendente o bozza vuota.');
    $has6=$draft6!==null&&trim($draft6)!=='';
    if($has6&&($bad=iptm_wg6_integrity($draft6,$settings??S_get()))!=='')throw new RuntimeException($bad);
    foreach(['4'=>$draft4,'6'=>$has6?$draft6:null] as $family=>$draft){if($draft===null)continue;if(strlen($draft)>4194304)throw new RuntimeException('Bozza oltre 4 MiB.');$syntaxDraft=$draft;if($family===4&&str_contains($draft,'iptm_mac_v1_')){if(($bad=iptm_mac_opt_integrity($draft,$settings??S_get()))!=='')throw new RuntimeException($bad);$syntaxDraft=iptm_mac_opt_expand($draft,$settings??S_get());}[$rc,$out,$err]=priv($family===6?'test6':'test',$syntaxDraft);if($rc!==0)throw new RuntimeException('Test bozza fallito: '.herr($out.$err));}
    $expected4=$GLOBALS['_draft_read_sha']??null;$expected6=$has6?v6_expected():null;$expectedS=$GLOBALS['_settings_read_sha']??null;
    $locks=iptm_stage_lock_all();
    try{
        if(iptm_stage_journal_pending())throw new RuntimeException('Recuperare prima la transazione di configurazione.');
        $oldS=iptm_stage_read('settings.json');$old4=iptm_stage_read('draft.rules');$live4=$old4??rules_live();
        if ($oldS===null) iptm_check_missing_settings();
        if($settings===null&&$oldS===null)throw new RuntimeException('Impostazioni già assenti.');
        if(is_string($expectedS)&&!hash_equals($expectedS,hash('sha256',$oldS??'')))throw new RuntimeException('Impostazioni modificate: ricaricare.');
        if(is_string($expected4)&&!hash_equals($expected4,hash('sha256',$live4)))throw new RuntimeException('Bozza IPv4 modificata: ricaricare.');
        $before=['settings.json'=>$oldS,'draft.rules'=>$old4];
        $json=null;
        if($settings!==null){$settings['lan_tcp_accept']=0;$settings['docker_accept']=0;$settings['apps']=array_values(array_diff((array)($settings['apps']??[]),['docker']));$settings['settings_schema']=SETTINGS_SCHEMA;$json=json_encode($settings,JSON_PRETTY_PRINT|JSON_UNESCAPED_UNICODE|JSON_THROW_ON_ERROR);}
        $after=['settings.json'=>$json,'draft.rules'=>$draft4];
        if($has6){$old6=iptm_stage_read('draft6.rules');$effective6=$old6;if($effective6===null){[$rc,$out]=priv('cat6');$effective6=$rc===0?$out:'';}if(is_string($expected6)&&!hash_equals($expected6,hash('sha256',$effective6)))throw new RuntimeException('Bozza IPv6 modificata: ricaricare.');$before['draft6.rules']=$old6;$after['draft6.rules']=$draft6;}
        foreach($after as $name=>$value)if($value!==null&&strlen($value)>iptm_stage_limits()[$name])throw new RuntimeException('Stato troppo grande: '.$name);
        if($oldS!==null&&settings_snapshot($settings===null?'reset':'stage-profile')===null)throw new RuntimeException('Backup impostazioni non riuscito.');
        if(!atomic_data_write(DATA_DIR.'/backups/rules.v4.'.gmdate('Ymd-His').'.'.bin2hex(random_bytes(4)),$live4,0600))throw new RuntimeException('Backup bozza non riuscito.');
        if($has6&&!atomic_data_write(DATA_DIR.'/backups/rules.v6.'.gmdate('Ymd-His').'.'.bin2hex(random_bytes(4)),$effective6,0600))throw new RuntimeException('Backup bozza IPv6 non riuscito.');
        $before['settings.state']=iptm_stage_read('settings.state');
        $after['settings.state']=$settings===null?"settings_reset\n":"configured\n";
        iptm_stage_commit_locked($before,$after);
        $GLOBALS['_settings_read_sha']=hash('sha256',$json??'');$GLOBALS['_draft_read_sha']=hash('sha256',$draft4);
        if($settings===null)unset($GLOBALS['_Sc']);else $GLOBALS['_Sc']=$settings;
        if($has6)$GLOBALS['_v6_read_sha']=hash('sha256',$draft6);
        iptm_rotate_backups('settings',10);
    }finally{foreach(array_reverse($locks) as $fp)fclose($fp);}
}
function iptm_reset_settings_transaction(string $draft): void {
    $lock=iptm_acquire_apply_lock();
    try{iptm_stage_transaction(null,$draft);}finally{iptm_release_apply_lock($lock);}
}
function iptm_stage_settings(array $settings,string $draft4,?string $draft6=null): void {
    $lock=iptm_acquire_apply_lock();
    try{iptm_stage_configuration($settings,$draft4,$draft6);}finally{iptm_release_apply_lock($lock);}
}
function iptm_stage_configuration(array $settings,string $draft4,?string $draft6=null): void {iptm_stage_transaction($settings,$draft4,$draft6);}
/** Revoke only confirmed, now-disallowed IPv4 TCP/UDP tuples. No flush, no
 * changes during trial, no inference from a NAT destination alone. */
function iptm705_conntrack_tuples(string $raw): array {
    $out=[];
    foreach(explode("\n",$raw) as $line){
        if(!preg_match('/^(?:ipv4\s+2\s+)?(tcp|udp)\s+\d+\s+\d+\s+/D',trim($line),$head))continue;
        if(preg_match('/\bzone(?:-orig|-reply)?=(?!0(?:\s|$))\d+/',$line))continue; // a zone-qualified tuple cannot be deleted safely by an unqualified command
        preg_match_all('/\b(src|dst|sport|dport)=([^\s]+)/',$line,$matches,PREG_SET_ORDER);
        if(count($matches)!==8)continue;
        $tuples=[];foreach($matches as $i=>$m){if($m[1]!==['src','dst','sport','dport'][$i%4])continue 2;$tuples[]=$m[2];}
        foreach([0,1,4,5] as $i)if(!filter_var($tuples[$i],FILTER_VALIDATE_IP,FILTER_FLAG_IPV4))continue 2;
        foreach([2,3,6,7] as $i)if(!ctype_digit($tuples[$i])||(int)$tuples[$i]<1||(int)$tuples[$i]>65535)continue 2;
        [$src,$dst,$sp,$dp,$rs,$rd,$rsp,$rdp]=$tuples;
        $key=implode('|',[$head[1],$src,$dst,$sp,$dp]);
        $out[$key]=['proto'=>$head[1],'src'=>$src,'dst'=>$dst,'sp'=>$sp,'dp'=>$dp,'reply_src'=>$rs,'reply_sp'=>$rsp];
    }
    return array_values($out);
}
function iptm705_host_in(string $ip,array $nets): bool {
    foreach($nets as $net)if(iptm_prefix_contains_host($net,$ip))return true;
    return false;
}
/** Compute permission from a selected peer profile, not from a generic grant.
 * null means not safely classified; those tuples are never deleted. */
function iptm705_peer_permission(array $S,array $profiles,array $docker,array $tuple,array $context): ?bool {
    $src=$tuple['src'];$dst=$tuple['dst'];$proto=$tuple['proto'];$port=(int)$tuple['dp'];
    $p=$profiles[$src]??null;$vpn=iptm705_host_in($src,$context['peers']);
    $reverse=iptm705_host_in($dst,$context['peers']);
    $dnat=$tuple['reply_src']!==$dst||(int)$tuple['reply_sp']!==$port;
    if($vpn){
        if($dnat){
            // Recognize a host-published bridge tuple only: original local IP
            // and translated reply source in an observed Docker bridge subnet.
            if(!in_array($dst,$context['trustedLocal'],true)||!iptm705_host_in($tuple['reply_src'],$context['bridges']))return null;
            if($proto==='tcp'&&in_array($port,[2375,2376],true))return false;
            if($p===null)return false;
            if(($S['docker_published4']??'inherit')==='inherit')return iptm_port_list_contains($p[$proto==='tcp'?'lt':'lu'],$port);
            return iptm_port_list_contains($docker[$src][$proto]??'',$port);
        }
        if(in_array($dst,$context['trustedLocal'],true))return $p!==null&&iptm_port_list_contains($p[$proto==='tcp'?'lt':'lu'],$port);
        if(in_array($dst,$context['allLocal'],true))return null;
        if(iptm705_host_in($dst,$context['lan']))return $p!==null&&iptm705_host_in($dst,$p['nets'])&&iptm_port_list_contains($p[$proto==='tcp'?'ft':'fu'],$port);
        if(iptm705_host_in($dst,$context['private']))return null;
        if($p===null||$p['internet']!=='1')return false;
        $ports=$p[$proto==='tcp'?'it':'iu'];if($ports===null||iptm_port_list_contains($ports,$port))return true;
        foreach(iptm707_cloud_parse((string)($S['wg_cloud4']??'')) as $row)if($row===[$src,$dst,$proto,$port])return true;
        return false;
    }
    if($reverse&&!$dnat&&!in_array($src,$context['allLocal'],true)&&iptm705_host_in($src,$context['lan']))return isset($profiles[$dst])&&$profiles[$dst]['reverse']==='1';
    return null;
}
function iptm705_revocation_topology_same(array $old,array $new): bool {
    foreach(['wg_if','wan_if','lan_if','lan_nets','wg_net','lan_ingress_map','single_nic','dns_ip','dns_redirect','wg_dns','wg_dns_ip','docker_extra_bridges4','inactive_nets','inactive_ifs','fwd','nat11','guest_nets','iso_nets','internet_ifs','masq_ifs'] as $k)
        if(($old[$k]??null)!==($new[$k]??null))return false;
    return true;
}
function iptm705_revocation_plan(array $old,array $new,string $raw,array $known): array {
    if(!iptm_wg_direct($old)||!iptm_wg_direct($new))return [];
    // Never infer a tuple across topology/route/NAT changes.
    if(!iptm705_revocation_topology_same($old,$new))return [];
    if(($old['wg_profiles4']??'')===($new['wg_profiles4']??'')&&($old['docker_published4']??'inherit')===($new['docker_published4']??'inherit')&&($old['wg_cloud4']??'')===($new['wg_cloud4']??''))return [];
    $a=iptm_wg_profiles4_parse($old['wg_profiles4']);$b=iptm_wg_profiles4_parse($new['wg_profiles4']);
    $da=iptm_docker_published_parse($old['docker_published4']??'inherit');$db=iptm_docker_published_parse($new['docker_published4']??'inherit');
    $context=['peers'=>iptm_vpn_networks((string)$old['wg_net']),'lan'=>[],'allLocal'=>[],'trustedLocal'=>[],'bridges'=>[],'private'=>['0.0.0.0/8','10.0.0.0/8','100.64.0.0/10','127.0.0.0/8','169.254.0.0/16','172.16.0.0/12','192.168.0.0/16','224.0.0.0/3']];
    foreach(iptm_vpn_networks((string)$new['lan_nets']) as $net){$ingress=iptm_ingress_for_source($net,$new);if($ingress!==''&&$ingress!=='-i '.$new['wg_if'])$context['lan'][]=$net;}
    $context['private']=array_merge($context['private'],$context['lan'],$context['peers'],iptm_vpn_networks((string)($new['guest_nets']??'')),iptm_vpn_networks((string)($new['iso_nets']??'')));
    $extra=explode(',',(string)($new['docker_extra_bridges4']??''));
    foreach($known as $iface=>$addresses)foreach((array)$addresses as $address){
        if(!is_string($address)||!v_ok('nets',$address))continue;
        $ip=explode('/',$address)[0];$context['allLocal'][]=$ip;
        if($iface===$new['wg_if']||iptm705_host_in($ip,$context['lan'])&&iptm_ingress_for_source($ip,$new)==='-i '.$iface)$context['trustedLocal'][]=$ip;
        if(str_starts_with($iface,'docker')||str_starts_with($iface,'br-')||in_array($iface,$extra,true))$context['bridges'][]=net_of($address);
    }
    if(!$context['peers']||!$context['trustedLocal'])return [];
    $result=[];
    foreach(iptm705_conntrack_tuples($raw) as $tuple){
        // Do not tear down the operator's SSH/DNS/control-plane flows; those
        // remain available for explicit termination in the connection UI.
        $port=(int)$tuple['dp'];
        if(in_array($port,[53,67,68],true)||($tuple['proto']==='tcp'&&in_array($port,[22,(int)($old['ssh_acc_port']??22),(int)($new['ssh_acc_port']??22)],true))||($tuple['proto']==='udp'&&in_array($port,[(int)($old['wg_port']??51820),(int)($new['wg_port']??51820)],true)))continue;
        if(iptm705_peer_permission($old,$a,$da,$tuple,$context)===true&&iptm705_peer_permission($new,$b,$db,$tuple,$context)===false)$result[]=[$tuple['proto'],$tuple['src'],$tuple['dst'],$tuple['sp'],$tuple['dp']];
    }
    return $result;
}
function iptm705_revoke_confirmed_peers(array $cfg): void {
    if(!iptm_wg_direct($cfg))return;
    try{
        $raw=iptm_read_local_state(DATA_DIR.'/last-good.json',2097152);
        if($raw===null)return;
        $old=json_decode($raw,true,512,JSON_THROW_ON_ERROR);if(!is_array($old))return;
        $old=settings_with_defaults($old);$new=settings_with_defaults($cfg);
        if(!iptm_wg_direct($old)||(($old['wg_profiles4']??'')===($new['wg_profiles4']??'')&&($old['docker_published4']??'inherit')===($new['docker_published4']??'inherit')&&($old['wg_cloud4']??'')===($new['wg_cloud4']??'')))return;
        if(!iptm705_revocation_topology_same($old,$new)){flash('VPN: topologia o NAT cambiati, revoca automatica delle sessioni non eseguita per sicurezza.','warn');return;}
        [$rc,$data]=priv('conns');if($rc!==0){flash('VPN: revoca selettiva non eseguita, inventario conntrack non disponibile. Le nuove regole sono confermate.','warn');return;}
        $plan=iptm705_revocation_plan($old,$new,$data,sys_ifaces());
        if(!$plan)return;
        $closed=0;$failed=0;$deadline=hrtime(true)+8000000000;
        foreach(array_slice($plan,0,32) as $tuple){if(hrtime(true)>=$deadline)break;[$rc]=priv('conn-kill',null,$tuple);if($rc===0)$closed++;else $failed++;}
        flash('VPN: revoca conntrack mirata dopo conferma: '.$closed.' chiuse, '.$failed.' non confermate, '.(count($plan)-$closed-$failed).' non elaborate. Nessun flush. Le tuple ambigue e i servizi di controllo sono esclusi.',$closed===count($plan)?'ok':'warn');
    }catch(Throwable $e){flash('VPN: revoca conntrack non completata. Regole confermate; verifica le connessioni attive.','warn');}
}

function confirm_pending(?string $healthToken=null,?string $confirmedSettingsHash=null): string {
    $GLOBALS['_iptm_firewall_committed']=false;
    try { $applyLock=iptm_acquire_apply_lock(); } catch (RuntimeException $e) { return $e->getMessage(); }
    $settingsLock=null;
    try {
    if(iptm_stage_journal_pending())return 'Configurazione interrotta: recuperare il journal; watchdog attivo.';
    $p = pending();
    $marker=iptm_health_policy_marker_read();
    if (($marker!==null || $healthToken!==null) && ($healthToken===null || !iptm_health_policy_marker_matches($marker,$healthToken,'pending') || !is_array($p) || !hash_equals($healthToken,(string)($p['txid']??'')))) return 'Conferma guidata non autorizzata; watchdog conservato.';
    if (!$p) return 'Nessuna applicazione in attesa (forse è già scaduta e annullata).';
    // A late confirmation can race the independent watchdog; never promote an
    // already-expired experimental ruleset to the persistent boot rules.
    if (!empty($p['invalid']) || time() >= (int)$p['until']) return 'Transazione scaduta o non leggibile: non confermare. Usa «Ripristina» per recuperare le regole precedenti.';
    $fam = ($p['fam'] ?? '4') === '6' ? '6' : '4';
    // Never confirm an IPv4-only MAC policy after IPv6 has become available.
    // Leave the pending watchdog armed so its rollback remains effective.
    if ($fam === '4' && ($ipv6Risk = iptm_mac_ipv6_guard()) !== '') return $ipv6Risk . ' Il watchdog di rollback rimane attivo.';
    if ($fam === '4' && ($ipv6Risk = iptm_wg6_live_guard(S_get())) !== '') return $ipv6Risk.' Watchdog attivo.';
    $sx = $fam === '6' ? '6' : '';
    // A failed health check is not safe to confirm, even if the browser stayed
    // connected. Leave the independent rollback watchdog armed.
    if (($p['health_ok'] ?? false) !== true) return 'Prova non validata: ripristina e ripeti i test.';
    {
        [$healthCode, $healthOut, $healthErr] = priv('selftest');
        $failed = array_filter(explode("\n", trim((string)$healthOut)),
            fn($line) => str_starts_with(trim($line), 'FAIL'));
        if ($healthCode !== 0 || $failed)
            return 'Conferma impedita: test gateway fallito. Il ripristino automatico resta attivo; ' .
                   'verifica DNS, LAN e accesso prima di riprovare. ' . herr($healthErr);
    }
    $txt = @file_get_contents(DATA_DIR . "/applied$sx.rules");
    if (!is_string($txt) || trim($txt) === '') return 'Snapshot delle regole applicate assente: watchdog ancora attivo.';
    if (!is_string($p['rules_hash'] ?? null) || !preg_match('/^[a-f0-9]{64}$/D',$p['rules_hash']) || !hash_equals($p['rules_hash'],hash('sha256',$txt))) return 'Snapshot modificato durante la prova: conferma negata, watchdog attivo.';
    try { $drift=iptm_runtime_confirm_snapshot($p,$fam); }
    catch (RuntimeException $e) {return $e->getMessage().' Watchdog attivo.';}
    if($drift!=='') return $drift.' Watchdog attivo.';
    if (time() >= (int)$p['until']) return 'Prova scaduta durante i test: rollback attivo.';
    $cfg=S_get();
    $settingsLock=iptm_identity_lock(DATA_DIR.'/settings.lock');
    if(iptm_stage_journal_pending())return 'Configurazione interrotta: watchdog attivo.';
    if($healthToken!==null&&$confirmedSettingsHash===null)return 'Revisione guidata mancante: watchdog attivo.';
    if(!iptm_trial_settings_match($p,$healthToken!==null?$confirmedSettingsHash:null)||!hash_equals((string)($GLOBALS['_settings_read_sha']??''),iptm_firewall_settings_hash()))
        return 'Impostazioni cambiate durante la prova: conferma negata, watchdog attivo.';
    if ($fam==='4' && str_contains($txt,'iptm_mac_v1_')) {
        [$mc,$mo,$me]=priv('ipset-mac-verify',$txt);
        if($mc!==0)return 'IPSet MAC alterati o non verificabili: conferma negata, watchdog attivo. '.herr($me.$mo);
    }
    if (($bad=iptm_managed_policy_integrity($txt,$cfg,$fam))!=='') return $bad.' Watchdog attivo.';
    if(time()>=(int)$p['until'])return 'Prova scaduta durante la verifica di integrità: rollback attivo.';
    // Integrity and MAC verification can be slow. Re-read just before persistence;
    // never renew the baseline during confirmation.
    try { $drift=iptm_runtime_confirm_snapshot($p,$fam); }
    catch (RuntimeException $e) {return $e->getMessage().' Watchdog attivo.';}
    if($drift!=='') return $drift.' Watchdog attivo.';
    if(time()>=(int)$p['until'])return 'Prova scaduta prima del salvataggio: rollback attivo.';
    [$c, $e] = write_live($txt, $fam);
    if ($c) return 'Regole attive ma NON salvate su file; watchdog ancora attivo: ' . $e;
    [$cc, $co, $ce] = priv('rollback-cancel', null, isset($p['txid']) ? [(string)$p['txid']] : []);
    if ($cc !== 0) {
        // Cancellation is uncertain. Attempt to restore BOTH runtime and boot
        // configuration to the old snapshot; retain pending for any timer still
        // scheduled. Never mark an uncertain apply as last-good.
        $old = @file_get_contents(DATA_DIR . "/rollback$sx.rules");
        $recovery = 'snapshot precedente non disponibile';
        if (is_string($old) && trim($old) !== '') {
            [$safeRc,$restorable]=iptm_recovery_prepare($old,$fam);
            $rr=$wr=1;
            if($safeRc===0){
                [$rr]=priv('restore'.$sx,$restorable,[(string)($p['txid'] ?? '')]);
                if($rr===0)[$wr]=priv('write'.$sx,$restorable);
            }
            $recovery = ($rr === 0 && $wr === 0) ? 'ripristino immediato tentato e comandi riusciti' :
                'ATTENZIONE: ripristino immediato del kernel o del file non riuscito';
        }
        return 'Impossibile verificare l’arresto del watchdog: ' . $recovery . '. ' . herr($co . $ce);
    }
    // Persistent rules and cancellation are verified. Later cleanup failure must
    // never cause the caller to revert only the settings.
    $GLOBALS['_iptm_firewall_committed']=true;
    if (!@unlink(DATA_DIR . '/pending.json'))
        return 'Regole salvate e watchdog disarmato, ma impossibile chiudere pending.json: necessario intervento da console.';
    if ($fam === '4') {
        // Never delete a different draft created by another administrator
        // between the last read and successful firewall confirmation.
        iptm_draft_remove_if_same($txt,'4');
        [$persistRc,$persistOut,$persistErr]=priv('ipset-persist');
        if ($persistRc!==0) flash('Regole confermate. Salvataggio IPSet non verificato. Controlla le liste richieste prima di riavviare. '.herr($persistErr.$persistOut),'err');
        $currentSettings = @file_get_contents(DATA_DIR . '/settings.json');
        if (is_string($currentSettings) && !empty($confirmedSettingsHash??$p['settings_hash']) && hash_equals((string)($confirmedSettingsHash??$p['settings_hash']),hash('sha256',$currentSettings))) {
            // Irreversible session cleanup only after persistence, watchdog cancellation and matching settings.
            iptm705_revoke_confirmed_peers($cfg);
            if (atomic_data_write(DATA_DIR . '/last-good.json',$currentSettings,0600))
                atomic_data_write(DATA_DIR . '/last-good.time',(string)time(),0600);
        }
    } else {try{iptm_draft_remove_if_same($txt,'6');}catch(Throwable $e){flash('Regole IPv6 confermate; bozza conservata: '.herr($e->getMessage()),'warn');}}
    return '';
    } finally { if(is_resource($settingsLock))fclose($settingsLock);iptm_release_apply_lock($applyLock); }
}
function revert_pending(?string $expectedTxid = null): string {
    // The privileged recovery path owns apply.lock. Do not acquire it in PHP
    // before invoking the helper: that would deadlock the independent watchdog.
    $p = pending();
    if (!$p) return 'Nessuna applicazione in attesa. Ricarica la pagina e verifica lo stato del firewall.';
    if (!empty($p['invalid'])) return 'Stato pendente danneggiato: usare il recupero da console, senza cancellare il file.';
    $fam = $p['fam']; $txid = $p['txid'] ?? '';
    if ($expectedTxid !== null && !hash_equals($txid, $expectedTxid))
        return 'Transazione cambiata: ricarica la pagina prima di ripristinare.';
    [$rc, $out, $err] = priv('rollback-run', null, [$fam, $txid, 'manual']);
    if ($rc !== 0 || !in_array('rollback=restored', explode("\n", trim($out)), true))
        return 'Ripristino non confermato. Ricarica la pagina e verifica il journal. ' . herr($err . "\n" . $out);
    if (trim($err) !== '') flash(trim($err), 'err');
    return '';
}

function v6_def(): array { return ['time_gate6'=>'','acl6_schedule'=>'', 'on' => 0, 'mode' => 'host', 'lan_if' => '', 'wan_if' => '', 'lan_prefix' => 'fe80::/10', 'icmp' => 1, 'dhcp6' => 1, 'ssh' => 1, 'ssh_port' => 22, 'ports' => '', 'log' => 0, 'crowdsec' => 0, 'cs_sets' => '', 'bogon' => 1, 'ssh_rl' => 1, 'invalid' => 1, 'rpfilter' => 0, 'dot_block' => 0, 'quic_block' => 0, 'wg_on' => 0, 'wg_if' => 'wg0', 'wg_prefix' => '', 'wg_profiles6' => '', 'wg_profiles6_enabled' => 0, 'wg_port' => 51820, 'wg_input' => 0, 'wg_lan' => 1, 'wg_internet' => 0, 'wg_lan_to_vpn' => 0]; }
function v6_get(): string {
    $f = DATA_DIR . '/draft6.rules';
    $s = iptm_read_local_state($f, 4194304, true);
    if ($s === null) { [$c, $o] = priv('cat6'); $s = $c === 0 ? $o : ''; }
    $GLOBALS['_v6_read_sha'] = hash('sha256', $s);
    return $s;
}
function v6_expected(): ?string {
    // I form HTML inviano la revisione vista dal browser, non quella letta dal server durante il POST.
    $r = $_POST['rev6'] ?? null;
    if ($r !== null) {
        if (!is_string($r) || !preg_match('/^[a-f0-9]{64}$/', $r)) throw new RuntimeException('Revisione IPv6 non valida');
        return $r;
    }
    return $GLOBALS['_v6_read_sha'] ?? null;
}
function v6_put(string $t, bool $compensating=false): bool {
    if (strlen($t) > 4194304) throw new RuntimeException('Bozza IPv6 oltre 4 MiB');
    if (!is_dir(DATA_DIR) && !@mkdir(DATA_DIR, 0700, true) && !is_dir(DATA_DIR)) return false;
    $lock = iptm_identity_lock(DATA_DIR . '/draft6.lock');
    try {
        if(iptm_stage_journal_pending())throw new RuntimeException('Recuperare prima la transazione di configurazione.');
        $f = DATA_DIR . '/draft6.rules';
        $cur = iptm_read_local_state($f, 4194304, true);
        if ($cur === null) { [$rc, $out] = priv('cat6'); $cur = $rc === 0 ? $out : ''; }
        $expected = $compensating ? ($GLOBALS['_v6_read_sha'] ?? null) : v6_expected();
        if ($expected !== null && !hash_equals($expected, hash('sha256', $cur)))
            throw new RuntimeException('Conflitto IPv6: bozza modificata da un’altra richiesta. Ricarica la pagina.');
        if (!atomic_data_write($f, $t, 0600)) return false;
        $GLOBALS['_v6_read_sha'] = hash('sha256', $t);
        return true;
    } finally { @flock($lock, LOCK_UN); @fclose($lock); }
}
function v6_reset_draft(): bool {
    $lock = iptm_identity_lock(DATA_DIR . '/draft6.lock');
    try {
        if(iptm_stage_journal_pending())throw new RuntimeException('Recuperare prima la transazione di configurazione.');
        $f = DATA_DIR . '/draft6.rules';
        $cur = iptm_read_local_state($f, 4194304, true);
        if ($cur === null) return true;
        $expected = v6_expected();
        if ($expected !== null && !hash_equals($expected, hash('sha256', $cur)))
            throw new RuntimeException('Conflitto IPv6: impossibile cancellare una bozza modificata da altri');
        return @unlink($f);
    } finally { @flock($lock, LOCK_UN); @fclose($lock); }
}
/** Elenco di prefissi IPv6 separati da virgola: indirizzo valido ed eventuale maschera 0-128 (la sola regex accettava "1", "fe80:::/10", "/999"). */
function v6_prefixes_ok(string $v): bool {
    if ($v === '' || strlen($v)>4096 || substr_count($v,',')>=64) return false;
    foreach (explode(',', $v) as $p) {
        [$a, $m] = array_pad(explode('/', $p, 2), 2, null);
        if (!filter_var($a, FILTER_VALIDATE_IP, FILTER_FLAG_IPV6)) return false;
        if ($m !== null && (!preg_match('/^[1-9]\d{0,2}$/D', $m) || (int)$m > 128)) return false;
    }
    return true;
}
/** IPv6 counterpart for selective IoT policies. No automatic application or MAC-based L2 isolation claim. */
function iptm_iot_v6_restrictions(array $V,array $policies,array $exceptions=[]): array {
    $exceptions=iptm_iot_local_ports_normalize($exceptions,$policies);
    $rules=[];$lan=(string)($V['lan_if']??'');$wan=(string)($V['wan_if']??'');
    $prefixes=array_values(array_unique(array_filter(explode(',',(string)($V['lan_prefix']??'')),fn($n)=>$n!==''&&v6_prefixes_ok($n)&&!str_ends_with($n,'/0'))));
    if(!empty($V['wg_on'])&&v6_prefixes_ok((string)($V['wg_prefix']??'')))foreach(explode(',',(string)$V['wg_prefix']) as $n)if($n!==''&&!str_ends_with($n,'/0'))$prefixes[]=$n;
    foreach($policies as $mac=>$flags){
        if(!is_string($mac)||!preg_match('/^(?:[0-9a-f]{2}:){5}[0-9a-f]{2}$/D',$mac)||!is_array($flags))continue;
        $b="-A FORWARD -m mac --mac-source $mac";
        if(in_array('forward',$flags,true)){$rules[]="$b -j DROP";continue;}
        if(in_array('lan',$flags,true)){
            foreach(array_unique(array_merge($prefixes,['fc00::/7','fe80::/10'])) as $n)$rules[]="$b -d $n -j DROP";
            $i="-A INPUT -m mac --mac-source $mac -m conntrack --ctdir ORIGINAL";
            foreach(['tcp','udp'] as $proto)$rules[]=$i.' '.iptm_iot_local_port_predicate($proto,$exceptions[$mac][$proto]??'',true).' -j DROP';
        }
        if(in_array('internet',$flags,true)&&iptm_policy_interface($wan)&&$lan!==$wan)$rules[]="$b -o $wan -j DROP";
        foreach(['dns'=>53,'dot'=>853] as $flag=>$port)if(in_array($flag,$flags,true))foreach(['tcp','udp'] as $proto)$rules[]="$b -p $proto --dport $port -j DROP";
        if(in_array('quic',$flags,true))$rules[]="$b -p udp --dport 443 -j DROP";
        if(in_array('vpn',$flags,true)){$rules[]="$b -p udp -m multiport --dports 500,4500,1194,51820 -j DROP";$rules[]="$b -p tcp --dport 1723 -j DROP";}
    }return array_values(array_unique($rules));
}
/** IPv6 address inventory: global-scope addresses only (includes ULA).
 * Missing data is not evidence that a prefix is on an interface. */
function iptm_antispoof_inventory6(): array {
    if(isset($GLOBALS['_iptm_antispoof_inventory6']))return $GLOBALS['_iptm_antispoof_inventory6'];
    if(!defined('BIN_IP')||!function_exists('run'))return [];
    [$rc,$text]=run([BIN_IP,'-o','-6','addr','show','scope','global'],null,3.0,1048576);$out=[];
    if($rc===0)foreach(explode("\n",$text) as $line)if(preg_match('~^\d+:\s+([^@\s:]+)(?:@[^\s]+)?\s+inet6\s+([0-9a-f:]+/[0-9]{1,3})(?:\s|$)~i',$line,$m)&&v6_prefixes_ok($m[2]))$out[$m[1]][]=$m[2];
    return $GLOBALS['_iptm_antispoof_inventory6']=$out;
}
/** IPv4/IPv6 routes from all tables, including alternate interfaces of multipath routes.
 * Defaults cannot prove an exclusive source binding. Unknown output is distinct
 * from an empty route table. No sysctl or route changes. */
function iptm_antispoof_routes(int $family): ?array {
    if(!in_array($family,[4,6],true))return null;
    $cache='_iptm_antispoof_routes'.$family;
    if(array_key_exists($cache,$GLOBALS))return $GLOBALS[$cache];
    if(!defined('BIN_IP')||!function_exists('run'))return null;
    [$rc,$raw]=run([BIN_IP,'-j','-'.$family,'route','show','table','all'],null,3.0,1048576);
    if($rc!==0)return $GLOBALS[$cache]=null;
    $rows=json_decode($raw,true);if(!is_array($rows)||!array_is_list($rows))return $GLOBALS[$cache]=null;
    $out=[];
    foreach($rows as $row){
        if(!is_array($row))return $GLOBALS[$cache]=null;
        $net=$row['dst']??'';if(!is_string($net)||$net==='default'||$net==='::/0')continue;
        if(!str_contains($net,'/'))$net.=$family===4?'/32':'/128';
        [$base,$bits]=explode('/',$net,2);
        if(!filter_var($base,FILTER_VALIDATE_IP,$family===4?FILTER_FLAG_IPV4:FILTER_FLAG_IPV6)||!ctype_digit($bits)||(int)$bits<1||(int)$bits>($family===4?32:128))continue;
        if($family===4)$net=net_of($net);
        if(($row['type']??'unicast')!=='unicast')continue;
        $devs=[];if(is_string($row['dev']??null))$devs[]=$row['dev'];
        foreach((array)($row['nexthops']??[]) as $hop)if(is_array($hop)&&is_string($hop['dev']??null))$devs[]=$hop['dev'];
        // A nexthop object or unknown device cannot establish exclusivity.
        if(isset($row['nhid'])||!$devs)$devs[]='';
        $main=in_array($row['table']??'main',['main',254,'254'],true);
        foreach(array_unique($devs) as $dev)$out[]=['net'=>$net,'dev'=>$dev,'direct'=>$main&&$dev!==''&&!isset($row['gateway'])&&!isset($row['via'])&&!isset($row['nhid'])&&!isset($row['nexthops'])];
    }
    return $GLOBALS[$cache]=$out;
}
/** Public dedicated WAN only; private upstream, shared links and tunnels
 * are never classified as public by a guessed interface name. */
function iptm_antispoof_public6(array $V): bool {
    $wan=(string)($V['wan_if']??'');$lan=(string)($V['lan_if']??'');
    if(!iptm_policy_interface($wan)||$wan===$lan||$wan===($V['wg_if']??'')||preg_match('/^(?:wg|tun|tap|docker|veth|ifb|br-)/i',$wan))return false;
    $inventory=iptm_antispoof_inventory6();$addresses=$inventory[$wan]??[];
    // Mixed ULA/global addresses are not evidence of an exclusively public WAN.
    if(!$addresses)return false;
    foreach($addresses as $address){$ip=explode('/',$address,2)[0];if(!filter_var($ip,FILTER_VALIDATE_IP,FILTER_FLAG_IPV6|FILTER_FLAG_NO_PRIV_RANGE|FILTER_FLAG_NO_RES_RANGE)||!preg_match('/^[23]/',$ip))return false;}
    return true;
}
function iptm_antispoof_bindings6_live(array $V): array {
    $routes=iptm_antispoof_routes(6);
    // Do not infer exclusive bindings if route inventory is unavailable.
    return $routes===null?[]:iptm_antispoof_bindings6($V,iptm_antispoof_inventory6(),$routes);
}
function iptm_antispoof_bindings6(array $V,array $inventory,array $routes=[]):array {
    $pairs=[[(string)($V['lan_if']??''),(string)($V['lan_prefix']??'')]];
    if(!empty($V['wg_on']))$pairs[]=[(string)($V['wg_if']??''),(string)($V['wg_prefix']??'')];
    $out=[];
    foreach($pairs as [$iface,$prefixes]){
        if(!iptm_policy_interface($iface)||!v6_prefixes_ok($prefixes))continue;
        foreach(explode(',',$prefixes) as $net){
            [$ip,$bits]=array_pad(explode('/',$net,2),2,'128');$net=$ip.'/'.$bits;
            // Link-local, multicast, unspecified and special-use ranges must not be bound globally.
            if(!(preg_match('/^[23]/i',$ip)&&(int)$bits>=3)&&!(iptm_prefix_contains_host('fc00::/7',$ip)&&(int)$bits>=7))continue;
            $matches=[];
            foreach($inventory as $other=>$addresses)foreach($addresses as $address){
                if(!v6_prefixes_ok($address))continue;
                [$base,$len]=array_pad(explode('/',$address,2),2,'128');
                if((int)$bits>=(int)$len&&iptm_prefix_contains_host($address,$ip)){$matches[$other]=true;break;}
                if($other!==$iface&&(int)$len>(int)$bits&&iptm_prefix_contains_host($net,$base)){$matches[$other]=true;break;}
            }
            // Routes can establish a connected subnet without a local address,
            // and more/less-specific routes elsewhere invalidate exclusivity.
            foreach($routes as $route){
                $other=$route['dev']??'';$otherNet=$route['net']??'';
                if(!is_string($other)||!is_string($otherNet)||!v6_prefixes_ok($otherNet)||str_contains($otherNet,','))continue;
                if(iptm_wg6_net_inside($net,[$otherNet])){
                    if($other!==$iface||!empty($route['direct']))$matches[$other]=true;
                }elseif($other!==$iface&&iptm_wg6_net_inside($otherNet,[$net]))$matches[$other]=true;
            }
            if(array_keys($matches)===[$iface])$out[$net]=$iface;
        }
    }
    return $out;
}
/** IPv6 individual ceilings. Canonical addresses prevent equivalent duplicate peers.
 * Separate from grants; no forwarding or routing is enabled by these profiles. */
function iptm_wg6_required(array $V,array $S): bool {
    return !empty($V['wg_profiles6_enabled']) || ($V['wg_profiles6']??'')!=='' || iptm_wg_profiles4_enabled($S);
}
function iptm_wg6_net_inside(string $net,array $parents): bool {
    if(!v6_prefixes_ok($net)||str_contains($net,','))return false;
    [$ip,$len]=array_pad(explode('/',$net,2),2,'128');
    foreach($parents as $p){[$base,$bits]=array_pad(explode('/',$p,2),2,'128');if((int)$len>=(int)$bits&&iptm_prefix_contains_host($p,$ip))return true;}
    return false;
}
function iptm_wg6_profiles(array $V,array $S=[]): array {
    if(!is_string($V['wg_profiles6']??''))throw new InvalidArgumentException('Profili VPN IPv6: tipo non valido.');
    if(!in_array($V['wg_profiles6_enabled']??0,[0,1,'0','1',false,true],true))throw new InvalidArgumentException('Profili VPN IPv6: flag non valido.');
    $raw=$V['wg_profiles6']??'';if(strlen($raw)>8192)throw new InvalidArgumentException('Profili VPN IPv6: dimensione eccessiva.');
    if(!iptm_wg6_required($V,$S))return [];
    foreach(['wg_if','lan_if','wan_if','lan_prefix','wg_prefix','mode'] as $field)if(!is_string($V[$field]??null))throw new InvalidArgumentException('Profili VPN IPv6: campo non valido: '.$field);
    $wg=$V['wg_if'];$lan=$V['lan_if'];$wan=$V['wan_if'];
    if(iptm_wg_profiles4_enabled($S)&&$wg!==($S['wg_if']??'wg0'))throw new InvalidArgumentException('Profili VPN IPv6: selezionare la stessa interfaccia VPN protetta in IPv4.');
    if(!iptm_policy_interface($wg)||$wg===$lan||$wg===$wan)throw new InvalidArgumentException('Profili VPN IPv6: interfaccia VPN non distinta.');
    if(!v6_prefixes_ok((string)($V['lan_prefix']??''))||(($V['wg_prefix']??'')!==''&&!v6_prefixes_ok((string)$V['wg_prefix'])))throw new InvalidArgumentException('Profili VPN IPv6: prefissi non validi.');
    if($raw==='')return [];
    if(empty($V['wg_on'])||!v6_prefixes_ok((string)($V['wg_prefix']??'')))throw new InvalidArgumentException('Profili VPN IPv6: attivare VPN e prefissi peer.');
    $peers=explode(',',$V['wg_prefix']);$local=explode(',',(string)($V['lan_prefix']??''));$rows=explode(';',$raw);$out=[];
    if(count($rows)>32)throw new InvalidArgumentException('Profili VPN IPv6: massimo 32 peer.');
    foreach($rows as $row){
        $parts=explode('|',$row);if(!in_array(count($parts),[8,10],true))throw new InvalidArgumentException('Profili VPN IPv6: servono 8 o 10 campi.');
        [$ip,$lt,$lu,$dest,$ft,$fu,$internet,$reverse]=$parts;
        if(!filter_var($ip,FILTER_VALIDATE_IP,FILTER_FLAG_IPV6))throw new InvalidArgumentException('Profili VPN IPv6: indirizzo host non valido.');
        $ip=inet_ntop(inet_pton($ip));
        if(isset($out[$ip])||!iptm_wg6_net_inside($ip,$peers)||(!iptm_prefix_contains_host('2000::/3',$ip)&&!iptm_prefix_contains_host('fc00::/7',$ip))||!in_array($internet,['0','1'],true)||!in_array($reverse,['0','1'],true))throw new InvalidArgumentException('Profili VPN IPv6: peer duplicato, fuori prefisso o flag non valido.');
        foreach(['lt','lu','ft','fu'] as $k){if($$k==='-')$$k='';elseif($$k===''||!iptm_wg_ports_valid($$k))throw new InvalidArgumentException('Profili VPN IPv6: porte non valide.');}
        $nets=$dest==='-'?[]:explode(',',$dest);
        if(count($nets)>8||((bool)$nets!==($ft!==''||$fu!=='')))throw new InvalidArgumentException('Profili VPN IPv6: destinazioni e porte incoerenti.');
        foreach($nets as $net)if(!iptm_wg6_net_inside($net,$local)||!iptm_policy_interface($lan)||$lan===$wan)throw new InvalidArgumentException('Profili VPN IPv6: destinazione non LAN distinta.');
        if(($internet==='1'||$nets||$reverse==='1')&&($V['mode']??'host')!=='router')throw new InvalidArgumentException('Profili VPN IPv6: inoltro richiede modalità router.');
        if($internet==='1'&&(!iptm_policy_interface($wan)||$wan===$lan))throw new InvalidArgumentException('Profili VPN IPv6: WAN distinta obbligatoria.');
        if($reverse==='1'&&(!iptm_policy_interface($lan)||$lan===$wan))throw new InvalidArgumentException('Profili VPN IPv6: LAN distinta obbligatoria.');
        [$it,$iu]=iptm_wg_internet_port_fields($parts,$internet);
        $out[$ip]=compact('lt','lu','nets','ft','fu','internet','reverse','it','iu');
    }return $out;
}
function iptm_wg6_plan(array $V,array $S=[]): array {
    $profiles=iptm_wg6_profiles($V,$S);if(!iptm_wg6_required($V,$S))return [];
    $wg=$V['wg_if'];$lan=$V['lan_if'];$wan=$V['wan_if'];$ci='IPTM6-WGP-IN';$cf='IPTM6-WGP-FW';$cr='IPTM6-WGP-TO';
    $plan=['INPUT'=>["-A INPUT -i $wg -m conntrack --ctstate NEW,UNTRACKED -j $ci"],'FORWARD'=>["-A FORWARD -i $wg -m conntrack --ctstate NEW,UNTRACKED -j $cf","-A FORWARD -o $wg -m conntrack --ctstate NEW,UNTRACKED -j $cr"],$ci=>[],$cf=>[],$cr=>[]];
    $internal=array_unique(array_merge(['::/128','::1/128','fc00::/7','fe80::/10','ff00::/8'],explode(',',$V['lan_prefix']),array_filter(explode(',',$V['wg_prefix']))));
    foreach($profiles as $ip=>$p){
        $src="-s $ip/128 -m conntrack --ctstate NEW";
        foreach(['tcp'=>'lt','udp'=>'lu'] as $proto=>$key)foreach(iptm_wg_port_chunks($p[$key]) as $chunk)$plan[$ci][]="-A $ci $src -p $proto ".port_opt($chunk).' -j RETURN';
        foreach($p['nets'] as $net)foreach(['tcp'=>'ft','udp'=>'fu'] as $proto=>$key)foreach(iptm_wg_port_chunks($p[$key]) as $chunk)$plan[$cf][]="-A $cf $src -o $lan -d $net -p $proto ".port_opt($chunk).' -j RETURN';
        if($p['internet']==='1'){foreach($internal as $net)$plan[$cf][]="-A $cf -s $ip/128 -d $net -j DROP";array_push($plan[$cf],...iptm_wg_internet_ceiling_rules($cf,$src,$wan,$p));}
        if($p['reverse']==='1')foreach(explode(',',$V['lan_prefix']) as $net)$plan[$cr][]="-A $cr -i $lan -s $net -d $ip/128 -m conntrack --ctstate NEW -j RETURN";
    }
    foreach([$ci,$cf,$cr] as $c)$plan[$c][]="-A $c -j DROP";
    return $plan;
}
/** Check exact guard bodies and earliest base-chain positions before application.
 * No force override; validation is against the actual candidate, not comments. */
function iptm_wg6_runtime_rule_key(string $rule): string {
    if(!preg_match('/^-A ([A-Za-z0-9_.:-]+) (?:(.*?)\s+)?-j ([A-Za-z0-9_.:-]+)$/D',$rule,$m))throw new RuntimeException('Regola runtime VPN non riconoscibile.');
    $pred=iptm_shadow_predicate(trim($m[2]??''));if($pred===null)throw new RuntimeException('Predicato runtime VPN non riconoscibile.');
    foreach(['-s','-d'] as $key)if(isset($pred[$key])){
        [$ip,$bits,$width,$neg]=$pred[$key];$bin=inet_pton($ip);
        for($i=$bits;$i<$width;$i++){$byte=intdiv($i,8);$bin[$byte]=chr(ord($bin[$byte])&~(1<<(7-$i%8)));}
        $pred[$key]=[inet_ntop($bin),$bits,$width,$neg];
    }
    ksort($pred);return json_encode([$m[1],$m[3],$pred],JSON_THROW_ON_ERROR);
}
function iptm_wg6_integrity(string $text,array $S,bool $runtime=false): string {
    $V=array_replace(v6_def(),is_array($S['v6']??null)?$S['v6']:[]);
    if(!isset($S['v6']['wg_if']))$V['wg_if']=(string)($S['wg_if']??'wg0');
    try{
        $plan=iptm_wg6_plan($V,$S);if(!$plan)return '';
        $filter=iptm46_index($text)['filter'];
        $same=static function(array $actual,array $expected)use($runtime):bool{if(!$runtime)return $actual===$expected;return array_map('iptm_wg6_runtime_rule_key',$actual)===array_map('iptm_wg6_runtime_rule_key',$expected);};
        foreach($plan as $c=>$rules){
            $actual=$filter[$c]['rules']??[];
            if(in_array($c,['INPUT','FORWARD'],true)){
                $core=iptm_filter_core($c,6);$expected=array_merge($core['loop'],$core['invalid'],$core['antispoof-core'],$rules);
                if(!$same(array_slice($actual,0,count($expected)),$expected))throw new RuntimeException('precedenza guardia '.$c);
            }elseif(($filter[$c]['policy']??'')!=='-'||!$same($actual,$rules))throw new RuntimeException('contenuto guardia '.$c);
        }
        return '';
    }catch(Throwable $e){return 'Profili WireGuard IPv6: rigenerare la bozza ('.$e->getMessage().'). Nessuna applicazione.';}
}
/** Cross-family preflight. Existing IPv4 restrictions cannot be promoted while
 * IPv6 is available but its equivalent ceiling is not verified in the kernel. */
function iptm_wg6_live_guard(array $S): string {
    if(iptm_gateway_ipv6_disabled())return '';
    if(($bad=iptm_quarantine_ipv6_live($S))!=='')return $bad;
    if(($bad=iptm_vpn_guard_ipv6_live($S))!=='')return $bad;
    if(!iptm_wg_profiles4_enabled($S))return '';
    [$rc,$live]=priv('save6');
    if($rc!==0||!is_string($live)||trim($live)==='')return 'Profili VPN: stato IPv6 del kernel non verificabile. Nessuna applicazione IPv4.';
    if(iptm_wg6_integrity($live,$S,true)!=='')return 'Profili VPN: applicare prima la bozza IPv6 con i profili corrispondenti. La guardia IPv6 attiva non coincide con la configurazione; nessuna applicazione IPv4.';
    return '';
}

/** IPv6 scheduled LAN forwarding restrictions. No grants, no DNS/host/L2 claim.
 * One line: source|tcp/udp|ports|days|from|to|startUTC|endUTC.
 */
function iptm_acl6_plan(array $V): array {
    $raw=$V['acl6_schedule']??'';
    if(!is_string($raw)||strlen($raw)>8192)throw new RuntimeException('ACL IPv6: elenco non valido.');
    if(trim($raw)==='')return [];
    $lan=$V['lan_if']??'';$wan=$V['wan_if']??'';
    if(($V['mode']??'')!=='router'||empty($V['on'])||!is_string($lan)||!is_string($wan)||!iptm_policy_interface($lan)||$lan===$wan)throw new RuntimeException('ACL IPv6: serve modalità router con LAN distinta.');
    $prefixes=iptm_vpn_guard_scopes($V['lan_prefix']??'',6,false);
    $lines=preg_split('/\r?\n/',trim($raw));if(count($lines)>32)throw new RuntimeException('ACL IPv6: massimo 32 righe.');
    $out=[];
    foreach($lines as $line){
        if(trim($line)==='')continue;
        $fields=array_map('trim',explode('|',$line));
        if(count($fields)!==8)throw new RuntimeException('ACL IPv6: occorrono otto campi per riga.');
        [$source,$proto,$ports,$days,$from,$to,$start,$end]=$fields;
        $sources=iptm_vpn_guard_scopes($source,6);
        if(count($sources)!==1||!in_array($proto,['tcp','udp'],true)||$ports===''||!v_ok('ports',$ports))throw new RuntimeException('ACL IPv6: sorgente, protocollo o porte non validi.');
        $net=$sources[0];[$ip,$bits]=explode('/',$net,2);$bits=(int)$bits;
        if(!(($bits>=3&&iptm_prefix_contains_host('2000::/3',$ip))||($bits>=7&&iptm_prefix_contains_host('fc00::/7',$ip))))throw new RuntimeException('ACL IPv6: sorgente non unicast globale/ULA.');
        $inside=false;foreach($prefixes as $p){$len=(int)explode('/',$p,2)[1];if($bits>=$len&&iptm_prefix_contains_host($p,$ip)){$inside=true;break;}}
        if(!$inside)throw new RuntimeException('ACL IPv6: sorgente fuori dai prefissi LAN configurati.');
        if($days!=='*'&&$days==='')throw new RuntimeException('ACL IPv6: indicare giorni oppure *.');
        $times=acl_time(['time_basis'=>'utc','days'=>$days==='*'?[]:explode(',',$days),'from'=>$from,'to'=>$to,'active_from'=>$start,'active_until'=>$end]);
        $port=port_opt($ports);
        foreach($times as $time){
            $rule=implode(' ',array_filter(["-A FORWARD -i $lan -s $net -p $proto",$port,$time,'-j DROP'],static fn($x)=>$x!==''));
            $out[$rule]=$rule;
        }
    }
    if(count($out)>256)throw new RuntimeException('ACL IPv6: espansione eccessiva.');
    return array_values($out);
}
/** Refuse missing rules and potential bypass before the final scheduled DROP.
 * This intentionally compares draft syntax, not arbitrary kernel normalization.
 */
function iptm_acl6_integrity(string $text,array $S): string {
    try{
        $V=array_replace(v6_def(),is_array($S['v6']??null)?$S['v6']:[]);
        $rules=iptm_acl6_plan($V);if(!$rules)return '';
        $filter=iptm46_index($text)['filter'];$pending=array_fill_keys($rules,true);$counts=array_fill_keys($rules,0);
        foreach($filter['FORWARD']['rules']??[] as $r){
            if(isset($counts[$r])){$counts[$r]++;unset($pending[$r]);continue;}
            if(!$pending)continue;
            if(!preg_match('/^-A FORWARD (.+)$/D',$r,$m)||!iptm_antispoof_is_jump($m[1]))throw new RuntimeException('precedenza non verificabile');
            $target=iptm_shadow_target($m[1]);
            if(in_array($target,['DROP','REJECT','LOG','NFLOG','ULOG'],true))continue;
            if($target!==null&&iptm_antispoof_deny_chain($target,$filter))continue;
            throw new RuntimeException('possibile bypass prima della restrizione');
        }
        if($pending||array_filter($counts,static fn($n)=>$n!==1))throw new RuntimeException('regola mancante o duplicata');
        return '';
    }catch(Throwable $e){return 'ACL IPv6 temporali: '.$e->getMessage().'. Rigenera e verifica la bozza.';}
}

function v6_gen(array $V,array $iotPolicies=[],array $iotExceptions=[],array $protocolExceptions=[]): string {
    $V = array_replace(v6_def(),$V);
    foreach (['on','icmp','dhcp6','ssh','log','crowdsec','bogon','ssh_rl','invalid','rpfilter','dot_block','quic_block','wg_on','wg_input','wg_lan','wg_internet','wg_profiles6_enabled','wg_lan_to_vpn'] as $flag)
        if (!in_array($V[$flag],[0,1,'0','1',false,true],true)) throw new RuntimeException('Indicatore IPv6 non valido: '.$flag);
    foreach(['lan_if','wan_if','wg_if','lan_prefix','wg_prefix','ports','cs_sets','mode','wg_profiles6'] as $field)
        if(!is_string($V[$field]))throw new RuntimeException('Campo IPv6 non valido: '.$field);
    foreach(['ssh_port','wg_port'] as $field)
        if(!is_string($V[$field])&&!is_int($V[$field]))throw new RuntimeException('Porta IPv6 non valida: '.$field);
    $lan = (string)$V['lan_if']; $wan = (string)$V['wan_if'];
    foreach ([$lan,$wan,(string)$V['wg_if']] as $iface) if ($iface !== '' && !iptm_policy_interface($iface)) throw new RuntimeException('Interfaccia IPv6 non valida');
    if (!v6_prefixes_ok((string)$V['lan_prefix']) || (!v_ok('port',(string)$V['ssh_port']) || (!empty($V['ssh']) && (string)$V['ssh_port']==='')) || !v_ok('ports',(string)$V['ports'])) throw new RuntimeException('Prefissi o porte IPv6 non validi');
    if (!in_array($V['mode'],['host','router'],true)) throw new RuntimeException('Modalità IPv6 non valida');
    if (!empty($V['wg_on']) && (!iptm_policy_interface((string)$V['wg_if']) || in_array($V['wg_if'],[$lan,$wan],true))) throw new RuntimeException('Interfaccia WireGuard IPv6 non distinta');
    if (!empty($V['wg_on']) && ($wan==='' || (string)$V['wg_port']==='' || !v_ok('port',(string)$V['wg_port']))) throw new RuntimeException('WireGuard IPv6: WAN e porta valida obbligatorie.');
    if (!empty($V['wg_on']) && ($V['wg_prefix']??'')!=='' && !v6_prefixes_ok((string)$V['wg_prefix'])) throw new RuntimeException('Prefisso WireGuard IPv6 non valido');
    if(!empty($V['wg_lan_to_vpn'])&&(empty($V['wg_on'])||$V['mode']!=='router'||$lan===''||$lan===$wan||!v6_prefixes_ok((string)$V['wg_prefix'])))throw new RuntimeException('LAN verso VPN IPv6 richiede modalità router, LAN distinta e prefissi peer.');
    if (!v_ok('setlist',(string)$V['cs_sets'])) throw new RuntimeException('Set CrowdSec IPv6 non validi');
    $L = ['# Generato da iptables-manager (IPv6)', '*filter', ':INPUT DROP [0:0]', ':FORWARD DROP [0:0]', ':OUTPUT ACCEPT [0:0]'];
    $wg6=iptm_wg6_plan($V,$protocolExceptions);foreach(array_keys($wg6) as $c)if(!in_array($c,['INPUT','FORWARD'],true))$L[]=":$c - [0:0]";
    $extendedGate6=iptm_time_gate_extended($protocolExceptions,6,$V);
    foreach(array_keys($extendedGate6) as $c)if(!in_array($c,['INPUT','OUTPUT','FORWARD'],true))$L[]=":$c - [0:0]";
    $quarantine=iptm_quarantine_plan(array_replace($protocolExceptions,['v6'=>$V]));
    if($quarantine)$L[]=':IPTM-QUARANTINE - [0:0]';
    // Optional IPv6 host-only OUTPUT restrictions; do not alter default policy or INPUT/FORWARD.
    $hostPlan=iptm_host_egress_plan($protocolExceptions,6);
    if($hostPlan){$L[]=':IPTM6-HOST-EGRESS - [0:0]';foreach($hostPlan as $rules)array_push($L,...$rules);}
    // Same filter skeleton as IPv4. IPv6 keeps its existing default DROP.
    $core=[];foreach (['INPUT','FORWARD'] as $c) $core[$c]=iptm_filter_core($c,6);
    foreach (['loop','invalid','antispoof-core'] as $phase) foreach ($core as $rules) array_push($L,...$rules[$phase]);
    foreach($wg6 as $rules)array_push($L,...$rules);
    array_push($L,...iptm_vpn_guard_plan($protocolExceptions,6,$V));
    if (!empty($V['bogon']) && iptm_antispoof_public6($V)) foreach (['INPUT','FORWARD'] as $c) foreach (['::1/128','fc00::/7','2001:db8::/32'] as $n) $L[] = "-A $c -i $wan -s $n -j DROP";
    if(!empty($V['bogon']))foreach(iptm_antispoof_bindings6_live($V) as $net=>$iface)foreach(['INPUT','FORWARD'] as $c)$L[]="-A $c ! -i $iface -s $net -j DROP";
    if (!empty($V['crowdsec'])) {
        $sets=array_filter(explode(',',(string)$V['cs_sets']));
        $iv6=ipset_inventory();
        if (!$sets || empty($iv6['ok'])) throw new RuntimeException('CrowdSec IPv6: inventario set non verificabile.');
        foreach($sets as $x) {
            if (!isset($iv6['sets'][$x])) throw new RuntimeException('CrowdSec IPv6: set assente: '.$x);
            $info=$iv6['sets'][$x];
            if (($info['family']??'')!=='inet6' || !in_array($info['type']??'',['hash:ip','hash:net'],true))
                throw new RuntimeException('CrowdSec IPv6: famiglia o tipo del set incompatibile/non verificabile: '.$x);
            foreach (['INPUT','FORWARD'] as $c) $L[]="-A $c -m set --match-set $x src -j DROP";
        }
    }
    if (!empty($V['dot_block']) || !empty($V['quic_block'])) {
        if ($lan==='' || $lan===$wan) throw new RuntimeException('Blocco DoT/QUIC IPv6: serve LAN distinta.');
        $prefixes=explode(',',$V['lan_prefix']);$scopes=[$lan=>$prefixes];
        if(!empty($V['wg_on'])&&v6_prefixes_ok((string)$V['wg_prefix']))$scopes[$V['wg_if']]=explode(',',$V['wg_prefix']);
        $allPrefixes=array_merge(...array_values($scopes));$except=[];$counts=['quic'=>0,'dot'=>0];
        foreach(['quic','dot'] as $id){
            $raw=$protocolExceptions[$id.'_except6']??'';
            if(!is_string($raw))throw new RuntimeException('Eccezione IPv6 non valida.');
            $except[$id]=iptm_protocol_exception_hosts($raw,6);
            if(!empty($V[$id.'_block']))iptm_protocol_scope_check($except[$id],$allPrefixes);
        }
        foreach($scopes as $in=>$nets)foreach($nets as $src)foreach(['quic','dot'] as $id)if(!empty($V[$id.'_block'])){
            foreach(iptm_protocol_block_ranges($src,$except[$id]) as $range)foreach($id==='dot'?['tcp','udp']:['udp'] as $proto){
                $port=$id==='dot'?853:443;$L[]="-A FORWARD -i $in -s $range -p $proto --dport $port -j DROP";
                if(++$counts[$id]>2048)throw new RuntimeException('Troppe regole IPv6 per le eccezioni.');
            }
        }
        foreach($counts as $id=>$count)if(!empty($V[$id.'_block'])&&!$count)throw new RuntimeException('Eccezioni IPv6: blocco '.$id.' completamente rimosso; disattivarlo esplicitamente.');
    }
    array_push($L,...iptm_iot_v6_restrictions($V,$iotPolicies,$iotExceptions));
    array_push($L,...iptm_acl6_plan($V));
    foreach($quarantine as $rules)array_push($L,...$rules);
    foreach($extendedGate6 as $rules)array_push($L,...$rules);
    foreach ($core as $rules) array_push($L,...$rules['spi']);
    foreach ($core as $rules) array_push($L,...$rules['control']);
    // NDP/RA and DHCPv6 are control exceptions; do not require NEW.
    foreach ([135,136] as $type) $L[] = "-A INPUT -p ipv6-icmp --icmpv6-type $type -m hl --hl-eq 255 -j ACCEPT";
    if ($lan !== '' && $V['mode'] === 'router') $L[] = "-A INPUT -i $lan -p ipv6-icmp --icmpv6-type 133 -m hl --hl-eq 255 -j ACCEPT";
    $ra = $wan !== '' ? $wan : ($V['mode'] === 'host' ? $lan : '');
    if ($ra !== '') $L[] = "-A INPUT -i $ra -s fe80::/10 -p ipv6-icmp --icmpv6-type 134 -m hl --hl-eq 255 -j ACCEPT";
    if ($V['icmp']) foreach ([130,131,132,143] as $type) $L[] = "-A INPUT -s fe80::/10 -p ipv6-icmp --icmpv6-type $type -m hl --hl-eq 1 -j ACCEPT";
    if ($V['dhcp6'] && $ra !== '') $L[] = "-A INPUT -i $ra -p udp --sport 547 --dport 546 -j ACCEPT";
    if ($V['dhcp6'] && $lan!=='' && $V['mode']==='router') $L[]="-A INPUT -i $lan -p udp --sport 546 --dport 547 -j ACCEPT";
    $L[]='# IPTM6-NEW-START';
    $L[]='# IPTM6-ZONE-INSERT';
    if ($V['icmp']) {
        if ($wan!=='') {
            $L[]="-A INPUT -i $wan -p ipv6-icmp --icmpv6-type echo-request -m limit --limit 10/sec --limit-burst 20 -j ACCEPT";
            $L[]="-A INPUT -i $wan -p ipv6-icmp --icmpv6-type echo-request -j DROP";
        }
        if ($lan!=='' && $lan!==$wan) $L[]="-A INPUT -i $lan -p ipv6-icmp --icmpv6-type echo-request -j ACCEPT";
    } else $L[]='-A INPUT -p ipv6-icmp --icmpv6-type echo-request -j DROP';
    if (!empty($V['wg_on']) && v_ok('if',(string)$V['wg_if']) && (string)$V['wg_port']!=='' && v_ok('port',(string)$V['wg_port']) && $wan !== '') {
        $wg = $V['wg_if'];
        $L[] = "-A INPUT -i $wan -p udp --dport {$V['wg_port']} -j ACCEPT";
        // No unscoped IPv6 tunnel grants: explicit peer prefix required.
        $peer = (string)($V['wg_prefix']??'');
        if ($peer !== '' && v6_prefixes_ok($peer)) foreach (explode(',',$peer) as $src) {
            if (str_ends_with($src,'/0')) continue;
            if (!empty($V['wg_input'])) $L[] = "-A INPUT -i $wg -s $src -j ACCEPT";
            if ($V['mode']==='router' && !empty($V['wg_lan']) && $lan !== '') foreach (explode(',',$V['lan_prefix']) as $dst) if (!str_ends_with($dst,'/0')) $L[] = "-A FORWARD -i $wg -o $lan -s $src -d $dst -j ACCEPT";
            if (!empty($V['wg_internet']) && $V['mode'] === 'router' && $wan !== '' && $wan !== $wg && $wan !== $lan) $L[] = "-A FORWARD -i $wg -o $wan -s $src -j ACCEPT";
            if(!empty($V['wg_lan_to_vpn']))foreach(explode(',',$V['lan_prefix']) as $net)$L[]="-A FORWARD -i $lan -o $wg -s $net -d $src -j ACCEPT";
        }
    }
    if ($lan !== '' && ($lan !== $wan || $V['mode'] === 'host')) foreach (explode(',',$V['lan_prefix']) as $src) {
        if (str_ends_with($src,'/0')) continue;
        if ($V['ssh']) {
            $base = "-A INPUT -i $lan -s $src -p tcp --dport {$V['ssh_port']} -m conntrack --ctstate NEW --syn";
            if ($V['ssh_rl']) { $L[] = "$base -m recent --name IPTM6-SSH --update --seconds 60 --hitcount 5 -j DROP"; $L[] = "$base -m recent --name IPTM6-SSH --set -j ACCEPT"; }
            else $L[] = "$base -j ACCEPT";
        }
        if ($V['ports'] !== '') foreach (explode(',',$V['ports']) as $port) {
            [$lo,$hi] = array_pad(explode(':',$port,2),2,null); $lo=(int)$lo; $hi=$hi===null?$lo:(int)$hi;
            $ssh=(int)$V['ssh_port']; $ranges=[[$lo,$hi]];
            if ($V['ssh'] && $V['ssh_rl'] && $lo<=$ssh && $ssh<=$hi) $ranges=[[$lo,$ssh-1],[$ssh+1,$hi]];
            foreach ($ranges as [$a,$b]) if ($a<=$b) $L[] = "-A INPUT -i $lan -s $src -p tcp --dport ".($a===$b?(string)$a:$a.':'.$b).' -j ACCEPT';
        }
    }
    if ($V['mode'] === 'router' && $lan !== '' && $wan !== '' && $lan !== $wan) foreach (explode(',',$V['lan_prefix']) as $src) if (!str_ends_with($src,'/0')) $L[] = "-A FORWARD -i $lan -o $wan -s $src -j ACCEPT";
    // All grants/denials after the control marker concern NEW flows only.
    $new=false;foreach ($L as &$row) {if ($row==='# IPTM6-NEW-START') {$new=true;continue;} if ($new && str_starts_with($row,'-A ')) $row=iptm_new_rule($row);}unset($row);
    if ($V['log']) foreach (['INPUT','FORWARD'] as $c) $L[] = "-A $c -m limit --limit 10/min -j LOG --log-prefix \"IPT6-UNMATCHED: \" --log-level 4";
    $L[] = 'COMMIT'; $text=implode("\n",$L)."\n";
    return function_exists('iptm_ipv6_generated_metadata')?iptm_ipv6_generated_metadata($text):$text;
}

function cut40(string $s): string { preg_match('/^.{0,40}/us', $s, $m); return $m[0] ?? ''; }
function zero_skeleton(): string {
    $t = fn($n, $cs) => "*$n\n" . implode('', array_map(fn($c) => ":$c ACCEPT [0:0]\n", $cs)) . "COMMIT\n";
    return "# Creato dalla configurazione guidata di iptables-manager\n" . $t('raw', ['PREROUTING', 'OUTPUT']) . $t('mangle', BUILTIN['mangle']) . $t('filter', BUILTIN['filter']) . $t('nat', BUILTIN['nat']);
}
/** Impostazioni minime per una connessione funzionante e gestibile.
 * Conserva topologia di rete (WAN/LAN/NAT/DNS/WG) da $keep; tutto il resto è base sicura. */
function minimal_settings(array $keep = []): array {
    $S = S_def();
    // topologia / identità di rete
    foreach (['inactive_ifs','inactive_nets','iot_ipset_mac','wan_if', 'lan_if', 'lan_ingress_map', 'external_ifs', 'wan_rfc1918_spoof', 'lan_nets', 'mgmt_nets', 'ui_nets', 'mgmt_ports', 'ssh_acc', 'ssh_nets', 'ssh_acc_port', 'ssh_conn', 'ssh_hits', 'ssh_secs', 'guest_on', 'guest_nets', 'guest_ports', 'guest_allow', 'iso_on', 'iso_nets', 'iot_policies', 'iot_local_ports', 'internet_ifs', 'masq_ifs', 'nat_zone_map', 'host_egress_tcp', 'host_egress_udp', 'host_egress_allow', 'host_egress_tcp6', 'host_egress_udp6', 'host_egress_allow6', 'host_egress_allow_tcp', 'host_egress_allow_udp', 'host_egress_allow_tcp6', 'host_egress_allow_udp6', 'single_nic', 'nat_masq', 'mss', 'dns_redirect', 'dns_ip', 'dot_block', 'dot_except4', 'dot_except6',
              'wg_profiles4', 'wg_cloud4', 'wg_profiles_enabled', 'wg_profiles_direct', 'wg_dns', 'wg_dns_ip', 'wg_on', 'wg_if', 'wg_port', 'wg_input', 'wg_lan', 'wg_net', 'wg_internet', 'wg_local_tcp', 'wg_local_udp', 'wg_fwd_nets', 'wg_fwd_tcp', 'wg_fwd_udp', 'wg_lan_to_vpn', 'drop_chain'] as $k) {
        if (array_key_exists($k, $keep) && $keep[$k] !== '' && $keep[$k] !== null) $S[$k] = $keep[$k];
    }
    // nucleo sempre attivo: SPI, anti-spoof, invalid, drop finale
    foreach (['spi', 'antispoof', 'invalid', 'final_drop', 'icmp_limit'] as $o) $S[$o] = 1;
    $lan = trim((string)($S['lan_nets'] ?? ''));
    $mgmt = iptm_management_nets($S);
    if (!$mgmt || empty($S['mgmt_ports'])) throw new RuntimeException('Reset minimo annullato: configurare reti e porte amministrative valide prima di proseguire. Nessuna apertura globale.');
    $S['mgmt_nets'] = implode(',', $mgmt);
    $S['lockout_on'] = 1;
    $S['svc_in'] = []; // gestione e WireGuard generati dai rispettivi moduli
    // router: NAT se già configurato
    if (!empty($S['nat_masq']) && trim((string)($S['masq_ifs'] ?? $S['wan_if'] ?? '')) === '' && ($S['wan_if'] ?? '') !== '') {
        $S['masq_ifs'] = $S['wan_if'];
    }
    if (!empty($S['nat_masq'])) $S['mss'] = 1;
    // Con NAT attivo i client LAN devono poter uscire: SPI mette FORWARD in DROP e senza
    // lan_out_fwd il MASQUERADE conservato resterebbe inutile (LAN senza Internet dopo il reset).
    if (!empty($S['nat_masq']) && $lan !== '') $S['lan_out_fwd'] = 1;
    // nessuna lista, portscan, stealth, tarpit, custom_opts
    $S['custom_opts'] = [];
    $S['fwd'] = [];
    $S['acl'] = [];
    return $S;
}
