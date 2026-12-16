<?php
/** Only compiler-owned, late IPv4 WireGuard ACCEPTs are eligible for
 * automatic recommendation. Early ceilings and all other policy stay intact.
 * No I/O, no model-generated commands, no firewall application.
 */
function iptm_semantic_grant_predicate(string $rule,string $chain): ?array {
    if(!in_array($chain,['INPUT','FORWARD'],true)||
       !preg_match('/^-A '.preg_quote($chain,'/').' (.+) -j ACCEPT$/D',$rule,$m))return null;
    // The existing shadow parser is deliberately restricted further here.
    // No comments, IPSet, negation, flags, dynamic extensions or opaque matches.
    if(!preg_match('/^(?:(?:-i|-o|-s|-d|-p|--ctstate|--dport|--dports|-m) [A-Za-z0-9_.,:\/-]+)(?: (?:-i|-o|-s|-d|-p|--ctstate|--dport|--dports|-m) [A-Za-z0-9_.,:\/-]+)*$/D',$m[1]))return null;
    $p=iptm_shadow_predicate($m[1]);
    if($p===null||array_diff(array_keys($p),['-i','-o','-s','-d','-p','--ctstate','--dport']))return null;
    if(($p['--ctstate']??null)!==['NEW']||!in_array($p['-p']??null,['tcp','udp'],true)||!isset($p['--dport'],$p['-s'],$p['-i']))return null;
    foreach(['-s','-d'] as $k)if(isset($p[$k])&&($p[$k][2]!==32||$p[$k][3]))return null;
    foreach(['-i','-o'] as $k)if(isset($p[$k])&&($p[$k][1]||str_ends_with($p[$k][0],'+')))return null;
    return $p;
}
/** Within a contiguous run of plain ACCEPTs only, a covering rule can
 * safely replace a narrower one. Iterate survivors, so a deleted rule is
 * never used as proof. Preserve order and every opaque barrier.
 */
function iptm_semantic_grant_plan(array $rules,string $chain): array {
    $out=[];$proofs=[];$run=[];$budget=16000;
    if(count($rules)>512)return ['rules'=>$rules,'proofs'=>[],'limited'=>true];
    $flush=static function()use(&$run,&$out,&$proofs,&$budget):void{
        $keep=[];
        foreach($run as $i=>[$raw,$p])$keep[$i]=true;
        foreach($run as $i=>[$raw,$p]){
            if(!$keep[$i])continue;
            foreach($run as $j=>[$cover,$wide]){
                if(--$budget<0)break 2;
                if($i===$j||!$keep[$j]||!iptm_shadow_covers($wide,$p))continue;
                // Equivalent predicates: keep the first occurrence.
                if(iptm_shadow_covers($p,$wide)&&$j>$i)continue;
                $keep[$i]=false;$proofs[]=['removed'=>$raw,'covered_by'=>$cover];break;
            }
        }
        foreach($run as $i=>[$raw,$p])if($keep[$i])$out[]=$raw;
        $run=[];
    };
    foreach($rules as $rule){
        $p=is_string($rule)?iptm_semantic_grant_predicate($rule,$chain):null;
        if($p===null){$flush();$out[]=$rule;}else $run[]=[$rule,$p];
    }
    $flush();
    // Resolve proof chains to a retained rule; no dangling proof references.
    foreach($proofs as &$proof){
        $p=iptm_semantic_grant_predicate($proof['removed'],$chain);$ok=false;
        foreach($out as $r)if($r===$proof['covered_by']){$ok=true;break;}
        if(!$ok){foreach($out as $r){$wide=is_string($r)?iptm_semantic_grant_predicate($r,$chain):null;if($wide!==null&&iptm_shadow_covers($wide,$p)){$proof['covered_by']=$r;$ok=true;break;}}}
        if(!$ok)return ['rules'=>$rules,'proofs'=>[],'limited'=>true];
    }unset($proof);
    if($budget<0)return ['rules'=>$rules,'proofs'=>[],'limited'=>true];
    return ['rules'=>$out,'proofs'=>$proofs,'limited'=>false];
}
function iptm_semantic_grant_flags():array{return ['semantic_wg_input4'=>'INPUT','semantic_wg_forward4'=>'FORWARD'];}
/** Accept only canonical managed block, active plain rules and normal comments.
 * The actual candidate is checked against the entire indexed ruleset in preflight.
 */
function iptm_semantic_draft_grants(string $draft):array{
    if(strlen($draft)>1048576||substr_count($draft,"\n")>6000)return [];
    $table='';$open=null;$rows=[];$seen=[];
    foreach(explode("\n",$draft) as $raw){
        $line=trim($raw);
        if(str_starts_with($line,'*')){if($open!==null)return [];$table=substr($line,1);continue;}
        if($line==='COMMIT'){if($open!==null)return [];$table='';continue;}
        if($table!=='filter')continue;
        if(preg_match('/^# >>> IPTM:([^\s]+)(?:\s.*)?$/D',$line,$m)){
            if($open!==null||isset($seen[$m[1]]))return [];
            $open=$m[1];$seen[$open]=true;continue;
        }
        if(preg_match('/^# <<< IPTM:([^\s]+)$/D',$line,$m)){
            if($open!==$m[1])return [];$open=null;continue;
        }
        $chain=match($open){'wg-peer-grant-input'=>'INPUT','wg-peer-grant-forward'=>'FORWARD',default=>null};
        if($chain===null||$line===''||str_starts_with($line,'#'))continue;
        if(!str_starts_with($line,'-A '.$chain.' '))return [];
        $rows[$chain][]=$line;
    }
    return $open===null?$rows:[];
}
function iptm_genietto_semantic_options(string $draft):array{
    $rows=iptm_semantic_draft_grants($draft);$out=[];
    foreach(iptm_semantic_grant_flags() as $flag=>$chain){
        $plan=iptm_semantic_grant_plan($rows[$chain]??[],$chain);
        if($plan['proofs']&&!$plan['limited'])$out[$flag]=$plan;
    }
    return $out;
}
/** Compare every table, chain, policy and rule with the exact predicted
 * deletion from the current managed grant blocks. Reject any unrelated
 * regeneration drift, including other flags, manual rules and runtime hooks.
 */
function iptm_genietto_semantic_verify(string $before,string $after,array $selected):bool{
    try{$base=iptm46_index($before);$actual=iptm46_index($after);}catch(Throwable $e){return false;}
    $plans=iptm_genietto_semantic_options($before);$total=0;
    foreach(iptm_semantic_grant_flags() as $flag=>$chain){
        if(!in_array($flag,$selected,true))continue;
        if(!isset($plans[$flag]))continue; // Already-enabled flag without new deletions.
        foreach($plans[$flag]['proofs'] as $proof){
            $rows=&$base['filter'][$chain]['rules'];
            // Ambiguous identical text elsewhere in the chain: refuse.
            $found=array_keys($rows,$proof['removed'],true);
            if(count($found)!==1)return false;
            array_splice($rows,$found[0],1);unset($rows);$total++;
        }
    }
    return $total>0&&$base===$actual;
}
function iptm_genietto_semantic_ui(string $draft,array $S):string{
    $plans=iptm_genietto_semantic_options($draft);
    $out='<section class="card" id="genietto-semantic"><h3>Genietto · Ridondanze semantiche IPv4</h3><p>Analisi statica della bozza: solo autorizzazioni WireGuard generate e senza effetti collaterali, con prova di inclusione. Le guardie iniziali, DNS, IoT, Docker, blacklist e regole manuali restano intatte. I contatori delle regole eliminate cambieranno.</p>';
    if(!$plans)return $out.'<p>Nessuna ottimizzazione preselezionabile nel perimetro verificato. Le altre segnalazioni restano consultive. <a href="?p=rulesaudit#iptm-policy-review">Revisione completa</a>.</p></section>';
    if(($_SESSION['role']??'viewer')!=='admin')return $out.'<p>Preparazione riservata agli amministratori.</p></section>';
    $out.='<form method="post">'.fh('p=health').'<input type="hidden" name="action" value="health_policy_preview"><input type="hidden" name="preset" value="genietto"><input type="hidden" name="semantic_sha" value="'.h(hash('sha256',$draft)).'">';
    foreach($plans as $flag=>$plan){
        $label=$flag==='semantic_wg_input4'?'Servizi locali WireGuard':'Inoltro WireGuard';
        $out.='<p><label><input type="checkbox" name="semantic_flags[]" value="'.h($flag).'" checked> '.h($label).' · '.count($plan['proofs']).' regole ridondanti</label></p><details><summary>Regole e prova di copertura</summary>';
        foreach($plan['proofs'] as $p)$out.='<p>Rimuovere <code>'.h($p['removed']).'</code><br>Coperta da <code>'.h($p['covered_by']).'</code></p>';
        $out.='</details>';
    }
    return $out.'<p>Genietto preseleziona solo le proposte dimostrabili. Deseleziona liberamente. Nessun caricamento nel kernel: prepara il preflight, verifica e avvia separatamente il trial protetto.</p><button class="g" type="submit">Prepara bozza verificata</button></form></section>';
}
