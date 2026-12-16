<?php
/** Genietto deep rule review: bounded deterministic analysis, no mutations.
 * Only explicit compiler-owned sections may be compacted; all other findings
 * are advisory. Runtime observations never authorize a policy change.
 */
function iptm_genietto_audit_groups(): array {
    return [
        'semantic_services4'=>['label'=>'Servizi locali e transito','sections'=>['svc-in-a'=>['INPUT','ACCEPT'],'svc-in-b'=>['INPUT','ACCEPT'],'svc-fwd'=>['FORWARD','ACCEPT'],'apps'=>['INPUT','ACCEPT']]],
        'semantic_discovery4'=>['label'=>'Discovery e diagnostica LAN','sections'=>['coap-mdns'=>['INPUT','ACCEPT'],'icmp-lan'=>['INPUT','ACCEPT']]],
        'semantic_egress4'=>['label'=>'Eccezioni di uscita IPv4','sections'=>['egress-local'=>['IPTM-EGRESS','RETURN'],'smtp-exempt'=>['IPTM-SMTP','RETURN'],'wg-internet-local'=>['IPTM-WG-INET','RETURN']]],
    ];
}
function iptm_genietto_audit_flags():array {
    return array_fill_keys(array_merge(array_keys(iptm_semantic_grant_flags()),array_keys(iptm_genietto_audit_groups())),true);
}
/** Deliberately strict: no stateful extension, negation, counters, jumps,
 * target parameters, IPSet, comments or unknown syntax. For TCP/UDP ports
 * use only exact validated positive ranges; NEW/ESTABLISHED are ordinary
 * read-only conntrack predicates. No hypothesis about route or set contents.
 */
function iptm_genietto_plain_predicate(string $rule,string $chain,string $target):?array {
    if(!in_array($target,['ACCEPT','RETURN'],true)||!preg_match('/^-A '.preg_quote($chain,'/').'(?: (.*))? -j '.preg_quote($target,'/').'$/D',$rule,$m))return null;
    $body=trim($m[1]??'');
    if($body===''||!preg_match('/^(?:(?:-i|-o|-s|-d|-p|--ctstate|--sport|--sports|--dport|--dports|--icmp-type|-m) [A-Za-z0-9_.,:\/-]+)(?: (?:-i|-o|-s|-d|-p|--ctstate|--sport|--sports|--dport|--dports|--icmp-type|-m) [A-Za-z0-9_.,:\/-]+)*$/D',$body))return null;
    preg_match_all('/(?:^| )-m ([^ ]+)/',$body,$mods);
    if(array_diff($mods[1],['tcp','udp','icmp','conntrack','multiport']))return null;
    $p=iptm_shadow_predicate($body);
    if($p===null||array_diff(array_keys($p),['-i','-o','-s','-d','-p','--ctstate','--sport','--dport','--icmp-type']))return null;
    if(isset($p['-p'])&&!in_array($p['-p'],['tcp','udp','icmp'],true))return null;
    foreach(['-s','-d'] as $k)if(isset($p[$k])&&($p[$k][2]!==32||$p[$k][3]))return null;
    foreach(['-i','-o'] as $k)if(isset($p[$k])&&($p[$k][1]||str_ends_with($p[$k][0],'+')))return null;
    // Do not infer cross-protocol permission or unscoped service grants.
    if($target==='ACCEPT'&&(!isset($p['-p'],$p['-i'],$p['-s'])||($p['-p']!=='icmp'&&!isset($p['--dport']))))return null;
    if($target==='RETURN'&&(!isset($p['-s'])&&!isset($p['-d'])))return null;
    return $p;
}
/** Remove only predicates covered by a surviving same-verdict rule in the
 * same contiguous run. Opaque lines split runs. No new rule is synthesized.
 * Fail closed on a finite comparison budget; equivalent counters may change.
 */
function iptm_genietto_compact_block(array $rules,string $chain,string $target):array {
    $fail=['rules'=>$rules,'proofs'=>[],'limited'=>true];
    if(count($rules)>256)return $fail;
    $out=[];$run=[];$proofs=[];$budget=8192;
    $flush=static function()use(&$run,&$out,&$proofs,&$budget):void{
        $keep=array_fill_keys(array_keys($run),true);
        foreach($run as $i=>[$raw,$pred]){
            if(!$keep[$i])continue;
            foreach($run as $j=>[$cover,$wide]){
                if(--$budget<0)break 2;
                if($i===$j||!$keep[$j]||!iptm_shadow_covers($wide,$pred))continue;
                if($j>$i&&iptm_shadow_covers($pred,$wide))continue;
                $keep[$i]=false;break;
            }
        }
        foreach($run as $i=>[$raw,$pred]){
            if($keep[$i]){$out[]=$raw;continue;}
            $found=false;
            foreach($run as $j=>[$cover,$wide]){
                if(--$budget<0)break;
                if($keep[$j]&&iptm_shadow_covers($wide,$pred)){$proofs[]=['removed'=>$raw,'covered_by'=>$cover];$found=true;break;}
            }
            if(!$found){$budget=-1;break;}
        }
        $run=[];
    };
    foreach($rules as $rule){
        if($budget<0)return $fail;
        $p=is_string($rule)?iptm_genietto_plain_predicate($rule,$chain,$target):null;
        if($p===null){$flush();$out[]=$rule;}else $run[]=[$rule,$p];
    }
    $flush();
    if($budget<0)return $fail;
    foreach($proofs as &$p){$p['table']='filter';$p['chain']=$chain;}unset($p);
    return ['rules'=>$out,'proofs'=>$proofs,'limited'=>false];
}
function iptm_genietto_compact_sections(array $sections,array $settings):array {
    foreach(iptm_genietto_audit_groups() as $flag=>$g){
        if(($settings[$flag]??0)!==1)continue;
        foreach($sections as &$sec){
            $spec=$g['sections'][$sec['id']??'']??null;
            if($spec===null||($sec['t']??'')!=='filter'||($sec['c']??'')!==$spec[0])continue;
            $p=iptm_genietto_compact_block($sec['rules'],$spec[0],$spec[1]);
            if(!$p['limited'])$sec['rules']=$p['rules'];
        }unset($sec);
    }
    return $sections;
}
/** Parse the exact currently reviewed draft, retaining section ownership.
 * All groups must have unambiguous markers and expected chain declarations.
 * The whole-rule-set comparison at preflight rejects drift from regeneration.
 */
function iptm_genietto_extra_options(string $draft):array{
    try{iptm46_index($draft);}catch(Throwable $e){return [];}
    $groups=iptm_genietto_audit_groups();$lookup=[];
    foreach($groups as $flag=>$g)foreach($g['sections'] as $id=>$spec)$lookup[$id]=[$flag,$spec[0],$spec[1]];
    $table='';$open=null;$rows=[];$seen=[];$bad=[];$plans=[];
    foreach(explode("\n",$draft) as $raw){
        $l=trim($raw);
        if(str_starts_with($l,'*')){if($open!==null)return [];$table=substr($l,1);continue;}
        if($l==='COMMIT'){if($open!==null)return [];$table='';continue;}
        if($table!=='filter')continue;
        if(preg_match('/^# >>> IPTM:([^\s]+)(?:\s.*)?$/D',$l,$m)){
            if($open!==null||isset($seen[$m[1]]))return [];
            $open=$m[1];$seen[$open]=true;$rows=[];continue;
        }
        if(preg_match('/^# <<< IPTM:([^\s]+)$/D',$l,$m)){
            if($open!==$m[1])return [];
            if(isset($lookup[$open])){
                [$flag,$chain,$target]=$lookup[$open];
                if(isset($bad[$open])){$bad[$flag]=true;}
                else{
                    $p=iptm_genietto_compact_block($rows,$chain,$target);
                    if($p['limited'])$bad[$flag]=true;
                    foreach($p['proofs'] as $proof){$proof['section']=$open;$plans[$flag]['proofs'][]=$proof;}
                }
            }
            $open=null;continue;
        }
        if($open===null||!isset($lookup[$open])||$l==='')continue;
        // Rule-ID comments have no packet semantics. Any other comment
        // inside a generated block is a barrier also in the compiler IR.
        if(str_starts_with($l,'# IPTM-RULE-ID:'))continue;
        if(str_starts_with($l,'#')){$rows[]=$l;continue;}
        if(!str_starts_with($l,'-A '.$lookup[$open][1].' ')){$bad[$open]=true;continue;}
        $rows[]=$l;
    }
    if($open!==null)return [];
    foreach(array_keys($groups) as $flag)if(isset($bad[$flag])||empty($plans[$flag]['proofs']))unset($plans[$flag]);
    return $plans;
}
function iptm_genietto_audit_label(string $flag):string{
    return match($flag){
        'semantic_wg_input4'=>'Servizi locali WireGuard',
        'semantic_wg_forward4'=>'Inoltro WireGuard',
        default=>iptm_genietto_audit_groups()[$flag]['label']??$flag
    };
}

/** Reconstruct the expected ruleset by section position, rather than deleting
 * by raw text globally. This supports identical rules in two different
 * sections without touching a manual or protected occurrence.
 */
function iptm_genietto_expected_draft(string $draft,array $selected):?array{
    try{$base=iptm46_index($draft);}catch(Throwable $e){return null;}
    $plans=iptm_genietto_semantic_options($draft);$lookup=[];
    foreach(iptm_semantic_grant_flags() as $flag=>$chain)$lookup['wg-peer-grant-'.strtolower($chain)]=[$flag,$chain,'WG'];
    foreach(iptm_genietto_audit_groups() as $flag=>$group)foreach($group['sections'] as $id=>$spec)$lookup[$id]=[$flag,$spec[0],$spec[1]];
    $out=[];$table='';$open=null;$rows=[];$active=null;$total=0;$seen=[];
    foreach(explode("\n",$draft) as $raw){
        $l=trim($raw);
        if(str_starts_with($l,'*')){if($open!==null)return null;$table=substr($l,1);$out[]=$raw;continue;}
        if($l==='COMMIT'){if($open!==null)return null;$table='';$out[]=$raw;continue;}
        if($table!=='filter'){$out[]=$raw;continue;}
        if(preg_match('/^# >>> IPTM:([^\s]+)(?:\s.*)?$/D',$l,$m)){
            if($open!==null||isset($seen[$m[1]]))return null;
            $open=$m[1];$seen[$open]=true;$rows=[];$active=$lookup[$open]??null;
            if($active!==null&&(!in_array($active[0],$selected,true)||!isset($plans[$active[0]])))$active=null;
            $out[]=$raw;continue;
        }
        if(preg_match('/^# <<< IPTM:([^\s]+)$/D',$l,$m)){
            if($open!==$m[1])return null;
            if($active!==null){
                [$flag,$chain,$target]=$active;
                $p=$target==='WG'?iptm_semantic_grant_plan($rows,$chain):iptm_genietto_compact_block($rows,$chain,$target);
                if($p['limited'])return null;
                $total+=count($p['proofs']);array_push($out,...$p['rules']);
            }
            $open=null;$active=null;$out[]=$raw;continue;
        }
        if($active===null){$out[]=$raw;continue;}
        if($l===''||str_starts_with($l,'# IPTM-RULE-ID:'))continue;
        if(str_starts_with($l,'#')){if($active[2]!=='WG')$rows[]=$l;continue;}
        if(!str_starts_with($l,'-A '.$active[1].' '))return null;
        $rows[]=$l;
    }
    if($open!==null||$total===0)return null;
    try{return iptm46_index(implode("\n",$out));}catch(Throwable $e){return null;}
}
