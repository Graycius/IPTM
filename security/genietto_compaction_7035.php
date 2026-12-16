<?php
/** Proof-based plans for compiler-owned, contiguous, side-effect-free rules.
 * Each flag controls a distinct group. A group can contain several sections,
 * but no coverage proof ever crosses a section or a non-modelled rule. */
function iptm_genietto_compaction_catalog():array{
    return [
        'semantic_wg_input4'=>['label'=>'Servizi locali WireGuard','chain'=>'INPUT','sections'=>['wg-peer-grant-input'],'general'=>false],
        'semantic_wg_forward4'=>['label'=>'Inoltro WireGuard','chain'=>'FORWARD','sections'=>['wg-peer-grant-forward'],'general'=>false],
        'semantic_apps4'=>['label'=>'Porte software','chain'=>'INPUT','sections'=>['apps'],'general'=>true],
        'semantic_discovery4'=>['label'=>'Discovery LAN e ICMP','chain'=>'INPUT','sections'=>['coap-mdns','bcast','icmp-lan'],'general'=>true],
        'semantic_services_in4'=>['label'=>'Servizi locali configurati','chain'=>'INPUT','sections'=>['svc-in-a','svc-in-b'],'general'=>true],
        'semantic_services_fw4'=>['label'=>'Servizi di transito configurati','chain'=>'FORWARD','sections'=>['svc-fwd'],'general'=>true],
        'semantic_dns_in4'=>['label'=>'DNS e servizi locali VPN','chain'=>'INPUT','sections'=>['wg-dns-input','wg-services'],'general'=>true],
        'semantic_dns_fw4'=>['label'=>'DNS VPN inoltrato','chain'=>'FORWARD','sections'=>['wg-dns-forward'],'general'=>true],
    ];
}
function iptm_semantic_plain_accept(string $rule,string $chain):?array{
    if(!in_array($chain,['INPUT','FORWARD'],true)||!preg_match('/^-A '.preg_quote($chain,'/').' (.+) -j ACCEPT$/D',$rule,$m))return null;
    // Explicit, closed grammar. No negations, quoted matches, wildcard
    // interfaces, jumps, counters with external side effects or extensions.
    if(!preg_match('/^(?:(?:-i|-o|-s|-d|-p|--ctstate|--sport|--sports|--dport|--dports|--icmp-type|-m) [A-Za-z0-9_.,:\/-]+)(?: (?:-i|-o|-s|-d|-p|--ctstate|--sport|--sports|--dport|--dports|--icmp-type|-m) [A-Za-z0-9_.,:\/-]+)*$/D',$m[1]))return null;
    preg_match_all('/(?:^| )-m ([^ ]+)/',$m[1],$mods);
    if(array_diff($mods[1],['tcp','udp','icmp','conntrack','multiport']))return null;
    $p=iptm_shadow_predicate($m[1]);
    if($p===null||array_diff(array_keys($p),['-i','-o','-s','-d','-p','--ctstate','--sport','--dport','--icmp-type']))return null;
    if(!isset($p['-i'],$p['-s'])||!in_array($p['-p']??null,['tcp','udp','icmp'],true))return null;
    if($p['-p']==='icmp'){if(!isset($p['--icmp-type']))return null;}
    else{
        if(!isset($p['--dport']))return null;
        // Protect management and DHCP, including any covering ranges.
        foreach($p['--dport'] as [$lo,$hi])foreach([22,67,68] as $reserved)if($lo<=$reserved&&$reserved<=$hi)return null;
    }
    foreach(['-i','-o'] as $k)if(isset($p[$k])&&($p[$k][1]||str_ends_with($p[$k][0],'+')))return null;
    foreach(['-s','-d'] as $k)if(isset($p[$k])&&($p[$k][2]!==32||$p[$k][3]))return null;
    return $p;
}
/** Strictly extract complete managed blocks, including the original line
 * positions. Reject repeated/nested tags and ambiguous chain ownership. */
function iptm_genietto_blocks(string $draft):array{
    try{iptm46_index($draft);}catch(Throwable $e){return [];}
    $spec=[];foreach(iptm_genietto_compaction_catalog() as $flag=>$c)foreach($c['sections'] as $id)$spec[$id]=[$flag,$c['chain'],$c['general']];
    $table='';$open=null;$seen=[];$rows=[];
    foreach(explode("\n",$draft) as $i=>$raw){
        $l=trim($raw);
        if(str_starts_with($l,'*')){if($open!==null)return [];$table=substr($l,1);continue;}
        if($l==='COMMIT'){if($open!==null)return [];$table='';continue;}
        if($table!=='filter')continue;
        if(preg_match('/^# >>> IPTM:([^\s]+)(?:\s.*)?$/D',$l,$m)){
            if($open!==null||isset($seen[$m[1]]))return [];
            $open=$m[1];$seen[$open]=true;continue;
        }
        if(preg_match('/^# <<< IPTM:([^\s]+)$/D',$l,$m)){
            if($open!==$m[1])return [];$open=null;continue;
        }
        if($open===null||!isset($spec[$open])||$l===''||str_starts_with($l,'#'))continue;
        [$flag,$chain,$general]=$spec[$open];
        if(!str_starts_with($l,'-A '.$chain.' '))return [];
        $rows[$open]??=['flag'=>$flag,'chain'=>$chain,'general'=>$general,'rules'=>[],'positions'=>[]];
        $rows[$open]['rules'][]=$l;$rows[$open]['positions'][]=$i;
    }
    return $open===null?$rows:[];
}
function iptm_genietto_compaction_plans(string $draft):array{
    $out=[];
    foreach(iptm_genietto_blocks($draft) as $id=>$row){
        $p=iptm_semantic_grant_plan($row['rules'],$row['chain'],$row['general']);
        if($p['limited']||!$p['proofs'])continue;
        $flag=$row['flag'];$out[$flag]??=['proofs'=>[],'blocks'=>[],'limited'=>false];
        foreach($p['proofs'] as $proof){$proof['section']=$id;$out[$flag]['proofs'][]=$proof;}
        $out[$flag]['blocks'][$id]=['positions'=>$row['positions'],'rules'=>$p['rules']];
    }
    return $out;
}
/** Reconstruct only the predicted deletions at their ORIGINAL block
 * positions; do not identify a rule by text globally, since identical text
 * can be present in several different sections with intervening guards. */
function iptm_genietto_expected_compaction(string $before,array $selected):?string{
    $replace=[];$skip=[];$count=0;
    foreach(iptm_genietto_compaction_plans($before) as $flag=>$plan){
        if(!in_array($flag,$selected,true))continue;
        foreach($plan['blocks'] as $b){
            $positions=$b['positions'];$replace[$positions[0]]=$b['rules'];
            foreach($positions as $i)$skip[$i]=true;
        }
        $count+=count($plan['proofs']);
    }
    if(!$count)return null;
    $out=[];foreach(explode("\n",$before) as $i=>$line){
        if(isset($replace[$i]))array_push($out,...$replace[$i]);
        if(!isset($skip[$i]))$out[]=$line;
    }
    return implode("\n",$out);
}
function iptm_genietto_compile_compaction(array $sections,array $S):array{
    // Called after Docker policy construction: inherited service semantics
    // must not change merely because a redundant INPUT rule is removed.
    $lookup=[];foreach(iptm_genietto_compaction_catalog() as $flag=>$spec){
        if(!$spec['general']||($S[$flag]??0)!==1)continue;
        foreach($spec['sections'] as $id)$lookup[$id]=$spec;
    }
    foreach($sections as &$s){
        $spec=$lookup[$s['id']??'']??null;
        if($spec===null||($s['t']??'')!=='filter'||($s['c']??'')!==$spec['chain'])continue;
        $s['rules']=iptm_semantic_grant_plan($s['rules'],$spec['chain'],true)['rules'];
    }unset($s);
    return $sections;
}
