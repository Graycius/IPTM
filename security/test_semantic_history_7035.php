<?php
/** Offline regression for private operator-provided IPv4 iptables-save exports.
 * Only counts/status are emitted. Never reads the live kernel or invokes a
 * privileged helper. Pass input files explicitly; keep them out of Git.
 */
require __DIR__.'/../modules/42_policy_review.php';
function historical_rule_count(array $tables):int{
    $n=0;foreach($tables as $chains)foreach($chains as $chain)$n+=count($chain['rules']);return $n;
}
function historical_check(string $draft):array{
    $base=iptm46_index($draft);
    $audit=iptm_shadow_analysis($draft);
    $plans=iptm_genietto_semantic_options($draft);
    $count=historical_rule_count($base);
    $report=['before'=>$count,'after'=>$count,'filter_seen'=>$audit['seen'],'modeled'=>$audit['modeled'],
        'skipped'=>$audit['skipped'],'symbolic'=>$audit['symbolic'],'limited'=>$audit['limited'],
        'findings'=>array_count_values(array_column($audit['pairs'],3)),'union'=>count($audit['union_proofs']),
        'selected'=>array_map(fn($p)=>count($p['proofs']),$plans),'verifier'=>'not_applicable'];
    if(!$plans)return $report;
    $remove=[];
    foreach($plans as $flag=>$p)foreach($p['proofs'] as $x)$remove[$flag][$x['removed']]=($remove[$flag][$x['removed']]??0)+1;
    $sectionFlags=[];
    foreach(iptm_genietto_compaction_catalog() as $flag=>$spec)
        foreach($spec['sections'] as $section)$sectionFlags[$section]=$flag;
    $out=[];$block=null;
    foreach(explode("\n",$draft) as $line){
        $trim=trim($line);
        if(preg_match('/^# >>> IPTM:([^\s]+)(?:\s.*)?$/D',$trim,$m))
            $block=$sectionFlags[$m[1]]??null;
        if(str_starts_with($trim,'# <<< IPTM:'))$block=null;
        if($block!==null&&($remove[$block][$trim]??0)>0){
            $remove[$block][$trim]--;
            if($out&&str_starts_with(end($out),'# IPTM-RULE-ID:'))array_pop($out);
            continue;
        }
        $out[]=$line;
    }
    $candidate=implode("\n",$out);$after=iptm46_index($candidate);
    $selected=array_keys($plans);
    $report['after']=historical_rule_count($after);
    $report['verifier']=iptm_genietto_semantic_verify($draft,$candidate,$selected)?'pass':'blocked';
    $report['idempotent']=iptm_genietto_semantic_options($candidate)===[];
    $report['unselected_blocked']=!iptm_genietto_semantic_verify($draft,$candidate,[]);
    $tampered=preg_replace_callback('/(\*filter\n(?:(?!COMMIT\n)[^\n]*\n)*?):INPUT (ACCEPT|DROP) /',
        fn($m)=>$m[1].':INPUT '.($m[2]==='DROP'?'ACCEPT':'DROP').' ',$candidate,1);
    $report['policy_drift_blocked']=is_string($tampered)&&$tampered!==$candidate&&!iptm_genietto_semantic_verify($draft,$tampered,$selected);
    $report['other_tables_identical']=array_diff_key($base,['filter'=>1])===array_diff_key($after,['filter'=>1]);
    $report['other_filter_chains_identical']=true;
    foreach($base['filter'] as $c=>$r)if(!in_array($c,['INPUT','FORWARD'],true)&&$r!==($after['filter'][$c]??null))$report['other_filter_chains_identical']=false;
    $report['guard_tamper_blocked']=null;
    foreach($after['filter'] as $c=>$r)if(!in_array($c,['INPUT','FORWARD','OUTPUT'],true)&&$r['rules']){
        $tamper=preg_replace('/^'.preg_quote($r['rules'][0],'/').'$/m','# regression-only deletion',$candidate,1);
        if(is_string($tamper)&&$tamper!==$candidate){$report['guard_tamper_blocked']=!iptm_genietto_semantic_verify($draft,$tamper,$selected);break;}
    }
    return $report;
}
if(PHP_SAPI!=='cli'||$argc<2){fwrite(STDERR,"Usage: php security/test_semantic_history_7035.php FILE [FILE...]\n");exit(2);}
$failed=false;
foreach(array_slice($argv,1) as $i=>$path){
    $result=['case'=>$i+1];
    try{
        if(!is_file($path)||filesize($path)>2097152)throw new RuntimeException('Input unavailable or too large');
        $original=file_get_contents($path);if(!is_string($original))throw new RuntimeException('Read failed');
        $lines=preg_split('/\r?\n/',$original);$first=null;$last=null;
        foreach($lines as $n=>$line){$line=trim($line);if($first===null&&preg_match('/^\*(raw|mangle|filter|nat|security)$/D',$line))$first=$n;if($line==='COMMIT')$last=$n;}
        if($first===null||$last===null||$last<$first)throw new RuntimeException('No complete table');
        $result+=historical_check(implode("\n",array_slice($lines,$first,$last-$first+1))."\n");
        $result['input_unchanged']=file_get_contents($path)===$original;
        foreach(['idempotent','unselected_blocked','policy_drift_blocked','other_tables_identical','other_filter_chains_identical','guard_tamper_blocked','input_unchanged'] as $flag)
            if(($result[$flag]??null)===false)$failed=true;
        if($result['verifier']==='blocked')$failed=true;
    }catch(Throwable $e){$result['error']='Input rejected by structural checks';$failed=true;}
    echo json_encode($result,JSON_THROW_ON_ERROR|JSON_UNESCAPED_UNICODE)."\n";
}
exit($failed?1:0);
