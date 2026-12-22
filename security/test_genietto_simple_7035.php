<?php
/** Offline workspace/preview regression. No live firewall calls or private data. */
require __DIR__.'/../modules/03_rule_generation.php';
$GLOBALS['_Sc']=[];  // settings cache provided by the web bootstrap
require __DIR__.'/../modules/42_policy_review.php';
require __DIR__.'/../modules/26_health_dns_qos_pages.php';
function h($v){return htmlspecialchars((string)$v,ENT_QUOTES|ENT_SUBSTITUTE,'UTF-8');}
function fh($v){return '';}
function priv($op,...$args){return [1,'','fixture denied'];}
function iptm_performance_snapshot($s){return ['ok'=>false];}
function iptm_view_probe($s,$a,$input=null){return ['ok'=>false];}
function check_simple($x,$message){if(!$x)throw new RuntimeException($message);}
$_SESSION=['role'=>'admin'];$_GET=['genietto_audit'=>'1'];
$head="*filter\n:INPUT DROP [0:0]\n:FORWARD DROP [0:0]\n:OUTPUT ACCEPT [0:0]\n:GUARD - [0:0]\n-A FORWARD -j GUARD\n";
$tail="-A GUARD -s 198.51.100.0/24 -j DROP\nCOMMIT\n";
$catalog=iptm_genietto_compaction_catalog();$keys=array_keys($catalog);check_simple(count($keys)===8,'eight groups');
$build=static function(array $selected)use($head,$tail,$catalog):string{
    $s=$head;$n=0;
    foreach($catalog as $flag=>$c){
        $id=$c['sections'][0];$port=8000+10*$n++;$chain=$c['chain'];
        $prefix="-A $chain -i bond9 -s ";
        $a=$prefix.($c['general']?'192.0.2.2/32':'192.0.2.2/32 -m conntrack --ctstate NEW')." -p tcp --dport $port -j ACCEPT";
        $b=$prefix.($c['general']?'192.0.2.0/24':'192.0.2.2/32 -m conntrack --ctstate NEW')." -p tcp --dport $port:".($port+1)." -j ACCEPT";
        $s.="# >>> IPTM:$id - test\n".implode("\n",in_array($flag,$selected,true)?[$b]:[$a,$b])."\n# <<< IPTM:$id\n";
    }
    return $s.$tail;
};
$before=$build([]);check_simple(count(iptm_genietto_semantic_options($before))===8,'proof per group');
for($mask=1;$mask<256;$mask++){
    $sel=[];foreach($keys as $i=>$f)if($mask&(1<<$i))$sel[]=$f;
    $after=$build($sel);check_simple(iptm_genietto_semantic_verify($before,$after,$sel),'selection '.$mask);
    check_simple(!iptm_genietto_semantic_verify($before,str_replace(':INPUT DROP',':INPUT ACCEPT',$after),$sel),'reject policy drift '.$mask);
}
$S=['spi'=>0,'invalid'=>0,'lockout_on'=>1,'final_drop'=>0,'antispoof'=>0,'ssh_limit'=>0,'icmp_limit'=>1];
$html=iptm_genietto_full_audit_ui($before,$S);
check_simple(substr_count($html,'id="genietto-semantic"')===1&&substr_count($html,'id="genietto-review"')===1,'one of each selection panel');
check_simple(strpos($html,'id="genietto-semantic"')<strpos($html,'Copertura effettiva'),'proposals precede technical details');
check_simple(substr_count($html,' checked>')===8,'only proven groups prechecked');
check_simple(!preg_match('/name="review_groups\[\]"[^>]*checked/',$html),'review options unchecked');
check_simple(str_contains($html,'non disponibile / non verificato'),'unavailable evidence remains visible');
$diff=iptm_genietto_review_diff($before,$build($keys));check_simple($diff['available']&&$diff['changed']===2,'ordered diff');
foreach($diff['rows'] as $row)check_simple(strlen($row['before_order'])>strlen($row['after_order']),'complete order before/after');
$long="*filter\n:INPUT DROP [0:0]\n:FORWARD DROP [0:0]\n:OUTPUT ACCEPT [0:0]\n".str_repeat('-A INPUT -m comment --comment "'.str_repeat('a',180).'" -j ACCEPT'."\n",1400)."COMMIT\n";
check_simple(!iptm_genietto_review_diff($long,str_replace('-j ACCEPT','-j DROP',$long))['available'],'oversize comparison fails closed');
echo "Simplified workspace, 255 nonempty proof combinations, ordered diff and fail-closed bounds passed\n";
