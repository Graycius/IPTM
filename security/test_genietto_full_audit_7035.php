<?php
/** Synthetic exhaustive selection combinations, not a claim of exhaustive
 * traffic/topology coverage. No host commands or live policy changes. */
function sys_ifaces():array{return ['bond9'=>['192.168.50.1/24'],'wg9'=>['10.77.0.1/24']];}
function h($v):string{return htmlspecialchars((string)$v,ENT_QUOTES|ENT_SUBSTITUTE,'UTF-8');}
function fh($v):string{return '';}
require __DIR__.'/../modules/03_rule_generation.php';
require __DIR__.'/../modules/42_policy_review.php';
require __DIR__.'/../modules/26_health_dns_qos_pages.php';
$GLOBALS['_Sc']=[];  // settings cache provided by the web bootstrap
function verify($ok,$msg){if(!$ok)throw new RuntimeException($msg);}
$catalog=iptm_genietto_compaction_catalog();$keys=array_keys($catalog);verify(count($keys)===8,'eight independent optimization groups');
$header="*filter\n:INPUT DROP [0:0]\n:FORWARD DROP [0:0]\n:OUTPUT ACCEPT [0:0]\n:GUARD - [0:0]\n-A FORWARD -i wg9 -j GUARD\n";
$guard="-A GUARD -d 10.0.0.0/8 -j DROP\n";
$tail=$guard."COMMIT\n*nat\n:PREROUTING ACCEPT [0:0]\n:POSTROUTING ACCEPT [0:0]\n:OUTPUT ACCEPT [0:0]\n:INPUT ACCEPT [0:0]\n-A PREROUTING -i bond9 -p tcp --dport 8080 -j DNAT --to-destination 192.168.50.10:80\n-A PREROUTING -i bond9 -s 192.168.50.2/32 -p tcp --dport 8080 -j DNAT --to-destination 192.168.50.11:80\nCOMMIT\n";
$blocks=[];$sections=[];
foreach($catalog as $flag=>$c){
    $port=8000+count($blocks)*10;$chain=$c['chain'];$section=$c['sections'][0];
    $prefix="-A $chain -i ".($c['general']?'bond9':'wg9')." -s ";
    $a=$prefix.($c['general']?'192.168.50.2/32':'10.77.0.2/32 -m conntrack --ctstate NEW')." -p tcp --dport $port -j ACCEPT";
    $b=$prefix.($c['general']?'192.168.50.0/24':'10.77.0.2/32 -m conntrack --ctstate NEW')." -p tcp --dport $port:".($port+1)." -j ACCEPT";
    $blocks[$flag]=['section'=>$section,'rules'=>[$a,$b]];
    $sections[]=['id'=>$section,'t'=>'filter','c'=>$chain,'rules'=>[$a,$b]];
}
$build=static function(array $selected)use($header,$tail,$blocks):string{
    $s=$header;foreach($blocks as $flag=>$b)$s.='# >>> IPTM:'.$b['section']." - test\n".implode("\n",in_array($flag,$selected,true)?[$b['rules'][1]]:$b['rules'])."\n# <<< IPTM:".$b['section']."\n";
    return $s.$tail;
};
$before=$build([]);verify(count(iptm_genietto_semantic_options($before))===8,'each group has a proof');
for($mask=0;$mask<256;$mask++){
    $selected=[];$S=[];foreach($keys as $i=>$flag){$S[$flag]=($mask>>$i)&1;if($S[$flag])$selected[]=$flag;}
    $candidate=$build($selected);
    verify(iptm_genietto_semantic_verify($before,$candidate,$selected)===($mask!==0),'combination '.$mask);
    if($mask!==0)verify(!iptm_genietto_semantic_verify($before,str_replace($guard,'',$candidate),$selected),'guard tampering '.$mask);
    $compiled=iptm_genietto_compile_compaction($sections,$S);
    $expected=$sections;
    foreach($expected as $i=>&$section){$flag=$keys[$i];if($catalog[$flag]['general']&&$S[$flag])$section['rules']=[$sections[$i]['rules'][1]];}
    unset($section);
    verify($compiled===$expected,'complete compiler section identity and rules for selection '.$mask);
}
$local=$blocks['semantic_apps4']['rules'];
foreach(['-A INPUT -j DROP','-A INPUT -m recent --name test --set -j ACCEPT','-A INPUT -m set --match-set x src -j ACCEPT'] as $barrier)
    verify(iptm_semantic_grant_plan([$local[0],$barrier,$local[1]],'INPUT',true)['rules']===[$local[0],$barrier,$local[1]],'opaque barrier');
$ssh='-A INPUT -i bond9 -s 192.168.50.0/24 -p tcp --dport 22 -j ACCEPT';
verify(iptm_semantic_grant_plan([$ssh,$ssh],'INPUT',true)['proofs']===[],'protected SSH');
$duplicate=$header."# >>> IPTM:apps - test\n".$local[0]."\n".$local[0]."\n# <<< IPTM:apps\n".$local[0]."\n".$tail;
$expected=$header."# >>> IPTM:apps - test\n".$local[0]."\n# <<< IPTM:apps\n".$local[0]."\n".$tail;
verify(iptm_genietto_semantic_verify($duplicate,$expected,['semantic_apps4']),'duplicate in managed block, manual copy preserved');
$S=['spi'=>0,'invalid'=>0,'lockout_on'=>1,'final_drop'=>0,'antispoof'=>0,'ssh_limit'=>0,'icmp_limit'=>1,'single_nic'=>1,'wan_if'=>'bond9','lan_if'=>'bond9','lan_nets'=>'192.168.50.0/24','quic_block'=>1];
$catalogReview=iptm_genietto_review_catalog($S);verify(isset($catalogReview['stateful'],$catalogReview['antispoof'])&&!isset($catalogReview['icmp_limit']),'only disabled known protection proposals');
$plan=iptm_genietto_review_select(['stateful','antispoof'],$S);verify($plan['flags']===['spi','invalid','antispoof'],'explicit aggregate flags');
try{iptm_genietto_review_select(['inject-command'],$S);throw new LogicException('unexpected accepted');}catch(RuntimeException $e){}
$after=$S;$after['spi']=1;$after['invalid']=1;$after['antispoof']=1;
$sel=['spi','invalid','antispoof','lockout_on','icmp_limit'];
verify(iptm_genietto_review_validate($S,$after,$sel),'selected settings only');
$after['wan_if']='eth9';verify(!iptm_genietto_review_validate($S,$after,$sel),'unrelated settings rejected');
$after=$S;$after['lockout_on']=0;verify(!iptm_genietto_review_validate($S,$after,[]),'no disable existing protection');
$v6="*filter\n:INPUT DROP [0:0]\n:FORWARD DROP [0:0]\n:OUTPUT ACCEPT [0:0]\n-A INPUT -s 2001:db8:1::/64 -p tcp --dport 443 -j ACCEPT\n-A INPUT -s 2001:db8:1::2/128 -p tcp --dport 443 -j ACCEPT\nCOMMIT\n";
$report=iptm_genietto_full_audit($before,$S,$build($keys),$v6,['ok'=>true,'findings'=>[['title'=>'synthetic cost','detail'=>'sample','recommendation'=>'measure']]],['status'=>'complete','recommendations'=>[['title'=>'synthetic signal','evidence'=>'sample','action'=>'verify']]]);
foreach(['IPv4 bozza','IPv4 kernel','IPv6'] as $source)verify(!empty($report['coverage'][$source]['available']),'available '.$source);
foreach(['NAT','Sistema reale','Topologia','DNS','Prestazioni','Osservazione','Semantica'] as $group)verify(!empty($report['groups'][$group]),'report group '.$group);
$no=iptm_genietto_full_audit($before,$S);verify(!$no['coverage']['IPv6']['available']&&!$no['coverage']['IPv4 kernel']['available'],'missing live evidence stays missing');
$diff=iptm_genietto_review_diff($before,$build($keys));verify($diff['available']&&$diff['changed']===2,'bounded diff');
$_SESSION=['role'=>'admin'];$ui=iptm_genietto_semantic_ui($before,$S);
verify(substr_count($ui,'name="semantic_flags[]"')===8&&substr_count($ui,' checked>')===8,'prechecked proven groups');
$ui=iptm_genietto_review_ui($before,$S);verify(str_contains($ui,'name="review_groups[]"')&&!str_contains($ui,' checked'),'policy changing proposals unchecked');
echo "256 selection combinations, guarded proofs, native option review, NAT/IPv6/topology/observer coverage and UI contracts passed\n";
