<?php
/** Offline coverage contract tests; no runtime loader or live operations. */
if($argc!==2||!is_file($argv[1]))exit(2);
require $argv[1];
if(!function_exists('h')){function h($v){return htmlspecialchars((string)$v,ENT_QUOTES|ENT_SUBSTITUTE,'UTF-8');}}
$pass=0;$fail=0;
function expect($name,$actual,$expected){global $pass,$fail;$ok=$actual===$expected;echo($ok?'PASS ':'FAIL ').$name."\n";if($ok)$pass++;else $fail++;}
foreach([true,false,null,'true',1,[]] as $v4)foreach([true,false,null,'true',1,[]] as $v6){
 $r=iptm_genietto_system_model([],['coverage'=>['IPv4 kernel'=>['available'=>$v4],'IPv6'=>['available'=>$v6]]],[],[],'test',1700000000);
 $expected=['ipv4'=>$v4===true?'snapshot':'unknown','ipv6'=>$v6===true?'snapshot':'unknown'];
 expect('coverage '.json_encode([$v4,$v6]),$r['filter_families']??null,$expected);
 expect('aggregate '.json_encode([$v4,$v6]),$r['nodes']['filter']['evidence'],in_array('snapshot',$expected,true)?'snapshot':'unknown');
}
foreach([[-1,0,false],[0,0,true],[0,300,true],[0,301,false],[11,10,false]] as [$stamp,$now,$ok]){
 $r=iptm_genietto_system_model([],[],['updated'=>$stamp,'boot_id'=>'test'],[],'test',$now);
 expect("observer time $stamp/$now",$r['observer_current'],$ok);
}
$r=iptm_genietto_system_model([],['coverage'=>['IPv4 kernel'=>['available'=>true]]],[],[],'test',1700000000);
$html=iptm_genietto_system_ui($r);
expect('partial coverage visible',str_contains($html,'IPv4 · disponibile · IPv6 · non verificata'),true);
expect('coverage disclaimer',str_contains($html,'Non prova completezza del modello o raggiungibilità.'),true);
echo "TOTAL PASS=$pass FAIL=$fail\n";exit($fail?1:0);
