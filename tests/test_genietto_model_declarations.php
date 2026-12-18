<?php
/** Offline declarations-only contract; no runtime loader, probes or changes. */
if($argc!==2||!is_file($argv[1]))exit(2);
require $argv[1];
if(!function_exists('h')){function h($v){return htmlspecialchars((string)$v,ENT_QUOTES|ENT_SUBSTITUTE,'UTF-8');}}
$pass=0;$fail=0;
function expect($name,$actual,$expected){global $pass,$fail;$ok=$actual===$expected;echo($ok?'PASS ':'FAIL ').$name."\n";if($ok)$pass++;else $fail++;}
function model($s=[],$a=[]){return iptm_genietto_system_model($s,$a,[],[],'synthetic',1700000000);}
$mac='02:00:00:00:00:01';
foreach([[null,'unknown'],[false,'unknown'],[[],'disabled'],[[$mac=>[]],'disabled'],[[$mac=>['lan']],'enabled'],[[$mac=>['dns','forward']],'enabled'],[['invalid'=>['lan']],'unknown'],[[$mac=>'lan'],'unknown'],[[$mac=>['invalid']],'unknown'],[[$mac=>['lan',true]],'unknown'],[[$mac=>['lan'],'invalid'=>[]],'unknown'],[[0=>['lan']],'unknown']] as $i=>[$raw,$wanted]){
 expect('IoT declaration '.$i,model(['iot_policies'=>$raw])['nodes']['iot']['configured'],$wanted);
}
foreach([true,1,'1',false,0,'0',null,'true',[],1.5] as $i=>$v){
 $expected=in_array($v,[true,1,'1'],true)?'enabled':(in_array($v,[false,0,'0'],true)?'disabled':'unknown');
 $m=model(['v6'=>['on'=>$v],'sqm'=>['on'=>$v]]);
 expect('IPv6 declared flag '.$i,$m['declarations']['ipv6']??null,$expected);
 expect('legacy SQM flag '.$i,$m['declarations']['legacy_sqm']??null,$expected);
 expect('QoS runtime not inferred '.$i,$m['nodes']['qos']['configured'],'unknown');
}
foreach([null,1,'on',[],['on'=>null]] as $i=>$v){$m=model(['sqm'=>$v,'v6'=>$v]);expect('malformed nested '.$i,[$m['declarations']['ipv6']??null,$m['declarations']['legacy_sqm']??null],['unknown','unknown']);}
$profile=['interface'=>'bond0','up_mbit'=>10,'down_mbit'=>100];
$profiles=[[null,'unknown'],[[],'absent'],['bad','unknown'],[$profile,'present'],[array_replace($profile,['interface'=>'lo']),'unknown'],[array_replace($profile,['interface'=>[]]),'unknown'],[array_replace($profile,['up_mbit'=>'10']),'unknown'],[array_replace($profile,['down_mbit'=>0]),'unknown'],[array_replace($profile,['up_mbit'=>10001]),'unknown'],[array_replace($profile,['down_mbit'=>1.5]),'unknown'],[['interface'=>'bond0'],'unknown']];
foreach($profiles as $i=>[$v,$expected]){ $m=model(['qos_engine'=>$v]);expect('saved profile '.$i,$m['declarations']['saved_qos_profile']??null,$expected);expect('profile not kernel evidence '.$i,$m['nodes']['qos']['evidence'],'unknown');}
$m=model(['v6'=>['on'=>0],'sqm'=>['on'=>1],'qos_engine'=>$profile,'iot_policies'=>[$mac=>['lan']]],['coverage'=>['IPv6'=>['available'=>true]]]);
expect('declared IPv6 off still has independent snapshot',$m['filter_families']['ipv6'],'snapshot');
expect('QoS runtime remains unknown',$m['nodes']['qos']['configured'],'unknown');
$html=iptm_genietto_system_ui($m);
expect('explicit SQM declaration',str_contains($html,'SQM legacy · abilitata'),true);
expect('saved profile caveat',str_contains($html,'Il profilo QoS salvato non prova lo shaping attivo nel kernel.'),true);
expect('no device identifiers in diagnostics',str_contains($html,$mac),false);
expect('no interface names disclosed by declarations',str_contains($html,'bond0'),false);
expect('domain graph retained',count($m['nodes'])===9&&count($m['dependencies'])===14,true);
echo "TOTAL PASS=$pass FAIL=$fail\n";exit($fail?1:0);
