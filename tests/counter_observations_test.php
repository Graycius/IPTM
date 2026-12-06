<?php
require_once __DIR__.'/../modules/04_system_probes.php';
function ctest(bool $ok,string $label): void {if(!$ok){fwrite(STDERR,"FAIL ".$label.PHP_EOL);exit(1);}}
$boot='12345678-1234-1234-1234-123456789abc';
$r=['t'=>'filter','r'=>'-A INPUT -j DROP','p'=>1,'b'=>20];
$a=iptm_counter_sample([$r,$r],100,$boot,10);
ctest(count($a['rules'])===2,'duplicates');
$b=iptm_counter_sample([array_replace($r,['p'=>4,'b'=>50]),$r],200,$boot,20);
$d=iptm_counter_deltas($a,$b);
ctest($d['status']==='observed'&&$d['rows'][0][1]===3&&$d['rows'][0][2]===30,'delta');
ctest(iptm_counter_deltas($b,iptm_counter_sample([$r,$r],300,$boot,0))['reset']===1,'reset');
ctest(iptm_counter_deltas($a,iptm_counter_sample([$r],200,$boot,null))['status']==='discontinuity','layout');
ctest(iptm_counter_deltas($a,iptm_counter_sample([$r,$r],200,'12345678-1234-1234-1234-123456789abd',null))['status']==='discontinuity','boot');
ctest(iptm_counter_history_decode(json_encode([$a,$b]))===[$a,$b],'roundtrip');
try{iptm_counter_history_decode(json_encode([$b,$a]));ctest(false,'timestamp order');}catch(RuntimeException $e){}
try{iptm_counter_sample(array_fill(0,2001,$r),100,$boot,null);ctest(false,'limit');}catch(RuntimeException $e){}
echo "OK: counter observations".PHP_EOL;
