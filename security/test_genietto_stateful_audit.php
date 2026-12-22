<?php
require __DIR__."/../modules/03_rule_generation.php";
$GLOBALS['_Sc']=[];  // settings cache provided by the web bootstrap
require __DIR__.'/../modules/42_policy_review.php';
function need($x,$m){if(!$x)throw new RuntimeException($m);}
$before="*filter\n:INPUT DROP [0:0]\n:FORWARD DROP [0:0]\n:OUTPUT ACCEPT [0:0]\n-A FORWARD -m conntrack --ctstate ESTABLISHED -j ACCEPT\nCOMMIT\n";
$after=str_replace('--ctstate ESTABLISHED','--ctstate ESTABLISHED --ctdir ORIGINAL',$before);
$route=['status'=>'sampled','chain'=>'FORWARD','out'=>'wg0','mark'=>0,'tos'=>0];
$row=['filter'=>['verdict'=>'accept'],'post'=>['verdict'=>'observed-binding'],'route'=>$route,'translated_dst'=>'192.0.2.1','translated_port'=>443,'post_src'=>'192.0.2.2','post_sport'=>40000];
$reply=$row;$reply['route']['out']='bond0';$reply['translated_dst']='192.0.2.2';$reply['translated_port']=40000;$reply['post_src']='192.0.2.1';$reply['post_sport']=443;
$drop=$reply;$drop['filter']['verdict']='drop';$drop['post']['verdict']='unknown';
$sim=['mode'=>'ct-existing-forward','updated'=>1000,'policy_identity'=>['schema'=>1,'family'=>4,'boot'=>'boot-fixture','live'=>iptm_genietto_simulation_digest($before),'draft'=>iptm_genietto_simulation_digest($after)],'stateful'=>['live'=>['original'=>$row,'reply'=>$reply],'draft'=>['original'=>$row,'reply'=>$drop]]];
$r=iptm_genietto_simulation_evidence($sim,$before,$after,4,'boot-fixture',1010);need($r['state']==='stateful_sampled'&&$r['directions']['reply']['after']==='drop','both directions');
$r=iptm_genietto_full_audit($after,[],$before,null,[],[],$sim,null,'boot-fixture',1010);need($r['simulation_state']==='stateful_sampled','audit linkage');need(count(array_filter($r['groups']['Percorsi'],fn($v)=>str_contains($v['title'],'risposta')))===1,'reply finding');
foreach([[$before,$after,'other-boot',1010],[$before,$after,'boot-fixture',1301],[$before,$before,'boot-fixture',1010]] as [$a,$b,$boot,$now])need(iptm_genietto_simulation_evidence($sim,$a,$b,4,$boot,$now)['state']==='stale_or_unavailable','stale context');
foreach(['local','unknown','missing-post','changed-binding'] as $case){$bad=$sim;switch($case){case 'local':$bad['stateful']['live']['reply']['route']['chain']='INPUT';break;case 'unknown':$bad['stateful']['draft']['reply']['filter']['verdict']='unknown';break;case 'missing-post':$bad['stateful']['live']['reply']['post']['verdict']='unknown';break;case 'changed-binding':$bad['stateful']['draft']['reply']['translated_port']=999;break;}need(iptm_genietto_simulation_evidence($bad,$before,$after,4,'boot-fixture',1010)['state']==='unknown','incomplete '.$case);}
echo "PASS: both-direction Conntrack audit, change detection, policy/boot/expiry binding and unknown evidence rejection\n";
