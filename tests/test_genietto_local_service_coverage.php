<?php
/** Regression of local service evidence projection; no probes, installation or changes. */
if($argc!==2||!is_file($argv[1]))exit(2);
require $argv[1];
if(!function_exists('h')){function h($v){return htmlspecialchars((string)$v,ENT_QUOTES|ENT_SUBSTITUTE,'UTF-8');}}
$pass=0;$fail=0;
function expect($name,$actual,$expected){global $pass,$fail;$ok=$actual===$expected;echo($ok?'PASS ':'FAIL ').$name."\n";if($ok)$pass++;else $fail++;}
if(!function_exists('iptm_genietto_local_service_coverage')){fwrite(STDERR,"Coverage projection absent\n");exit(1);}
$now=1700000000;$boot='synthetic';
$units=['dns'=>['pihole-FTL','unbound','dnscrypt-proxy','dnscrypt-proxy.socket'],'ids'=>['crowdsec','suricata'],'iot'=>['iptm-iot-discovery'],'mail'=>['iptm-mailguard','iptm-mailguard-web','iptm-rspamd','iptm-rspamd-redis']];
$report=['ok'=>true,'mode'=>'READ_ONLY','evidence'=>['schema'=>1,'boot_id'=>$boot,'started'=>$now,'completed'=>$now,'services'=>[],'dns_loopback'=>[]]];
foreach([true,false,'true',1,null,[]] as $v)foreach($units as $domain=>$names){
    $r=$report;$r['evidence']['services']=array_fill_keys($names,$v);
    $live=iptm_genietto_live_dependencies($r,[],$boot,$now);
    $c=iptm_genietto_local_service_coverage($live);
    $counts=['active'=>0,'inactive'=>0,'unknown'=>0];$counts[$v===true?'active':($v===false?'inactive':'unknown')]=count($names);
    expect('typed units '.$domain.' '.json_encode($v),$c[$domain],$counts);
    foreach($units as $other=>$otherNames)if($other!==$domain)expect('no cross-domain inference '.$other,$c[$other],['active'=>0,'inactive'=>0,'unknown'=>count($otherNames)]);
}
foreach(['stale','wrong_boot','invalid_mode','invalid_ok','invalid_services'] as $case){
    $r=$report;$r['evidence']['services']=['pihole-FTL'=>true,'iptm-mailguard'=>true];
    if($case==='stale'){$r['evidence']['started']=$now-61;$r['evidence']['completed']=$now-61;}
    if($case==='wrong_boot')$r['evidence']['boot_id']='other';
    if($case==='invalid_mode')$r['mode']='WRITE';
    if($case==='invalid_ok')$r['ok']='true';
    if($case==='invalid_services')$r['evidence']['services']='bad';
    $live=iptm_genietto_live_dependencies($r,[],$boot,$now);expect($case.' invalid',$live['valid'],false);
    foreach($units as $domain=>$names)expect($case.' '.$domain,iptm_genietto_local_service_coverage($live)[$domain],['active'=>0,'inactive'=>0,'unknown'=>count($names)]);
}
$r=$report;$r['evidence']['services']=['iptm-mailguard'=>true,'iptm-rspamd'=>false,'iptm-mailguard-web'=>'true','pihole-FTL'=>true,'unbound'=>false,'irrelevant'=>true];
$c=iptm_genietto_local_service_coverage(iptm_genietto_live_dependencies($r,[],$boot,$now));
expect('mixed mail',$c['mail'],['active'=>1,'inactive'=>1,'unknown'=>2]);expect('mixed DNS',$c['dns'],['active'=>1,'inactive'=>1,'unknown'=>2]);expect('domain allowlist',array_keys($c),array_keys($units));
$base=iptm_genietto_system_model([],[],[],[],$boot,$now);$html=iptm_genietto_system_ui($base);expect('not requested: no coverage',str_contains($html,'unità locali:'),false);
$model=$base;$model['local_service_coverage']=$c;$html=iptm_genietto_system_ui($model);expect('mail counts visible',str_contains($html,'1 attive, 1 non attive, 2 non verificate'),true);expect('explicit health disclaimer',str_contains($html,'non disponibilità dei servizi'),true);expect('unit evidence does not override original model',$model['nodes'],$base['nodes']);
$r=$report;$r['evidence']['services']=['dnscrypt-proxy'=>false,'dnscrypt-proxy.socket'=>true];
$live=iptm_genietto_live_dependencies($r,[],$boot,$now);
expect('socket active with inactive service',iptm_genietto_local_service_coverage($live)['dns'],['active'=>1,'inactive'=>1,'unknown'=>2]);
expect('socket does not imply resolver health',count($live['findings']),0);
expect('service and socket distinct',[$live['services']['dnscrypt-proxy']['state'],$live['services']['dnscrypt-proxy.socket']['state']],['inactive','active']);
expect('socket caveat visible',str_contains(iptm_genietto_live_dependencies_ui($live),'Lo stato del socket DNSCrypt non prova una risposta del resolver.'),true);
echo "TOTAL PASS=$pass FAIL=$fail\n";exit($fail?1:0);
