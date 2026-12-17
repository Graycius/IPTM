<?php
/** Local observation correlation, no commands or changes to the gateway. */
require __DIR__.'/../modules/42_policy_review.php';
function ck($v,$msg){if(!$v)throw new RuntimeException($msg);}
function h($v){return htmlspecialchars((string)$v,ENT_QUOTES|ENT_SUBSTITUTE,'UTF-8');}
$boot='fixture-boot';$now=1000;
$e=['schema'=>1,'boot_id'=>$boot,'started'=>980,'completed'=>990,'services'=>['pihole-FTL'=>true,'unbound'=>true,'crowdsec'=>true,'suricata'=>true,'iptm-mailguard'=>true,'iptm-rspamd'=>false,'iptm-rspamd-redis'=>null,'iptm-iot-discovery'=>false],'dns_loopback'=>['pihole-FTL'=>false,'unbound'=>true],'crowdsec_refs'=>0,'bouncer_count'=>null,'nfqueue'=>false,'pending_count'=>2];
$report=['ok'=>true,'mode'=>'READ_ONLY','evidence'=>$e];
$policy=['scope'=>'declared-filter-services','family'=>4,'valid'=>true,'identity'=>str_repeat('a',64),'groups'=>['dns'=>['loss'=>1,'examples'=>['loss'=>['before'=>'ACCEPT','after'=>'DROP']]]]];
$r=iptm_genietto_live_dependencies($report,[4=>$policy],$boot,$now);
ck($r['valid']&&count($r['findings'])===5,'five independent findings');
ck($r['services']['iptm-iot-discovery']['state']==='inactive'&&$r['services']['iptm-rspamd-redis']['state']==='unknown','inactive/unknown separated');
$dns=array_values(array_filter($r['findings'],fn($f)=>$f['subject']==='dns'))[0];
ck(str_contains($dns['evidence'],'Coesiste una perdita FILTER')&&str_contains($dns['evidence'],'Nessun nesso causale'),'co-occurrence not causal attribution');
ck(!str_contains(json_encode($r),'fixture-boot'),'no boot identifier displayed');
$other=$policy;$other['identity']=str_repeat('b',64);$b=iptm_genietto_live_dependencies($report,[4=>$other],$boot,$now);
ck($b['findings'][0]['id']!==$r['findings'][0]['id'],'revision-bound correlation');
$bad=$policy;$bad['family']=6;$b=iptm_genietto_live_dependencies($report,[4=>$bad],$boot,$now);
ck(!str_contains($b['findings'][0]['evidence'],'Coesiste'),'wrong family not correlated');
foreach([['boot_id'=>'other'],['completed'=>1001],['completed'=>939,'started'=>930],['started'=>991],['started'=>950],['schema'=>2],['services'=>null],['dns_loopback'=>'not a map']] as $patch){$bad=$report;$bad['evidence']=array_replace($e,$patch);$b=iptm_genietto_live_dependencies($bad,[],$boot,$now);ck(!$b['valid']&&!$b['findings'],'reject bad snapshot '.json_encode($patch));}
$bad=$report;$bad['ok']='true';ck(!iptm_genietto_live_dependencies($bad,[],$boot,$now)['valid'],'strict ok');
$quiet=$e;$quiet['services']=['pihole-FTL'=>false,'unbound'=>null,'crowdsec'=>'true','suricata'=>false,'iptm-mailguard'=>false];$quiet['pending_count']='2';$quiet['dns_loopback']=['pihole-FTL'=>false];
$b=iptm_genietto_live_dependencies(['ok'=>true,'mode'=>'READ_ONLY','evidence'=>$quiet],[], $boot,$now);
ck($b['valid']&&!$b['findings']&&$b['services']['crowdsec']['state']==='unknown','optional inactive and malformed observations not failures');
$html=iptm_genietto_live_dependencies_ui($r);ck(str_contains($html,'scope="row"')&&str_contains($html,'<caption>')&&str_contains($html,'non attivo (può essere intenzionale)'),'accessible report');
$plan=iptm_genietto_problem_plan(['groups'=>['Dipendenze operative'=>$r['findings']]],[],[]);
$groups=array_column($plan['groups'],null,'id');ck(count($groups['dns']['findings'])===1&&count($groups['services']['findings'])===1&&count($groups['management']['findings'])===1,'typed grouping');
echo "PASS: local typed evidence, stale/malformed rejection, policy identity and non-causal service grouping\n";
