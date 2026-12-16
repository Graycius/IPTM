<?php
/** Synthetic proof and selection regressions. No helper, kernel or writes. */
require __DIR__.'/../modules/42_policy_review.php';
function check($ok,$msg){if(!$ok)throw new RuntimeException($msg);}
function h($v){return htmlspecialchars((string)$v,ENT_QUOTES|ENT_SUBSTITUTE,'UTF-8');}
function fh($v){return '';}
$S=['spi'=>0,'invalid'=>0,'lockout_on'=>0,'final_drop'=>0,'antispoof'=>0,'ssh_limit'=>0,'icmp_limit'=>0,'dos'=>0,'conn_limit'=>0,'web_rl'=>0,'portscan'=>0,'amp_block'=>0,'continuity_priority'=>1,'single_nic'=>1,'wan_if'=>'bond0','lan_if'=>'bond0','mgmt_ports'=>'9443','wg_port'=>51820];
$catalog=iptm_genietto_review_catalog($S);foreach(['dos','conn_limit','web_rl','portscan','amp_block'] as $x)check(!isset($catalog[$x]),'continuity/topology guard '.$x);
foreach(['single_spi','single_invalid','single_lockout','single_final_drop'] as $x)check(isset($catalog[$x]),'atomic choice '.$x);
$selection=iptm_genietto_review_select(['stateful','single_spi','single_lockout','single_invalid'],$S);check($selection['flags']===['spi','invalid','lockout_on'],'aggregate union, no duplicate flags');
foreach([['single_spi'],['single_final_drop'],['invented'],[['stateful']]] as $bad){try{iptm_genietto_review_select($bad,$S);throw new LogicException('unsafe selection accepted');}catch(RuntimeException $e){}}
$S2=array_replace($S,['continuity_priority'=>0,'single_nic'=>0,'wan_if'=>'eth0','lan_if'=>'eth1']);$cat2=iptm_genietto_review_catalog($S2);foreach(['dos','conn_limit','web_rl','portscan','amp_block'] as $x)check(isset($cat2[$x]),'optional known guard '.$x);
$groups=['DNS'=>[['id'=>'GEN-dns','title'=>'DNS lento','priority'=>'alto','route'=>'dnsaudit']], 'Sicurezza'=>[['id'=>'GEN-ssh','title'=>'SSH scavalca il controllo brute-force','priority'=>'critico','route'=>'security']], 'Prestazioni'=>[['id'=>'GEN-cpu','title'=>'Costo regole','priority'=>'medio','route'=>'performance']]];
$plan=iptm_genietto_problem_plan(['groups'=>$groups,'omitted'=>2],['semantic_dns_in4'=>['proofs'=>[1,2]]],$S);
check($plan['equivalent_assignments']===2&&$plan['groups'][0]['id']==='management','evidence ranking and exact compaction assignments');
$by=array_column($plan['groups'],null,'id');check($by['dns']['findings'][0]['id']==='GEN-dns'&&$by['dns']['actions'][0]['id']==='semantic_dns_in4','correlated DNS proof and finding');
check($plan['omitted']===2&&count($by['resources']['checks'])>0,'unresolved coverage and measured resource checks');
foreach([$S,$S2,array_replace($S,['lockout_on'=>1]),array_replace($S,['spi'=>1])] as $settings){
    $p=iptm_genietto_problem_plan([],[],$settings);$keys=$p['policy_flags'];$valid=0;
    for($i=0;$i<(1<<count($keys));$i++){$selected=[];foreach($keys as $j=>$k)if($i&(1<<$j))$selected[$k]=true;
        if((!empty($settings['spi'])||!empty($settings['final_drop'])||isset($selected['spi'])||isset($selected['final_drop']))&&empty($settings['lockout_on'])&&!isset($selected['lockout_on']))continue;$valid++;}
    check($p['structurally_allowed']===$valid,'symbolic count matches exhaustive oracle');
}
$base="*filter\n:INPUT DROP [0:0]\n:FORWARD DROP [0:0]\n:OUTPUT ACCEPT [0:0]\n";
$wide='-A INPUT -i bond0 -s 192.0.2.0/24 -p tcp --dport 8000:8002 -j ACCEPT';
$narrow='-A INPUT -i bond0 -s 192.0.2.4/32 -p tcp --dport 8001 -j ACCEPT';
$fw=str_replace('INPUT','FORWARD',$wide);$fn=str_replace('INPUT','FORWARD',$narrow);
$protected=str_replace('8000:8002','9443',$wide);$id='# IPTM-RULE-ID: 12345678-1234-4234-8234-123456789abc';
$managed="# >>> IPTM:apps - test\n$wide\n$narrow\n# <<< IPTM:apps\n";
$opaque='-A INPUT -m recent --name test --set -j ACCEPT';
$draft=$base."$wide\n$id\n$narrow\n$narrow\n$managed$opaque\n$narrow\n$protected\n$protected\n$fw\n$fn\nCOMMIT\n";
$p=iptm_genietto_manual_plans($draft,$S);check($p['valid']&&count($p['rows'])===3,'manual only, surviving proof, critical port and managed barrier');
$ids=array_keys($p['rows']);$single=iptm_genietto_manual_candidate($draft,$S,[$ids[0]],[]);check($single['removed']===1&&!str_contains($single['candidate'],$id)&&str_contains($single['candidate'],$managed),'only selected raw rule and metadata removed');
$aggregate=iptm_genietto_manual_candidate($draft,$S,[$ids[0]],['INPUT','FORWARD']);check($aggregate['removed']===3&&str_contains($aggregate['candidate'],$managed)&&substr_count($aggregate['candidate'],$protected)===2,'individual and group union, managed/protected unchanged');
$r=iptm_genietto_symbolic_compare($draft,$aggregate['candidate'],4,100000);check(!$r['different_regions'],'no known changed verdict');
foreach([[['invalid'],[]],[[],['OUTPUT']],[[[]],[]]] as [$sel,$group]){try{iptm_genietto_manual_candidate($draft,$S,$sel,$group);throw new LogicException('invalid manual choice accepted');}catch(RuntimeException $e){}}
try{iptm_genietto_manual_candidate($draft."# changed\n",$S,[$ids[0]],[]);throw new LogicException('stale proof accepted');}catch(RuntimeException $e){}
check(!iptm_genietto_manual_plans(str_replace('# <<< IPTM:apps','# <<< IPTM:other',$draft),$S)['valid'],'ambiguous ownership rejects');
$_SESSION=['role'=>'admin'];$html=iptm_genietto_manual_ui($draft,$S,$p);check(str_contains($html,'manual_groups[]')&&str_contains($html,'manual_ids[]')&&!str_contains($html,' checked'),'explicit manual selections only');
$plan=iptm_genietto_problem_plan([],[],$S,$p);$html=iptm_genietto_problem_ui($plan);check(str_contains($html,'href="#genietto-manual"'),'problem links to actual selection');
$observer=['boot_id'=>'boot-x','updated'=>1000,'areas'=>['dns','resources'],'flow_samples'=>8,'firewall_samples'=>4,'conntrack_samples'=>3,'dns_bad_samples'=>2];
$hardware=['conntrack_count'=>800,'conntrack_max'=>1000,'available_mb'=>420];
$m=iptm_genietto_system_model($S,['coverage'=>['IPv6'=>['available'=>true]]],$observer,$hardware,'boot-x',1050);
check($m['observer_current']&&$m['single_nic']&&$m['nodes']['dns']['evidence']==='sampled'&&$m['nodes']['vpn']['evidence']==='unknown'&&$m['nodes']['mail']['evidence']==='unknown'&&$m['metrics']['ct_usage']['value']===80.0,'typed real evidence, no service health inference');
$m=iptm_genietto_system_model($S,[],$observer,$hardware,'other-boot',1050);check(!$m['observer_current']&&$m['nodes']['dns']['evidence']==='unknown'&&!isset($m['metrics']['dns_bad_samples']),'stale boot observations not current');
echo "Dynamic problem groups, individual/aggregate selections, exhaustive dependency count, shared-NIC guards, exact manual proof and stale/forged selection rejection passed\n";
