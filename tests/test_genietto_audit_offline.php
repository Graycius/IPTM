<?php
/** Read-only offline regression and microbenchmark on synthetic snapshots. */
if($argc!==3||!is_file($argv[1])||!is_file($argv[2]))exit(2);
require $argv[1];require $argv[2];
function fixture(int $n,string $family='4'):string{
 $s="*filter\n:INPUT DROP [0:0]\n:FORWARD DROP [0:0]\n:OUTPUT ACCEPT [0:0]\n:LOCAL - [0:0]\n";
 $s.="-A INPUT -j LOCAL\n";
 for($i=0;$i<$n;$i++)$s.='-A LOCAL -p tcp --dport '.(10000+$i).' -j DROP'."\n";
 return $s."COMMIT\n";
}
$now=1700000000;$boot='synthetic';$a=fixture(100);$b=fixture(100);$c=fixture(101);$sameCounters=str_replace('[0:0]','[1:12]',$a);$bad='not a ruleset';
$fixtures=['identical'=>[$a,$a,$a,$a],'counter_only'=>[$a,$sameCounters,$a,$sameCounters],'different4'=>[$a,$c,$a,$a],'different6'=>[$a,$a,$a,$c],'unavailable'=>[$a,null,null,null],'malformed'=>[$a,$bad,$bad,$a]];
$results=[];foreach($fixtures as $name=>[$draft,$kernel,$v6,$draft6]){
 $r=iptm_genietto_full_audit($draft,[],$kernel,$v6,[],[],[],$draft6,$boot,$now);
 $results[$name]=['hash'=>hash('sha256',serialize($r)),'diff4'=>in_array('Bozza diversa dal kernel',array_column($r['groups']['Sistema reale']??[],'title'),true),'diff6'=>in_array('Bozza IPv6 diversa dal kernel',array_column($r['groups']['Sistema reale']??[],'title'),true)];
}
$expected=['identical'=>[false,false],'counter_only'=>[false,false],'different4'=>[true,false],'different6'=>[false,true],'unavailable'=>[false,false],'malformed'=>[false,false]];
foreach($expected as $name=>$flags)if([$results[$name]['diff4'],$results[$name]['diff6']]!==$flags)throw new RuntimeException('diff contract '.$name);
$tests=0;foreach(['vpn'=>'firewall_samples','dns'=>'flow_samples','iot'=>'isolated_samples','qos'=>'qos_samples','ids'=>'ids_samples','resources'=>'conntrack_samples'] as $area=>$key){
 foreach([0,1,-1,1.5,'1',null] as $n)foreach([true,false] as $fresh){$obs=['updated'=>$now-($fresh?0:301),'boot_id'=>$boot,'areas'=>[$area],$key=>$n];$model=iptm_genietto_system_model([],[],$obs,[],$boot,$now);$expectedEvidence=$fresh&&$n===1?'sampled':'unknown';if($model['nodes'][$area]['evidence']!==$expectedEvidence)throw new RuntimeException('domain contract '.$area);$tests++;}
}
$bench=[];foreach([100,500] as $n){$s=fixture($n);$t=fixture($n+1);foreach(['equal'=>[$s,$s,$s,$s],'different'=>[$s,$t,$s,$t]] as $kind=>[$x,$y,$z,$w]){$times=[];$f=fn()=>iptm_genietto_full_audit($x,[],$y,$z,[],[],[],$w,$boot,$now);$f();for($j=0;$j<7;$j++){$t0=hrtime(true);for($i=0;$i<5;$i++)$f();$times[]=(hrtime(true)-$t0)/5/1e6;}sort($times);$bench[$n.'_'.$kind]=['median_ms'=>$times[3],'min_ms'=>$times[0],'max_ms'=>$times[6]];}}
echo json_encode(['php'=>PHP_VERSION,'fixtures'=>$results,'domain_assertions'=>$tests,'benchmark'=>$bench,'peak_bytes'=>memory_get_peak_usage(true)],JSON_PRETTY_PRINT|JSON_UNESCAPED_SLASHES)."\n";
