<?php
require_once __DIR__.'/../modules/16_statistics.php';
function pressure_check(bool $ok,string $label): void {if(!$ok){fwrite(STDERR,"FAIL ".$label.PHP_EOL);exit(1);}}
function pressure_sample(int $at,?int $ct,?int $max=100,string $boot='a'): array {return compact('at','ct','max','boot');}
$a=[pressure_sample(100,86),pressure_sample(400,85)];
$r=iptm_conntrack_pressure($a,400);
pressure_check($r['state']==='pressure'&&count($r['events'])===1,'two high samples');
$b=array_merge($a,[pressure_sample(700,70),pressure_sample(1000,69)]);
$r=iptm_conntrack_pressure($b,1000);
pressure_check($r['state']==='normal'&&$r['events'][1][1]==='Rientro osservato','hysteresis');
pressure_check(iptm_conntrack_pressure($a,1400)['state']==='unknown','stale');
foreach([pressure_sample(700,null),pressure_sample(1500,90),pressure_sample(700,90,200),pressure_sample(700,90,100,'b')] as $s){
    $r=iptm_conntrack_pressure(array_merge($a,[$s]),$s['at']);
    pressure_check($r['state']==='unknown'&&$r['events'][1][1]==='Continuità interrotta','gap reset');
}
pressure_check(iptm_conntrack_pressure([pressure_sample(100,90),pressure_sample(400,80),pressure_sample(700,90)],700)['state']==='unknown','nonconsecutive');
echo "OK: conntrack pressure transitions".PHP_EOL;
