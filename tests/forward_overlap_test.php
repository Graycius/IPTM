<?php
require_once __DIR__.'/../modules/03_rule_generation.php';
function fwcheck(bool $ok,string $label): void {if(!$ok){fwrite(STDERR,"FAIL ".$label.PHP_EOL);exit(1);}}
function frow(array $x=[]): array {return array_replace(['on'=>1,'name'=>'A','proto'=>'tcp','src'=>'','eport'=>'80:90','ip'=>'192.168.1.2','tport'=>''],$x);}
$a=frow();
$b=frow(['name'=>'B','proto'=>'both','src'=>'192.0.2.0/24','eport'=>'85','ip'=>'192.168.1.3']);
$r=iptm_forward_overlap([$a,$b]);
fwcheck($r['total']===1&&$r['conflicts']===1&&$r['rows'][0][3]==='85'&&$r['rows'][0][5]==='Sovrapposizione parziale','protocol partial overlap');
$r=iptm_forward_overlap([$a,array_replace($b,['proto'=>'tcp','ip'=>$a['ip'],'tport'=>'85'])]);
fwcheck($r['conflicts']===0&&$r['rows'][0][5]==='Prima riga copre la seconda','same translation and full coverage');
fwcheck(iptm_forward_overlap([frow(['src'=>'192.0.2.1/32']),frow(['src'=>'192.0.2.2/32'])])['total']===0,'disjoint sources');
fwcheck(iptm_forward_overlap([$a,frow(['proto'=>'udp'])])['total']===0,'disjoint protocol');
fwcheck(iptm_forward_overlap([$a,frow(['on'=>0])])['total']===0,'inactive');
fwcheck(iptm_forward_overlap([$a,$b,$b],1)['truncated'],'bounded display');
try{iptm_forward_overlap([frow(['eport'=>'0'])]);fwcheck(false,'invalid port');}catch(RuntimeException $e){}
echo "OK: managed DNAT overlap analysis".PHP_EOL;
