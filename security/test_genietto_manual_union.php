<?php
/** Exact manual union proofs, synthetic FILTER only; no kernel commands. */
require $argv[1]??(__DIR__.'/../modules/42_policy_review.php');
function ck($x,$m){if(!$x)throw new RuntimeException($m);}
function rule($src,$ports,$other='',$chain='INPUT'){
    return '-A '.$chain.' -i bond0 -s '.$src.' -p tcp -m multiport --dports '.$ports.($other!==''?' '.$other:'').' -j ACCEPT';
}
function policy(array $rows){return "*filter\n:INPUT DROP [0:0]\n:FORWARD DROP [0:0]\n:OUTPUT ACCEPT [0:0]\n".implode("\n",$rows)."\nCOMMIT\n";}
function plans(array $rows,array $S=[]){$r=iptm_genietto_manual_plans(policy($rows),$S);ck($r['valid'],'valid policy');return $r;}
function has_proof(array $rows,string $dimension,array $S=[]){$r=plans($rows,$S);ck(count($r['rows'])===1,'one proposal '.json_encode($r));$p=array_values($r['rows'])[0];ck($p['proof_dimension']===$dimension&&count($p['covers'])===2,'two witnesses '.$dimension);return $r;}
$src='192.0.2.0/24';$a=rule($src,'2000:2004');$b=rule($src,'2005:2009');$c=rule($src,'2000:2009');
$r=has_proof([$a,$b,$c],'--dport');$id=array_key_first($r['rows']);$before=policy([$a,$b,$c]);
$p=iptm_genietto_manual_candidate($before,[],[$id],[]);ck($p['candidate']===policy([$a,$b])&&$p['removed']===1,'individual candidate exact');
ck(iptm_genietto_manual_candidate($before,[],[],['INPUT'])['candidate']===$p['candidate'],'group candidate exact');
try{iptm_genietto_manual_candidate($before."\n",[],[$id],[]);throw new LogicException('stale accepted');}catch(RuntimeException $e){}
$a=rule('192.0.2.0/25','2000');$b=rule('192.0.2.128/25','2000');$c=rule($src,'2000');
$r=has_proof([$a,$b,$c],'-s');
$d=rule($src,'2000:2001');ck(!plans([$a,$b,$d])['rows'],'port gap cannot be covered by source union');
ck(!plans([$a,rule('192.0.2.128/26','2000'),$c])['rows'],'source gap');
ck(!plans([$a,'-A INPUT -i bond0 -j DROP',$b,$c])['rows'],'opaque/terminal barrier');
ck(!plans([$a,'# >>> IPTM:apps',$b,'# <<< IPTM:apps',$c])['rows'],'managed barrier');
ck(!plans([$a,rule('192.0.2.128/25','2000','','FORWARD'),$c])['rows'],'no cross-chain proof');
ck(!plans([$a,$b,$c],['mgmt_ports'=>'2000'])['rows'],'management excluded');
$a=rule($src,'2000','-d 198.51.100.0/25');$b=rule($src,'2000','-d 198.51.100.128/25');$c=rule($src,'2000','-d 198.51.100.0/24');has_proof([$a,$b,$c],'-d');
// No proposed deletion may serve as a witness for another deletion.
$r=plans([rule($src,'2000:2004'),rule($src,'2005:2009'),rule($src,'2000:2009'),rule($src,'2001:2008')]);
ck(count($r['rows'])===2,'two independent redundant grants');foreach($r['rows'] as $row){foreach($row['covers'] as $w)ck($w['line']<7,'witness survives selection');}
// Finite independent oracle: random port ranges with fixed source/interface.
mt_srand(71113);$proofs=0;
for($case=0;$case<120;$case++){
    $rules=[];$ranges=[];for($i=0;$i<5;$i++){$lo=mt_rand(2000,2019);$hi=mt_rand($lo,2019);$ranges[]=[$lo,$hi];$rules[]=rule($src,$lo.':'.$hi);}
    $draft=policy($rules);$r=plans($rules);if(!$r['rows'])continue;
    $p=iptm_genietto_manual_candidate($draft,[],array_keys($r['rows']),[]);$proofs+=count($p['rows']);
    $removed=array_column($p['rows'],'rule');
    // Use actual positions, including repeated identical rules.
    $positions=array_column($p['rows'],'pos');
    for($port=2000;$port<=2019;$port++){
        $before=false;$after=false;
        foreach($ranges as $i=>[$lo,$hi])if($lo<=$port&&$port<=$hi){$before=true;if(!in_array($i+4,$positions,true))$after=true;}
        ck($before===$after,'port oracle '.$case.' '.$port);
    }
}
ck($proofs>0,'nonvacuous oracle');echo "PASS: manual unions, exact selection, barriers, protection, 120 independent port oracles; $proofs redundant rules\n";
