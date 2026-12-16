<?php
/** No host commands, kernel modifications or sensitive data. */
require __DIR__.'/../modules/42_policy_review.php';
function check($x,$m){if(!$x)throw new RuntimeException($m);}
function rules(array $rows,string $extra='',string $policy='DROP'):string {
    return "*filter\n:INPUT $policy [0:0]\n:FORWARD DROP [0:0]\n:OUTPUT ACCEPT [0:0]\n".$extra.implode("\n",$rows)."\nCOMMIT\n";
}
function compare(array $a,array $b,int $family=4,int $budget=100000):array{
    return iptm_genietto_symbolic_compare(rules($a),rules($b),$family,$budget);
}
$old=['-A INPUT -i bond0 -s 192.0.2.0/24 -p tcp --dport 443 -j ACCEPT'];
$new=['-A INPUT -i bond0 -s 192.0.2.0/24 -p tcp --dport 8443 -j ACCEPT'];
$r=compare($old,$new);check($r['complete']&&$r['different_regions']>=2,'IPv4 two-sided differences');
check(count($r['witnesses'])===2,'counterexamples by direction');
foreach($r['witnesses'] as $w)check($w['tuple']['-i']==='bond0'&&$w['tuple']['-s']==='192.0.2.0'&&in_array($w['tuple']['--dport'],[443,8443],true),'correct boundary representatives');
$r=compare(['-A INPUT -p tcp --dport 10:20 -j ACCEPT','-A INPUT -p tcp --dport 21:30 -j ACCEPT'],['-A INPUT -p tcp --dport 10:30 -j ACCEPT']);
check($r['complete']&&$r['different_regions']===0,'port union equality');
$r=compare(['-A INPUT -s 2001:db8::/65 -j ACCEPT','-A INPUT -s 2001:db8:0:0:8000::/65 -j ACCEPT'],['-A INPUT -s 2001:db8::/64 -j ACCEPT'],6);
check($r['complete']&&!$r['different_regions'],'128-bit CIDR union equality');
$r=compare(['-A INPUT ! -s 192.0.2.0/24 -j ACCEPT'],['-A INPUT -j ACCEPT']);
check($r['complete']&&$r['different_regions']&&$r['witnesses'][0]['tuple']['-s']==='192.0.2.0','CIDR negation');
$r=compare(['-A INPUT -p tcp --dport 65535 -j ACCEPT'],['-A INPUT -j DROP']);check($r['complete']&&$r['witnesses'][0]['tuple']['--dport']===65535,'last port');
$r=compare(['-A INPUT -s ffff:ffff:ffff:ffff:ffff:ffff:ffff:ffff/128 -j ACCEPT'],['-A INPUT -j DROP'],6);check($r['complete']&&$r['witnesses'][0]['tuple']['-s']==='ffff:ffff:ffff:ffff:ffff:ffff:ffff:ffff','last IPv6 address');
$a=rules(['-A INPUT -p tcp -j USER','-A INPUT -p tcp --dport 443 -j ACCEPT','-A USER -p tcp --dport 22 -j ACCEPT','-A USER -j RETURN'],":USER - [0:0]\n");
$b=rules(['-A INPUT -p tcp --dport 22 -j ACCEPT','-A INPUT -p tcp --dport 443 -j ACCEPT']);
$r=iptm_genietto_symbolic_compare($a,$b,4,100000);check($r['complete']&&!$r['different_regions'],'jump and RETURN stack');
$r=compare(['-A INPUT -p tcp --dport 22 -j ACCEPT','-A INPUT -m set --match-set TEST src -j DROP'],['-A INPUT -p tcp --dport 22 -j DROP','-A INPUT -m set --match-set TEST src -j DROP']);
check(!$r['complete']&&$r['different_regions']&&$r['unknown_regions'],'opaque match leaves UNKNOWN, known branch still compared');
$r=compare(['-A INPUT -i bond+ -j ACCEPT'],['-A INPUT -j DROP']);check(!$r['complete']&&$r['unknown_regions']&&!$r['different_regions'],'interface wildcard conservative');
$r=compare(['-A INPUT -p tcp --syn -j ACCEPT'],['-A INPUT -p tcp --tcp-flags SYN,ACK,FIN,RST SYN -j ACCEPT']);check($r['complete']&&!$r['different_regions'],'TCP flag equivalence');
$r=compare(['-A INPUT -m conntrack --ctstate NEW -j ACCEPT'],['-A INPUT -m conntrack --ctstate ESTABLISHED -j ACCEPT']);check($r['complete']&&$r['different_regions']>=2,'state classes');
$r=compare(['-A INPUT -p icmp --icmp-type 8 -j ACCEPT'],['-A INPUT -p icmp --icmp-type 8/0 -j ACCEPT']);check($r['complete']&&$r['different_regions'],'numeric ICMP types and codes');
$r=compare(['-A INPUT -p icmp --icmp-type echo-request -j ACCEPT'],['-A INPUT -j DROP']);check(!$r['complete']&&$r['unknown_regions'],'opaque ICMP names');
$r=compare(['-A INPUT -p tcp --syn --dport 80 -j ACCEPT'],['-A INPUT -p tcp --syn --dport 81 -j ACCEPT'],4,100);check(!$r['complete']&&$r['work']<=100,'budget stays bounded');
$r=iptm_genietto_symbolic_compare(rules([])."*nat\n:PREROUTING ACCEPT [0:0]\nCOMMIT\n",rules([]));check($r['complete']&&$r['other_tables_changed'],'non-filter effects explicitly excluded');
$r=iptm_genietto_symbolic_compare('broken',rules([]));check(!$r['complete']&&!$r['different_regions'],'malformed input');
// Independent concrete oracle over every atom of randomized small policies.
mt_srand(711);
function oracle(array $rows,int $p,int $port):string{foreach($rows as [$proto,$lo,$hi,$target])if($p===$proto&&$lo<=$port&&$port<=$hi)return $target;return 'DROP';}
function render_rows(array $rows):array{return array_map(fn($r)=>'-A INPUT -p '.($r[0]===6?'tcp':'udp').' --dport '.$r[1].':'.$r[2].' -j '.$r[3],$rows);}
for($i=0;$i<80;$i++){
    $a=[];$b=[];for($j=0;$j<5;$j++){$lo=mt_rand(0,7);$hi=mt_rand($lo,7);$a[]=[mt_rand(0,1)?6:17,$lo,$hi,mt_rand(0,1)?'ACCEPT':'DROP'];}
    $b=$a;if($i%3===0){$b[0][3]=$a[0][3]==='ACCEPT'?'DROP':'ACCEPT';}elseif($i%3===1){[$b[0],$b[1]]=[$b[1],$b[0]];}
    $different=false;foreach([0,6,17] as $p)for($port=0;$port<=8;$port++)if(oracle($a,$p,$port)!==oracle($b,$p,$port))$different=true;
    $r=compare(render_rows($a),render_rows($b));check($r['complete']&&($r['different_regions']>0)===$different,'exhaustive oracle '.$i);
    foreach($r['witnesses'] as $w){$p=$w['tuple']['-p'];$port=$w['tuple']['--dport'];check(oracle($a,$p,$port)===$w['before']&&oracle($b,$p,$port)===$w['after'],'concrete witness oracle '.$i);}
}
// A resumed frontier must cover precisely the same regions as one full run.
$a=[];$b=[];for($i=0;$i<18;$i++){
    $a[]='-A INPUT -p tcp --dport '.(100+$i).' -j ACCEPT';
    $b[]='-A INPUT -p tcp --dport '.(100+$i).' -j '.($i%3===0?'DROP':'ACCEPT');
}
$before=rules($a);$after=rules($b);$full=iptm_genietto_symbolic_compare($before,$after,4,100000);check($full['complete'],'full comparison');
$cp=null;$partial=iptm_genietto_symbolic_compare($before,$after,4,600,null,$cp);check(!$partial['complete']&&$partial['resumable']&&is_array($cp),'checkpoint available');
$initial=$cp;$other=null;$stale=iptm_genietto_symbolic_compare($before,$after."# changed\n",4,100000,$initial,$other);check(!$stale['complete']&&$other===null,'stale checkpoint rejected');
$invalid=$initial;$invalid['work'][0][1]['--dport']=[70000];$bad=iptm_genietto_symbolic_compare($before,$after,4,100000,$invalid,$other);check(!$bad['complete']&&$other===null,'invalid frontier rejected');
for($i=0;$i<10&&$cp!==null;$i++){$saved=$cp;$cp=null;$partial=iptm_genietto_symbolic_compare($before,$after,4,12000,$saved,$cp);}
check($partial['complete']&&$partial['slices']>1,'resumed comparison completes');
foreach(['equal_regions','different_regions','unknown_regions','witnesses'] as $k)check($partial[$k]===$full[$k],'exact continuation '.$k);
echo "Symbolic IPv4/IPv6, CIDR/port/flags/states, jumps, opaque barriers, budget and 80 independent exhaustive small-policy oracles passed\n";
