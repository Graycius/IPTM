<?php
const DAYS=['Mon'=>'Lun','Tue'=>'Mar','Wed'=>'Mer','Thu'=>'Gio','Fri'=>'Ven','Sat'=>'Sab','Sun'=>'Dom'];
require_once __DIR__.'/../modules/03_rule_generation.php';
require_once __DIR__.'/../modules/11_firewall_transaction.php';
require_once __DIR__.'/../modules/42_policy_review.php';
function acl6check(bool $ok,string $label): void {if(!$ok){fwrite(STDERR,"FAIL ".$label.PHP_EOL);exit(1);}}
$v=['on'=>1,'mode'=>'router','lan_if'=>'eth1','wan_if'=>'eth0','lan_prefix'=>'2001:db8:1::1/64','acl6_schedule'=>'2001:db8:1::/64|tcp|443|Mon|23:00|01:00|2027-01-01T00:00|2027-02-01T00:00'];
$r=iptm_acl6_plan($v);
acl6check(count($r)===2&&str_contains($r[0],'--weekdays Mon')&&str_contains($r[1],'--weekdays Tue'),'overnight');
acl6check(str_contains($r[0],'--datestop 2027-01-31T23:59:59')&&str_ends_with($r[0],'-j DROP'),'end');
foreach(['2001:db8:2::/64|tcp|443|*|00:00|24:00||','::/0|tcp|443|*|00:00|24:00||','2001:db8:1::/64|tcp||*|00:00|24:00||'] as $bad){
    try{iptm_acl6_plan(array_replace($v,['acl6_schedule'=>$bad]));acl6check(false,'reject invalid');}catch(RuntimeException|InvalidArgumentException $e){}
}
$prefix="*filter\n:INPUT DROP [0:0]\n:FORWARD DROP [0:0]\n:OUTPUT ACCEPT [0:0]\n";$suffix="\nCOMMIT\n";
acl6check(iptm_acl6_integrity($prefix.implode("\n",$r).$suffix,['v6'=>$v])==='','integrity');
acl6check(iptm_acl6_integrity($prefix."-A FORWARD -j ACCEPT\n".implode("\n",$r).$suffix,['v6'=>$v])!=='','early accept');
acl6check(iptm_acl6_integrity($prefix.$r[0].$suffix,['v6'=>$v])!=='','missing');
echo "OK: IPv6 scheduled restrictions".PHP_EOL;
