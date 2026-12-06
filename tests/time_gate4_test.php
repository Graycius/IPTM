<?php
require_once __DIR__.'/../modules/03_rule_generation.php';
require_once __DIR__.'/../modules/11_firewall_transaction.php';
require_once __DIR__.'/../modules/42_policy_review.php';
function tgcheck(bool $ok,string $label): void {if(!$ok){fwrite(STDERR,"FAIL ".$label.PHP_EOL);exit(1);}}
$s=['lan_nets'=>'192.168.1.0/24','time_gate4'=>'192.168.1.10|192.0.2.20|tcp|443|2027-01-01T08:00|2027-01-01T18:00'];
$p=iptm_time_gate4_plan($s);$c=array_keys($p)[1];
tgcheck(count($p['FORWARD'])===3&&str_contains($p['FORWARD'][0],'--ctorigsrc 192.168.1.10 --ctorigdst 192.0.2.20 --ctorigdstport 443'),'original tuple');
tgcheck(str_contains($p[$c][0],'--datestop 2027-01-01T17:59:59 -j RETURN')&&$p[$c][1]==="-A $c -j DROP",'exclusive window');
tgcheck(iptm_filter_phase('time-gate4')<IptmFilterPhase::SPI,'before SPI');
$prefix="*filter\n:INPUT DROP [0:0]\n:FORWARD DROP [0:0]\n:OUTPUT ACCEPT [0:0]\n:$c - [0:0]\n";
$rules=implode("\n",array_merge($p['FORWARD'],$p[$c]))."\nCOMMIT\n";
tgcheck(iptm_time_gate4_integrity($prefix.$rules,$s)==='','integrity');
tgcheck(iptm_time_gate4_integrity($prefix."-A FORWARD -j ACCEPT\n".$rules,$s)!=='','early accept');
tgcheck(iptm_time_gate4_integrity($prefix.str_replace("-A $c -j DROP","-A $c -j ACCEPT",$rules),$s)!=='','tampered chain');
foreach(['192.168.1.0/24|192.0.2.20|tcp|443|2027-01-01T08:00|2027-01-01T18:00',$s['time_gate4']."\n".$s['time_gate4'],'192.168.1.10|192.0.2.20|tcp|443||'] as $bad){
    try{iptm_time_gate4_plan(array_replace($s,['time_gate4'=>$bad]));tgcheck(false,'reject invalid');}catch(RuntimeException|InvalidArgumentException $e){}
}
echo "OK: IPv4 time ceilings".PHP_EOL;
