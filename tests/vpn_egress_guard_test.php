<?php
require_once __DIR__.'/../modules/03_rule_generation.php';
require_once __DIR__.'/../modules/11_firewall_transaction.php';
require_once __DIR__.'/../modules/42_policy_review.php';
function guard_check(bool $ok,string $label): void {if(!$ok){fwrite(STDERR,"FAIL ".$label.PHP_EOL);exit(1);}}
$S=['wg_if'=>'wg0','wan_if'=>'eth0','lan_if'=>'eth1','external_ifs'=>'','lan_nets'=>'192.168.10.0/24','wg_egress4'=>'192.168.10.2','wg_egress6'=>'2001:db8:1::/64',
'v6'=>['on'=>1,'mode'=>'router','wg_if'=>'wg0','lan_if'=>'eth1','wan_if'=>'eth0','lan_prefix'=>'2001:db8:1::1/64']];
$r4=iptm_vpn_guard_plan($S,4);$r6=iptm_vpn_guard_plan($S,6);
guard_check($r4===['-A FORWARD -s 192.168.10.2/32 ! -o wg0 -j DROP'],'IPv4 plan');
guard_check($r6===['-A FORWARD -s 2001:db8:1::/64 ! -o wg0 -j DROP'],'IPv6 plan');
guard_check(iptm_filter_phase('wg-egress-guard')<IptmFilterPhase::SPI,'before SPI');
foreach(['192.168.10.2/24','0.0.0.0/0','192.0.2.1'] as $bad){
    try{iptm_vpn_guard_plan(array_replace($S,['wg_egress4'=>$bad]),4);guard_check(false,'reject source');}catch(InvalidArgumentException $e){}
}
$prefix="*filter\n:INPUT DROP [0:0]\n:FORWARD DROP [0:0]\n:OUTPUT ACCEPT [0:0]\n";
$suffix="\nCOMMIT\n";
guard_check(iptm_vpn_guard_integrity($prefix.$r4[0].$suffix,$S,4)==='','present');
guard_check(iptm_vpn_guard_integrity($prefix."-A FORWARD ! -o wg0 -s 192.168.10.2 -j DROP".$suffix,$S,4)==='','normalized');
guard_check(iptm_vpn_guard_integrity($prefix."-A FORWARD -j ACCEPT\n".$r4[0].$suffix,$S,4)!=='','early accept');
guard_check(iptm_vpn_guard_integrity($prefix."-A FORWARD -j DROP\n".$r4[0].$suffix,$S,4)==='','early deny');
guard_check(iptm_vpn_guard_integrity($prefix.$suffix,$S,4)!=='','missing');
guard_check(iptm_vpn_guard_integrity($prefix.$r4[0]."\n".$r4[0].$suffix,$S,4)!=='','duplicate');
guard_check(iptm_vpn_guard_integrity($prefix.$r6[0].$suffix,$S,6)==='','IPv6 present');
echo "OK: scoped VPN egress ceiling".PHP_EOL;
