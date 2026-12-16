<?php
require_once __DIR__.'/../modules/03_rule_generation.php';
require_once __DIR__.'/../modules/42_policy_review.php';
function n11check(bool $ok,string $label): void {if(!$ok){fwrite(STDERR,"FAIL ".$label.PHP_EOL);exit(1);}}
$s=['wan_if'=>'eth0','lan_if'=>'eth1','lan_nets'=>'192.168.1.0/24','nat11'=>'192.0.2.10|192.168.1.10'];
$known=['eth0'=>['192.0.2.1/24'],'eth1'=>['192.168.1.1/24']];
$p=iptm_nat11_plan($s,$known);
n11check($p['PREROUTING']===['-A PREROUTING -i eth0 -d 192.0.2.10 -j DNAT --to-destination 192.168.1.10'],'DNAT');
n11check($p['IPTM-NAT11']===['-A IPTM-NAT11 -d 192.168.1.0/24 -j RETURN','-A IPTM-NAT11 -s 192.168.1.10 -j SNAT --to-source 192.0.2.10'],'SNAT and LAN exclusion');
n11check(str_contains($p['POSTROUTING'][0],'--ctdir ORIGINAL'),'original direction');
$base="*filter\n:INPUT DROP [0:0]\n:FORWARD DROP [0:0]\n:OUTPUT ACCEPT [0:0]\nCOMMIT\n*nat\n:PREROUTING ACCEPT [0:0]\n:POSTROUTING ACCEPT [0:0]\n:IPTM-NAT11 - [0:0]\n";
$dump=$base.implode("\n",array_merge(...array_values($p)))."\nCOMMIT\n";
n11check(iptm_nat11_integrity($dump,$s,$known)==='','integrity');
n11check(iptm_nat11_integrity($base."-A POSTROUTING -j MASQUERADE\n".substr($dump,strlen($base)),$s,$known)!=='','precedence');
n11check(iptm_nat11_integrity(str_replace('-j SNAT --to-source 192.0.2.10','-j SNAT --to-source 192.0.2.11',$dump),$s,$known)!=='','tampering');
foreach([['single_nic'=>1],['nat11'=>'192.0.2.1|192.168.1.10'],['nat11'=>'192.0.2.10|192.168.1.1'],['nat11'=>$s['nat11']."\n192.0.2.11|192.168.1.10"],['fwd'=>[['on'=>1,'ip'=>'192.168.1.10']]],['dmz_on'=>1,'dmz_ip'=>'192.168.1.10']] as $bad){
    try{iptm_nat11_plan(array_replace($s,$bad),$known);n11check(false,'reject conflicting setup');}catch(RuntimeException $e){}
}
$all=iptm_nat11_address_inventory('[{"ifname":"lo","addr_info":[{"family":"inet","local":"127.0.0.1","prefixlen":8}]},{"ifname":"docker0","addr_info":[{"family":"inet","local":"192.168.1.10","prefixlen":24}]}]');
n11check(isset($all['docker0'],$all['lo']),'all interfaces');
try{iptm_nat11_plan($s,$known+$all);n11check(false,'container local address');}catch(RuntimeException $e){}
foreach(['192.168.1.0','192.168.1.255'] as $bad){
    try{iptm_nat11_plan(array_replace($s,['nat11'=>'192.0.2.10|'.$bad]),$known);n11check(false,'network or broadcast');}catch(RuntimeException $e){}
}
try{iptm_nat11_address_inventory('[{"ifname":"eth0"}]');n11check(false,'incomplete inventory');}catch(RuntimeException $e){}
n11check(!iptm_nat11_nonhost('192.0.2.10','192.0.2.10/31'),'point to point');
$hair=array_replace($s,['nat11_hairpin'=>1]);
$h=iptm_nat11_plan($hair,$known);
n11check(in_array('-A PREROUTING -i eth1 -s 192.168.1.0/24 -d 192.0.2.10 -j DNAT --to-destination 192.168.1.10',$h['PREROUTING'],true),'hairpin DNAT scoped');
n11check(in_array('-A POSTROUTING -o eth1 -s 192.168.1.0/24 -d 192.168.1.10 -m conntrack --ctstate DNAT --ctdir ORIGINAL --ctorigdst 192.0.2.10 -j MASQUERADE',$h['POSTROUTING'],true),'hairpin SNAT original destination');
$hairDump=$base.implode("\n",array_merge(...array_values($h)))."\nCOMMIT\n";
n11check(iptm_nat11_integrity($hairDump,$hair,$known)==='','hairpin integrity');
try{iptm_nat11_plan(array_replace($hair,['nat11'=>'192.0.2.10|192.168.2.10','lan_nets'=>'192.168.1.0/24,192.168.2.0/24']),$known);n11check(false,'remote host');}catch(RuntimeException $e){}
try{iptm_nat11_plan(array_replace($hair,['nat11'=>'']),$known);n11check(false,'missing mapping');}catch(RuntimeException $e){}
echo "OK: routed IPv4 1:1 NAT plan".PHP_EOL;
