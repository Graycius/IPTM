<?php
require_once __DIR__.'/../modules/03_rule_generation.php';
require_once __DIR__.'/../modules/42_policy_review.php';
function ck($b,$msg){if(!$b)throw new RuntimeException($msg);}
function reject($s,$known){try{iptm_nat11_plan($s,$known);}catch(RuntimeException $e){return;}throw new RuntimeException('unexpected acceptance');}
$s=['wan_if'=>'eth0','lan_if'=>'eth1','lan_nets'=>'192.168.1.0/24,192.168.2.0/24','lan_ingress_map'=>'192.168.2.0/24=eth1.20','nat11'=>'192.0.2.10|192.168.2.10','nat11_hairpin'=>2];
$known=['eth0'=>['192.0.2.1/24'],'eth1'=>['192.168.1.1/24'],'eth1.20'=>['192.168.2.1/24']];
$p=iptm_nat11_plan($s,$known);
ck(in_array('-A PREROUTING -i eth1.20 -s 192.168.2.0/24 -d 192.0.2.10 -j DNAT --to-destination 192.168.2.10',$p['PREROUTING'],true),'zone DNAT');
ck(in_array('-A POSTROUTING -o eth1.20 -s 192.168.2.0/24 -d 192.168.2.10 -m conntrack --ctstate DNAT --ctdir ORIGINAL --ctorigdst 192.0.2.10 -j MASQUERADE',$p['POSTROUTING'],true),'zone source NAT');
ck(!str_contains(implode("\n",array_merge(...array_values($p))),'-j ACCEPT'),'no filter grant');
foreach([['nat11_hairpin'=>1],['lan_ingress_map'=>''],['lan_ingress_map'=>'192.168.2.0/24=eth0'],['external_ifs'=>'eth1.20'],['lan_ingress_map'=>'192.168.2.0/25=eth1.20'],['lan_ingress_map'=>'invalid'],['internet_ifs'=>'eth0,eth1.20']] as $bad)reject(array_replace($s,$bad),$known);
reject($s,$known+['eth2'=>['192.168.2.4/25']]);
reject($s,$known+['docker0'=>['192.168.2.4/24']]);
reject($s,array_replace($known,['eth1.20'=>['192.168.3.1/24']]));
$wide=array_replace($s,['lan_nets'=>'192.168.0.0/16','nat11'=>'192.0.2.10|192.168.2.0']);reject($wide,$known);
reject($s,array_replace($known,['eth1'=>['192.168.1.1/24','192.168.1.2/25']]));
$dump="*filter\n:INPUT DROP [0:0]\n:FORWARD DROP [0:0]\n:OUTPUT ACCEPT [0:0]\nCOMMIT\n*nat\n:PREROUTING ACCEPT [0:0]\n:POSTROUTING ACCEPT [0:0]\n:IPTM-NAT11 - [0:0]\n".implode("\n",array_merge(...array_values($p)))."\nCOMMIT\n";
ck(iptm_nat11_integrity($dump,$s,$known)==='','integrity');
ck(iptm_nat11_integrity(str_replace('-o eth1.20','-o eth1',$dump),$s,$known)!=='','interface drift');
echo "OK: explicit connected zone hairpin and rejection cases\n";
