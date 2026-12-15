<?php
declare(strict_types=1);
function sys_ifaces(): array {return ['bond0'=>['192.168.1.165/24'],'wg0'=>['10.19.165.1/24']];}
require __DIR__.'/../modules/03_rule_generation.php';
require __DIR__.'/../modules/15_apps_services.php';
function check(bool $ok,string $why): void {if(!$ok)throw new RuntimeException($why);}
$base=['wg_on'=>1,'spi'=>1,'invalid'=>1,'wg_profiles_enabled'=>1,'wg_profiles_direct'=>1,'wg_if'=>'wg0','wg_net'=>'10.19.165.0/24','lan_nets'=>'192.168.1.0/24,10.19.165.0/24','lan_if'=>'bond0','wan_if'=>'bond0','single_nic'=>1,'mgmt_ports'=>'22,80,443,8089,8489','apps'=>['mailguard','homeassistant']];
$old='10.19.165.2|22,53,80,443,35621:35623,55413:55415|53,35622:35623|192.168.1.0/24|1:65535|1:65535|1|1|80,443,465,587,993,995,5228:5230,8883|123,443;10.19.165.3|80|-|-|-|-|0|0|-|-';
$new=str_replace('22,53,80,443,35621:35623','22,53,80,443,8123,8089,8443,8489,11334,35621:35623',$old);
$before=$base+['wg_profiles4'=>$old];$after=$base+['wg_profiles4'=>$new];
$choices=iptm_wg_local_service_choices4($before);
foreach([8123,8089,8443,8489,11334] as $port)check(isset($choices['tcp:'.$port]),'missing service '.$port);
$profiles=iptm_wg_profiles4_parse($old);$updated=iptm_wg_profiles4_parse($new);
foreach([8123,8089,8443,8489,11334] as $port){
    check(!iptm_wg_local_port_selected4($profiles['10.19.165.2'],'tcp',$port),'old profile unexpectedly grants '.$port);
    check(iptm_wg_local_port_selected4($updated['10.19.165.2'],'tcp',$port),'selected port lost '.$port);
    check(!iptm_wg_local_port_selected4($updated['10.19.165.3'],'tcp',$port),'other peer broadened');
}
check(!iptm_wg_local_port_selected4($updated['10.19.165.2'],'tcp',3306),'MariaDB opened');
check(!iptm_wg_local_port_selected4($updated['10.19.165.2'],'udp',8443),'protocol broadened');
check(iptm_wg_local_port_selected4($updated['10.19.165.2'],'tcp',55414),'existing range lost');
$notes=implode("\n",iptm_wg_local_service_notes4($before));check(str_contains($notes,'TCP:11334'),'missing-port warning not generated');
$a=iptm_wg_profiles4_plan($before);$b=iptm_wg_profiles4_plan($after);
foreach($a as $i=>$section)if($section[1]!=='IPTM-WGP-IN')check($section===$b[$i],'unrelated firewall change: '.$section[1]);
$body=array_values(array_filter($b,fn($s)=>$s[1]==='IPTM-WGP-IN'))[0][2];
check(end($body)==='-A IPTM-WGP-IN -j DROP','fail closed lost');
$grants=iptm_wg_direct_grants4($after);
check($grants['FORWARD']===iptm_wg_direct_grants4($before)['FORWARD'],'FORWARD changed');
foreach($body as $rule)if(str_ends_with($rule,' -j RETURN')){
    $grant=str_replace(['-A IPTM-WGP-IN ',' -j RETURN'],['-A INPUT -i wg0 ',' -j ACCEPT'],$rule);
    check(in_array($grant,$grants['INPUT'],true),'guard/grant mismatch');
}
check(iptm_wg_local_service_notes4(array_replace($before,['wg_profiles_direct'=>0]))===[],'legacy diagnostic changed');
echo "VPN local profile regression: OK\n";
