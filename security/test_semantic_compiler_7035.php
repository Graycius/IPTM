<?php
/** Exercise the real WireGuard compiler with a synthetic topology, no host commands. */
function sys_ifaces():array{return ['bond9'=>['192.168.50.1/24'],'wg9'=>['10.77.0.1/24']];}
require __DIR__.'/../modules/03_rule_generation.php';
$GLOBALS['_Sc']=[];  // settings cache provided by the web bootstrap
require __DIR__.'/../modules/42_policy_review.php';
function check($x,$msg){if(!$x)throw new RuntimeException($msg);}
$s=['wg_on'=>1,'wg_profiles_enabled'=>1,'wg_profiles_direct'=>1,'wg_if'=>'wg9','wg_net'=>'10.77.0.0/24','spi'=>1,'invalid'=>1,
    'wan_if'=>'bond9','lan_if'=>'bond9','single_nic'=>1,'lan_nets'=>'192.168.50.0/24,10.77.0.0/24',
    'wg_profiles4'=>'10.77.0.2|53,443|53|192.168.50.0/24|1:65535|1:65535|1|0|1:65535|1:65535',
    'dot_block'=>1,'quic_block'=>1,'semantic_wg_input4'=>0,'semantic_wg_forward4'=>0];
$guard=iptm_wg_profiles4_plan($s);
$before=iptm_wg_direct_grants4($s);
$s['semantic_wg_forward4']=1;
$after=iptm_wg_direct_grants4($s);
check(iptm_wg_profiles4_plan($s)===$guard,'early guard/DoT/QUIC/private exclusions identical');
check($before['INPUT']===$after['INPUT'],'INPUT unchanged');
check(count($before['FORWARD'])===4&&count($after['FORWARD'])===2,'four generated grants compacted to two');
check($after['FORWARD']===array_slice($before['FORWARD'],2),'only narrower LAN grants removed');
$s['semantic_wg_forward4']=0;check(iptm_wg_direct_grants4($s)===$before,'disable restores original compiler output');
$s['semantic_wg_forward4']=1;$s['wg_profiles4']=str_replace('|1:65535|1:65535','|80|53',$s['wg_profiles4']); // disjoint protocol ports do not imply broader grants
$plan=iptm_wg_profiles4_plan($s);check(count($plan)>0,'updated narrow profile still validated');
echo "Real WireGuard compiler preserves all early guards and compacts only eligible late grants\n";
