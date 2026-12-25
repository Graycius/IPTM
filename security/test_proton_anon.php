<?php
/** Exercise the real Proton selective-egress planner with a synthetic topology, no host commands. */
function t_ip(int $a,int $b,int $c,int $d):string{return implode('.',[$a,$b,$c,$d]);}
function sys_ifaces():array{return ['eth0'=>[t_ip(198,51,100,2).'/24'],'bond0'=>[t_ip(192,168,1,1).'/24'],'wg0'=>[t_ip(10,8,0,1).'/24'],'wg-anon1'=>[]];}
require __DIR__.'/../modules/03_rule_generation.php';
function check($x,$msg){if(!$x)throw new RuntimeException($msg);}
function throws(callable $f):bool{try{$f();return false;}catch(InvalidArgumentException $e){return true;}}
$client=t_ip(192,168,1,50);$lan=t_ip(192,168,1,0).'/24';
$base=['wan_if'=>'eth0','lan_if'=>'bond0','wg_if'=>'wg0','lan_nets'=>$lan,'external_ifs'=>'','inactive_ifs'=>'','proton_on'=>0,'proton_if'=>'wg-anon1','proton_clients'=>''];
check(iptm_proton_plan($base)===['mangle'=>[],'nat'=>[],'forward'=>[]],'disabled by default');
$s=$base;$s['proton_on']=1;$s['proton_clients']=$client;
$plan=iptm_proton_plan($s);
check($plan['mangle']===['-A PREROUTING -i bond0 -s '.$client.'/32 -j MARK --set-mark 0x1001'],'mark rule');
check($plan['forward']===['-A FORWARD -s '.$client.'/32 ! -o wg-anon1 -j DROP'],'kill-switch rule');
check($plan['nat']===['-A POSTROUTING -o wg-anon1 -j MASQUERADE'],'nat rule');
$s2=$base;$s2['proton_clients']=$client;
check(iptm_proton_plan($s2)===$plan,'clients alone enable');
$s3=$s;$s3['proton_if']='wg0';check(throws(fn()=>iptm_proton_plan($s3)),'proton_if must differ from wg_if');
$s4=$s;$s4['proton_clients']=t_ip(10,9,9,9);check(throws(fn()=>iptm_proton_plan($s4)),'client outside LAN rejected');
$s5=$s;$s5['proton_clients']='';check(throws(fn()=>iptm_proton_plan($s5)),'enabled without clients rejected');
$s6=$s;$s6['proton_if']='bond0';check(throws(fn()=>iptm_proton_plan($s6)),'proton_if must differ from lan_if');
echo "Proton selective egress planner OK\n";
