<?php
require_once __DIR__.'/../modules/10_net_devices_ips.php';
require_once __DIR__.'/../modules/42_policy_review.php';
function ck($b,$msg){if(!$b)throw new RuntimeException($msg);}
$s=['crowdsec-blacklists-0'=>['family'=>'inet','type'=>'hash:net'],'crowdsec-blacklists-1'=>['family'=>'inet','type'=>'hash:ip'],'crowdsec6-blacklists-0'=>['family'=>'inet6','type'=>'hash:net'],'crowdsec-blacklists-2'=>['family'=>'inet','type'=>'list:set'],'other'=>['family'=>'inet','type'=>'hash:ip']];
$dump="*filter\n:INPUT DROP [0:0]\n:FORWARD DROP [0:0]\n:OUTPUT ACCEPT [0:0]\n:CROWDSEC_CHAIN - [0:0]\n-A INPUT -m set --match-set crowdsec-blacklists-0 src -j DROP\n-A CROWDSEC_CHAIN -m set ! --match-set crowdsec-blacklists-1 src -j DROP\n-A FORWARD -m set --match-set crowdsec-blacklists-1 dst -j DROP\nCOMMIT\n";
$rows=iptm_cs_kernel_evidence('192.0.2.20',$s,$dump,fn($name,$ip)=>$name==='crowdsec-blacklists-0');
ck(count($rows)===2,'family type');ck($rows[0]===['crowdsec-blacklists-0','Presente','INPUT'],'positive');ck($rows[1][1]==='Non confermata'&&str_starts_with($rows[1][2],'Nessuna'),'no false negative/conditional rule');
$rows=iptm_cs_kernel_evidence('2001:db8::1',$s,$dump,fn($name,$ip)=>true);ck(count($rows)===1&&$rows[0][0]==='crowdsec6-blacklists-0','IPv6');
try{iptm_cs_kernel_evidence('bad',$s,$dump,fn()=>true);throw new LogicException('invalid accepted');}catch(InvalidArgumentException $e){}
try{iptm_cs_kernel_evidence('192.0.2.20',$s,str_replace('COMMIT','',$dump),fn()=>true);throw new LogicException('incomplete accepted');}catch(InvalidArgumentException $e){}
echo "OK: bounded positive-only kernel evidence\n";
