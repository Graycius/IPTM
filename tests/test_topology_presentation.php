<?php
/** Synthetic presentation contracts only; no network, helper or live host state. */
if($argc!==2||!is_dir($argv[1]))exit(2);
require $argv[1].'/modules/30_features_core.php';
require $argv[1].'/modules/37_topology_page.php';
require $argv[1].'/modules/28_system_monitoring.php';
require $argv[1].'/modules/39_retention_pages.php';
$pass=0;$fail=0;
function eq($label,$got,$want){global $pass,$fail;if($got===$want){++$pass;echo "PASS $label\n";}else{++$fail;echo "FAIL $label\n";}}
function device($mac,$addresses=[],$extra=[]):array{return array_replace(['mac'=>$mac,'addresses'=>$addresses,'vendor'=>'','interfaces'=>['fixture0']],$extra);}
function topology($devices,$settings=[]):array{return iptm_topology_data(['devices'=>$devices],$settings);}
function warnings_for($data,$mac):array{foreach($data['nodes'] as $n)if($n['mac']===$mac)return $n['warnings'];return [];}
$a='02:00:00:00:00:01';$b='02:00:00:00:00:02';$c='02:00:00:00:00:03';
foreach(['HP Inc'=>'printer','Reolink'=>'camera','ROKU'=>'television','Apple'=>'mobile','Netgear'=>'router','Espressif'=>'iot'] as $vendor=>$type)eq('vendor '.$type,iptm_topology_kind($vendor,'unknown')[0],$type);
eq('declared IoT fallback',iptm_topology_kind('unknown','iot')[0],'iot');eq('generic fallback',iptm_topology_kind('','unknown')[0],'generic');
$d=topology([device($b,['192.0.2.2']),device($a,['192.0.2.1']),device(strtoupper($a),['192.0.2.9']),device('not-a-mac')],['iot_policies'=>[$c=>['dns','unknown']], 'iot_devices'=>[$a=>'trusted',$c=>'iot'], 'iot_selected_macs'=>[$c]]);
eq('total includes saved absent node',$d['total'],3);eq('stable MAC order',array_column($d['nodes'],'mac'),[$a,$b,$c]);eq('first duplicate MAC wins',$d['nodes'][0]['ips'],['192.0.2.1']);eq('saved node absent',$d['nodes'][2]['observed'],false);eq('known flag only',$d['nodes'][2]['flags'],['dns']);eq('saved selection',$d['nodes'][2]['selected'],true);eq('saved class',$d['nodes'][2]['kind'],'iot');eq('no host IPv6 probe',$d['ipv6_disabled'],null);
$d=topology([device($a,['192.0.2.4','192.0.2.4/32','2001:db8::1']),device($b,['192.0.2.4/24','192.0.2.4/32','2001:0DB8:0:0:0:0:0:1/64']),device($c,['192.0.2.5','2001:db8::2'])]);
eq('same node is not duplicate',warnings_for($d,$a),[]);eq('same IPv4 and IPv6 identity across nodes',warnings_for($d,$b),['IP duplicato su un altro MAC: 192.0.2.4/24','IP duplicato su un altro MAC: 2001:0DB8:0:0:0:0:0:1/64']);eq('distinct IPs are not duplicates',warnings_for($d,$c),[]);eq('two warnings not three',$d['warnings'],2);
$d=topology([device($a,['192.0.2.1/33','2001:db8::1/129','192.0.2.1/not-prefix','192.0.2.1/','192.0.2.1/24/1','invalid',[],null,'192.0.2.1/0','2001:db8::1/128','192.0.2.1/0'])]);
eq('malformed prefixes ignored',$d['nodes'][0]['ips'],['192.0.2.1/0','2001:db8::1/128']);
$errors=[];set_error_handler(static function($severity,$message)use(&$errors){$errors[]=$message;return true;});
try{$d=topology([device([],[],[]),device($a,['192.0.2.1'],['vendor'=>['bad'],'interfaces'=>[[],null,'fixture0']])],['iot_devices'=>[$a=>[]],'iot_policies'=>[$a=>['dns',[],true,null],'bad'=>[]],'iot_selected_macs'=>[[],$a]]);}finally{restore_error_handler();}
eq('malformed metadata no PHP warnings',$errors,[]);eq('only valid MAC',$d['total'],1);eq('malformed class unknown',$d['nodes'][0]['kind'],'unknown');eq('malformed vendor blank',$d['nodes'][0]['vendor'],'');eq('typed flags',$d['nodes'][0]['flags'],['dns']);eq('typed interfaces',$d['nodes'][0]['interfaces'],['fixture0']);eq('valid selection survives',$d['nodes'][0]['selected'],true);
$d=topology([device($a,array_merge(array_fill(0,40,'invalid'),['192.0.2.1','192.0.2.1','192.0.2.2','192.0.2.3','192.0.2.4','192.0.2.5','192.0.2.6','192.0.2.7']),['interfaces'=>['a','b','c','d','e']])]);eq('first six distinct valid strings',$d['nodes'][0]['ips'],array_map(static fn($i)=>'192.0.2.'.$i,range(1,6)));eq('interface cap',$d['nodes'][0]['interfaces'],['a','b','c','d']);
$many=[];foreach(range(220,1) as $i)$many[]=device(sprintf('02:00:00:00:00:%02x',$i));$d=topology($many);eq('all nodes counted',$d['total'],220);eq('visible node cap',count($d['nodes']),200);eq('sort before cap',$d['nodes'][0]['mac'],$a);eq('last visible MAC',$d['nodes'][199]['mac'],'02:00:00:00:00:c8');eq('warnings scoped to displayed nodes',$d['warnings'],200);
// Additional read-only presentation parsers, never calling probes or page handlers.
$dns="pihole_installed\tyes\nunbound_installed\tno\ndnscrypt_installed\tyes\n";
foreach(['pihole'=>'yes','unbound'=>'no','dnscrypt'=>'yes'] as $name=>$state)eq('DNS valid '.$name,iptm_parse_dns_status(0,$dns)[$name.'_installed'],$state);
eq('DNS incomplete no becomes unknown',iptm_parse_dns_status(1,$dns,'fixture')['unbound_installed'],'unknown');eq('DNS incomplete yes preserved',iptm_parse_dns_status(1,$dns,'fixture')['pihole_installed'],'yes');eq('DNS duplicate unknown',iptm_parse_dns_status(0,$dns."pihole_installed\tno\n")['pihole_installed'],'unknown');eq('DNS missing unknown',iptm_parse_dns_status(0,'')['dnscrypt_installed'],'unknown');
$parsed=iptm_parse_dns_status(0,$dns."dnscrypt_listen\tconfigured\ndnscrypt_listen\tobserved (socket effettivo)\n");eq('DNS legacy configured listener',$parsed['dnscrypt_config_listen'],'configured');eq('DNS legacy observed listener',$parsed['dnscrypt_listen'],'observed');
foreach([0,1,7,365,65536] as $n){eq('retention int '.$n,iptm_retention_value($n),$n);eq('retention string '.$n,iptm_retention_value((string)$n),$n);}
foreach([[],null,false,true,1.5,'1.5','1e2',' 7','123456789','bad'] as $i=>$v)eq('retention malformed '.$i,iptm_retention_value($v),false);
echo "TOTAL PASS=$pass FAIL=$fail\n";exit($fail?1:0);
