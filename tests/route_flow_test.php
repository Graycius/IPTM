<?php
require_once __DIR__.'/../modules/40_multinic_pages.php';
require_once __DIR__.'/../modules/10_net_devices_ips.php';
function routeflow_check(bool $ok,string $label): void {if(!$ok){fwrite(STDERR,"FAIL ".$label.PHP_EOL);exit(1);}}
routeflow_check(iptm_route_lookup_args(['rdst'=>'2001:0db8::1','rsrc'=>'2001:db8::2','riif'=>'eth1','rmark'=>'0x01000000','rproto'=>'tcp','rdport'=>'443'])===['-j','-6','route','get','2001:db8::1','from','2001:db8::2','iif','eth1','mark','0x01000000','ipproto','tcp','dport','443'],'argv');
foreach([['rdst'=>'default'],['rdst'=>'192.0.2.1','rsrc'=>'::1'],['rdst'=>'192.0.2.1','riif'=>'eth1'],['rdst'=>'192.0.2.1','rmark'=>'0x100000000'],['rdst'=>'192.0.2.1','rproto'=>'tcp','rdport'=>'65536'],['rdst'=>['bad']]] as $bad){
    try{iptm_route_lookup_args($bad);routeflow_check(false,'reject');}catch(InvalidArgumentException $e){}
}
$raw="ipv4 2 tcp 6 120 ESTABLISHED src=192.168.1.10 dst=192.0.2.20 sport=1234 dport=443 bytes=18446744073709551615 src=192.0.2.20 dst=198.51.100.1 sport=443 dport=4321 bytes=0\n".
"ipv6 10 udp 17 20 src=2001:db8::1 dst=2001:db8::2 sport=1234 dport=53 src=2001:0db8::2 dst=2001:db8::1 sport=53 dport=1234\n".
"tcp 6 120 ESTABLISHED src=192.0.2.1 dst=192.0.2.2 sport=10 dport=20\n";
$r=iptm_flow_tuple_observations($raw);
routeflow_check($r['valid']===2&&$r['translated']===1&&$r['unknown']===1&&$r['skipped']===1,'counts');
routeflow_check($r['rows'][0][5]==='Sorgente'&&$r['rows'][0][6]==='18446744073709551615'&&$r['rows'][0][7]==='0','NAT and counters');
routeflow_check($r['rows'][1][5]==='Nessuna differenza'&&$r['rows'][1][6]==='N/D','IPv6 canonical and missing');
routeflow_check(iptm_flow_tuple_observations($raw,'198.51.100.1')['matched']===1,'reply IP filter');
echo "OK: routing selectors and conntrack tuples".PHP_EOL;
