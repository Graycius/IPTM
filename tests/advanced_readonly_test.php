<?php
require_once __DIR__.'/../modules/02_rule_model.php';
require_once __DIR__.'/../modules/10_net_devices_ips.php';
function test_it(bool $ok,string $name): void {if(!$ok){fwrite(STDERR,"FAIL ".$name.PHP_EOL);exit(1);}}
function fixture(string $rules='',string $policy='DROP',string $count='0:0'): string {
    return "*filter\n:INPUT $policy [$count]\n:FORWARD DROP [0:0]\n:OUTPUT ACCEPT [0:0]\n".$rules."COMMIT\n";
}
$a=fixture("-A INPUT -j ACCEPT\n-A INPUT -j DROP\n");
$b=fixture("-A INPUT -j DROP\n-A INPUT -j ACCEPT\n");
test_it(iptm_revision_diff($a,$b)['rows'][0][6]===1,'order');
test_it(iptm_revision_diff($a,fixture("-A INPUT -j ACCEPT\n-A INPUT -j DROP\n",'ACCEPT'))['changed']===1,'policy');
test_it(iptm_revision_diff($a,fixture("-A INPUT -j ACCEPT\n-A INPUT -j DROP\n",'DROP','12:34'))['changed']===0,'counters');
test_it(iptm_revision_diff($a,fixture("-A INPUT -j ACCEPT\n-A INPUT -j ACCEPT\n-A INPUT -j DROP\n"))['changed']===1,'duplicates');
try{iptm_revision_index(str_replace("COMMIT\n","",$a));test_it(false,'incomplete');}catch(RuntimeException $e){}
try{iptm_revision_index(fixture("-I INPUT -j DROP\n"));test_it(false,'unknown syntax');}catch(RuntimeException $e){}
$rows=conn_parse("ipv4 2 tcp 6 120 ESTABLISHED src=192.0.2.1 dst=198.51.100.1 sport=1234 dport=443 bytes=30\nipv6 10 udp 17 20 src=2001:db8::1 dst=2001:db8::2 sport=1234 dport=53 bytes=20\n");
test_it(count($rows)===2,'parser sample');
test_it(iptm_conn_filtered($rows,iptm_conn_filters(['ct_family'=>'6','ct_ip'=>'2001:0db8:0:0::2']))['total']===1,'IPv6 normalization');
test_it(iptm_conn_filtered($rows,iptm_conn_filters(['ct_port'=>'443','ct_state'=>'ESTABLISHED']))['total']===1,'port and state');
test_it(iptm_conn_filtered($rows,iptm_conn_filters(['ct_port'=>'0']))['total']===0,'missing port not zero');
test_it(iptm_conn_filtered($rows,iptm_conn_filters(['ct_page'=>'2']),1)['rows'][0]['proto']==='udp','pagination');
try{iptm_conn_filters(['ct_ip'=>['bad']]);test_it(false,'array input');}catch(InvalidArgumentException $e){}
echo "OK: advanced read-only tests".PHP_EOL;
