<?php
require_once __DIR__.'/../modules/02_rule_model.php';
require_once __DIR__.'/../modules/40_multinic_pages.php';
function verify_net(bool $ok,string $label): void {if(!$ok){fwrite(STDERR,"FAIL ".$label.PHP_EOL);exit(1);}}
$filter="*filter\n:INPUT DROP [0:0]\n:FORWARD DROP [0:0]\n:OUTPUT ACCEPT [0:0]\nCOMMIT\n";
$nat="*nat\n:PREROUTING ACCEPT [0:0]\n:POSTROUTING ACCEPT [0:0]\n-A PREROUTING -m comment --comment \"-j DROP\" -j DNAT --to-destination 192.0.2.4\n-A POSTROUTING -j MASQUERADE\nCOMMIT\n";
$r=iptm_nat_inventory($filter.$nat);
verify_net($r['total']===2&&$r['rows'][0][2]==='DNAT'&&$r['rows'][1][2]==='MASQUERADE','NAT target');
verify_net(iptm_nat_inventory($filter)['total']===0,'no NAT');
verify_net(iptm_nat_inventory($filter.$nat,1)['truncated'],'NAT limit');
try{iptm_revision_index($filter."*nat\nCOMMIT\n");verify_net(false,'empty table');}catch(RuntimeException $e){}
$r=iptm_routing_rows('[{"dst":"default","table":100,"nexthops":[{"gateway":"192.0.2.1"},{"gateway":"192.0.2.2"}]}]');
verify_net($r['total']===1&&$r['rows'][0][1]==='100'&&str_contains($r['rows'][0][6],'nexthops'),'route multipath');
try{iptm_routing_rows('[null]');verify_net(false,'malformed route');}catch(RuntimeException $e){}
verify_net(iptm_routing_rows('[]')['total']===0,'empty route list');
echo "OK: network inventory tests".PHP_EOL;
