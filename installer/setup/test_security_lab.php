<?php
// Run from a checkout: php installer/setup/test_security_lab.php
require_once __DIR__.'/../../modules/02_rule_model.php';
require_once __DIR__.'/../../modules/09_packet_tracer.php';
function check_lab(bool $ok,string $label):void {if(!$ok){fwrite(STDERR,"FAIL $label\n");exit(1);}echo "PASS $label\n";}
$p=['family'=>'4','flow'=>'local','in'=>'wan0','out'=>'','src'=>'198.51.100.10','dst'=>'192.0.2.1','sport'=>'49152','dport'=>'22','proto'=>'tcp','state'=>'NEW','direction'=>'ORIGINAL','local_ips'=>['192.0.2.1'],'local_ip'=>'192.0.2.1'];
$base="*filter\n:INPUT DROP [0:0]\n:FORWARD DROP [0:0]\n:OUTPUT ACCEPT [0:0]\n";
$get=static function($rows,$name){foreach($rows as $row)if($row['scenario']===$name)return $row;throw new RuntimeException('Missing case');};
$rules=parse_rules($base."-A INPUT -i wan0 -p udp --dport 51820 -j ACCEPT\nCOMMIT\n");
$r=iptm_security_lab($rules,$p,['udp/51820'],true);
check_lab(count($r)===18,'18 static IPv4 cases');
check_lab($get($r,'TCP 8080')['status']==='COERENTE (STATICO)','management denied');
check_lab($get($r,'UDP 51820')['status']==='COERENTE (STATICO)','explicit VPN exception');
$r=iptm_security_lab(parse_rules($base."-A INPUT -p tcp --dport 8080 -j ACCEPT\nCOMMIT\n"),$p,[],false);
check_lab($get($r,'TCP 8080')['possible_exposure'],'unexpected allow visible');
check_lab($get($r,'TCP 8080')['status']==='SCOSTAMENTO (STATICO)','unexpected allow differs');
$r=iptm_security_lab(parse_rules($base."-A INPUT -m set --match-set blocked src -j DROP\nCOMMIT\n"),$p,[],false);
check_lab($get($r,'TCP 8080')['status']==='INDETERMINATO','dynamic ipset not a pass');
$r=iptm_security_lab(parse_rules(''),$p,[],false);
check_lab($get($r,'TCP 8080')['status']==='INDETERMINATO','missing filter not a pass');
check_lab(iptm_security_lab_allowed('udp/51820, tcp/443 udp/51820')===['udp/51820','tcp/443'],'exception deduplication');
try{iptm_security_lab_allowed('tcp/65536');check_lab(false,'invalid port');}catch(InvalidArgumentException $e){check_lab(true,'invalid port rejected');}
$p6=array_replace($p,['family'=>'6','src'=>'2001:db8:1::10','dst'=>'2001:db8:2::1','local_ips'=>['2001:db8:2::1'],'local_ip'=>'2001:db8:2::1']);
$r=iptm_security_lab($rules,$p6,['udp/51820'],true);
check_lab(count($r)===16,'16 static IPv6 cases');

$transit=array_replace($p,['flow'=>'forward','in'=>'iot0','out'=>'lan0','src'=>'192.0.2.20','dst'=>'198.51.100.20']);
$r=iptm_security_lab(parse_rules($base."-A FORWARD -i iot0 -o lan0 -p tcp --dport 443 -j ACCEPT\nCOMMIT\n"),$transit,[],false);
check_lab($get($r,'TCP 443')['status']==='SCOSTAMENTO (STATICO)','unexpected IoT to LAN transit');
check_lab($get($r,'TCP 22')['status']==='COERENTE (STATICO)','other transit denied');
$r=iptm_security_lab(parse_rules($base."-A FORWARD -i iot0 -o lan0 -p tcp --dport 443 -j ACCEPT\nCOMMIT\n"),$transit,['tcp/443'],false);
check_lab($get($r,'TCP 443')['status']==='COERENTE (STATICO)','explicit transit exception');
$r=iptm_security_lab(parse_rules($base."-A INPUT -i wan0 -p udp --dport 51820 -j ACCEPT\nCOMMIT\n"),$p,['udp/51820'],true);
check_lab($get($r,'Sorgente non ammessa 10.0.0.1')['possible_exposure'],'spoof probes permitted service');
$r=iptm_security_lab(parse_rules($base."-A INPUT -i wan0 -s 10.0.0.0/8 -j DROP\n-A INPUT -i wan0 -p udp --dport 51820 -j ACCEPT\nCOMMIT\n"),$p,['udp/51820'],true);
check_lab($get($r,'Sorgente non ammessa 10.0.0.1')['status']==='COERENTE (STATICO)','source guard before exception');
$r=iptm_security_lab(parse_rules($base."COMMIT\n"),$p,[],true);
check_lab($get($r,'Sorgente non ammessa 10.0.0.1')['status']==='INDETERMINATO','no control service cannot prove source guard');
$r=iptm_security_lab(parse_rules($base."COMMIT\n"),array_replace($transit,['out'=>'iot0']),[],false);
check_lab($get($r,'TCP 22')['status']==='INDETERMINATO','same interface not proof of isolation');

$coverage=iptm_security_lab_intervals(parse_rules($base."-A INPUT -p tcp -m multiport --dports 10000:10003,55555 -j ACCEPT\nCOMMIT\n"),$p,[]);
check_lab($coverage['covered']===131070,'full fixed tuple destination port partition');
check_lab(count(array_filter($coverage['rows'],static fn($r)=>$r[5]==='SCOSTAMENTO (STATICO)'))===2,'unlisted port intervals visible');
$coverage=iptm_security_lab_intervals(parse_rules($base."-A INPUT -p tcp ! --dport 443 -j ACCEPT\nCOMMIT\n"),$p,['tcp/443']);
check_lab($coverage['covered']===131070,'negated port boundary');
check_lab(count(array_filter($coverage['rows'],static fn($r)=>$r[5]==='SCOSTAMENTO (STATICO)'))===3,'negated port mismatches');
$coverage=iptm_security_lab_intervals(parse_rules($base."-A INPUT -m set --match-set blocked src -j DROP\nCOMMIT\n"),$p,[]);
check_lab($coverage['covered']===0&&$coverage['status']==='INDETERMINATO','dynamic match cannot prove complete port range');
$coverage=iptm_security_lab_intervals(parse_rules($base."COMMIT\n*nat\n:PREROUTING ACCEPT [0:0]\n-A PREROUTING -p tcp --dport 80 -j REDIRECT --to-ports 8080\nCOMMIT\n"),$p,[]);
check_lab($coverage['covered']===0,'NAT invalidates port partition proof');

$r=iptm_security_lab(parse_rules($base."COMMIT\n"),$p,['udp/51820'],true);
check_lab($get($r,'Sorgente non ammessa 10.0.0.1')['status']==='INDETERMINATO','declared but denied control cannot prove source guard');
