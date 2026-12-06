<?php
require_once __DIR__.'/../modules/03_rule_generation.php';
require_once __DIR__.'/../modules/11_firewall_transaction.php';
require_once __DIR__.'/../modules/42_policy_review.php';
function extcheck(bool $ok,string $label): void {if(!$ok){fwrite(STDERR,"FAIL ".$label.PHP_EOL);exit(1);}}
$s=['lan_nets'=>'192.168.1.0/24','time_gate_local4'=>'192.168.1.10|192.168.1.1|tcp|8443|2027-01-01T08:00|2027-01-01T18:00',
'v6'=>['on'=>1,'mode'=>'router','lan_if'=>'eth1','wan_if'=>'eth0','lan_prefix'=>'2001:db8:1::1/64','time_gate6'=>"local|2001:db8:1::10|2001:db8:1::1|tcp|8443|2027-01-01T08:00|2027-01-01T18:00\nforward|2001:db8:1::10|2001:db8:2::20|udp|443|2027-01-01T08:00|2027-01-01T18:00"]];
function gate_dump(array $p,string $extra=''): string {
    $out="*filter\n:INPUT DROP [0:0]\n:FORWARD DROP [0:0]\n:OUTPUT ACCEPT [0:0]\n";
    foreach(array_keys($p) as $c)if(!in_array($c,['INPUT','OUTPUT','FORWARD'],true))$out.=":$c - [0:0]\n";
    $out.="-A INPUT -i lo -j ACCEPT\n".$extra;
    foreach($p as $r)$out.=implode("\n",$r)."\n";
    return $out."COMMIT\n";
}
$p=iptm_time_gate_extended($s,4);
extcheck(count($p['INPUT'])===2&&count($p['OUTPUT'])===2,'local directions');
extcheck(str_contains($p['OUTPUT'][0],'! -o lo')&&str_contains($p['OUTPUT'][0],'--ctorigdstport 8443'),'reply tuple');
extcheck(iptm_time_gate_extended_integrity(gate_dump($p),$s,4)==='','local integrity');
extcheck(iptm_time_gate_extended_integrity(gate_dump($p,"-A OUTPUT -j ACCEPT\n"),$s,4)!=='','early output bypass');
$q=iptm_time_gate_extended($s,6);
extcheck(count($q['FORWARD'])===3&&count($q['INPUT'])===2,'dual mode');
extcheck(iptm_time_gate_extended_integrity(gate_dump($q),$s,6)==='','IPv6 integrity');
extcheck(iptm_time_gate_extended_integrity(str_replace('-j RETURN','-j ACCEPT',gate_dump($q)),$s,6)!=='','tampered');
try{iptm_time_gate_extended(array_replace($s,['time_gate_local4'=>str_replace('192.168.1.10','192.0.2.10',$s['time_gate_local4'])]),4);extcheck(false,'source');}catch(RuntimeException|InvalidArgumentException $e){}
echo "OK: extended time ceilings".PHP_EOL;
