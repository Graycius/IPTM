<?php
require_once __DIR__.'/../modules/03_rule_generation.php';
require_once __DIR__.'/../modules/11_firewall_transaction.php';
function dump_plan(string $table,array $base,array $plans): string {
    $out="*$table\n";
    foreach($base as $c=>$policy)$out.=":$c $policy [0:0]\n";
    $custom=[];
    foreach($plans as $plan)foreach($plan as $c=>$rows)if(!isset($base[$c]))$custom[$c]=true;
    foreach(array_keys($custom) as $c)$out.=":$c - [0:0]\n";
    foreach($plans as $plan)foreach($plan as $rows)$out.=implode("\n",$rows)."\n";
    return $out."COMMIT\n";
}
$family=$argv[1]??'';
$s=['lan_if'=>'eth1','wan_if'=>'eth0','lan_nets'=>'192.168.1.0/24','quarantine_vlan'=>'eth1.20|02:ab:00:00:00:01',
    'nat11'=>'192.0.2.10|192.168.1.10','nat11_hairpin'=>1,
    'time_gate4'=>'192.168.1.10|192.0.2.20|tcp|443|2027-01-01T08:00|2027-01-01T18:00',
    'v6'=>['on'=>1,'mode'=>'router','lan_if'=>'eth1','wan_if'=>'eth0','lan_prefix'=>'2001:db8:1::1/64','time_gate6'=>'forward|2001:db8:1::10|2001:db8:2::20|tcp|443|2027-01-01T08:00|2027-01-01T18:00']];
$links=[['ifname'=>'eth1.20','linkinfo'=>['info_kind'=>'vlan']]];
$q=iptm_quarantine_plan($s,$links);
$base=['INPUT'=>'DROP','FORWARD'=>'DROP','OUTPUT'=>'ACCEPT'];
if($family==='4'){
    echo dump_plan('filter',$base,[$q,iptm_time_gate4_plan($s)]);
    echo dump_plan('nat',['PREROUTING'=>'ACCEPT','INPUT'=>'ACCEPT','OUTPUT'=>'ACCEPT','POSTROUTING'=>'ACCEPT'],[iptm_nat11_plan($s,['eth0'=>['192.0.2.1/24'],'eth1'=>['192.168.1.1/24']])]);
}elseif($family==='6')echo dump_plan('filter',$base,[$q,iptm_time_gate_extended($s,6)]);
else exit(2);
