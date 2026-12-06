<?php
require_once __DIR__.'/../modules/03_rule_generation.php';
require_once __DIR__.'/../modules/11_firewall_transaction.php';
require_once __DIR__.'/../modules/42_policy_review.php';
function qcheck(bool $ok,string $label): void {if(!$ok){fwrite(STDERR,"FAIL ".$label.PHP_EOL);exit(1);}}
$s=['lan_if'=>'eth1','wan_if'=>'eth0','quarantine_vlan'=>'eth1.20|02:ab:00:00:00:01'];
$links=[['ifname'=>'eth1.20','linkinfo'=>['info_kind'=>'vlan']]];
$p=iptm_quarantine_plan($s,$links);
qcheck($p['FORWARD']===['-A FORWARD -i eth1.20 -j IPTM-QUARANTINE'],'hook');
qcheck($p['IPTM-QUARANTINE']===['-A IPTM-QUARANTINE -m mac --mac-source 02:ab:00:00:00:01 -j RETURN','-A IPTM-QUARANTINE -j DROP'],'default deny');
qcheck(iptm_quarantine_plan(array_replace($s,['quarantine_vlan'=>'eth1.20|']),$links)['IPTM-QUARANTINE']===['-A IPTM-QUARANTINE -j DROP'],'deny all');
$prefix="*filter\n:INPUT DROP [0:0]\n:FORWARD DROP [0:0]\n:OUTPUT ACCEPT [0:0]\n:IPTM-QUARANTINE - [0:0]\n";
$rules=implode("\n",array_merge(...array_values($p)))."\nCOMMIT\n";
qcheck(iptm_quarantine_integrity($prefix.$rules,$s,$links)==='','integrity');
qcheck(iptm_quarantine_integrity($prefix.str_replace('02:ab','02:AB',$rules),$s,$links)==='','kernel MAC normalization');
qcheck(iptm_quarantine_integrity($prefix."-A FORWARD -j ACCEPT\n".$rules,$s,$links)!=='','early bypass');
qcheck(iptm_quarantine_integrity($prefix.str_replace('-j RETURN','-j ACCEPT',$rules),$s,$links)!=='','tampered');
foreach(['eth1|02:ab:00:00:00:01','eth1.20|01:ab:00:00:00:01','eth1.20|02:ab:00:00:00:01,02:ab:00:00:00:01'] as $bad){
    try{iptm_quarantine_plan(array_replace($s,['quarantine_vlan'=>$bad]),$links);qcheck(false,'invalid');}catch(RuntimeException $e){}
}
echo "OK: VLAN default-deny admission ceiling".PHP_EOL;
