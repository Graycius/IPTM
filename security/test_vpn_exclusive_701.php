<?php
declare(strict_types=1);
// Offline unit regressions: no firewall, network, privileges or bootstrap.
require_once __DIR__.'/../modules/03_rule_generation.php';
function check701(bool $ok,string $label): void {if(!$ok)throw new RuntimeException($label);echo "OK ".$label.PHP_EOL;}
$S=['wg_on'=>1,'wg_profiles_enabled'=>1,'wg_profiles_direct'=>1,'wg_if'=>'wg0','wg_profiles4'=>''];
$cases=[
    ['svc-fwd','FORWARD','-A FORWARD -i wg0 -m conntrack --ctstate NEW -j ACCEPT',true],
    ['svc-fwd','FORWARD','-A FORWARD -i bond0 -o wg0 -s 192.168.1.0/24 -j ACCEPT',true],
    ['svc-fwd','FORWARD','-A FORWARD -i bond0 -o bond0 -j ACCEPT',false],
    ['svc-fwd','FORWARD','-A FORWARD ! -i wg0 -j ACCEPT',false],
    ['svc-fwd','FORWARD','-A FORWARD -i wg01 -j ACCEPT',false],
    ['svc-fwd','FORWARD','-A FORWARD -i wg0 -j DROP',false],
    ['apps','INPUT','-A INPUT -i wg0 -p tcp --dport 3306 -j ACCEPT',true],
    ['apps','INPUT','-A INPUT -i bond0 -p tcp --dport 3306 -j ACCEPT',false],
    ['lockout','INPUT','-A INPUT -i wg0 -p tcp --dport 8089 -j ACCEPT',true],
    ['ssh-acc','INPUT','-A INPUT -i wg0 -p tcp --dport 22 -m recent --set -j ACCEPT',false],
    ['wg-peer-grant-input','INPUT','-A INPUT -i wg0 -p tcp --dport 8123 -j ACCEPT',false],
    ['wg-peer-grant-forward','FORWARD','-A FORWARD -i wg0 -s 10.19.165.2/32 -j ACCEPT',false],
    ['cust-explicit','FORWARD','-A FORWARD -i wg0 -j ACCEPT',false],
];
foreach($cases as [$id,$chain,$rule,$want])check701(iptm_wg_shadowed_generic_accept($id,$chain,$rule,$S)===$want,$id.' '.$rule);
$legacy=$S;$legacy['wg_profiles_direct']=0;
check701(!iptm_wg_shadowed_generic_accept('svc-fwd','FORWARD',$cases[0][2],$legacy),'legacy unchanged');
$hooks=iptm_wg_docker_guard_rules('wg0');
check701(count($hooks)===4,'four Docker guards');
check701(!str_contains(implode("\n",$hooks),'-j ACCEPT'),'Docker guard never grants access');
check701(in_array('-A DOCKER-USER -i wg0 -m conntrack --ctstate NEW,UNTRACKED -j IPTM-WGP-FW',$hooks,true),'Docker VPN ingress guard');
check701(in_array('-A DOCKER-USER -o wg0 -m conntrack --ctstate NEW,UNTRACKED -j IPTM-WGP-TO',$hooks,true),'Docker VPN return-direction guard');
