<?php
require __DIR__.'/../modules/42_policy_review.php';
function ensure($x,$msg){if(!$x)throw new RuntimeException($msg);}
function grant($proto='tcp',$dst='',$port='1:65535',$peer='10.19.165.2/32',$if='bond0'){
 return '-A FORWARD -i wg0 -s '.$peer.' -m conntrack --ctstate NEW -o '.$if.($dst!==''?' -d '.$dst:'').' -p '.$proto.' --dport '.$port.' -j ACCEPT';
}
$tcp=grant('tcp','192.168.1.0/24');$udp=grant('udp','192.168.1.0/24');$alltcp=grant();$alludp=grant('udp');
$rows=[$tcp,$udp,$alltcp,$alludp];
$p=iptm_semantic_grant_plan($rows,'FORWARD');
ensure($p['rules']===[$alltcp,$alludp]&&count($p['proofs'])===2,'LAN-specific redundant late grants');
ensure(iptm_semantic_grant_plan([$alltcp,$tcp],'FORWARD')['rules']===[$alltcp],'later shadow');
ensure(iptm_semantic_grant_plan([$tcp,$tcp],'FORWARD')['rules']===[$tcp],'equal keeps one');
foreach(['-A FORWARD -p tcp -j DROP','-A FORWARD -j LOG','-A FORWARD -j CUSTOM','-A FORWARD -m set --match-set x src -j ACCEPT','-A FORWARD -m recent --name test --set -j ACCEPT'] as $barrier)
 ensure(iptm_semantic_grant_plan([$tcp,$barrier,$alltcp],'FORWARD')['rules']===[$tcp,$barrier,$alltcp],'opaque barrier preserved');
foreach([grant('udp'),grant('tcp','','80'),grant('tcp','','1:65535','10.19.165.3/32'),grant('tcp','','1:65535','10.19.165.2/32','eth1')] as $different)
 ensure(iptm_semantic_grant_plan([$tcp,$different],'FORWARD')['rules']===[$tcp,$different],'different protocol, scope or range preserved');
ensure(iptm_semantic_grant_plan(array_fill(0,513,$tcp),'FORWARD')['limited']===true,'bounded size');
$guard="-A FORWARD -i wg0 -m conntrack --ctstate NEW -j GUARD\n";
$header="*filter\n:INPUT DROP [0:0]\n:FORWARD DROP [0:0]\n:OUTPUT ACCEPT [0:0]\n:GUARD - [0:0]\n".$guard."# >>> IPTM:wg-peer-grant-forward - grants\n";
$tail="# <<< IPTM:wg-peer-grant-forward\n-A GUARD -d 10.0.0.0/8 -j DROP\nCOMMIT\n";
$before=$header.implode("\n",$rows)."\n".$tail;
$after=$header.implode("\n",$p['rules'])."\n".$tail;
ensure(iptm_genietto_semantic_verify($before,$after,['semantic_wg_forward4']),'all tables/chain rules comparison');
ensure(!iptm_genietto_semantic_verify($before,str_replace($guard,'',$after),['semantic_wg_forward4']),'guard removal forbidden');
ensure(!iptm_genietto_semantic_verify($before,str_replace(':INPUT DROP',':INPUT ACCEPT',$after),['semantic_wg_forward4']),'policy drift forbidden');
ensure(!iptm_genietto_semantic_verify($before,$after,['semantic_wg_input4']),'unselected changes forbidden');
ensure(!iptm_genietto_semantic_verify($before,$before,['semantic_wg_forward4']),'missing expected deletion');
ensure(!iptm_genietto_semantic_options(str_replace('# <<< IPTM:wg-peer-grant-forward','# <<< IPTM:bad',$before)),'malformed block fails closed');
echo "Semantic grant proof/guard/selection tests passed\n";
