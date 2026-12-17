<?php
/** Read-only tests for dual-stack declared service comparisons. */
require __DIR__.'/../modules/42_policy_review.php';
function ck($x,$why){if(!$x)throw new RuntimeException($why);}
function rules6(array $body,string $extra='',string $output='DROP'):string{
    return "# Generato da iptables-manager (IPv6)\n*filter\n:INPUT DROP [0:0]\n:FORWARD DROP [0:0]\n:OUTPUT $output [0:0]\n".$extra.implode("\n",$body)."\nCOMMIT\n";
}
$V=['ssh'=>1,'ssh_port'=>'2222','lan_if'=>'bond0','wan_if'=>'eth1','wg_on'=>1,'wg_if'=>'wg0','wg_port'=>'51820'];
$core=['-A INPUT -i lo -j ACCEPT','-A INPUT -m conntrack --ctstate INVALID -j DROP','-A INPUT ! -i lo -s ::1/128 -j DROP','-A INPUT -m conntrack --ctstate RELATED,ESTABLISHED -j ACCEPT'];
// Actual IPv6 generator shapes: unsupported hop limit, named echo-request,
// and rate-limit matches cannot match TCP/UDP just because they are opaque.
$control=['-A INPUT -p ipv6-icmp --icmpv6-type 135 -m hl --hl-eq 255 -j ACCEPT','-A INPUT -i eth1 -s fe80::/10 -p ipv6-icmp --icmpv6-type 134 -m hl --hl-eq 255 -j ACCEPT','-A INPUT -i eth1 -p ipv6-icmp --icmpv6-type echo-request -m limit --limit 10/sec --limit-burst 20 -m conntrack --ctstate NEW -j ACCEPT'];
$admin='-A INPUT -i bond0 -s 2001:db8:1::/64 -p tcp --dport 2222 -m conntrack --ctstate NEW --syn -j ACCEPT';
$dns='-A INPUT -i wg0 -s fd00:2::/64 -p udp --dport 53 -m conntrack --ctstate NEW -j ACCEPT';
$dnsLocal='-A INPUT -i bond0 -s 2001:db8:1::/64 -p udp --dport 53 -m conntrack --ctstate NEW -j ACCEPT';
$dhcp='-A INPUT -i eth1 -p udp --sport 547 --dport 546 -j ACCEPT';
$listener='-A INPUT -i eth1 -p udp --dport 51820 -m conntrack --ctstate NEW -j ACCEPT';
$software='-A INPUT -i bond0 -s 2001:db8:1::/64 -p tcp --dport 8443 -m conntrack --ctstate NEW -j ACCEPT';
$forward='-A FORWARD -i wg0 -o bond0 -s fd00:2::/64 -d 2001:db8:1::/64 -m conntrack --ctstate NEW -j ACCEPT';
$rows=array_merge($core,$control,[$dhcp,'# IPTM6-NEW-START','# IPTM6-ZONE-INSERT',$admin,$dns,$dnsLocal,$listener,$software,$forward]);
$a=rules6($rows);$cmp=fn($before,$after,$v=null)=>iptm_genietto_service_compare($before,$after,100000,2000,6,$v??$V);
$r=$cmp($a,$a);ck($r['valid']&&!$r['complete']&&!$r['changed'],'known transport scope with control/broad omissions '.json_encode($r));
foreach(['management','dns','iot','vpn','software'] as $g)ck($r['groups'][$g]['unchanged_accept']>0,'unaffected transport '.$g.' '.json_encode($r));
// DNS over WireGuard retains its declared port group without claiming a resolver.
ck($r['groups']['control6']['unsupported_before']===3,'IPv6 control excluded explicitly');
ck(!isset($r['groups']['mail']),'generic 8443 not identified as MailGuard');
$deny='-A INPUT -i bond0 -s 2001:db8:1:0:8000::/65 -p tcp --dport 2222 -j DROP';
$b=rules6(array_merge([$deny],$rows));$r=$cmp($a,$b);
ck($r['valid']&&$r['changed']&&$r['management_loss'],'partial management loss '.json_encode($r));
$w=$r['groups']['management']['examples']['loss']['tuple'];ck($w['-s']==='2001:db8:1:0:8000::'&&$w['--dport']===2222&&$w['-i']==='bond0','128-bit witness within grant');
ck($r['groups']['software']['loss']===0,'other service not confused with SSH');
// Rate-limited SSH remains UNKNOWN within its actual port scope; no proof of loss.
$sshLimitDrop=str_replace(' -j ACCEPT',' -m recent --name IPTM6-SSH --update --seconds 60 --hitcount 5 -j DROP',$admin);
$sshLimitAccept=str_replace(' -j ACCEPT',' -m recent --name IPTM6-SSH --set -j ACCEPT',$admin);
$dynamic=rules6(array_merge($core,$control,[$sshLimitDrop,$sshLimitAccept,$software]));
$r=$cmp($dynamic,$dynamic);ck($r['groups']['management']['unknown']>0&&!$r['management_loss'],'recent dynamic abstention '.json_encode($r));ck($r['groups']['software']['unchanged_accept']>0,'recent does not obscure unrelated port');
// An opaque IPSet may match any transport packet and must not be bypassed.
$opaque=rules6(array_merge(['-A INPUT -m set --match-set TEST src -j DROP'],$rows));
$r=$cmp($a,$opaque);ck(!$r['complete']&&!$r['management_loss']&&$r['groups']['management']['unknown']>0,'dynamic IPSet barrier');
// Ordinary IPv6 DNS declaration on the configured LAN, without app guessing.
$lanDns='-A INPUT -i bond0 -s 2001:db8:1::/64 -p udp --dport 53 -j ACCEPT';
$single=rules6([$lanDns]);$r=$cmp($single,rules6([]));ck($r['groups']['dns']['loss']>0&&!$r['management_loss'],'removed explicit DNS port');
$r=$cmp(rules6([]),$single);ck($r['groups']['dns']['gain']>0,'new DNS permission');
$r=$cmp($single,$single,[]);ck($r['complete']&&!$r['changed'],'no guessed settings required for explicit DNS port');
// Broad transport projection is sampled, not silently counted as full grant.
$r=$cmp(rules6([$forward]),rules6([]));ck($r['groups']['vpn']['loss']>0&&$r['groups']['vpn']['unsupported_before']>0&&!$r['complete'],'broad forwarding projection');
// Other user chains are not inferred as services without the caller context.
$r=$cmp(rules6(['-A INPUT -j IPTM6-IOT-IN','-A IPTM6-IOT-IN -p udp --dport 53 -j ACCEPT'],':IPTM6-IOT-IN - [0:0]' . "\n"),rules6([]));ck(!$r['complete']&&$r['groups']['iot']['unsupported_before']===1,'user chain uncovered');
$r=$cmp(rules6([], '', 'ACCEPT'),rules6([], '', 'ACCEPT'));ck(!$r['complete']&&$r['groups']['unmapped6']['unsupported_before']===1,'implicit policy not a declared service');
$r=$cmp(rules6(['-A INPUT -s 192.0.2.0/24 -p tcp --dport 2222 -j ACCEPT']),rules6([]));ck(!$r['complete']&&!$r['management_loss']&&$r['groups']['unmapped6']['unsupported_before']===1,'wrong family never yields proof');
$r=$cmp($a,$a."*nat\n:PREROUTING ACCEPT [0:0]\nCOMMIT\n");ck($r['other_tables_changed'],'non-filter difference preserved');
$r=iptm_genietto_service_compare($a,$b,100,2000,6,$V);ck(!$r['complete']&&$r['work']<=100,'budget');
$r=$cmp('broken',$a);ck(!$r['valid']&&!$r['complete'],'bad ruleset');
$r=iptm_genietto_service_compare($a,$b,1000,100,5,$V);ck(!$r['valid'],'bad family');
// Exact supported syntax only; quote tricks, repeated unsupported predicates,
// and unrelated modules are not simplified.
foreach(['-A INPUT -p tcp -m comment --comment " -m hl --hl-eq 255 " -j ACCEPT','-A INPUT -p tcp --dport 22 -m hl --hl-eq 255 -j ACCEPT','-A INPUT -p ipv6-icmp -m hl --hl-eq 255 -m hl --hl-eq 1 -j ACCEPT','-A INPUT -p tcp -m recent --name OTHER --set -j ACCEPT'] as $bad)ck(iptm_symbolic_partial_ipv6_rule($bad)===null,'unsafe partial model '.$bad);
// Known opaque IPv6 rule remains UNKNOWN for its own protocol in global analysis.
$r=iptm_genietto_symbolic_compare(rules6([$control[0]]),rules6([]),6,100000);ck(!$r['complete']&&$r['unknown_regions']>0&&!$r['different_regions'],'hop-limit still opaque');
function h($v){return htmlspecialchars((string)$v,ENT_QUOTES|ENT_SUBSTITUTE,'UTF-8');}
$r=$cmp($a,$b);$html=iptm_genietto_service_ui($r);ck(str_contains($html,'id="genietto-service-impact-6"')&&str_contains($html,'IPv6')&&str_contains($html,'2001:db8:1:0:8000::'),'IPv6 report and witness');
echo "PASS: IPv6 transport scopes, 128-bit counterexamples, recent/ICMP barriers, broad/implicit scope, budget, malformed data and UI\n";
// Correlate only known differences, without turning graph edges into causes.
$dnsLoss=$cmp($single,rules6([]));$mgLoss=$cmp(rules6([$admin]),rules6([]));
$model=iptm_genietto_system_model(['wg_on'=>1,'dns_redirect'=>1,'iot_policies'=>[]],[],[],[],'',time());
$f=iptm_genietto_service_findings([6=>$dnsLoss],$model);ck(count($f)===1&&$f[0]['subject']==='dns'&&$f[0]['priority']==='alto','DNS finding grouped');
ck(str_contains($f[0]['proposal'],'MailGuard')&&str_contains($f[0]['proposal'],'IoT')&&str_contains($f[0]['risk'],'non prova del guasto'),'dependent checks, not inferred outage');
ck(iptm_genietto_service_findings([6=>$dnsLoss],$model)===$f,'deterministic finding');
$changedIdentity=$cmp($single."# updated snapshot\n",rules6([]));$f2=iptm_genietto_service_findings([6=>$changedIdentity],$model);ck($f2[0]['id']!==$f[0]['id'],'revision-bound finding');
$bad=$dnsLoss;$bad['valid']=false;ck(iptm_genietto_service_findings([6=>$bad],$model)===[],'invalid comparison not correlated');
$bad=$dnsLoss;$bad['groups']['dns']['examples']['loss']['before']='UNKNOWN';ck(iptm_genietto_service_findings([6=>$bad],$model)===[],'unknown example not promoted');
$mg=iptm_genietto_service_findings([6=>$mgLoss],$model);ck($mg[0]['priority']==='critico'&&$mg[0]['subject']==='management','known management loss priority');
$plan=iptm_genietto_problem_plan(['groups'=>['Impatto servizi'=>array_merge($f,$mg)]],[],[]);$by=array_column($plan['groups'],null,'id');ck($by['dns']['findings'][0]['id']===$f[0]['id']&&$by['management']['priority']==='critico','findings integrated into dynamic problem groups');
$unknown=$cmp($a,$opaque);foreach(iptm_genietto_service_findings([6=>$unknown],$model) as $finding)ck($finding['subject']!=='management','opaque management never a proved loss');
// Independent exhaustive oracle over the address halves and port atoms of
// small generated IPv6 policies. The preceding opaque ICMP rule is disjoint.
mt_srand(611);$anchor='-A INPUT -i bond0 -s 2001:db8:1::/64 -p tcp --dport 100:103 -j ACCEPT';
function oracle6(array $policy,int $half,int $port):string{foreach($policy as [$side,$lo,$hi,$target])if(($side===2||$side===$half)&&$lo<=$port&&$port<=$hi)return $target;return 'ACCEPT';}
function render6(array $policy):array{return array_map(fn($x)=>'-A INPUT -i bond0 -s '.(['2001:db8:1::/65','2001:db8:1:0:8000::/65','2001:db8:1::/64'][$x[0]]).' -p tcp --dport '.$x[1].':'.$x[2].' -j '.$x[3],$policy);}
for($i=0;$i<32;$i++){
    $l=[];for($j=0;$j<4;$j++){$lo=mt_rand(100,103);$hi=mt_rand($lo,103);$l[]=[mt_rand(0,2),$lo,$hi,mt_rand(0,1)?'ACCEPT':'DROP'];}
    $r=$l;if($i%3===0)$r[0][3]=$l[0][3]==='ACCEPT'?'DROP':'ACCEPT';elseif($i%3===1)[$r[0],$r[1]]=[$r[1],$r[0]];
    $expected=false;for($half=0;$half<2;$half++)for($port=100;$port<=103;$port++)if(oracle6($l,$half,$port)!==oracle6($r,$half,$port))$expected=true;
    $result=$cmp(rules6(array_merge([$control[0]],render6($l),[$anchor])),rules6(array_merge([$control[0]],render6($r),[$anchor])));
    ck($result['valid']&&!$result['groups']['software']['unknown']&&$result['changed']===$expected,'independent IPv6 oracle '.$i);
    foreach($result['groups']['software']['examples'] as $w){$binary=inet_pton($w['tuple']['-s']);$half=(ord($binary[8])&128)?1:0;$port=$w['tuple']['--dport'];ck(oracle6($l,$half,$port)===$w['before']&&oracle6($r,$half,$port)===$w['after'],'concrete IPv6 witness '.$i);}
}
echo "PASS: revision-bound dependency findings, grouped priorities and 32 independent IPv6 policy oracles\n";
