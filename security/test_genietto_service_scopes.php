<?php
/** Bounded declared service FILTER comparisons; synthetic policies only. */
require __DIR__.'/../modules/42_policy_review.php';
function ck($x,$why){if(!$x)throw new RuntimeException($why);}
function block($id,$rule){return "# >>> IPTM:$id - fixture\n$rule\n# <<< IPTM:$id\n";}
function policy($body,$extra=''){return "*filter\n:INPUT DROP [0:0]\n:FORWARD DROP [0:0]\n:OUTPUT DROP [0:0]\n$extra$body\nCOMMIT\n";}
$admin='-A INPUT -i bond0 -s 192.0.2.0/24 -p tcp -m multiport --dports 22,8443 -j ACCEPT';
$dns='-A INPUT -i wg0 -s 198.51.100.2/32 -d 192.0.2.1/32 -p udp --dport 53 -j ACCEPT';
$vpn='-A FORWARD -i wg0 -o bond0 -s 198.51.100.2/32 -d 192.0.2.8/32 -p tcp --dport 993 -j ACCEPT';
$app='-A INPUT -i bond0 -s 192.0.2.0/24 -p tcp --dport 8444 -j ACCEPT';
$a=policy(block('lockout',$admin).block('wg-dns-input',$dns).block('wg-peer-grant-forward',$vpn).block('apps',$app));
$b=policy('-A INPUT -i bond0 -s 192.0.2.128/25 -p tcp --dport 8443 -j DROP'."\n".block('lockout',$admin).block('wg-dns-input',$dns).block('wg-peer-grant-forward',$vpn).block('apps',$app));
$r=iptm_genietto_service_compare($a,$b,100000,2000);ck($r['valid']&&$r['complete']&&$r['management_loss']&&$r['changed'],'known partial management loss '.json_encode($r));
ck($r['groups']['management']['loss']>0&&$r['groups']['management']['unchanged_accept']>0,'restricted union');
$w=$r['groups']['management']['examples']['loss']['tuple'];ck($w['-s']==='192.0.2.128'&&$w['--dport']===8443&&$w['-i']==='bond0','witness restricted to declared grant');
foreach(['dns','vpn','software'] as $g)ck(!$r['groups'][$g]['loss']&&$r['groups'][$g]['unchanged_accept']>0,'other service intact '.$g);
$r=iptm_genietto_service_compare($a,$a,100000,2000);ck($r['complete']&&!$r['changed']&&!$r['management_loss'],'unchanged baseline');
$r=iptm_genietto_service_compare($a,policy(block('lockout',$admin).block('wg-peer-grant-forward',$vpn).block('apps',$app)),100000,2000);ck($r['groups']['dns']['loss']>0&&!$r['management_loss'],'removed declared DNS grant');
$r=iptm_genietto_service_compare(policy(block('lockout',$admin)), $a,100000,2000);ck($r['groups']['dns']['gain']>0&&$r['groups']['vpn']['gain']>0,'new grants separately counted');
$r=iptm_genietto_service_compare($a,policy('-A INPUT -m set --match-set TEST src -j DROP'."\n".block('lockout',$admin).block('wg-dns-input',$dns).block('wg-peer-grant-forward',$vpn)),100000,2000);ck(!$r['complete']&&!$r['management_loss']&&$r['groups']['management']['unknown']>0,'opaque dynamic match never a known loss');
$r=iptm_genietto_service_compare($a,policy(block('lockout',$admin).block('wg-wan','-A FORWARD -i wg0 -j ACCEPT')),100000,2000);ck(!$r['complete']&&$r['groups']['vpn']['unsupported_after']===1,'unmodeled broad grant reported');
$r=iptm_genietto_service_compare($a,$b,100,2000);ck(!$r['complete']&&$r['work']<=100,'budget bounded');
$r=iptm_genietto_service_compare($a,str_replace('# <<< IPTM:lockout','# <<< IPTM:unknown',$a),100000,2000);ck(!$r['valid']&&!$r['complete'],'invalid markers rejected');
$r=iptm_genietto_service_compare(policy(''),policy(''),100000,2000);ck($r['valid']&&!$r['complete']&&!$r['groups'],'no grants not success');
$r=iptm_genietto_service_compare($a,$a."*nat\n:PREROUTING ACCEPT [0:0]\nCOMMIT\n",100000,2000);ck($r['other_tables_changed'],'NAT not inferred');
// A kernel dump lacks IPTM comments; use scopes declared in the draft.
$live=preg_replace('/^#.*\n/m','',$a);$r=iptm_genietto_service_compare($live,$a,100000,2000);ck($r['complete']&&!$r['changed']&&$r['groups']['management']['checked']===1,'live vs declared draft');
$many='';for($i=0;$i<80;$i++)$many.='-A INPUT -p tcp --dport '.(10000+$i)." -j ACCEPT\n";
$bulk=policy(block('apps',trim($many)).block('wg-dns-input',$dns));$r=iptm_genietto_service_compare($bulk,$bulk,100000,2000);ck(!$r['complete']&&$r['pending']>0&&$r['groups']['dns']['checked']===1,'cap with fair scheduling');
// Use the exact generator form with the comment AFTER ACCEPT, and the
// iptables-save form with the comment before the jump. Both are equivalent.
$mg='-A INPUT -s 192.0.2.0/24 -p tcp -m multiport --dports 8443,11334 -m conntrack --ctstate NEW -j ACCEPT -m comment --comment "IPTM-app:mailguard"';
$dnsApp='-A INPUT -s 192.0.2.0/24 -p udp --dport 53 -m conntrack --ctstate NEW -j ACCEPT -m comment --comment "IPTM-app:unbound"';
$tagged=policy(block('apps',$mg."\n".$dnsApp));
$canonical=policy(block('apps',str_replace(' -j ACCEPT -m comment --comment "IPTM-app:mailguard"',' -m comment --comment "IPTM-app:mailguard" -j ACCEPT',$mg)."\n".str_replace(' -j ACCEPT -m comment --comment "IPTM-app:unbound"',' -m comment --comment "IPTM-app:unbound" -j ACCEPT',$dnsApp)));
$r=iptm_genietto_service_compare($tagged,$canonical,100000,2000);ck($r['complete']&&$r['groups']['mail']['unchanged_accept']>0&&$r['groups']['dns']['unchanged_accept']>0,'real generator app syntax '.json_encode($r));
$r=iptm_genietto_service_compare($tagged,policy(block('apps',$dnsApp)),100000,2000);ck($r['groups']['mail']['loss']>0&&!$r['groups']['dns']['loss'],'mailguard distinct from DNS');
$r=iptm_genietto_symbolic_compare($tagged,$canonical,4,100000);ck($r['complete']&&!$r['different_regions'],'global symbolic exact app comment normalization');
$bad=$mg.' --log-prefix x';ck(iptm_symbolic_normalize_app_rule($bad)===$bad,'no arbitrary suffix rewrite');
echo "PASS: scoped service comparison, loss/gain, witness, kernel, unknown, limits and no-scope semantics\n";
