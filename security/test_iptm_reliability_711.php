<?php
/** Regression fixtures for authentication resource use, rate limits and IPv6
 * audit coverage. No privileged operations, network or real account data. */
require __DIR__.'/../modules/01_core_utilities.php';
require __DIR__.'/../modules/03_rule_generation.php';
$GLOBALS['_Sc']=[];  // settings cache provided by the web bootstrap
require __DIR__.'/../modules/42_policy_review.php';
function need($ok,string $why):void{if(!$ok)throw new RuntimeException($why);}
$now=1000000;
$hist=['acct:fixture'=>array_fill(0,8,$now-500),'acct:other'=>[$now-400],'acct:expired'=>[$now-601]];
for($i=0;$i<100;$i++)$hist['2001:db8::'.dechex($i)]=[$now-1];
$hist['192.0.2.10']=array_fill(0,5,$now-550);
$r=iptm_login_failures_prune($hist,$now,'192.0.2.10',16);
need(count($r['acct:fixture']??[])===8,'active account quota survives address churn');
need(count($r['192.0.2.10']??[])===5,'current source quota survives address churn');
need(!isset($r['acct:expired']),'expired account discarded');
need(count(array_filter(array_keys($r),fn($k)=>!str_starts_with($k,'acct:')))===16,'bounded source history');
$r=iptm_login_failures_prune($hist,$now,'192.0.2.99',16);
need(count($r['acct:fixture']??[])===8,'account unaffected for unseen source');
need(count(array_filter(array_keys($r),fn($k)=>!str_starts_with($k,'acct:')))===15,'space reserved for current source');
$pw='synthetic-reliability-fixture';$hash=iptm_password_hash($pw);
need(iptm_password_verify($pw,$hash),'valid credentials');
need(!iptm_password_verify('wrong',$hash),'wrong credentials');
need(!iptm_password_verify('not-a-secret-test-fixture',null),'public dummy cannot authenticate');
need(!iptm_password_verify('not-a-secret-test-fixture',''),'empty hash cannot authenticate');
$base="*filter\n:INPUT DROP [0:0]\n:FORWARD DROP [0:0]\n:OUTPUT ACCEPT [0:0]\n";
$v4=$base."COMMIT\n";
$v6=$base."-A INPUT -s 2001:db8::/64 -p tcp --dport 443 -j ACCEPT\nCOMMIT\n";
$draft6=str_replace('443','8443',$v6);
$a=iptm_genietto_full_audit($v4,[],$v4,$v6,[],[],[],$draft6);
need($a['coverage']['IPv6 bozza']['available']&&$a['coverage']['IPv6']['available'],'both IPv6 snapshots audited without simulation');
need(in_array('Bozza IPv6 diversa dal kernel',array_column($a['groups']['Sistema reale']??[],'title'),true),'IPv6 drift reported');
$a=iptm_genietto_full_audit($v4,[],$v4,$v6,[],[],[],$v6);
need(!in_array('Bozza IPv6 diversa dal kernel',array_column($a['groups']['Sistema reale']??[],'title'),true),'matching IPv6 no drift');
$a=iptm_genietto_full_audit($v4,[],$v4,$v6,[],[],[],null);
need(!$a['coverage']['IPv6 bozza']['available'],'missing IPv6 draft explicit');
echo "PASS: active account quota, bounded source allocation, dummy authentication denial, IPv6 draft coverage and drift\n";
