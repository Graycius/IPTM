<?php
/** Offline QA: only pure functions on synthetic data. No loader, probes or changes. */
if ($argc !== 2 || !is_file($argv[1])) {fwrite(STDERR,"Usage: php test.php /path/to/42_policy_review.php\n"); exit(2);}
require $argv[1];
$now=1700000000; $boot='test-boot'; $pass=0;$fail=0;
function check_case($name,$actual,$expected){global $pass,$fail;$ok=$actual===$expected;echo ($ok?'PASS':'FAIL')." $name".($ok?'':' actual='.json_encode($actual).' expected='.json_encode($expected))."\n";if($ok)$pass++;else $fail++;}
function model($s=[],$a=[],$o=[],$hw=[]){global $boot,$now;return iptm_genietto_system_model($s,$a,$o,$hw,$boot,$now);}
$m=model();check_case('nine domains',count($m['nodes']),9);check_case('14 dependency links',count($m['dependencies']),14);check_case('all dependency endpoints declared',count(array_filter($m['dependencies'],fn($e)=>isset($m['nodes'][$e[0]],$m['nodes'][$e[1]]))),14);
check_case('missing evidence unknown',array_unique(array_column($m['nodes'],'evidence')),['unknown']);
foreach([true,1,'1',false,0,'0',null,'false',[]] as $v)check_case('typed setting '.json_encode($v),model(['wg_on'=>$v])['nodes']['vpn']['configured'],in_array($v,[true,1,'1'],true)?'enabled':(in_array($v,[false,0,'0'],true)?'disabled':'unknown'));
foreach([true,false,'false','true',1,[],null] as $v)check_case('typed coverage '.json_encode($v),model([],['coverage'=>['IPv4 kernel'=>['available'=>$v]]])['nodes']['filter']['evidence'],$v===true?'snapshot':'unknown');
foreach([0,300,301,-1] as $age){$obs=['updated'=>$now-$age,'boot_id'=>$boot,'areas'=>['dns'],'flow_samples'=>1];check_case('sample age '.$age,model([],[],$obs)['nodes']['dns']['evidence'],($age>=0&&$age<=300)?'sampled':'unknown');}
$obs=['updated'=>$now,'boot_id'=>'other','areas'=>['dns'],'flow_samples'=>1];check_case('other boot',model([],[],$obs)['observer_current'],false);
$obs['boot_id']=$boot;$obs['flow_samples']='1';check_case('sample count wrong type',model([],[],$obs)['nodes']['dns']['evidence'],'unknown');
check_case('sampled is not available',model([],['simulation_state'=>'sampled'])['nodes']['routing']['evidence'],'sampled');
check_case('explicit shared interface',model(['wan_if'=>'bond0','lan_if'=>'bond0'])['single_nic'],true);
check_case('different interfaces',model(['wan_if'=>'eth0','lan_if'=>'eth1'])['single_nic'],false);
check_case('malformed interface arrays',model(['wan_if'=>['bond0'],'lan_if'=>['bond0']])['single_nic'],false);
check_case('valid conntrack ratio',model([],[],[],['conntrack_count'=>10,'conntrack_max'=>40])['metrics']['ct_usage']['value'],25.0);
check_case('zero capacity avoids division',isset(model([],[],[],['conntrack_count'=>10,'conntrack_max'=>0])['metrics']['ct_usage']),false);
check_case('negative memory rejected',isset(model([],[],[],['available_mb'=>-1])['metrics']['available_mb']),false);
check_case('nonfinite memory rejected',isset(model([],[],[],['available_mb'=>INF])['metrics']['available_mb']),false);
check_case('fractional connection count rejected',isset(model([],[],[],['conntrack_count'=>2.5,'conntrack_max'=>40])['metrics']['ct_usage']),false);
function report_fixture($start,$finish,$boot){return ['ok'=>true,'mode'=>'READ_ONLY','evidence'=>['schema'=>1,'boot_id'=>$boot,'started'=>$start,'completed'=>$finish,'services'=>['pihole-FTL'=>true,'unbound'=>false],'dns_loopback'=>['pihole-FTL'=>false]]];}
foreach([[0,0,true],[60,60,true],[61,61,false],[31,0,false],[30,0,true],[-1,-1,false],[0,1,false]] as [$start,$finish,$expected]){check_case("live capture ages $start/$finish",iptm_genietto_live_dependencies(report_fixture($now-$start,$now-$finish,$boot),[],$boot,$now)['valid'],$expected);}
$r=iptm_genietto_live_dependencies(report_fixture($now,$now,$boot),[],$boot,$now);check_case('active resolver without reply is advisory',count($r['findings']),1);check_case('inactive optional resolver not treated as failure',$r['services']['unbound']['state'],'inactive');
$r=iptm_genietto_live_dependencies(report_fixture($now,$now,'other'),[],$boot,$now);check_case('live report wrong boot rejected',$r['valid'],false);
echo "TOTAL PASS=$pass FAIL=$fail\n";exit($fail?1:0);
