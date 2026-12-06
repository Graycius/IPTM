<?php
require_once __DIR__.'/../modules/10_net_devices_ips.php';
function verify_history(bool $ok,string $label): void {if(!$ok){fwrite(STDERR,"FAIL ".$label.PHP_EOL);exit(1);}}
$r=iptm_security_overlap_dual([['src'=>'192.0.2.1'],['src'=>'2001:db8::1'],['src'=>'2001:0db8:0::1'],['src'=>'198.51.100.1']],[['ip'=>'192.0.2.0/24'],['ip'=>'2001:db8::/32'],['ip'=>'2001:db8::1'],['ip'=>'bad']]);
verify_history($r['total']===2&&$r['rows'][0]===['2001:db8::1',2,2]&&$r['excluded']===1,'dual overlap');
verify_history(iptm_security_network('192.0.2.1/33')===null,'prefix bound');
verify_history(iptm_security_overlap_dual([['src'=>'192.0.2.1']],[['ip'=>'::/0']])['total']===0,'family isolation');
$m='02:00:00:00:00:01';
$a=iptm_device_observation([['mac'=>$m,'ips'=>['192.0.2.1','fe80::1','2001:0db8:0::1','2001:db8::1']]],1000);
$b=iptm_device_observation([['mac'=>$m,'ips'=>['192.0.2.2']]],1300);
verify_history($a['items'][$m]===['192.0.2.1','2001:db8::1'],'canonical and scoped');
verify_history(iptm_device_history_decode(json_encode([$a,$b]))===[$a,$b],'roundtrip');
verify_history(iptm_device_changes($a,$b)['total']===1,'changed addresses');
verify_history(iptm_device_changes($a,['at'=>1300,'items'=>[]])['rows'][0][3]==='Non osservato nel secondo campione','no presence assertion');
try{iptm_device_history_decode(json_encode([$b,$a]));verify_history(false,'reject reversed');}catch(RuntimeException $e){}
echo "OK: device history and dual stack decision overlap".PHP_EOL;
