<?php
require_once __DIR__.'/../modules/10_net_devices_ips.php';
function overlap_check(bool $ok): void {if(!$ok){fwrite(STDERR,"FAIL overlap".PHP_EOL);exit(1);}}
$r=iptm_security_overlap([['src'=>'192.0.2.1'],['src'=>'192.0.2.1'],['src'=>'192.0.2.2'],['src'=>'2001:db8::1']], [['ip'=>'192.0.2.1'],['ip'=>'192.0.2.1'],['ip'=>'192.0.2.0/24'],['ip'=>'2001:db8::1']]);
overlap_check($r===['total'=>1,'rows'=>[['192.0.2.1',2,2]]]);
overlap_check(iptm_security_overlap([], [['ip'=>'192.0.2.1']])['total']===0);
overlap_check(iptm_security_overlap([['src'=>[]]],[['ip'=>[]]])['total']===0);
echo "OK: exact IPv4 source overlap".PHP_EOL;
