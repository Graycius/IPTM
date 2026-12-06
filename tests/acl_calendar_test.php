<?php
const DAYS=['Mon'=>'Lun','Tue'=>'Mar','Wed'=>'Mer','Thu'=>'Gio','Fri'=>'Ven','Sat'=>'Sab','Sun'=>'Dom'];
require_once __DIR__.'/../modules/03_rule_generation.php';
require_once __DIR__.'/../modules/26_health_dns_qos_pages.php';
function verify_schedule(bool $ok,string $label): void {if(!$ok){fwrite(STDERR,"FAIL ".$label.PHP_EOL);exit(1);}}
date_default_timezone_set('Europe/Rome');
$p=['time_basis'=>'utc','days'=>['Mon'],'from'=>'23:00','to'=>'01:00','active_from'=>'2027-01-01T00:00','active_until'=>'2027-02-01T00:00'];
$r=acl_time($p);
verify_schedule(count($r)===2&&str_contains($r[0],'--weekdays Mon')&&str_contains($r[1],'--weekdays Tue'),'overnight UTC');
verify_schedule(str_contains($r[0],'--timestart 23:00:00')&&str_contains($r[0],'--datestop 2027-01-31T23:59:59'),'inclusive stop');
verify_schedule(acl_time(['from'=>'00:00','to'=>'24:00'])===[''],'legacy always');
verify_schedule(acl_time(['from'=>'00:00','to'=>'24:00','active_until'=>'2027-01-01T00:00'])===['-m time --datestop 2026-12-31T23:59:59'],'calendar without weekly');
foreach([['active_until'=>'2027-02-30T00:00'],['active_until'=>'2038-01-01T00:00'],['active_from'=>'2027-01-01T00:00','active_until'=>'2027-01-01T00:00'],['active_until'=>[]],['time_basis'=>'unknown']] as $bad){
    try{iptm_acl_calendar($bad);verify_schedule(false,'reject invalid calendar');}catch(RuntimeException $e){}
}
$devices=[
 ['mac'=>'02:00:00:00:00:01','kind'=>'unknown','ips'=>['192.0.2.1','2001:db8::1','fe80::1'],'interfaces'=>['eth0']],
 ['mac'=>'02:00:00:00:00:02','kind'=>'trusted','ips'=>['192.0.2.1','2001:0db8:0::1','fe80::1'],'interfaces'=>['eth1']]
];
$f=iptm_device_conflicts($devices);
verify_schedule($f['total']===2&&count($f['unknown'])===1,'IP conflict canonical and link-local excluded');
verify_schedule(iptm_device_conflicts([$devices[0],$devices[0]])['total']===0,'same MAC is not conflict');
echo "OK: calendar and device observations".PHP_EOL;
