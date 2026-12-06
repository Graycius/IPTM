<?php
// Offline test; run with php tests/lab_decision_test.php
require_once __DIR__.'/../modules/09_packet_tracer.php';
function check_lab(bool $condition,string $message): void {
    if(!$condition){fwrite(STDERR,$message.PHP_EOL);exit(1);}
}
$drop=['verdict'=>'DROP','steps'=>[['filter','FORWARD',1,'-A FORWARD -j IOT'],['filter','IOT',3,'-A IOT -j DROP']],'nt'=>['IPSet non verificato']];
$d=iptm_lab_decision($drop);
check_lab($d['kind']==='rule'&&$d['location']==='filter / IOT'&&$d['position']===3&&$d['conditional'],'Nested DROP');
$policy=['verdict'=>'DROP','steps'=>[['filter','INPUT',0,'policy DROP']],'nt'=>[]];
check_lab(iptm_lab_decision($policy)['kind']==='policy','Default DROP');
$accept=['verdict'=>'ACCEPT','steps'=>[['filter','INPUT',2,'-A INPUT -j ACCEPT']],'nt'=>[]];
check_lab(iptm_lab_decision($accept)['kind']==='none','ACCEPT is not a blocking reason');
check_lab(iptm_lab_decision(['verdict'=>'DROP','steps'=>[]])['kind']==='none','Missing terminal evidence');
check_lab(iptm_lab_compare($drop,$policy)==='same','Same theoretical verdict');
check_lab(iptm_lab_compare($drop,$accept)==='different','Different theoretical verdict');
check_lab(iptm_lab_compare([], $accept)==='unknown','Unknown verdict');
echo "OK: 7 laboratory checks".PHP_EOL;
