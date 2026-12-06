<?php
require_once __DIR__.'/../modules/10_net_devices_ips.php';
function icheck(bool $ok,string $label): void {if(!$ok){fwrite(STDERR,"FAIL ".$label.PHP_EOL);exit(1);}}
icheck(bin2hex(iptm_ipfix_u64('18446744073709551615'))==='ffffffffffffffff','u64 max');
icheck(iptm_ipfix_u64('18446744073709551616')===null,'u64 overflow');
$raw="ipv4 2 tcp 6 120 ESTABLISHED src=192.0.2.1 dst=192.0.2.2 sport=1234 dport=443 packets=4 bytes=18446744073709551615 src=192.0.2.2 dst=192.0.2.1 sport=443 dport=1234 packets=2 bytes=40\n".
"ipv6 10 udp 17 20 src=2001:db8::1 dst=2001:db8::2 sport=1234 dport=53 src=2001:db8::2 dst=2001:db8::1 sport=53 dport=1234\n";
$r=iptm_ipfix_snapshot($raw,1000,7);
icheck($r['records']===2&&$r['missing_accounting']===1,'record counts');
$s=$r['data'];$off=0;$seen=[];$expectedSeq=[0,0,1];
while($off<strlen($s)){
    $h=unpack('nversion/nlen/Nat/Nseq/Ndomain',substr($s,$off,16));$set=unpack('nid/nlen',substr($s,$off+16,4));
    icheck($h['version']===10&&$h['at']===1000&&$h['domain']===7&&$h['seq']===$expectedSeq[count($seen)],'header');
    icheck($h['len']===16+$set['len']&&$h['len']<=1400&&$set['len']%4===0,'length and padding');
    $seen[]=$set['id'];$off+=$h['len'];
}
icheck($off===strlen($s)&&$seen===[2,256,259],'templates and records');
icheck(str_contains($s,inet_pton('192.0.2.1').inet_pton('192.0.2.2').pack('nnCN',1234,443,6,1000).str_repeat("\xff",8)),'exact record');
try{iptm_ipfix_snapshot(rtrim($raw),1000);icheck(false,'partial input');}catch(RuntimeException $e){}
echo "OK: IPFIX snapshot encoding".PHP_EOL;
