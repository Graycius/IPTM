<?php
require_once __DIR__.'/../modules/26_health_dns_qos_pages.php';
function ck(bool $b):void{if(!$b)throw new RuntimeException('check');}
$raw="Id=iptm-ipfix.service\nLoadState=loaded\nActiveState=active\nUnitFileState=enabled\nResult=success\n\nId=iptm-portable-backup.service\nLoadState=loaded\nActiveState=failed\nUnitFileState=static\nResult=exit-code\n";
$rows=iptm_observation_units_decode($raw);ck(count($rows)===10);ck($rows[3][3]==='active');ck($rows[7][5]==='exit-code');ck($rows[0][3]===null);
foreach([$raw."\n".$raw,str_replace('iptm-ipfix.service','sshd.service',$raw),str_replace('Result=success','Result=<script>',$raw),str_replace('ActiveState=active','Id=iptm-ipfix.service',$raw)] as $bad){try{iptm_observation_units_decode($bad);}catch(RuntimeException $e){continue;}throw new RuntimeException('accepted invalid');}
echo "OK: observation units status validation\n";
