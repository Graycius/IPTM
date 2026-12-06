<?php
require __DIR__.'/../modules/17_common_ui_ops.php';
function h($x){return htmlspecialchars((string)$x, ENT_QUOTES|ENT_SUBSTITUTE,'UTF-8');}
function ck($x){if(!$x)throw new RuntimeException('check failed');}
$d=str_repeat('a',64);$now=1000;ck(iptm_cleanup_preview_valid(['created'=>400,'sha256'=>$d],$d,$now));
foreach([['created'=>399,'sha256'=>$d],['created'=>1001,'sha256'=>$d],['created'=>999,'sha256'=>str_repeat('b',64)],['created'=>'999','sha256'=>$d],['created'=>999,'sha256'=>[]],null] as $v)ck(!iptm_cleanup_preview_valid($v,$d,$now));
ck(!iptm_cleanup_preview_valid(['created'=>999,'sha256'=>$d],[],$now));
$plan=['entries'=>[['unit'=>'iptm-flow-interop.service','action'=>'current','reason'=>'supportata'],['unit'=>'<script>','action'=>'preserve','reason'=>'custom']], 'old_software_backups'=>[['file'=>'/x','size'=>100]],'configuration_conversions'=>[['path'=>'/etc/test']], 'removable'=>[]];
ob_start();$n=iptm_cleanup_plan_view($plan);$html=ob_get_clean();ck($n===2);ck(str_contains($html,'<details'));ck(str_contains($html,'Archiviazione'));ck(str_contains($html,'Conversione'));ck(str_contains($html,'&lt;script&gt;'));ck(!str_contains($html,'<script>'));ck(str_contains($html,'scope="col"'));
echo 'OK preview expiration, escaped HTML, current group, complete list and captions'.PHP_EOL;
