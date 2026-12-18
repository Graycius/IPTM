<?php
/** Pure local history/visualization tests. No app loader or host probes. */
if($argc<2||!is_dir($argv[1]))exit(2);
require $argv[1].'/modules/16_statistics.php';
require $argv[1].'/modules/17_common_ui_ops.php';
function old_history(array $files):array{
 $hist=[];foreach($files as $f){if(!is_file($f))continue;foreach(file($f,FILE_IGNORE_NEW_LINES|FILE_SKIP_EMPTY_LINES)?:[] as $line){$r=json_decode($line,true);if(is_array($r))$hist[]=$r;}}
 $by=[];foreach($hist as $r)$by[date('d/m H:00',(int)$r['ts'])]=$r;
 $ct=[];$drop=[];foreach($by as $label=>$r){$ct[]=['label'=>$label,'value'=>(float)$r['ct']];$drop[]=['label'=>$label,'value'=>(float)$r['drop_pkts']];}
 return ['ct'=>array_slice($ct,-48),'drop'=>array_slice($drop,-48)];
}
function old_days(array $raw):array{
 $days=[];foreach($raw as $d)$days[]=['label'=>sprintf('%02d/%02d',$d['date']['day']??0,$d['date']['month']??0),'date'=>sprintf('%04d-%02d-%02d',$d['date']['year']??0,$d['date']['month']??0,$d['date']['day']??0),'rx'=>(float)($d['rx']??0),'tx'=>(float)($d['tx']??0)];
 return array_slice($days,-14);
}
function row(int $ts,int $i):array{return ['ts'=>$ts,'ct'=>$i%999,'ct_max'=>4096,'conns'=>$i%10,'drop_pkts'=>$i*13,'accept_pkts'=>$i*32,'rules_hit'=>14];}
function make_file(string $p,int $count,int $start,int $step):void{
 $f=fopen($p,'wb');for($i=0;$i<$count;$i++)fwrite($f,json_encode(row($start+$i*$step,$i))."\n");fclose($f);
}
function sample_days(int $n):array{$out=[];for($i=0;$i<$n;$i++)$out[]=['date'=>['year'=>2025,'month'=>1+$i%12,'day'=>1+$i%28],'rx'=>$i*7,'tx'=>$i*11];return $out;}
$dir=sys_get_temp_dir().'/iptm-history-test-'.bin2hex(random_bytes(6));mkdir($dir,0700);$pass=0;$bench=[];
function eq($name,$a,$b){global $pass;if($a!==$b)throw new RuntimeException($name);$pass++;}
function measure(callable $fn):array{
 $times=[];$mem=[];for($i=0;$i<7;$i++){gc_collect_cycles();memory_reset_peak_usage();$before=memory_get_usage();$t=hrtime(true);$out=$fn();$times[]=(hrtime(true)-$t)/1e6;$mem[]=memory_get_peak_usage()-$before;unset($out);}sort($times);sort($mem);return ['median_ms'=>$times[3],'median_peak_increment_bytes'=>$mem[3]];
}
try{
 foreach(['UTC','Europe/Rome'] as $tz){date_default_timezone_set($tz);foreach([0,1,14,48,96,672,5000] as $n){$file=$dir.'/one';make_file($file,$n,1761436800,900);eq("history $tz/$n",iptm_stats_history_hourly_from_files([$file]),old_history([$file]));}}
 $file=$dir.'/one';$two=$dir.'/two';make_file($file,96,1761436800,900);make_file($two,96,1761436800+86400,900);eq('two files',iptm_stats_history_hourly_from_files([$file,$two]),old_history([$file,$two]));eq('missing file',iptm_stats_history_hourly_from_files([$dir.'/absent',$file]),old_history([$file]));
 $r=[row(1761436800,1),row(1761440400,2),row(1761436800,3)];file_put_contents($file,implode("\n",array_map('json_encode',$r)));eq('out of order and duplicate hour, no trailing LF',iptm_stats_history_hourly_from_files([$file]),old_history([$file]));
 file_put_contents($file,json_encode($r[0])."\nnot JSON\n[]\nnull\n".json_encode(['ts'=>1761440400,'ct'=>-1,'drop_pkts'=>2])."\n".json_encode(['ts'=>'1761440400','ct'=>1,'drop_pkts'=>2])."\n".str_repeat('x',150000)."\n".json_encode($r[1])."\n");file_put_contents($two,json_encode($r[0])."\n".json_encode($r[1])."\n");eq('invalid, oversized and missing fields skipped; resume after long line',iptm_stats_history_hourly_from_files([$file]),old_history([$two]));
 file_put_contents($file, str_repeat('x',65536));eq('oversize final line',iptm_stats_history_hourly_from_files([$file]),['ct'=>[],'drop'=>[]]);
 foreach([0,1,13,14,15,365,10000] as $n){$raw=sample_days($n);eq('vnstat '.$n,iptm_stats_vnstat_days($raw),old_days($raw));if($n>0){$assoc=array_combine(range(1,$n),$raw);eq('vnstat assoc '.$n,iptm_stats_vnstat_days($assoc),old_days($assoc));}}
 eq('missing vnstat',iptm_stats_vnstat_days(null),[]);eq('malformed vnstat',iptm_stats_vnstat_days('bad'),[]);
 if(in_array('--bench',$argv,true)){
  foreach([672,10000,50000] as $n){make_file($file,$n,1761436800,($n===672?900:12));$args=[$file];eq('benchmark history '.$n,iptm_stats_history_hourly_from_files($args),old_history($args));$bench[]=['case'=>'history/'.$n,'before'=>measure(fn()=>old_history($args)),'after'=>measure(fn()=>iptm_stats_history_hourly_from_files($args))];}
  foreach([14,365,10000] as $n){$raw=sample_days($n);$bench[]=['case'=>'vnstat/'.$n,'before'=>measure(fn()=>old_days($raw)),'after'=>measure(fn()=>iptm_stats_vnstat_days($raw))];}
 }
 echo json_encode(['passed'=>$pass,'benchmarks'=>$bench,'php'=>PHP_VERSION,'scope'=>'Synthetic local data only; median of seven runs, incremental PHP memory.'],JSON_PRETTY_PRINT|JSON_THROW_ON_ERROR)."\n";
}finally{foreach(glob($dir.'/*') as $f)unlink($f);rmdir($dir);}
