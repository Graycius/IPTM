<?php
/** Offline presentation contracts: no loader, host probes or network. */
if($argc!==2||!is_dir($argv[1]))exit(2);
foreach(['16_statistics','17_common_ui_ops','18_integrations','38_visual_engine'] as $name)require $argv[1].'/modules/'.$name.'.php';
function h($v){return htmlspecialchars((string)$v,ENT_QUOTES|ENT_SUBSTITUTE,'UTF-8');}
function reference_rows(array $source,string $type,int $limit):array{
 $limit=max(1,min(1000,$limit));$rows=[];
 foreach($source as $r){
  if(!is_array($r)||!isset($r['value'])||!is_numeric($r['value']))continue;
  $n=(float)$r['value'];if(!is_finite($n))continue;
  if($type==='donut'||$type==='hbar'){if($n<=0)continue;}else $n=max(0,$n);
  $rows[]=['label'=>substr(is_scalar($r['label']??null)?(string)$r['label']:'—',0,512),'value'=>$n,'color'=>$r['color']??null];
 }
 return $type==='line'?array_slice($rows,-$limit):array_slice($rows,0,$limit);
}
function reference_stats(array $cn):array{
 $out=['conn_live'=>iptm_conntrack_summary($cn,15),'conn_total'=>count($cn),'conn_by_proto'=>[],'conn_by_state'=>[],'top_src'=>[],'top_bytes'=>[]];
 $byP=[];$byS=[];$src=[];$tb=[];
 foreach($cn as $x){$p=$x['proto']?:'?';$st=$x['state']?:'—';$byP[$p]=($byP[$p]??0)+1;$byS[$st]=($byS[$st]??0)+1;$src[$x['src']]=($src[$x['src']]??0)+1;$tb[$x['src']]=($tb[$x['src']]??0)+(int)$x['bytes'];}
 arsort($byP);arsort($byS);arsort($src);arsort($tb);
 foreach($byP as $k=>$v)$out['conn_by_proto'][]=['label'=>$k,'value'=>$v];
 foreach($byS as $k=>$v)$out['conn_by_state'][]=['label'=>$k,'value'=>$v];
 foreach(array_slice($src,0,12,true) as $k=>$v)$out['top_src'][]=['label'=>iptm_stat_ip_label((string)$k),'value'=>$v];
 foreach(array_slice($tb,0,12,true) as $k=>$v)$out['top_bytes'][]=['label'=>iptm_stat_ip_label((string)$k),'value'=>$v];
 return $out;
}
function reference_table(array $headers,array $rows,string $caption):string{
 $out='<div class="iptm-table-scroll" role="region" aria-label="'.h($caption).'" tabindex="0"><table><caption class="iptm-table-caption">'.iptm_view_text($caption).'</caption><thead><tr>';
 foreach($headers as $head)$out.='<th scope="col">'.iptm_view_text($head).'</th>';
 $out.='</tr></thead><tbody>';$rows=iptm_view_rows($rows);
 foreach($rows as $row){$out.='<tr>';foreach(array_values($headers) as $i=>$_)$out.='<td>'.iptm_view_text($row[$i]??null).'</td>';$out.='</tr>';}
 if(!$rows)$out.='<tr><td colspan="'.count($headers).'">Nessun elemento restituito.</td></tr>';
 return $out.'</tbody></table></div>';
}
function charts(int $n):array{$out=[];for($i=0;$i<$n;$i++)$out[]=['label'=>'voce '.$i,'value'=>$i%101-10,'color'=>null];return $out;}
function stats(int $n,int $u):array{$out=[];$p=['tcp','udp','','0','icmp'];$s=['ESTABLISHED','','NEW','TIME_WAIT'];for($i=0;$i<$n;$i++)$out[]=['src'=>'fixture-'.($i%$u),'dst'=>'destination-'.(($i*17)%($u+1)),'proto'=>$p[$i%5],'state'=>$s[$i%4],'bytes'=>($i*7)%400,'sport'=>1,'dport'=>2];return $out;}
$fixtures=[[],[null,'bad',[],['value'=>NAN],['value'=>INF],['value'=>-INF],['value'=>'abc'],['value'=>-1],['value'=>0],['label'=>'<script>','value'=>'2.5'],['label'=>[],'value'=>1],['label'=>str_repeat('x',520),'value'=>3,'color'=>'#fff']],charts(20),charts(2011),array_combine(range(1,12),charts(12)),array_combine(range(1,2011),charts(2011)),array_merge(charts(400),array_fill(0,2000,null)),array_fill(0,2000,null)];
$count=0;
function same($label,$got,$expected){global $count;if($got!==$expected)throw new RuntimeException($label);++$count;}
foreach($fixtures as $i=>$f)foreach(['line','bar','hbar','donut'] as $type)foreach([-1,0,1,3,36,72,1000,1001] as $limit)same("visual/$i/$type/$limit",iptm_visual_rows($f,$type,$limit),reference_rows($f,$type,$limit));
foreach([0,1,15,16,101,1000,10000] as $n)foreach([1,17,1000] as $u){$r=stats($n,$u);same("stats/$n/$u",iptm_stats_conntrack_aggregate($r),reference_stats($r));}
foreach([[],['A','B'],['x'=>'A','z'=>'B'],[1=>'A',4=>'B','c'=>'<C>']] as $i=>$headers)foreach([[],[[1,2],['<script>',false],null,[],['x'=>'ignored',1=>'B']]] as $j=>$r){ob_start();iptm_view_table($headers,$r,'Titolo <&>');$html=ob_get_clean();same("table/$i/$j",$html,reference_table($headers,$r,'Titolo <&>'));}
echo "TOTAL PASS=$count FAIL=0\n";
