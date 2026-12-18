<?php
/** Offline presentation-only comparisons. No loader or host probes. */
if($argc<2||!is_dir($argv[1]))exit(2);
require $argv[1].'/modules/15_apps_services.php';
require $argv[1].'/modules/17_common_ui_ops.php';
function h($v){return htmlspecialchars((string)$v,ENT_QUOTES|ENT_SUBSTITUTE,'UTF-8');}
function old_apps(array $det,bool $include):array{
 $found=array_filter($det,fn($x)=>$x['installed']||$x['enabled']);$other=array_filter($det,fn($x)=>!$x['installed']&&!$x['enabled']);
 $sort=fn(array $a,array $b)=>[$a['cat'],$a['name']]<=>[$b['cat'],$b['name']];uasort($found,$sort);uasort($other,$sort);
 $nInst=count(array_filter($det,fn($x)=>$x['installed']));$nEn=count(array_filter($det,fn($x)=>$x['enabled']));$nIdle=count(array_filter($det,fn($x)=>$x['enabled']&&!$x['listening']&&$x['listener_known']));
 $labels=array_map(fn($x)=>$x['name'],array_slice(array_values(array_filter($det,fn($x)=>$x['enabled']&&!$x['listening']&&$x['listener_known'])),0,8));
 if(!$include){$found=[];$other=[];}return compact('found','other','labels','nInst','nEn','nIdle');
}
function old_table(array $headers,array $rows,string $caption):void{
 echo '<div class="iptm-table-scroll" role="region" aria-label="'.h($caption).'" tabindex="0"><table><caption class="iptm-table-caption">'.iptm_view_text($caption).'</caption><thead><tr>';
 foreach($headers as $head)echo '<th scope="col">'.iptm_view_text($head).'</th>';echo '</tr></thead><tbody>';
 $rows=iptm_view_rows($rows);$columns=array_values($headers);
 foreach($rows as $row){echo '<tr>';foreach($columns as $i=>$_)echo '<td>'.iptm_view_text($row[$i]??null).'</td>';echo '</tr>';}
 if(!$rows)echo '<tr><td colspan="'.count($headers).'">Nessun elemento restituito.</td></tr>';echo '</tbody></table></div>';
}
function apps_fixture(int $n,int $seed):array{$out=[];mt_srand($seed);for($i=0;$i<$n;$i++)$out['item-'.$i]=['id'=>'item-'.$i,'cat'=>'cat '.($i%4),'name'=>'name '.($i%7),'installed'=>(bool)mt_rand(0,1),'enabled'=>(bool)mt_rand(0,1),'listening'=>(bool)mt_rand(0,1),'listener_known'=>(bool)mt_rand(0,1)];return $out;}
function capture(callable $fn):string{ob_start();try{$fn();return ob_get_contents();}finally{ob_end_clean();}}
function discard(callable $fn):void{ob_start(static fn($s)=>'',4096);try{$fn();}finally{ob_end_clean();}}
function measure(callable $fn,int $loops=1):array{$times=[];$mem=[];$fn();for($i=0;$i<9;$i++){gc_collect_cycles();memory_reset_peak_usage();$before=memory_get_usage();$t=hrtime(true);for($j=0;$j<$loops;$j++)$fn();$times[]=(hrtime(true)-$t)/1e6/$loops;$mem[]=memory_get_peak_usage()-$before;}sort($times);sort($mem);return ['median_ms'=>$times[4],'peak_increment_bytes'=>$mem[4]];}
$n=0;function eq($a,$b){global $n;if($a!==$b)throw new RuntimeException('contract mismatch '.($n+1));++$n;}
foreach([0,1,8,9,47,1000] as $len)foreach(range(1,8) as $seed)foreach([true,false] as $inc){$d=apps_fixture($len,$seed);eq(iptm_apps_page_summary($d,$inc),old_apps($d,$inc));}
$fixtures=[[],[null,false,1,'bad'],[[],[1,2],null,['<script>',false],['x'=>'unused',1=>'B']],array_fill(0,1000,['name',3]),[5=>['a',1],2=>null,'z'=>['b',2]]];
foreach($fixtures as $rows)foreach([[],['A'],['x'=>'A','z'=>'B'],['x'=>'<b>',3=>'B','c'=>false]] as $headers)foreach(['','Title <&>'] as $caption)eq(capture(fn()=>iptm_view_table($headers,$rows,$caption)),capture(fn()=>old_table($headers,$rows,$caption)));
// No external packages, filesystem state, privileged calls or real rules.
$sample=iptm_apps_parse_dietpi("aSOFTWARE_INSTALL_STATE[vaultwarden]=2\naSOFTWARE_INSTALL_STATE[jellyfin]=1\naSOFTWARE_INSTALL_STATE[gitea]=2;exit\n");
eq($sample,['vaultwarden'=>true]);
eq(iptm_apps_parse_dietpi("aSOFTWARE_INSTALL_STATE[183]=2\n"),$sample);
$stream=fopen('php://temp','w+');
fwrite($stream,"Package: gitea\nStatus: deinstall ok config-files\n\nPackage: vaultwarden\nStatus: install ok installed\n\nPackage: navidrome\nStatus: hold ok installed\n");
rewind($stream);$packages=iptm_apps_parse_dpkg($stream);fclose($stream);
eq($packages,['vaultwarden'=>true,'navidrome'=>true]);
$vw=app_catalog()['vaultwarden'];
eq($vw['scope'],'lan');
eq(apps_parse_ports($vw['ports']),[['tcp',[8001]]]);
eq(apps_ports_listening($vw['ports'],['tcp'=>[8001=>1]]),true);
eq(apps_ports_listening($vw['ports'],['udp'=>[8001=>1]]),false);
eq(iptm_apps_evidence('vaultwarden',$vw,[],false,false),[]);
eq(iptm_apps_evidence('vaultwarden',$vw,['dietpi'=>$sample,'packages'=>$packages],false,false),['DietPi','pacchetto Debian']);
function iptm_trusted_lan_nets(string $raw):string{return $raw==='192.0.2.0/24'?$raw:'';}
eq(apps_rules(['apps'=>['vaultwarden'],'lan_nets'=>'']),[]);
eq(apps_rules(['apps'=>[],'lan_nets'=>'192.0.2.0/24']),[]);
$lanRules=apps_rules(['apps'=>['vaultwarden','vaultwarden'],'lan_nets'=>'192.0.2.0/24']);
eq(count($lanRules),1);
eq(str_contains($lanRules[0],'-s 192.0.2.0/24 -p tcp --dport 8001 '),true);
$bench=[];
if(in_array('--bench',$argv,true)){
foreach([47,1000,10000] as $len){$d=apps_fixture($len,42);foreach([true,false] as $inc){$loops=$len<100?200:3;$bench[]=['scenario'=>"catalog/$len/".($inc?'admin':'viewer'),'before'=>measure(fn()=>old_apps($d,$inc),$loops),'after'=>measure(fn()=>iptm_apps_page_summary($d,$inc),$loops)];}}
foreach([1000,20000] as $len){$rows=[];for($i=0;$i<$len;$i++)$rows['key-'.$i]=$i%5===0?null:['name '.$i,$i];$h=['A','B'];$bench[]=['scenario'=>"table/$len",'before'=>measure(fn()=>discard(fn()=>old_table($h,$rows,'title'))),'after'=>measure(fn()=>discard(fn()=>iptm_view_table($h,$rows,'title')))];}
}
echo json_encode(['passed'=>$n,'scope'=>'Synthetic presentation data; 9-run median; PHP incremental peak; no live probes.','php'=>PHP_VERSION,'benchmarks'=>$bench],JSON_PRETTY_PRINT|JSON_THROW_ON_ERROR)."\n";
