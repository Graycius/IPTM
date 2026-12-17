<?php
/** Pure local SVG renderer; no application loader or host interaction. */
if($argc!==2||!is_file($argv[1]))exit(2);
require $argv[1];
$pass=0;$fail=0;
function check($name,$ok){global $pass,$fail;echo ($ok?'PASS ':'FAIL ').$name."\n";if($ok)$pass++;else $fail++;}
function graph($type,$values){return iptm_visual_chart($type,array_map(static fn($v,$i)=>['label'=>'sample-'.$i,'value'=>$v],$values,array_keys($values)));}
$fixtures=[
 'single maximum'=>[PHP_FLOAT_MAX],
 'sum overflow'=>[1e308,1e308],
 'mixed scales'=>[1e308,1.0,5e307],
 'sum finite but multiply overflow'=>[1e306,1e305],
 'near boundary'=>[PHP_FLOAT_MAX/1000,PHP_FLOAT_MAX/1000*0.9],
 'subnormal'=>[5e-324,1e-323],
 'normal'=>[1,2.5,42],
 'zero and positive'=>[0,1e308,0],
 'many maximums'=>array_fill(0,36,PHP_FLOAT_MAX),
];
foreach($fixtures as $name=>$values){foreach(['bar','hbar','line','donut'] as $type){
 $s=graph($type,$values);
 check("$name/$type finite SVG",preg_match('/\b(?:nan|inf)\b/i',$s)===0);
 check("$name/$type table preserved",substr_count($s,'data-iptm-num=')===min($type==='line'?72:($type==='hbar'?12:36),count(array_filter($values,static fn($v)=>!in_array($type,['donut','hbar'],true)||$v>0))));
}}
$s=graph('bar',[1e308,5e307]);preg_match_all('/<rect[^>]*height="([0-9.]+)"/',$s,$m);check('bar geometry 2:1',count($m[1])===2&&abs((float)$m[1][0]-2*(float)$m[1][1])<.03);
$s=graph('hbar',[1e308,5e307]);preg_match_all('/<rect[^>]*width="([0-9.]+)"/',$s,$m);check('hbar geometry 2:1',count($m[1])===2&&abs((float)$m[1][0]-2*(float)$m[1][1])<.03);
$s=graph('donut',[1e308,1e308]);preg_match_all('/<path[^>]*d="([^"]+)"/',$s,$m);check('two equal semicircles',count($m[1])===2&&$m[1][0]===iptm_visual_arc(135.,126.,97.,63.,-90.,180.)&&$m[1][1]===iptm_visual_arc(135.,126.,97.,63.,90.,180.));
check('empty stays empty',str_contains(graph('line',[]),'iptm-chart-empty'));
check('invalid inputs skipped',substr_count(graph('line',[NAN,INF,-INF,'bad',3]),'data-iptm-num=')===1);
echo "TOTAL PASS=$pass FAIL=$fail\n";exit($fail?1:0);
