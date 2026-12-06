<?php
require_once __DIR__.'/../modules/03_rule_generation.php';
function acl_id_check(bool $ok,string $label): void {if(!$ok){fwrite(STDERR,"FAIL ".$label.PHP_EOL);exit(1);}}
$a=str_repeat('a',32);$b=str_repeat('b',32);
$known=iptm_acl_ids([['id'=>$a],['id'=>$b],[]]);$used=[];
acl_id_check(iptm_acl_assign_id($b,$known,$used)===$b,'existing ID');
$new=iptm_acl_assign_id('',$known,$used);
acl_id_check(strlen($new)===32&&!isset($known[$new])&&isset($used[$new]),'new ID');
acl_id_check(iptm_acl_section_id(['id'=>$b],0)===iptm_acl_section_id(['id'=>$b],10),'stable group ID');
acl_id_check(iptm_acl_section_id([],2)==='acl-3','legacy section');
acl_id_check(iptm_filter_phase('acl-v1-'.$b)===iptm_filter_phase('acl-3'),'phase preserved');
foreach([$b,str_repeat('c',32),[]] as $bad){
    try{iptm_acl_assign_id($bad,$known,$used);acl_id_check(false,'reject duplicate/foreign/invalid');}catch(RuntimeException $e){}
}
try{iptm_acl_ids([['id'=>$a],['id'=>$a]]);acl_id_check(false,'reject duplicate settings');}catch(RuntimeException $e){}
echo "OK: stable ACL group identity".PHP_EOL;
