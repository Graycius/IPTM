<?php
require __DIR__.'/../modules/30_features_core.php';
function h($value) { return htmlspecialchars($value); }
function checkFeed($ok) { if (!$ok) throw new RuntimeException('Unexpected feed direction'); }
$errors=[];
foreach ([null, [], ['in'], ['out'], ['in','out']] as $dirs) {
    $off=iptm_feed_flags(false,$dirs,'EDROP',$errors);
    checkFeed($off===['on'=>0,'dir'=>'']);
    checkFeed(!str_contains(iptm_direction_checkboxes('feed',iptm_feed_direction_ui($off)),' checked'));
}
checkFeed(iptm_feed_direction_ui(['on'=>0,'dir'=>'in'])==='');
foreach (['in'=>['in'],'out'=>['out'],'both'=>['out','in']] as $expected=>$dirs) {
    $on=iptm_feed_flags(true,$dirs,'DROP',$errors);
    checkFeed(iptm_feed_direction_ui($on)===$expected);
    checkFeed(substr_count(iptm_direction_checkboxes('feed',$expected),' checked')===count($dirs));
}
checkFeed(!$errors);
foreach ([null, [], ['in','in'], ['bad']] as $bad) {
    $errors=[];
    iptm_feed_flags(true,$bad,'DROP',$errors);
    checkFeed(count($errors)===1);
}
