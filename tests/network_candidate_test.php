<?php
require_once __DIR__.'/../modules/40_multinic_pages.php';
function ck(bool $b):void{if(!$b)throw new RuntimeException('check');}
function invalid(callable $fn):void{try{$fn();}catch(InvalidArgumentException $e){return;}throw new RuntimeException('expected rejection');}
$pd=['prefix'=>'2001:db8:1200::/56','wan'=>'eth0','segments'=>[['interface'=>'eth1.10','id'=>'a'],['interface'=>'eth1.20','id'=>'ff']]];
$p=iptm_plan_pd($pd);ck($p['rows'][1][2]==='2001:db8:1200:a::/64');ck($p['rows'][2][3]==='2001:db8:1200:ff::1/64');
ck(str_contains($p['rows'][1][4],'SubnetId=0xa')&&str_contains($p['rows'][0][4],'PrefixDelegationHint=::/56'));$bad=$pd;$bad['segments'][1]['id']='00a';invalid(fn()=>iptm_plan_pd($bad));$bad=$pd;$bad['segments'][1]['id']='100';invalid(fn()=>iptm_plan_pd($bad));
$large=['prefix'=>'2001:db8::/32','wan'=>'eth0','segments'=>[['interface'=>'eth1','id'=>'ffffffff']]];
ck(iptm_plan_pd($large)['rows'][1][2]==='2001:db8:ffff:ffff::/64');
$v=['family'=>4,'interface'=>'eth1','node_a'=>'192.168.10.2','node_b'=>'192.168.10.3','vip'=>'192.168.10.1/24','vrid'=>10];
$r=iptm_plan_vrrp($v);ck(str_contains($r['rows'][0][1],'unicast_src_ip 192.168.10.2'));ck(str_contains($r['rows'][1][1],'priority 100'));
$bad=$v;$bad['vip']='192.168.10.255/24';invalid(fn()=>iptm_plan_vrrp($bad));$bad=$v;$bad['node_b']='192.168.11.3';invalid(fn()=>iptm_plan_vrrp($bad));
$v6=['family'=>6,'interface'=>'eth1','node_a'=>'2001:db8::2','node_b'=>'2001:db8::3','vip'=>'2001:db8::1/64','vrid'=>10];ck(count(iptm_plan_vrrp($v6)['rows'])===2);
$pbr=['source'=>'2001:db8:1200:a::/64','lan'=>'eth1','wan'=>'eth0','gateway'=>'fe80::1','table'=>300,'priority'=>13000];
ck(count(iptm_plan_pbr6($pbr)['rows'])===5);$pbr['wan']='eth1';invalid(fn()=>iptm_plan_pbr6($pbr));
$proxy=['address'=>'192.0.2.99','wan'=>'eth0','downstream'=>'eth1','upstream_peer'=>'192.0.2.2'];ck(count(iptm_plan_proxyarp($proxy)['rows'])===3);$proxy['downstream']='eth0';invalid(fn()=>iptm_plan_proxyarp($proxy));
echo "OK: advanced network candidate validation\n";
