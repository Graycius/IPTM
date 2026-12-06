<?php
// Offline GET render harness. All command invocations are intercepted; all state writes are confined to a temporary directory.
$root=dirname(__DIR__);$dir=$argv[3];
if(!is_dir($dir)||!str_starts_with(realpath($dir),'/tmp/iptm33-render-'))throw new RuntimeException('fixture directory required');
$_SERVER['REQUEST_METHOD']='GET';$_SERVER['REMOTE_ADDR']='127.0.0.1';$_SERVER['SCRIPT_FILENAME']=$root.'/loader/iptables-manager.php';
$_GET=['p'=>$argv[1]];$_SESSION=['u'=>'fixture','role'=>$argv[2],'csrf'=>str_repeat('a',64)];
function fixture_eval($src){eval('?>'.$src);}
// Evaluate only in global scope, preserve production global initializers except auth and dispatch.
$src=file_get_contents($root.'/modules/00_bootstrap.php');$src=str_replace("'/etc/iptables-manager.web.json'",var_export($dir.'/web.json',true),$src);$src=str_replace("'/var/lib/iptables-manager'",var_export($dir,true),$src);$src=str_replace("'/etc/iptables/rules.v4'",var_export($dir.'/rules.v4',true),$src);eval('?>'.$src);
$src=file_get_contents($root.'/modules/01_core_utilities.php');$src=preg_replace('/(function run\([^\n]+\{)/','$1 return [1,"","Sonda non disponibile nel laboratorio UI"];',$src,1,$n);if($n!==1)throw new RuntimeException('run intercept');eval('?>'.$src);
$loader=file_get_contents($root.'/loader/iptables-manager.php');preg_match('/\$iptm_modules=\[(.*?)\];/s',$loader,$m);preg_match_all("/'([^']+)'/",$m[1],$paths);
foreach($paths[1] as $path){if(in_array($path,['modules/00_bootstrap.php','modules/01_core_utilities.php','modules/19_http_boot_auth.php','modules/22_actions_controller.php','modules/29_render_frontend.php'],true))continue;require $root.'/'.$path;}
// Authentication is intentionally not invoked: this harness tests the real GET page handlers only.
$src=file_get_contents($root.'/modules/19_http_boot_auth.php');$start=strpos($src,'function iptm_export_config');if($start!==false)eval(substr($src,$start));
function flashes(){return '';}
$authF=$dir.'/auth.json';$tokF=$dir.'/setup-token.txt';
require $root.'/modules/29_render_frontend.php';
