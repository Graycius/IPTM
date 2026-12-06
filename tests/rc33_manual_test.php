<?php
// This invokes the same isolated GET fixture, not a live gateway.
$root=dirname(__DIR__);$dir=sys_get_temp_dir().'/iptm33-render-'.bin2hex(random_bytes(6));
if(!mkdir($dir,0700))throw new RuntimeException('fixture mkdir');
try {
 file_put_contents($dir.'/rules.v4',"*filter\n:INPUT ACCEPT [0:0]\n:FORWARD DROP [0:0]\n:OUTPUT ACCEPT [0:0]\nCOMMIT\n");
 file_put_contents($dir.'/settings.json','{"_schema":46}');
 $args=[PHP_BINARY,'-d','open_basedir='.$root.':'.$dir,'-d','disable_functions=exec,shell_exec,system,passthru,proc_open,popen,curl_exec,curl_multi_exec,fsockopen,pfsockopen,stream_socket_client','-d','allow_url_fopen=0',$root.'/tests/rc33_render_fixture.php','manual','admin',$dir];
 $proc=proc_open($args,[0=>['pipe','r'],1=>['pipe','w'],2=>['pipe','w']],$pipes);fclose($pipes[0]);$html=stream_get_contents($pipes[1]);$err=stream_get_contents($pipes[2]);fclose($pipes[1]);fclose($pipes[2]);$code=proc_close($proc);
 if($code!==0||!str_ends_with($html,'</body></html>')||!str_contains($html,'Regole manuali: analisi e conversione')||str_contains($html,'Analisi non disponibile:'))throw new RuntimeException('manual render failed: '.$err);
 echo "OK: conversione manuale con opzioni disabilitate incomplete, nessuna mutazione firewall\n";
} finally {foreach(glob($dir.'/*')?:[] as $p){if(is_file($p))unlink($p);} @rmdir($dir);}
