<?php
require __DIR__.'/../modules/11_firewall_transaction.php';
require __DIR__.'/../modules/07_identity_audit.php';
function check($ok,$label){if(!$ok)throw new RuntimeException($label);echo "PASS $label\n";}
function reject($s,$label){try{iptm_runtime_snapshot($s);}catch(RuntimeException $e){echo "PASS $label\n";return;}throw new RuntimeException($label);}
function priv($cmd){global $queue;return array_shift($queue);}
function herr($s){return $s;}
$f="*filter\n:INPUT DROP [0:0]\n:FORWARD DROP [0:0]\n:OUTPUT ACCEPT [0:0]\n-A INPUT -m comment --comment \"[1:2] # do not drop\" -j ACCEPT\n-A INPUT -j DROP\n-A FORWARD -j DROP\nCOMMIT\n";
$n="*nat\n:PREROUTING ACCEPT [0:0]\n:POSTROUTING ACCEPT [0:0]\n:OUTPUT ACCEPT [0:0]\n-A POSTROUTING -j MASQUERADE\nCOMMIT\n";
$a=iptm_runtime_snapshot($f.$n);
check($a===iptm_runtime_snapshot("# generated now\n".$n.str_replace('[0:0]','[111:444]',$f)), 'table enumeration, timestamps and counters');
$g="*filter\n:OUTPUT ACCEPT [0:0]\n:FORWARD DROP [0:0]\n:INPUT DROP [0:0]\n-A FORWARD -j DROP\n[42:42] -A INPUT -m comment --comment \"[1:2] # do not drop\" -j ACCEPT\n-A INPUT -j DROP\nCOMMIT\n";
check($a===iptm_runtime_snapshot($g.$n),'chain enumeration and interchain order');
check($a!==iptm_runtime_snapshot(str_replace('INPUT DROP','INPUT ACCEPT',$f).$n),'policy change detected');
check($a!==iptm_runtime_snapshot(str_replace('do not drop','other',$f).$n),'rule comment preserved');
check($a!==iptm_runtime_snapshot(str_replace('-A INPUT -j DROP','-A INPUT -j ACCEPT',$f).$n),'target change detected');
$rev=preg_replace('/(-A INPUT[^\n]*\n)(-A INPUT[^\n]*\n)/','$2$1',$f);
check($a!==iptm_runtime_snapshot($rev.$n),'intrachain order detected');
check($a!==iptm_runtime_snapshot($f),'missing nat table detected');
reject(str_replace('COMMIT','',$f),'missing COMMIT rejected');reject($f.$f,'duplicate table rejected');reject(str_replace(':OUTPUT ACCEPT [0:0]','',$f),'missing builtin rejected');reject(str_replace('-A INPUT -j DROP','-A UNKNOWN -j DROP',$f),'unknown chain rejected');reject('','empty rejected');
$p=['runtime_schema'=>2,'runtime_hash'=>$a['hash'],'runtime_tables'=>$a['tables']];
check(iptm_runtime_matches_trial($p,iptm_runtime_snapshot($g.$n))==='','match accepted');
check(str_contains(iptm_runtime_matches_trial($p,iptm_runtime_snapshot($f)),'nat'),'drift table diagnosed');
check(iptm_runtime_matches_trial(['runtime_hash'=>$a['hash']],$a)!=='','legacy pending refused');
$queue=[[0,$f,''],[0,$f.$n,''],[0,$n.$f,'']];check(iptm_runtime_stable_snapshot('4',time()+10)===$a,'settling before baseline');
$queue=[[0,$f,''],[0,$f.$n,''],[0,$f,''],[0,$f.$n,'']];try{iptm_runtime_stable_snapshot('4',time()+10);throw new LogicException('unstable snapshot accepted');}catch(RuntimeException $e){check(str_contains($e->getMessage(),'evoluzione'),'unstable snapshot rejected');}
try{iptm_runtime_read('4',time()-1);throw new LogicException('expired accepted');}catch(RuntimeException $e){check(str_contains($e->getMessage(),'scaduta'),'expired read rejected');}
$dir=sys_get_temp_dir().'/iptm-lock-'.bin2hex(random_bytes(6));mkdir($dir,0700);define('DATA_DIR',$dir);
try{$fp=iptm_acquire_apply_lock();try{iptm_acquire_apply_lock();throw new LogicException('second lock acquired');}catch(RuntimeException $e){check(str_contains($e->getMessage(),'occupato'),'contended lock diagnosed');}finally{iptm_release_apply_lock($fp);} $fp=iptm_acquire_apply_lock();iptm_release_apply_lock($fp);check(true,'reacquire after release');chmod($dir.'/apply.lock',0666);try{iptm_acquire_apply_lock();throw new LogicException('unsafe lock accepted');}catch(RuntimeException $e){check(str_contains($e->getMessage(),'non accessibile'),'permissions distinguished');}}finally{unlink($dir.'/apply.lock');rmdir($dir);}
