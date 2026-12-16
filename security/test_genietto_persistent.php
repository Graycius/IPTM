<?php
/** Local checkpoint test; no live rules, privileged helper or network. */
require __DIR__.'/../modules/01_core_utilities.php';
require __DIR__.'/../modules/42_policy_review.php';
function need($v,$msg){if(!$v)throw new RuntimeException($msg);}
function rules(array $rows):string{return "*filter\n:INPUT DROP [0:0]\n:FORWARD DROP [0:0]\n:OUTPUT ACCEPT [0:0]\n".implode("\n",$rows)."\nCOMMIT\n";}
$dir=sys_get_temp_dir().'/iptm-genietto-cache-'.bin2hex(random_bytes(12));
need(mkdir($dir,0700),'private directory');define('DATA_DIR',$dir);
try{
    $_SESSION=['role'=>'admin','u'=>'fixture','identity_stamp'=>str_repeat('a',64)];
    $before=[];$after=[];
    for($i=0;$i<18;$i++){
        $before[]='-A INPUT -s 2001:db8:'.$i.'::/64 -p tcp --dport '.(100+$i).' -j ACCEPT';
        $after[]='-A INPUT -s 2001:db8:'.$i.'::/64 -p tcp --dport '.(100+$i).' -j '.($i%3===0?'DROP':'ACCEPT');
    }
    $a=rules($before);$b=rules($after);$s=['fixture'=>1];$now=1000000;
    $ctx=iptm_genietto_cache_context($a,$b,$s,6);$cp=null;
    $first=iptm_genietto_symbolic_compare($a,$b,6,600,null,$cp);
    need(is_array($cp)&&$first['resumable'],'bounded first pass');
    need(iptm_genietto_cache_load($ctx,$now)===null&&!file_exists($dir.'/genietto-symbolic.key'),'no implicit creation on read');
    need(iptm_genietto_cache_save($ctx,$cp,$now+86400,$now),'save checkpoint');
    foreach(['genietto-symbolic.key','genietto-symbolic.json'] as $name){clearstatcache(true,$dir.'/'.$name);need((fileperms($dir.'/'.$name)&0777)===0600,'private file '.$name);}
    $raw=file_get_contents($dir.'/genietto-symbolic.json');
    $env=json_decode($raw,true);need(array_keys($env)===['schema','owner','context','expires','payload','mac'],'advisory-only envelope');
    $loaded=iptm_genietto_cache_load($ctx,$now+60);need($loaded['checkpoint']===$cp&&$loaded['expires']===$now+86400,'exact binary IPv6 roundtrip');
    // New login (different session state), same authenticated account. No boot
    // identifier is restored: the static FILTER partition is boot independent.
    $_SESSION=['role'=>'admin','u'=>'fixture','identity_stamp'=>str_repeat('a',64),'csrf'=>'fresh'];
    $loaded=iptm_genietto_cache_load($ctx,$now+120);need($loaded['checkpoint']===$cp&&!isset($_SESSION['health_policy_preview']),'fresh session restores no authorization');
    need(iptm_genietto_cache_load(iptm_genietto_cache_context($a,$b,['fixture'=>2],6),$now)===null,'settings revision');
    need(iptm_genietto_cache_load(iptm_genietto_cache_context($a,$b."# changed\n",$s,6),$now)===null,'policy revision');
    need(iptm_genietto_cache_load($ctx,$now+86400)===null,'fixed expiry');
    need(iptm_genietto_cache_load($ctx,$now-1)===null,'clock rollback beyond lease');
    $_SESSION['role']='viewer';need(iptm_genietto_cache_load($ctx,$now)===null&&!iptm_genietto_cache_clear(),'viewer denied');$_SESSION['role']='admin';
    $_SESSION['u']='other';need(iptm_genietto_cache_load($ctx,$now)===null,'account scope');$_SESSION['u']='fixture';
    $_SESSION['identity_stamp']=str_repeat('b',64);need(iptm_genietto_cache_load($ctx,$now)===null,'identity revision');$_SESSION['identity_stamp']=str_repeat('a',64);
    $env['payload']=str_replace('"slices":1','"slices":2',$env['payload']);need(atomic_data_write($dir.'/genietto-symbolic.json',json_encode($env),0600),'tamper fixture');
    need(iptm_genietto_cache_load($ctx,$now)===null,'modified payload rejected');
    need(atomic_data_write($dir.'/genietto-symbolic.json',$raw,0600),'restore fixture');
    chmod($dir.'/genietto-symbolic.json',0644);need(iptm_genietto_cache_load($ctx,$now)===null,'public checkpoint rejected');chmod($dir.'/genietto-symbolic.json',0600);
    rename($dir.'/genietto-symbolic.json',$dir.'/original');symlink($dir.'/original',$dir.'/genietto-symbolic.json');
    need(iptm_genietto_cache_load($ctx,$now)===null&&!iptm_genietto_cache_save($ctx,$cp,$now+86400,$now)&&!iptm_genietto_cache_clear(),'symlink rejected');
    unlink($dir.'/genietto-symbolic.json');rename($dir.'/original',$dir.'/genietto-symbolic.json');
    $full=iptm_genietto_symbolic_compare($a,$b,6,100000);need($full['complete'],'full comparison');
    $current=$cp;
    for($i=0;$i<18&&$current!==null;$i++){
        $old=$current;$current=null;$res=iptm_genietto_symbolic_compare($a,$b,6,30000,$old,$current);
    }
    need($res['complete'],'persistent frontier completes');
    foreach(['equal_regions','different_regions','unknown_regions','witnesses'] as $k)need($res[$k]===$full[$k],'continued result '.$k);
    need(iptm_genietto_cache_save($ctx,null,$now+86400,$now+60)&&iptm_genietto_cache_load($ctx,$now+60)===null,'completed job clears slot');
    need(iptm_genietto_cache_save($ctx,$cp,$now+86400,$now)&&iptm_genietto_cache_clear(),'explicit deletion');
    need(iptm_genietto_cache_load($ctx,$now)===null,'deleted checkpoint absent');
    $html=iptm_genietto_cache_optin_ui();need(str_contains($html,'symbolic_persist')&&!str_contains($html,' checked'),'opt-in only');
    $timed=iptm_genietto_symbolic_compare($a,$b,6,100000,null,$current,1);need($timed['work']<=100000,'time budget does not disable work limit');
    echo "PASS: persistent checkpoint IPv6 roundtrip, fresh session, expiry, context/identity, HMAC, private files, symlink rejection, continuation and deletion\n";
}finally{
    foreach(glob($dir.'/*')?:[] as $p)unlink($p);rmdir($dir);
}
