<?php
declare(strict_types=1);
require __DIR__.'/isolated_firewall.php';
function must_refuse(callable $fn, string $reason): void {
    try { $fn(); } catch (RuntimeException $e) { return; }
    throw new RuntimeException($reason);
}
function fixture_write(string $name,string $bytes): void {
    $path=DATA_DIR.'/'.$name;
    expect_state(file_put_contents($path,$bytes)===strlen($bytes) && chmod($path,0600),'fixture write');
}
function skip_import(): void {
    $a='import_skip';
    require IPTM_RELEASE_DIR.'/actions/firewall.php';
}
$file=DATA_DIR.'/settings.json';
expect_state(S_load()['wan_if']==='' && !file_exists($file),'fresh install wrote defaults');
mkdir(DATA_DIR.'/backups',0700);
fixture_write('backups/settings.migrate-old.json','{"wan_if":"eth2"}');
must_refuse(fn()=>S_load(),'missing settings with backups treated as fresh');
if (PHP_OS_FAMILY==='Windows') {
    echo "PASS: missing settings; POSIX permissions and fsync tested on Linux\n";
    return;
}
must_refuse(fn()=>S_put(S_def()),'direct save after loss');
must_refuse(fn()=>skip_import(),'import after loss');
unlink(DATA_DIR.'/backups/settings.migrate-old.json');
skip_import();
$original=file_get_contents($file);
expect_state($original!==false,'first import skipped without creating settings');
$s=S_get(); $s['wan_if']='eth2'; S_put($s);
$current=file_get_contents($file);
must_refuse(fn()=>skip_import(),'stale import replaced settings');
must_refuse(fn()=>S_put(['payload'=>str_repeat('x',2097152)]),'oversized settings saved');
expect_state(file_get_contents($file)===$current && $current!==$original,'configuration changed');
$state=['settings.json'=>$current,'settings-v6.json'=>'{}','draft.rules'=>'v4','draft6.rules'=>'v6'];
foreach ($state as $name=>$value) fixture_write($name,$value);
fixture_write('pending.json','{}');
must_refuse(fn()=>iptm_factory_reset(),'pending trial ignored');
unlink(DATA_DIR.'/pending.json');
// Simulate an interrupted transaction between two deletions.
$j=['schema'=>1,'state'=>'prepared','files'=>[]];
foreach ($state as $name=>$value)
    $j['files'][$name]=['old'=>base64_encode($value),'before'=>hash('sha256',$value),'after'=>null];
fixture_write('configuration-stage.journal',json_encode($j,JSON_THROW_ON_ERROR));
unlink($file);
unlink(DATA_DIR.'/draft.rules');
expect_state(S_load()['wan_if']==='eth2','lost old access restrictions during recovery');
must_refuse(fn()=>S_put(S_def()),'save during recovery');
fixture_write('draft6.rules','concurrent');
must_refuse(fn()=>iptm_stage_recover(),'overwrote concurrent change');
expect_state(!file_exists($file) && file_get_contents(DATA_DIR.'/draft6.rules')==='concurrent'
    && iptm_stage_journal_pending(),'partial recovery before validating every record');
fixture_write('draft6.rules','v6');
iptm_stage_recover();
foreach ($state as $name=>$value) expect_state(iptm_stage_read($name)===$value,'incomplete rollback: '.$name);
S_get();
iptm_factory_reset();
foreach ($state as $name=>$value) {
    expect_state(!file_exists(DATA_DIR.'/'.$name),'partial reset');
    [$base,$ext]=explode('.',$name);
    $copies=glob(DATA_DIR."/backups/$base.reset-*.$ext");
    expect_state(count($copies)===1 && file_get_contents($copies[0])===$value,'missing reset backup');
}
expect_state(!iptm_stage_journal_pending() && S_get()['wan_if']==='','reset mistaken for loss');
expect_state(reset_notice_dismiss() && S_load()['wan_if']==='','dismissing reset flag disabled initialization');
skip_import();
unlink($file);
must_refuse(fn()=>S_load(),'stale reset notice masked later loss');
echo "PASS: guarded initialization, reset, interrupted recovery and subsequent loss\n";
