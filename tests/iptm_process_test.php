<?php
require __DIR__.'/../modules/00_bootstrap.php';
require __DIR__.'/../modules/01_core_utilities.php';
function check_command(bool $ok): void {
    if (!$ok) throw new RuntimeException('Unexpected command result');
}
if (!function_exists('proc_open')) {
    check_command(iptm_bootstrap_default_scopes(true)===[['127.0.0.0/8'],['::1/128']]);
    check_command(run([PHP_BINARY,'-v'])[0]===127);
    exit;
}
if (PHP_OS_FAMILY==='Windows') exit; // stream_select on anonymous pipes is POSIX only.
foreach ([
    ['echo str_repeat("a",131072);',0,131072],
    ['echo "partial";exit(3);',3,7],
    ['fwrite(STDERR,str_repeat("e",200000)); echo "ok";',75,2],
    ['echo str_repeat("x",131073);',75,131072],
    ['echo "partial";sleep(5);',124,7],
] as [$code,$expected,$size]) {
    $sink=tmpfile();
    $start=hrtime(true);
    [$rc,$stdout,$err]=run([PHP_BINARY,'-r',$code],null,$expected===124?0.5:5,131072,$sink);
    $elapsed=(hrtime(true)-$start)/1e6;
    check_command($rc===$expected && $stdout==='' && ftell($sink)===$size);
    if ($expected===124) printf("QA_TIMING php.process limit_ms=500 elapsed_ms=%.1f\n",$elapsed);
    fclose($sink);
}
