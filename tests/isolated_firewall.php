<?php
declare(strict_types=1);
// Use the loader's module order, with all persistent state in a private fixture.
define('IPTM_RELEASE_DIR', dirname(__DIR__));
$fixture = sys_get_temp_dir().'/iptm-state-'.bin2hex(random_bytes(10));
if (!mkdir($fixture,0700)) throw new RuntimeException('fixture directory');
register_shutdown_function(static function() use ($fixture) {
    $files = new RecursiveIteratorIterator(new RecursiveDirectoryIterator($fixture,
        FilesystemIterator::SKIP_DOTS), RecursiveIteratorIterator::CHILD_FIRST);
    foreach ($files as $file) {
        if ($file->isDir() && !$file->isLink()) rmdir($file->getPathname());
        else unlink($file->getPathname());
    }
    rmdir($fixture);
});
$_SERVER['REMOTE_ADDR']='127.0.0.1';
$_SERVER['REQUEST_METHOD']='GET';
$bootstrap = str_replace(['/var/lib/iptables-manager','/etc/iptables-manager.web.json'],
    [$fixture,$fixture.'/web.json'],file_get_contents(IPTM_RELEASE_DIR.'/modules/00_bootstrap.php'));
file_put_contents($fixture.'/bootstrap.php',$bootstrap);
require $fixture.'/bootstrap.php';
if (DATA_DIR !== $fixture) throw new RuntimeException('fixture isolation failed');
preg_match_all("~'(modules/([0-9]{2})_[^']+\\.php)'~",file_get_contents(IPTM_RELEASE_DIR.'/loader/iptables-manager.php'),$modules,PREG_SET_ORDER);
foreach ($modules as [, $path, $number]) {
    if (!in_array((int)$number,[0,19,20,21,22,29],true)) require IPTM_RELEASE_DIR.'/'.$path;
}
function expect_state(bool $ok, string $reason): void {
    if (!$ok) throw new RuntimeException($reason);
}
