<?php
declare(strict_types=1);
require_once __DIR__ . '/../modules/03_rule_generation.php';
define('DATA_DIR', sys_get_temp_dir() . '/iptm-history-' . bin2hex(random_bytes(8)));
$dir = DATA_DIR . '/backups';
if (!mkdir($dir, 0700, true)) throw new RuntimeException('Fixture directory');

function expect_history(array $expected, int $limit = 20): void {
    $actual = array_map('basename', settings_backup_list($limit));
    if ($actual !== $expected) throw new RuntimeException('Unexpected history: ' . json_encode($actual));
}

try {
    expect_history([]);
    if (in_array('--benchmark', $argv, true)) {
        $count = 0;
        foreach ([11, 101, 501] as $size) {
            while ($count < $size) {
                $path = $dir . sprintf('/settings.snapshot-%04d.json', $count);
                if (!touch($path, 1700000000 + ($count * 37) % 503)) throw new RuntimeException('touch');
                $count++;
            }
            $times = [];
            for ($i = 0; $i < 6; $i++) {
                clearstatcache();
                $start = hrtime(true);
                $files = settings_backup_list(20);
                if ($i) $times[] = (hrtime(true) - $start) / 1e6;
                if (count($files) !== min(20, $size)) throw new RuntimeException('Limit');
            }
            sort($times);
            printf("%d files: %.2f ms median\n", $size, $times[2]);
        }
    } else {
        $expected = ['settings.reset-1.json', 'settings.20261201-093000.json',
                     'settings.20261202-093000.json', 'settings.000-manual.json',
                     'settings.migrate-2.json', 'settings.20261101-010000-tag-1234567890.json'];
        foreach (array_reverse($expected, true) as $i => $name) {
            if (!touch("$dir/$name", 1700000000 + ($i === 0 ? 1 : ($i === 5 ? -1 : 0)))) {
                throw new RuntimeException('touch');
            }
        }
        touch("$dir/rules.v4.20261201-093000");
        expect_history($expected);
        expect_history(array_slice($expected, 0, 3), 3);
        expect_history([], 0);
        mkdir("$dir/settings.directory.json");
        if (PHP_OS_FAMILY !== 'Windows') symlink("$dir/$expected[0]", "$dir/settings.link.json");
        expect_history($expected);
        unlink("$dir/$expected[0]");
        expect_history(array_slice($expected, 1));
        echo "PASS: backup order, ties, limits, non-regular entries and removal\n";
    }
} finally {
    foreach (glob("$dir/*") ?: [] as $path) {
        if (is_link($path) || is_file($path)) unlink($path);
        else rmdir($path);
    }
    rmdir($dir);
    rmdir(DATA_DIR);
}
