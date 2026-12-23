<?php
declare(strict_types=1);
require __DIR__.'/isolated_firewall.php';
$drop='-A PREROUTING -m conntrack --ctstate INVALID -j DROP';
$legacy="*raw\n:PREROUTING ACCEPT [0:0]\n# >>> IPTM:raw-invalid\n$drop\n# <<< IPTM:raw-invalid\nCOMMIT\n";
expect_state(iptm_reject_unsafe_rules($legacy)!=='','legacy pre-conntrack DROP accepted');
$model=parse_rules("*filter\n:INPUT ACCEPT [0:0]\n:FORWARD ACCEPT [0:0]\n:OUTPUT ACCEPT [0:0]\nCOMMIT\n");
foreach ([1,1,0] as $enabled) {
    $settings=S_def();
    $settings['raw_invalid']=$enabled;
    regen($model,$settings);
    $text=ser($model);
    expect_state(substr_count($text,$drop)===$enabled,'missing or duplicated early DROP');
    expect_state(!$enabled || preg_match('/^\*mangle\R(?:(?!^COMMIT).)*'.preg_quote($drop,'/').'/ms',$text)===1,'DROP must follow conntrack');
    expect_state(iptm_reject_unsafe_rules($text)==='','generated draft rejected');
    foreach (['INPUT','FORWARD'] as $chain)
        expect_state(str_contains($text,"-A $chain -m conntrack --ctstate INVALID -j DROP"),'base filter lost');
}
echo "PASS: post-conntrack INVALID, legacy rejection, regeneration and filter coverage\n";
