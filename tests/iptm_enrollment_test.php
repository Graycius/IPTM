<?php
require __DIR__.'/../modules/07_identity_audit.php';
function expect_enrollment(bool $ok): void {
    if (!$ok) throw new RuntimeException('Unexpected TOTP enrollment state');
}
$key=b32enc(random_bytes(20));
foreach ([null, '200', 99, 100] as $until) {
    $_SESSION=['totp_pend'=>$key,'totp_pend_until'=>$until,'u'=>'admin'];
    expect_enrollment(iptm_pending_totp(100)==='' && $_SESSION===['u'=>'admin']);
}
$_SESSION=['totp_pend'=>$key,'totp_pend_until'=>101];
expect_enrollment(iptm_pending_totp(100)===$key);
expect_enrollment(iptm_pending_totp(101)==='' && $_SESSION===[]);
foreach (['24_network_pages','26_health_dns_qos_pages'] as $name) {
    $src=file_get_contents(__DIR__."/../modules/$name.php");
    foreach (['totp_on','totp_off'] as $action) {
        expect_enrollment(preg_match('~value="?'.$action.'"?[^>]*>(.*?)</form>~s',$src,$m)===1);
        expect_enrollment(preg_match('~<input\b[^>]*\bname="?code\b~',$m[1])===1);
    }
}
