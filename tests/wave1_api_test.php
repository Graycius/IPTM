<?php
declare(strict_types=1);
define('DATA_DIR', sys_get_temp_dir().'/iptm-api-'.bin2hex(random_bytes(12)));
if (!mkdir(DATA_DIR, 0700)) throw new RuntimeException('fixture directory');
function S_get(): array {return $GLOBALS['settings'] ?? [];}
function S_put(array $s): void {$GLOBALS['settings']=$s;file_put_contents(DATA_DIR.'/settings.json',json_encode($s, JSON_THROW_ON_ERROR));}
function check_api(bool $ok, string $test): void {if (!$ok) throw new RuntimeException($test);}
require dirname(__DIR__).'/modules/18_integrations.php';
try {
    $raw=bin2hex(random_bytes(32));
    file_put_contents(DATA_DIR.'/api.token',$raw);
    $_GET=['token'=>$raw];
    $_SERVER=[];
    check_api(!api_auth_ok(),'query string cannot authorize');
    $_SERVER=['HTTP_X_API_TOKEN'=>$raw];
    check_api(api_auth_ok(),'legacy file and header');
    api_token_set($raw);
    $stored=api_token_get();
    check_api($stored!==$raw && !str_contains(file_get_contents(DATA_DIR.'/settings.json'),$raw),'plaintext persistence');
    check_api(!file_exists(DATA_DIR.'/api.token') && api_auth_ok(),'rotation and legacy header');
    $_SERVER=['HTTP_AUTHORIZATION'=>'Bearer '.$raw];
    check_api(api_auth_ok(),'bearer');
    $_SERVER['HTTP_X_API_TOKEN']='ambiguous';
    check_api(!api_auth_ok(),'conflicting headers');
    $_SERVER=['REDIRECT_HTTP_AUTHORIZATION'=>'Bearer '.$raw];
    check_api(api_auth_ok(),'redirected auth header');
    foreach ([$stored,$raw."\r\nheader",[$raw],$raw.' extra',false] as $v) {
        $_SERVER=['HTTP_AUTHORIZATION'=>is_string($v)?'Bearer '.$v:$v];
        check_api(!api_auth_ok(),'invalid bearer rejected');
    }
    api_token_set('');
    file_put_contents(DATA_DIR.'/api.token',$raw);
    $_SERVER=['HTTP_AUTHORIZATION'=>'Bearer '.$raw];
    check_api(!api_auth_ok(),'revoked legacy value stays revoked');
    $page=file_get_contents(dirname(__DIR__).'/modules/26_health_dns_qos_pages.php');
    check_api(substr_count($page,'Authorization: !secret iptm_bearer')===2 && str_contains($page,'credentials_file: /etc/prometheus/iptm.token'),'snippets');
    check_api(!preg_match('/[?&]token=|token:\s*\[YOUR_TOKEN\]/',$page),'no token query');
    echo "PASS: header-only API, legacy migration, digest, revocation and snippets\n";
} finally {
    foreach (['api.token','settings.json'] as $name) if (is_file(DATA_DIR.'/'.$name)) unlink(DATA_DIR.'/'.$name);
    rmdir(DATA_DIR);
}
