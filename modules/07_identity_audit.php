<?php
// ===================== v2: UTENTI, 2FA, AUDIT, NOTIFICHE =====================
function me(): string { return (string)($_SESSION['u'] ?? 'sistema'); }
function iptm_identity_stamp(array $u): string {
    return hash('sha256', json_encode([$u['hash'] ?? '', $u['role'] ?? '', $u['totp'] ?? '', $u['epoch'] ?? ''], JSON_THROW_ON_ERROR));
}
/** Stable, bounded lock on application-owned state. Never truncate a lock file. */
function iptm_identity_lock(string $path, float $timeout = 2.0) {
    clearstatcache(true, dirname($path));
    $dir = @lstat(dirname($path));
    if (!is_array($dir) || ($dir['mode'] & 0170000) !== 0040000 || ($dir['mode'] & 0022)) throw new RuntimeException('Directory lock non protetta');
    $valid = static fn($st) => is_array($st) && ($st['mode'] & 0170000) === 0100000 && ($st['mode'] & 0022) === 0 && $st['nlink'] === 1 && $st['uid'] === $dir['uid'];
    clearstatcache(true, $path); $before = @lstat($path);
    if ($before === false) {
        $mask = umask(0077); try { $fp = @fopen($path, 'x+b'); } finally { umask($mask); }
        if (!$fp) { clearstatcache(true, $path); $before = @lstat($path); }
    }
    if (!isset($fp) || !$fp) {
        if (!$valid($before)) throw new RuntimeException('Lock non protetto');
        $fp = @fopen($path, 'r+b');
    }
    if (!$fp) throw new RuntimeException('Lock non disponibile');
    try {
        $deadline = hrtime(true) + (int)(max(0.0, min(30.0, $timeout)) * 1000000000);
        do { if (flock($fp, LOCK_EX | LOCK_NB)) {
            clearstatcache(true, $path); $current = @lstat($path); $opened = fstat($fp);
            if (!$valid($current) || !$valid($opened) || $current['ino'] !== $opened['ino'] || $current['dev'] !== $opened['dev'] || ($before !== false && ($before['ino'] !== $opened['ino'] || $before['dev'] !== $opened['dev']))) throw new RuntimeException('Lock sostituito');
            return $fp;
        } usleep(20000); } while (hrtime(true) < $deadline);
        throw new RuntimeException('Lock occupato');
    } catch (Throwable $e) { fclose($fp); throw $e; }
}
function iptm_login_release_reservation(string $path,string $ip,?string $accountKey,int $attempt): void {
    $lock=iptm_identity_lock($path.'.lock');
    try {
        $raw=iptm_read_local_state($path); $state=json_decode($raw??'[]',true,64,JSON_THROW_ON_ERROR);
        if (!is_array($state)) throw new RuntimeException('Contatori non validi');
        $state=iptm_login_failures_prune($state,time(),$ip);
        foreach (array_filter([$ip,$accountKey],static fn($k)=>$k!==null) as $key) {
            $idx=array_search($attempt,$state[$key]??[],true);
            if ($idx!==false) { unset($state[$key][$idx]); $state[$key]=array_values($state[$key]); if (!$state[$key]) unset($state[$key]); }
        }
        if (!atomic_data_write($path,json_encode($state,JSON_THROW_ON_ERROR),0600)) throw new RuntimeException('Contatori non aggiornati');
    } finally { fclose($lock); }
}
function iptm_setup_token_fresh(string $path): bool {
    clearstatcache(true,$path); $st=@lstat($path);
    return is_array($st) && ($st['mode'] & 0170000) === 0100000 && ($st['mode'] & 0077) === 0 && $st['nlink'] === 1 && $st['mtime'] <= time() && $st['mtime'] > time()-86400;
}
function iptm_setup_lock() { return iptm_identity_lock(DATA_DIR . '/setup.lock'); }
/** Read-only for health probes; token operations additionally hold setup.lock. */
function iptm_require_first_setup(): void {
    foreach (['settings.json','settings.state','settings-v6.json'] as $name) {
        $path=DATA_DIR.'/'.$name;
        clearstatcache(true,$path);
        if (file_exists($path) || is_link($path)) throw new RuntimeException('Existing configuration');
    }
    if (iptm_stage_journal_pending()) throw new RuntimeException('Pending configuration');
    iptm_check_missing_settings();
}
// Append only to a regular, single-link, non-world/group-writable audit file.
function iptm_audit_append(string $path, string $line): bool {
    clearstatcache(true, $path);
    $before = @lstat($path);
    $dir = @lstat(dirname($path));
    if (!is_array($dir) || ($dir['mode'] & 0170000) !== 0040000 || ($dir['mode'] & 0022)) return false;
    $valid = static fn($st): bool => is_array($st) && ($st['mode'] & 0170000) === 0100000 && ($st['mode'] & 0022) === 0 && $st['nlink'] === 1 && $st['uid'] === $dir['uid'];
    if ($before !== false && !$valid($before)) return false;
    if ($before === false) {
        $mask = umask(0077); try { $fp = @fopen($path, 'xb'); } finally { umask($mask); }
        if (!$fp) return false;
    } else {
        $fp = @fopen($path, 'ab');
        if (!$fp) return false;
    }
    try {
        if (!flock($fp, LOCK_EX)) return false;
        $opened = fstat($fp);
        clearstatcache(true, $path);
        $current = @lstat($path);
        if (!$valid($opened) || !$valid($current)) return false;
        foreach (['dev','ino','uid'] as $key) {
            if ($opened[$key] !== $current[$key] || ($before !== false && $opened[$key] !== $before[$key])) return false;
        }
        return fwrite($fp, $line) === strlen($line) && fflush($fp) && (!function_exists('fsync') || fsync($fp));
    } finally { flock($fp, LOCK_UN); fclose($fp); }
}
function audit(string $m): bool {
    // Centralized rotation: iptm-retention.timer + logrotate (copytruncate).
    $f = DATA_DIR . '/audit.log';
    $clean = static fn(string $v): string => substr(preg_replace('/[\x00-\x1f\x7f]/', ' ', $v) ?? '', 0, 2048);
    $line = date('c') . "\t" . $clean(me()) . "\t" . $clean((string)($_SERVER['REMOTE_ADDR'] ?? '-')) . "\t" . '[rid=' . iptm_request_id() . '] ' . $clean($m) . "\n";
    if (!iptm_audit_append($f, $line)) {
        error_log('IPTM: scrittura audit fallita [rid=' . iptm_request_id() . ']');
        if (session_status() === PHP_SESSION_ACTIVE) flash('Registro audit non disponibile: verifica spazio e permessi.', 'err');
        return false;
    }
    return true;
}
function iptm_users_validate(array $u): array {
    if (!$u || count($u) > 4096) throw new RuntimeException('Archivio utenti vuoto o eccessivo: configurazione bloccata');
    $admins = 0;
    foreach ($u as $name => $entry) {
        if (!preg_match('/^[a-z0-9_.-]{2,20}$/D', (string)$name) || !is_array($entry) ||
            !is_string($entry['hash'] ?? null) || strlen($entry['hash']) > 1024 ||
            (password_get_info($entry['hash'])['algoName'] ?? 'unknown') === 'unknown' ||
            !in_array($entry['role'] ?? null, ['admin','viewer'], true) ||
            (isset($entry['totp_last']) && (!is_int($entry['totp_last']) || $entry['totp_last']<0)) ||
            !is_string($entry['totp'] ?? '') || !preg_match('/^(?:[A-Z2-7]{16,128}={0,6})?$/Di', $entry['totp'] ?? ''))
            throw new RuntimeException('Record utente non valido: autenticazione bloccata');
        if ($entry['role'] === 'admin') $admins++;
    }
    if (!$admins) throw new RuntimeException('Nessun amministratore valido: autenticazione bloccata');
    return $u;
}
function users_get(bool $persistMigration=true): array {
    $f = DATA_DIR . '/users.json';
    $raw = iptm_read_local_state($f);
    if ($raw !== null) {
        try { $object = json_decode($raw, false, 64, JSON_THROW_ON_ERROR); $u = json_decode($raw, true, 64, JSON_THROW_ON_ERROR); }
        catch (JsonException $e) { throw new RuntimeException('Archivio utenti JSON non valido', 0, $e); }
        if (!$object instanceof stdClass || !is_array($u)) throw new RuntimeException('Archivio utenti non valido');
        $u = iptm_users_validate($u);
        $GLOBALS['_users_read_sha'] = hash('sha256', $raw);
        return $u;
    }
    $GLOBALS['_users_read_sha'] = hash('sha256', '');
    $legacy = iptm_read_local_state(DATA_DIR . '/auth.json');
    if ($legacy !== null) {
        try { $record = json_decode($legacy, true, 64, JSON_THROW_ON_ERROR); }
        catch (JsonException $e) { throw new RuntimeException('Archivio autenticazione legacy non valido', 0, $e); }
        if (!is_array($record) || !is_string($record['hash'] ?? null)) throw new RuntimeException('Archivio autenticazione legacy non valido');
        $u = ['admin' => ['hash' => $record['hash'], 'role' => 'admin', 'totp' => '']];
        if ($persistMigration) users_put($u);
        else iptm_users_validate($u);
        return $u;
    }
    return [];
}
function users_put(array $u): void {
    iptm_users_validate($u);
    if (!is_dir(DATA_DIR) && !@mkdir(DATA_DIR, 0700, true) && !is_dir(DATA_DIR)) throw new RuntimeException('Directory utenti non disponibile');
    $f = DATA_DIR . '/users.json';
    $data = json_encode((object)$u, JSON_PRETTY_PRINT | JSON_THROW_ON_ERROR);
    $lock = iptm_identity_lock(DATA_DIR . '/users.lock');
    try {
        $prev = iptm_read_local_state($f) ?? '';
        $expected = $GLOBALS['_users_read_sha'] ?? null;
        if (!is_string($expected) || !hash_equals($expected, hash('sha256', $prev)))
            throw new RuntimeException('Conflitto utenti: un altro amministratore ha modificato gli account. Ricarica.');
        if (!atomic_data_write($f, $data, 0600)) throw new RuntimeException('Scrittura utenti fallita');
        $GLOBALS['_users_read_sha'] = hash('sha256', $data);
    } finally { @flock($lock, LOCK_UN); @fclose($lock); }
}
function b32enc(string $b): string { $A = 'ABCDEFGHIJKLMNOPQRSTUVWXYZ234567'; $bits = ''; foreach (str_split($b) as $c) $bits .= str_pad(decbin(ord($c)), 8, '0', STR_PAD_LEFT); $o = ''; foreach (str_split($bits, 5) as $ch) $o .= $A[bindec(str_pad($ch, 5, '0'))]; return $o; }
function b32dec(string $s): string {
    $A = 'ABCDEFGHIJKLMNOPQRSTUVWXYZ234567'; $bits = ''; foreach (str_split(strtoupper(rtrim($s, '='))) as $c) { $p = strpos($A, $c); if ($p !== false) $bits .= str_pad(decbin($p), 5, '0', STR_PAD_LEFT); }
    $o = ''; foreach (str_split($bits, 8) as $b) if (strlen($b) === 8) $o .= chr(bindec($b)); return $o;
}
function totp_code(string $secret, ?int $t = null, int $off = 0): string {
    $c = intdiv($t ?? time(), 30) + $off; $h = hash_hmac('sha1', pack('J', $c), b32dec($secret), true); $o = ord($h[19]) & 15;
    $v = ((ord($h[$o]) & 0x7f) << 24) | (ord($h[$o + 1]) << 16) | (ord($h[$o + 2]) << 8) | ord($h[$o + 3]); return str_pad((string)($v % 1000000), 6, '0', STR_PAD_LEFT);
}
function iptm_pending_totp(?int $now=null): string {
    $key=$_SESSION['totp_pend']??null;
    $until=$_SESSION['totp_pend_until']??null;
    if (is_int($until) && $until>($now??time()) && is_string($key) && preg_match('/^[A-Z2-7]{32}$/D',$key)) return $key;
    unset($_SESSION['totp_pend'],$_SESSION['totp_pend_until']);
    return '';
}
function iptm_totp_step(string $secret,string $code,int $last=-1,?int $now=null): ?int {
    if ($secret==='' || !preg_match('/^[0-9]{6}$/D',$code)) return null;
    $now ??= time(); $step=intdiv($now,30);
    foreach ([0,-1,1] as $off) if ($step+$off>$last && hash_equals(totp_code($secret,$now,$off),$code)) return $step+$off;
    return null;
}
function totp_ok(string $secret,string $code): bool {return iptm_totp_step($secret,$code)!==null;}

function notify_cfg(): array { $n = S_get()['notify'] ?? []; return $n + ['tg_token' => '', 'tg_chat' => '', 'webhook' => '', 'ev' => [], 'rule_on' => 0, 'rule_min' => 20, 'rule_patterns' => 'DROP,REJECT,IPTM-DROP,IPTM-IN,IPTM-OUT,CROWDSEC']; }
function rule_alerts_write(array $n): void {
    $f = DATA_DIR . '/rule-alerts.conf';
    $on = !empty($n['rule_on']) ? 1 : 0;
    $min = max(1, min(1000000, (int)($n['rule_min'] ?? 20)));
    $pat = preg_replace('/[^A-Za-z0-9_,\-]/', '', (string)($n['rule_patterns'] ?? 'DROP,REJECT'));
    $txt = "RULE_ALERTS_ON=$on\nRULE_ALERT_MIN=$min\nRULE_ALERT_PATTERNS=$pat\n";
    if (!atomic_data_write($f, $txt, 0640)) throw new RuntimeException('Scrittura configurazione alert fallita');
}
function iptm_webhook_valid(string $url): bool {
    if ($url === '') return true;
    if (!preg_match('~^https://[^\s\x00-\x1f\x7f]{5,200}$~D', $url) || strpbrk($url, "\\\"'") !== false) return false;
    $parts = parse_url($url);
    return is_array($parts) && ($parts['scheme'] ?? '') === 'https' && !empty($parts['host']) &&
        !isset($parts['user']) && !isset($parts['pass']) && !isset($parts['fragment']) && (!isset($parts['port']) || $parts['port'] === 443);
}
function iptm_notify_worker(array $args, string $input): ?array {
    $script = IPTM_RELEASE_DIR . '/extensions/notification_worker.py';
    if (!is_file($script) || !is_readable($script) || !is_executable('/usr/bin/python3')) return null;
    [$rc,$out,$err] = run(array_merge(['/usr/bin/python3','-I','-B',$script],$args),$input,$args[0]==='test'?15.0:2.0,4096);
    if ($rc !== 0) return null;
    return $out === '' ? [] : (is_array($result=json_decode($out,true)) ? $result : null);
}
function notify(string $ev, string $msg, ?array $candidate = null): array {
    $c = $candidate ?? notify_cfg();
    if ($candidate === null && !in_array($ev, $c['ev'], true)) return [];
    $title = '[' . gethostname() . '] ' . substr($msg,0,1800);
    if ($candidate !== null) {
        $result=iptm_notify_worker(['test'],json_encode(['config'=>$c,'message'=>$title],JSON_INVALID_UTF8_SUBSTITUTE|JSON_THROW_ON_ERROR));
        if ($result !== null) return $result;
        $failed=[]; if ($c['tg_token'] !== '' || $c['tg_chat'] !== '') $failed['Telegram']=false; if ($c['webhook'] !== '') $failed['Webhook']=false;
        return $failed;
    }
    if ($c['tg_token'] === '' && $c['webhook'] === '') return [];
    if (iptm_notify_worker(['enqueue',DATA_DIR],$title) === null) error_log('IPTM: coda notifiche non disponibile [rid=' . iptm_request_id() . ']');
    return []; // Delivery is asynchronous; do not report success here.
}

function notify_env(array $c): void {   // letto da helper: rollback, watch, rule-alerts
    $f = DATA_DIR . '/notify.env';
    // credenziali sempre se configurate: servono a rollback, watch e alert regole
    $tok = (string)($c['tg_token'] ?? ''); $chat = (string)($c['tg_chat'] ?? ''); $wh = (string)($c['webhook'] ?? '');
    foreach ([$tok, $chat, $wh] as $value) if (preg_match('/[\x00-\x1f\x7f\x27]/', $value)) throw new InvalidArgumentException('Credenziale di notifica non valida');
    if (!atomic_data_write($f, "TG_TOKEN='" . $tok . "'\nTG_CHAT='" . $chat . "'\nWEBHOOK='" . $wh . "'\n", 0600)) throw new RuntimeException('Scrittura configurazione notifiche fallita');
}
function post_hooks(string $a): void {
    static $AUD = ['rule_save', 'rule_op', 'chain_op', 'raw_save', 'settings_save', 'apply', 'confirm', 'revert', 'save_file', 'import_apply', 'import_skip', 'settings_reset', 'backend_set', 'strip_managed', 'rules_cleanup_apply', 'custom_rules_integrate', 'custom_rules_delete', 'chpw',
        'user_add', 'user_del', 'user_role', 'user_reset2fa', 'totp_on', 'totp_off', 'restore_backup', 'settings_rollback', 'advise_apply', 'draft_reset', 'factory_reset', 'apps_save', 'reset_minimal', 'lists_apply', 'block_ip', 'conn_kill', 'speed_profile', 'sqm_save', 'sqm_safe_confirm', 'sqm_safe_revert', 'sqm_review_claim', 'sqm_sync', 'sqm_calibrate', 'sqm_autocal_on', 'sqm_autocal_off', 'sqm_auto', 'v6_save', 'v6_raw', 'v6_apply', 'v6_write', 'notify_save', 'forward_sysctl', 'api_token_save', 'api_token_gen', 'cs_bouncer_setup_rec', 'cs_bouncer_set_only', 'policy_export', 'wg_mgmt_nets', 'rules_compact_safe', 'dns_unbound_profile', 'dns_service', 'dnscrypt_config', 'dns_stack'];
    if (!in_array($a, $AUD, true)) return;
    $err = false; foreach ($_SESSION['flash'] ?? [] as [$t]) if ($t === 'err') $err = true;
    if($a==='settings_save'&&!empty($GLOBALS['_iptm_settings_committed'])){audit($a.($err?' (bozza salvata; verificare esiti successivi)':' (bozza salvata)'));return;}
    audit($a . ($err ? ' (errore)' : '')); if ($err) return;
    $N = ['apply' => ['apply', 'Regole applicate in prova (serve conferma)'], 'v6_apply' => ['apply', 'Regole IPv6 applicate in prova'], 'confirm' => ['confirm', 'Configurazione confermata e salvata'], 'revert' => ['revert', 'Applicazione annullata manualmente'],
        'save_file' => ['confirm', 'File regole salvato'], 'import_apply' => ['apply', 'Importazione regole eseguita'], 'backend_set' => ['apply', 'Backend iptables cambiato']];
    if (isset($N[$a])) notify($N[$a][0], $N[$a][1] . ' (utente ' . me() . ')');
}
