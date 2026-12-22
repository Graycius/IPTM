<?php
// ===================== BOOT / AUTENTICAZIONE =====================
$iptmSecureRequest = !empty($_SERVER['HTTPS']) && strtolower((string)$_SERVER['HTTPS']) !== 'off';
session_set_cookie_params(['httponly' => true, 'samesite' => 'Strict', 'secure' => $iptmSecureRequest, 'domain'=>'', 'path' => '/', 'lifetime' => 0]);
ini_set('session.use_strict_mode', '1');
ini_set('session.use_only_cookies', '1');
ini_set('session.cookie_httponly', '1');
session_name($iptmSecureRequest ? '__Host-iptmgr' : 'iptmgr'); session_start();
// The session store is shared by HTTP and HTTPS. Never accept a session ID
// copied to the other cookie name, including sessions created before migration.
if ($_SESSION && ($_SESSION['secure_transport'] ?? null) !== $iptmSecureRequest) {
    $_SESSION = [];
    if (!session_regenerate_id(true)) { http_response_code(503); exit('Sessione non rinnovabile'); }
}
iptm_security_headers(true);
if (!ip_ok()) { http_response_code(403); exit('Accesso negato da questo indirizzo (vedi ALLOWED_NETS).'); }
if (!empty($_SESSION['u']) && (time() - (int)($_SESSION['t'] ?? 0) > IDLE_SECS || !is_int($_SESSION['issued'] ?? null) || $_SESSION['issued'] > time() || time() - $_SESSION['issued'] >= ABS_SESSION_SECS)) { $_SESSION = []; session_regenerate_id(true); }   // sessione scaduta per inattivita'
if (!empty($_SESSION['u'])) $_SESSION['t'] = time();
$_SESSION['secure_transport'] = $iptmSecureRequest;
if (empty($_SESSION['csrf']) || !is_string($_SESSION['csrf']) || !preg_match('/^[a-f0-9]{64}$/D', $_SESSION['csrf'])) $_SESSION['csrf'] = bin2hex(random_bytes(32));



if (!is_dir(DATA_DIR) || !is_writable(DATA_DIR)) {
    $u = function_exists('posix_getpwuid') ? posix_getpwuid(posix_geteuid())['name'] : 'www-data';
    exit(shell_page('Configurazione', '<h2>Cartella dati mancante</h2><p>Esegui come root:</p><pre>mkdir -p ' . h(DATA_DIR) . ' &amp;&amp; chown ' . h($u) . ': ' . h(DATA_DIR) . ' &amp;&amp; chmod 700 ' . h(DATA_DIR) . '</pre><p>poi ricarica la pagina.</p>'));
}
try { $uin = (string)(S_get()['ui_nets'] ?? ''); }   // restrizione opzionale (Sicurezza → Accesso alla gestione)
catch (Throwable $e) { boot_data_error($e, 'settings.json'); }
if ($uin !== '' && !ip_in_nets(preg_replace('/^::ffff:/', '', $_SERVER['REMOTE_ADDR'] ?? ''), $uin)) { http_response_code(403); exit('Accesso negato: indirizzo non incluso tra le reti di gestione.'); }
// API read-only con token in header, mai in URL — prima del login HTML
if (isset($_GET['api']) && function_exists('api_dispatch')) {
    if (!is_string($_GET['api']) || strlen($_GET['api']) > 128) { http_response_code(400); exit('Richiesta API non valida.'); }
    api_dispatch($_GET['api']);
}

$authF = DATA_DIR . '/auth.json'; $tokF = DATA_DIR . '/setup-token.txt';

function shell_page(string $title, string $body): string {
    return '<!doctype html><html lang="it"><head><meta charset=utf-8><meta name=viewport content="width=device-width,initial-scale=1"><title>' . h($title) . '</title><link rel="stylesheet" href="?iptm_asset=app.css&amp;v=' . APP_VERSION . '"></head><body class="iptm-auth-shell"><main class="wrap narrow" id="main-content"><header class="iptm-auth-brand"><strong>IPTM</strong><span>Gestione firewall e rete</span></header>' . $body . '</main><script src="?iptm_asset=wizard.js&amp;v=' . APP_VERSION . '"></script></body></html>';
}

/** Un file dati mancante, illeggibile o non valido non deve diventare un errore
 *  fatale opaco né un invito a riconfigurare: mostra percorso, permessi attesi
 *  e il ripristino dai backup. Non concede alcun accesso. */
function boot_data_error(Throwable $e, string $file): never {
    $path = DATA_DIR . '/' . $file;
    $exists = file_exists($path) || is_link($path);
    $readable = $exists && is_readable($path);
    $mode = $exists ? sprintf('%04o', @fileperms($path) & 0777) : '';
    $owner = $exists ? (string)@fileowner($path) : '';
    $why = !$exists ? 'non esiste' : ($readable ? 'è presente ma non è valido' : 'è presente ma non è leggibile dal processo web');
    $cmd = 'chown www-data:www-data ' . $path . "\nchmod 600 " . $path;
    exit(shell_page('Configurazione', '<div class=card><h2>Dati IPTM non disponibili</h2>'
        . '<p>Il file <code>' . h($path) . '</code> ' . h($why) . '.</p>'
        . ($exists ? '<p>Proprietario uid <code>' . h($owner) . '</code>, permessi <code>' . h($mode) . '</code>; attesi www-data/www-data e 0600.</p>' : '')
        . '<p>Da root:</p><pre>' . h($cmd) . '</pre>'
        . '<p>Se il file è corrotto, ripristinalo dai backup in <code>' . h(DATA_DIR . '/backups') . '</code>: non riconfigurare da zero, sovrascriverebbe la configurazione esistente.</p>'
        . '<p>Dettaglio: <code>' . h($e->getMessage()) . '</code></p></div>'));
}

if ($_SERVER['REQUEST_METHOD'] === 'POST') {
    foreach (['action','csrf','back','rev'] as $field) {
        if (isset($_POST[$field]) && !is_string($_POST[$field])) { http_response_code(400); exit('Richiesta non valida.'); }
    }
    if (!hash_equals($_SESSION['csrf'], (string)($_POST['csrf'] ?? ''))) {
        if ((($_POST['action'] ?? '')==='antidpi_sources' && ($_POST['source_async'] ?? '')==='1') || (($_POST['action'] ?? '')==='advisor_manage' && ($_POST['advisor_json'] ?? '')==='1')) {
            header('Content-Type: application/json; charset=utf-8');
            header('Cache-Control: no-store, private');
            http_response_code(419);
            echo json_encode(['ok'=>false,'error'=>'Token CSRF scaduto: ricarica IPTM. Nessuna operazione eseguita per questa richiesta.']);
            exit;
        }
        http_response_code(400); exit('Token CSRF non valido: ricarica la pagina.');
    }
    $a = $_POST['action'] ?? '';
    $bk = $_POST['back'] ?? '';
    if (!is_string($a) || !preg_match('/^[a-z][a-z0-9_]{0,63}$/D', $a) || !is_string($bk) || strlen($bk)>2048) {
        http_response_code(400); exit('Richiesta IPTM non valida.');
    }
    $back = preg_match('/^[\w=&.%:-]*$/D', $bk) ? $bk : 'p=status';
    if (in_array($a, ['login','setup'], true)) {
        foreach (['user','pw','pw2','otp','token'] as $field) {
            if (isset($_POST[$field]) && (!is_string($_POST[$field]) || strlen($_POST[$field]) > 4096)) { http_response_code(400); exit('Credenziali non valide.'); }
        }
    }
    if ($a === 'setup') {
        $setupLock = iptm_setup_lock();
        try {
        if (users_get() || !is_file($tokF) || is_file(DATA_DIR . '/settings.json') || is_link(DATA_DIR . '/settings.json')) { flash('Setup non disponibile.', 'err'); } else {
        $pw = (string)($_POST['pw'] ?? '');
        if (!iptm_setup_token_fresh($tokF) || ($setupToken = trim((string)iptm_read_local_state($tokF,4096))) === '' || !hash_equals($setupToken, trim((string)($_POST['token'] ?? '')))) flash('Codice di setup errato.', 'err');
        elseif (strlen($pw) < MIN_PW || $pw !== ($_POST['pw2'] ?? '')) flash('Password troppo corta (min ' . MIN_PW . ') o diversa dalla conferma.', 'err');
        else { users_put(['admin' => ['hash' => iptm_password_hash($pw), 'role' => 'admin', 'totp' => '', 'epoch' => bin2hex(random_bytes(16))]]); if (!@unlink($tokF)) error_log('IPTM: pulizia token setup fallita'); flash('Password impostata: accedi.'); }
        }
        } finally { flock($setupLock, LOCK_UN); fclose($setupLock); }
        go();
    }
    if ($a === 'login' && users_get()) {
        $ff = DATA_DIR . '/fails.json'; $ip = (string)($_SERVER['REMOTE_ADDR'] ?? 'unknown');
        try { $flock = iptm_identity_lock($ff . '.lock'); } catch (Throwable $e) { http_response_code(503); exit('Rate-limit temporaneamente non disponibile'); }
        try { $stored = iptm_read_local_state($ff); $decoded = $stored === null ? [] : json_decode($stored,true,64,JSON_THROW_ON_ERROR); }
        catch (Throwable $e) { flock($flock, LOCK_UN); fclose($flock); http_response_code(503); exit('Storico dei tentativi non verificabile: login sospeso'); }
        if (!is_array($decoded)) { flock($flock, LOCK_UN); fclose($flock); http_response_code(503); exit('Storico dei tentativi non valido: login sospeso, non azzerato'); }
        $U = users_get(); $nm = strtolower(trim((string)($_POST['user'] ?? 'admin'))) ?: 'admin'; $u = $U[$nm] ?? null;
        // Account counters represent real, local accounts only. Unknown names
        // still consume the source quota and undergo dummy verification.
        $accountKey = is_array($u) ? 'acct:' . $nm : null;
        $decoded=array_filter($decoded,static fn($k)=>!is_string($k)||!str_starts_with($k,'acct:')||isset($U[substr($k,5)]),ARRAY_FILTER_USE_KEY);
        $fl = iptm_login_failures_prune($decoded,time(),$ip);
        $fl[$ip] ??= [];
        if ($accountKey !== null && count($fl[$accountKey] ?? []) >= 8) { flock($flock, LOCK_UN); fclose($flock); flash('Troppi tentativi: riprova tra 10 minuti.', 'err'); go(); }
        if (count($fl[$ip]) >= 5) { flock($flock, LOCK_UN); fclose($flock); flash('Troppi tentativi: riprova tra 10 minuti.', 'err'); go(); }
        // Reserve before expensive password hashing, so concurrent requests cannot bypass limits.
        $attemptTime=time(); $fl[$ip][]=$attemptTime;
        if ($accountKey !== null) $fl[$accountKey][]=$attemptTime;
        $payload=json_encode($fl);
        if (!is_string($payload) || !atomic_data_write($ff,$payload,0600)) { fclose($flock); http_response_code(503); exit('Impossibile aggiornare il rate-limit'); }
        flock($flock,LOCK_UN); fclose($flock);
        $okp = iptm_password_verify((string)($_POST['pw'] ?? ''), is_array($u) ? (string)($u['hash'] ?? '') : null); $oko = $okp && $u && empty($u['totp']);
        if ($okp && $u && !empty($u['totp'])) {
            $step=iptm_totp_step($u['totp'],(string)($_POST['otp']??''),(int)($u['totp_last']??-1));
            if ($step!==null) {
                $U[$nm]['totp_last']=$step;
                try { users_put($U); $oko=true; }
                catch (Throwable $e) { http_response_code(503); exit('Verifica 2FA non registrabile: attendi un nuovo codice e riprova.'); }
            }
        }
        if ($oko) {
            // Remove just this successful reservation; do not erase other pending attempts.
            try { iptm_login_release_reservation($ff,$ip,$accountKey,$attemptTime); } catch (Throwable $e) { error_log('IPTM: pulizia tentativo valido non riuscita'); }
            $latest=users_get()[$nm]??null; if (!is_array($latest) || !hash_equals(iptm_identity_stamp($u),iptm_identity_stamp($latest))) { flash('Credenziali modificate: ripeti il login.', 'err'); go(); }
            if (!session_regenerate_id(true)) { http_response_code(503); exit('Sessione non rinnovabile'); }
            $_SESSION = ['secure_transport'=>$iptmSecureRequest, 'u'=>$nm,
                'role'=>in_array($u['role'] ?? '', ['admin','viewer'], true) ? $u['role'] : 'viewer',
                'csrf'=>bin2hex(random_bytes(32)), 't'=>time(), 'issued'=>time(), 'identity_stamp'=>iptm_identity_stamp($u)];
            audit('login'); notify('login', "Accesso di $nm da $ip"); go('p=status');
        }
        sleep(1); notify('loginfail', "Accesso fallito per «{$nm}» da $ip"); flash('Credenziali o codice 2FA non validi.', 'err'); go();
    }
    if ($a === 'logout') { session_destroy(); header('Location: ?p=status', true, 303); exit; }
}

function flashes(): string {
    $o=iptm_notice_batch($_SESSION['flash']??[],($_SESSION['role']??'viewer')==='admin'); unset($_SESSION['flash']); return $o ? '<section id="iptm-notices" aria-label="Notifiche della pagina"><h2>Notifiche</h2>' . $o . '</section>' : '';
}
try { $needsSetup = !users_get(); } catch (Throwable $e) { boot_data_error($e, (is_file(DATA_DIR . '/users.json') || is_link(DATA_DIR . '/users.json')) ? 'users.json' : 'auth.json'); }
if ($needsSetup) {
$setupLock = iptm_setup_lock();
try {
try { $needsSetup = !users_get(); } catch (Throwable $e) { boot_data_error($e, (is_file(DATA_DIR . '/users.json') || is_link(DATA_DIR . '/users.json')) ? 'users.json' : 'auth.json'); }
if ($needsSetup) {
    // Created owner-only from the start (temp file 0600 + atomic rename): no window in which the
    // one-time setup code is readable under the default umask.
    if (!iptm_setup_token_fresh($tokF) && !atomic_data_write($tokF, bin2hex(random_bytes(16)), 0600)) {
        http_response_code(503);
        exit(shell_page('Setup', '<div class=card><h2>Codice di setup non creato</h2><p>Impossibile scrivere ' . h($tokF) . ': controlla proprietario e permessi di ' . h(DATA_DIR) . '.</p></div>'));
    }
}
} finally { flock($setupLock, LOCK_UN); fclose($setupLock); }
}
if ($needsSetup && (is_file(DATA_DIR . '/settings.json') || is_link(DATA_DIR . '/settings.json'))) {
    exit(shell_page('Setup bloccato', '<div class=card><h2>Configurazione esistente senza utenti</h2><p>La configurazione IPTM è presente (<code>' . h(DATA_DIR . '/settings.json') . '</code>) ma manca l\'archivio utenti: il setup di primo accesso è disabilitato per non sovrascrivere la configurazione.</p><p>Ripristina <code>users.json</code> dai backup in <code>' . h(DATA_DIR . '/backups') . '</code>, oppure rimuovi manualmente la configurazione se vuoi davvero ripartire da zero.</p></div>'));
}
if ($needsSetup) {
    exit(shell_page('Setup', '<div class=card><h2>Prima configurazione</h2>' . flashes() . '<p>Per sicurezza leggi il codice di setup dal server:</p><pre>cat ' . h($tokF) . '</pre><form method=post><input type=hidden name=csrf value="' . h($_SESSION['csrf']) . '"><input type=hidden name=action value=setup>
<label class=fl><span>Codice di setup</span><input name=token required></label><label class=fl><span>Nuova password (min ' . MIN_PW . ' caratteri)</span><input type=password name=pw required></label><label class=fl><span>Conferma</span><input type=password name=pw2 required></label><button>Imposta password</button></form></div>'));
}
if (empty($_SESSION['u'])) {
    if (($_SERVER['REQUEST_METHOD'] ?? '')==='POST' && ((($_POST['action'] ?? '')==='antidpi_sources' && ($_POST['source_async'] ?? '')==='1') || (($_POST['action'] ?? '')==='advisor_manage' && ($_POST['advisor_json'] ?? '')==='1'))) {
        header('Content-Type: application/json; charset=utf-8');
        header('Cache-Control: no-store, private');
        http_response_code(401);
        echo json_encode(['ok'=>false,'error'=>'Sessione IPTM scaduta: accedi nuovamente. Nessuna operazione eseguita per questa richiesta.']);
        exit;
    }
    exit(shell_page('Accesso', '<div class="card iptm-auth-card"><h2>Accedi a IPTM</h2><p class="iptm-auth-description">Inserisci le credenziali per gestire il firewall e la rete.</p>' . flashes() . '<form method=post><input type=hidden name=csrf value="' . h($_SESSION['csrf']) . '"><input type=hidden name=action value=login><label class=fl><span>Utente</span><input name=user value=admin autocomplete=username></label><label class=fl><span>Password</span><input type=password name=pw autofocus required autocomplete=current-password></label><label class=fl><span>Codice 2FA (se attivo)</span><input name=otp inputmode=numeric autocomplete=one-time-code></label><button>Entra</button></form></div>'));
}
$iptmAccounts = users_get();
if (!isset($iptmAccounts[me()]) || !is_array($iptmAccounts[me()]) || empty($iptmAccounts[me()]['hash']) || !is_string($_SESSION['identity_stamp'] ?? null) || !hash_equals(iptm_identity_stamp($iptmAccounts[me()]), $_SESSION['identity_stamp'])) {
    // Revoked accounts must not retain even read-only access via an old session.
    $_SESSION = [];
    session_regenerate_id(true);
    header('Location: ?p=status', true, 303);
    exit;
}
$_SESSION['role'] = in_array($iptmAccounts[me()]['role'] ?? '', ['admin','viewer'], true)
    ? $iptmAccounts[me()]['role'] : 'viewer';
unset($iptmAccounts);

/**
 * Import cleanup: discard comments and disabled (# -A ...) rules originating
 * from an old rules.v4. Never remove live rules, inline `--comment` match data,
 * or IPTM's paired managed-region boundaries needed for future regeneration.
 * Only invoked while importing, AFTER the portable bundle checksum is verified.
 * Does not change /etc/iptables/rules.v4 or the running kernel firewall.
 * @return array{draft:string,removed:int}
 */
/** Single-file portable profile: secrets, session, credentials and privileged system files excluded. */
function iptm_export_config(): string {
    $S = array_intersect_key(S_get(), S_def()); $blocked = '/(password|passwd|secret|private|api[_-]?key|^api_token$|^token$|^tg_token$|^tg_chat$|webhook|totp|virustotal|abuseipdb|greynoise|^otx$|urlscan|authorization)/i';
    $sanitize = function ($v) use (&$sanitize, $blocked) {
        if (is_string($v) && preg_match('~^[a-z][a-z0-9+.-]*://[^/\s]*@~i',$v)) return '';
        if (!is_array($v)) return $v;
        $o = [];
        foreach ($v as $k => $x) if (!is_string($k) || !preg_match($blocked, $k)) $o[$k] = $sanitize($x);
        return $o;
    };
    $payload = ['settings' => $sanitize($S), 'draft_rules' => get_draft(), 'draft6_rules' => v6_get()];
    $encoded = json_encode($payload, JSON_UNESCAPED_SLASHES | JSON_UNESCAPED_UNICODE | JSON_THROW_ON_ERROR);
    return json_encode(['format'=>'iptm.config.v2', 'version'=>APP_VERSION, 'created'=>gmdate('c'),
       'sha256'=>hash('sha256', $encoded), 'payload'=>$payload,
       'notice'=>'Export portabile IPTM: token, utenti, CA private, WireGuard private key, database e configurazioni locali dei demoni NON inclusi. Non applica regole live.'],
       JSON_PRETTY_PRINT | JSON_UNESCAPED_SLASHES | JSON_UNESCAPED_UNICODE | JSON_THROW_ON_ERROR);
}
function iptm_import_plan(string $raw): array {
    if (strlen($raw) > 5*1048576) throw new RuntimeException('Bundle oltre 5 MiB');
    $b = json_decode($raw, true, 64, JSON_THROW_ON_ERROR);
    if (!is_array($b) || !in_array(($b['format'] ?? ''),['iptm.config.v1','iptm.config.v2'],true) || !is_array($b['payload'] ?? null)) throw new RuntimeException('Formato importazione non riconosciuto');
    $p = $b['payload'];
    $allowed=$b['format']==='iptm.config.v2'?['settings','draft_rules','draft6_rules']:['settings','draft_rules'];
    if(array_diff(array_keys($p),$allowed))throw new RuntimeException('Campi bundle non previsti');
    if (!is_array($p['settings'] ?? null) || !is_string($p['draft_rules'] ?? null)) throw new RuntimeException('Impostazioni/bozza mancanti');
    if (strlen($p['draft_rules']) > 3*1048576) throw new RuntimeException('Bozza troppo grande');
    $canonicalPayload=['settings'=>$p['settings'],'draft_rules'=>$p['draft_rules']];
    if($b['format']==='iptm.config.v2') { if(!is_string($p['draft6_rules']??null)||strlen($p['draft6_rules'])>2*1048576) throw new RuntimeException('Bozza IPv6 non valida'); $canonicalPayload['draft6_rules']=$p['draft6_rules']; }
    $canonical = json_encode($canonicalPayload, JSON_UNESCAPED_SLASHES | JSON_UNESCAPED_UNICODE | JSON_THROW_ON_ERROR);
    if (!is_string($b['sha256']??null) || !preg_match('/^[a-f0-9]{64}$/D', $b['sha256']) || !hash_equals($b['sha256'], hash('sha256',$canonical))) throw new RuntimeException('Checksum bundle non valido');
    $schema = S_def(); $current=S_get(); $new=$current;
    foreach ($p['settings'] as $key => $val) {
        if (!is_string($key) || !array_key_exists($key,$schema) || $key==='api_token') continue;
        if(is_array($schema[$key])!==is_array($val)||(!is_array($val)&&!is_scalar($val)))throw new RuntimeException('Tipo impostazione non valido: '.$key);
        if(in_array($key,['ti','notify','v6','sqm','harden'],true)){
            foreach($val as $subkey=>$subvalue){
                if(!array_key_exists($subkey,$schema[$key]))continue;
                $prototype=$schema[$key][$subkey];
                if(is_array($prototype)?(!is_array($subvalue)||count(array_filter($subvalue,fn($x)=>!is_scalar($x)))>0):!is_scalar($subvalue))throw new RuntimeException('Tipo impostazione non valido: '.$key.'.'.$subkey);
            }
        }
        if (in_array($key,['ti','notify'],true)) {
            if (!is_array($val)) throw new RuntimeException('Sezione settings non valida');
            // Never restore third-party secrets from untrusted portable files.
            $forbidden = ['tg_token','tg_chat','webhook','virustotal','abuseipdb','greynoise','otx','urlscan'];
            $safe=array_intersect_key(array_diff_key($val,array_flip($forbidden)),$schema[$key]);
            $new[$key]=array_replace((array)($current[$key]??[]),$safe);
        } else $new[$key]=$val;
    }
    $new=settings_with_defaults($new);
    if (!in_array($new['iot_strategy'] ?? 'auto', ['auto','warden','iptm_zone','iptm_mac','none'], true)) $new['iot_strategy']='auto';
    // Never roll the on-disk schema version backward via a portable bundle.
    $new['settings_schema'] = max((int)($current['settings_schema'] ?? SETTINGS_SCHEMA),SETTINGS_SCHEMA);
    $clean = iptm_import_without_legacy_comments($p['draft_rules']);
    return ['settings'=>$new,'draft'=>$clean['draft'],'removed_comments'=>$clean['removed'],'draft6'=>$canonicalPayload['draft6_rules']??null];
}
/** Stream a root-generated DNS ZIP without storing it in PHP memory. CSRF and admin gate are outside. */
function iptm_dns_bundle_export_stream(string $passphrase): void {
    $tls = !empty($_SERVER['HTTPS']) && $_SERVER['HTTPS'] !== 'off';
    $loopback = in_array((string)($_SERVER['REMOTE_ADDR']??''),['127.0.0.1','::1'],true);
    if (!$tls && !$loopback) { http_response_code(403); exit('Per esportare file DNS con credenziali usa HTTPS oppure la CLI SSH.'); }
    $cmd=[BIN_SUDO,'-n',HELPER,'dns-bundle','export-encrypted'];
    $proc=@proc_open($cmd,[0=>['pipe','r'],1=>['pipe','w'],2=>['pipe','w']],$pipes);
    if (!is_resource($proc)) { http_response_code(503); exit('Exporter DNS non disponibile'); }
    // Send the secret exclusively through a pipe; never include it in argv or log.
    fwrite($pipes[0], $passphrase . "\n"); fclose($pipes[0]); stream_set_timeout($pipes[1],600);
    // The root worker exports a complete encrypted OpenPGP file before stdout.
    $prefix='';
    while (strlen($prefix)<4 && !feof($pipes[1])) {
        $chunk=fread($pipes[1],4-strlen($prefix));
        if ($chunk===false) break;
        if ($chunk==='') { $meta=stream_get_meta_data($pipes[1]); if (!empty($meta['timed_out'])) break; continue; }
        $prefix.=$chunk;
    }
    if (strlen($prefix)!==4 || $prefix==="PK\x03\x04") {
        fclose($pipes[1]);$error=stream_get_contents($pipes[2],1200);fclose($pipes[2]);proc_close($proc);
        http_response_code(503);exit('Backup DNS non disponibile: '.h(substr((string)$error,0,200)));
    }
    header('Content-Type: application/octet-stream');
    header('Content-Disposition: attachment; filename="iptm-dns-config-'.APP_VERSION.'.zip.gpg"');
    header('Cache-Control: no-store, private');header('X-Content-Type-Options: nosniff');
    header('Content-Security-Policy: sandbox');
    if (function_exists('session_write_close')) session_write_close();
    echo $prefix;
    while (!feof($pipes[1]) && !connection_aborted()) {
        $chunk=fread($pipes[1],131072);
        if ($chunk===false) break;
        if ($chunk!=='') { echo $chunk; if (ob_get_level()>0) @ob_flush(); flush(); }
        else { $meta=stream_get_meta_data($pipes[1]); if (!empty($meta['timed_out'])) break; }
    }
    fclose($pipes[1]);fclose($pipes[2]);proc_close($proc);
    exit;
}

