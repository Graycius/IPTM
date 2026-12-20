<?php

/** Compare the IPv6 draft with the persisted rules, not just file existence. */
function iptm_ui_v6_draft_state(): string {
    $file = DATA_DIR.'/draft6.rules';
    try {
        $draft = iptm_read_local_state($file, 4194304, true);
        if ($draft === null) return 'clean';
        [$rc,$saved] = priv('cat6');
    }
    catch (Throwable $e) { return 'unknown'; }
    if ($rc !== 0 || !is_string($saved)) return 'unknown';
    return $draft === $saved ? 'clean' : 'changed';
}

/** Page view primitives. Data is escaped at the output boundary. Only explicit trusted HTML is composed by page handlers. */
function iptm_view_text(mixed $v, string $fallback='Non disponibile'): string {
    if (is_bool($v)) return $v?'Sì':'No';
    if (is_scalar($v) && trim((string)$v)!=='') return htmlspecialchars((string)$v, ENT_QUOTES|ENT_SUBSTITUTE, 'UTF-8');
    return htmlspecialchars($fallback, ENT_QUOTES|ENT_SUBSTITUTE, 'UTF-8');
}
function iptm_view_rows(mixed $v): array { return is_array($v)?array_values(array_filter($v,'is_array')):[]; }
function iptm_view_json(mixed $v): string { return iptm_view_text(json_encode($v, JSON_PRETTY_PRINT|JSON_UNESCAPED_UNICODE|JSON_UNESCAPED_SLASHES|JSON_INVALID_UTF8_SUBSTITUTE),''); }
function iptm_view_error(string $message): void { echo '<p role="alert" class="msg err">'.iptm_view_text($message).'</p>'; }
function iptm_view_start(string $title,string $description=''): void { echo '<section class="card iptm-workspace"><header class="iptm-workspace-header"><h2>'.iptm_view_text($title).'</h2>'.($description!==''?'<p class="mut">'.iptm_view_text($description).'</p>':'').'</header>'; }
function iptm_view_end(): void { echo '</section>'; }
function iptm_view_link(string $route,string $label,array $params=[]): string { return '<a class="btn s" href="?'.h(http_build_query(['p'=>$route]+$params,'','&',PHP_QUERY_RFC3986)).'">'.iptm_view_text($label).'</a>'; }
function iptm_view_form(string $route,string $action,array $fields=[],bool $upload=false): void {
    echo '<form method="post" class="iptm-workspace-form"'.($upload?' enctype="multipart/form-data"':'').'>'.fh('p='.$route).'<input type="hidden" name="action" value="'.h($action).'">';
    foreach($fields as $k=>$v) echo '<input type="hidden" name="'.h($k).'" value="'.h($v).'">';
}
function iptm_view_submit(string $label,string $style='g'): void { echo '<div class="iptm-workspace-actions"><button type="submit" class="'.h($style).'">'.iptm_view_text($label).'</button></div></form>'; }
function iptm_view_table(array $headers,array $rows,string $caption): void {
    echo '<div class="iptm-table-scroll" role="region" aria-label="'.h($caption).'" tabindex="0"><table><caption class="iptm-table-caption">'.iptm_view_text($caption).'</caption><thead><tr>';
    foreach($headers as $head) echo '<th scope="col">'.iptm_view_text($head).'</th>';
    echo '</tr></thead><tbody>';
    $columns=array_values($headers); $hasRows=false;
    foreach($rows as $row) {
        if(!is_array($row))continue;
        $hasRows=true;
        echo '<tr>'; foreach($columns as $i=>$_) echo '<td>'.iptm_view_text($row[$i]??null).'</td>'; echo '</tr>';
    }
    if(!$hasRows) echo '<tr><td colspan="'.count($headers).'">Nessun elemento restituito.</td></tr>';
    echo '</tbody></table></div>';
}
function iptm_view_probe(string $command, array $args=[], ?string $input=null): array {
    [$rc,$out,$err]=priv($command,$input,$args);
    $j=$rc===0?json_decode($out,true):null;
    if(!is_array($j)||($j['ok']??false)!==true) {
        // A valid helper error is more useful than a serialized JSON envelope.
        // Never display a successful response when ok is an arbitrary string.
        $message=is_array($j)&&is_string($j['error']??null)?$j['error']:($err!==''?$err:$out);
        return ['ok'=>false,'error'=>substr(herr($message),0,400)];
    }
    return $j;
}

/** Editable field primitives used by network policy workspaces. */
function iptm_edit_text(string $name,string $label,mixed $value='',string $placeholder='',bool $multiline=false): string {
    $value=is_scalar($value)?(string)$value:'';
    $attr=' name="'.h($name).'" placeholder="'.h($placeholder).'" aria-label="'.h($label).'"';
    return $multiline?'<textarea rows="3"'.$attr.'>'.h($value).'</textarea>':'<input type="text"'.$attr.' value="'.h($value).'">';
}
function iptm_edit_check(string $name,string $label,bool $checked=false,string $value='1'): string {
    return '<label class="iptm-edit-check iptm57-inline-switch"><input type="checkbox" role="switch" class="form-check-input" name="'.h($name).'" value="'.h($value).'"'.($checked?' checked':'').'> '.h($label).'</label>';
}
// ===================== FORM UI (shared) =====================
function dd(string $label, string $ctl, string $help = ''): string {
    static $seq=0;
    $id='iptm-field-label-'.(++$seq);
    return '<div class="dd" data-iptm-field-row><label id="'.$id.'">' . $label . '</label><div>' . $ctl . ($help ? '<small id="'.$id.'-help" data-iptm-field-help>' . $help . '</small>' : '') . '</div></div>';
}
function dd_radio(array $S, string $k, string $label, string $help = ''): string {
    // One accessible switch replaces mutually exclusive enable/disable radios.
    $on = !empty($S[$k]);
    $ctl = '<label class="form-check form-switch iptm57-switch"><input type="hidden" name="' . h($k) . '" value="0">'
         . '<input class="form-check-input" type="checkbox" role="switch" name="' . h($k) . '" value="1" aria-label="' . h(trim(strip_tags($label))) . '"' . ($on ? ' checked' : '') . '>'
         . '<span class="iptm57-on" aria-hidden="true">Abilitato</span><span class="iptm57-off" aria-hidden="true">Disabilitato</span></label>';
    return dd($label, $ctl, $help);
}
function dd_in(array $S, string $k, string $label, string $ph = '', string $help = '', string $w = '260px', string $extra = ''): string {
    // These controls are only consumed when the corresponding feature is enabled.
    // Visibility is presentation only: retain their current values in the form.
    static $dependent = ['gn_rate'=>'glob_new_limit','gn_burst'=>'glob_new_limit','lf_rate'=>'lan_flood','lf_burst'=>'lan_flood','raw_tcp'=>'raw_drop','raw_udp'=>'raw_drop','dmz_ip'=>'dmz_on','dmz_excl'=>'dmz_on'];
    $row = dd($label, '<input name="' . h($k) . '"' . (stripos($extra,'aria-label')===false?' aria-label="'.h(trim(strip_tags($label))).'"':'') . ' value="' . h($S[$k] ?? '') . '" placeholder="' . h($ph) . '" style="max-width:' . $w . '" ' . $extra . '>', $help);
    return isset($dependent[$k]) ? str_replace('<div class="dd" data-iptm-field-row>','<div class="dd" data-iptm-field-row data-iptm57-dependent="'.h($dependent[$k]).'">',$row) : $row;
}
function s_form(string $sec, string $body, string $back, bool $partial = false): string {
    S_get(); // ensure settings revision is available for this form
    if (($_SESSION['role']??'viewer')!=='admin') {
        return '<p class="msg warn" role="status">Consultazione: solo gli amministratori possono salvare.</p><fieldset disabled class="iptm-readonly-form">'.$body.'</fieldset>';
    }
    return '<form method="post" class="acc iptm-workspace-form">'.fh($back)
        .'<input type="hidden" name="action" value="settings_save"><input type="hidden" name="sec" value="'.h($sec).'">'
        .'<input type="hidden" name="_form_protocol" value="1"><input type="hidden" name="_settings_rev" value="'.h((string)($GLOBALS['_settings_read_sha']??'')).'">'
        .($partial?'<input type="hidden" name="_partial" value="1">':'').$body
        .'<div class="sticky iptm-simple-actions"><input type="hidden" name="_form_complete" value="1">'
        .'<button type="submit" class="btn btn-primary g">Salva impostazioni</button>'
        .'<small class="mut">Il salvataggio aggiorna le impostazioni e la bozza, non il firewall attivo.</small></div></form>';
}


// ===================== MIGLIORAMENTI UX / OPS (badge, search, backup, history, checklist) =====================

/** Campiona statistiche su disco (max 1 ogni ~15 min). */
function stats_history_sample(): void {
    if (!function_exists('stats_gather')) return;
    $dir = DATA_DIR . '/stats';
    @mkdir($dir, 0700, true);
    $mutex = @fopen($dir . '/sample.lock', 'c');
    if (!$mutex || !@flock($mutex, LOCK_EX | LOCK_NB)) { if (is_resource($mutex)) fclose($mutex); return; }
    try {
    $lock = $dir . '/.last_sample';
    $last = is_file($lock) ? (int)@file_get_contents($lock) : 0;
    if (time() - $last < 900) return;
    $G = stats_gather();
    $row = [
        'ts' => time(),
        'ct' => (int)($G['ct_count'] ?? 0),
        'ct_max' => (int)($G['ct_max'] ?? 0),
        'conns' => (int)($G['conn_total'] ?? 0),
        'drop_pkts' => (int)($G['impact']['totals']['drop_pkts'] ?? 0),
        'accept_pkts' => (int)($G['impact']['totals']['accept_pkts'] ?? 0),
        'rules_hit' => (int)($G['impact']['totals']['hit'] ?? 0),
    ];
    $day = date('Y-m-d', $row['ts']);
    $f = $dir . "/day-$day.jsonl";
    @file_put_contents($f, json_encode($row, JSON_UNESCAPED_UNICODE) . "\n", FILE_APPEND | LOCK_EX);
    atomic_data_write($lock, (string)time(), 0600);
    if (function_exists('ops_notify_watch')) ops_notify_watch();
    // Rotazione statistiche centralizzata: iptm-retention.timer (minimo 14 giorni).
    } finally { @flock($mutex, LOCK_UN); @fclose($mutex); }
}

/** Legge storia statistiche (punti aggregati per ora, ultimi N giorni). */
function stats_history_load(int $days = 7): array {
    $dir = DATA_DIR . '/stats';
    $out = [];
    for ($i = $days - 1; $i >= 0; $i--) {
        $day = date('Y-m-d', time() - $i * 86400);
        $f = $dir . "/day-$day.jsonl";
        if (!is_file($f)) continue;
        foreach (file($f, FILE_IGNORE_NEW_LINES | FILE_SKIP_EMPTY_LINES) ?: [] as $line) {
            $j = json_decode($line, true);
            if (is_array($j)) $out[] = $j;
        }
    }
    return $out;
}

/** Stream the private daily JSONL history for the chart, retaining only the
 * last valid sample per displayed hour. Legacy full-history API is unchanged. */
function iptm_stats_history_hourly_from_files(array $files): array {
    $byH=[];
    foreach($files as $file){
        if(!is_file($file))continue;
        $f=@fopen($file,'rb');if(!$f)continue;
        try{
            $discard=false;
            while(($line=fgets($f,65537))!==false){
                $ended=str_ends_with($line,"\n")||feof($f);
                if($discard||(!$ended&&strlen($line)===65536)){
                    $discard=!$ended;continue;
                }
                $r=json_decode($line,true);
                if(!is_array($r)||!is_int($r['ts']??null)||$r['ts']<=0||
                   !is_int($r['ct']??null)||$r['ct']<0||!is_int($r['drop_pkts']??null)||$r['drop_pkts']<0)continue;
                $byH[date('d/m H:00',$r['ts'])]=[$r['ct'],$r['drop_pkts']];
            }
        }finally{fclose($f);}
    }
    $ct=[];$drop=[];
    foreach(array_slice($byH,-48,null,true) as $label=>[$c,$d]){
        $ct[]=['label'=>$label,'value'=>(float)$c];$drop[]=['label'=>$label,'value'=>(float)$d];
    }
    return ['ct'=>$ct,'drop'=>$drop];
}
function stats_history_hourly_load(): array {
    $files=[];$now=time();
    for($i=6;$i>=0;$i--)$files[]=DATA_DIR.'/stats/day-'.date('Y-m-d',$now-$i*86400).'.jsonl';
    return iptm_stats_history_hourly_from_files($files);
}

/** Backup rules.v4 con etichetta utente. */
function backup_named(string $label): array {
    $label = trim(preg_replace('/[^A-Za-z0-9_. -]+/', '', $label) ?? '', ' ._-');
    if ($label === '') return [1, 'Etichetta vuota o non valida (usa lettere ASCII e numeri)'];
    $label = substr(str_replace(' ', '_', $label), 0, 40);
    $src = rules_live();
    if (trim($src) === '' || strlen($src)>4194304) return [1, 'rules.v4 vuoto, non leggibile o oltre 4 MiB'];
    $dir = DATA_DIR . '/backups';
    if (is_link($dir) || (!is_dir($dir) && !@mkdir($dir,0700,true))) return [1,'Directory backup non sicura'];
    $name = 'rules.v4.' . gmdate('Ymd-His') . '.' . $label . '-' . bin2hex(random_bytes(8));
    $path = $dir . '/' . $name;
    if (file_exists($path) || is_link($path) || !atomic_data_write($path,$src,0600)) return [1, 'Scrittura backup fallita'];
    return [0, $name];
}

/** A retired IoT Warden must never be re-executed from POST_SCRIPT. */
function iptm_post_legacy_script(string $script): bool {
    return preg_match('~(?:^|/)iot_warden\.sh$~iD', trim($script)) === 1;
}

/** Checklist post-apply: servizi e script da conf. */
function post_apply_checklist(): array {
    $c = post_conf();
    $items = [];
    $configured = preg_split('/\s+/', trim((string)($c['services'] ?? ''))) ?: [];
    // Rispecchia il comportamento dell'helper: riavvia i bouncer attivi anche
    // quando non sono elencati esplicitamente in POST_SERVICES.
    foreach (['crowdsec-firewall-bouncer', 'fail2ban'] as $managed) {
        $state = function_exists('svc_state') ? svc_state($managed) : [];
        if (($state['active'] ?? '') === 'active' && !in_array($managed, $configured, true)) $configured[] = $managed;
    }
    foreach ($configured as $u) {
        if ($u === '') continue;
        $st = function_exists('svc_state') ? svc_state($u) : ['inst' => false, 'active' => 'unknown', 'enabled' => 'unknown'];
        $active = ($st['active'] ?? '') === 'active';
        $unknownDocker = $u === 'docker' && !(bool)($st['inst'] ?? false)
            && (is_executable('/usr/bin/docker') || is_executable('/usr/local/bin/docker') || is_executable('/snap/bin/docker'));
        $items[] = [
            'type' => 'service', 'id' => $u, 'label' => $u,
            'ok' => $active ? true : ($unknownDocker ? null : false),
            'detail' => ($st['inst'] ?? false) ? ('active=' . ($st['active'] ?? '?') . ' enabled=' . ($st['enabled'] ?? '?'))
                : ($unknownDocker ? 'CLI Docker disponibile; daemon/socket non verificati'
                    : 'unità non rilevata: verificare la configurazione post-apply'),
        ];
    }
    $script = trim((string)($c['script'] ?? ''));
    if ($script !== '') {
        $legacy = iptm_post_legacy_script($script);
        $hookOk = preg_match('~^/usr/local/lib/iptables-manager/hooks/[A-Za-z0-9._-]{1,64}$~D', $script) === 1
            && !preg_match('~/(?:iot_warden\.sh|bash|sh|dash|python3?|perl|ruby|php|env|busybox)$~D', $script);
        $ok = !$legacy && $hookOk && is_file($script) && !is_link($script) && is_executable($script);
        $items[] = [
            'type' => $legacy ? 'legacy' : 'script',
            'id' => $script, 'label' => $legacy ? 'Attivatore IoT precedente' : $script,
            'ok' => $legacy ? null : $ok,
            'detail' => $legacy
                ? 'POST_SCRIPT contiene un attivatore ritirato: IPTM non lo esegue. Rimuovilo da Amministrazione → Post-apply.'
                : ($ok ? 'Hook nella directory consentita; root lo riesegue senza stdin.'
                    : 'Consentiti solo script di root in /usr/local/lib/iptables-manager/hooks/'),
        ];
    }
    // Il motore MAC/VLAN IPTM non ricrea IOT_FW o IOT_DNS: sono
    // esclusivamente nomi di catene del vecchio Warden. Non segnalarli.
    $S = S_get();
    $iotMac = ($S['iot_strategy'] ?? '') === 'iptm_mac';
    $iotVlan = (bool)array_filter($S['custom_opts'] ?? [], fn($co) => !empty($co['iptm_zone_v1']));
    [$sc, $live, $se] = priv('save');
    $haveLive = $sc === 0 && preg_match('/^\*filter\s*$/m', $live) && preg_match('/^COMMIT\s*$/m', $live);
    if ($iotMac) {
        $active = $haveLive &&
            preg_match('/^:IPTM-MAC-IN\s/m', $live) &&
            preg_match('/^:IPTM-MAC-FWD\s/m', $live) &&
            preg_match('/^-A INPUT .* -j IPTM-MAC-IN(?:\s|$)/m', $live) &&
            preg_match('/^-A FORWARD .* -j IPTM-MAC-FWD(?:\s|$)/m', $live);
        $items[] = [
            'type' => 'iot', 'id' => 'mac', 'label' => 'Zona IoT MAC IPTM',
            'ok' => $haveLive ? ($active ? true : null) : null,
            'detail' => !$haveLive ? 'Stato del firewall non leggibile; verifica dal gateway'
                : ($active ? 'Catene IPTM-MAC-IN/FWD e relativi agganci presenti nel kernel'
                    : 'Policy configurata, ma non rilevata nel kernel: potrebbe essere ancora in bozza; vai su Applica'),
        ];
    } elseif ($iotVlan) {
        $items[] = [
            'type' => 'iot', 'id' => 'vlan', 'label' => 'Zona IoT VLAN IPTM', 'ok' => null,
            'detail' => 'Policy VLAN gestita da IPTM: verifica bozza e catene nella pagina Zone, non dal vecchio Warden',
        ];
    }
    // Mostra solo le catene runtime realmente create da servizi esterni;
    // un'assenza non è un problema se il daemon usa nftables o non ha container.
    foreach (['DOCKER'=>'Docker', 'DOCKER-USER'=>'Docker', 'CROWDSEC_CHAIN'=>'CrowdSec'] as $ch => $owner) {
        if (!$haveLive) continue;
        $found = preg_match('/^:' . preg_quote($ch, '/') . '\s/m', $live) ||
            preg_match('/-j\s+' . preg_quote($ch, '/') . '(?:\s|$)/m', $live);
        if (!$found) continue;
        $items[] = ['type'=>'chain','id'=>$ch,'label'=>'catena '.$ch,
            'ok'=>true,'detail'=>'gestita da '.$owner.' · presente nel kernel'];
    }
    if (!$haveLive) $items[] = ['type'=>'info','id'=>'firewall','label'=>'Lettura catene kernel',
        'ok'=>null,'detail'=>'iptables-save non disponibile: elenco catene runtime non verificabile ('.trim($se).')'];
    return $items;
}

function pg_postcheck() {
    $items = post_apply_checklist();
    $admin = ($_SESSION['role'] ?? 'viewer') === 'admin';
    echo '<div class=card><h2>Checklist post-apply</h2>';
    echo '<p class=mut>Controlla servizi, catene e zone IoT.</p>';
    echo '<table><tr><th>Voce</th><th>Stato</th><th>Dettaglio</th><th>Azioni</th></tr>';
    foreach ($items as $it) {
        $ok = $it['ok'];
        $st = $ok === null ? '<span class="b b-jump">da verificare</span>'
            : ($ok ? '<span class="b b-ACCEPT">ok</span>' : '<span class="b b-jump">da verificare</span>');
        echo '<tr><td>' . h($it['label']) . '</td><td>' . $st . '</td><td class=mut>' . h($it['detail']) . '</td><td class=ops>';
        if ($admin && $it['type'] === 'service') {
            echo '<form method=post class=inl>' . fh('p=postcheck') . '<input type=hidden name=action value=postcheck_restart><input type=hidden name=unit value="' . h($it['id']) . '"><button class=s>Riavvia</button></form>';
        } elseif ($admin && $it['type'] === 'script') {
            echo '<form method=post class=inl>' . fh('p=postcheck') . '<input type=hidden name=action value=postcheck_script><button class=s>Esegui ora</button></form>';
        } elseif ($it['type'] === 'legacy') {
            echo '<a class="btn s" href="?p=admin">Configurazione</a>';
        } elseif ($it['type'] === 'iot') {
            echo '<a class="btn s" href="?p=zones">Zone IoT</a>';
        }
        echo '</td></tr>';
    }
    echo '</table>';
    if ($admin) echo '<form method=post class=ops>' . fh('p=postcheck') . '<input type=hidden name=action value=postcheck_all><button class=g>Riavvia servizi post-apply configurati</button></form>';
    echo '<p class=mut>Le zone IoT non richiedono script esterni. Docker e CrowdSec possono creare proprie regole.</p></div>';
}

/** Ricerca globale pagine + opzioni + frammenti regole in bozza. */
function pg_search() {
    global $draftTxt, $M;
    $q = trim((string)($_GET['q'] ?? $_POST['q'] ?? ''));
    echo '<div class=card><h2>Ricerca</h2>';
    echo '<form method=get class=row><input type=hidden name=p value=search><label class=fl data-iptm-layout="ui-83725d2c6e"><span>Cerca nel menu, nelle opzioni e nella bozza</span>'
        . '<input name=q value="' . h($q) . '" placeholder="es. 5683, WireGuard, synflood, Shelly" autofocus></label>'
        . '<p><button>Cerca</button></p></form>';
    if ($q === '') { echo '<p class=mut>Cerca per porta, opzione o interfaccia.</p></div>'; return; }
    $ql = strtolower($q);
    $hits = [];
    // menu
    global $IPTM_FULL_MENU;
    if (is_array($IPTM_FULL_MENU ?? null)) {
        foreach ($IPTM_FULL_MENU as $sec => $pack) {
            foreach ($pack[1] as $pid => $lab) {
                if (str_contains(strtolower($lab), $ql) || str_contains($pid, $ql)) {
                    $hits[] = ['type' => 'pagina', 'title' => $lab, 'href' => '?p=' . urlencode($pid), 'why' => 'menu'];
                }
            }
        }
    }
    // opzioni settings
    $S = S_get();
    foreach ($S as $k => $v) {
        if (is_array($v)) continue;
        $blob = $k . ' ' . (string)$v;
        if (str_contains(strtolower($blob), $ql)) {
            $hits[] = ['type' => 'impostazione', 'title' => $k . ' = ' . (is_string($v) ? $v : json_encode($v)), 'href' => '?p=security', 'why' => 'settings'];
        }
    }
    // regole bozza
    $n = 0;
    foreach (explode("\n", (string)$draftTxt) as $line) {
        if ($n >= 40) break;
        if ($line !== '' && str_contains(strtolower($line), $ql)) {
            $hits[] = ['type' => 'regola', 'title' => $line, 'href' => '?p=raw', 'why' => 'bozza'];
            $n++;
        }
    }
    // apps catalog
    if (function_exists('apps_detect')) {
        $det = apps_detect();
        foreach ($det as $id => $app) {
            $blob = $id . ' ' . ($app['name'] ?? '') . ' ' . ($app['ports'] ?? '') . ' ' . ($app['label'] ?? '');
            if (str_contains(strtolower($blob), $ql)) {
                $hits[] = ['type' => 'app', 'title' => ($app['name'] ?? $app['label'] ?? $id), 'href' => '?p=apps', 'why' => 'porte software'];
            }
        }
    }
    echo '<p><b>' . count($hits) . '</b> risultati per «' . h($q) . '»</p>';
    if (!$hits) echo '<p class=mut>Nessun risultato.</p>';
    else {
        echo '<table><tr><th>Tipo</th><th>Risultato</th><th></th></tr>';
        foreach ($hits as $h) {
            echo '<tr><td class=mut>' . h($h['type']) . '</td><td><code data-iptm-layout="ui-092af903b2">' . h(substr($h['title'], 0, 200)) . '</code></td>'
                . '<td><a class="btn s" href="' . h($h['href']) . '">Apri</a></td></tr>';
        }
        echo '</table>';
    }
    echo '</div>';
}

/** Il banner di reset viene chiuso con un marker anche se il file originale non è eliminabile. */
function reset_notice_is_dismissed(): bool {
    $flag = DATA_DIR . '/post-update-reset.flag';
    $dismissed = DATA_DIR . '/post-update-reset.dismissed';
    if (!is_file($flag)) return true;
    $id = trim((string)@file_get_contents($flag));
    return $id !== '' && is_file($dismissed) && hash_equals(trim((string)@file_get_contents($dismissed)), $id);
}
function reset_notice_dismiss(): bool {
    $flag = DATA_DIR . '/post-update-reset.flag';
    if (!is_file($flag)) return true;
    $id = trim((string)@file_get_contents($flag));
    if ($id === '') $id = (string)@filemtime($flag);
    $tmp = DATA_DIR . '/.post-update-reset-dismissed.' . bin2hex(random_bytes(5));
    if (@file_put_contents($tmp, $id . "\n", LOCK_EX) === false) { @unlink($tmp); return false; }
    @chmod($tmp, 0600);
    if (!@rename($tmp, DATA_DIR . '/post-update-reset.dismissed')) { @unlink($tmp); return false; }
    @unlink($flag);
    return true;
}
/** Stato persistente della notifica: non dipende dai cookie/sessioni del browser. */
function update_notice_seen_version(): string {
    static $cached = null;
    if ($cached !== null) return $cached;
    // La directory dati può essere root-only: delega anche la lettura all'helper privilegiato.
    [$c, $o] = priv('notice-status');
    $v = $c === 0 ? trim($o) : '';
    return $cached = (preg_match('/^\d+(?:\.\d+){1,3}$/D', $v) ? $v : '');
}
function update_notice_mark_seen(string $version): bool {
    if (!preg_match('/^\d+(?:\.\d+){1,3}$/D', $version)) return false;
    // DATA_DIR può essere root-owned o personalizzata: scrittura atomica tramite helper privilegiato.
    [$c] = priv('notice-ack', null, [$version]);
    return $c === 0;
}
/** Banner non bloccante letto solo dalla cache locale del feed ufficiale HTTPS. */
function iptm_update_feed_banner_html(): string {
    static $html = null;
    if ($html !== null) return $html;
    $html = '';
    if (($_SESSION['role'] ?? '') !== 'admin') return $html;
    $file = '/var/lib/iptm-update-feed/status.json';
    $stat = @lstat($file);
    if (!$stat || $stat['uid'] !== 0 || $stat['nlink'] !== 1 || ($stat['mode'] & 0170022) !== 0100000) return $html;
    $cache = @file_get_contents($file, false, null, 0, 65537);
    if (!is_string($cache) || $cache === '' || strlen($cache) > 65536) return $html;
    $data = json_decode($cache, true);
    if (!is_array($data) || ($data['current'] ?? null) !== APP_VERSION ||
        ($data['available'] ?? null) !== true || ($data['signed'] ?? null) !== true ||
        !is_string($data['version'] ?? null) || !is_int($data['checked_at'] ?? null) ||
        !is_int($data['expires_at'] ?? null) || $data['checked_at'] > time() ||
        $data['expires_at'] > $data['checked_at'] + 3600 || $data['expires_at'] <= time()) return $html;
    $ver = (string)$data['version'];
    if (!preg_match('/^\d+(?:\.\d+){1,3}$/D', $ver)) return $html;
    if (version_compare($ver, APP_VERSION, '<=')) return $html;
    $html = '<div class="banner iptm-update-banner" role="region" aria-label="Aggiornamento disponibile">'
        . '<span><b>Aggiornamento disponibile:</b> IPTM <code>' . h($ver) . '</code> '
        . '(feed firmato verificato)'
        . '</span> <a class="btn s sm" href="?p=update">Apri flusso guidato</a></div>';
    return $html;
}
/** Estende runtime_chain con prefissi da conf (RUNTIME_CHAINS=IOT_,FOO_). */
function runtime_chain_conf_prefixes(): array {
    static $p = null;
    if ($p !== null) return $p;
    $p = [];
    $c = @file_get_contents('/etc/iptables-manager.conf') ?: '';
    if (preg_match('/^RUNTIME_CHAINS="([^"]*)"/m', $c, $m)) {
        foreach (preg_split('/[\s,]+/', $m[1]) ?: [] as $x) {
            $x = trim($x);
            if ($x !== '') $p[] = $x;
        }
    }
    return $p;
}


/** Estrae dal kernel le catene/regole runtime e le innesta nel testo da applicare. */
function rules_inject_runtime(string $txt, ?string $kernel = null): array {
    if ($kernel === null) {
        [$sc, $kernel] = priv('save');
        if ($sc !== 0 || trim((string)$kernel) === '') return [$txt, [], 'kernel non leggibile'];
    }
    $K = parse_rules($kernel);
    $D = parse_rules($txt);
    $added = [];
    // mappa table -> items del draft
    $dt = [];
    foreach ($D as $i => $b) {
        if (($b['k'] ?? '') === 'table') $dt[$b['name']] = $i;
    }
    foreach ($K as $kb) {
        if (($kb['k'] ?? '') !== 'table') continue;
        $tn = $kb['name'];
        // raccogli catene runtime e regole associate
        $rtChains = [];
        $rtRules = []; // chain => [rules]
        $jumps = []; // built-in chain rules that jump to runtime
        foreach ($kb['items'] as $it) {
            if ($it['t'] === 'chain' && runtime_chain($it['n'])) {
                $rtChains[$it['n']] = $it;
            }
            if ($it['t'] === 'rule' && !empty($it['on'])) {
                $ch = rchain($it['r']);
                // Compiler-owned chains must never be restored from stale runtime snapshots.
                if ($tn==='filter'&&preg_match('/^IPTM-(?:DKR-(?:PRE|IN|WG|M[a-f0-9]{12})|WGP-(?:IN|FW|TO))$/D',$ch)) continue;
                if (runtime_chain($ch)) {
                    if ($tn==='filter'&&$ch==='DOCKER-USER'&&preg_match('/ -j (?:IPTM-DKR-(?:PRE|IN|WG|M[a-f0-9]{12})|IPTM-WGP-(?:FW|TO))$/D',$it['r'])) continue;
                    $rtRules[$ch][] = $it['r'];
                } elseif (preg_match('/\s-j\s+(\S+)/', $it['r'], $m) && runtime_chain($m[1])) {
                    // jump da catena normale verso runtime (DOCKER-USER, CROWDSEC, IOT_DNS…)
                    $jumps[] = $it['r'];
                } elseif (function_exists('runtime_rule') && runtime_rule($it['r'])) {
                    $jumps[] = $it['r'];
                }
            }
        }
        if (!$rtChains && !$jumps) continue;
        if (!isset($dt[$tn])) {
            // crea tabella vuota nel draft
            $D[] = ['k' => 'table', 'name' => $tn, 'items' => []];
            $dt[$tn] = count($D) - 1;
        }
        $di = $dt[$tn];
        $haveChain = [];
        $haveRule = [];
        foreach ($D[$di]['items'] as $it) {
            if ($it['t'] === 'chain') $haveChain[$it['n']] = 1;
            if ($it['t'] === 'rule' && !empty($it['on'])) $haveRule[rules_normalize_line($it['r'])] = 1;
        }
        foreach ($rtChains as $n => $it) {
            if (empty($haveChain[$n])) {
                $D[$di]['items'][] = ['t' => 'chain', 'n' => $n, 'p' => $it['p'] ?? '-'];
                $haveChain[$n] = 1;
                $added[] = "$tn:$n (catena)";
            }
            foreach ($rtRules[$n] ?? [] as $raw) {
                $key = rules_normalize_line($raw);
                if (isset($haveRule[$key])) continue;
                $D[$di]['items'][] = ['t' => 'rule', 'r' => $raw, 'on' => true];
                $haveRule[$key] = 1;
                $added[] = "$tn:" . cut40($raw);
            }
        }
        foreach ($jumps as $raw) {
            $key = rules_normalize_line($raw);
            if (isset($haveRule[$key])) continue;
            $D[$di]['items'][] = ['t' => 'rule', 'r' => $raw, 'on' => true];
            $haveRule[$key] = 1;
            $added[] = "$tn:jump " . cut40($raw);
        }
    }
    if (!$added) return [$txt, [], ''];
    $out = function_exists('ser') ? ser($D) : $txt;
    return [$out, $added, ''];
}

/** Notifica eventi conntrack se configurati. */
function ops_notify_watch(): void {
    if (!function_exists('notify')) return;
    $c = notify_cfg();
    $ev = $c['ev'] ?? [];
    // conntrack alto
    if (in_array('ct_high', $ev, true)) {
        $ct = (int)@file_get_contents('/proc/sys/net/netfilter/nf_conntrack_count');
        $mx = max(1, (int)@file_get_contents('/proc/sys/net/netfilter/nf_conntrack_max'));
        if ($ct / $mx >= 0.85) {
            $lock = DATA_DIR . '/.notify_ct';
            $last = is_file($lock) ? (int)@file_get_contents($lock) : 0;
            if (time() - $last > 1800) {
                notify('ct_high', "Conntrack al " . round(100 * $ct / $mx) . "% ($ct / $mx)");
                atomic_data_write($lock, (string)time(), 0600);
            }
        }
    }
}

// Operational summaries integrated from the useful concepts of CrowdSec Manager,
// EveBox, Scirius and Cockpit. All data is local, bounded and escaped.
function iptm_operator_insights(string $mode): void {
    if (!in_array($mode, ['crowdsec','suricata','network'], true)) return;
    [$code, $output] = priv('operator-insights', null, [$mode]);
    $data = $code === 0 ? json_decode($output, true) : null;
    echo '<section class="card iptm-insights"><h3>Centro operativo · '.h(ucfirst($mode)).'</h3>';
    if (!is_array($data) || empty($data['ok']) || empty($data['available'])) {
        echo '<p class="mut">Dati locali non disponibili. Nessuna modifica eseguita.</p></section>';return;
    }
    if (!empty($data['partial'])) echo '<p class="mut">Campione parziale o acquisizione incompleta.</p>';
    if ($mode === 'crowdsec') {
        echo '<div class="tiles">'.tile('Decisioni', isset($data['decisions_count'])?(string)(int)$data['decisions_count']:'—','Decisioni restituite dal comando')
             .tile('Avvisi',isset($data['alerts_count'])?(string)(int)$data['alerts_count']:'—','Avvisi restituiti dal comando').'</div>';
        foreach (['scenarios'=>'Scenari principali','origins'=>'Origini decisioni'] as $key=>$heading) {
            echo '<h4>'.h($heading).'</h4><table><tr><th>Categoria</th><th>Numero</th></tr>';
            foreach (array_slice((array)($data[$key]??[]),0,8) as $pair) {
                if (!is_array($pair)||count($pair)!==2)continue;
                echo '<tr><td>'.h((string)$pair[0]).'</td><td>'.(int)$pair[1].'</td></tr>';
            }
            echo '</table>';
        }
    } elseif ($mode === 'suricata') {
        echo '<p>Eventi EVE analizzati: <b>'.(int)($data['events']??0).'</b> · righe non valide: '.(int)($data['invalid_lines']??0).'</p>';
        $corr=$data['correlation']??null;
        echo '<h4>Riscontri temporali con CrowdSec</h4>';
        if(!is_array($corr)||empty($corr['available']))echo '<p class="mut">Correlazione temporale non disponibile: fonte JSON CrowdSec non verificata.</p>';
        else{
            echo '<p>'.(int)($corr['suricata_matched']??0).' avvisi Suricata corrispondenti su '.(int)($corr['suricata_observations']??0).' osservazioni valide; '.(int)($corr['crowdsec_matched']??0).' intervalli CrowdSec corrispondenti su '.(int)($corr['crowdsec_intervals']??0).'.</p><p class="mut">Campioni ultime 24 ore, sorgente IP/CIDR e intervallo esplicito CrowdSec con tolleranza ±5 minuti. Riscontro statistico, non causalità o verifica del ban. Nessun indirizzo o payload esportato.</p>';
            $rows=[];foreach(array_slice((array)($corr['hour_buckets']??[]),0,24) as $pair)if(is_array($pair)&&count($pair)===2)$rows[]=[(string)$pair[0],(int)$pair[1]];
            if($rows)iptm_view_table(['Ora UTC','Avvisi corrispondenti'],$rows,'Correlazione temporale');
        }
        foreach (['top_sids'=>'SID più frequenti','categories'=>'Categorie degli avvisi','hour_buckets'=>'Andamento orario (UTC)'] as $key=>$heading) {
            echo '<h4>'.h($heading).'</h4><table><tr><th>Gruppo</th><th>Alert</th></tr>';
            foreach (array_slice((array)($data[$key]??[]),0,12) as $pair) {
                if (!is_array($pair)||count($pair)!==2)continue;
                echo '<tr><td>'.h((string)$pair[0]).'</td><td>'.(int)$pair[1].'</td></tr>';
            }
            echo '</table>';
        }
    } elseif ($mode === 'network') {
        echo '<p class="mut">Rilevamento locale NetworkManager; nessun segreto esportato. Le attivazioni restano protette dai checkpoint D-Bus.</p>';
        echo '<div data-iptm-layout="scroll"><table><tr><th>Scheda</th><th>Tipo</th><th>Stato</th></tr>';
        foreach (array_slice((array)($data['devices']??[]),0,128) as $dev) {
            if (!is_array($dev))continue;
            echo '<tr><td>'.h((string)($dev['device']??'')).'</td><td>'.h((string)($dev['type']??'')).'</td><td>'.h((string)($dev['state']??'')).'</td></tr>';
        }
        echo '</table></div>';
    }
    echo '</section>';
}

/** Read-only correction catalog. A notice opens a native editor, never changes settings. */
function iptm_notice_catalog(): array {
    return [
        'redirect'=>['setup','single_nic','Verifica ICMP Redirect','Controlla lo stato letto nella pagina Rete. Se il gateway inoltra sulla stessa scheda, valuta di disabilitare send_redirects su all, default e interfacce interessate tramite console. Nessuna modifica automatica.'],
        'alg'=>['security','alg_destinations','Configura server ALG','Indica solo server IPv4 effettivi (host o /32), fino a 32. Se FTP/TFTP/SIP non richiedono helper, disattivali; non aprire destinazioni generiche.'],
        'vpn-local'=>['vpn','wg_input','Rivedi accesso locale VPN','Se il peer non è amministrativo, disattiva accesso completo e indica le porte TCP/UDP necessarie. Verifica prima di applicare.'],
        'quic'=>['security','quic_block','Verifica compatibilità QUIC','Se il blocco è voluto, verifica che le applicazioni supportino HTTPS/TCP; per le app incompatibili valuta una policy mirata prima di cambiare il blocco globale. Non è obbligatorio disattivarlo.'],
        'dot'=>['setup','dns_ip','Verifica il resolver DNS','Controlla IP e disponibilità del resolver locale e configura i client che usano DNS privato esterno per utilizzare un resolver autorizzato. Mantieni il blocco 853 se voluto; DoH non è coperto automaticamente.'],
        'ssh'=>['security','ssh_nets','Configura SSH protetto','Controlla le reti SSH, la porta e le soglie connlimit/recent. Le aperture generiche o anti-lockout non devono aggirare SSH protetto. Se una rete è omessa, verifica prima la sua interfaccia reale in Rete.'],
        'ssh-ports'=>['router','s_intab','Rivedi porte INPUT','Se SSH protetto copre lo stesso ambito, elimina soltanto la porta SSH ridondante dalla riga INPUT; conserva le altre porte e gli eventuali divieti. Non eliminare una riga con un ambito differente.'],
        'dhcp-ports'=>['router','s_intab','Rivedi le porte DHCP','Verifica che DHCP dedicato copra le interfacce richieste. Rimuovi solo le porte UDP 67/68 ridondanti dalle aperture generiche con lo stesso ambito, conservando le altre porte.'],
        'dhcp'=>['security','dhcp_accept','Controlla DHCP','Verifica il ruolo DHCP del gateway e l’ingresso LAN in Rete. Se il gateway eroga DHCP, usa la sezione DHCP dedicata, non un ACCEPT generico.'],
        'stealth'=>['security','stealth','Verifica policy WAN','Nessuna correzione obbligatoria: DROP WAN e REJECT LAN sono già gestiti. Mantieni la scelta se rispecchia la policy desiderata.'],
        'egress-duplicate'=>['router','s_fwtab','Rivedi transito duplicato','Confronta la riga FORWARD con LAN → Internet e le relative interfacce di uscita. Elimina soltanto una concessione realmente duplicata; conserva divieti e ambiti differenti.'],
        'vpn-duplicate'=>['router','s_fwtab','Rivedi transito VPN','Verifica i permessi nella sezione VPN prima di rimuovere una riga FORWARD duplicata. Non ampliare le autorizzazioni per eliminare l’avviso.'],
        'vpn-lan'=>['vpn','wg_lan_to_vpn','Configura accesso LAN → VPN','Controlla le reti LAN e peer. Attiva LAN → WireGuard solo se desideri realmente permettere connessioni iniziate dalla LAN verso i peer; altrimenti mantieni il blocco.'],
        'spi'=>['router','s_fwtab','Rivedi risposte duplicate','SPI gestisce le risposte ESTABLISHED/RELATED. Rimuovi soltanto le concessioni di risposta certamente duplicate; non eliminare regole di revoca o divieti.'],
        'ingress'=>['setup','lan_ingress_map','Associa rete e ingresso','Controlla la tabella Anteprima vincoli d’ingresso. Per ogni subnet omessa, identifica l’interfaccia reale tramite indirizzi e route; aggiungi una associazione CIDR=interfaccia solo se verificata. Non usare un ingresso inventato. Salva nella bozza e ricontrolla i permessi.'],
        'lan'=>['setup','lan_nets','Verifica reti LAN','Indica soltanto le subnet effettivamente amministrate, con l’ingresso reale. Non aggiungere reti pubbliche o non fidate per superare la validazione.'],
        'wan'=>['setup','wan_if','Verifica topologia WAN/LAN','Conferma le interfacce reali e l’opzione interfaccia unica se applicabile. Una WAN condivisa o dietro NAT non va dichiarata pubblica per forzare un filtro.'],
        'nat'=>['setup','masq_ifs','Verifica NAT e routing','Verifica le subnet sorgenti, le interfacce di uscita e il percorso di ritorno. Attiva masquerade solo se necessario; non creare NAT globale.'],
        'forward'=>['security','lan_out_fwd','Verifica navigazione LAN','Confronta la policy LAN → uscita con le autorizzazioni VPN e le regole manuali. Mantieni le reti volutamente isolate e non aggirare il preflight.'],
        'management'=>['security','mgmt_nets','Configura reti amministrative','Indica solo le reti di amministrazione verificate e controlla che la sessione corrente resti raggiungibile. Non concedere accesso generico.'],
        'vpn'=>['vpn','wg_if','Verifica configurazione WireGuard','Controlla interfaccia, porta effettiva, reti peer e autorizzazioni desiderate. Se WireGuard non è configurato, completa prima il servizio; non abilitare l’accesso completo automaticamente.'],
        'vpn-dns'=>['vpn','wg_dns_ip','Verifica DNS VPN','Controlla il resolver raggiungibile dai peer e i prefissi autorizzati. Verifica DNS TCP e UDP senza ampliare tutti i permessi VPN.'],
        'dns'=>['setup','dns_ip','Verifica redirect DNS','Indica il resolver effettivo, verifica le subnet e l’ingresso. Se remoto, controlla il percorso di ritorno e il firewall; non cambiare DNS o NAT alla cieca.'],
        'rebind'=>['dns','','Configura il resolver','Configura la protezione DNS rebinding nel resolver utilizzato. Un DROP verso destinazioni private non è un sostituto della validazione DNS.'],
        'docker'=>['router','s_intab','Rivedi accesso Docker','Non esporre le API Docker 2375/2376 genericamente. Verifica i servizi realmente necessari, l’interfaccia e le sorgenti autorizzate.'],
        'segmentation'=>['security','iso_nets','Verifica segmentazione','Verifica le eccezioni necessarie per DNS, DHCP e amministrazione prima di isolare le reti. Il traffico L2 tra dispositivi sulla stessa subnet non è necessariamente visto dal gateway.'],
        'raw'=>['security','rpfilter','Verifica protezioni WAN','Usa filtri raw soltanto se la WAN è distinta e verificata. Controlla topologia e porte pubblicate: raw precede INPUT e DNAT.'],
        'review'=>['rulesaudit','','Analizza la bozza','Confronta le regole e verifica la precedenza prima di applicare. Nessuna correzione automatica quando la causa non è determinabile.'],
    ];
}
function iptm_notice_key(string $message): ?string {
    $s=trim($message); if(str_starts_with($s,'⚠'))$s=trim(substr($s,strlen('⚠')));
    // Ordered, anchored producer messages; no URL or selector comes from message text.
    $patterns=[
        'redirect'=>'/^(?:ICMP Redirect:|Topologia a interfaccia unica:)/', 'alg'=>'/^ALG sospesi/', 'vpn-local'=>'/^WireGuard: accesso locale completo/',
        'quic'=>'/^QUIC: il blocco/', 'dot'=>'/^DoT: il blocco/',
        'ssh-ports'=>'/^SSH [0-9]+ rimosso da apertura INPUT generica/',
        'ssh'=>'/^(?:SSH [0-9]+ escluso dall.anti-lockout|SSH protetto richiesto)/u',
        'dhcp-ports'=>'/^Porte DHCP 67\/68 rimosse/', 'dhcp'=>'/^(?:DHCP: nessuna|DNS\/DHCP:)/',
        'stealth'=>'/^Stealth: DROP WAN/', 'vpn-duplicate'=>'/^FORWARD WireGuard duplicato/',
        'vpn-lan'=>'/^(?:FORWARD aperto verso .+ escluso: attiva esplicitamente LAN|WireGuard: LAN → VPN omesso)/u',
        'egress-duplicate'=>'/^FORWARD .+ escluso: (?:già coperto|sostituito) da LAN→Internet/u',
        'spi'=>'/^Risposta RELATED,ESTABLISHED ridondante/',
        'ingress'=>'/^Permesso [a-zA-Z0-9_-]+ omesso: ingresso non verificato per /',
        'lan'=>'/^(?:Subnet LAN non attendibile|Rete pubblica o non attendibile|Blocco (?:DoT|QUIC) non generato|Porte software: nessuna LAN)/',
        'management'=>'/^(?:Anti-lockout: rete amministrativa ambigua|Porte software sensibili:)/',
        'nat'=>'/^(?:MASQUERADE verso WireGuard|NAT (?:Single-NIC )?non generato|Interfacce NAT non valide|Navigazione client: NAT\/MASQUERADE)/',
        'forward'=>'/^(?:LAN→WAN:|Navigazione client: final_drop|Permesso LAN→Internet non generato)/u',
        'vpn-dns'=>'/^DNS VPN:/', 'vpn'=>'/^WireGuard:/',
        'dns'=>'/^(?:Redirect DNS:|DNS 53 generico:)/', 'rebind'=>'/^DNS rebinding:/',
        'docker'=>'/^(?:API Docker|Docker: nessun bridge|Servizio INPUT troppo ampio)/',
        'segmentation'=>'/^Segmentazione:/',
        'raw'=>'/^(?:Filtro raw disattivato|rpfilter:|Filtro bogon WAN sospeso|raw-drop precede)/',
        'wan'=>'/^(?:Interfaccia non valida|Anti-spoof RFC1918 NON attivato|WAN e LAN condividono)/',
    ];
    foreach($patterns as $id=>$re)if(preg_match($re,$s)===1)return $id;
    return null;
}
function iptm_notice_action(string $message): string {
    $key=iptm_notice_key($message);if($key===null)return '';
    [$route,$field,$label,$help]=iptm_notice_catalog()[$key];
    $url='?p='.rawurlencode($route).'&fix='.rawurlencode($key).($field!==''?'#iptm-fix-'.$field:'');
    return '<div class="iptm-notice-action"><a class="btn s" href="'.h($url).'">'.h($label).' →</a><details><summary>Come correggere</summary><p>'.h($help).'</p></details></div>';
}
function iptm_notice_target(string $page,mixed $key): string {
    if(!is_string($key))return '';
    $item=iptm_notice_catalog()[$key]??null;if(!$item||$item[0]!==$page)return '';
    return '<section class="card iptm-notice-target" role="region" aria-label="Correzione guidata"><h2>'.h($item[2]).'</h2><p>'.h($item[3]).'</p><p class="mut">Nessuna impostazione modificata. Usa il modulo originale e verifica la bozza prima di applicare. Se il campo non è disponibile, controlla i prerequisiti del servizio.</p></section>';
}

/** Classify only generator messages explicitly prefixed by the producers.
 * Unknown messages and ordinary errors retain their original severity. */
function iptm_notice_class(string $type,string $message): string {
    if(preg_match('/^(?:⚠\s*)?NAT su WireGuard non equivale a un’autorizzazione Internet LAN→VPN: escluso dal test di navigazione generale\.$/u',$message))return 'diagnostic';
    if(!str_starts_with($message,'⚠'))return in_array($type,['ok','err','warn'],true)?$type:'err';
    $m=trim(substr($message,strlen('⚠')));
    if(preg_match('/^(?:IoT: eliminate [0-9]+ regole ripetute|Risposta RELATED,ESTABLISHED ridondante|FORWARD .+ escluso: (?:già coperto|sostituito) da LAN→Internet|FORWARD WireGuard duplicato)/u',$m))return 'optimization';
    if(preg_match('/^(?:Stealth: DROP WAN già previsto|SSH [0-9]+ (?:escluso dall.anti-lockout|rimosso da apertura INPUT generica)|mDNS globale limitato|Porta WireGuard globale rimossa|Permesso [a-zA-Z0-9_-]+ su WireGuard limitato ai peer configurati|Porte software sensibili limitate alle reti amministrative)/u',$m))return 'protection';
    if(preg_match('/^(?:QUIC: il blocco|DoT: il blocco|Topologia a interfaccia unica:|ICMP Redirect:|IoT MAC:|Uscita LAN generica verso WireGuard rimossa|ALG sospesi|WireGuard: accesso locale completo|FORWARD aperto verso .+ escluso:|MASQUERADE verso WireGuard|Porte software sensibili:)/u',$m))return 'warn';
    return 'err';
}
function iptm_notice_render(string $type,string $message,bool $admin): string {
    $kind=iptm_notice_class($type,$message);
    $style=in_array($kind,['optimization','protection','diagnostic'],true)?'ok':$kind;
    if(str_starts_with($message,'⚠'))$message=trim(substr($message,strlen('⚠')));
    $action=$admin&&!in_array($kind,['optimization','protection','diagnostic'],true)?iptm_notice_action($message):'';
    $labels=['err'=>'Errore','warn'=>'Attenzione','ok'=>'Esito','optimization'=>'Ottimizzazione','protection'=>'Protezione','diagnostic'=>'Diagnostica'];
    return '<div class="msg '.$style.'" role="'.($style==='err'?'alert':'status').'"><div class="iptm-notice-message"><strong class="iptm-notice-kind">'.h($labels[$kind]??'Informazione').'</strong> '.h($message).'</div>'.$action.'</div>';
}
function iptm_notice_batch(array $items,bool $admin): string {
    $groups=[];$ordinary=[];$peer=[];$seen=[];
    foreach($items as $item){if(!is_array($item)||count($item)!==2)continue;[$t,$m]=$item;if(!is_string($t)||!is_string($m))continue;
        if(!str_starts_with($m,'⚠')&&iptm_notice_class($t,$m)!=='diagnostic'){$ordinary[]=iptm_notice_render($t,$m,$admin);continue;}
        if(isset($seen[$m]))continue;$seen[$m]=true;
        if(preg_match('/^⚠\s*Permesso ([a-zA-Z0-9_-]+) su WireGuard limitato ai peer configurati\.$/u',$m,$x)){$peer[]=$x[1];continue;}
        $groups[iptm_notice_class($t,$m)][]=iptm_notice_render($t,$m,$admin);
    }
    if($peer)$groups['protection'][]='<div class="msg ok" role="status">Permessi WireGuard limitati ai peer configurati: '.h(implode(', ',array_unique($peer))).'.</div>';
    $out=implode('',$ordinary);
    foreach(['err'=>'Anomalie da verificare','warn'=>'Rischi e limitazioni','protection'=>'Protezioni generate','optimization'=>'Ottimizzazioni della bozza','diagnostic'=>'Informazioni diagnostiche'] as $k=>$label)
        if(!empty($groups[$k]))$out.='<section class="iptm-notice-group" aria-label="'.h($label).'"><h3>'.h($label).' ('.count($groups[$k]).')</h3>'.implode('',$groups[$k]).'</section>';
    return $out;
}

/** Shared, read-only rendering. Current services are never candidates. */
function iptm_cleanup_plan_view(array $plan): int {
    $current=[]; $rows=[];
    foreach(iptm_view_rows($plan['entries']??[]) as $e){
        $unit=(string)($e['unit']??'');$why=(string)($e['reason']??'');
        if(($e['action']??'')==='current'){$current[]=[$unit,'Supportata',$why,(string)($e['role']??'')];continue;}
        $rows[]=[$unit,($e['action']??'')==='retire'?'Ritirabile':'Conservata',$why];
    }
    foreach(iptm_view_rows($plan['old_software_backups']??[]) as $e)$rows[]=[$e['file']??'','Archiviazione',((int)($e['size']??0)).' byte'];
    foreach(iptm_view_rows($plan['configuration_conversions']??[]) as $e)$rows[]=[$e['path']??'','Conversione','POST_SCRIPT già disabilitato dal motore'];
    $count=count((array)($plan['removable']??[]))+count((array)($plan['old_software_backups']??[]))+count((array)($plan['configuration_conversions']??[]));
    echo '<p class="iptm-cleanup-summary"><strong>'.$count.' interventi candidati</strong> · '.count($current).' unità supportate, sempre conservate.</p>';
    if(!empty($plan['blocked']))echo '<p class="msg warn" role="status">Bonifica sospesa: '.h((string)$plan['blocked']).'</p>';
    if($rows){echo '<div class="iptm-cleanup-candidates">';iptm_view_table(['Componente','Esito','Motivo'],$rows,'Componenti esaminati per la bonifica');echo '</div>';}
    else echo '<p role="status">Nessun componente obsoleto o sconosciuto rilevato.</p>';
    if($current){
        echo '<details class="iptm-cleanup-supported"><summary>Unità IPTM supportate ('.count($current).')</summary><p class="mut">Conservate anche se disabilitate; il nome non certifica lo stato del servizio.</p><ul class="iptm-cleanup-unit-list">';
        foreach($current as $row){echo '<li><code>'.h($row[0]).'</code>';if($row[3]!=='')echo '<span class="mut">'.h($row[3]).'</span>';if($row[2]!=='Unità IPTM supportata: esclusa dalla bonifica')echo '<span class="mut">'.h($row[2]).'</span>';echo '</li>';}
        echo '</ul></details>';
    }
    return $count;
}
function iptm_cleanup_preview_valid(mixed $preview,mixed $digest,int $now): bool {
    return is_array($preview)&&is_string($digest)&&preg_match('/^[a-f0-9]{64}$/D',$digest)===1
        &&is_string($preview['sha256']??null)&&is_int($preview['created']??null)
        &&$preview['created']<=$now&&$now-$preview['created']<=600&&hash_equals($preview['sha256'],$digest);
}
