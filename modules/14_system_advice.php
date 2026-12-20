<?php
// ===================== ANALISI SISTEMA → PROPOSTE OPZIONI =====================
// Scansiona interfacce, forwarding, software, porte in ascolto, CrowdSec/Docker/WG
// e confronta con le impostazioni attuali per proporre opzioni da attivare.

/**
 * @return list<array{id:string,cat:string,title:string,why:string,priority:int,active:bool,keys:array,apps:list<string>}>
 */
function sys_propose(?array $S = null): array {
    $S ??= S_get();
    $P = [];
    $add = function (string $id, string $cat, string $title, string $why, int $prio, bool $active, array $keys = [], array $apps = []) use (&$P) {
        $P[] = compact('id', 'cat', 'title', 'why', 'prio', 'active', 'keys', 'apps') + ['priority' => $prio];
    };

    // --- rete ---
    $if = function_exists('sys_ifaces') ? sys_ifaces() : [];
    $ifNames = array_keys($if);
    $nIf = count(array_filter($ifNames, fn($n) => $n !== 'lo' && !str_starts_with($n, 'docker') && !str_starts_with($n, 'veth') && !str_starts_with($n, 'br-')));
    $fw = trim((string)@file_get_contents('/proc/sys/net/ipv4/ip_forward'));
    $lan = trim((string)($S['lan_nets'] ?? ''));
    $wan = trim((string)($S['wan_if'] ?? ''));

    if ($lan === '' && $if) {
        // proponi prima rete privata vista
        $guess = '';
        foreach ($if as $name => $ips) {
            if ($name === 'lo') continue;
            foreach ($ips as $ip) {
                if (preg_match('/^(10\.|192\.168\.|172\.(1[6-9]|2\d|3[01])\.)/', $ip)) {
                    $guess = preg_replace('/\.\d+$/', '.0/24', $ip);
                    break 2;
                }
            }
        }
        $add('setup:lan', 'Setup', 'Imposta rete LAN',
            $guess !== '' ? "Rilevata rete privata: suggerita $guess (modificabile in Setup)." : 'Nessuna LAN in impostazioni: i filtri «solo LAN» e anti-lockout non funzionano bene.',
            1, false, $guess !== '' ? ['lan_nets' => $guess] : []);
    }
    if ($nIf >= 2 && $wan === '') {
        // interfaccia con IP pubblico o default route non rilevabile facilmente: suggerisci setup
        $add('setup:wan', 'Setup', 'Definisci interfaccia WAN',
            "Ci sono $nIf interfacce utili ma WAN non è impostata: i filtri lato Internet restano spenti.",
            1, false, []);
    }
    if ($fw === '1' && empty($S['nat_masq']) && $wan !== '') {
        $add('setup:nat', 'Setup', 'Abilita NAT (MASQUERADE)',
            'ip_forward=1 e WAN impostata: tipico di un router. NAT masquerade sulla WAN consente alla LAN di uscire in Internet.',
            1, !empty($S['nat_masq']), ['nat_masq' => 1, 'masq_ifs' => $wan, 'mss' => 1]);
    }
    if ($fw === '1' && empty($S['mss'])) {
        $add('setup:mss', 'Setup', 'TCPMSS clamp',
            'Con routing attivo evita problemi MTU/VPN/PPPoE (clamp-mss-to-pmtu).',
            2, !empty($S['mss']), ['mss' => 1]);
    }

    // --- sicurezza base (sempre utile) ---
    $base = [
        'spi' => ['Firewall SPI', 'Accetta connessioni stabilite e loopback; base di qualsiasi firewall stateful.'],
        'antispoof' => ['Anti-spoofing loopback', 'Scarta 127.0.0.0/8 che non arriva da lo.'],
        'invalid' => ['Scarta pacchetti non validi', 'INVALID, NEW senza SYN, flag TCP anomali.'],
        'final_drop' => ['Drop finale INPUT/FORWARD', 'Chiude esplicitamente ciò che non è permesso (policy sicura).'],
        'icmp_limit' => ['Limite ICMP', 'Ping utile ma non flood.'],
    ];
    foreach ($base as $k => [$title, $why]) {
        $add("sec:$k", 'Sicurezza base', $title, $why, 1, !empty($S[$k]), [$k => 1]);
    }
    if ($lan !== '') {
        $add('sec:lockout', 'Sicurezza base', 'Anti-lockout (gestione dalla LAN)',
            'La LAN può sempre raggiungere SSH e la pagina web di gestione.',
            1, !empty($S['lockout_on']), ['lockout_on' => 1, 'mgmt_ports' => $S['mgmt_ports'] ?: '22,80,443']);
    }

    // --- hardening consigliato se è un host esposto / router ---
    $adv = [
        'dos' => ['Anti SYN-flood', 'Limita nuovi SYN verso il router.'],
        'portscan' => ['Rilevamento port scan', 'Banna chi tocca troppe porte chiuse.'],
        'drop_frag' => ['Scarta frammenti IP', 'Rari nel traffico legittimo.'],
        'bad_mss' => ['Scarta SYN con MSS anomalo', 'Tipico di scansioni.'],
        'amp_block' => ['Anti amplificazione UDP', 'Blocca risposte non richieste da porte note (DNS, NTP, …) dal WAN.'],
    ];
    if ($wan !== '' || $fw === '1') {
        foreach ($adv as $k => [$title, $why]) {
            $add("sec:$k", 'Hardening', $title, $why, 2, !empty($S[$k]), [$k => 1]);
        }
        $add('sec:ssh_limit', 'Hardening', 'Limite tentativi SSH',
            'Riduce brute-force su porta 22 dal WAN.',
            2, !empty($S['ssh_limit']), ['ssh_limit' => 1, 'ssh_port' => (int)($S['ssh_port'] ?: 22)]);
    }

    // --- CrowdSec ---
    $csInst = is_file('/usr/bin/cscli') || is_file('/usr/local/bin/cscli')
        || is_file('/lib/systemd/system/crowdsec.service') || is_file('/etc/systemd/system/crowdsec.service');
    if ($csInst || !empty($S['crowdsec'])) {
        $add('sec:crowdsec', 'Protezioni', 'Collega CrowdSec al firewall',
            'CrowdSec risulta installato: il bouncer può filtrare INPUT/FORWARD (e Docker se presente).',
            1, !empty($S['crowdsec']), ['crowdsec' => 1, 'cs_docker' => !empty($S['cs_docker']) ? 1 : (is_file('/usr/bin/docker') ? 1 : 0)]);
    }

    // --- Docker ---
    if (is_file('/usr/bin/docker') || is_file('/usr/bin/dockerd') || is_dir('/var/lib/docker')) {
        $add('info:docker', 'Sistema', 'Docker rilevato',
            'Le catene DOCKER* restano gestite da Docker. Usa «Porte software» / port-forward per i servizi; abilita CrowdSec su DOCKER-USER se attivo.',
            3, true, []);
        if (!empty($S['crowdsec']) && empty($S['cs_docker'])) {
            $add('sec:cs_docker', 'Protezioni', 'CrowdSec anche su DOCKER-USER',
                'Con Docker, il bouncer può filtrare il traffico pubblicato dai container.',
                2, !empty($S['cs_docker']), ['cs_docker' => 1]);
        }
    }

    // --- WireGuard ---
    $wg = false;
    foreach ($ifNames as $n) if (preg_match('/^wg\d+$/D', $n)) $wg = true;
    if ($wg || is_file('/usr/bin/wg') || !empty($S['wg_on'])) {
        $add('vpn:wg', 'VPN', 'WireGuard',
            $wg ? 'Interfaccia wg* attiva: apri la porta UDP e accetta traffico da wg.' : 'WireGuard installato: abilita le regole dedicate (pagina VPN).',
            1, !empty($S['wg_on']), ['wg_on' => 1, 'wg_input' => 1, 'wg_port' => (int)($S['wg_port'] ?: 51820)]);
    }

    // --- software / porte (riusa catalogo apps) ---
    if (function_exists('apps_detect')) {
        $det = apps_detect($S);
        foreach ($det as $id => $a) {
            if (!$a['installed'] && !$a['listening']) continue;
            $add('app:' . $id, 'Software · ' . $a['cat'], $a['name'],
                ($a['why'] ? $a['why'] . ' — ' : '') . 'Porte: ' . $a['ports'] . ($a['note'] ? '. ' . $a['note'] : ''),
                $a['listening'] ? 1 : 2,
                !empty($a['enabled']),
                [],
                [$id]);
        }
    }

    // --- DNS locale in ascolto ---
    $listen = function_exists('apps_listen_map') ? apps_listen_map() : ['tcp' => [], 'udp' => []];
    if ((!empty($listen['udp']['53']) || !empty($listen['tcp']['53'])) && empty($S['dns_redirect']) && $lan !== '') {
        $dnsIp = '';
        foreach ($if as $name => $ips) {
            foreach ($ips as $ip) {
                if (preg_match('/^(10\.|192\.168\.|172\.(1[6-9]|2\d|3[01])\.)/', $ip)) { $dnsIp = $ip; break 2; }
            }
        }
        if ($dnsIp !== '') {
            $add('setup:dns', 'Setup', 'Redirect DNS della LAN al resolver locale',
                "La macchina ascolta sulla porta 53. Puoi forzare i client LAN a usarla ($dnsIp).",
                2, !empty($S['dns_redirect']), ['dns_redirect' => 1, 'dns_ip' => $dnsIp]);
        }
    }

    // --- policy live troppo aperta ---
    if (function_exists('live_state')) {
        $L = live_state();
        if (!empty($L['ok'])) {
            foreach (['INPUT', 'FORWARD'] as $ch) {
                if (($L['pol'][$ch] ?? '') === 'ACCEPT' && empty($S['final_drop'])) {
                    $add('sec:final_drop_live', 'Sicurezza base', "Policy $ch = ACCEPT",
                        "Il kernel ha policy $ch ACCEPT senza drop finale gestito: meglio final_drop.",
                        1, !empty($S['final_drop']), ['final_drop' => 1]);
                }
            }
        }
    }

    // ordina: non attive prima, poi priorità, poi categoria
    usort($P, function ($a, $b) {
        $aa = $a['active'] ? 1 : 0;
        $ba = $b['active'] ? 1 : 0;
        return [$aa, $a['priority'], $a['cat'], $a['title']] <=> [$ba, $b['priority'], $b['cat'], $b['title']];
    });
    return $P;
}

/** Applica proposte selezionate alle impostazioni; ritorna [S, nKeys, nApps]. */
function sys_propose_apply(array $S, array $selectedIds): array {
    $byId = [];
    foreach (sys_propose($S) as $p) $byId[$p['id']] = $p;
    $nKeys = 0; $apps = array_values((array)($S['apps'] ?? []));
    foreach ($selectedIds as $id) {
        if (!is_string($id)||!isset($byId[$id])) continue;
        $p = $byId[$id];
        foreach ($p['keys'] as $k => $v) {
            if (($S[$k] ?? null) !== $v) { $S[$k] = $v; $nKeys++; }
        }
        foreach ($p['apps'] as $aid) {
            if (!in_array($aid, $apps, true)) $apps[] = $aid;
        }
    }
    $S['apps'] = array_values(array_unique($apps));
    return [$S, $nKeys, count($apps)];
}

/**
 * Collega le raccomandazioni dell'Advisor alle proposte applicabili di sys_propose().
 * Funzione pura: nessun I/O e nessuna modifica. Produce solo candidati che la pagina
 * mostrerà come azioni attivabili con clic e conferma esplicita; nulla è preselezionato
 * né eseguito automaticamente. Un candidato esiste solo se sys_propose() lo propone,
 * non è già attivo e modifica davvero chiavi o app (stessa regola di advise_apply).
 *
 * @param list<array<string,mixed>> $recommendations raccomandazioni dell'Advisor
 * @param list<array<string,mixed>> $proposals       risultato di sys_propose()
 * @return array{linked:list<array{proposal:array,reasons:list<string>}>,baseline:list<array>}
 */
function iptm_advisor_ready_actions(array $recommendations, array $proposals): array {
    // Area dell'Advisor → proposte di configurazione pertinenti.
    static $byArea = [
        'dns'    => ['setup:dns'],
        'iot'    => ['setup:dns'],
        'vpn'    => ['vpn:wg'],
        'ids'    => ['sec:crowdsec'],
        'docker' => ['sec:cs_docker'],
    ];
    // Segnali specifici (route dell'Advisor) che aggiungono proposte pertinenti.
    static $byRoute = [
        'security' => ['sec:portscan', 'sec:crowdsec'],
    ];
    $actionable = [];
    foreach ($proposals as $p) {
        if (!is_array($p) || !is_string($p['id'] ?? null)) continue;
        if (!empty($p['active'])) continue;
        if (empty($p['keys']) && empty($p['apps'])) continue;
        $actionable[$p['id']] = $p;
    }
    $linked = [];
    foreach ($recommendations as $rec) {
        if (!is_array($rec)) continue;
        $ids = array_merge($byArea[(string)($rec['area'] ?? '')] ?? [], $byRoute[(string)($rec['route'] ?? '')] ?? []);
        $reason = trim((string)($rec['title'] ?? ''));
        foreach (array_unique($ids) as $id) {
            if (!isset($actionable[$id])) continue;
            $linked[$id]['proposal'] = $actionable[$id];
            if ($reason !== '' && !in_array($reason, $linked[$id]['reasons'] ?? [], true)) $linked[$id]['reasons'][] = $reason;
        }
    }
    $rows = [];
    foreach ($linked as $row) $rows[] = ['proposal' => $row['proposal'], 'reasons' => array_slice($row['reasons'] ?? [], 0, 3)];
    usort($rows, fn($a, $b) => [(int)$a['proposal']['priority'], (string)$a['proposal']['id']] <=> [(int)$b['proposal']['priority'], (string)$b['proposal']['id']]);
    $rows = array_slice($rows, 0, 12);
    // Lacune di base ad alta priorità, indipendenti dall'analisi e non già collegate.
    $baseline = [];
    foreach ($actionable as $id => $p) {
        if ((int)$p['priority'] === 1 && !isset($linked[$id])) $baseline[] = $p;
    }
    usort($baseline, fn($a, $b) => [(string)$a['cat'], (string)$a['id']] <=> [(string)$b['cat'], (string)$b['id']]);
    return ['linked' => $rows, 'baseline' => array_slice($baseline, 0, 8)];
}

/** Mostra le azioni pronte. Solo amministratori; ogni azione è un modulo separato con conferma. */
function iptm_advisor_render_ready_actions(array $recommendations, array $proposals, bool $admin): void {
    $ready = iptm_advisor_ready_actions($recommendations, $proposals);
    echo '<div id="advisor-ready"></div>';
    iptm_view_start('Azioni pronte', 'Opzioni già pronte per essere attivate, in base a ciò che l’analisi ha rilevato. Nessuna è eseguita da sola: scegli tu, e ogni modifica passa dalla bozza e dalla prova con ritorno automatico.');
    if (!$ready['linked'] && !$ready['baseline']) {
        echo '<p>Nessuna opzione pronta: le protezioni correlate ai risultati sono già attive oppure non applicabili a questo sistema.</p>';
        iptm_view_end();
        return;
    }
    $render = static function (array $p, array $reasons, bool $admin): void {
        $prio = [1 => 'Alta', 2 => 'Media', 3 => 'Bassa'][(int)($p['priority'] ?? 0)] ?? '';
        echo '<article class="card"><h3>' . h((string)$p['title']) . '</h3>';
        echo '<p><strong>Cosa fa:</strong> ' . h((string)$p['why']) . '</p>';
        if ($reasons) echo '<p><strong>Perché ora:</strong> collegata a ' . h(implode('; ', $reasons)) . '.</p>';
        echo '<p class="mut">Categoria: ' . h((string)$p['cat']) . ($prio !== '' ? ' · Priorità ' . h($prio) : '') . '</p>';
        if ($admin) {
            $cid = 'ready-' . substr(hash('sha256', (string)$p['id']), 0, 10);
            iptm_view_form('advise', 'advise_apply', ['back' => 'advisor']);
            echo '<input type="hidden" name="sel[]" value="' . h((string)$p['id']) . '">';
            echo '<label for="' . h($cid) . '"><input type="checkbox" id="' . h($cid) . '" name="confirm" value="1"> Confermo: prepara questa modifica. Il firewall attivo non cambia finché non avvii la prova.</label>';
            echo '<div class="iptm-workspace-actions"><button type="submit" class="s">Prepara in bozza</button> ';
            echo '<button type="submit" name="apply" value="1" class="g">Prepara e prova con ritorno automatico</button></div></form>';
        }
        echo '</article>';
    };
    foreach ($ready['linked'] as $row) $render($row['proposal'], $row['reasons'], $admin);
    if ($ready['baseline']) {
        echo '<details><summary>Altre protezioni di base non ancora attive (' . count($ready['baseline']) . ')</summary>';
        foreach ($ready['baseline'] as $p) $render($p, [], $admin);
        echo '</details>';
    }
    iptm_view_end();
}

function pg_advise(): void {
    $settings=S_get();$admin=($_SESSION['role']??'viewer')==='admin';
    $groups=['todo'=>[],'active'=>[],'info'=>[]];
    foreach(sys_propose($settings) as $proposal) {
        $group=!empty($proposal['active'])?'active':((!empty($proposal['keys'])||!empty($proposal['apps']))?'todo':'info');
        $groups[$group][]=$proposal;
    }
    iptm_view_start('Analisi e suggerimenti','Le proposte derivano dalle rilevazioni locali. Il salvataggio modifica la bozza, non il firewall attivo.');
    iptm_view_table(['Indicatore','Valore'],[['Proposte disponibili',count($groups['todo'])],['Già attive',count($groups['active'])],['LAN',$settings['lan_nets']??''],['WAN',$settings['wan_if']??'']],'Riepilogo');
    echo '<div class="iptm-workspace-actions">'.iptm_view_link('advise','Riesegui analisi',['refresh'=>'1']).iptm_view_link('system','Rilevamento tecnico').iptm_view_link('apps','Porte software').'</div>';
    iptm_view_end();
    iptm_view_start('Proposte disponibili','Seleziona solo le modifiche che intendi effettuare. Nessuna è preselezionata.');
    if($admin&&$groups['todo']) {
        iptm_view_form('advise','advise_apply');
        echo '<div class="iptm-table-scroll"><table><thead><tr><th>Selezione</th><th>Priorità</th><th>Categoria</th><th>Opzione e motivazione</th></tr></thead><tbody>';
        foreach($groups['todo'] as $p) {
            $title=(string)($p['title']??'');
            echo '<tr><td>'.iptm_edit_check('sel[]','Seleziona '.$title,false,(string)$p['id']).'</td><td>'.iptm_view_text([1=>'Alta',2=>'Media',3=>'Bassa'][$p['priority']]??$p['priority']).'</td><td>'.iptm_view_text($p['cat']).'</td><td><strong>'.iptm_view_text($title).'</strong><p>'.iptm_view_text($p['why']).'</p></td></tr>';
        }
        echo '</tbody></table></div><label for="advise-confirm"><input type="checkbox" id="advise-confirm" name="confirm" value="1"> Confermo la prova: le regole attive cambiano subito e tornano indietro da sole se non confermi in tempo.</label><div class="iptm-workspace-actions"><button type="submit" class="s">Salva selezione nella bozza</button><button type="submit" name="apply" value="1" class="g">Salva e prova con ritorno automatico</button><a class="btn s" href="?p=apply">Apri Applica firewall</a></div></form>';
    } else {
        $rows=[];foreach($groups['todo'] as $p)$rows[]=[$p['title'],$p['cat'],$p['why']];
        iptm_view_table(['Opzione','Categoria','Motivazione'],$rows,'Proposte in consultazione');
    }
    iptm_view_end();
    foreach(['active'=>'Già attive','info'=>'Note informative'] as $key=>$title) {
        iptm_view_start($title);$rows=[];foreach($groups[$key] as $p)$rows[]=[$p['title'],$p['cat'],$p['why']];
        iptm_view_table(['Opzione','Categoria','Motivazione'],$rows,$title);iptm_view_end();
    }
}
