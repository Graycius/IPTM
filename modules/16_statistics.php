<?php
// Chart UI is centralized in 38_visual_engine.php; keep old public signatures.
function chart_esc(string $s): string { return iptm_visual_escape($s); }
function chart_n(float $v): string { return iptm_visual_number($v); }
function chart_bars_svg(array $rows, array $o = []): string { return iptm_visual_chart('bar', $rows, $o); }
function chart_trend_svg(array $rows, array $o = []): string { return iptm_visual_chart('line', $rows, $o); }
function chart_hbar_svg(array $rows, array $o = []): string { return iptm_visual_chart('hbar', $rows, $o); }
function chart_donut_svg(array $parts, array $o = []): string { return iptm_visual_chart('donut', $parts, $o); }
// Kept for compatibility with external report callers.
function chart_donut_slice(float $cx, float $cy, float $r, float $rw, float $start, float $sweep, string $color, string $title): string {
    return '<path d="'.iptm_visual_arc($cx, $cy, $r+$rw/2, $r-$rw/2, $start, $sweep).'" fill="'.iptm_visual_escape(iptm_visual_color($color, 'var(--chart-blue)')).'"><title>'.iptm_visual_escape($title).'</title></path>';
}

/** Human-readable chart labels; do not display raw iptables commands in charts. */
function iptm_stat_rule_label(string $rule, string $fallback=''): string {
    if ($rule==='') return $fallback!==''?$fallback:'Regola firewall';
    preg_match('/(?:^|\s)-j\s+([A-Z][A-Z0-9_-]*)/',$rule,$jump);
    preg_match('/(?:^|\s)-A\s+([A-Za-z0-9_][A-Za-z0-9_.-]*)(?:\s|$)/',$rule,$chain);
    preg_match('/(?:^|\s)-p\s+(ipv6-icmp|icmpv6|tcp|udp|icmp)(?:\s|$)/i',$rule,$proto);
    preg_match('/--dport(?:s)?\s+([0-9,:-]+)/',$rule,$ports);
    $names=['DROP'=>'Bloccati','REJECT'=>'Rifiutati','ACCEPT'=>'Consentiti','LOG'=>'Registrati','DNAT'=>'Inoltrati','MASQUERADE'=>'NAT in uscita'];
    $act=$names[$jump[1]??'']??'Regola personalizzata';
    $short=$act;
    if (!empty($proto[1])) $short.=' · '.strtoupper($proto[1]);
    if (!empty($ports[1])) $short.=' · porta '.substr($ports[1],0,22);
    if (!empty($chain[1])) $short.=' · '.$chain[1];
    return $short;
}
/** Present a short, locally inferred device category beside a private IP. */
function iptm_stat_ip_label(string $ip): string {
    if (!function_exists('iptm_ip_context_inventory') || !function_exists('iptm_ip_context_label')) return $ip;
    $known=iptm_ip_context_inventory();
    $row=$known[$ip]??[];
    if (is_array($row) && !empty($row['kind'])) {
        $name=['iot'=>'IoT','trusted'=>'Fidato','guest'=>'Ospite','unknown'=>'Client'][$row['kind']]??'Client';
        return $ip.' · '.$name;
    }
    if ($ip==='127.0.0.1'||$ip==='::1') return $ip.' · Locale';
    return $ip;
}
/** Build dashboard rankings from one in-memory snapshot, without another pass or source sort. */
function iptm_stats_conntrack_aggregate(array $rows): array {
    $src=[]; $dst=[]; $proto=[]; $byP=[]; $byS=[]; $tb=[];
    foreach ($rows as $x) {
        $st=$x['state'] ?: '—';
        $byS[$st]=($byS[$st]??0)+1;
        $src[$x['src']]=($src[$x['src']]??0)+1;
        $dst[$x['dst']]=($dst[$x['dst']]??0)+1;
        $proto[$x['proto']]=($proto[$x['proto']]??0)+1;
        $tb[$x['src']]=($tb[$x['src']]??0)+(int)$x['bytes'];
    }
    foreach ($proto as $p=>$v) { $label=$p ?: '?'; $byP[$label]=($byP[$label]??0)+$v; }
    arsort($src); arsort($dst); arsort($proto); arsort($byP); arsort($byS); arsort($tb);
    $out=['conn_live'=>['total'=>count($rows),'top_src'=>array_slice($src,0,10,true),'top_dst'=>array_slice($dst,0,10,true),'by_proto'=>$proto,'rows'=>array_slice($rows,0,15)],
        'conn_total'=>count($rows),'conn_by_proto'=>[],'conn_by_state'=>[],'top_src'=>[],'top_bytes'=>[]];
    foreach ($byP as $k=>$v) $out['conn_by_proto'][]=['label'=>$k,'value'=>$v];
    foreach ($byS as $k=>$v) $out['conn_by_state'][]=['label'=>$k,'value'=>$v];
    foreach (array_slice($src,0,12,true) as $k=>$v) $out['top_src'][]=['label'=>iptm_stat_ip_label((string)$k),'value'=>$v];
    foreach (array_slice($tb,0,12,true) as $k=>$v) $out['top_bytes'][]=['label'=>iptm_stat_ip_label((string)$k),'value'=>$v];
    return $out;
}
/** Raccoglie dati per la pagina statistiche. */
function stats_gather(): array {
    $out = [
        'ok' => false,
        'conn_total' => 0,
        'conn_live' => null,
        'conn_by_proto' => [],
        'conn_by_state' => [],
        'top_src' => [],
        'top_bytes' => [],
        'impact' => null,
        'vnstat' => null,
        'ct_count' => 0,
        'ct_max' => 0,
    ];
    $out['ct_count'] = (int)@file_get_contents('/proc/sys/net/netfilter/nf_conntrack_count');
    $out['ct_max'] = max(1, (int)@file_get_contents('/proc/sys/net/netfilter/nf_conntrack_max'));

    if (function_exists('impact_analyze')) {
        $out['impact'] = impact_analyze();
        $out['ok'] = !empty($out['impact']['ok']);
    }

    $cn = iptm_conntrack_read();
    if ($cn !== null) {
        $out = array_replace($out, iptm_stats_conntrack_aggregate($cn));
        $out['ok'] = true;
    }

    // vnStat (se installato)
    [$vc, $vj] = priv('vnstat-json');
    if ($vc === 0 && $vj) {
        $j = json_decode($vj, true);
        if (is_array($j)) {
            $ifaces = [];
            foreach (($j['interfaces'] ?? []) as $iface) {
                $name = $iface['name'] ?? ($iface['id'] ?? '?');
                $days = [];
                foreach (($iface['traffic']['day'] ?? []) as $d) {
                    $days[] = [
                        'label' => sprintf('%02d/%02d', $d['date']['day'] ?? 0, $d['date']['month'] ?? 0),
                        'date' => sprintf('%04d-%02d-%02d',$d['date']['year']??0,$d['date']['month']??0,$d['date']['day']??0),
                        'rx' => (float)($d['rx'] ?? 0),
                        'tx' => (float)($d['tx'] ?? 0),
                    ];
                }
                $days = array_slice($days, -14);
                $ifaces[] = ['name' => $name, 'days' => $days];
            }
            $out['vnstat'] = $ifaces;
        }
    }
    return $out;
}



function pg_stats() {
    iptm_aggregate_panel();
    $G = stats_gather();
    echo '<div class=card><h2>Statistiche e grafici</h2>';
    echo '<p class=mut>Vista d\'insieme su connessioni attive, contatori delle regole e traffico (vnStat se installato). I grafici sono generati in locale (SVG), senza servizi esterni. '
        . '<a href="?p=operations">Centro operativo sicurezza</a> · <a href="?p=impact">Impatto regole</a> · <a href="?p=conns">Connessioni</a> · <a href="?p=monitor">Monitoraggio</a></p>';

    $pct = $G['ct_max'] > 0 ? round(100 * $G['ct_count'] / $G['ct_max'], 1) : 0;
    echo '<div class=row data-iptm-layout="ui-34311ab5e4">';
    $box = function ($lab, $val, $hint = '') {
        echo '<div data-iptm-layout="ui-4ee9d5f739"><div class=mut>' . h($lab) . '</div>'
            . '<div data-iptm-layout="ui-7ece54214c">' . h((string)$val) . '</div>'
            . ($hint !== '' ? '<div class=mut>' . h($hint) . '</div>' : '') . '</div>';
    };
    $box('Conntrack', number_format($G['ct_count']) . ' / ' . number_format($G['ct_max']), $pct . '% tabella');
    $box('Flussi attivi', number_format($G['conn_total']));
    if (!empty($G['impact']['ok'])) {
        $t = $G['impact']['totals'];
        $box('Regole con hit', number_format($t['hit']) . ' / ' . number_format($t['rules']));
        $box('Pkts bloccati', number_format($t['drop_pkts']));
        $box('Pkts accettati', number_format($t['accept_pkts']));
    }
    echo '</div></div>';

    // Conntrack usage bar
    echo '<div class=card><h3>Uso tabella conntrack</h3>';
    echo chart_bars_svg([
        ['label' => 'in uso', 'value' => $G['ct_count']],
        ['label' => 'liberi', 'value' => max(0, $G['ct_max'] - $G['ct_count'])],
    ], ['color' => $pct > 85 ? '#ef4444' : ($pct > 60 ? '#f59e0b' : '#22c55e'), 'h' => 160, 'title' => 'conntrack']);
    echo '</div>';

    echo '<div class="iptm-stats-grid">';
    echo '<div class="card iptm-stats-card"><h3>Connessioni per protocollo</h3>';
    echo chart_donut_svg($G['conn_by_proto'], ['center' => (string)$G['conn_total']]);
    echo '</div>';
    echo '<div class="card iptm-stats-card"><h3>Connessioni per stato</h3>';
    echo chart_donut_svg($G['conn_by_state'], ['center' => (string)$G['conn_total']]);
    echo '</div></div>';

    echo '<div class="iptm-stats-grid">';
    echo '<div class="card iptm-stats-card"><h3>Top sorgenti (n. flussi)</h3>';
    echo chart_hbar_svg($G['top_src'], ['color' => '#3b82f6', 'label_w' => 130]);
    echo '</div>';
    
    echo '<div class="card iptm-stats-card"><h3>Top sorgenti (byte)</h3>';
    echo chart_hbar_svg($G['top_bytes'], ['color' => '#195d83', 'label_w' => 150]);
    echo '</div></div>';
    $ct = $G['conn_live'];
    if (is_array($ct)) {
        echo '<section class="card iptm-conntrack-card"><h3>Conntrack live (' . (int)$ct['total'] . ' flussi)</h3>';
        echo '<p class=mut><a href="?p=conns">Pagina connessioni completa →</a></p>';
        echo '<div class="iptm-stats-grid">';
        foreach (['top_src'=>'Top sorgenti','top_dst'=>'Top destinazioni'] as $key=>$label) {
            echo '<div class="iptm-stats-card"><h4>'.h($label).'</h4><table class="iptm-stats-ranking"><thead><tr><th scope="col">Indirizzo IP</th><th scope="col">Flussi</th></tr></thead><tbody>';
            foreach ($ct[$key] as $ip=>$n) echo '<tr><td>'.h($ip).'</td><td>'.(int)$n.'</td></tr>';
            if (!$ct[$key]) echo '<tr><td colspan="2">Nessun flusso</td></tr>';
            echo '</tbody></table></div>';
        }
        echo '</div><h4>Campione connessioni attive (massimo 15)</h4><div class="iptm-table-scroll" tabindex="0" role="region" aria-label="Connessioni attive"><table class="iptm-stats-connections"><thead><tr><th scope="col">Protocollo</th><th scope="col">Sorgente</th><th scope="col">Destinazione</th><th scope="col">Porte</th><th scope="col">Stato</th></tr></thead><tbody>';
        foreach ($ct['rows'] as $r) echo '<tr><td>'.h($r['proto']).'</td><td>'.h($r['src']).'</td><td>'.h($r['dst']).'</td><td>'.h($r['sport'].' → '.$r['dport']).'</td><td>'.h($r['state'] ?: '—').'</td></tr>';
        if (!$ct['rows']) echo '<tr><td colspan="5">Nessuna connessione rilevata</td></tr>';
        echo '</tbody></table></div></section>';
    } else echo '<div class=card><h3>Conntrack live</h3><p class=mut>Dati non disponibili: lettura kernel non riuscita.</p></div>';

    if (!empty($G['impact']['ok'])) {
        $drops = [];
        foreach (array_slice($G['impact']['top_drop'] ?? [], 0, 10) as $x) {
            $lab = iptm_stat_rule_label((string)($x['r']??''),(string)($x['t']??''));
            $drops[] = ['label' => $lab ?: ($x['t'] ?? '?'), 'value' => (float)($x['p'] ?? 0)];
        }
        $acc = [];
        foreach (array_slice($G['impact']['top_accept'] ?? [], 0, 10) as $x) {
            $lab = iptm_stat_rule_label((string)($x['r']??''),(string)($x['t']??''));
            $acc[] = ['label' => $lab ?: ($x['t'] ?? '?'), 'value' => (float)($x['p'] ?? 0)];
        }
        echo '<div class=card><h3>Regole DROP/REJECT più attive (pacchetti)</h3>';
        echo chart_hbar_svg($drops, ['color' => '#ef4444', 'label_w' => 200, 'max' => 10]);
        echo '<p class=mut><a href="?p=impact">Dettaglio impatto regole →</a></p></div>';
        echo '<div class=card><h3>Regole ACCEPT più usate (pacchetti)</h3>';
        echo chart_hbar_svg($acc, ['color' => '#22c55e', 'label_w' => 200, 'max' => 10]);
        echo '</div>';
    }

    if (function_exists('stats_history_load')) {
        $hist = stats_history_load(7);
        if ($hist) {
            $byH = [];
            foreach ($hist as $r) {
                $k = date('d/m H:00', (int)$r['ts']);
                $byH[$k] = $r;
            }
            $rowsCt = []; $rowsDr = [];
            foreach ($byH as $lab => $r) {
                $rowsCt[] = ['label' => $lab, 'value' => (float)$r['ct']];
                $rowsDr[] = ['label' => $lab, 'value' => (float)$r['drop_pkts']];
            }
            echo '<div class=card><h3>Storico (campioni locali, 7 giorni)</h3>';
            echo '<p class=mut>Aggiornato aprendo Dashboard/Statistiche (max ogni 15 min).</p>';
            echo '<p class=mut>Conntrack in uso</p>' . chart_trend_svg(array_slice($rowsCt, -48), ['color' => '#3b82f6', 'h' => 175, 'title' => 'Conntrack in uso nel tempo']);
            echo '<p class=mut>Pacchetti DROP (contatore al campionamento)</p>' . chart_trend_svg(array_slice($rowsDr, -48), ['color' => '#ef4444', 'h' => 175, 'title' => 'Contatore cumulativo DROP nel tempo']);
            echo '</div>';
        }
    }

    if ($G['vnstat']) {
        foreach ($G['vnstat'] as $iface) {
            $rx = []; $tx = [];
            foreach ($iface['days'] as $d) {
                // vnstat json: usually KiB
                $rx[] = ['label' => $d['label'], 'value' => $d['rx']];
                $tx[] = ['label' => $d['label'], 'value' => $d['tx']];
            }
            echo '<div class=card><h3>Traffico giornaliero · ' . h($iface['name']) . ' <span class=mut>(vnStat)</span></h3>';
            echo '<p class=mut>Ricevuti (rx)</p>' . chart_trend_svg($rx, ['color' => '#06b6d4', 'h' => 175, 'title' => 'Traffico giornaliero ricevuto']);
            echo '<p class=mut>Inviati (tx)</p>' . chart_trend_svg($tx, ['color' => '#f59e0b', 'h' => 175, 'title' => 'Traffico giornaliero inviato']);
            echo '<details><summary>Dati giornalieri (ultimi 14 giorni)</summary>';
            $rows=[];foreach(array_reverse($iface['days']) as $d)$rows[]=[$d['date'],hb((int)$d['rx']),hb((int)$d['tx'])];
            iptm_view_table(['Giorno','Ricevuti','Inviati'],$rows,'Traffico giornaliero');echo '</details>';
            echo '</div>';
        }
    } else {
        echo '<div class=card><h3>Traffico di rete (vnStat)</h3><p class=mut>vnStat non disponibile. Installalo da <a href="?p=progs">Programmi</a> per vedere i grafici giornalieri per interfaccia.</p></div>';
    }
}

/** Local aggregate history: a snapshot gauge, not a flow collector. */
function iptm_aggregate_panel(): void {
    if(($_SESSION['role']??'viewer')!=='admin')return;
    iptm_view_start('Storico automatico · rete','Campioni aggregati ogni 5 minuti, conservazione fino a 24 ore (massimo 288). Nessun indirizzo IP o payload. Le interfacce virtuali possono contare lo stesso traffico più volte.');
    try{
        $raw=iptm_read_local_state(DATA_DIR.'/aggregate-observations.json',2097152,true);
        if($raw===null){echo '<p class=mut>Campioni non ancora disponibili: verificare installazione e timer iptm-aggregate.</p>';iptm_view_end();return;}
        $data=json_decode($raw,true,32,JSON_THROW_ON_ERROR);
        if(!is_array($data)||!array_is_list($data)||count($data)>288)throw new RuntimeException('Archivio non valido.');
        $rows=[];$last=null;$previous=0;
        foreach($data as $s){
            if(!is_array($s)||!is_int($s['at']??null)||$s['at']<=$previous||!is_string($s['boot']??null)||!preg_match('/^[0-9a-f-]{36}$/D',$s['boot']))throw new RuntimeException('Campione non valido.');
            foreach(['ct','max'] as $k)if(!array_key_exists($k,$s)||($s[$k]!==null&&(!is_int($s[$k])||$s[$k]<0)))throw new RuntimeException('Indicatore non valido.');
            $i=$s['interfaces']??null;
            if($i!==null){if(!is_array($i)||count($i)>32)throw new RuntimeException('Interfacce non valide.');foreach($i as $name=>$v)if(!preg_match('/^[A-Za-z0-9_.-]{1,15}$/D',(string)$name)||!is_array($v)||!array_is_list($v)||count($v)!==2||!is_int($v[0])||!is_int($v[1])||min($v)<0)throw new RuntimeException('Contatore non valido.');}
            $rows[]=[date('Y-m-d H:i:s',$s['at']),$s['ct']??'Non disponibile',$s['max']??'Non disponibile',($s['ct']!==null&&$s['max']>0)?round(100*$s['ct']/$s['max'],1).'%':'—'];
            $previous=$s['at'];$last=$s;
        }
        if($last===null)echo '<p>Nessun campione.</p>';
        else{
            if(time()-$last['at']>900||$last['at']>time()+60)echo '<p class="msg warn">Campioni non aggiornati o orologio incoerente.</p>';
            iptm_pressure_report($data);
            iptm_view_table(['Ora locale','Conntrack','Capacità','Occupazione'],array_reverse(array_slice($rows,-48)),'Ultimi 48 campioni');
            if(count($data)>=2){
                $a=$data[count($data)-2];$b=$last;$delta=[];
                if($a['boot']===$b['boot']&&is_array($a['interfaces']??null)&&is_array($b['interfaces']??null)&&$b['at']>$a['at']){
                    $seconds=$b['at']-$a['at'];
                    foreach($b['interfaces'] as $name=>$now){$old=$a['interfaces'][$name]??null;if(!$old||$now[0]<$old[0]||$now[1]<$old[1])continue;$delta[]=[$name,number_format(8.0*($now[0]-$old[0])/$seconds/1000000,3),' '.number_format(8.0*($now[1]-$old[1])/$seconds/1000000,3)];}
                }
                if($delta)iptm_view_table(['Interfaccia','RX Mbit/s','TX Mbit/s'],$delta,'Media osservata fra gli ultimi campioni');
                echo '<p class=mut>Delta esclusi dopo riavvio, assenza o diminuzione dei contatori. Reset invisibili o riutilizzo del nome interfaccia non sono rilevabili con certezza. Non sono misure di singoli flussi.</p>';
            }
        }
    }catch(Throwable $e){iptm_view_error('Storico aggregato non disponibile o non valido.');}
    iptm_view_end();
}

/** Reconstruct observed conntrack transitions, not continuous uptime or delivery.
 * Two consecutive >= 85% samples trigger pressure, two <= 70% clear it.
 * A boot change, gap, missing value or capacity change resets evidence.
 */
function iptm_conntrack_pressure(array $samples,int $now): array {
    if(count($samples)>288)throw new RuntimeException('Troppi campioni.');
    $state='unknown';$high=0;$low=0;$last=null;$events=[];$valid=0;$peak=null;
    foreach($samples as $s){
        if(!is_array($s)||!is_int($s['at']??null)||$s['at']<1||($last!==null&&$s['at']<=$last['at'])||!is_string($s['boot']??null))throw new RuntimeException('Campione non valido.');
        $ct=$s['ct']??null;$max=$s['max']??null;
        $ratio=is_int($ct)&&$ct>=0&&is_int($max)&&$max>0?100.0*$ct/$max:null;
        $gap=$last===null||$s['boot']!==$last['boot']||$s['at']-$last['at']>900||$max!==($last['max']??null);
        if($gap||$ratio===null){
            if($state==='pressure')$events[]=[$s['at'],'Continuità interrotta',null];
            $state='unknown';$high=0;$low=0;
        }
        if($ratio!==null){
            $valid++;$peak=$peak===null?$ratio:max($peak,$ratio);
            if($ratio>=85.0){
                $high++;$low=0;
                if($high>=2&&$state!=='pressure'){$state='pressure';$events[]=[$s['at'],'Pressione osservata',$ratio];}
            }elseif($ratio<=70.0){
                $low++;$high=0;
                if($low>=2&&$state!=='normal'){
                    if($state==='pressure')$events[]=[$s['at'],'Rientro osservato',$ratio];
                    $state='normal';
                }
            }else{$high=0;$low=0;}
        }
        $last=$s;
    }
    $stale=$last===null||$now-$last['at']>900||$last['at']>$now+60;
    return ['state'=>$stale?'unknown':$state,'stale'=>$stale,'valid'=>$valid,'peak'=>$peak,'events'=>array_slice($events,-100)];
}
function iptm_pressure_report(array $samples): void {
    $r=iptm_conntrack_pressure($samples,time());
    $labels=['normal'=>'Nella soglia di rientro','pressure'=>'Pressione osservata','unknown'=>'Non determinato'];
    echo '<h3>Segnalazioni conntrack</h3><p><strong>'.h($labels[$r['state']]).'</strong> · '.(int)$r['valid'].' misure valide · Picco '.($r['peak']===null?'non disponibile':h(number_format($r['peak'],1).'%')).'</p>';
    echo '<p class="mut">Due campioni consecutivi da 85% attivano la segnalazione; due al massimo al 70% la chiudono. Cambio capacità, riavvio, dato assente o intervallo oltre 15 minuti interrompono la continuità. Ricostruzione dalla finestra conservata, senza azioni sul firewall. Le notifiche di pressione e rientro si attivano separatamente in Amministrazione → Notifiche.</p>';
    if($r['events']){
        $rows=array_map(static fn($v)=>[date('Y-m-d H:i:s',$v[0]),$v[1],$v[2]===null?'—':number_format($v[2],1).'%'],array_reverse($r['events']));
        iptm_view_table(['Ora locale','Evento osservato','Occupazione'],$rows,'Transizioni conntrack');
    }
}
