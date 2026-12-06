<?php
// ---- informazioni di sistema
function sys_ifaces(): array { return $GLOBALS['_if'] ??= sys_ifaces_raw(); }
function sys_ifaces_raw(): array {
    $r = [];
    [$rc, $o] = run([BIN_IP, '-o', 'link', 'show']);
    if ($rc !== 0) return [];
    foreach (explode("\n", $o) as $l) if (preg_match('/^\d+:\s+([^:@\s]+)/', $l, $m) && $m[1] !== 'lo' && !preg_match('/^(veth|br-|docker)/', $m[1])) $r[$m[1]] = [];
    [$rc, $o] = run([BIN_IP, '-o', '-4', 'addr', 'show']);
    if ($rc !== 0) return [];
    // ip -o may append @parent or @ifindex to VLAN and stacked interfaces.
    foreach (explode("\n", $o) as $l) if (preg_match('/^\d+:\s+([^@\s:]+)(?:@[^\s]+)?\s+inet\s+(\S+)/', $l, $m) && isset($r[$m[1]]) && preg_match('/^([0-9.]+)\/(\d{1,2})$/D', $m[2], $cidr) && filter_var($cidr[1], FILTER_VALIDATE_IP, FILTER_FLAG_IPV4) && (int)$cidr[2]<=32) $r[$m[1]][] = $m[2];
    return $r;
}
/** Main-table IPv4 routes, read once per request. No defaults, multipath,
 * non-unicast routes or routes without an exact interface are trusted. */
function iptm_ingress_routes(): array {
    if (isset($GLOBALS['_iptm_ingress_routes'])) return $GLOBALS['_iptm_ingress_routes'];
    [$rc,$out]=run([BIN_IP,'-j','-4','route','show','table','main'],null,3.0,1048576);
    $rows=$rc===0?json_decode($out,true):null;
    $result=[];
    if(is_array($rows))foreach($rows as $row){
        if(!is_array($row)||($row['type']??'unicast')!=='unicast'||isset($row['nexthops'])||isset($row['nhid'])||in_array('linkdown',(array)($row['flags']??[]),true))continue;
        $dev=$row['dev']??'';$dst=$row['dst']??'';
        if(!is_string($dev)||!iptm_policy_interface($dev)||!is_string($dst)||$dst==='default')continue;
        if(!str_contains($dst,'/'))$dst.='/32';
        if(!preg_match('~^([^/]+)/(\d{1,2})$~D',$dst,$m)||!filter_var($m[1],FILTER_VALIDATE_IP,FILTER_FLAG_IPV4)||(int)$m[2]<1||(int)$m[2]>32)continue;
        $direct=($row['scope']??'')==='link'&&!isset($row['gateway'])&&!isset($row['via']);
        $routed=isset($row['gateway'])&&is_string($row['gateway'])&&filter_var($row['gateway'],FILTER_VALIDATE_IP,FILTER_FLAG_IPV4)&&!isset($row['via']);
        if($direct||$routed)$result[]=['net'=>net_of($dst),'dev'=>$dev,'direct'=>$direct];
    }
    return $GLOBALS['_iptm_ingress_routes']=$result;
}
/** Read actual sysctls, never write. Includes configured ingress interfaces. */
function iptm_redirect_status(array $S, ?callable $read=null): array {
    $read=$read??static fn(string $path)=>@file_get_contents($path);
    $names=['all','default'];foreach(array_merge([(string)($S['wan_if']??''),(string)($S['lan_if']??''),(string)($S['wg_if']??'')],array_values(iptm_lan_ingress_pairs((string)($S['lan_ingress_map']??'')))) as $iface)
        if(iptm_policy_interface($iface)&&isset(sys_ifaces()[$iface]))$names[]=$iface;
    $result=['enabled'=>[],'unknown'=>[],'disabled'=>[]];
    foreach(array_unique($names) as $name){$v=$read('/proc/sys/net/ipv4/conf/'.$name.'/send_redirects');$v=is_string($v)?trim($v):'';$result[$v==='1'?'enabled':($v==='0'?'disabled':'unknown')][]=$name;}
    return $result;
}
function net_of(string $cidr): string {
    [$ip, $p] = array_pad(explode('/', $cidr), 2, '32');
    if (!filter_var($ip, FILTER_VALIDATE_IP, FILTER_FLAG_IPV4) || !ctype_digit($p) || (int)$p > 32) throw new InvalidArgumentException('CIDR IPv4 non valido');
    $m = (int)$p === 0 ? 0 : (-1 << (32 - (int)$p)) & 0xFFFFFFFF;
    return long2ip(ip2long($ip) & $m) . '/' . $p;
}
function live_state(?float $shortBudget = null): array {
    [$c, $o] = $shortBudget === null ? priv('savec') : run([BIN_SUDO, '-n', HELPER, 'savec'], null, $shortBudget, 2097152); $st = ['ok' => $c === 0, 'pol' => [], 'rules' => []]; if ($c) return $st; $tb = '';
    foreach (explode("\n", $o) as $l) {
        if (preg_match('/^\*(\w+)/', $l, $m)) $tb = $m[1];
        elseif (preg_match('/^:(\S+)\s+(\S+)\s+\[(\d+):(\d+)\]/', $l, $m) && $tb === 'filter') $st['pol'][$m[1]] = $m[2];
        elseif (preg_match('/^\[(\d+):(\d+)\]\s+(-A\s.+)$/', $l, $m)) $st['rules'][] = ['t' => $tb, 'p' => (int)$m[1], 'b' => (int)$m[2], 'r' => $m[3]];
    }
    return $st;
}
function hb(int $n): string { foreach (['B', 'KB', 'MB', 'GB', 'TB'] as $u) { if ($n < 1024) return round($n, 1) . ' ' . $u; $n /= 1024; } return round($n, 1) . ' PB'; }



/** Marche DSCP per prioritizzazione CAKE (stile cFosSpeed / diffserv). */
function sqm_prio_rules(array $S): array {
    $q = $S['sqm'] ?? [];
    if (empty($q['on'])) return [];
    $out = [];
    $mark = function (string $chain, string $spec, string $cls) use (&$out) {
        $out[] = "-A $chain $spec -j DSCP --set-dscp-class $cls";
    };
    if (!empty($q['prio_interactive'])) {
        foreach (['OUTPUT', 'FORWARD'] as $c) {
            $mark($c, '-p icmp', 'CS6');
            $mark($c, '-p udp --dport 53', 'CS6');
            $mark($c, '-p udp --sport 53', 'CS6');
            $mark($c, '-p tcp --dport 53', 'CS6');
            $mark($c, '-p tcp --dport 22', 'AF41');
            $mark($c, '-p tcp --tcp-flags ACK ACK -m length --length 40:100', 'CS6');
        }
    }
    if (!empty($q['prio_voip'])) {
        $vp = preg_replace('/[^0-9,:]/', '', (string)($q['voip_ports'] ?? '5060,5061'));
        if ($vp !== '') {
            foreach (['OUTPUT', 'FORWARD'] as $c) {
                $mark($c, "-p udp -m multiport --dports $vp", 'EF');
                $mark($c, "-p udp -m multiport --sports $vp", 'EF');
            }
        }
    }
    if (!empty($q['prio_games'])) {
        // porte gioco tipiche: range singoli via -m multiport se lista corta
        $gp = preg_replace('/[^0-9,:]/', '', (string)($q['game_ports'] ?? '3074,7777,25565'));
        $ports = [];
        foreach (explode(',', $gp) as $p) {
            $p = trim($p);
            if ($p === '') continue;
            if (preg_match('/^\d+:\d+$/', $p)) {
                // range: regola dedicata
                foreach (['OUTPUT', 'FORWARD'] as $c) {
                    $mark($c, "-p udp --dport $p", 'AF41');
                    $mark($c, "-p tcp --dport $p", 'AF41');
                }
            } elseif (preg_match('/^\d+$/', $p)) {
                $ports[] = $p;
            }
        }
        if ($ports) {
            $list = implode(',', array_slice($ports, 0, 15));
            foreach (['OUTPUT', 'FORWARD'] as $c) {
                $mark($c, "-p udp -m multiport --dports $list", 'AF41');
                $mark($c, "-p tcp -m multiport --dports $list", 'AF41');
            }
        }
    }
    if (!empty($q['prio_bulk_low'])) {
        $bp = preg_replace('/[^0-9,:]/', '', (string)($q['bulk_ports'] ?? '6881:6999'));
        foreach (explode(',', $bp) as $p) {
            $p = trim($p);
            if ($p === '') continue;
            foreach (['OUTPUT', 'FORWARD'] as $c) {
                if (preg_match('/^\d+:\d+$/', $p) || preg_match('/^\d+$/', $p)) {
                    $mark($c, "-p tcp --dport $p", 'CS1');
                    $mark($c, "-p udp --dport $p", 'CS1');
                }
            }
        }
    }
    return $out;
}

/** Safe, opt-in application priorities for CAKE DiffServ4. Port = remote service port.
 * Download uses remote source port before IFB; upload uses destination port.
 * No global high-priority 443, no privileged CS6/CS7 traffic markings.
 */
function iptm_qos_dscp_recommendations(): array {
    return [
        'dns_udp' => ['label'=>'DNS UDP · AF41','reason'=>'Risoluzione dei nomi, tipicamente sulla porta 53','protocol'=>'udp','port'=>53,'priority'=>'interactive','direction'=>'both','group'=>'base','essential'=>true],
        'dns_tcp' => ['label'=>'DNS TCP · AF41','reason'=>'Risposte DNS di grandi dimensioni e fallback TCP','protocol'=>'tcp','port'=>53,'priority'=>'interactive','direction'=>'both','group'=>'base','essential'=>true],
        'ssh' => ['label'=>'SSH / SFTP · AF41','reason'=>'Terminale interattivo; SFTP usa la stessa porta','protocol'=>'tcp','port'=>22,'priority'=>'interactive','direction'=>'both','group'=>'base','essential'=>true],
        'ntp' => ['label'=>'NTP · AF41','reason'=>'Sincronizzazione dell’orologio','protocol'=>'udp','port'=>123,'priority'=>'interactive','direction'=>'both','group'=>'base','essential'=>true],
        'teams_stun' => ['label'=>'Teams · STUN · AF41','reason'=>'UDP 3478: negoziazione media, non tutta la chiamata','protocol'=>'udp','port'=>3478,'priority'=>'interactive','direction'=>'both','group'=>'meeting','essential'=>false],
        'teams_audio' => ['label'=>'Teams · audio · EF','reason'=>'UDP 3479: audio tramite relay Microsoft','protocol'=>'udp','port'=>3479,'priority'=>'realtime','direction'=>'both','group'=>'meeting','essential'=>false],
        'teams_video' => ['label'=>'Teams · video · AF41','reason'=>'UDP 3480: video tramite relay Microsoft','protocol'=>'udp','port'=>3480,'priority'=>'interactive','direction'=>'both','group'=>'meeting','essential'=>false],
        'teams_share' => ['label'=>'Teams · schermo · AF41','reason'=>'UDP 3481: condivisione / VBSS','protocol'=>'udp','port'=>3481,'priority'=>'interactive','direction'=>'both','group'=>'meeting','essential'=>false],
        'zoom_media' => ['label'=>'Zoom · media principale · EF','reason'=>'UDP 8801: una delle porte Zoom; usare solo con traffico Zoom','protocol'=>'udp','port'=>8801,'priority'=>'realtime','direction'=>'both','group'=>'meeting','essential'=>false],
        'zoom_media_alt' => ['label'=>'Zoom · media aggiuntiva · AF41','reason'=>'UDP 8802: porta aggiuntiva Zoom; altre porte non incluse','protocol'=>'udp','port'=>8802,'priority'=>'interactive','direction'=>'both','group'=>'meeting','essential'=>false],
        'sip_signaling' => ['label'=>'VoIP · SIP UDP · AF41','reason'=>'Segnalazione SIP, non voce RTP','protocol'=>'udp','port'=>5060,'priority'=>'interactive','direction'=>'both','group'=>'meeting','essential'=>false],
        'sip_tls' => ['label'=>'VoIP · SIP TLS · AF41','reason'=>'Segnalazione SIP protetta, non media RTP','protocol'=>'tcp','port'=>5061,'priority'=>'interactive','direction'=>'both','group'=>'meeting','essential'=>false],
        'rtp_known' => ['label'=>'VoIP · RTP 10000 · EF','reason'=>'Voce EF solo se il centralino usa questa porta','protocol'=>'udp','port'=>10000,'priority'=>'realtime','direction'=>'both','group'=>'meeting','essential'=>false],
        'rdp_tcp' => ['label'=>'Desktop remoto · RDP TCP · AF41','reason'=>'Desktop Windows remoto tramite TCP 3389','protocol'=>'tcp','port'=>3389,'priority'=>'interactive','direction'=>'both','group'=>'remote','essential'=>false],
        'rdp_udp' => ['label'=>'Desktop remoto · RDP UDP · AF41','reason'=>'Desktop Windows remoto tramite UDP 3389','protocol'=>'udp','port'=>3389,'priority'=>'interactive','direction'=>'both','group'=>'remote','essential'=>false],
        'vnc' => ['label'=>'Desktop remoto · VNC · AF41','reason'=>'Sessioni VNC sulla porta standard 5900','protocol'=>'tcp','port'=>5900,'priority'=>'interactive','direction'=>'both','group'=>'remote','essential'=>false],
        'game_udp' => ['label'=>'Gaming · Xbox / giochi · AF41','reason'=>'UDP 3074: usata da alcuni giochi e console','protocol'=>'udp','port'=>3074,'priority'=>'interactive','direction'=>'both','group'=>'gaming','essential'=>false],
        'steam_udp' => ['label'=>'Gaming · Steam UDP · AF41','reason'=>'UDP 27015: giochi/servizi che adottano questa porta','protocol'=>'udp','port'=>27015,'priority'=>'interactive','direction'=>'both','group'=>'gaming','essential'=>false],
        'steam_tcp' => ['label'=>'Gaming · Steam TCP · AF41','reason'=>'TCP 27015: alcuni server di gioco','protocol'=>'tcp','port'=>27015,'priority'=>'interactive','direction'=>'both','group'=>'gaming','essential'=>false],
        'minecraft' => ['label'=>'Gaming · Minecraft Java · AF41','reason'=>'TCP 25565, se il server usa la porta predefinita','protocol'=>'tcp','port'=>25565,'priority'=>'interactive','direction'=>'both','group'=>'gaming','essential'=>false],
        'mqtt' => ['label'=>'IoT · MQTT · AF41','reason'=>'Broker MQTT su TCP 1883: telemetria/domotica','protocol'=>'tcp','port'=>1883,'priority'=>'interactive','direction'=>'both','group'=>'iot','essential'=>false],
        'mqtt_tls' => ['label'=>'IoT · MQTT TLS · AF41','reason'=>'Broker MQTT su TCP 8883','protocol'=>'tcp','port'=>8883,'priority'=>'interactive','direction'=>'both','group'=>'iot','essential'=>false],
        'coap' => ['label'=>'IoT · CoAP · AF41','reason'=>'UDP 5683 su dispositivi che lo utilizzano','protocol'=>'udp','port'=>5683,'priority'=>'interactive','direction'=>'both','group'=>'iot','essential'=>false],
        'homeassistant' => ['label'=>'Domotica · Home Assistant · AF41','reason'=>'TCP 8123, soltanto per quell’applicazione','protocol'=>'tcp','port'=>8123,'priority'=>'interactive','direction'=>'both','group'=>'iot','essential'=>false],
        'p2p_tcp' => ['label'=>'P2P · BitTorrent TCP · CS1','reason'=>'TCP 6881: traffico di trasferimento in background','protocol'=>'tcp','port'=>6881,'priority'=>'background','direction'=>'both','group'=>'background','essential'=>false],
        'p2p_udp' => ['label'=>'P2P · BitTorrent UDP · CS1','reason'=>'UDP 6881: traffico di trasferimento in background','protocol'=>'udp','port'=>6881,'priority'=>'background','direction'=>'both','group'=>'background','essential'=>false],
        'rsync' => ['label'=>'Backup · rsync · CS1','reason'=>'TCP 873: sincronizzazione dati non interattiva','protocol'=>'tcp','port'=>873,'priority'=>'background','direction'=>'both','group'=>'background','essential'=>false],
    ];
}

/** Fingerprints refer to exact rule content; duplicates have occurrence numbers.
 * No promise of persistent UUID after editing or reordering identical rules.
 */
function iptm_counter_sample(array $rules,int $at,string $boot,?int $flows): array {
    if($at<1||!preg_match('/^[a-f0-9-]{36}$/D',$boot)||!$rules||count($rules)>2000||($flows!==null&&$flows<0))throw new RuntimeException('Campione non valido o oltre 2000 regole.');
    $ids=[];$seen=[];$order=[];
    foreach($rules as $r){
        $table=$r['t']??'';$raw=$r['r']??'';$p=$r['p']??null;$b=$r['b']??null;
        if(!is_string($table)||!in_array($table,['filter','nat','raw','mangle','security'],true)||!is_string($raw)||strlen($raw)>8192||!preg_match('/^-A\s+[A-Za-z0-9_.:-]+\s+/',$raw)||!is_int($p)||$p<0||!is_int($b)||$b<0)throw new RuntimeException('Contatore non valido.');
        $key=hash('sha256',$table."\0".$raw);
        $seen[$key]=($seen[$key]??0)+1;$id=$key.':'.$seen[$key];
        $order[]=$id;$ids[$id]=[$p,$b];
    }
    return ['at'=>$at,'boot'=>$boot,'layout'=>hash('sha256',implode("\n",$order)),'flows'=>$flows,'rules'=>$ids];
}
function iptm_counter_history_decode(string $raw): array {
    $data=json_decode($raw,true,32,JSON_THROW_ON_ERROR);
    if(!is_array($data)||!array_is_list($data)||count($data)>6)throw new RuntimeException('Storico contatori non valido.');
    $last=0;
    foreach($data as $s){
        if(!is_array($s)||!is_int($s['at']??null)||$s['at']<=$last||!is_string($s['boot']??null)||!preg_match('/^[a-f0-9-]{36}$/D',$s['boot'])||!is_string($s['layout']??null)||!preg_match('/^[a-f0-9]{64}$/D',$s['layout'])||!array_key_exists('flows',$s)||($s['flows']!==null&&(!is_int($s['flows'])||$s['flows']<0))||!is_array($s['rules']??null)||!$s['rules']||count($s['rules'])>2000)throw new RuntimeException('Campione storico non valido.');
        foreach($s['rules'] as $id=>$v)if(!preg_match('/^[a-f0-9]{64}:[1-9][0-9]{0,3}$/D',(string)$id)||!is_array($v)||!array_is_list($v)||count($v)!==2||!is_int($v[0])||!is_int($v[1])||min($v)<0)throw new RuntimeException('Valori storici non validi.');
        if(!hash_equals($s['layout'],hash('sha256',implode("\n",array_keys($s['rules'])))))throw new RuntimeException('Ordine storico non valido.');
        $last=$s['at'];
    }
    return $data;
}
/** Deltas are observed lower bounds, never a proof of uninterrupted counters. */
function iptm_counter_deltas(array $a,array $b): array {
    if($a['at']>=$b['at']||$a['boot']!==$b['boot']||$a['layout']!==$b['layout'])return ['status'=>'discontinuity','rows'=>[],'reset'=>0];
    $rows=[];$reset=0;
    foreach($b['rules'] as $id=>$now){
        $old=$a['rules'][$id]??null;
        if(!$old||$now[0]<$old[0]||$now[1]<$old[1]){$reset++;continue;}
        $rows[]=[$id,$now[0]-$old[0],$now[1]-$old[1]];
    }
    usort($rows,static fn($x,$y)=>($y[1]<=>$x[1])?:strcmp($x[0],$y[0]));
    return ['status'=>'observed','rows'=>$rows,'reset'=>$reset];
}
function iptm_counter_history_read(): array {
    $raw=iptm_read_local_state(DATA_DIR.'/counter-observations.json',4194304,true);
    return iptm_counter_history_decode($raw??'[]');
}
function iptm_counter_capture(): void {
    // All writes are additionally behind the authenticated POST request gate.
    $lock=iptm_identity_lock(DATA_DIR.'/counter-observations.lock');
    try{
        $history=iptm_counter_history_read();$now=time();$last=$history?end($history):null;
        if($last&&$now-$last['at']<60)throw new RuntimeException('Intervallo minimo 60 secondi; verificare anche l’orologio.');
        $boot=trim((string)@file_get_contents('/proc/sys/kernel/random/boot_id',false,null,0,80));
        $state=live_state(8.0);
        if(empty($state['ok'])||!isset($state['pol']['INPUT'],$state['pol']['FORWARD'],$state['pol']['OUTPUT']))throw new RuntimeException('Contatori IPv4 non disponibili.');
        // Conntrack occupancy is a gauge, not a count of historical flows.
        $ct=trim((string)@file_get_contents('/proc/sys/net/netfilter/nf_conntrack_count',false,null,0,32));
        $history[]=iptm_counter_sample($state['rules'],$now,$boot,ctype_digit($ct)?(int)$ct:null);
        $history=array_slice($history,-6);
        $encoded=json_encode($history,JSON_THROW_ON_ERROR);
        if(strlen($encoded)>4194304||!atomic_data_write(DATA_DIR.'/counter-observations.json',$encoded,0600))throw new RuntimeException('Archivio campioni non aggiornato.');
    }finally{flock($lock,LOCK_UN);fclose($lock);}
}
