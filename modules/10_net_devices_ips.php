<?php
// ===================== v2: CONNESSIONI, DISPOSITIVI, IPS =====================
function conn_parse(string $txt): array {
    $out = [];
    foreach (explode("\n", $txt) as $line) {
        // /proc/net/nf_conntrack includes the family; conntrack -L and
        // /proc/net/ip_conntrack normally start directly with the protocol.
        if (!preg_match('/^(?:(?:ipv4|ipv6)\s+[0-9]+\s+)?([a-zA-Z0-9_-]+)\s+[0-9]+\s+([0-9]+)\s+(.*)$/D', trim($line), $head)) continue;
        $proto = strtolower($head[1]); $tail = $head[3]; $kv = [];
        preg_match_all('/\b(src|dst|sport|dport|bytes|packets)=(\S+)/', $tail, $pairs, PREG_SET_ORDER);
        foreach ($pairs as $pair) $kv[$pair[1]][] = $pair[2];
        $src = $kv['src'][0] ?? ''; $dst = $kv['dst'][0] ?? '';
        if (!filter_var($src, FILTER_VALIDATE_IP) || !filter_var($dst, FILTER_VALIDATE_IP)) continue;
        if ((str_contains($src, ':')) !== (str_contains($dst, ':'))) continue;
        $sport = $kv['sport'][0] ?? ''; $dport = $kv['dport'][0] ?? '';
        foreach ([$sport, $dport] as $port) if ($port !== '' && (!ctype_digit($port) || (int)$port > 65535)) continue 2;
        $state = '';
        if ($proto === 'tcp' && preg_match('/^([A-Z_]+)\s+/', $tail, $match)) $state = $match[1];
        $bytes = 0;
        foreach (array_slice($kv['bytes'] ?? [], 0, 2) as $value) {
            if (!ctype_digit($value)) continue 2;
            $bytes = (int)min(PHP_INT_MAX, (float)$bytes + (float)$value);
            if ($bytes < 0) $bytes = PHP_INT_MAX;
        }
        $out[] = ['proto'=>$proto,'ttl'=>(int)$head[2],'state'=>$state,'src'=>$src,'dst'=>$dst,'sport'=>$sport,'dport'=>$dport,'bytes'=>$bytes];
    }
    return $out;
}
function devices(): array {
    $d = []; [, $o] = run([BIN_IP, '-4', 'neigh', 'show']);
    foreach (explode("\n", $o) as $l) if (preg_match('/^(\S+) dev (\S+) lladdr (\S+) (\S+)/', $l, $m)) $d[$m[1]] = ['ip' => $m[1], 'if' => $m[2], 'mac' => $m[3], 'st' => $m[4], 'name' => ''];
    [, $o] = priv('leases');
    foreach (explode("\n", $o) as $l) if (preg_match('/^\d+ (\S+) (\d+\.\d+\.\d+\.\d+) (\S+)/', $l, $m)) { $d[$m[2]] = ($d[$m[2]] ?? ['ip' => $m[2], 'if' => '', 'st' => 'DHCP']) + []; $d[$m[2]]['mac'] = $m[1]; $d[$m[2]]['name'] = $m[3] === '*' ? '' : $m[3]; }
    uksort($d, fn($a, $b) => ip2long($a) <=> ip2long($b)); return $d;
}
function ips_parse(string $txt): array {   // fast.log di Suricata (IPv4 e IPv6)
    $o = [];
    foreach (array_reverse(explode("\n", trim($txt))) as $l) {
        if (!preg_match('/^(\S+)\s+\[\*\*\]\s+\[[\d:]+\]\s+(.*?)\s+\[\*\*\](?:\s+\[Classification: ([^\]]*)\])?(?:\s+\[Priority: (\d+)\])?\s+\{([\w-]+)\}\s+(\S+?)(?::(\d+))?\s+->\s+(\S+?)(?::(\d+))?\s*$/', $l, $m)) continue;
        $sp = $m[7] ?? ''; $dp = $m[9] ?? ''; $src = $m[6]; $dst = $m[8];
        if (!in_array(strtoupper($m[5]), ['TCP', 'UDP', 'SCTP'], true)) { if ($sp !== '') $src .= ':' . $sp; if ($dp !== '') $dst .= ':' . $dp; $sp = $dp = ''; }
        $o[] = ['t' => $m[1], 'sig' => $m[2], 'cls' => $m[3], 'pri' => $m[4], 'proto' => $m[5], 'src' => $src, 'sport' => $sp, 'dst' => $dst, 'dport' => $dp];
    }
    return $o;
}

/** Filter the entire parsed sample before pagination; no command or state mutation. */
function iptm_conn_filters(array $query): array {
    $read=static function(string $k)use($query): string {
        $v=$query[$k]??'';if(!is_string($v)||strlen($v)>80)throw new InvalidArgumentException('Filtro non valido: '.$k);
        return trim($v);
    };
    $f=['family'=>$read('ct_family'),'ip'=>$read('ct_ip'),'proto'=>strtolower($read('ct_proto')),'port'=>$read('ct_port'),'state'=>strtoupper($read('ct_state')),'page'=>$read('ct_page')];
    if(!in_array($f['family'],['','4','6'],true))throw new InvalidArgumentException('Famiglia IP non valida.');
    if($f['ip']!==''&&!filter_var($f['ip'],FILTER_VALIDATE_IP))throw new InvalidArgumentException('Indirizzo IP non valido.');
    if($f['ip']!=='')$f['ip']=inet_ntop(inet_pton($f['ip']));
    if(!preg_match('/^[a-z0-9_-]{0,20}$/D',$f['proto'])||!preg_match('/^[A-Z_]{0,32}$/D',$f['state']))throw new InvalidArgumentException('Protocollo o stato non valido.');
    if($f['port']!==''&&(!ctype_digit($f['port'])||(int)$f['port']>65535))throw new InvalidArgumentException('Porta non valida.');
    if($f['page']!==''&&(!ctype_digit($f['page'])||(int)$f['page']<1||(int)$f['page']>10000))throw new InvalidArgumentException('Pagina non valida.');
    $f['page']=$f['page']===''?1:(int)$f['page'];
    return $f;
}
function iptm_conn_filtered(array $rows,array $f,int $limit=100): array {
    $matches=[];$limit=max(1,min(300,$limit));$ip=$f['ip']===''?null:inet_pton($f['ip']);
    foreach($rows as $r){
        $family=str_contains($r['src'],':')?'6':'4';
        if($f['family']!==''&&$family!==$f['family'])continue;
        if($ip!==null&&inet_pton($r['src'])!==$ip&&inet_pton($r['dst'])!==$ip)continue;
        if($f['proto']!==''&&$r['proto']!==$f['proto'])continue;
        if($f['state']!==''&&$r['state']!==$f['state'])continue;
        if($f['port']!==''&&!(($r['sport']!==''&&(int)$r['sport']===(int)$f['port'])||($r['dport']!==''&&(int)$r['dport']===(int)$f['port'])))continue;
        $matches[]=$r;
    }
    usort($matches,static fn($a,$b)=>($b['bytes']<=>$a['bytes'])?:strcmp(implode('|',[$a['src'],$a['dst'],$a['proto'],$a['sport'],$a['dport']]),implode('|',[$b['src'],$b['dst'],$b['proto'],$b['sport'],$b['dport']])));
    $total=count($matches);$pages=max(1,(int)ceil($total/$limit));$p=min($pages,$f['page']);
    return ['total'=>$total,'page'=>$p,'pages'=>$pages,'rows'=>array_slice($matches,($p-1)*$limit,$limit)];
}

/** Exact IPv4 source overlap between two independent observations.
 * No timestamp matching, no inferred threat identity and no firewall action.
 */
function iptm_security_overlap(array $alerts,array $decisions): array {
    $ips=[];$results=[];
    foreach($decisions as $d){
        $ip=$d['ip']??null;
        if(!is_string($ip)||!filter_var($ip,FILTER_VALIDATE_IP,FILTER_FLAG_IPV4))continue;
        $ips[$ip]=($ips[$ip]??0)+1;
    }
    foreach($alerts as $a){
        $ip=$a['src']??null;if(!is_string($ip)||!isset($ips[$ip]))continue;
        if(!isset($results[$ip]))$results[$ip]=['alerts'=>0,'decisions'=>$ips[$ip]];
        $results[$ip]['alerts']++;
    }
    uasort($results,static fn($a,$b)=>($b['alerts']<=>$a['alerts'])?:($b['decisions']<=>$a['decisions']));
    $rows=[];foreach(array_slice($results,0,50,true) as $ip=>$v)$rows[]=[$ip,$v['alerts'],$v['decisions']];
    return ['total'=>count($results),'rows'=>$rows];
}
