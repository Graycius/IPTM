<?php
// ===================== v2: PACKET TRACER =====================
function t_split(string $v): array { $v = trim($v); return ($v !== '' && $v[0] === '!') ? [true, trim(substr($v, 1))] : [false, $v]; }
function t_cidr(string $c, string $ip): bool {
    if ($ip === '' || substr_count($c,'/') > 1) return false; [$n, $p] = array_pad(explode('/', $c), 2, '32'); if(!ctype_digit((string)$p)||(int)$p>32)return false; $a = ip2long($ip); $b = ip2long($n); if ($a === false || $b === false) return false;
    $m = (int)$p === 0 ? 0 : ((-1 << (32 - (int)$p)) & 0xFFFFFFFF); return ($a & $m) === ($b & $m);
}
function t_ip(string $spec, string $ip): bool { [$ng, $v] = t_split($spec); $h = false; foreach (explode(',', $v) as $c) if (t_cidr(trim($c), $ip)) { $h = true; break; } return $ng ? !$h : $h; }
function t_if(string $spec, string $name): bool { [$ng, $v] = t_split($spec); $h = $name !== '' && (str_ends_with($v, '+') ? str_starts_with($name, substr($v, 0, -1)) : $name === $v); return $ng ? !$h : $h; }
function t_port(string $spec, string $port): bool {
    [$neg, $value] = t_split($spec);
    if (!ctype_digit($port) || (int)$port > 65535 || $value === '') return false;
    $matched = false;
    foreach (explode(',', $value) as $range) {
        if (!preg_match('/^(?:[0-9]{1,5}|[0-9]{0,5}:[0-9]{0,5})$/D', $range)) return false;
        if (str_contains($range, ':')) {
            [$lo, $hi] = explode(':', $range, 2);
            $lo = $lo === '' ? 0 : (int)$lo; $hi = $hi === '' ? 65535 : (int)$hi;
        } else { $lo = $hi = (int)$range; }
        if ($lo > $hi || $hi > 65535) return false;
        $matched = $matched || ((int)$port >= $lo && (int)$port <= $hi);
    }
    return $neg ? !$matched : $matched;
}
function t_extra(string $x, array $k, array &$nt): bool {
    $x = trim($x); if ($x === '') return true; $ok = true;
    if (preg_match_all('/(!\s*)?--syn\b/', $x, $m, PREG_SET_ORDER)) foreach ($m as $mm) { $syn = $k['p'] === 'tcp' && $k['state'] === 'NEW'; $ok = $ok && (($mm[1] ?? '') !== '' ? !$syn : $syn); }
    if (preg_match_all('/--tcp-flags (\S+) (\S+)/', $x, $m, PREG_SET_ORDER)) foreach ($m as $mm) {
        $all = ['SYN', 'ACK', 'FIN', 'RST', 'URG', 'PSH']; $fl = $k['p'] === 'tcp' ? ($k['state'] === 'NEW' ? ['SYN'] : ['ACK']) : [];
        $mask = $mm[1] === 'ALL' ? $all : explode(',', $mm[1]); $comp = $mm[2] === 'NONE' ? [] : ($mm[2] === 'ALL' ? $all : explode(',', $mm[2])); $have = array_values(array_intersect($fl, $mask)); sort($have); sort($comp); $ok = $ok && ($have === $comp);
    }
    if (preg_match('/--dst-type (\w+)/', $x, $m)) { $mc = t_cidr('224.0.0.0/4', $k['d']); $bc = $k['d'] === '255.255.255.255'; $ok = $ok && match ($m[1]) { 'LOCAL' => !empty($k['local']), 'MULTICAST' => $mc, 'BROADCAST' => $bc, 'UNICAST' => !$mc && !$bc, default => false }; }
    if (preg_match('/--icmp-type (\S+)/', $x, $m)) $ok = $ok && $k['p'] === 'icmp' && ($k['icmp'] === '' || $k['icmp'] === $m[1]);
    if (preg_match('/--(src|dst)-range (\S+)/', $x, $m)) { [$a, $b] = array_pad(explode('-', $m[2]), 2, ''); $ip = ip2long($m[1] === 'src' ? $k['s'] : $k['d']); $ok = $ok && $ip !== false && $ip >= ip2long($a) && $ip <= ip2long($b); }
    if (preg_match('/(?:^|\s)(!\s*)?-f(?:\s|$)/', $x, $mf)) { if (($mf[1] ?? '') === '') { $ok = false; $nt[] = 'Frammenti IP: la tua connessione non è frammentata, la regola non la riguarda.'; } }
    if (preg_match_all('/-m (\w+)/', $x, $mm)) foreach ($mm[1] as $mod) if (!in_array($mod, ['tcp', 'udp', 'icmp', 'multiport', 'conntrack', 'state', 'comment', 'addrtype', 'iprange', 'set', 'recent', 'hashlimit', 'connlimit', 'string', 'mac', 'owner', 'pkttype', 'length', 'ttl', 'mark', 'limit', 'rpfilter'], true)) { $ok = false; $nt[] = "Modulo «{$mod}» non valutabile: assunto «non riguarda il tuo traffico»."; }
    if (preg_match('/-m rpfilter\b/', $x)) { if (str_contains($x, '--invert')) { $ok = false; $nt[] = 'Reverse path filter: assunto «la sorgente è coerente col routing» (la regola scarta solo i pacchetti spoofati).'; } }
    if (str_contains($x, '-m set')) { $nt[] = 'Set ipset (blocklist/alias): contenuto non valutabile, assunto «nessuna corrispondenza».'; $ok = false; }
    if (preg_match('/--hashlimit-above|--connlimit-above/', $x)) $ok = false;
    if (preg_match('/-m recent/', $x) && preg_match('/--(update|rcheck)/', $x)) $ok = false;
    foreach (['string' => 'payload non valutabile', 'mac' => 'MAC non noto', 'owner' => 'proprietario non noto', 'pkttype' => 'tipo pacchetto non noto', 'length' => 'lunghezza non nota', 'ttl' => 'TTL non noto', 'mark' => 'mark non nota'] as $mod => $why)
        if (preg_match('/-m ' . $mod . '\b/', $x)) { $nt[] = "Modulo «{$mod}»: {$why}, assunto «nessuna corrispondenza»."; $ok = false; }
    if (preg_match('/-m time\b/', $x)) $nt[] = 'Orario: assunto «dentro la finestra» (modulo time).';
    return $ok;
}
function t_rule(array $f, array $k, array &$nt): bool {
    if ($f['i'] !== '' && !t_if($f['i'], $k['i'])) return false; if ($f['o'] !== '' && !t_if($f['o'], $k['o'])) return false;
    if ($f['s'] !== '' && !t_ip($f['s'], $k['s'])) return false; if ($f['d'] !== '' && !t_ip($f['d'], $k['d'])) return false;
    if ($f['p'] !== '') { [$ng, $v] = t_split($f['p']); $h = $v === 'all' || $v === $k['p']; if ($ng ? $h : !$h) return false; }
    foreach ([['sport', 'sport'], ['sports', 'sport'], ['dport', 'dport'], ['dports', 'dport']] as [$a, $b]) if ($f[$a] !== '' && !t_port($f[$a], $k[$b])) return false;
    if ($f['ports'] !== '') {
        [$neg, $ports] = t_split($f['ports']);
        if ($k['sport'] === '' || $k['dport'] === '') { $nt[] = 'Porte non specificate: match multiport non valutabile.'; return false; }
        $matches = t_port($ports, $k['sport']) || t_port($ports, $k['dport']);
        if ($neg ? $matches : !$matches) return false;
    }
    if ($f['ctstate'] !== '') { [$ng, $v] = t_split($f['ctstate']); $st = explode(',', $v); $h = in_array($k['state'], $st, true) || (!empty($k['dnat']) && in_array('DNAT', $st, true)); if ($ng ? $h : !$h) return false; }
    return t_extra($f['extra'], $k, $nt);
}
function t_policy(array $M, string $t, string $c): string { $ti = tb($M, $t); if ($ti >= 0) foreach ($M[$ti]['items'] as $it) if ($it['t'] === 'chain' && $it['n'] === $c) return $it['p'] === '-' ? 'ACCEPT' : $it['p']; return 'ACCEPT'; }
function t_chain(array $M, string $t, string $c, array &$k, array &$steps, array &$nt, int $depth = 0): string {
    if ($depth > 12) {$nt[]='Profondità catena oltre il limite di simulazione.';return 'RETURN';} $ti = tb($M, $t); if ($ti < 0) return 'RETURN'; $n = 0;
    foreach ($M[$ti]['items'] as $it) {
        if ($it['t'] !== 'rule' || rchain($it['r']) !== $c) continue; $n++; if (!$it['on']) continue;
        $f = rule_parse($it['r']); if (!t_rule($f, $k, $nt)) continue; $tg = $f['target']; $steps[] = [$t, $c, $n, $it['r']];
        if ($tg === '' || $tg === 'LOG') continue; if (in_array($tg, ['ACCEPT', 'DROP', 'REJECT', 'RETURN'], true)) return $tg;
        if ($tg === 'DNAT') { if (preg_match('/--to-destination ([\d.]+)(?::(\d+))?/', $f['targs'], $m)) { $k['d'] = $m[1]; if (!empty($m[2])) $k['dport'] = $m[2]; $k['dnat'] = true; } return 'NAT'; }
        if ($tg === 'REDIRECT') { $k['d'] = $k['local_ip'] ?: $k['d']; $k['dnat'] = true; if (preg_match('/--to-ports? (\d+)/', $f['targs'], $m)) $k['dport'] = $m[1]; return 'NAT'; }
        if ($tg === 'SNAT' || $tg === 'MASQUERADE') { $k['snat'] = $tg === 'SNAT' ? (preg_match('/--to-source ([\d.]+)/', $f['targs'], $m) ? $m[1] : '?') : 'IP dell\'interfaccia di uscita'; return 'NAT'; }
        $declared = false; foreach ($M[$ti]['items'] as $x) if ($x['t'] === 'chain' && $x['n'] === $tg) $declared = true;
        if ($declared) { $v = t_chain($M, $t, $tg, $k, $steps, $nt, $depth + 1); if ($v !== 'RETURN') return $v; } else { $nt[]='Target non simulato: '.$tg; }
    }
    return 'RETURN';
}
function trace_packet(array $M, array $P): array {
    $k = ['i' => $P['in'], 'o' => $P['out'], 's' => $P['src'], 'd' => $P['dst'], 'p' => $P['proto'], 'sport' => $P['sport'], 'dport' => $P['dport'], 'state' => $P['state'], 'icmp' => $P['icmp'] ?? '', 'local' => $P['flow'] === 'local', 'dnat' => false, 'local_ip' => $P['local_ip'] ?? ''];
    $steps = []; $nt = []; $isNew = $k['state'] === 'NEW'; $verdict = 'ACCEPT'; $where = '';
    $run = function (string $t, string $c) use (&$M, &$k, &$steps, &$nt, &$verdict, &$where) {
        $v = t_chain($M, $t, $c, $k, $steps, $nt); if ($v === 'DROP' || $v === 'REJECT') { $verdict = $v; $where = "$t/$c"; return false; }
        if ($v === 'RETURN' && $t === 'filter') { $p = t_policy($M, $t, $c); $steps[] = [$t, $c, 0, 'policy ' . $p]; if ($p === 'DROP') { $verdict = 'DROP'; $where = "policy $t/$c"; return false; } }
        return true;
    };
    $stages = $P['flow'] === 'out' ? [['raw', 'OUTPUT'], ['mangle', 'OUTPUT'], ['nat', 'OUTPUT'], ['filter', 'OUTPUT'], ['mangle', 'POSTROUTING'], ['nat', 'POSTROUTING']] : [['raw', 'PREROUTING'], ['mangle', 'PREROUTING'], ['nat', 'PREROUTING']];
    if ($P['flow'] !== 'out') {
        foreach ($stages as [$t, $c]) { if ($t === 'nat' && !$isNew) continue; if (!$run($t, $c)) return compact('verdict', 'where', 'steps', 'nt', 'k');
            if ($t === 'nat' && !empty($k['dnat'])) $k['local'] = in_array($k['d'], $P['local_ips'] ?? [], true); }
        $stages = $k['local'] ? [['mangle', 'INPUT'], ['filter', 'INPUT'], ['nat', 'INPUT']] : [['mangle', 'FORWARD'], ['filter', 'FORWARD'], ['mangle', 'POSTROUTING'], ['nat', 'POSTROUTING']];
    }
    foreach ($stages as [$t, $c]) { if ($t === 'nat' && !$isNew) continue; if (!$run($t, $c)) break; }
    return compact('verdict', 'where', 'steps', 'nt', 'k');
}

/** Public simulation input: strict IPv4 and bounded parameters. */
function iptm_trace_input(array $query,array $ifaces): array {
    $p=[];foreach(['flow'=>'local','in'=>'','out'=>'','src'=>'','dst'=>'','proto'=>'tcp','sport'=>'','dport'=>'','state'=>'NEW'] as $key=>$default){
        $v=$query[$key]??$default;if(!is_string($v)||strlen($v)>100)throw new InvalidArgumentException('Parametro non valido: '.$key);$p[$key]=trim($v);
    }
    if(!in_array($p['flow'],['local','forward','out'],true)||!in_array($p['proto'],['tcp','udp','icmp'],true)||!in_array($p['state'],['NEW','ESTABLISHED'],true))throw new InvalidArgumentException('Percorso, protocollo o stato non valido.');
    foreach(['in','out'] as $key)if($p[$key]!==''&&!array_key_exists($p[$key],$ifaces))throw new InvalidArgumentException('Interfaccia non rilevata: '.$key);
    foreach(['src','dst'] as $key)if(!filter_var($p[$key],FILTER_VALIDATE_IP,FILTER_FLAG_IPV4))throw new InvalidArgumentException('Indicare indirizzi IPv4 validi.');
    foreach(['sport','dport'] as $key)if($p[$key]!==''&&(!ctype_digit($p[$key])||(int)$p[$key]>65535||(int)$p[$key]<1||$p['proto']==='icmp'))throw new InvalidArgumentException('Porta non valida: '.$key);
    $p['local_ips']=[];foreach($ifaces as $addresses)foreach((array)$addresses as $address){$ip=explode('/',(string)$address,2)[0];if(filter_var($ip,FILTER_VALIDATE_IP,FILTER_FLAG_IPV4))$p['local_ips'][]=$ip;}
    $p['local_ip']=$p['local_ips'][0]??'';
    return $p;
}

// Independent, read-only dual-stack laboratory. Never used by Apply.
// ===================== v2: PACKET TRACER =====================
function lab46_t_split(string $v): array { $v = trim($v); return ($v !== '' && $v[0] === '!') ? [true, trim(substr($v, 1))] : [false, $v]; }
function lab46_t_cidr(string $c, string $ip): bool {
    if (substr_count($c,'/') > 1) return false;
    [$n,$p]=array_pad(explode('/',$c,2),2,null);
    $a=@inet_pton($ip);$b=@inet_pton($n);
    if($a===false||$b===false||strlen($a)!==strlen($b))return false;
    $bits=strlen($a)*8;$p=$p??(string)$bits;
    if(!ctype_digit($p)||strlen($p)>3||(int)$p>$bits)return false;
    $whole=intdiv((int)$p,8);$part=(int)$p%8;
    if(substr($a,0,$whole)!==substr($b,0,$whole))return false;
    return !$part||((ord($a[$whole])^ord($b[$whole]))&(255<<(8-$part)))===0;
}
function lab46_t_ip(string $spec, string $ip): bool { [$ng, $v] = lab46_t_split($spec); $h = false; foreach (explode(',', $v) as $c) if (lab46_t_cidr(trim($c), $ip)) { $h = true; break; } return $ng ? !$h : $h; }
function lab46_t_if(string $spec, string $name): bool { [$ng, $v] = lab46_t_split($spec); $h = $name !== '' && (str_ends_with($v, '+') ? str_starts_with($name, substr($v, 0, -1)) : $name === $v); return $ng ? !$h : $h; }
function lab46_t_port(string $spec, string $port): bool {
    [$neg, $value] = lab46_t_split($spec);
    if (!ctype_digit($port) || (int)$port > 65535 || $value === '') return false;
    $matched = false;
    foreach (explode(',', $value) as $range) {
        if (!preg_match('/^(?:[0-9]{1,5}|[0-9]{0,5}:[0-9]{0,5})$/D', $range)) return false;
        if (str_contains($range, ':')) {
            [$lo, $hi] = explode(':', $range, 2);
            $lo = $lo === '' ? 0 : (int)$lo; $hi = $hi === '' ? 65535 : (int)$hi;
        } else { $lo = $hi = (int)$range; }
        if ($lo > $hi || $hi > 65535) return false;
        $matched = $matched || ((int)$port >= $lo && (int)$port <= $hi);
    }
    return $neg ? !$matched : $matched;
}
function lab46_t_extra(string $x, array $k, array &$nt): bool {
    $x = trim($x); if ($x === '') return true; $ok = true;
    // Unknown options must never be reported as a certain match. Keep the
    // illustrative branch for diagnostics, with explicit uncertainty.
    $clean=preg_replace('/--comment (?:"[^"]*"|\'[^\']*\'|\S+)/','',$x);
    if(preg_match_all('/(?<!\S)--[a-z][a-z0-9-]*/i',$clean,$opts))foreach($opts[0] as $opt){
        if(!in_array($opt,['--syn','--tcp-flags','--dst-type','--icmp-type','--icmpv6-type','--hl-eq','--src-range','--dst-range','--ctdir','--mac-source'],true))$nt[]='Opzione non riprodotta integralmente: '.$opt;
    }
    $x=$clean; // comments cannot introduce predicates
    if(preg_match('/(?:^|\s)(?:-g|--goto|--fragment)(?:\s|$)/',$clean))$nt[]='Salto goto o frammentazione non simulata.';
    if (preg_match_all('/(!\s*)?--syn\b/', $x, $m, PREG_SET_ORDER)) foreach ($m as $mm) { $syn = $k['p'] === 'tcp' && $k['state'] === 'NEW'; $ok = $ok && (($mm[1] ?? '') !== '' ? !$syn : $syn); }
    if (preg_match_all('/(!\s*)?--tcp-flags (\S+) (\S+)/', $x, $m, PREG_SET_ORDER)) foreach ($m as $mm) {
        $all = ['SYN', 'ACK', 'FIN', 'RST', 'URG', 'PSH']; $fl = $k['p'] === 'tcp' ? ($k['state'] === 'NEW' ? ['SYN'] : ['ACK']) : [];
        $mask = $mm[2] === 'ALL' ? $all : explode(',', $mm[2]); $comp = $mm[3] === 'NONE' ? [] : ($mm[3] === 'ALL' ? $all : explode(',', $mm[3])); $have = array_values(array_intersect($fl, $mask)); sort($have); sort($comp); $ok = $ok && (($have === $comp) !== ($mm[1] !== ''));
    }
    if (preg_match('/--dst-type (\w+)/', $x, $m)) { $mc = lab46_t_cidr('224.0.0.0/4', $k['d']) || lab46_t_cidr('ff00::/8', $k['d']); $bc = $k['d'] === '255.255.255.255'; $ok = $ok && match ($m[1]) { 'LOCAL' => !empty($k['local']), 'MULTICAST' => $mc, 'BROADCAST' => $bc, 'UNICAST' => !$mc && !$bc, default => false }; }
    if (preg_match('/(!\s*)?--(icmpv6|icmp)-type (\S+)/', $x, $m)) {
        $expected=$m[2]==='icmpv6'?'ipv6-icmp':'icmp';
        if($k['p']!==$expected)return false;
        if($k['icmp']===''){$nt[]='Tipo ICMP non specificato.';$ok=false;}
        else {$types=$expected==='ipv6-icmp'?['echo-request'=>'128','echo-reply'=>'129','packet-too-big'=>'2']:['echo-request'=>'8','echo-reply'=>'0','fragmentation-needed'=>'3/4'];$actual=$types[$k['icmp']]??$k['icmp'];$wanted=$types[$m[3]]??$m[3];
            $parts=explode('/',$actual,2);$w=explode('/',$wanted,2);
            if(isset($w[1])&&!isset($parts[1])&&$w[0]===$parts[0]){$nt[]='Codice ICMP non specificato.';$ok=false;}
            else {$hit=$actual===$wanted||(!isset($w[1])&&$w[0]===$parts[0]);$ok=$ok&&($hit!==($m[1]!==''));}}
    }
    if(preg_match('/-m hl\b/',$x)){
        if(!preg_match('/--hl-eq (\d+)\b/',$x,$m)||!isset($k['hoplimit'])||$k['hoplimit']===''){$nt[]='Hop limit IPv6 non valutabile.';$ok=false;}
        else $ok=$ok&&(int)$m[1]===(int)$k['hoplimit'];
    }
    if(preg_match('/--ctorig(?:src|dst)(?:port)?\b|--ctrepl(?:src|dst)(?:port)?\b/',$x)){$nt[]='Tupla conntrack originale/risposta non simulata.';}
    if (preg_match('/(!\s+)?--(src|dst)-range (\S+)/', $x, $m)) {
        [$a,$b]=array_pad(explode('-',$m[3],2),2,'');$ip=@inet_pton($k[$m[2]==='src'?'s':'d']);$lo=@inet_pton($a);$hi=@inet_pton($b);
        if($ip===false||$lo===false||$hi===false||strlen($ip)!==strlen($lo)||strlen($lo)!==strlen($hi)||strcmp($lo,$hi)>0){$nt[]='Intervallo IP non valutabile.';$ok=false;}
        else {$hit=strcmp($ip,$lo)>=0&&strcmp($ip,$hi)<=0;$ok=$ok&&($m[1]!==''?!$hit:$hit);}
    }
    if(preg_match('/(!\s+)?--ctdir (ORIGINAL|REPLY)\b/',$x,$m)){
        $dir=$k['direction']??'';if($dir===''){$nt[]='Direzione conntrack non specificata.';$ok=false;}
        else {$hit=$dir===$m[2];$ok=$ok&&($m[1]!==''?!$hit:$hit);}
    }
    if(preg_match_all('/(!\s+)?--mac-source ((?:[0-9a-f]{2}:){5}[0-9a-f]{2})\b/i',$x,$matches,PREG_SET_ORDER))foreach($matches as $m){
        $mac=$k['mac']??'';if($mac===''){$nt[]='MAC di ingresso non specificato.';$ok=false;}
        else {$hit=strcasecmp($mac,$m[2])===0;$ok=$ok&&($m[1]!==''?!$hit:$hit);}
    }
    if (preg_match('/(?:^|\s)(!\s*)?-f(?:\s|$)/', $x, $mf)) { if (($mf[1] ?? '') === '') { $ok = false; $nt[] = 'Frammenti IP: la tua connessione non è frammentata, la regola non la riguarda.'; } }
    if (preg_match_all('/-m (\w+)/', $x, $mm)) foreach ($mm[1] as $mod) if (!in_array($mod, ['tcp', 'udp', 'icmp', 'icmp6', 'icmpv6', 'hl', 'multiport', 'conntrack', 'state', 'comment', 'addrtype', 'iprange', 'set', 'recent', 'hashlimit', 'connlimit', 'string', 'mac', 'owner', 'pkttype', 'length', 'ttl', 'mark', 'limit', 'rpfilter'], true)) { $ok = false; $nt[] = "Modulo «{$mod}» non valutabile: assunto «non riguarda il tuo traffico»."; }
    if (preg_match('/-m rpfilter\b/', $x)) { if (str_contains($x, '--invert')) { $ok = false; $nt[] = 'Reverse path filter: assunto «la sorgente è coerente col routing» (la regola scarta solo i pacchetti spoofati).'; } }
    if (str_contains($x, '-m set')) { $nt[] = 'Set ipset (blocklist/alias): contenuto non valutabile, assunto «nessuna corrispondenza».'; $ok = false; }
    if (preg_match('/--hashlimit-above|--connlimit-above/', $x)) {$nt[]='Limite dinamico non simulato.';$ok=false;}
    if (preg_match('/-m recent/', $x) && preg_match('/--(update|rcheck)/', $x)) {$nt[]='Stato recent non simulato.';$ok=false;}
    foreach (['string' => 'payload non valutabile', 'owner' => 'proprietario non noto', 'pkttype' => 'tipo pacchetto non noto', 'length' => 'lunghezza non nota', 'ttl' => 'TTL non noto', 'mark' => 'mark non nota'] as $mod => $why)
        if (preg_match('/-m ' . $mod . '\b/', $x)) { $nt[] = "Modulo «{$mod}»: {$why}, assunto «nessuna corrispondenza»."; $ok = false; }
    if (preg_match('/-m (?:limit|hashlimit|connlimit|recent)\b/', $x)) $nt[]='Limite o stato dinamico non simulato integralmente.';
    if (preg_match('/-m time\b/', $x)) $nt[] = 'Orario: assunto «dentro la finestra» (modulo time).';
    return $ok;
}
function lab46_t_rule(array $f, array $k, array &$nt): bool {
    foreach(['i','o','sport','sports','dport','dports'] as $field){$key=match($field){'sports'=>'sport','dports'=>'dport',default=>$field};if($f[$field]!==''&&$k[$key]==='')$nt[]='Dato del pacchetto mancante: '.$key;}
    if ($f['i'] !== '' && !lab46_t_if($f['i'], $k['i'])) return false; if ($f['o'] !== '' && !lab46_t_if($f['o'], $k['o'])) return false;
    if ($f['s'] !== '' && !lab46_t_ip($f['s'], $k['s'])) return false; if ($f['d'] !== '' && !lab46_t_ip($f['d'], $k['d'])) return false;
    if ($f['p'] !== '') { [$ng, $v] = lab46_t_split($f['p']); $h = $v === 'all' || $v === $k['p'] || (in_array($v,['icmpv6','icmp6','58'],true)&&$k['p']==='ipv6-icmp'); if ($ng ? $h : !$h) return false; }
    foreach ([['sport', 'sport'], ['sports', 'sport'], ['dport', 'dport'], ['dports', 'dport']] as [$a, $b]) if ($f[$a] !== '' && !lab46_t_port($f[$a], $k[$b])) return false;
    if ($f['ports'] !== '') {
        [$neg, $ports] = lab46_t_split($f['ports']);
        if ($k['sport'] === '' || $k['dport'] === '') { $nt[] = 'Porte non specificate: match multiport non valutabile.'; return false; }
        $matches = lab46_t_port($ports, $k['sport']) || lab46_t_port($ports, $k['dport']);
        if ($neg ? $matches : !$matches) return false;
    }
    if ($f['ctstate'] !== '') { [$ng, $v] = lab46_t_split($f['ctstate']); $st = explode(',', $v); $h = in_array($k['state'], $st, true) || (!empty($k['dnat']) && in_array('DNAT', $st, true)); if ($ng ? $h : !$h) return false; }
    return lab46_t_extra($f['extra'], $k, $nt);
}
function lab46_t_policy(array $M, string $t, string $c): string { $ti = tb($M, $t); if ($ti >= 0) foreach ($M[$ti]['items'] as $it) if ($it['t'] === 'chain' && $it['n'] === $c) return $it['p'] === '-' ? 'ACCEPT' : $it['p']; return 'ACCEPT'; }
function lab46_t_chain(array $M, string $t, string $c, array &$k, array &$steps, array &$nt, int $depth = 0, ?int &$budget = null): string {
    if($budget===null)$budget=20000;
    if (count($steps)>2000 || count($nt)>2000 || $depth > 12) {$nt[]='Profondità catena oltre il limite di simulazione.';return 'RETURN';} $ti = tb($M, $t); if ($ti < 0) return 'RETURN'; $n = 0;
    foreach ($M[$ti]['items'] as $it) {
        if (--$budget<0) {$nt[]='Budget di simulazione esaurito.';return 'RETURN';} if ($it['t'] !== 'rule' || rchain($it['r']) !== $c) continue; $n++; if (!$it['on']) continue;
        $raw=$it['r'];$goto=false;
        // Rewrite only an unquoted jump token for the existing parser. Goto
        // returns to the caller of this chain, not to the next rule here.
        preg_match_all('/"[^"]*"|\'[^\']*\'|\S+/',$raw,$tokens);
        foreach($tokens[0] as $idx=>$token){
            if(in_array($token,['-j','--jump','-g','--goto'],true)){
                $goto=in_array($token,['-g','--goto'],true);$tokens[0][$idx]='-j';break;
            }
        }
        $raw=implode(' ',$tokens[0]);
        $f = rule_parse($raw); if (!lab46_t_rule($f, $k, $nt)) continue; $tg = $f['target']; $steps[] = [$t, $c, $n, $it['r']];
        if ($tg === '' || in_array($tg,['LOG','NFLOG','ULOG'],true)) continue; if (in_array($tg, ['ACCEPT', 'DROP', 'REJECT', 'RETURN'], true)) return $tg;
        if ($tg === 'DNAT') {
            $target='';$port='';if(preg_match('/--to-destination (\S+)/',$f['targs'],$m)){
                $target=$m[1];if(preg_match('/^\[([^\]]+)\](?::([0-9]+))?$/D',$target,$v)||preg_match('/^([0-9.]+):([0-9]+)$/D',$target,$v)){$target=$v[1];$port=$v[2]??'';}
            }
            $ip=@inet_pton($target);$old=@inet_pton($k['d']);
            if($ip!==false&&$old!==false&&strlen($ip)===strlen($old)&&($port===''||((int)$port>=1&&(int)$port<=65535))){$k['d']=inet_ntop($ip);if($port!=='')$k['dport']=$port;$k['dnat']=true;}
            else $nt[]='DNAT con destinazione non simulabile.';
            return 'NAT';
        }
        if ($tg === 'REDIRECT') { $k['d'] = $k['local_ip'] ?: $k['d']; $k['dnat'] = true; if (preg_match('/--to-ports? (\d+)/', $f['targs'], $m)) $k['dport'] = $m[1]; return 'NAT'; }
        if ($tg === 'SNAT' || $tg === 'MASQUERADE') { $k['snat'] = $tg === 'SNAT' ? (preg_match('/--to-source ([\d.]+)/', $f['targs'], $m) ? $m[1] : '?') : 'IP dell\'interfaccia di uscita'; return 'NAT'; }
        $declared = false; foreach ($M[$ti]['items'] as $x) if ($x['t'] === 'chain' && $x['n'] === $tg) $declared = true;
        if ($declared) { $v = lab46_t_chain($M, $t, $tg, $k, $steps, $nt, $depth + 1, $budget); if ($v !== 'RETURN'||$goto) return $v; } else { $nt[]='Target non simulato: '.$tg; }
    }
    return 'RETURN';
}
function lab46_trace_packet(array $M, array $P): array {
    $k = ['i' => $P['in'], 'o' => $P['out'], 's' => $P['src'], 'd' => $P['dst'], 'p' => $P['proto'], 'sport' => $P['sport'], 'dport' => $P['dport'], 'state' => $P['state'], 'direction'=>$P['direction']??($P['state']==='NEW'?'ORIGINAL':''), 'mac'=>$P['mac']??'', 'icmp' => $P['icmp'] ?? '', 'hoplimit'=>$P['hoplimit']??'', 'local' => $P['flow'] === 'local', 'dnat' => false, 'local_ip' => $P['local_ip'] ?? ''];
    $steps = []; $nt = ['Simulazione statica: routing, tuple conntrack, flag TCP e stato dei moduli non sono attestati.']; foreach($M as $block){if(($block['k']??'')==='table'&&($block['name']??'')==='security')$nt[]='Tabella security non simulata.';if(($block['k']??'')==='table'&&empty($block['closed']))$nt[]='Tabella senza COMMIT: bozza non verificabile.';} if(tb($M,'filter')<0)$nt[]='Tabella filter assente: esito non verificabile.'; $isNew = $k['state'] === 'NEW'; $verdict = 'ACCEPT'; $where = '';
    $run = function (string $t, string $c) use (&$M, &$k, &$steps, &$nt, &$verdict, &$where) {
        $v = lab46_t_chain($M, $t, $c, $k, $steps, $nt); if ($v === 'DROP' || $v === 'REJECT') { $verdict = $v; $where = "$t/$c"; return false; }
        if ($v === 'RETURN' && tb($M,$t)>=0) { $p = lab46_t_policy($M, $t, $c); $steps[] = [$t, $c, 0, 'policy ' . $p]; if (in_array($p,['DROP','REJECT'],true)) { $verdict = $p; $where = "policy $t/$c"; return false; } }
        return true;
    };
    $stages = $P['flow'] === 'out' ? [['raw', 'OUTPUT'], ['mangle', 'OUTPUT'], ['nat', 'OUTPUT'], ['filter', 'OUTPUT'], ['mangle', 'POSTROUTING'], ['nat', 'POSTROUTING']] : [['raw', 'PREROUTING'], ['mangle', 'PREROUTING'], ['nat', 'PREROUTING']];
    if ($P['flow'] !== 'out') {
        foreach ($stages as [$t, $c]) { if ($t === 'nat' && !$isNew) continue; if (!$run($t, $c)) return compact('verdict', 'where', 'steps', 'nt', 'k');
            if ($t === 'nat' && !empty($k['dnat'])) {if(empty($P['local_ips']))$nt[]='Inventario indirizzi locali mancante dopo DNAT.';$k['local'] = in_array($k['d'], $P['local_ips'] ?? [], true);} }
        $stages = $k['local'] ? [['mangle', 'INPUT'], ['filter', 'INPUT'], ['nat', 'INPUT']] : [['mangle', 'FORWARD'], ['filter', 'FORWARD'], ['mangle', 'POSTROUTING'], ['nat', 'POSTROUTING']];
    }
    foreach ($stages as [$t, $c]) { if ($t === 'nat' && !$isNew) continue; if (!$run($t, $c)) break; }
    return compact('verdict', 'where', 'steps', 'nt', 'k');
}

/** Public simulation input: same-family IP addresses and bounded parameters. */
function lab46_iptm_trace_input(array $query,array $ifaces): array {
    $p=[];foreach(['flow'=>'local','in'=>'','out'=>'','src'=>'','dst'=>'','proto'=>'tcp','sport'=>'','dport'=>'','state'=>'NEW','direction'=>'','mac'=>'','family'=>'4','icmp'=>'','hoplimit'=>''] as $key=>$default){
        $v=$query[$key]??$default;if(!is_string($v)||strlen($v)>100)throw new InvalidArgumentException('Parametro non valido: '.$key);$p[$key]=trim($v);
    }
    if(!in_array($p['flow'],['local','forward','out'],true)||!in_array($p['family'],['4','6'],true)||!in_array($p['proto'],['tcp','udp',$p['family']==='6'?'ipv6-icmp':'icmp'],true)||!in_array($p['state'],['NEW','ESTABLISHED'],true))throw new InvalidArgumentException('Percorso, protocollo o stato non valido.');
    if($p['direction']===''&&$p['state']==='NEW')$p['direction']='ORIGINAL';
    if(!in_array($p['direction'],['','ORIGINAL','REPLY'],true)||($p['state']==='NEW'&&$p['direction']==='REPLY'))throw new InvalidArgumentException('Direzione conntrack non valida.');
    if($p['mac']!==''&&!preg_match('/^(?:[0-9a-f]{2}:){5}[0-9a-f]{2}$/iD',$p['mac']))throw new InvalidArgumentException('MAC di ingresso non valido.');
    $p['mac']=strtolower($p['mac']);
    foreach(['in','out'] as $key)if($p[$key]!==''&&!array_key_exists($p[$key],$ifaces))throw new InvalidArgumentException('Interfaccia non rilevata: '.$key);
    $flag=$p['family']==='6'?FILTER_FLAG_IPV6:FILTER_FLAG_IPV4;
    foreach(['src','dst'] as $key){if(!filter_var($p[$key],FILTER_VALIDATE_IP,$flag))throw new InvalidArgumentException('Indicare indirizzi della famiglia selezionata.');$p[$key]=inet_ntop(inet_pton($p[$key]));}
    if($p['icmp']!==''&&(!preg_match('/^(?:[a-z][a-z-]{0,40}|[0-9]{1,3}(?:\/[0-9]{1,3})?)$/D',$p['icmp'])||!in_array($p['proto'],['icmp','ipv6-icmp'],true)))throw new InvalidArgumentException('Tipo ICMP non valido.');
    if($p['icmp']!==''&&ctype_digit(explode('/',$p['icmp'])[0]))foreach(explode('/',$p['icmp']) as $part)if((int)$part>255)throw new InvalidArgumentException('Tipo o codice ICMP fuori intervallo.');
    if($p['hoplimit']!==''&&($p['family']!=='6'||!ctype_digit($p['hoplimit'])||(int)$p['hoplimit']>255))throw new InvalidArgumentException('Hop limit non valido.');
    foreach(['sport','dport'] as $key)if($p[$key]!==''&&(!ctype_digit($p[$key])||(int)$p[$key]>65535||(int)$p[$key]<1||in_array($p['proto'],['icmp','ipv6-icmp'],true)))throw new InvalidArgumentException('Porta non valida: '.$key);
    $p['local_ips']=[];foreach($ifaces as $addresses)foreach((array)$addresses as $address){$ip=explode('/',(string)$address,2)[0];if(filter_var($ip,FILTER_VALIDATE_IP,$flag))$p['local_ips'][]=inet_ntop(inet_pton($ip));}
    $p['local_ip']=$p['local_ips'][0]??'';
    return $p;
}

/** Static security batch: no packet emission, shell, writes or privileged operations. */
function iptm_security_lab(array $model, array $packet, array $allowed, bool $strictWan): array {
    $cases = [];
    $ports = ['tcp'=>[22,23,53,80,443,445,2375,3306,3389,6379,8080,9090], 'udp'=>[53,51820]];
    foreach ($allowed as $item) {
        [$proto,$port]=explode('/',$item,2);
        $ports[$proto][]=(int)$port;
    }
    foreach ($ports as $proto=>$numbers) foreach (array_unique($numbers) as $port) {
        $p=array_replace($packet,['proto'=>$proto,'sport'=>'49152','dport'=>(string)$port,'state'=>'NEW','direction'=>'ORIGINAL','icmp'=>'','hoplimit'=>'']);
        $cases[]=[strtoupper($proto).' '.$port,$p,in_array($proto.'/'.$port,$allowed,true)?'ACCEPT':'BLOCK'];
    }
    if ($strictWan) {
        // Probe an explicitly allowed service, not only a port already denied.
        // Without an allowed service a block cannot demonstrate anti-spoofing.
        [$probeProto,$probePort]=explode('/',$allowed[0]??'tcp/8080',2);
        $spoof=$packet['family']==='6'?['::1','fc00::1']:['127.0.0.1','10.0.0.1','172.16.0.1','192.168.0.1'];
        foreach ($spoof as $source) {
            $p=array_replace($packet,['src'=>$source,'proto'=>$probeProto,'sport'=>'49152','dport'=>$probePort,'state'=>'NEW','direction'=>'ORIGINAL','icmp'=>'','hoplimit'=>'']);
            $cases[]=['Sorgente non ammessa '.$source,$p,'BLOCK'];
        }
    }
    $rows=[];
    foreach ($cases as [$name,$p,$expected]) {
        $r=lab46_trace_packet($model,$p);
        $verdict=(string)($r['verdict']??'UNKNOWN');
        $notes=array_values(array_unique(array_filter((array)($r['nt']??[]),static fn($n)=>$n!=='Simulazione statica: routing, tuple conntrack, flag TCP e stato dei moduli non sono attestati.')));
        // Missing tables/chains can otherwise be interpreted as ACCEPT by the tracer.
        $idx=tb($model,'filter');
        if($idx<0 || empty($model[$idx]['closed'])) $notes[]='Tabella filter assente o incompleta.';
        else {
            $chain=!empty($r['k']['local'])?'INPUT':'FORWARD';
            $declared=false;
            foreach($model[$idx]['items'] as $entry) if($entry['t']==='chain' && $entry['n']===$chain && in_array($entry['p'],['ACCEPT','DROP'],true)) {$declared=true;break;}
            if(!$declared)$notes[]='Policy della catena '.$chain.' non attestabile.';
        }
        if(str_starts_with($name,'Sorgente non ammessa ')){
            $control=strtoupper($probeProto).' '.$probePort;$positive=false;
            foreach($rows as $previous)if($previous['scenario']===$control&&$previous['verdict']==='ACCEPT'&&$previous['status']==='COERENTE (STATICO)'){$positive=true;break;}
            if(!$allowed||!$positive)$notes[]='Controllo positivo assente o non superato: il blocco non dimostra l’anti-spoofing.';
        }
        if($packet['flow']==='forward' && $packet['in']===$packet['out'])
            $notes[]='Ingresso e uscita coincidono: percorso L3 ipotizzato, isolamento L2 non verificabile.';
        // Never call a dynamic or incomplete result a pass. A possible exposure
        // remains visible even if the simulator reported uncertainty.
        $matches=$expected==='BLOCK'?in_array($verdict,['DROP','REJECT'],true):$verdict==='ACCEPT';
        $status=$notes?'INDETERMINATO':($matches?'COERENTE (STATICO)':'SCOSTAMENTO (STATICO)');
        $rows[]=['scenario'=>$name,'expected'=>$expected,'verdict'=>$verdict,'status'=>$status,'where'=>(string)($r['where']??''),'notes'=>$notes,'possible_exposure'=>$expected==='BLOCK'&&$verdict==='ACCEPT'];
    }
    return $rows;
}

/** Exact destination-port partition only for a deliberately narrow rule subset.
 * A range is a proof about this fixed synthetic tuple, never a network scan.
 */
function iptm_security_lab_intervals(array $model,array $packet,array $allowed): array {
    $bounds=['tcp'=>[1=>true,65536=>true],'udp'=>[1=>true,65536=>true]];
    $rules=0;$chains=0;$tables=0;
    $unknown=static fn($reason)=>['status'=>'INDETERMINATO','reason'=>$reason,'rows'=>[],'covered'=>0];
    $cut=static function(string $proto,int $lo,int $hi)use(&$bounds):void {
        if($lo<0||$hi>65535||$lo>$hi)throw new InvalidArgumentException('Intervallo porte non valido.');
        if($hi<1)return;
        $bounds[$proto][max(1,$lo)]=true;$bounds[$proto][$hi+1]=true;
    };
    foreach($allowed as $item){[$proto,$port]=explode('/',$item,2);$cut($proto,(int)$port,(int)$port);}
    $targets=[];$defined=[];
    foreach($model as $block){
        if(($block['k']??'')!=='table')continue;
        if(empty($block['closed']))return $unknown('Tabella senza COMMIT.');
        if($block['name']==='filter')$tables++;
        foreach($block['items'] as $entry){
            if($entry['t']==='chain'&&$block['name']==='filter'){
                if(isset($defined[$entry['n']]))return $unknown('Catena duplicata.');
                $defined[$entry['n']]=$entry['p'];$chains++;
            }
            if($entry['t']!=='rule'){
                if($entry['t']==='c'&&trim($entry['x'])!==''&&!str_starts_with(ltrim($entry['x']),'#'))return $unknown('Riga non modellata.');
                continue;
            }
            if(empty($entry['on']))continue;
            if($block['name']!=='filter')return $unknown('Regole fuori filter: NAT, raw o mangle non provati per intervalli.');
            if(++$rules>1000)return $unknown('Budget regole superato.');
            // Strict grammar: reject unknown switches, duplicates, quoting,
            // dynamic modules, goto, NAT, logging and variable packet fields.
            $tok=preg_split('/\s+/',trim($entry['r']));$seen=[];$values=[];$neg=false;
            for($i=0;$i<count($tok);$i++){
                $opt=$tok[$i];
                if($opt==='!'){if($neg)return $unknown('Negazione non supportata.');$neg=true;continue;}
                if(!in_array($opt,['-A','-i','-o','-s','-d','-p','--sport','--dport','--sports','--dports','--ports','-m','--ctstate','-j'],true)||!isset($tok[$i+1]))return $unknown('Opzione non modellata: '.$opt);
                $value=$tok[++$i];
                if($opt==='-m'){
                    if($neg||!in_array($value,['tcp','udp','multiport','conntrack'],true)||isset($seen['-m '.$value]))return $unknown('Modulo non modellato: '.$value);
                    $seen['-m '.$value]=true;continue;
                }
                if(isset($seen[$opt])||($neg&&in_array($opt,['-A','-j'],true)))return $unknown('Opzione duplicata o negazione non supportata.');
                $seen[$opt]=true;$values[$opt]=$value;$neg=false;
            }
            if($neg||!isset($values['-A'],$values['-j'])||!preg_match('/^[A-Za-z0-9_.:-]+$/D',$values['-A']))return $unknown('Regola incompleta.');
            foreach(['-i','-o'] as $opt)if(isset($values[$opt])&&!preg_match('/^[A-Za-z0-9_.:-]+\+?$/D',$values[$opt]))return $unknown('Interfaccia non modellata.');
            foreach(['-s','-d'] as $opt)if(isset($values[$opt]))foreach(explode(',',$values[$opt]) as $cidr){
                if(substr_count($cidr,'/')>1)return $unknown('CIDR non valido.');
                [$addr,$prefix]=array_pad(explode('/',$cidr,2),2,null);
                $flag=$packet['family']==='6'?FILTER_FLAG_IPV6:FILTER_FLAG_IPV4;
                if(!filter_var($addr,FILTER_VALIDATE_IP,$flag)||($prefix!==null&&(!ctype_digit($prefix)||(int)$prefix>($packet['family']==='6'?128:32))))return $unknown('CIDR non modellato.');
            }
            if(isset($values['-p'])&&!in_array($values['-p'],['tcp','udp','all','icmp','ipv6-icmp','icmpv6','icmp6'],true))return $unknown('Protocollo non modellato.');
            if(isset($values['--ctstate'])&&(!isset($seen['-m conntrack'])||array_diff(explode(',',$values['--ctstate']),['NEW','ESTABLISHED','RELATED','INVALID','UNTRACKED'])))return $unknown('Stato conntrack non modellato.');
            if(isset($seen['-m conntrack'])&&!isset($values['--ctstate']))return $unknown('Match conntrack incompleto.');
            foreach(['tcp','udp'] as $proto)if(isset($seen['-m '.$proto])&&($values['-p']??'')!==$proto)return $unknown('Modulo protocollo incoerente.');
            if(isset($seen['-m multiport'])&&!isset($values['--ports'])&&!isset($values['--sports'])&&!isset($values['--dports']))return $unknown('Match multiport incompleto.');
            foreach(['--sport','--sports','--dport','--dports','--ports'] as $opt)if(isset($values[$opt])){
                if(!in_array($values['-p']??'',['tcp','udp'],true))return $unknown('Porte senza protocollo TCP/UDP.');
                if(in_array($opt,['--sports','--dports','--ports'],true)&&!isset($seen['-m multiport']))return $unknown('Multiport incompleto.');
                foreach(explode(',',$values[$opt]) as $part){
                    if(!preg_match('/^(?:[0-9]{1,5}|[0-9]{0,5}:[0-9]{0,5})$/D',$part))return $unknown('Intervallo non modellato.');
                    if(str_contains($part,':')){[$a,$b]=explode(':',$part);$lo=$a===''?0:(int)$a;$hi=$b===''?65535:(int)$b;}else $lo=$hi=(int)$part;
                    if($lo>$hi||$hi>65535)return $unknown('Intervallo non valido.');
                    if(!in_array($opt,['--sport','--sports'],true))foreach(['tcp','udp'] as $proto)$cut($proto,$lo,$hi);
                }
            }
            $targets[]=[$values['-A'],$values['-j']];
        }
    }
    if($tables!==1||!isset($defined['INPUT'],$defined['FORWARD'])||$chains>64)return $unknown('Tabella filter o catene non verificabili.');
    foreach($defined as $name=>$policy)if(!in_array($policy,in_array($name,['INPUT','FORWARD','OUTPUT'],true)?['ACCEPT','DROP']:['-'],true))return $unknown('Policy non modellata.');
    foreach($targets as [$chain,$target])if(!isset($defined[$chain])||(!in_array($target,['ACCEPT','DROP','REJECT','RETURN'],true)&&(!isset($defined[$target])||$defined[$target]!=='-')))return $unknown('Target non modellato.');
    if($packet['flow']==='forward'&&$packet['in']===$packet['out'])return $unknown('Percorso L2 non verificabile.');
    $rows=[];$covered=0;
    $num=count($bounds['tcp'])+count($bounds['udp'])-2;
    if($num>256||$num*max(1,$rules)*max(1,$chains)>1500000)return $unknown('Budget intervalli superato; nessun esito completo dichiarato.');
    foreach($bounds as $proto=>$map){
        $points=array_keys($map);sort($points,SORT_NUMERIC);
        for($i=0;$i<count($points)-1;$i++){
            $lo=$points[$i];$hi=$points[$i+1]-1;
            $p=array_replace($packet,['proto'=>$proto,'sport'=>'49152','dport'=>(string)$lo,'state'=>'NEW','direction'=>'ORIGINAL','icmp'=>'','hoplimit'=>'']);
            $r=lab46_trace_packet($model,$p);
            $notes=array_values(array_diff((array)$r['nt'],['Simulazione statica: routing, tuple conntrack, flag TCP e stato dei moduli non sono attestati.']));
            if($notes)return $unknown('Traccia non determinata: '.implode(' · ',array_slice($notes,0,2)));
            $verdict=$r['verdict'];$expected=in_array($proto.'/'.$lo,$allowed,true)?'ACCEPT':'BLOCK';
            $status=($expected==='BLOCK'?in_array($verdict,['DROP','REJECT'],true):$verdict==='ACCEPT')?'COERENTE (STATICO)':'SCOSTAMENTO (STATICO)';
            $rows[]=[$proto,$lo,$hi,$expected,$verdict,$status];$covered+=$hi-$lo+1;
        }
    }
    return ['status'=>'MODELLATO','reason'=>'Tuple fisse, solo sottoinsieme filter supportato; porte sorgente 49152, stato NEW.','rows'=>$rows,'covered'=>$covered];
}

function iptm_security_lab_allowed(string $raw): array {
    if(strlen($raw)>512)throw new InvalidArgumentException('Elenco eccezioni troppo lungo.');
    $out=[];
    foreach(preg_split('/[\s,]+/',trim($raw),-1,PREG_SPLIT_NO_EMPTY) as $item){
        if(!preg_match('~^(tcp|udp)/([1-9][0-9]{0,4})$~D',$item,$m)||(int)$m[2]>65535)throw new InvalidArgumentException('Usare tcp/443 o udp/51820, separati da virgola.');
        $out[]=$m[1].'/'.(int)$m[2];
    }
    $out=array_values(array_unique($out));
    if(count($out)>12)throw new InvalidArgumentException('Massimo 12 eccezioni.');
    return $out;
}
function iptm_security_lab_view(array $interfaces,array $M): void {
    if(($_SESSION['role']??'viewer')!=='admin')return;
    $q=static fn($k,$d='')=>is_string($_GET[$k]??null)?$_GET[$k]:$d;
    $family=$q('batch_family','4');
    $options=[''=>'Seleziona interfaccia'];foreach(array_keys($interfaces) as $name)if($name!=='lo')$options[$name]=$name;
    iptm_view_start('Collaudo sicurezza WAN e transito (statico)','Analisi in sola lettura della bozza: non è una scansione di rete e non certifica il kernel.');
    echo '<form method="get" class="iptm-workspace-form"><input type="hidden" name="p" value="tracer"><input type="hidden" name="batch" value="1"><div class="row">';
    echo '<label class="fl"><span>Famiglia IP</span>'.sel('batch_family',['4'=>'IPv4','6'=>'IPv6'],$family).'</label>';
    echo '<label class="fl"><span>Percorso</span>'.sel('batch_flow',['local'=>'Verso il gateway (INPUT)','forward'=>'Transito tra reti (FORWARD)'],$q('batch_flow','local')).'</label>';
    echo '<label class="fl"><span>Interfaccia di ingresso</span>'.sel('batch_in',$options,$q('batch_in')).'</label>';
    echo '<label class="fl"><span>Interfaccia di uscita (solo transito)</span>'.sel('batch_out',$options,$q('batch_out')).'</label>';
    foreach(['batch_src'=>'IP sorgente rappresentativo','batch_dst'=>'IP destinazione','batch_allowed'=>'Servizi autorizzati (es. udp/51820, tcp/443)'] as $key=>$label)
        echo '<label class="fl"><span>'.h($label).'</span><input name="'.h($key).'" value="'.h($q($key)).'" maxlength="'.($key==='batch_allowed'?512:100).'"'.($key==='batch_allowed'?'':' required').'></label>';
    echo '<label><input type="checkbox" name="batch_strict" value="1"'.($q('batch_strict')==='1'?' checked':'').'> WAN non fidata: anche sorgenti private/ULA non ammesse</label>';
    echo '<label><input type="checkbox" name="batch_intervals" value="1"'.($q('batch_intervals')==='1'?' checked':'').'> Analizza intervalli completi porte TCP/UDP (solo regole supportate)</label>';
    echo '</div><p class="mut">Per INPUT indicare un indirizzo locale dell’interfaccia di ingresso, anche dietro NAT. Per FORWARD indicare due host non locali e le interfacce ipotizzate (es. IoT → LAN, VPN → LAN, LAN → WAN). Le eccezioni definiscono la policy attesa per questo percorso; elenco vuoto = blocco atteso. Ogni direzione va verificata separatamente.</p><button type="submit" class="g">Esegui collaudo statico</button></form>';
    if($q('batch')!=='1'){iptm_view_end();return;}
    try {
        if(!in_array($family,['4','6'],true))throw new InvalidArgumentException('Famiglia non valida.');
        $flow=$q('batch_flow','local');if(!in_array($flow,['local','forward'],true))throw new InvalidArgumentException('Percorso non valido.');
        $in=$q('batch_in');if($in===''||$in==='lo'||!array_key_exists($in,$interfaces))throw new InvalidArgumentException('Selezionare l’interfaccia di ingresso rilevata.');
        $out=$flow==='forward'?$q('batch_out'):'';
        if($flow==='forward'&&($out===''||$out==='lo'||!array_key_exists($out,$interfaces)))throw new InvalidArgumentException('Selezionare l’interfaccia di uscita rilevata.');
        $p=lab46_iptm_trace_input(['family'=>$family,'flow'=>$flow,'in'=>$in,'out'=>$out,'src'=>$q('batch_src'),'dst'=>$q('batch_dst'),'proto'=>'tcp','state'=>'NEW','sport'=>'49152','dport'=>'22'],$interfaces);
        $local=[];foreach((array)$interfaces[$in] as $addr){$ip=explode('/',(string)$addr,2)[0];if(filter_var($ip,FILTER_VALIDATE_IP))$local[]=inet_ntop(inet_pton($ip));}
        if($flow==='local'&&!in_array($p['dst'],$local,true))throw new InvalidArgumentException('La destinazione deve appartenere all’interfaccia di ingresso.');
        if($flow==='forward'&&in_array($p['dst'],$p['local_ips'],true))throw new InvalidArgumentException('Per il transito la destinazione non deve essere locale.');
        if(in_array($p['src'],$p['local_ips'],true)||$p['src']===$p['dst'])throw new InvalidArgumentException('La sorgente deve rappresentare un host distinto non locale.');
        $allowed=iptm_security_lab_allowed($q('batch_allowed'));
        $text=$family==='6'?v6_get():ser($M);
        if(strlen($text)>1048576||substr_count($text,"\n")>6000)throw new RuntimeException('Bozza oltre il limite di analisi.');
        $model=parse_rules($text);$rows=iptm_security_lab($model,$p,$allowed,$q('batch_strict')==='1');
        echo '<p>Impronta SHA-256 della bozza: <code>'.h(hash('sha256',$text)).'</code></p>';
        $table=[];$counts=[];
        foreach($rows as $r){
            $counts[$r['status']]=($counts[$r['status']]??0)+1;
            $notes=$r['notes'];if($r['possible_exposure'])array_unshift($notes,'Possibile esposizione da verificare.');
            $table[]=[$r['scenario'],$r['expected'],$r['verdict'],$r['status'],$r['where'],implode(' · ',array_slice($notes,0,3)).(count($notes)>3?' (+'.(count($notes)-3).')':'')];
        }
        echo '<p>'.h(implode(' · ',array_map(static fn($k,$v)=>$k.': '.$v,array_keys($counts),$counts))).'</p>';
        iptm_view_table(['Scenario','Atteso','Traccia','Esito','Decisione','Limiti'],$table,'Risultati collaudo sicurezza');
        if($q('batch_intervals')==='1'){
            $coverage=iptm_security_lab_intervals($model,$p,$allowed);
            echo '<h3>Copertura porte di destinazione TCP/UDP</h3><p>'.h($coverage['status'].' · '.$coverage['covered'].' / 131070 · '.$coverage['reason']).'</p>';
            if($coverage['rows'])iptm_view_table(['Protocollo','Da','A','Atteso','Traccia','Esito'],$coverage['rows'],'Intervalli di porte');
        }
        echo '<p class="mut">Non verifica listener, IPSet, limiti dinamici, routing reale, servizi IPS/IDS, traffico IPv6 non configurato, o esposizione Internet. Non equivale a un pentest attivo.</p>';
    }catch(Throwable $e){iptm_view_error($e instanceof InvalidArgumentException?$e->getMessage():'Collaudo non disponibile: verificare la bozza.');}
    iptm_view_end();
}
