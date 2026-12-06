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

/** Bounded dual-stack comparison. Decision ranges are indexed by prefix length;
 * a match is only an overlap with a returned decision, not a confirmed ban. */
function iptm_security_network(string $raw): ?array {
    if(strlen($raw)>80)return null;
    [$ip,$bits]=array_pad(explode('/',$raw,2),2,null);
    if(!filter_var($ip,FILTER_VALIDATE_IP))return null;
    $bin=inet_pton($ip);$width=strlen($bin)*8;
    if($bits!==null&&(!preg_match('/^(?:0|[1-9][0-9]{0,2})$/D',$bits)||(int)$bits>$width))return null;
    return [$bin,$bits===null?$width:(int)$bits];
}
function iptm_security_prefix_key(string $bin,int $bits): string {
    $whole=intdiv($bits,8);$rem=$bits%8;
    return bin2hex(substr($bin,0,$whole).($rem?chr(ord($bin[$whole])&(255<<(8-$rem))):''));
}
function iptm_security_overlap_dual(array $alerts,array $decisions): array {
    if(count($alerts)>10000||count($decisions)>20000)throw new RuntimeException('Campione sicurezza oltre il limite.');
    $idx=[];$excluded=0;
    foreach($decisions as $d){
        $n=is_string($d['ip']??null)?iptm_security_network($d['ip']):null;
        if(!$n){$excluded++;continue;}
        [$bin,$bits]=$n;$width=strlen($bin)*8;
        $key=iptm_security_prefix_key($bin,$bits);
        $idx[$width][$bits][$key]=($idx[$width][$bits][$key]??0)+1;
    }
    $counts=[];
    foreach($alerts as $a){
        $ip=$a['src']??null;
        if(!is_string($ip)||!filter_var($ip,FILTER_VALIDATE_IP))continue;
        $ip=inet_ntop(inet_pton($ip));$counts[$ip]=($counts[$ip]??0)+1;
    }
    $rows=[];
    foreach($counts as $ip=>$count){
        $bin=inet_pton($ip);$width=strlen($bin)*8;$matches=0;
        foreach($idx[$width]??[] as $bits=>$keys)$matches+=$keys[iptm_security_prefix_key($bin,(int)$bits)]??0;
        if($matches)$rows[]=[$ip,$count,$matches];
    }
    usort($rows,static fn($a,$b)=>($b[1]<=>$a[1])?:($b[2]<=>$a[2])?:strcmp($a[0],$b[0]));
    return ['total'=>count($rows),'rows'=>array_slice($rows,0,50),'excluded'=>$excluded];
}

/** User-triggered observations, not proof of device presence or identity.
 * No names, vendor strings, or payloads are persisted. */
function iptm_device_observation(array $rows,int $at): array {
    if($at<1||count($rows)>1000)throw new RuntimeException('Campione dispositivi oltre il limite.');
    $items=[];
    foreach($rows as $r){
        $mac=$r['mac']??null;
        if(!is_string($mac)||!preg_match('/^(?:[0-9a-f]{2}:){5}[0-9a-f]{2}$/D',$mac)||$mac==='00:00:00:00:00:00'||(hexdec(substr($mac,0,2))&1))continue;
        $ips=$r['ips']??[];
        if(!is_array($ips)||count($ips)>64)throw new RuntimeException('Troppi indirizzi per dispositivo.');
        foreach($ips as $ip){
            if(!is_string($ip)||!filter_var($ip,FILTER_VALIDATE_IP))continue;
            $bin=inet_pton($ip);
            // Link-local IPv6 cannot be compared without an interface scope.
            if(strlen($bin)===16&&ord($bin[0])===0xfe&&(ord($bin[1])&0xc0)===0x80)continue;
            $items[$mac][inet_ntop($bin)]=true;
        }
    }
    $out=[];ksort($items,SORT_STRING);
    foreach($items as $mac=>$set){$ips=array_keys($set);sort($ips,SORT_STRING);$out[$mac]=$ips;}
    return ['at'=>$at,'items'=>$out];
}
function iptm_device_history_decode(string $raw): array {
    if(strlen($raw)>2097152)throw new RuntimeException('Storico troppo grande.');
    $h=json_decode($raw,true,32,JSON_THROW_ON_ERROR);
    if(!is_array($h)||!array_is_list($h)||count($h)>12)throw new RuntimeException('Storico non valido.');
    $last=0;
    foreach($h as $s){
        if(!is_array($s)||!is_int($s['at']??null)||$s['at']<=$last||!is_array($s['items']??null)||count($s['items'])>1000)throw new RuntimeException('Campione non valido.');
        $rows=[];foreach($s['items'] as $mac=>$ips){if(!is_array($ips)||!array_is_list($ips)||!$ips)throw new RuntimeException('Indirizzi non validi.');$rows[]=['mac'=>$mac,'ips'=>$ips];}
        if(iptm_device_observation($rows,$s['at'])!==$s)throw new RuntimeException('Campione non canonico.');
        $last=$s['at'];
    }
    return $h;
}
function iptm_device_changes(array $a,array $b): array {
    if($a['at']>=$b['at'])throw new RuntimeException('Ordine campioni non valido.');
    $rows=[];$keys=array_unique(array_merge(array_keys($a['items']),array_keys($b['items'])));sort($keys,SORT_STRING);
    foreach($keys as $mac){
        $old=$a['items'][$mac]??[];$new=$b['items'][$mac]??[];
        if($old===$new)continue;
        $rows[]=[$mac,implode(', ',$old),implode(', ',$new),!$old?'Nuova osservazione':(!$new?'Non osservato nel secondo campione':'Indirizzi variati')];
    }
    return ['total'=>count($rows),'rows'=>array_slice($rows,0,100)];
}
function iptm_device_history_read(): array {
    return iptm_device_history_decode(iptm_read_local_state(DATA_DIR.'/device-observations.json',2097152)??'[]');
}
function iptm_device_history_write(bool $clear=false): void {
    $lock=iptm_identity_lock(DATA_DIR.'/device-observations.lock');
    try{
        $h=[];
        if(!$clear){
            $h=iptm_device_history_read();$now=time();$last=$h?end($h):null;
            if($last&&$now-$last['at']<300)throw new RuntimeException('Intervallo minimo 5 minuti.');
            $inventory=iptm_security_read('mac-inventory');
            if(($inventory['ok']??false)!==true||!is_array($inventory['devices']??null))throw new RuntimeException('Inventario non disponibile.');
            $rows=iptm_devices_unified($inventory['devices'],[],[]);
            $sample=iptm_device_observation($rows,$now);
            if(!$sample['items'])throw new RuntimeException('Nessuna associazione IP/MAC valida: campione non registrato.');
            $h=array_values(array_filter($h,static fn($s)=>$s['at']>$now-604800));
            $h[]=$sample;$h=array_slice($h,-12);
        }
        $json=json_encode($h,JSON_THROW_ON_ERROR);
        if(strlen($json)>2097152||!atomic_data_write(DATA_DIR.'/device-observations.json',$json,0600))throw new RuntimeException('Archivio non aggiornato.');
    }finally{flock($lock,LOCK_UN);fclose($lock);}
}

/** Inspect both conntrack tuples independently from the legacy API parser.
 * Missing accounting remains unknown, never zero. No payload or persistent data. */
function iptm_flow_tuple_observations(string $raw,string $filter=''): array {
    if(strlen($raw)>4194304||substr_count($raw,"\n")>20000)throw new RuntimeException('Campione flussi oltre il limite.');
    if($filter!==''&&!filter_var($filter,FILTER_VALIDATE_IP))throw new InvalidArgumentException('Filtro IP non valido.');
    $wanted=$filter===''?null:inet_pton($filter);$rows=[];$valid=0;$matched=0;$unknown=0;$translated=0;$skipped=0;
    foreach(explode("\n",$raw) as $line){
        $line=trim($line);if($line==='')continue;
        if(!preg_match('/^(?:(?:ipv4|ipv6)\s+\d+\s+)?(tcp|udp)\s+\d+\s+\d+\s+(.*)$/D',$line,$m))continue;
        preg_match_all('/(?:^|\s)(src|dst|sport|dport|bytes|packets)=(\S+)/',$m[2],$kv,PREG_SET_ORDER);
        $tuples=[];$i=-1;$bad=false;
        foreach($kv as $pair){
            if($pair[1]==='src'){$i++;$tuples[$i]=[];}
            if($i<0||$i>1||isset($tuples[$i][$pair[1]])){$bad=true;break;}
            $tuples[$i][$pair[1]]=$pair[2];
        }
        if($bad||count($tuples)!==2){$skipped++;continue;}
        $width=null;
        foreach($tuples as &$t){
            foreach(['src','dst'] as $k){
                if(!filter_var($t[$k]??'',FILTER_VALIDATE_IP)){$bad=true;break;}
                $packed=inet_pton($t[$k]);$width??=strlen($packed);
                if(strlen($packed)!==$width){$bad=true;break;}
                $t[$k]=inet_ntop($packed);
            }
            foreach(['sport','dport'] as $k){
                if(!isset($t[$k])||!preg_match('/^[0-9]{1,5}$/D',$t[$k])||(int)$t[$k]>65535){$bad=true;break;}
                $t[$k]=(int)$t[$k];
            }
            foreach(['bytes','packets'] as $k){
                if(!isset($t[$k])){$t[$k]=null;continue;}
                $v=$t[$k];if(!ctype_digit($v)||strlen($v)>20){$bad=true;break;}
                // Keep exact decimal counters as strings, without float rounding.
                $t[$k]=ltrim($v,'0')?:'0';
            }
        }
        unset($t);
        if($bad){$skipped++;continue;}
        $valid++;[$a,$b]=$tuples;
        if($wanted!==null&&!in_array($wanted,array_map('inet_pton',[$a['src'],$a['dst'],$b['src'],$b['dst']]),true))continue;
        $matched++;
        $snat=$a['src']!==$b['dst']||$a['sport']!==$b['dport'];
        $dnat=$a['dst']!==$b['src']||$a['dport']!==$b['sport'];
        $label=$snat?($dnat?'Sorgente + destinazione':'Sorgente') : ($dnat?'Destinazione':'Nessuna differenza');
        if($snat||$dnat)$translated++;
        if($a['bytes']===null||$b['bytes']===null)$unknown++;
        if(count($rows)<100){
            $endpoint=static fn(array $t,string $side):string=>(str_contains($t[$side],':')?'['.$t[$side].']':$t[$side]).':'.$t[$side==='src'?'sport':'dport'];
            $rows[]=[$m[1],$endpoint($a,'src'),$endpoint($a,'dst'),$endpoint($b,'src'),$endpoint($b,'dst'),$label,$a['bytes']??'N/D',$b['bytes']??'N/D'];
        }
    }
    return ['valid'=>$valid,'matched'=>$matched,'translated'=>$translated,'unknown'=>$unknown,'skipped'=>$skipped,'rows'=>$rows];
}

function iptm_auto_device_interface(): string {
    $v=iptm_read_local_state(DATA_DIR.'/auto-device-interface',32,true);
    if($v===null||$v==='')return '';
    if(!preg_match('/^[A-Za-z0-9][A-Za-z0-9_.-]{0,14}$/D',$v)||$v==='lo')throw new RuntimeException('Interfaccia storico non valida.');
    return $v;
}
function iptm_auto_device_config(string $iface): void {
    $lock=iptm_identity_lock(DATA_DIR.'/auto-device-observations.json.lock',6.0);
    try{
        if($iface!==''){
            $S=S_get();$lan=(string)($S['lan_if']??'');
            if(!iptm_policy_interface($iface)||$iface!==$lan||$iface===($S['wan_if']??'')||!isset(sys_ifaces()[$iface]))throw new RuntimeException('Selezionare la LAN dedicata configurata.');
        }
        // Stop collection before clearing, even if a subsequent write fails.
        if(!atomic_data_write(DATA_DIR.'/auto-device-interface','',0600))throw new RuntimeException('Disattivazione non riuscita.');
        if(!atomic_data_write(DATA_DIR.'/auto-device-observations.json','[]',0600))throw new RuntimeException('Disattivato; cancellazione storico non riuscita.');
        if($iface!==''&&!atomic_data_write(DATA_DIR.'/auto-device-interface',$iface,0600))throw new RuntimeException('Storico cancellato; attivazione non riuscita.');
    }finally{flock($lock,LOCK_UN);fclose($lock);}
}
function iptm_auto_device_history(string $raw): array {
    if(strlen($raw)>2097152)throw new RuntimeException('Storico troppo grande.');
    $h=json_decode($raw,true,32,JSON_THROW_ON_ERROR);
    if(!is_array($h)||!array_is_list($h)||count($h)>24)throw new RuntimeException('Storico non valido.');
    $last=0;
    foreach($h as $s){
        if(!is_array($s)||!is_int($s['at']??null)||$s['at']<=$last||!is_array($s['items']??null)||count($s['items'])>1000)throw new RuntimeException('Campione non valido.');
        $rows=[];foreach($s['items'] as $mac=>$ips){if(!is_array($ips)||!array_is_list($ips)||!$ips)throw new RuntimeException('Indirizzi non validi.');$rows[]=['mac'=>$mac,'ips'=>$ips];}
        if(iptm_device_observation($rows,$s['at'])!==$s)throw new RuntimeException('Campione non canonico.');
        $last=$s['at'];
    }
    return $h;
}

/** Exact unsigned 64-bit decimal -> network byte order, without float casts. */
function iptm_ipfix_u64(string $s): ?string {
    if(!preg_match('/^[0-9]{1,20}$/D',$s))return null;
    $b=array_fill(0,8,0);
    foreach(str_split($s) as $digit){
        $carry=(int)$digit;
        for($i=7;$i>=0;$i--){$v=$b[$i]*10+$carry;$b[$i]=$v&255;$carry=intdiv($v,256);}
        if($carry)return null;
    }
    return pack('C*',...$b);
}
function iptm_ipfix_set(int $id,string $payload): string {
    $payload.=str_repeat("\0",(4-strlen($payload)%4)%4);
    if(strlen($payload)>65531)throw new RuntimeException('IPFIX: set troppo grande.');
    return pack('nn',$id,4+strlen($payload)).$payload;
}
function iptm_ipfix_message(string $set,int $at,int $seq,int $domain): string {
    return pack('nnNNN',10,16+strlen($set),$at,$seq,$domain).$set;
}
/** RFC 7011 snapshot of original TCP/UDP conntrack tuples.
 * Not delta counters, completed flows, or a continuous exporter/collector.
 * Separate templates omit accounting fields when the kernel omits them. */
function iptm_ipfix_snapshot(string $raw,int $at,int $domain=1): array {
    if(strlen($raw)>4194304||substr_count($raw,"\n")>20000||$at<1||$at>4294967295||$domain<1||$domain>4294967295)throw new RuntimeException('IPFIX: input fuori limite.');
    if($raw!==''&&!str_ends_with($raw,"\n"))throw new RuntimeException('IPFIX: campione incompleto.');
    $templates=[
        256=>[[8,4],[12,4],[7,2],[11,2],[4,1],[322,4],[85,8],[86,8]],
        257=>[[27,16],[28,16],[7,2],[11,2],[4,1],[322,4],[85,8],[86,8]],
        258=>[[8,4],[12,4],[7,2],[11,2],[4,1],[322,4]],
        259=>[[27,16],[28,16],[7,2],[11,2],[4,1],[322,4]]
    ];
    $groups=array_fill_keys(array_keys($templates),[]);$count=0;$missing=0;$excluded=0;
    foreach(explode("\n",$raw) as $line){
        if(!preg_match('/^(?:(?:ipv4|ipv6)\s+\d+\s+)?(tcp|udp)\s+(\d+)\s+\d+\s+(.*)$/D',trim($line),$m))continue;
        $proto=$m[1]==='tcp'?6:17;
        if((int)$m[2]!==$proto){$excluded++;continue;}
        preg_match_all('/(?:^|\s)(src|dst|sport|dport|bytes|packets)=(\S+)/',$m[3],$kv,PREG_SET_ORDER);
        $t=[];$seenSrc=0;$bad=false;
        foreach($kv as $pair){
            if($pair[1]==='src'&&++$seenSrc===2)break;
            if($seenSrc!==1||isset($t[$pair[1]])){$bad=true;break;}
            $t[$pair[1]]=$pair[2];
        }
        if($bad||$seenSrc!==2||!filter_var($t['src']??'',FILTER_VALIDATE_IP)||!filter_var($t['dst']??'',FILTER_VALIDATE_IP)){$excluded++;continue;}
        $src=inet_pton($t['src']);$dst=inet_pton($t['dst']);
        if(strlen($src)!==strlen($dst)){$excluded++;continue;}
        foreach(['sport','dport'] as $k)if(!preg_match('/^[0-9]{1,5}$/D',$t[$k]??'')||(int)$t[$k]>65535)$bad=true;
        if($bad){$excluded++;continue;}
        $oct=isset($t['bytes'])?iptm_ipfix_u64($t['bytes']):null;
        $packets=isset($t['packets'])?iptm_ipfix_u64($t['packets']):null;
        // Invalid counters are not treated as missing or zero.
        if((isset($t['bytes'])&&$oct===null)||(isset($t['packets'])&&$packets===null)){$excluded++;continue;}
        $id=strlen($src)===4?256:257;
        $record=$src.$dst.pack('nnCN',(int)$t['sport'],(int)$t['dport'],$proto,$at);
        if($oct!==null&&$packets!==null)$record.=$oct.$packets;
        else{$id+=2;$missing++;}
        $groups[$id][]=$record;$count++;
    }
    $templateBytes='';
    foreach($templates as $id=>$fields){
        $templateBytes.=pack('nn',$id,count($fields));
        foreach($fields as [$ie,$len])$templateBytes.=pack('nn',$ie,$len);
    }
    $out=iptm_ipfix_message(iptm_ipfix_set(2,$templateBytes),$at,0,$domain);$seq=0;
    foreach($groups as $id=>$records){
        if(!$records)continue;
        $limit=intdiv(1350,strlen($records[0]));
        foreach(array_chunk($records,$limit) as $chunk){
            $out.=iptm_ipfix_message(iptm_ipfix_set($id,implode('',$chunk)),$at,$seq,$domain);
            $seq+=count($chunk);
        }
    }
    return ['data'=>$out,'records'=>$count,'missing_accounting'=>$missing,'excluded'=>$excluded];
}

/** Read-only evidence for one IP. A set hit is not proof of a blocked packet. */
function iptm_cs_kernel_evidence(string $ip,array $sets,string $dump,callable $probe): array {
    if(!filter_var($ip,FILTER_VALIDATE_IP)||count($sets)>512)throw new InvalidArgumentException('Indirizzo o inventario non valido.');
    $ip=inet_ntop(inet_pton($ip));$v6=str_contains($ip,':');$prefix=$v6?'crowdsec6-blacklists':'crowdsec-blacklists';
    $index=iptm46_index($dump);$filter=$index['filter'];$rows=[];$eligible=[];
    foreach($sets as $name=>$set){
        if(!is_string($name)||strlen($name)>31||!preg_match('/^'.preg_quote($prefix,'/').'(?:-[A-Za-z0-9_.]+)?$/D',$name)||!is_array($set))continue;
        if(($set['family']??'')!==($v6?'inet6':'inet')||!in_array($set['type']??'',['hash:ip','hash:net'],true))continue;
        $eligible[$name]=true;
    }
    if(count($eligible)>8)throw new RuntimeException('Troppi set per una verifica sincrona.');
    foreach($eligible as $name=>$_){
        $chains=[];
        foreach($filter as $chain=>$data)foreach($data['rules'] as $rule){
            if(preg_match('/^-A '.preg_quote($chain,'/').' -m set --match-set '.preg_quote($name,'/').' src -j (?:DROP|REJECT)$/D',$rule))$chains[$chain]=true;
        }
        $membership=$probe($name,$ip);
        $rows[]=[$name,$membership===true?'Presente':'Non confermata',$chains?implode(', ',array_keys($chains)):'Nessuna regola diretta esatta rilevata'];
    }
    return $rows;
}
