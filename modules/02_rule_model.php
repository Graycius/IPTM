<?php
// ===================== MODELLO (parse / serializza) =====================
function parse_rules(string $txt): array {
    static $memo = []; $mk = hash('sha256',$txt); if (isset($memo[$mk])) return $memo[$mk];
    // Avoid retaining several large models in the request cache.
    if (strlen($txt)>262144) return parse_rules_raw($txt);
    if (count($memo)>=4) array_shift($memo);
    return $memo[$mk] = parse_rules_raw($txt);
}

/** Draft metadata only; never inject matches/comments into kernel rule syntax. */
function iptm_rule_uuid_valid(mixed $v): bool {
    return is_string($v)&&preg_match('/^[0-9a-f]{8}-[0-9a-f]{4}-[45][0-9a-f]{3}-[89ab][0-9a-f]{3}-[0-9a-f]{12}$/D',$v)===1;
}
function iptm_rule_uuid_new(): string {
    $b=random_bytes(16);$b[6]=chr((ord($b[6])&15)|64);$b[8]=chr((ord($b[8])&63)|128);
    $h=bin2hex($b);return substr($h,0,8).'-'.substr($h,8,4).'-'.substr($h,12,4).'-'.substr($h,16,4).'-'.substr($h,20);
}

/** UUID v5 names an exact expansion, not a mutable logical policy. */
function iptm_generated_rule_uuid(string $family,string $table,string $section,string $raw,int $occurrence): string {
    $namespace=hex2bin('8dc28e9a1f2c4cb79d28b18ab5b9c9b0');
    $name=json_encode([$family,$table,$section,$raw,$occurrence],JSON_UNESCAPED_SLASHES|JSON_THROW_ON_ERROR);
    $bytes=substr(sha1($namespace.$name,true),0,16);
    $bytes[6]=chr((ord($bytes[6])&15)|80);$bytes[8]=chr((ord($bytes[8])&63)|128);
    $h=bin2hex($bytes);return substr($h,0,8).'-'.substr($h,8,4).'-'.substr($h,12,4).'-'.substr($h,16,4).'-'.substr($h,20);
}
function iptm_assign_generated_rule_ids(array &$model,string $family='4',bool $all=false): void {
    $counts=[];
    foreach($model as &$table){
        if(($table['k']??'')!=='table')continue;
        $section='';
        foreach($table['items'] as &$item){
            if($item['t']==='c'){
                if(preg_match('/^# >>> IPTM:(\S+)/',$item['x'],$m))$section=$m[1];
                elseif(str_starts_with($item['x'],'# <<< IPTM:'))$section='';
                continue;
            }
            if($item['t']!=='rule'||(!$all&&$section===''))continue;
            $scope=$section===''?'ipv6-generated':$section;
            $key=hash('sha256',json_encode([$family,$table['name'],$scope,$item['r']],JSON_THROW_ON_ERROR));
            $counts[$key]=($counts[$key]??0)+1;
            $item['uuid']=iptm_generated_rule_uuid($family,$table['name'],$scope,$item['r'],$counts[$key]);
        }unset($item);
    }unset($table);
}
/** Preserve every non-rule line byte-for-byte; annotate only complete generated rules. */
function iptm_ipv6_generated_metadata(string $text): string {
    $table='';$counts=[];$out=[];
    foreach(explode("\n",$text) as $line){
        if(preg_match('/^\*([a-z0-9_]+)$/D',$line,$m))$table=$m[1];
        elseif($line==='COMMIT')$table='';
        elseif(str_starts_with($line,'# IPTM-RULE-ID:'))continue;
        elseif($table!==''&&preg_match('/^-A [A-Za-z0-9_.:-]{1,28}(?: .+)?$/D',$line)){
            $key=hash('sha256',$table."\0".$line);$counts[$key]=($counts[$key]??0)+1;
            $out[]='# IPTM-RULE-ID: '.iptm_generated_rule_uuid('6',$table,'ipv6-generated',$line,$counts[$key]);
        }
        $out[]=$line;
    }
    return implode("\n",$out);
}

function iptm_assign_manual_rule_ids(array &$model): void {
    iptm_assign_generated_rule_ids($model);
    $used=[];
    foreach($model as &$table){
        if(($table['k']??'')!=='table')continue;
        $region=false;
        foreach($table['items'] as &$item){
            if($item['t']==='c'){
                if(str_starts_with($item['x'],'# >>> IPTM:'))$region=true;
                elseif(str_starts_with($item['x'],'# <<< IPTM:'))$region=false;
                continue;
            }
            if($item['t']!=='rule')continue;
            if($region){continue;}
            $id=$item['uuid']??null;
            if(!iptm_rule_uuid_valid($id)||$id[14]!=='4'||isset($used[$id])){
                do{$id=iptm_rule_uuid_new();}while(isset($used[$id]));
                $item['uuid']=$id;
            }
            $used[$id]=true;
        }unset($item);
    }unset($table);
}
/** Keep valid UUID metadata only when directly adjacent to a surviving active
 * rule. Disabled legacy rules and orphan markers are removed as before. */
function iptm_import_without_legacy_comments(string $draft): array {
    $removed=0;$clean=[];$seen=[];
    $lines=preg_split('/(?<=\n)|(?<=\r)(?!\n)/',$draft);
    if(!is_array($lines))throw new RuntimeException('Pulizia commenti importati non riuscita');
    foreach($lines as $i=>$line){
        if(!preg_match('/^[ \t]*#/',$line)){$clean[]=$line;continue;}
        if(preg_match('/^[ \t]*#[ \t]*(?:>>>|<<<)[ \t]+IPTM:/',$line)){$clean[]=$line;continue;}
        if(preg_match('/^# IPTM-RULE-ID: ([0-9a-f-]{36})[\r\n]*$/D',$line,$m)&&iptm_rule_uuid_valid($m[1])&&!isset($seen[$m[1]])&&preg_match('/^[ \t]*(?:\[\d+:\d+\][ \t]+)?-A[ \t]+/',$lines[$i+1]??'')){
            $seen[$m[1]]=true;$clean[]=$line;continue;
        }
        $removed++;
    }
    return ['draft'=>implode('',$clean),'removed'=>$removed];
}

function parse_rules_raw(string $txt): array {
    $out = []; $text = []; $cur = null; $pendingId=null; $used=[];
    foreach (preg_split('/\r?\n/', $txt) as $ln) {
        $t = trim($ln);
        if ($cur === null) {
            if (preg_match('/^\*(\w+)$/', $t, $m)) { if ($text) { $out[] = ['k' => 'text', 'lines' => $text]; $text = []; } $cur = ['k' => 'table', 'name' => $m[1], 'items' => [], 'closed' => false]; }
            else $text[] = $ln;
            continue;
        }
        if ($t === 'COMMIT') { $pendingId=null; $cur['closed'] = true; $out[] = $cur; $cur = null; continue; }
        if(str_starts_with($t,'# IPTM-RULE-ID:')){
            $candidate=trim(substr($t,strlen('# IPTM-RULE-ID:')));
            $pendingId=iptm_rule_uuid_valid($candidate)&&!isset($used[$candidate])?$candidate:null;
            continue;
        }
        $id=$pendingId;$pendingId=null;
        if (preg_match('/^:(\S+)\s+(\S+)\s+\[\d+:\d+\]$/D', $t, $m)) $cur['items'][] = ['t' => 'chain', 'n' => $m[1], 'p' => $m[2]];
        elseif (preg_match('/^(?:\[\d+:\d+\]\s*)?(-A\s.+)$/', $t, $m)||preg_match('/^#\s?(-A\s.+)$/', $t, $m)){
            $item=['t'=>'rule','r'=>$m[1],'on'=>!str_starts_with($t,'#')];
            if($id!==null){$item['uuid']=$id;$used[$id]=true;}
            $cur['items'][]=$item;
        }
        else $cur['items'][] = ['t' => 'c', 'x' => $ln];
    }
    if ($cur !== null) $out[] = $cur;
    if ($text) $out[] = ['k' => 'text', 'lines' => $text];
    return $out;
}
function ser(array $m): string {
    iptm_assign_generated_rule_ids($m);
    $L = []; $seen=[];
    foreach ($m as $b) {
        if ($b['k'] === 'text') { foreach ($b['lines'] as $l) $L[] = $l; continue; }
        $L[] = '*' . $b['name'];
        foreach ($b['items'] as $it) {
            if ($it['t'] === 'chain') $L[] = ':' . $it['n'] . ' ' . $it['p'] . ' [0:0]';
            elseif ($it['t'] === 'rule') {
                $id=$it['uuid']??null;
                if(iptm_rule_uuid_valid($id)&&!isset($seen[$id])){$L[]='# IPTM-RULE-ID: '.$id;$seen[$id]=true;}
                $L[] = ($it['on'] ? '' : '# ') . $it['r'];
            }
            else $L[] = $it['x'];
        }
        $L[] = 'COMMIT';
    }
    return rtrim(implode("\n", $L)) . "\n";
}
function tb(array $m, string $n): int { foreach ($m as $k => $b) if ($b['k'] === 'table' && $b['name'] === $n) return $k; return -1; }
function rchain(string $r): string { return preg_match('/^-A\s+(\S+)/', $r, $m) ? $m[1] : ''; }
function chain_rules(array $items, string $ch): array {
    $o = []; foreach ($items as $i => $it) if ($it['t'] === 'rule' && rchain($it['r']) === $ch) $o[] = $i; return $o;
}
function chain_ok(string $table, array $items, string $ch): bool {
    if (in_array($ch, BUILTIN[$table] ?? [], true)) return true;
    foreach ($items as $it) if ($it['t'] === 'chain' && $it['n'] === $ch) return true;
    return false;
}

// regola <-> campi
function rule_parse(string $r): array {
    $f = ['chain' => '', 'i' => '', 'o' => '', 's' => '', 'd' => '', 'p' => '', 'sport' => '', 'dport' => '', 'sports' => '', 'dports' => '', 'ports' => '', 'ctstate' => '', 'extra' => '', 'target' => '', 'targs' => ''];
    preg_match_all('/"[^"]*"|\'[^\']*\'|\S+/', $r, $m); $t = $m[0]; $n = count($t); $ex = []; $neg = false;
    $map = ['-i' => 'i', '--in-interface' => 'i', '-o' => 'o', '--out-interface' => 'o', '-s' => 's', '--source' => 's', '--src' => 's', '-d' => 'd', '--destination' => 'd', '--dst' => 'd',
        '-p' => 'p', '--protocol' => 'p', '--sport' => 'sport', '--source-port' => 'sport', '--dport' => 'dport', '--destination-port' => 'dport',
        '--sports' => 'sports', '--source-ports' => 'sports', '--dports' => 'dports', '--destination-ports' => 'dports', '--ports' => 'ports', '--ctstate' => 'ctstate'];
    for ($k = 0; $k < $n; $k++) {
        $x = $t[$k];
        if ($x === '!') { $neg = true; continue; }
        if ($x === '-A') { $f['chain'] = $t[++$k] ?? ''; continue; }
        if ($x === '-j') { $f['target'] = $t[++$k] ?? ''; $f['targs'] = implode(' ', array_slice($t, $k + 1)); break; }
        if ($x === '-m' && isset($t[$k + 1]) && in_array($t[$k + 1], ['multiport', 'conntrack'], true)) {
            $j = $k + 2; if (($t[$j] ?? '') === '!') $j++;
            $o = $t[$j] ?? '';
            $okopt = $t[$k + 1] === 'multiport' ? in_array($o, ['--dports', '--sports', '--ports', '--destination-ports', '--source-ports'], true) : $o === '--ctstate';
            if ($okopt) { $k++; continue; }
        }
        if (isset($map[$x])) { $v = $t[++$k] ?? ''; $f[$map[$x]] = ($neg ? '! ' : '') . $v; $neg = false; continue; }
        if ($neg) { $ex[] = '!'; $neg = false; }
        $ex[] = $x;
    }
    $f['extra'] = implode(' ', $ex);
    return $f;
}
function rule_build(array $f): string {
    $o = ['-A ' . $f['chain']];
    $add = function ($opt, $v) use (&$o) {
        $v = trim((string)$v); if ($v === '') return;
        if ($v[0] === '!') { $o[] = '!'; $v = ltrim(substr($v, 1)); }
        $o[] = $opt; $o[] = $v;
    };
    $add('-i', $f['i']); $add('-o', $f['o']); $add('-s', $f['s']); $add('-d', $f['d']); $add('-p', $f['p']);
    $add('--sport', $f['sport']); $add('--dport', $f['dport']);
    if (trim($f['sports'] . $f['dports'] . $f['ports']) !== '') { $o[] = '-m multiport'; $add('--sports', $f['sports']); $add('--dports', $f['dports']); $add('--ports', $f['ports']); }
    if (trim($f['ctstate']) !== '') { $o[] = '-m conntrack'; $add('--ctstate', $f['ctstate']); }
    if (trim($f['extra']) !== '') $o[] = trim($f['extra']);
    if (trim($f['target']) !== '') $o[] = trim('-j ' . trim($f['target']) . ' ' . trim($f['targs']));
    return implode(' ', $o);
}
function nt(string $v): string { return $v !== '' && $v[0] === '!' ? 'tutto tranne ' . trim(substr($v, 1)) : $v; }
function act_label(string $tg): array {
    $A = ['ACCEPT' => 'ACCETTA', 'DROP' => 'SCARTA', 'REJECT' => 'RIFIUTA', 'LOG' => 'REGISTRA LOG', 'RETURN' => 'RITORNA', 'DNAT' => 'DNAT', 'SNAT' => 'SNAT', 'MASQUERADE' => 'MASCHERA', 'REDIRECT' => 'REDIRECT', 'TCPMSS' => 'TCPMSS', 'NOTRACK' => 'NOTRACK'];
    if ($tg === '') return ['conta', 'NESSUNA AZIONE'];
    return isset($A[$tg]) ? [$tg, $A[$tg]] : ['jump', 'SALTA A ' . $tg];
}
function describe(array $f): string {
    $w = [];
    if ($f['p'] !== '') $w[] = 'proto ' . strtoupper(nt($f['p']));
    if ($f['i'] !== '') $w[] = 'entra da ' . nt($f['i']);
    if ($f['o'] !== '') $w[] = 'esce da ' . nt($f['o']);
    if ($f['s'] !== '') $w[] = 'da ' . nt($f['s']);
    if ($f['d'] !== '') $w[] = 'verso ' . nt($f['d']);
    if ($f['sport'] !== '') $w[] = 'porta origine ' . nt($f['sport']);
    if ($f['dport'] !== '') $w[] = 'porta dest. ' . nt($f['dport']);
    if ($f['sports'] !== '') $w[] = 'porte origine ' . nt($f['sports']);
    if ($f['dports'] !== '') $w[] = 'porte dest. ' . nt($f['dports']);
    if ($f['ports'] !== '') $w[] = 'porte ' . nt($f['ports']);
    if ($f['ctstate'] !== '') $w[] = 'stato ' . nt($f['ctstate']);
    if ($f['extra'] !== '') $w[] = '+ ' . (strlen($f['extra']) > 70 ? substr($f['extra'], 0, 70) . '…' : $f['extra']);
    $s = $w ? implode(' · ', $w) : 'qualsiasi pacchetto';
    if ($f['targs'] !== '') $s .= '  → ' . (strlen($f['targs']) > 50 ? substr($f['targs'], 0, 50) . '…' : $f['targs']);
    return $s;
}
function catchall(array $f): bool {
    foreach (['i', 'o', 's', 'd', 'p', 'sport', 'dport', 'sports', 'dports', 'ports', 'ctstate', 'extra'] as $k) if ($f[$k] !== '') return false;
    return $f['target'] !== '';
}
/** Posizione di inserimento che non cade MAI dentro un blocco generato «# >>> IPTM»: le regole lì dentro verrebbero cancellate alla prossima rigenerazione. */
function ins_index(array $items, string $ch, string $pos): int {
    $r = ins_index_raw($items, $ch, $pos);
    if ($r > 0 && in_region($items, $r)) {
        // «Dopo l'ultima regola della catena» con l'ultima regola dentro un blocco IPTM: l'inserimento deve
        // avvenire OLTRE il marcatore di chiusura. Arretrare all'apertura del blocco metterebbe, per esempio,
        // il DROP finale davanti a ESTABLISHED/loopback (SPI) o davanti a lan-out, rendendoli irraggiungibili.
        $ix = chain_rules($items, $ch);
        if ($ix && $r === end($ix) + 1) {
            for ($j = $r; $j < count($items); $j++) if ($items[$j]['t'] === 'c' && str_starts_with($items[$j]['x'], '# <<< IPTM:')) return $j + 1;
        }
        // «Prima di» una regola (start, indice N, prima del catch-all finale): arretra all'apertura del blocco.
        for ($j = min($r, count($items)) - 1; $j >= 0; $j--) if ($items[$j]['t'] === 'c' && str_starts_with($items[$j]['x'], '# >>> IPTM:')) return $j;
    }
    return $r;
}
function ins_index_raw(array $items, string $ch, string $pos): int {
    $ix = chain_rules($items, $ch);
    if (!$ix) return count($items);
    $last = end($ix);
    if ($pos === 'start') return $ix[0];
    if ($pos === 'last') return $last + 1;
    if (ctype_digit($pos)) { $n = (int)$pos; return ($n >= 1 && $n <= count($ix)) ? $ix[$n - 1] : $last + 1; }
    // "smart": prima del catch-all finale. Conta solo un target terminale (ACCEPT/DROP/REJECT): un salto a una catena
    // utente (-j IPTM-PS, -j IPTM-WAN-IN) non chiude il flusso, e inserire il DROP finale PRIMA di esso lo oscurerebbe.
    $lf = rule_parse($items[$last]['r']);
    return ($items[$last]['on'] && catchall($lf) && in_array($lf['target'], ['ACCEPT', 'DROP', 'REJECT'], true)) ? $last : $last + 1;
}
function lint_rule(string $r): bool { return (bool)preg_match('/^-A [A-Za-z0-9_.:-]{1,28}( [^\x00-\x1f]*)?$/', $r) && stripos($r, 'COMMIT') === false; }

/** Structural comparison only: preserves per-chain order and duplicate rules.
 * Counters and standalone comments are excluded, never predicates or targets.
 * Reject unmodelled input rather than reporting false equality.
 */
function iptm_revision_index(string $text): array {
    if(strlen($text)>4194304||substr_count($text,"\n")>20000)throw new RuntimeException('Configurazione oltre i limiti del confronto.');
    $tables=[];$table=null;
    foreach(preg_split('/\r?\n/',$text) as $line){
        $line=trim($line);
        if($line===''||str_starts_with($line,'#'))continue;
        if(preg_match('/^\*([A-Za-z0-9_]+)$/D',$line,$m)){
            if($table!==null||isset($tables[$m[1]]))throw new RuntimeException('Tabelle duplicate o incomplete.');
            $table=$m[1];$tables[$table]=[];continue;
        }
        if($line==='COMMIT'){
            if($table===null||!$tables[$table])throw new RuntimeException('COMMIT senza tabella o tabella vuota.');
            $table=null;continue;
        }
        if($table===null)throw new RuntimeException('Riga fuori tabella.');
        if(preg_match('/^:([A-Za-z0-9_.:-]+)\s+(-|ACCEPT|DROP|REJECT)\s+\[\d+:\d+\]$/D',$line,$m)){
            if(isset($tables[$table][$m[1]]))throw new RuntimeException('Catena duplicata.');
            $tables[$table][$m[1]]=['policy'=>$m[2],'rules'=>[]];continue;
        }
        if(preg_match('/^(?:\[\d+:\d+\]\s+)?(-A\s+([A-Za-z0-9_.:-]+)(?:\s+.+)?)$/D',$line,$m)){
            if(!isset($tables[$table][$m[2]]))throw new RuntimeException('Catena non dichiarata.');
            $tables[$table][$m[2]]['rules'][]=$m[1];continue;
        }
        throw new RuntimeException('Sintassi non modellata nel confronto.');
    }
    if($table!==null||!isset($tables['filter'])||!$tables['filter'])throw new RuntimeException('Configurazione incompleta o filter assente.');
    foreach(['INPUT','FORWARD','OUTPUT'] as $chain)if(!isset($tables['filter'][$chain])||$tables['filter'][$chain]['policy']==='-')throw new RuntimeException('Policy filter di base mancante.');
    return $tables;
}
function iptm_revision_diff(string $before,string $after): array {
    $a=iptm_revision_index($before);$b=iptm_revision_index($after);
    $rows=[];$changed=0;$firstRule=static fn(array $r,int $i): string=>$r[$i]??'—';
    foreach(array_unique(array_merge(array_keys($a),array_keys($b))) as $t){
        $ac=$a[$t]??[];$bc=$b[$t]??[];
        foreach(array_unique(array_merge(array_keys($ac),array_keys($bc))) as $c){
            $old=$ac[$c]??null;$new=$bc[$c]??null;
            if($old===$new)continue;
            $changed++;$x=$old['rules']??[];$y=$new['rules']??[];
            $i=0;$n=min(count($x),count($y));
            while($i<$n&&$x[$i]===$y[$i])$i++;
            $different=$i<count($x)||$i<count($y);
            if(count($rows)<200)$rows[]=[$t,$c,$old['policy']??'—',$new['policy']??'—',count($x),count($y),$different?$i+1:'—',$different?$firstRule($x,$i):'—',$different?$firstRule($y,$i):'—'];
        }
    }
    return ['changed'=>$changed,'rows'=>$rows,'truncated'=>$changed>count($rows)];
}

/** NAT inventory lists configured rules only; never infers reachability. */
function iptm_nat_inventory(string $text,int $limit=200): array {
    $tables=iptm_revision_index($text);$rows=[];$total=0;$limit=max(1,min(500,$limit));
    foreach($tables['nat']??[] as $chain=>$data){
        foreach($data['rules'] as $i=>$raw){
            $total++;if(count($rows)>=$limit)continue;
            // Keep the full exact rule; target classification only for a simple
            // unambiguous jump token outside quoted comments.
            preg_match_all('/"(?:[^"\\\\]|\\\\.)*"|\'(?:[^\'\\\\]|\\\\.)*\'|\S+/',$raw,$tokens);
            $target='';foreach($tokens[0] as $idx=>$token){
                if(in_array($token,['-j','--jump','-g','--goto'],true)){$target=$tokens[0][$idx+1]??'';break;}
            }
            $rows[]=[$chain,$i+1,in_array($target,['DNAT','SNAT','MASQUERADE','REDIRECT','NETMAP'],true)?$target:'Altro / catena',$raw];
        }
    }
    return ['total'=>$total,'rows'=>$rows,'truncated'=>$total>count($rows)];
}
