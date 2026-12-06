<?php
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
        if(str_starts_with($name,'Sorgente non ammessa ')&&!$allowed)
            $notes[]='Nessun servizio di controllo autorizzato: il blocco non dimostra l’anti-spoofing.';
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
        $rows=iptm_security_lab(parse_rules($text),$p,$allowed,$q('batch_strict')==='1');
        echo '<p>Impronta SHA-256 della bozza: <code>'.h(hash('sha256',$text)).'</code></p>';
        $table=[];$counts=[];
        foreach($rows as $r){
            $counts[$r['status']]=($counts[$r['status']]??0)+1;
            $notes=$r['notes'];if($r['possible_exposure'])array_unshift($notes,'Possibile esposizione da verificare.');
            $table[]=[$r['scenario'],$r['expected'],$r['verdict'],$r['status'],$r['where'],implode(' · ',array_slice($notes,0,3)).(count($notes)>3?' (+'.(count($notes)-3).')':'')];
        }
        echo '<p>'.h(implode(' · ',array_map(static fn($k,$v)=>$k.': '.$v,array_keys($counts),$counts))).'</p>';
        iptm_view_table(['Scenario','Atteso','Traccia','Esito','Decisione','Limiti'],$table,'Risultati collaudo sicurezza');
        echo '<p class="mut">Non verifica listener, IPSet, limiti dinamici, routing reale, servizi IPS/IDS, traffico IPv6 non configurato, o esposizione Internet. Non equivale a un pentest attivo.</p>';
    }catch(Throwable $e){iptm_view_error($e instanceof InvalidArgumentException?$e->getMessage():'Collaudo non disponibile: verificare la bozza.');}
    iptm_view_end();
}
