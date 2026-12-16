<?php
/** Unified, read-only audit. Inputs are explicit snapshots; the pure
 * analysis can also run on historical fixtures, without live commands.
 * Never confuse a symbolic overlap with a tested packet verdict.
 */
function iptm_genietto_audit_finding(string $group,string $level,string $title,string $why,string $change,string $expected,string $verify,string $where,string $route='',string $flag=''):array{
    return compact('group','level','title','why','change','expected','verify','where','route','flag');
}
/** Inventory every table, including nonterminal targets. Positive pairwise
 * predicate comparison is advisory only, even when the target is terminal.
 * NAT translations, packet marks, CT helpers, counters and side effects
 * are never rewritten by this diagnostic.
 */
function iptm_genietto_table_audit(string $text,string $family):array{
    $result=['available'=>false,'tables'=>[],'findings'=>[],'limited'=>false,'modeled'=>0,'opaque'=>0,'comparisons'=>0,'total'=>0];
    try{$tables=iptm46_index($text);}catch(Throwable $e){return $result;}
    $result['available']=true;
    $budget=18000;$max=100;
    $add=static function(array $f)use(&$result,$max):void{if(count($result['findings'])<$max)$result['findings'][]=$f;else $result['limited']=true;};
    foreach($tables as $table=>$chains){
        $counts=['rules'=>0,'chains'=>count($chains),'ipset'=>0,'log'=>0,'rate'=>0,'jump'=>0,'opaque'=>0];
        foreach($chains as $chain=>$data){
            $prior=[];$exact=[];
            foreach($data['rules'] as $i=>$rule){
                $at='IPv'.$family.' '.$table.'/'.$chain.' #'.($i+1);
                $counts['rules']++;$result['total']++;
                if(str_contains($rule,'--match-set '))$counts['ipset']++;
                if(preg_match('/ -j (LOG|NFLOG|ULOG)(?: |$)/',$rule))$counts['log']++;
                if(preg_match('/ -m (limit|hashlimit|recent|connlimit)(?: |$)/',$rule))$counts['rate']++;
                $target=iptm_shadow_target(substr($rule,strlen('-A '.$chain.' ')));
                if(is_string($target)&&isset($chains[$target]))$counts['jump']++;
                if(isset($exact[$rule])){
                    $add(iptm_genietto_audit_finding('Ridondanze','medio','Regola testualmente ripetuta',
                        'La stessa regola compare alle posizioni '.$exact[$rule].' e '.($i+1).'. Contatori, salti o effetti collaterali possono rendere necessarie entrambe.',
                        'Confrontare i predicati, gli effetti e la sezione che la genera.','Meno regole inutili se la ridondanza viene dimostrata.',
                        'Non eliminare LOG, MARK, NAT, CT, rate-limit o regole dinamiche solo perché uguali.',$at,'rulesaudit'));
                }else $exact[$rule]=$i+1;
                // Filter has a more capable symbolic analyzer below.
                if($table==='filter')continue;
                $body=substr($rule,strlen('-A '.$chain.' '));
                if(!preg_match('/^(.*?) -j (DNAT|SNAT|MASQUERADE|REDIRECT|NETMAP|ACCEPT|DROP|RETURN)(?: (.+))?$/D',$body,$m)){
                    $counts['opaque']++;$result['opaque']++;continue;
                }
                $pred=iptm_shadow_predicate(trim($m[1]));
                if($pred===null||iptm_shadow_has_sets($pred)){$counts['opaque']++;$result['opaque']++;continue;}
                $result['modeled']++;
                $verdict=$m[2].' '.($m[3]??'');
                foreach($prior as [$pos,$old,$oldVerdict]){
                    if(--$budget<0){$result['limited']=true;break;}
                    $result['comparisons']++;
                    if(!iptm_shadow_intersects($old,$pred))continue;
                    $covers=iptm_shadow_covers($old,$pred);
                    if($covers||$oldVerdict!==$verdict){
                        $add(iptm_genietto_audit_finding($table==='nat'?'NAT e pubblicazioni':'Precedenza','medio',
                            $covers?'Copertura potenziale nella tabella '.$table:'Intersezione tra azioni differenti',
                            'Predicati delle posizioni '.$pos.' e '.($i+1).' si '.($covers?'includono':'intersecano').': '.$oldVerdict.' → '.$verdict.'. Effetti intermedi non dimostrati.',
                            'Verificare precedenza, traduzioni e tuple originali, senza cancellazione automatica.',
                            'Evitare traduzioni inattese o lavoro superfluo dopo verifica.',
                            'Controllare conntrack, routing, kernel e servizi reali.',$at,$table==='nat'?'forward':'rulesaudit'));
                        break;
                    }
                }
                if(count($prior)<96)$prior[]=[$i+1,$pred,$verdict];else $result['limited']=true;
            }
        }
        $result['tables'][$table]=$counts;
    }
    $graph=iptm_table_chain_graphs($text);
    foreach($graph as $table=>$g){
        if(!$g['available'])$result['limited']=true;
        foreach(['cycles'=>'Ciclo potenziale','missing'=>'Salto verso catena non dichiarata','unreachable'=>'Catena senza ingresso statico','unknown'=>'Target esterno non risolto'] as $key=>$label){
            $all=(array)($g[$key]??[]);
            if($all)$add(iptm_genietto_audit_finding('Dipendenze',$key==='cycles'||$key==='missing'?'alto':'medio',$label,
                count($all).' elementi: '.implode(', ',array_slice($all,0,12)),
                'Verificare il grafo e gli agganci dinamici, in particolare Docker e CrowdSec.',
                'Evitare percorsi inattesi e catene realmente inutilizzate.',
                'Non rimuovere catene solo perché assenti dal grafo statico.','IPv'.$family.' '.$table,'rulesaudit'));
        }
    }
    $shadow=iptm_shadow_analysis($text);
    $result['filter']=$shadow;
    if($shadow['limited']||$shadow['skipped']||$shadow['symbolic'])$result['limited']=true;
    foreach($shadow['pairs'] as [$a,$b,$chain,$kind,$first,$later]){
        $same=$first===$later;$conditional=str_starts_with($kind,'conditional-');
        $add(iptm_genietto_audit_finding($same?'Ridondanze':'Precedenza',$conditional?'medio':($same?'basso':'alto'),
            $conditional?'Confronto condizionato da IPSet':($same?'Possibile ridondanza nella catena':'Verdetti sovrapposti'),
            'Righe '.$a.' → '.$b.'; '.$kind.'; '.$first.' → '.$later.'.',
            $same?'Verificare se il compilatore può conservare solo la regola di copertura.':'Esaminare la precedenza e l’intenzione della policy prima di modificare.',
            $same?'Riduzione delle regole valutate; contatori per regola possono cambiare.':'Evitare autorizzazioni o blocchi inattesi.',
            $conditional?'Contenuto e stato degli IPSet non modellati.':'Verificare target, salti, stato delle connessioni e preflight.',
            'IPv'.$family.' filter/'.$chain,'rulesaudit'));
    }
    foreach($shadow['union_proofs'] as $p)$add(iptm_genietto_audit_finding('Ridondanze','medio','Copertura congiunta potenziale',
        'Righe '.implode(', ',$p['lines']).' → '.$p['line'].', dimensione '.$p['dimension'].', verdetto '.$p['verdict'].'.',
        'Valutare aggregazione di intervalli o sottoreti senza inventare permessi.',
        'Meno confronti se la copertura è dimostrata e resta invariata.',
        'Un’unione simbolica non è da sola una prova di equivalenza del ruleset.','IPv'.$family.' filter/'.$p['chain'],'rulesaudit'));
    return $result;
}
/** Native choices only. Security changes are never preselected. Choices
 * are re-derived at POST; no external model output is accepted as settings.
 */
function iptm_genietto_review_options(array $S,string $draft):array{
    try{$index=iptm46_index($draft);}catch(Throwable $e){return [];}
    $out=[];$base=$index['filter'];
    $configured=!empty($S['lan_nets'])&&!empty($S['wan_if']);
    $add=static function($key,$group,$title,$why,$change,$expected,$verify,$level='medio')use(&$out,$S):void{
        if(!empty($S[$key]))return;
        $out[$key]=iptm_genietto_audit_finding($group,$level,$title,$why,$change,$expected,$verify,'Opzione nativa '.$key,'health',$key);
    };
    if($configured){
        $add('invalid','Protezione di base','Scarto delle connessioni INVALID','Opzione INVALID non attiva nelle impostazioni. Non è una misura del traffico anomalo.',
            'Attivare il filtro INVALID.','Scartare pacchetti che il conntrack classifica come non validi.',
            'Verificare routing asimmetrico, VPN, DNS e conntrack prima di confermare.');
        $add('antispoof','Protezione di base','Anti-spoofing coerente con la topologia','Opzione anti-spoofing disattivata.',
            'Attivare il generatore anti-spoofing, che vincola le sorgenti agli ingressi verificati.',
            'Ridurre falsificazione della sorgente senza presumere una WAN pubblica.',
            'Controllare mappa LAN/interfacce, VPN e reti su bond condiviso.','alto');
        $management=iptm_management_nets($S);
        if($management&&empty($S['lockout_on']))$add('lockout_on','Protezione di base','Anti-lockout amministrativo','Sono definite reti di amministrazione ma la protezione è disattivata.',
            'Attivare accesso amministrativo limitato alle reti configurate.',
            'Conservare il percorso di gestione prima di altre modifiche.',
            'Controllare ingressi, porte SSH e interfaccia web; non allargare le reti.');
        if($management){
            if($base['INPUT']['policy']!=='DROP'||$base['FORWARD']['policy']!=='DROP')
                $add('spi','Protezione di base','Policy stateful con chiusura predefinita','INPUT o FORWARD non hanno policy DROP nella bozza.',
                    'Attivare SPI, con anti-lockout e accessi amministrativi verificati.',
                    'Bloccare traffico non esplicitamente autorizzato, preservando flussi ammessi.',
                    'Richiede anti-lockout; simulare VPN/LAN, SSH e DNS, poi trial.','alto');
        }
        $add('icmp_limit','Limitazione traffico','Limite ICMP','Opzione di limitazione ICMP non attiva.',
            'Valutare il limite ICMP nativo, non un blocco totale.',
            'Ridurre richieste ripetute mantenendo la diagnostica.',
            'Controllare PMTU, ping e applicazioni sensibili; beneficio dipendente dal traffico.');
        if(!empty($S['ssh_acc']))$add('ssh_limit','Limitazione traffico','Controllo tentativi SSH','Esiste un profilo SSH esplicito, limite aggiuntivo disattivato.',
            'Valutare limite SSH nativo, senza cambiare la porta.',
            'Ridurre tentativi ripetuti sulle sorgenti pertinenti.',
            'Controllare interazione con ssh-acc, CrowdSec, accessi legittimi e kernel.');
    }
    return $out;
}
/** Capture only local, inexpensive telemetry. Missing is unknown, not zero.
 * No adaptive resource management; this merely reports the host profile.
 */
function iptm_genietto_host_context():array{
    $mem=@file_get_contents('/proc/meminfo',false,null,0,32768);$cpu=@file_get_contents('/proc/cpuinfo',false,null,0,65536);
    $out=['mem_mb'=>null,'available_mb'=>null,'cpu'=>null,'cores'=>null,'interfaces'=>[],'forward4'=>null,'forward6'=>null];
    if(is_string($mem))foreach(['MemTotal'=>'mem_mb','MemAvailable'=>'available_mb'] as $key=>$to)
        if(preg_match('/^'.$key.':\s+(\d+)\s+kB$/m',$mem,$m))$out[$to]=(int)floor((int)$m[1]/1024);
    if(is_string($cpu)){
        if(preg_match('/^model name\s*:\s*([^\r\n]{1,120})/m',$cpu,$m))$out['cpu']=trim($m[1]);
        $n=preg_match_all('/^processor\s*:\s*\d+/m',$cpu);if($n)$out['cores']=$n;
    }
    foreach(['4'=>'/proc/sys/net/ipv4/ip_forward','6'=>'/proc/sys/net/ipv6/conf/all/forwarding'] as $family=>$path){
        $raw=@file_get_contents($path,false,null,0,32);if(is_string($raw)&&in_array(trim($raw),['0','1'],true))$out['forward'.$family]=(int)trim($raw);
    }
    if(function_exists('sys_ifaces'))$out['interfaces']=array_keys(sys_ifaces());
    return $out;
}
function iptm_genietto_context_findings(array $S,array $host,array $a4,array $a6):array{
    $out=[];
    $add=static function(...$args)use(&$out){$out[]=iptm_genietto_audit_finding(...$args);};
    $shared=!empty($S['single_nic'])||(!empty($S['wan_if'])&&($S['wan_if']??'')===($S['lan_if']??''));
    if($shared)$add('Topologia','medio','WAN e LAN sulla stessa interfaccia','Le regole L3 non distinguono sempre gli endpoint dello stesso dominio Ethernet.',
        'Conservare ingresso per subnet e guardie VPN; valutare VLAN o isolamento AP.','Isolamento effettivo anche per traffico locale.',
        'Testare discovery, Tuya/Shelly, accesso LAN, ARP e multicast: non disabilitare servizi automaticamente.','Impostazioni/topologia','setup');
    foreach(['wan_if','lan_if','wg_if'] as $k){
        $iface=$S[$k]??'';
        if($iface!==''&&($k!=='wg_if'||!empty($S['wg_on']))&&!empty($host['interfaces'])&&!in_array($iface,$host['interfaces'],true))
            $add('Topologia','alto','Interfaccia configurata non rilevata',$k.' = '.$iface.'; non presente nell’inventario corrente.',
                'Verificare se l’interfaccia è inattiva, rinominata o temporaneamente assente.','Evitare regole riferite a percorsi inesistenti.',
                'Non sostituire automaticamente con l’interfaccia di default.','Inventario host','setup');
    }
    if((!empty($S['lan_out_fwd'])||!empty($S['wg_internet']))&&($host['forward4']??null)===0)
        $add('Routing','alto','Inoltro IPv4 del kernel disattivato','La configurazione richiede transito, ma ip_forward=0 nel campione.',
            'Controllare il ruolo router, il sysctl e la configurazione di rete.','Ripristinare il transito previsto senza cambiare le ACL.',
            'Non abilitare da Genietto: verificare NAT, VPN e routing.','Kernel IPv4','setup');
    if(!empty($S['dns_redirect'])||!empty($S['dot_block'])||!empty($S['quic_block']))
        $add('DNS','medio','Copertura anti-bypass DNS','Sono presenti opzioni DNS/DoT/QUIC; DoH su TCP 443 e IPv6 richiedono verifica separata.',
            'Controllare resolver, percorsi LAN/VPN/Docker e copertura IPv6.','Ridurre bypass del resolver locale senza interrompere HTTPS.',
            'Test DNS reale, Pi-hole/Unbound, app IoT e traffico IPv6.','DNS / filtro','dnsaudit');
    if(!$a6['available'])
        $add('IPv6','medio','IPv6 non analizzabile','Non è disponibile un ruleset IPv6 completo o indicizzabile.',
            'Verificare supporto ip6tables e configurazione IPv6 sul sistema.','Evitare punti ciechi nell’audit.',
            'Non dedurre che IPv6 sia disabilitato o protetto.','Bozza IPv6','v6');
    if(!empty($S['sqm']['on']))
        $add('QoS','basso','Verifica CAKE e IFB','SQM attivo nelle impostazioni; il ruleset non misura throughput e latenza.',
            'Confrontare rate impostati, interfacce, IFB, backlog e statistiche CAKE.',
            'Ridurre bufferbloat senza aumentare il carico CPU oltre la capacità del gateway.',
            'Misurare RTT e throughput in carico; nessuna autocalibrazione avviata.','SQM / tc','sqm');
    $log=0;$rates=0;$sets=0;foreach($a4['tables'] as $t){$log+=$t['log'];$rates+=$t['rate'];$sets+=$t['ipset'];}
    if($log||$rates||$sets){
        $low=is_int($host['mem_mb']??null)&&$host['mem_mb']<=2304;
        $add('Prestazioni',$low?'medio':'basso','Costo potenziale del percorso firewall',
            $a4['total'].' regole IPv4, '.$log.' log, '.$rates.' match con limiti, '.$sets.' ricerche IPSet. '.($low?'Host con memoria limitata.':'Capacità da confrontare con il carico.'),
            'Verificare catene calde, frequenza LOG, contatori e dimensione dei set. Preferire aggregazioni provate.',
            'Meno lavoro e meno scritture di log dove il traffico le rende significative; nessuna percentuale stimata.',
            'Misurare CPU, memoria, I/O e pacchetti; non ridurre protezioni o ban automaticamente.','Inventario IPv4 / host','performance');
    }
    if(!empty($S['logdrop_on'])&&preg_match('/^([1-9]\d*)\/sec$/D',(string)($S['ld_glob_rate']??''),$m)&&(int)$m[1]>=100)
        $add('Prestazioni','medio','Budget di logging elevato','Limite globale configurato: '.$S['ld_glob_rate'].'; è un tetto, non una frequenza misurata.',
            'Valutare rate/burst più contenuti mantenendo eventi utili a CrowdSec e audit.',
            'Ridurre I/O e CPU in caso di picchi di pacchetti scartati.',
            'Confrontare frequenze reali, journal e rilevamento intrusioni.','Logging','security');
    if(!empty($S['wg_on'])&&!empty($S['wg_input']))
        $add('VPN','alto','Accesso generico VPN al router','Il profilo generico permette accesso al router; il risultato dipende da guardie e profili individuali.',
            'Verificare peer individuali e servizi necessari (DNS, SSH, UI, app).','Ridurre privilegio superfluo senza interrompere navigazione e IoT.',
            'Verificare profili esclusivi e accessi reali prima del trial.','WireGuard','vpn');
    if(!empty($S['dmz_on']))
        $add('NAT e pubblicazioni','alto','DMZ configurata','La DMZ può tradurre traffico non coperto dagli inoltri precedenti.',
            'Preferire pubblicazioni puntuali se compatibili con le esigenze.',
            'Ridurre l’esposizione non necessaria.','Verificare servizi pubblicati, forwarding e destinazioni.','NAT','forward');
    // Real native forward overlap analyzer (configured rows only).
    if(function_exists('iptm_forward_overlap'))try{
        $x=iptm_forward_overlap($S['fwd']??[]);
        if(!empty($x['total']))$add('NAT e pubblicazioni',!empty($x['conflicts'])?'alto':'medio','Inoltri configurati sovrapposti',
            (int)$x['total'].' coppie; '.(int)$x['conflicts'].' con destinazioni differenti.',
            'Confrontare porte esterne, protocollo, sorgenti e priorità prima di modificare.',
            'Evitare traduzioni oscurate o servizi raggiungibili diversamente dal previsto.',
            'Verificare con le tuple originali e il test del kernel.','Impostazioni NAT','forward');
    }catch(Throwable $e){}
    return $out;
}
/** Store exact per-chain before/after, bounded. No partial preview can be
 * presented as complete. Reject a review when the diff cannot fit the limit.
 */
function iptm_genietto_review_diff(string $before,string $after):array{
    try{$a=iptm46_index($before);$b=iptm46_index($after);}catch(Throwable $e){return ['complete'=>false,'rows'=>[]];}
    $rows=[];$bytes=0;
    foreach(array_unique(array_merge(array_keys($a),array_keys($b))) as $t)
        foreach(array_unique(array_merge(array_keys($a[$t]??[]),array_keys($b[$t]??[]))) as $c){
            $old=$a[$t][$c]??null;$new=$b[$t][$c]??null;if($old===$new)continue;
            $x=$old['rules']??[];$y=$new['rules']??[];
            $bytes+=strlen(implode("\n",$x))+strlen(implode("\n",$y));
            if(count($rows)>=64||$bytes>196608)return ['complete'=>false,'rows'=>[]];
            $rows[]=['table'=>$t,'chain'=>$c,'before_policy'=>$old['policy']??'—','after_policy'=>$new['policy']??'—','before'=>$x,'after'=>$y];
        }
    return ['complete'=>true,'rows'=>$rows];
}
