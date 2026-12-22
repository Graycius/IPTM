<?php
/** Conservative read-only review of the actual draft / iptables-save text.
 * No firewall mutation, no claim of complete L2 coverage. Warnings are
 * grounded in exact rule lines, with an optional generator-level topology.
 */
/** Compare only same-family binary address prefixes; no dependency on Apply tracer. */
function iptm_shadow_cidr_contains(string $network,int $bits,string $address): bool {
    $a=@inet_pton($network);$b=@inet_pton($address);
    if($a===false||$b===false||strlen($a)!==strlen($b)||$bits<0||$bits>strlen($a)*8)return false;
    $n=intdiv($bits,8);$r=$bits%8;
    if(substr($a,0,$n)!==substr($b,0,$n))return false;
    return $r===0||((ord($a[$n])^ord($b[$n])) & (0xff << (8-$r)))===0;
}
/** Parse a bounded subset of positive predicates, including explicit conntrack state/direction.
 * Supports exact interface and CIDR negation, TCP flags, ICMP and port ranges. Other negation,
 * duplicate options and unsupported dynamic extensions remain excluded.
 */
function iptm_shadow_predicate(string $condition): ?array {
    if($condition==='')return [];
    if(str_contains($condition,'\\'))return null; // quoted escapes not modelled
    preg_match_all('/"[^"\\\r\\n]*"|[^\s"]+/',$condition,$m);
    $tokens=$m[0];if(implode(' ',$tokens)!==preg_replace('/[ \t]+/',' ',trim($condition)) )return null;
    $pred=[];$modules=[];
    for($i=0;$i<count($tokens);){
        $negated=$tokens[$i]==='!';if($negated)$i++;
        $option=$tokens[$i++]??'';if($option==='')return null;
        if($option==='--syn'||$option==='--tcp-flags'){
            if(isset($pred['--tcp-flags']))return null;
            $mask=$option==='--syn'?'SYN,RST,ACK,FIN':($tokens[$i++]??'');
            $bits=$option==='--syn'?'SYN':($tokens[$i++]??'');
            $mask=iptm_shadow_tcp_mask($mask);$bits=iptm_shadow_tcp_mask($bits);
            if($mask===null||$bits===null||($bits & ~$mask)!==0)return null;
            $value=[];for($f=0;$f<64;$f++)if((($f & $mask)===$bits)!==$negated)$value[]=$f;
            if(!$value)return null;$pred['--tcp-flags']=$value;continue;
        }
        $value=$tokens[$i++]??'';if($value==='')return null;
        if($negated&&!in_array($option,['-i','-o','-s','-d','--sport','--dport','--sports','--dports','--match-set','--ctstate','--mac-source','--state'],true))return null;
        if($option==='-m'){if(isset($modules[$value])||!in_array($value,['tcp','udp','icmp','icmp6','multiport','mac','comment','conntrack','state','set'],true))return null;$modules[$value]=true;continue;}
        if($option==='--match-set'){
            $direction=$tokens[$i++]??'';
            if(!isset($modules['set'])||!preg_match('/^[A-Za-z0-9_.:-]{1,31}$/D',$value)||!in_array($direction,['src','dst'],true))return null;
            $key='set:'.$value.':'.$direction;
            if(isset($pred[$key]))return null;
            $pred[$key]=!$negated;continue;
        }
        if($option==='--comment'){if(!isset($modules['comment']))return null;continue;}
        if(in_array($option,['--sports','--dports'],true)){
            if(!isset($modules['multiport']))return null;
            $option=$option==='--sports'?'--sport':'--dport';
        }
        if($option==='--state'){if(!isset($modules['state']))return null;$option='--ctstate';$modules['conntrack']=true;}
        if(!in_array($option,['-i','-o','-s','-d','-p','--sport','--dport','--mac-source','--ctstate','--ctdir','--icmp-type','--icmpv6-type'],true)||isset($pred[$option]))return null;
        if(in_array($option,['-i','-o'],true)){if(!preg_match('/^[A-Za-z0-9][A-Za-z0-9_.-]{0,14}\+?$/D',$value))return null;$value=[$value,$negated];}
        if($option==='-p'&&!in_array($value,['tcp','udp','icmp','ipv6-icmp','igmp','esp','ah','gre','sctp'],true))return null;
        if($option==='--mac-source'){if(!isset($modules['mac'])||!preg_match('/^(?:[0-9a-f]{2}:){5}[0-9a-f]{2}$/iD',$value))return null;$value=[strtolower($value),$negated];}
        if($option==='--ctstate'){
            if(!isset($modules['conntrack']))return null;
            $value=explode(',',$value);if(array_diff($value,['NEW','ESTABLISHED','RELATED','INVALID','UNTRACKED','SNAT','DNAT']))return null;
            // NAT flags may coexist with ordinary states: do not infer set algebra for them.
            if(array_intersect($value,['SNAT','DNAT']))return null;
            $value=array_values(array_unique($value));if($negated)$value=array_values(array_diff(['NEW','ESTABLISHED','RELATED','INVALID','UNTRACKED'],$value));if(!$value)return null;sort($value);
        }
        if($option==='--ctdir'&&(!isset($modules['conntrack'])||!in_array($value,['ORIGINAL','REPLY'],true)))return null;
        if(in_array($option,['-s','-d'],true)){
            [$ip,$len]=array_pad(explode('/',$value,2),2,null);$bin=@inet_pton($ip);if($bin===false)return null;
            $max=strlen($bin)*8;$len=$len??(string)$max;if(!ctype_digit($len)||strlen($len)>3||(int)$len>$max)return null;
            if($negated&&(int)$len===0)return null;
            $value=[$ip,(int)$len,$max,$negated];
        }
        if(in_array($option,['--sport','--dport'],true)){
            $ranges=[];foreach(explode(',',$value) as $port){
                if(!preg_match('/^([0-9]{1,5})(?::([0-9]{1,5}))?$/D',$port,$m))return null;
                $a=(int)$m[1];$b=(int)($m[2]??$m[1]);if($a>$b||$b>65535)return null;$ranges[]=[$a,$b];
            }
            if(count($ranges)>15||(!isset($modules['multiport'])&&count($ranges)>1))return null;
            sort($ranges);$value=[];foreach($ranges as [$a,$b]){$n=count($value)-1;if($n>=0&&$a<=$value[$n][1]+1)$value[$n][1]=max($value[$n][1],$b);else $value[]=[$a,$b];}
            if($negated){$complement=[];$next=0;foreach($value as [$a,$b]){if($next<$a)$complement[]=[$next,$a-1];$next=$b+1;}if($next<=65535)$complement[]=[$next,65535];if(!$complement)return null;$value=$complement;}
        }
        if(in_array($option,['--icmp-type','--icmpv6-type'],true)){
            // Names are opaque: never assume equivalence to numeric types/codes.
            if(!preg_match('/^(?:[a-z][a-z0-9-]{0,40}|[0-9]{1,3}(?:\/[0-9]{1,3})?)$/D',$value))return null;
            if(ctype_digit(explode('/',$value)[0])){
                $parts=explode('/',$value);if((int)$parts[0]>255||(isset($parts[1])&&(int)$parts[1]>255))return null;
                $lo=(int)$parts[0]*256;$value=isset($parts[1])?[$lo+(int)$parts[1],$lo+(int)$parts[1]]:[$lo,$lo+255];
            }
        }
        $pred[$option]=$value;
    }
    if((isset($pred['--sport'])||isset($pred['--dport']))&&!in_array($pred['-p']??'',['tcp','udp'],true))return null;
    if(isset($pred['--tcp-flags'])&&($pred['-p']??'')!=='tcp')return null;
    if(isset($pred['--icmp-type'])&&($pred['-p']??'')!=='icmp')return null;
    if(isset($pred['--icmpv6-type'])&&($pred['-p']??'')!=='ipv6-icmp')return null;
    if(isset($modules['icmp'])&&($pred['-p']??'')!=='icmp')return null;
    if(isset($modules['icmp6'])&&($pred['-p']??'')!=='ipv6-icmp')return null;
    foreach(['tcp','udp'] as $proto)if(isset($modules[$proto])&&($pred['-p']??null)!==$proto)return null;
    if(isset($modules['set'])&&!iptm_shadow_has_sets($pred))return null;
    return $pred;
}
function iptm_shadow_has_sets(array $pred): bool {foreach(array_keys($pred) as $key)if(str_starts_with($key,'set:'))return true;return false;}

/** Exact subset and intersection on CIDR sets (including complements). */
function iptm_shadow_prefix_relation(array $a,array $b,bool $subset): bool {
    if($a[2]!==$b[2])return false;
    $an=$a[3]??false;$bn=$b[3]??false;
    $ab=$a[1]<=$b[1]&&iptm_shadow_cidr_contains($a[0],$a[1],$b[0]);
    $ba=$b[1]<=$a[1]&&iptm_shadow_cidr_contains($b[0],$b[1],$a[0]);
    $disjoint=!$ab&&!$ba;
    $unionAll=$a[1]===0||$b[1]===0||($a[1]===1&&$b[1]===1&&$disjoint);
    if($subset){ // B subset of A
        if(!$an&&!$bn)return $ab;
        if($an&&!$bn)return $disjoint;
        if(!$an&&$bn)return $unionAll;
        return $ba;
    }
    if(!$an&&!$bn)return !$disjoint;
    if($an&&!$bn)return !$ab;
    if(!$an&&$bn)return !$ba;
    return !$unionAll;
}
function iptm_shadow_tcp_mask(string $raw): ?int {
    $flags=['FIN'=>1,'SYN'=>2,'RST'=>4,'PSH'=>8,'ACK'=>16,'URG'=>32];
    if($raw==='ALL')return 63;if($raw==='NONE')return 0;
    $mask=0;foreach(explode(',',$raw) as $f){if(!isset($flags[$f])||($mask & $flags[$f]))return null;$mask|=$flags[$f];}return $mask;
}
/** Exact name/prefix relation, including negation. A trailing + is an
 * interface-prefix wildcard; MAC addresses use exact names only. */
function iptm_shadow_name_relation(array $a,array $b,bool $subset): bool {
    $ap=str_ends_with($a[0],'+');$bp=str_ends_with($b[0],'+');
    $x=$ap?substr($a[0],0,-1):$a[0];$y=$bp?substr($b[0],0,-1):$b[0];
    $ab=$ap?str_starts_with($y,$x):(!$bp&&$x===$y);
    $ba=$bp?str_starts_with($x,$y):(!$ap&&$x===$y);
    $disjoint=!$ab&&!$ba;$an=$a[1];$bn=$b[1];
    if($subset){if(!$an&&!$bn)return $ab;if($an&&!$bn)return $disjoint;if(!$an&&$bn)return false;return $ba;}
    if(!$an&&!$bn)return !$disjoint;if($an&&!$bn)return !$ab;if(!$an&&$bn)return !$ba;return true;
}
function iptm_shadow_covers(array $wide,array $narrow): bool {
    foreach($wide as $key=>$a){
        if(!array_key_exists($key,$narrow))return false;$b=$narrow[$key];
        if(in_array($key,['-i','-o','--mac-source'],true)){if(!iptm_shadow_name_relation($a,$b,true))return false;
        }elseif(in_array($key,['-s','-d'],true)){
            if(!iptm_shadow_prefix_relation($a,$b,true))return false;
        }elseif(in_array($key,['--sport','--dport'],true)){
            foreach($b as [$lo,$hi]){$covered=false;foreach($a as [$l,$h])if($l<=$lo&&$h>=$hi){$covered=true;break;}if(!$covered)return false;}
        }elseif(in_array($key,['--ctstate','--tcp-flags'],true)){if(array_diff($b,$a))return false;}
        elseif(in_array($key,['--icmp-type','--icmpv6-type'],true)){if(is_array($a)&&is_array($b)){if($a[0]>$b[0]||$a[1]<$b[1])return false;}elseif($a!==$b)return false;}
        elseif($a!==$b)return false;
    }
    return true;
}
/** Intersection of supported positive predicates; unknown matches are never inferred. */
function iptm_shadow_intersects(array $a,array $b): bool {
    foreach($a as $k=>$x){
        if(!isset($b[$k]))continue;$y=$b[$k];
        if(in_array($k,['-i','-o','--mac-source'],true)){if(!iptm_shadow_name_relation($x,$y,false))return false;
        }elseif(in_array($k,['-s','-d'],true)){
            if(!iptm_shadow_prefix_relation($x,$y,false))return false;
        }elseif(in_array($k,['--sport','--dport'],true)){
            $intersects=false;foreach($x as [$a1,$a2])foreach($y as [$b1,$b2])if(max($a1,$b1)<=min($a2,$b2))$intersects=true;if(!$intersects)return false;
        }elseif(in_array($k,['--ctstate','--tcp-flags'],true)){if(!array_intersect($x,$y))return false;}
        elseif(in_array($k,['--icmp-type','--icmpv6-type'],true)){if(is_array($x)&&is_array($y)&&max($x[0],$y[0])>min($x[1],$y[1]))return false; /* opaque names: possible overlap */}
        elseif($x!==$y)return false;
    }return true;
}
/** Only chains whose FIRST rule is an unconditional terminal verdict can
 * be summarized; never assume RETURN, stateful matches or runtime chains. */
function iptm_shadow_terminal_chains(string $text):array {
    try{$tables=iptm46_index($text);}catch(Throwable $e){return [];}
    $out=[];
    foreach($tables['filter']??[] as $name=>$data){
        if($data['policy']!=='-')continue;
        foreach($data['rules'] as $first){
            if(preg_match('/^-A '.preg_quote($name,'/').' (?:-j|--jump) (ACCEPT|DROP|REJECT)(?: --reject-with [a-z0-9-]+)?$/D',$first,$m)){$out[$name]=$m[1];break;}
            // LOG/NFLOG do not terminate the chain. Ignore only an unambiguous jump,
            // never a target-like substring inside a comment or escaped token.
            if(str_contains($first,'\\'))break;
            preg_match_all('/"[^"\r\n]*"|[^\s"]+/',$first,$parts);
            if(implode(' ',$parts[0])!==preg_replace('/[ \t]+/',' ',trim($first)))break;
            $jumps=array_values(array_filter(array_keys($parts[0]),fn($i)=>in_array($parts[0][$i],['-j','--jump','-g','--goto'],true)));
            if(count($jumps)!==1||!in_array($parts[0][$jumps[0]],['-j','--jump'],true)||!in_array($parts[0][$jumps[0]+1]??'',['LOG','NFLOG'],true))break;
        }
    }
    return $out;
}
function iptm_shadow_target(string $body): ?string {
    if(str_contains($body,'\\'))return null;
    preg_match_all('/"[^"\r\n]*"|[^\s"]+/',$body,$m);$tokens=$m[0];
    if(implode(' ',$tokens)!==preg_replace('/[ \t]+/',' ',trim($body)))return null;
    $j=[];foreach($tokens as $i=>$t)if(in_array($t,['-j','--jump','-g','--goto'],true))$j[]=$i;
    return count($j)===1?($tokens[$j[0]+1]??null):null;
}
/** Prove a called chain's verdict for the caller's predicate only. Do not
 * follow partially overlapping, dynamic or side-effecting matches. Returning
 * subchains are deliberately not treated as a terminal verdict for JUMP. */
function iptm_shadow_called_verdict(string $chain,array $context,array $chains,array $terminal,int &$budget,array $path=[]): ?string {
    if(isset($terminal[$chain]))return $terminal[$chain];
    if(isset($path[$chain])||count($path)>=16||($chains[$chain]['policy']??'')!=='-')return null;
    $path[$chain]=true;
    foreach($chains[$chain]['rules'] as $line){
        if(--$budget<0)return null;
        if(!preg_match('/^-A\s+\S+\s+(.+)$/D',$line,$m))return null;
        $target=iptm_shadow_target($m[1]);
        if(in_array($target,['LOG','NFLOG','ULOG'],true))continue;
        if(!preg_match('/^(?:(.*?)\s+)?(?:-j|--jump|-g|--goto)\s+([A-Za-z0-9_.:-]+)(?:\s+--reject-with [a-z0-9-]+)?$/D',$m[1],$t)||$target!==$t[2])return null;
        $p=iptm_shadow_predicate(trim($t[1]??''));if($p===null)return null;
        if(!iptm_shadow_intersects($p,$context))continue;
        if(!iptm_shadow_covers($p,$context))return null;
        if(in_array($target,['ACCEPT','DROP','REJECT'],true))return $target;
        if($target==='RETURN')return null;
        return iptm_shadow_called_verdict($target,$context,$chains,$terminal,$budget,$path);
    }
    return null;
}
/** Prove that multiple earlier rules with the same verdict cover a later
 * predicate along one finite dimension. Other dimensions must cover the
 * entire later predicate; dynamic IPSet membership is not a proof. */
function iptm_shadow_union(array $prior,array $pred,int &$budget): ?array {
    if(iptm_shadow_has_sets($pred))return null;
    foreach(['--sport','--dport','--ctstate','--tcp-flags'] as $key){
        if(!isset($pred[$key]))continue;
        $rest=$pred;unset($rest[$key]);$isRange=in_array($key,['--sport','--dport'],true);
        $by=[];
        foreach($prior as [$line,$p,$verdict]){
            if(--$budget<0)return null;
            if(!isset($p[$key])||iptm_shadow_has_sets($p))continue;
            $other=$p;unset($other[$key]);if(!iptm_shadow_covers($other,$rest))continue;
            $by[$verdict][]=['line'=>$line,'value'=>$p[$key]];
        }
        foreach($by as $verdict=>$parts){
            if(count($parts)<2)continue;
            $remaining=$pred[$key];$lines=[];
            foreach($parts as $part){
                if(--$budget<0)return null;
                $before=$remaining;
                if(!$isRange)$remaining=array_values(array_diff($remaining,$part['value']));
                else foreach($part['value'] as [$lo,$hi]){
                    $next=[];foreach($remaining as [$a,$b]){
                        if($hi<$a||$lo>$b){$next[]=[$a,$b];continue;}
                        if($a<$lo)$next[]=[$a,$lo-1];if($b>$hi)$next[]=[$hi+1,$b];
                    }$remaining=$next;
                }
                if($before!==$remaining)$lines[]=$part['line'];
                if(!$remaining&&count($lines)>=2)return ['lines'=>$lines,'verdict'=>$verdict,'dimension'=>$key];
            }
        }
    }
    return null;
}
function iptm_shadow_analysis(string $text): array {
    static $memo=[];
    $key=hash('sha256',$text);if(isset($memo[$key]))return $memo[$key];
    $result=iptm_shadow_analysis_uncached($text);
    if(count($memo)>=3)array_shift($memo);$memo[$key]=$result;return $result;
}
function iptm_shadow_analysis_uncached(string $text): array {
    $out=[];$union=[];$unmodeled=[];$table='';$prior=[];$budget=20000;$skipped=0;$limited=false;$seen=0;$modeled=0;$compared=0;$symbolic=0;$barriers=0;$resolved=0;$chainBudget=20000;$reasons=['nonterminal'=>0,'opaque-target'=>0,'unsupported-match'=>0];
    if(strlen($text)>2097152)return ['pairs'=>[],'skipped'=>0,'limited'=>true,'seen'=>0,'modeled'=>0,'compared'=>0,'symbolic'=>0,'barriers'=>0,'resolved'=>0,'reasons'=>$reasons,'union_proofs'=>[],'unmodeled_rows'=>[]];
    $terminal=iptm_shadow_terminal_chains($text);
    try{$chains=iptm46_index($text)['filter']??[];}catch(Throwable $e){$chains=[];}
    foreach(explode("\n",$text) as $idx=>$raw){
        $line=trim($raw);
        if(str_starts_with($line,'*')){$table=substr($line,1);$prior=[];continue;}
        if($line==='COMMIT'){$table='';continue;}
        if($table!=='filter'||!preg_match('/^(?:\[\d+:\d+\]\s+)?-A\s+([A-Za-z0-9_.:-]+)\s+(.+)$/D',$line,$m))continue;
        $chain=$m[1];$n=$idx+1;$seen++;
        $rawTarget=iptm_shadow_target($m[2]);
        $safeTarget=in_array($rawTarget,['ACCEPT','DROP','REJECT','RETURN','LOG','NFLOG','ULOG'],true)||isset($terminal[$rawTarget??'']);
        if(!preg_match('/^(?:(.*?)\s+)?(?:-j|--jump|-g|--goto)\s+([A-Za-z0-9_.:-]+)(?:\s+--reject-with [a-z0-9-]+)?$/D',$m[2],$t)){$skipped++;$why=$safeTarget?'nonterminal':'opaque-target';$reasons[$why]++;if(count($unmodeled)<6000)$unmodeled[]=['line'=>$n,'chain'=>$chain,'reason'=>$why];if(!$safeTarget){$prior[$chain]=[];$barriers++;}continue;}
        $pred=iptm_shadow_predicate(trim($t[1]??''));$target=in_array($t[2],['ACCEPT','DROP','REJECT','RETURN'],true)?$t[2]:($terminal[$t[2]]??'');
        if($target===''&&$pred!==null&&$rawTarget===$t[2]&&isset($chains[$rawTarget])&&$chainBudget>0){$target=iptm_shadow_called_verdict($rawTarget,$pred,$chains,$terminal,$chainBudget)??'';if($target!==''){$safeTarget=true;$resolved++;}}
        if(!$safeTarget){$prior[$chain]=[];$barriers++;}
        if($target===''){$skipped++;$why=$safeTarget?'nonterminal':'opaque-target';$reasons[$why]++;if(count($unmodeled)<6000)$unmodeled[]=['line'=>$n,'chain'=>$chain,'reason'=>$why];continue;}
        if($pred===null){$skipped++;$reasons['unsupported-match']++;if(count($unmodeled)<6000)$unmodeled[]=['line'=>$n,'chain'=>$chain,'reason'=>'unsupported-match'];continue;}
        $modeled++;if(iptm_shadow_has_sets($pred))$symbolic++;if($budget<=0){$limited=true;continue;}
        $compared++;$covered=false;$overlap=null;
        foreach($prior[$chain]??[] as [$first,$previous,$verdict]){
            if($budget--<=0){$limited=true;break;}
            $conditional=iptm_shadow_has_sets($previous)||iptm_shadow_has_sets($pred);
            if(iptm_shadow_covers($previous,$pred)){
                if(count($out)<30)$out[]=[$first,$n,$chain,$conditional?'conditional-shadow':'shadow',$verdict,$target];else $limited=true;$covered=true;break;
            }
            if($overlap===null&&$verdict!=='RETURN'&&$target!=='RETURN'&&(($verdict==='ACCEPT')!==($target==='ACCEPT'))&&iptm_shadow_intersects($previous,$pred))
                $overlap=[$first,$n,$chain,$conditional?'conditional-overlap':'overlap',$verdict,$target];
        }
        if(!$covered&&$budget>0){$proof=iptm_shadow_union($prior[$chain]??[],$pred,$budget);if($proof!==null){$covered=true;if(count($union)<30)$union[]=array_merge($proof,['line'=>$n,'chain'=>$chain,'target'=>$target]);else $limited=true;}}
        if(!$covered){
            if($overlap!==null){if(count($out)<30)$out[]=$overlap;else $limited=true;}
            if(count($prior[$chain]??[])<128)$prior[$chain][]=[$n,$pred,$target];else $limited=true;
        }
        if($budget<=0)$limited=true;
    }if($chainBudget<=0)$limited=true;return ['pairs'=>$out,'skipped'=>$skipped,'limited'=>$limited,'seen'=>$seen,'modeled'=>$modeled,'compared'=>$compared,'symbolic'=>$symbolic,'barriers'=>$barriers,'resolved'=>$resolved,'reasons'=>$reasons,'union_proofs'=>$union,'unmodeled_rows'=>$unmodeled];
}
/** Dedicated IPv6 view: no IPv4-specific topology assumptions. */
function iptm_shadow_review6_ui(string $text): string {
    $a=iptm_shadow_analysis($text);$g=iptm_filter_chain_graph($text);
    $out='<details class="card"><summary><b>Analisi statica IPv6</b> · '.count($a['pairs']).' segnalazioni</summary>';
    $out.='<p class="mut">Regole modellate: '.(int)$a['modeled'].'/'.(int)$a['seen'].' (IPSet simbolici: '.(int)$a['symbolic'].') · non modellate: '.(int)$a['skipped'].' · barriere di stato: '.(int)$a['barriers'].' · salti risolti nel contesto: '.(int)$a['resolved'].'. Analisi in sola lettura, non certifica il traffico reale.</p>';
    if($a['limited']||$a['skipped']||$a['symbolic']||!$g['available'])$out.='<p class="msg warn" role="status">Copertura incompleta: verificare predicati dinamici, limiti e sintassi nativa.</p>';
    foreach(['cycles'=>'Cicli potenziali','missing'=>'Catene mancanti','unknown'=>'Target non verificati'] as $key=>$label){$v=$g[$key]??[];if($v)$out.='<p class="msg warn">'.h($label).': '.h(implode(', ',array_slice($v,0,10))).'</p>';}
    if($a['pairs']){$out.='<div data-iptm-layout="scroll"><table><thead><tr><th scope="col">Righe</th><th scope="col">Catena</th><th scope="col">Riscontro</th></tr></thead><tbody>';
        foreach($a['pairs'] as [$first,$later,$chain,$kind,$before,$after])$out.='<tr><td>'.(int)$first.' → '.(int)$later.'</td><td>'.h($chain).'</td><td>'.h((match($kind){'shadow'=>'Inclusione statica','conditional-shadow'=>'Inclusione condizionata IPSet','conditional-overlap'=>'Intersezione condizionata IPSet',default=>'Sovrapposizione potenziale'}).' · '.$before.' → '.$after).'</td></tr>';
        $out.='</tbody></table></div>';}
    return $out.iptm_shadow_evidence_ui($a).'</details>';
}
function iptm_shadow_evidence_ui(array $a): string {
    $out='';
    if(!empty($a['union_proofs'])){
        $out.='<details><summary>Oscuramenti dimostrati da più regole ('.count($a['union_proofs']).')</summary><div data-iptm-layout="scroll"><table><thead><tr><th scope="col">Regola</th><th scope="col">Catena</th><th scope="col">Righe precedenti</th><th scope="col">Verdetto</th></tr></thead><tbody>';
        foreach($a['union_proofs'] as $p)$out.='<tr><td>'.(int)$p['line'].'</td><td>'.h($p['chain']).'</td><td>'.h(implode(', ',$p['lines'])).'</td><td>'.h($p['verdict'].' → '.$p['target']).'</td></tr>';
        $out.='</tbody></table></div></details>';
    }
    if(!empty($a['unmodeled_rows'])){
        $labels=['nonterminal'=>'Non terminale / logging','opaque-target'=>'Target non risolto','unsupported-match'=>'Predicato non modellato'];
        $out.='<details><summary>Regole non modellate ('.count($a['unmodeled_rows']).')</summary><div data-iptm-layout="scroll"><table><thead><tr><th scope="col">Riga</th><th scope="col">Catena</th><th scope="col">Motivo</th></tr></thead><tbody>';
        foreach($a['unmodeled_rows'] as $p)$out.='<tr><td>'.(int)$p['line'].'</td><td>'.h($p['chain']).'</td><td>'.h($labels[$p['reason']]??$p['reason']).'</td></tr>';
        $out.='</tbody></table></div></details>';
    }return $out;
}
function iptm_proven_shadows(string $text): array {
    return array_values(array_map(fn($p)=>array_slice($p,0,3),array_filter(iptm_shadow_analysis($text)['pairs'],fn($p)=>$p[3]==='shadow')));
}
/** Read-only graph of declared filter chains. Potential reachability only:
 * predicates, runtime state and external targets are not proof of a path. */
function iptm_table_chain_graphs(string $text): array {
    try {$tables=iptm46_index($text);}catch(Throwable $e){return [];}
    return iptm_table_chain_graphs_from_index($tables);
}
/** Reuse the validated, local index in an explicit read-only audit. */
function iptm_table_chain_graphs_from_index(array $tables): array {
    $result=[];
    foreach($tables as $table=>$index){
        $edges=[];$roots=[];$missing=[];$unknown=[];
        $native=['ACCEPT','DROP','REJECT','RETURN','LOG','NFLOG','ULOG','QUEUE','NFQUEUE','DNAT','SNAT','MASQUERADE','REDIRECT','NETMAP','MARK','CONNMARK','CT','NOTRACK','TCPMSS','TPROXY','TTL','HL','DSCP','TOS','CLASSIFY','SECMARK','CONNSECMARK','SYNPROXY','AUDIT','TRACE','SET','RATEEST','TEE','IDLETIMER','CHECKSUM','HMARK','LED','ECN','CLUSTERIP','TARPIT','NETFLOW'];
        foreach($index as $name=>$data){
            $edges[$name]=[];if($data['policy']!=='-')$roots[]=$name;
            foreach($data['rules'] as $line){
                // Quoted comment tokens cannot introduce a jump.
                preg_match_all('/"[^"]*"|\'[^\']*\'|\S+/',$line,$tokens);
                foreach($tokens[0] as $i=>$tok){
                    if(!in_array($tok,['-j','--jump','-g','--goto'],true))continue;
                    $dst=$tokens[0][$i+1]??'';
                    if(isset($index[$dst]))$edges[$name][$dst]=true;
                    elseif(in_array($tok,['-g','--goto'],true)||preg_match('/^IPTM(?:[0-9]+)?-/D',$dst))$missing[$name.' → '.$dst]=true;
                    elseif(!in_array($dst,$native,true))$unknown[$name.' → '.$dst]=true;
                    break;
                }
            }
        }
        // Reachability and cycle detection are separate; an unreachable chain
        // may still contain a cycle. Iterative DFS avoids deep recursion.
        $reachable=[];$todo=$roots;
        while($todo){$node=array_pop($todo);if(isset($reachable[$node]))continue;$reachable[$node]=true;foreach($edges[$node] as $dst=>$_)if(!isset($reachable[$dst]))$todo[]=$dst;}
        $color=[];$cycles=[];$budget=24000;
        foreach(array_keys($edges) as $root){
            if(isset($color[$root]))continue;
            $stack=[[$root,false]];
            while($stack){
                if(--$budget<0)break 2;
                [$node,$done]=array_pop($stack);
                if($done){$color[$node]=2;continue;}
                if(($color[$node]??0)===1){$cycles[$node]=true;continue;}
                if(($color[$node]??0)===2)continue;
                $color[$node]=1;$stack[]=[$node,true];
                foreach(array_reverse(array_keys($edges[$node])) as $dst){
                    if(($color[$dst]??0)===1)$cycles[$dst]=true;
                    elseif(!isset($color[$dst]))$stack[]=[$dst,false];
                }
            }
        }
        $result[$table]=['available'=>$budget>=0,'cycles'=>array_keys($cycles),'unreachable'=>array_values(array_diff(array_keys($edges),array_keys($reachable))),'missing'=>array_keys($missing),'unknown'=>array_keys($unknown)];
    }
    return $result;
}
function iptm_filter_chain_graph(string $text): array {
    return iptm_table_chain_graphs($text)['filter']??['available'=>false,'cycles'=>[],'unreachable'=>[],'missing'=>[]];
}
function iptm_policy_findings(string $text, array $S = []): array {
    if (strlen($text)>2_097_152) return [['severity'=>'alto','title'=>'Bozza troppo grande','detail'=>'Analisi sospesa oltre 2 MiB','where'=>'rules.v4']];
    $findings=[];
    $add=static function(string $severity,string $title,string $detail,string $where) use (&$findings):void {
        if(count($findings)<60)$findings[]=compact('severity','title','detail','where');
    };
    $graphs=iptm_table_chain_graphs($text);if(!$graphs)$add('alto','Struttura non indicizzabile','Bozza incompleta, non supportata o oltre i limiti: il grafo non è stato verificato.','ruleset');
    foreach($graphs as $table=>$graph){
        if(!$graph['available']){$add('medio','Grafo incompleto','Limite di analisi raggiunto.',$table);continue;}
        foreach(array_slice($graph['cycles'],0,10) as $chain)$add('alto','Ciclo potenziale tra catene','Il grafo dei salti contiene un ciclo. Verificare con iptables-restore --test; i predicati non sono simulati.',$table.'/'.$chain);
        foreach(array_slice($graph['unreachable'],0,10) as $chain)$add('basso','Catena senza percorso statico dai punti di ingresso','Nessun salto dichiarato la collega alle catene predefinite. Può essere agganciata a runtime; non eliminarla automaticamente.',$table.'/'.$chain);
        foreach(array_slice($graph['missing'],0,10) as $chain)$add('alto','Riferimento a catena senza dichiarazione','Verificare il target e la gestione delle catene runtime.',$table.'/'.$chain);
        foreach(array_slice($graph['unknown']??[],0,10) as $target)$add('medio','Target non verificato','Potrebbe essere una catena mancante o un’estensione esterna; verificare con il test nativo.',$table.'/'.$target);
    }
    $analysis=iptm_shadow_analysis($text);
    $owned='';$tab='';$counts=[];$wg=(string)($S['wg_if']??'wg0');
    $iotPolicy=[];$macHooks=[];$managedIoT=[];$managedRuleMacs=[];$lan=(string)($S['lan_nets']??'');
    foreach ((array)($S['iot_policies']??[]) as $mac=>$flags) {
        if(is_string($mac) && preg_match('/^(?:[a-f0-9]{2}:){5}[a-f0-9]{2}$/iD',$mac) && is_array($flags) && $flags)
            $managedIoT[strtolower($mac)]=true;
    }
    $lockoutPorts=[];$sshLimitSeen=false;$sshLimitAt=null;$accepts=[];$unscoped=[];$repeated=[];
    foreach(explode("\n",$text) as $index=>$row){
        $line=trim($row);
        if(str_starts_with($line,'*')){$tab=substr($line,1);$owned='';continue;}
        if($line==='COMMIT'){$tab='';$owned='';continue;}
        if(str_starts_with($line,'# >>> IPTM:')){$owned=explode(' ',substr($line,11),2)[0];continue;}
        if(str_starts_with($line,'# <<< IPTM:')){$owned='';continue;}
        if ($tab==='filter' && preg_match('/^:(INPUT|FORWARD) ACCEPT /',$line,$pm))
            $add('critico','Policy predefinita permissiva: '.$pm[1],'Un pacchetto non intercettato da alcuna regola viene accettato. Verificare regole terminali e abilitare policy DROP con rollback.','riga '.($index+1));
        if ($tab==='filter' && preg_match('/^-A (INPUT|FORWARD) .*--match-set (iptm_allow|fq_[a-z0-9]+) (src|dst).* -j ACCEPT$/',$line))
            $add('critico','Eccezione lista trasformata in permesso globale','L’indirizzo non costituisce un’autorizzazione di servizio. Rigenerare le sezioni gestite e verificare quelle manuali.','riga '.($index+1));
        if($tab==='raw'&&preg_match('/^-A PREROUTING .* -j CT --helper /',$line)&&(!preg_match('/(?:^|\s)-i /',$line)||!preg_match('/(?:^|\s)-s /',$line)||!preg_match('/(?:^|\s)-d /',$line)))$add('alto','ALG senza ambito verificato','Specificare ingresso, rete sorgente e server di destinazione.','riga '.($index+1));
        if($tab!=='filter'||!preg_match('/^-A\s+(INPUT|FORWARD|\S+)\s+/',$line,$mm))continue;
        $chain=$mm[1];$at='riga '.($index+1).($owned!==''?' · IPTM:'.$owned:' · regola manuale');
        if($chain==='INPUT' && preg_match('/(?:^|\s)-j ACCEPT(?:\s|$)/',$line)){
            $source='';if(preg_match('/(?:^|\s)-s\s+(\S+)/',$line,$m))$source=$m[1];
            $protocol='';if(preg_match('/(?:^|\s)-p\s+(tcp|udp)\b/',$line,$m))$protocol=$m[1];
            $ports='';if(preg_match('/--dports?\s+([0-9,:]+)/',$line,$m))$ports=$m[1];
            if($protocol==='udp'&&in_array('5353',explode(',',$ports),true)&&!preg_match('/(?:^|\s)-i /',$line)&&$source==='')$add('alto','mDNS aperto senza ambito LAN','Limitare discovery alle sorgenti e ingressi verificati.',$at);
            if($protocol==='udp'&&$ports===(string)($S['wg_port']??51820)&&!preg_match('/(?:^|\s)-i /',$line)&&$source==='')$add('medio','Listener VPN globale','Verificare il modulo VPN e limitare gli ingressi alla WAN e LAN autorizzate.',$at);
            if(preg_match('/(?:^|\s)-i '.preg_quote($wg,'/').'(?:\s|$)/',$line)&&$source!==''&&$protocol===''&&$ports===''&&!str_contains($line,'--ctstate RELATED'))$add('alto','Accesso completo al router da VPN','Scelta esplicita ad alto privilegio: preferire porte locali e peer autorizzati.',$at);
            if($source!=='' && $lan!=='' && iptm_scope_within_lan($source,$lan) &&
               !preg_match('/(?:^|\s)(?:!\s+)?-i\s+/', $line))
                $unscoped[$owned?:'manual'][]=$at;
            if($protocol==='tcp'&&$ports!==''){
                foreach(explode(',',$ports) as $pt){
                    if($pt==='22' && $owned==='lockout')$lockoutPorts[]=[$index,$at];
                    if($pt==='22' || $pt==='80' || $pt==='443' || $pt==='53')$counts[$source.'|'.$protocol.'|'.$pt][]=[$at,$owned];
                }
            }
            if($ports!=='' && $protocol!==''){
                foreach(explode(',',$ports) as $pt){
                    if(!ctype_digit($pt))continue;
                    $key=$source.'|'.$protocol.'|'.$pt;
                    if(isset($accepts[$key]) && $owned!=='')$repeated[$owned][]=$at;
                    $accepts[$key]??=$at;
                }
            }
        }
        if($chain==='INPUT' && str_starts_with($owned,'ssh-acc') && preg_match('/(?:^|\s)--ctstate NEW\s+--syn(?:\s|$)/',$line)){$sshLimitSeen=true;$sshLimitAt??=$index;}
        if ($chain==='FORWARD' && str_starts_with($owned,'iot-') &&
            preg_match('/(?:^|\s)--mac-source\s+((?:[0-9a-f]{2}:){5}[0-9a-f]{2})/i',$line,$managedMatch))
            $managedRuleMacs[strtolower($managedMatch[1])]=true;
        if($chain==='FORWARD' && preg_match('/(?:^|\s)-o\s+'.preg_quote($wg,'/').'(?:\s|$)/',$line) && !preg_match('/!\s+-o\s+|(?:^|\s)-o\s+!\s+/',$line) && preg_match('/\s-j\s+ACCEPT(?:\s|$)/',$line)
           && !preg_match('/\s-s\s+|\s--ctstate\s+|\s-d\s+|\s--dport/', $line))
            $add('alto','FORWARD aperto indiscriminatamente verso WireGuard','Consente nuove connessioni verso i peer VPN. Disattiva questa riga, oppure abilita esplicitamente il percorso LAN → WireGuard.',$at);
        if($chain==='FORWARD' && preg_match('/\s-m mac\s+--mac-source\s+((?:[0-9a-f]{2}:){5}[0-9a-f]{2})/i',$line,$ma))
            $iotPolicy[strtolower($ma[1])]=true;
        if(($chain==='INPUT'||$chain==='FORWARD') && preg_match('/-m mac\s+--mac-source\s+((?:[0-9a-f]{2}:){5}[0-9a-f]{2}).*\s-j IPTM-MAC-(?:IN|FWD)/i',$line,$ma))
            $macHooks[strtolower($ma[1])]=true;
        if(str_contains($line,'IPTM-TELNET') && $owned==='limit-telnet')
            $add('basso','Limiter Telnet WAN superfluo','Un contatore sulla porta 23 non protegge una porta che rimane chiusa. Evita lavoro kernel inutile.',$at);
    }
    if($sshLimitSeen && $lockoutPorts && min(array_column($lockoutPorts,0)) < $sshLimitAt)
        $add('alto','SSH scavalca il controllo brute-force','ACCEPT di gestione prima di recent/connlimit sulla porta 22. Il generatore nuovo esclude SSH dal lockout.',implode(', ',array_slice(array_column($lockoutPorts,1),0,3)));
    // Keep actionable high-severity findings visible even on large legacy dumps:
    // group per section rather than letting hundreds of repeated INPUT accepts
    // exhaust the UI's bounded warning budget.
    foreach($unscoped as $section=>$spots)$add('alto','ACCEPT LAN senza interfaccia · '.$section,
        count($spots).' regole basate solo sull’IP sorgente; verificare ingresso LAN/WAN. Impostare la topologia in Setup e rigenerare solo le sezioni IPTM, senza alterare le regole manuali.',
        implode(', ',array_slice($spots,0,2)));
    foreach($repeated as $section=>$spots)$add('medio','Aperture sovrapposte · '.$section,
        count($spots).' autorizzazioni con subnet/protocollo/porta ripetuti. Verificare le differenze di condizioni prima di deduplicare.',
        implode(', ',array_slice($spots,0,2)));
    foreach($counts as $key=>$hits)if(count($hits)>=3){
        $parts=explode('|',$key);$add('medio','Aperture duplicate '.$parts[1].'/'.$parts[2],count($hits).' regole per lo stesso ambito: usare aggregazione delle porte nei profili IPTM.',$hits[0][0]);
    }
    // UI-managed `IPTM:iot-<mac>` rules stand alone; they do NOT need the
    // optional IPTM-MAC-IN/FWD chain. Comparing every MAC rule to that jump
    // produced false security alerts and led operators to delete working IoT ACLs.
    $unmanaged=array_values(array_diff(array_keys($iotPolicy),array_keys($macHooks),array_keys($managedRuleMacs)));
    if($unmanaged)$add('medio','Regole MAC esterne da verificare',count($unmanaged).' MAC in FORWARD senza salto IPTM-MAC né sezione IoT gestita dalla UI. Controlla Warden o le regole manuali; non eliminarle automaticamente.','FORWARD / IoT');
    $missingUi=array_values(array_diff(array_keys($managedIoT),array_keys($managedRuleMacs)));
    if($missingUi)$add('alto','Policy IoT UI assenti dalla bozza',count($missingUi).' policy salvate nella UI non hanno una regola IPTM:iot-<mac> nella bozza. Controlla le reti e rigenera; le preferenze non vengono cancellate.','Zone IoT / rigenerazione');
    $staleUi=array_values(array_diff(array_keys($managedRuleMacs),array_keys($managedIoT)));
    // Without settings context, a rules.v4 can be independently imported: no
    // claim that its sections are stale merely because $S was omitted.
    if(array_key_exists('iot_policies',$S) && $staleUi)
        $add('medio','Sezioni IoT da riconciliare',count($staleUi).' sezioni IPTM:iot-<mac> non corrispondono a policy abilitate nelle impostazioni correnti. Non rimuovere senza verifica del profilo UI.','Zone IoT / rigenerazione');
    $dns=array_values(array_intersect(['pihole','adguard','unbound','dnsmasq'],(array)($S['apps']??[])));
    if(count($dns)>1)$add('basso','Profili DNS multipli selezionati',implode(', ',$dns).': i profili aprono porte, non decidono quale resolver è realmente in ascolto; la porta 53 viene deduplicata nel nuovo generatore.','Porte software');
    if(!empty($S['iot_policies']) || $iotPolicy)$add('medio','Isolamento IoT MAC limitato al livello 3','Il traffico L2 tra dispositivi della stessa subnet (ARP, broadcast e IPv6 link-local) non attraversa necessariamente iptables; servono VLAN o isolamento client sull’AP.','Zone IoT');
    if((!empty($S['single_nic']) || (!empty($S['wan_if'])&&($S['wan_if']??'')===($S['lan_if']??''))) && !empty($S['wan_if']))
        $add('medio','WAN/LAN condivise','Impossibile certificare l’origine LAN tramite la sola interfaccia '.$S['wan_if'].'. L’anti-spoof RFC1918 sulla stessa interfaccia romperebbe il traffico legittimo; non viene generato automaticamente.','Setup / bond');
    if (!empty($S['lan_nets']) && !iptm_management_nets($S))
        $add('alto','Rete di amministrazione non univoca','Indicare CIDR amministrativi separati dalle reti ospiti e di transito. Il nuovo anti-lockout non concede accesso a tutte le LAN.','Sicurezza / Anti-lockout');
    foreach (iptm_management_nets($S) as $mgmtNet) if (iptm_management_ingress($mgmtNet,$S)==='')
        $add('medio','Ingresso amministrativo non verificato','Il CIDR '.$mgmtNet.' non ha un vincolo di ingresso verificabile; configurare la mappa subnet/interfaccia.','Setup / topologia');
    foreach($analysis['pairs'] as [$first,$later,$chain,$kind,$before,$after]){
        $opposite=($before==='ACCEPT')!==($after==='ACCEPT');
        if(str_starts_with($kind,'conditional-')){
            $add('medio','Confronto condizionato IPSet in '.$chain,$before.' → '.$after.'. Appartenenza simbolica, contenuto e stato dei set non verificati. Non costituisce prova di raggiungibilità o ridondanza.','righe '.$first.' → '.$later);continue;
        }
        $add($kind==='shadow'&&$opposite?'alto':'medio',
            ($kind==='shadow'?($opposite?'Verdetto oscurato':'Regola oscurata'):'Conflitto parziale potenziale').' in '.$chain,
            $before.' → '.$after.'. '.($kind==='shadow'?'Inclusione statica nella stessa catena.':'Intersezione statica; verificare la precedenza e i percorsi effettivi.').' Nessuna modifica automatica.', 'righe '.$first.' → '.$later);
    }
    foreach($analysis['union_proofs'] as $proof)$add('medio','Oscuramento congiunto in '.$proof['chain'],'Le regole precedenti coprono la dimensione '.$proof['dimension'].' con verdetto '.$proof['verdict'].'. Nessuna rimozione automatica.','righe '.implode(', ',$proof['lines']).' → '.$proof['line']);
    if($analysis['limited']||$analysis['skipped']||$analysis['symbolic'])$findings[]=['severity'=>'medio','title'=>'Copertura semantica parziale','detail'=>'Regole modellate: '.$analysis['modeled'].'/'.$analysis['seen'].'; di cui IPSet simbolici: '.$analysis['symbolic'].'; avviate al confronto entro il budget: '.$analysis['compared'].'; non modellate: '.$analysis['skipped'].'; target opachi: '.$analysis['reasons']['opaque-target'].'; predicati non supportati: '.$analysis['reasons']['unsupported-match'].'; regole non terminali: '.$analysis['reasons']['nonterminal'].'; barriere di stato: '.$analysis['barriers'].'; salti risolti nel contesto: '.$analysis['resolved'].'. '.($analysis['limited']?'Limite di analisi raggiunto. ':'').'Stato dinamico, salti non risolti e predicati non supportati richiedono verifica separata.','where'=>'filter'];
    // Prioritize real security issues over repeated housekeeping findings.
    $rank=['critico'=>0,'alto'=>1,'medio'=>2,'basso'=>3];
    usort($findings,fn($a,$b)=>($rank[$a['severity']]??4)<=>($rank[$b['severity']]??4));
    return $findings;
}
/** Compact, escaped notice. The apply action stays in existing rollback UI. */
function iptm_policy_review_ui(string $draft,array $S):string {
    $issues=iptm_policy_findings($draft,$S);
    $high=count(array_filter($issues,fn($f)=>in_array($f['severity'],['alto','critico'],true)));
    $out='<details class="card" id="iptm-policy-review"><summary><b>Revisione sicurezza e ridondanze</b> · '.count($issues).' segnalazioni'.($high?' · '.$high.' prioritarie':'').'</summary>';
    $numIoT=count(array_filter((array)($S['iot_policies']??[]),fn($f)=>is_array($f)&&$f));
    $out.='<p class="mut">Analisi statica IPv4 della bozza in sola lettura; include un grafo statico dei salti, intervalli multiport, MAC e catene con verdetto terminale incondizionato anche dopo LOG/NFLOG, negazioni CIDR e flag TCP; non simula tutti i predicati, lo stato dinamico o il traffico reale. Le regole manuali, IoT Warden e quelle esterne restano invariate; nessuna modifica al firewall attivo.</p>';
    $out.='<p><b>Policy IoT gestite dalla UI: '.$numIoT.'</b> — conservate durante la rigenerazione se sono ancora selezionate. La loro presenza non richiede necessariamente un salto verso IPTM-MAC-FWD.</p>';
    if(!$issues)$out.='<p class="msg ok">Nessuna delle anomalie note rilevata nella bozza. Questa verifica non sostituisce un audit completo.</p>';
    else {
        $out.='<div data-iptm-layout="scroll"><table><thead><tr><th>Priorità</th><th>Problema</th><th>Verifica / correzione</th></tr></thead><tbody>';
        foreach($issues as $i)$out.='<tr><td>'.h($i['severity']).'</td><td><b>'.h($i['title']).'</b><p class="mut">'.h($i['where']).'</p></td><td>'.h($i['detail']).'</td></tr>';
        $out.='</tbody></table></div>';
    }
    $out.='<p class="row"><a class="btn s" href="?p=setup">Topologia WAN/LAN</a> <a class="btn s" href="?p=router">Servizi router</a> <a class="btn s" href="?p=apps">Porte software</a> <a class="btn s" href="?p=vpn">WireGuard</a> <a class="btn s" href="?p=zones">MAC/IoT</a></p>';
    return $out.iptm_shadow_evidence_ui(iptm_shadow_analysis($draft)).'</details>';
}

// Compatibility validator for previously saved compact IoT rules. No editor or staging action.
function iptm46_index(string $text): array {
    if(strlen($text)>1048576||substr_count($text,"\n")>6000)throw new InvalidArgumentException('Ruleset oltre il limite di analisi.');
    $tables=[];$table=null;$n=0;
    foreach(explode("\n",$text) as $raw){$n++;$line=trim($raw);if($line===''||$line[0]==='#')continue;
        if(preg_match('/^\*(raw|mangle|nat|filter|security)$/D',$line,$m)){
            if($table!==null||isset($tables[$m[1]]))throw new InvalidArgumentException('Tabella ripetuta o non chiusa, riga '.$n);
            $table=$m[1];$tables[$table]=[];continue;
        }
        if($line==='COMMIT'){if($table===null)throw new InvalidArgumentException('COMMIT inatteso.');$table=null;continue;}
        if($table===null)throw new InvalidArgumentException('Direttiva fuori tabella, riga '.$n);
        if(preg_match('/^:([A-Za-z0-9_.:-]{1,28}) (ACCEPT|DROP|-) \[\d+:\d+\]$/D',$line,$m)){
            if(isset($tables[$table][$m[1]]))throw new InvalidArgumentException('Catena ripetuta.');$tables[$table][$m[1]]=['policy'=>$m[2],'rules'=>[]];continue;
        }
        if(preg_match('/^(?:\[\d+:\d+\]\s+)?(-A ([A-Za-z0-9_.:-]{1,28}) .+)$/D',$line,$m)&&isset($tables[$table][$m[2]])){
            $tables[$table][$m[2]]['rules'][]=$m[1];continue;
        }
        throw new InvalidArgumentException('Sintassi non indicizzabile, riga '.$n);
    }
    if($table!==null||!isset($tables['filter']['INPUT'],$tables['filter']['FORWARD'],$tables['filter']['OUTPUT']))throw new InvalidArgumentException('Ruleset incompleto: tabella filter e COMMIT richiesti.');
    foreach($tables as &$chains)ksort($chains,SORT_STRING);unset($chains);ksort($tables,SORT_STRING);return $tables;
}
/** Stateless, side-effect-free predicates from the legacy IoT compiler only. */
function iptm46_iot_match(string $line): ?array {
    if(preg_match('/^-A INPUT -m mac --mac-source ((?:[0-9a-f]{2}:){5}[0-9a-f]{2})( -m conntrack --ctdir ORIGINAL -p (?:tcp ! --dport 53|udp -m multiport ! --dports 53,67)) -j DROP$/D',$line,$m))return [$m[1],$m[2]];
    if(!preg_match('/^-A FORWARD -m mac --mac-source ((?:[0-9a-f]{2}:){5}[0-9a-f]{2})(.*?) -j DROP$/D',$line,$m))return null;
    $tail=$m[2];if($tail!==''&&!preg_match('/^ (?:(?:-m conntrack --ctdir ORIGINAL )?-d [0-9A-Fa-f:.]+(?:\/\d{1,3})?|-o [A-Za-z0-9][A-Za-z0-9_.-]{0,14}|-p (?:tcp|udp) --dport (?:53|853|443|1723)|-p udp -m multiport --dports 500,4500,1194,51820)$/D',$tail))return null;
    return [$m[1],$tail];
}
/** Recognize only the exact compact representation of a legacy MAC DROP group.
 * No arbitrary jump is whitelisted. Expanding it reuses the original IoT guard. */
function iptm46_expand_compact(string $text): string {
    $text=str_replace("\r\n","\n",$text);
    $index=iptm46_index($text);$lines=explode("\n",$text);$out=[];$used=[];$table='';$total=count($lines);
    for($i=0;$i<$total;$i++){
        $line=$lines[$i];if(str_starts_with($line,'*'))$table=substr($line,1);if($line==='COMMIT')$table='';
        if($table==='filter'&&preg_match('/^# >>> IPTM:(iot-g[1-9][0-9]*|iot-local) - /D',$line,$m)){
            $chain='IPTM46-I-'.substr(hash('sha256',$m[1]),0,12);$parent=$m[1]==='iot-local'?'INPUT':'FORWARD';
            if(isset($index['filter'][$chain])){
                if(isset($used[$chain])||$index['filter'][$chain]['policy']!=='-')throw new RuntimeException('Catena IoT compatta duplicata o non valida.');
                $end=$i+1;while($end<$total&&$lines[$end]!=='# <<< IPTM:'.$m[1]&&!str_starts_with($lines[$end],'# >>>')&&$lines[$end]!=='COMMIT')$end++;
                if($end>=$total||$lines[$end]!=='# <<< IPTM:'.$m[1])throw new RuntimeException('Marcatore IoT compatto incompleto.');
                $macs=[];$pred=[];$phase=0;
                foreach(array_slice($lines,$i+1,$end-$i-1) as $r){
                    if(str_starts_with($r,'# IPTM-RULE-ID: ')&&iptm_rule_uuid_valid(substr($r,strlen('# IPTM-RULE-ID: '))))continue;
                    if(!$phase&&preg_match('/^-A '.$parent.' -m mac --mac-source ((?:[0-9a-f]{2}:){5}[0-9a-f]{2}) -j '.preg_quote($chain,'/').'$/D',$r,$mm)){
                        if(isset($macs[$mm[1]]))throw new RuntimeException('MAC compatto duplicato.');$macs[$mm[1]]=true;continue;
                    }
                    $phase=1;if(!str_starts_with($r,'-A '.$chain.' '))throw new RuntimeException('Corpo IoT compatto non riconosciuto.');
                    $tail=substr($r,strlen('-A '.$chain));$p=iptm46_iot_match('-A '.$parent.' -m mac --mac-source 02:00:00:00:00:01'.$tail);
                    if($p===null)throw new RuntimeException('Predicato IoT compatto non riconosciuto.');$pred[]=$tail;
                }
                if(count($macs)<2||!$pred||count($macs)*count($pred)>6000||count($pred)!==count($index['filter'][$chain]['rules']))throw new RuntimeException('Gruppo IoT compatto incompleto.');
                // Reject references or definitions anywhere outside this block (including goto).
                $refs=0;foreach($index as $t=>$cs)foreach($cs as $c=>$info){if($c===$chain&&$t!=='filter')throw new RuntimeException('Catena IoT presente in altra tabella.');foreach($info['rules'] as $r)if(str_contains($r,$chain)){if($c===$chain){if(!str_starts_with($r,'-A '.$chain.' '))throw new RuntimeException('Definizione IoT non canonica.');}else{if(!preg_match('/^-A '.$parent.' -m mac --mac-source (?:[0-9a-f]{2}:){5}[0-9a-f]{2} -j '.preg_quote($chain,'/').'$/D',$r))throw new RuntimeException('Riferimento IoT non canonico.');$refs++;}}}
                if($refs!==count($macs))throw new RuntimeException('Riferimenti esterni a catena IoT compatta.');
                $out[]=$line;foreach(array_keys($macs) as $mac)foreach($pred as $tail)$out[]='-A '.$parent.' -m mac --mac-source '.$mac.$tail;
                $out[]=$lines[$end];$used[$chain]=true;$i=$end;continue;
            }
        }$out[]=$line;
    }
    foreach($index as $t=>$cs)foreach($cs as $c=>$data)if(str_starts_with($c,'IPTM46-I-')&&!isset($used[$c])){
        // Regeneration can leave an empty unreferenced chain. Do not silently
        // accept a nonempty unknown chain as a certified compact policy.
        if($data['rules'])throw new RuntimeException('Catena IoT compatta non riconciliata.');
    }
    $expanded=implode("\n",$out);if(strlen($expanded)>2097152||count($out)>12000)throw new RuntimeException('Espansione IoT oltre il limite.');return $expanded;
}

/** Only compiler-owned, late IPv4 WireGuard ACCEPTs are eligible for
 * automatic recommendation. Early ceilings and all other policy stay intact.
 * No I/O, no model-generated commands, no firewall application.
 */
function iptm_semantic_grant_predicate(string $rule,string $chain): ?array {
    if(!in_array($chain,['INPUT','FORWARD'],true)||
       !preg_match('/^-A '.preg_quote($chain,'/').' (.+) -j ACCEPT$/D',$rule,$m))return null;
    // The existing shadow parser is deliberately restricted further here.
    // No comments, IPSet, negation, flags, dynamic extensions or opaque matches.
    if(!preg_match('/^(?:(?:-i|-o|-s|-d|-p|--ctstate|--dport|--dports|-m) [A-Za-z0-9_.,:\/-]+)(?: (?:-i|-o|-s|-d|-p|--ctstate|--dport|--dports|-m) [A-Za-z0-9_.,:\/-]+)*$/D',$m[1]))return null;
    preg_match_all('/(?:^| )-m ([^ ]+)/',$m[1],$mods);
    if(array_diff($mods[1],['tcp','udp','conntrack','multiport']))return null;
    $p=iptm_shadow_predicate($m[1]);
    if($p===null||array_diff(array_keys($p),['-i','-o','-s','-d','-p','--ctstate','--dport']))return null;
    if(($p['--ctstate']??null)!==['NEW']||!in_array($p['-p']??null,['tcp','udp'],true)||!isset($p['--dport'],$p['-s'],$p['-i']))return null;
    foreach(['-s','-d'] as $k)if(isset($p[$k])&&($p[$k][2]!==32||$p[$k][3]))return null;
    foreach(['-i','-o'] as $k)if(isset($p[$k])&&($p[$k][1]||str_ends_with($p[$k][0],'+')))return null;
    return $p;
}
/** Within a contiguous run of plain ACCEPTs only, a covering rule can
 * safely replace a narrower one. Iterate survivors, so a deleted rule is
 * never used as proof. Preserve order and every opaque barrier.
 */
function iptm_semantic_grant_plan(array $rules,string $chain,bool $general=false): array {
    $out=[];$proofs=[];$run=[];$budget=16000;
    if(count($rules)>512)return ['rules'=>$rules,'proofs'=>[],'limited'=>true];
    $flush=static function()use(&$run,&$out,&$proofs,&$budget):void{
        $keep=[];
        foreach($run as $i=>[$raw,$p])$keep[$i]=true;
        foreach($run as $i=>[$raw,$p]){
            if(!$keep[$i])continue;
            foreach($run as $j=>[$cover,$wide]){
                if(--$budget<0)break 2;
                if($i===$j||!$keep[$j]||!iptm_shadow_covers($wide,$p))continue;
                // Equivalent predicates: keep the first occurrence.
                if(iptm_shadow_covers($p,$wide)&&$j>$i)continue;
                $keep[$i]=false;break;
            }
        }
        // Each removed predicate must still be covered by a surviving rule
        // in this same run, never across an opaque barrier.
        foreach($run as $i=>[$raw,$p])if(!$keep[$i]){
            $covered=false;foreach($run as $j=>[$cover,$wide]){if(--$budget<0)break;if($keep[$j]&&iptm_shadow_covers($wide,$p)){$covered=true;break;}}
            if(!$covered){$budget=-1;break;}
            $proofs[]=['removed'=>$raw,'covered_by'=>$cover];
        }
        foreach($run as $i=>[$raw,$p])if($keep[$i])$out[]=$raw;
        $run=[];
    };
    foreach($rules as $rule){
        $p=is_string($rule)?($general?iptm_semantic_plain_accept($rule,$chain):iptm_semantic_grant_predicate($rule,$chain)):null;
        if($p===null){$flush();$out[]=$rule;}else $run[]=[$rule,$p];
    }
    $flush();
    if($budget<0)return ['rules'=>$rules,'proofs'=>[],'limited'=>true];
    return ['rules'=>$out,'proofs'=>$proofs,'limited'=>false];
}
function iptm_semantic_grant_flags():array{return array_map(fn($c)=>$c['chain'],iptm_genietto_compaction_catalog());}
/** Accept only canonical managed block, active plain rules and normal comments.
 * The actual candidate is checked against the entire indexed ruleset in preflight.
 */
function iptm_semantic_draft_grants(string $draft):array{
    if(strlen($draft)>1048576||substr_count($draft,"\n")>6000)return [];
    $table='';$open=null;$rows=[];$seen=[];
    foreach(explode("\n",$draft) as $raw){
        $line=trim($raw);
        if(str_starts_with($line,'*')){if($open!==null)return [];$table=substr($line,1);continue;}
        if($line==='COMMIT'){if($open!==null)return [];$table='';continue;}
        if($table!=='filter')continue;
        if(preg_match('/^# >>> IPTM:([^\s]+)(?:\s.*)?$/D',$line,$m)){
            if($open!==null||isset($seen[$m[1]]))return [];
            $open=$m[1];$seen[$open]=true;continue;
        }
        if(preg_match('/^# <<< IPTM:([^\s]+)$/D',$line,$m)){
            if($open!==$m[1])return [];$open=null;continue;
        }
        $chain=match($open){'wg-peer-grant-input'=>'INPUT','wg-peer-grant-forward'=>'FORWARD',default=>null};
        if($chain===null||$line===''||str_starts_with($line,'#'))continue;
        if(!str_starts_with($line,'-A '.$chain.' '))return [];
        $rows[$chain][]=$line;
    }
    return $open===null?$rows:[];
}
function iptm_genietto_semantic_options(string $draft):array{
    return iptm_genietto_compaction_plans($draft);
}
/** Compare the complete indexed policy with only the predicted section-local
 * deletions. Every unrelated policy, target, chain and rule must remain. */
function iptm_genietto_semantic_verify(string $before,string $after,array $selected):bool{
    try{
        $expected=iptm_genietto_expected_compaction($before,$selected);
        return $expected!==null&&iptm46_index($expected)===iptm46_index($after);
    }catch(Throwable $e){return false;}
}
function iptm_genietto_semantic_ui(string $draft,array $S,?array $plans=null):string{
    $plans??=iptm_genietto_semantic_options($draft);
    $out='<section class="card" id="genietto-semantic"><h3>Genietto · Ridondanze semantiche IPv4</h3><p>Preselezionate solo le ridondanze dimostrate. Deseleziona ciò che vuoi conservare; nessuna modifica alle autorizzazioni, salvo la redistribuzione dei contatori.</p>';
    if(!$plans)return $out.'<p>Nessuna ottimizzazione preselezionabile nel perimetro verificato. Le altre segnalazioni restano consultive. <a href="?p=rulesaudit#iptm-policy-review">Revisione completa</a>.</p></section>';
    if(($_SESSION['role']??'viewer')!=='admin')return $out.'<p>Preparazione riservata agli amministratori.</p></section>';
    $out.='<form method="post">'.fh('p=health').'<input type="hidden" name="action" value="health_policy_preview"><input type="hidden" name="preset" value="genietto"><input type="hidden" name="semantic_sha" value="'.h(hash('sha256',$draft)).'">';
    foreach($plans as $flag=>$plan){
        $label=iptm_genietto_compaction_catalog()[$flag]['label'];
        $out.='<p><label><input type="checkbox" name="semantic_flags[]" value="'.h($flag).'" checked> '.h($label).' · '.count($plan['proofs']).' regole ridondanti</label></p><details><summary>Regole e prova di copertura</summary>';
        foreach($plan['proofs'] as $p)$out.='<p>Rimuovere <code>'.h($p['removed']).'</code><br>Coperta da <code>'.h($p['covered_by']).'</code></p>';
        $out.='<p><b>Motivazione:</b> ogni predicato rimosso è incluso in una regola ACCEPT conservata nello stesso blocco, senza attraversare altre azioni. <b>Risultato atteso:</b> '.count($plan['proofs']).' regole in meno; nessuna variazione prevista dei verdetti, contatori redistribuiti. Il risparmio CPU non è garantito.</p></details>';
    }
    return $out.(iptm_genietto_config()['cache']?iptm_genietto_cache_optin_ui():'').'<p>La verifica non applica regole. Il trial e la conferma sono passaggi separati.</p><button class="g" type="submit">Prepara bozza verificata</button></form></section>';
}

/** Proof-based plans for compiler-owned, contiguous, side-effect-free rules.
 * Each flag controls a distinct group. A group can contain several sections,
 * but no coverage proof ever crosses a section or a non-modelled rule. */
function iptm_genietto_compaction_catalog():array{
    return [
        'semantic_wg_input4'=>['label'=>'Servizi locali WireGuard','chain'=>'INPUT','sections'=>['wg-peer-grant-input'],'general'=>false],
        'semantic_wg_forward4'=>['label'=>'Inoltro WireGuard','chain'=>'FORWARD','sections'=>['wg-peer-grant-forward'],'general'=>false],
        'semantic_apps4'=>['label'=>'Porte software','chain'=>'INPUT','sections'=>['apps'],'general'=>true],
        'semantic_discovery4'=>['label'=>'Discovery LAN e ICMP','chain'=>'INPUT','sections'=>['coap-mdns','bcast','icmp-lan'],'general'=>true],
        'semantic_services_in4'=>['label'=>'Servizi locali configurati','chain'=>'INPUT','sections'=>['svc-in-a','svc-in-b'],'general'=>true],
        'semantic_services_fw4'=>['label'=>'Servizi di transito configurati','chain'=>'FORWARD','sections'=>['svc-fwd'],'general'=>true],
        'semantic_dns_in4'=>['label'=>'DNS e servizi locali VPN','chain'=>'INPUT','sections'=>['wg-dns-input','wg-services'],'general'=>true],
        'semantic_dns_fw4'=>['label'=>'DNS VPN inoltrato','chain'=>'FORWARD','sections'=>['wg-dns-forward'],'general'=>true],
    ];
}
function iptm_semantic_plain_accept(string $rule,string $chain):?array{
    if(!in_array($chain,['INPUT','FORWARD'],true)||!preg_match('/^-A '.preg_quote($chain,'/').' (.+) -j ACCEPT$/D',$rule,$m))return null;
    // Explicit, closed grammar. No negations, quoted matches, wildcard
    // interfaces, jumps, counters with external side effects or extensions.
    if(!preg_match('/^(?:(?:-i|-o|-s|-d|-p|--ctstate|--sport|--sports|--dport|--dports|--icmp-type|-m) [A-Za-z0-9_.,:\/-]+)(?: (?:-i|-o|-s|-d|-p|--ctstate|--sport|--sports|--dport|--dports|--icmp-type|-m) [A-Za-z0-9_.,:\/-]+)*$/D',$m[1]))return null;
    preg_match_all('/(?:^| )-m ([^ ]+)/',$m[1],$mods);
    if(array_diff($mods[1],['tcp','udp','icmp','conntrack','multiport']))return null;
    $p=iptm_shadow_predicate($m[1]);
    if($p===null||array_diff(array_keys($p),['-i','-o','-s','-d','-p','--ctstate','--sport','--dport','--icmp-type']))return null;
    if(!isset($p['-i'],$p['-s'])||!in_array($p['-p']??null,['tcp','udp','icmp'],true))return null;
    if($p['-p']==='icmp'){if(!isset($p['--icmp-type']))return null;}
    else{
        if(!isset($p['--dport']))return null;
        // Protect management and DHCP, including any covering ranges.
        foreach($p['--dport'] as [$lo,$hi])foreach([22,67,68] as $reserved)if($lo<=$reserved&&$reserved<=$hi)return null;
    }
    foreach(['-i','-o'] as $k)if(isset($p[$k])&&($p[$k][1]||str_ends_with($p[$k][0],'+')))return null;
    foreach(['-s','-d'] as $k)if(isset($p[$k])&&($p[$k][2]!==32||$p[$k][3]))return null;
    return $p;
}
/** Strictly extract complete managed blocks, including the original line
 * positions. Reject repeated/nested tags and ambiguous chain ownership. */
function iptm_genietto_blocks(string $draft):array{
    try{iptm46_index($draft);}catch(Throwable $e){return [];}
    $spec=[];foreach(iptm_genietto_compaction_catalog() as $flag=>$c)foreach($c['sections'] as $id)$spec[$id]=[$flag,$c['chain'],$c['general']];
    $table='';$open=null;$seen=[];$rows=[];
    foreach(explode("\n",$draft) as $i=>$raw){
        $l=trim($raw);
        if(str_starts_with($l,'*')){if($open!==null)return [];$table=substr($l,1);continue;}
        if($l==='COMMIT'){if($open!==null)return [];$table='';continue;}
        if($table!=='filter')continue;
        if(preg_match('/^# >>> IPTM:([^\s]+)(?:\s.*)?$/D',$l,$m)){
            if($open!==null||isset($seen[$m[1]]))return [];
            $open=$m[1];$seen[$open]=true;continue;
        }
        if(preg_match('/^# <<< IPTM:([^\s]+)$/D',$l,$m)){
            if($open!==$m[1])return [];$open=null;continue;
        }
        if($open===null||!isset($spec[$open])||$l===''||str_starts_with($l,'#'))continue;
        [$flag,$chain,$general]=$spec[$open];
        if(!str_starts_with($l,'-A '.$chain.' '))return [];
        $rows[$open]??=['flag'=>$flag,'chain'=>$chain,'general'=>$general,'rules'=>[],'positions'=>[]];
        $rows[$open]['rules'][]=$l;$rows[$open]['positions'][]=$i;
    }
    return $open===null?$rows:[];
}
function iptm_genietto_compaction_plans(string $draft):array{
    $out=[];
    foreach(iptm_genietto_blocks($draft) as $id=>$row){
        $p=iptm_semantic_grant_plan($row['rules'],$row['chain'],$row['general']);
        if($p['limited']||!$p['proofs'])continue;
        $flag=$row['flag'];$out[$flag]??=['proofs'=>[],'blocks'=>[],'limited'=>false];
        foreach($p['proofs'] as $proof){$proof['section']=$id;$out[$flag]['proofs'][]=$proof;}
        $out[$flag]['blocks'][$id]=['positions'=>$row['positions'],'rules'=>$p['rules']];
    }
    return $out;
}
/** Reconstruct only the predicted deletions at their ORIGINAL block
 * positions; do not identify a rule by text globally, since identical text
 * can be present in several different sections with intervening guards. */
function iptm_genietto_expected_compaction(string $before,array $selected):?string{
    $replace=[];$skip=[];$count=0;
    foreach(iptm_genietto_compaction_plans($before) as $flag=>$plan){
        if(!in_array($flag,$selected,true))continue;
        foreach($plan['blocks'] as $b){
            $positions=$b['positions'];$replace[$positions[0]]=$b['rules'];
            foreach($positions as $i)$skip[$i]=true;
        }
        $count+=count($plan['proofs']);
    }
    if(!$count)return null;
    $out=[];foreach(explode("\n",$before) as $i=>$line){
        if(isset($replace[$i]))array_push($out,...$replace[$i]);
        if(!isset($skip[$i]))$out[]=$line;
    }
    return implode("\n",$out);
}
function iptm_genietto_compile_compaction(array $sections,array $S):array{
    // Called after Docker policy construction: inherited service semantics
    // must not change merely because a redundant INPUT rule is removed.
    $lookup=[];foreach(iptm_genietto_compaction_catalog() as $flag=>$spec){
        if(!$spec['general']||($S[$flag]??0)!==1)continue;
        foreach($spec['sections'] as $id)$lookup[$id]=$spec;
    }
    foreach($sections as &$s){
        $spec=$lookup[$s['id']??'']??null;
        if($spec===null||($s['t']??'')!=='filter'||($s['c']??'')!==$spec['chain'])continue;
        $s['rules']=iptm_semantic_grant_plan($s['rules'],$spec['chain'],true)['rules'];
    }unset($s);
    return $sections;
}

/** Unified, bounded advisory report. All remediation is declarative; never
 * interpret findings or telemetry as commands. The native trial owns writes. */
/** Canonical policy digest used only to correlate a consultative sample. */
function iptm_genietto_simulation_digest(?string $raw):?string{
    if($raw===null||strlen($raw)>524288)return null;
    try{iptm46_index($raw);}catch(Throwable $e){return null;}
    $lines=[];foreach(explode("\n",$raw) as $line){
        $line=trim($line," \t\r");if($line===''||$line[0]==='#')continue;
        $line=preg_replace('/^\[\d+:\d+\]\s+(?=-A )/D','',$line);
        $line=preg_replace('/^(:\S+ (?:ACCEPT|DROP|-)) \[\d+:\d+\]$/D','$1 [0:0]',$line);
        $lines[]=$line;
    }
    return hash('sha256',implode("\n",$lines));
}
/** Only fresh, same-boot, exact-policy results are eligible for correlation.
 * Even they are samples; current routes/IPSet/conntrack are not re-probed here.
 */
function iptm_genietto_simulation_evidence(array $sim,?string $live,?string $draft,int $family,string $boot,int $now):array{
    $id=$sim['policy_identity']??null;$stamp=$sim['updated']??null;
    if(!is_array($id)||($id['schema']??null)!==1||($id['family']??null)!==$family||$boot===''||($id['boot']??null)!==$boot||!is_int($stamp)||$stamp>$now||$now-$stamp>300)return ['state'=>'stale_or_unavailable'];
    $l=iptm_genietto_simulation_digest($live);$d=iptm_genietto_simulation_digest($draft);
    if($l===null||$d===null||($id['live']??null)!==$l||($id['draft']??null)!==$d)return ['state'=>'stale_or_unavailable'];
    if(($sim['mode']??null)==='ct-existing-forward'){
        $rows=[];
        foreach(['original','reply'] as $direction){
            $a=$sim['stateful']['live'][$direction]??[];$b=$sim['stateful']['draft'][$direction]??[];
            $x=$a['filter']['verdict']??null;$y=$b['filter']['verdict']??null;
            foreach([[$a,$x],[$b,$y]] as [$row,$verdict])if(!in_array($verdict,['accept','drop','reject'],true)||($row['route']['status']??null)!=='sampled'||($row['route']['chain']??null)!=='FORWARD'||($verdict==='accept'&&($row['post']['verdict']??null)!=='observed-binding'))return ['state'=>'unknown'];
            $path=static fn($r)=>array_intersect_key((array)($r['route']??[]),array_flip(['out','mark','tos']));
            if(($a['translated_dst']??null)!==($b['translated_dst']??null)||($a['translated_port']??null)!==($b['translated_port']??null)||($a['post_src']??null)!==($b['post_src']??null)||($a['post_sport']??null)!==($b['post_sport']??null))return ['state'=>'unknown'];
            $rows[$direction]=['before'=>$x,'after'=>$y,'path_changed'=>$path($a)!==$path($b)];
        }
        return ['state'=>'stateful_sampled','directions'=>$rows];
    }
    $route=$sim['routing']??[];if(($route['advisory_only']??null)!==true||($route['mode']??null)!=='auto-ingress')return ['state'=>'manual_only'];
    $a=$sim['live']['filter']['verdict']??null;$b=$sim['draft']['filter']['verdict']??null;
    if(!in_array($a,['accept','drop','reject'],true)||!in_array($b,['accept','drop','reject'],true)||($route['paths']['live']['status']??null)!=='sampled'||($route['paths']['draft']['status']??null)!=='sampled')return ['state'=>'unknown'];
    // ACCEPT without a supported following NAT stage is not comparable.
    foreach(['live','draft'] as $side)if(($sim[$side]['filter']['verdict']??null)==='accept'&&!in_array($sim[$side]['post']['verdict']??null,['unchanged','snat','masquerade','not-applicable'],true))return ['state'=>'unknown'];
    $path=static fn($side)=>array_intersect_key((array)($route['paths'][$side]??[]),array_flip(['chain','out','mark','tos']));
    $translation=static fn($side)=>[$sim[$side]['pre']['verdict']??null,$sim[$side]['translated_dst']??null,$sim[$side]['translated_port']??null,$sim[$side]['post']['verdict']??null,$sim[$side]['post']['address']??null,$sim[$side]['post']['port']??null];
    return ['state'=>'sampled','before'=>$a,'after'=>$b,'path_changed'=>$path('live')!==$path('draft'),'translation_changed'=>$translation('live')!==$translation('draft')];
}
function iptm_genietto_full_audit(string $draft,array $S,?string $kernel=null,?string $v6=null,array $performance=[],array $observer=[],array $simulation=[],?string $draft6=null,string $boot='',?int $now=null):array{
    $groups=[];$coverage=[];$cap=60;$omitted=0;
    $add=static function(string $group,string $priority,string $title,string $evidence,string $proposal,string $expected,string $risk,string $route)use(&$groups,$cap,&$omitted):void{
        $groups[$group]??=[];if(count($groups[$group])>=$cap){$omitted++;return;}
        $id='GEN-'.strtoupper(substr(hash('sha256',$group."\n".$title."\n".$evidence),0,16));
        $groups[$group][] = compact('id','priority','title','evidence','proposal','expected','risk','route');
    };
    foreach(['IPv4 bozza'=>$draft,'IPv4 kernel'=>$kernel,'IPv6'=>$v6,'IPv6 bozza'=>$draft6] as $source=>$raw){
        if($raw===null||trim($raw)===''){$coverage[$source]=['available'=>false];continue;}
        try{$idx=iptm46_index($raw);}catch(Throwable $e){$coverage[$source]=['available'=>false];$add('Integrità','alto',$source.' non indicizzabile','Dump assente, incompleto o oltre i limiti','Acquisire un dump valido','Analisi ripetibile','Nessuna equivalenza dimostrata','rulesaudit');continue;}
        $a=iptm_shadow_analysis($raw);$counts=[];foreach($idx as $table=>$chains){$counts[$table]=0;foreach($chains as $data)$counts[$table]+=count($data['rules']);}
        $coverage[$source]=['available'=>true,'tables'=>$counts,'modeled'=>$a['modeled'],'seen'=>$a['seen'],'symbolic'=>$a['symbolic'],'limited'=>$a['limited'],'skipped'=>$a['skipped']];
        $sourceLines=explode("\n",$raw);
        foreach($a['pairs'] as [$first,$later,$chain,$kind,$before,$after]){
            $conditional=str_starts_with($kind,'conditional-');
            $same=$before===$after;$shadow=str_ends_with($kind,'shadow');
            $add('Semantica',$same?'medio':'alto',$source.' · '.$chain.' · '.($shadow?'Oscuramento':'Intersezione'),
                "Righe $first → $later: $before / $after. ".($conditional?'IPSet simbolico; contenuto non verificato.':'Inclusione/intersezione statica.').' Prima: '.iptm_genietto_rule_excerpt($sourceLines[$first-1]??'').' Dopo: '.iptm_genietto_rule_excerpt($sourceLines[$later-1]??''),
                $same&&$shadow?'Verificare eliminazione della regola coperta nel generatore.':'Verificare ordine, intenzione e percorso; correggere la configurazione di origine.',
                $same&&$shadow?'Possibile riduzione delle valutazioni e maggiore leggibilità.':'Possibile ripristino del verdetto desiderato.',
                'Consultiva: precedenza, effetti collaterali, contatori e dipendenze devono essere verificati.','rulesaudit');
        }
        foreach($a['union_proofs'] as $p)$add('Semantica','medio',$source.' · copertura congiunta '.$p['chain'],'Righe '.implode(', ',$p['lines']).' → '.$p['line'],'Verificare accorpamento nella configurazione di origine','Meno regole sovrapposte','Nessuna rimozione automatica per prova congiunta','rulesaudit');
        foreach(iptm_table_chain_graphs_from_index($idx) as $table=>$g){
            foreach(['cycles','missing','unknown','unreachable'] as $kind)foreach(array_slice($g[$kind]??[],0,20) as $name)$add('Catene',$kind==='cycles'||$kind==='missing'?'alto':'medio',$source.' · '.$table.' · '.$kind,$name,'Verificare riferimenti e hook dei servizi nel kernel','Grafo coerente, eventuale riduzione delle catene inutili','Hook runtime e target esterni possono essere legittimi','rulesaudit');
        }
        foreach($idx as $table=>$chains)foreach($chains as $chain=>$data){
            $seen=[];foreach($data['rules'] as $i=>$rule){
                if(isset($seen[$rule]))$add('Duplicati','medio',$source.' · '.$table.'/'.$chain,'Posizioni '.($seen[$rule]+1).' e '.($i+1).' · '.$rule,'Verificare se il duplicato ha effetti contabili o dinamici prima di rimuoverlo','Possibile riduzione del lavoro per pacchetto','NAT, LOG, MARK, SET e target non terminali non sono deduplicabili per sola uguaglianza','rulesaudit');
                else $seen[$rule]=$i;
            }
        }
        // NAT: compare only supported predicates with explicit translations.
        // Overlap is diagnostic, NEVER a proof of interchangeable targets.
        $budget=4000;$natLimited=false;
        foreach($idx['nat']??[] as $chain=>$data){
            $prior=[];
            foreach($data['rules'] as $n=>$rule){
                if(!preg_match('/^-A \S+ (.*?) -j (DNAT|SNAT|REDIRECT|NETMAP|MASQUERADE)(?: (.*))?$/D',$rule,$m)){$prior=[];continue;}
                $p=iptm_shadow_predicate($m[1]);if($p===null||iptm_shadow_has_sets($p)){$prior=[];continue;}
                foreach($prior as [$old,$q,$target]){
                    if(--$budget<0){$natLimited=true;break 3;}
                    if(iptm_shadow_intersects($q,$p))$add('NAT','medio',$source.' · '.$chain.' · traduzioni sovrapposte','Posizioni '.($old+1).' e '.($n+1).' · '.$target.' / '.$m[2].' '.($m[3]??''),'Verificare precedenza, destinazione originale e tuple di conntrack','Mappature esplicite e coerenti','NAT dipende dal primo pacchetto della connessione e dal percorso; nessuna eliminazione automatica','rulesaudit');
                }
                $prior[]=[$n,$p,$m[2].' '.($m[3]??'')];
            }
        }
        $coverage[$source]['nat_limited']=$natLimited;
        if($source==='IPv4 bozza')foreach(iptm_policy_findings($raw,$S) as $f){
            // Avoid repeating the same semantic pairs as security warnings.
            if(preg_match('/^(?:Confronto condizionato IPSet|Verdetto oscurato|Regola oscurata|Conflitto parziale potenziale|Oscuramento congiunto) in /u',$f['title']))continue;
            $add('Sicurezza',$f['severity'],$f['title'],$f['where'].' · '.$f['detail'],'Verificare e correggere tramite la pagina di configurazione IPTM','Policy coerente con le autorizzazioni desiderate','Non modificare alla cieca; verificare accesso amministrativo','security');
        }
    }
    if($kernel!==null&&($coverage['IPv4 kernel']['available']??false)&&($coverage['IPv4 bozza']['available']??false)){
        if($draft!==$kernel&&iptm46_index($draft)!==iptm46_index($kernel))$add('Sistema reale','medio','Bozza diversa dal kernel','Tabelle, catene, policy o regole differiscono','Confrontare runtime Docker, CrowdSec, IPSet e modifiche non applicate','Evitare di ottimizzare una policy diversa da quella attiva','Differenza non necessariamente errore: hook dinamici attesi','performance');
    }
    if(($coverage['IPv6']['available']??false)&&($coverage['IPv6 bozza']['available']??false)&&$draft6!==$v6&&iptm46_index($draft6)!==iptm46_index($v6))
        $add('Sistema reale','medio','Bozza IPv6 diversa dal kernel','Tabelle, catene, policy o regole IPv6 differiscono','Verificare policy IPv6 attiva, routing e servizi prima di applicare la bozza','Evitare di ottimizzare una policy diversa da quella attiva','Differenza non necessariamente errore: hook dinamici attesi','rulesaudit');
    if(!empty($S['single_nic'])||(!empty($S['wan_if'])&&($S['wan_if']??'')===($S['lan_if']??'')))$add('Topologia','alto','LAN e WAN condividono un ingresso','Configurazione single NIC/bond','Verificare mappa ingressi, isolamento AP/VLAN e percorso VPN','Limitare bypass L2 e falsi positivi anti-spoofing','Non imporre blocchi RFC1918 sulla porta condivisa','setup');
    if(!empty($S['dot_block'])||!empty($S['quic_block']))$add('DNS','medio','DoH su HTTPS non dimostrato bloccato','DoT/QUIC non equivalgono a blocco DoH TCP 443','Verificare resolver, client e log DNS; non bloccare HTTPS genericamente','Riduzione dei bypass senza interrompere navigazione e IoT','DoH può condividere endpoint legittimi','dnsaudit');
    foreach(array_slice((array)($performance['findings']??[]),0,25) as $f){
        if(!is_array($f))continue;
        $add('Prestazioni',(string)($f['priority']??'medio'),(string)($f['title']??'Costo regole'),(string)($f['detail']??''),(string)($f['recommendation']??'Verificare contatori'), 'Possibile riduzione del costo; misurare prima/dopo',(string)($f['security_tradeoff']??'Non disabilitare protezioni senza verifica'),'performance');
    }
    foreach(array_slice((array)($observer['recommendations']??[]),0,25) as $f){
        if(!is_array($f))continue;
        $add('Osservazione','medio',(string)($f['title']??'Segnale osservato'),(string)($f['evidence']??''),(string)($f['action']??'Verificare il segnale'),'Miglioramento da misurare in una nuova sessione','Correlazione non dimostra causalità; campioni non necessariamente attuali','advisor');
    }
    $family=($simulation['policy_identity']['family']??null)===6?6:4;
    $sim=iptm_genietto_simulation_evidence($simulation,$family===6?$v6:$kernel,$family===6?$draft6:$draft,$family,$boot,$now??time());
    if($sim['state']==='sampled'){
        if($sim['before']!==$sim['after'])$add('Percorsi','alto','Differenza di verdetto IPv'.$family,'Campione AUTO associato alle due fotografie: '.$sim['before'].' → '.$sim['after'],'Ripetere la simulazione e verificare il servizio interessato prima del trial','Confermare le autorizzazioni desiderate','Mark iniziale ipotetico; IPSet, conntrack, routing e servizi possono cambiare','advisor');
        if($sim['path_changed']||$sim['translation_changed'])$add('Percorsi','medio','Percorso o traduzione differente IPv'.$family,'Campione AUTO: '.($sim['path_changed']?'hook/interfaccia/mark/TOS differente; ':'').($sim['translation_changed']?'traduzione differente':''),'Verificare route, policy routing, NAT e percorso di ritorno','Percorso coerente con la topologia','Lookup non atomico, non certifica raggiungibilità','advisor');
    }
    if($sim['state']==='stateful_sampled')foreach($sim['directions'] as $direction=>$row){
        $label=$direction==='original'?'originale':'risposta';
        if($row['before']!==$row['after']||$row['path_changed'])$add('Percorsi','alto','Differenza connessione esistente IPv'.$family.' · '.$label,'Binding Conntrack osservato; verdetto '.$row['before'].' → '.$row['after'].($row['path_changed']?' · ipotesi percorso diversa':''),'Verificare entrambi i versi e ripetere il confronto su una connessione nuova prima del trial','Conservare i percorsi essenziali e distinguere binding esistenti da nuove traduzioni','Campione non atomico, mark iniziale ipotetico; binding può scadere, non prova consegna','advisor');
    }
    return ['simulation_state'=>$sim['state'],'groups'=>$groups,'coverage'=>$coverage,'omitted'=>$omitted,'performance_available'=>($performance['ok']??false)===true,'observer_status'=>(string)($observer['status']??'non disponibile'),'draft_hash'=>hash('sha256',$draft)];
}
function iptm_genietto_rule_excerpt(string $rule):string{
    $rule=trim($rule);return strlen($rule)>400?substr($rule,0,400).' [estratto]':$rule;
}
function iptm_genietto_full_audit_ui(string $draft,array $S):string{
    // Explicit GET only; never run multiple expensive probes at every Advisor refresh.
    $out='<section class="card" id="genietto-full-audit"><h2>Genietto · Migliora il firewall</h2><p><b>1. Analisi → 2. Scelta → 3. Verifica e prova.</b> Nessuna modifica automatica.</p><p><a class="btn g" href="?p=rulesaudit&amp;genietto_audit=1#genietto-full-audit">Analizza / aggiorna risultati</a></p>';
    if(($_GET['genietto_audit']??'')!=='1'||($_SESSION['role']??'viewer')!=='admin')return $out.'</section>';
    $out.='<p><a class="btn s" href="?p=rulesaudit&amp;genietto_audit=1&amp;genietto_live=1#genietto-live-dependencies">Verifica anche i servizi locali</a> · Interroga lo stato dei servizi e i resolver locali (può aggiornare le cache DNS). Solo su richiesta.</p>';
    $kernel=null;$v6=null;$draft6=null;$perf=[];$obs=[];$hardware=[];$simulation=[];$advisorCoverage=[];$boot='';
    try{[$rc,$raw]=priv('save');if($rc===0&&is_string($raw)&&strlen($raw)<=2097152)$kernel=$raw;}catch(Throwable $e){}
    try{$perf=$kernel!==null?iptm_view_probe('rules-performance',[],$kernel):iptm_performance_snapshot('draft');}catch(Throwable $e){}
    try{$j=iptm_view_probe('advisor',['status']);if(!empty($j['ok'])){$obs=(array)($j['report']??[]);$hardware=(array)($j['hardware']??[]);$simulation=(array)($j['simulation']??[]);$advisorCoverage=is_array($j['coverage']??null)?$j['coverage']:[];}}catch(Throwable $e){}
    // IPv6 is passed only through the dedicated, existing read-only source
    // when available; absence is reported rather than inferred from IPv4.
    try{[$rc,$raw]=priv('save6');if($rc===0&&is_string($raw)&&strlen($raw)<=2097152)$v6=$raw;}catch(Throwable $e){}
    try{$draft6=iptm_read_local_state(DATA_DIR.'/draft6.rules',1048576,true);}catch(Throwable $e){}
    $boot=trim((string)@file_get_contents('/proc/sys/kernel/random/boot_id',false,null,0,64));
    $r=iptm_genietto_full_audit($draft,$S,$kernel,$v6,$perf,$obs,$simulation,$draft6,$boot);
    $model=iptm_genietto_system_model($S,$r,$obs,$hardware,$boot,time(),$advisorCoverage);
    $services=[];
    if($kernel!==null)$services[4]=iptm_genietto_service_compare($kernel,$draft);
    if($v6!==null&&$draft6!==null&&trim($draft6)!=='')$services[6]=iptm_genietto_service_compare($v6,$draft6,50000,750,6,is_array($S['v6']??null)?$S['v6']:[]);
    $findings=iptm_genietto_service_findings($services,$model);
    if($findings)$r['groups']['Impatto servizi']=$findings;
    $liveDependencies=null;
    if(($_GET['genietto_live']??'')==='1'){
        $ready=[];
        try{$ready=iptm_view_probe('compat6-readiness',['report']);}catch(Throwable $e){}
        $liveDependencies=iptm_genietto_live_dependencies($ready,$services,$boot,time());
        if($liveDependencies['findings'])$r['groups']['Dipendenze operative']=$liveDependencies['findings'];
        $model['local_service_coverage']=iptm_genietto_local_service_coverage($liveDependencies);
        $model['local_resource_metrics']=$liveDependencies['resource_metrics'];
    }
    $n=0;foreach($r['groups'] as $items)$n+=count($items);
    $proofs=iptm_genietto_semantic_options($draft);$removed=0;foreach($proofs as $p)$removed+=count($p['proofs']);
    $out.='<p><b>'.(int)$removed.' regole ridondanti dimostrate</b> · '.count(iptm_genietto_review_catalog($S)).' gruppi di modifiche opzionali · '.$n.' riscontri consultivi.</p></section>';
    $manual=iptm_genietto_manual_plans($draft,$S);
    $out.=iptm_genietto_problem_ui(iptm_genietto_problem_plan($r,$proofs,$S,$manual));
    $out.=iptm_genietto_system_ui($model);
    if($liveDependencies!==null)$out.=iptm_genietto_live_dependencies_ui($liveDependencies);
    foreach($services as $report)$out.=iptm_genietto_service_ui($report);
    if(!isset($services[6]))$out.='<p class="mut">Impatto servizi IPv6 non confrontabile: fotografia kernel o bozza IPv6 assente. Nessun risultato dedotto da IPv4.</p>';
    $out.=iptm_genietto_semantic_ui($draft,$S,$proofs).iptm_genietto_review_ui($draft,$S);
    $out.=iptm_genietto_manual_ui($draft,$S,$manual);
    $out.='<section class="card"><h3>Altri riscontri e verifiche</h3><p>Questi risultati aiutano a decidere, ma non costituiscono modifiche autorizzate.</p><details><summary>Copertura effettiva e limiti</summary>';
    foreach($r['coverage'] as $source=>$c)$out.='<p><b>'.h($source).'</b>: '.(empty($c['available'])?'non disponibile / non verificato':h(implode(', ',array_map(fn($k,$v)=>$k.': '.$v,array_keys($c['tables']),$c['tables']))).' · modellate '.(int)$c['modeled'].'/'.(int)$c['seen'].' · non modellate '.(int)$c['skipped'].' · IPSet simbolici '.(int)$c['symbolic'].(!empty($c['limited'])?' · limite semantico raggiunto':'').(!empty($c['nat_limited'])?' · limite NAT raggiunto':'')).'</p>';
    $out.='<p>Prestazioni: '.($r['performance_available']?($kernel!==null?'audit kernel':'audit bozza'):'non verificate').' · osservazione: '.h($r['observer_status']).'. I limiti di analisi non equivalgono a esito positivo.</p>';
    $simulationLabels=['sampled'=>'campione AUTO recente, stesse fotografie (routing/IPSet possono essere cambiati)','stateful_sampled'=>'binding Conntrack osservato e confronto consultivo recente dei due versi (può essere scaduto)','unknown'=>'campione non determinabile','manual_only'=>'tupla manuale, non correlata automaticamente','stale_or_unavailable'=>'assente, scaduto, riavvio o fotografie diverse'];
    $out.='<p>Simulazione: '.h($simulationLabels[$r['simulation_state']]??'non verificata').'. Non costituisce autorizzazione al trial.</p></details>';
    if($r['omitted'])$out.='<p class="msg warn">Ulteriori segnalazioni oltre il limite di visualizzazione: '.(int)$r['omitted'].'. Non considerate risolte.</p>';
    foreach($r['groups'] as $group=>$items){
        $out.='<details><summary><b>'.h($group).'</b> · '.count($items).' proposte consultive</summary>';
        foreach($items as $f)$out.='<details><summary>'.h($f['title']).' · '.h($f['priority']).'</summary><p><b>Identificativo evidenza:</b> '.h($f['id']??'').'<br><b>Motivazione:</b> '.h($f['evidence']).'<br><b>Proposta:</b> '.h($f['proposal']).'<br><b>Risultato atteso:</b> '.h($f['expected']).'<br><b>Vincoli:</b> '.h($f['risk']).'</p><p><a href="?p='.h($f['route']).'">Verifica configurazione</a></p></details>';
        $out.='</details>';
    }
    return $out.'<p><a href="?p=rulesaudit">Strumenti avanzati: analisi e importazione rules.v4</a></p></section>';
}

/** Only predefined native options, not arbitrary commands, may become
 * policy-changing suggestions. Explicit opt-in; no box is prechecked. */
function iptm_genietto_review_catalog(array $S):array{
    $catalog=[
      'stateful'=>['flags'=>['spi','invalid','lockout_on'],'label'=>'Protezione stateful e continuità amministrativa','why'=>'Una o più guardie base non sono attive nelle impostazioni.','expected'=>'Filtraggio delle nuove connessioni e scarto degli stati INVALID con anti-lockout.','risk'=>'Verificare LAN, SSH, VPN e routing asimmetrico; può cambiare il verdetto.'],
      'final_drop'=>['flags'=>['final_drop','lockout_on'],'label'=>'Scarto finale con accesso amministrativo','why'=>'Scarto finale o anti-lockout non attivo.','expected'=>'Traffico non autorizzato intercettato dalla policy finale.','risk'=>'Verificare tutti i servizi e una console di recupero.'],
      'antispoof'=>['flags'=>['antispoof'],'label'=>'Controllo origine e ingresso','why'=>'Anti-spoofing non attivo nelle impostazioni.','expected'=>'Riduzione delle sorgenti incoerenti con le reti verificate.','risk'=>'Topologia single NIC, VPN e reti instradate: i controlli del generatore devono essere superati.'],
      'ssh_limit'=>['flags'=>['ssh_limit'],'label'=>'Limitazione tentativi SSH','why'=>'Limite SSH non attivo nelle impostazioni.','expected'=>'Minore pressione da nuovi tentativi ripetuti.','risk'=>'Verificare porta, clienti amministrativi e supporto kernel.'],
      'icmp_limit'=>['flags'=>['icmp_limit'],'label'=>'Limitazione ICMP','why'=>'Limite ICMP non attivo nelle impostazioni.','expected'=>'Contenimento di alcuni picchi mantenendo diagnostica.','risk'=>'Verificare PMTU, VPN e traffico legittimo; non equivale a bloccare ICMP.'],
    ];
    $subjects=['stateful'=>'management','final_drop'=>'management','antispoof'=>'routing','ssh_limit'=>'management','icmp_limit'=>'security'];
    foreach($subjects as $id=>$subject)$catalog[$id]['subject']=$subject;
    // A group is an explicit union; its individual components can also be
    // selected. SPI and final DROP never silently enable anti-lockout.
    $catalog['single_spi']=['flags'=>['spi'],'label'=>'Solo firewall stateful SPI','why'=>'SPI è esplicitamente inattivo.','expected'=>'Controllo dello stato delle nuove connessioni.','risk'=>'Richiede anti-lockout esplicitamente attivo; verificare tutti i servizi.','subject'=>'management'];
    $catalog['single_invalid']=['flags'=>['invalid'],'label'=>'Solo scarto INVALID','why'=>'Lo scarto INVALID è esplicitamente inattivo.','expected'=>'Scarto di pacchetti classificati INVALID.','risk'=>'Verificare VPN, routing asimmetrico e conntrack.','subject'=>'management'];
    $catalog['single_lockout']=['flags'=>['lockout_on'],'label'=>'Solo protezione accesso amministrativo','why'=>'Anti-lockout è esplicitamente inattivo.','expected'=>'Proteggere le porte e le reti amministrative configurate.','risk'=>'Verificare CIDR, ingressi e porte effettivi.','subject'=>'management'];
    $catalog['single_final_drop']=['flags'=>['final_drop'],'label'=>'Solo scarto finale','why'=>'Lo scarto finale è esplicitamente inattivo.','expected'=>'Scarto del traffico non autorizzato residuo.','risk'=>'Richiede anti-lockout esplicitamente attivo e prova di tutti i servizi.','subject'=>'management'];
    // Optional native guards only when the configured topology and continuity
    // policy do not already prohibit them. No threshold is invented.
    $wan=(string)($S['wan_if']??'');$lan=(string)($S['lan_if']??'');
    $shared=!empty($S['single_nic'])||$wan===''||$lan===''||$wan===$lan;
    if(array_key_exists('continuity_priority',$S)&&in_array($S['continuity_priority'],[0,'0',false],true)){
        $catalog['dos']=['flags'=>['dos'],'label'=>'Valuta protezione SYN flood','why'=>'Limite SYN per sorgente inattivo; soglie e traffico devono essere misurati.','expected'=>'Contenimento di picchi SYN oltre le soglie configurate.','risk'=>'Possibili blocchi di client leciti; verificare hashlimit e carico reale.','subject'=>'resources'];
        $catalog['conn_limit']=['flags'=>['conn_limit'],'label'=>'Valuta limite connessioni','why'=>'Limite simultaneo inattivo; nessuna saturazione è inferita dalla sola impostazione.','expected'=>'Contenimento della concorrenza per sorgente.','risk'=>'Verificare NAT, proxy e applicazioni con molte connessioni.','subject'=>'resources'];
        if(!$shared){
            $catalog['web_rl']=['flags'=>['web_rl'],'label'=>'Valuta rate limit web','why'=>'Limite web inattivo su topologia dichiarata distinta.','expected'=>'Contenimento di alcuni picchi sulle porte configurate.','risk'=>'Verificare proxy, traffico legittimo e soglie.','subject'=>'services'];
            $catalog['portscan']=['flags'=>['portscan'],'label'=>'Valuta controllo port scan','why'=>'Protezione port scan inattiva su topologia dichiarata distinta.','expected'=>'Limitazione di alcuni tentativi ripetuti.','risk'=>'Possibili falsi positivi e blocchi di client legittimi.','subject'=>'security'];
        }
    }
    if(!$shared)$catalog['amp_block']=['flags'=>['amp_block'],'label'=>'Valuta protezione anti-amplificazione','why'=>'Protezione UDP inattiva su topologia dichiarata distinta.','expected'=>'Scarto di alcune risposte UDP non richieste.','risk'=>'Verificare DNS, NTP, discovery e distinzione WAN/LAN reale.','subject'=>'dns'];
    // Only offer options with known, explicitly disabled values. Missing
    // settings are unknown, not an instruction to enable a protection.
    foreach($catalog as $key=>&$r){
        foreach($r['flags'] as $flag)if(!array_key_exists($flag,$S)||!in_array($S[$flag],[0,1,'0','1',false,true],true)){unset($catalog[$key]);continue 2;}
        $r['flags']=array_values(array_filter($r['flags'],fn($flag)=>empty($S[$flag])));
        if(!$r['flags'])unset($catalog[$key]);
    }unset($r);
    return $catalog;
}
function iptm_genietto_review_select(mixed $requested,array $S):array{
    if(!is_array($requested)||!$requested||count($requested)>24)throw new RuntimeException('Selezione audit non valida.');
    $catalog=iptm_genietto_review_catalog($S);$flags=[];$rows=[];
    foreach($requested as $id){
        if(!is_string($id)||!isset($catalog[$id]))throw new RuntimeException('Proposta non disponibile: ripeti audit.');
        $rows[$id]=$catalog[$id];foreach($catalog[$id]['flags'] as $f)$flags[$f]=true;
    }
    if((isset($flags['spi'])||isset($flags['final_drop'])||!empty($S['spi'])||!empty($S['final_drop']))&&empty($S['lockout_on'])&&!isset($flags['lockout_on']))
        throw new RuntimeException('Genietto: seleziona esplicitamente anche anti-lockout per SPI o scarto finale.');
    return ['flags'=>array_keys($flags),'rows'=>$rows];
}
/** Reject unrelated normalization and never turn off existing protections. */
function iptm_genietto_review_validate(array $before,array $after,array $selected):bool{
    $catalog=iptm_health_policy_catalog();
    foreach($catalog as $k=>$_){
        if(!empty($before[$k])&&empty($after[$k]))return false;
        if(!empty($after[$k])!==in_array($k,$selected,true))return false;
        unset($before[$k],$after[$k]);
    }
    return $before===$after;
}
function iptm_genietto_review_diff(string $before,string $after):array{
    try{$a=iptm46_index($before);$b=iptm46_index($after);}catch(Throwable $e){return ['available'=>false];}
    $rows=[];$changed=0;$omitted=0;$bytes=0;
    foreach(array_unique(array_merge(array_keys($a),array_keys($b))) as $t){
        foreach(array_unique(array_merge(array_keys($a[$t]??[]),array_keys($b[$t]??[]))) as $c){
            $x=$a[$t][$c]??null;$y=$b[$t][$c]??null;if($x===$y)continue;
            $changed++;$old=array_count_values($x['rules']??[]);$new=array_count_values($y['rules']??[]);
            $removed=[];$added=[];$nr=0;$na=0;
            foreach($old as $rule=>$n){$d=max(0,$n-($new[$rule]??0));$nr+=$d;if($d&&count($removed)<12)$removed[]=['rule'=>$rule,'count'=>$d];}
            foreach($new as $rule=>$n){$d=max(0,$n-($old[$rule]??0));$na+=$d;if($d&&count($added)<12)$added[]=['rule'=>$rule,'count'=>$d];}
            $oldText=implode("\n",$x['rules']??[]);$newText=implode("\n",$y['rules']??[]);
            $bytes+=strlen($oldText)+strlen($newText);
            if(count($rows)>=40||$bytes>262144){$omitted++;continue;}
            $rows[]=['before_order'=>$oldText,'after_order'=>$newText,'table'=>$t,'chain'=>$c,'old_policy'=>$x['policy']??'assente','new_policy'=>$y['policy']??'assente','removed'=>$removed,'added'=>$added,'nr'=>$nr,'na'=>$na,'order_only'=>$nr===0&&$na===0&&($x['rules']??[])!==($y['rules']??[])];
        }
    }
    return ['available'=>$omitted===0,'changed'=>$changed,'omitted'=>$omitted,'rows'=>$rows];
}
function iptm_genietto_review_ui(string $draft,array $S):string{
    $rows=iptm_genietto_review_catalog($S);if(!$rows)return '<p>Nessuna delle opzioni native di protezione qui verificabili risulta esplicitamente disattivata.</p>';
    $out='<section class="card" id="genietto-review"><h3>Protezione: modifiche facoltative</h3><p>Non preselezionate: possono cambiare il traffico consentito. Provale separatamente dalle ottimizzazioni equivalenti.</p>';
    $out.='<form method="post">'.fh('p=health').'<input type="hidden" name="action" value="health_policy_preview"><input type="hidden" name="preset" value="genietto-review"><input type="hidden" name="semantic_sha" value="'.h(hash('sha256',$draft)).'"><input type="hidden" name="settings_sha" value="'.h(hash('sha256',serialize($S))).'">';
    $labels=['management'=>'Accesso amministrativo','routing'=>'Topologia e ingressi','security'=>'Guardie di sicurezza','resources'=>'Capacità e limiti','services'=>'Servizi web','dns'=>'DNS e UDP'];
    $by=[];foreach($rows as $id=>$r)$by[$r['subject']??'security'][$id]=$r;
    $out.='<p>Seleziona singole opzioni o gruppi aggregati. Le sovrapposizioni sono deduplicate; nessuna dipendenza viene abilitata di nascosto. Le opzioni di limite sono alternative da valutare, non diagnosi di saturazione.</p>';
    foreach($by as $subject=>$choices){
        $out.='<fieldset><legend>'.h($labels[$subject]??'Protezione').'</legend>';
        foreach($choices as $id=>$r)$out.='<article><p><label><input type="checkbox" name="review_groups[]" value="'.h($id).'"> <b>'.h($r['label']).'</b></label></p><details><summary>Motivazione, risultato atteso e rischi</summary><p>'.h($r['why']).'<br><b>Risultato atteso:</b> '.h($r['expected']).'<br><b>Vincoli:</b> '.h($r['risk']).'<br>Opzioni: '.h(implode(', ',$r['flags'])).'</p></details></article>';
        $out.='</fieldset>';
    }
    return $out.(iptm_genietto_config()['cache']?iptm_genietto_cache_optin_ui():'').'<button class="g" type="submit">Verifica le modifiche selezionate</button></form></section>';
}
function iptm_genietto_review_diff_ui(array $diff):string{
    if(empty($diff['available']))return '<p>Diff non disponibile: preflight bloccato.</p>';
    $out='<details><summary>Differenze di policy · '.(int)$diff['changed'].' catene</summary>';
    foreach($diff['rows'] as $r){
        $out.='<h4>'.h($r['table'].'/'.$r['chain']).'</h4><p>Policy: '.h($r['old_policy']).' → '.h($r['new_policy']).' · rimozioni '.(int)$r['nr'].' · aggiunte '.(int)$r['na'].(!empty($r['order_only'])?' · ordine modificato':'').'</p>';
        foreach($r['removed'] as $x)$out.='<p>− '.h((string)$x['count']).' × <code>'.h($x['rule']).'</code></p>';
        foreach($r['added'] as $x)$out.='<p>+ '.h((string)$x['count']).' × <code>'.h($x['rule']).'</code></p>';
        $out.='<details><summary>Ordine completo prima e dopo</summary><p><b>Prima</b></p><pre>'.h($r['before_order']).'</pre><p><b>Dopo</b></p><pre>'.h($r['after_order']).'</pre></details>';
    }
    return $out.($diff['omitted']?'<p>Altre catene non mostrate: '.(int)$diff['omitted'].'</p>':'').'</details>';
}

/** Bounded decision partition for the FILTER table, independent from the
 * privileged transaction. Each axis is partitioned at every modeled rule
 * boundary; recursive splits cover all abstract combinations without a
 * Cartesian-product expansion. Opaque matches/targets are UNKNOWN, never
 * ACCEPT. A representative is hypothetical, not a live packet or route.
 * Scope: IP packets with transport headers present; basic ctstate/ctdir,
 * no conntrack/NAT/route/IPS reconstruction and no side-effect equivalence.
 */
function iptm_symbolic_ip_bounds(array $p,int $family):?array{
    $raw=@inet_pton($p[0]);$size=$family===6?16:4;
    if($raw===false||strlen($raw)!==$size||$p[2]!==8*$size)return null;
    $lo='';$hi='';$bits=$p[1];
    for($i=0;$i<$size;$i++){
        $n=max(0,min(8,$bits-$i*8));$mask=$n===0?0:((255<<(8-$n))&255);
        $b=ord($raw[$i])&$mask;$lo.=chr($b);$hi.=chr($b|(255^$mask));
    }
    return [$lo,$hi];
}
function iptm_symbolic_ip_next(string $ip):?string{
    for($i=strlen($ip)-1;$i>=0;$i--){$n=ord($ip[$i]);if($n<255){$ip[$i]=chr($n+1);return $ip;}$ip[$i]="\0";}
    return null;
}
/** Remove only the exact, unconditional application metadata emitted by
 * apps_rules, including the canonical iptables-save ordering. Do not repair
 * duplicate modules, other quoted strings, target arguments or escapes. */
function iptm_symbolic_normalize_app_rule(string $line,?string &$tag=null):string{
    $tag=null;
    if(preg_match('/^(-A INPUT .+) -j ACCEPT -m comment --comment "IPTM-app:([a-z0-9_]{1,48})"$/D',$line,$m)||
       preg_match('/^(-A INPUT .+) -m comment --comment "IPTM-app:([a-z0-9_]{1,48})" -j ACCEPT$/D',$line,$m)){
        if(str_contains($m[1],'"')||str_contains($m[1],chr(92))||preg_match('/(?:^|\s)(?:--comment|-m comment)(?:\s|$)/D',$m[1]))return $line;
        $tag=$m[2];return $m[1].' -j ACCEPT';
    }
    return $line;
}
/** Known generator/kernel IPv6 matches whose dynamic condition is not modeled.
 * Retain only necessary, statically parsed restrictions. The verdict within
 * that subset is UNKNOWN; outside it this opaque rule cannot match. This is
 * not removal of the actual kernel match, nor a proof about recent/HL/limit.
 */
function iptm_symbolic_partial_ipv6_rule(string $line):?string{
    if(str_contains($line,'"')||str_contains($line,chr(92))||
       !preg_match('/^-A (INPUT|FORWARD|OUTPUT) (.+) -j (ACCEPT|DROP)$/D',$line,$m))return null;
    $body=$m[2];$kind=null;
    $recent='/ -m recent (?:--name IPTM6-SSH --(?:set|update --seconds 60 --hitcount 5)|--(?:set|update --seconds 60 --hitcount 5) --name IPTM6-SSH(?: --rsource)?)(?= |$)/D';
    $reduced=preg_replace($recent,'',$body,-1,$count);
    if($count===1){$body=$reduced;$kind='recent';}
    elseif($count!==0)return null;
    else{
        $reduced=preg_replace('/ -m hl --hl-eq (?:1|255)(?= |$)/D','',$body,-1,$hl);
        $reduced=preg_replace('/ -m limit --limit 10\/sec --limit-burst 20(?= |$)/D','',$reduced,-1,$lim);
        $reduced=preg_replace('/ --icmpv6-type echo-request(?= |$)/D','',$reduced,-1,$named);
        if($hl>1||$lim>1||$named>1||!($hl+$lim+$named))return null;
        // icmp6 without a type is still an explicit protocol module.
        $body=$reduced;$kind='icmp6';
    }
    $p=iptm_shadow_predicate($body);
    if($p===null||iptm_shadow_has_sets($p))return null;
    if($kind==='recent'&&(($p['-p']??null)!=='tcp'||!isset($p['--dport'])))return null;
    if($kind==='icmp6'&&($p['-p']??null)!=='ipv6-icmp')return null;
    // Reject malformed mixed-family addresses before producing a partial model.
    foreach(['-s','-d'] as $axis)if(isset($p[$axis])&&$p[$axis][2]!==128)return null;
    return '-A '.$m[1].' '.$body.' -j UNKNOWN';
}
function iptm_symbolic_rules(array $chains,int $family,array &$axes,int &$budget):array{
    $compiled=[];$proto=['tcp'=>6,'udp'=>17,'icmp'=>1,'ipv6-icmp'=>58,'igmp'=>2,'esp'=>50,'ah'=>51,'gre'=>47,'sctp'=>132];
    foreach($chains as $chain=>$data){
        $rules=[];
        foreach($data['rules'] as $line){
            if(--$budget<0)throw new RuntimeException('partition budget');
            $line=iptm_symbolic_normalize_app_rule($line);
            if($family===6)$line=iptm_symbolic_partial_ipv6_rule($line)??$line;
            $row=['target'=>'UNKNOWN','predicate'=>null];
            if(!preg_match('/^-A \S+ (.+)$/D',$line,$m)||
               !preg_match('/^(?:(.*?)\s+)?(?:-j|--jump)\s+([A-Za-z0-9_.:-]+)(?:\s+--reject-with [a-z0-9-]+)?$/D',$m[1],$t)||
               iptm_shadow_target($m[1])!==$t[2]){$rules[]=$row;continue;}
            $p=iptm_shadow_predicate(trim($t[1]??''));$target=$t[2];
            if($p===null||array_diff(array_keys($p),['-s','-d','-i','-o','-p','--sport','--dport','--ctstate','--ctdir','--tcp-flags','--mac-source','--icmp-type','--icmpv6-type'])){$rules[]=$row;continue;}
            $match=[];$ok=true;
            foreach($p as $key=>$v){
                switch($key){
                    case '-s':case '-d':
                        $bounds=iptm_symbolic_ip_bounds($v,$family);if($bounds===null){$ok=false;break;}
                        [$lo,$hi]=$bounds;$axis=$key;$match[$axis]=['range',[$lo,$hi],$v[3]];
                        break;
                    case '-i':case '-o':case '--mac-source':
                        // Prefix interface wildcards are not claimed exact.
                        if(str_ends_with($v[0],'+')){$ok=false;break;}
                        $axis=$key;$match[$axis]=['name',$v[0],$v[1]];break;
                    case '-p':$match[$key]=['enum',[$proto[$v]],false];break;
                    case '--sport':case '--dport':$match[$key]=['ranges',$v,false];break;
                    case '--ctstate':case '--tcp-flags':$match[$key]=['enum',$v,false];break;
                    case '--ctdir':$match[$key]=['enum',[$v],false];break;
                    case '--icmp-type':case '--icmpv6-type':
                        if(!is_array($v)){ $ok=false;break; }
                        $match['icmp']=['ranges',[$v],false];break;
                    default:$ok=false;
                }
                if(!$ok)break;
            }
            if(!$ok){$rules[]=$row;continue;}
            foreach($match as $axis=>[$kind,$value,$negated]){
                if($kind==='range'){
                    $axes[$axis]['values'][bin2hex($value[0])]=$value[0];$next=iptm_symbolic_ip_next($value[1]);
                    if($next!==null)$axes[$axis]['values'][bin2hex($next)]=$next;
                }elseif($kind==='ranges'){
                    foreach($value as [$lo,$hi]){$axes[$axis]['values'][$lo]=$lo;if($hi<65535)$axes[$axis]['values'][$hi+1]=$hi+1;}
                }elseif($kind==='name')$axes[$axis]['values'][$value]=$value;
                elseif($axis==='-p')foreach($value as $number)$axes[$axis]['values'][$number]=$number;
            }
            if(!in_array($target,['ACCEPT','DROP','REJECT','RETURN','LOG','NFLOG','ULOG'],true)&&($chains[$target]['policy']??null)!=='-')$target='UNKNOWN';
            $rules[]=['target'=>$target,'predicate'=>$match];
        }
        $compiled[$chain]=['policy'=>$data['policy'],'rules'=>$rules];
    }
    return $compiled;
}
function iptm_symbolic_atom_matches(mixed $atom,array $spec):bool{
    [$kind,$value,$negated]=$spec;
    $yes=match($kind){
        'range'=>strcmp($atom,$value[0])>=0&&strcmp($atom,$value[1])<=0,
        'name'=>$atom===$value,
        'enum'=>in_array($atom,$value,true),
        'ranges'=>false,
        default=>false,
    };
    if($kind==='ranges')foreach($value as [$lo,$hi])if($lo<=$atom&&$atom<=$hi){$yes=true;break;}
    return $yes!==$negated;
}
/** Decision for a whole rectangle: known verdict, UNKNOWN, or one exact
 * axis split. The stack implements ordinary jump/RETURN; goto stays opaque.
 */
function iptm_symbolic_cube_verdict(array $chains,string $hook,array $cube,int &$budget):array{
    $chain=$hook;$i=0;$stack=[];$visited=[$hook=>true];
    while(true){
        if(--$budget<0)return ['state'=>'budget'];
        $r=$chains[$chain]['rules'][$i++]??null;
        if($r!==null){
            if($r['predicate']===null)return ['state'=>'UNKNOWN'];
            $split=null;$miss=false;
            foreach($r['predicate'] as $axis=>$spec){
                $yes=[];$no=[];
                foreach($cube[$axis] as $atom){
                    if(--$budget<0)return ['state'=>'budget'];
                    if(iptm_symbolic_atom_matches($atom,$spec))$yes[]=$atom;else $no[]=$atom;
                }
                if(!$yes){$miss=true;break;}
                if($no&&$split===null)$split=['state'=>'split','axis'=>$axis,'yes'=>$yes,'no'=>$no];
            }
            if($miss)continue;if($split!==null)return $split;
            $target=$r['target'];
            if(in_array($target,['ACCEPT','DROP','REJECT','UNKNOWN'],true))return ['state'=>$target];
            if(in_array($target,['LOG','NFLOG','ULOG'],true))continue; // verdict only, not log effects
            if($target!=='RETURN'){
                if(isset($visited[$target])||count($stack)>=16||($chains[$target]['policy']??null)!=='-')return ['state'=>'UNKNOWN'];
                $stack[]=[$chain,$i];$chain=$target;$visited[$chain]=true;$i=0;continue;
            }
        }
        if(!$stack){$policy=$chains[$hook]['policy']??'';return ['state'=>in_array($policy,['ACCEPT','DROP'],true)?$policy:'UNKNOWN'];}
        unset($visited[$chain]);[$chain,$i]=array_pop($stack);
    }
}
function iptm_symbolic_witness(array $cube):array{
    $out=[];foreach($cube as $axis=>$values){$v=$values[0];$out[$axis]=in_array($axis,['-s','-d'],true)?inet_ntop($v):($v===null?'altro (classe simbolica)':$v);}
    return $out;
}
/** Exhaustiveness is claimed only for the abstract FILTER decision model,
 * never for real traffic, non-filter tables, side effects or services.
 * The result is deliberately small; budget cannot authorize a change.
 */
function iptm_genietto_symbolic_compare(string $before,string $after,int $family=4,int $maxWork=30000,?array $resume=null,?array &$checkpoint=null,int $maxMillis=0):array{
    $checkpoint=null;$started=hrtime(true);
    $out=['scope'=>'filter-symbolic','family'=>$family,'complete'=>false,'equal_regions'=>0,'different_regions'=>0,'unknown_regions'=>0,'pending_regions'=>0,'witnesses'=>[],'work'=>0,'total_work'=>0,'slices'=>1,'resumable'=>false,'reason'=>''];
    if(!in_array($family,[4,6],true)||$maxWork<100||$maxWork>100000||$maxMillis<0||$maxMillis>5000){$out['reason']='parametri non validi';return $out;}
    $budget=$maxWork;$size=$family===6?16:4;$zero=str_repeat("\0",$size);
    // Enumerate protocol and flag equivalence classes lazily (split at match
    // boundaries), using only one representative for unspecified interfaces.
    $axes=['-s'=>['kind'=>'ip','values'=>[bin2hex($zero)=>$zero]],'-d'=>['kind'=>'ip','values'=>[bin2hex($zero)=>$zero]],
        '-i'=>['kind'=>'name','values'=>[]],'-o'=>['kind'=>'name','values'=>[]],'--mac-source'=>['kind'=>'name','values'=>[]],
        '-p'=>['kind'=>'enum','values'=>[0]],'--sport'=>['kind'=>'num','values'=>[0]],'--dport'=>['kind'=>'num','values'=>[0]],
        '--ctstate'=>['kind'=>'enum','values'=>['NEW','ESTABLISHED','RELATED','INVALID','UNTRACKED']],'--ctdir'=>['kind'=>'enum','values'=>['ORIGINAL','REPLY']],
        '--tcp-flags'=>['kind'=>'enum','values'=>range(0,63)],'icmp'=>['kind'=>'num','values'=>[0]]];
    try{
        $a=iptm46_index($before);$b=iptm46_index($after);
        $out['other_tables_changed']=array_diff_key($a,['filter'=>true])!==array_diff_key($b,['filter'=>true]);
        $left=iptm_symbolic_rules($a['filter'],$family,$axes,$budget);$right=iptm_symbolic_rules($b['filter'],$family,$axes,$budget);
        $cube=[];
        foreach($axes as $axis=>$spec){
            $values=array_values($spec['values']);
            if(count($values)>512){$out['reason']='limite classi per asse';$out['work']=$out['total_work']=min($maxWork,max(0,$maxWork-$budget));return $out;}
            if($spec['kind']==='name'){sort($values,SORT_STRING);$values[]=null;}
            elseif($spec['kind']==='ip')usort($values,'strcmp');else sort($values);
            $cube[$axis]=$values;
        }
        $identity=hash('sha256',$family.'|'.hash('sha256',$before).'|'.hash('sha256',$after));
        $work=[];foreach(['OUTPUT','FORWARD','INPUT'] as $hook)$work[]=[$hook,$cube];
        $priorWork=0;$progress=false;
        if($resume!==null){
            // Server-side continuation only. Never accept a browser-supplied
            // frontier. Check identity, bounded size, and every atom against
            // the newly compiled partition before reusing completed regions.
            if(strlen(serialize($resume))>262144||($resume['identity']??null)!==$identity||
               !is_array($resume['work']??null)||!$resume['work']||count($resume['work'])>128||
               !is_array($resume['result']??null))throw new RuntimeException('invalid frontier');
            $saved=$resume['result'];
            foreach(['equal_regions','different_regions','unknown_regions','total_work','slices'] as $k)
                if(!is_int($saved[$k]??null)||$saved[$k]<0||$saved[$k]>2000000)throw new RuntimeException('invalid frontier totals');
            if($saved['slices']<1||$saved['slices']>=20||!is_array($saved['witnesses']??null)||count($saved['witnesses'])>12)throw new RuntimeException('invalid frontier history');
            $allowedAtoms=[];foreach($cube as $axis=>$values)foreach($values as $v)$allowedAtoms[$axis][serialize($v)]=true;
            foreach($resume['work'] as $item){
                if(!is_array($item)||count($item)!==2||!in_array($item[0]??null,['INPUT','FORWARD','OUTPUT'],true)||!is_array($item[1]??null)||array_keys($item[1])!==array_keys($cube))throw new RuntimeException('invalid frontier region');
                foreach($item[1] as $axis=>$values){
                    if(!is_array($values)||!$values||count($values)>count($cube[$axis])||count(array_unique(array_map('serialize',$values)))!==count($values))throw new RuntimeException('invalid frontier atoms');
                    foreach($values as $v)if(!isset($allowedAtoms[$axis][serialize($v)]))throw new RuntimeException('unknown frontier atom');
                }
            }
            $work=$resume['work'];$priorWork=$saved['total_work'];$out['slices']=$saved['slices']+1;
            foreach(['equal_regions','different_regions','unknown_regions','witnesses'] as $k)$out[$k]=$saved[$k];
        }
        while($work&&$budget>0){
            if($maxMillis>0&&hrtime(true)-$started>=$maxMillis*1000000){$out['reason']='budget temporale raggiunto tra regioni';break;}
            if(count($work)>128){$out['reason']='limite regioni pendenti';break;}
            [$hook,$c]=array_pop($work);
            $x=iptm_symbolic_cube_verdict($left,$hook,$c,$budget);
            $y=$x['state']==='split'?$x:iptm_symbolic_cube_verdict($right,$hook,$c,$budget);
            if(in_array('budget',[$x['state'],$y['state']],true)){
                if($resume!==null&&!$progress){$out['unknown_regions']++;$out['reason']='regione oltre il budget di una singola ripresa';}
                else $work[]=[$hook,$c];
                break;
            }
            $progress=true;
            $split=$x['state']==='split'?$x:($y['state']==='split'?$y:null);
            if($split!==null){$other=$c;$c[$split['axis']]=$split['yes'];$other[$split['axis']]=$split['no'];$work[]=[$hook,$other];$work[]=[$hook,$c];continue;}
            if(in_array('UNKNOWN',[$x['state'],$y['state']],true)){$out['unknown_regions']++;continue;}
            if($x['state']===$y['state']){$out['equal_regions']++;continue;}
            $out['different_regions']++;
            $id=$hook.'|'.$x['state'].'|'.$y['state'];
            if(!isset($out['witnesses'][$id])&&count($out['witnesses'])<12)$out['witnesses'][$id]=['hook'=>$hook,'before'=>$x['state'],'after'=>$y['state'],'tuple'=>iptm_symbolic_witness($c)];
        }
        $out['pending_regions']=count($work);$out['complete']=!$work&&$out['unknown_regions']===0;
        $out['total_work']=$priorWork+min($maxWork,max(0,$maxWork-$budget));
        if(!$out['reason'])$out['reason']=$work?'budget esaurito':($out['unknown_regions']?'predicati o target non modellati':'partizione completata');
        if($work&&$out['slices']<20&&count($work)<=128){
            $candidate=['identity'=>$identity,'work'=>$work,'result'=>$out];
            if(strlen(serialize($candidate))<=262144){$checkpoint=$candidate;$out['resumable']=true;}
        }
    }catch(Throwable $e){$out['reason']='regole non indicizzabili o budget di preparazione esaurito';}
    $out['work']=min($maxWork,max(0,$maxWork-$budget));if($out['total_work']===0)$out['total_work']=$out['work'];$out['witnesses']=array_values($out['witnesses']);$out['elapsed_ms']=(int)round((hrtime(true)-$started)/1000000);
    return $out;
}
function iptm_genietto_symbolic_ui(array $r):string{
    if(($r['scope']??null)!=='filter-symbolic')return '';
    $out='<details><summary>Confronto simbolico FILTER · '.(int)$r['different_regions'].' regioni con verdetto diverso</summary>';
    $out.='<p>Modello astratto con header di trasporto presente: non certifica routing, NAT, conntrack reale, IPS, effetti collaterali o raggiungibilità. Nessun risultato autorizza il trial.</p>';
    $out.='<p>Regioni uguali: '.(int)$r['equal_regions'].' · diverse: '.(int)$r['different_regions'].' · indeterminate: '.(int)$r['unknown_regions'].' · pendenti: '.(int)$r['pending_regions'].' · '.h($r['reason']).'.</p>';
    $out.='<p>Passate: '.(int)($r['slices']??1).' · lavoro cumulativo: '.(int)($r['total_work']??0).' operazioni contabilizzate · ultimo passaggio '.(int)($r['elapsed_ms']??0).' ms.</p>';
    if(!empty($r['other_tables_changed']))$out.='<p class="msg warn">Altre tabelle modificate: il confronto FILTER non copre tali effetti.</p>';
    foreach((array)$r['witnesses'] as $w)$out.='<p><b>Controesempio ipotetico '.h($w['hook']).': '.h($w['before']).' → '.h($w['after']).'</b><br>'.h(json_encode($w['tuple'],JSON_UNESCAPED_UNICODE|JSON_INVALID_UTF8_SUBSTITUTE)).'</p>';
    return $out.'</details>';
}

/** Read-only problem graph assembled from the real audit, proven compiler
 * operations and explicitly known settings. Associations are hypotheses;
 * neither an enabled setting nor an observation establishes service health.
 * No text from an audit becomes an executable option or command.
 */
function iptm_genietto_problem_plan(array $audit,array $proofs,array $S,array $manual=[]):array{
    $subjects=[
      'management'=>['label'=>'Accesso amministrativo e protezione del router','checks'=>['SSH e WebUI dalla rete amministrativa','Accesso di recupero e watchdog','Policy INPUT e anti-lockout']],
      'vpn'=>['label'=>'WireGuard e autorizzazioni VPN','checks'=>['Handshake e accesso ai peer autorizzati','Percorso di andata e ritorno','DNS da VPN e reti consentite']],
      'dns'=>['label'=>'DNS, resolver e percorsi cifrati','checks'=>['DNS LAN e VPN via UDP e TCP','Pi-hole, Unbound, DNSCrypt e DNS alternativi','Eccezioni IoT e traffico legittimo']],
      'iot'=>['label'=>'IoT, discovery e segmentazione','checks'=>['Discovery mDNS/SSDP e DHCP','Dispositivi e servizi autorizzati','Isolamento L2 su AP/VLAN e IPv6']],
      'routing'=>['label'=>'Routing, NAT e topologia','checks'=>['Percorsi IPv4/IPv6, NAT e ritorno','Interfacce e policy routing','LAN/WAN condivise e VPN']],
      'services'=>['label'=>'Servizi locali e di transito','checks'=>['Porte effettivamente in ascolto','MailGuard, Rspamd e flussi applicativi','Autorizzazioni e disponibilità prima/dopo']],
      'resources'=>['label'=>'Congestione e capacità del gateway','checks'=>['CPU, RAM, swap e conntrack','CAKE/IFB, latenza e throughput sotto carico','Contatori e durata del campionamento']],
      'security'=>['label'=>'Guardie e filtri di sicurezza','checks'=>['Traffico lecito e bloccato','CrowdSec, Suricata e IPSet dinamici','Accesso amministrativo e servizi essenziali']],
      'integrity'=>['label'=>'Integrità e copertura delle regole','checks'=>['Foto attiva e bozza allineate','Catene, target, regole manuali','Test nativo e rollback']],
    ];
    $semanticMap=['semantic_wg_input4'=>'vpn','semantic_wg_forward4'=>'vpn','semantic_apps4'=>'services','semantic_discovery4'=>'iot','semantic_services_in4'=>'services','semantic_services_fw4'=>'services','semantic_dns_in4'=>'dns','semantic_dns_fw4'=>'dns'];
    $routeMap=['advisor'=>'resources','performance'=>'resources','health'=>'resources','qos'=>'resources','sqm'=>'resources','conns'=>'resources','zones'=>'iot','iot'=>'iot','setup'=>'routing','vpn'=>'vpn','dns'=>'dns','dnsaudit'=>'dns','piholehealth'=>'dns','security'=>'security','rulesaudit'=>'integrity'];
    $groupMap=['NAT'=>'routing','Percorsi'=>'routing','Topologia'=>'routing','DNS'=>'dns','Prestazioni'=>'resources','Integrità'=>'integrity','Catene'=>'integrity','Duplicati'=>'integrity','Semantica'=>'integrity','Sistema reale'=>'integrity','Sicurezza'=>'security'];
    $priority=['critico'=>0,'alto'=>1,'medio'=>2,'basso'=>3];$groups=[];
    $ensure=static function(string $id)use(&$groups,$subjects):void{
        $groups[$id]??=$subjects[$id]+['id'=>$id,'priority'=>'basso','findings'=>[],'actions'=>[]];
    };
    $append=static function(string $id,array $action)use(&$groups,$ensure):void{$ensure($id);$groups[$id]['actions'][]=$action;};
    foreach($audit['groups']??[] as $category=>$rows){
        if(!is_array($rows))continue;
        foreach(array_slice($rows,0,60) as $f){
            if(!is_array($f)||!is_string($f['id']??null)||!is_string($f['title']??null))continue;
            $id=$groupMap[$category]??($routeMap[$f['route']??'']??'integrity');
            if(in_array($category,['Impatto servizi','Dipendenze operative'],true)&&is_string($f['subject']??null)&&isset($subjects[$f['subject']]))$id=$f['subject'];
            // The producer uses these fixed titles; associate only known
            // diagnostics. Never infer a causal relationship from free text.
            if($category==='Sicurezza'){
                $title=$f['title'];
                if(str_contains($title,'SSH')||str_contains($title,'amministrativ'))$id='management';
                elseif(str_contains($title,'WireGuard')||str_contains($title,'VPN'))$id='vpn';
                elseif(str_contains($title,'DNS'))$id='dns';
                elseif(str_contains($title,'IoT')||str_contains($title,'mDNS'))$id='iot';
            }
            $ensure($id);$p=$f['priority']??'medio';if(!isset($priority[$p]))$p='medio';
            if($priority[$p]<$priority[$groups[$id]['priority']])$groups[$id]['priority']=$p;
            $groups[$id]['findings'][]=['id'=>$f['id'],'title'=>$f['title'],'priority'=>$p];
        }
    }
    $catalog=iptm_genietto_compaction_catalog();$equivalent=0;
    foreach($proofs as $flag=>$p){
        if(!isset($semanticMap[$flag],$catalog[$flag])||empty($p['proofs']))continue;
        $n=count($p['proofs']);$equivalent++;
        $append($semanticMap[$flag],['id'=>$flag,'mode'=>'equivalent','label'=>$catalog[$flag]['label'],'effect'=>$n.' regole in meno, inclusione provata nel blocco gestito','proofs'=>$n]);
    }
    if(!empty($manual['rows'])){
        $n=count($manual['rows']);$append('integrity',['id'=>'manual','mode'=>'manual','label'=>'Ridondanze delle regole manuali','effect'=>$n.' regole selezionabili singolarmente o per catena']);
    }
    $flags=[];
    foreach(iptm_genietto_review_catalog($S) as $id=>$p){
        $subject=$p['subject']??'security';if(!isset($subjects[$subject]))$subject='security';
        foreach($p['flags'] as $flag)$flags[$flag]=true;
        $append($subject,['id'=>$id,'mode'=>'policy','label'=>$p['label'],'effect'=>$p['expected'],'flags'=>$p['flags']]);
    }
    // Exact distinct option assignments for this supported catalog only.
    // Aggregated choices are unions of the same atomic flags, not new bits.
    // The dependency SPI/final_drop -> lockout is structural, not a proof of
    // kernel support, service health, compatibility or successful preflight.
    $keys=array_keys($flags);$count=1<<count($keys);$invalid=0;
    if(empty($S['lockout_on'])){
        $triggers=count(array_intersect(['spi','final_drop'],$keys));
        $lockout=in_array('lockout_on',$keys,true)?1:0;
        if(!empty($S['spi'])||!empty($S['final_drop']))$invalid=1<<(count($keys)-$lockout);
        elseif($triggers)$invalid=((1<<$triggers)-1)*(1<<(count($keys)-$triggers-$lockout));
    }
    uasort($groups,static fn($a,$b)=>[$priority[$a['priority']],$a['id']]<=>[$priority[$b['priority']],$b['id']]);
    return ['groups'=>array_values($groups),'equivalent_flags'=>$equivalent,'equivalent_assignments'=>1<<$equivalent,
        'policy_flags'=>$keys,'policy_assignments'=>$count,'structurally_blocked'=>$invalid,'structurally_allowed'=>$count-$invalid,
        'coverage'=>$audit['coverage']??[],'omitted'=>(int)($audit['omitted']??0),'sim_state'=>$audit['simulation_state']??'stale_or_unavailable'];
}
function iptm_genietto_problem_ui(array $plan):string{
    $out='<section class="card" id="genietto-problem-plan"><h3>Piano ragionato per problema</h3><p>Le evidenze provengono dall’audit corrente. L’associazione per sottosistema è un’ipotesi da verificare, non una diagnosi causale. Le azioni equivalenti e le modifiche di policy richiedono prove separate.</p>';
    $out.='<p><b>Perimetro delle scelte:</b> '.(int)$plan['equivalent_assignments'].' combinazioni distinte delle ottimizzazioni dimostrate; '.(int)$plan['policy_assignments'].' combinazioni delle opzioni di policy note, '.(int)$plan['structurally_blocked'].' escluse dalla dipendenza anti-lockout. Il calcolo è simbolico e include la scelta vuota; non sono combinazioni di traffico né preflight superati.</p>';
    foreach($plan['groups'] as $g){
        $out.='<details><summary>'.h($g['label']).' · '.h($g['priority']).' · '.count($g['findings']).' riscontri / '.count($g['actions']).' scelte native</summary>';
        foreach(array_slice($g['findings'],0,12) as $f)$out.='<p>'.h($f['id']).' · '.h($f['title']).'</p>';
        if(count($g['findings'])>12)$out.='<p>Altri riscontri nel rapporto tecnico completo.</p>';
        foreach($g['actions'] as $a)$out.='<p><b>'.h($a['label']).'</b> · '.h($a['effect']).' · <a href="#'.(match($a['mode']){'equivalent'=>'genietto-semantic','manual'=>'genietto-manual',default=>'genietto-review'}).'">'.(match($a['mode']){'equivalent'=>'Seleziona ottimizzazioni','manual'=>'Seleziona regole manuali',default=>'Seleziona opzioni di policy'}).'</a></p>';
        if(!$g['actions'])$out.='<p>Solo consultivo: nessuna trasformazione nativa dimostrata per questo problema.</p>';
        $out.='<p><b>Verifiche richieste, non ancora certificate:</b> '.h(implode(' · ',$g['checks'])).'.</p></details>';
    }
    if($plan['omitted'])$out.='<p class="msg warn">Riscontri oltre il limite: '.(int)$plan['omitted'].'. Non risultano analizzati o risolti.</p>';
    return $out.'</section>';
}

/** Prove a union of earlier, surviving plain ACCEPT rules along exactly
 * one axis. Other axes must cover the whole candidate; never combine gaps
 * from different axes. All input rows have passed the strict manual parser.
 * This is a FILTER verdict proof, not a proof of counter equivalence. */
function iptm_genietto_manual_union(array $prior,array $pred,int &$budget):?array{
    if(count($prior)<2||$budget<=0)return null;
    $items=[];$by=[];
    foreach($prior as $row){$items[]=[$row['pos'],$row['predicate'],'ACCEPT'];$by[$row['pos']]=$row;}
    $proof=iptm_shadow_union($items,$pred,$budget);
    if($proof!==null&&$proof['verdict']==='ACCEPT'&&count($proof['lines'])<=16)
        return ['dimension'=>$proof['dimension'],'rows'=>array_map(static fn($pos)=>$by[$pos],$proof['lines'])];
    // Prefix interval union without enumerating individual addresses. The
    // plain manual grammar restricts prefixes to IPv4 and positive matches.
    foreach(['-s','-d'] as $axis){
        if($budget<=0)return null;
        if(!isset($pred[$axis]))continue;
        $bounds=iptm_symbolic_ip_bounds($pred[$axis],4);if($bounds===null)continue;
        [$lo,$hi]=$bounds;$rest=$pred;unset($rest[$axis]);$parts=[];
        foreach($prior as $row){
            if(--$budget<0)return null;
            $other=$row['predicate'];if(!isset($other[$axis]))continue;
            $b=iptm_symbolic_ip_bounds($other[$axis],4);unset($other[$axis]);
            if($b===null||!iptm_shadow_covers($other,$rest)||strcmp($b[1],$lo)<0||strcmp($b[0],$hi)>0)continue;
            $parts[]=[$b[0],$b[1],$row];
        }
        // Bounded by the manual prior-list limit, deterministic tie break.
        usort($parts,static fn($a,$b)=>strcmp($a[0],$b[0])?:strcmp($b[1],$a[1])?:($a[2]['pos']<=>$b[2]['pos']));
        $next=$lo;$used=[];
        foreach($parts as [$a,$b,$row]){
            if(--$budget<0)return null;
            if(strcmp($b,$next)<0)continue;
            if(strcmp($a,$next)>0)break;
            $used[]=$row;
            if(count($used)>16)break;
            if(strcmp($b,$hi)>=0){if(count($used)>=2)return ['dimension'=>$axis,'rows'=>$used];break;}
            $next=iptm_symbolic_ip_next($b);if($next===null)break;
        }
    }
    return null;
}

/** Dynamic, individually selectable redundancy findings for MANUAL rules.
 * Only preceding, surviving plain ACCEPT rules may cover a later ACCEPT in the
 * same uninterrupted manual run. Generated blocks and opaque rules are
 * barriers. Exact source positions and a whole-draft digest bind every ID.
 * Management, DNS, discovery and DHCP ports are deliberately excluded.
 */
function iptm_genietto_manual_plans(string $draft,array $S):array{
    $result=['rows'=>[],'limited'=>false,'valid'=>false];
    try{iptm46_index($draft);}catch(Throwable $e){return $result;}
    $protected=[22,53,67,68,80,443,853,1900,5353,8089,8489];
    foreach(['ssh_port','wg_port'] as $key)if(isset($S[$key])&&is_scalar($S[$key])&&ctype_digit((string)$S[$key]))$protected[]=(int)$S[$key];
    $mgmt=$S['mgmt_ports']??'';if(!is_string($mgmt)||strlen($mgmt)>256)return $result;
    foreach(explode(',',$mgmt) as $port){$port=trim($port);if($port==='')continue;if(!ctype_digit($port)||(int)$port<1||(int)$port>65535)return $result;$protected[]=(int)$port;}
    $digest=hash('sha256',$draft);$table='';$block=null;$seen=[];$prior=[];$budget=16000;$rows=[];$lines=explode("\n",$draft);
    foreach($lines as $pos=>$raw){
        $line=trim($raw);
        if(str_starts_with($line,'*')||$line==='COMMIT'){
            if($block!==null)return $result;$table=$line==='COMMIT'?'':substr($line,1);$prior=[];continue;
        }
        if(str_starts_with($line,'# >>> IPTM:')){
            if($block!==null||!preg_match('/^# >>> IPTM:([^\s]+)(?:\s.*)?$/D',$line,$m)||isset($seen[$table.'|'.$m[1]]))return $result;
            $block=$m[1];$seen[$table.'|'.$block]=true;$prior=[];continue;
        }
        if(str_starts_with($line,'# <<< IPTM:')){
            if(!preg_match('/^# <<< IPTM:([^\s]+)$/D',$line,$m)||$block!==$m[1])return $result;
            $block=null;$prior=[];continue;
        }
        // Treat ambiguous variants of section markers as invalid ownership.
        if(preg_match('/^#\s*(?:>>>|<<<)\s*IPTM\s*:/',$line))return $result;
        if($table!=='filter'||$block!==null)continue;
        if($line===''||str_starts_with($line,'#'))continue;
        if(!preg_match('/^-A (INPUT|FORWARD) /D',$line,$m)){$prior=[];continue;}
        $chain=$m[1];$p=iptm_semantic_plain_accept($line,$chain);
        if($p!==null){
            // Never propose touching critical management/discovery/ICMP
            // service rules even when their verdict could be proved equal.
            if(($p['-p']??'')==='icmp')$p=null;
            else foreach($p['--dport']??[] as [$lo,$hi])foreach($protected as $port)if($lo<=$port&&$port<=$hi){$p=null;break 2;}
        }
        if($p===null){$prior=[];continue;}
        if($budget<=0){$result['limited']=true;continue;}
        $covered=null;
        foreach($prior[$chain]??[] as $old){
            if(--$budget<0){$result['limited']=true;break;}
            if(iptm_shadow_covers($old['predicate'],$p)){$covered=$old;break;}
        }
        $proof=$covered!==null?['dimension'=>'single','rows'=>[$covered]]:iptm_genietto_manual_union($prior[$chain]??[],$p,$budget);
        if($budget<=0)$result['limited']=true;
        if($proof!==null){
            if(count($rows)>=64){$result['limited']=true;continue;}
            $covered=$proof['rows'][0];
            $id='MAN-'.strtoupper(substr(hash('sha256',$digest."\n".$pos."\n".$line),0,24));
            $metadata=null;
            if($pos>0&&preg_match('/^# IPTM-RULE-ID: [0-9a-f]{8}-[0-9a-f]{4}-[45][0-9a-f]{3}-[89ab][0-9a-f]{3}-[0-9a-f]{12}$/D',trim($lines[$pos-1])))$metadata=$pos-1;
            $rows[$id]=['id'=>$id,'chain'=>$chain,'line'=>$pos+1,'pos'=>$pos,'metadata'=>$metadata,'rule'=>$line,'cover'=>$covered['line'],'cover_line'=>$covered['pos']+1,
                'proof_dimension'=>$proof['dimension'],'covers'=>array_map(static fn($row)=>['line'=>$row['pos']+1,'rule'=>$row['line']],$proof['rows'])];
            continue; // never use a proposed deletion to prove another one
        }
        if(count($prior[$chain]??[])>=128){$result['limited']=true;continue;}
        $prior[$chain][]=['line'=>$line,'pos'=>$pos,'predicate'=>$p];
    }
    if($block!==null)return ['rows'=>[],'limited'=>false,'valid'=>false];
    $result['rows']=$rows;$result['valid']=true;return $result;
}
function iptm_genietto_manual_candidate(string $draft,array $S,mixed $selected,mixed $groups):array{
    if(!is_array($selected)||!is_array($groups)||count($selected)>64||count($groups)>2)throw new RuntimeException('Selezione manuale non valida.');
    $plan=iptm_genietto_manual_plans($draft,$S);if(!$plan['valid'])throw new RuntimeException('Bozza non verificabile.');
    $rows=[];
    foreach($selected as $id){if(!is_string($id)||!isset($plan['rows'][$id]))throw new RuntimeException('Proposta manuale non più valida. Ripeti audit.');$rows[$id]=$plan['rows'][$id];}
    foreach($groups as $chain){
        if(!is_string($chain)||!in_array($chain,['INPUT','FORWARD'],true))throw new RuntimeException('Gruppo manuale non valido.');
        $found=false;foreach($plan['rows'] as $id=>$row)if($row['chain']===$chain){$rows[$id]=$row;$found=true;}
        if(!$found)throw new RuntimeException('Gruppo manuale non più disponibile.');
    }
    if(!$rows)throw new RuntimeException('Seleziona almeno una proposta manuale verificata.');
    $skip=[];foreach($rows as $row){$skip[$row['pos']]=true;if($row['metadata']!==null)$skip[$row['metadata']]=true;}
    $out=[];foreach(explode("\n",$draft) as $i=>$line)if(!isset($skip[$i]))$out[]=$line;
    $candidate=implode("\n",$out);iptm46_index($candidate);
    return ['candidate'=>$candidate,'rows'=>array_values($rows),'removed'=>count($rows)];
}
function iptm_genietto_manual_ui(string $draft,array $S,?array $plan=null):string{
    $plan??=iptm_genietto_manual_plans($draft,$S);$out='<section class="card" id="genietto-manual"><h3>Regole manuali · proposte individuali</h3><p>Nessuna selezione automatica: solo autorizzazioni plain ACCEPT coperte da una o più regole precedenti conservate nello stesso blocco manuale. Porte essenziali escluse. I contatori possono cambiare.</p>';
    if(!$plan['valid']||!$plan['rows'])return $out.'<p>Nessuna rimozione manuale dimostrata nel perimetro verificato.</p>'.($plan['limited']?'<p>Limite di analisi raggiunto.</p>':'').'</section>';
    if(($_SESSION['role']??'viewer')!=='admin')return $out.'</section>';
    $out.='<form method="post">'.fh('p=rulesaudit').'<input type="hidden" name="action" value="rules_cleanup_apply"><input type="hidden" name="genietto_manual" value="1"><input type="hidden" name="semantic_sha" value="'.h(hash('sha256',$draft)).'"><input type="hidden" name="settings_sha" value="'.h(hash('sha256',serialize($S))).'">';
    $out.='<p><label>Motivo della decisione (facoltativo, massimo 200 caratteri)<input type="text" name="manual_reason" maxlength="200" autocomplete="off"></label></p>';
    $by=[];foreach($plan['rows'] as $id=>$row)$by[$row['chain']][$id]=$row;
    foreach($by as $chain=>$rows){
        $out.='<fieldset><legend>'.h($chain).' · '.count($rows).' regole</legend><p><label><input type="checkbox" name="manual_groups[]" value="'.h($chain).'"> Seleziona tutte le proposte di questo gruppo</label></p>';
        foreach($rows as $id=>$row){
            $out.='<p><label><input type="checkbox" name="manual_ids[]" value="'.h($id).'"> Rimuovi regola alla riga '.(int)$row['line'].'</label></p><details><summary>Motivazione, regola e risultato atteso</summary><p><code>'.h($row['rule']).'</code></p><p>'.(count($row['covers'])>1?'Copertura congiunta dimostrata ('.h($row['proof_dimension']).'):':'Copertura dimostrata:').'</p><ul>';
            foreach($row['covers'] as $cover)$out.='<li>Riga '.(int)$cover['line'].': <code>'.h($cover['rule']).'</code></li>';
            $out.='</ul><p>Una regola in meno; stesso verdetto nel perimetro verificato, possibile riduzione delle valutazioni; contatori non equivalenti.</p></details>';
        }
        $out.='</fieldset>';
    }
    if($plan['limited'])$out.='<p class="msg warn">Perimetro limitato: altre regole non analizzate.</p>';
    return $out.'<p>Approva: la bozza viene salvata solo dopo verifica, con backup della precedente; il normale flusso Applica esegue il trial con rollback e nessuna modifica al kernel avviene qui. Rifiuta: nessuna modifica e il motivo resta nel registro audit.</p><button class="g" type="submit" name="manual_decision" value="approve">Approva selezionate e prepara la bozza</button> <button class="g" type="submit" name="manual_decision" value="reject" formnovalidate>Rifiuta tutte le proposte</button></form><p><a class="btn s" href="?p=apply">Applica la bozza con rollback</a></p></section>';
}

/** Compact typed view of system evidence from the existing advisor status.
 * No additional probes, daemon, or assumption that a configured service is
 * running. Historical samples never become current health evidence. */
function iptm_genietto_declared_flag($v):string{
    if(in_array($v,[true,1,'1'],true))return 'enabled';
    if(in_array($v,[false,0,'0'],true))return 'disabled';
    return 'unknown';
}
/** Declaration only: do not infer applied L2/L3 policy from settings. */
function iptm_genietto_iot_declaration($raw):string{
    if(!is_array($raw))return 'unknown';
    $active=false;
    foreach($raw as $mac=>$flags){
        if(!is_string($mac)||!preg_match('/^(?:[a-f0-9]{2}:){5}[a-f0-9]{2}$/iD',$mac)||!is_array($flags))return 'unknown';
        foreach($flags as $flag){
            if(!is_string($flag)||!in_array($flag,['internet','lan','dns','dot','quic','vpn','forward'],true))return 'unknown';
            $active=true;
        }
    }
    return $active?'enabled':'disabled';
}
/** Saved CAKE profile presence, not a validation of all settings or kernel state. */
function iptm_genietto_qos_profile_declaration($raw):string{
    if(!is_array($raw))return 'unknown';
    if(!$raw)return 'absent';
    $iface=$raw['interface']??null;
    if(!is_string($iface)||$iface==='lo'||!preg_match('/^[A-Za-z0-9][A-Za-z0-9_.-]{0,14}$/D',$iface))return 'unknown';
    foreach(['up_mbit','down_mbit'] as $key){
        $v=$raw[$key]??null;
        if(!is_int($v)||$v<1||$v>10000)return 'unknown';
    }
    return 'present';
}
/** Consume the existing Advisor's coverage summary, never reconstruct health from counters. */
function iptm_genietto_advisor_coverage(array $summary,array $observer,bool $fresh):array{
    $areas=['firewall','vpn','iot','docker','dns','qos','ids','resources'];
    if(!$fresh||!is_array($observer['areas']??null)||!is_array($summary['areas']??null)||!array_is_list($summary['areas'])||count($summary['areas'])>count($areas))return [];
    $out=[];$seen=[];
    foreach($summary['areas'] as $row){
        if(!is_array($row)||!is_string($row['area']??null)||!in_array($row['area'],$areas,true)||isset($seen[$row['area']]))return [];
        $area=$row['area'];$seen[$area]=true;$state=$row['state']??null;
        if(!in_array($state,['sampled','partial','missing','not_selected'],true))return [];
        if(in_array($area,$observer['areas'],true)===($state==='not_selected'))return [];
        $out[$area]=$state;
    }
    return $out;
}
function iptm_genietto_system_model(array $S,array $audit,array $observer,array $hardware,string $boot,int $now,array $advisorCoverage=[]):array{
    $configured=static fn(string $k):string=>iptm_genietto_declared_flag($S[$k]??null);
    $nestedFlag=static fn(string $k):string=>iptm_genietto_declared_flag(is_array($S[$k]??null)?($S[$k]['on']??null):null);
    $declarations=['ipv6'=>$nestedFlag('v6'),'legacy_sqm'=>$nestedFlag('sqm'),'saved_qos_profile'=>iptm_genietto_qos_profile_declaration($S['qos_engine']??null)];
    $stamp=$observer['updated']??null;
    $fresh=$boot!==''&&($observer['boot_id']??null)===$boot&&is_int($stamp)&&$stamp>=0&&$stamp<=$now&&$now-$stamp<=300;
    $observed=static function(string $k,string $area)use($observer,$fresh):string{
        $n=$observer[$k.'_samples']??null;if(!$fresh||!is_array($observer['areas']??null)||!in_array($area,$observer['areas'],true)||!is_int($n)||$n<=0)return 'unknown';
        if($k==='firewall'&&($observer['firewall_baseline']??false)===true&&$n<=1)return 'unknown';
        // Sample availability, not a proof of availability or good health.
        return 'sampled';
    };
    // A snapshot in one address family is not evidence for the other.
    $filterFamilies=[
        'ipv4'=>($audit['coverage']['IPv4 kernel']['available']??null)===true?'snapshot':'unknown',
        'ipv6'=>($audit['coverage']['IPv6']['available']??null)===true?'snapshot':'unknown',
    ];
    $nodes=[
        'filter'=>['label'=>'Firewall IPv4/IPv6','configured'=>'unknown','evidence'=>in_array('snapshot',$filterFamilies,true)?'snapshot':'unknown'],
        'routing'=>['label'=>'Routing e NAT','configured'=>$configured('nat_masq'),'evidence'=>in_array($audit['simulation_state']??'',['sampled','stateful_sampled'],true)?'sampled':'unknown'],
        'vpn'=>['label'=>'WireGuard','configured'=>$configured('wg_on'),'evidence'=>$observed('firewall','vpn')],
        'dns'=>['label'=>'DNS e resolver (flag redirect)','configured'=>$configured('dns_redirect'),'evidence'=>$observed('flow','dns')],
        'iot'=>['label'=>'IoT e discovery','configured'=>iptm_genietto_iot_declaration($S['iot_policies']??null),'evidence'=>$observed('isolated','iot')],
        'qos'=>['label'=>'QoS e code','configured'=>'unknown','evidence'=>$observed('qos','qos')],
        'ids'=>['label'=>'IDS / CrowdSec (flag CrowdSec)','configured'=>$configured('crowdsec'),'evidence'=>$observed('ids','ids')],
        'mail'=>['label'=>'MailGuard / Rspamd e servizi locali','configured'=>'unknown','evidence'=>'unknown'],
        'resources'=>['label'=>'CPU, memoria e Conntrack','configured'=>'unknown','evidence'=>$observed('conntrack','resources')],
    ];
    $edges=[['routing','filter','Percorso ipotizzato e policy filter'],['vpn','routing','Percorsi peer, tabelle e ritorno'],['vpn','filter','Autorizzazioni esplicite dei peer'],['dns','routing','Traduzioni, redirect e resolver raggiungibile'],['dns','filter','DNS TCP/UDP e protezioni anti-bypass'],['iot','dns','Risoluzione, DHCP e discovery'],['iot','filter','Policy per dispositivo, limiti L2'],['qos','routing','Interfacce, mark, DSCP e percorso'],['qos','resources','CPU e latenza sotto carico'],['ids','filter','Hook dinamici e catene di sicurezza'],['ids','resources','Capacità di ispezione e logging'],['mail','dns','Risoluzione verso servizi e provider'],['mail','filter','Percorsi e autorizzazioni dei servizi'],['mail','resources','Concorrenza, memoria e carico']];
    $metrics=[];
    foreach(['available_mb'=>'Memoria disponibile (MiB)','conntrack_count'=>'Conntrack attuali','conntrack_max'=>'Capacità Conntrack'] as $k=>$label){$v=$hardware[$k]??null;if((is_int($v)||($k==='available_mb'&&is_float($v)))&&is_finite((float)$v)&&$v>=0&&$v<=1e12)$metrics[$k]=['label'=>$label,'value'=>$v];}
    if(isset($metrics['conntrack_count'],$metrics['conntrack_max'])&&$metrics['conntrack_max']['value']>0)$metrics['ct_usage']=['label'=>'Uso Conntrack (%)','value'=>round(100*$metrics['conntrack_count']['value']/$metrics['conntrack_max']['value'],1)];
    if($fresh)foreach(['dns_bad_samples'=>'Campioni DNS senza risposta','qos_backlog_samples'=>'Campioni con backlog QoS','lowmem_samples'=>'Campioni con memoria ridotta'] as $k=>$label){$v=$observer[$k]??null;if(is_int($v)&&$v>=0&&$v<=1000000)$metrics[$k]=['label'=>$label,'value'=>$v];}
    return ['nodes'=>$nodes,'dependencies'=>$edges,'metrics'=>$metrics,'observer_current'=>$fresh,'filter_families'=>$filterFamilies,'declarations'=>$declarations,'advisor_coverage'=>iptm_genietto_advisor_coverage($advisorCoverage,$observer,$fresh),
        'single_nic'=>($configured('single_nic')==='enabled')||(is_string($S['wan_if']??null)&&$S['wan_if']!==''&&$S['wan_if']===($S['lan_if']??null))];
}
/** Project the already validated, explicitly requested local unit snapshot
 * into domain coverage. Unit state is never a service-health or path test. */
function iptm_genietto_local_service_coverage(array $live):array{
    $units=['dns'=>['pihole-FTL','unbound','dnscrypt-proxy','dnscrypt-proxy.socket'],'ids'=>['crowdsec','suricata'],'iot'=>['iptm-iot-discovery'],'mail'=>['iptm-mailguard','iptm-mailguard-web','iptm-rspamd','iptm-rspamd-redis']];
    $valid=($live['valid']??null)===true&&is_array($live['services']??null);
    $out=[];
    foreach($units as $domain=>$names){
        $counts=['active'=>0,'inactive'=>0,'unknown'=>0];
        foreach($names as $name){
            $row=$valid?($live['services'][$name]??null):null;
            $state=is_array($row)?($row['state']??null):null;
            if(!in_array($state,['active','inactive'],true))$state='unknown';
            $counts[$state]++;
        }
        $out[$domain]=$counts;
    }
    return $out;
}
/** Current local resource observations, separate from advisor history. */
function iptm_genietto_local_resource_metrics($raw):array{
    if(!is_array($raw))return [];
    $out=[];
    foreach(['available_kib'=>'RAM disponibile (KiB)','total_kib'=>'RAM totale (KiB)','swap_used_kib'=>'Swap utilizzato (KiB)'] as $k=>$label){
        $v=$raw[$k]??null;
        if(is_int($v)&&$v>=0&&$v<=1000000000000)$out[$k]=['label'=>$label,'value'=>$v];
    }
    if(isset($out['available_kib'],$out['total_kib'])&&$out['available_kib']['value']>$out['total_kib']['value'])unset($out['available_kib']);
    foreach(['cpu_psi'=>'PSI CPU some avg10 (%)','memory_psi'=>'PSI memoria full avg10 (%)','io_psi'=>'PSI I/O full avg10 (%)'] as $k=>$label){
        $v=$raw[$k]??null;
        if((is_int($v)||is_float($v))&&is_finite((float)$v)&&$v>=0&&$v<=100)$out[$k]=['label'=>$label,'value'=>$v];
    }
    return $out;
}
function iptm_genietto_system_ui(array $model):string{
    $out='<details class="card" id="genietto-system-model"><summary><b>Modello delle dipendenze del gateway</b></summary><p>Configurazione dichiarata, fotografie e campioni sono distinti. Non costituiscono un test di disponibilità dei servizi. '.($model['observer_current']?'Rapporto aggiornato nello stesso avvio; i totali possono includere sessioni riprese.':'Rapporto assente, storico o di altro avvio: non utilizzato come evidenza attuale.').'</p>';
    if($model['single_nic'])$out.='<p class="msg warn">LAN e WAN condivise: non inferire separazione fisica o sicurezza dalla sola interfaccia.</p>';
    $labels=['enabled'=>'abilitata','disabled'=>'disabilitata','unknown'=>'non verificata','snapshot'=>'fotografia disponibile','sampled'=>'campioni disponibili'];
    foreach($model['nodes'] as $domain=>$node){
        $out.='<p><b>'.h($node['label']).'</b> · configurazione: '.h($labels[$node['configured']]).' · evidenza: '.h($labels[$node['evidence']]);
        $c=$model['local_service_coverage'][$domain]??null;
        if(is_array($c))$out.=' · unità locali: '.(int)$c['active'].' attive, '.(int)$c['inactive'].' non attive, '.(int)$c['unknown'].' non verificate';
        $out.='</p>';
    }
    if(isset($model['local_service_coverage']))$out.='<p>Stato delle unità nel campione locale, non disponibilità dei servizi; una unità non attiva può essere intenzionale.</p>';
    $coverage=$model['advisor_coverage']??[];
    if($coverage){
        $coverageLabels=['sampled'=>'campioni minimi presenti','partial'=>'parziale','missing'=>'campioni mancanti','not_selected'=>'non selezionata'];
        $areaLabels=['firewall'=>'Firewall','vpn'=>'VPN','iot'=>'IoT','docker'=>'Docker','dns'=>'DNS','qos'=>'QoS','ids'=>'IDS','resources'=>'Risorse'];
        $out.='<details><summary>Copertura delle fonti Advisor</summary><p>Copertura dell’osservazione, non stato dei servizi; i campioni possono includere sessioni riprese.</p>';
        foreach($coverage as $area=>$state)$out.='<p>'.h($areaLabels[$area]).' · '.h($coverageLabels[$state]).'</p>';
        $out.='</details>';
    }
    $decl=$model['declarations']??[];
    if($decl){
        $out.='<p>Configurazione dichiarata: IPv6 · '.h($labels[$decl['ipv6']]??'non verificata').' · SQM legacy · '.h($labels[$decl['legacy_sqm']]??'non verificata').' · profilo QoS salvato · '.h(['present'=>'campi essenziali presenti','absent'=>'assente','unknown'=>'non verificato'][$decl['saved_qos_profile']]??'non verificato').'.</p>';
        $out.='<p>I flag NAT, WireGuard, redirect DNS e le policy IoT riguardano la configurazione; non provano routing, handshake, isolamento o disponibilità. Il profilo QoS salvato non prova lo shaping attivo nel kernel.</p>';
    }
    $families=$model['filter_families']??[];
    $out.='<p>Copertura fotografie FILTER: IPv4 · '.h(($families['ipv4']??null)==='snapshot'?'disponibile':'non verificata').' · IPv6 · '.h(($families['ipv6']??null)==='snapshot'?'disponibile':'non verificata').'. Non prova completezza del modello o raggiungibilità.</p>';
    $out.='<details><summary>Dipendenze da verificare prima del trial</summary>';
    foreach($model['dependencies'] as [$a,$b,$why])$out.='<p>'.h($model['nodes'][$a]['label']).' → '.h($model['nodes'][$b]['label']).' · '.h($why).'</p>';
    $out.='</details><details><summary>Misure disponibili, non stime di miglioramento</summary>';
    foreach($model['metrics'] as $m)$out.='<p>'.h($m['label']).': '.h((string)$m['value']).'</p>';
    if(!$model['metrics'])$out.='<p>Nessuna misura disponibile dal rapporto advisor.</p>';
    if(isset($model['local_resource_metrics'])){
        $out.='<h4>Risorse · campione locale</h4>';
        foreach($model['local_resource_metrics'] as $m)$out.='<p>'.h($m['label']).': '.h((string)$m['value']).'</p>';
        if(!$model['local_resource_metrics'])$out.='<p>Nessuna misura locale verificata.</p>';
        $out.='<p>Le misure puntuali non costituiscono un benchmark sotto carico.</p>';
    }
    return $out.'</details></details>';
}

/** Optional single-slot advisory cache. Only authenticated POST handlers may
 * call these routines, under the existing request transaction lock. No
 * settings, raw rules, session, trial token or authorization is persisted.
 * Symbolic FILTER results are independent of boot; dynamic observations are
 * not. A fresh preflight is required even if a cached frontier matches. */
function iptm_genietto_cache_owner():?string{
    $u=$_SESSION['u']??null;$stamp=$_SESSION['identity_stamp']??null;
    if(($_SESSION['role']??null)!=='admin'||!is_string($u)||$u===''||strlen($u)>128||!is_string($stamp)||!preg_match('/^[a-f0-9]{64}$/D',$stamp))return null;
    return hash('sha256',$u."\n".$stamp);
}
function iptm_genietto_cache_context(string $before,string $after,array $settings,int $family=4):string{
    // Bind to the exact engine bytes as well as policy and setting revisions.
    return hash('sha256',json_encode([1,hash_file('sha256',__FILE__),$family,hash('sha256',$before),hash('sha256',$after),hash('sha256',serialize($settings))],JSON_THROW_ON_ERROR));
}
function iptm_genietto_cache_read_private(string $name,int $limit):?string{
    if(!in_array($name,['genietto-symbolic.key','genietto-symbolic.json'],true))throw new RuntimeException('Invalid cache name');
    $dir=@lstat(DATA_DIR);$path=DATA_DIR.'/'.$name;
    if(!is_array($dir)||($dir['mode']&0170000)!==0040000||($dir['mode']&0077)!==0)throw new RuntimeException('Cache directory not private');
    clearstatcache(true,$path);$st=@lstat($path);
    if($st!==false&&(($st['mode']&0170000)!==0100000||($st['mode']&0077)!==0||$st['uid']!==$dir['uid']||$st['nlink']!==1))throw new RuntimeException('Cache not private');
    return iptm_read_local_state($path,$limit);
}
function iptm_genietto_cache_key(bool $create):?string{
    $raw=iptm_genietto_cache_read_private('genietto-symbolic.key',64);
    if($raw===null&&$create){
        $raw=bin2hex(random_bytes(32));
        if(!atomic_data_write(DATA_DIR.'/genietto-symbolic.key',$raw,0600))return null;
    }
    return is_string($raw)&&preg_match('/^[a-f0-9]{64}$/D',$raw)?hex2bin($raw):null;
}
/** Convert binary address representatives to hex for JSON storage. No PHP
 * unserialize and no restoration of arbitrary objects or commands. */
function iptm_genietto_cache_codec(array $cp,bool $encode):array{
    if(!is_array($cp['work']??null)||!$cp['work']||count($cp['work'])>128||!is_array($cp['result']??null))throw new RuntimeException('Invalid checkpoint');
    foreach($cp['work'] as &$item){
        if(!is_array($item)||!is_array($item[1]??null))throw new RuntimeException('Invalid region');
        foreach(['-s','-d'] as $axis){
            if(!is_array($item[1][$axis]??null)||!$item[1][$axis]||count($item[1][$axis])>512)throw new RuntimeException('Invalid address axis');
            foreach($item[1][$axis] as &$v){
                if(!is_string($v))throw new RuntimeException('Invalid address atom');
                if($encode){if(!in_array(strlen($v),[4,16],true))throw new RuntimeException('Invalid address size');$v=bin2hex($v);}
                else{if(!preg_match('/^(?:[a-f0-9]{8}|[a-f0-9]{32})$/D',$v))throw new RuntimeException('Invalid encoded atom');$v=hex2bin($v);}
            }unset($v);
        }
    }unset($item);
    return $cp;
}
function iptm_genietto_cache_load(string $context,int $now):?array{
    try{
        $owner=iptm_genietto_cache_owner();if($owner===null)return null;
        $raw=iptm_genietto_cache_read_private('genietto-symbolic.json',524288);if($raw===null)return null;
        $env=json_decode($raw,true,32,JSON_THROW_ON_ERROR);
        if(!is_array($env)||($env['schema']??null)!==1||($env['owner']??null)!==$owner||($env['context']??null)!==$context||!is_int($env['expires']??null)||$env['expires']<=$now||$env['expires']>$now+86400||!is_string($env['payload']??null)||!is_string($env['mac']??null))return null;
        $mac=$env['mac'];unset($env['mac']);$key=iptm_genietto_cache_key(false);
        if($key===null||!hash_equals(hash_hmac('sha256',json_encode($env,JSON_THROW_ON_ERROR),$key),$mac))return null;
        $cp=json_decode($env['payload'],true,32,JSON_THROW_ON_ERROR);
        if(!is_array($cp))return null;
        $cp=iptm_genietto_cache_codec($cp,false);
        if(strlen(serialize($cp))>262144)return null;
        return ['checkpoint'=>$cp,'expires'=>$env['expires']];
    }catch(Throwable $e){return null;}
}
function iptm_genietto_cache_clear():bool{
    // An explicit admin operation clears the one gateway-wide slot. A
    // tombstone is atomically replaced, never follows or removes a symlink.
    if(iptm_genietto_cache_owner()===null)return false;
    try{iptm_genietto_cache_read_private('genietto-symbolic.json',524288);return atomic_data_write(DATA_DIR.'/genietto-symbolic.json','{"schema":0}',0600);}
    catch(Throwable $e){return false;}
}
function iptm_genietto_cache_save(string $context,?array $cp,int $expires,int $now):bool{
    try{
        $owner=iptm_genietto_cache_owner();if($owner===null||$expires<=$now||$expires>$now+86400)return false;
        if($cp===null){
            // Do not erase another administrator's or another job's slot.
            return iptm_genietto_cache_load($context,$now)===null||iptm_genietto_cache_clear();
        }
        if(strlen(serialize($cp))>262144)return false;
        iptm_genietto_cache_read_private('genietto-symbolic.json',524288);
        $env=['schema'=>1,'owner'=>$owner,'context'=>$context,'expires'=>$expires,'payload'=>json_encode(iptm_genietto_cache_codec($cp,true),JSON_THROW_ON_ERROR)];
        $key=iptm_genietto_cache_key(true);if($key===null)return false;
        $env['mac']=hash_hmac('sha256',json_encode($env,JSON_THROW_ON_ERROR),$key);
        $raw=json_encode($env,JSON_THROW_ON_ERROR);return strlen($raw)<=524288&&atomic_data_write(DATA_DIR.'/genietto-symbolic.json',$raw,0600);
    }catch(Throwable $e){return false;}
}
/** Explicit user choices for the Genietto sections; defaults keep the old page. */
function iptm_genietto_config(): array {
    $out=['advice'=>1,'review'=>1,'audit'=>1,'cache'=>1];
    $raw=S_get()['genietto']??null;
    if(!is_array($raw))return $out;
    foreach($out as $key=>$default)$out[$key]=in_array($raw[$key]??$default,[1,'1',true],true)?1:0;
    return $out;
}
function pg_genietto_config(): void {
    $c=iptm_genietto_config();
    echo '<div class="iptm-task-intro"><div><h2>Genietto · hardening e configurazione</h2><p>Scegli quali componenti mostrare nella pagina Genietto. Sono preferenze di visualizzazione: non cambiano regole, autorizzazioni o l\'analisi periodica in sola lettura.</p></div><a class="btn s" href="?p=rulesaudit">Apri Genietto</a></div>';
    if(($_SESSION['role']??'viewer')==='admin'){
        echo '<section class="card"><h3>Componenti</h3><form method="post">'.fh('p=genietto').'<input type="hidden" name="action" value="genietto_config_save">';
        foreach(['advice'=>['Consigli semantici','Ridondanze IPv4 dimostrate con prova di copertura; prepara la bozza verificata.'],'review'=>['Revisione della policy','Analisi statica IPv4 della bozza: conflitti, ombre, catene e riscontri.'],'audit'=>['Verifica completa','Audit esteso: copertura effettiva, limiti, dipendenze operative e proposte per gruppo.'],'cache'=>['Checkpoint del confronto simbolico','Riprende una verifica cifrata già eseguita invece di ripeterla.']] as $k=>[$l,$d])
            echo '<p><label><input type="checkbox" name="genietto[]" value="'.$k.'"'.($c[$k]?' checked':'').'> <b>'.h($l).'</b></label><br><small>'.h($d).'</small></p>';
        echo '<button class="g" type="submit">Salva configurazione</button></form><p class="mut">Disattivare una vista non ferma il controllo periodico <code>iptm-genietto</code>, che resta consultivo e in sola lettura.</p></section>';
    } else echo '<p>Configurazione riservata agli amministratori.</p>';
    echo '<section class="card"><h3>Riconoscere spam, phishing e frodi</h3><ul>'
        .'<li>Controlla mittente reale, Reply-To e dominio del link: un nome visualizzato familiare non prova nulla.</li>'
        .'<li>Urgenza, pagamenti, credenziali o allegati inattesi sono segnali forti; verifica da un canale indipendente.</li>'
        .'<li>SPF, DKIM e DMARC aiutano a smascherare un mittente falsificato, ma non decidono da soli.</li>'
        .'<li>Un link nuovo o un dominio appena registrato merita diffidenza; in MailGuard puoi vedere i simboli Rspamd del messaggio.</li>'
        .'</ul><p class="mut">Genietto usa questi segnali come evidenze consultive: non sposta, cancella o risponde mai da solo.</p></section>';
    echo '<section class="card"><h3>Ottimizzare il firewall</h3><ul>'
        .'<li>Prima le regole specifiche e frequenti, poi le generiche: meno valutazioni e meno ombre.</li>'
        .'<li>Evita duplicati e regole coperte da una precedente più ampia; la vista Ridondanze propone solo ciò che è dimostrato.</li>'
        .'<li>Default DROP in ingresso, NAT solo dove serve, log mirato per non saturare disco e CPU.</li>'
        .'<li>Verifica con Simula connessione e applica sempre con trial e rollback.</li>'
        .'</ul></section>';
    echo '<section class="card"><h3>MailGuard</h3><p>MailGuard esegue il proprio Genietto nel runtime impacchettato: le sue opzioni si aggiornano con le release MailGuard, non da questa pagina.</p></section>';
}
function iptm_genietto_cache_optin_ui():string{
    return '<p><label><input type="checkbox" name="symbolic_persist" value="1"> Conserva il checkpoint FILTER incompleto sul disco (riuso entro 24 ore dopo nuovo preflight identico, anche dopo riavvio).</label> Un solo slot locale protetto; può contenere indirizzi della bozza fino a cancellazione o sostituzione. Nessun ripristino automatico della prova.</p>';
}

/** Select scopes from the actual managed grants, not guessed service ports.
 * These are declarations in a policy, not proof of listening services or
 * route selection. No command, IPSet mutation or network probe is issued. */
function iptm_genietto_service_scopes(string $text):array{
    $catalog=[
        'management'=>['lockout'],
        'dns'=>['wg-dns-input','wg-dns-forward','docker-dns-local'],
        'vpn'=>['wg-in','wg-in-lan','wg-peer-grant-input','wg-peer-grant-forward','wg-rin','wg-services','wg-lan-to-vpn','wg-wan','wg-fwd-scoped','wg-fwd'],
        'iot'=>['dhcp-in','dhcp-reply-in','dhcp-out','coap-mdns','bcast'],
        'software'=>['apps','svc-in-a','svc-in-b'],
        'transit'=>['svc-fwd','lan-out','lan-egress-out'],
    ];
    $lookup=[];foreach($catalog as $group=>$sections)foreach($sections as $section)$lookup[$section]=$group;
    iptm46_index($text);$table='';$open=null;$seen=[];$rows=[];$unsupported=[];
    foreach(explode("\n",$text) as $raw){
        $line=trim($raw);
        if(str_starts_with($line,'*')||$line==='COMMIT'){
            if($open!==null)throw new RuntimeException('Managed section not closed');
            $table=$line==='COMMIT'?'':substr($line,1);continue;
        }
        if($table!=='filter')continue;
        if(preg_match('/^# >>> IPTM:([A-Za-z0-9_.:-]+)(?:\s.*)?$/D',$line,$m)){
            if($open!==null||isset($seen[$m[1]]))throw new RuntimeException('Ambiguous managed section');
            $open=$m[1];$seen[$open]=true;continue;
        }
        if(preg_match('/^# <<< IPTM:([A-Za-z0-9_.:-]+)$/D',$line,$m)){
            if($open!==$m[1])throw new RuntimeException('Invalid managed section end');
            $open=null;continue;
        }
        if($open===null||!isset($lookup[$open])||$line===''||$line[0]==='#')continue;
        $group=$lookup[$open];
        $line=preg_replace('/^\[\d+:\d+\]\s+(?=-A )/D','',$line);
        $tag=null;$line=iptm_symbolic_normalize_app_rule($line,$tag);
        if($open==='apps'&&$tag!==null){
            if($tag==='mailguard')$group='mail';
            elseif(in_array($tag,['pihole','adguard','unbound','dnsmasq'],true))$group='dns';
        }
        // A non-ACCEPT action may itself implement a service path through a
        // user chain. Account for it as not modeled, never discard silently.
        if(!preg_match('/^-A (INPUT|FORWARD|OUTPUT) (.+) -j ACCEPT$/D',$line,$m)){
            $unsupported[$group]=($unsupported[$group]??0)+1;continue;
        }
        $p=iptm_shadow_predicate($m[2]);
        if($p===null||iptm_shadow_has_sets($p)||!in_array($p['-p']??null,['tcp','udp'],true)||!isset($p['--dport'])){
            $unsupported[$group]=($unsupported[$group]??0)+1;continue;
        }
        $id=hash('sha256',$open."\n".$line);
        $rows[$id]=['group'=>$group,'section'=>$open,'hook'=>$m[1],'rule'=>$line];
    }
    if($open!==null)throw new RuntimeException('Managed section not closed');
    return ['rows'=>$rows,'unsupported'=>$unsupported];
}

/** IPv6 uses direct generated grants rather than IPv4 block markers. Classify
 * actual rule predicates; service names are hints, not listening processes.
 * A broad NEW grant can be sampled over TCP/UDP but other protocols and
 * custom-chain grants remain counted outside the modeled transport scope.
 */
function iptm_genietto_service_scopes6(array $chains,array $V):array{
    $rows=[];$unsupported=[];
    $mark=static function(string $group)use(&$unsupported):void{$unsupported[$group]=($unsupported[$group]??0)+1;};
    $iface=static fn($k)=>is_string($V[$k]??null)&&preg_match('/^[A-Za-z0-9][A-Za-z0-9_.-]{0,14}$/D',$V[$k])?$V[$k]:null;
    $port=static fn($k)=>(is_int($V[$k]??null)||is_string($V[$k]??null))&&preg_match('/^[0-9]{1,5}$/D',(string)$V[$k])&&(int)$V[$k]>0&&(int)$V[$k]<=65535?(int)$V[$k]:null;
    $lan=$iface('lan_if');$wan=$iface('wan_if');$wg=in_array($V['wg_on']??null,[1,'1',true],true)?$iface('wg_if'):null;
    $ssh=in_array($V['ssh']??null,[1,'1',true],true)?$port('ssh_port'):null;$wgPort=$wg!==null?$port('wg_port'):null;
    $exactPort=static fn($p,$key,$n)=>$n!==null&&($p[$key]??null)===[[$n,$n]];
    $onIf=static fn($p,$axis,$name)=>$name!==null&&($p[$axis]??null)===[$name,false];
    foreach($chains as $chain=>$data){
        $base=in_array($chain,['INPUT','FORWARD','OUTPUT'],true);
        $chainGroup=str_starts_with($chain,'IPTM6-WGP-')?'vpn':(str_starts_with($chain,'IPTM6-IOT-')?'iot':'unmapped6');
        if($base&&$data['policy']==='ACCEPT')$mark('unmapped6'); // implicit fallback, not an explicit service
        foreach($data['rules'] as $original){
            $tag=null;$line=iptm_symbolic_normalize_app_rule($original,$tag);
            $action=iptm_shadow_target(substr($line,strlen('-A '.$chain.' ')));
            if(!$base){if($action==='ACCEPT'||($chainGroup==='vpn'&&$action==='RETURN'))$mark($chainGroup);continue;}
            if($action!=='ACCEPT')continue;
            $dynamic=false;$p=null;$condition='';
            if(preg_match('/^-A (INPUT|FORWARD|OUTPUT) (.+) -j ACCEPT$/D',$line,$m)){
                $condition=$m[2];$p=iptm_shadow_predicate($condition);
            }
            // A recent-protected SSH accept still declares a scope. The
            // comparison of its real rule must retain the dynamic UNKNOWN.
            if($p===null&&($partial=iptm_symbolic_partial_ipv6_rule($line))!==null&&preg_match('/^-A \S+ (.+) -j UNKNOWN$/D',$partial,$m)){
                $condition=$m[1];$p=iptm_shadow_predicate($condition);$dynamic=true;
            }
            if($p===null||iptm_shadow_has_sets($p)){$mark('unmapped6');continue;}
            if(isset($p['--ctstate'])&&!in_array('NEW',$p['--ctstate'],true))continue;
            if(($p['--ctdir']??'ORIGINAL')!=='ORIGINAL')continue;
            if($chain==='INPUT'&&$p===['-i'=>['lo',false]])continue;
            $proto=$p['-p']??null;$familyOK=true;
            foreach(['-s','-d'] as $key)if(isset($p[$key])&&$p[$key][2]!==128)$familyOK=false;
            if(!$familyOK){$mark('unmapped6');continue;}
            $group=$chain==='FORWARD'?'transit':'software';
            if($proto==='ipv6-icmp'){$mark('control6');continue;}
            if($tag==='mailguard')$group='mail';
            elseif(in_array($tag,['pihole','adguard','unbound','dnsmasq'],true))$group='dns';
            elseif($chain==='INPUT'&&$proto==='tcp'&&$onIf($p,'-i',$lan)&&$exactPort($p,'--dport',$ssh))$group='management';
            elseif($chain==='INPUT'&&$proto==='udp'&&$onIf($p,'-i',$wan)&&$exactPort($p,'--dport',$wgPort))$group='vpn';
            elseif($proto==='udp'&&(($exactPort($p,'--sport',546)&&$exactPort($p,'--dport',547))||($exactPort($p,'--sport',547)&&$exactPort($p,'--dport',546))))$group='iot';
            elseif(in_array($proto,['tcp','udp'],true)&&$exactPort($p,'--dport',53))$group='dns';
            elseif($onIf($p,'-i',$wg)||$onIf($p,'-o',$wg))$group='vpn';
            $scopes=[];
            if(in_array($proto,['tcp','udp'],true)&&isset($p['--dport']))$scopes[]=$condition;
            elseif($proto===null&&($group==='vpn'||$group==='transit')&&isset($p['-i'],$p['-s'])&&in_array('NEW',$p['--ctstate']??[],true)){
                // Restrict only the hypothetical scope, never the rule itself.
                foreach(['tcp','udp'] as $transport)$scopes[]=$condition.' -p '.$transport;
                $mark($group); // other protocols not examined
            }else{$mark($group);continue;}
            if($dynamic)$mark($group);
            foreach($scopes as $scope){
                $rule='-A '.$chain.' '.$scope.' -j ACCEPT';
                $id=hash('sha256','6|'.$group."\n".$rule);
                $rows[$id]=['group'=>$group,'section'=>'IPv6 '.$chain,'hook'=>$chain,'rule'=>$rule];
            }
        }
    }
    return ['rows'=>$rows,'unsupported'=>$unsupported];
}

/** Compare restricted FILTER regions for declared TCP/UDP grants. The same
 * partition and jump/RETURN evaluator as the global comparison are used.
 * Only hypothetical NEW/ORIGINAL packets with transport headers are in
 * scope. In particular IPSet, rate limiting, NAT, routes and live services
 * cannot be inferred. Distinct scopes may overlap; region counts are NOT
 * packet counts or a percentage of availability. */
function iptm_genietto_service_compare(string $before,string $after,int $maxWork=50000,int $maxMillis=750,int $family=4,array $V=[]):array{
    $out=['scope'=>'declared-filter-services','family'=>$family,'valid'=>false,'complete'=>false,'groups'=>[],
        'work'=>0,'pending'=>0,'other_tables_changed'=>null,'management_loss'=>false,'changed'=>false,'reason'=>''];
    if(!in_array($family,[4,6],true)||$maxWork<100||$maxWork>100000||$maxMillis<1||$maxMillis>2000){$out['reason']='parametri non validi';return $out;}
    $start=hrtime(true);$budget=$maxWork;$timedOut=static fn()=>hrtime(true)-$start>=$maxMillis*1000000;
    try{
        $a=iptm46_index($before);$b=iptm46_index($after);
        $out['other_tables_changed']=array_diff_key($a,['filter'=>true])!==array_diff_key($b,['filter'=>true]);
        $old=$family===6?iptm_genietto_service_scopes6($a['filter'],$V):iptm_genietto_service_scopes($before);
        $new=$family===6?iptm_genietto_service_scopes6($b['filter'],$V):iptm_genietto_service_scopes($after);
        $zero=str_repeat("\0",$family===6?16:4);
        $axes=['-s'=>['kind'=>'ip','values'=>[bin2hex($zero)=>$zero]],'-d'=>['kind'=>'ip','values'=>[bin2hex($zero)=>$zero]],
            '-i'=>['kind'=>'name','values'=>[]],'-o'=>['kind'=>'name','values'=>[]],'--mac-source'=>['kind'=>'name','values'=>[]],
            '-p'=>['kind'=>'enum','values'=>$family===6?[0=>0,6=>6,17=>17]:[0]],'--sport'=>['kind'=>'num','values'=>[0]],'--dport'=>['kind'=>'num','values'=>[0]],
            '--ctstate'=>['kind'=>'enum','values'=>['NEW']],'--ctdir'=>['kind'=>'enum','values'=>['ORIGINAL']],
            '--tcp-flags'=>['kind'=>'enum','values'=>range(0,63)],'icmp'=>['kind'=>'num','values'=>[0]]];
        $left=iptm_symbolic_rules($a['filter'],$family,$axes,$budget);$right=iptm_symbolic_rules($b['filter'],$family,$axes,$budget);
        // Compile at most one copy of each scope, using its own exact rule.
        $all=$old['rows']+$new['rows'];$by=[];
        foreach($all as $id=>$row)$by[$row['group']][$id]=$row;
        $groups=['management','dns','vpn','iot','mail','software','transit'];if($family===6)array_push($groups,'control6','unmapped6');
        foreach($groups as $g){
            $unsupported=max($old['unsupported'][$g]??0,$new['unsupported'][$g]??0);
            $n=count($by[$g]??[]);
            if(!$n&&!$unsupported)continue;
            $out['groups'][$g]=['declared'=>$n,'unsupported_before'=>$old['unsupported'][$g]??0,'unsupported_after'=>$new['unsupported'][$g]??0,
                'checked'=>0,'pending'=>$n,'loss'=>0,'gain'=>0,'other_change'=>0,'unknown'=>0,'unchanged_accept'=>0,'unchanged_denied'=>0,'examples'=>[]];
        }
        $out['valid']=true;
        $out['identity']=hash('sha256',$family.'|'.hash('sha256',$before).'|'.hash('sha256',$after));
        $cube=[];
        foreach($axes as $axis=>$spec){
            $values=array_values($spec['values']);
            if(count($values)>512)throw new RuntimeException('Axis budget');
            if($spec['kind']==='name'){sort($values,SORT_STRING);$values[]=null;}
            elseif($spec['kind']==='ip')usort($values,'strcmp');else sort($values);
            $cube[$axis]=$values;
        }
        // Round-robin across service groups prevents one large service list
        // from starving all other groups. Management is considered first.
        $queues=[];foreach($groups as $g)$queues[$g]=array_values($by[$g]??[]);
        $scopeCount=0;
        while($budget>0&&!$timedOut()&&$scopeCount<64){
            $found=false;
            foreach($groups as $g){
                if(!$queues[$g])continue;
                if($budget<=0||$timedOut()||$scopeCount>=64)break;
                $found=true;$row=array_shift($queues[$g]);$scopeCount++;$r=&$out['groups'][$g];
                // The exact scope was already included in one full policy,
                // so its boundaries exist in the common partition.
                $slice=min(5000,$budget);$remaining=$slice;$scratch=[];
                try{
                    $one=iptm_symbolic_rules([$row['hook']=>['policy'=>'DROP','rules'=>[$row['rule']]]],$family,$scratch,$remaining);
                    $p=$one[$row['hook']]['rules'][0]['predicate'];
                    if($p===null){$r['unknown']++;$r['checked']++;$r['pending']--;continue;}
                    $c=$cube;
                    // This is a declared new transport flow, not every
                    // abstract flag/state combination. SYN for TCP, zero
                    // for UDP. Do not invent a local or routed address.
                    $c['--tcp-flags']=[in_array(6,$p['-p'][1],true)?2:0];
                    foreach($p as $axis=>$spec){
                        $values=[];
                        foreach($c[$axis] as $v){if(--$remaining<0)break 2;if(iptm_symbolic_atom_matches($v,$spec))$values[]=$v;}
                        if(!$values){$c=[];break;}$c[$axis]=$values;
                    }
                    if($remaining<0||!$c){$r['unknown']++;$r['checked']++;$r['pending']--;continue;}
                    $work=[$c];$incomplete=false;
                    while($work){
                        if($remaining<=0||$timedOut()||count($work)>64){$incomplete=true;break;}
                        $cur=array_pop($work);
                        $x=iptm_symbolic_cube_verdict($left,$row['hook'],$cur,$remaining);
                        $y=$x['state']==='split'?$x:iptm_symbolic_cube_verdict($right,$row['hook'],$cur,$remaining);
                        if(in_array('budget',[$x['state'],$y['state']],true)){$incomplete=true;break;}
                        $split=$x['state']==='split'?$x:($y['state']==='split'?$y:null);
                        if($split!==null){$other=$cur;$cur[$split['axis']]=$split['yes'];$other[$split['axis']]=$split['no'];$work[]=$other;$work[]=$cur;continue;}
                        [$v,$w]=[$x['state'],$y['state']];
                        if(in_array('UNKNOWN',[$v,$w],true)){$r['unknown']++;continue;}
                        if($v===$w){$r[$v==='ACCEPT'?'unchanged_accept':'unchanged_denied']++;continue;}
                        $kind=$v==='ACCEPT'?'loss':($w==='ACCEPT'?'gain':'other_change');$r[$kind]++;$out['changed']=true;
                        if($g==='management'&&$kind==='loss')$out['management_loss']=true;
                        if(!isset($r['examples'][$kind]))$r['examples'][$kind]=['section'=>$row['section'],'hook'=>$row['hook'],'before'=>$v,'after'=>$w,'tuple'=>iptm_symbolic_witness($cur)];
                    }
                    if($incomplete)$r['unknown']++;
                    $r['checked']++;$r['pending']--;
                }catch(Throwable $e){$r['unknown']++;$r['checked']++;$r['pending']--;}
                finally{$budget-=min($slice,max(0,$slice-$remaining));unset($r);}
            }
            if(!$found)break;
        }
        $out['complete']=!empty($out['groups']);
        foreach($out['groups'] as $r){$out['pending']+=$r['pending'];if($r['pending']||$r['unknown']||$r['unsupported_before']||$r['unsupported_after'])$out['complete']=false;}
        $out['reason']=!$out['groups']?'nessuna autorizzazione esplicita nel perimetro':($out['complete']?'perimetro FILTER dichiarato esaminato':'copertura parziale: predicati, percorsi o limiti non risolti');
    }catch(Throwable $e){$out['valid']=false;$out['complete']=false;$out['reason']='fotografia o partizione non verificabile';}
    $out['work']=min($maxWork,max(0,$maxWork-$budget));return $out;
}
function iptm_genietto_service_ui(array $r):string{
    if(($r['scope']??null)!=='declared-filter-services')return '';
    $labels=['management'=>'Gestione','dns'=>'DNS','vpn'=>'WireGuard','iot'=>'DHCP e discovery','mail'=>'MailGuard / Rspamd (permessi dichiarati)','software'=>'Porte software e servizi locali','transit'=>'Servizi inoltrati','control6'=>'Controllo IPv6 (fuori perimetro TCP/UDP)','unmapped6'=>'Autorizzazioni o catene non attribuite'];
    $family=($r['family']??4)===6?6:4;
    $description=$family===6?'Autorizzazioni esplicite delle due policy; SSH e WireGuard riconosciuti solo dalla configurazione IPv6 disponibile, DNS dalla porta dichiarata. I permessi generici non identificano un processo. Le catene e i protocolli non modellati restano indicati.':'Blocchi di autorizzazione della bozza IPv4.';
    $out='<details class="card" id="genietto-service-impact'.($family===6?'-6':'').'"><summary><b>Impatto sui permessi dei servizi IPv'.$family.'</b></summary><p>Confronto FILTER di nuovi flussi TCP SYN/UDP. '.h($description).' Non è un test di disponibilità: NAT, routing, IPSet, ritorno, ascolto dei servizi e traffico L2 restano separati. Le regioni possono sovrapporsi.</p><p>'.h($r['reason']).' · lavoro '.(int)$r['work'].'</p>';
    if(!empty($r['other_tables_changed']))$out.='<p class="msg warn">Altre tabelle diverse: verificare separatamente il percorso.</p>';
    foreach($r['groups'] as $id=>$row){
        $out.='<details><summary>'.h($labels[$id]).' · '.(int)$row['checked'].'/'.(int)$row['declared'].' autorizzazioni esaminate'.($row['loss']?' · perdita FILTER rilevata':'').'</summary><p>Regioni: permesso invariato '.(int)$row['unchanged_accept'].' · scarto invariato '.(int)$row['unchanged_denied'].' · perdita '.(int)$row['loss'].' · nuovo permesso '.(int)$row['gain'].' · altro cambio '.(int)$row['other_change'].' · indeterminate '.(int)$row['unknown'].'. Autorizzazioni pendenti '.(int)$row['pending'].'; regole non modellate prima/dopo '.(int)$row['unsupported_before'].'/'.(int)$row['unsupported_after'].'.</p>';
        foreach($row['examples'] as $w)$out.='<p><b>'.h($w['section']).' · '.h($w['hook']).' · '.h($w['before']).' → '.h($w['after']).'</b><br>'.h(json_encode($w['tuple'],JSON_UNESCAPED_UNICODE|JSON_INVALID_UTF8_SUBSTITUTE)).'</p>';
        if($row['loss'])$out.='<p class="msg warn">Verificare il servizio e la precedenza delle regole; non ampliare automaticamente le autorizzazioni.</p>';
        if($row['loss']&&$id==='dns')$out.='<p>Dipendenze da verificare: risoluzione dei client VPN/LAN, IoT e accesso dei servizi ai provider. Il solo confronto FILTER non dimostra un guasto di queste dipendenze.</p>';
        if($row['loss']&&$id==='mail')$out.='<p>Verificare accesso amministrativo al pannello e al controller Rspamd; elaborazione IMAP e DNS in uscita richiedono prove distinte.</p>';
        $out.='</details>';
    }
    return $out.'</details>';
}

/** Turn demonstrated service FILTER differences into bounded, revision-bound
 * advisory findings. Graph edges specify checks, never prove an outage or
 * actual causal dependency. No new mutation or executable action is created.
 */
function iptm_genietto_service_findings(array $reports,array $model):array{
    $specs=[
        'management'=>['management','Accesso amministrativo',null,'security','Verificare il percorso SSH/WebUI autorizzato e il recupero da console'],
        'dns'=>['dns','DNS','dns','dnsaudit','Verificare il resolver configurato e le richieste TCP/UDP dai client autorizzati'],
        'vpn'=>['vpn','WireGuard','vpn','vpn','Verificare handshake, rete peer e percorso di ritorno'],
        'iot'=>['iot','DHCP / discovery','iot','iot','Verificare DHCP, discovery e isolamento della rete effettiva'],
        'mail'=>['services','MailGuard / Rspamd','mail','rulesaudit','Verificare le porte realmente in ascolto e l’accesso ai provider IMAP di prova'],
        'software'=>['services','Servizi locali',null,'rulesaudit','Identificare il processo realmente in ascolto e il client autorizzato'],
        'transit'=>['routing','Servizi inoltrati','routing','rulesaudit','Verificare rotta, NAT e percorso di ritorno'],
    ];
    $labels=['enabled'=>'flag abilitato','disabled'=>'flag disabilitato','unknown'=>'non verificato','snapshot'=>'fotografia disponibile','sampled'=>'campioni disponibili'];
    $rows=[];
    foreach([4,6] as $family){
        $r=$reports[$family]??null;
        if(!is_array($r)||($r['scope']??null)!=='declared-filter-services'||($r['family']??null)!==$family||($r['valid']??null)!==true||
           !is_string($r['identity']??null)||!preg_match('/^[a-f0-9]{64}$/D',$r['identity']))continue;
        foreach($specs as $group=>[$subject,$label,$root,$route,$check]){
            $row=$r['groups'][$group]??null;if(!is_array($row))continue;
            $links=[];
            // Direct graph edges only: do not infer transitive causality or
            // promote a sampled/configured node into a demonstrated outage.
            if($root!==null)foreach($model['dependencies']??[] as $edge){
                if(!is_array($edge)||count($edge)!==3)continue;
                [$from,$to,$why]=$edge;
                if($from!==$root&&$to!==$root)continue;
                $other=$from===$root?$to:$from;$node=$model['nodes'][$other]??null;
                if(!is_array($node)||!is_string($node['label']??null)||!is_string($why))continue;
                $links[$other]=($from===$root?'Prerequisito da verificare: ':'Possibile dipendenza da verificare: ').$node['label'].' ('.$why.'; '.($labels[$node['configured']??'unknown']??'non verificato').' / '.($labels[$node['evidence']??'unknown']??'non verificato').')';
            }
            foreach(['loss','gain','other_change'] as $kind){
                if(!is_int($row[$kind]??null)||$row[$kind]<=0)continue;
                $w=$row['examples'][$kind]??null;
                if(!is_array($w)||!is_array($w['tuple']??null)||!in_array($w['hook']??null,['INPUT','FORWARD','OUTPUT'],true)||
                   !in_array($w['before']??null,['ACCEPT','DROP','REJECT'],true)||!in_array($w['after']??null,['ACCEPT','DROP','REJECT'],true)||$w['before']===$w['after'])continue;
                $actual=$w['before']==='ACCEPT'?'loss':($w['after']==='ACCEPT'?'gain':'other_change');if($actual!==$kind)continue;
                $title='IPv'.$family.' · '.$label.' · '.match($kind){'loss'=>'permesso perso','gain'=>'nuovo permesso',default=>'verdetto di scarto differente'};
                $priority=$kind==='loss'&&$group==='management'?'critico':($kind==='other_change'?'medio':'alto');
                $evidence=$row[$kind].' regioni del modello FILTER (possono sovrapporsi); '.$w['hook'].' '.$w['before'].' → '.$w['after'].'. Esempio: '.json_encode($w['tuple'],JSON_UNESCAPED_UNICODE|JSON_INVALID_UTF8_SUBSTITUTE).'.';
                $proposal=match($kind){'loss'=>'Verificare se la restrizione è intenzionale; se non lo è, correggere la configurazione di origine senza ampliare altri permessi.', 'gain'=>'Verificare se il nuovo accesso è intenzionale e limitarlo alla sorgente, destinazione e servizio previsti.',default=>'Verificare la scelta DROP/REJECT e le applicazioni che dipendono dal comportamento di errore.'};
                $proposal.=' '.$check.'.'.($links?' '.implode('. ',array_slice($links,0,6)).'.':'');
                $expected='Verdetto coerente con le autorizzazioni desiderate, senza variazioni collaterali; da confermare con bozza, test e prova con rollback.';
                $risk='Differenza dimostrata soltanto nel modello FILTER, non prova del guasto o della disponibilità dei servizi. '.(empty($r['complete'])?'Copertura parziale. ':'').'NAT, IPSet, conntrack, routing e dipendenze operative richiedono riscontri separati. Nessuna modifica implicita.';
                $id='GEN-SVC-'.strtoupper(substr(hash('sha256',$r['identity'].'|'.$group.'|'.$kind),0,20));
                $rows[]=compact('id','subject','title','priority','evidence','proposal','expected','risk','route');
            }
        }
    }
    return $rows; // at most 2 families × 7 groups × 3 verdict changes
}


/** Join typed local observations to service FILTER findings. No inferred
 * outages, external probes, settings changes, cached trial authorization or
 * free-text parsing. The operational snapshot is separate from the rules. */
function iptm_genietto_live_dependencies(array $report,array $policies,string $boot,int $now):array{
    $out=['valid'=>false,'reason'=>'Evidenze operative assenti, non attuali o non verificabili.','services'=>[],'checks'=>[],'findings'=>[],'resource_metrics'=>[]];
    $e=$report['evidence']??null;
    if(($report['ok']??null)!==true||($report['mode']??null)!=='READ_ONLY'||!is_array($e)||($e['schema']??null)!==1||
       $boot===''||($e['boot_id']??null)!==$boot||!is_int($e['started']??null)||!is_int($e['completed']??null)||
       $e['started']<0||$e['completed']<$e['started']||$e['completed']>$now||$now-$e['completed']>60||$e['completed']-$e['started']>30||!is_array($e['services']??null)||!is_array($e['dns_loopback']??null))return $out;
    $units=['pihole-FTL'=>['Pi-hole FTL','dns'],'unbound'=>['Unbound','dns'],'dnscrypt-proxy'=>['DNSCrypt-Proxy (servizio)','dns'],'dnscrypt-proxy.socket'=>['DNSCrypt-Proxy (socket)','dns'],'crowdsec'=>['CrowdSec','security'],'suricata'=>['Suricata','security'],
        'iptm-mailguard'=>['MailGuard','services'],'iptm-mailguard-web'=>['MailGuard web','services'],'iptm-rspamd'=>['Rspamd dedicato','services'],
        'iptm-rspamd-redis'=>['Redis MailGuard','services'],'iptm-iot-discovery'=>['Discovery IoT','iot'],'iptm-guard'=>['IPTM guard','management']];
    $states=[];
    foreach($units as $id=>[$label,$subject]){
        $value=$e['services'][$id]??null;
        $states[$id]=is_bool($value)?$value:null;
        $out['services'][$id]=['label'=>$label,'state'=>$value===true?'active':($value===false?'inactive':'unknown')];
    }
    $number=static fn($k)=>is_int($e[$k]??null)&&$e[$k]>=0&&$e[$k]<=1000000?$e[$k]:null;
    $refs=$number('crowdsec_refs');$bouncers=$number('bouncer_count');$pending=$number('pending_count');
    $out['valid']=true;$out['reason']='Campione locale appena acquisito; le fotografie delle regole sono separate e possono essere cambiate.';
    $out['resource_metrics']=iptm_genietto_local_resource_metrics($e['resources']??null);
    // Only explicit, independently valid FILTER evidence; never infer
    // reachability or the cause of an operational observation from a rule.
    $losses=[];
    foreach([4,6] as $family){
        $p=$policies[$family]??null;
        if(!is_array($p)||($p['scope']??null)!=='declared-filter-services'||($p['family']??null)!==$family||($p['valid']??null)!==true||
           !is_string($p['identity']??null)||!preg_match('/^[a-f0-9]{64}$/D',$p['identity']))continue;
        foreach(['management','dns','vpn','iot','mail','software','transit'] as $g){
            $row=$p['groups'][$g]??null;$w=$row['examples']['loss']??null;
            if(!is_array($row)||!is_int($row['loss']??null)||$row['loss']<=0||!is_array($w)||($w['before']??null)!=='ACCEPT'||!in_array($w['after']??null,['DROP','REJECT'],true))continue;
            $losses[$g][$family]=$p['identity'];
        }
    }
    $add=static function(string $key,string $subject,string $title,string $evidence,string $proposal,string $expected,string $risk,string $route,string $priority='medio',array $related=[])use(&$out,$boot,$e,$losses):void{
        $links=[];foreach($related as $g)foreach($losses[$g]??[] as $family=>$identity)$links[$family.':'.$g]=$identity;
        if($links)$evidence.=' Coesiste una perdita FILTER modellata ('.implode(', ',array_keys($links)).'). Nessun nesso causale dimostrato.';
        $id='GEN-LIVE-'.strtoupper(substr(hash('sha256',json_encode([$boot,$e['started'],$e['completed'],$key,$evidence,$links])),0,20));
        $out['findings'][]=compact('id','subject','title','priority','evidence','proposal','expected','risk','route');
    };
    foreach(['pihole-FTL'=>['Pi-hole',53],'unbound'=>['Unbound',5335]] as $unit=>[$label,$port]){
        $reply=$e['dns_loopback'][$unit]??null;
        $state=$states[$unit]===true&&is_bool($reply)?($reply?'reply':'no_reply'):'unknown';
        $out['checks'][]=['label'=>$label.' · DNS loopback '.$port,'state'=>$state];
        if($state==='no_reply')$add('dns-'.$unit,'dns',$label.' attivo, risposta loopback non verificata','Il controllo locale non ha ricevuto una risposta DNS valida sulla porta '.$port.'.','Verificare binding, configurazione upstream e richieste dei client LAN/VPN; controllare separatamente i servizi IoT e MailGuard.','Resolver coerente con la configurazione e verifica prima/dopo.','Un resolver può ascoltare su un’altra interfaccia o porta; non prova indisponibilità DNS, forwarding o DNSSEC.','dnsaudit','medio',['dns']);
    }
    if($states['crowdsec']===true&&($refs===0||$bouncers===0)){
        $add('crowdsec-link','security','CrowdSec attivo: collegamento firewall da verificare','Riferimenti FILTER: '.($refs===null?'non verificati':(string)$refs).' · bouncer registrati: '.($bouncers===null?'non verificati':(string)$bouncers).'.','Controllare il bouncer e il backend effettivamente configurato; confrontare gli hook attivi senza modifiche automatiche.','Integrazione coerente con la modalità scelta.','Non dimostra assenza di protezione: nftables o altre integrazioni possono essere intenzionali.','security','alto');
    }
    if($states['suricata']===true&&($e['nfqueue']??null)===false)$add('suricata-link','security','Suricata attivo: NFQUEUE non rilevato in FILTER','Nessun riferimento NFQUEUE nella fotografia FILTER del controllo locale.','Verificare se è prevista la modalità IDS passiva oppure IPS inline e controllare il percorso effettivo.','Modalità di ispezione coerente con le impostazioni.','NFQUEUE può essere in altre tabelle; IDS passivo può essere intenzionale.','security','medio');
    if($states['iptm-mailguard']===true){
        $off=[];foreach(['iptm-rspamd','iptm-rspamd-redis'] as $unit)if($states[$unit]===false)$off[]=$units[$unit][0];
        if($off)$add('mailguard-backend','services','MailGuard attivo: backend dedicato da verificare',implode(', ',$off).' non attivo nel campione locale.','Verificare endpoint Rspamd/Redis effettivamente configurati e il test IMAP di una casella di prova; non avviare servizi né spostare messaggi automaticamente.','Elaborazione antispam verificata senza modificare la coda.','Backend remoto o condiviso può essere intenzionale; non prova un guasto di MailGuard.','rulesaudit','medio',['mail','dns']);
    }
    $out['checks'][]=['label'=>'Riferimenti CrowdSec in FILTER','state'=>$refs===null?'unknown':(string)$refs];
    $out['checks'][]=['label'=>'Bouncer registrati','state'=>$bouncers===null?'unknown':(string)$bouncers];
    $out['checks'][]=['label'=>'NFQUEUE in FILTER','state'=>is_bool($e['nfqueue']??null)?($e['nfqueue']?'present':'not_seen'):'unknown'];
    $out['checks'][]=['label'=>'Registri transazioni da verificare','state'=>$pending===null?'unknown':(string)$pending];
    if($pending!==null&&$pending>0)$add('transactions','management','Transazioni locali da riconciliare',$pending.' registri controllati richiedono verifica.','Concludere o ripristinare le transazioni dalla funzione di recupero prevista; ripetere il preflight prima di una nuova prova.','Stato transazionale coerente prima delle modifiche.','Il campione non sostituisce i blocchi e il watchdog del trial.','health','alto');
    return $out;
}
function iptm_genietto_live_dependencies_ui(array $r):string{
    $out='<section class="card" id="genietto-live-dependencies" aria-labelledby="genietto-live-dependencies-title"><h3 id="genietto-live-dependencies-title">Dipendenze operative · campione locale</h3><p role="status">'.h($r['reason']).'</p>';
    if(!$r['valid'])return $out.'</section>';
    $labels=['active'=>'attivo','inactive'=>'non attivo (può essere intenzionale)','unknown'=>'non verificato','reply'=>'risposta ricevuta','no_reply'=>'nessuna risposta valida ricevuta','present'=>'rilevato','not_seen'=>'non rilevato'];
    $out.='<p>Stato dei processi, risposta locale e autorizzazioni FILTER sono evidenze diverse. Non sono stati verificati provider IMAP, client LAN/VPN, routing end-to-end, risposta DNSCrypt o WireGuard handshake. Lo stato del socket DNSCrypt non prova una risposta del resolver.</p><div class="iptm-table-scroll"><table><caption>Osservazioni dei servizi e delle integrazioni</caption><thead><tr><th scope="col">Controllo</th><th scope="col">Esito osservato</th></tr></thead><tbody>';
    foreach(array_merge(array_values($r['services']),$r['checks']) as $row)$out.='<tr><th scope="row">'.h($row['label']).'</th><td>'.h($labels[$row['state']]??$row['state']).'</td></tr>';
    return $out.'</tbody></table></div><p>'.count($r['findings']).' riscontri consultivi correlati. Nessuna modifica automatica.</p></section>';
}
