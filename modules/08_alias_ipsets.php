<?php
// ===================== v2: ALIAS, LISTE, GEOIP, IPSET =====================
const BL_PRESETS = [
    'spamhaus' => ['Spamhaus DROP (reti dirottate)', 'https://www.spamhaus.org/drop/drop.txt'],
    'firehol1' => ['FireHOL Level 1 (attacchi gravi; reti private escluse)', 'https://raw.githubusercontent.com/firehol/blocklist-ipsets/master/firehol_level1.netset'],
    'etcomp' => ['Emerging Threats: IP compromessi', 'https://rules.emergingthreats.net/blockrules/compromised-ips.txt'],
    'blocklistde' => ['blocklist.de (attaccanti recenti)', 'https://lists.blocklist.de/lists/all.txt'],
    'cins' => ['CINS Army (IP malevoli)', 'https://cinsscore.com/list/ci-badguys.txt'],
    'tor' => ['Nodi di uscita Tor (blocca anche gli utenti Tor)', 'https://check.torproject.org/torbulkexitlist'],
    'spamhaus_edrop' => ['Spamhaus EDROP (dismessa)', 'https://www.spamhaus.org/drop/edrop.txt'],
    'firehol2' => ['FireHOL Level 2', 'https://raw.githubusercontent.com/firehol/blocklist-ipsets/master/firehol_level2.netset'],
    'firehol3' => ['FireHOL Level 3 (aggressiva: più falsi positivi)', 'https://raw.githubusercontent.com/firehol/blocklist-ipsets/master/firehol_level3.netset'],
    'sshd' => ['blocklist.de SSH', 'https://lists.blocklist.de/lists/ssh.txt'],
    'dshield' => ['DShield (SANS top attackers)', 'https://iplists.firehol.org/files/dshield.netset'],
    'greensnow' => ['GreenSnow (attaccanti recenti)', 'https://blocklist.greensnow.co/greensnow.txt'],
    'ipsum' => ['IPsum level 3 (consolidata)', 'https://raw.githubusercontent.com/stamparm/ipsum/master/levels/3.txt'],
    'ipsum1' => ['IPsum level 1 (alta confidenza)', 'https://raw.githubusercontent.com/stamparm/ipsum/master/levels/1.txt'],
    'sslbl' => ['abuse.ch SSLBL (IP di C2 SSL)', 'https://sslbl.abuse.ch/blacklist/sslipblacklist.txt'],
    'feodo' => ['abuse.ch Feodo Tracker (C2 bancari)', 'https://feodotracker.abuse.ch/downloads/ipblocklist.txt'],
    'binarydefense' => ['Binary Defense (banlist)', 'https://www.binarydefense.com/banlist.txt'],
];
// Suggested starting set: reputable feeds with a good signal/noise ratio.
// Tor exits and the aggressive FireHOL 3 are deliberately excluded.
const BL_RECOMMENDED = ['spamhaus', 'firehol1', 'etcomp', 'sshd', 'cins', 'greensnow', 'sslbl', 'feodo'];
const GEO_NAMES = ['CN' => 'Cina', 'RU' => 'Russia', 'KP' => 'Corea del Nord', 'IR' => 'Iran', 'IN' => 'India', 'BR' => 'Brasile', 'VN' => 'Vietnam', 'ID' => 'Indonesia', 'PK' => 'Pakistan', 'TR' => 'Turchia', 'UA' => 'Ucraina', 'BY' => 'Bielorussia', 'NG' => 'Nigeria', 'KR' => 'Corea del Sud', 'TH' => 'Thailandia', 'EG' => 'Egitto', 'BD' => 'Bangladesh', 'RO' => 'Romania'];
function alias_map(array $S): array {
    $nets = []; $ports = [];
    foreach ($S['aliases'] ?? [] as $a) {
        if (!is_array($a) || !is_string($a['name'] ?? null) || !preg_match('/^[A-Za-z][A-Za-z0-9_-]{1,24}$/D',$a['name']) || !is_string($a['items'] ?? null)) continue;
        $it = preg_split('/[\s,;]+/', trim((string)$a['items']), -1, PREG_SPLIT_NO_EMPTY);
        if (!$it) { $nets[$a['name']] = []; continue; }
        if (v_ok('ports', implode(',', $it))) $ports[$a['name']] = implode(',', $it);
        elseif (!array_filter($it, fn($x) => !v_ok('nets', $x) || str_contains($x, ','))) $nets[$a['name']] = array_values(array_unique($it));
    }
    return ['nets' => $nets, 'ports' => $ports];
}
function v_netal(string $v, array $S): bool {
    if ($v === '' || v_ok('nets', $v)) return true; if (!preg_match('/^@([A-Za-z][A-Za-z0-9_-]{1,24})$/D', $v, $m)) return false;
    return isset(alias_map($S)['nets'][$m[1]]);
}
function list_sets(array $S): array {   // set ipset dinamici scaricati dall'helper
    $o = []; foreach ($S['blocklists'] ?? [] as $b) if (!empty($b['on'])) $o['bl_' . $b['id']] = $b['dir'];
    if (!empty($S['geo_on']) && $S['geo_codes'] !== '') $o['geo_block'] = $S['geo_dir']; return $o;
}
/** Immutable membership identity: changing composition never mutates a live aggregate. */
function iptm_aggregate_plan(array $S): array {
    $plan=['src'=>[],'dst'=>[]];
    foreach(list_sets($S) as $name=>$dir){
        if(!preg_match('/^(?:bl_[a-z0-9]{1,16}|bl_spamhaus_edrop|geo_block)$/D',$name)||!in_array($dir,['in','out','both'],true))throw new RuntimeException('Lista IP non valida per aggregazione.');
        if($dir!=='out')$plan['src'][]=$name;
        if($dir!=='in')$plan['dst'][]=$name;
    }
    foreach($plan as &$members){$members=array_values(array_unique($members));sort($members,SORT_STRING);if(count($members)>128)throw new RuntimeException('Massimo 128 liste per direzione.');}unset($members);
    return $plan;
}
function iptm_aggregate_name(string $direction,array $members): string {
    return 'iptm_bl_4_'.substr(hash('sha256',$direction.':'.implode(',',$members)),0,12);
}
function iptm_aggregate_rule_lines(array $S): array {
    $result=['src'=>[],'dst'=>[]];
    foreach(iptm_aggregate_plan($S) as $dir=>$members){
        $chain=$dir==='src'?'IPTM-BL':'IPTM-BLD';
        if(count($members)>1)$members=[iptm_aggregate_name($dir,$members)];
        foreach($members as $set){
            if(!empty($S['bl_log']))$result[$dir][]='-A '.$chain.' -m set --match-set '.$set.' '.$dir.' -m limit --limit 5/min --limit-burst 10 -j LOG --log-prefix "IPTM-BL: " --log-level 4';
            $result[$dir][]='-A '.$chain.' -m set --match-set '.$set.' '.$dir.' -j DROP';
        }
    }
    return $result;
}
function iptm_aggregate_integrity(string $txt,array $S): string {
    try{
        $expected=[];
        if(!empty($S['bl_aggregate']))foreach(iptm_aggregate_rule_lines($S) as $rows)foreach($rows as $row)if(str_contains($row,'--match-set iptm_bl_4_'))$expected[]=$row;
        $actual=[];
        foreach(parse_rules($txt) as $table)if($table['k']==='table')foreach($table['items'] as $row)if($row['t']==='rule'&&!empty($row['on'])&&preg_match('/(?:^|\s)--match-set\s+iptm_bl_4_[a-f0-9]{12}(?:\s|$)/D',$row['r'])){
            if($table['name']!=='filter')throw new RuntimeException('Tabella aggregato non valida.');
            $actual[]=$row['r'];
        }
        sort($expected,SORT_STRING);sort($actual,SORT_STRING);
        if($actual!==$expected)throw new RuntimeException('Bozza non coerente con le liste aggregate: rigenerare.');
        if($expected){
            // Validate precedence against a clean generated policy, not just
            // the presence of the set references. A manual early ACCEPT or
            // RETURN must not silently bypass the managed blacklist.
            $clean=parse_rules(zero_skeleton());regen($clean,$S);$model=parse_rules($txt);
            $rows=static function(array $m,string $chain):array{
                $ti=tb($m,'filter');if($ti<0)return [];
                return array_values(array_map(fn($r)=>$r['r'],array_filter($m[$ti]['items'],fn($r)=>$r['t']==='rule'&&!empty($r['on'])&&rchain($r['r'])===$chain)));
            };
            $plan=iptm_aggregate_plan($S);
            foreach(['src'=>'IPTM-BL','dst'=>'IPTM-BLD'] as $dir=>$chain){
                if(count($plan[$dir])<2)continue;
                if($rows($model,$chain)!==$rows($clean,$chain))throw new RuntimeException('Catena aggregata alterata: '.$chain);
                foreach($dir==='src'?['INPUT','FORWARD']:['FORWARD','OUTPUT'] as $parent){
                    $canon=$rows($clean,$parent);$live=$rows($model,$parent);
                    $jump='-A '.$parent.' -j '.$chain;$pos=array_search($jump,$canon,true);
                    if($pos===false||array_slice($live,0,$pos+1)!==array_slice($canon,0,$pos+1)||count(array_keys($live,$jump,true))!==1)
                        throw new RuntimeException('Precedenza blacklist non verificabile: '.$parent.'/'.$chain);
                }
            }
        }
        return '';
    }catch(Throwable $e){return 'Aggregazione blacklist: '.$e->getMessage();}
}
function iptm_prepare_aggregates(array $S): string {
    if(empty($S['bl_aggregate']))return '';
    $plan=iptm_aggregate_plan($S);
    if(count($plan['src'])<2&&count($plan['dst'])<2)return '';
    [$rc,$out,$err]=priv('ipset-aggregate',json_encode($plan,JSON_THROW_ON_ERROR));
    return $rc===0?'':'Aggregazione IPSet non preparata: '.herr(trim($err)!==''?$err:$out);
}
/** Convert only already certified compact IPv4 groups. Membership identity is
 * immutable: never swap a set referenced by the previous firewall. */
function iptm_mac_opt_transform(array &$model): array {
    $ti=tb($model,'filter');if($ti<0)return [];
    $text=ser($model); if(!str_contains($text,'IPTM46-I-')&&!str_contains($text,'IPTM-DKR-M'))return [];
    // Reject malformed compact groups before replacing any match.
    iptm46_expand_compact($text);
    $items=$model[$ti]['items'];$out=[];$plan=[];$dockerRegion=false;
    for($i=0,$len=count($items);$i<$len;$i++){
        $row=$items[$i];
        if($row['t']==='c'){if(str_starts_with($row['x'],'# >>> IPTM:docker-policy-pre - '))$dockerRegion=true;elseif($row['x']==='# <<< IPTM:docker-policy-pre')$dockerRegion=false;}
        // Docker groups are compiler-owned, contiguous and deny-only; keep
        // rule order and the immutable membership identity used by rollback.
        if($dockerRegion&&$row['t']==='rule'&&!empty($row['on'])&&preg_match('/^-A IPTM-DKR-PRE -m mac --mac-source ((?:[0-9a-f]{2}:){5}[0-9a-f]{2}) -j (IPTM-DKR-M[0-9a-f]{12})$/D',$row['r'],$dm)){
            $child=$dm[2];$macs=[];$j=$i;
            while($j<$len&&$items[$j]['t']==='rule'&&!empty($items[$j]['on'])&&preg_match('/^-A IPTM-DKR-PRE -m mac --mac-source ((?:[0-9a-f]{2}:){5}[0-9a-f]{2}) -j '.$child.'$/D',$items[$j]['r'],$mm)){$macs[]=$mm[1];$j++;}
            $valid=count($macs)>=2&&count($macs)<=1024&&count(array_unique($macs))===count($macs)&&!in_array('00:00:00:00:00:00',$macs,true);
            $body=[];foreach($items as $item)if($item['t']==='rule'&&!empty($item['on'])&&rchain($item['r'])===$child)$body[]=$item['r'];
            if($valid&&$body&&!array_filter($body,fn($rule)=>!str_ends_with($rule,' -j DROP'))){
                sort($macs,SORT_STRING);$name='iptm_mac_v1_'.substr(hash('sha256',implode(',',$macs)),0,16);
                if(isset($plan[$name])&&$plan[$name]!==$macs)throw new RuntimeException('Collisione identità IPSet MAC Docker.');
                $plan[$name]=$macs;$out[]=['t'=>'rule','on'=>true,'r'=>"-A IPTM-DKR-PRE -m set --match-set $name src -j $child"];$i=$j-1;continue;
            }
        }
        if($row['t']!=='c'||!preg_match('/^# >>> IPTM:(iot-g[1-9][0-9]*|iot-local) - /D',$row['x'],$m)){$out[]=$row;continue;}
        $chain='IPTM46-I-'.substr(hash('sha256',$m[1]),0,12);$parent=$m[1]==='iot-local'?'INPUT':'FORWARD';$macs=[];$j=$i+1;
        while($j<$len&&$items[$j]['t']==='rule'&&!empty($items[$j]['on'])&&preg_match('/^-A '.$parent.' -m mac --mac-source ((?:[0-9a-f]{2}:){5}[0-9a-f]{2}) -j '.$chain.'$/D',$items[$j]['r'],$mm)){$macs[]=$mm[1];$j++;}
        if(count($macs)<2||count($macs)>1024||in_array('00:00:00:00:00:00',$macs,true)){$out[]=$row;continue;}
        sort($macs,SORT_STRING);$name='iptm_mac_v1_'.substr(hash('sha256',implode(',',$macs)),0,16);
        if(isset($plan[$name])&&$plan[$name]!==$macs)throw new RuntimeException('Collisione identità IPSet MAC.');
        $plan[$name]=$macs;$out[]=$row;$out[]=['t'=>'rule','on'=>true,'r'=>"-A $parent -m set --match-set $name src -j $chain"];$i=$j-1;
    }
    if(count($plan)>128)throw new RuntimeException('Troppi gruppi MAC IPSet.');
    $model[$ti]['items']=$out;ksort($plan,SORT_STRING);return $plan;
}
function iptm_mac_opt_canonical(array $S): array {
    $model=parse_rules(zero_skeleton());$legacy=$S;$legacy['iot_ipset_mac']=0;$legacy['_iptm47_compact_for_set']=!empty($S['iot_ipset_mac']);regen($model,$legacy);
    $plan=empty($S['iot_ipset_mac'])?[]:iptm_mac_opt_transform($model);
    return [$model,$plan];
}
/** Check managed set references, exact child bodies and all earlier parent
 * rules. Also reject extra references (including mutation via SET targets). */
function iptm_mac_opt_integrity(string $txt,array $S): string {
    try{
        if(empty($S['iot_ipset_mac'])&&!str_contains($txt,'iptm_mac_v1_'))return '';
        [$clean,$plan]=iptm_mac_opt_canonical($S);$model=parse_rules($txt);
        $rows=static function(array $m,string $chain):array{$ti=tb($m,'filter');if($ti<0)return [];return array_values(array_map(fn($r)=>$r['r'],array_filter($m[$ti]['items'],fn($r)=>$r['t']==='rule'&&!empty($r['on'])&&rchain($r['r'])===$chain)));};
        $refs=static function(array $m):array{$out=[];foreach($m as $table)if($table['k']==='table')foreach($table['items'] as $r)if($r['t']==='rule'&&!empty($r['on'])&&str_contains($r['r'],'iptm_mac_v1_'))$out[]=$table['name'].' '.$r['r'];sort($out,SORT_STRING);return $out;};
        if($refs($clean)!==$refs($model))throw new RuntimeException('Riferimenti MAC differenti dalle impostazioni.');
        foreach(['INPUT','FORWARD','IPTM-DKR-PRE'] as $parent){
            $canon=$rows($clean,$parent);$live=$rows($model,$parent);$last=-1;
            foreach($canon as $i=>$line)if(preg_match('/^-A '.$parent.' -m set --match-set iptm_mac_v1_[a-f0-9]{16} src -j ((?:IPTM46-I-|IPTM-DKR-M)[a-f0-9]{12})$/D',$line,$m)){
                $last=$i;if($rows($clean,$m[1])!==$rows($model,$m[1]))throw new RuntimeException('Corpo gruppo MAC modificato.');
                // No extra jump/goto to the managed child anywhere.
                foreach($model as $table)if($table['k']==='table')foreach($table['items'] as $r)if($r['t']==='rule'&&!empty($r['on'])&&preg_match('/(?:^|\s)(?:-j|-g|--jump|--goto)\s+'.preg_quote($m[1],'/').'(?:\s|$)/D',$r['r'])&&($table['name']!=='filter'||$r['r']!==$line))throw new RuntimeException('Riferimento esterno al gruppo MAC.');
            }
            if($last>=0&&array_slice($canon,0,$last+1)!==array_slice($live,0,$last+1))throw new RuntimeException('Precedenza MAC alterata: '.$parent);
        }
        return '';
    }catch(Throwable $e){return 'IPSet MAC: '.$e->getMessage().' Rigenerare la bozza. Nessuna applicazione, anche con Forza.';}
}
function iptm_mac_opt_expand(string $txt,array $S): string {
    if(!str_contains($txt,'iptm_mac_v1_'))return $txt;
    [$clean,$plan]=iptm_mac_opt_canonical($S);
    return preg_replace_callback('/^-A (INPUT|FORWARD|IPTM-DKR-PRE) -m set --match-set (iptm_mac_v1_[a-f0-9]{16}) src -j ((?:IPTM46-I-|IPTM-DKR-M)[a-f0-9]{12})$/mD',static function($m)use($plan){
        if(!isset($plan[$m[2]]))throw new RuntimeException('Gruppo MAC non riconciliato.');
        return implode("\n",array_map(fn($mac)=>'-A '.$m[1].' -m mac --mac-source '.$mac.' -j '.$m[3],$plan[$m[2]]));
    },str_replace("\r\n","\n",$txt))??throw new RuntimeException('Espansione MAC fallita.');
}
function iptm_prepare_mac_sets(array $S): string {
    if(empty($S['iot_ipset_mac']))return '';
    [, $plan]=iptm_mac_opt_canonical($S);if(!$plan)return '';
    [$rc,$out,$err]=priv('ipset-mac-prepare',json_encode($plan,JSON_THROW_ON_ERROR));
    return $rc===0?'':'IPSet MAC non preparati: '.herr(trim($err)!==''?$err:$out);
}
function fq_parse(string $t): array {   // righe "nome azione host1 host2": nome [a-z0-9]{1,12}, azione block|allow
    $o = []; foreach (preg_split('/\R/', $t) as $l) { $x = preg_split('/[\s,;]+/', trim($l), -1, PREG_SPLIT_NO_EMPTY); if (count($x) < 3) continue;
        [$id, $act] = [strtolower($x[0]), strtolower($x[1])]; $hosts = array_values(array_filter(array_slice($x, 2), fn($h) => (bool)preg_match('/^[A-Za-z0-9]([A-Za-z0-9.-]{0,251}[A-Za-z0-9])?$/D', $h)));
        if (preg_match('/^[a-z0-9]{1,12}$/D', $id) && in_array($act, ['block', 'allow'], true) && $hosts && !isset($o[$id])) $o[$id] = ['act' => $act, 'hosts' => $hosts]; }
    return $o;
}
function ipset_text(array $S): string {
    $o = []; $swap = function ($set, $items) use (&$o) {
        $o[] = "create $set hash:net family inet hashsize 1024 maxelem 65536 -exist"; $o[] = "create {$set}.t hash:net family inet hashsize 1024 maxelem 65536 -exist"; $o[] = "flush {$set}.t";
        foreach ($items as $i) $o[] = "add {$set}.t $i -exist"; $o[] = "swap {$set}.t $set"; $o[] = "destroy {$set}.t";
    };
    foreach (alias_map($S)['nets'] as $n => $items) $swap('al_' . $n, $items);
    foreach (['iptm_manual' => 'manual_block', 'iptm_allow' => 'manual_allow'] as $set => $key) {
        $l = preg_split('/[\s,;]+/', trim((string)($S[$key] ?? '')), -1, PREG_SPLIT_NO_EMPTY); $swap($set, array_values(array_filter($l, fn($x) => v_ok('nets', $x) && !str_contains($x, ','))));
    }
    foreach (list_sets($S) as $set => $d) $o[] = "create $set hash:net family inet hashsize 4096 maxelem 262144 -exist";
    foreach (fq_parse((string)($S['fqdn_rules'] ?? '')) as $id => $_) $o[] = "create fq_$id hash:net family inet hashsize 1024 maxelem 65536 -exist";
    return implode("\n", $o) . "\n";
}
function lists_conf(array $S): string {
    $o = []; foreach ($S['blocklists'] ?? [] as $b) if (!empty($b['on'])) $o[] = 'bl_' . $b['id'] . ' ' . $b['url'];
    if (!empty($S['geo_on']) && $S['geo_codes'] !== '') { $u = []; foreach (explode(',', strtolower($S['geo_codes'])) as $c) $u[] = 'https://www.ipdeny.com/ipblocks/data/aggregated/' . $c . '-aggregated.zone'; $o[] = 'geo_block ' . implode(' ', $u); }
    return $o ? implode("\n", $o) . "\n" : '';
}
function ipsets_prepare(): string {
    [$rc,$out,$err] = priv('ipset-load', ipset_text(S_get()));
    return $rc === 0 ? '' : 'Preparazione IPSet non completata: '.herr($err.$out);
}

/** Keep existing custom feed identity only for the same URL. New/changed sources
 * get fresh names; no recycling of positional c1/c2 identifiers. */
function iptm_custom_feed_id(string $posted,string $url,array $existing,array &$used): string {
    if (preg_match('/^[a-z0-9]{1,16}$/D',$posted) && !isset(BL_PRESETS[$posted]) && isset($existing[$posted]) && !isset($used[$posted]) && ($existing[$posted]['url']??null)===$url) {
        $used[$posted]=true; return $posted;
    }
    do { $id='c'.bin2hex(random_bytes(7)); } while (isset($existing[$id]) || isset($used[$id]) || isset(BL_PRESETS[$id]));
    $used[$id]=true; return $id;
}

/** Inspect exact equivalent MAC groups and directional feed membership.
 * This plan has no kernel side effects and never changes the active rules. */
function iptm_ipset_optimization_plan(array $S,string $draft): array {
    $directions=['in'=>[],'out'=>[]];
    foreach(list_sets($S) as $name=>$dir){
        if(!preg_match('/^(?:bl_[a-z0-9]{1,16}|bl_spamhaus_edrop|geo_block)$/D',$name)||!in_array($dir,['in','out','both'],true))continue;
        if($dir!=='out')$directions['in'][]=$name;
        if($dir!=='in')$directions['out'][]=$name;
    }
    foreach($directions as &$names){$names=array_values(array_unique($names));sort($names,SORT_STRING);}unset($names);
    $groups=[];$error='';
    try{
        if(strlen($draft)>1048576)throw new RuntimeException('Bozza oltre il limite.');
        $expanded=iptm46_expand_compact(iptm_mac_opt_expand($draft,$S));$section='';$by=[];
        foreach(explode("\n",$expanded) as $line){
            if(preg_match('/^# >>> IPTM:(iot-g[1-9][0-9]*|iot-local) - /D',$line,$m)){$section=$m[1];continue;}
            if(str_starts_with($line,'# <<< IPTM:')){$section='';continue;}
            if($section===''||!str_starts_with($line,'-A '))continue;
            $match=iptm46_iot_match($line);if($match!==null)$by[$section][$match[0]][]=$match[1];
            else $by[$section]['invalid'][]=$line;
        }
        foreach($by as $id=>$macs){
            if(isset($macs['invalid'])||count($macs)<2)continue;
            $pred=reset($macs);if(!$pred||array_filter($macs,fn($v)=>$v!==$pred))continue;
            $members=array_keys($macs);sort($members,SORT_STRING);
            if(in_array('00:00:00:00:00:00',$members,true))continue;
            $groups[]=['section'=>$id,'members'=>$members,'predicates'=>count($pred),'type'=>'hash:mac'];
        }
    }catch(Throwable $e){$error='Piano MAC non verificabile: '.$e->getMessage();$groups=[];}
    return ['blacklists'=>$directions,'mac_groups'=>$groups,'error'=>$error,'active'=>false];
}
function iptm_ipset_optimization_ui(array $S,string $draft): string {
    $plan=iptm_ipset_optimization_plan($S,$draft);
    $out='<details class="card" open><summary><b>Piano di ottimizzazione IPSet</b></summary><p>Configurazione salvata: aggregazione MAC <b>'.(!empty($S['iot_ipset_mac'])?'attiva':'disattiva').'</b> · aggregazione blacklist <b>'.(!empty($S['bl_aggregate'])?'attiva':'disattiva').'</b> · esclusioni locali <b>'.(!empty($S['bl_local_only'])?'attive':'disattive').'</b>.</p><p class="mut">Questi stati non attestano le regole caricate nel kernel. Prima eseguire il collaudo isolato; poi abilitare una sola opzione, salvare e confermare la prova da LAN. Non attivare aggregazione blacklist con feed assenti o non popolati.</p>';
    if($plan['error']!=='')$out.='<p class="msg warn">'.h($plan['error']).'</p>';
    $out.='<div data-iptm-layout="scroll"><table><thead><tr><th>Tipo</th><th>Gruppo</th><th>Elementi</th></tr></thead><tbody>';
    foreach($plan['blacklists'] as $dir=>$members)$out.='<tr><td>list:set</td><td>'.($dir==='in'?'Sorgenti':'Destinazioni').'</td><td>'.h(implode(', ',$members)?:'Nessuno').'</td></tr>';
    foreach($plan['mac_groups'] as $g)$out.='<tr><td>hash:mac</td><td>'.h($g['section']).'</td><td>'.count($g['members']).' MAC · '.(int)$g['predicates'].' predicati</td></tr>';
    $out.='</tbody></table></div><p class="mut">Il collaudo crea insiemi sintetici esclusivamente in un namespace di rete anonimo. Se il kernel o unshare non sono disponibili, non viene usato il namespace host.</p>';
    if(($_SESSION['role']??'viewer')==='admin')$out.='<form method="post">'.fh('p=lists').'<button class="s" name="action" value="ipset_opt_test">Collauda tipi IPSet in isolamento</button></form>';
    return $out.'</details>';
}
