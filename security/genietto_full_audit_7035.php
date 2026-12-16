<?php
/** Unified, bounded advisory report. All remediation is declarative; never
 * interpret findings or telemetry as commands. The native trial owns writes. */
function iptm_genietto_full_audit(string $draft,array $S,?string $kernel=null,?string $v6=null,array $performance=[],array $observer=[]):array{
    $groups=[];$coverage=[];$cap=60;$omitted=0;
    $add=static function(string $group,string $priority,string $title,string $evidence,string $proposal,string $expected,string $risk,string $route)use(&$groups,$cap,&$omitted):void{
        $groups[$group]??=[];if(count($groups[$group])>=$cap){$omitted++;return;}
        $groups[$group][] = compact('priority','title','evidence','proposal','expected','risk','route');
    };
    foreach(['IPv4 bozza'=>$draft,'IPv4 kernel'=>$kernel,'IPv6'=>$v6] as $source=>$raw){
        if($raw===null||trim($raw)===''){$coverage[$source]=['available'=>false];continue;}
        try{$idx=iptm46_index($raw);}catch(Throwable $e){$coverage[$source]=['available'=>false];$add('Integrità','alto',$source.' non indicizzabile','Dump assente, incompleto o oltre i limiti','Acquisire un dump valido','Analisi ripetibile','Nessuna equivalenza dimostrata','rulesaudit');continue;}
        $a=iptm_shadow_analysis($raw);$counts=[];foreach($idx as $table=>$chains){$counts[$table]=0;foreach($chains as $data)$counts[$table]+=count($data['rules']);}
        $coverage[$source]=['available'=>true,'tables'=>$counts,'modeled'=>$a['modeled'],'seen'=>$a['seen'],'symbolic'=>$a['symbolic'],'limited'=>$a['limited'],'skipped'=>$a['skipped']];
        foreach($a['pairs'] as [$first,$later,$chain,$kind,$before,$after]){
            $conditional=str_starts_with($kind,'conditional-');
            $same=$before===$after;$shadow=str_ends_with($kind,'shadow');
            $add('Semantica',$same?'medio':'alto',$source.' · '.$chain.' · '.($shadow?'Oscuramento':'Intersezione'),
                "Righe $first → $later: $before / $after. ".($conditional?'IPSet simbolico; contenuto non verificato.':'Inclusione/intersezione statica.'),
                $same&&$shadow?'Verificare eliminazione della regola coperta nel generatore.':'Verificare ordine, intenzione e percorso; correggere la configurazione di origine.',
                $same&&$shadow?'Possibile riduzione delle valutazioni e maggiore leggibilità.':'Possibile ripristino del verdetto desiderato.',
                'Consultiva: precedenza, effetti collaterali, contatori e dipendenze devono essere verificati.','rulesaudit');
        }
        foreach($a['union_proofs'] as $p)$add('Semantica','medio',$source.' · copertura congiunta '.$p['chain'],'Righe '.implode(', ',$p['lines']).' → '.$p['line'],'Verificare accorpamento nella configurazione di origine','Meno regole sovrapposte','Nessuna rimozione automatica per prova congiunta','rulesaudit');
        foreach(iptm_table_chain_graphs($raw) as $table=>$g){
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
        if($source==='IPv4 bozza')foreach(iptm_policy_findings($raw,$S) as $f)$add('Sicurezza',$f['severity'],$f['title'],$f['where'].' · '.$f['detail'],'Verificare e correggere tramite la pagina di configurazione IPTM','Policy coerente con le autorizzazioni desiderate','Non modificare alla cieca; verificare accesso amministrativo','security');
    }
    if($kernel!==null&&($coverage['IPv4 kernel']['available']??false)&&($coverage['IPv4 bozza']['available']??false)){
        if(iptm46_index($draft)!==iptm46_index($kernel))$add('Sistema reale','medio','Bozza diversa dal kernel','Tabelle, catene, policy o regole differiscono','Confrontare runtime Docker, CrowdSec, IPSet e modifiche non applicate','Evitare di ottimizzare una policy diversa da quella attiva','Differenza non necessariamente errore: hook dinamici attesi','performance');
    }
    if(!empty($S['single_nic'])||(!empty($S['wan_if'])&&($S['wan_if']??'')===($S['lan_if']??'')))$add('Topologia','alto','LAN e WAN condividono un ingresso','Configurazione single NIC/bond','Verificare mappa ingressi, isolamento AP/VLAN e percorso VPN','Limitare bypass L2 e falsi positivi anti-spoofing','Non imporre blocchi RFC1918 sulla porta condivisa','setup');
    if(!empty($S['dot_block'])||!empty($S['quic_block']))$add('DNS','medio','DoH su HTTPS non dimostrato bloccato','DoT/QUIC non equivalgono a blocco DoH TCP 443','Verificare resolver, client e log DNS; non bloccare HTTPS genericamente','Riduzione dei bypass senza interrompere navigazione e IoT','DoH può condividere endpoint legittimi','dns');
    foreach(array_slice((array)($performance['findings']??[]),0,25) as $f){
        if(!is_array($f))continue;
        $add('Prestazioni',(string)($f['priority']??'medio'),(string)($f['title']??'Costo regole'),(string)($f['detail']??''),(string)($f['recommendation']??'Verificare contatori'), 'Possibile riduzione del costo; misurare prima/dopo',(string)($f['security_tradeoff']??'Non disabilitare protezioni senza verifica'),'performance');
    }
    foreach(array_slice((array)($observer['recommendations']??[]),0,25) as $f){
        if(!is_array($f))continue;
        $add('Osservazione','medio',(string)($f['title']??'Segnale osservato'),(string)($f['evidence']??''),(string)($f['action']??'Verificare il segnale'),'Miglioramento da misurare in una nuova sessione','Correlazione non dimostra causalità; campioni non necessariamente attuali','advisor');
    }
    return ['groups'=>$groups,'coverage'=>$coverage,'omitted'=>$omitted,'performance_available'=>($performance['ok']??false)===true,'observer_status'=>(string)($observer['status']??'non disponibile'),'draft_hash'=>hash('sha256',$draft)];
}
function iptm_genietto_full_audit_ui(string $draft,array $S):string{
    // Explicit GET only; never run multiple expensive probes at every Advisor refresh.
    $out='<section class="card" id="genietto-full-audit"><h3>Genietto · Audit completo delle regole</h3><p>Analisi statica, confronto con il kernel e riscontri delle osservazioni. Nessuna modifica automatica. Le proposte non dimostrabili sono consultive.</p><p><a class="btn g" href="?p=rulesaudit&amp;genietto_audit=1#genietto-full-audit">Esegui audit completo</a></p>';
    if(($_GET['genietto_audit']??'')!=='1'||($_SESSION['role']??'viewer')!=='admin')return $out.'</section>';
    $kernel=null;$v6=null;$perf=[];$obs=[];
    try{[$rc,$raw]=priv('save');if($rc===0&&is_string($raw)&&strlen($raw)<=2097152)$kernel=$raw;}catch(Throwable $e){}
    try{$perf=iptm_performance_snapshot('draft');}catch(Throwable $e){}
    try{$j=iptm_view_probe('advisor',['status']);if(!empty($j['ok']))$obs=(array)($j['report']??[]);}catch(Throwable $e){}
    // IPv6 is passed only through the dedicated, existing read-only source
    // when available; absence is reported rather than inferred from IPv4.
    try{[$rc,$raw]=priv('save6');if($rc===0&&is_string($raw)&&strlen($raw)<=2097152)$v6=$raw;}catch(Throwable $e){}
    $r=iptm_genietto_full_audit($draft,$S,$kernel,$v6,$perf,$obs);
    $out.='<h4>Copertura effettiva</h4>';
    foreach($r['coverage'] as $source=>$c)$out.='<p><b>'.h($source).'</b>: '.(empty($c['available'])?'non disponibile / non verificato':h(implode(', ',array_map(fn($k,$v)=>$k.': '.$v,array_keys($c['tables']),$c['tables']))).' · modellate '.(int)$c['modeled'].'/'.(int)$c['seen'].' · non modellate '.(int)$c['skipped'].' · IPSet simbolici '.(int)$c['symbolic'].(!empty($c['limited'])?' · limite semantico raggiunto':'').(!empty($c['nat_limited'])?' · limite NAT raggiunto':'')).'</p>';
    $out.='<p>Prestazioni: '.($r['performance_available']?'disponibili':'non verificate').' · osservazione: '.h($r['observer_status']).'. I limiti di analisi non equivalgono a esito positivo.</p>';
    if($r['omitted'])$out.='<p class="msg warn">Ulteriori segnalazioni oltre il limite di visualizzazione: '.(int)$r['omitted'].'. Non considerate risolte.</p>';
    foreach($r['groups'] as $group=>$items){
        $out.='<details><summary><b>'.h($group).'</b> · '.count($items).' proposte consultive</summary>';
        foreach($items as $f)$out.='<article><h4>'.h($f['title']).'</h4><p>Priorità: '.h($f['priority']).'</p><p><b>Motivazione:</b> '.h($f['evidence']).'</p><p><b>Modifica proposta:</b> '.h($f['proposal']).'</p><p><b>Risultato atteso:</b> '.h($f['expected']).'</p><p><b>Vincoli:</b> '.h($f['risk']).'</p><p><a href="?p='.h($f['route']).'">Verifica configurazione</a></p></article>';
        $out.='</details>';
    }
    return $out.'<p>Le proposte dimostrabili selezionabili sono nel pannello successivo; il resto richiede revisione delle impostazioni e normale preflight/trial.</p></section>';
}
