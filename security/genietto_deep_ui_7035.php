<?php
/** UI consumes deterministic findings; no privileged mutation or model output.
 * Draft and kernel are deliberately separate sources.
 */
function iptm_genietto_deep_ui(string $draft,array $S):string{
    $out='<section class="card" id="genietto-deep"><h2>Genietto · Audit approfondito del firewall</h2><p>Analizza tutte le tabelle disponibili, la configurazione IPTM e il contesto locale. Le proposte contengono evidenze, motivazione, intervento, risultato atteso e verifica. Nessun comando suggerito da un modello viene eseguito.</p>';
    $out.='<nav aria-label="Origine audit" class="ops"><a class="btn s" href="?p=rulesaudit&amp;genietto_deep=1#genietto-deep">Analizza la bozza</a> <a class="btn s" href="?p=rulesaudit&amp;genietto_deep=1&amp;audit_source=kernel#genietto-deep">Analizza il kernel reale</a></nav>';
    if(($_SESSION['role']??'viewer')!=='admin')return $out.'<p>Audit approfondito riservato agli amministratori.</p></section>';
    if(($_GET['genietto_deep']??'')!=='1')return $out.'<p>Avvia l’analisi quando serve. Nessun processo continuo, nessuna scansione combinatoria pesante sul gateway.</p></section>';
    $kernel=($_GET['audit_source']??'')==='kernel';
    $text4=$draft;$text6='';
    try{
        if($kernel){
            [$rc,$text4]=run([BIN_SUDO,'-n',HELPER,'save'],null,8.0,4194305);
            if($rc!==0||!is_string($text4))$text4='';
            [$rc,$text6]=run([BIN_SUDO,'-n',HELPER,'save6'],null,8.0,4194305);
            if($rc!==0||!is_string($text6))$text6='';
        }else $text6=v6_get();
    }catch(Throwable $e){if($kernel){$text4='';$text6='';}}
    $host=iptm_genietto_host_context();
    $a4=iptm_genietto_table_audit($text4,'4');$a6=iptm_genietto_table_audit($text6,'6');
    $out.='<p><strong>Origine:</strong> '.($kernel?'Kernel reale, istantanea in sola lettura':'Bozze IPv4/IPv6, non applicate').'. Dati host raccolti ora, non un benchmark.</p>';
    $out.='<p>CPU: '.h($host['cpu']??'non rilevata').' · Thread logici rilevati: '.h((string)($host['cores']??'—')).' · RAM totale: '.h((string)($host['mem_mb']??'—')).' MiB · RAM disponibile: '.h((string)($host['available_mb']??'—')).' MiB · Interfacce: '.h(implode(', ',$host['interfaces'])?:'non rilevate').'</p>';
    $out.='<details open><summary>Copertura e costo statico dell’analisi</summary><div data-iptm-layout="scroll"><table><thead><tr><th>Famiglia / tabella</th><th>Regole</th><th>Catene</th><th>IPSet</th><th>Log</th><th>Limiti</th><th>Salti</th></tr></thead><tbody>';
    foreach(['IPv4'=>$a4,'IPv6'=>$a6] as $family=>$a){
        if(!$a['available']){$out.='<tr><th scope="row">'.h($family).'</th><td colspan="6">Non disponibile / non indicizzabile</td></tr>';continue;}
        foreach($a['tables'] as $t=>$counts)$out.='<tr><th scope="row">'.h($family.' '.$t).'</th>'.implode('',array_map(fn($k)=>'<td>'.(int)$counts[$k].'</td>',['rules','chains','ipset','log','rate','jump'])).'</tr>';
    }
    $out.='</tbody></table></div>';
    foreach(['IPv4'=>$a4,'IPv6'=>$a6] as $family=>$a)if($a['available']){
        $f=$a['filter'];$out.='<p>'.h($family).': filtro '.$f['modeled'].'/'.$f['seen'].' regole modellate; '.$f['compared'].' confrontabili entro budget; '.$f['symbolic'].' IPSet simbolici. Altre tabelle: '.$a['modeled'].' predicati modellati, '.$a['opaque'].' non modellati; '.$a['comparisons'].' confronti. '.($a['limited']?'Copertura parziale o limite raggiunto: nessuna garanzia di assenza di problemi.':'Copertura del sottoinsieme supportato, non prova dell’intero comportamento.').'</p>';
    }
    $out.='<p>Le combinazioni dei predicati sono trattate simbolicamente; non vengono enumerati tutti i pacchetti o gli stati possibili. NAT, salti esterni, condizioni dinamiche e combinazioni non modellate sono dichiarati. Le stime CPU non sono misure di velocità.</p></details>';
    $findings=array_merge(iptm_genietto_context_findings($S,$host,$a4,$a6),$a4['findings'],$a6['findings']);
    if($a4['available']&&function_exists('iptm_policy_findings')){
        // Existing generator-specific checks, including access management,
        // known IoT caveats and unsafe broad grants. Do not duplicate its
        // shadow/graph findings already provided above.
        try{foreach(iptm_policy_findings($text4,$S) as $f){
            if(preg_match('/^(Ciclo potenziale|Catena senza percorso|Riferimento a catena|Target non verificato|Confronto condizionato|Verdetto oscurato|Regola oscurata|Conflitto parziale|Oscuramento congiunto|Copertura semantica parziale)/',$f['title']))continue;
            $findings[]=iptm_genietto_audit_finding('Coerenza IPTM',$f['severity'],$f['title'],$f['detail'],'Verificare il modulo che genera la regola, evitando modifiche manuali a blocchi gestiti.','Allineare policy e configurazione preservando accessi richiesti.','Verificare topologia, servizi e preflight.',$f['where'],'rulesaudit');
        }}catch(Throwable $e){$out.='<p>Controlli specifici delle impostazioni non completamente disponibili.</p>';}
    }
    // Real service inventory only on explicit audit. A missing listener is
    // not proof that a port may be removed (service might be temporarily off).
    if(function_exists('apps_detect'))try{
        foreach(apps_detect($S) as $app){
            if(empty($app['enabled'])||empty($app['listener_known'])||!empty($app['listening']))continue;
            $findings[]=iptm_genietto_audit_finding('Servizi','medio','Porta software senza listener rilevato',
                $app['name'].' · '.$app['ports'].'; servizio abilitato nel profilo IPTM, inventario corrente senza listener compatibile.',
                'Verificare se il servizio è necessario, temporaneamente fermo o spostato.',
                'Ridurre aperture superflue soltanto per servizi effettivamente dismessi.',
                'Non disabilitare porte sulla sola base del campione.','Catalogo porte software','apps');
        }
    }catch(Throwable $e){$out.='<p>Inventario servizi non disponibile.</p>';}
    if($kernel&&$a4['available']){
        try{$diff=iptm_revision_diff($draft,$text4);if($diff['changed'])$findings[]=iptm_genietto_audit_finding('Stato reale','medio','Bozza e kernel non coincidenti',
            $diff['changed'].' catene differenti; Docker, CrowdSec e altri componenti possono aggiungere regole a runtime.',
            'Confrontare prima di preparare una modifica; non sincronizzare automaticamente.',
            'Evitare di perdere modifiche runtime o regole esterne.',
            'Verificare kernel, rules.v4 persistente e bozza separatamente.','IPv4 kernel/bozza','rules');}
        catch(Throwable $e){$out.='<p>Confronto kernel/bozza non disponibile.</p>';}
    }
    // Native advisor is a read-only source of observations. Free-form model
    // answers cannot create flags or executable proposals.
    if(function_exists('iptm_view_probe'))try{
        $j=iptm_view_probe('advisor',['status']);$r=$j['report']??[];
        if(($j['ok']??false)===true&&is_array($r)&&in_array($r['status']??'',['complete','running','stopped'],true)){
            $out.='<p>Osservazione Genietto: '.(int)($r['samples']??0).' campioni. Le evidenze temporali non provano causalità; possono riferirsi a configurazioni precedenti.</p>';
            foreach(array_slice(iptm_view_rows($r['recommendations']??[]),0,20) as $f){
                $findings[]=iptm_genietto_audit_finding('Osservazioni Genietto','medio',(string)($f['title']??'Osservazione'),
                    (string)($f['evidence']??'') . ' · Confidenza: '.(string)($f['confidence']??'non nota'),
                    (string)($f['action']??'Verificare l’evidenza.'),
                    'Migliorare la condizione osservata se il rapporto è ancora rappresentativo.',
                    'Confrontare una nuova sessione a carico analogo; nessuna modifica automatica.','Ultimo rapporto nativo','advisor');
            }
        }
    }catch(Throwable $e){}
    $choices=$kernel?[]:iptm_genietto_review_options($S,$draft);
    if($choices){
        $out.='<form method="post">'.fh('p=health').'<input type="hidden" name="action" value="health_policy_preview"><input type="hidden" name="preset" value="genietto-review"><input type="hidden" name="semantic_sha" value="'.h(hash('sha256',$draft)).'"><input type="hidden" name="semantic_settings_sha" value="'.h(hash('sha256',serialize($S))).'"><h3>Proposte di configurazione · scelta esplicita</h3><p>Queste modifiche cambiano il comportamento della policy; non sono equivalenze e nessuna è preselezionata. Scegli singole voci oppure un gruppo. Le altre impostazioni attive restano invariate.</p>';
        $groups=[];foreach($choices as $key=>$f)$groups[$f['group']][$key]=$f;
        foreach($groups as $g=>$rows){
            $out.='<fieldset><legend>'.h($g).'</legend><p><label><input type="checkbox" name="review_groups[]" value="'.h($g).'"> Includi tutte le proposte di questo gruppo</label></p>';
            foreach($rows as $key=>$f){
                $out.='<article class="card"><h4><label><input type="checkbox" name="review_flags[]" value="'.h($key).'"> '.h($f['title']).'</label></h4>'.iptm_genietto_finding_details($f).'</article>';
            }$out.='</fieldset>';
        }
        $out.='<button class="g" type="submit">Verifica bozza delle opzioni selezionate</button></form>';
    }
    if($kernel)$out.='<p>Le preselezioni modificabili sono disponibili soltanto nell’audit della bozza, non nel dump del kernel.</p>';
    $rank=['critico'=>0,'alto'=>1,'medio'=>2,'basso'=>3];
    usort($findings,fn($a,$b)=>($rank[$a['level']]??4)<=>($rank[$b['level']]??4));
    $groups=[];foreach($findings as $f)$groups[$f['group']][]=$f;
    $out.='<h3>Risultati e proposte consultive · '.count($findings).'</h3><p>Le segnalazioni sottostanti non abilitano opzioni direttamente: richiedono revisione specifica, ad esempio dei servizi, delle route, delle eccezioni o dei contatori.</p>';
    foreach($groups as $g=>$rows){
        $out.='<details class="card"><summary>'.h($g).' · '.count($rows).' voci</summary>';
        foreach($rows as $f)$out.='<article class="card"><h4>'.h($f['title']).'</h4>'.iptm_genietto_finding_details($f).'</article>';
        $out.='</details>';
    }
    return $out.'</section>';
}
function iptm_genietto_finding_details(array $f):string{
    $out='<p><strong>Priorità:</strong> '.h($f['level']).' · '.h($f['where']).'</p><p><strong>Motivazione:</strong> '.h($f['why']).'</p><p><strong>Modifica proposta:</strong> '.h($f['change']).'</p><p><strong>Risultato atteso:</strong> '.h($f['expected']).'</p><p><strong>Verifica necessaria:</strong> '.h($f['verify']).'</p>';
    $route=$f['route']??'';
    if(in_array($route,['rulesaudit','rules','forward','setup','health','dnsaudit','v6','sqm','performance','security','vpn','apps','advisor'],true))
        $out.='<p><a class="btn s" href="?p='.h($route).'">Apri il controllo relativo</a></p>';
    return $out;
}
function iptm_genietto_review_select(mixed $flags,mixed $groups,array $available):array{
    if(!is_array($flags)||!is_array($groups)||count($flags)>16||count($groups)>8)throw new RuntimeException('Selezione audit non valida.');
    $selected=[];
    foreach($flags as $key){if(!is_string($key)||!isset($available[$key]))throw new RuntimeException('Proposta non disponibile nella verifica corrente.');$selected[$key]=true;}
    foreach($groups as $group){
        if(!is_string($group))throw new RuntimeException('Gruppo audit non valido.');
        $found=false;foreach($available as $key=>$f)if($f['group']===$group){$selected[$key]=true;$found=true;}
        if(!$found)throw new RuntimeException('Gruppo non disponibile.');
    }
    if(!$selected)throw new RuntimeException('Seleziona almeno una proposta.');
    return array_keys($selected);
}
