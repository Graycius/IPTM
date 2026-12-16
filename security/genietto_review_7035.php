<?php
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
    if(!is_array($requested)||!$requested||count($requested)>8)throw new RuntimeException('Selezione audit non valida.');
    $catalog=iptm_genietto_review_catalog($S);$flags=[];$rows=[];
    foreach($requested as $id){
        if(!is_string($id)||!isset($catalog[$id]))throw new RuntimeException('Proposta non disponibile: ripeti audit.');
        $rows[$id]=$catalog[$id];foreach($catalog[$id]['flags'] as $f)$flags[$f]=true;
    }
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
    $rows=[];$changed=0;$omitted=0;
    foreach(array_unique(array_merge(array_keys($a),array_keys($b))) as $t){
        foreach(array_unique(array_merge(array_keys($a[$t]??[]),array_keys($b[$t]??[]))) as $c){
            $x=$a[$t][$c]??null;$y=$b[$t][$c]??null;if($x===$y)continue;
            $changed++;$old=array_count_values($x['rules']??[]);$new=array_count_values($y['rules']??[]);
            $removed=[];$added=[];$nr=0;$na=0;
            foreach($old as $rule=>$n){$d=max(0,$n-($new[$rule]??0));$nr+=$d;if($d&&count($removed)<12)$removed[]=['rule'=>$rule,'count'=>$d];}
            foreach($new as $rule=>$n){$d=max(0,$n-($old[$rule]??0));$na+=$d;if($d&&count($added)<12)$added[]=['rule'=>$rule,'count'=>$d];}
            if(count($rows)>=40){$omitted++;continue;}
            $rows[]=['table'=>$t,'chain'=>$c,'old_policy'=>$x['policy']??'assente','new_policy'=>$y['policy']??'assente','removed'=>$removed,'added'=>$added,'nr'=>$nr,'na'=>$na,'order_only'=>$nr===0&&$na===0&&($x['rules']??[])!==($y['rules']??[])];
        }
    }
    return ['available'=>true,'changed'=>$changed,'omitted'=>$omitted,'rows'=>$rows];
}
function iptm_genietto_review_ui(string $draft,array $S):string{
    $rows=iptm_genietto_review_catalog($S);if(!$rows)return '<p>Nessuna delle opzioni native di protezione qui verificabili risulta esplicitamente disattivata.</p>';
    $out='<section class="card" id="genietto-review"><h3>Proposte che modificano la policy · scelta amministrativa</h3><p>Non sono preselezionate. Le opzioni sono quelle native di IPTM; il generatore e il preflight possono rifiutarle. Esamina la bozza prima del trial.</p>';
    $out.='<form method="post">'.fh('p=health').'<input type="hidden" name="action" value="health_policy_preview"><input type="hidden" name="preset" value="genietto-review"><input type="hidden" name="semantic_sha" value="'.h(hash('sha256',$draft)).'"><input type="hidden" name="settings_sha" value="'.h(hash('sha256',serialize($S))).'">';
    foreach($rows as $id=>$r)$out.='<article><p><label><input type="checkbox" name="review_groups[]" value="'.h($id).'"> <b>'.h($r['label']).'</b></label></p><p><b>Motivazione:</b> '.h($r['why']).'<br><b>Risultato atteso:</b> '.h($r['expected']).'<br><b>Vincoli:</b> '.h($r['risk']).'<br>Opzioni: '.h(implode(', ',$r['flags'])).'</p></article>';
    return $out.'<button class="g" type="submit">Verifica le modifiche selezionate</button></form></section>';
}
function iptm_genietto_review_diff_ui(array $diff):string{
    if(empty($diff['available']))return '<p>Diff non disponibile: preflight bloccato.</p>';
    $out='<details open><summary>Differenze di policy · '.(int)$diff['changed'].' catene</summary>';
    foreach($diff['rows'] as $r){
        $out.='<h4>'.h($r['table'].'/'.$r['chain']).'</h4><p>Policy: '.h($r['old_policy']).' → '.h($r['new_policy']).' · rimozioni '.(int)$r['nr'].' · aggiunte '.(int)$r['na'].(!empty($r['order_only'])?' · ordine modificato':'').'</p>';
        foreach($r['removed'] as $x)$out.='<p>− '.h((string)$x['count']).' × <code>'.h($x['rule']).'</code></p>';
        foreach($r['added'] as $x)$out.='<p>+ '.h((string)$x['count']).' × <code>'.h($x['rule']).'</code></p>';
        if(count($r['removed'])< $r['nr']||count($r['added'])< $r['na'])$out.='<p>Riepilogo limitato: consultare il dettaglio della bozza.</p>';
    }
    return $out.($diff['omitted']?'<p>Altre catene non mostrate: '.(int)$diff['omitted'].'</p>':'').'</details>';
}
