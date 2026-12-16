#!/usr/bin/env python3
"""Materialize unified Genietto audit from the verified semantic candidate."""
import pathlib,json,hashlib
ROOT=pathlib.Path(__file__).resolve().parents[1]
def sha(b):return hashlib.sha256(b).hexdigest()
def patch(path,a,b):
    p=ROOT/path;s=p.read_text();assert s.count(a)==1,(path,a[:120],s.count(a));p.write_text(s.replace(a,b))
def replace_function(path,name,new,next_name):
    p=ROOT/path;s=p.read_text();a=s.index('function '+name+'(');b=s.index('function '+next_name+'(',a+1)
    # Preserve the following function, including its body; preceding comments
    # are replaced with the new implementation documentation.
    p.write_text(s[:a]+new.strip()+'\n'+s[b:])
mf=ROOT/'native-manifest.json';m=json.loads(mf.read_bytes())
assert m['version']=='7.0.35' and len(m['sha256'])==129
for p,h in m['sha256'].items():assert sha((ROOT/p).read_bytes())==h,p
p='modules/42_policy_review.php'
patch(p,'function iptm_semantic_grant_plan(array $rules,string $chain): array {','function iptm_semantic_grant_plan(array $rules,string $chain,bool $general=false): array {')
patch(p,'$p=is_string($rule)?iptm_semantic_grant_predicate($rule,$chain):null;','$p=is_string($rule)?($general?iptm_semantic_plain_accept($rule,$chain):iptm_semantic_grant_predicate($rule,$chain)):null;')
patch(p,"function iptm_semantic_grant_flags():array{return ['semantic_wg_input4'=>'INPUT','semantic_wg_forward4'=>'FORWARD'];}","function iptm_semantic_grant_flags():array{return array_map(fn($c)=>$c['chain'],iptm_genietto_compaction_catalog());}")
replace_function(p,'iptm_genietto_semantic_options',"""
function iptm_genietto_semantic_options(string $draft):array{
    return iptm_genietto_compaction_plans($draft);
}
""",'iptm_genietto_semantic_verify')
replace_function(p,'iptm_genietto_semantic_verify',"""
/** Compare the complete indexed policy with only the predicted section-local
 * deletions. Every unrelated policy, target, chain and rule must remain. */
function iptm_genietto_semantic_verify(string $before,string $after,array $selected):bool{
    try{
        $expected=iptm_genietto_expected_compaction($before,$selected);
        return $expected!==null&&iptm46_index($expected)===iptm46_index($after);
    }catch(Throwable $e){return false;}
}
""",'iptm_genietto_semantic_ui')
patch(p,'Analisi statica della bozza: solo autorizzazioni WireGuard generate e senza effetti collaterali, con prova di inclusione. Le guardie iniziali, DNS, IoT, Docker, blacklist e regole manuali restano intatte. I contatori delle regole eliminate cambieranno.',
      'Analisi statica della bozza: autorizzazioni generate nei gruppi VPN, servizi, software, discovery e DNS con prova di inclusione nella stessa sezione. Guardie, NAT, IoT, Docker, blacklist e regole manuali restano intatti. I contatori delle regole eliminate cambieranno.')
patch(p,"$label=$flag==='semantic_wg_input4'?'Servizi locali WireGuard':'Inoltro WireGuard';","$label=iptm_genietto_compaction_catalog()[$flag]['label'];")
patch(p,"$out.='</details>';\n    }\n    return $out.'<p>Genietto preseleziona", "$out.='<p><b>Motivazione:</b> ogni predicato rimosso è incluso in una regola ACCEPT conservata nello stesso blocco, senza attraversare altre azioni. <b>Risultato atteso:</b> '.count($plan['proofs']).' regole in meno; nessuna variazione prevista dei verdetti, contatori redistribuiti. Il risparmio CPU non è garantito.</p></details>';\n    }\n    return $out.'<p>Genietto preseleziona")
q=ROOT/p;q.write_text(q.read_text()+'\n'+(ROOT/'security/genietto_compaction_7035.php').read_text().removeprefix('<?php\n')+'\n'+(ROOT/'security/genietto_full_audit_7035.php').read_text().removeprefix('<?php\n'))
p='modules/03_rule_generation.php'
patch(p,"'semantic_wg_forward4'=>0,'inactive_ifs'","'semantic_wg_forward4'=>0,'semantic_apps4'=>0,'semantic_discovery4'=>0,'semantic_services_in4'=>0,'semantic_services_fw4'=>0,'semantic_dns_in4'=>0,'semantic_dns_fw4'=>0,'inactive_ifs'")
patch(p,"return [array_values(array_filter($sec,fn($x)=>!empty($x['rules']))),array_values(array_unique($warn))];","$sec=iptm_genietto_compile_compaction($sec,$S);\n    return [array_values(array_filter($sec,fn($x)=>!empty($x['rules']))),array_values(array_unique($warn))];")
p='modules/26_health_dns_qos_pages.php'
patch(p,"'semantic_wg_forward4'=>['Compatta inoltro VPN','basso','Solo copertura statica; guardie iniziali invariate',false],","""'semantic_wg_forward4'=>['Compatta inoltro VPN','basso','Solo copertura statica; guardie iniziali invariate',false],
        'semantic_apps4'=>['Compatta porte software','basso','Solo inclusione provata nella stessa sezione',false],
        'semantic_discovery4'=>['Compatta discovery LAN / ICMP','basso','Solo inclusione provata nella stessa sezione',false],
        'semantic_services_in4'=>['Compatta servizi locali','basso','Solo inclusione provata nella stessa sezione',false],
        'semantic_services_fw4'=>['Compatta servizi inoltrati','basso','Solo inclusione provata nella stessa sezione',false],
        'semantic_dns_in4'=>['Compatta DNS e servizi VPN locali','basso','Solo inclusione provata nella stessa sezione',false],
        'semantic_dns_fw4'=>['Compatta DNS VPN inoltrato','basso','Solo inclusione provata nella stessa sezione',false],""")
patch('modules/23_firewall_pages.php',"echo iptm_genietto_semantic_ui(get_draft(),S_get());","echo iptm_genietto_full_audit_ui(get_draft(),S_get());\n    echo iptm_genietto_semantic_ui(get_draft(),S_get());")
patch('modules/32_diagnostics_pages.php','Genietto · Ottimizza le regole e prepara una bozza</a></p>', 'Genietto · Ottimizza le regole e prepara una bozza</a> <a class="btn g" href="?p=rulesaudit&amp;genietto_audit=1#genietto-full-audit">Audit completo del sistema</a></p>')
# Explicitly chosen policy improvements use the same guarded transaction.
# The separate semantic mode remains strictly equivalent; no mixed plan may
# bypass the full-rule-set check.
p='modules/42_policy_review.php'
q=ROOT/p;q.write_text(q.read_text()+'\n'+(ROOT/'security/genietto_review_7035.php').read_text().removeprefix('<?php\n'))
patch(p,"return $out.'<p>Le proposte dimostrabili selezionabili sono nel pannello successivo; il resto richiede revisione delle impostazioni e normale preflight/trial.</p></section>';","return $out.'<p>Le proposte dimostrabili selezionabili sono nel pannello successivo. Le modifiche di policy richiedono una scelta esplicita e un nuovo preflight.</p></section>'.iptm_genietto_review_ui($draft,$S);")
patch(p,"'DoH può condividere endpoint legittimi','dns');","'DoH può condividere endpoint legittimi','dnsaudit');")
p='modules/26_health_dns_qos_pages.php'
patch(p,"string $originalDraft, bool $genietto=false): array {","string $originalDraft, bool $genietto=false, bool $geniettoReview=false): array {")
patch(p,"    if (strlen($txt)>2097152 || trim($txt)==='')","    if($geniettoReview&&(!iptm_genietto_review_validate($original,$candidate,$selected)||empty(iptm_genietto_review_diff($originalDraft,$txt)['available'])))\n        $errors[]='Genietto: cambiamenti non autorizzati nelle impostazioni o bozza non confrontabile.';\n    if (strlen($txt)>2097152 || trim($txt)==='')")
patch(p,"        foreach ((array)($preview['errors']??[]) as $e)","        if(($preview['genietto_review']??false)===true){\n            echo '<p>Bozza Genietto con modifiche di policy esplicitamente selezionate: i verdetti possono cambiare. Verifica prima di avviare il trial.</p>';\n            foreach((array)($preview['review_rows']??[]) as $row)echo '<p><b>'.h($row['label']).'</b> · '.h($row['expected']).' · '.h($row['risk']).'</p>';\n            echo iptm_genietto_review_diff_ui((array)($preview['review_diff']??[]));\n        }\n        foreach ((array)($preview['errors']??[]) as $e)")
p='actions/security.php'
patch(p,"$genietto=$preset==='genietto';","$genietto=$preset==='genietto';$geniettoReview=$preset==='genietto-review';")
patch(p,"            elseif ($preset==='restrictive')","""            elseif($geniettoReview){
                unset($_SESSION['health_policy_preview']);
                $draft=get_draft();
                if(!is_string($_POST['semantic_sha']??null)||!hash_equals(hash('sha256',$draft),$_POST['semantic_sha'])||
                   !is_string($_POST['settings_sha']??null)||!hash_equals(hash('sha256',serialize($S)),$_POST['settings_sha']))
                    throw new RuntimeException('Bozza o impostazioni cambiate: ripeti audit Genietto.');
                $review=iptm_genietto_review_select($_POST['review_groups']??[],$S);
                $selected=array_values(array_unique(array_merge(array_keys(array_filter(iptm_health_policy_catalog(),fn($r,$k)=>!empty($S[$k]),ARRAY_FILTER_USE_BOTH)),$review['flags'])));
            }
            elseif ($preset==='restrictive')""")
patch(p,"$pf=iptm_health_policy_preview($S,$selected,$draft,$genietto);","$pf=iptm_health_policy_preview($S,$selected,$draft,$genietto,$geniettoReview);")
patch(p,"'semantic_proofs'=>$genietto?array_intersect_key($available,array_flip($flags)):[],","'semantic_proofs'=>$genietto?array_intersect_key($available,array_flip($flags)):[],\n                'genietto_review'=>$geniettoReview,'review_rows'=>$geniettoReview?$review['rows']:[],\n                'review_diff'=>$geniettoReview?iptm_genietto_review_diff($draft,$pf['txt']):[],")
patch(p,"$result=iptm_health_policy_preview($S,$plan['selected'],$draft,($plan['genietto']??false)===true);","$result=iptm_health_policy_preview($S,$plan['selected'],$draft,($plan['genietto']??false)===true,($plan['genietto_review']??false)===true);")
patch(p,"'genietto'=>($plan['genietto']??false)===true,'candidate_settings_hash'","'genietto'=>(($plan['genietto']??false)===true||($plan['genietto_review']??false)===true),'candidate_settings_hash'")
p='CHANGELOG.md'
q=ROOT/p;q.write_text('### Estensione audit Genietto (candidato)\n\n- Report per problema: evidenze, proposta, risultato atteso, vincoli e collegamento alla configurazione. Confronto bozza/kernel, IPv6 se disponibile, NAT, topologia, prestazioni e osservazioni.\n- Gruppi selezionabili di compattazione per servizi, software, discovery e DNS oltre a WireGuard; eliminazioni solo in sezioni gestite e con prova conservativa. Nessuna modifica automatica del firewall.\n\n'+q.read_text())
for p in m['sha256']:m['sha256'][p]=sha((ROOT/p).read_bytes())
mf.write_text(json.dumps(m,indent=2,sort_keys=True)+'\n')
