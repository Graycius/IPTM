#!/usr/bin/env python3
"""Materialize the deep audit into the exact tested semantic candidate.
No network, policy activation, or historical release modifications.
"""
import pathlib,json,hashlib
ROOT=pathlib.Path(__file__).resolve().parents[1]
def sha(b):return hashlib.sha256(b).hexdigest()
def patch(path,a,b):
    p=ROOT/path;s=p.read_text()
    if s.count(a)!=1:raise RuntimeError(f'{path}: expected one anchor: {a[:110]!r}, got {s.count(a)}')
    p.write_text(s.replace(a,b))
mf=ROOT/'native-manifest.json';m=json.loads(mf.read_bytes())
assert m['version']=='7.0.35' and len(m['sha256'])==129
for p,h in m['sha256'].items():assert sha((ROOT/p).read_bytes())==h,p
p=ROOT/'modules/42_policy_review.php'
sources=['genietto_deep_compact_7035.php','genietto_deep_review_7035.php','genietto_deep_ui_7035.php']
p.write_text(p.read_text()+'\n'+'\n'.join((ROOT/'security'/name).read_text().removeprefix('<?php\n') for name in sources))
# Retain the prior canonical WireGuard optimizer and extend the set of
# independent, proven generated-section options.
patch('modules/42_policy_review.php',"""if($plan['proofs']&&!$plan['limited'])$out[$flag]=$plan;
    }
    return $out;
}""","""if($plan['proofs']&&!$plan['limited']){
            foreach($plan['proofs'] as &$proof){$proof['table']='filter';$proof['chain']=$chain;$proof['section']='wg-peer-grant-'.strtolower($chain);}unset($proof);
            $out[$flag]=$plan;
        }
    }
    return array_merge($out,iptm_genietto_extra_options($draft));
}""")
patch('modules/42_policy_review.php',"""foreach(iptm_semantic_grant_flags() as $flag=>$chain){
        if(!in_array($flag,$selected,true))continue;
        if(!isset($plans[$flag]))continue; // Already-enabled flag without new deletions.
        foreach($plans[$flag]['proofs'] as $proof){
            $rows=&$base['filter'][$chain]['rules'];""","""foreach(iptm_genietto_audit_flags() as $flag=>$_){
        if(!in_array($flag,$selected,true))continue;
        if(!isset($plans[$flag]))continue; // Already-enabled flag without new deletions.
        foreach($plans[$flag]['proofs'] as $proof){
            if(!isset($base[$proof['table']][$proof['chain']]['rules']))return false;
            $rows=&$base[$proof['table']][$proof['chain']]['rules'];""")
patch('modules/42_policy_review.php','<h3>Genietto · Ridondanze semantiche IPv4</h3><p>Analisi statica della bozza: solo autorizzazioni WireGuard generate e senza effetti collaterali, con prova di inclusione. Le guardie iniziali, DNS, IoT, Docker, blacklist e regole manuali restano intatte. I contatori delle regole eliminate cambieranno.</p>',
      '<h3>Genietto · Ridondanze semantiche IPv4</h3><p>Ottimizzazioni dimostrabili nelle sezioni generate autorizzate: WireGuard, servizi, discovery ed eccezioni egress. Le guardie iniziali, DNS/DoT, IoT, Docker, blacklist, NAT, QoS e regole manuali non vengono ottimizzate. I contatori delle regole eliminate cambieranno.</p>')
patch('modules/42_policy_review.php',"""$label=$flag==='semantic_wg_input4'?'Servizi locali WireGuard':'Inoltro WireGuard';""","""$label=iptm_genietto_audit_label($flag);""")
patch('modules/42_policy_review.php',"""<input type="hidden" name="semantic_sha" value="'.h(hash('sha256',$draft)).'">';""","""<input type="hidden" name="semantic_sha" value="'.h(hash('sha256',$draft)).'"><input type="hidden" name="semantic_settings_sha" value="'.h(hash('sha256',serialize($S))).'">';""")
patch('modules/42_policy_review.php',"""$out.='</details>';
    }
    return $out.'<p>Genietto preseleziona""","""$out.='</details><p><strong>Motivazione:</strong> ogni regola rimossa è coperta da una regola terminale conservata nella stessa sezione e sequenza. <strong>Risultato atteso:</strong> meno confronti senza cambiare il verdetto; guadagno CPU da misurare. <strong>Verifica:</strong> preflight dell’intero ruleset, test kernel e trial con rollback.</p>';
    }
    return $out.'<p>Genietto preseleziona""")
# Default zero, no change on upgrades. Only apply compaction to generator
# output after the existing compiler deduplication pass.
patch('modules/03_rule_generation.php',"return ['semantic_wg_input4'=>0,","return ['semantic_services4'=>0,'semantic_discovery4'=>0,'semantic_egress4'=>0,'semantic_wg_input4'=>0,")
patch('modules/03_rule_generation.php',"iptm_emit_sections($M, $secs);","iptm_emit_sections($M, $secs,$S);")
patch('modules/03_rule_generation.php',"function iptm_emit_sections(array &$model, array $sections): void {","function iptm_emit_sections(array &$model, array $sections,array $settings=[]): void {")
patch('modules/03_rule_generation.php',"""if($table==='filter'&&$chain==='INPUT'&&$anchor==='top')$sections=iptm47_dedupe_grants($sections);
        $block=[];""","""if($table==='filter'&&$chain==='INPUT'&&$anchor==='top')$sections=iptm47_dedupe_grants($sections);
        if(!empty($settings['semantic_services4'])||!empty($settings['semantic_discovery4'])||!empty($settings['semantic_egress4']))
            $sections=iptm_genietto_compact_sections($sections,$settings);
        $block=[];""")
patch('modules/26_health_dns_qos_pages.php',"""        'semantic_wg_input4'=>""","""        'semantic_services4'=>['Compatta servizi generati','basso','Solo copertura nella stessa sezione; contatori possono cambiare',false],
        'semantic_discovery4'=>['Compatta discovery e diagnostica','basso','Solo autorizzazioni già coperte; niente disattivazione discovery',false],
        'semantic_egress4'=>['Compatta eccezioni egress','basso','Solo RETURN equivalenti nella stessa sequenza',false],
        'semantic_wg_input4'=>""")
# New security review mode is not equivalence mode. Require canonical baseline,
# explicit native allowlist and an exact bounded before/after diff.
patch('modules/26_health_dns_qos_pages.php',"bool $genietto=false): array {\n    [$candidate,$notes,$blocked]=iptm_health_policy_candidate", "bool $genietto=false,bool $review=false): array {\n    [$candidate,$notes,$blocked]=iptm_health_policy_candidate")
patch('modules/26_health_dns_qos_pages.php',"foreach(iptm_semantic_grant_flags() as $flag=>$_){unset($a[$flag],$b[$flag]);}","foreach(iptm_genietto_audit_flags() as $flag=>$_){unset($a[$flag],$b[$flag]);}")
patch('modules/26_health_dns_qos_pages.php',"""    if (strlen($txt)>2097152 || trim($txt)==='')""","""    if($review){
        $proposals=iptm_genietto_review_options($original,$originalDraft);
        $a=$original;$b=$candidate;$changed=0;
        foreach($proposals as $key=>$_){
            if(in_array($key,$selected,true)&&empty($original[$key])&&($candidate[$key]??0)===1){$changed++;unset($a[$key],$b[$key]);}
        }
        if(!$changed||$a!==$b)$errors[]='Genietto: cambiamenti fuori dalla selezione verificata.';
        try{
            $baseline=parse_rules($originalDraft);regen($baseline,$original);
            if(iptm46_index(ser($baseline))!==iptm46_index($originalDraft))
                $errors[]='Genietto: la bozza non coincide con la rigenerazione delle impostazioni correnti. Riallinea prima di modificare la protezione.';
        }catch(Throwable $e){$errors[]='Genietto: base di confronto non verificabile.';}
    }
    $reviewDiff=($genietto||$review)?iptm_genietto_review_diff($originalDraft,$txt):['complete'=>true,'rows'=>[]];
    if(!$reviewDiff['complete'])$errors[]='Genietto: differenze troppo estese o non indicizzabili; seleziona un gruppo più piccolo.';
    if($review&&!$reviewDiff['rows'])$errors[]='Genietto: nessuna modifica effettiva nelle regole. Verificare le impostazioni.';
    if (strlen($txt)>2097152 || trim($txt)==='')""")
patch('modules/26_health_dns_qos_pages.php',"""return ['candidate'=>$candidate,'txt'=>$txt,'errors'=>$errors,'warnings'=>array_merge($notes,$warnings),""","""return ['candidate'=>$candidate,'txt'=>$txt,'errors'=>$errors,'warnings'=>array_merge($notes,$warnings),'review_diff'=>$reviewDiff,""")
patch('modules/26_health_dns_qos_pages.php',"isset(iptm_semantic_grant_flags()[$k])&&!empty($S[$k])","isset(iptm_genietto_audit_flags()[$k])&&!empty($S[$k])")
patch('modules/26_health_dns_qos_pages.php',"""        foreach ((array)($preview['errors']??[]) as $e)""","""        if(($preview['genietto_review']??false)===true)echo '<p>Bozza Genietto: modifiche di sicurezza esplicitamente selezionate. Il comportamento può cambiare; verificare tutte le differenze e la connettività prima di confermare.</p>';
        if(($preview['genietto']??false)===true||($preview['genietto_review']??false)===true){
            $diff=$preview['review_diff']??[];
            if(!empty($diff['complete'])){
                echo '<details><summary>Bozza verificata · tutte le catene cambiate ('.count($diff['rows']??[]).')</summary>';
                foreach((array)($diff['rows']??[]) as $row){
                    echo '<h4>'.h($row['table'].'/'.$row['chain']).'</h4><p>Policy: '.h($row['before_policy']).' → '.h($row['after_policy']).' · Regole: '.count($row['before']).' → '.count($row['after']).'</p>';
                    echo '<details><summary>Prima</summary><pre>'.h(implode("\\n",$row['before'])).'</pre></details><details><summary>Dopo</summary><pre>'.h(implode("\\n",$row['after'])).'</pre></details>';
                }echo '</details>';
            }
        }
        foreach ((array)($preview['errors']??[]) as $e)""")
# Recompute the proposals from server-side current draft + settings. Bind
# both snapshots and the candidate hash; reuse existing authorization/CAS.
patch('actions/security.php',"""$genietto=$preset==='genietto';
            if($genietto){""","""$genietto=$preset==='genietto';$review=$preset==='genietto-review';
            if($genietto||$review){
                unset($_SESSION['health_policy_preview']);
                if(!is_string($_POST['semantic_settings_sha']??null)||!hash_equals(hash('sha256',serialize($S)),$_POST['semantic_settings_sha']))throw new RuntimeException('Impostazioni cambiate: ripeti analisi Genietto.');
            }
            if($genietto){""")
patch('actions/security.php',"""            elseif ($preset==='restrictive')
                $selected=array_keys(array_filter(iptm_health_policy_catalog(),fn($r,$k)=>!empty($r[3])||(isset(iptm_semantic_grant_flags()[$k])&&!empty($S[$k])),ARRAY_FILTER_USE_BOTH));""","""            elseif($review){
                $draft=get_draft();
                if(!is_string($_POST['semantic_sha']??null)||!hash_equals(hash('sha256',$draft),$_POST['semantic_sha']))throw new RuntimeException('Bozza cambiata: ripeti analisi Genietto.');
                $available=iptm_genietto_review_options($S,$draft);
                $flags=iptm_genietto_review_select($_POST['review_flags']??[],$_POST['review_groups']??[],$available);
                $selected=array_values(array_unique(array_merge(array_keys(array_filter(iptm_health_policy_catalog(),fn($r,$k)=>!empty($S[$k]),ARRAY_FILTER_USE_BOTH)),$flags)));
            }
            elseif ($preset==='restrictive')
                $selected=array_keys(array_filter(iptm_health_policy_catalog(),fn($r,$k)=>!empty($r[3])||(isset(iptm_genietto_audit_flags()[$k])&&!empty($S[$k])),ARRAY_FILTER_USE_BOTH));""")
patch('actions/security.php',"$pf=iptm_health_policy_preview($S,$selected,$draft,$genietto);","$pf=iptm_health_policy_preview($S,$selected,$draft,$genietto,$review);")
patch('actions/security.php',"""'candidate_hash'=>hash('sha256',$pf['txt']),'genietto'=>$genietto,""","""'candidate_hash'=>hash('sha256',$pf['txt']),'genietto'=>$genietto,'genietto_review'=>$review,
                'review_diff'=>$pf['review_diff'],""")
patch('actions/security.php',"""$result=iptm_health_policy_preview($S,$plan['selected'],$draft,($plan['genietto']??false)===true);""","""$result=iptm_health_policy_preview($S,$plan['selected'],$draft,($plan['genietto']??false)===true,($plan['genietto_review']??false)===true);""")
patch('actions/security.php',"""'genietto'=>($plan['genietto']??false)===true,'candidate_settings_hash'""","""'genietto'=>(($plan['genietto']??false)===true||($plan['genietto_review']??false)===true),'candidate_settings_hash'""")
# Existing page stays cheap unless the operator explicitly requests deep
# audit. Kernel-only audit never proposes changes derived from live rules.
patch('modules/23_firewall_pages.php',"echo iptm_genietto_semantic_ui(get_draft(),S_get());","""if(($_GET['audit_source']??'')!=='kernel')echo iptm_genietto_semantic_ui(get_draft(),S_get());
    echo iptm_genietto_deep_ui(get_draft(),S_get());""")
patch('modules/32_diagnostics_pages.php',"""href="?p=rulesaudit#genietto-semantic">Genietto · Ottimizza le regole e prepara una bozza</a></p>';""","""href="?p=rulesaudit#genietto-semantic">Genietto · Ottimizza le regole e prepara una bozza</a> <a class="btn s" href="?p=rulesaudit&amp;genietto_deep=1#genietto-deep">Audit approfondito firewall IPv4/IPv6</a></p>';""")
p=ROOT/'CHANGELOG.md';s=p.read_text()
assert s.startswith('## 7.0.35')
p.write_text(s.replace('\n\n- Analisi di inclusione', '\n\n- Audit Genietto esteso: tutte le tabelle disponibili IPv4/IPv6, grafo, oscuramenti, NAT, topologia, servizi, costo statico e memoria/CPU host; evidenze, proposte e risultati attesi. Gruppi di ottimizzazione statica per servizi, discovery ed egress e scelta esplicita di opzioni native con diff integrale, preflight e trial. Nessuna modifica autonoma.\n- Analisi di inclusione',1))
for p in ('modules/42_policy_review.php','modules/03_rule_generation.php','modules/26_health_dns_qos_pages.php','actions/security.php','modules/23_firewall_pages.php','modules/32_diagnostics_pages.php','CHANGELOG.md'):
    m['sha256'][p]=sha((ROOT/p).read_bytes())
mf.write_text(json.dumps(m,indent=2,sort_keys=True)+'\n')
