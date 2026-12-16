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
p='CHANGELOG.md'
q=ROOT/p;q.write_text('### Estensione audit Genietto (candidato)\n\n- Report per problema: evidenze, proposta, risultato atteso, vincoli e collegamento alla configurazione. Confronto bozza/kernel, IPv6 se disponibile, NAT, topologia, prestazioni e osservazioni.\n- Gruppi selezionabili di compattazione per servizi, software, discovery e DNS oltre a WireGuard; eliminazioni solo in sezioni gestite e con prova conservativa. Nessuna modifica automatica del firewall.\n\n'+q.read_text())
for p in m['sha256']:m['sha256'][p]=sha((ROOT/p).read_bytes())
mf.write_text(json.dumps(m,indent=2,sort_keys=True)+'\n')
