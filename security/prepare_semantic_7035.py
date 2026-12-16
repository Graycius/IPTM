#!/usr/bin/env python3
"""Materialize supervised semantic optimization 7.0.35 from verified 7.0.34."""
import pathlib,json,hashlib,re
ROOT=pathlib.Path(__file__).resolve().parents[1]
def sha(b):return hashlib.sha256(b).hexdigest()
def patch(p,old,new):
    p=ROOT/p;s=p.read_text()
    assert s.count(old)==1,(p,old[:120],s.count(old))
    p.write_text(s.replace(old,new))
mf=ROOT/'native-manifest.json';m=json.loads(mf.read_bytes())
assert m['version']=='7.0.34' and len(m['sha256'])==129
for p,h in m['sha256'].items():assert sha((ROOT/p).read_bytes())==h,p
p=ROOT/'modules/42_policy_review.php';p.write_text(p.read_text()+'\n'+(ROOT/'security/semantic_grants_7035.php').read_text().removeprefix('<?php\n'))
patch('modules/03_rule_generation.php',"return ['inactive_ifs'=>'',","return ['semantic_wg_input4'=>0,'semantic_wg_forward4'=>0,'inactive_ifs'=>'',")
patch('modules/03_rule_generation.php',"$grants['INPUT']=array_values(array_unique($grants['INPUT']));return $grants;","""$grants['INPUT']=array_values(array_unique($grants['INPUT']));
    foreach(['semantic_wg_input4'=>'INPUT','semantic_wg_forward4'=>'FORWARD'] as $flag=>$chain)
        if(($S[$flag]??0)===1)$grants[$chain]=iptm_semantic_grant_plan($grants[$chain],$chain)['rules'];
    return $grants;""")
patch('modules/26_health_dns_qos_pages.php',"'spi' => ['Firewall stateful SPI'","'semantic_wg_input4'=>['Compatta autorizzazioni locali VPN','basso','Solo copertura statica; contatori per regola cambiano',false],\n        'semantic_wg_forward4'=>['Compatta inoltro VPN','basso','Solo copertura statica; guardie iniziali invariate',false],\n        'spi' => ['Firewall stateful SPI'")
patch('modules/26_health_dns_qos_pages.php',"function iptm_health_policy_preview(array $original, array $selected, string $originalDraft): array {","function iptm_health_policy_preview(array $original, array $selected, string $originalDraft, bool $genietto=false): array {")
patch('modules/26_health_dns_qos_pages.php',"$warnings=regen($model,$candidate); $txt=ser($model);","""$warnings=regen($model,$candidate); $txt=ser($model);
    if($genietto){
        $a=$original;$b=$candidate;
        foreach(iptm_semantic_grant_flags() as $flag=>$_){unset($a[$flag],$b[$flag]);}
        if($a!==$b||!iptm_genietto_semantic_verify($originalDraft,$txt,$selected))
            $errors[]='Genietto: rigenerazione non equivalente alla sola rimozione verificata. Riallinea la bozza o ripeti analisi; nessuna modifica.';
    }""")
patch('actions/security.php',"""if ($preset==='restrictive')
                $selected=array_keys(array_filter(iptm_health_policy_catalog(),fn($r)=>!empty($r[3])));""","""$genietto=$preset==='genietto';
            if($genietto){
                $draft=get_draft();
                if(!is_string($_POST['semantic_sha']??null)||!hash_equals(hash('sha256',$draft),$_POST['semantic_sha']))throw new RuntimeException('Bozza cambiata: ripeti analisi Genietto.');
                $flags=iptm_health_policy_selected($_POST['semantic_flags']??[]);
                $available=iptm_genietto_semantic_options($draft);
                if(!$flags||array_diff($flags,array_keys($available)))throw new RuntimeException('Selezione Genietto non verificata.');
                $selected=array_values(array_unique(array_merge(array_keys(array_filter(iptm_health_policy_catalog(),fn($r,$k)=>!empty($S[$k]),ARRAY_FILTER_USE_BOTH)),$flags)));
            }
            elseif ($preset==='restrictive')
                $selected=array_keys(array_filter(iptm_health_policy_catalog(),fn($r,$k)=>!empty($r[3])||(isset(iptm_semantic_grant_flags()[$k])&&!empty($S[$k])),ARRAY_FILTER_USE_BOTH));""")
patch('actions/security.php',"$draft=get_draft(); $pf=iptm_health_policy_preview($S,$selected,$draft);","$draft=get_draft(); $pf=iptm_health_policy_preview($S,$selected,$draft,$genietto);")
patch('actions/security.php',"'draft_hash'=>hash('sha256',$draft),'errors'=>$pf['errors'],","'draft_hash'=>hash('sha256',$draft),'candidate_hash'=>hash('sha256',$pf['txt']),'genietto'=>$genietto,'errors'=>$pf['errors'],")
patch('actions/security.php',"$result=iptm_health_policy_preview($S,$plan['selected'],$draft);","""$result=iptm_health_policy_preview($S,$plan['selected'],$draft,($plan['genietto']??false)===true);
            if(!is_string($plan['candidate_hash']??null)||!hash_equals($plan['candidate_hash'],hash('sha256',$result['txt'])))
                {flash('Bozza candidata cambiata dopo la verifica: ripeti preflight.','err');break;}""")
patch('modules/26_health_dns_qos_pages.php',"""array_keys(array_filter($cat,fn($r)=>!empty($r[3])));""","""array_keys(array_filter($cat,fn($r,$k)=>!empty($r[3])||(isset(iptm_semantic_grant_flags()[$k])&&!empty($S[$k])),ARRAY_FILTER_USE_BOTH));""")
patch('modules/26_health_dns_qos_pages.php',"""echo '<div class="card" data-iptm-layout="ui-c53ea1da23"><h3>Risultato preflight della proposta</h3>';""","""echo '<div class="card" data-iptm-layout="ui-c53ea1da23"><h3>Risultato preflight della proposta</h3>';
        if(($preview['genietto']??false)===true)echo '<p>Bozza Genietto: verifica limitata alla rimozione delle autorizzazioni semanticamente coperte. Nessuna modifica delle altre opzioni; trial e conferma restano espliciti.</p>';""")
patch('modules/23_firewall_pages.php',"echo iptm_policy_review_ui(ser($M), S_get());","echo iptm_policy_review_ui(ser($M), S_get());\n    echo iptm_genietto_semantic_ui(get_draft(),S_get());")
patch('modules/32_diagnostics_pages.php',"""$j=iptm_view_probe('advisor',['status']);""","""echo '<p><a class="btn s" href="?p=rulesaudit#genietto-semantic">Genietto · Ottimizza le regole e prepara una bozza</a></p>';
    $j=iptm_view_probe('advisor',['status']);""")
for name in m['sha256']:
    if name!='CHANGELOG.md' and (name.endswith(('.py','.php','.js','.css','.md','.txt')) or name=='runtime/iptm-helper'):
        p=ROOT/name;p.write_bytes(re.sub(rb'(?<![0-9.])7\.0\.34(?![0-9])',b'7.0.35',p.read_bytes()))
p=ROOT/'CHANGELOG.md';p.write_text('## 7.0.35 — Genietto, ridondanze semantiche supervisionate\n\n- Analisi di inclusione conservativa delle autorizzazioni IPv4 WireGuard generate; preselezione delle opzioni dimostrabili, bozza verificata, trial e rollback espliciti. Nessuna applicazione autonoma.\n- Rifiuto di differenze estranee alla sola eliminazione provata; hash della bozza candidata verificato nuovamente prima del trial.\n\n'+p.read_text())
m['version']='7.0.35';m['sha256']={name:sha((ROOT/name).read_bytes()) for name in m['sha256']}
mf.write_text(json.dumps(m,indent=2,sort_keys=True)+'\n')
for old,new in (('installer/build_setup_7034.py','installer/build_setup_7035.py'),('security/build_native_7034.py','security/build_native_7035.py')):
    s=(ROOT/old).read_text().replace('7.0.34','7.0.35').replace('build_setup_7034','build_setup_7035').replace('v7.0.33:extensions/','v7.0.34:extensions/')
    (ROOT/new).write_text(s)
