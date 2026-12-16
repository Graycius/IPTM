#!/usr/bin/env python3
"""Strengthen the already built candidate's reviewed-plan identity and preview."""
import pathlib,json,hashlib
ROOT=pathlib.Path(__file__).resolve().parents[1]
def sha(b):return hashlib.sha256(b).hexdigest()
def patch(path,a,b):
    p=ROOT/path;s=p.read_text();assert s.count(a)==1,(path,a[:80]);p.write_text(s.replace(a,b))
mf=ROOT/'native-manifest.json';m=json.loads(mf.read_bytes())
assert m['version']=='7.0.35'
for p,h in m['sha256'].items():assert sha((ROOT/p).read_bytes())==h,p
p='actions/security.php'
patch(p,"$genietto=$preset==='genietto';\n            if($genietto){","$genietto=$preset==='genietto';\n            if($genietto){\n                unset($_SESSION['health_policy_preview']);")
patch(p,"'candidate_hash'=>hash('sha256',$pf['txt']),'genietto'=>$genietto,'errors'=>$pf['errors'],","""'candidate_hash'=>hash('sha256',$pf['txt']),'genietto'=>$genietto,
                'semantic_proofs'=>$genietto?array_intersect_key($available,array_flip($flags)):[],
                'errors'=>$pf['errors'],""")
patch(p,"'selected'=>$plan['selected'],'original_draft'=>$draft,'trial_hash'=>hash('sha256',$result['txt'])];","""'selected'=>$plan['selected'],'original_draft'=>$draft,'trial_hash'=>hash('sha256',$result['txt']),
                'genietto'=>($plan['genietto']??false)===true,'candidate_settings_hash'=>hash('sha256',serialize($result['candidate']))];""")
patch(p,"if ($blocked) throw new RuntimeException('Opzioni ora non consentite: usa Ripristina.');","""if ($blocked) throw new RuntimeException('Opzioni ora non consentite: usa Ripristina.');
            if(($tx['genietto']??false)===true&&(!is_string($tx['candidate_settings_hash']??null)||!hash_equals($tx['candidate_settings_hash'],hash('sha256',serialize($candidate)))))
                throw new RuntimeException('Impostazioni candidate cambiate durante il trial Genietto: usa Ripristina.');""")
p='modules/26_health_dns_qos_pages.php'
patch(p,"""if(($preview['genietto']??false)===true)echo '<p>Bozza Genietto: verifica limitata alla rimozione delle autorizzazioni semanticamente coperte. Nessuna modifica delle altre opzioni; trial e conferma restano espliciti.</p>';""","""if(($preview['genietto']??false)===true){
            echo '<p>Bozza Genietto: verifica limitata alla rimozione delle autorizzazioni semanticamente coperte. Nessuna modifica delle altre opzioni; trial e conferma restano espliciti.</p>';
            echo '<details open><summary>Differenze proposte · regole eliminate e regole conservate</summary>';
            foreach((array)($preview['semantic_proofs']??[]) as $p)foreach((array)($p['proofs']??[]) as $row)
                echo '<p>Rimuovere <code>'.h($row['removed']).'</code><br>Coperta da <code>'.h($row['covered_by']).'</code></p>';
            echo '</details>';
        }""")
patch('modules/42_policy_review.php',"$covered=false;foreach($run as $j=>[$cover,$wide])if($keep[$j]&&iptm_shadow_covers($wide,$p)){$covered=true;break;}","$covered=false;foreach($run as $j=>[$cover,$wide]){if(--$budget<0)break;if($keep[$j]&&iptm_shadow_covers($wide,$p)){$covered=true;break;}}")
for p in ('actions/security.php','modules/26_health_dns_qos_pages.php','modules/42_policy_review.php'):m['sha256'][p]=sha((ROOT/p).read_bytes())
mf.write_text(json.dumps(m,indent=2,sort_keys=True)+'\n')
