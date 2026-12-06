<?php
require_once __DIR__.'/../modules/02_rule_model.php';
function ucheck(bool $ok,string $label): void {if(!$ok){fwrite(STDERR,"FAIL ".$label.PHP_EOL);exit(1);}}
$raw="*filter\n:INPUT DROP [0:0]\n:FORWARD DROP [0:0]\n:OUTPUT ACCEPT [0:0]\n-A INPUT -j DROP\n# >>> IPTM:test\n-A INPUT -j ACCEPT\n# <<< IPTM:test\n# -A OUTPUT -j DROP\nCOMMIT\n";
$m=parse_rules($raw);iptm_assign_manual_rule_ids($m);$items=$m[0]['items'];$rules=array_values(array_filter($items,fn($x)=>$x['t']==='rule'));
ucheck(iptm_rule_uuid_valid($rules[0]['uuid']??null),'manual UUID');
ucheck(iptm_rule_uuid_valid($rules[1]['uuid']??null)&&$rules[1]['uuid'][14]==='5','generated deterministic UUID');
ucheck(iptm_rule_uuid_valid($rules[2]['uuid']??null)&&$rules[2]['uuid']!==$rules[0]['uuid'],'distinct disabled UUID');
$serialized=ser($m);$p=parse_rules_raw($serialized);ucheck(ser($p)===$serialized,'round trip');
$ids=array_column(array_filter($p[0]['items'],fn($x)=>$x['t']==='rule'),'uuid');
ucheck($ids===[$rules[0]['uuid'],$rules[1]['uuid'],$rules[2]['uuid']],'persist');
$idx=3;$p[0]['items'][$idx]['r']='-A INPUT -p tcp -j DROP';
$p[0]['items'][$idx]['on']=false;iptm_assign_manual_rule_ids($p);
ucheck($p[0]['items'][$idx]['uuid']===$rules[0]['uuid'],'edit and toggle preserve');
$import=iptm_import_without_legacy_comments($serialized);
ucheck(str_contains($import['draft'],$rules[0]['uuid'])&&!str_contains($import['draft'],$rules[2]['uuid']),'import active ID only');
$duplicate="*filter\n:INPUT DROP [0:0]\n# IPTM-RULE-ID: {$rules[0]['uuid']}\n-A INPUT -j DROP\n# IPTM-RULE-ID: {$rules[0]['uuid']}\n-A INPUT -j DROP\nCOMMIT\n";
$p=parse_rules_raw($duplicate);iptm_assign_manual_rule_ids($p);$r=array_values(array_filter($p[0]['items'],fn($x)=>$x['t']==='rule'));
ucheck($r[0]['uuid']!==$r[1]['uuid'],'duplicate never shares UUID');
$first=parse_rules_raw($raw);$second=parse_rules_raw($raw);iptm_assign_generated_rule_ids($first);iptm_assign_generated_rule_ids($second);
ucheck(ser($first)===ser($second),'deterministic regeneration');
$ipv6="*filter\n:INPUT DROP [0:0]\n-A INPUT -j DROP\n-A INPUT -j DROP\nCOMMIT\n";
$meta=iptm_ipv6_generated_metadata($ipv6);ucheck(iptm_ipv6_generated_metadata($meta)===$meta,'IPv6 idempotence');
$parsed=parse_rules_raw($meta);$r=array_values(array_filter($parsed[0]['items'],fn($x)=>$x['t']==='rule'));
ucheck($r[0]['uuid']!==$r[1]['uuid']&&$r[0]['uuid'][14]==='5','IPv6 distinct duplicate expansions');
ucheck(preg_replace('/^# IPTM-RULE-ID: [^\n]+\n/m','',$meta)===$ipv6,'no policy changes');
echo "OK: manual and generated rule metadata".PHP_EOL;
