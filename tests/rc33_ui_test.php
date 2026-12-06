<?php
require __DIR__.'/../modules/17_common_ui_ops.php';
function h($v){return htmlspecialchars((string)$v,ENT_QUOTES|ENT_SUBSTITUTE,'UTF-8');}
function ck($x){if(!$x)throw new RuntimeException('UI regression');}
$a=dd_in([], 'gn_rate','Limite','', 'Aiuto');$b=dd('Interfaccia','<select name="iface"></select>');
ck(str_contains($a,'data-iptm57-dependent="glob_new_limit"'));ck(str_contains($a,'data-iptm-field-help'));ck(str_contains($b,'data-iptm-field-row'));
preg_match('/id="(iptm-field-label-[0-9]+)"/',$a,$x);preg_match('/id="(iptm-field-label-[0-9]+)"/',$b,$y);ck($x[1]!==$y[1]);
ck(str_contains(iptm_notice_render('warn','Messaggio di prova',false),'Attenzione'));ck(str_contains(iptm_notice_render('err','<script>',false),'&lt;script&gt;'));ck(!str_contains(iptm_notice_render('err','<script>',false),'<script>'));
echo "OK: campi, dipendenze, identificatori e notifiche\n";
