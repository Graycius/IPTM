<?php
// Test-only fixture: actual shared renderer and helpers, no production handler or privileged execution.
const APP_VERSION='6.99.33';
const DATA_DIR='/nonexistent-iptm-ui-fixture';
function h($v){return htmlspecialchars((string)$v,ENT_QUOTES|ENT_SUBSTITUTE,'UTF-8');}
function rules_live(){return 'fixture';} function pending(){return null;}
function iptm_csp_nonce(){return 'fixture';} function iptm_stage_journal_pending(){return false;}
function me(){return 'fixture';} function fh($v){return '<input type=hidden name=csrf value=fixture>';}
function model_json(){return '{}';} function flashes(){return '';}
function priv($c){return [1,'','fixture'];} function iptm_read_local_state($p,$max,$nullable){return null;}
require __DIR__.'/../modules/17_common_ui_ops.php';
$_SESSION=['role'=>$argv[2]??'admin','csrf'=>'fixture'];$_GET=['p'=>$argv[1]??'status'];$_SERVER['REQUEST_METHOD']='GET';$draftTxt='fixture';
function fixture_page(){
 echo '<div class="card"><h2>Impostazioni della rete</h2><form method="post"><input type="hidden" name="action" value="settings_save">'.dd_in([], 'gn_rate','Limite connessioni','', 'Valore di prova').dd('Interfaccia','<select name="iface"><option>eth0</option></select>','Seleziona interfaccia').dd('Protocollo','<label><input type="radio" name="proto" value="tcp" checked> TCP</label><label><input type="radio" name="proto" value="udp"> UDP</label>','Gruppo di prova').'<div class="row"><div class="fl"><span>Indirizzo IP</span><input name="ip" value="192.0.2.1"><small>Indirizzo di esempio</small></div><label class="fl"><span>Porta</span><input name="port" value="443"></label></div><button type="submit" class="g">Salva impostazioni</button></form></div>';
 echo '<div class="card"><h2>Registro eventi</h2>'; $rows=[];for($i=0;$i<18;$i++)$rows[]=['192.0.2.'.$i,'TCP','443','Interfaccia eth0','Evento '.$i];iptm_view_table(['IP origine','Protocollo','Porta','Interfaccia','Messaggio'],$rows,'Registro dati');echo '</div>';
 echo '<div class="card"><h2>Operazioni disponibili</h2><form method="post"><input type=hidden name=action value=confirm><button type=submit>Conferma</button></form><details><summary>Dettagli</summary><p>Descrizione</p></details></div>';
}
$src=file_get_contents(__DIR__.'/../modules/29_render_frontend.php');
// Replace exactly the final dispatch in this isolated test only.
$src=str_replace('$handler();','fixture_page();',$src,$count);if($count!==1)throw new RuntimeException('fixture dispatch');
eval('?>'.$src);
