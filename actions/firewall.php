<?php
/* IPTM action domain: firewall. Inherits the authenticated controller scope. */
switch ($a) {
case 'rule_op': {
            $ti = tb($M, (string)($_POST['t'] ?? '')); $ix = (int)($_POST['idx'] ?? -1); $op = (string)($_POST['op'] ?? '');
            if ($ti < 0 || !isset($M[$ti]['items'][$ix])) { flash('Regola non trovata.', 'err'); break; }
            $items = &$M[$ti]['items']; $it = $items[$ix];
            if ($it['t'] === 'rule' && $op !== 'dup' && in_region($items, $ix)) { unset($items); flash('Questa regola è generata dalle impostazioni e verrebbe rigenerata al prossimo salvataggio: modificala da Setup/Sicurezza (o disattiva l\'opzione).', 'err'); break; }
            if ($op === 'toggle' && $it['t'] === 'rule') $items[$ix]['on'] = !$it['on'];
            elseif ($op === 'del' && $it['t'] !== 'chain') array_splice($items, $ix, 1);
            elseif ($op === 'dup' && $it['t'] === 'rule') array_splice($items, out_of_region($items,$ix+1), 0, [['t'=>'rule','r'=>$it['r'],'on'=>true,'uuid'=>iptm_rule_uuid_new()]]);
            elseif (($op === 'up' || $op === 'down') && $it['t'] === 'rule') {
                $l = chain_rules($items, rchain($it['r'])); $p = array_search($ix, $l, true); $q = $op === 'up' ? $p - 1 : $p + 1;
                if(isset($l[$q])&&in_region($items,$l[$q])){unset($items);flash('Non è possibile attraversare un blocco generato: modificare le impostazioni.','err');break;}
                if (isset($l[$q])) { $tmp = $items[$ix]; $items[$ix] = $items[$l[$q]]; $items[$l[$q]] = $tmp; }
            }
            unset($items); save_model(); break;
        }
        case 'rule_save': {
            $tn = (string)($_POST['t'] ?? ''); $ti = tb($M, $tn);
            if ($ti < 0) { flash('Tabella inesistente.', 'err'); break; }
            $f = []; foreach (['chain', 'i', 'o', 's', 'd', 'p', 'sport', 'dport', 'sports', 'dports', 'ports', 'extra', 'target', 'targs'] as $k) $f[$k] = trim((string)($_POST[$k] ?? ''));
            $ct = array_intersect((array)($_POST['ct'] ?? []), ['NEW', 'ESTABLISHED', 'RELATED', 'INVALID', 'UNTRACKED', 'SNAT', 'DNAT']);
            $f['ctstate'] = ($ct ? (!empty($_POST['ctneg']) ? '! ' : '') . implode(',', $ct) : '');
            $bad = !preg_match('/^[A-Za-z0-9_.:-]{1,28}$/D', $f['chain']) || !preg_match('/^[A-Za-z0-9_.:-]*$/D', $f['target']);
            foreach (['i', 'o', 's', 'd', 'p', 'sport', 'dport', 'sports', 'dports', 'ports'] as $k) if (!preg_match('/^(!\s*)?[^\s\x00-\x1f]*$/D', $f[$k])) $bad = true;
            if (preg_match('/[\x00-\x1f]/', $f['extra'] . $f['targs'])) $bad = true;
            if ($bad) { flash('Valori non validi (spazi o caratteri di controllo nei campi semplici).', 'err'); break; }
            if (!chain_ok($tn, $M[$ti]['items'], $f['chain'])) { flash('La catena «' . $f['chain'] . '» non esiste in ' . $tn . ': creala prima nella scheda Catene.', 'err'); break; }
            $raw = rule_build($f); $on = !isset($_POST['off']); $pos = preg_match('/^(keep|start|last|smart|\d+)$/D', (string)($_POST['pos'] ?? '')) ? $_POST['pos'] : 'smart';
            $ot = (string)($_POST['ot'] ?? ''); $ix = ($_POST['idx'] ?? '') === '' ? -1 : (int)$_POST['idx']; $oti = tb($M, $ot);
            if ($ix >= 0 && $oti >= 0 && isset($M[$oti]['items'][$ix]) && in_region($M[$oti]['items'], $ix)) { flash('Questa regola è generata dalle impostazioni: modificala da Setup/Sicurezza.', 'err'); break; }
            if($ix>=0&&($oti<0||($M[$oti]['items'][$ix]['t']??null)!=='rule')){flash('Regola originale non trovata.','err');break;}
            $uuid=$ix>=0?($M[$oti]['items'][$ix]['uuid']??null):null;
            if(!iptm_rule_uuid_valid($uuid))$uuid=iptm_rule_uuid_new();
            $same = $ix >= 0 && $oti === $ti && isset($M[$ti]['items'][$ix]) && rchain($M[$ti]['items'][$ix]['r'] ?? '') === $f['chain'];
            if ($same && $pos === 'keep') { $M[$ti]['items'][$ix] = ['t' => 'rule', 'r' => $raw, 'on' => $on, 'uuid'=>$uuid]; }
            else {
                if ($ix >= 0 && $oti >= 0 && isset($M[$oti]['items'][$ix]) && $M[$oti]['items'][$ix]['t'] === 'rule') array_splice($M[$oti]['items'], $ix, 1);
                $new = []; $c = trim((string)($_POST['cmt'] ?? '')); if ($c !== '' && !preg_match('/[\x00-\x1f]/', $c)) $new[] = ['t' => 'c', 'x' => '# ' . $c];
                $new[] = ['t' => 'rule', 'r' => $raw, 'on' => $on, 'uuid'=>$uuid];
                array_splice($M[$ti]['items'], ins_index($M[$ti]['items'], $f['chain'], $pos === 'keep' ? 'smart' : $pos), 0, $new);
            }
            save_model(); flash('Regola salvata nella bozza.'); $back = 'p=rules&t=' . $tn . '&c=' . $f['chain']; break;
        }
        case 'chain_op': {
            $tn = (string)($_POST['t'] ?? ''); $ti = tb($M, $tn); $ch = (string)($_POST['chain'] ?? ''); $op = (string)($_POST['op'] ?? '');
            if ($ti < 0 || !preg_match('/^[A-Za-z0-9_.:-]{1,28}$/D', $ch)) { flash('Parametri non validi.', 'err'); break; }
            $items = &$M[$ti]['items'];
            $ci = null; foreach ($items as $i => $it) if ($it['t'] === 'chain' && $it['n'] === $ch) $ci = $i;
            if ($op === 'add') {
                if ($ci !== null || in_array($ch, BUILTIN[$tn] ?? [], true)) flash('La catena esiste già.', 'err');
                else { $last = 0; foreach ($items as $i => $it) if ($it['t'] === 'chain') $last = $i + 1; array_splice($items, $last, 0, [['t' => 'chain', 'n' => $ch, 'p' => '-']]); flash('Catena creata.'); }
            } elseif ($op === 'policy' && $ci !== null && in_array($items[$ci]['n'], BUILTIN[$tn] ?? [], true) && in_array($_POST['policy'] ?? '', ['ACCEPT', 'DROP'], true)) {
                $items[$ci]['p'] = $_POST['policy']; flash('Policy di ' . $ch . ' → ' . $_POST['policy'] . ' (nella bozza).');
            } elseif ($op === 'del' && $ci !== null && !in_array($ch, BUILTIN[$tn] ?? [], true)) {
                $rl = chain_rules($items, $ch);
                if ($rl && empty($_POST['withrules'])) flash('La catena contiene ' . count($rl) . ' regole: spunta «elimina anche le regole».', 'err');
                else { $items = array_values(array_filter($items, fn($it, $i) => $i !== $ci && !($it['t'] === 'rule' && rchain($it['r']) === $ch), ARRAY_FILTER_USE_BOTH)); flash('Catena eliminata. Verifica che nessuna regola faccia più «-j ' . $ch . '» (il Test lo segnala).'); }
            } else flash('Operazione non consentita.', 'err');
            unset($items); save_model(); break;
        }
        case 'rules_audit_import': {
            // The optimizer reads text from stdin and never alters the kernel.
            // One click produces a regular IPTM draft, protected by CAS + backup.
            $back = 'p=rulesaudit';
            if (($_SESSION['role'] ?? 'viewer') !== 'admin') { flash('Accesso riservato agli amministratori.', 'err'); break; }
            $uploaded = $_FILES['rules_file'] ?? null;
            $input = $draftTxt;
            if (is_array($uploaded) && ($uploaded['error'] ?? UPLOAD_ERR_NO_FILE) !== UPLOAD_ERR_NO_FILE) {
                if (($uploaded['error'] ?? -1) !== UPLOAD_ERR_OK
                    || !is_uploaded_file((string)($uploaded['tmp_name'] ?? ''))
                    || (int)($uploaded['size'] ?? 0) < 10 || (int)($uploaded['size'] ?? 0) > 2097152) {
                    flash('Il file deve essere un rules.v4 testuale fino a 2 MB.', 'err'); break;
                }
                $input = @file_get_contents((string)$uploaded['tmp_name']);
                if (!is_string($input) || strlen($input) !== (int)$uploaded['size']) {
                    flash('File non leggibile o incompleto.', 'err'); break;
                }
            }
            if (!is_string($input) || trim($input)==='' || strlen($input)>2097152) {flash('Bozza assente o troppo grande.', 'err'); break;}
            $program = IPTM_RELEASE_DIR . '/extensions/rules_optimizer.py';
            if (!is_file($program) || !is_readable($program)) {flash('Analizzatore non installato.', 'err'); break;}
            $auditMode = $_POST['audit_mode'] ?? 'audit';
            if (!is_string($auditMode) || !in_array($auditMode,['audit','harden'],true)) {flash('Modalità di analisi non valida.','err');break;}
            [$rc, $out, $err] = run(['/usr/bin/python3','-B',$program,$auditMode], $input, 18.0, 6*1024*1024);
            $res = json_decode($out, true);
            if ($rc !== 0 || !is_array($res) || empty($res['ok']) || !isset($res['draft']) || !is_string($res['draft'])) {
                flash('Analisi non riuscita: ' . herr((string)($res['error'] ?? $err ?: 'formato non valido')), 'err'); break;
            }
            $res['mode'] = $auditMode;
            // Read-only path: no disk writes, no draft backup, no kernel effects.
            if ($auditMode === 'audit') {
                $_SESSION['iptm_rules_audit'] = [
                    'findings' => array_slice((array)($res['findings'] ?? []),0,100),
                    'changes' => [],
                    'before' => (int)($res['original_rules'] ?? 0),
                    'after' => (int)($res['original_rules'] ?? 0),
                    'mode' => 'audit',
                ];
                flash('Controllo completato. Nessuna modifica alla bozza o alla rete.', 'ok');
                break;
            }
            $draft = $res['draft'];
            if (strlen($draft) > 2097152 || !str_contains($draft,'*filter') || !str_contains($draft,'COMMIT')) {
                flash('La bozza proposta non supera i controlli minimi.', 'err'); break;
            }
            if (!hash_equals(hash('sha256',$input),(string)($res['source_sha256']??''))) {flash('Identità del sorgente non verificata.','err');break;}
            try { $origM=parse_rules($draft); iptm_validate_compile_model($origM); }
            catch (Throwable $e) {flash('Bozza non valida: '.herr($e->getMessage()),'err');break;}
            // Exact pre-import draft backup. Never overwrite the running rules.
            $dir = DATA_DIR . '/backups';
            if (is_link($dir) || (!is_dir($dir) && !@mkdir($dir, 0700, true))) {
                flash('Backup non disponibile: bozza invariata.', 'err'); break;
            }
            $base = $dir . '/rules.v4.' . date('Ymd-His') . '-' . bin2hex(random_bytes(4));
            if (!atomic_data_write($base, $draftTxt, 0600) || !hash_equals(hash('sha256',$draftTxt), (string)@hash_file('sha256',$base))) {
                flash('Backup della bozza fallito: nessun cambiamento.', 'err'); break;
            }
            if (!put_draft($draft)) {flash('Impossibile salvare la bozza.', 'err'); break;}
            $rev = hash('sha256', $draft);
            $stats = [ 'findings'=>array_slice((array)($res['findings']??[]),0,100),
                'changes'=>array_slice((array)($res['changes']??[]),0,200),
                'before'=>(int)($res['original_rules']??0),'after'=>(int)($res['new_rules']??0),
                'sha256'=>(string)($res['source_sha256']??''),
                'settings_patch'=>(array)($res['settings_patch']??[]) ];
            $stats['mode'] = 'harden';
            $_SESSION['iptm_rules_audit'] = $stats;
            audit('rules_audit_import changes=' . count($stats['changes']) . ' findings=' . count($stats['findings']));
            flash('Nuova bozza creata: ' . count($stats['changes']) . ' correzioni, ' . count($stats['findings']) . ' segnalazioni. Nessuna regola attiva modificata.', 'ok');
            break;
        }
        case 'import_apply': {
            if (is_file(DATA_DIR . '/settings.json')) { flash('Importazione già eseguita.', 'err'); break; }
            $pl = import_plan_safe($M); $orig = ser($M);
            @mkdir(DATA_DIR . '/backups', 0700, true); file_put_contents(DATA_DIR . '/pre-import.rules', $orig); file_put_contents(DATA_DIR . '/backups/rules.v4.' . date('Ymd-His'), $orig);
            import_apply_model($M, $pl, false);
            $warn = regen($M, $pl['S']);
            $cleaned = iptm_import_without_legacy_comments(ser($M));
            $M = parse_rules($cleaned['draft']);
            iptm_stage_settings($pl['S'],ser($M));$rev=hash('sha256',ser($M));
            flash('Importate ' . count($pl['absorbed']) . ' regole come opzioni (' . count($pl['on']) . ' opzioni attive); rimossi ' . $cleaned['removed'] . ' commenti e regole disattivate della vecchia bozza. Nessuna regola live modificata. Controlla le differenze prima di applicare.'); foreach ($warn as $w) flash('⚠ ' . $w, 'err');
            $back = 'p=apply'; break;
        }
        case 'import_skip': S_put(S_def(),true); flash('Importazione saltata: impostazioni vuote.'); $back = 'p=setup'; break;
        case 'custom_rules_scan': {
            $plan = custom_rules_integrate_plan($M, S_get());
            $_SESSION['custom_rules_plan'] = $plan;
            flash('Regole personalizzate: ' . (int)$plan['total_custom'] . ' totali, ' . (int)$plan['n_can'] . ' integrabili, ' . (int)$plan['n_left'] . ' da lasciare manuali.');
            $back = 'p=apply'; break;
        }
        case 'custom_rules_integrate': {
            $plan = $_SESSION['custom_rules_plan'] ?? null;
            if (!$plan || empty($plan['can'])) {
                $plan = custom_rules_integrate_plan($M, S_get());
            }
            if (empty($plan['can'])) { flash('Nessuna regola personalizzata integrabile automaticamente.', 'err'); $back = 'p=apply'; break; }
            $res = custom_rules_integrate_apply($M, S_get(), $plan);
            save_model();
            unset($_SESSION['custom_rules_plan']);
            audit('custom_rules_integrate n=' . count($plan['can']));
            flash($res['msg'] . (!empty($res['warn']) ? ' Avvisi: ' . implode('; ', $res['warn']) : ''));
            $back = 'p=apply'; break;
        }
        case 'custom_rules_delete': {
            // elimina solo regole personalizzate selezionate (ti:i)
            $sel = (array)($_POST['cr'] ?? []);
            $n = 0;
            $del = [];
            foreach ($sel as $key) {
                if (!preg_match('/^(\d+):(\d+)$/D', (string)$key, $m)) continue;
                $del[(int)$m[1]][] = (int)$m[2];
            }
            foreach ($del as $ti => $idxs) {
                rsort($idxs, SORT_NUMERIC);
                foreach ($idxs as $i) {
                    if (!isset($M[$ti]['items'][$i])) continue;
                    // solo se ancora non gestita
                    if (in_region($M[$ti]['items'], $i)) continue;
                    if (($M[$ti]['items'][$i]['t'] ?? '') !== 'rule') continue;
                    array_splice($M[$ti]['items'], $i, 1);
                    $n++;
                }
            }
            save_model();
            audit("custom_rules_delete n=$n");
            flash("Eliminate $n regole personalizzate dalla bozza.");
            $back = 'p=apply'; break;
        }
        case 'live_rules_scan': {
            $back='p=apply';
            [$c,$o,$e]=priv('live-rule-cleanup',null,['scan']);
            $j=json_decode($o,true);
            if ($c!==0 || empty($j['ok']) || !preg_match('/^[a-f0-9]{64}$/D',(string)($j['plan_sha256']??''))) {
                unset($_SESSION['iptm_live_cleanup']);flash('Analisi runtime non riuscita: '.herr((string)($j['error']??$e??$o)),'err');break;
            }
            $_SESSION['iptm_live_cleanup']=['sha256'=>$j['plan_sha256'],'created'=>time(),'findings'=>array_slice($j['findings']??[],0,50),'count'=>count($j['findings']??[])];
            flash('Analisi kernel: '.count($j['findings']??[]).' candidati informativi DROP in catene con nome IPTM. Nessuna modifica effettuata.');
            break;
        }
        case 'live_rules_apply': {
            $back='p=apply';
            unset($_SESSION['iptm_live_cleanup']);
            flash('Pulizia diretta nel kernel non disponibile: usa la bozza e Applica con rollback. Nessuna modifica effettuata.','err');
            break;
        }
        case 'rules_cleanup_scan': {
            $sc = rules_cleanup_scan($M);
            $sc['source_sha256'] = hash('sha256', ser($M));
            $sc['findings'] = array_slice($sc['findings'], 0, 40);
            $sc['incompatible'] = array_slice($sc['incompatible'], 0, 12);
            $_SESSION['rules_cleanup'] = $sc;
            flash('Analisi pulizia: ' . (int)$sc['total'] . ' voci trovate. Rivedi e applica le categorie scelte.');
            $back = 'p=apply'; break;
        }
        case 'rules_cleanup_apply': {
            $back='p=apply';
            if(($_POST['genietto_manual']??null)==='1'){
                if(pending()||iptm_health_policy_marker_read()!==null){flash('Concludi la transazione in corso.','err');break;}
                $current=get_draft();$settings=S_get();
                if(!is_string($_POST['semantic_sha']??null)||!hash_equals(hash('sha256',$current),$_POST['semantic_sha'])||
                   !is_string($_POST['settings_sha']??null)||!hash_equals(hash('sha256',serialize($settings)),$_POST['settings_sha'])){
                    flash('Bozza o impostazioni cambiate: ripeti audit Genietto.','err');break;
                }
                $reason=trim((string)($_POST['manual_reason']??''));
                if(!preg_match('/^[^\p{C}]{0,200}$/u',$reason)){flash('Motivo non valido: massimo 200 caratteri, senza caratteri di controllo.','err');break;}
                $decision=$_POST['manual_decision']??'approve';
                if(!in_array($decision,['approve','reject'],true)){flash('Decisione non valida.','err');break;}
                if($decision==='reject'){
                    $plan=iptm_genietto_manual_plans($current,$settings);
                    $n=is_array($plan['rows']??null)?count($plan['rows']):0;
                    if(!audit('genietto_manual_reject n='.$n.' motivo='.$reason)){flash('Registro audit non disponibile: rifiuto non registrato.','err');break;}
                    flash('Consigli rifiutati: '.$n.' proposte scartate, nessuna modifica.');
                    break;
                }
                $proposal=iptm_genietto_manual_candidate($current,$settings,$_POST['manual_ids']??[],$_POST['manual_groups']??[]);
                $candidate=$proposal['candidate'];
                if(iptm_reject_unsafe_rules($candidate)!==''){flash('Bozza bloccata dal controllo di sicurezza.','err');break;}
                [$rc,$output,$error]=priv('test',$candidate);
                if($rc!==0){flash('Test nativo non superato: nessuna bozza salvata.','err');break;}
                $dir=DATA_DIR.'/backups';
                if(is_link($dir)||(!is_dir($dir)&&!@mkdir($dir,0700,true))){flash('Backup non disponibile: bozza invariata.','err');break;}
                $backup=$dir.'/rules.v4.'.date('Ymd-His').'-'.bin2hex(random_bytes(4));
                if(!atomic_data_write($backup,$current,0600)||!hash_equals(hash('sha256',$current),(string)@hash_file('sha256',$backup))){flash('Backup non verificato: bozza invariata.','err');break;}
                if(!audit('intento genietto_manual_draft n='.$proposal['removed'].' sha256='.hash('sha256',$candidate))){flash('Registro audit non disponibile: bozza invariata.','err');break;}
                if(!put_draft($candidate)){flash('Bozza non salvata.','err');break;}
                $rev=hash('sha256',$candidate);unset($_SESSION['health_policy_preview'],$_SESSION['rules_cleanup']);
                audit('genietto_manual_draft n='.$proposal['removed'].' motivo='.$reason);
                flash('Bozza verificata: '.$proposal['removed'].' regole manuali rimosse; backup disponibile. Nessuna regola attiva modificata. Usa Applica con rollback.');
                break;
            }

            $preview=$_SESSION['rules_cleanup']['source_sha256']??null;
            if (!is_string($preview) || !hash_equals($preview, hash('sha256', ser($M)))) { flash('Bozza modificata o anteprima mancante: ripeti analisi.', 'err'); break; }
            $cats = $_POST['cats'] ?? [];
            if (!is_array($cats) || count($cats)>2 || array_filter($cats, fn($v)=>!is_string($v)||!in_array($v,['duplicate','disabled'],true))) { flash('Categoria di pulizia non valida.', 'err'); break; }
            $cats = array_values(array_unique($cats));
            if (!$cats) { flash('Seleziona almeno una categoria da rimuovere.', 'err'); $back = 'p=apply'; break; }
            if (!empty($_POST['include_managed'])) { flash('Le sezioni gestite non possono essere ripulite automaticamente.', 'err'); $back='p=apply'; break; }
            $res = rules_cleanup_apply($M, $cats, false);
            save_model();
            unset($_SESSION['rules_cleanup']);
            audit('rules_cleanup ' . implode(',', $cats) . ' n=' . $res['removed']);
            flash('Pulizia bozza: rimosse ' . (int)$res['removed'] . ' voci (' . implode(', ', $cats) . '). Verifica e applica quando pronto.');
            $back = 'p=apply'; break;
        }
        case 'ipv6_kernel_apply': {
            $back = 'p=v6';
            $mode = (string)($_POST['ipv6_mode'] ?? '');
            $expected = $mode === 'disable' ? 'DISABILITA' : ($mode === 'enable' ? 'RIABILITA' : '');
            $remote = preg_replace('/^::ffff:/i', '', (string)($_SERVER['REMOTE_ADDR'] ?? ''));
            if ($expected === '') { flash('Modalità IPv6 non valida.','err'); break; }
            if (!filter_var($remote, FILTER_VALIDATE_IP, FILTER_FLAG_IPV4)) {
                flash('Usa una sessione amministrativa IPv4 per cambiare IPv6, altrimenti potresti perdere la connessione.', 'err'); break;
            }
            if (is_file(DATA_DIR . '/pending.json')) { flash('Conferma o annulla prima il rollback firewall in sospeso.', 'err'); break; }
            if($mode==='enable'&&($guardError=iptm_quarantine_ipv6_live(S_get()))!==''){flash($guardError,'err');break;}
            if($mode==='enable'&&($guardError=iptm_vpn_guard_ipv6_live(S_get()))!==''){flash($guardError,'err');break;}
            [$rc,$out,$err] = priv('ipv6-control', null, ['apply', $mode, $remote]);
            audit('ipv6 kernel apply ' . $mode . ' rc=' . $rc);
            flash($rc === 0 ? 'Modifica IPv6 avviata. Verifica la connettività da IPv4 e conferma entro 120 secondi o verrà ripristinato lo stato precedente.' : 'Modifica IPv6 non eseguita: ' . herr($out . $err), $rc === 0 ? 'ok' : 'err');
            break;
        }
        case 'ipv6_kernel_confirm':
        case 'ipv6_kernel_rollback': {
            $back = 'p=v6';
            $remote = preg_replace('/^::ffff:/i', '', (string)($_SERVER['REMOTE_ADDR'] ?? ''));
            if (!filter_var($remote, FILTER_VALIDATE_IP, FILTER_FLAG_IPV4)) { flash('Conferma/ripristino consentiti da sessione IPv4.', 'err'); break; }
            $isRollback = $a === 'ipv6_kernel_rollback';
            [$rc,$out,$err] = priv('ipv6-control', null, $isRollback ? ['rollback'] : ['confirm', $remote]);
            audit('ipv6 kernel ' . ($isRollback ? 'rollback' : 'confirm') . ' rc=' . $rc);
            flash($rc === 0 ? ($isRollback ? 'Ripristino IPv6 richiesto: ' : 'Modifica IPv6 confermata: ') . trim($out) : 'Operazione IPv6 non riuscita: ' . herr($out . $err), $rc === 0 ? 'ok' : 'err');
            break;
        }
        case 'v6_save': {
            $S = S_get(); $V = v6_def(); $err = false;
            $postedSettings=$_POST['_settings_rev']??null;$actualSettings=$GLOBALS['_settings_read_sha']??null;
            if(!is_string($postedSettings)||!is_string($actualSettings)||!hash_equals($actualSettings,$postedSettings)){flash('Impostazioni cambiate o modulo IPv6 obsoleto: ricaricare.','err');break;}
            foreach(['mode','lan_if','wan_if','lan_prefix','ssh_port','ports','wg_prefix','wg_if','wg_port','cs_sets','wg_profiles6','acl6_schedule','time_gate6','_form_complete','rev6'] as $key)if(!isset($_POST[$key])||!is_string($_POST[$key])){$err=true;break;}
            foreach(['icmp','dhcp6','ssh','log','crowdsec','bogon','ssh_rl','wg_on','wg_input','wg_lan','wg_internet','wg_profiles6_enabled','wg_profiles6_disable_confirm','wg_lan_to_vpn'] as $key)if(isset($_POST[$key])&&$_POST[$key]!=='1')$err=true;
            if($err||$_POST['_form_complete']!=='1'||!preg_match('/^[a-f0-9]{64}$/D',$_POST['rev6'])||!in_array($_POST['mode'],['host','router'],true)){flash('Modulo IPv6 incompleto o non valido: nessuna modifica.','err');break;}
            $V['acl6_schedule']=trim($_POST['acl6_schedule']);
            $V['time_gate6']=trim($_POST['time_gate6']);
            $V['wg_profiles6']=$_POST['wg_profiles6'];$V['wg_profiles6_enabled']=(isset($_POST['wg_profiles6_enabled'])||iptm_wg_profiles4_enabled($S))?1:0;
            if(!empty($V['wg_profiles6'])&&!$V['wg_profiles6_enabled']){flash('Attivare i profili IPv6 oppure rimuoverli prima di disattivare.','err');break;}
            $prevV=array_replace(v6_def(),is_array($S['v6']??null)?$S['v6']:[]);
            if(($prevV['time_gate6']??'')!==''&&$prevV['time_gate6']!==$V['time_gate6']&&($_POST['time_gate6_confirm']??null)!=='1'){flash('Confermare modifica dei limiti temporali IPv6.','err');break;}
            if(($prevV['acl6_schedule']??'')!==''&&$prevV['acl6_schedule']!==$V['acl6_schedule']&&($_POST['acl6_change_confirm']??null)!=='1'){flash('Confermare la modifica delle restrizioni temporali IPv6.','err');break;}
            if(iptm_wg6_required($prevV,[])&&!$V['wg_profiles6_enabled']&&$V['wg_profiles6']===''&&($_POST['wg_profiles6_disable_confirm']??'')!=='1'){flash('Confermare esplicitamente la disattivazione delle restrizioni IPv6.','err');break;}

            foreach (['mode' => ['host', 'router']] as $k => $l) $V[$k] = in_array($_POST[$k] ?? '', $l, true) ? $_POST[$k] : 'host';
            foreach (['lan_if', 'wan_if'] as $k) { $V[$k] = trim((string)($_POST[$k] ?? '')); if (!v_ok('if', $V[$k])) $err = true; }
            $V['lan_prefix'] = preg_replace('/\s+/', '', (string)($_POST['lan_prefix'] ?? '')); if (!v6_prefixes_ok($V['lan_prefix'])) $err = true;
            $V['ssh_port'] = trim((string)($_POST['ssh_port'] ?? '22')); if (!v_ok('port', $V['ssh_port']) || $V['ssh_port'] === '') $err = true; $V['ports'] = trim((string)($_POST['ports'] ?? '')); if (!v_ok('ports', $V['ports'])) $err = true;
            foreach (['icmp', 'dhcp6', 'ssh', 'log', 'crowdsec', 'bogon', 'ssh_rl', 'wg_on', 'wg_input', 'wg_lan', 'wg_internet','wg_lan_to_vpn'] as $k) $V[$k] = empty($_POST[$k]) ? 0 : 1; $V['on'] = 1;
            $V['wg_prefix'] = preg_replace('/\s+/', '', (string)($_POST['wg_prefix'] ?? '')); if ($V['wg_prefix'] !== '' && !v6_prefixes_ok($V['wg_prefix'])) $err = true;
            $V['wg_if'] = trim((string)($_POST['wg_if'] ?? 'wg0')); if (!v_ok('if', $V['wg_if'])) $err = true;
            $V['wg_port'] = trim((string)($_POST['wg_port'] ?? '51820')); if (!v_ok('port', $V['wg_port']) || $V['wg_port'] === '') $err = true;
            $V['cs_sets'] = preg_replace('/\s+/', '', (string)($_POST['cs_sets'] ?? '')); if (!v_ok('setlist', $V['cs_sets'])) $err = true;
            if ($err) { flash('Valori IPv6 non validi.', 'err'); break; } $V['dot_block']=(int)!empty($S['dot_block']); $V['quic_block']=(int)!empty($S['quic_block']); $S['v6'] = $V;
            $oldV6 = v6_get();
            try { $newV6=iptm_v6_preserve_managed($oldV6,v6_gen($V,(array)($S['iot_policies']??[]),(array)($S['iot_local_ports']??[]),$S),$V['wan_if']); } catch (Throwable $ex) { flash($ex->getMessage(),'err'); break; }
            try{iptm_stage_settings($S,$draftTxt,$newV6);}catch(Throwable $ex){flash('Bozza IPv6 non salvata: '.$ex->getMessage(),'err');break;}
            flash('Bozza IPv6 generata.'); break;
        }
        case 'v6_raw': if(!is_string($_POST['txt']??null)){flash('Testo IPv6 non valido.','err');break;} if (!v6_put(str_replace("\r\n", "\n", (string)($_POST['txt'] ?? '')))) { flash('Salvataggio IPv6 fallito.', 'err'); break; } flash('Testo IPv6 salvato nella bozza.'); break;
        case 'v6_test': { if(!is_string($_POST['txt']??null)){flash('Testo IPv6 non valido.','err');break;} if (!v6_put(str_replace("\r\n", "\n", (string)($_POST['txt'] ?? '')))) { flash('Bozza IPv6 non salvata.', 'err'); break; } [$c, $o, $e] = priv('test6', v6_get()); flash($c === 0 ? '✔ Sintassi IPv6 valida.' : '✖ Errore: ' . trim($o . $e), $c === 0 ? 'ok' : 'err'); break; }
        case 'v6_apply': { if(!is_string($_POST['txt']??null)){flash('Testo IPv6 non valido.','err');break;} try { $secs = iptm_trial_seconds($_POST['secs'] ?? null); } catch (RuntimeException $e) { flash($e->getMessage(), 'err'); break; } if (!v6_put(str_replace("\r\n", "\n", (string)($_POST['txt'] ?? '')))) { flash('Bozza IPv6 non salvata.', 'err'); break; } unset($_POST['rev6']); if (apply_result(do_apply($secs, '6'))) flash('Regole IPv6 applicate in prova: verifica la rete e conferma.'); break; }
        case 'v6_write': {
            // Salvare per il boot SENZA il test rollback può tagliare fuori
            // l'IPv6 al prossimo riavvio. Usare Applica IPv6 + conferma.
            flash('Scrittura diretta di rules.v6 bloccata. Usa «Applica» dalla pagina IPv6.', 'err');
            break;
        }
        case 'v6_reset': if (!v6_reset_draft()) { flash('Impossibile scartare bozza IPv6.', 'err'); break; } flash('Bozza IPv6 scartata.'); break;
        case 'rules_compact_safe': {
            $res = rules_cleanup_apply($M, ['duplicate'], false); save_model(); audit('rules_compact_safe n=' . $res['removed']);
            flash('Compattazione conservativa della bozza: rimossi ' . (int)$res['removed'] . ' DROP incondizionati consecutivi identici fuori dai blocchi gestiti.'); $back = 'p=apply'; break;
        }
        case 'confirm': { if (iptm_health_policy_marker_read() !== null) { flash('Conferma della policy in prova solo da Sistema → Salute DietPi.', 'err'); $back='p=health'; break; } $e = confirm_pending(); flash($e ?: 'Confermato e salvato su file.', $e ? 'err' : 'ok'); break; }
        case 'revert': { if (iptm_health_policy_marker_read() !== null) { flash('Ripristino della policy in prova dalla pagina Salute DietPi.', 'err'); $back='p=health'; break; } $tx = $_POST['recovery_txid'] ?? null; if (!is_string($tx)) { flash('Ricarica la pagina prima di ripristinare.', 'err'); break; } $e = revert_pending($tx); flash($e ?: 'Ripristino firewall completato. Verifica SSH, DNS e LAN.', $e ? 'err' : 'ok'); break; }
        case 'raw_save': {
            $tx = str_replace("\r\n", "\n", (string)($_POST['txt'] ?? ''));
            if (!put_draft($tx)) throw new RuntimeException('Impossibile salvare il testo della bozza.');
            flash('Testo salvato nella bozza.');
            if (is_file(DATA_DIR . '/settings.json') && str_contains($tx, '# >>> IPTM:')) { $M3 = parse_rules($tx); regen($M3, S_get()); if (!rules_equiv(ser($M3), $tx)) flash('⚠ Hai modificato blocchi generati dalle impostazioni: al prossimo «Salva» delle pagine di impostazioni verranno rigenerati e le tue modifiche andranno perse. Per regole tue usa righe fuori dai blocchi «# >>> IPTM».', 'err'); }
            break;
        }
        case 'draft_reset': @unlink(DATA_DIR . '/draft.rules'); flash('Bozza scartata: ricaricato il file attuale.'); break;
        case 'fw_restore_saved': {
            [$c, $o, $e] = priv('fw-heal', null, ['force']); audit('fw_restore_saved rc=' . $c);
            flash($c === 0 ? 'Firewall ripristinato dalle regole salvate. ' . trim($o) : 'Ripristino non riuscito: ' . trim($o . $e), $c === 0 ? 'ok' : 'err'); $back = 'p=apply'; break;
        }
        case 'manual_convert_exact_all': {
            global $M, $draftTxt;
            $S = S_get();
            $A = manual_analyze($M, $S);
            $sel = [];
            $names = [];
            foreach ($A['rules'] as $k => $r) {
                if (($r['cat'] ?? '') === 'option' && !empty($r['exact'])) $sel[] = $k;
                if (($r['cat'] ?? '') === 'clean') $sel[] = $k;
            }
            foreach ($A['opts'] ?? [] as $k => $o) $sel[] = $k;
            foreach ($A['groups'] ?? [] as $k => $g) {
                if (!empty($g['exact'])) { $sel[] = $k; $names[$k] = $g['name'] ?? $k; }
            }
            $sel = array_values(array_unique($sel));
            if (!$sel) { flash('Nessuna voce esatta convertibile in questo passaggio', 'err'); $back = 'p=manual'; break; }
            $rep = manual_apply($M, $S, $A, $sel, $names, false);
            if (empty($rep['ok'])) {
                flash($rep['msg'] ?? 'Conversione fallita', 'err');
                $back = 'p=manual'; break;
            }
            iptm_stage_settings($S,ser($M));$rev=hash('sha256',ser($M));
            $draftTxt = ser($M);
            flash($rep['msg'] . ' Ricarica per analizzare il resto.');
            $back = 'p=manual'; break;
        }
case 'manual_convert': {
            $S = S_get(); $A = manual_analyze($M, $S);
            $r = manual_apply($M, $S, $A, array_map('strval', (array)($_POST['sel'] ?? [])), array_map('strval', (array)($_POST['cname'] ?? [])), !empty($_POST['force']));
            if ($r['ok']) audit('regole manuali convertite: ' . $r['msg']);
            flash($r['msg'], $r['ok'] && $r['same'] ? 'ok' : 'err'); $back = 'p=manual'; break;
        }
        case 'copt_toggle': case 'copt_delete': case 'copt_unmanage': {
            $S = S_get(); $id = (string)($_POST['id'] ?? ''); $k = null; $back = 'p=manual';
            foreach ($S['custom_opts'] ?? [] as $n => $c) if (($c['id'] ?? '') === $id) $k = $n;
            if ($k === null) { flash('Opzione non trovata.', 'err'); break; }
            $co = $S['custom_opts'][$k];
            if ($a === 'copt_toggle') $S['custom_opts'][$k]['on'] = empty($co['on']) ? 1 : 0; else unset($S['custom_opts'][$k]);
            $S['custom_opts'] = array_values($S['custom_opts']); $w = regen($M, $S);
            if ($a === 'copt_unmanage') {   // le regole tornano manuali, nella posizione che l'opzione aveva
                $by = []; foreach ($co['rules'] ?? [] as $cr) if (isset(BUILTIN[$cr['t'] ?? '']) && lint_rule((string)$cr['r'])) $by[$cr['t'] . '|' . rchain($cr['r'])][] = ['t' => 'rule', 'r' => $cr['r'], 'on' => true];
                foreach ($by as $kk => $blk) { [$t, $c] = explode('|', $kk, 2); ensure_table($M, $t); ensure_chain($M, $t, $c); $ti = tb($M, $t); $at = out_of_region($M[$ti]['items'], anchor_index($M[$ti]['items'], $c, (string)($co['an'] ?? 'end'))); array_splice($M[$ti]['items'], $at, 0, $blk); }
            }
            iptm_stage_settings($S,ser($M));$rev=hash('sha256',ser($M)); audit($a . ' ' . ($co['name'] ?? $id));
            flash(['copt_toggle' => 'Opzione «' . ($co['name'] ?? '') . '» ' . (empty($co['on']) ? 'attivata' : 'disattivata') . ' nella bozza.', 'copt_delete' => 'Opzione eliminata (le sue regole non sono più nella bozza).', 'copt_unmanage' => 'Opzione sciolta: le regole sono tornate manuali.'][$a] . ($w ? ' Avvisi: ' . implode('; ', $w) : '')); break;
        }
        case 'copt_add': {
            $S = S_get(); $back = 'p=manual'; $rules = []; $bad = [];
            foreach (preg_split('/\R/', trim((string)($_POST['rules'] ?? ''))) as $ln) {
                $ln = trim($ln); if ($ln === '' || $ln[0] === '#') continue;
                if (preg_match('/^(filter|nat|mangle|raw|security)\s+(-A .*)$/D', $ln, $m)) { $t = $m[1]; $r = $m[2]; } elseif (str_starts_with($ln, '-A ')) { $t = 'filter'; $r = $ln; } else { $bad[] = $ln; continue; }
                if (lint_rule($r) && !preg_match('/[;`$|&<>\\\\]/', $r)) $rules[] = ['t' => $t, 'r' => $r]; else $bad[] = $ln;
            }
            if (!$rules || count($rules) > 200) { flash('Inserisci da 1 a 200 regole, una per riga, nel formato «-A INPUT ...» oppure «nat -A PREROUTING ...».' . ($bad ? ' Non valide: ' . implode(' | ', array_slice($bad, 0, 3)) : ''), 'err'); break; }
            if ($bad) { flash('Righe non valide: ' . implode(' | ', array_slice($bad, 0, 3)) . '. Nulla è stato creato.', 'err'); break; }
            $S = copt_add($S, (string)($_POST['name'] ?? ''), (string)($_POST['an'] ?? 'end'), $rules, (string)($_POST['desc'] ?? ''));
            $w = regen($M, $S); iptm_stage_settings($S,ser($M));$rev=hash('sha256',ser($M)); audit('copt_add ' . end($S['custom_opts'])['name']);
            flash('Opzione personalizzata creata (' . count($rules) . ' regole). Applica la bozza per attivarla nel firewall.' . ($w ? ' Avvisi: ' . implode('; ', $w) : '')); break;
        }
        case 'rules_verify': {
            $report = [];
            if (($setError=ipsets_prepare())!=='') { flash($setError,'err'); break; }
            [$c, $o, $e] = priv('test', $draftTxt);
            $report[] = ['Sintassi bozza', $c === 0 ? 'ok' : 'err', $c === 0 ? 'iptables-restore --test OK' : trim($o . $e)];
            [$c2, $chk] = priv('rules-check');
            $liveN = $fileN = '?';
            foreach (explode("\n", trim($chk)) as $l) {
                if (str_starts_with($l, 'live_rules ')) $liveN = substr($l, 11);
                if (str_starts_with($l, 'file_rules ')) $fileN = substr($l, 11);
            }
            $report[] = ['Regole nel kernel', 'ok', $liveN . ' regole attive'];
            $report[] = ['File rules.v4', 'ok', $fileN . ' regole'];
            $undef = []; $tmiss = []; $ipv6dis = false;
            foreach (explode("
", $chk) as $l) {
                if (str_starts_with($l, 'undefined_chain ')) $undef[] = substr($l, 16);
                elseif (str_starts_with($l, 'undefined ')) $undef[] = substr($l, 10);
                elseif (str_starts_with($l, 'target_ext ') && str_ends_with($l, ' missing')) $tmiss[] = (explode(' ', $l)[1] ?? '');
                elseif (str_starts_with($l, 'ipv6 disabled')) $ipv6dis = true;
            }
            $builtinTg = ['NOTRACK','SYNPROXY','TARPIT','ACCEPT','DROP','REJECT','RETURN','LOG','DNAT','SNAT','MASQUERADE','REDIRECT','CT','TCPMSS','MARK','SET','NFQUEUE'];
            $undef = array_values(array_filter($undef, fn($x) => $x !== '' && !in_array(strtoupper($x), $builtinTg, true)));
            $report[] = ['Catene riferite', $undef ? 'err' : 'ok', $undef ? ('non definite: ' . implode(', ', array_slice($undef, 0, 8))) : 'tutte definite'];
            if ($tmiss) {
                $hint = [];
                if (in_array('TARPIT', $tmiss, true)) $hint[] = 'TARPIT: installa xtables-addons';
                if (in_array('SYNPROXY', $tmiss, true)) $hint[] = 'SYNPROXY: modulo xt_SYNPROXY';
                if (in_array('NOTRACK', $tmiss, true)) $hint[] = 'NOTRACK: tabella raw/xt_CT';
                $report[] = ['Target estensione', 'warn', implode(', ', $tmiss) . ($hint ? ' — ' . implode('; ', $hint) : '')];
            }
            [, $st] = priv('selftest');
            $fails = array_values(array_filter(explode("\n", trim($st)), fn($l) => str_starts_with($l, 'FAIL')));
            $report[] = ['Connettivita', $fails ? 'err' : 'ok', $fails ? implode('; ', $fails) : 'gateway/DNS/TCP OK'];
            preg_match_all('/\s-m\s+([A-Za-z0-9_]+)/', $draftTxt, $mm);
            $mods = array_values(array_unique($mm[1] ?? []));
            $args = array_map(fn($x) => 'm:' . $x, array_slice($mods, 0, 30));
            [, $co] = priv('compat', null, $args);
            $miss = []; $info = [];
            foreach (explode("
", $co) as $l) {
                $l = trim($l);
                if (!str_contains($l, ' missing')) continue;
                if (str_starts_with($l, 'table6 ')) {
                    $info[] = !empty($ipv6dis) ? 'IPv6 disabilitato sul sistema' : ($l . ' (solo se usi regole IPv6)');
                } else $miss[] = $l;
            }
            $report[] = ['Moduli kernel', $miss ? 'warn' : 'ok', $miss ? implode('; ', array_slice($miss, 0, 6)) : ('match usati disponibili' . ($info ? ' · ' . implode('; ', $info) : ''))];
            $_SESSION['rules_verify'] = ['report' => $report, 'raw' => $chk, 'self' => $st];
            $bad = count(array_filter($report, fn($r) => $r[1] === 'err'));
            flash($bad ? "Verifica completata con $bad errori: vedi il report sotto." : 'Verifica completata: nessun errore critico.', $bad ? 'err' : 'ok');
            $back = 'p=apply'; break;
        }
        case 'save_file':
            // Legacy POST remains recognized but cannot bypass a protected trial.
            flash('Salvataggio permanente consentito soltanto dopo Applica in prova e Conferma. Nessuna modifica eseguita.', 'err');
            $back='p=apply'; break;
        case 'apply':
            try { $secs = iptm_trial_seconds($_POST['secs'] ?? null); } catch (RuntimeException $e) { flash($e->getMessage(), 'err'); break; }
            if (apply_result(do_apply($secs, '4', false, true))) flash('Regole applicate in prova: verifica la rete e conferma.');
            $back = 'p=apply'; break;
    
}
