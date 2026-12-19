<?php
/** Bounded read-only diagnostics; no direct access to logs or service configuration. */
function iptm_diag_call(string $op,int $timeout=25): array {
    [$rc,$out,$err]=run([BIN_SUDO,'-n',HELPER,'diag',$op],null,$timeout,1048576);
    $j=$rc===0?json_decode($out,true):null;
    if(!is_array($j)||($j['ok']??false)!==true)return ['ok'=>false,'error'=>substr(herr($out.$err),0,180)];
    return $j;
}
function iptm_diag_render_incidents(array $inc): void {
    iptm_view_start('Eventi degli ultimi 7 giorni','Il journal dei servizi monitorati è una fonte parziale. Password, token, IP e MAC sono oscurati dal backend.');
    $days=iptm_view_rows($inc['days']??[]);
    echo '<p>'.(int)($inc['count']??0).' eventi · '.count($days).' giorni · fonte: '.iptm_view_text($inc['source']??null).'</p>';
    if(!$days)echo '<p>Nessun evento restituito: il journal potrebbe non essere disponibile.</p>';
    foreach($days as $day){
        echo '<details><summary>'.iptm_view_text($day['date']??null).' · '.(int)($day['total']??0).' occorrenze</summary>';
        $rows=[];foreach(iptm_view_rows($day['entries']??[]) as $entry)$rows[]=[$entry['count']??null,$entry['id']??null,$entry['example']??null,$entry['source']??null];
        iptm_view_table(['Numero','Identificatore','Esempio redatto','Fonte'],$rows,'Eventi della giornata');echo '</details>';
    }
    echo '<p><a class="btn s" href="?p=diag&amp;diag_export=1">Esporta dump JSON</a></p>';iptm_view_end();
}
function iptm_diag_render_trial(array $state): void {
    iptm_view_start('Simulazione di manutenzione','Schema e combinazioni in memoria, preflight in sola lettura o parser in namespace temporaneo. Non simula il traffico reale né il rollback live.');
    iptm_view_form('diag','diag_manage',['diag_op'=>'start']);
    echo '<label for="iptm-diag-level">Livello di verifica</label><select id="iptm-diag-level" name="diag_level" required><option value="schema">1 · Schema</option><option value="preflight" selected>2 · Preflight reale (sola lettura e iptables --test)</option><option value="isolated">3 · Namespace temporaneo, se disponibile</option></select><label><input type="checkbox" name="diag_network" value="1"> Includi opzioni a rischio rete, bozze MAC/IPv4/IPv6 e interfacce reali (non applica regole; le query DNS locali possono aggiornare la cache).</label>';
    iptm_view_submit('Avvia diagnostica');
    $pct=min(100,max(0,(int)($state['progress']??0)));$last=(array)($state['run']??[]);
    echo '<p id="iptm-diag-status" role="status">'.iptm_view_text($state['status']??'idle').' · '.iptm_view_text($state['message']??'','').'</p><label for="iptm-diag-progress">Avanzamento</label><progress id="iptm-diag-progress" value="'.$pct.'" max="100" style="width:100%">'.$pct.'%</progress><p id="iptm-diag-pct">'.$pct.'%</p><p id="iptm-diag-summary">Risultati: '.(int)($last['passed']??0).' passati · '.(int)($last['warning']??0).' avvisi · '.(int)($last['unknown']??0).' non verificabili · '.(int)($last['failed']??0).' falliti · '.(int)($last['skipped']??0).' esclusi</p>';
    echo '<details id="iptm-diag-combinations" open><summary>Compatibilità fra funzioni · coppie e terne</summary><div id="iptm-diag-combo-results">';
    $n=0;foreach(iptm_view_rows($last['results']??[]) as $item){if(!str_starts_with((string)($item['option']??''),'combo:'))continue;$n++;echo '<details><summary>'.iptm_view_text($item['option']??null).' · '.iptm_view_text($item['result']??'unknown').'</summary><p>'.iptm_view_text($item['detail']??null).'</p></details>';}
    if(!$n)echo '<p>Avvia il preflight per ottenere una verifica combinatoria.</p>';
    echo '</div></details><details id="iptm-diag-run"><summary>Ultimo report completo</summary><pre id="iptm-diag-report">'.iptm_view_json($state['run']??[]).'</pre></details>';iptm_view_end();
}
function pg_diag(): void {
    if(($_SESSION['role']??'viewer')!=='admin'){iptm_view_error('Diagnostica riservata agli amministratori.');return;}
    echo '<p>'.iptm_view_link('advisor','Apri Analisi intelligente IPTM').'</p>';
    $j=iptm_diag_call('snapshot',40);
    if(empty($j['ok'])){iptm_view_error('Diagnostica non disponibile: '.(string)($j['error']??'helper'));return;}
    iptm_diag_render_trial((array)($j['state']??[]));
    iptm_diag_render_incidents((array)($j['incidents']??[]));
    iptm_view_start('Sistema e cronologia');
    echo '<details><summary>Dump diagnostico redatto</summary><pre>'.iptm_view_json($j['system']??[]).'</pre></details>';
    $rows=[];foreach(iptm_view_rows($j['runs']??[]) as $r)$rows[]=[$r['started']??null,$r['status']??null,$r['passed']??null,$r['warning']??null,$r['unknown']??null,$r['failed']??null,$r['skipped']??null];
    iptm_view_table(['Avvio','Stato','Passati','Avvisi','Non verificati','Falliti','Esclusi'],$rows,'Simulazioni precedenti');
    iptm_view_form('diag','diag_manage',['diag_op'=>'clear']);iptm_view_submit('Pulisci solo i report IPTM','d');
    echo '<p class="mut">Non cancella journal di sistema, log PHP o informazioni di altri programmi.</p>';iptm_view_end();
}

/** Dedicated local management panel: independent of provider and always discoverable. */
function iptm_advisor_local_panel(array $j,bool $active,bool $aiActive,bool $downloadActive,bool $uploadPending): void {
    $local=(array)($j['local']??[]);$models=iptm_view_rows($local['models']??[]);$runtime=!empty($local['runtime']);$running=!empty($local['active']);$bundled=$local['bundled']??null;
    $ram=$j['hardware']['available_mb']??null;$ready=is_numeric($ram)&&(int)$ram>=768;
    $busy=$active||$aiActive||$downloadActive||$uploadPending||$running;
    $launchable=array_values(array_filter($models,static fn($model)=>($model['header_valid']??false)===true));
    $disabled=$busy?' disabled':'';
    echo '<div id="advisor-models"></div>';
    iptm_view_start('Gestione motore locale — Atom N450','Facoltativo: Genietto funziona senza modelli. Per usare un modello locale: 1. Installa il motore Atom. 2. Aggiungi un modello. 3. Avvialo. Disponibile anche con Genietto nativo o un servizio esterno.');
    echo '<p><strong>Binario:</strong> '.($runtime?'installato':'non installato').' · <strong>Modelli:</strong> '.count($models).' · <strong>Servizio:</strong> '.($running?'attivo':'arrestato').' · <strong>RAM disponibile:</strong> '.(is_numeric($ram)?(int)$ram.' MiB':'non verificata').'</p><p><a class="btn s" href="?p=advisor#advisor-models">Aggiorna stato</a></p>';
    if($busy){$why=[];if($active)$why[]='osservazione attiva';if($aiActive)$why[]='richiesta IA attiva';if($downloadActive)$why[]='download attivo';if($uploadPending)$why[]='upload incompleto';if($running)$why[]='motore locale attivo';echo '<p class="msg warn" role="status">Operazioni di installazione e importazione sospese: '.h(implode(', ',$why)).'. I controlli restano visibili. Arresta o annulla le attività indicate.</p>';}
    if($active){iptm_view_form('advisor','advisor_manage',['advisor_op'=>'stop']);iptm_view_submit('Ferma osservazione','d');}
    if($aiActive){iptm_view_form('advisor','advisor_manage',['advisor_op'=>'infer-stop']);echo '<label><input type="checkbox" name="confirm" value="1" required> Confermo interruzione richiesta IA.</label>';iptm_view_submit('Interrompi richiesta IA','d');}
    if($running){iptm_view_form('advisor','advisor_manage',['advisor_op'=>'local-stop']);echo '<fieldset'.($aiActive?' disabled':'').'><label><input type="checkbox" name="confirm" value="1" required> Confermo arresto del motore.</label>';echo '<button type="submit" class="d">Arresta motore locale</button></fieldset></form>';}
    if($downloadActive){iptm_view_form('advisor','advisor_manage',['advisor_op'=>'download-stop']);echo '<label><input type="checkbox" name="confirm" value="1" required> Confermo interruzione download.</label>';iptm_view_submit('Interrompi download','d');}
    if($uploadPending){iptm_view_form('advisor','advisor_manage',['advisor_op'=>'upload-cancel']);echo '<label><input type="checkbox" name="confirm" value="1" required> Confermo annullamento upload incompleto; non rimuove i file installati.</label>';iptm_view_submit('Annulla upload incompleto','d');}
    echo '<h3>1. Installa o cambia il motore</h3>';
    if(is_array($bundled)){
        echo '<p>Binario Atom incluso: '.h((string)$bundled['size_mb']).' MiB. Compatibile con il profilo senza AVX/AVX2 già collaudato in emulazione.</p>';
        iptm_view_form('advisor','advisor_manage',['advisor_op'=>'local-install-bundled']);echo '<fieldset'.$disabled.'><label><input type="checkbox" name="confirm" value="1" required> Confermo installazione o sostituzione del binario (i modelli rimangono).</label><button type="submit" class="g">'.($runtime?'Ripristina binario Atom incluso':'Installa binario Atom incluso').'</button></fieldset></form>';
    }else echo '<p class="msg warn">Binario incluso non disponibile o non protetto. Installa lo ZIP completo Atom oppure importa un binario compatibile da fonte fidata.</p>';
    iptm_view_form('advisor','advisor_manage',['advisor_op'=>'upload-begin','advisor_json'=>'1','upload_kind'=>'runtime','local_model'=>'llama-server'],true);
    echo '<fieldset'.$disabled.'><legend>Carica un altro binario llama-server</legend><div id="advisor-runtime-upload" data-advisor-upload="runtime"><p>File ELF Linux amd64, massimo 128 MiB, compatibile con le opzioni del server IPTM e con la CPU. Non usare eseguibili Windows, archivi o binari AVX. Il file non viene eseguito durante l’importazione; il digest verifica l’integrità, non l’affidabilità del produttore. Usa solo binari fidati.</p><label for="advisor-runtime-file">Binario dal computer</label><input id="advisor-runtime-file" type="file" required><label for="advisor-runtime-sha">SHA-256 atteso da fonte fidata (facoltativo)</label><input id="advisor-runtime-sha" name="sha256" minlength="64" maxlength="64" pattern="[A-Fa-f0-9]{64}"><label><input type="checkbox" name="confirm" value="1" required> Confermo la provenienza fidata e la sostituzione del binario installato.</label><progress max="100" value="0" hidden aria-label="Avanzamento caricamento binario"></progress><p role="status">Il caricamento avviene a blocchi; non chiudere la pagina.</p></div><button type="submit" class="g">Carica e sostituisci binario</button></fieldset></form>';
    echo '<h3>2. Aggiungi un modello</h3><p>Puoi scaricare un modello consigliato anche prima di installare il binario. Nessun avvio automatico.</p>';
    if(is_array($bundled)){
        iptm_view_form('advisor','advisor_manage',['advisor_op'=>'local-prepare','local_model'=>'smollm2-135m-q4km']);echo '<fieldset'.$disabled.'><label><input type="checkbox" name="confirm" value="1" required> Autorizzo installazione del runtime incluso se mancante e download Q4_K_M (101 MiB; sostituisce un eventuale modello omonimo).</label><button type="submit" class="g">Prepara modello consigliato in un clic</button></fieldset></form>';
    }
    echo '<noscript><p class="msg warn">Per caricare file dal browser è necessario JavaScript. Catalogo e installazione del binario incluso funzionano anche senza JavaScript.</p></noscript>';

    $dl=(array)($j['download']??[]);echo '<p>Download: '.h($dl['status']??'non avviato').' · '.h($dl['model']??'').'</p>';if(!empty($dl['diagnostic']))echo '<p class="msg warn">'.h($dl['diagnostic']).'</p>';
    iptm_view_form('advisor','advisor_manage',['advisor_op'=>'download-start']);echo '<fieldset'.$disabled.'><legend>Catalogo modelli consigliati</legend><label for="catalog-model">Scegli un modello</label><select id="catalog-model" name="local_model"><option value="smollm2-135m-q4km">SmolLM2 135M Q4_K_M — 101 MiB, collaudato</option><option value="smollm2-135m-q5km">SmolLM2 135M Q5_K_M — 107 MiB, da collaudare</option></select><label><input type="checkbox" name="confirm" value="1" required> Autorizzo download HTTPS verificato e sostituzione di un eventuale modello omonimo.</label><button type="submit" class="g">Scarica modello selezionato</button></fieldset></form>';
    iptm_view_form('advisor','advisor_manage',['advisor_op'=>'upload-begin','advisor_json'=>'1','upload_kind'=>'model'],true);
    echo '<fieldset'.$disabled.'><legend>Carica un modello GGUF già scaricato</legend><div id="advisor-upload" data-advisor-upload="model"><label for="advisor-upload-file">File GGUF dal computer (massimo 256 MiB)</label><input id="advisor-upload-file" type="file" accept=".gguf" required><label for="advisor-upload-name">Nome del modello (proposto dal file, modificabile)</label><input id="advisor-upload-name" name="local_model" maxlength="48" pattern="[A-Za-z0-9][A-Za-z0-9_-]{0,47}" required><label for="advisor-upload-sha">SHA-256 atteso da fonte fidata (facoltativo)</label><input id="advisor-upload-sha" name="sha256" minlength="64" maxlength="64" pattern="[A-Fa-f0-9]{64}"><p class="mut">Se lasci vuoto il campo, IPTM calcola il digest del file ricevuto; non verifica la provenienza. Per i modelli di catalogo vale sempre il digest preimpostato.</p><label><input type="checkbox" name="confirm" value="1" required> Confermo provenienza fidata e sostituzione di un eventuale modello omonimo.</label><progress id="advisor-upload-progress" max="100" value="0" hidden aria-label="Avanzamento caricamento modello"></progress><p id="advisor-upload-status" role="status">Il caricamento avviene a blocchi; non chiudere la pagina.</p></div><button type="submit" class="g">Carica modello GGUF</button></fieldset></form>';
    iptm_view_form('advisor','advisor_manage',['advisor_op'=>'download-custom']);echo '<fieldset'.$disabled.'><legend>Scarica un altro GGUF da Hugging Face</legend><label for="custom-model-name">Nome breve</label><input id="custom-model-name" name="local_model" maxlength="48" pattern="[A-Za-z0-9][A-Za-z0-9_-]{0,47}" required><label for="custom-model-url">Link diretto GGUF (con /resolve/)</label><input id="custom-model-url" name="model_url" type="url" maxlength="1024" required><label for="custom-model-sha">SHA-256 del distributore (facoltativo)</label><input id="custom-model-sha" name="sha256" minlength="64" maxlength="64" pattern="[A-Fa-f0-9]{64}"><label><input type="checkbox" name="confirm" value="1" required> Autorizzo download (massimo 128 MiB) e sostituzione omonimo.</label><button type="submit" class="g">Scarica altro modello</button></fieldset></form>';
    echo '<h3>3. Scegli e avvia un modello installato</h3>';
    if($models){$rows=[];foreach($models as $model)$rows[]=[$model['id']??'',($model['size_mb']??'').' MiB',($model['header_valid']??false)?'Intestazione verificata':'Non valido: rimuovi e reimporta'];iptm_view_table(['Modello','Dimensione','Verifica GGUF'],$rows,'Modelli GGUF installati');}else echo '<p>Nessun modello installato. Usa il catalogo o carica un GGUF.</p>';
    if(!$ready)echo '<p class="msg warn">Avvio sospeso: occorrono almeno 768 MiB di RAM disponibile. Puoi comunque installare runtime e modelli quando non ci sono attività IA. Il motore nativo resta disponibile.</p>';
    if(!$runtime)echo '<p>Installa prima un binario compatibile (passaggio 1).</p>';
    iptm_view_form('advisor','advisor_manage',['advisor_op'=>'local-start']);echo '<fieldset'.(($busy||!$runtime||!$launchable||!$ready)?' disabled':'').'><label for="advisor-local-model">Modello da avviare</label><select id="advisor-local-model" name="local_model">';foreach($launchable as $model)echo '<option value="'.h($model['id']).'">'.h($model['id']).'</option>';if(!$launchable)echo '<option value="">Nessun modello con intestazione valida</option>';echo '</select><label><input type="checkbox" name="confirm" value="1" required> Avvia e seleziona il modello per le richieste IA.</label><button type="submit" class="g">Avvia modello locale</button></fieldset></form>';
    iptm_view_form('advisor','advisor_manage',['advisor_op'=>'local-remove-model']);echo '<fieldset'.(($busy||!$models)?' disabled':'').'><label for="advisor-remove-model">Modello da rimuovere</label><select id="advisor-remove-model" name="local_model">';foreach($models as $model)echo '<option value="'.h($model['id']).'">'.h($model['id']).'</option>';if(!$models)echo '<option value="">Nessun modello installato</option>';echo '</select><label><input type="checkbox" name="confirm" value="1" required> Confermo eliminazione del modello selezionato.</label><button type="submit" class="d">Rimuovi modello</button></fieldset></form>';
    echo '<p class="mut">Limiti: 512 MiB RAM del motore, 1 thread, 50% di un core, 30 minuti, massimo 8 modelli e 512 MiB di archivio. Per cambiare modello arresta prima il servizio. Per altri motori non compatibili con llama-server usa <a href="#advisor-config">Configura IA</a> e il protocollo API compatibile.</p>';iptm_view_end();
}

/** Interpret the report without claiming absence of threats or a successful full audit. */
function iptm_advisor_outcome(array $r,array $coverage): array {
    $status=$r['status']??'';$n=count(iptm_view_rows($r['recommendations']??[]));
    if(in_array($status,['queued','running'],true))return ['Analisi in corso','Le proposte sono provvisorie; attendi la fine o ferma l’osservazione.','warn'];
    if($status==='')return ['Nessuna analisi avviata','Seleziona gli ambiti e avvia l’osservazione. Il motore nativo è già disponibile.',''];
    if(!in_array($status,['complete','stopped'],true))return ['Analisi non conclusa','La raccolta è fallita o è stata interrotta. Verifica le sorgenti e ripeti l’osservazione se necessario.','warn'];
    if(empty($r['samples']))return ['Nessun campione periodico acquisito','La sola fotografia iniziale, se presente, non dimostra l’esito di una raccolta. Ripeti l’osservazione.','warn'];
    if($n)return [$n.' proposte da verificare',($status==='stopped'?'Raccolta fermata anticipatamente. ':'').(empty($coverage['coverage_ok'])?'Copertura incompleta: interpreta le proposte con cautela. ':'').'Apri ogni proposta e verifica le evidenze prima di modificare la configurazione.',''];
    if(empty($coverage['coverage_ok'])||$status==='stopped')return ['Nessuna proposta, verifica incompleta','Nessuna soglia è stata superata nei dati disponibili, ma la raccolta è parziale o fermata prima della fine. Apri la copertura delle sorgenti.','warn'];
    return ['Nessuna anomalia rilevata nei campioni','Non sono emerse proposte in base alle soglie native. Non equivale a sicurezza certificata o copertura completa del traffico.',''];
}

/** Advisor is admin-only. All reports and provider responses are escaped text. */
function pg_advisor(): void {
    if(($_SESSION['role']??'viewer')!=='admin'){iptm_view_error('Analisi intelligente riservata agli amministratori.');return;}
    iptm_view_start('Analisi intelligente IPTM','Motore specializzato nativo: osservazione a campioni, statistica incrementale e proposte verificabili. Nessuna modifica automatica alle regole o alle blacklist.');
    echo '<p><a class="btn g" href="?p=rulesaudit&amp;genietto_audit=1#genietto-full-audit">Analizza e migliora il firewall</a></p>';
    $j=iptm_view_probe('advisor',['status']);
    if(empty($j['ok'])){iptm_view_error('Advisor non disponibile: '.(string)($j['error']??'helper'));
        echo '<p>Stato non verificabile: avvio, configurazione e installazioni sospesi. Puoi tentare il recupero delle attività senza modificare il firewall.</p>';
        foreach(['stop'=>'Ferma osservazione','infer-stop'=>'Interrompi richiesta IA','local-stop'=>'Arresta motore locale','download-stop'=>'Interrompi download','upload-cancel'=>'Annulla caricamento incompleto'] as $op=>$label){iptm_view_form('advisor','advisor_manage',['advisor_op'=>$op]);echo '<label><input type="checkbox" name="confirm" value="1" required> Confermo l’operazione</label>';iptm_view_submit($label,'d');}
        echo '<p><a class="btn s" href="?p=advisor">Riprova stato</a></p>';iptm_view_end();return;}
    $c=$j['config'];$r=$j['report'];$a=$j['ai'];$active=in_array($r['status']??'',['running','queued'],true);$aiActive=in_array($a['status']??'',['running','queued'],true);$downloadActive=!empty($j['download_active']);$upload=(array)($j['upload']??[]);$uploadPending=!empty($upload['status']);if($downloadActive)echo '<p class="msg warn">Download modello in corso. Per altre operazioni attendere il completamento o interrompere dal catalogo.</p>';
    if($uploadPending){
        $percent=isset($upload['size'],$upload['offset'])&&$upload['size']>0?min(100,max(0,(int)(100*$upload['offset']/$upload['size']))):0;
        echo '<p class="msg warn" role="status">Caricamento modello/runtime non concluso: '.h($upload['model']??'').' · '.$percent.'%. Se non hai un caricamento in corso in un’altra scheda, annullalo prima di aggiornare o usare altri motori.</p>';
        echo '<p><a href="#advisor-models">Vai alla gestione del caricamento</a></p>';
    }
    $coverage=(array)($j['coverage']??[]);[$outcome,$explanation,$tone]=iptm_advisor_outcome($r,$coverage);
    $status=$r['status']??'';$finished=in_array($status,['complete','stopped','error','interrupted'],true);
    echo '<div id="advisor-overview" data-refresh="'.(($active||$aiActive)?'1':'0').'" data-finished="'.($finished?'1':'0').'" role="status"><p class="mut">1. Osservazione → 2. Analisi automatica → 3. Risultati</p><h3>'.h($outcome).'</h3><p'.($tone==='warn'?' class="msg warn"':'').'>'.h($explanation).'</p><p><strong>Campioni:</strong> '.(int)($r['samples']??0).' · <strong>Proposte:</strong> '.count(iptm_view_rows($r['recommendations']??[])).' · <strong>Ambiti con campioni sufficienti:</strong> '.(int)($coverage['sampled']??0).'/'.(int)($coverage['selected']??0).'</p></div>';
    if(!empty($r['diagnostic']))echo '<p class="msg warn" role="status">'.h($r['diagnostic']).'</p>';
    echo '<p><a class="btn g" href="#advisor-results">Visualizza risultati e copertura</a> <a class="btn s" href="?p=advisor#advisor-results">Aggiorna stato</a> <a class="btn s" href="#advisor-observe">'.($active?'Osservazione in corso':'Avvia nuova osservazione').'</a></p>';
    echo '<p>Il motore nativo è già pronto. <a href="#advisor-ai">Seconda opinione IA (facoltativa)</a> · <a href="#advisor-config">Configura IA</a> · <a href="#advisor-models">Gestisci motore locale</a>.</p>';
    if($active||$aiActive)echo '<p class="mut" id="advisor-refresh-note">Aggiornamento automatico ogni minuto quando la pagina è visibile e non stai modificando un modulo. Puoi aggiornare manualmente in qualsiasi momento.</p>';
    iptm_view_end();
    $renderResults=static function() use ($r,$j,$coverage,$outcome,$explanation,$active,$aiActive,$downloadActive,$uploadPending): void {
    echo '<div id="advisor-results"></div>';
    iptm_view_start('Risultati e proposte native','Le evidenze indicano controlli da eseguire, non autorizzazioni da applicare alla cieca. Ogni modifica passa dal normale salvataggio, rigenerazione, trial e rollback di IPTM.');
    echo '<h3>'.h($outcome).'</h3><p>'.h($explanation).'</p><details><summary>Come vengono generate le proposte?</summary><p>Genietto, il motore nativo, combina soglie, un profilo statistico appreso durante la sessione e correlazioni tra campioni contemporanei. Distingue eventi sporadici da sequenze persistenti; le sorgenti assenti interrompono la sequenza e non sono considerate normali. Il profilo non viene modificato da picchi anomali. Le proposte non sono prove di causalità né regole da applicare automaticamente.</p></details>';
    $memory=(array)($j['native_memory']??[]);$memoryToken=(string)($memory['token']??'');$memoryBusy=$active||$aiActive||$downloadActive||$uploadPending;
    echo '<details><summary>Memoria Genietto — '.(int)($memory['sessions']??0).' sessioni</summary><p>Memorizza solo esiti statistici e valutazioni, non IP, MAC, traffico o credenziali. Conservazione massima 32 sessioni e 90 giorni; i dati scaduti vengono esclusi dai confronti. Nessun blocco automatico.</p>';
    if(!$memoryBusy&&$memoryToken!==''&&empty($memory['saved'])){iptm_view_form('advisor','advisor_manage',['advisor_op'=>'native-memory','memory_action'=>'save','memory_token'=>$memoryToken]);iptm_view_submit('Memorizza risultati');}
    elseif(!empty($memory['saved']))echo '<p>Risultati già memorizzati.</p>';
    if(!$memoryBusy&&!empty($memory['sessions'])){iptm_view_form('advisor','advisor_manage',['advisor_op'=>'native-memory','memory_action'=>'reset']);echo '<label><input type="checkbox" name="confirm" value="1" required> Confermo azzeramento della memoria Genietto.</label>';iptm_view_submit('Azzera memoria','d');}echo '</details>';
    if(!empty($memory['comparison'])){
        $comparisonLabels=['dns_conntrack'=>'DNS e Conntrack','resource_joint'=>'Memoria e Conntrack','qos_flow'=>'QoS e flussi','dns_persistent'=>'DNS persistente','flow_shift'=>'Profilo connessioni'];
        $comparisonStates=['unchanged'=>'Esito invariato','improved'=>'Condizione non più rilevata','worsened'=>'Condizione ora rilevata'];
        echo '<details><summary>Confronto con ultima sessione salvata precedente</summary><p>Solo ambiti con evidenze sufficienti in entrambi i rapporti. Differenze di carico, durata o configurazione possono spiegare il risultato; non è una prova di efficacia dell’intervento.</p>';
        $rows=[];foreach($memory['comparison'] as $key=>$value)$rows[]=[$comparisonLabels[$key]??$key,$comparisonStates[$value]??'Non confrontabile'];
        iptm_view_table(['Condizione','Confronto'],$rows,'Confronto osservazioni');echo '</details>';
    }
    $proposals=iptm_view_rows($r['recommendations']??[]);usort($proposals,static fn($x,$y)=>(['alta'=>0,'media'=>1,'bassa'=>2][$x['confidence']??'']??3)<=>(['alta'=>0,'media'=>1,'bassa'=>2][$y['confidence']??'']??3));
    foreach($proposals as $item){
        echo '<article class="card"><h3>'.h($item['title']??'').'</h3><p>Confidenza dell’evidenza (non gravità): '.h($item['confidence']??'').'</p><p><strong>Evidenza:</strong> '.h($item['evidence']??'').'</p><p><strong>Proposta:</strong> '.h($item['action']??'').'</p>';
        $signal=$item['signal']??'';$history=$memory['history'][$signal]??[];
        if(!empty($history['sessions']))echo '<p><strong>Memoria:</strong> rilevato in '.(int)$history['observed'].' di '.(int)$history['sessions'].' sessioni precedenti con campioni sufficienti. Valutazioni: '.(int)$history['useful'].' utili, '.(int)$history['not_useful'].' non utili. Non modifica la confidenza tecnica.</p>';
        if(($memory['priority'][$signal]??false)===true)echo '<p><strong>Priorità di verifica:</strong> evidenza ricorrente nelle sessioni memorizzate. Nessuna modifica automatica.</p>';
        if(!$memoryBusy&&$memoryToken!==''&&in_array($signal,['dns_conntrack','resource_joint','qos_flow','dns_persistent','flow_shift'],true)){
            $rating=$memory['feedback'][$signal]??'';
            if($rating!=='')echo '<p>Valutazione salvata: '.($rating==='useful'?'utile':'non utile').'</p>';
            foreach(['useful'=>'Utile','not_useful'=>'Non utile'] as $value=>$label){iptm_view_form('advisor','advisor_manage',['advisor_op'=>'native-memory','memory_action'=>'feedback','memory_token'=>$memoryToken,'memory_signal'=>$signal,'memory_rating'=>$value]);iptm_view_submit($label,'s');}
        }
        $route=$item['route']??'';if(in_array($route,['vpn','zones','operations','dns','health','conns','sqm','security','rulesaudit'],true))echo iptm_view_link($route,'Verifica la configurazione (nessuna modifica automatica)');elseif($route==='qos')echo iptm_view_link('sqm','Apri configurazione QoS');echo '</article>';
    }
    if(!empty($coverage['selected'])){
        $areaLabels=['firewall'=>'Firewall','vpn'=>'VPN','iot'=>'IoT','docker'=>'Docker','dns'=>'DNS','qos'=>'QoS','ids'=>'Suricata','resources'=>'Risorse'];
        $stateLabels=['sampled'=>'Campioni disponibili','partial'=>'Copertura parziale','missing'=>'Nessuna evidenza','unknown'=>'Non misurato','not_selected'=>'Non selezionato'];
        $rows=[];foreach(iptm_view_rows($coverage['areas']??[]) as $v){$area=$v['area']??'';$state=$v['state']??'unknown';$details=[];foreach(iptm_view_rows($v['sources']??[]) as $source)$details[]=($source['name']??'').': '.(int)($source['samples']??0).' validi, '.(int)($source['unavailable']??0).' non riusciti ('.($stateLabels[$source['state']??'unknown']??'Non verificato').')';$rows[]=[$areaLabels[$area]??$area,$stateLabels[$state]??'Non verificato',implode('; ',$details)?:'—'];}
        echo '<details'.(empty($coverage['coverage_ok'])?' open':'').'><summary>Copertura per ambito: cosa è stato realmente osservato</summary><p>Non sono voti di sicurezza. I campioni possono perdere flussi ed eventi. Un rapporto precedente senza contatori risorse è indicato come non misurato. Campioni parziali globali: '.(int)($r['partial_samples']??0).'.</p>';
        iptm_view_table(['Ambito','Copertura','Sorgenti e campioni'],$rows,'Copertura dell’osservazione');echo '</details>';
    }
    echo '<p><a class="btn s" href="#advisor-ai">Seconda opinione IA (facoltativa)</a></p><details><summary>Dettagli tecnici e simulazioni (avanzati)</summary>';
    $rows=[];foreach((array)($r['vpn_destinations']??[]) as $key=>$count){$parts=explode('|',(string)$key);if(count($parts)===4)$rows[]=[$parts[0],$parts[1],strtoupper($parts[2]),$parts[3],$count];}
    echo '<details><summary>Dettagli VPN (solo locali)</summary>';iptm_view_table(['Sorgente','Destinazione','Protocollo','Porta','Log osservati'],$rows,'Tentativi osservati; non identificano con certezza una singola app');echo '</details>';
    if(!empty($r['samples'])||!empty($r['firewall_samples'])){
        echo '<details open><summary>Copertura delle sorgenti e contatori VPN</summary>';
        $rows=[];foreach(['flow'=>'Conntrack','journal'=>'Journal kernel','firewall'=>'Fotografie firewall','qos'=>'Code QoS','ids'=>'Suricata EVE'] as $k=>$label)$rows[]=[$label,(int)($r[$k.'_samples']??0),(int)($r[$k.'_unavailable']??0)];
        iptm_view_table(['Sorgente','Campioni acquisiti','Tentativi non riusciti'],$rows,'Il conteggio non prova la completezza del traffico; zero può indicare sorgente non selezionata.');
        $rows=[];foreach((array)($r['guard_drop_delta']??[]) as $chain=>$count)$rows[]=[$chain,$count];
        iptm_view_table(['Guardia','Incremento DROP terminale osservato'],$rows,'Delta su fotografie con digest identico e contatori non decrescenti; non attribuisce i pacchetti a un dispositivo.');
        echo '<p>Intervalli confrontabili: '.(int)($r['guard_counter_intervals']??0).' · Cambi/reset osservati: '.(int)($r['guard_counter_resets']??0).'. Reset tra fotografie possono non essere rilevati.</p></details>';
    }
    if(!empty($r['guard_replay'])){
        echo '<details open><summary>Simulazione limitata delle guardie VPN (solo locale)</summary><p>Riproduce tuple osservate come ipotetici pacchetti IPv4 NEW nell’ultima fotografia delle sole guardie. RETURN non equivale a connessione consentita: NAT, blacklist, IPSet, CrowdSec, conntrack e altri filtri non sono simulati. Il risultato non prova quale regola abbia causato il log storico e può essere obsoleto.</p>';
        $rows=[];foreach(iptm_view_rows($r['guard_replay']) as $v)$rows[]=[$v['chain']??'',($v['src']??'').' → '.($v['dst']??''),strtoupper($v['proto']??'').' '.($v['port']??''),$v['logs']??0,$v['verdict']??'unknown',$v['rule']??'—',$v['reason']??''];
        iptm_view_table(['Guardia ipotizzata','Flusso','Porta','Log','Esito','Regola','Motivo'],$rows,'Massimo 24 tuple; esito unknown se non modellabile.');
        echo '<p>Fotografia: '.h(isset($r['guard_replay_at'])?date('Y-m-d H:i:s',(int)$r['guard_replay_at']):'non disponibile').'. Nessuna regola viene modificata.</p></details>';
    }
    if(!empty($r['filter_replay'])){
        echo '<details open><summary>Percorso filter IPv4 (solo locale)</summary><p>Simulazione ipotetica NEW/ORIGINAL nella fotografia più recente: segue salti, RETURN e policy INPUT/FORWARD/OUTPUT. Usa le tuple già osservate, non ricostruisce NAT in questo percorso. Le appartenenze IPSet sono campioni non atomici e possono cambiare. Può verificare campioni IPSet hash:ip/net IPv4 tramite test puntuali; riconosce l’ingresso WireGuard L3 verificato; MAC Ethernet, flag TCP, stato reale Conntrack, routing e altri sottosistemi possono restare indeterminati; al primo predicato non determinabile mostra unknown. ACCEPT non certifica la raggiungibilità. Nessuna causalità storica o modifica automatica.</p>';
        $rows=[];foreach(iptm_view_rows($r['filter_replay']) as $v)$rows[]=[$v['chain']??'',($v['src']??'').' → '.($v['dst']??''),strtoupper($v['proto']??'').' '.($v['port']??''),$v['logs']??0,$v['verdict']??'unknown',($v['at_chain']??'').' '.($v['rule']??''),implode(' / ',(array)($v['path']??[])),$v['reason']??''];
        iptm_view_table(['Catena base','Flusso','Porta','Log','Esito filter','Punto','Percorso','Motivo'],$rows,'Massimo 24 tuple, limitate ai log riconosciuti.');
        echo '<p>Fotografia: '.h(isset($r['filter_replay_at'])?date('Y-m-d H:i:s',(int)$r['filter_replay_at']):'non disponibile').'.</p></details>';
    }
    if(!empty($r['samples']))echo '<p>Analisi isolata: '.(int)($r['isolated_samples']??0).' campioni · fallimenti: '.(int)($r['isolated_unavailable']??0).' · test IPSet acquisiti nell’ultima fotografia: '.(int)($r['ipset_probe_count']??0).'.</p>';
    if(isset($r['filter_replay_reused']) && is_int($r['filter_replay_reused']))echo '<p>Simulazioni filter risparmiate nell’ultimo campione: '.max(0,min(48,$r['filter_replay_reused'])).'. Riutilizzo consultivo solo dopo verifica delle fotografie e delle evidenze attuali; non sostituisce il trial.</p>';
    if(!empty($r['draft_comparison'])){echo '<details><summary>Confronto bozza e regole attive (simulazione)</summary><p>Confronto della tabella filter su tuple ipotetiche NEW. La bozza può non contenere catene dinamiche Docker/CrowdSec; non equivale a prova di applicabilità. Test IPSet attuali riutilizzati, nessuna modifica alle liste.</p>';$rows=[];foreach(iptm_view_rows($r['draft_comparison']) as $v)$rows[]=[$v['chain']??'',($v['src']??'').' → '.($v['dst']??''),($v['proto']??'').' '.($v['port']??''),$v['live']??'unknown',$v['draft']??'unknown',$v['live_point']??'',$v['draft_point']??''];iptm_view_table(['Catena','Tupla','Porta','Attivo','Bozza','Punto attivo','Punto bozza'],$rows,'Nessuna bozza applicata.');echo '</details>';}
    if(!$active&&!$aiActive&&!$downloadActive&&!$uploadPending){echo '<details><summary>Simula pacchetto e confronta bozza (senza applicare)</summary><p>Inserisci la tupla prima di DNAT. Con AUTO (solo ingresso), lascia vuota l’uscita e indica anche la porta sorgente: Genietto interroga il routing IPv4/IPv6 attuale dopo la traduzione NAT per ciascuna fotografia, se la famiglia è disponibile. Puoi ancora dichiarare manualmente catena e interfacce. Mark e TOS iniziali ipotizzati a zero; il replay IP in ingresso modella un sottoinsieme raw/mangle (MARK, TOS e DSCP numerici). NOTRACK, CONNMARK e altri target non modellati rendono il percorso indeterminato. VRF, conntrack reale e routing futuro non sono simulati. Per OUTPUT locale non si inferiscono UID/socket o percorso iniziale: raw/mangle non banali rendono il relativo stadio indeterminato.</p>';iptm_view_form('advisor','advisor_manage',['advisor_op'=>'simulate']);echo '<label for="sim-chain">Catena filter prevista</label><select name="chain" id="sim-chain"><option value="AUTO">AUTO — routing attuale (ingresso)</option><option>FORWARD</option><option>INPUT</option><option>OUTPUT</option></select><label for="sim-proto">Protocollo</label><select name="proto" id="sim-proto"><option>tcp</option><option>udp</option></select>';foreach(['src'=>'IP sorgente (IPv4/IPv6)','dst'=>'IP destinazione originale (stessa famiglia)','port'=>'Porta destinazione','sport'=>'Porta sorgente (facoltativa)','mac'=>'MAC sorgente ipotetico (facoltativo, solo Ethernet)','in'=>'Interfaccia ingresso (vuota per OUTPUT)','out'=>'Interfaccia uscita (vuota per INPUT)'] as $k=>$label)echo '<label for="sim-'.h($k).'">'.h($label).'</label><input id="sim-'.h($k).'" name="'.h($k).'" maxlength="'.($k==='mac'?17:(in_array($k,['src','dst'],true)?45:15)).'"'.(in_array($k,['src','dst','port'],true)?' required':'').'>';echo '<label><input type="checkbox" name="confirm" value="1" required> Confermo simulazione esclusivamente di lettura.</label>';iptm_view_submit('Simula regole attive e bozza');echo '</details>';}
    if(!$active&&!$aiActive&&!$downloadActive&&!$uploadPending){
        echo '<details><summary>Confronta connessione esistente (Conntrack, entrambi i versi)</summary><p>Solo connessioni inoltrate TCP ESTABLISHED / UDP ASSURED, zona predefinita, presenti nella fotografia attuale. Inserisci la tupla originale prima di NAT e i due ingressi effettivi. Le traduzioni del binding esistente sono riutilizzate per attivo e bozza; il routing è quello attuale con mark/TOS iniziali ipotetici zero. Connmark non equivale a mark del pacchetto. Non ricostruisce connessioni locali, stati futuri, VRF, IPS o disponibilità dei servizi.</p>';
        iptm_view_form('advisor','advisor_manage',['advisor_op'=>'simulate','chain'=>'CT_EXISTING','out'=>'','mac'=>'']);
        echo '<label for="ct-proto">Protocollo</label><select name="proto" id="ct-proto"><option>tcp</option><option>udp</option></select>';
        foreach(['src'=>'IP sorgente originale','dst'=>'IP destinazione originale','sport'=>'Porta sorgente originale','port'=>'Porta destinazione originale','in'=>'Interfaccia ingresso originale','reply_in'=>'Interfaccia ingresso risposta'] as $k=>$label)echo '<label for="ct-'.h($k).'">'.h($label).'</label><input id="ct-'.h($k).'" name="'.h($k).'" maxlength="'.(in_array($k,['src','dst'],true)?45:15).'" required>';
        echo '<label><input type="checkbox" name="confirm" value="1" required> Confermo confronto consultivo, nessuna modifica a Conntrack.</label>';iptm_view_submit('Confronta connessione esistente');echo '</details>';
    }
    if(($j['simulation']['mode']??null)==='ct-existing-forward'){
        $sim=$j['simulation'];echo '<details open><summary>Ultimo confronto Conntrack (solo locale)</summary><p>Fotografia: '.h(isset($sim['updated'])?date('Y-m-d H:i:s',(int)$sim['updated']):'non disponibile').'. Connessione osservata, replay ipotetico in FORWARD, mapping NAT già esistente. ACCEPT non prova la consegna. Se la connessione scade o viene rimossa, il binding non è più valido. Per nuove connessioni usare AUTO.</p>';
        $rows=[];foreach(['live'=>'Attivo','draft'=>'Bozza'] as $side=>$label)foreach(['original'=>'Originale','reply'=>'Risposta'] as $direction=>$name){$v=$sim['stateful'][$side][$direction]??null;if(!is_array($v))continue;$rows[]=[$label,$name,$v['translated_dst']??'',(string)($v['translated_port']??''),$v['route']['out']??'',$v['filter']['verdict']??'unknown',$v['post']['verdict']??'unknown',$v['filter']['reason']??''];}
        iptm_view_table(['Fotografia','Verso','Destinazione al FILTER','Porta','Uscita ipotizzata','FILTER','Uscita NAT','Motivo'],$rows,'Conntrack: confronto consultivo dei due versi');echo '<p>Binding osservato: '.iptm_view_json($sim['binding']??[]).'</p></details>';
    }
    if(!empty($j['simulation']['live'])){echo '<details open><summary>Ultima simulazione manuale (solo locale)</summary><p>Verdetti ipotetici su un pacchetto NEW; le prove IPSet sono campionarie. Un esito ACCEPT non certifica la raggiungibilità o la sicurezza. La bozza può non contenere le regole dinamiche. Non vengono modificati firewall, blacklist o settings.</p>';$sim=$j['simulation'];echo '<p>Fotografia: '.h(isset($sim['updated'])?date('Y-m-d H:i:s',(int)$sim['updated']):'non disponibile').'. Risultati non aggiornati automaticamente.</p>';$rows=[];foreach(['live'=>'Attivo','draft'=>'Bozza'] as $k=>$label){if(empty($sim[$k]))continue;foreach(['pre'=>'NAT iniziale','filter'=>'Filter','post'=>'NAT uscita'] as $stage=>$name){$v=$sim[$k][$stage]??[];$rows[]=[$label,$name,$v['verdict']??'unknown',$v['reason']??'',implode(' / ',(array)($v['path']??[]))];}}iptm_view_table(['Fotografia','Fase','Esito','Motivo','Percorso'],$rows,'');$metaRows=[];foreach(['live'=>'Attivo','draft'=>'Bozza'] as $side=>$label)foreach(['raw'=>'raw PREROUTING','mangle_pre'=>'mangle PREROUTING','mangle_filter'=>'mangle prima di filter','mangle_post'=>'mangle POSTROUTING'] as $stage=>$name){$v=$sim[$side]['metadata'][$stage]??null;if(!is_array($v))continue;$known=($v['status']??'')==='known';$metaRows[]=[$label,$name,$v['status']??'unknown',$known?($v['mark']??''):'',$known?($v['tos']??''):'',$v['reason']??''];}if($metaRows)iptm_view_table(['Fotografia','Stadio','Esito','Mark','TOS','Motivo'],$metaRows,'Trasformazioni IP consultive');if(($sim['routing']['advisory_only']??false)===true){$routeRows=[];foreach(['live'=>'Attivo','draft'=>'Bozza'] as $side=>$label){$v=$sim['routing']['paths'][$side]??null;if(!is_array($v))continue;$match=array_key_exists('matches_declared',$v)?($v['matches_declared']===true?'Coerente':'Difforme dalla tupla dichiarata'):'Consultivo';$routeRows[]=[$label,$v['status']??'unknown',$v['chain']??'',($v['out']??'')!==''?$v['out']:($v['device']??''),$match,$v['reason']??''];}echo '<p><strong>Routing '.(filter_var($sim['packet']['dst']??'',FILTER_VALIDATE_IP,FILTER_FLAG_IPV6)!==false?'IPv6':'IPv4').' consultivo:</strong> lookup delle tabelle attuali, non simulazione di una futura configurazione di rete. Una difformità non modifica le regole; verificare mark, TOS, policy e percorsi reali prima del trial.</p>';iptm_view_table(['Fotografia','Lookup','Hook ipotizzato','Interfaccia','Confronto','Limiti'],$routeRows,'Risultati del lookup routing (consultivi)');}echo '<p>Tupla: '.iptm_view_json($sim['packet']??[]).'</p></details>';}
    if(!empty($r['nat_observed'])){echo '<details><summary>Traduzioni DNAT osservate in Conntrack</summary><p>Confronto della tupla originale con la tupla di risposta (campione, non prova del percorso delle regole o del completamento di connessioni).</p>';$rows=[];foreach(iptm_view_rows($r['nat_observed']) as $v)$rows[]=[$v['source']??'',($v['original']??'').':'.($v['port']??''),($v['translated']??'').':'.($v['translated_port']??''),$v['proto']??'',$v['flows']??0];iptm_view_table(['Sorgente','Destinazione originale','Destinazione tradotta','Protocollo','Flussi campionati'],$rows,'Solo ultima fotografia IPv4.');echo '</details>';}
    if(!empty($r['snat_observed'])){echo '<details><summary>Traduzioni SNAT osservate in Conntrack</summary>';$rows=[];foreach(iptm_view_rows($r['snat_observed']) as $v)$rows[]=[$v['proto']??'',($v['source']??'').':'.($v['port']??''),($v['translated']??'').':'.($v['translated_port']??''),$v['flows']??0];iptm_view_table(['Protocollo','Sorgente originale','Sorgente tradotta','Flussi campionati'],$rows,'Solo ultima fotografia IPv4, non verifica MASQUERADE futuro.');echo '</details>';}
    if(!empty($r['device_profiles'])){echo '<details><summary>Profilazione individuale dispositivi (solo locale)</summary><p>Associazione corrente IP/MAC da neighbour table, non autenticazione del dispositivo. Conteggi per campione, non connessioni uniche. Include dispositivi LAN osservati, non solo IoT.</p>';$rows=[];foreach((array)$r['device_profiles'] as $mac=>$v)$rows[]=[$mac,$v['last_ip']??'',(int)($v['samples']??0),(int)($v['flow_peak']??0),(int)($v['dns_unanswered_samples']??0),implode(', ',array_keys((array)($v['ports']??[])))];iptm_view_table(['MAC','IP ultimo','Campioni','Picco flussi','Campioni DNS senza risposta','Porte viste'],$rows,'Massimo 48 dispositivi. Nessun dato trasmesso alle IA.');echo '</details>';}
    echo '<details><summary>Rapporto tecnico campionato</summary><pre>'.iptm_view_json($r).'</pre></details></details>';
    if(!$active&&!$aiActive&&!$downloadActive&&!$uploadPending){iptm_view_form('advisor','advisor_manage',['advisor_op'=>'clear']);echo '<label><input type="checkbox" name="confirm" value="1" required> Confermo la cancellazione dei rapporti locali, non delle chiavi o dei log di sistema.</label>';iptm_view_submit('Cancella rapporti','d');}iptm_view_end();
    };
    if($finished)$renderResults();
    echo '<div id="advisor-observe"></div>';
    iptm_view_start('Osservazione del traffico','Raccolta locale indipendente dal motore di seconda opinione selezionato.');
    $labels=['firewall'=>'Firewall e sicurezza','vpn'=>'VPN e accesso remoto','iot'=>'IoT e discovery','docker'=>'Docker e servizi','dns'=>'DNS (flussi campionati)','qos'=>'QoS e code','ids'=>'Suricata (campioni EVE periodici)','resources'=>'Risorse e Conntrack'];
    echo '<p><strong>Stato:</strong> '.h($r['status']??'Non avviato').' · Campioni: '.(int)($r['samples']??0).' · Campioni parziali: '.(int)($r['partial_samples']??0).'</p>';
    $checkpoint=($r['resume_schema']??null)===1 && isset($r['observed_seconds']) && is_int($r['observed_seconds']);
    if($checkpoint){$remaining=max(0,(int)($r['hours']??0)*3600-$r['observed_seconds']);echo '<p><strong>Tempo residuo:</strong> '.(int)ceil($remaining/60).' min · <strong>Riprese:</strong> '.(int)($r['resumes']??0).' · <strong>Ripresa al boot:</strong> '.(!empty($r['resume_after_boot'])?'abilitata':'disabilitata').'</p>';}
    if($checkpoint)echo '<p>Memoria automatica: '.(($r['auto_memory']??false)===true?'abilitata':'disabilitata').' · Protezione risorse: '.(($r['protect_resources']??false)===true?'abilitata':'disabilitata').'</p>';
    if(!empty($r['memory_auto_error']))echo '<p class="msg warn" role="status">Salvataggio automatico non riuscito. Il rapporto resta disponibile; usa Memorizza risultati.</p>';
    if($status==='interrupted'&&$checkpoint&&$remaining>0&&!$aiActive&&!$downloadActive&&!$uploadPending&&empty($j['local']['active'])){
        iptm_view_form('advisor','advisor_manage',['advisor_op'=>'resume']);echo '<label><input name="confirm" value="1" type="checkbox" required> Conserva i campioni e riprendi per il tempo residuo.</label>';iptm_view_submit('Riprendi analisi interrotta');
        iptm_view_form('advisor','advisor_manage',['advisor_op'=>'stop']);iptm_view_submit('Arresta definitivamente e conserva campioni','d');
    }
    if($active){$elapsed=$checkpoint?$r['observed_seconds']:max(0,time()-(int)($r['started']??time()));$pct=min(99,max(0,(int)(100*$elapsed/max(3600,(int)($r['hours']??1)*3600))));echo '<progress aria-label="Avanzamento stimato" max="100" value="'.$pct.'">'.$pct.'%</progress><p>Avanzamento temporale stimato: '.$pct.'%. Aggiorna la pagina per leggere i risultati.</p>';}
    if(!empty($r['firewall_baseline']))echo '<p class="msg warn">Regole firewall: disponibile soltanto la fotografia iniziale; i campioni successivi non sono ancora riusciti. Non certifica la configurazione finale.</p>';
    echo '<p class="mut">Un campione circa ogni minuto; il journal è soggetto a rate limit e rotazione. Non sono acquisiti payload, password o contenuti dei pacchetti. I dati non coprono necessariamente tutti i flussi. I rapporti inattivi più vecchi di 14 giorni vengono cancellati alla successiva apertura della pagina; non vengono cancellati i log di sistema.</p>';
    if(!$active&&!$aiActive&&!$downloadActive&&!$uploadPending&&!empty($j['local']['active']))echo '<p class="msg warn">Arresta il motore IA locale gestito prima di una nuova raccolta, per preservare le risorse. <a href="#advisor-models">Gestisci motore locale</a>.</p>';
    if(!$active&&!$aiActive&&!$downloadActive&&!$uploadPending&&empty($j['local']['active'])){
        echo '<details'.($finished?'':' open').'><summary>'.($finished?'Avvia una nuova osservazione (sostituisce il rapporto)':'Imposta e avvia osservazione').'</summary>';
        iptm_view_form('advisor','advisor_manage',['advisor_op'=>'start']);
        echo '<label for="advisor-hours">Durata</label><select id="advisor-hours" name="hours">';foreach([1,3,6,12,24,48,72,168] as $n)echo '<option value="'.$n.'"'.($n===6?' selected':'').'>'.$n.' ore</option>';echo '</select><fieldset><legend>Ambiti di analisi</legend>';
        foreach($labels as $key=>$name)echo '<label><input type="checkbox" name="areas[]" value="'.h($key).'" checked> '.h($name).'</label> ';
        echo '</fieldset><label><input type="checkbox" name="resume_after_boot" value="1"> Riprendi automaticamente dopo il riavvio del sistema</label><p class="mut">Facoltativo: conserva i campioni e il tempo residuo. Il tempo a sistema spento non conta. Non riavvia richieste IA esterne.</p><label><input type="checkbox" name="auto_memory" value="1"> Memorizza automaticamente i risultati Genietto</label><p class="mut">Solo rapporti completati e statistiche aggregate, senza IP, MAC o log.</p><label><input type="checkbox" name="protect_resources" value="1"> Proteggi le risorse del gateway</label><p class="mut">Interrompe soltanto questa osservazione dopo tre campioni consecutivi sotto 128 MiB di RAM disponibile. Non modifica firewall, servizi o QoS.</p><p>Una nuova raccolta sostituisce il precedente rapporto. Nessuna connessione esterna durante la raccolta.</p><label><input name="confirm" value="1" type="checkbox" required> Confermo l’avvio e la sostituzione del rapporto precedente.</label>';
        iptm_view_submit('Avvia osservazione');echo '</details>';
    }elseif($active){iptm_view_form('advisor','advisor_manage',['advisor_op'=>'stop']);iptm_view_submit('Ferma osservazione e conserva campioni','d');}
    echo '<p><a class="btn s" href="?p=advisor#advisor-results">Aggiorna stato e risultati</a></p>';iptm_view_end();
    if(!$finished)$renderResults();
    echo '<div id="advisor-ai"></div>';
    iptm_view_start('Seconda opinione IA','Informazioni tecniche e analisi facoltativa del rapporto.');
    echo '<details><summary>Compila e importa il motore per Atom N450</summary><p>Per installazione, sostituzione o upload usa il pannello Gestione motore locale. In alternativa usa il compilatore guidato. I pesi GGUF non sono inclusi. Procurarsi i sorgenti ufficiali da una release verificata. Non compilare codice non fidato. Servono gcc, g++, make e cmake. Compilazione da utente normale (non root), un solo job, su Debian amd64 compatibile; può essere molto lenta sul gateway. Se la RAM libera è inferiore a 768 MiB usare un altro host compatibile.</p><pre>'.h('python3 -E -s -B /usr/local/lib/iptables-manager/web/releases/'.APP_VERSION.'/extensions/operator_insights.py advisor-compile-atom /percorso/llama.cpp').'</pre><p>Il compilatore disabilita AVX, AVX2, SSE4, FMA, F16C, BMI2 e acceleratori; controlla i flag effettivi. Copiare il binario prodotto e un modello GGUF Q4 verificato (massimo 256 MiB per file, 512 MiB totali e 8 modelli) sul gateway. Da SSH root importare i file (SHA-256 del distributore facoltativo, raccomandato se disponibile):</p><pre>'.h('python3 -E -s -B /usr/local/lib/iptables-manager/web/releases/'.APP_VERSION.'/extensions/operator_insights.py advisor-import-runtime').'
'.h('python3 -E -s -B /usr/local/lib/iptables-manager/web/releases/'.APP_VERSION.'/extensions/operator_insights.py advisor-import-model').'</pre><p>Dopo l’importazione riaprire questa pagina, avviare il modello e fare un test sintetico. Il controllo ELF e il digest non certificano la sicurezza del sorgente o le istruzioni CPU: usare solo sorgenti e modelli affidabili.</p></details>';
    echo '<details><summary>Installazione facoltativa e modelli locali</summary><p>RAM disponibile: '.(isset($j['hardware']['available_mb'])?(int)$j['hardware']['available_mb'].' MiB':'non verificata').'. Ollama nel PATH: '.(!empty($j['ollama_installed'])?'sì':'no').'. llama-server nel PATH: '.(!empty($j['llama_installed'])?'sì':'no').'.</p><p>Su Atom N450 senza AVX, non installare automaticamente binari generici. Preferire nativo o un server già configurato nella LAN. Il test locale è rifiutato sotto 768 MiB di RAM disponibile, ma questa soglia non garantisce che un modello si adatti.</p>';
    echo '<p>Ollama: installazione manuale su host compatibile, scarica un modello locale (esempio <code>ollama pull smollm2:135m</code>; alternative <code>smollm2:360m</code> e <code>qwen2.5:0.5b</code> su hardware con più RAM), avvia <code>ollama serve</code> e usa il nome esatto. Evita modelli cloud. Per GGUF importato, crea un Modelfile con FROM ./modello.gguf ed esegui <code>ollama create nome-locale -f Modelfile</code> come utente non privilegiato.</p><p>llama.cpp: compila per CPU compatibile senza AVX/AVX2, FMA, F16C e SSE4.2 se non supportate, verifica licenza e digest del modello GGUF. Avvia un server come utente non privilegiato, per esempio <code>llama-server -m modello.gguf --host 127.0.0.1 --port 8080 -t 1 -c 2048</code>. L’installazione guidata usa il compilatore e l’importazione esplicita mostrati sopra; non scarica automaticamente binari o modelli. Se server su LAN, limita l’accesso e non esporlo su Internet.</p><p><a href="https://ollama.com/download" rel="noreferrer">Ollama</a> · <a href="https://github.com/ggml-org/llama.cpp" rel="noreferrer">llama.cpp</a> · <a href="https://console.groq.com/keys" rel="noreferrer">Groq</a> · <a href="https://aistudio.google.com/apikey" rel="noreferrer">Gemini</a> · <a href="https://console.mistral.ai/" rel="noreferrer">Mistral</a> · <a href="https://openrouter.ai/keys" rel="noreferrer">OpenRouter</a></p></details>';
    echo '<p class="msg warn">Le API esterne richiedono un account e possono avere costi, quote e politiche di conservazione variabili. OpenRouter accetta solo modelli :free e routing che esclude provider con raccolta dichiarata; altri servizi dipendono dal piano. Per server LAN HTTP, anche le chiavi API e i dati aggregati transitano senza cifratura: utilizzare solo reti fidate. Anche il rapporto locale nel pannello HTTP è visibile sulla rete: usare WireGuard o una LAN fidata. Verificare che il server esegua inferenza locale.</p>';

    if($c['provider']==='native')echo '<p>Non serve una seconda opinione per leggere le proposte native. Per usarla, <a href="#advisor-config">seleziona un motore IA</a>.</p>';
    elseif(!$finished)echo '<p>Termina prima l’osservazione per richiedere una seconda opinione.</p>';
    if(!$active&&!$aiActive&&!$downloadActive&&!$uploadPending&&in_array($r['status']??'',['complete','stopped'],true)&&(!empty($r['flow_samples'])||!empty($r['journal_samples'])||!empty($r['firewall_samples'])||!empty($r['qos_samples'])||!empty($r['ids_samples'])||!empty($r['ids_sample'])||!empty($r['memory_samples'])||!empty($r['conntrack_samples']))&&$c['provider']!=='native'){
        iptm_view_form('advisor','advisor_manage',['advisor_op'=>'infer','preview_digest'=>(string)($j['preview_digest']??'')]);echo '<p><strong>Anteprima esatta dei dati della rete da inviare (il prompt fisso e il nome modello sono aggiunti dal motore):</strong></p><pre style="white-space:pre-wrap">'.iptm_view_json($j['preview']??[]).'</pre><p>Invia soltanto statistiche numeriche, categorie di eventi e porte aggregate. Non invia IP, MAC, domini, nomi dispositivi, configurazioni, log grezzi o credenziali nel prompt. Il provider vede la richiesta e il tuo indirizzo di rete. Una chiamata, nessun fallback automatico.</p><label><input type="checkbox" name="confirm" value="1" required> Autorizzo l’invio di questo riepilogo al motore selezionato e accetto eventuali costi/quote.</label>';iptm_view_submit('Richiedi seconda opinione IA');
    }
    if($aiActive){iptm_view_form('advisor','advisor_manage',['advisor_op'=>'infer-stop']);echo '<label><input type="checkbox" name="confirm" value="1" required> Interrompi la richiesta locale (un invio già avvenuto al provider non può essere annullato).</label>';iptm_view_submit('Interrompi richiesta IA','d');}
    if($a){echo '<p>Ultima seconda opinione: '.h($a['status']??'').' · '.h($a['config']['provider']??'').(!empty($a['test_only'])?' · test sintetico':' · seconda opinione').'</p>';if(isset($a['error']))echo '<p role="alert">'.h($a['error']).'</p>';if(isset($a['text']))echo '<p><strong>Testo non verificato, non eseguibile:</strong></p><pre style="white-space:pre-wrap">'.h($a['text']).'</pre>';}
    iptm_view_end();

    echo '<div id="advisor-config"></div>';iptm_view_start('Configura IA','Nativo è gratuito, offline e senza registrazione. Gli altri motori sono opzionali e non partecipano alla raccolta. Nessuna installazione o chiamata remota automatica. Runtime locale facoltativo.');
    $engines=['native'=>'Nativo IPTM (consigliato)','groq'=>'Groq API','gemini'=>'Google Gemini API','mistral'=>'Mistral API','openrouter'=>'OpenRouter (modelli free)','openai'=>'OpenAI API (possibili costi)','ollama'=>'Ollama (server già configurato)','llama'=>'llama.cpp / llama-server (server già configurato)','compatible'=>'Altro server — API compatibile OpenAI','compatible-ollama'=>'Altro server — API compatibile Ollama'];
    echo '<p><strong>Motore attualmente selezionato:</strong> '.h($engines[$c['provider']]??$c['provider']).($c['model']!==''?' · '.h($c['model']):'').'.</p>';
    $configBusy=$active||$aiActive||$downloadActive||$uploadPending;
    if($configBusy){$why=[];if($active)$why[]='osservazione attiva';if($aiActive)$why[]='richiesta IA attiva';if($downloadActive)$why[]='download attivo';if($uploadPending)$why[]='upload incompleto';echo '<p class="msg warn" role="status">Puoi consultare i motori disponibili; il salvataggio è sospeso: '.h(implode(', ',$why)).'. <a href="#advisor-models">Arresta o annulla l’attività</a>, poi aggiorna lo stato.</p>';}
    iptm_view_form('advisor','advisor_manage',['advisor_op'=>'configure']);
        echo '<div id="advisor-connect"><label for="advisor-provider">Tipo di IA / motore</label><select id="advisor-provider" name="provider">';foreach($engines as $key=>$label)echo '<option value="'.h($key).'"'.($key===$c['provider']?' selected':'').'>'.h($label).'</option>';echo '</select><p id="advisor-provider-help" class="mut" role="status">Seleziona un motore e inserisci il nome del modello.</p>';
        echo '<div data-advisor-model><label for="advisor-model">2. Nome del modello (esatto, come indicato dal servizio)</label><input id="advisor-model" name="model" maxlength="120" value="'.h($c['model']).'" placeholder="es. smollm2:135m"></div>';
        echo '<div data-advisor-address><label for="advisor-host">Indirizzo IPv4 del computer che ospita la IA</label><input id="advisor-host" name="host" maxlength="15" value="'.h($c['host']).'"><label for="advisor-port">Porta API</label><input id="advisor-port" name="port" type="number" min="1" max="65535" value="'.(int)$c['port'].'"><p class="mut">Per un programma nuovo scegli il protocollo compatibile dichiarato dal produttore. OpenAI: /v1/chat/completions; Ollama: /api/chat. Solo IPv4 privato o 127.0.0.1; HTTP su rete fidata.</p></div></div>';
        echo '<div class="iptm-workspace-actions"><button type="submit" class="g"'.($configBusy?' disabled':'').'>Salva motore</button></div></form><p><a href="#advisor-models" class="btn s">Installa o gestisci IA locale sul gateway</a></p>';
    if(!$configBusy){
        if(in_array($c['provider'],['compatible','compatible-ollama'],true)){echo '<details open><summary>Autenticazione server compatibile (facoltativa)</summary><p>'.(!empty($j['custom_key_present'])?'Chiave presente per questo indirizzo.':'Nessuna chiave per questo indirizzo.').' La chiave viene associata al protocollo, indirizzo e porta. HTTP non cifra il trasporto.</p>';iptm_view_form('advisor','advisor_manage',['advisor_op'=>'custom-key']);echo '<label for="advisor-custom-key">Chiave Bearer (vuoto per rimuovere)</label><input id="advisor-custom-key" name="api_key" type="password" maxlength="512" autocomplete="new-password"><label><input name="confirm" value="1" type="checkbox" required> Confermo salvataggio o rimozione e rischio HTTP.</label>';iptm_view_submit('Salva autenticazione');echo '</details>';}
    }
    echo '<details'.(in_array($c['provider'],['groq','gemini','mistral','openrouter','openai'],true)?' open':'').'><summary>Chiavi API dei servizi cloud</summary>';
    echo '<h3>Chiavi API</h3><p>Chiavi presenti: '.h(implode(', ',(array)($j['keys']??[]))?:'nessuna').'. Il valore salvato non viene mostrato.</p><p class="msg warn"><strong>Attenzione:</strong> su HTTP la chiave e la sessione possono essere intercettate o alterate sulla rete. Il campo password nasconde solo il testo sullo schermo, non cifra il trasporto. Usare preferibilmente un tunnel SSH o WireGuard affidabile. Non inserire chiavi su reti non fidate.</p>';
    if(!$aiActive&&!$downloadActive){
        iptm_view_form('advisor','advisor_manage',['advisor_op'=>'key-save']);
        echo '<label for="advisor-key-provider">Fornitore</label><select name="key_provider" id="advisor-key-provider">';foreach(['groq'=>'Groq','gemini'=>'Gemini','mistral'=>'Mistral','openrouter'=>'OpenRouter','openai'=>'OpenAI'] as $k=>$label)echo '<option value="'.h($k).'"'.($k===$c['provider']?' selected':'').'>'.h($label).'</option>';echo '</select><label for="advisor-key">Nuova API key (sostituisce quella precedente)</label><input id="advisor-key" type="password" name="api_key" minlength="8" maxlength="512" required autocomplete="new-password" autocapitalize="off" spellcheck="false"><label><input type="checkbox" name="confirm" value="1" required> Confermo il salvataggio e comprendo il rischio del trasporto HTTP.</label>';
        iptm_view_submit('Salva chiave API');
        if(!empty($j['keys'])){iptm_view_form('advisor','advisor_manage',['advisor_op'=>'key-remove']);echo '<label for="advisor-key-remove">Fornitore da rimuovere</label><select id="advisor-key-remove" name="key_provider">';foreach((array)$j['keys'] as $k)echo '<option value="'.h($k).'">'.h($k).'</option>';echo '</select><label><input type="checkbox" name="confirm" value="1" required> Confermo la rimozione della chiave salvata.</label>';iptm_view_submit('Rimuovi chiave API','d');}
    }
    echo '<p>Alternativa da SSH root: <code>iptm-helper advisor key</code>. Archivio root 0600, non cifrato su disco; revocare la chiave anche presso il fornitore se compromessa.</p>';
    echo '</details>';
    if(!$active&&!$aiActive&&!$downloadActive&&!$uploadPending&&$c['provider']!=='native'){iptm_view_form('advisor','advisor_manage',['advisor_op'=>'test','preview_digest'=>(string)($j['test_digest']??'')]);echo '<label><input type="checkbox" name="confirm" value="1" required> Autorizzo una prova del motore con dati sintetici, senza dati della rete; accetto eventuali costi/quote.</label>';iptm_view_submit('Collauda connessione IA');}
    if(!$active&&!$aiActive&&!$downloadActive&&!$uploadPending&&empty($j['local']['active'])){echo '<details><summary>Backup impostazioni del motore</summary><p>Una copia locale della configurazione del provider, senza API key, rapporti, modelli o credenziali runtime. Non sostituisce il backup del sistema.</p>';foreach(['config-backup'=>'Salva copia impostazioni','config-restore'=>'Ripristina copia impostazioni'] as $op=>$label){if($op==='config-restore'&&empty($j['config_backup_at']))continue;iptm_view_form('advisor','advisor_manage',['advisor_op'=>$op]);echo '<label><input type="checkbox" name="confirm" value="1" required> Confermo.</label>';iptm_view_submit($label);}echo '</details>';}
    iptm_view_end();
    iptm_advisor_local_panel($j,$active,$aiActive,$downloadActive,$uploadPending);
}

/** Applica proposte Genietto (IPTM) alla bozza. Nessuna modifica live. */
function pg_advisor_apply(): void {
    if(($_SESSION['role']??'viewer')!=='admin'){iptm_view_error('Analisi intelligente riservata agli amministratori.');return;}
    $S = S_get();
    $draft = get_draft();
    $rev = hash('sha256', $draft);

    $catalog = iptm_genietto_review_catalog($S);
    $semantic = iptm_genietto_semantic_options($draft);
    $nSemantic = 0;
    foreach ($semantic as $p) { $nSemantic += count($p['proofs']); }

    $recommendations = [];
    try {
        $j = iptm_view_probe('advisor', ['status']);
        if (!empty($j['ok'])) {
            $r = $j['report'] ?? [];
            $recommendations = iptm_view_rows($r['recommendations'] ?? []);
        }
    } catch (Throwable $e) {}

    iptm_view_start('Applica proposte Genietto — IPTM',
        'Le proposte Genietto sono consultive: il salvataggio modifica la bozza, non il firewall attivo. La prova e la conferma restano passaggi separati.');
    iptm_view_table(['Indicatore', 'Valore'], [
        ['Opzioni protezione disponibili', count($catalog)],
        ['Regole ridondanti rilevate', $nSemantic],
        ['Bozza modificata', $draft !== rules_live() ? 'sì' : 'no']
    ], 'Riepilogo');

    if ($catalog) {
        iptm_view_start('Protezione nativa (modifiche alle impostazioni)',
            'Seleziona le opzioni da attivare. Nessuna è preselezionata. Le modifiche riguardano solo la bozza.');
        iptm_view_form('advisor_apply', 'advisor_apply');
        echo '<input type="hidden" name="csrf" value="' . h($_SESSION['csrf']) . '">';
        echo '<input type="hidden" name="rev" value="' . h($rev) . '">';
        echo '<div class="iptm-table-scroll"><table><thead><tr><th>Selezione</th><th>Gruppo</th><th>Opzione e motivazione</th></tr></thead><tbody>';
        $labels = [
            'management' => 'Accesso amministrativo',
            'routing' => 'Topologia e ingressi',
            'security' => 'Guardie di sicurezza',
            'resources' => 'Capacità e limiti',
            'services' => 'Servizi web',
            'dns' => 'DNS e UDP'
        ];
        $by = [];
        foreach ($catalog as $id => $r) { $by[$r['subject'] ?? 'security'][$id] = $r; }
        foreach ($by as $subject => $choices) {
            echo '<tr><td colspan="3"><strong>' . h($labels[$subject] ?? 'Protezione') . '</strong></td></tr>';
            foreach ($choices as $id => $r) {
                echo '<tr>';
                echo '<td><label><input type="checkbox" name="sel[]" value="' . h($id) . '"> ' . h($id) . '</label></td>';
                echo '<td>' . h($r['subject'] ?? 'security') . '</td>';
                echo '<td><strong>' . h($r['label']) . '</strong><p>' . h($r['why']) . '</p>';
                echo '<p class="mut">Opzioni: ' . h(implode(', ', $r['flags'])) . ' · Risultato atteso: ' . h($r['expected']) . '</p></td>';
                echo '</tr>';
            }
        }
        echo '</tbody></table></div>';
        echo '<div class="iptm-workspace-actions"><button type="submit" class="g">Salva selezione nella bozza</button>';
        echo ' <label style="margin-left:12px"><input type="checkbox" name="apply" value="1"> Vai direttamente a Applica firewall</label>';
        echo ' <a class="btn s" href="?p=apply" style="margin-left:8px">Solo Applica firewall</a></div></form>';
        iptm_view_end();
    }

    if ($recommendations) {
        iptm_view_start('Proposte consultive (nessuna modifica diretta)',
            'Queste proposte indicano configurazioni da verificare. Clicca per aprire la pagina corrispondente.');
        foreach ($recommendations as $item) {
            echo '<article class="card"><h3>' . h($item['title'] ?? '') . '</h3>';
            echo '<p>Confidenza: ' . h($item['confidence'] ?? '') . '</p>';
            echo '<p><strong>Evidenza:</strong> ' . h($item['evidence'] ?? '') . '</p>';
            echo '<p><strong>Proposta:</strong> ' . h($item['action'] ?? '') . '</p>';
            $route = $item['route'] ?? '';
            if (in_array($route, ['vpn', 'zones', 'operations', 'dns', 'health', 'conns', 'sqm', 'security', 'rulesaudit'], true)) {
                echo iptm_view_link($route, 'Verifica la configurazione (nessuna modifica automatica)');
            } elseif ($route === 'qos') {
                echo iptm_view_link('sqm', 'Apri configurazione QoS');
            }
            echo '</article>';
        }
        iptm_view_end();
    }

    echo '<p><a class="btn s" href="?p=apply">Apri Applica firewall (prova + conferma)</a></p>';
    iptm_view_end();
}
