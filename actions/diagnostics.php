<?php
/* Dispatch after central CSRF/role gate. No live network mutation. */
if ($a==='diag_manage') {
    $back='p=diag';
    try {$request=iptm_diagnostic_request($_POST);} catch(InvalidArgumentException $e) {
        flash($e->getMessage(),'err');$request=null;
    }
    if($request!==null) {
        $op=$request['op'];
        [$rc,$out,$err]=run([BIN_SUDO,'-n',HELPER,'diag',$op],$request['payload'],12.0,16384);
        $result=$rc===0?json_decode($out,true):null;
        if(!is_array($result)||($result['ok']??false)!==true) {
            flash('Operazione diagnostica non riuscita (exit '.(int)$rc.'). '.($rc===124?'Timeout del worker: riprova dopo aver controllato la diagnostica.':'Verifica helper e stato del worker.'),'err');
        } else {
            flash($op==='start'?'Simulazione avviata. Controlla la barra di progresso.':($op==='clear'?'Report IPTM eliminati. Il journal di sistema non è stato cancellato.':'Operazione diagnostica completata.'));
        }
    }
}

if(in_array($a,['counter_capture','counter_clear'],true)){
    $back='p=operations&t=history';
    if(($_SESSION['role']??'viewer')!=='admin'){flash('Operazione riservata agli amministratori.','err');}
    elseif(!audit('intento '.$a)){flash('Registro audit non disponibile.','err');}
    else{
        try{
            if($a==='counter_capture')iptm_counter_capture();
            else{
                $lock=iptm_identity_lock(DATA_DIR.'/counter-observations.lock');
                try{if(!atomic_data_write(DATA_DIR.'/counter-observations.json','[]',0600))throw new RuntimeException('Archivio non cancellato.');}
                finally{flock($lock,LOCK_UN);fclose($lock);}
            }
            flash($a==='counter_capture'?'Campione salvato.':'Storico campioni azzerato.');
        }catch(Throwable $e){flash('Operazione sui campioni non riuscita. Verifica spazio, permessi, orologio e disponibilità dei contatori.','err');}
    }
}

if(in_array($a,['device_history_capture','device_history_clear'],true)){
    $back='p=devices';
    if(($_SESSION['role']??'viewer')!=='admin')flash('Operazione riservata agli amministratori.','err');
    elseif($a==='device_history_clear'&&($_POST['confirm_clear']??null)!=='1')flash('Conferma cancellazione mancante.','err');
    elseif(!audit('intento '.$a))flash('Registro audit non disponibile.','err');
    else{
        try{iptm_device_history_write($a==='device_history_clear');flash($a==='device_history_clear'?'Storico cancellato.':'Osservazione salvata.');}
        catch(Throwable $e){flash('Operazione non riuscita: verificare inventario, archivio e intervallo minimo.','err');}
    }
}

if($a==='device_auto_config'){
    $back='p=devices';
    if(($_SESSION['role']??'viewer')!=='admin')flash('Operazione riservata agli amministratori.','err');
    elseif(($_POST['confirm_auto']??null)!=='1'||!is_string($_POST['iface']??null))flash('Conferma o interfaccia mancante.','err');
    elseif(!audit('intento '.$a))flash('Registro audit non disponibile.','err');
    else{
        try{iptm_auto_device_config($_POST['iface']);flash($_POST['iface']===''?'Storico automatico disattivato e cancellato.':'Storico automatico attivato.');}
        catch(Throwable $e){flash('Operazione non riuscita completamente. Verificare stato e archivio dello storico.','err');}
    }
}

if($a==='advisor_manage'){
    $back='p=advisor';
    $uploadJson=is_string($_POST['advisor_op']??null)&&in_array($_POST['advisor_op'],['upload-begin','upload-chunk','upload-finish','upload-cancel'],true)&&($_POST['advisor_json']??null)==='1';
    try{
        if(($_SESSION['role']??'viewer')!=='admin')throw new InvalidArgumentException('Accesso riservato.');
        $op=$_POST['advisor_op']??'';if(!is_string($op)||!in_array($op,['start','resume','stop','clear','native-memory','configure','infer','test','key-save','key-remove','local-start','local-stop','local-install-bundled','local-remove-model','infer-stop','config-backup','config-restore','simulate','download-start','download-stop','download-custom','local-prepare','custom-key','upload-begin','upload-chunk','upload-finish','upload-cancel'],true))throw new InvalidArgumentException('Operazione non valida.');
        if(in_array($op,['configure','key-save','key-remove','custom-key','test','config-backup','config-restore'],true))$back='p=advisor#advisor-config';
        elseif(in_array($op,['local-start','local-stop','local-install-bundled','local-remove-model','local-prepare','download-start','download-custom','download-stop','upload-cancel'],true))$back='p=advisor#advisor-models';
        $payload=[];
        if($op==='configure'){
            foreach(['provider','model','host','port'] as $k)if(!is_string($_POST[$k]??null))throw new InvalidArgumentException('Configurazione incompleta.');
            if(!ctype_digit($_POST['port'])||strlen($_POST['port'])>5)throw new InvalidArgumentException('Porta non valida.');
            $payload=['provider'=>$_POST['provider'],'model'=>trim($_POST['model']),'host'=>trim($_POST['host']),'port'=>(int)$_POST['port']];
        }elseif($op==='custom-key'){
            if(($_POST['confirm']??null)!=='1'||!is_string($_POST['api_key']??null)||($_POST['api_key']!==''&&!preg_match('/^[!-~]{8,512}$/D',$_POST['api_key'])))throw new InvalidArgumentException('Chiave o conferma non valida.');
            $payload=['key'=>$_POST['api_key'],'confirm'=>true];unset($_POST['api_key']);
        }elseif($op==='download-custom'||$op==='upload-begin'){
            if(($_POST['confirm']??null)!=='1'||!is_string($_POST['local_model']??null)||!preg_match('/^[a-zA-Z0-9][a-zA-Z0-9_-]{0,47}$/D',$_POST['local_model'])||!is_string($_POST['sha256']??'')||(($_POST['sha256']??'')!==''&&!preg_match('/^[a-fA-F0-9]{64}$/D',$_POST['sha256'])))throw new InvalidArgumentException('Nome, SHA-256 o conferma non validi.');
            $payload=['model'=>$_POST['local_model'],'sha256'=>$_POST['sha256']??'','confirm'=>true];
            if($op==='download-custom'){if(!is_string($_POST['model_url']??null)||strlen($_POST['model_url'])>1024)throw new InvalidArgumentException('Link non valido.');$payload['url']=$_POST['model_url'];}
            else{if(!is_string($_POST['size']??null)||!ctype_digit($_POST['size'])||strlen($_POST['size'])>9)throw new InvalidArgumentException('Dimensione non valida.');$payload['size']=(int)$_POST['size'];$kind=$_POST['upload_kind']??'model';if(!is_string($kind)||!in_array($kind,['model','runtime'],true)||($kind==='runtime'&&$payload['model']!=='llama-server'))throw new InvalidArgumentException('Tipo caricamento non valido.');$payload['kind']=$kind;}
        }elseif($op==='upload-chunk'||$op==='upload-finish'){
            if(!$uploadJson||!is_string($_POST['token']??null)||!preg_match('/^[a-f0-9]{48}$/D',$_POST['token']))throw new InvalidArgumentException('Sessione upload non valida.');
            $payload=['token'=>$_POST['token']];
            if($op==='upload-chunk'){
                $f=$_FILES['chunk']??null;
                if(!is_array($f)||($f['error']??null)!==UPLOAD_ERR_OK||!is_int($f['size']??null)||$f['size']<1||$f['size']>1048576||!is_string($f['tmp_name']??null)||!is_uploaded_file($f['tmp_name'])||!is_string($_POST['offset']??null)||!ctype_digit($_POST['offset'])||strlen($_POST['offset'])>9)throw new InvalidArgumentException('Blocco upload non valido.');
                $raw=file_get_contents($f['tmp_name'],false,null,0,1048577);if(!is_string($raw)||strlen($raw)!==$f['size'])throw new InvalidArgumentException('Lettura blocco fallita.');
                $payload['offset']=(int)$_POST['offset'];$payload['data']=base64_encode($raw);unset($raw);
            }
        }elseif($op==='upload-cancel'){
            if(($_POST['confirm']??null)!=='1')throw new InvalidArgumentException('Conferma richiesta.');$payload=['confirm'=>true];
        }elseif(in_array($op,['key-save','key-remove'],true)){
            if(($_POST['confirm']??null)!=='1'||!is_string($_POST['key_provider']??null)||!in_array($_POST['key_provider'],['groq','gemini','mistral','openrouter','openai'],true))throw new InvalidArgumentException('Conferma o provider non valido.');
            $payload=['provider'=>$_POST['key_provider'],'confirm'=>true];
            if($op==='key-save'){
                if(!is_string($_POST['api_key']??null)||!preg_match('/^[!-~]{8,512}$/D',$_POST['api_key']))throw new InvalidArgumentException('Chiave API non valida.');
                $payload['key']=$_POST['api_key']; unset($_POST['api_key']);
            }
        }elseif(in_array($op,['local-start','local-remove-model','download-start','local-prepare'],true)){
            if(($_POST['confirm']??null)!=='1'||!is_string($_POST['local_model']??null)||!preg_match('/^[a-zA-Z0-9][a-zA-Z0-9_-]{0,47}$/D',$_POST['local_model']))throw new InvalidArgumentException('Conferma o modello non valido.');
            $payload=['model'=>$_POST['local_model'],'confirm'=>true];
        }elseif(in_array($op,['local-stop','local-install-bundled','infer-stop','config-backup','config-restore','download-stop'],true)){
            if(($_POST['confirm']??null)!=='1')throw new InvalidArgumentException('Conferma richiesta.');
            $payload=['confirm'=>true];
        }elseif($op==='native-memory'){
            $action=$_POST['memory_action']??'';
            if(!is_string($action)||!in_array($action,['save','feedback','reset'],true))throw new InvalidArgumentException('Azione memoria non valida.');
            if($action==='reset'){
                if(($_POST['confirm']??null)!=='1')throw new InvalidArgumentException('Conferma richiesta.');
                $payload=['action'=>'reset','confirm'=>true];
            }else{
                $token=$_POST['memory_token']??'';
                if(!is_string($token)||!preg_match('/^[a-f0-9]{64}$/D',$token))throw new InvalidArgumentException('Rapporto non valido.');
                $payload=['action'=>$action,'token'=>$token];
                if($action==='feedback'){
                    $signal=$_POST['memory_signal']??'';$rating=$_POST['memory_rating']??'';
                    if(!is_string($signal)||!in_array($signal,['dns_conntrack','resource_joint','qos_flow','dns_persistent','flow_shift'],true)||!is_string($rating)||!in_array($rating,['useful','not_useful'],true))throw new InvalidArgumentException('Valutazione non valida.');
                    $payload['signal']=$signal;$payload['rating']=$rating;
                }
            }
        }elseif($op==='simulate'){
            if(($_POST['confirm']??null)!=='1')throw new InvalidArgumentException('Conferma richiesta.');
            foreach(['chain','src','dst','proto','port','sport','in','out'] as $k)if(!is_string($_POST[$k]??null)||strlen($_POST[$k])>(in_array($k,['src','dst'],true)?45:15))throw new InvalidArgumentException('Tupla non valida.');
            if(!is_string($_POST['mac']??null)||strlen($_POST['mac'])>17||!ctype_digit($_POST['port'])||($_POST['sport']!==''&&!ctype_digit($_POST['sport'])))throw new InvalidArgumentException('Porta non valida.');
            $payload=['chain'=>$_POST['chain'],'src'=>$_POST['src'],'dst'=>$_POST['dst'],'proto'=>$_POST['proto'],'port'=>(int)$_POST['port'],'sport'=>$_POST['sport']===''?null:(int)$_POST['sport'],'mac'=>$_POST['mac'],'in'=>$_POST['in'],'out'=>$_POST['out'],'confirm'=>true];
            if($_POST['chain']==='CT_EXISTING'){
                if(!is_string($_POST['reply_in']??null)||!preg_match('/^[A-Za-z0-9_.:-]{1,15}$/D',$_POST['reply_in']))throw new InvalidArgumentException('Ingresso di risposta non valido.');
                $payload['reply_in']=$_POST['reply_in'];
            }
        }elseif($op==='start'){
            if(($_POST['confirm']??null)!=='1'||!is_string($_POST['hours']??null)||!ctype_digit($_POST['hours'])||!is_array($_POST['areas']??null))throw new InvalidArgumentException('Conferma, durata o ambiti mancanti.');
            foreach(['resume_after_boot','auto_memory','protect_resources'] as $k)if(array_key_exists($k,$_POST)&&$_POST[$k]!=='1')throw new InvalidArgumentException('Opzione osservazione non valida.');
            $payload=['hours'=>(int)$_POST['hours'],'areas'=>array_values($_POST['areas']),'resume_after_boot'=>($_POST['resume_after_boot']??null)==='1','auto_memory'=>($_POST['auto_memory']??null)==='1','protect_resources'=>($_POST['protect_resources']??null)==='1'];
        }elseif($op==='resume'){
            if(($_POST['confirm']??null)!=='1')throw new InvalidArgumentException('Conferma richiesta.');
            $payload=['confirm'=>true];
        }elseif(in_array($op,['clear','infer','test'],true)){
            if(($_POST['confirm']??null)!=='1')throw new InvalidArgumentException('Conferma esplicita richiesta.');
            $payload=$op!=='clear'?['consent'=>true,'preview_digest'=>is_string($_POST['preview_digest']??null)?$_POST['preview_digest']:'']:['confirm'=>true];
        }
        if($op!=='upload-chunk'&&!audit('intento advisor '.$op))throw new RuntimeException('Audit non disponibile.');
        [$rc,$out,$err]=run([BIN_SUDO,'-n',HELPER,'advisor',$op],json_encode((object)$payload,JSON_THROW_ON_ERROR|JSON_UNESCAPED_SLASHES),($op==='upload-finish'?180.0:($op==='simulate'?55.0:25.0)),32768);
        $result=json_decode($out,true);
        if($rc!==0||!is_array($result)||($result['ok']??false)!==true)throw new RuntimeException(is_array($result)&&is_string($result['error']??null)?substr($result['error'],0,200):'Operazione Advisor non riuscita.');
        unset($payload);if($uploadJson){header('Content-Type: application/json; charset=utf-8');header('Cache-Control: no-store, private');echo json_encode($result,JSON_THROW_ON_ERROR);exit;} flash('Operazione Advisor accettata. Aggiorna la pagina per lo stato effettivo.');
    }catch(Throwable $e){if($uploadJson){header('Content-Type: application/json; charset=utf-8');header('Cache-Control: no-store, private');http_response_code(422);echo json_encode(['ok'=>false,'error'=>$e->getMessage()],JSON_INVALID_UTF8_SUBSTITUTE);exit;}flash('Advisor: '.$e->getMessage(),'err');}
}
