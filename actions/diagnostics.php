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
