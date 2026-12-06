<?php
/** Multi-NIC web planning + console-only transactional runtime status. */
/** Text topology editor: bounded records and explicit grammar, never shell commands. */
function iptm_fabric_lines(string $key, int $parts, int $limit): array {
    $raw=$_POST[$key]??'';
    if(!is_string($raw)||strlen($raw)>16384||preg_match('/[\x00-\x08\x0b\x0c\x0e-\x1f\x7f]/',$raw)) throw new RuntimeException('Topologia: payload non valido per '.$key);
    $rows=[];
    foreach(preg_split('/\R/',trim($raw)) as $line){
        if(trim($line)===''||str_starts_with(ltrim($line),'#')) continue;
        $cols=array_map('trim',explode('|',$line));
        if(count($cols)!==$parts) throw new RuntimeException('Topologia '.$key.': colonne attese '.$parts);
        if(count($rows)>=$limit) throw new RuntimeException('Topologia '.$key.': limite superato');
        $rows[]=$cols;
    }
    return $rows;
}
function iptm_fabric_post(): array {
    $r=['bridges'=>[],'bonds'=>[],'vlans'=>[],'zones'=>[],'policies'=>[],'switches'=>[]];
    foreach(iptm_fabric_lines('fabric_bridges',6,12) as $x)
        $r['bridges'][]=['name'=>$x[0],'ports'=>array_values(array_filter(array_map('trim',explode(',',$x[1])),'strlen')),
          'stp'=>$x[2]==='1','vlan_filtering'=>$x[3]==='1', 'zone'=>$x[4], 'address'=>$x[5]];
    foreach(iptm_fabric_lines('fabric_bonds',4,8) as $x)
        $r['bonds'][]=['name'=>$x[0],'ports'=>array_values(array_filter(array_map('trim',explode(',',$x[1])),'strlen')),
          'mode'=>$x[2],'lacp_confirmed'=>$x[3]==='1'];
    foreach(iptm_fabric_lines('fabric_vlans',6,64) as $x)
        $r['vlans'][]=['name'=>$x[0],'parent'=>$x[1],'vid'=>$x[2],'zone'=>$x[3], 'address'=>$x[4], 'dhcp_server'=>$x[5]==='1'];
    foreach(iptm_fabric_lines('fabric_zones',2,24) as $x)
        $r['zones'][]=['name'=>$x[0],'default'=>$x[1]];
    foreach(iptm_fabric_lines('fabric_policies',3,256) as $x)
        $r['policies'][]=['source'=>$x[0],'destination'=>$x[1],'action'=>$x[2]];
    $switches=[];
    foreach(iptm_fabric_lines('fabric_switches',3,12) as $x)
        $switches[$x[0]]=['name'=>$x[0], 'management_ip'=>$x[1], 'vendor'=>$x[2], 'ports'=>[]];
    foreach(iptm_fabric_lines('fabric_switch_ports',5,384) as $x){
        if(!isset($switches[$x[0]])) throw new RuntimeException('Porta di switch non dichiarato: '.$x[0]);
        $tags=$x[4]===''?[]:array_values(array_filter(array_map('trim',explode(',',$x[4])),'strlen'));
        $switches[$x[0]]['ports'][]=['name'=>$x[1],'mode'=>$x[2], 'pvid'=>$x[3], 'tagged'=>$tags];
    }
    $r['switches']=array_values($switches);
    return $r;
}
function iptm_fabric_editor_value(array $fabric,string $key): string {
    $lines=[];
    foreach($fabric[$key]??[] as $x){
        if(!is_array($x))continue;
        switch($key){
        case 'bridges': $col=[$x['name'],implode(',',$x['ports']),$x['stp']?'1':'0',$x['vlan_filtering']?'1':'0',$x['zone']??'lan',$x['address']??''];break;
        case 'bonds': $col=[$x['name'],implode(',',$x['ports']),$x['mode'],$x['lacp_confirmed']?'1':'0'];break;
        case 'vlans': $col=[$x['name'],$x['parent'],$x['vid'],$x['zone'],$x['address'],$x['dhcp_server']?'1':'0'];break;
        case 'zones': $col=[$x['name'],$x['default']];break;
        case 'policies': $col=[$x['source'],$x['destination'],$x['action']];break;
        case 'switches': $col=[$x['name'],$x['management_ip'],$x['vendor']];break;
        case 'switch_ports': $col=[];break;
        default: $col=[];
        }
        if($col)$lines[]=implode(' | ',array_map('strval',$col));
    }
    if($key==='switch_ports') foreach($fabric['switches']??[] as $sw)foreach($sw['ports']??[] as $x)
        $lines[]=implode(' | ',[$sw['name'],$x['name'],$x['mode'],$x['pvid'],implode(',',$x['tagged'])]);
    return implode("\n",$lines);
}
function iptm_multinic_input(): array {
    $raw = $_POST['nic'] ?? [];
    if (!is_array($raw) || count($raw) > 16) throw new RuntimeException('Troppe NIC richieste');
    $rows = [];
    foreach ($raw as $name => $x) {
        if (!is_string($name) || !preg_match('/^[A-Za-z0-9][A-Za-z0-9_.:-]{0,14}$/D', $name) || !is_array($x))
            throw new RuntimeException('Nome interfaccia non valido');
        $role = (string)($x['role'] ?? 'spare');
        if ($role === 'ignore') continue;
        foreach (['address','alias_address','gateway','speed','priority'] as $field)
            if (isset($x[$field]) && !is_scalar($x[$field])) throw new RuntimeException('Campo interfaccia non valido');
        $rows[] = ['name'=>$name, 'role'=>$role,
            'address'=>trim((string)($x['address']??'')), 'alias_address'=>trim((string)($x['alias_address']??'')), 'gateway'=>trim((string)($x['gateway']??'')),
            'dhcp'=>($x['dhcp']??'')==='1',
            'capacity_mbps'=>trim((string)($x['speed']??'0')) ?: '0',
            'priority'=>trim((string)($x['priority']??'100')) ?: '100'];
    }
    return ['backend'=>(string)($_POST['backend']??''), 'strategy'=>(string)($_POST['strategy']??''), 'nics'=>$rows, 'fabric'=>iptm_fabric_post()];
}
function pg_multinic(): void {
    iptm_routing_panel();
    $ro=($_SESSION['role']??'viewer')!=='admin';
    [$rc,$out,$err]=priv('multi-nic',null,['status']);
    $status=$rc===0?json_decode($out,true):null;
    if(!is_array($status)||empty($status['ok'])){
        echo '<div class="msg err">Impossibile leggere le interfacce: '.h(substr($err?:$out,0,240)).'</div>';return;
    }
    echo '<p class="mut">Editor NetworkManager: per aggiungere o rimuovere porte bond/bridge tramite un clone inattivo usa le proprietà <code>connection.controller</code> (UUID del master) e <code>connection.port-type</code> (bond o bridge); per scollegare la porta imposta entrambe a stringa vuota. L’attivazione richiede sempre un checkpoint D-Bus e conferma.</p>';
    echo '<p class="mut">Riferimento funzionale per la gestione completa NetworkManager: <a target="_blank" rel="noopener noreferrer" href="https://github.com/cockpit-project/cockpit">Cockpit Networking</a>. Non installato da IPTM; le modifiche alla NIC di gestione richiedono sempre checkpoint e conferma.</p>';
    $preview=$status['fabric_preview']??null;
    if(is_array($preview)){
        echo '<details class="card"><summary><b>Matrice segmentazione VLAN (bozza salvata)</b></summary><p class="mut">Solo pianificazione IPv4 NEW: nessuna configurazione di rete, DHCP o firewall applicata. Il default della zona vale anche tra VLAN della stessa zona; le risposte e i servizi locali non sono simulati.</p>';
        if(isset($preview['error']))echo '<p class="msg warn">'.h((string)$preview['error']).'</p>';
        else{
            $rows=(array)($preview['vlan_policy_matrix_preview']??[]);
            echo '<div data-iptm-layout="scroll"><table><thead><tr><th>Ingresso / origine</th><th>Uscita / destinazione</th><th>Policy</th><th>Motivo</th><th>Predicato NEW (anteprima)</th></tr></thead><tbody>';
            foreach(array_slice($rows,0,128) as $r)echo '<tr><td>'.h($r['in'].' / '.$r['source']).'</td><td>'.h($r['out'].' / '.$r['destination']).'</td><td>'.h($r['action']).'</td><td>'.h(($r['reason']??'')==='explicit'?'Esplicita':'Default zona').'</td><td><code>'.h((string)($r['predicate']??'')).'</code></td></tr>';
            echo '</tbody></table></div><p class="mut">'.(int)($preview['row_count']??count($rows)).' percorsi in bozza (visualizzati al massimo 128).</p>';
        }
        echo '</details>';
    }
    $inv=(array)($status['inventory']??[]);
    $ifs=[];$physical=[];$primary='';$routes=(array)($inv['default_routes']??[]);
    $default=(string)($routes[0]['dev']??'');
    foreach((array)($inv['interfaces']??[]) as $nic){
        if(!is_array($nic) || empty($nic['name']) || $nic['name']==='bonding_masters')continue;
        $ifs[(string)$nic['name']]=$nic;
        if(!empty($nic['physical']))$physical[(string)$nic['name']]=$nic;
    }
    [$frc,$fout,] = priv('net-audit',null,['pihole-dhcp']);
    $ftlRaw=$frc===0?json_decode($fout,true):null;
    $ftl=is_array($ftlRaw)?(array)($ftlRaw['fields']??[]):[];
    $ftlName=(string)($ftl['interface']??'');
    $primary=isset($ifs[$default])?$default:($ftlName!==''&&isset($ifs[$ftlName])?$ftlName:'');
    $nmActive=!empty($inv['managers']['networkmanager']['active']);
    $client=(string)($_SERVER['REMOTE_ADDR']??'');
    $clientOK=(bool)filter_var($client,FILTER_VALIDATE_IP,FILTER_FLAG_IPV4)&&$client!=='127.0.0.1';
    $spares=[];
    foreach($physical as $name=>$nic){
        if(!empty($nic['master'])||$name===$primary||$name===$default)continue;
        $spares[$name]=$nic;
    }
    if (function_exists('iptm_operator_insights')) iptm_operator_insights('network');
    echo '<div class="iptm-nm-console" id="iptm-nm-console">';
    echo '<div class="iptm-nm-head"><div><h2>Interfacce e DHCP</h2><p>Interfacce, VLAN e DHCP.</p></div>';
    echo '<a class="s" href="?p=diag">Diagnostica</a></div>';
    echo '<div class="iptm-nm-overview">';
    foreach([['Gestore',$nmActive?'NetworkManager':'Altro gestore'],['Rete primaria',$primary?:'Da scegliere'],['Uscita Internet',$default?:'Assente'],['Schede fisiche',(string)count($physical)]] as $cell)
        echo '<div><small>'.h($cell[0]).'</small><strong>'.h($cell[1]).'</strong></div>';
    echo '</div>';
    if(!$nmActive)echo '<div class="msg warn">NetworkManager non è attivo. I controlli operativi sono disabilitati; nessun cambio di gestore automatico.</div>';
    if(!$ftlName)echo '<div class="msg warn">Pi-hole non ha un’interfaccia esplicita: prima di attivare un nuovo segmento, vincola il DNS/DHCP al master primario tramite Pi-hole.</div>';
    elseif($primary!=='' && $ftlName!==$primary)echo '<div class="msg err">Pi-hole DHCP su '.h($ftlName).' anziché su '.h($primary).'. Correggi l’interfaccia Pi-hole prima di attivare la rete secondaria.</div>';
    if($ro)echo '<p class="mut">Accesso in sola lettura.</p>';
    echo '<section class="card iptm-nm-section"><div class="iptm-nm-title"><h3>Schede e collegamenti</h3><span>Stato Linux / NetworkManager</span></div>';
    echo '<div class="iptm-nm-cards">';
    foreach($ifs as $name=>$nic){
        $physicalNIC=!empty($nic['physical']);$slave=(string)($nic['master']??'');
        $protected=(!$physicalNIC || $slave!=='' || $name===$default || $name===$primary);
        $ips=(array)($nic['ipv4']??[]);$state=strtoupper((string)($nic['state']??'UNKNOWN'));
        $carrier=(string)($nic['carrier']??'?');
        $stateDescription=$state==='UP'?'Attiva':($carrier==='0'?'Cavo scollegato':($state==='DOWN'?'Non connessa':$state));
        echo '<article class="iptm-nm-card"><div class="iptm-nm-card-head"><div><strong>'.h($name).'</strong> <span class="iptm-nm-tag">'.h($physicalNIC?'Ethernet':(string)($nic['kind']??'virtuale')).'</span></div>';
        echo '<span class="iptm-nm-state" data-state="'.h($state).'">'.h($stateDescription).'</span></div>';
        if($slave!=='')echo '<p class="mut">Membro di <b>'.h($slave).'</b>: non è una NIC indipendente. Per disattivarla dal bond serve una transazione sul controller, con checkpoint e console di recupero; non usare il comando generico Disconnetti.</p>';
        echo '<div class="iptm-nm-ips"><b>IPv4</b> '.h(implode(', ',$ips)?:'Nessun indirizzo').'</div>';
        $speed=(int)($nic['speed_mbps']??0);if($speed>0)echo '<p class="mut">Velocità link: '.(int)$speed.' Mbit/s</p>';
        if(!$ro && $nmActive && $clientOK && !$protected){
            [$crc,$cout,] = priv('nm-safe',null,['check',$name,$client]);
            $check=$crc===0?json_decode($cout,true):null;
            if(is_array($check) && !empty($check['safe_to_disconnect'])){
                $owned=!empty($check['managed_profile']);
                $profileIps=$owned?(string)($check['profile_ipv4']??''):implode(', ',$ips);
                $profileMtu=(int)($check['profile_mtu']??1500);if($profileMtu<576||$profileMtu>9000)$profileMtu=1500;
                $profileMetric=(int)($check['profile_metric']??300);if($profileMetric<1||$profileMetric>9999)$profileMetric=300;
                echo '<form method="post" class="iptm-nm-editor">'.fh('p=multinic');
                echo '<input type="hidden" name="action" value="nm_profile_save"><input type="hidden" name="nm_device" value="'.h($name).'">';
                echo '<label>Indirizzi IPv4 <small>(separati da virgola)</small><input name="nm_ips" required maxlength="320" placeholder="192.168.20.1/24, 192.168.21.1/24" value="'.h($profileIps).'" autocomplete="off"></label>';
                echo '<div class="iptm-nm-settings"><label>MTU<input type="number" name="nm_mtu" min="576" max="9000" value="'.(int)$profileMtu.'" required></label>';
                echo '<label>Metrica<input type="number" name="nm_metric" min="1" max="9999" value="'.(int)$profileMetric.'" required></label></div>';
                echo '<p class="mut">Profilo salvato, ma non attivo. Gateway, DNS e DHCP invariati.</p>';
                echo '<button class="s" type="submit">'.($owned?'Aggiorna profilo':'Salva profilo').'</button></form>';
                if($owned){
                    echo '<div class="iptm-nm-actions">';
                    foreach(['up'=>'Attiva connessione','down'=>'Disattiva connessione'] as $verb=>$label){
                        echo '<form method="post">'.fh('p=multinic').'<input type="hidden" name="action" value="nm_device_control">';
                        echo '<input type="hidden" name="nm_device" value="'.h($name).'"><input type="hidden" name="nm_verb" value="'.h($verb).'">';
                        echo '<button class="s" type="submit"'.($verb==='down'?'':'').'>'.h($label).'</button></form>';
                    }
                    echo '</div>';
                }
            } else echo '<p class="mut">Non modificabile: '.h(implode(', ',(array)($check['blockers']??['controllo di sicurezza non riuscito']))).'</p>';
        } else echo '<p class="mut">'.h($protected?'Interfaccia protetta: modifica soltanto da console con recupero.':'Controllo non disponibile per questa sessione.').'</p>';
        echo '</article>';
    }
    echo '</div></section>';
    echo '<section class="card iptm-nm-section"><div class="iptm-nm-title"><h3>Bond e porte</h3><span>Profili offline dal web; aggancio live solo dalla console con checkpoint NetworkManager</span></div>';
    $bonds=[];
    foreach($ifs as $name=>$nic)if((string)($nic['kind']??'')==='bond'||preg_match('/^bond[0-9]+$/D',$name))$bonds[$name]=$nic;
    if(!$bonds)echo '<p class="mut">Nessun bond rilevato.</p>';
    foreach($bonds as $bond=>$nic){
        $ports=[];foreach($physical as $name=>$child)if(($child['master']??'')===$bond)$ports[]=$name;
        echo '<div class="iptm-nm-bond"><b>'.h($bond).'</b><p>'.h($ports?implode(' + ',$ports):'Nessuna porta rilevata').'</p><small>Attiva/disattiva porte del bond soltanto da console con checkpoint: <code>sudo iptm-helper nm-bond-live attach PORTA '.h($bond).'</code> oppure <code>sudo iptm-helper nm-bond-live detach PORTA '.h($bond).'</code>. Il distacco della porta attiva del bond è intenzionalmente bloccato.</small>';
        if(!$ro && $nmActive && $clientOK && $spares){
            echo '<form method="post" class="iptm-nm-bond-form">'.fh('p=multinic');
            echo '<input type="hidden" name="action" value="nm_bond_port"><input type="hidden" name="nm_bond" value="'.h($bond).'">';
            echo '<label>Porta disponibile<select name="nm_device">';foreach($spares as $name=>$port)echo '<option value="'.h($name).'">'.h($name).'</option>';echo '</select></label>';
            echo '<button class="s" type="submit" name="nm_bond_action" value="bond-add">Prepara porta</button>';
            echo '<button class="s" type="submit" name="nm_bond_action" value="bond-remove">Rimuovi profilo IPTM</button></form>';
            echo '<p class="mut">Solo profili IPTM inattivi. Le porte attive e quelle della sessione rimangono protette.</p>';
        }
        echo '</div>';
    }
    echo '</section>';
    echo '<section class="card iptm-nm-section" id="iptm-dhcp-wizard"><div class="iptm-nm-title"><h3>Server DHCP</h3><span>Pi-hole per la LAN; DHCP dedicato sulla seconda rete</span></div>';
    echo '<div class="iptm-nm-dhcp-grid"><div><b>Pi-hole · primario</b>';
    echo '<p>Interfaccia: <strong>'.h($ftlName?:'Non impostata').'</strong></p>';
    echo '<p>Pool: '.h((string)($ftl['start']??'n/d')).' – '.h((string)($ftl['end']??'n/d')).'</p>';
    echo '<p>Gateway: '.h((string)($ftl['router']??'n/d')).'</p>';
    echo '<p class="mut">Pi-hole resta sull’interfaccia selezionata.</p></div>';
    echo '<div><b>DHCP secondario</b>';
    if(!$spares)echo '<p>Nessuna scheda fisica indipendente disponibile.</p>';
    else {
        echo '<p>Puoi configurare la rete anche senza cavo; il server DHCP richiede collegamento e isolamento L2.</p>';
        if(!$ro){
            echo '<form method="post" class="iptm-nm-dhcp-form">'.fh('p=multinic');
            echo '<input type="hidden" name="dhcp_primary_interface" value="'.h($primary).'">';
            $primaryIp=(string)(($ifs[$primary]['ipv4']??[])[0]??'');
            echo '<input type="hidden" name="dhcp_primary_address" value="'.h($primaryIp).'">';
            foreach(['start','end','gateway'] as $field)echo '<input type="hidden" name="dhcp_primary_'.h($field).'" value="'.h((string)($ftl[$field==='gateway'?'router':$field]??'')).'">';
            echo '<label>Interfaccia secondaria<select name="dhcp_secondary_interface">';
            foreach($spares as $name=>$nic)echo '<option value="'.h($name).'">'.h($name).' · '.h((string)($nic['state']??'')).'</option>';
            echo '</select></label><label>IP server CIDR<input name="dhcp_secondary_address" placeholder="192.168.20.1/24" maxlength="32" required></label>';
            foreach([['start','Inizio pool'],['end','Fine pool'],['gateway','Gateway'],['dns','DNS Pi-hole']] as $pair)
                echo '<label>'.h($pair[1]).'<input name="dhcp_secondary_'.h($pair[0]).'" maxlength="32" placeholder="192.168.20.50" required></label>';
            echo '<button class="s" type="submit" name="action" value="dhcp_dual_preview">Controlla pool e subnet</button></form>';
            if(is_array($_SESSION['iptm_dual_dhcp_preview']??null))echo '<p class="mut">Validazione completata: il servizio DHCP <b>non è stato avviato</b>.</p>';

            echo '<div class="card"><h3>Reservation DHCP (static host)</h3>';
            echo '<p class="mut">Verifica MAC/IP/hostname rispetto a subnet e pool. <b>Controlla</b> solo valida; <b>Applica su Pi-hole</b> scrive `dhcp.hosts` tramite pihole-FTL.</p>';
            $chk=$_SESSION['iptm_dhcp_reservations_check']??null;
            if(is_array($chk)){
                if(!empty($chk['ok'])) echo '<p class="msg ok">Ultimo controllo: <b>'.(int)($chk['count']??0).'</b> reservation valide · subnet '.h((string)($chk['subnet']??'')).'</p>';
                else {
                    echo '<div class="msg err"><b>Errori reservation</b><ul>';
                    foreach((array)($chk['errors']??[]) as $e){
                        if(!is_array($e)) continue;
                        echo '<li>'.h((string)($e['code']??'err')).': '.h((string)($e['message']??'')).(isset($e['index'])?' (riga '.(((int)$e['index'])+1).')':'').'</li>';
                    }
                    if(!empty($chk['error'])) echo '<li>'.h((string)$chk['error']).'</li>';
                    echo '</ul></div>';
                }
                if(!empty($chk['warnings']) && is_array($chk['warnings'])){
                    echo '<div class="msg warn"><b>Avvisi</b><ul>';
                    foreach($chk['warnings'] as $w){
                        if(!is_array($w)) continue;
                        echo '<li>'.h((string)($w['message']??'')).'</li>';
                    }
                    echo '</ul></div>';
                }
            }
            $ftlAddr=h((string)($primaryIp??''));
            echo '<form method="post" class="iptm-classic-form">'.fh('p=multinic');
            echo '<label>Server CIDR<input name="dhcp_res_address" value="'.$ftlAddr.'" maxlength="32" required placeholder="192.168.1.1/24"></label>';
            echo '<label>Pool start<input name="dhcp_res_start" value="'.h((string)($ftl['start']??'')).'" maxlength="32" required></label>';
            echo '<label>Pool end<input name="dhcp_res_end" value="'.h((string)($ftl['end']??'')).'" maxlength="32" required></label>';
            echo '<label>Gateway<input name="dhcp_res_gateway" value="'.h((string)($ftl['router']??'')).'" maxlength="32" required></label>';
            echo '<label>Reservation (una per riga: <code>mac ip [hostname]</code> oppure JSON)<textarea name="dhcp_reservations" rows="6" maxlength="60000" placeholder="aa:bb:cc:dd:ee:ff 192.168.1.50 laptop-soggiorno"></textarea></label>';
            echo '<label><input type="checkbox" name="allow_in_pool" value="1"> Consentire IP dentro il pool dinamico (solo avviso)</label>';
            echo '<p class="ops"><button class="s" type="submit" name="action" value="dhcp_reservations_check">Controlla</button> ';
            echo '<button class="g" type="submit" name="action" value="dhcp_reservations_apply" data-iptm-confirm="Scrivere queste prenotazioni su Pi-hole (dhcp.hosts)?">Applica su Pi-hole</button></p></form></div>';

            echo '<details class="iptm-dhcp-activate"><summary>Attivazione DHCP da console</summary><p>Prima configura e attiva la scheda con IP statico e verifica che Pi-hole resti sul master primario. Per l&#39;attivazione usa il terminale locale e conferma la separazione fisica delle reti.</p><code>sudo iptm-helper net-runtime install-guard</code><p>Prepara il piano con <code>net-runtime dhcp-stage</code>, quindi usa <code>apply HASH</code> e <code>confirm TOKEN</code> entro 180 secondi. Nessuna attivazione automatica da questa pagina.</p></details>';
        }
    }
    [$nmrc,$nmout] = priv('nm-editor',null,['inventory']);
    $nmdata=$nmrc===0?json_decode($nmout,true):null;
    echo '<section class="card"><h3>NetworkManager · editor completo proprietà</h3>';
    echo '<p class="mut">Modifica i profili NetworkManager. Le connessioni attive non cambiano finché non esegui una prova protetta.</p>';
    if(is_array($nmdata)&&!empty($nmdata['ok'])){
        echo '<details><summary>Dispositivi e connessioni reali</summary><pre>'.h((string)($nmdata['devices']??'')).'</pre></details>';
        echo '<table><tr><th>UUID</th><th>Nome · tipo · interfaccia</th></tr>';
        foreach(array_slice((array)($nmdata['profiles']??[]),0,80) as $profile){
            if(!is_array($profile))continue;
            echo '<tr><td><code>'.h((string)($profile['uuid']??'')).'</code></td><td>'.h(implode(' · ',(array)($profile['properties']??[]))).'</td></tr>';
        }
        echo '</table>';
    }else echo '<p class="msg warn">NetworkManager non disponibile o inventario non leggibile.</p>';
    if(!$ro){
        echo '<form method="post">'.fh('p=multinic').'<input type="hidden" name="action" value="nm_editor_stage">';
        echo '<label>UUID connessione da clonare<input name="nm_uuid" required maxlength="36" placeholder="xxxxxxxx-xxxx-xxxx-xxxx-xxxxxxxxxxxx"></label>';
        echo '<label>Proprietà NM in formato JSON<textarea rows="6" name="nm_properties" maxlength="8192" required placeholder="Impostazioni NM in JSON"></textarea></label>';
        echo '<button class="s">Valida e prepara un clone inattivo</button></form>';
        $pending=$_SESSION['iptm_nm_editor']??null;
        if(is_array($pending)&&time()-(int)($pending['created']??0)<900){
            $hash=(string)($pending['hash']??'');
            echo '<form method="post">'.fh('p=multinic').'<input type="hidden" name="action" value="nm_editor_apply"><input type="hidden" name="nm_sha256" value="'.h($hash).'"><p class="mut">Piano verificato: <code>'.h($hash).'</code></p><button class="g">Crea clone NetworkManager, senza attivarlo</button></form>';
        }
    }
    $clone=(string)($_SESSION['iptm_nm_clone']??'');
    if(!$ro&&preg_match('/^[a-fA-F0-9-]{36}$/D',$clone)){
        echo '<h4>Attiva clone con checkpoint NetworkManager (180 secondi)</h4>';
        echo '<form method="post">'.fh('p=multinic').'<input type="hidden" name="action" value="nm_activate_trial"><input type="hidden" name="clone_uuid" value="'.h($clone).'">';
        echo '<label>Dispositivo da riconfigurare<select name="trial_iface">';
        foreach(array_keys($ifs) as $name)echo '<option value="'.h($name).'">'.h($name).'</option>';
        echo '</select></label><button class="g">Attiva profilo in prova protetta</button></form>';
    }
    $trial=$_SESSION['iptm_nm_trial']??null;
    if(!$ro&&is_array($trial)&&time()-(int)($trial['created']??0)<180){
        $token=(string)($trial['token']??'');
        if(preg_match('/^[a-f0-9]{24}$/D',$token)){
            echo '<p class="msg warn">Checkpoint NM attivo. Prima della conferma verifica gateway, DHCP, Pi-hole, accesso web e SSH.</p>';
            foreach(['nm_trial_confirm'=>'Conferma checkpoint','nm_trial_revert'=>'Ripristina subito'] as $action=>$label)
                echo '<form method="post">'.fh('p=multinic').'<input type="hidden" name="action" value="'.h($action).'"><input type="hidden" name="trial_token" value="'.h($token).'"><button class="'.($action==='nm_trial_revert'?'d':'g').'">'.h($label).'</button></form>';
        }
    }
    echo '</section>';
    echo '</div></div></section>';
    echo '</div>'; // Removed obsolete advanced-network shortcuts card.

}

/** Bounded iproute2 JSON formatting. Unknown selectors remain visible as JSON. */
function iptm_routing_rows(string $json,int $limit=200): array {
    if(strlen($json)>1048576)throw new RuntimeException('Dump routing oltre il limite.');
    $items=json_decode($json,true,32,JSON_THROW_ON_ERROR);
    if(!is_array($items)||!array_is_list($items))throw new RuntimeException('Dump routing non valido.');
    $rows=[];$limit=max(1,min(500,$limit));
    foreach($items as $item){
        if(!is_array($item)||!$item||array_is_list($item))throw new RuntimeException('Elemento routing non valido.');
        if(count($rows)>=$limit)continue;
        $field=static function(string $key)use($item): string{
            $v=$item[$key]??null;
            return is_string($v)||is_int($v)?(string)$v:'—';
        };
        $rows[]=[$field('priority'),$field('table'),$field('dst'),$field('dev'),$field('gateway'),$field('metric'),json_encode($item,JSON_UNESCAPED_UNICODE|JSON_UNESCAPED_SLASHES|JSON_THROW_ON_ERROR)];
    }
    return ['total'=>count($items),'rows'=>$rows,'truncated'=>count($items)>count($rows)];
}

/** Offline network candidate compiler. Never calls ip, systemctl or a privileged helper. */
function iptm_plan_iface(mixed $v): string {
    if(!is_string($v)||!preg_match('/^[A-Za-z0-9][A-Za-z0-9_.-]{0,14}$/D',$v)||$v==='lo')throw new InvalidArgumentException('Interfaccia non valida.');
    return $v;
}
function iptm_plan_ip(mixed $v,int $family): string {
    if(!is_string($v)||strlen($v)>64||!filter_var($v,FILTER_VALIDATE_IP,$family===4?FILTER_FLAG_IPV4:FILTER_FLAG_IPV6))throw new InvalidArgumentException('Indirizzo IP non valido.');
    return inet_ntop(inet_pton($v));
}
function iptm_plan_prefix(mixed $v,int $family,bool $strict=true): array {
    if(!is_string($v)||strlen($v)>80||!preg_match('~^([^/]+)/([0-9]{1,3})$~D',$v,$m))throw new InvalidArgumentException('Prefisso CIDR non valido.');
    $ip=iptm_plan_ip($m[1],$family);$p=(int)$m[2];$max=$family===4?32:128;
    if($p<1||$p>$max)throw new InvalidArgumentException('Lunghezza prefisso non valida.');
    $b=inet_pton($ip);$network=$b;
    for($i=0;$i<strlen($b);$i++){$bits=max(0,min(8,$p-8*$i));$mask=$bits===0?0:(255<<(8-$bits))&255;$network[$i]=chr(ord($b[$i])&$mask);}
    if($strict&&$network!==$b)throw new InvalidArgumentException('Usare il prefisso di rete canonico, non un indirizzo host.');
    return [$network,$p,$ip];
}
function iptm_plan_in_prefix(string $ip,string $network,int $p): bool {
    $b=inet_pton($ip);if($b===false||strlen($b)!==strlen($network))return false;
    for($i=0;$i<strlen($b);$i++){
        $bits=max(0,min(8,$p-8*$i));if(!$bits)break;
        $mask=(255<<(8-$bits))&255;
        if((ord($b[$i])&$mask)!==(ord($network[$i])&$mask))return false;
    }return true;
}
function iptm_plan_unicast(string $ip,int $family,bool $linkLocal=false): bool {
    $b=inet_pton($ip);
    if($family===4){$a=ord($b[0]);return $a>0&&$a!==127&&$a<224&&!($a===169&&ord($b[1])===254);}
    $a=ord($b[0]);$c=ord($b[1]);
    return ($a&0xe0)===0x20||($a&0xfe)===0xfc||($linkLocal&&$a===0xfe&&($c&0xc0)===0x80);
}
function iptm_plan_fields(array $row,array $keys): void {
    if(array_is_list($row)||array_diff(array_keys($row),$keys)||array_diff($keys,array_keys($row)))throw new InvalidArgumentException('Campi non previsti o mancanti.');
}
function iptm_plan_pd(array $config): array {
    iptm_plan_fields($config,['prefix','wan','segments']);
    [$network,$bits]=iptm_plan_prefix($config['prefix'],6);
    if($bits<32||$bits>64||!iptm_plan_unicast(inet_ntop($network),6)||((ord($network[0])&0xe0)!==0x20))throw new InvalidArgumentException('PD: usare un prefisso globale /32–/64.');
    $wan=iptm_plan_iface($config['wan']);$segments=$config['segments'];
    if(!is_array($segments)||!array_is_list($segments)||count($segments)<1||count($segments)>64)throw new InvalidArgumentException('PD: da 1 a 64 segmenti.');
    $used=[];$interfaces=[];$rows=[];
    foreach($segments as $segment){
        if(!is_array($segment))throw new InvalidArgumentException('PD: segmento non valido.');
        iptm_plan_fields($segment,['interface','id']);
        $iface=iptm_plan_iface($segment['interface']);$id=$segment['id'];
        if(!is_string($id)||!preg_match('/^[0-9a-fA-F]{1,8}$/D',$id))throw new InvalidArgumentException('PD: ID sottorete esadecimale fino a 8 cifre.');
        $slot=hexdec($id);$max=2**(64-$bits);
        if($slot>=$max||isset($used[(string)$slot])||isset($interfaces[$iface])||$iface===$wan)throw new InvalidArgumentException('PD: ID o interfaccia duplicata/fuori prefisso.');
        $used[(string)$slot]=true;$interfaces[$iface]=true;
        $prefix=$network;
        for($bit=63;$bit>=$bits;$bit--){
            $offset=63-$bit;if((intdiv((int)$slot,2**$offset)%2)===1){$i=intdiv($bit,8);$prefix[$i]=chr(ord($prefix[$i])|(1<<(7-$bit%8)));}
        }
        $router=$prefix;$router[15]=chr(1);
        $rows[]=[$iface,dechex((int)$slot),inet_ntop($prefix).'/64',inet_ntop($router).'/64'];
    }
    $out=[];
    $wanFragment="[Network]\nDHCP=ipv6\nIPv6AcceptRA=yes\n\n[DHCPv6]\nPrefixDelegationHint=::/".$bits."\n";
    $out[]=[$wan,'WAN','','',$wanFragment];
    foreach($rows as $row){
        [$iface,$id,$prefix,$router]=$row;
        $fragment="[Network]\nIPv6SendRA=yes\nDHCPPrefixDelegation=yes\n\n[DHCPPrefixDelegation]\nUplinkInterface=".$wan."\nSubnetId=0x".$id."\nAssign=yes\nAnnounce=yes\nToken=::1\n";
        $out[]=[$iface,$id,$prefix,$router,$fragment];
    }
    return ['rows'=>$out,'headers'=>['Interfaccia','ID stabile','Prefisso /64','Gateway proposto','Frammento networkd candidato'],'notice'=>'Frammenti per systemd-networkd da integrare nelle configurazioni esistenti, non file da installare alla cieca. Non avvia DHCPv6-PD, non pubblica RA e non modifica il firewall. DHCP=ipv6 non preserva automaticamente un profilo DHCPv4: adeguare al gestore reale. Rinnovo e lifetime richiedono transazione firewall coordinata.'];
}
/** Offline renumbering candidate. No lease acquisition, no RA or firewall writes. */
function iptm_plan_pd_transition(array $config): array {
    iptm_plan_fields($config,['old_prefix','new_prefix','wan','segments','old_valid_seconds','new_preferred_seconds','new_valid_seconds','grace_seconds']);
    foreach(['old_valid_seconds','new_preferred_seconds','new_valid_seconds','grace_seconds'] as $k){
        if(!is_int($config[$k])||$config[$k]<0||$config[$k]>2592000)throw new InvalidArgumentException('PD: durata da 0 a 2592000 secondi.');
    }
    if($config['new_valid_seconds']===0||$config['new_preferred_seconds']===0||$config['new_preferred_seconds']>$config['new_valid_seconds'])throw new InvalidArgumentException('PD: lifetime nuovo non valido.');
    $base=['wan'=>$config['wan'],'segments'=>$config['segments']];
    $old=iptm_plan_pd($base+['prefix'=>$config['old_prefix']]);
    $new=iptm_plan_pd($base+['prefix'=>$config['new_prefix']]);
    $oldBy=[];$newBy=[];
    foreach(array_slice($old['rows'],1) as $r)$oldBy[$r[2]]=$r[0];
    foreach(array_slice($new['rows'],1) as $r)$newBy[$r[2]]=$r[0];
    foreach($oldBy as $prefix=>$iface){if(isset($newBy[$prefix])&&$newBy[$prefix]!==$iface)throw new InvalidArgumentException('PD: sovrapposizione fra segmenti vecchi e nuovi.');}
    $grace=min($config['old_valid_seconds'],$config['grace_seconds'],$config['new_valid_seconds']);
    $rows=[];
    foreach(array_slice($new['rows'],1) as $r){
        $rows[]=[$r[0],$r[2],'Nuovo / rinnovato',$config['new_preferred_seconds'],$config['new_valid_seconds'],'Candidato: includere nel set della zona'];
    }
    foreach(array_slice($old['rows'],1) as $r){
        if(isset($newBy[$r[2]]))continue;
        $rows[]=[$r[0],$r[2],$grace?'Deprecato':'Scaduto',0,$grace,$grace?'Candidato: mantenere solo durante transizione':'Candidato: rimuovere dalla zona'];
    }
    return ['rows'=>$rows,'headers'=>['Interfaccia','Prefisso /64','Stato candidato','Preferred (s)','Valid (s)','Azione proposta firewall'],'notice'=>'Piano relativo ai lifetime forniti manualmente. Non verifica lease ISP, routing o raggiungibilità del vecchio prefisso. Prima di pubblicare RA occorre confermare la proprietà e la raggiungibilità dei prefissi e applicare atomicamente la policy per ciascuna zona. Nessuna modifica persistente; la scadenza effettiva non è automatizzata.'];
}
function iptm_plan_vrrp(array $config): array {
    iptm_plan_fields($config,['family','interface','node_a','node_b','vip','vrid']);
    $family=$config['family'];if(!in_array($family,[4,6],true))throw new InvalidArgumentException('Famiglia VRRP non valida.');
    $iface=iptm_plan_iface($config['interface']);$a=iptm_plan_ip($config['node_a'],$family);$b=iptm_plan_ip($config['node_b'],$family);
    [$network,$bits,$vip]=iptm_plan_prefix($config['vip'],$family,false);
    if($bits>($family===4?30:64)||count(array_unique([$a,$b,$vip]))!==3)throw new InvalidArgumentException('VRRP: indirizzi distinti e rete condivisa obbligatori.');
    foreach([$a,$b,$vip] as $x){
        if(!iptm_plan_unicast($x,$family)||!iptm_plan_in_prefix($x,$network,$bits)||inet_pton($x)===$network)throw new InvalidArgumentException('VRRP: indirizzo non valido o fuori subnet VIP.');
        if($family===4&&((ip2long($x)|((1<<(32-$bits))-1))===ip2long($x)))throw new InvalidArgumentException('VRRP: broadcast non ammesso.');
    }
    $id=$config['vrid'];if(!is_int($id)||$id<1||$id>255)throw new InvalidArgumentException('VRRP: VRID da 1 a 255.');
    // Both nodes BACKUP, no preemption, no scripts, no inline secrets.
    $render=static function($local,$peer,$priority)use($iface,$family,$vip,$bits,$id){
        return "vrrp_instance IPTM_".$family."_".$id." {\n    state BACKUP\n    interface ".$iface."\n    version 3\n    virtual_router_id ".$id."\n    priority ".$priority."\n    advert_int 1\n    nopreempt\n    unicast_src_ip ".$local."\n    check_unicast_src\n    unicast_peer {\n        ".$peer."\n    }\n    virtual_ipaddress {\n        ".$vip."/".$bits." dev ".$iface."\n    }\n}\n";
    };
    return ['rows'=>[['Nodo A',$render($a,$b,150)],['Nodo B',$render($b,$a,100)]],'headers'=>['Nodo','Frammento Keepalived candidato'],'notice'=>'Non installato né avviato. VRRP non replica conntrack, non garantisce fencing o assenza split-brain. Richiede NIC realmente distinte, peer autenticati a livello rete, verifica VRID e test su due nodi.'];
}
function iptm_plan_pbr6(array $config): array {
    iptm_plan_fields($config,['source','lan','wan','gateway','table','priority']);
    [$net,$bits]=iptm_plan_prefix($config['source'],6);
    $source=inet_ntop($net).'/'.$bits;$lan=iptm_plan_iface($config['lan']);$wan=iptm_plan_iface($config['wan']);
    $gateway=iptm_plan_ip($config['gateway'],6);$table=$config['table'];$priority=$config['priority'];
    if($lan===$wan||$bits<48||!iptm_plan_unicast(inet_ntop($net),6)||!iptm_plan_unicast($gateway,6,true)||iptm_plan_in_prefix($gateway,$net,$bits))throw new InvalidArgumentException('PBR IPv6: sorgente /48–/128 e gateway WAN distinto richiesti.');
    if(!is_int($table)||$table<300||$table>399||!is_int($priority)||$priority<13000||$priority>13997)throw new InvalidArgumentException('PBR IPv6: tabella 300–399, priorità iniziale 13000–13997 (tre regole consecutive).');
    $plan=['schema'=>1,'pbr6'=>[['source'=>$source,'lan'=>$lan,'wan'=>$wan,'gateway'=>$gateway,'table'=>$table,'priority'=>$priority]]];
    return ['rows'=>[['RPDB interna','from '.$source.' iif '.$lan.' lookup main suppress_prefixlength 0 priority '.$priority],['RPDB WAN','lookup '.$table.' priority '.($priority+1)],['Fallback','prohibit priority '.($priority+2)],['Route candidata','default via '.$gateway.' dev '.$wan.' table '.$table],['Piano console JSON',json_encode($plan,JSON_UNESCAPED_SLASHES|JSON_THROW_ON_ERROR)]],'headers'=>['Elemento','Proposta'],'notice'=>'Candidato per il runtime root stage/apply/confirm con watchdog. La GUI non modifica route. Il kernel conserva le route più specifiche della main; lookup dedicato e prohibit evitano il fallback alla default main in assenza della route dedicata. Non rileva guasti del gateway e non effettua failover automatico, NAT66 o rinumerazione.'];
}

function iptm_plan_proxyarp(array $config): array {
    iptm_plan_fields($config,['address','wan','downstream','upstream_peer']);
    $a=iptm_plan_ip($config['address'],4);$peer=iptm_plan_ip($config['upstream_peer'],4);
    $wan=iptm_plan_iface($config['wan']);$down=iptm_plan_iface($config['downstream']);
    if($wan===$down||$a===$peer||!iptm_plan_unicast($a,4)||!iptm_plan_unicast($peer,4))throw new InvalidArgumentException('Proxy ARP: host distinti e due NIC richiesti.');
    $plan=['schema'=>1,'proxyarp'=>[['address'=>$a,'wan'=>$wan,'downstream'=>$down,'upstream_peer'=>$peer]]];
    return ['rows'=>[['Entry candidata',$a.' proxy su '.$wan],['Verifica routing',$peer.' → '.$a.' ingresso '.$wan.' uscita '.$down],['Piano console JSON',json_encode($plan,JSON_UNESCAPED_SLASHES|JSON_THROW_ON_ERROR)]],'headers'=>['Elemento','Proposta'],'notice'=>'Proxy ARP selettivo esclusivamente su route già esistente verso downstream. Il runtime rifiuta entry preesistenti, forwarding inattivo o route on-link sulla WAN. Nessun sysctl globale, nessuna route o regola ACCEPT creata. Un NAT 1:1 non implica da solo il routing richiesto. Attivazione solo in trial console.'];
}

function iptm_network_candidate(string $raw): array {
    if($raw===''||strlen($raw)>16384)throw new InvalidArgumentException('Piano vuoto o troppo grande.');
    $config=json_decode($raw,true,32,JSON_THROW_ON_ERROR);
    if(!is_array($config))throw new InvalidArgumentException('Piano JSON non valido.');
    iptm_plan_fields($config,['kind','config']);
    if(!is_array($config['config']))throw new InvalidArgumentException('Configurazione non valida.');
    return match($config['kind']){
        'pd'=>iptm_plan_pd($config['config']),
        'pd-transition'=>iptm_plan_pd_transition($config['config']),
        'vrrp'=>iptm_plan_vrrp($config['config']),
        'pbr6'=>iptm_plan_pbr6($config['config']),
        'proxyarp'=>iptm_plan_proxyarp($config['config']),
        default=>throw new InvalidArgumentException('Tipo piano non supportato.')
    };
}
function iptm_network_candidate_panel(): void {
    if(($_SESSION['role']??'viewer')!=='admin')return;
    iptm_view_start('Pianificazione avanzata IPv6 e HA','Compila e verifica un candidato JSON. Nessuna modifica persistente, nessuna attivazione.');
    $examples=[
        'pd'=>['prefix'=>'2001:db8:1200::/56','wan'=>'eth0','segments'=>[['interface'=>'eth1.10','id'=>'10'],['interface'=>'eth1.20','id'=>'20']]],
        'pd-transition'=>['old_prefix'=>'2001:db8:1200::/56','new_prefix'=>'2001:db8:1300::/56','wan'=>'eth0','segments'=>[['interface'=>'eth1.10','id'=>'10']],'old_valid_seconds'=>3600,'new_preferred_seconds'=>3600,'new_valid_seconds'=>7200,'grace_seconds'=>1800],
        'vrrp'=>['family'=>4,'interface'=>'eth1','node_a'=>'192.168.10.2','node_b'=>'192.168.10.3','vip'=>'192.168.10.1/24','vrid'=>10],
        'pbr6'=>['source'=>'2001:db8:1200:10::/64','lan'=>'eth1.10','wan'=>'eth0','gateway'=>'fe80::1','table'=>300,'priority'=>13000],
        'proxyarp'=>['address'=>'192.0.2.99','wan'=>'eth0','downstream'=>'eth1','upstream_peer'=>'192.0.2.2']
    ];
    $kind=$_GET['candidate_kind']??'pd';if(!is_string($kind)||!isset($examples[$kind]))$kind='pd';
    echo '<nav class=ops aria-label="Tipi di piano di rete">';
    $labels=['pd'=>'IPv6 PD','pd-transition'=>'Rinumerazione PD','vrrp'=>'HA / VRRP','pbr6'=>'PBR IPv6','proxyarp'=>'Proxy ARP'];
    foreach(array_keys($examples) as $k)echo iptm_view_link('multinic',$labels[$k],['candidate_kind'=>$k]);
    echo '</nav>';
    $raw=$_GET['candidate_json']??json_encode(['kind'=>$kind,'config'=>$examples[$kind]],JSON_PRETTY_PRINT|JSON_UNESCAPED_SLASHES);
    if(!is_string($raw)||strlen($raw)>16384)$raw='';
    echo '<form method="get" class="iptm-workspace-form"><input type="hidden" name="p" value="multinic"><input type="hidden" name="candidate_kind" value="'.h($kind).'"><label class="fl"><span>Piano JSON (esempio modificabile)</span><textarea name="candidate_json" rows="12" maxlength="16384" required>'.h($raw).'</textarea></label><button type="submit">Verifica candidato</button></form>';
    if(isset($_GET['candidate_json'])){
        try{$r=iptm_network_candidate($raw);iptm_view_table($r['headers'],$r['rows'],'Piano candidato');echo '<p class="mut">'.h($r['notice']).'</p>';}
        catch(Throwable $e){iptm_view_error($e instanceof InvalidArgumentException?$e->getMessage():'JSON non valido.');}
    }
    iptm_view_end();
}

function iptm_routing_panel(): void {
    if(($_SESSION['role']??'viewer')!=='admin')return;
    iptm_route_lookup_panel();
    iptm_network_candidate_panel();
    iptm_view_start('Routing e policy routing','Inventario di sola lettura: non modifica route, gateway o marcature. Non verifica il failover.');
    echo iptm_view_link('multinic','Route e regole IPv4',['route_audit'=>'4']).iptm_view_link('multinic','Route e regole IPv6',['route_audit'=>'6']);
    $family=$_GET['route_audit']??'';
    if(in_array($family,['4','6'],true)){
        foreach(['Route'=>['route','show','table','all'],'Regole RPDB'=>['rule','show']] as $label=>$args){
            echo '<h3>'.h($label).'</h3>';
            try{
                [$rc,$out]=run(array_merge([BIN_IP,'-j','-'.$family],$args),null,5.0,1048576);
                if($rc!==0||!is_string($out))throw new RuntimeException('Dump non disponibile.');
                $data=iptm_routing_rows($out);
                echo '<p>'.(int)$data['total'].' elementi letti. '.($data['truncated']?'Mostrati i primi 200.':'').'</p>';
                if($data['rows'])iptm_view_table(['Priorità','Tabella','Destinazione','Interfaccia','Gateway','Metrica','Dettagli JSON'],$data['rows'],$label);
            }catch(Throwable $e){iptm_view_error('Inventario routing non disponibile o incompleto.');}
        }
        echo '<p class=mut>Le tabelle implicite e i nexthop multipli sono riportati come forniti da iproute2; i dump sono acquisiti separatamente.</p>';
    }
    iptm_view_end();
}

/** A single kernel route lookup, without packet transmission or configuration edits.
 * All arguments are validated and passed as separate argv entries. */
function iptm_route_lookup_args(array $input): array {
    $read=static function(string $k)use($input): string {
        $v=$input[$k]??'';
        if(!is_string($v)||strlen($v)>80)throw new InvalidArgumentException('Campo routing non valido.');
        return trim($v);
    };
    $dst=$read('rdst');$src=$read('rsrc');$iface=$read('riif');$mark=$read('rmark');
    $proto=$read('rproto');$sport=$read('rsport');$dport=$read('rdport');
    if(!filter_var($dst,FILTER_VALIDATE_IP))throw new InvalidArgumentException('Destinazione IP obbligatoria.');
    $bin=inet_pton($dst);$family=strlen($bin)===4?'4':'6';
    $args=['-j','-'.$family,'route','get',inet_ntop($bin)];
    if($src!==''){
        if(!filter_var($src,FILTER_VALIDATE_IP,$family==='4'?FILTER_FLAG_IPV4:FILTER_FLAG_IPV6))throw new InvalidArgumentException('Sorgente di famiglia diversa o non valida.');
        $args[]='from';$args[]=inet_ntop(inet_pton($src));
    }
    if($iface!==''){
        if($src===''||!preg_match('/^[A-Za-z0-9][A-Za-z0-9_.-]{0,14}$/D',$iface))throw new InvalidArgumentException('Per ingresso simulato servono sorgente e interfaccia valide.');
        $args[]='iif';$args[]=$iface;
    }
    if($mark!==''){
        if(!preg_match('/^0x[0-9a-fA-F]{1,8}$/D',$mark))throw new InvalidArgumentException('Mark: usare 0x seguito da 1–8 cifre esadecimali.');
        $args[]='mark';$args[]=strtolower($mark);
    }
    if(!in_array($proto,['','tcp','udp'],true))throw new InvalidArgumentException('Protocollo non valido.');
    if($proto!==''){$args[]='ipproto';$args[]=$proto;}
    foreach(['sport'=>$sport,'dport'=>$dport] as $k=>$v){
        if($v==='')continue;
        if($proto===''||!preg_match('/^[0-9]{1,5}$/D',$v)||(int)$v<1||(int)$v>65535)throw new InvalidArgumentException('Porta o protocollo non valido.');
        $args[]=$k;$args[]=(string)(int)$v;
    }
    return $args;
}
function iptm_route_lookup_panel(): void {
    if(($_SESSION['role']??'viewer')!=='admin')return;
    iptm_view_start('Verifica percorso per indirizzo','Interroga il kernel con i selettori espliciti. Non invia pacchetti, non crea policy PBR, non simula NAT, assegnazione mark o firewall. Senza mark specificata non riproduce necessariamente la selezione Multi-WAN.');
    echo '<form method="get" class="iptm-workspace-form"><input type="hidden" name="p" value="multinic"><input type="hidden" name="route_lookup" value="1"><div class="row">';
    foreach(['rdst'=>'IP destinazione','rsrc'=>'IP sorgente (facoltativo)','riif'=>'Interfaccia ingresso (facoltativa)','rmark'=>'Mark esadecimale (facoltativa)','rsport'=>'Porta sorgente','rdport'=>'Porta destinazione'] as $k=>$label){
        $v=$_GET[$k]??'';echo '<label class="fl"><span>'.h($label).'</span><input name="'.$k.'" maxlength="80" '.($k==='rdst'?'required ':'').'value="'.h(is_string($v)?substr($v,0,80):'').'"></label>';
    }
    $p=$_GET['rproto']??'';
    echo '<label class="fl"><span>Protocollo</span>'.sel('rproto',[''=>'Non specificato','tcp'=>'TCP','udp'=>'UDP'],is_string($p)?$p:'').'</label></div><div class="ops"><button>Verifica percorso</button><a class="btn s" href="?p=multinic">Azzera</a></div></form>';
    if(($_GET['route_lookup']??null)==='1'){
        try{
            $args=iptm_route_lookup_args($_GET);
            [$rc,$out]=run(array_merge([BIN_IP],$args),null,5.0,65536);
            if($rc!==0||!is_string($out))throw new RuntimeException('Lookup non riuscito: route assente, selettori incompatibili o funzione kernel non disponibile.');
            $data=iptm_routing_rows($out,20);
            if(!$data['total'])throw new RuntimeException('Nessuna risposta dal kernel.');
            iptm_view_table(['Priorità','Tabella','Destinazione','Interfaccia','Gateway','Metrica','Dettagli JSON'],$data['rows'],'Risposta routing');
            echo '<p class="mut">Risultato istantaneo, non prova di connettività o di autorizzazione. Una tabella omessa nella risposta non viene dedotta.</p>';
        }catch(InvalidArgumentException $e){iptm_view_error($e->getMessage());}
        catch(Throwable $e){iptm_view_error('Percorso non verificabile con i selettori forniti.');}
    }
    iptm_view_end();
}
