<?php
// IPTM 4: pg_zones section moved verbatim; no runtime behavior changed.
function pg_zones() {
    if (($_SESSION['role']??'')==='admin') { iptm_tuya_panel(); iptm_iot_connectivity_panel(); }
    echo '<section class="card"><h2>Prima di configurare le zone</h2><p>Le regole MAC agiscono solo sul traffico che attraversa questo firewall. Dispositivi nella stessa rete possono comunicare direttamente: per isolamento reale servono VLAN o reti separate. Le regole IPv4 non proteggono IPv6.</p><p><a class="btn s" href="?p=apply">Controlla e applica la bozza</a></p></section>';
    // Ispirato a IPFire (RED/GREEN/BLUE/ORANGE) e alle zone OpenWRT/pfSense
    $S = S_get(); $if = sys_ifaces(); $L = live_state();
    $wan = (string)($S['wan_if'] ?? ''); $lan = (string)($S['lan_if'] ?? '');
    $lanNets = (string)($S['lan_nets'] ?? '');
    $guestOn = !empty($S['guest_on']); $guestNets = (string)($S['guest_nets'] ?? '');
    $isoOn = !empty($S['iso_on']);
    $pol = $L['pol'] ?? [];
    $pin = $pol['INPUT'] ?? '?'; $pfw = $pol['FORWARD'] ?? '?';

    $zones = [
        'red' => [
            'name' => 'RED · WAN',
            'color' => '#c0392b',
            'desc' => 'Rete non fidata (Internet). Tutto ciò che arriva da qui è sospetto finché non è esplicitamente permesso.',
            'if' => $wan ?: '—',
            'nets' => '0.0.0.0/0',
            'policy' => 'Ingresso verso router: ' . ($pin === 'DROP' ? 'chiuso' : $pin) . ' · Transito: ' . $pfw,
            'features' => array_filter([
                !empty($S['antispoof']) || !empty($S['spoof_on']) ? 'Anti-spoof' : '',
                !empty($S['bogon_wan']) ? 'Bogon filter' : '',
                !empty($S['portscan']) ? 'Port-scan detection' : '',
                !empty($S['crowdsec']) ? 'CrowdSec' : '',
                !empty($S['dos']) ? 'Anti SYN-flood' : '',
            ]),
        ],
        'green' => [
            'name' => 'GREEN · LAN',
            'color' => '#27ae60',
            'desc' => 'Rete fidata (casa/ufficio). Di solito può uscire su Internet; l\'accesso al router può essere limitato.',
            'if' => $lan ?: '—',
            'nets' => $lanNets ?: '—',
            'policy' => !empty($S['lockout_on']) ? 'Anti-lockout previsto dalla bozza (raggiungibilità da verificare dopo applicazione)' : 'Accesso gestione secondo regole INPUT',
            'features' => array_filter([
                !empty($S['spi']) ? 'SPI / connection tracking' : '',
                !empty($S['lan_cl']) ? 'Limite connessioni per client' : '',
                !empty($S['mac_only']) ? 'Solo MAC autorizzati' : '',
            ]),
        ],
        'blue' => [
            'name' => 'BLUE · Ospite / Wi‑Fi',
            'color' => '#2980b9',
            'desc' => 'Rete ospiti: Internet sì, LAN no (come BLUE in IPFire). Isolamento e porte minime (DNS/DHCP).',
            'if' => $guestOn ? ($guestNets ?: 'configurata') : 'non attiva',
            'nets' => $guestOn ? ($guestNets ?: '—') : '—',
            'policy' => $guestOn ? ('Porte consentite: ' . ($S['guest_ports'] ?? '53,67')) : 'Disabilitata — abilitala in Restrizioni',
            'features' => array_filter([
                $guestOn ? 'Isolamento ospite' : 'Off',
                $isoOn ? 'Isolamento reti aggiuntivo' : '',
            ]),
        ],
        'orange' => [
            'name' => 'ORANGE · DMZ / IoT',
            'color' => '#d35400',
            'desc' => 'Isolamento dei dispositivi IoT tramite MAC sul traffico che attraversa DietPi; VLAN opzionale quando supportata.',
            'if' => $isoOn ? ($S['iso_nets'] ?? 'reti isolate') : 'non dedicata',
            'nets' => $isoOn ? ($S['iso_nets'] ?? '—') : '—',
            'policy' => 'I port forward in NAT/Forward espongono servizi; limita le sorgenti quando possibile.',
            'features' => array_filter([
                $isoOn ? 'Isolamento reti' : '',
                !empty($S['svc_ban']) ? 'Ban automatico porte sensibili' : '',
            ]),
        ],
    ];

    echo '<div class=card><h2>Zone di rete</h2>';
    echo '<p class=mut>Stato illustrativo; le zone si applicano solo dopo la generazione delle regole e la conferma. Vista ispirata a <b>IPFire</b> (RED/GREEN/BLUE/ORANGE) e alle zone di <b>OpenWRT / pfSense</b>. Non sostituisce le regole: aiuta a capire <i>dove</i> si applica la policy.</p>';
    echo '<div class="iptm-zone-grid">';
    foreach ($zones as $id => $z) {
        echo '<div class="iptm-zone-summary iptm-zone-'.h($id).'">';
        echo '<h3>' . h($z['name']) . '</h3>';
        echo '<p class=mut>' . h($z['desc']) . '</p>';
        echo '<table class="iptm-zone-summary-table"><tr><td class=mut>Interfaccia</td><td><code>' . h($z['if']) . '</code></td></tr>';
        echo '<tr><td class=mut>Reti</td><td><code>' . h($z['nets']) . '</code></td></tr>';
        echo '<tr><td class=mut>Policy</td><td>' . h($z['policy']) . '</td></tr></table>';
        if ($z['features']) echo '<p class="iptm-zone-features">' . implode(' ', array_map(fn($f) => '<span class="b b-ACCEPT">' . h($f) . '</span>', $z['features'])) . '</p>';
        echo '</div>';
    }
    echo '</div>';

    // Flusso stile diagramma testuale (pfSense-like)
    echo '<h3>Flusso del traffico (semplificato)</h3>';
    echo '<pre data-iptm-layout="ui-b97e227685">';
    echo h("  [Internet] ---- RED (WAN: " . ($wan ?: '?') . ") ----+---- GREEN (LAN: " . ($lan ?: '?') . ")\n");
    echo h("                                       |\n");
    echo h("                                       +---- BLUE (Ospiti)" . ($guestOn ? " [ON]" : " [off]") . "\n");
    echo h("                                       |\n");
    echo h("                                       +---- ORANGE (DMZ/IoT)" . ($isoOn ? " [isolamento ON]" : "") . "\n");
    echo '</pre>';
    echo '<p class=ops><a class="btn s" href="?p=setup">Setup interfacce</a> <a class="btn s" href="?p=access">Restrizioni / Ospiti</a> <a class="btn s" href="?p=forward">NAT / Forward</a> <a class="btn s" href="?p=security">Sicurezza</a></p>';
    $warden=iptm_warden_state();
    echo '<div class=card><h3>Protezione IoT: modalità MAC senza VLAN</h3>';
    echo '<p>Puoi usare il rilevamento MAC/vendor offline di IPTM per proporre regole per dispositivi IoT già visibili a DietPi, senza modificare lo switch o l’access point. Seleziona i dispositivi da proteggere: un suggerimento vendor non è una classificazione automatica.</p>';
    echo '<div class="msg warn"><b>Limite della LAN condivisa:</b> il firewall vede soltanto pacchetti che attraversano DietPi. Tra due dispositivi sulla stessa Wi-Fi/LAN, ARP, traffico IP diretto e IPv6 locale possono bypassare DietPi. Per protezione completa è necessaria l’isolamento client sull’AP, una rete separata o un bridge che controlli il traffico L2.</div>';
    $legacy=iptm_warden_state();
    if (empty($legacy['ok'])) echo '<div class="msg err">Verifica delle automazioni precedenti non disponibile: la preparazione di nuove policy è sospesa.</div>';
    elseif (!empty($legacy['active']) || !empty($legacy['blockers']) || !empty($legacy['live_chains'])) {
        echo '<div class="msg warn">Rilevata una gestione IoT precedente o catene ancora presenti. Prima di attivare la nuova policy completane la disattivazione verificata; non viene cancellato nulla automaticamente.</div>';
        if (!empty($legacy['blockers'])) echo '<details><summary>Motivi del blocco</summary><p>'.h(implode('; ',array_slice($legacy['blockers'],0,8))).'</p></details>';
        if (($_SESSION['role']??'')==='admin' && !empty($legacy['detected']) && empty($legacy['blockers'])) {
            echo '<form method=post class="iptm-classic-form">'.fh('p=zones').'<input type=hidden name=action value=warden_retire><input type=hidden name=fingerprint value="'.h((string)($legacy['fingerprint']??'')).'">'
                .'<button class=s>Disattiva e archivia le automazioni precedenti</button></form>';
        }
        if (($_SESSION['role']??'')==='admin' && empty($legacy['active']) && empty($legacy['detected']) && !empty($legacy['retired']) && empty($legacy['blockers'])) {
            echo '<form method=post>'.fh('p=zones').'<input type=hidden name=action value=warden_scrub_draft><button class=s>Ripulisci le vecchie catene solo nella bozza</button></form>';
        }
    } elseif (!empty($legacy['detected'])) {
        echo '<p class=mut>Sono ancora presenti file di configurazione di una gestione precedente, non attiva. Prima di introdurre nuove policy è consigliabile archiviarli con la migrazione controllata.</p>';
        if (($_SESSION['role']??'')==='admin') echo '<form method=post>'.fh('p=zones').'<input type=hidden name=action value=warden_retire><input type=hidden name=fingerprint value="'.h((string)($legacy['fingerprint']??'')).'">'
            .'<button class=s>Archivia gestione precedente</button></form>';
    }
    $pendingMac=iptm_mac_pending_read();
    if (is_array($pendingMac)) {
        echo '<div class="msg warn"><b>Policy MAC sospesa — NON attiva e NON salvata nelle bozze firewall.</b> ';
        echo 'Selezionati '.count((array)($pendingMac['macs']??[])).' dispositivi il '.h(date('d/m/Y H:i',(int)($pendingMac['time']??time()))).'. ';
        echo 'Diagnostica: '.h((string)($pendingMac['diagnostic']??'IPv6 filter non disponibile')).'. ';
        echo 'Ripara il supporto IPv6 o disabilitalo completamente; quindi rigenera l’anteprima per rifare i controlli. Nessuna applicazione automatica.';
        if (($_SESSION['role']??'')==='admin')
            echo '<form method=post class=ops>'.fh('p=zones').'<input type=hidden name=action value=mac_pending_resume><button class=g>Riprendi piano sospeso</button></form> ';
            echo '<form method=post class=ops>'.fh('p=zones').'<input type=hidden name=action value=mac_pending_clear><button class=s>Elimina piano sospeso</button></form>';
        echo '</div>';
    }
    $ipv6Check=null;
    if (is_array($pendingMac) || (is_array($_SESSION['mac_plan']??null) && !empty($_SESSION['mac_plan']['data']['ready_to_stage'])))
        $ipv6Check=iptm_v6_diagnostic();
    if (($ipv6Check['state']??'')!=='disabled' && ($ipv6Check['filter']??'')==='unavailable')
        echo '<div class="msg warn"><b>IPv6 filter non disponibile:</b> '.h((string)($ipv6Check['backend']??'ip6tables non disponibile')).
          '. Il test non viene ignorato. Puoi conservare un piano MAC sospeso, ma non applicarlo fino alla correzione del kernel/backend o alla disabilitazione completa di IPv6. ' .
          'Diagnostica SSH: <code>ip6tables -V; sudo ip6tables -t filter -S; ip -6 addr; cat /proc/sys/net/ipv6/conf/{all,default}/disable_ipv6</code>.</div>';
    // Unified device table: selection for MAC preview and per-device blocking
    // policies share the SAME row, but retain independent POST actions.
    // HTML5 `form` ownership keeps the DOM valid (no nested forms).
    $inventory=iptm_security_read('mac-inventory');
    $inventoryReady=!empty($inventory['ok']);
    $iotPolicySaved=(array)($S['iot_policies']??[]);
    $iotPolicyCount=count(array_filter($iotPolicySaved,fn($flags)=>is_array($flags)&&$flags));
    $savedKinds=(array)($S['iot_devices']??[]);
    $selectedSaved=array_fill_keys((array)($S['iot_selected_macs']??[]),true);
    $iotSource=[];
    if ($inventoryReady) {
        foreach ((array)($inventory['devices']??[]) as $device) {
            if (!is_array($device)) continue;
            $mac=strtolower((string)($device['mac']??''));
            if (!preg_match('/^(?:[a-f0-9]{2}:){5}[a-f0-9]{2}$/D',$mac)) continue;
            $iotSource[$mac]=[
                'mac'=>$mac,'ip'=>implode(', ',(array)($device['addresses']??[])),
                'vendor'=>(string)($device['vendor']??''),
                'kind'=>(string)($savedKinds[$mac]??'unknown'),
                'hint'=>!empty($device['iot_vendor_hint']) && empty($device['locally_administered']),
                'online'=>true,
            ];
        }
    }
    foreach ($iotPolicySaved as $rawMac=>$flags) {
        $mac=strtolower((string)$rawMac);
        if (preg_match('/^(?:[a-f0-9]{2}:){5}[a-f0-9]{2}$/D',$mac) && !isset($iotSource[$mac])) {
            $iotSource[$mac]=['mac'=>$mac,'ip'=>'','vendor'=>'','kind'=>'iot','hint'=>false,'online'=>false];
        }
    }
    $suggested=count(array_filter($iotSource,fn($dev)=>$dev['hint']));
    echo '<section class="iptm-zone-policy" aria-label="Dispositivi e filtri IoT">';
    echo '<h3>Dispositivi e filtri IoT</h3><p><a class="btn s" href="?p=topology">Apri mappa interattiva della rete</a></p>';
    echo '<p class="msg"><b>Policy IoT salvate: '.(int)$iotPolicyCount.'.</b> Le sezioni IPTM:iot-&lt;mac&gt; rimangono nella bozza finché sono abilitate qui. Rimuovi i filtri soltanto deselezionandoli e salvando: nessuna disattivazione automatica.</p>'; 
    echo '<p class="mut">Una riga per dispositivo. <b>Seleziona</b> prepara l’anteprima MAC. <b>Salva tutte le selezioni</b> memorizza classi, selezione e filtri IoT in una singola bozza, senza applicazione al kernel. Passa sui flag per la descrizione completa.</p>';
    if(($_SESSION['role']??'')==='admin') {
        $localRows=array_filter($iotPolicySaved,fn($flags)=>in_array('lan',(array)$flags,true));
        if($localRows){
            echo '<details class="iptm-zone-policy"><summary>Eccezioni servizi locali per dispositivo (IPv4 e IPv6)</summary><p class="mut">Indica fino a 12 porte TCP e UDP aggiuntive per MAC. Le eccezioni non creano ACCEPT e non annullano quarantena o altre restrizioni. Per IPv6 rigenera separatamente la bozza. Per cancellare le eccezioni lascia i due campi vuoti. Le scorciatoie discovery modificano soltanto il campo UDP del dispositivo scelto: salvare e verificare che esista già un permesso INPUT esplicito. Non sono aperture Internet e non riparano i blocchi cloud.</p>';
            foreach($localRows as $mac=>$flags){$entry=$S['iot_local_ports'][$mac]??[];
                echo '<form method="post" class="iptm-classic-form">'.fh('p=zones').'<input type="hidden" name="action" value="iot_local_ports_save"><input type="hidden" name="mac" value="'.h($mac).'"><div class="row"><b>'.h($mac).'</b> <span class=mut>'.h((string)($iotSource[$mac]['ip']??'')).'</span><label class="fl">TCP<input name="tcp" maxlength="100" value="'.h((string)($entry['tcp']??'')).'" placeholder="1883"></label><label class="fl">UDP<input name="udp" maxlength="100" value="'.h((string)($entry['udp']??'')).'" placeholder="5683,5353"></label><button class="s" type="submit">Salva eccezioni</button></div><div class=ops><button type=button class=s data-iptm-iot-udp="1900,3702,5353,5683">Prepara discovery locale</button><button type=button class=s data-iptm-iot-udp="62090,62091,62092,62093,62094,62095,62096,62097">Prepara risposte relay VPN</button><span role=status data-iptm-iot-status></span></div></form>';
            }echo '</details>';
        }
    }
    if ($inventoryReady) {
        echo '<p class="mut">Dispositivi individuati: '.count((array)($inventory['devices']??[])).' · IoT suggeriti dal vendor: '.$suggested.'. Rilevazione OUI locale, senza inviare indirizzi MAC online. <a href="?p=devices">Inventario e classificazione</a></p>';
    } else {
        echo '<div class="msg warn">Inventario MAC non disponibile. Le policy già salvate restano visibili, ma non puoi generare una nuova selezione prima della diagnosi.</div>';
    }
    $isAdmin=(($_SESSION['role']??'')==='admin');
    if ($isAdmin && $inventoryReady) {
        // This form owns interface inputs and `macs[]` checkboxes via form=.
        echo '<form id="iptm-mac-plan-form" method="post" class="iptm-classic-form">'.fh('p=zones').'<input type="hidden" name="action" value="mac_plan">';
        echo '<div class="row"><label class="fl">Interfaccia LAN<input name="lan_if" required pattern="[A-Za-z0-9_.:-]{1,15}" value="'.h((string)($S['lan_if']??'')).'" placeholder="eth0"></label>';
        echo '<label class="fl">Interfaccia Internet<input name="wan_if" required pattern="[A-Za-z0-9_.:-]{1,15}" value="'.h((string)($S['wan_if']??'')).'" placeholder="bond0"></label>';
        echo '<label class="fl">Pi-hole DNS locale<input name="dns_ip" required value="'.h((string)($S['dns_ip']??'192.168.1.165')).'" placeholder="192.168.1.165"></label></div></form>';
    }
    if ($iotSource) {
        $displayed=array_slice($iotSource,0,200,true);
        echo '<div class="iptm-table-scroll iptm-zone-table iptm-iot-unified-table" tabindex="0" role="region" aria-label="Dispositivi IoT e blocchi MAC"><table>';
        echo '<thead><tr><th scope="col">Sel.</th><th scope="col">MAC</th><th scope="col">IP</th><th scope="col">Vendor</th><th scope="col">Tipo</th><th scope="col">Policy</th></tr></thead><tbody>';
        foreach ($displayed as $mac=>$device) {
            $savedFlags=(array)($iotPolicySaved[$mac]??[]);
            // The bulk edit form owns every editable policy flag and zone classification.
            $formId='iptm-iot-bulk-form';
            $reachable=!empty($device['online']);
            echo '<tr data-iot-mac="'.h($mac).'">';
            echo '<td class="iptm-iot-select-cell" data-label="Selezione">';
            if ($isAdmin && $inventoryReady && $reachable) {
                echo '<input type="checkbox" form="iptm-mac-plan-form" class="iptm-mac-selected" data-iot-hint="'.(!empty($device['hint'])?'1':'0').'" name="macs[]" value="'.h($mac).'"'.(isset($selectedSaved[$mac])?' checked':'').' aria-label="Seleziona '.h($mac).' per l’anteprima MAC">';
            } else {
                echo '<span class="mut" title="'.($reachable?'Solo amministratore':'Dispositivo non presente nell’inventario attuale').'">—</span>';
            }
            echo '</td><td class="iptm-iot-mac" data-label="MAC"><code>'.h($mac).'</code></td>';
            echo '<td class="iptm-iot-ip" data-label="IP">'.h($device['ip']!==''?$device['ip']:'Offline / IP ignoto').'</td>';
            echo '<td class="iptm-iot-vendor" data-label="Produttore">'.h($device['vendor']!==''?$device['vendor']:'Vendor non disponibile');
            if (!empty($device['hint'])) echo ' <span class="b b-jump">IoT probabile</span>';
            echo '</td><td class="iptm-iot-zone-readonly" data-label="Tipo"><span class="iptm-zone-kind" title="Modifica la classificazione nella pagina Dispositivi">'.h(['iot'=>'IoT','trusted'=>'Fidato','guest'=>'Ospite','unknown'=>'Non classificato'][$device['kind']]??$device['kind']).'</span>';
            if ($isAdmin) {
                // Reuse the saved device type in the existing bulk-save contract.
                // Changing classifications stays in the dedicated Devices page.
                echo '<input type="hidden" form="iptm-iot-bulk-form" name="kinds['.h($mac).']" value="'.h($device['kind']).'">';
                echo '<input type="hidden" form="iptm-iot-bulk-form" name="included[]" value="'.h($mac).'">';
            }
            echo '</td><td data-label="Policy"><div class="iptm-iot-inline"><div class="iptm-iot-flags">';
            if ($isAdmin) {
                foreach (iptm_iot_policy_short_labels() as $flag=>$short) {
                    $desc=iptm_iot_policy_options()[$flag]??$short;
                    echo '<label class="iptm-iot-inline-flag" title="'.h($desc).'"><input type="checkbox" form="'.h($formId).'" name="policies['.h($mac).'][]" value="'.h($flag).'"'.(in_array($flag,$savedFlags,true)?' checked':'').' aria-label="'.h($desc).'">'.h($short).'</label>';
                }
            } else {
                echo '<span class="mut">'.h(implode(', ',array_map(fn($flag)=>iptm_iot_policy_short_labels()[$flag]??$flag,$savedFlags))?:'Nessun blocco').'</span>';
            }
            echo '</div></div></td>';
            echo '</tr>';
        }
        echo '</tbody></table></div>';
        if (count($iotSource)>200) echo '<p class="mut">Mostrati i primi 200 dispositivi: affina l’inventario per gestire quelli successivi.</p>';
        // A single form saves policy selections, classes and the preview selection.
        // Never changes the live kernel; reuses transactional policy regeneration.
        if ($isAdmin) {
            echo '<form id="iptm-iot-bulk-form" method="post">'.fh('p=zones')
                .'<input type="hidden" name="action" value="iot_bulk_save">'
                .'<button class="g" type="submit">Salva policy dei dispositivi</button>'
                .'<p class="mut">Salva tutte le righe mostrate in una sola operazione, con verifica e rollback della bozza. Il firewall live resta invariato.</p></form>';
        }
        if ($isAdmin && $inventoryReady) {
            echo '<div class="iptm-iot-bulk-actions"><button type="button" class="s" data-iptm-mac-select="all">Tutti</button> '
                .'<button type="button" class="s" data-iptm-mac-select="suggested">IoT suggeriti</button> '
                .'<button type="button" class="s" data-iptm-mac-select="none">Nessuno</button></div>';
            echo '<div class="iptm-iot-plan-options"><label title="Blocca QUIC su UDP/443 per i dispositivi selezionati"><input form="iptm-mac-plan-form" type="checkbox" name="block_quic" value="1" checked> Blocca QUIC</label> '
                .'<label title="Permette soltanto il traffico web su 80/443 e NTP 123"><input form="iptm-mac-plan-form" type="checkbox" name="strict_egress" value="1"> Uscita limitata</label></div>';
            echo '<button class="g" type="submit" form="iptm-mac-plan-form">Genera anteprima policy MAC</button>';
            echo '<p class=mut>La generazione è di sola lettura: nessuna modifica delle regole in kernel. Massimo 32 dispositivi; per gli errori controlla l’avviso riportato dopo l’invio.</p>';
        }
    } else {
        echo '<p class="mut">Nessun MAC disponibile: aggiorna l’inventario nella pagina Dispositivi.</p>';
    }
    echo '</section>';
    $macplan=$_SESSION['mac_plan']??null;
    if (is_array($macplan) && time()-(int)($macplan['time']??0)<600) {
        $planData=(array)($macplan['data']??[]);
        echo '<h4>Anteprima policy senza VLAN · '.count((array)($planData['macs']??[])).' MAC</h4>';
        echo '<table><tr><th>Verifica</th><th>Esito</th><th>Dettaglio</th></tr>';
        foreach((array)($planData['readiness']??[]) as $check) echo '<tr><td>'.h((string)($check['name']??'')).'</td><td>'.h((string)($check['status']??'')).'</td><td>'.h((string)($check['detail']??'')).'</td></tr>';
        echo '</table><details><summary>Regole IPv4 e IPv6 generate</summary><pre>';
        foreach((array)($planData['rules']??[]) as $rr) echo h((string)($rr['t']??'').' '.(string)($rr['r']??''))."\n";
        foreach((array)($planData['ipv6_rules']??[]) as $rr) echo h('IPv6 '.(string)$rr)."\n";
        echo '</pre></details>';
        foreach((array)($planData['caveats']??[]) as $note) echo '<p class=mut>'.h((string)$note).'</p>';
        $ipv6DisabledHere=iptm_gateway_ipv6_disabled();
        if ($ipv6DisabledHere) echo '<p class="msg warn">IPv6 disabilitato globalmente sul gateway: la policy MAC può essere salvata nella sola bozza IPv4. Il filtro IPv6 non sarà applicabile; la comunicazione diretta L2 fra client resta possibile.</p>';
        if (($_SESSION['role']??'')==='admin' && !empty($planData['ready_to_stage'])) echo '<form method=post>'.fh('p=zones').'<input type=hidden name=action value=mac_stage><button class=g>'.($ipv6DisabledHere?'Salva bozza IPv4 (IPv6 disabilitato)':((($ipv6Check['filter']??'')==='unavailable')?'Verifica IPv6 o conserva piano sospeso':'Salva entrambe le bozze, senza applicare')).'</button></form>';
        elseif (empty($planData['ready_to_stage'])) echo '<div class="msg err">Prerequisiti non soddisfatti: salvataggio policy bloccato.</div>';
    }
    echo '</div>';
    // Runtime VLAN is a separate, opt-in operation: it never edits firewall live.
    [$vlanRc,$vlanOut] = priv('security',json_encode(['mode'=>'status']),['vlan-manage']);
    $vlan = $vlanRc===0 ? json_decode($vlanOut,true) : null;
    echo '<details class=card><summary>Opzione avanzata: VLAN (solo con AP/switch compatibili)</summary>';
    echo '<div class=card><h3>VLAN IoT software su DietPi</h3>';
    echo '<p class=mut>Come nei firewall a zone: crea un’interfaccia Linux 802.1Q separata, ma il tagging della porta dello switch/AP e l’isolamento fra client vanno configurati sull’apparato di rete. La VLAN gestita è <b>temporanea</b> e non sopravvive al riavvio; non altera la LAN principale, il default gateway o il firewall attivo.</p>';
    if (is_array($vlan) && !empty($vlan['managed'])) {
        echo '<p>Interfaccia gestita: <b>'.h($vlan['iface']??'').'</b> · subnet '.h($vlan['network']??'').' · gateway '.h($vlan['gateway']??'').'</p>';
        if (empty($vlan['present'])) {
            if (($vlan['status']??'')==='mismatch')
                echo '<div class="msg err">Interfaccia presente ma diversa dall’ID VLAN registrato: gestione bloccata per evitare modifiche a una rete altrui.</div>';
            else echo '<div class="msg warn">VLAN registrata ma non presente nel kernel (ad esempio dopo riavvio). Non considerare operativo l’isolamento.</div>';
            if (($vlan['status']??'')!=='mismatch' && ($_SESSION['role']??'')==='admin' && empty($warden['active']) && empty($warden['detected']) && empty($warden['blockers'])) {
                echo '<form method=post class="iptm-classic-form">'.fh('p=zones').'<input type=hidden name=action value=zone_vlan_create>';
                foreach (['vlan_parent'=>'parent','vlan_id'=>'vlan_id','vlan_network'=>'network','vlan_gateway'=>'gateway'] as $key=>$attr)
                    echo '<input type=hidden name="'.h($key).'" value="'.h((string)($vlan[$attr]??'')).'">';
                echo '<p><button class=s>Ricrea VLAN gestita dopo riavvio</button></p></form>';
            }
        }
        else {
            echo '<p class=mut>VLAN presente nel kernel. Segui con la policy IoT sottostante e la procedura Applica con rollback.</p>';
            if (($_SESSION['role']??'')==='admin') {
                echo '<details><summary>Rimuovi VLAN software (solo dopo aver eliminato le policy)</summary>';
                echo '<form method=post class="iptm-classic-form">'.fh('p=zones').'<input type=hidden name=action value=zone_vlan_remove>';
                echo '<p class=mut>Rifiutata se le regole IPv4/IPv6 attive o salvate citano questa interfaccia, oppure se la sessione amministrativa la usa.</p>';
                echo '<p><button class=s>Rimuovi solo la VLAN gestita</button></p></form></details>';
            }
        }
    } elseif (!empty($warden['active']) || !empty($warden['detected']) || !empty($warden['blockers'])) {
        echo '<p class=mut>Creazione bloccata: completare prima la migrazione sicura da IoT Warden.</p>';
    } elseif (($_SESSION['role']??'')==='admin') {
        echo '<form method=post class="iptm-classic-form">'.fh('p=zones').'<input type=hidden name=action value=zone_vlan_create>';
        echo '<div class=row><label class=fl>Interfaccia parent (es. eth0, bond0)<input name=vlan_parent pattern="[A-Za-z0-9_.:-]{1,15}" required placeholder="eth0"></label>';
        echo '<label class=fl>VLAN ID (2–4094)<input name=vlan_id type=number min=2 max=4094 required placeholder=30></label>';
        echo '<label class=fl>Subnet IoT<input name=vlan_network required placeholder="192.168.30.0/24"></label>';
        echo '<label class=fl>Gateway VLAN/IP DietPi<input name=vlan_gateway required placeholder="192.168.30.1"></label></div>';
        echo '<p><button class=g type=submit>Crea interfaccia VLAN software</button></p></form>';
    }
    echo '<p class=mut>Nessuna configurazione DHCP o AP viene modificata. Il forwarding IPv4 deve essere già abilitato. Se vuoi una configurazione persistente, impostala nella gestione di rete DietPi dopo aver verificato il collaudo.</p></div>';
    $vlanIf = is_array($vlan) && !empty($vlan['present']) ? (string)($vlan['iface']??'') : '';
    $vlanNet = $vlanIf!=='' ? (string)($vlan['network']??'') : '';
    echo '<div class=card><h3>Policy IoT: coppie di zone e controllo DNS</h3>';
    echo '<p class=mut>Modello ispirato a Cisco ZBF, PAN-OS e FortiGate: permessi espliciti fra zone, stato delle connessioni e blocco predefinito. La policy entra in vigore solo dopo generazione, test e Applica con rollback.</p>';
    echo '<table><tr><th>Origine → Destinazione</th><th>Regola prevista</th></tr>';
    echo '<tr><td>IoT → Internet (WAN)</td><td>Consentito; profilo restrittivo: TCP 80/443. NAT dedicato</td></tr>';
    echo '<tr><td>IoT → LAN / altre zone</td><td>Negato, eccetto DNS locale TCP/UDP 53</td></tr>';
    echo '<tr><td>LAN/WAN → IoT</td><td>Solo ritorni ESTABLISHED,RELATED; nuove sessioni negate</td></tr>';
    echo '<tr><td>IoT → DNS esterni / VPN note</td><td>Porta 53 reindirizzata al DNS locale; 853 e protocolli VPN comuni bloccati, 443/UDP opzionalmente bloccato</td></tr>';
    echo '<tr><td>IoT → IPv6</td><td>Blocco del forwarding IPv6 predefinito; routing esplicito solo con rete IPv6 dedicata</td></tr></table>';
    echo '<p class=mut><b>Limite:</b> DoH incapsulato in TCP 443 o tunnel camuffati non sono riconoscibili completamente con sole regole iptables. Il blocco del bypass DNS non può essere assoluto; serve anche controllo degli endpoint ammessi o proxy consenziente.</p></div>';
    echo '<div class=card><h3>Crea policy per zona IoT instradata</h3><p>Richiede VLAN/subnet <b>già creata</b> su switch/AP e interfaccia sul router. La separazione software funziona solo per traffico instradato che attraversa DietPi; client nello stesso dominio L2 si parlano senza passare dal firewall. È necessaria una rete ospiti/VLAN separata sull’AP o switch. Per sicurezza viene generata solo una bozza, con <code>iptables-restore --test</code> e rollback nella pagina Applica. L’IP amministrativo corrente non può appartenere alla VLAN da isolare.</p>';
    if (($_SESSION['role']??'')==='admin' && !empty($warden['ok']) && empty($warden['active']) && empty($warden['blockers']) && empty($warden['detected'])) {
        echo '<form method=post class="iptm-classic-form">'.fh('p=zones').'<input type=hidden name=action value=zone_plan><div class=row><label class=fl>Interfaccia VLAN (es. eth0.30)<input name=iface pattern="[A-Za-z0-9_.:-]{1,15}" required value="'.h($vlanIf).'" placeholder="eth0.30"></label><label class=fl>Subnet IoT IPv4 (es. 192.168.30.0/24)<input name=network value="'.h($vlanNet).'" required placeholder="192.168.30.0/24"></label><label class=fl>DNS locale IPv4 LAN<input name=dns_ip required value="'.h($S['dns_ip']??'').'" placeholder="192.168.1.10"></label></div>';
        echo '<h4>IPv6 — obbligatorio scegliere una protezione</h4><label class=fl>Policy IPv6<select name=ipv6_mode><option value=block>Blocca il forwarding IPv6 della VLAN (consigliato senza IPv6 locale)</option><option value=route>Instrada IPv6 con DNS locale e isolamento</option></select></label>';
        echo '<div class=row><label class=fl>Subnet IoT IPv6 (per modalità instradata)<input name=network6 placeholder="fd42:30::/64"></label><label class=fl>Reti IPv6 fidate, separate da virgole<input name=trusted_nets6 placeholder="fd42:1::/64"></label><label class=fl>DNS IPv6 locale (per modalità instradata)<input name=dns_ip6 placeholder="fd42:1::53"></label></div>';
        echo '<h4>Riduzione bypass DNS/VPN</h4><div class=row><label class=fl>IP/CIDR di resolver DoH noti da bloccare (IPv4, CSV)<input name=blocked_resolvers4 placeholder="1.1.1.1/32,8.8.8.8/32"></label><label class=fl>Resolver DoH IPv6 da bloccare (CSV)<input name=blocked_resolvers6 placeholder="2606:4700:4700::1111/128"></label></div>';
        echo '<label><input type=checkbox name=block_quic value=1 checked> Blocca QUIC/UDP 443 e DoQ su 443 (può interrompere app)</label> <label><input type=checkbox name=strict_egress value=1 checked> Profilo restrittivo: consenti solo HTTP/HTTPS TCP 80/443 in uscita (escluso DNS locale; può interrompere IoT)</label>';
        echo ' <label><input type=checkbox name=block_common_resolvers value=1 checked> Blocca IP pubblici DNS/DoH più diffusi (può bloccare anche servizi web sullo stesso IP)</label>';
        echo '<p class=mut>DoH o VPN mascherati su TCP 443 non sono identificabili universalmente. Le nuove regole IPv6 sono salvate in una bozza separata: dopo la verifica occorre applicare/confermare IPv4 e IPv6 distintamente.</p><p><button class=g>Anteprima delle due famiglie</button></p><progress class=iptm-progress hidden></progress><span role=status class=mut></span></form>';
    }
    $pl=$_SESSION['zone_plan']??null;
    if (is_array($pl) && time()-($pl['time']??0)<600) {
        echo '<h4>Anteprima: '.h($pl['data']['interface']??'').' / '.h($pl['data']['network']??'').'</h4><pre>';
        foreach (($pl['data']['rules']??[]) as $r) echo h($r['t'].' '.$r['r'])."\n";
        echo '</pre><h4>IPv6: '.h($pl['data']['ipv6_mode']??'').'</h4><pre>';
        foreach (($pl['data']['ipv6_rules']??[]) as $r) echo h((string)$r)."\n";
        echo '</pre><h4>Verifica operativa rete IoT</h4><p class=mut>Controlli di sola lettura sul router: non dimostrano l’isolamento L2 né l’assenza di bypass HTTPS. Nessuna regola viene applicata.</p>';
        if (empty($pl['data']['ready_to_apply'])) echo '<div class="msg err" role="alert"><b>Prerequisiti mancanti:</b> non applicare la bozza finché i controlli bloccanti non sono risolti.</div>';
        echo '<table><tr><th>Controllo</th><th>Stato</th><th>Dettaglio</th></tr>';
        foreach (($pl['data']['readiness']??[]) as $ck) echo '<tr><td>'.h($ck['name']??'').'</td><td>'.h($ck['status']??'').'</td><td>'.h($ck['detail']??'').'</td></tr>';
        echo '</table><ul>';
        foreach (($pl['data']['caveats']??[]) as $msg) echo '<li>'.h($msg).'</li>';
        echo '</ul>';
        if (($_SESSION['role']??'')==='admin') echo '<form method=post class="iptm-classic-form">'.fh('p=zones').'<input type=hidden name=action value=zone_stage><button class=g>Salva nella bozza, NON applicare live</button><progress class=iptm-progress hidden></progress><span role=status class=mut></span></form>';
    }
    echo '</div>';
    echo '</details>';
    echo '</div>';
}


/** Read-only incident evidence. No network probes, configuration writes or policy changes. */
function iptm_iot_diag_selector(array $input): array {
    $scope=$input['iot_diag_scope']??'single';
    if(!is_string($scope)||!in_array($scope,['single','all'],true))throw new InvalidArgumentException('Modalità diagnostica non valida.');
    if($scope==='all')return ['scope'=>'all','mac'=>'','ip'=>''];
    $mac=$input['iot_diag_mac']??''; $ip=$input['iot_diag_ip']??'';
    if(!is_string($mac)||!is_string($ip)||strlen($mac)>17||strlen($ip)>45)throw new InvalidArgumentException('MAC o IP non valido.');
    $mac=strtolower(trim($mac));$ip=trim($ip);
    if($mac!==''&&!preg_match('/^(?:[a-f0-9]{2}:){5}[a-f0-9]{2}$/D',$mac))throw new InvalidArgumentException('MAC non valido.');
    if($ip!==''&&!filter_var($ip,FILTER_VALIDATE_IP))throw new InvalidArgumentException('IP non valido.');
    if($mac===''&&$ip==='')throw new InvalidArgumentException('Indicare il MAC oppure l’indirizzo IP del dispositivo.');
    return ['scope'=>'single','mac'=>$mac,'ip'=>$ip===''?'':inet_ntop(inet_pton($ip))];
}
function iptm_iot_diag_same_ip(string $a,string $b): bool {
    return $a!==''&&$b!==''&&filter_var($a,FILTER_VALIDATE_IP)!==false&&filter_var($b,FILTER_VALIDATE_IP)!==false&&inet_pton($a)===inet_pton($b);
}
/** An exact match on either supplied identifier is retained, including conflicts. */
function iptm_iot_diag_matches(array $rows,array $sel): array {
    $out=[];
    foreach($rows as $row){
        if(!is_array($row))continue;
        $ip=$row['dst']??'';$mac=$row['lladdr']??'';
        if(!is_string($ip)||!is_string($mac))continue;
        if(($sel['scope']??'single')==='all'||($sel['mac']!==''&&strcasecmp($mac,$sel['mac'])===0)||iptm_iot_diag_same_ip($ip,$sel['ip'])){
            $out[]=$row;if(($sel['scope']??'single')!=='all'&&count($out)>=64)break;
        }
    }
    return $out;
}
function iptm_iot_diag_leases(string $raw,array $sel): array {
    $rows=[];
    foreach(explode("\n",$raw) as $line){
        if(!preg_match('/^(\d+)\s+((?:[0-9a-f]{2}:){5}[0-9a-f]{2})\s+(\S+)\s+\S+/iD',trim($line),$m))continue;
        if(!filter_var($m[3],FILTER_VALIDATE_IP,FILTER_FLAG_IPV4))continue;
        $rows[]=['dst'=>$m[3],'lladdr'=>strtolower($m[2]),'expiry'=>$m[1]];
    }
    return iptm_iot_diag_matches($rows,$sel);
}
/** Bounded report section; omission is explicit, never silently a complete inventory. */
function iptm_iot_diag_rows(array $rows,int $limit=2048): array {
    return ['totale'=>count($rows),'incluse'=>min(count($rows),$limit),'omesse'=>max(0,count($rows)-$limit),'righe'=>array_slice($rows,0,$limit)];
}
function iptm_iot_diag_mac(mixed $value): string {
    if(!is_string($value)||!preg_match('/^(?:[a-f0-9]{2}:){5}[a-f0-9]{2}$/iD',$value))return '';
    return strtolower($value);
}
/** Union of configured MACs and observed MACs; no identity inference from shared IPs. */
function iptm_iot_diag_inventory(array $S,array $sources): array {
    $devices=[];$unattributed=[];$invalid=0;
    $add=static function(string $mac)use(&$devices): void {
        if(!isset($devices[$mac]))$devices[$mac]=['mac'=>$mac,'configurato'=>false,'selezionato'=>false,'mac_allow'=>false,'mac_block'=>false,'classificazione'=>null,'filtri'=>[],'eccezioni_locali'=>[],'osservazioni'=>[]];
    };
    foreach(['iot_devices'=>'classificazione','iot_policies'=>'filtri','iot_local_ports'=>'eccezioni_locali'] as $key=>$field){
        foreach((array)($S[$key]??[]) as $raw=>$value){$mac=iptm_iot_diag_mac($raw);if($mac===''){++$invalid;continue;}$add($mac);$devices[$mac]['configurato']=true;$devices[$mac][$field]=$value;}
    }
    foreach((array)($S['iot_selected_macs']??[]) as $raw){$mac=iptm_iot_diag_mac($raw);if($mac===''){++$invalid;continue;}$add($mac);$devices[$mac]['configurato']=true;$devices[$mac]['selezionato']=true;}
    foreach(['mac_allow','mac_block'] as $field){
        if(!is_string($S[$field]??''))continue;
        foreach(explode(',',(string)($S[$field]??'')) as $raw){$raw=trim($raw);if($raw==='')continue;$mac=iptm_iot_diag_mac($raw);if($mac===''){++$invalid;continue;}$add($mac);$devices[$mac]['configurato']=true;$devices[$mac][$field]=true;}
    }
    foreach($sources as $source=>$rows){
        if(!is_array($rows))continue;
        foreach($rows as $row){
            if(!is_array($row))continue;
            $ip=$row['dst']??'';if(!is_string($ip)||!filter_var($ip,FILTER_VALIDATE_IP)){++$invalid;continue;}
            $ip=inet_ntop(inet_pton($ip));$mac=iptm_iot_diag_mac($row['lladdr']??'');
            $obs=['fonte'=>$source,'ip'=>$ip];
            foreach(['dev','state','expiry','at'] as $field)if(isset($row[$field]))$obs[$field]=$row[$field];
            if($mac===''){$unattributed[]=$obs;continue;}
            $add($mac);$devices[$mac]['osservazioni'][]=$obs;
        }
    }
    // Configured devices first, so offline IoT clients are not displaced by a large neighbor table.
    uasort($devices,static fn($a,$b)=>($b['configurato']<=>$a['configurato'])?:strcmp($a['mac'],$b['mac']));
    $rows=iptm_iot_diag_rows(array_values($devices),4096);
    // Limit observations per device independently and disclose the count.
    foreach($rows['righe'] as &$device){$device['osservazioni']=iptm_iot_diag_rows($device['osservazioni'],64);}unset($device);
    return ['dispositivi'=>$rows,'senza_mac'=>iptm_iot_diag_rows($unattributed),'record_non_validi'=>$invalid];
}
/** Latest retained observation per MAC, without asserting current presence. */
function iptm_iot_diag_history_rows(array $history): array {
    $latest=[];
    foreach($history as $sample){
        foreach($sample['items'] as $mac=>$ips){$latest[$mac]=['at'=>$sample['at'],'ips'=>$ips];}
    }
    $rows=[];
    foreach($latest as $mac=>$item)foreach($item['ips'] as $ip)$rows[]=['dst'=>$ip,'lladdr'=>$mac,'at'=>$item['at']];
    return $rows;
}
function iptm_iot_diag_snapshot(int $rc,string $raw): array {
    if($rc!==0)return ['state'=>'non disponibile','text'=>''];
    if(trim($raw)==='')return ['state'=>'vuoto: non verificabile','text'=>''];
    try{$fingerprint=iptm_runtime_snapshot($raw);}catch(Throwable $e){return ['state'=>'incompleto o non interpretabile','text'=>''];}
    // Preserve all ordered rules, chains and counters, but omit comments, which
    // may contain operator notes. Do not truncate silently or imply completeness.
    $clean=implode("\n",array_filter(explode("\n",$raw),static fn($l)=>!str_starts_with(ltrim($l),'#')));
    if(strlen($clean)>262144)return ['state'=>'oltre 256 KiB: usare esportazione regole','hash'=>$fingerprint['hash'],'text'=>''];
    return ['state'=>'acquisito','hash'=>$fingerprint['hash'],'text'=>$clean];
}
/** Static connectivity hints only: a match on settings is not a packet verdict. */
function iptm_iot_cloud_port_hints(array $S,array $sel): array {
    $mac=(string)($sel['mac']??'');$ip=(string)($sel['ip']??'');
    $flags=(array)($S['iot_policies'][$mac]??[]);
    $blocked=(string)($S['egress_ports']??'');
    $covers=static function(string $raw,int $port): bool {
        if(!v_ok('ports',$raw))return false;
        foreach(explode(',',$raw) as $part){$bounds=explode(':',$part);if($part!==''&&$port>=(int)$bounds[0]&&$port<=(int)($bounds[1]??$bounds[0]))return true;}
        return false;
    };
    $rows=[];
    foreach([['tcp',443,'TLS cloud'],['tcp',1883,'MQTT (può non essere cifrato)'],['tcp',19973,'Cloud Dreame (osservato)'],['tcp',13267,'Porta app osservata (servizio da verificare)'],['tcp',9266,'Porta app osservata (servizio da verificare)'],['udp',9253,'Porta app osservata (servizio da verificare)'],['udp',1900,'SSDP locale'],['udp',3702,'WS-Discovery locale'],['udp',5353,'mDNS locale'],['udp',5683,'CoAP locale'],['udp',62090,'Relay discovery (62090–62097)'],['tcp',8883,'MQTT TLS cloud'],['udp',443,'QUIC/HTTP3 (se usato)'],['udp',123,'NTP (se usato)'],['tcp',53,'DNS'],['udp',53,'DNS'],['tcp',6668,'Discovery LAN (se usato)'],['udp',6666,'Discovery LAN (se usato)'],['udp',6667,'Discovery LAN (se usato)'],['udp',7000,'Binding LAN (se usato)']] as [$proto,$port,$purpose]){
        $hits=[];
        if(in_array('forward',$flags,true)||in_array('internet',$flags,true))$hits[]='Policy MAC: blocco transito/Internet, verificare ambito';
        if($port===53&&in_array('dns',$flags,true))$hits[]='Policy MAC DNS: verificare resolver locale o inoltrato';
        if($proto==='udp'&&$port===443){
            if(in_array('quic',$flags,true))$hits[]='Policy MAC QUIC';
            if(!empty($S['quic_block']))$hits[]='QUIC globale: controllare eccezioni IP e IPv6';
        }
        if($covers($blocked,$port))$hits[]='Porta presente in filtro egress globale (verificare destinazione/ingresso)';
        if(!empty($S['raw_drop'])&&$covers((string)($S['raw_'.$proto]??''),$port))$hits[]='Porta nel blocco RAW: precede conntrack e NAT';
        if(in_array('lan',$flags,true)&&($port===123||in_array($port,[1900,3702,5353,5683,62090],true)||$port>=6666&&$port<=7000))$hits[]=$covers((string)($S['iot_local_ports'][$mac][$proto]??''),$port)?'Eccezione isolamento locale configurata; serve anche permesso INPUT, non prova del transito':'Isolamento LAN: verificare se il servizio è locale e le eccezioni';
        $rows[]=['protocollo'=>$proto,'porta'=>$port,'uso'=>$purpose,'indizi'=>$hits?:['Nessun blocco specifico nei campi esaminati; non equivale ad ACCEPT']];
    }
    $blockedMac=$mac!==''&&in_array($mac,array_map('strtolower',explode(',',(string)($S['mac_block']??''))),true);
    return ['mac'=>$mac,'ip'=>$ip,'quarantena_mac'=>$blockedMac,'filtri_mac'=>$flags,'dhcp_interfacce'=>iptm_dhcp4_interfaces($S),'nat_masq'=>!empty($S['nat_masq']),'uscita_lan'=>!empty($S['lan_out_fwd']),'porte'=>$rows,'nota'=>'Solo indizi, non verdetto: controllare regole kernel, IPv6, DNS, set e policy zone. Non aprire porte WAN in ingresso per servizi cloud.'];
}
function iptm_iot_connectivity_report(array $sel,array $S): string {
    $all=($sel['scope']??'single')==='all';$sources=[];
    $out=['IPTM '.APP_VERSION.' — diagnostica IoT in sola lettura',gmdate('c'),$all?'Ambito: tutti i dispositivi noti (anche non classificati IoT)':'Dispositivo: MAC '.($sel['mac']?:'non indicato').' | IP '.($sel['ip']?:'non indicato')];
    $json=static fn($v)=>json_encode($v,JSON_UNESCAPED_SLASHES|JSON_UNESCAPED_UNICODE|JSON_INVALID_UTF8_SUBSTITUTE|JSON_PRETTY_PRINT|JSON_THROW_ON_ERROR);
    $add=static function(string $title,mixed $value)use(&$out,$json){$out[]="\n=== ".$title.' ===';$out[]=is_string($value)?$value:$json($value);};
    $cfg=[];
    foreach(['iot_strategy','iot_ipv6_status','iot_ipset_mac','lan_if','wan_if','lan_nets','lan_ingress_map','internet_ifs','masq_ifs','nat_masq','nat_zone_map','nat11_hairpin','single_nic','dns_redirect','dns_ip','dot_block','quic_block','quic_except4','quic_except6','egress_ports','raw_drop','raw_tcp','raw_udp','guest_on','guest_nets','iso_on','iso_nets','mac_only','lan_out_fwd','dhcp_accept','quarantine_vlan','antispoof','spoof_on','wg_if'] as $k)if(array_key_exists($k,$S))$cfg[$k]=$S[$k];
    if($sel['mac']!==''){
        $cfg['classificazione_selezionata']=$S['iot_devices'][$sel['mac']]??null;
        $cfg['filtri_selezionati']=$S['iot_policies'][$sel['mac']]??[];
        $cfg['eccezioni_locali_selezionate']=$S['iot_local_ports'][$sel['mac']]??[];
    }
    $add('Configurazione dichiarata (non prova del kernel)',$cfg);
    $add('Transazione firewall',pending()===null?'Nessuna registrata':'Presente: attendere esito o recupero, non forzare');
    $add('Interfacce IPv4',sys_ifaces());
    foreach(['4','6'] as $fam){
        [$rc,$raw]=run([BIN_IP,'-j','-'.$fam,'neigh','show'],null,3.0,1048576);
        $rows=$rc===0?json_decode($raw,true):null;
        if(is_array($rows)&&array_is_list($rows)){
            $matches=iptm_iot_diag_matches($rows,$sel);$sources['ARP/NDP IPv'.$fam]=$matches;
            $add('Vicini IPv'.$fam,$all?iptm_iot_diag_rows($matches):$matches);
        }else $add('Vicini IPv'.$fam,'Non disponibili');
        [$rc,$raw]=run([BIN_IP,'-j','-'.$fam,'route','show','table','main'],null,3.0,262144);
        $add('Rotte IPv'.$fam,$rc===0?trim($raw):'Non disponibili');
        [$rc,$raw]=run([BIN_IP,'-j','-'.$fam,'rule','show'],null,3.0,262144);
        $add('Policy routing IPv'.$fam,$rc===0?trim($raw):'Non disponibili');
    }
    [$rc,$raw]=priv('leases');
    if($rc===0){$leases=iptm_iot_diag_leases($raw,$sel);$sources['DHCP']=$leases;$add('Lease DHCP rilevati (prima sorgente nota all’helper; vuoto non prova assenza di assegnazione)',$all?iptm_iot_diag_rows($leases):$leases);}
    else $add('Lease DHCP rilevati (prima sorgente nota all’helper; vuoto non prova assenza di assegnazione)','Non disponibili; assenza non prova mancata assegnazione');
    if($all){
        foreach(['Storico manuale'=>static fn()=>iptm_device_history_read(),'Storico automatico'=>static fn()=>iptm_auto_device_history(iptm_read_local_state(DATA_DIR.'/auto-device-observations.json',2097152)??'[]')] as $name=>$read){
            try{$history=$read();$sources[$name]=iptm_iot_diag_history_rows($history);$add($name.' (ultima osservazione per MAC, non presenza attuale)',['campioni'=>count($history),'associazioni'=>count($sources[$name])]);}
            catch(Throwable $e){$add($name,'Non disponibile o non valido');}
        }
        $add('Inventario congiunto (configurazione, lease, ARP/NDP e storico; non prova di presenza online)',iptm_iot_diag_inventory($S,$sources));
    }
    if(!$all){
        $matches=[];
        foreach($sources as $rows)foreach($rows as $row){
            if(!is_array($row))continue;
            $mac=iptm_iot_diag_mac($row['lladdr']??'');
            if($mac!=='')$matches[$mac]=true;
        }
        $resolved=$sel;
        if($sel['mac']===''&&count($matches)===1)$resolved['mac']=array_key_first($matches);
        $add('Identità del dispositivo (riscontri, non autenticazione)',['mac_candidati'=>array_keys($matches),'mac_usato_per_indizi'=>$resolved['mac'],'ambiguo'=>count($matches)>1]);
        $add('Compatibilità cloud / campanelli e videocamere (indizi statici, nessuna apertura automatica)',iptm_iot_cloud_port_hints($S,$resolved));
        // Reuse a unique observed MAC for the following IPSet checks too.
        $sel=$resolved;
    }
    $forward=[];foreach(['IPv4'=>'/proc/sys/net/ipv4/ip_forward','IPv6'=>'/proc/sys/net/ipv6/conf/all/forwarding'] as $fam=>$file){$v=@file_get_contents($file);$forward[$fam]=is_string($v)&&in_array(trim($v),['0','1'],true)?trim($v):'non disponibile';}
    $add('Forwarding',$forward);
    [$rc,$raw]=priv('backend');$add('Backend firewall',$rc===0?substr(trim($raw),0,1000):'Non disponibile');
    [$rc,$raw]=priv('ipset-info');
    $sets=[];if($rc===0){
        foreach(preg_split('/(?=^Name: )/m',$raw) as $block){
            if(!preg_match('/^Name: ([A-Za-z0-9_.-]{1,31})$/m',$block,$name)||!preg_match('/^Type: ([A-Za-z0-9_:,.-]{1,64})$/m',$block,$type))continue;
            $name=$name[1];$type=$type[1];$family=preg_match('/\bfamily inet6\b/',$block)?'6':'4';
            if($all){
                $meta=['name'=>$name,'type'=>$type];
                if(preg_match('/\bfamily (inet6|inet)\b/',$block,$f))$meta['family']=$f[1];
                foreach(['Number of entries'=>'entries','References'=>'references'] as $label=>$key)if(preg_match('/^'.preg_quote($label,'/').': ([0-9]+)$/m',$block,$m))$meta[$key]=$m[1];
                $sets[]=$meta;continue;
            }
            if(!in_array($type,['hash:mac','hash:net','hash:ip'],true))continue;
            $value=$type==='hash:mac'?$sel['mac']:$sel['ip'];
            if($value===''||($type!=='hash:mac'&&((str_contains($value,':')?'6':'4')!==$family)))continue;
            $sets[]=['name'=>$name,'type'=>$type,'value'=>$value,'priority'=>str_starts_with($name,'iptm_mac_v1_')||str_starts_with($name,'crowdsec')?0:1];
        }
        if($all){$add('IPSet (inventario dei set; nessuna verifica individuale di appartenenza)',iptm_iot_diag_rows($sets));}
        else {
        usort($sets,static fn($a,$b)=>($a['priority']<=>$b['priority'])?:strcmp($a['name'],$b['name']));
        $hits=[];foreach(array_slice($sets,0,12) as $set){
            [$rc,$raw]=run([BIN_SUDO,'-n',HELPER,'ipset-test',$set['name'],$set['value']],null,2.0,4096);
            $hits[]=['set'=>$set['name'],'type'=>$set['type'],'riscontro'=>$rc===0&&trim($raw)==='yes'?'presente':'non confermato'];
        }
        $add('IPSet (solo riscontro positivo; non prova di DROP)',['esaminati'=>count($hits),'candidati'=>count($sets),'riscontri'=>$hits]);
        }
    }else $add('IPSet','Inventario non disponibile');
    [$rc,$raw]=run(['/usr/bin/ss','-H','-lunt'],null,3.0,262144);
    $ports=[];if($rc===0)foreach(explode("\n",$raw) as $line){$cols=preg_split('/\s+/',trim($line));if(isset($cols[4])&&preg_match('/:(53|67|68|546|547)$/D',$cols[4]))$ports[]=implode(' ',array_slice($cols,0,6));}
    $add('Socket locali DNS/DHCP (non prova di raggiungibilità)',$rc===0?$ports:'Non disponibili');
    [$rc,$raw]=run(['/usr/bin/systemctl','show','pihole-FTL.service','dnsmasq.service','unbound.service','dnscrypt-proxy.service','iptm-guard.service','iptm-ipset.service','iptm-qos-watchdog.service','iptm-watch.timer','--property=Id,LoadState,ActiveState,SubState','--no-pager'],null,5.0,16384);
    $add('Servizi locali',$rc===0?trim($raw):'Inventario parziale/non disponibile');
    foreach(['IPv4'=>['savec','cat'],'IPv6'=>['save6','cat6']] as $fam=>$commands){
        [$rc,$raw]=priv($commands[0]);$live=iptm_iot_diag_snapshot($rc,$raw);
        [$rc,$raw]=priv($commands[1]);$disk=iptm_iot_diag_snapshot($rc,$raw);
        $add($fam.' stato snapshot',['live'=>$live['state'],'persistente'=>$disk['state'],'confronto'=>isset($live['hash'],$disk['hash'])?($live['hash']===$disk['hash']?'uguali (contatori esclusi)':'differenti (anche gestori esterni possono modificarli)'):'non verificabile']);
        if($live['text']!=='')$add($fam.' regole kernel'.($fam==='IPv4'?' e contatori':''),$live['text']);
        if($disk['text']!==''&&($disk['hash']??null)!==($live['hash']??null))$add($fam.' regole persistenti',$disk['text']);
    }
    $add('Limiti','Nessun pacchetto di test inviato, nessuna modifica. Vicino/lease assente non dimostra blocco Wi-Fi; contatori cumulativi non provano il blocco del dispositivo. Non vengono acquisiti i contenuti completi degli IPSet o il ruleset nftables esterno. '.($all?'Nella modalità globale gli IPSet sono inventariati senza test di appartenenza per MAC/IP; usare la modalità singola per approfondire. I dispositivi assenti da configurazione, lease, cache vicini e storico locale non sono rilevabili; ogni sezione limitata indica i record omessi.':'I riscontri IPSet sono limitati ai primi 12 candidati.').' Il rapporto contiene IP, MAC, topologia e regole: condividere soltanto in un contesto autorizzato.');
    return implode("\n",$out);
}
function iptm_iot_connectivity_panel(): void {
    if(($_SESSION['role']??'')!=='admin')return;
    echo '<section id="iot-connectivity" class="card"><h2>Diagnostica connessione IoT</h2><p>Raccogli in un solo rapporto tutti i dispositivi conosciuti, anche senza MAC o IP da inserire, oppure approfondisci un singolo dispositivo. Nessuna modifica alle regole, alle code, alle reti o al watchdog.</p><form method="get" action="?p=zones#iot-connectivity"><input type="hidden" name="p" value="zones"><input type="hidden" name="iot_diag" value="1"><input type="hidden" name="iot_diag_scope" value="all"><button type="submit" class="g">Diagnostica tutti i dispositivi</button></form><details><summary>Diagnostica singolo dispositivo (MAC o IP)</summary><form method="get" action="?p=zones#iot-connectivity"><input type="hidden" name="p" value="zones"><input type="hidden" name="iot_diag" value="1"><input type="hidden" name="iot_diag_scope" value="single"><label for="iot-diag-mac">MAC (se noto)</label><input id="iot-diag-mac" name="iot_diag_mac" maxlength="17" placeholder="aa:bb:cc:dd:ee:ff"><label for="iot-diag-ip">IP (se noto)</label><input id="iot-diag-ip" name="iot_diag_ip" maxlength="45" placeholder="192.168.1.50"><button type="submit" class="btn">Raccogli diagnostica singola</button></form></details>';
    if(($_GET['iot_diag']??null)==='1'){
        try{$sel=iptm_iot_diag_selector($_GET);$report=iptm_iot_connectivity_report($sel,S_get());
            echo '<p class="msg warn">Il rapporto contiene indirizzi di rete e regole. Controllalo prima di condividerlo. Copia il testo e allegalo alla segnalazione.</p><label for="iot-diag-report">Rapporto diagnostico</label><textarea id="iot-diag-report" rows="18" readonly>'.h($report).'</textarea>';
        }catch(Throwable $e){echo '<p role="alert" class="msg err">Diagnostica non disponibile: '.h($e instanceof InvalidArgumentException?$e->getMessage():'verifica incompleta, riprova').'</p>';}
    }
    echo '</section>';
}

/** Tuya Cloud read-only inventory. Credentials are stored separately; never persist tokens or raw responses. */
function iptm_tuya_hosts(): array {return ['eu'=>'openapi.tuyaeu.com','we'=>'openapi-weaz.tuyaeu.com','us'=>'openapi.tuyaus.com','ue'=>'openapi-ueaz.tuyaus.com','cn'=>'openapi.tuyacn.com','in'=>'openapi.tuyain.com','sg'=>'openapi-sg.iotbing.com'];}
function iptm_tuya_secure_ui(): bool {return (!empty($_SERVER['HTTPS'])&&strtolower((string)$_SERVER['HTTPS'])!=='off');}
function iptm_tuya_field(mixed $v,string $label='Credenziale Tuya'): string {if(!is_string($v)||!preg_match('/^[A-Za-z0-9._-]{1,128}$/D',$v))throw new InvalidArgumentException($label.' mancante o non valido.');return $v;}
function iptm_tuya_device_id(mixed $v): string {if(!is_string($v)||!preg_match('/^[A-Za-z0-9_-]{1,128}$/D',trim($v)))throw new InvalidArgumentException('Inserisci il Device ID del dispositivo (non il Client ID o UID), oppure selezionalo dall’inventario.');return trim($v);}
function iptm_tuya_token(mixed $v): string {if(!is_string($v)||!preg_match('/^[!-~]{1,2048}$/D',$v))throw new RuntimeException('Token di accesso Tuya assente o non valido.');return $v;}
function iptm_tuya_saved(): array {
    $path=DATA_DIR.'/tuya-private.json';clearstatcache(true,$path);$st=@lstat($path);
    if($st===false)return [];
    if(($st['mode']&0170000)!==0100000||($st['mode']&0077)!==0||$st['nlink']!==1||$st['size']>4096)throw new RuntimeException('Archivio Tuya non sicuro o non leggibile.');
    $raw=@file_get_contents($path,false,null,0,4097);$c=is_string($raw)?json_decode($raw,true):null;
    if(!is_array($c)||!isset(iptm_tuya_hosts()[$c['region']??'']))throw new RuntimeException('Archivio Tuya non valido.');
    foreach(['client','secret'] as $k)iptm_tuya_field($c[$k]??null,$k==='client'?'Client ID':'Client Secret');
    if(($c['uid']??'')!=='')iptm_tuya_field($c['uid'],'UID account Smart Life (necessario per elenco)');return $c;
}
function iptm_tuya_config(array $post,bool $requireUid=true): array {
    $keys=['region','client','secret','uid'];$env=['IPTM_TUYA_REGION','IPTM_TUYA_CLIENT_ID','IPTM_TUYA_CLIENT_SECRET','IPTM_TUYA_UID'];$c=[];$saved=iptm_tuya_saved();
    foreach($keys as $i=>$k){$v=$post['tuya_'.$k]??'';if(!is_string($v))throw new InvalidArgumentException('Parametro non valido.');$c[$k]=$v!==''?$v:($saved[$k]??(getenv($env[$i])?:''));}
    if(!isset(iptm_tuya_hosts()[$c['region']]))throw new InvalidArgumentException('Data center non valido o mancante.');
    foreach(['client','secret'] as $k)$c[$k]=iptm_tuya_field($c[$k],$k==='client'?'Client ID':'Client Secret');if($requireUid||$c['uid']!=='')$c['uid']=iptm_tuya_field($c['uid'],'UID account Smart Life (necessario per elenco)');return $c;
}
function iptm_tuya_save(array $post): void {
    if(!iptm_tuya_secure_ui()&&($post['tuya_http_ack']??null)!=='1')throw new InvalidArgumentException('Conferma il rischio HTTP prima di salvare.');
    $c=iptm_tuya_config($post,false);
    if(!atomic_data_write(DATA_DIR.'/tuya-private.json',json_encode($c,JSON_THROW_ON_ERROR),0600))throw new RuntimeException('Salvataggio Tuya non riuscito.');
}
function iptm_tuya_signed_headers(array $c,string $path,string $token,string $t,string $nonce): array {
    $sign=strtoupper(hash_hmac('sha256',$c['client'].$token.$t.$nonce."GET\n".hash('sha256','')."\n\n".$path,$c['secret']));
    $headers=['client_id: '.$c['client'],'sign: '.$sign,'sign_method: HMAC-SHA256','t: '.$t,'nonce: '.$nonce,'lang: en','Accept: application/json','Connection: close'];
    if($token!=='')$headers[]='access_token: '.iptm_tuya_token($token);return $headers;
}
function iptm_tuya_request(array $c,string $path,string $token=''): array {
    $host=iptm_tuya_hosts()[$c['region']];$headers=iptm_tuya_signed_headers($c,$path,$token,(string)(int)floor(microtime(true)*1000),bin2hex(random_bytes(16)));
    // Fixed HTTPS endpoint, no redirects/proxies or untrusted URL. Prefer curl with hard deadlines.
    $url='https://'.$host.$path;
    if(function_exists('curl_init')){
        $ch=curl_init($url);$raw='';curl_setopt_array($ch,[CURLOPT_HTTPHEADER=>$headers,CURLOPT_FOLLOWLOCATION=>false,CURLOPT_CONNECTTIMEOUT=>4,CURLOPT_TIMEOUT=>8,CURLOPT_SSL_VERIFYPEER=>true,CURLOPT_SSL_VERIFYHOST=>2,CURLOPT_PROXY=>'',CURLOPT_PROTOCOLS=>CURLPROTO_HTTPS,CURLOPT_WRITEFUNCTION=>static function($ch,$chunk)use(&$raw){if(strlen($raw)+strlen($chunk)>1048576)return 0;$raw.=$chunk;return strlen($chunk);}]);
        $ok=curl_exec($ch);$status=curl_getinfo($ch,CURLINFO_RESPONSE_CODE);curl_close($ch);if($ok===false||$status!==200)throw new RuntimeException('Connessione HTTPS Tuya fallita: verifica DNS, TCP 443, data center e certificati.');
    }else{
        // Bounded stream fallback for PHP without ext-curl.
        $ctx=stream_context_create(['http'=>['method'=>'GET','header'=>implode("\r\n",$headers),'timeout'=>4,'follow_location'=>0,'max_redirects'=>0,'ignore_errors'=>false],'ssl'=>['verify_peer'=>true,'verify_peer_name'=>true,'allow_self_signed'=>false,'peer_name'=>$host]]);
        $fp=@fopen($url,'rb',false,$ctx);if(!$fp)throw new RuntimeException('Connessione HTTPS Tuya fallita: verifica DNS, TCP 443, certificati e allow_url_fopen.');
        $raw='';$end=microtime(true)+8;try{while(!feof($fp)){if(microtime(true)>$end||strlen($raw)>1048576)throw new RuntimeException('Risposta Tuya troppo grande o lenta.');$chunk=fread($fp,8192);if($chunk===false||stream_get_meta_data($fp)['timed_out'])throw new RuntimeException('Timeout Tuya.');$raw.=$chunk;}if(strlen($raw)>1048576)throw new RuntimeException('Risposta Tuya troppo grande.');}finally{fclose($fp);}
    }
    $j=json_decode($raw,true,32);if(!is_array($j)||($j['success']??null)!==true||!is_array($j['result']??null)){
        $code=is_array($j)&&is_scalar($j['code']??null)&&preg_match('/^[0-9]{1,12}$/D',(string)$j['code'])?(string)$j['code']:'non disponibile';throw new RuntimeException('API Tuya non riuscita (codice '.$code.'). Verifica autorizzazioni, UID, orologio e abbonamento.');}
    return $j['result'];
}
function iptm_tuya_page(array $c,string $cursor='',?callable $request=null): array {
    $request??='iptm_tuya_request';$auth=$request($c,'/v1.0/token?grant_type=1','');$token=iptm_tuya_token($auth['access_token']??null);
    $q=['source_type'=>'tuyaUser','source_id'=>$c['uid'],'page_size'=>20];if($cursor!==''){if(strlen($cursor)>512||preg_match('/[\x00-\x1f\x7f]/',$cursor))throw new InvalidArgumentException('Cursore non valido.');$q['last_row_key']=$cursor;}ksort($q);
    $r=$request($c,'/v1.3/iot-03/devices?'.http_build_query($q,'','&',PHP_QUERY_RFC3986),$token);
    if(!is_array($r['list']??null)||!array_is_list($r['list'])||count($r['list'])>20||!is_bool($r['has_more']??null))throw new RuntimeException('Formato inventario Tuya inatteso.');
    $rows=[];foreach($r['list'] as $d){if(!is_array($d))throw new RuntimeException('Record Tuya non valido.');$id=iptm_tuya_device_id($d['id']??null);$row=['id'=>$id];foreach(['name','model','category','product_name','ip'] as $k)$row[$k]=is_string($d[$k]??null)?substr($d[$k],0,256):'';$row['online']=is_bool($d['online']??null)?$d['online']:null;$row['sub']=($d['sub']??null)===true;$rows[]=$row;}
    $next=$r['has_more']?($r['last_row_key']??null):'';if(!is_string($next)||strlen($next)>512||($r['has_more']&&($next===''||$next===$cursor))||preg_match('/[\x00-\x1f\x7f]/',$next))throw new RuntimeException('Paginazione Tuya non valida.');
    return ['rows'=>$rows,'next'=>$next,'at'=>time(),'scope'=>hash('sha256',$c['region'].':'.$c['client'].':'.$c['uid'])];
}
function iptm_tuya_local_candidates(): array {
    $sources=[];$sel=['scope'=>'all','mac'=>'','ip'=>''];foreach(['4','6'] as $fam){[$rc,$raw]=run([BIN_IP,'-j','-'.$fam,'neigh','show'],null,3.0,1048576);$r=$rc===0?json_decode($raw,true):null;if(is_array($r)&&array_is_list($r))$sources['ARP/NDP IPv'.$fam]=$r;}
    [$rc,$raw]=priv('leases');if($rc===0)$sources['DHCP']=iptm_iot_diag_leases($raw,$sel);
    $out=[];foreach(iptm_iot_diag_inventory(S_get(),$sources)['dispositivi']['righe'] as $d){$ips=[];foreach($d['osservazioni']['righe'] as $o)$ips[]=$o['ip'];$out[$d['mac']]=implode(', ',array_slice(array_unique($ips),0,4));}return $out;
}
function iptm_tuya_detail(array $c,mixed $id,?callable $request=null): array {
    $id=iptm_tuya_device_id($id);
    $request??='iptm_tuya_request';$auth=$request($c,'/v1.0/token?grant_type=1','');$token=iptm_tuya_token($auth['access_token']??null);
    $d=$request($c,'/v1.0/devices/'.rawurlencode($id),$token);
    if(($d['id']??null)!==$id)throw new RuntimeException('Identificativo cloud non corrispondente.');
    $row=['id'=>$id];foreach(['name','model','category','product_name','ip'] as $k)$row[$k]=is_string($d[$k]??null)?substr($d[$k],0,256):'';
    $row['online']=is_bool($d['online']??null)?$d['online']:null;$row['sub']=($d['sub']??null)===true;
    $status=[];foreach(array_slice(is_array($d['status']??null)?$d['status']:[],0,100) as $v){if(!is_array($v)||!is_string($v['code']??null))continue;$code=$v['code'];if(!preg_match('/^(?:battery(?:_percentage|_state|_level|_value)?|electricity(?:_left)?|voltage|wifi(?:_signal|_rssi)?|rssi|signal_strength|wireless_signal|charging_state|charge_state|low_battery|power_mode)$/D',$code))continue;$val=$v['value']??null;if(is_bool($val)||is_int($val)||is_float($val)||(is_string($val)&&preg_match('/^[A-Za-z0-9 ._%+-]{1,64}$/D',$val)))$status[$code]=$val;}
    $row['telemetry']=$status;foreach(['active_time','create_time','update_time'] as $k)if(is_int($d[$k]??null)&&$d[$k]>0&&$d[$k]<=time()+86400)$row[$k]=$d[$k];
    return ['rows'=>[$row],'next'=>'','at'=>time(),'scope'=>hash('sha256',$c['region'].':'.$c['client'].':device:'.$id),'mode'=>'device'];
}
function iptm_tuya_observation_snapshot(): array {
    $sources=[];foreach(['4','6'] as $fam){[$rc,$raw]=run([BIN_IP,'-j','-'.$fam,'neigh','show'],null,3.0,1048576);$r=$rc===0?json_decode($raw,true):null;if(is_array($r)&&array_is_list($r))$sources['ARP/NDP IPv'.$fam]=$r;}
    [$rc,$raw]=priv('leases');if($rc===0)$sources['DHCP']=iptm_iot_diag_leases($raw,['scope'=>'all','mac'=>'','ip'=>'']);
    if(!$sources)throw new RuntimeException('Nessuna fonte di rete disponibile.');$inv=iptm_iot_diag_inventory([],$sources)['dispositivi'];if($inv['omesse'])throw new RuntimeException('Inventario troppo grande.');
    $out=[];foreach($inv['righe'] as $d){if($d['osservazioni']['omesse'])throw new RuntimeException('Osservazioni incomplete.');$ips=[];foreach($d['osservazioni']['righe'] as $o)$ips[]=$o['ip'];$ips=array_unique($ips);sort($ips,SORT_STRING);$out[$d['mac']]=implode(', ',$ips);}
    return ['sources'=>array_keys($sources),'rows'=>$out];
}
function iptm_tuya_compare_candidates(array $before,array $after): array {
    return ['new'=>array_diff_key($after,$before),'missing'=>array_diff_key($before,$after),'changed'=>array_filter(array_intersect_key($after,$before),static fn($v,$k)=>$v!==$before[$k],ARRAY_FILTER_USE_BOTH),'same'=>array_filter(array_intersect_key($after,$before),static fn($v,$k)=>$v===$before[$k],ARRAY_FILTER_USE_BOTH)];
}
function iptm_tuya_local_panel(): void {
    $state=$_SESSION['iptm_tuya_local']??[];
    echo '<h3>Identificazione locale senza account o QR</h3><p>Disattiva il campanello, registra la situazione iniziale, riaccendilo e confronta i dispositivi conosciuti. Lease e cache possono restare visibili anche a dispositivo spento: la differenza è un indizio, non una prova. Nessun pacchetto di scansione inviato.</p>';
    foreach(['baseline'=>'Registra situazione iniziale','compare'=>'Confronta dopo riaccensione','clear'=>'Azzera confronto'] as $mode=>$label){iptm_view_form('zones#tuya-cloud','tuya_local',['tuya_local_mode'=>$mode]);iptm_view_submit($label,'s');}
    if(isset($state['before']))echo '<p>Fonti: '.h(implode(', ',$state['sources']??[])).'. Situazione iniziale: '.h((string)count($state['before'])).' MAC noti. '.h(gmdate('Y-m-d H:i:s',(int)$state['at'])).' UTC.</p>';
    if(isset($state['diff'])){foreach(['new'=>'Nuovi MAC','missing'=>'MAC non più osservati','changed'=>'Indirizzi cambiati','same'=>'Invariati'] as $key=>$label){$rows=[];foreach($state['diff'][$key] as $mac=>$ips)$rows[]=[$mac,$ips];if($rows)iptm_view_table(['MAC','IP osservati'],$rows,$label);else echo '<p>'.h($label).': nessuno.</p>';}}
}
function iptm_tuya_panel(): void {
    if(($_SESSION['role']??'')!=='admin')return;
    $data=$_SESSION['iptm_tuya_page']??[];$secure=iptm_tuya_secure_ui();$saved=[];$ready=false;$hasUid=false;
    echo '<section id="tuya-cloud" class="card"><h2>Tuya / Smart Life – inventario cloud</h2><p>Solo lettura. Nessuna modifica firewall. <a href="https://platform.tuya.com/" rel="noreferrer" target="_blank">Portale Tuya Developer</a></p>';
    try{$saved=iptm_tuya_saved();$cfg=iptm_tuya_config([],false);$ready=true;$hasUid=$cfg['uid']!=='';unset($cfg);}catch(Throwable $e){echo '<p>Configurazione non disponibile o incompleta.</p>';}
    if(!$secure)echo '<p class="msg warn">HTTP trasmette le credenziali in chiaro: usa esclusivamente una rete di gestione fidata o WireGuard. Le richieste al cloud Tuya usano HTTPS.</p>';
    echo '<h3>Configurazione API</h3><p>'.($ready?'Credenziali configurate.':'Credenziali da configurare.').' Lascia ID e secret vuoti per conservare quelli esistenti.</p>';
    iptm_view_form('zones#tuya-cloud','tuya_config_save');
    $region=$saved['region']??(getenv('IPTM_TUYA_REGION')?:'eu');echo '<label for="tuya-region">Data center (IPTM_TUYA_REGION)</label><select id="tuya-region" name="tuya_region">';foreach(iptm_tuya_hosts() as $code=>$host)echo '<option value="'.h($code).'"'.($code===$region?' selected':'').'>'.h($host).'</option>';
    echo '</select><label for="tuya-client">Client ID (IPTM_TUYA_CLIENT_ID)</label><input id="tuya-client" name="tuya_client" autocomplete="off" maxlength="128"><label for="tuya-secret">Client Secret (IPTM_TUYA_CLIENT_SECRET)</label><input id="tuya-secret" name="tuya_secret" type="password" autocomplete="new-password" maxlength="128"><label for="tuya-uid">UID account Smart Life (facoltativo per ricerca singola)</label><input id="tuya-uid" name="tuya_uid" autocomplete="off" maxlength="128">'.($hasUid?'<small>UID configurato.</small>':'<small>UID non configurato: necessario solo per elenco.</small>');
    if(!$secure)echo '<label><input type="checkbox" name="tuya_http_ack" value="1" required> Comprendo il rischio HTTP e uso una rete fidata</label>';
    iptm_view_submit('Salva configurazione Tuya','g');
    if($ready){iptm_view_form('zones#tuya-cloud','tuya_config_test');iptm_view_submit('Verifica connessione','g');}
    if($saved){iptm_view_form('zones#tuya-cloud','tuya_config_remove');echo '<label><input type="checkbox" name="tuya_remove_ack" value="1" required> Conferma rimozione credenziali salvate</label>';iptm_view_submit('Rimuovi configurazione web','s');}
    iptm_tuya_local_panel();echo '<h3>Consultazione cloud</h3><p>Per un progetto già autorizzato, copia il Device ID dalle informazioni del dispositivo in Smart Life. Non serve UID per la lettura singola.</p>';if($ready){iptm_view_form('zones#tuya-cloud','tuya_inventory',['tuya_mode'=>'device']);echo '<label for="tuya-device-id">Device ID (ricerca singola)</label><input id="tuya-device-id" name="tuya_device_id" maxlength="128" autocomplete="off" required>';iptm_view_submit('Leggi dispositivo e telemetria','g');if($hasUid){iptm_view_form('zones#tuya-cloud','tuya_inventory',['tuya_mode'=>'first']);iptm_view_submit('Aggiorna elenco Tuya','g');if(!empty($data['next'])){iptm_view_form('zones#tuya-cloud','tuya_inventory',['tuya_mode'=>'next']);iptm_view_submit('Pagina successiva','s');}}else echo '<p>Per ottenere l’elenco, configura anche UID account Smart Life.</p>';}
    if(!isset($data['rows'])||!is_array($data['rows'])){echo '</section>';return;}
    echo '<p>Ultima lettura: '.h(gmdate('Y-m-d H:i:s', (int)$data['at'])).' UTC. Stato cloud, non presenza LAN. '.(!empty($data['next'])?'Altri dispositivi disponibili.':'Ultima pagina.').'</p>';
    iptm_view_form('zones#tuya-cloud','tuya_clear');iptm_view_submit('Cancella elenco dalla sessione','s');
    $bindings=S_get()['tuya_bindings']??[];$candidates=iptm_tuya_local_candidates();echo '<datalist id="tuya-local-macs">';foreach($candidates as $mac=>$ips)echo '<option value="'.h($mac).'">'.h($ips).'</option>';echo '</datalist>';echo '<div class="iptm-table-scroll" role="region" aria-label="Dispositivi Tuya" tabindex="0"><table><thead><tr><th>Nome / modello</th><th>Cloud</th><th>IP riportato dal cloud</th><th>Diagnostica locale</th></tr></thead><tbody>';
    foreach($data['rows'] as $i=>$d){$bound=$bindings[$d['id']]??'';echo '<tr><td>'.h($d['name']).'<br>'.h($d['product_name'].' '.$d['model']).'<br><small>'.h($d['id']).'</small>'.(!empty($d['telemetry'])?'<br><small>'.h(json_encode($d['telemetry'],JSON_UNESCAPED_UNICODE|JSON_INVALID_UTF8_SUBSTITUTE)).'</small>':'').'</td><td>'.($d['online']===null?'Sconosciuto':($d['online']?'Online':'Offline')).($d['sub']?' · sotto-dispositivo':'').'</td><td>'.h($d['ip']?:'Non fornito').'</td><td><form method="get" action="?p=zones#iot-connectivity"><input type="hidden" name="p" value="zones"><input type="hidden" name="iot_diag" value="1"><input type="hidden" name="iot_diag_scope" value="single"><label for="tuya-mac-'.$i.'">MAC locale verificato da te</label><input id="tuya-mac-'.$i.'" name="iot_diag_mac" list="tuya-local-macs" maxlength="17" value="'.h($bound).'" placeholder="aa:bb:cc:dd:ee:ff" required><button type="submit">Diagnostica MAC</button></form>';iptm_view_form('zones#tuya-cloud','tuya_inventory',['tuya_mode'=>'device','tuya_device_id'=>$d['id']]);iptm_view_submit('Leggi telemetria','g');iptm_view_form('zones#tuya-cloud','tuya_bind',['tuya_device_id'=>$d['id']]);echo '<label for="tuya-bind-'.$i.'">Associazione manuale (non modifica policy)</label><input id="tuya-bind-'.$i.'" name="tuya_mac" list="tuya-local-macs" maxlength="17" value="'.h($bound).'"><button type="submit" name="tuya_bind_mode" value="save">Salva MAC</button> <button type="submit" name="tuya_bind_mode" value="remove">Rimuovi associazione</button></form></td></tr>';}
    if(!$data['rows'])echo '<tr><td colspan="4">Nessun dispositivo restituito da Tuya.</td></tr>';echo '</tbody></table></div></section>';
}
