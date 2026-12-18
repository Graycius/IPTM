<?php
// ===================== SOFTWARE INSTALLATO → APERTURA PORTE =====================
// Catalogo di programmi comuni (NAS, IoT, backup, stampa, media…) con porte tipiche.
// Rileva binari, unità systemd e porte in ascolto; in «Porte software» scegli quali aprire (di solito dalla LAN).

/** @return array<string, array{name:string,cat:string,ports:string,bins:string[],units:string[],pkgs:string[],scope:string,note:string}> */
function app_catalog(): array {
    // ports: "tcp:80,443 udp:53"  scope: lan|any
    $e = fn(string $name, string $cat, string $ports, array $bins = [], array $units = [], array $pkgs = [], string $scope = 'lan', string $note = '') =>
        compact('name', 'cat', 'ports', 'bins', 'units', 'pkgs', 'scope', 'note');
    return [
        'vaultwarden' => $e('Vaultwarden (Bitwarden)', 'Sicurezza', 'tcp:8001',
            ['vaultwarden', 'bitwarden_rs', '/opt/vaultwarden/vaultwarden', '/opt/bitwarden_rs/bitwarden_rs'],
            ['vaultwarden.service','bitwarden_rs.service','bitwarden-rs.service'],
            ['vaultwarden','bitwarden-rs'], 'lan',
            'Server compatibile con Bitwarden su DietPi. Verifica che il servizio usi HTTPS sulla 8001. Se usi un proxy o una porta diversa, controlla prima la configurazione.'),
        'navidrome' => $e('Navidrome', 'Media', 'tcp:4533',
            ['navidrome','/opt/navidrome/navidrome'], ['navidrome.service'], ['navidrome'], 'lan'),
        'gitea' => $e('Gitea', 'Sviluppo', 'tcp:3000',
            ['gitea','/opt/gitea/gitea'], ['gitea.service'], ['gitea'], 'lan',
            'Interfaccia web. La porta 3000 può essere usata anche da Grafana.'),
        // --- Backup ---
        'urbackup' => $e('UrBackup', 'Backup', 'tcp:35621,35622,35623,55413,55414,55415,35622 udp:35622,35623',
            ['/usr/bin/urbackupsrv', '/usr/bin/urbackupclientbackend'], ['urbackup-server.service', 'urbackupclientbackend.service'], ['urbackup-server', 'urbackup-client'], 'lan',
            'Porte client/server UrBackup (web 55414, sync 35621–35623).'),
        'borgmatic' => $e('Borg / Borgmatic', 'Backup', 'tcp:22',
            ['/usr/bin/borg', '/usr/bin/borgmatic'], [], ['borgbackup', 'borgmatic'], 'lan', 'SSH già coperto se abiliti SSH; utile solo se il server riceve backup in ingresso.'),
        // --- Stampa / scanner ---
        'cups' => $e('CUPS (stampa IPP)', 'Stampa', 'tcp:631 udp:631',
            ['/usr/sbin/cupsd'], ['cups.service', 'cups-browsed.service'], ['cups'], 'lan', 'Server di stampa locale.'),
        'ipp_usb' => $e('ipp-usb (stampanti USB via IPP)', 'Stampa', 'tcp:60000,60001',
            ['/usr/sbin/ipp-usb', '/usr/bin/ipp-usb'], ['ipp-usb.service'], ['ipp-usb'], 'lan',
            'Espone stampanti USB come IPP sulla LAN (porte tipiche 60000+).'),
        'avahi' => $e('Avahi (mDNS / Bonjour)', 'Rete', 'udp:5353',
            ['/usr/sbin/avahi-daemon'], ['avahi-daemon.service'], ['avahi-daemon'], 'lan', 'Scoperta servizi (stampanti, Shelly, Home Assistant…).'),
        // --- IoT / casa ---
        'mosquitto' => $e('Mosquitto (MQTT)', 'IoT', 'tcp:1883,8883',
            ['/usr/sbin/mosquitto'], ['mosquitto.service'], ['mosquitto'], 'lan', 'Broker MQTT (Shelly, Zigbee2MQTT, Node-RED…).'),
        'homeassistant' => $e('Home Assistant', 'IoT', 'tcp:8123',
            ['/usr/bin/hass', '/srv/homeassistant/bin/hass'], ['home-assistant.service', 'homeassistant.service'], ['homeassistant'], 'lan'),
        'zigbee2mqtt' => $e('Zigbee2MQTT', 'IoT', 'tcp:8080',
            [], ['zigbee2mqtt.service'], ['zigbee2mqtt'], 'lan'),
        'node_red' => $e('Node-RED', 'IoT', 'tcp:1880',
            ['/usr/bin/node-red'], ['nodered.service', 'node-red.service'], ['nodered'], 'lan'),
        'deconz' => $e('deCONZ / Phoscon', 'IoT', 'tcp:80,443,8081',
            ['/usr/bin/deCONZ'], ['deconz.service'], ['deconz'], 'lan'),
        'shelly' => $e('Shelly (MQTT / CoAP / HTTP locale)', 'IoT', 'udp:5683 tcp:80',
            [], [], [], 'lan',
            'Non è un pacchetto host: apri se questo dispositivo fa da proxy/MQTT per dispositivi Shelly (CoAP 5683 + HTTP).'),
        // --- Media ---
        'plex' => $e('Plex Media Server', 'Media', 'tcp:32400',
            ['/usr/lib/plexmediaserver/Plex Media Server', '/usr/bin/plexmediaserver'], ['plexmediaserver.service'], ['plexmediaserver'], 'lan'),
        'jellyfin' => $e('Jellyfin', 'Media', 'tcp:8096,8920',
            ['/usr/bin/jellyfin'], ['jellyfin.service'], ['jellyfin'], 'lan'),
        'minidlna' => $e('ReadyMedia / MiniDLNA', 'Media', 'tcp:8200 udp:1900',
            ['/usr/sbin/minidlnad'], ['minidlna.service'], ['minidlna'], 'lan'),
        'snapcast' => $e('Snapcast', 'Media', 'tcp:1704,1705,1780',
            ['/usr/bin/snapserver'], ['snapserver.service'], ['snapserver'], 'lan'),
        // --- File / sync ---
        'samba' => $e('Samba (SMB/CIFS)', 'File', 'tcp:139,445 udp:137,138',
            ['/usr/sbin/smbd'], ['smbd.service', 'nmbd.service'], ['samba'], 'lan'),
        'nfs' => $e('NFS server', 'File', 'tcp:2049 udp:2049',
            ['/usr/sbin/rpc.nfsd'], ['nfs-server.service'], ['nfs-kernel-server'], 'lan'),
        'syncthing' => $e('Syncthing', 'File', 'tcp:22000 udp:22000,21027',
            ['/usr/bin/syncthing'], ['syncthing.service'], ['syncthing'], 'lan'),
        'nextcloud' => $e('Nextcloud (Apache/Nginx già web)', 'File', 'tcp:80,443',
            [], ['nextcloud.service'], ['nextcloud-server'], 'lan', 'Di solito usa le porte del web server; abilita se chiudi le 80/443 generiche.'),
        // --- DNS / adblock ---
        'pihole' => $e('Pi-hole', 'DNS', 'tcp:53,80,443 udp:53',
            ['/usr/local/bin/pihole'], ['pihole-FTL.service'], [], 'lan'),
        'adguard' => $e('AdGuard Home', 'DNS', 'tcp:53,80,443,3000 udp:53',
            ['/opt/AdGuardHome/AdGuardHome', '/usr/bin/AdGuardHome'], ['AdGuardHome.service'], [], 'lan'),
        'unbound' => $e('Unbound', 'DNS', 'tcp:53 udp:53',
            ['/usr/sbin/unbound'], ['unbound.service'], ['unbound'], 'lan'),
        'dnsmasq' => $e('dnsmasq', 'DNS', 'tcp:53 udp:53,67',
            ['/usr/sbin/dnsmasq'], ['dnsmasq.service'], ['dnsmasq'], 'lan', 'DNS + spesso DHCP.'),
        // --- Monitoraggio ---
        'netdata' => $e('Netdata', 'Monitor', 'tcp:19999',
            ['/usr/sbin/netdata'], ['netdata.service'], ['netdata'], 'lan'),
        'grafana' => $e('Grafana', 'Monitor', 'tcp:3000',
            ['/usr/sbin/grafana-server'], ['grafana-server.service'], ['grafana'], 'lan'),
        'prometheus' => $e('Prometheus', 'Monitor', 'tcp:9090',
            ['/usr/bin/prometheus'], ['prometheus.service'], ['prometheus'], 'lan'),
        'cockpit' => $e('Cockpit', 'Admin', 'tcp:9090',
            ['/usr/bin/cockpit-ws'], ['cockpit.socket', 'cockpit.service'], ['cockpit'], 'lan'),
        'webmin' => $e('Webmin', 'Admin', 'tcp:10000',
            ['/usr/bin/webmin', '/usr/share/webmin/miniserv.pl'], ['webmin.service'], ['webmin'], 'lan'),
        'portainer' => $e('Portainer', 'Admin', 'tcp:9000,9443',
            [], ['portainer.service'], [], 'lan', 'Rilevato se in ascolto o unità presente (spesso in Docker).'),
        // --- VPN / remoto (oltre al modulo VPN) ---
        'openvpn' => $e('OpenVPN', 'VPN', 'udp:1194 tcp:1194',
            ['/usr/sbin/openvpn'], ['openvpn.service', 'openvpn@server.service'], ['openvpn'], 'any'),
        'wireguard' => $e('WireGuard', 'VPN', 'udp:51820',
            ['/usr/bin/wg'], ['wg-quick@wg0.service'], ['wireguard'], 'any', 'Preferisci la pagina VPN dedicata se usi la configurazione IPTM.'),
        'wg_easy' => $e('wg-easy (UI WireGuard)', 'VPN', 'udp:51820 tcp:51821',
            [], [], [], 'lan',
            'Container tipico: UI su 51821/tcp (solo LAN), tunnel 51820/udp. Non sostituisce le regole IPTM VPN.'),
        'node_exporter' => $e('Prometheus node_exporter', 'Monitor', 'tcp:9100',
            ['/usr/bin/node_exporter', '/usr/local/bin/node_exporter'], ['node_exporter.service', 'prometheus-node-exporter.service'], ['prometheus-node-exporter'], 'lan',
            'Metriche host; per IPTM usa anche ?api=metrics.'),
        'tailscale' => $e('Tailscale', 'VPN', 'udp:41641',
            ['/usr/bin/tailscale'], ['tailscaled.service'], ['tailscale'], 'any'),
        // --- Download ---
        'transmission' => $e('Transmission', 'Download', 'tcp:9091,51413 udp:51413',
            ['/usr/bin/transmission-daemon'], ['transmission-daemon.service'], ['transmission-daemon'], 'lan'),
        'qbittorrent' => $e('qBittorrent', 'Download', 'tcp:8080,6881 udp:6881',
            ['/usr/bin/qbittorrent-nox'], ['qbittorrent-nox.service'], ['qbittorrent-nox'], 'lan'),
        // --- Sicurezza / posta ---
        'mailguard' => $e('IPTM MailGuard (Antispam)', 'Sicurezza', 'tcp:8443,11334',
            ['/usr/local/sbin/mailguardctl', '/usr/local/bin/mailguardctl'],
            ['iptm-mailguard-web.service', 'iptm-mailguard.service'], [], 'lan',
            'Pannello MailGuard e controller Rspamd (8443,11334): solo reti amministrative autorizzate. Per WireGuard usare le regole VPN dedicate. Nessuna apertura WAN o automatica.'),
        // --- DB / app ---
        'postgresql' => $e('PostgreSQL', 'Database', 'tcp:5432',
            ['/usr/lib/postgresql'], ['postgresql.service'], ['postgresql'], 'lan'),
        'mysql' => $e('MySQL / MariaDB', 'Database', 'tcp:3306',
            ['/usr/sbin/mysqld'], ['mysql.service', 'mariadb.service'], ['mariadb', 'mysql-server'], 'lan'),
        'redis' => $e('Redis', 'Database', 'tcp:6379',
            ['/usr/bin/redis-server'], ['redis-server.service'], ['redis-server'], 'lan'),
        // --- Virtualizzazione ---
        'libvirt' => $e('libvirt / KVM', 'Virt', 'tcp:16509',
            ['/usr/sbin/libvirtd'], ['libvirtd.service'], ['libvirt-daemon'], 'lan'),
        'docker' => $e('Docker API (non i container) — apertura manuale soltanto', 'Virt', 'tcp:2375,2376',
            ['/usr/bin/docker'], ['docker.service'], ['docker.io', 'docker-ce'], 'lan',
            'Attenzione: esporre l\'API Docker è rischioso; di solito resta solo su localhost.'),
    ];
}

/** Porte in ascolto non-loopback: ['tcp' => ['80'=>1,...], 'udp'=>...] */
/** Convert procfs socket records into an inventory, not proof of identity. */
function apps_socket_rows(array $lines, string $proto, bool $ipv6=false): array {
    $out=[];
    foreach ($lines as $ln) {
        $p=preg_split('/\s+/',trim($ln));
        if(count($p)<4 || !preg_match('/^([0-9A-Fa-f]+):([0-9A-Fa-f]{4})$/D',$p[1],$m))continue;
        if($proto==='tcp' && strtoupper($p[3])!=='0A')continue;
        if($proto==='udp' && strtoupper($p[3])!=='07')continue;
        $hex=strtoupper($m[1]);
        if(!$ipv6 && (strlen($hex)!==8 || substr($hex,-2)==='7F'))continue;
        if($ipv6 && (strlen($hex)!==32 || $hex==='00000000000000000000000001000000' || preg_match('/^0000000000000000FFFF0000[0-9A-F]{6}7F$/D',$hex)))continue;
        $port=hexdec($m[2]); if($port>0)$out[(string)$port]=1;
    }
    return $out;
}
/** Return inventory and observation completeness separately. */
function apps_listen_inventory(): array {
    $map=['tcp'=>[],'udp'=>[]];
    [$c,$o]=priv('listen-ports');
    if($c===0){
        $valid=true;
        foreach(preg_split('/\s+/',trim($o),-1,PREG_SPLIT_NO_EMPTY) as $x) {
            if(preg_match('/^(tcp|udp)\/(\d+)$/iD',$x,$m) && (int)$m[2]>0 && (int)$m[2]<=65535)$map[strtolower($m[1])][(string)(int)$m[2]]=1;
            else $valid=false;
        }
        if($valid)return ['ports'=>$map,'complete'=>true,'source'=>'ss'];
    }
    $map=['tcp'=>[],'udp'=>[]]; // non mescolare risultati ss parziali con il fallback
    $complete=true;
    foreach(['tcp','udp'] as $proto)foreach([false,true] as $v6){
        $f='/proc/net/'.$proto.($v6?'6':'');
        $lines=is_readable($f)?@file($f,FILE_IGNORE_NEW_LINES):false;
        if($lines===false){$complete=false;continue;}
        $map[$proto]+=apps_socket_rows($lines,$proto,$v6);
    }
    return ['ports'=>$map,'complete'=>$complete,'source'=>'procfs'];
}
function apps_listen_map(): array {return apps_listen_inventory()['ports'];}

/** Keep a set of installed names, never evaluate DietPi shell variables. */
function iptm_apps_parse_dietpi(string $text): array {
    $found=[];
    if(strlen($text)>524288)return [];
    foreach(explode("\n",$text) as $line){
        if(!preg_match('/^aSOFTWARE_INSTALL_STATE\[([a-z0-9_+-]{1,60})\]=([012])$/D',trim($line),$m))continue;
        $key=$m[1]==='183'?'vaultwarden':$m[1];
        if($m[2]==='2')$found[$key]=true;else unset($found[$key]);
    }
    return $found;
}
function iptm_apps_parse_dpkg($stream): array {
    $found=[];$name='';$installed=false;
    while(($line=fgets($stream,8192))!==false){
        if($line==="\n"||$line==="\r\n"){
            if($name!=='' && $installed)$found[$name]=true;
            $name='';$installed=false;
        }elseif(str_starts_with($line,'Package: ')){
            $name=trim(substr($line,9));
        }elseif(str_starts_with($line,'Status: ')){
            $installed=in_array(trim(substr($line,8)),['install ok installed','hold ok installed'],true);
        }
    }
    if($installed && $name!=='')$found[$name]=true;
    return $found;
}
function iptm_apps_inventory(): array {
    static $cache=null;
    if($cache!==null)return $cache;
    $diet=[];$deb=[];
    $path='/boot/dietpi/.installed';
    if(@is_file($path) && !@is_link($path)){
        $text=@file_get_contents($path,false,null,0,524289);
        if(is_string($text))$diet=iptm_apps_parse_dietpi($text);
    }
    $path='/var/lib/dpkg/status';
    if(@is_file($path) && !@is_link($path) && @filesize($path)<=33554432 && ($f=@fopen($path,'rb'))!==false){
        try{$deb=iptm_apps_parse_dpkg($f);}finally{fclose($f);}
    }
    return $cache=['dietpi'=>$diet,'packages'=>$deb];
}
function iptm_apps_evidence(string $id,array $app,array $inventory,bool $binary,bool $unit):array {
    $names=['node_red'=>'node-red','homeassistant'=>'homeassistant','adguard'=>'adguardhome',
        'plex'=>'plexmediaserver','minidlna'=>'minidlna','transmission'=>'transmission',
        'qbittorrent'=>'qbittorrent','vaultwarden'=>'vaultwarden'];
    $why=[];
    if(isset($inventory['dietpi'][$names[$id]??$id]))$why[]='DietPi';
    foreach($app['pkgs'] as $name){
        if(isset($inventory['packages'][$name])){$why[]='pacchetto Debian';break;}
    }
    if($unit)$why[]='servizio systemd';
    if($binary)$why[]='programma presente';
    return $why;
}

function apps_unit_exists(string $u): bool {
    $u = basename($u);
    foreach (['/etc/systemd/system/', '/lib/systemd/system/', '/usr/lib/systemd/system/'] as $d) {
        if (is_file($d . $u) || is_file($d . $u . '.service')) return true;
    }
    return false;
}

function apps_bin_exists(array $bins): bool {
    foreach ($bins as $b) {
        if ($b !== '' && is_file($b) && is_executable($b)) return true;
        // No shell: search executable paths, including DietPi's local tools.
        if (preg_match('/^[A-Za-z0-9_.+-]+$/D',$b) && $b!=='.' && $b!=='..') {
            foreach (array_unique(array_merge(['/usr/local/sbin','/usr/local/bin','/usr/sbin','/usr/bin','/sbin','/bin'],explode(PATH_SEPARATOR,(string)getenv('PATH')))) as $dir) {
                if ($dir==='' || $dir[0]!=='/') continue;
                $candidate=rtrim($dir,'/').'/'.$b;
                if (is_file($candidate)&&is_executable($candidate)) return true;
            }
        }
    }
    return false;
}

/** true se almeno una porta del catalogo risulta in ascolto */
function apps_ports_listening(string $ports, array $listen): bool {
    foreach (apps_parse_ports($ports) as [$proto, $plist]) {
        foreach ($plist as $p) if (!empty($listen[$proto][(string)$p])) return true;
    }
    return false;
}

/** @return list<array{0:string,1:list<int>}> */
function apps_parse_ports(string $spec): array {
    $out = [];
    foreach (preg_split('/\s+/', trim($spec)) as $chunk) {
        if (!preg_match('/^(tcp|udp):(.+)$/i', $chunk, $m)) continue;
        $proto = strtolower($m[1]); $ports = [];
        foreach (explode(',', $m[2]) as $x) {
            $x = trim($x);
            if (preg_match('/^(\d+)-(\d+)$/', $x, $r)) {
                $a = (int)$r[1]; $b = (int)$r[2];
                if ($a > 0 && $b >= $a && $b <= 65535 && $b - $a < 50) for ($i = $a; $i <= $b; $i++) $ports[] = $i;
            } elseif (ctype_digit($x) && (int)$x > 0 && (int)$x < 65536) $ports[] = (int)$x;
        }
        if ($ports) $out[] = [$proto, array_values(array_unique($ports))];
    }
    return $out;
}

/**
 * @return array<string, array{id:string,name:string,cat:string,ports:string,scope:string,note:string,installed:bool,listening:bool,enabled:bool,why:string}>
 */
function apps_detect(?array $S = null): array {
    $S ??= S_get();
    $en = array_fill_keys(array_map('strval', (array)($S['apps'] ?? [])), 1);
    $inventory = apps_listen_inventory(); $listen = $inventory['ports'];
    $out = []; $software=iptm_apps_inventory();
    foreach (app_catalog() as $id => $a) {
        $byBin = apps_bin_exists($a['bins']);
        $byUnit = false;
        foreach ($a['units'] as $u) if (apps_unit_exists($u)) { $byUnit = true; break; }
        $byListen = apps_ports_listening($a['ports'], $listen);
        // shelly: "soft" — suggerito se c'è mosquitto o porte CoAP
        if ($id === 'shelly' && !$byBin && !$byUnit) {
            $byListen = !empty($listen['udp']['5683']);
        }
        $why=iptm_apps_evidence($id,$a,$software,$byBin,$byUnit);
        $installed=(bool)$why; // A shared port cannot establish identity.
        if ($byListen) $why[] = 'porta in ascolto, proprietario non verificato';
        elseif (!$inventory['complete']) $why[] = 'controllo porte incompleto';
        if (!$why && !empty($en[$id])) $why[] = 'abilitato manualmente';
        $out[$id] = [
            'id' => $id, 'name' => $a['name'], 'cat' => $a['cat'], 'ports' => $a['ports'],
            'scope' => $a['scope'], 'note' => $a['note'],
            'installed' => $installed, 'listening' => $byListen, 'listener_known' => $byListen || $inventory['complete'],
            'enabled' => !empty($en[$id]),
            'why' => implode(', ', $why),
        ];
    }
    return $out;
}

/** LAN application ports: fold identical IP/proto/port opens while retaining a
 * traceable first owner. Does not merge across scopes, interfaces or protocols.
 * Explicit router services and lockout openings take precedence. */
function apps_rules(array $S): array {
    $en=array_fill_keys(array_map('strval',(array)($S['apps']??[])),1);
    if(!$en)return [];
    $lan=iptm_trusted_lan_nets((string)($S['lan_nets']??''));
    $nets=$lan!==''?explode(',',$lan):[];
    $cat=app_catalog();$seen=[];$groups=[];
    // Core ports already covered by dedicated IPTM sections — never re-emit in apps.
    $coreSkip=['tcp'=>[],'udp'=>[]];
    if(!empty($S['dhcp_accept'])){$coreSkip['udp']['67']=true;$coreSkip['udp']['68']=true;}
    if(!empty($S['dns_redirect']) || !empty($S['dns_ip'])){$coreSkip['tcp']['53']=true;$coreSkip['udp']['53']=true;}
    if(!empty($S['wg_on'])){
        $wgp=(string)(int)($S['wg_port']??51820);
        if($wgp!=='0')$coreSkip['udp'][$wgp]=true;
    }
    // Mark ports from svc_in; accept single-LAN src or multiport "a,b,c" of trusted nets.
    foreach((array)($S['svc_in']??[]) as $row){
        if(!is_array($row)||empty($row['on']) || ($row['act']??'ACCEPT')!=='ACCEPT' ||
           !empty($row['iif']) || !empty($row['dst']) || !empty($row['ct']) || !empty($row['after']))continue;
        $proto=(string)($row['proto']??'');
        if(!in_array($proto,['tcp','udp'],true))continue;
        $srcRaw=trim((string)($row['src']??''));
        $srcList=[];
        if($srcRaw==='')continue; // broad service may be partitioned or scoped by the compiler
        else{
            foreach(preg_split('/\s*,\s*/',$srcRaw)?:[] as $piece){
                $piece=trim($piece);
                if($piece!=='' && in_array($piece,$nets,true))$srcList[]=$piece;
            }
        }
        if(!$srcList)continue;
        foreach($srcList as $src){
            foreach(explode(',',(string)($row['ports']??'')) as $part){
                $part=trim($part);
                if(ctype_digit($part) && (int)$part>0 && (int)$part<65536)
                    $seen[$proto.'|'.$src][(string)(int)$part]=true;
            }
        }
    }
    if(!empty($S['lockout_on'])){
        foreach(iptm_management_nets($S) as $src)foreach(explode(',',(string)($S['mgmt_ports']??'')) as $part){
            if(!ctype_digit($part))continue;
            $p=(int)$part;
            if($p>=1&&$p<=65535 && !(empty($S['ssh_acc'])===false && $p===(int)($S['ssh_acc_port']??22)))
                $seen['tcp|'.$src][(string)$p]=true;
        }
    }
    foreach(array_keys($en) as $id){
        if($id==='docker'||!isset($cat[$id]))continue;
        $app=$cat[$id];
        if($app['scope']!=='any'&&!$nets)continue;
        $srcList=$app['scope']==='any'?['']:$nets;
        if(in_array($id,['mysql','redis','wg_easy','webmin','cockpit','portainer'],true) && trim((string)($S['mgmt_nets']??''))!=='')$srcList=iptm_management_nets($S);
        if($id==='mailguard')$srcList=iptm_management_nets($S); // fail closed: no ambiguous or guest management scope
        foreach(apps_parse_ports($app['ports']) as [$proto,$ports]){
            foreach($srcList as $src){
                $key=$proto.'|'.$src;
                foreach($ports as $port){
                    $port=(int)$port;
                    if(!empty($coreSkip[$proto][(string)$port]))continue;
                    if(($proto==='tcp') && $port===(int)($S['ssh_acc_port']??22) &&
                        !empty($S['ssh_acc']) && ($src!=='' || !empty($S['ssh_nets'])))continue;
                    if(isset($seen[$key][(string)$port]))continue;
                    $seen[$key][(string)$port]=true;
                    $groups[$key.'|'.$id]['proto']=$proto;
                    $groups[$key.'|'.$id]['src']=$src;
                    $groups[$key.'|'.$id]['id']=$id;
                    $groups[$key.'|'.$id]['ports'][]=$port;
                }
            }
        }
    }
    $out=[];
    foreach($groups as $group){
        $proto=$group['proto'];$src=$group['src'];$id=$group['id'];
        $ports=array_values(array_unique($group['ports']));sort($ports,SORT_NUMERIC);
        foreach(array_chunk($ports,15) as $chunk){
            $arg=count($chunk)>1?'-m multiport --dports '.implode(',',$chunk):'--dport '.$chunk[0];
            $s=$src!==''?'-s '.$src.' ':'';
            $out[]='-A INPUT '.$s.'-p '.$proto.' '.$arg.' -m conntrack --ctstate NEW -j ACCEPT -m comment --comment "IPTM-app:'.$id.'"';
        }
    }
    return $out;
}

/** Partition presentation data once; no changes to detection or settings. */
function iptm_apps_page_summary(array $det,bool $includeCatalog):array {
    $found=[];$other=[];$labels=[];$nInst=0;$nEn=0;$nIdle=0;
    foreach($det as $id=>$x){
        if($x['installed'])++$nInst;
        if($x['enabled']){
            ++$nEn;
            if(!$x['listening']&&$x['listener_known']){
                ++$nIdle;
                if(count($labels)<8)$labels[]=$x['name'];
            }
        }
        if($includeCatalog){
            if($x['installed']||$x['enabled'])$found[$id]=$x;
            else $other[$id]=$x;
        }
    }
    if($includeCatalog){
        $sort=static fn(array $a,array $b)=>[$a['cat'],$a['name']] <=> [$b['cat'],$b['name']];
        uasort($found,$sort);uasort($other,$sort);
    }
    return compact('found','other','labels','nInst','nEn','nIdle');
}
function pg_apps() {
    $S = S_get(); $ro = ($_SESSION['role'] ?? 'viewer') === 'viewer';
    $det = apps_detect($S);
    ['found'=>$found,'other'=>$other,'labels'=>$labels,'nInst'=>$nInst,'nEn'=>$nEn,'nIdle'=>$nIdle]=iptm_apps_page_summary($det,!$ro);

    echo '<div class=card><h2>Porte software</h2>';
    echo '<p>Scegli solo i programmi che vuoi raggiungere dalla rete locale. Salva la bozza, poi verifica le regole prima di applicarle. Il rilevamento da solo non apre porte.</p>';
    echo '<p><b>'.$nInst.'</b> rilevati · <b>'.$nEn.'</b> in configurazione · <b>'.$nIdle.'</b> senza porte in ascolto</p>';
    echo '<p>Reti locali autorizzate (LAN) <code>'.h(trim((string)($S['lan_nets']??''))?:'da configurare').'</code></p>';
    echo '<details><summary>Uso Bitwarden su DietPi. Quale voce scelgo?</summary><p>Cerca <b>Vaultwarden</b> o <b>8001</b>. Se il servizio usa HTTPS sulla porta 8001, selezionalo e salva. Verifica che sia il tuo server, soprattutto se usi Docker. Per raggiungerlo da fuori casa puoi usare una <a href="?p=vpn">VPN</a>.</p></details>';
    if($nIdle){
        echo '<p class="msg warn">Profili selezionati senza porte in ascolto: <b>'.h(implode(', ',$labels)).'</b>'.($nIdle>8?' e altri '.($nIdle-8):'').'. Il rilevamento non copre tutte le installazioni/container: verifica prima di disabilitare.</p>';
    }
    if (trim((string)($S['lan_nets'] ?? '')) === '') {
        echo '<div class="msg err">⚠ Nessuna rete LAN in Setup: le aperture «solo LAN» non vengono generate. Imposta la LAN in <a href="?p=setup">Setup</a>.</div>';
    }
    echo '</div>';

    if ($ro) {
        echo '<div class=card><p class=mut>Solo lettura (viewer).</p></div>';
        return;
    }

    $row = function (array $x, bool $checkedDefault) {
        $id = $x['id'];
        $badge = $x['listening'] ? '<span class="b b-jump">in ascolto</span>' : (!$x['listener_known'] ? '<span class=mut>controllo incompleto</span>' : ($x['installed'] ? '<span class="b b-jump">installato</span>' : '<span class=mut>catalogo</span>'));
        $scope = $x['scope'] === 'any' ? 'WAN+LAN' : 'solo LAN';
        echo '<tr data-app-key="'.h($id).'"><td><label><input type=checkbox class=acb name="apps[]" data-iptm-no-listener="' . (!empty($x['enabled'])&&!$x['listening']&&$x['listener_known']?'1':'0') . '" value="' . h($id) . '"'
            . (!empty($x['enabled']) ? ' checked' : '')
            . '> <b>' . h($x['name']) . '</b></label></td>'
            . '<td>' . h($x['cat']) . '</td>'
            . '<td><code>' . h($x['ports']) . '</code></td>'
            . '<td>' . h($scope) . '</td>'
            . '<td>' . $badge . ($x['why'] ? ' <small class=mut>' . h($x['why']) . '</small>' : '')
            . ($x['note'] ? '<br><small class=mut>' . h($x['note']) . '</small>' : '') . '</td></tr>';
    };

    echo '<form method=post id=iptm-app-selection>' . fh('p=apps') . '<input type=hidden name=action value=apps_save>';
    echo '<div class="card iptm-app-filter" hidden><label for="iptm-app-find">Trova programma, categoria o porta</label><input id="iptm-app-find" type="search" autocomplete="off" placeholder="Bitwarden, 8001, Plex…"><output id="iptm-app-results" aria-live="polite"></output></div>';
    echo '<div class="card iptm-app-found"><h3>Rilevati o già abilitati</h3>';
    if (!$found) {
        echo '<p class=mut>Nessun software del catalogo risulta installato o in ascolto. Puoi comunque abilitare voci dal catalogo completo sotto (es. Shelly/MQTT).</p>';
    } else {
        echo '<p data-iptm-unfiltered><button type=button class=s data-iptm-bulk="apps-on">Seleziona tutto</button> '
            . '<button type=button class=s data-iptm-bulk="apps-off">Nessuna</button></p>';
        echo '<p data-iptm-unfiltered><button type=button class=s data-iptm-bulk="apps-no-listener">Deseleziona quelli senza porte in ascolto</button></p>';
        echo '<p class=mut>Verifica le voci prima di salvare: container e porte personalizzate potrebbero non essere rilevati.</p>';
        echo '<table><tr><th>Software</th><th>Categoria</th><th>Porte</th><th>Ambito</th><th>Stato</th></tr>';
        foreach ($found as $x) $row($x, true);
        echo '</table>';
    }
    echo '</div>';

    echo '<details class=card><summary><b>Catalogo completo</b> <span class=mut>abilita anche software non ancora rilevato</span></summary>';
    echo '<table><tr><th>Software</th><th>Categoria</th><th>Porte</th><th>Ambito</th><th>Stato</th></tr>';
    foreach ($other as $x) $row($x, false);
    echo '</table></details>';

    echo '<p class=sticky><button>Salva selezione (bozza)</button> '
        . '<a class="btn s" href="?p=apply">Verifica e applica il firewall</a> '
        . '<span class=mut>Le regole finiscono nei blocchi gestiti «Porte software»; restano modificabili anche da Accesso router.</span></p>';
    echo '</form>';
}
