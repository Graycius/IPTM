<?php
// ===================== IMPOSTAZIONI "STILE DD-WRT" -> REGOLE GESTITE =====================
// Le impostazioni (settings.json) generano blocchi di regole delimitati da
//   # >>> IPTM:<id> ...   /   # <<< IPTM:<id>
// dentro rules.v4. Il resto del file (le tue regole) non viene toccato.
function S_def(): array {
    return ['semantic_wg_input4'=>0,'semantic_wg_forward4'=>0,'semantic_apps4'=>0,'semantic_discovery4'=>0,'semantic_services_in4'=>0,'semantic_services_fw4'=>0,'semantic_dns_in4'=>0,'semantic_dns_fw4'=>0,'inactive_ifs'=>'', 'inactive_nets'=>'', 'tuya_bindings'=>[], 'iot_strategy' => 'auto', 'wan_if' => '', 'lan_if' => '', 'wan_rfc1918_spoof' => 1, 'external_ifs' => '', 'lan_ingress_map' => '', 'wg_lan_to_vpn' => 0, 'time_gate4'=>'', 'time_gate_local4'=>'', 'wg_egress4'=>'', 'wg_egress6'=>'', 'proton_on'=>0, 'proton_if'=>'wg-anon1', 'proton_clients'=>'', 'wg_profiles4' => '', 'wg_cloud4'=>'', 'docker_published4'=>'inherit', 'docker_extra_bridges4'=>'', 'docker_dns_guard4'=>0, 'wg_profiles_enabled' => 0, 'wg_profiles_direct' => 0, 'single_nic' => 0, 'lan_nets' => '', 'internet_ifs' => '', 'masq_ifs' => '', 'nat_zone_map' => '', 'nat11'=>'', 'nat11_hairpin'=>0, 'drop_chain' => '', 'nat_masq' => 0, 'mss' => 0, 'dns_redirect' => 0, 'dns_ip' => '', 'dot_block' => 0, 'dot_except4' => '', 'dot_except6' => '', 'quic_except4' => '', 'quic_except6' => '',
        'spi' => 0, 'antispoof' => 0, 'antispoof_mc' => 0, 'spoof_on' => 0, 'spoof_if' => '', 'spoof_nets' => '', 'invalid' => 0, 'blockping' => 0, 'ident' => 0, 'multicast' => 0,
        'icmp_limit' => 0, 'icmp_echo_rate' => '2/sec', 'icmp_echo_burst' => 5, 'icmp_other_rate' => '5/sec', 'icmp_other_burst' => 10, 'igmp_accept' => 0,
        'lan_tcp_accept' => 0, 'docker_accept' => 0, 'docker_nets' => '172.16.0.0/12', 'bcast_accept' => 0, 'dhcp_accept' => 1, 'coap_accept' => 0, 'lan_out_fwd' => 0, 'cs_set_match' => 0,
        'dos' => 0, 'dos_name' => 'synflood', 'dos_syn' => 50, 'dos_burst' => 100, 'ssh_limit' => 0, 'ssh_port' => 22, 'telnet_limit' => 0, 'telnet_port' => 23, 'lim_hits' => 4, 'lim_secs' => 60,
        'ssh_acc' => 0, 'ssh_nets' => '', 'ssh_acc_port' => 22, 'ssh_conn' => 10, 'ssh_hits' => 15, 'ssh_secs' => 60, 'ssh_name' => 'sshbf',
        'crowdsec' => 0, 'cs_set' => '', 'cs_in' => CS_CHAIN, 'cs_fwd' => CS_CHAIN, 'cs_docker' => 1, 'conn_limit' => 0, 'cl_max' => 50, 'rpfilter' => 0, 'bw_on' => 0, 'bw_up' => 2000, 'bw_down' => 10000, 'mac_only' => 0, 'mac_allow' => '', 'alg_ftp' => 0, 'alg_tftp' => 0, 'alg_sip' => 0, 'alg_destinations' => '', 'fqdn_rules' => '', 'wg_dns' => 0, 'wg_dns_ip' => '', 'wg_on' => 0, 'wg_port' => 51820, 'wg_if' => 'wg0', 'wg_input' => 0, 'wg_lan' => 1, 'wg_internet' => 0, 'wg_net' => '', 'wg_local_tcp' => '', 'wg_local_udp' => '', 'wg_fwd_nets' => '', 'wg_fwd_tcp' => '', 'wg_fwd_udp' => '', 'iso_on' => 0, 'iso_nets' => '', 'guest_on' => 0, 'guest_nets' => '', 'guest_ports' => '53,67', 'guest_allow' => '', 'mac_block' => '', 'quarantine_vlan'=>'', 'quic_block' => 0, 'lan_cl' => 0, 'lan_cl_max' => 1000, 'svc_ban' => 0, 'sb_ports' => '22,23,3389,5900', 'sb_hits' => 6, 'sb_secs' => 60, 'sb_ban' => 3600, 'ui_nets' => '', 'bad_mss' => 0, 'udp_rl' => 0, 'ul_rate' => 200, 'ul_burst' => 400, 'web_rl' => 0, 'wl_rate' => 50, 'wl_burst' => 100, 'wl_ports' => '80,443', 'amp_block' => 0, 'bl_log' => 0, 'bl_aggregate' => 0, 'bl_local_only'=>0, 'manual_allow' => '',
        'closeports' => 0, 'close_range' => '1:1023', 'final_drop' => 0, 'logdrop_on' => 0, 'ld_src_rate' => '10/sec', 'ld_src_burst' => 20, 'ld_glob_rate' => '200/sec', 'ld_glob_burst' => 400, 'ld_prefix' => 'IPT-DROP: ',
        'raw_lo' => 0, 'raw_drop' => 0, 'raw_tcp' => '135,137,138,139,445', 'raw_udp' => '135,137,138,139,445,1900',
        'log_in' => 0, 'log_out' => 0, 'log_drop' => 0, 'log_rate' => '10/min', 'loopback' => 0, 'dmz_on' => 0, 'dmz_ip' => '', 'dmz_excl' => '22', 'fwd' => [], 'acl' => [], 'svc_in' => [], 'svc_fwd' => [], 'apps' => [],
        'continuity_priority' => 1, 'lockout_on' => 0, 'mgmt_nets' => '', 'mgmt_ports' => '22,80,443,8089,8489', 'drop_frag' => 0, 'portscan' => 0, 'ps_hits' => 14, 'ps_secs' => 60, 'ps_ban' => 3600, 'bogon_wan' => 0, 'lan_flood' => 0, 'lf_rate' => 200, 'lf_burst' => 400, 'egress_smtp' => 0, 'egress_allow' => '', 'egress_ports' => '', 'host_egress_tcp' => '', 'host_egress_udp' => '', 'host_egress_allow' => '', 'host_egress_tcp6' => '', 'host_egress_udp6' => '', 'host_egress_allow6' => '', 'host_egress_allow_tcp' => '', 'host_egress_allow_udp' => '', 'host_egress_allow_tcp6' => '', 'host_egress_allow_udp6' => '',
        'stealth' => 0, 'synproxy' => 0, 'sp_ports' => '', 'tarpit' => 0, 'dns_rebind' => 0, 'raw_invalid' => 0, 'arp_protect' => 0, 'tcp_fastopen_off' => 0, 'glob_new_limit' => 0, 'gn_rate' => 100, 'gn_burst' => 200,
        'harden' => ['rpf' => '2'], 'genietto' => ['advice' => 1, 'review' => 1, 'audit' => 1, 'cache' => 1], 'custom_opts' => [], 'aliases' => [], 'blocklists' => [], 'geo_on' => 0, 'geo_codes' => '', 'geo_dir' => 'in', 'manual_block' => '', 'knock_on' => 0, 'knock_ports' => '7000,8000,9000', 'knock_target' => '22', 'knock_secs' => 30, 'knock_nets' => '',
        'iot_ipset_mac' => 0, 'iot_devices' => [], 'iot_policies' => [], 'iot_local_ports' => [], 'api_token' => '', 'notify' => ['tg_token' => '', 'tg_chat' => '', 'webhook' => '', 'ev' => ['apply', 'confirm', 'revert', 'rollback', 'loginfail'], 'rule_on' => 0, 'rule_min' => 20, 'rule_patterns' => 'DROP,REJECT,IPTM-DROP,IPTM-IN,IPTM-OUT,CROWDSEC'], 'ti' => ['abuseipdb' => '', 'greynoise' => '', 'otx' => '', 'virustotal' => '', 'urlscan' => '', 'ipapi' => 0, 'threatfox' => 1, 'urlhaus' => 1, 'cache_hours' => 24], 'v6' => ['on' => 0, 'mode' => 'host', 'lan_if' => '', 'wan_if' => '', 'lan_prefix' => 'fe80::/10', 'icmp' => 1, 'dhcp6' => 1, 'ssh' => 1, 'ssh_port' => 22, 'ports' => '', 'log' => 0], 'sqm' => ['on' => 0, 'iface' => '', 'down' => 0, 'up' => 0, 'mode' => 'cake', 'diffserv' => 'diffserv4', 'ack_filter' => 1, 'nat' => 1, 'wash' => 0, 'overhead' => 'ethernet', 'prio_interactive' => 1, 'prio_voip' => 1, 'prio_games' => 1, 'prio_bulk_low' => 1, 'game_ports' => '27000:27050,3074,7777,25565', 'voip_ports' => '5060,5061,10000:10100', 'bulk_ports' => '6881:6999', 'auto' => 0, 'autocal' => 0, 'interval_min' => 60, 'last_cal' => 0]];
}
function S_get(): array { return $GLOBALS['_Sc'] ??= S_load(); }

/** Legacy "tcp,udp" / "udp,tcp" / "both" represents two distinct iptables rules. */
function svc_proto_choices(string $proto): array {
    $p = strtolower((string)preg_replace('/\s+/', '', $proto));
    return in_array($p, ['tcp,udp', 'udp,tcp', 'both'], true) ? ['tcp', 'udp'] : [$proto];
}
/** Configurable source-CIDR -> ingress-interface bindings. The parser never
 * trusts arbitrary strings in settings.json or from imported configurations. */
function iptm_lan_ingress_pairs(string $raw): array {
    if ($raw==='' || strlen($raw)>1024) return [];
    $parts=explode(',',$raw);
    if (count($parts)>16) return [];
    $map=[];
    foreach ($parts as $entry) {
        if (!preg_match('~^((?:[0-9]{1,3}\.){3}[0-9]{1,3})/(8|9|[12][0-9]|3[0-2])=([A-Za-z0-9][A-Za-z0-9_.+-]{0,14})$~D',$entry,$m)) return [];
        if (!filter_var($m[1],FILTER_VALIDATE_IP,FILTER_FLAG_IPV4) ||
            !v_ok('if',$m[3]) || $m[3]==='lo') return [];
        $bits=(int)$m[2];$mask=((-1 << (32-$bits)) & 0xffffffff);
        if ((ip2long($m[1]) & $mask)!==ip2long($m[1])) return [];
        $cidr=$m[1].'/'.$bits;
        if (isset($map[$cidr])) return [];
        $map[$cidr]=$m[3];
    }
    return $map;
}
function iptm_lan_ingress_map_valid(string $value): bool {
    return $value==='' || count(iptm_lan_ingress_pairs($value))===count(explode(',',$value));
}
/** Interfaces carrying local addresses in a trusted source network cannot be
 * labelled 'external', even if the operator imports a malicious configuration. */
function iptm_trusted_ingress_interfaces(array $S): array {
    $trusted=[];
    $lan=(string)($S['lan_if']??'');
    if ($lan!=='' && v_ok('if',$lan)) $trusted[$lan]=true;
    foreach(iptm_lan_ingress_pairs((string)($S['lan_ingress_map']??'')) as $iface)
        $trusted[$iface]=true;
    if (function_exists('sys_ifaces')) foreach ((array)sys_ifaces() as $iface=>$addresses) {
        if (!is_string($iface) || !v_ok('if',$iface)) continue;
        foreach ((array)$addresses as $addr) {
            if (!is_string($addr)) continue;
            $local=explode('/',$addr,2)[0];
            if (iptm_scope_within_lan($local,(string)($S['lan_nets']??''))) {
                $trusted[$iface]=true;break;
            }
        }
    }
    return $trusted;
}
/** Explicit external interfaces are eligible only after live topology proof.
 * A double-NAT, shared bond, VPN or a private WAN MUST NOT receive RFC1918 DROP. */
function iptm_external_spoof_ifaces(array $S, bool $requireEnabled=true): array {
    if (($requireEnabled && empty($S['wan_rfc1918_spoof'])) || !function_exists('sys_ifaces') ||
        !empty($S['single_nic'])) return [];
    $trusted=iptm_trusted_ingress_interfaces($S);
    $wan=(string)($S['wan_if']??'');
    if ($wan!=='' && $wan===(string)($S['lan_if']??'')) return [];
    $requested=[];
    if($wan!=='')$requested[]=$wan;
    $raw=(string)($S['external_ifs']??'');
    if(strlen($raw)>255 || !v_ok('ifs',$raw)) return [];
    foreach (explode(',',$raw) as $iface) if($iface!=='')$requested[]=$iface;
    $verified=[];$ifaces=(array)sys_ifaces();
    foreach(array_unique($requested) as $iface) {
        if (!v_ok('if',$iface) || $iface==='' || $iface==='lo' || $iface===($S['wg_if']??'wg0') ||
            isset($trusted[$iface]) || preg_match('/^(?:wg|tun|tap|docker|veth|ifb|br-)/i',$iface)) continue;
        $addresses=(array)($ifaces[$iface]??[]);
        if(count($addresses)!==1)continue;
        $ip=explode('/',(string)$addresses[0],2)[0];
        if (filter_var($ip,FILTER_VALIDATE_IP,FILTER_FLAG_IPV4|FILTER_FLAG_NO_PRIV_RANGE|FILTER_FLAG_NO_RES_RANGE) && !iptm_scope_within_lan($ip,'100.64.0.0/10,192.0.2.0/24,198.18.0.0/15,198.51.100.0/24,203.0.113.0/24,224.0.0.0/4,240.0.0.0/4'))
            $verified[]=$iface;
    }
    return $verified;
}
/** Local DHCP endpoints: combine all declared LANs, not just the first one.
 * Do not infer a DHCP server segment from routed networks or public-WAN checks.
 * A shared uplink is eligible only with an explicitly declared/connected LAN.
 */
function iptm_dhcp4_interfaces(array $S, ?array $known=null, ?array $routes=null): array {
    if(empty($S['dhcp_accept']))return [];
    // Never use live routes with a synthetic topology supplied by the caller.
    if($routes===null)$routes=$known===null&&function_exists('iptm_ingress_routes')?iptm_ingress_routes():[];
    $known=$known??(function_exists('sys_ifaces')?(array)sys_ifaces():[]);
    $wan=(string)($S['wan_if']??'');$lan=(string)($S['lan_if']??'');
    $shared=iptm_is_shared_wan($S);
    $external=explode(',',(string)($S['external_ifs']??''));
    $uplinks=iptm_internet_egress_ifaces($S);
    $nets=(string)($S['lan_nets']??'');
    $bindings=iptm_lan_ingress_pairs((string)($S['lan_ingress_map']??''));
    $candidates=[];$connected=[];
    if($lan!=='')$candidates[$lan]=true;
    foreach($bindings as $scope=>$iface)if(iptm_scope_within_lan($scope,$nets))$candidates[$iface]=true;
    foreach($known as $iface=>$addresses)foreach((array)$addresses as $address){
        if(is_string($address)&&iptm_scope_within_lan(explode('/',$address,2)[0],$nets)){
            $candidates[$iface]=true;$connected[$iface]=true;
        }
    }
    // RC26 also recognized a LAN through a direct main-table route when
    // its local address was outside the declared subnet (e.g. /32 gateway).
    // Restore only unambiguous directly connected evidence: never a routed
    // subnet, default route, VPN, or extra Internet uplink.
    foreach(iptm_vpn_networks($nets) as $scope){
        if(!str_contains($scope,'/'))$scope.='/32';
        $matches=[];
        foreach($known as $iface=>$addresses)foreach((array)$addresses as $address)
            if(is_string($address)&&iptm_scope_within_lan($scope,$address))$matches[$iface]=true;
        foreach($routes as $route){
            if(!is_array($route)||($route['direct']??false)!==true||!is_string($route['dev']??null)||!is_string($route['net']??null))continue;
            $iface=$route['dev'];$prefix=$route['net'];
            if(!array_key_exists($iface,$known)||!iptm_vpn_networks($prefix)||!iptm_scope_within_lan($scope,$prefix))continue;
            $matches[$iface]=true;
        }
        if(count($matches)!==1)continue;
        $iface=array_key_first($matches);
        foreach($bindings as $bound=>$dev)if($dev!==$iface&&(iptm_scope_within_lan($scope,$bound)||iptm_scope_within_lan($bound,$scope)))continue 2;
        $candidates[$iface]=true;$connected[$iface]=true;
    }
    $out=[];
    foreach(array_keys($candidates) as $iface){
        if(!is_string($iface)||!iptm_policy_interface($iface)||in_array($iface,explode(',',(string)($S['inactive_ifs']??'')),true)||!array_key_exists($iface,$known)||$iface===($S['wg_if']??'wg0')||preg_match('/^(?:wg|tun|tap|veth|docker|ifb|br-)/i',$iface))continue;
        // A shared physical uplink may still be a DHCP LAN. A stale
        // external_ifs entry must not suppress a verified shared segment.
        if($iface!==$wan&&(in_array($iface,$external,true)||in_array($iface,$uplinks,true)))continue;
        if($iface===$wan){
            if(!$shared)continue;
            if(empty($connected[$iface]))continue;
        }
        $out[]=$iface;
    }
    sort($out,SORT_STRING);return $out;
}
function iptm_dhcp4_rules(array $S, ?array $known=null, ?array $routes=null): array {
    $in=[];$out=[];
    foreach(iptm_dhcp4_interfaces($S,$known,$routes) as $iface){
        $in[]="-A INPUT -i $iface -p udp --sport 68 --dport 67 -j ACCEPT";
        $in[]="-A INPUT -i $iface -p udp --sport 67 --dport 68 -j ACCEPT";
        $out[]="-A OUTPUT -o $iface -p udp --sport 67 --dport 68 -j ACCEPT";
        $out[]="-A OUTPUT -o $iface -p udp --sport 68 --dport 67 -j ACCEPT";
    }
    return ['INPUT'=>$in,'OUTPUT'=>$out];
}
/** A single interface shared by local clients and an upstream cannot prove
 * the packet came from the LAN. Never apply a guessed LAN match to it. */
function iptm_lan_ingress(array $S): string {
    $wan=(string)($S['wan_if']??'');$lan=(string)($S['lan_if']??'');
    if (!empty($S['single_nic']) || ($wan!=='' && $lan===$wan)) return '';
    if ($lan!=='' && iptm_policy_interface($lan) && $lan!==$wan && function_exists('sys_ifaces') && array_key_exists($lan,sys_ifaces())) return '-i '.$lan;
    return '';
}
/** Optional source-zone NAT map: every entry is an exact configured LAN CIDR,
 * with one explicitly allowed output. Unlisted sources remain untranslated. */

/** Routed-address IPv4 1:1 NAT, without an address assignment or FILTER grant.
 * Restrict to a dedicated WAN and nonlocal, distinct addresses. */

/** Full IPv4 inventory: unlike the UI inventory this includes loopback,
 * containers, bridge devices and aliases. Refuse an incomplete source. */
function iptm_nat11_address_inventory(string $json): array {
    if(strlen($json)>1048576)throw new RuntimeException('NAT 1:1: inventario indirizzi troppo grande.');
    $rows=json_decode($json,true,32,JSON_THROW_ON_ERROR);
    if(!is_array($rows)||!array_is_list($rows)||!$rows||count($rows)>4096)throw new RuntimeException('NAT 1:1: inventario indirizzi non valido.');
    $out=[];
    foreach($rows as $r){
        $name=$r['ifname']??null;$addresses=$r['addr_info']??null;
        if(!is_string($name)||$name===''||strlen($name)>15||isset($out[$name])||!is_array($addresses)||!array_is_list($addresses)||count($addresses)>2048)throw new RuntimeException('NAT 1:1: interfaccia non interpretabile.');
        $out[$name]=[];
        foreach($addresses as $a){
            if(($a['family']??null)!=='inet'||!is_string($a['local']??null)||!filter_var($a['local'],FILTER_VALIDATE_IP,FILTER_FLAG_IPV4)||!is_int($a['prefixlen']??null)||$a['prefixlen']<0||$a['prefixlen']>32)throw new RuntimeException('NAT 1:1: indirizzo non interpretabile.');
            $out[$name][]=$a['local'].'/'.$a['prefixlen'];
        }
    }
    return $out;
}
function iptm_nat11_live_addresses(): array {
    [$rc,$out]=run([BIN_IP,'-j','-4','addr','show'],null,4.0,1048576);
    if($rc!==0||!is_string($out))throw new RuntimeException('NAT 1:1: inventario completo non disponibile.');
    return iptm_nat11_address_inventory($out);
}
function iptm_nat11_nonhost(string $ip,string $nets): bool {
    $value=ip2long($ip);
    foreach(explode(',',$nets) as $net){
        [$addr,$prefix]=array_pad(explode('/',$net,2),2,'32');$bits=(int)$prefix;
        // /31 and /32 have no conventional network/broadcast host exclusion.
        if($bits<1||$bits>30||!filter_var($addr,FILTER_VALIDATE_IP,FILTER_FLAG_IPV4))continue;
        $mask=(0xffffffff<<(32-$bits))&0xffffffff;
        $start=ip2long($addr)&$mask;$end=$start|(~$mask&0xffffffff);
        if($value===$start||$value===$end)return true;
    }
    return false;
}

function iptm_nat11_plan(array $S,?array $known=null): array {
    $raw=$S['nat11']??'';
    if(!is_string($raw)||strlen($raw)>4096)throw new RuntimeException('NAT 1:1: elenco non valido.');
    $hairpin=$S['nat11_hairpin']??0;
    if(!in_array($hairpin,[0,1,2,'0','1','2',false,true],true))throw new RuntimeException('NAT 1:1: indicatore hairpin non valido.');
    if(trim($raw)===''){if($hairpin)throw new RuntimeException('Hairpin 1:1: associazioni mancanti.');return [];}
    $wan=$S['wan_if']??'';$lan=$S['lan_if']??'';
    if(!is_string($wan)||!is_string($lan)||!iptm_policy_interface($wan)||!iptm_policy_interface($lan)||$wan===$lan||!empty($S['single_nic'])||!in_array($wan,iptm_internet_egress_ifaces($S),true))throw new RuntimeException('NAT 1:1: WAN e LAN distinte obbligatorie.');
    $known=$known??iptm_nat11_live_addresses();
    if(!isset($known[$wan],$known[$lan])||!$known[$wan])throw new RuntimeException('NAT 1:1: interfacce non verificate.');
    $nets=iptm_trusted_lan_nets((string)($S['lan_nets']??''));
    if($nets==='')throw new RuntimeException('NAT 1:1: reti LAN assenti.');
    $local=[];
    foreach($known as $addresses)foreach((array)$addresses as $address)if(is_string($address))$local[explode('/',$address,2)[0]]=true;
    $hairpinNets=[];
    if($hairpin){
        $rawMap=(string)($S['lan_ingress_map']??'');
        $bound=iptm_lan_ingress_pairs($rawMap);
        if(!iptm_lan_ingress_map_valid($rawMap))throw new RuntimeException('Hairpin 1:1: mappa ingressi non valida.');
        $multi=(int)$hairpin===2;
        $excluded=array_unique(array_merge([$wan,(string)($S['wg_if']??'')],explode(',',(string)($S['external_ifs']??'')),iptm_internet_egress_ifaces($S)));
        $candidates=[$lan=>true];
        if($multi)foreach($bound as $scope=>$iface){
            if(!iptm_policy_interface($iface)||in_array($iface,$excluded,true)||!isset($known[$iface])||preg_match('/^(?:veth|docker|ifb|br-|wg|tun|tap)/i',$iface))throw new RuntimeException('Hairpin 1:1: zona non idonea: '.$iface);
            $candidates[$iface]=true;
        }
        foreach($candidates as $iface=>$_){
            if(in_array($iface,$excluded,true))throw new RuntimeException('Hairpin 1:1: interfaccia LAN esterna o VPN.');
            foreach((array)($known[$iface]??[]) as $addr){
                if(!is_string($addr))continue;
                $net=iptm_trusted_lan_nets($addr);
                if($net===''||str_contains($net,',')||!iptm_scope_within_lan($net,$nets)||str_ends_with($net,'/32'))continue;
                if($iface!==$lan&&($bound[$net]??null)!==$iface)continue; // exact explicit connected subnet
                foreach($bound as $scope=>$boundIf)if($boundIf!==$iface&&(iptm_scope_within_lan($scope,$net)||iptm_scope_within_lan($net,$scope)))continue 2;
                if($multi)foreach($known as $otherIf=>$otherAddrs){
                    if($otherIf===$iface)continue;
                    foreach((array)$otherAddrs as $otherAddr){
                        if(!is_string($otherAddr))continue;
                        $otherNet=iptm_trusted_lan_nets($otherAddr);
                        if($otherNet!==''&&(iptm_scope_within_lan($net,$otherNet)||iptm_scope_within_lan($otherNet,$net)))throw new RuntimeException('Hairpin 1:1: rete connessa ambigua: '.$net);
                    }
                }
                if($multi)foreach($hairpinNets as $existing=>$existingIf){
                    if($existing!==$net&&(iptm_scope_within_lan($net,$existing)||iptm_scope_within_lan($existing,$net)))throw new RuntimeException('Hairpin 1:1: subnet connesse sovrapposte: '.$net);
                }
                $hairpinNets[$net]=$iface;
            }
        }
        if(!$hairpinNets||count($hairpinNets)>16)throw new RuntimeException('Hairpin 1:1: reti connesse LAN non verificabili.');
    }
    $lines=preg_split('/\r?\n/',trim($raw));if(count($lines)>32)throw new RuntimeException('NAT 1:1: massimo 32 associazioni.');
    $plan=['PREROUTING'=>[],'POSTROUTING'=>[],'IPTM-NAT11'=>[]];$external=[];$internal=[];
    foreach(explode(',',$nets) as $net)if($net!=='')$plan['IPTM-NAT11'][]="-A IPTM-NAT11 -d $net -j RETURN";
    foreach($lines as $line){
        if(trim($line)==='')continue;
        $pair=array_map('trim',explode('|',$line));
        if(count($pair)!==2)throw new RuntimeException('NAT 1:1: formato esterno|interno.');
        [$ext,$int]=$pair;
        foreach($pair as $ip){
            if(!filter_var($ip,FILTER_VALIDATE_IP,FILTER_FLAG_IPV4))throw new RuntimeException('NAT 1:1: usare indirizzi IPv4 singoli.');
            $oct=explode('.',$ip);
            if((int)$oct[0]===0||(int)$oct[0]===127||(int)$oct[0]>=224||($oct[0]==='169'&&$oct[1]==='254')||isset($local[$ip]))throw new RuntimeException('NAT 1:1: indirizzo locale, riservato o non unicast.');
        }
        if(iptm_nat11_nonhost($int,$nets)||iptm_nat11_nonhost($ext,implode(',',(array)$known[$wan])))throw new RuntimeException('NAT 1:1: indirizzo di rete o broadcast non ammesso.');
        if($ext===$int||isset($external[$ext])||isset($internal[$int])||iptm_scope_within_lan($ext,$nets)||!iptm_scope_within_lan($int,$nets))throw new RuntimeException('NAT 1:1: associazione duplicata o fuori perimetro.');
        // A static mapping must never share a host with an auto-generated
        // DNAT forwarding grant that lacks the original destination match.
        foreach((array)($S['fwd']??[]) as $row)if(!empty($row['on'])&&($row['ip']??null)===$int)throw new RuntimeException('NAT 1:1: host interno già destinatario di un inoltro.');
        if(!empty($S['dmz_on'])&&($S['dmz_ip']??null)===$int)throw new RuntimeException('NAT 1:1: host interno già destinatario DMZ.');
        $external[$ext]=true;$internal[$int]=true;
        $plan['PREROUTING'][]="-A PREROUTING -i $wan -d $ext -j DNAT --to-destination $int";
        $plan['POSTROUTING'][]="-A POSTROUTING -s $int -o $wan -m conntrack --ctdir ORIGINAL -j IPTM-NAT11";
        $plan['IPTM-NAT11'][]="-A IPTM-NAT11 -s $int -j SNAT --to-source $ext";
        if($hairpin){
            $matched=false;
            foreach($hairpinNets as $net=>$zoneIf){
                if(!iptm_scope_within_lan($int,$net))continue;
                if(iptm_nat11_nonhost($int,$net))throw new RuntimeException('Hairpin 1:1: indirizzo rete/broadcast della zona non ammesso.');
                $matched=true;
                $plan['PREROUTING'][]="-A PREROUTING -i $zoneIf -s $net -d $ext -j DNAT --to-destination $int";
                $plan['POSTROUTING'][]="-A POSTROUTING -o $zoneIf -s $net -d $int -m conntrack --ctstate DNAT --ctdir ORIGINAL --ctorigdst $ext -j MASQUERADE";
            }
            if(!$matched)throw new RuntimeException('Hairpin 1:1: host interno non connesso direttamente a una zona abilitata.');
        }
    }
    return $plan['PREROUTING']?$plan:[];
}
function iptm_nat11_integrity(string $text,array $S,?array $known=null): string {
    try{
        $plan=iptm_nat11_plan($S,$known);if(!$plan)return '';
        $nat=iptm46_index($text)['nat']??[];
        foreach($plan as $chain=>$rules){
            $actual=$nat[$chain]['rules']??[];
            if($chain==='IPTM-NAT11'){
                if(($nat[$chain]['policy']??null)!=='-'||$actual!==$rules)throw new RuntimeException('catena SNAT alterata');
            }else{
                if(array_slice($actual,0,count($rules))!==$rules)throw new RuntimeException('precedenza '.$chain.' non conforme');
                foreach($rules as $r)if(count(array_keys($actual,$r,true))!==1)throw new RuntimeException('traduzione duplicata');
            }
        }
        return '';
    }catch(Throwable $e){return 'NAT 1:1: '.$e->getMessage().'. Rigenera e verifica la bozza.';}
}

function iptm_nat_zone_map(array $S): array {
    $raw=$S['nat_zone_map']??'';
    if(!is_string($raw))throw new InvalidArgumentException('NAT per zona: formato non valido.');
    if($raw==='')return [];
    if(!iptm_lan_ingress_map_valid($raw)||empty($S['nat_masq']))throw new InvalidArgumentException('NAT per zona: mappa non valida o NAT disabilitato.');
    $map=iptm_lan_ingress_pairs($raw);
    $nets=array_filter(explode(',',(string)($S['lan_nets']??'')));
    $outs=explode(',',(string)(($S['masq_ifs']??'')!==''?$S['masq_ifs']:($S['wan_if']??'')));
    $known=function_exists('sys_ifaces')?sys_ifaces():[];
    foreach($map as $net=>$iface){
        if(!in_array($net,$nets,true)||!in_array($iface,$outs,true)||!iptm_policy_interface($iface)||!array_key_exists($iface,$known))throw new InvalidArgumentException('NAT per zona: rete o uscita non dichiarata/verificata: '.$net.'='.$iface);
        foreach($nets as $other)if($other!==$net&&(iptm_scope_within_lan($net,$other)||iptm_scope_within_lan($other,$net)))throw new InvalidArgumentException('NAT per zona: subnet sovrapposte: '.$net.' / '.$other);
    }
    return $map;
}
/** NAT is translation, not permission. Default Internet egress is the declared WAN;
 * additional non-VPN uplinks require an explicit Internet interface list. */
function iptm_internet_egress_ifaces(array $S): array {
    $raw=trim((string)($S['internet_ifs']??''));
    $wan=(string)($S['wan_if']??'');$wg=(string)($S['wg_if']??'wg0');
    if($raw==='')$raw=$wan;
    if($raw===''||!v_ok('ifs',$raw))return [];
    $out=[];foreach(explode(',',$raw) as $iface){
        if(!iptm_policy_interface($iface)||$iface===$wg||preg_match('/^wg[0-9]+$/D',$iface))return [];
        $out[$iface]=$iface;
    }
    return array_values($out);
}
function iptm_is_shared_wan(array $S): bool {
    $wan=(string)($S['wan_if']??'');$lan=(string)($S['lan_if']??'');
    return $wan!=='' && ($wan===$lan || (!empty($S['single_nic']) && $lan===''));
}
/** An explicit claim on the shared uplink is valid only for a directly
 * connected subnet. A manually declared CIDR is not proof of L2 origin. */
function iptm_shared_ingress_verified(string $cidr,string $iface,array $known): bool {
    foreach((array)($known[$iface]??[]) as $address)
        if(is_string($address)&&iptm_scope_within_lan($cidr,$address))return true;
    if(function_exists('iptm_ingress_routes'))foreach(iptm_ingress_routes() as $r)
        if(($r['dev']??'')===$iface&&!empty($r['direct'])&&iptm_scope_within_lan($cidr,(string)($r['net']??'')))return true;
    return false;
}
function iptm_ingress_map_errors(array $S): array {
    $raw=(string)($S['lan_ingress_map']??'');$maps=iptm_lan_ingress_pairs($raw);$err=[];
    if(!iptm_lan_ingress_map_valid($raw))return ['lan_ingress_map (formato non valido)'];
    $known=function_exists('sys_ifaces')?(array)sys_ifaces():[];
    $wan=(string)($S['wan_if']??'');$lan=(string)($S['lan_if']??'');
    $external=array_filter(explode(',',(string)($S['external_ifs']??'')));
    if(!empty($S['single_nic'])&&$lan!==''&&$wan!==$lan)$err[]='single_nic (WAN e LAN dichiarate differenti)';
    foreach($maps as $cidr=>$iface){
        if(!iptm_scope_within_lan($cidr,(string)($S['lan_nets']??'')))$err[]='lan_ingress_map (subnet non presente nelle LAN: '.$cidr.')';
        if(!array_key_exists($iface,$known)||!iptm_policy_interface($iface))$err[]='lan_ingress_map (interfaccia non rilevata o non valida: '.$iface.')';
        if(in_array($iface,$external,true)||($iface===$wan&&(!iptm_is_shared_wan($S)||!iptm_shared_ingress_verified($cidr,$iface,$known))))
            $err[]='lan_ingress_map (ingresso WAN/esterno non verificato per '.$cidr.': '.$iface.')';
        foreach($maps as $other=>$otherIf)if($other!==$cidr&&$otherIf!==$iface&&(iptm_scope_within_lan($cidr,$other)||iptm_scope_within_lan($other,$cidr)))$err[]='lan_ingress_map (subnet sovrapposte con ingressi differenti: '.$cidr.' / '.$other.')';
    }
    $trusted=iptm_trusted_ingress_interfaces($S);
    foreach($external as $iface)if(isset($trusted[$iface])||($iface===$wan&&iptm_is_shared_wan($S)))$err[]='external_ifs (interfaccia LAN/VPN fidata o condivisa: '.$iface.')';
    return array_values(array_unique($err));
}
/** Resolve source subnet to the real LAN, VLAN or VPN ingress. Explicit
 * mappings win only when the interface exists and is neither WAN nor external. */
function iptm_ingress_for_source(string $source,array $S): string {
    if (!iptm_scope_within_lan($source,(string)($S['lan_nets']??''))) return '';
    $wan=(string)($S['wan_if']??'');$lan=(string)($S['lan_if']??'');
    $shared=iptm_is_shared_wan($S);
    $known=function_exists('sys_ifaces') ? (array)sys_ifaces() : [];
    $externals=array_filter(explode(',',(string)($S['external_ifs']??'')));
    $inactive=explode(',',(string)($S['inactive_ifs']??''));
    $eligible=static function(string $iface)use($known,$wan,$shared,$externals,$inactive):bool {
        return !in_array($iface,$inactive,true)&&iptm_policy_interface($iface)&&array_key_exists($iface,$known)&&($shared||$iface!==$wan)&&!in_array($iface,$externals,true);
    };
    $selected='';$best=-1;
    foreach(iptm_lan_ingress_pairs((string)($S['lan_ingress_map']??'')) as $cidr=>$iface) {
        if (!iptm_scope_within_lan($source,$cidr)) continue;
        $prefix=(int)explode('/',$cidr,2)[1];
        if ($prefix>$best) {$best=$prefix;$selected=$iface;}
        elseif($prefix===$best && $selected!==$iface) return '';
    }
    // An explicit but unusable binding must not silently fall back to another interface.
    if($selected!=='')return $eligible($selected)&&($selected!==$wan||iptm_shared_ingress_verified($source,$selected,$known))?'-i '.$selected:'';
    $matches=[];
    foreach ($known as $iface=>$addresses) {
        if (!is_string($iface)||!$eligible($iface)||preg_match('/^(?:veth|docker|ifb|br-)/',$iface))continue;
        foreach ((array)$addresses as $cidr) {
            if (!is_string($cidr) || !preg_match('~^\d{1,3}(?:\.\d{1,3}){3}/(?:\d|[12]\d|3[0-2])$~D',$cidr))continue;
            if(iptm_scope_within_lan($source,$cidr)){$matches[$iface]=true;break;}
        }
    }
    // A connected route can cover a subnet without a matching local address.
    // Routed networks are accepted only behind a declared, dedicated LAN.
    if(function_exists('iptm_ingress_routes'))foreach(iptm_ingress_routes() as $route){
        $iface=$route['dev'];
        if(!$eligible($iface)||preg_match('/^(?:veth|docker|ifb|br-|wg|tun|tap)/i',$iface)||!iptm_scope_within_lan($source,$route['net']))continue;
        if($route['direct']||(!$shared&&$lan!==''&&$iface===$lan&&$lan!==$wan))$matches[$iface]=true;
    }
    return count($matches)===1?'-i '.array_key_first($matches):'';
}
/** Derive extra source bindings from unambiguous directly connected LANs.
 * Explicit verified bindings are preserved. Never guess based on a default route.
 * No claim of source authentication on shared L2, bridges or tunnels. */
function iptm_antispoof_overlap4(string $net,string $iface,array $known,array $routes): bool {
    // Any overlapping prefix on another interface makes a blanket negative
    // ingress match unsafe, including a more-specific route or broader subnet.
    $overlap=static function(string $other)use($net):bool {
        if(!str_contains($other,'/'))$other.='/32';
        return iptm_scope_within_lan($other,$net)||iptm_scope_within_lan($net,$other);
    };
    foreach($known as $other=>$addresses)if($other!==$iface)foreach((array)$addresses as $address)
        if(is_string($address)&&$overlap($address))return true;
    foreach($routes as $route)if(($route['dev']??'')!==$iface&&is_string($route['net']??null)&&$overlap($route['net']))return true;
    return false;
}
function iptm_antispoof_bindings4(array $S): array {
    if(iptm_ingress_map_errors($S))return [];
    $known=function_exists('sys_ifaces')?sys_ifaces():[];$out=[];
    $routes=function_exists('iptm_ingress_routes')?iptm_ingress_routes():[];
    $allRoutes=iptm_antispoof_routes(4);if($allRoutes===null)return [];
    $routes=array_merge($routes,$allRoutes);
    foreach(iptm_lan_ingress_pairs((string)($S['lan_ingress_map']??'')) as $net=>$iface){
        if($iface!=='lo'&&iptm_ingress_for_source($net,$S)==='-i '.$iface&&iptm_shared_ingress_verified($net,$iface,$known)&&!iptm_antispoof_overlap4($net,$iface,$known,$routes))$out[$net]=$iface;
    }
    foreach(iptm_vpn_networks((string)($S['lan_nets']??'')) as $net){
        if(!str_contains($net,'/'))$net.='/32';
        $ingress=iptm_ingress_for_source($net,$S);if($ingress==='')continue;
        $iface=substr($ingress,3);if(!iptm_policy_interface($iface))continue;
        $matches=[];foreach($known as $other=>$addresses)if(iptm_shared_ingress_verified($net,$other,$known))$matches[]=$other;
        if($matches!==[$iface])continue;
        $conflict=iptm_antispoof_overlap4($net,$iface,$known,$routes);
        foreach($out as $bound=>$dev)if($dev!==$iface&&(iptm_scope_within_lan($net,$bound)||iptm_scope_within_lan($bound,$net)))$conflict=true;
        if(!$conflict)$out[$net]=$iface;
    }
    return $out;
}
/** Only source-scoped ACCEPTs from IPTM-managed sections may be narrowed.
 * Do not rewrite manual policy, DROP rules or foreign chains. */
function iptm_scope_managed_rule(string $line,array $S,string $chain,bool $acceptOnly=true): string {
    if (!str_starts_with($line,'-A '.$chain.' ') ||
        preg_match('/(?:^|\s)(?:!\s+)?-i\s+/', $line) ||
        preg_match('/(?:^|\s)!\s+-s\s+/', $line))return $line;
    if($acceptOnly && !preg_match('/(?:^|\s)-j ACCEPT(?:\s|$)/',$line))return $line;
    if(!preg_match('/(?:^|\s)-s\s+(\d{1,3}(?:\.\d{1,3}){3}(?:\/\d{1,2})?)(?:\s|$)/',$line,$m))return $line;
    $match=iptm_ingress_for_source($m[1],$S);
    return $match===''?'':preg_replace('/^-A '.preg_quote($chain,'/').'\s+/', '-A '.$chain.' '.$match.' ',$line,1);
}
function iptm_scope_input_accept(string $line,array $S): string {
    return iptm_scope_managed_rule($line,$S,'INPUT');
}
function iptm_scope_within_lan(string $source,string $nets): bool {
    $src=explode('/',$source,2);$ip=filter_var($src[0],FILTER_VALIDATE_IP,FILTER_FLAG_IPV4);
    if (isset($src[1]) && !ctype_digit($src[1])) return false;
    $mask=isset($src[1])?(int)$src[1]:32;
    if(!$ip||$mask<0||$mask>32)return false;
    $val=ip2long($ip);
    foreach(explode(',',$nets) as $candidate){
        $n=explode('/',trim($candidate),2);
        if(count($n)!==2 || !filter_var($n[0],FILTER_VALIDATE_IP,FILTER_FLAG_IPV4) || !ctype_digit($n[1]))continue;
        $p=(int)$n[1];if($p<0||$p>32||$mask<$p)continue;
        $bit=$p===0?0:((-1<<(32-$p)) & 0xffffffff);
        if(($val & $bit)===(ip2long($n[0]) & $bit))return true;
    }
    return false;
}
/** Intersection between a trusted LAN and the optional publication source. */
function iptm_hairpin_source(string $lan,string $source): string {
    if ($source==='') return $lan;
    if (!v_ok('nets',$source)||str_contains($source,',')) return '';
    if (!str_contains($source,'/')) $source.='/32';
    if (iptm_scope_within_lan($source,$lan)) return $source;
    if (iptm_scope_within_lan($lan,$source)) return $lan;
    return '';
}
function iptm_public_wan_verified(array $S): bool {
    return in_array((string)($S['wan_if']??''),iptm_external_spoof_ifaces($S,false),true);
}
/** A service row can contain multiple ports; exclude only unsafe SSH opens. */
/** Remove reserved ports from generic INPUT grants without broadening the remaining ranges. */
function iptm_input_port_partition(string $ports,array $reserved): array {
    if (!v_ok('ports',$ports) || $ports==='') throw new RuntimeException('Porte INPUT non valide.');
    $remaining=[]; $removed=[];
    foreach(explode(',',$ports) as $entry) {
        [$lo,$hi]=array_pad(explode(':',$entry,2),2,null);$lo=(int)$lo;$hi=$hi===null?$lo:(int)$hi;
        $cursor=$lo;
        foreach($reserved as $port) {
            if ($port<$lo||$port>$hi) continue;
            $removed[$port]=$port;
            if ($cursor<$port) $remaining[]=$cursor===$port-1?(string)$cursor:$cursor.':'.($port-1);
            $cursor=$port+1;
        }
        if($cursor<=$hi)$remaining[]=$cursor===$hi?(string)$cursor:$cursor.':'.$hi;
    }
    return [array_values(array_unique($remaining)),array_values($removed)];
}
function iptm_safe_router_input_rows(array $rows,array $S,array &$warn): array {
    $doSsh=!empty($S['ssh_acc']);
    $ssh=(int)($S['ssh_acc_port']??22);
    $lan=iptm_trusted_lan_nets((string)($S['lan_nets']??''));
    $aliases=alias_map($S); $out=[];
    foreach($rows as $r) {
        if(!is_array($r)||empty($r['on'])){$out[]=$r;continue;}
        $act=strtoupper((string)($r['act']??'ACCEPT'));$proto=(string)($r['proto']??'');
        $ports=(string)($r['ports']??'');$src=trim((string)($r['src']??''));
        if($act!=='ACCEPT'||!in_array($proto,['tcp','udp'],true)){$out[]=$r;continue;}
        if(str_starts_with($ports,'@')) {
            $ports=$aliases['ports'][substr($ports,1)]??'';
            if($ports==='')throw new RuntimeException('Alias porte INPUT non risolvibile.');
        }
        if($ports===''){$out[]=$r;continue;}
        if(!v_ok('ports',$ports))throw new RuntimeException('Porte INPUT non valide.');
        // Preserve the existing ban on Docker root API even if DNS/DHCP would split the row.
        if($proto==='tcp') {
            [, $docker]=iptm_input_port_partition($ports,[2375,2376]);
            if($docker){$warn[]='API Docker non esposta: apertura INPUT esclusa.';continue;}
        }
        $reserved=[];
        if($doSsh&&$proto==='tcp')$reserved[]=$ssh;
        if(!empty($S['dhcp_accept'])&&$proto==='udp')array_push($reserved,67,68);
        if(!str_starts_with($src,'@')&&!v_ok('nets',$src))throw new RuntimeException('Sorgente INPUT non valida.');
        $scope=str_starts_with($src,'@')?implode(',',$aliases['nets'][substr($src,1)]??[]):$src;
        if(str_starts_with($src,'@')&&$scope==='')throw new RuntimeException('Alias sorgente INPUT non risolvibile.');
        $broad=$scope===''||preg_match('~(?:^|,)[^,]+/0+(?:,|$)~D',$scope);
        if($broad)$reserved[]=53;
        if($broad&&$proto==='udp'&&empty($r['iif'])){
            $reserved[]=5353;
            if(!empty($S['wg_on'])&&iptm_wg_interface_valid($S)&&v_ok('port',(string)$S['wg_port'])&&(int)$S['wg_port']>0)$reserved[]=(int)$S['wg_port'];
        }
        $reserved=array_values(array_unique($reserved));sort($reserved,SORT_NUMERIC);
        [$safe,$removed]=iptm_input_port_partition($ports,$reserved);
        if(!$removed){$out[]=$r;continue;}
        $dns=in_array(53,$removed,true)&&$broad&& !($doSsh&&$proto==='tcp'&&$ssh===53);
        if($dns) {
            if($lan==='')throw new RuntimeException('DNS INPUT senza sorgente: configurare LAN fidate o una sorgente esplicita.');
            $d=$r;$d['ports']='53';$d['src']=$lan;$out[]=$d;
            $warn[]='DNS 53 generico: limitato alle LAN fidate; altre porte conservate.';
        }
        if($proto==='udp'&&$broad&&in_array(5353,$removed,true)){
            if($lan!==''){$d=$r;$d['ports']='5353';$d['src']=$lan;$out[]=$d;}
            $warn[]='mDNS globale limitato alle sorgenti LAN verificate.';
        }
        if($proto==='udp'&&$broad&&!empty($S['wg_on'])&&in_array((int)$S['wg_port'],$removed,true))$warn[]='Porta WireGuard globale rimossa: gestita dal modulo VPN su WAN e LAN autorizzate.';
        if($doSsh&&$proto==='tcp'&&in_array($ssh,$removed,true))$warn[]='SSH '.$ssh.' rimosso da apertura INPUT generica: usare controllo SSH protetto.';
        if(!empty($S['dhcp_accept'])&&$proto==='udp'&&array_intersect([67,68],$removed))$warn[]='Porte DHCP 67/68 rimosse da svc_in generico: usata sezione dhcp-in vincolata alle interfacce LAN.';
        // Partitioning can exceed the 15-slot multiport limit. Emit independent exact ranges instead of silently dropping them.
        if($safe) {
            $groups=v_ok('ports',implode(',',$safe))?[implode(',',$safe)]:$safe;
            foreach($groups as $part){$one=$r;$one['ports']=$part;$out[]=$one;}
        }
    }
    return $out;
}

/** Do not allow broad, implicit LAN -> WireGuard or duplicate WG egress. */
function iptm_safe_forward_rows(array $rows,array $S,array &$warn): array {
    $wg=(string)($S['wg_if']??'wg0');$result=[];
    foreach($rows as $r){
       if(!is_array($r) || empty($r['on'])){$result[]=$r;continue;}
       $accept=strtoupper((string)($r['act']??'ACCEPT'))==='ACCEPT';
       $src=trim((string)($r['src']??''));$dst=trim((string)($r['dst']??''));
       $ct=trim((string)($r['ct']??''));$oif=(string)($r['oif']??'');$iif=(string)($r['iif']??'');
       $proto=trim((string)($r['proto']??''));$ports=trim((string)($r['ports']??''));
       if($accept && $oif===$wg && $src==='' && $dst==='' && $ct==='' && $proto==='' && $ports===''){
          $warn[]='FORWARD aperto verso '.$wg.' escluso: attiva esplicitamente LAN → WireGuard se necessario.';continue;
       }
       // Skip broad LAN→WAN ACCEPT rows when lan-out already authorizes egress.
       if (!empty($S['lan_out_fwd']) && $accept && $dst==='' && $ct==='' && $proto==='' && $ports==='' && $iif==='') {
           $wan=(string)($S['wan_if']??'');
           $outs=iptm_internet_egress_ifaces($S);
           $lanNets=array_filter(array_map('trim', explode(',', (string)($S['lan_nets']??''))));
           $srcParts=$src===''?[]:array_filter(array_map('trim', explode(',', $src)));
           $srcIsLan=$srcParts && !array_diff($srcParts, $lanNets);
           if ($oif!=='' && in_array($oif, $outs, true) && ($src==='' || $srcIsLan)) {
               $warn[]='FORWARD '.$oif.' escluso: sostituito da LAN→Internet (lan-out) limitato a sorgenti e ingressi verificati.';
               continue;
           }
       }
       if($accept && !empty($S['wg_on']) && !empty($S['wg_lan']) && $iif===$wg && $oif==='' && $src==='' && $dst==='' && $ct==='' && $proto==='' && $ports===''){
          $warn[]='FORWARD WireGuard duplicato: salto già gestito dal modulo VPN.';continue;
       }
       if($accept && !empty($S['spi']) && str_replace(' ','',$ct)==='RELATED,ESTABLISHED' && $src==='' && $iif==='' && $oif==='' && $proto==='' && $ports===''){
           $warn[]='Risposta RELATED,ESTABLISHED ridondante rispetto a SPI.';continue;
       }
       $result[]=$r;
    }
    return $result;
}
/** Merge defaults anche nei sotto-array (ti, notify, v6, …) così le chiavi nuove sopravvivono agli upgrade. */
function settings_with_defaults(array $s): array {
    $d = S_def();
    if (!array_key_exists('wg_profiles_enabled',$s)) $s['wg_profiles_enabled'] = !empty($s['wg_profiles4']) ? 1 : 0;
    $s = array_merge($d, $s);
    // Invalid imported Docker permissions must never restore legacy inheritance.
    if(!is_string($s['docker_published4']))$s['docker_published4']='';
    // JSON imports and legacy settings can contain arrays where scalars are
    // expected. Do not let them reach str_starts_with(), interpolated rules,
    // or numeric comparisons. Retain defaults rather than throwing during UI.
    foreach ($d as $key => $default) {
        if (is_array($default)) {
            if (!is_array($s[$key])) $s[$key] = $default;
        } elseif (is_string($default)) {
            if (!is_string($s[$key]) && !is_int($s[$key]) && !is_float($s[$key])) $s[$key] = $default;
            else $s[$key] = (string)$s[$key];
        } elseif (is_int($default)) {
            if (is_int($s[$key])) continue;
            // JSON booleans are legitimate for integer switches; preserve
            // both true and false rather than silently reverting to defaults.
            if (is_bool($s[$key]) && in_array($default,[0,1],true)) { $s[$key]=(int)$s[$key]; continue; }
            if (is_string($s[$key]) && preg_match('/^-?[0-9]{1,10}$/D', $s[$key]))
                $s[$key] = (int)$s[$key];
            else $s[$key] = $default;
        }
    }
    foreach (['ti', 'notify', 'v6', 'sqm', 'harden', 'genietto'] as $k) {
        if (!isset($d[$k]) || !is_array($d[$k])) continue;
        $cur = (isset($s[$k]) && is_array($s[$k])) ? $s[$k] : [];
        $s[$k] = array_merge($d[$k], $cur);
    }
    foreach (['fwd', 'acl', 'svc_in', 'svc_fwd', 'custom_opts', 'aliases', 'blocklists', 'apps', 'iot_devices', 'iot_policies'] as $k) {
        if (!isset($s[$k]) || !is_array($s[$k])) $s[$k] = $d[$k] ?? [];
    }
    // Normalize legacy/imported MAC keys and discard malformed flags without
    // erasing valid per-device UI restrictions. Duplicate case variants merge
    // their blocking flags (safe union) instead of silently losing policies.
    $iot=[];$allowedIoT=function_exists('iptm_iot_policy_options') ? array_keys(iptm_iot_policy_options()) : ['internet','lan','dns','dot','quic','vpn','forward'];
    foreach ($s['iot_policies'] as $mac=>$flags) {
        if (!is_string($mac) || !preg_match('/^(?:[a-f0-9]{2}:){5}[a-f0-9]{2}$/iD',$mac) || !is_array($flags)) continue;
        $key=strtolower($mac);
        $valid=array_values(array_filter($flags,fn($flag)=>is_string($flag) && in_array($flag,$allowedIoT,true)));
        if (!$valid) continue;
        $iot[$key]=array_values(array_unique(array_merge((array)($iot[$key]??[]),$valid)));
        if(in_array('forward',$iot[$key],true))$iot[$key]=['forward'];
    }
    $s['iot_policies']=$iot;
    $bindings=[];foreach(array_slice($s['tuya_bindings'],0,1024,true) as $id=>$mac){if(!is_string($id)||!preg_match('/^[A-Za-z0-9._-]{1,128}$/D',$id)||!is_string($mac)||!preg_match('/^(?:[a-f0-9]{2}:){5}[a-f0-9]{2}$/iD',$mac))continue;$bindings[$id]=strtolower($mac);}$s['tuya_bindings']=$bindings;
    $s['iot_local_ports']=iptm_iot_local_ports_normalize((array)$s['iot_local_ports'],$iot);
    // Legacy composite protocol is not a valid iptables -p argument. Expand
    // only service rows, never arbitrary/manual firewall rules. The operation
    // is idempotent and keeps settings_schema / on / after / source unchanged.
    foreach (['svc_in', 'svc_fwd'] as $key) {
        $expanded = [];
        foreach ($s[$key] as $r) {
            if (!is_array($r)) continue;
            // Discard malformed rows rather than potentially widening ACLs.
            $fields = ['name','iif','oif','src','dst','proto','ports','ct','act'];
            $bad = false;
            foreach ($fields as $field) {
                if (array_key_exists($field, $r) && !is_string($r[$field])) { $bad = true; break; }
            }
            if ($bad || (isset($r['on']) && !is_scalar($r['on'])) ||
                (isset($r['after']) && !is_scalar($r['after']))) continue;
            foreach (svc_proto_choices((string)($r['proto'] ?? '')) as $p) {
                $copy = $r;
                $copy['proto'] = $p;
                $expanded[] = $copy;
            }
        }
        $s[$key] = $expanded;
    }
    return $s;
}

/**
 * Migrazioni cumulative settings.json → schema SETTINGS_SCHEMA.
 * Ogni step riceve e restituisce l'array impostazioni; l'ordine è per chiave numerica crescente.
 * @return array{0: array, 1: list<string>} [settings, log messaggi]
 */
function iptm_settings_schema(array $s): int {
    $schema = array_key_exists('settings_schema', $s) ? $s['settings_schema'] : 0;
    if (!(is_int($schema) || (is_string($schema) && preg_match('/^[0-9]{1,3}$/D', $schema))) || (int)$schema < 0 || (int)$schema > SETTINGS_SCHEMA)
        throw new RuntimeException('Schema impostazioni non supportato: nessuna migrazione o scrittura');
    return (int)$schema;
}
function settings_migrate(array $s): array {
    $log = [];
    $from = iptm_settings_schema($s);
    // ---- step ≤ 30: normalizzazioni storiche (pre-schema) ----
    $steps = [];
    $steps[30] = function (array $s) use (&$log): array {
        foreach (['ssh_hits', 'lim_hits'] as $k) {
            $n = max(1, min(20, (int)($s[$k] ?? 4)));
            if ((int)($s[$k] ?? 0) !== $n) { $s[$k] = $n; $log[] = "$k limitato a 1..20 (xt_recent)"; }
        }
        // set CrowdSec numerati non vanno in bozza
        if (preg_match('/^crowdsec6?-blacklists(-\d+)?(,crowdsec6?-blacklists(-\d+)?)*$/D', (string)($s['cs_set'] ?? ''))) {
            $s['cs_set'] = ''; $log[] = 'cs_set: rimossi set crowdsec-blacklists automatici';
        }
        if (!empty($s['v6']['cs_sets']) && preg_match('/^crowdsec6?-blacklists(-\d+)?(,crowdsec6?-blacklists(-\d+)?)*$/D', (string)$s['v6']['cs_sets'])) {
            $s['v6']['cs_sets'] = ''; $log[] = 'v6.cs_sets: rimossi set automatici';
        }
        foreach (['cs_in', 'cs_fwd'] as $k) {
            if (in_array($s[$k] ?? '', ['crowdsec-input', 'crowdsec-forward'], true)) {
                $s[$k] = defined('CS_CHAIN') ? CS_CHAIN : 'CROWDSEC_CHAIN';
                $log[] = "$k: catena legacy → " . $s[$k];
            }
        }
        return $s;
    };
    // ---- 31..39: posti liberi per fix intermedi ----
    $steps[36] = function (array $s) use (&$log): array {
        // VirusTotal / TI: assicurati struttura array
        if (isset($s['ti']) && !is_array($s['ti'])) { $s['ti'] = []; $log[] = 'ti: convertito in array'; }
        if (isset($s['notify']) && !is_array($s['notify'])) { $s['notify'] = []; $log[] = 'notify: convertito in array'; }
        return $s;
    };
    $steps[37] = function (array $s) use (&$log): array {
        if (!isset($s['custom_opts']) || !is_array($s['custom_opts'])) { $s['custom_opts'] = []; $log[] = 'custom_opts inizializzato'; }
        return $s;
    };
    $steps[40] = function (array $s) use (&$log): array {
        // Porte software (3.9.40)
        if (!isset($s['apps']) || !is_array($s['apps'])) {
            $s['apps'] = [];
            $log[] = 'apps[] (porte software) inizializzato';
        } else {
            $s['apps'] = array_values(array_unique(array_filter(array_map(
                fn($x) => preg_replace('/[^a-z0-9_]/', '', (string)$x),
                $s['apps']
            ), fn($x) => $x !== '')));
        }
        return $s;
    };
    $steps[41] = function (array $s) use (&$log): array {
        // schema esplicito + default annidati + tipi booleani comuni
        $boolKeys = ['spi','antispoof','invalid','final_drop','lockout_on','crowdsec','dns_redirect','nat_masq','wg_on','portscan','stealth'];
        foreach ($boolKeys as $k) {
            if (array_key_exists($k, $s)) $s[$k] = empty($s[$k]) ? 0 : 1;
        }
        // svc_in / svc_fwd: ogni riga deve essere array con chiavi base
        foreach (['svc_in', 'svc_fwd'] as $k) {
            if (!is_array($s[$k] ?? null)) { $s[$k] = []; continue; }
            $rows = [];
            foreach ($s[$k] as $r) {
                if (!is_array($r)) continue;
                $rows[] = array_merge(['on' => 1, 'name' => '', 'iif' => '', 'src' => '', 'dst' => '', 'proto' => '', 'ports' => '', 'ct' => '', 'act' => 'ACCEPT', 'after' => 0], $r);
            }
            $s[$k] = $rows;
        }
        $log[] = 'schema 41: tipi booleani e servizi normalizzati';
        return $s;
    };

    $steps[42] = function (array $s) use (&$log): array {
        // Preserve legacy behaviour: migration never disables external IoT Warden.
        if (!in_array($s['iot_strategy'] ?? 'auto', ['auto','warden','iptm_zone','iptm_mac','none'], true)) {
            $s['iot_strategy'] = 'auto';
            $log[] = 'strategia IoT sconosciuta: conservata modalità auto';
        }
        return $s;
    };

    // 5.30.9: remove dangerous wide opens in persisted settings.
    $steps[43] = function (array $s) use (&$log): array {
        if (!empty($s['lan_tcp_accept'])) { $s['lan_tcp_accept'] = 0; $log[] = 'LAN TCP indiscriminato disattivato'; }
        if (!empty($s['docker_accept'])) { $s['docker_accept'] = 0; $log[] = 'Accesso totale container→host disattivato'; }
        if (in_array('docker', (array)($s['apps'] ?? []), true)) {
            $s['apps'] = array_values(array_diff((array)$s['apps'], ['docker']));
            $log[] = 'API Docker 2375/2376 rimossa dalle aperture automatiche';
        }
        return $s;
    };

    $steps[44] = function (array $s) use (&$log): array {
        // Never turn off explicit IPv4/IPv6 policies during migration.
        // New installs default to continuity-first; existing installs can opt out.
        if (!array_key_exists('continuity_priority', $s)) {
            $s['continuity_priority'] = 1;
            $log[] = 'continuità rete abilitata per nuove bozze';
        }
        return $s;
    };

    $steps[45] = function (array $s) use (&$log): array {
        // New optional scopes: preserve existing gateway topology and policies.
        if (!array_key_exists('lan_if',$s)) $s['lan_if']='';
        if (!array_key_exists('wan_rfc1918_spoof',$s)) $s['wan_rfc1918_spoof']=1;
        if (!array_key_exists('wg_lan_to_vpn',$s)) $s['wg_lan_to_vpn']=0;
        $log[]='scope ingress LAN e policy WireGuard esplicite disponibili (solo bozza)';
        return $s;
    };

    $steps[46] = function (array $s) use (&$log): array {
        if (!array_key_exists('external_ifs',$s)) $s['external_ifs']='';
        if (!array_key_exists('lan_ingress_map',$s)) $s['lan_ingress_map']='';
        $log[]='ingress LAN/VLAN e interfacce esterne opzionali, senza applicazione automatica';
        return $s;
    };

    ksort($steps, SORT_NUMERIC);
    $cur = $from;
    foreach ($steps as $ver => $fn) {
        if ($ver <= $from) continue;
        if ($ver > SETTINGS_SCHEMA) break;
        $s = $fn($s);
        $cur = $ver;
        $log[] = "applicato step schema → $ver";
    }
    $s = settings_with_defaults($s);
    $s['settings_schema'] = SETTINGS_SCHEMA;
    if ($from < SETTINGS_SCHEMA) {
        $log[] = "migrazione completata: schema $from → " . SETTINGS_SCHEMA . " (app " . APP_VERSION . ")";
    }
    return [$s, $log];
}

/** Only explicit resets authorize a new configuration over historical backups. */
function iptm_check_missing_settings(): void {
    $state=iptm_read_local_state(DATA_DIR.'/settings.state',64);
    if (in_array($state,["factory_reset\n","settings_reset\n"],true)) return;
    $history=$state!==null;
    foreach (['settings.prev.json','last-good.json'] as $name) {
        $path=DATA_DIR.'/'.$name;
        clearstatcache(true,$path);
        if (file_exists($path) || is_link($path)) $history=true;
    }
    $dir=DATA_DIR.'/backups';
    clearstatcache(true,$dir);
    if (is_link($dir)) $history=true;
    elseif (file_exists($dir)) {
        $names=is_dir($dir) ? @scandir($dir) : false;
        if ($names===false || preg_grep('/^settings\..+\.json$/D',$names)) $history=true;
    }
    if ($history) throw new RuntimeException('settings.json mancante: salvataggi bloccati. Ripristinare una copia verificata da console.');
}

function S_load(bool $persistMigration=true): array {
    $f = DATA_DIR . '/settings.json';
    // Never replace an unreadable or malformed existing file with defaults.
    $snapshot = iptm_read_local_state($f);
    if ($snapshot===null) {
        if (function_exists('iptm_stage_journal_pending') && iptm_stage_journal_pending()) {
            // Preserve the management ACL while an interrupted reset awaits recovery.
            $snapshot=iptm_stage_previous_settings();
        }
        if ($snapshot===null) iptm_check_missing_settings();
    }
    $present = $snapshot !== null;
    $rawText = $snapshot ?? '';
    $raw = [];
    if ($present) {
        try {
            $decoded = json_decode($rawText, false, 256, JSON_THROW_ON_ERROR);
            if (!$decoded instanceof stdClass)
                throw new RuntimeException('settings.json deve contenere un oggetto: migrazione bloccata');
            $raw = json_decode($rawText, true, 256, JSON_THROW_ON_ERROR);
        } catch (JsonException $e) {
            throw new RuntimeException('settings.json JSON malformato: migrazione bloccata', 0, $e);
        }
    }
    $GLOBALS['_settings_read_sha'] = hash('sha256', $rawText);
    $from = iptm_settings_schema($raw);
    [$s, $log] = settings_migrate($raw);
    // persisti solo se c'era un file (o migrazione reale) e lo schema è cambiato / log non vuoto di migrazione
    $needWrite = is_file($f) && ($from < SETTINGS_SCHEMA || (!empty($log) && $from !== SETTINGS_SCHEMA));
    if (!$needWrite && !is_file($f) && $from === 0) {
        // nuovo install: non scrivere finché l'utente non salva
        $needWrite = false;
    }
    if ($persistMigration && $needWrite && !(function_exists('iptm_stage_journal_pending') && iptm_stage_journal_pending())) {
        $backupDir = DATA_DIR . '/backups';
        if (is_link($backupDir) || (!is_dir($backupDir) && !@mkdir($backupDir, 0700, true)) || !is_dir($backupDir))
            throw new RuntimeException('Migrazione bloccata: directory backup non sicura o non disponibile');
        if (is_link($f) || !is_file($f) || !is_readable($f))
            throw new RuntimeException('Migrazione bloccata: origine impostazioni non leggibile o simbolica');
        // Snapshot byte-for-byte, atomico, prima di qualsiasi conversione di schema.
        $legacyRaw = $rawText;
        if (!is_string($legacyRaw) || $legacyRaw === '')
            throw new RuntimeException('Migrazione bloccata: configurazione originale vuota o illeggibile');
        $backupPath = $backupDir . '/settings.migrate-' . date('Ymd-His') . '-' . bin2hex(random_bytes(4)) . '.json';
        if (!atomic_data_write($backupPath, $legacyRaw, 0600) ||
            !hash_equals(hash('sha256', $legacyRaw), hash_file('sha256', $backupPath)))
            throw new RuntimeException('Migrazione bloccata: backup originale assente o non verificato');
        $s['_migrated_at'] = date('c');
        $s['_migrated_from'] = $from;
        S_put($s); // same lock + atomic update as every other settings write
        if (function_exists('audit') && $from < SETTINGS_SCHEMA) {
            audit('settings_migrate ' . $from . '→' . SETTINGS_SCHEMA . ' ' . implode('; ', array_slice($log, 0, 8)));
        }
        // avviso one-shot in sessione
        if ($from < SETTINGS_SCHEMA && PHP_SAPI !== 'cli') {
            $_SESSION['settings_migrated'] = ['from' => $from, 'to' => SETTINGS_SCHEMA, 'log' => $log];
        }
    }
    return $s;
}
/** Rotazione conservativa: 10 backup automatici per tipologia. Le copie
 * manuali etichettate, settings.prev.json e i journal di ripristino non sono
 * soggetti a questa pulizia. Si toccano solo file regolari nel DATA_DIR locale. */
function iptm_rotate_backups(string $kind, int $keep = 10, ?string $fresh = null): int {
    if ($keep < 1 || $keep > 100 || !in_array($kind, ['settings', 'rules.v4', 'rules.v6', 'draft', 'draft6', 'settings-v6', 'live'], true)) return 0;
    $dir = DATA_DIR . '/backups';
    if (!is_dir($dir) || is_link($dir)) return 0;
    $files = [];
    foreach (scandir($dir) ?: [] as $name) {
        if ($kind === 'settings') $valid = (bool)preg_match('/^settings\.[A-Za-z0-9._-]+\.json$/D', $name);
        elseif (str_starts_with($kind, 'rules.v')) $valid = (bool)preg_match('/^' . preg_quote($kind, '/') . '\.\d{8}-\d{6}(?:-[a-fA-F0-9]{8})?$/D', $name);
        elseif ($kind === 'live') $valid = (bool)preg_match('/^live\.minimal-\d{8}-\d{6}\.rules$/D', $name);
        else $valid = (bool)preg_match('/^' . preg_quote($kind, '/') . '\.(?:minimal|reset)-\d{8}-\d{6}(?:-[a-f0-9]{8})?\.(?:json|rules)$/D', $name);
        if (!$valid) continue;
        $path = $dir . '/' . $name;
        if (!is_file($path) || is_link($path)) continue;
        $st = @lstat($path);
        if (!is_array($st)) continue;
        $files[] = ['path' => $path, 'name' => $name, 'mtime' => $st['mtime'], 'ino' => $st['ino'], 'fresh' => ($path === $fresh ? 1 : 0)];
    }
    usort($files, static fn($a, $b) => ($b['fresh'] <=> $a['fresh']) ?: (($b['mtime'] <=> $a['mtime']) ?: strcmp($b['name'], $a['name'])));
    $deleted = 0;
    foreach (array_slice($files, $keep) as $old) {
        clearstatcache(true, $old['path']);
        $st = @lstat($old['path']);
        if (!is_array($st) || $st['ino'] !== $old['ino'] || is_link($old['path']) || !is_file($old['path'])) continue;
        if (@unlink($old['path'])) $deleted++;
    }
    return $deleted;
}

/** Fail-closed snapshot before any destructive reset. All present files must
 * be copied successfully. Missing optional files are harmless, symlinks aren't. */
function iptm_backup_reset_files(array $mapping): void {
    $dir = DATA_DIR . '/backups';
    if (is_link($dir) || (!is_dir($dir) && !@mkdir($dir,0700,true)))
        throw new RuntimeException('Directory backup non sicura o non scrivibile: reset annullato.');
    foreach ($mapping as $src => $dest) {
        if (!preg_match('/^[A-Za-z0-9_.-]{1,90}$/D', $src.$dest))
            throw new RuntimeException('Nome backup non valido.');
        $source = DATA_DIR . '/' . $src;
        if (!file_exists($source) && !is_link($source)) continue;
        if (!is_file($source) || is_link($source))
            throw new RuntimeException('File originale non regolare: reset annullato.');
        $content = @file_get_contents($source);
        if (!is_string($content) || !atomic_data_write($dir . '/' . $dest,$content,0600))
            throw new RuntimeException('Backup reset incompleto: nessun dato verrà cancellato.');
    }
}

/** Elenco backup impostazioni (più recente prima). */
function settings_backup_list(int $max = 30): array {
    $dir = DATA_DIR . '/backups';
    if ($max === 0 || is_link($dir) || !is_dir($dir)) return [];
    $dated = $other = [];
    foreach (glob($dir . '/settings.*.json') ?: [] as $path) {
        $st = @lstat($path);
        if ($st === false || ($st['mode'] & 0170000) !== 0100000) continue;
        if (preg_match('/^settings\.[0-9]{8}-[0-9]{6}\.json$/D', basename($path))) {
            $dated[$path] = $st['mtime'];
        } else {
            $other[$path] = $st['mtime'];
        }
    }
    // PHP 8 stable sort: keep legacy timestamp names first on equal mtimes.
    $times = $dated + $other;
    arsort($times, SORT_NUMERIC);
    return array_keys(array_slice($times, 0, $max, true));
}

/** Copia settings.json in prev + archivio: la rotazione avviene dopo il commit. */
function settings_snapshot(string $reason = ''): ?string {
    $f = DATA_DIR . '/settings.json';
    try { $raw = iptm_read_local_state($f); } catch (Throwable $e) { return null; }
    if (!is_string($raw) || $raw === '') return null;
    $backupDir = DATA_DIR . '/backups';
    if (is_link($backupDir) || (!is_dir($backupDir) && !@mkdir($backupDir, 0700, true))) return null;
    // Archive name includes random bytes: two writes in the same second may not
    // replace each other's recovery point. Backups contain credentials (0600).
    $ts = date('Ymd-His');
    $tag = $reason !== '' ? substr((string)preg_replace('/[^a-z0-9_-]/i', '', $reason), 0, 32) : '';
    $suffix = bin2hex(random_bytes(5));
    $name = 'settings.' . $ts . ($tag !== '' ? '-' . $tag : '') . '-' . $suffix . '.json';
    $dest = $backupDir . '/' . $name;
    if (!atomic_data_write($dest, $raw, 0600)) return null;
    // One-step recovery remains stable for the existing UI; its failure does
    // not invalidate the independent timestamped snapshot above.
    if (!atomic_data_write(DATA_DIR . '/settings.prev.json', $raw, 0600))
        error_log('IPTM: copia settings.prev.json non aggiornata; snapshot indipendente disponibile');
    return $dest;
}

/** Ripristina impostazioni da un file di backup (path assoluto o basename in backups/). */
function settings_restore_from(string $path): array {
    $base = basename($path);
    if ($path === 'prev' || $base === 'settings.prev.json') {
        $file = DATA_DIR . '/settings.prev.json';
    } elseif ($base === $path || !str_contains($path, '/')) {
        $file = DATA_DIR . '/backups/' . $base;
    } else {
        $file = $path;
    }
    // sicurezza: solo dentro DATA_DIR
    $real = realpath($file);
    $root = realpath(DATA_DIR);
    if ($real === false || $root === false ||
        !str_starts_with($real, rtrim($root, '/') . '/') || !is_file($real)) {
        return ['ok' => false, 'msg' => 'Backup impostazioni non trovato.'];
    }
    $backupDir = realpath(DATA_DIR . '/backups');
    $isPrev = ($real === $root . '/settings.prev.json');
    $inBackups = ($backupDir !== false && str_starts_with($real, $backupDir . '/') &&
        preg_match('/^settings\.[A-Za-z0-9_-]+(?:\.[A-Za-z0-9_-]+)*\.json$/D', basename($real)));
    if (!$isPrev && !$inBackups) {
        return ['ok' => false, 'msg' => 'Nome file non valido per un backup impostazioni.'];
    }
    try {
        if (is_link($file)) throw new RuntimeException('Backup simbolico');
        $rawBackup = iptm_read_local_state($real);
        $object = json_decode($rawBackup ?? '', false, 256, JSON_THROW_ON_ERROR);
        if (!$object instanceof stdClass) throw new RuntimeException('Backup non è un oggetto');
        $j = json_decode($rawBackup, true, 256, JSON_THROW_ON_ERROR);
        if (!$j) throw new RuntimeException('Backup vuoto');
        [$s, $log] = settings_migrate($j);
    } catch (Throwable $e) { return ['ok'=>false, 'msg'=>'Backup non valido o schema non supportato. Nessuna modifica eseguita.']; }
    $s['settings_schema'] = SETTINGS_SCHEMA;
    $s['_restored_from'] = basename($real);
    $s['_restored_at'] = date('c');
    global $M,$rev;
    // Keep the model untouched until the candidate has been staged successfully.
    $candidate=isset($M)&&is_array($M)?$M:parse_rules(get_draft());
    try {
        $w=regen($candidate,$s);$newDraft=ser($candidate);
        iptm_stage_settings($s,$newDraft);
        $M=$candidate;$rev=hash('sha256',$newDraft);
    } catch(Throwable $e) {return ['ok'=>false,'msg'=>'Ripristino annullato: '.$e->getMessage()];}
    if (function_exists('audit')) audit('settings_rollback from=' . basename($real));
    return ['ok' => true, 'msg' => 'Impostazioni ripristinate da «' . basename($real) . '». Bozza aggiornata (non ancora applicata al kernel).'
        . ($w ? ' Avvisi: ' . implode('; ', $w) : ''), 'S' => $s];
}

function S_put(array $s, bool $initializeOnly=false) {
    // Do not regenerate a firewall bypass from a legacy toggle or app entry.
    $s['lan_tcp_accept'] = 0;
    $s['docker_accept'] = 0;
    $s['apps'] = array_values(array_diff((array)($s['apps'] ?? []), ['docker']));
    $s['settings_schema'] = SETTINGS_SCHEMA;
    $json = json_encode($s, JSON_PRETTY_PRINT | JSON_UNESCAPED_UNICODE);
    if (!is_string($json)) throw new RuntimeException('Impossibile serializzare le impostazioni');
    if (strlen($json)>2097152) throw new RuntimeException('Impostazioni oltre 2 MiB.');
    $f = DATA_DIR . '/settings.json';
    $lock = iptm_identity_lock(DATA_DIR . '/settings.lock');
    try {
        if(iptm_stage_journal_pending())throw new RuntimeException('Recuperare prima la transazione di configurazione.');
        $current=iptm_read_local_state($f);
        if ($current===null) iptm_check_missing_settings();
        elseif ($initializeOnly) throw new RuntimeException('Impostazioni già presenti. Ricaricare la pagina.');
        $prev = $current ?? '';
        $expected = $GLOBALS['_settings_read_sha'] ?? null;
        if ($expected !== null && !hash_equals($expected, hash('sha256', $prev))) {
            throw new RuntimeException('Conflitto: impostazioni modificate da un’altra richiesta. Ricarica la pagina.');
        }
        $snapshotPath = null;
        if ($prev !== '' && $prev !== $json && ($snapshotPath = settings_snapshot()) === null) {
            throw new RuntimeException('Backup impostazioni non riuscito: salvataggio annullato.');
        }
        $state=iptm_read_local_state(DATA_DIR.'/settings.state',64);
        if ($state!=="configured\n") {
            iptm_stage_commit_locked(['settings.json'=>$current,'settings.state'=>$state],
                ['settings.json'=>$json,'settings.state'=>"configured\n"]);
        } elseif (!atomic_data_write($f, $json, 0600)) throw new RuntimeException('Sostituzione atomica impostazioni fallita');
        iptm_rotate_backups('settings', 10, $snapshotPath); // dopo commit, preserva la nuova copia anche con timestamp uguale
        $GLOBALS['_settings_read_sha'] = hash('sha256', $json);
        $GLOBALS['_Sc'] = $s;
    } finally {
        flock($lock, LOCK_UN); fclose($lock);
    }
}
const CHAIN_RESERVED = ['ACCEPT', 'DROP', 'REJECT', 'RETURN', 'QUEUE', 'LOG', 'ULOG', 'NFLOG', 'NFQUEUE', 'DNAT', 'SNAT', 'MASQUERADE', 'REDIRECT', 'NETMAP', 'TCPMSS', 'TARPIT', 'SYNPROXY', 'CT', 'NOTRACK', 'MARK', 'CONNMARK', 'CLASSIFY', 'TOS', 'TTL', 'HL', 'DSCP', 'ECN', 'TRACE', 'TPROXY', 'AUDIT', 'CHECKSUM', 'SET', 'INPUT', 'FORWARD', 'OUTPUT', 'PREROUTING', 'POSTROUTING'];
/** Exact host exceptions, never a subnet or a packet-filter expression. */
function iptm_protocol_exception_hosts(string $raw,int $family): array {
    if(trim($raw)==='')return [];
    if(strlen($raw)>1024||substr_count($raw,',')>=16)throw new InvalidArgumentException('Massimo 16 indirizzi host per eccezione.');
    $flag=$family===4?FILTER_FLAG_IPV4:FILTER_FLAG_IPV6;$out=[];
    foreach(explode(',',$raw) as $item){
        $ip=trim($item);
        if(!filter_var($ip,FILTER_VALIDATE_IP,$flag))throw new InvalidArgumentException('Eccezione: indicare solo indirizzi IP host senza prefisso.');
        $packed=inet_pton($ip);$canonical=inet_ntop($packed);
        if(in_array($canonical,['0.0.0.0','::','127.0.0.1','::1'],true))throw new InvalidArgumentException('Eccezione: indirizzo non utilizzabile.');
        $out[$canonical]=$canonical;
    }
    return array_values($out);
}
function iptm_prefix_contains_host(string $net,string $ip): bool {
    [$base,$bits]=array_pad(explode('/',$net,2),2,null);
    $a=inet_pton($base);$b=inet_pton($ip);
    if($a===false||$b===false||strlen($a)!==strlen($b))return false;
    $len=strlen($a)*8;$bits=$bits===null?$len:(int)$bits;
    if($bits<0||$bits>$len)return false;
    $bytes=intdiv($bits,8);$rem=$bits%8;
    return substr($a,0,$bytes)===substr($b,0,$bytes)&&(!$rem||((ord($a[$bytes])^ord($b[$bytes]))&(0xff<<(8-$rem)))===0);
}
/** Compute disjoint CIDRs of a subnet minus exact host addresses. No ACCEPT,
 * no RETURN from FORWARD and no exception from independent MAC/IoT policy. */
function iptm_protocol_block_ranges(string $net,array $hosts): array {
    $selected=array_values(array_filter($hosts,fn($ip)=>iptm_prefix_contains_host($net,$ip)));
    if(!$selected)return [$net];
    [$base,$bits]=array_pad(explode('/',$net,2),2,null);
    $addr=inet_pton($base);$len=strlen($addr)*8;$bits=$bits===null?$len:(int)$bits;
    // Canonicalize network bits before splitting.
    for($i=$bits;$i<$len;$i++){$byte=intdiv($i,8);$addr[$byte]=chr(ord($addr[$byte])&~(1<<(7-$i%8)));}
    $ranges=[inet_ntop($addr).'/'.$bits];
    foreach($selected as $ip){
        $next=[];
        foreach($ranges as $range){
            if(!iptm_prefix_contains_host($range,$ip)){$next[]=$range;continue;}
            [$b,$n]=explode('/',$range,2);$part=inet_pton($b);
            for($i=(int)$n;$i<$len;$i++){
                $byte=intdiv($i,8);$bit=1<<(7-$i%8);$other=$part;$other[$byte]=chr(ord($other[$byte])|$bit);
                $upper=inet_ntop($other).'/'.($i+1);
                if(iptm_prefix_contains_host($upper,$ip)){$next[]=inet_ntop($part).'/'.($i+1);$part=$other;}
                else $next[]=$upper;
            }
        }
        $ranges=$next;
        if(count($ranges)>1024)throw new RuntimeException('Troppe regole per le eccezioni: ridurre gli indirizzi.');
    }
    return $ranges;
}
function iptm_protocol_scope_check(array $hosts,array $nets): void {
    foreach($hosts as $ip)if(!array_filter($nets,fn($net)=>iptm_prefix_contains_host($net,$ip)))
        throw new RuntimeException('Eccezione fuori dalle reti LAN configurate: '.$ip);
}
function iptm_protocol_v4_blocks(array $S,array $lan,string $id,bool $scoped=false): array {
    $hosts=iptm_protocol_exception_hosts((string)($S[$id.'_except4']??''),4);
    iptm_protocol_scope_check($hosts,$lan);
    $rules=[];
    foreach($lan as $net){
        $in=$scoped?iptm_ingress_for_source($net,$S):'';
        if($scoped&&$in===''&&array_filter($hosts,fn($ip)=>iptm_prefix_contains_host($net,$ip)))throw new RuntimeException('Eccezione '.$id.': ingresso non verificato per '.$net.'.');
        foreach(iptm_protocol_block_ranges($net,$hosts) as $src)foreach($id==='dot'?['tcp','udp']:['udp'] as $proto){
            $port=$id==='dot'?853:443;
            $verdict=($scoped&&$in==='')?'DROP':'REJECT --reject-with '.($proto==='tcp'?'tcp-reset':'icmp-port-unreachable');
            $rules[]='-A FORWARD'.($in!==''?' '.$in:'').' -s '.$src.' -p '.$proto.' --dport '.$port.' -j '.$verdict;
            if(count($rules)>2048)throw new RuntimeException('Troppe regole per le eccezioni '.$id.'.');
        }
    }
    if($lan&&!$rules)throw new RuntimeException('Le eccezioni eliminerebbero completamente il blocco '.$id.'. Disattivarlo esplicitamente se voluto.');
    return $rules;
}

function v_ok(string $t, string $v): bool {
    switch ($t) {
        case 'if': return $v === '' || (bool)preg_match('/^[A-Za-z0-9_.+-]{1,15}$/D', $v);
        case 'nets':
            if ($v === '') return true;
            foreach (explode(',', $v) as $n) { [$b, $m] = array_pad(explode('/', $n, 2), 2, '32'); if (!filter_var($b, FILTER_VALIDATE_IP, FILTER_FLAG_IPV4) || !preg_match('/^\d{1,2}$/D', $m) || (int)$m > 32) return false; }
            return true;
        case 'ip': return $v === '' || (bool)filter_var($v, FILTER_VALIDATE_IP, FILTER_FLAG_IPV4);
        case 'port': return $v === '' || (preg_match('/^[1-9]\d{0,4}$/D', $v) && (int)$v <= 65535);   // niente zeri iniziali: iptables li rifiuta ("080")
        case 'ports':
            if ($v === '') return true;
            $w = 0;   // multiport accetta al massimo 15 porte e un intervallo ne conta 2; niente zeri iniziali né intervalli a=b
            foreach (explode(',', $v) as $x) { if (!preg_match('/^([1-9]\d{0,4})(?::([1-9]\d{0,4}))?$/D', $x, $m)) return false; $a = (int)$m[1]; $b = isset($m[2]) ? (int)$m[2] : $a; if ($b > 65535 || $a > $b || (isset($m[2]) && $a === $b)) return false; $w += isset($m[2]) ? 2 : 1; }
            return $w <= 15;
        case 'lrate': return (bool)preg_match('/^[1-9]\d{0,4}\/(sec|min|hour|day)$/D', $v) && (substr($v, -4) !== '/sec' || (int)$v <= 10000);   // -m limit: max 10000/sec
        case 'rate': return (bool)preg_match('/^[1-9]\d{0,4}\/(sec|min|hour|day)$/D', $v);
        case 'name': return (bool)preg_match('/^[\p{L}\p{N} _.\-()\/:+,→]{0,40}$/uD', $v);
        case 'macs': return $v === '' || (bool)preg_match('/^([0-9a-f]{2}(:[0-9a-f]{2}){5})(,[0-9a-f]{2}(:[0-9a-f]{2}){5})*$/D', $v);
        case 'ifs': return $v === '' || (bool)preg_match('/^[A-Za-z0-9_.+-]{1,15}(,[A-Za-z0-9_.+-]{1,15})*$/D', $v);
        case 'lanmap': return iptm_lan_ingress_map_valid($v);
        case 'vpn_guard4': case 'vpn_guard6': try {iptm_vpn_guard_scopes($v,$t==='vpn_guard4'?4:6);return true;}catch(InvalidArgumentException $e){return false;}
        case 'dockerpublished4': try {iptm_docker_published_parse($v);return true;}catch(InvalidArgumentException $e){return false;}
        case 'wgcloud4': try {iptm707_cloud_parse($v);return true;}catch(InvalidArgumentException $e){return false;}
        case 'wgprofiles4': try {iptm_wg_profiles4_parse($v);return true;}catch(InvalidArgumentException $e){return false;}
        case 'hosts4': case 'hosts6': try {iptm_protocol_exception_hosts($v,$t==='hosts4'?4:6);return true;}catch(InvalidArgumentException $e){return false;}
        case 'chain': return $v === '' || (preg_match('/^[A-Za-z0-9_][A-Za-z0-9_.-]{0,27}$/D', $v) && !in_array($v, CHAIN_RESERVED, true));   // niente "-" iniziale né nomi di target/catene built-in
        case 'setlist': return (bool)preg_match('/^([A-Za-z0-9_.-]{1,31}(,[A-Za-z0-9_.-]{1,31})*)?$/D', $v);
        case 'setname': return (bool)preg_match('/^[A-Za-z0-9_.-]{1,31}$/D', $v);
        case 'prefix': return (bool)preg_match('/^[A-Za-z0-9 _:.\-]{0,28}$/D', $v);
        case 'ct': return $v === '' || (bool)preg_match('/^(NEW|ESTABLISHED|RELATED|INVALID|UNTRACKED)(,(NEW|ESTABLISHED|RELATED|INVALID|UNTRACKED))*$/D', $v);
        case 'cc': return $v === '' || (bool)preg_match('/^([A-Za-z]{2})(,[A-Za-z]{2})*$/D', $v);
        case 'dir': return in_array($v, ['in', 'out', 'both'], true);
        case 'time': return (bool)preg_match('/^(([01]\d|2[0-3]):[0-5]\d|24:00)$/D', $v);
    }
    return false;
}
/** Explicit IPv4 forwarding allow-list. No implicit broad ACCEPT or topology change. */
function iptm_policy_interface(string $name): bool {
    return $name !== 'lo' && preg_match('/^[A-Za-z0-9][A-Za-z0-9_.-]{0,14}$/D',$name)===1;
}
function iptm_vpn_networks(string $raw): array {
    if ($raw==='' || strlen($raw)>1024) return [];
    $items=explode(',',$raw); if(count($items)>32) return [];
    $result=[];
    foreach($items as $item) {
        if(!preg_match('~^([^/]+)(?:/([0-9]{1,2}))?$~D',$item,$m))return [];
        $ip=$m[1];$bits=isset($m[2])?(int)$m[2]:32;
        if(!filter_var($ip,FILTER_VALIDATE_IP,FILTER_FLAG_IPV4)||$bits<1||$bits>32||$ip==='0.0.0.0')return [];
        // Preserve valid original notation (including host bits) for existing rules.
        $result[$item]=$item;
    }
    return array_values($result);
}
/** Optional IPv4 per-peer permission ceilings. Enabled empty configuration denies new peer flows.
 * Syntax: IP|localTCP|localUDP|destinations|forwardTCP|forwardUDP|internet(0/1)|LAN-to-peer(0/1).
 * '-' denotes no ports/destinations. Never grants access itself. */
/** Optional Internet ceiling, preserving legacy eight-field profiles.
 * '-' denotes no ports; '*|*' is explicit legacy unrestricted Internet.
 * A ceiling never grants access; the ordinary firewall must authorize it. */
/** Strict profile port lists; split into kernel-compatible multiport groups. */
function iptm_wg_port_chunks(string $ports): array {
    if($ports==='')return [];
    if(strlen($ports)>255)throw new InvalidArgumentException('Profili VPN: lista porte troppo lunga.');
    if(v_ok('ports',$ports))return [$ports];
    $chunks=[];$chunk=[];$weight=0;$seen=[];
    foreach(explode(',',$ports) as $p){
        if($p===''||!v_ok('ports',$p)||isset($seen[$p]))throw new InvalidArgumentException('Profili VPN: porte non valide o duplicate.');
        $seen[$p]=true;$w=str_contains($p,':')?2:1;
        if($weight+$w>15){$chunks[]=implode(',',$chunk);$chunk=[];$weight=0;}
        $chunk[]=$p;$weight+=$w;
    }
    if($chunk)$chunks[]=implode(',',$chunk);
    return $chunks;
}
function iptm_wg_ports_valid(string $p): bool {try{iptm_wg_port_chunks($p);return true;}catch(InvalidArgumentException $e){return false;}}
function iptm_wg_internet_port_fields(array $parts,string $internet): array {
    if(count($parts)===8)return $internet==='1'?[null,null]:['',''];
    [$it,$iu]=array_slice($parts,8,2);
    if($it==='*'&&$iu==='*')return $internet==='1'?[null,null]:['',''];
    foreach(['it','iu'] as $k){
        if($$k==='-')$$k='';
        elseif($$k===''||!iptm_wg_ports_valid($$k))throw new InvalidArgumentException('VPN: porte Internet non valide.');
    }
    if($internet==='1'&&$it===''&&$iu==='')throw new InvalidArgumentException('VPN: specificare almeno una porta Internet o disattivare Internet.');
    return [$it,$iu];
}
function iptm_wg_internet_ceiling_rules(string $chain,string $src,string $wan,array $p): array {
    if($p['internet']!=='1')return [];
    if($p['it']===null&&$p['iu']===null)return ["-A $chain $src -o $wan -j RETURN"];
    $rules=[];
    foreach(['tcp'=>'it','udp'=>'iu'] as $proto=>$key)foreach(iptm_wg_port_chunks($p[$key]) as $chunk)
        $rules[]="-A $chain $src -o $wan -p $proto ".port_opt($chunk).' -j RETURN';
    return $rules;
}
/** Continuity gate: use HTTPS if the peer permits it, otherwise probe one
 * explicitly allowed port. Optional ports remain subject to global policy. */
function iptm_wg_internet_probe_ports(array $p): array {
    if($p['internet']!=='1')return [];
    if($p['it']===null&&$p['iu']===null)return [['tcp','443']];
    if($p['it']!==''){
        foreach(explode(',',$p['it']) as $part){[$lo,$hi]=array_pad(explode(':',$part,2),2,null);if((int)$lo<=443&&443<=(int)($hi??$lo))return [['tcp','443']];}
        return [['tcp',explode(':',explode(',',$p['it'])[0])[0]]];
    }
    return [['udp',explode(':',explode(',',$p['iu'])[0])[0]]];
}
function iptm_wg_profiles4_parse(string $raw): array {
    if($raw==='')return [];
    if(strlen($raw)>8192)throw new InvalidArgumentException('Profili VPN: dimensione eccessiva.');
    $rows=explode(';',$raw);if(count($rows)>32)throw new InvalidArgumentException('Profili VPN: massimo 32 peer.');
    $out=[];
    foreach($rows as $row){
        $parts=explode('|',$row);if(!in_array(count($parts),[8,10,11],true))throw new InvalidArgumentException('Profili VPN: servono 8, 10 o 11 campi per peer.');
        [$ip,$lt,$lu,$dest,$ft,$fu,$internet,$reverse]=$parts;
        if(!filter_var($ip,FILTER_VALIDATE_IP,FILTER_FLAG_IPV4)||$ip==='0.0.0.0'||isset($out[$ip])||!in_array($internet,['0','1'],true)||!in_array($reverse,['0','1'],true))throw new InvalidArgumentException('Profili VPN: IP host unico e flag 0/1 obbligatori.');
        foreach(['lt','lu','ft','fu'] as $k){if($$k==='-')$$k='';elseif($$k===''||!iptm_wg_ports_valid($$k))throw new InvalidArgumentException('Profili VPN: porte non valide.');}
        $nets=$dest==='-'?[]:iptm_vpn_networks($dest);
        if(($dest!=='-'&&!$nets)||count($nets)>8||((bool)$nets !== ($ft!==''||$fu!=='')))throw new InvalidArgumentException('Profili VPN: destinazioni e porte inoltrate coerenti, massimo 8 reti.');
        [$it,$iu]=iptm_wg_internet_port_fields($parts,$internet);
        $discovery=$parts[10]??'0';if(!in_array($discovery,['0','1'],true))throw new InvalidArgumentException('VPN: flag discovery non valido.');
        $out[$ip]=compact('lt','lu','nets','ft','fu','internet','reverse','it','iu','discovery');
    }return $out;
}
function iptm_wg_profiles4_enabled(array $S): bool {
    // Legacy nonempty profiles must never silently become inactive.
    return !empty($S['wg_profiles_enabled']) || !empty($S['wg_profiles4']);
}
/** Exclusive mode is explicitly selected, never inferred during an update. */
function iptm_wg_direct(array $S): bool { return !empty($S['wg_profiles_direct']) && iptm_wg_profiles4_enabled($S); }
function iptm_wg_clear_generic(array $S): array {
    if(!iptm_wg_direct($S))return $S;
    foreach(['wg_input','wg_lan','wg_internet','wg_lan_to_vpn','wg_dns'] as $k)$S[$k]=0;
    foreach(['wg_local_tcp','wg_local_udp','wg_fwd_nets','wg_fwd_tcp','wg_fwd_udp'] as $k)$S[$k]='';
    return $S;
}
/** Convert only verified ceiling passes to explicit, late per-host grants.
 * The original early DROP/RETURN guard remains in place. No grant is emitted
 * for UNTRACKED, private Internet exclusions or an unlisted peer. */
function iptm_wg_grants_from_guard(array $bodies,string $wg,string $prefix): array {
    $grants=['INPUT'=>[],'FORWARD'=>[]];
    foreach(['IN'=>['INPUT','-i '.$wg],'FW'=>['FORWARD','-i '.$wg],'TO'=>['FORWARD','-o '.$wg]] as $suffix=>[$base,$direction]){
        $chain=$prefix.$suffix;
        foreach($bodies[$chain]??[] as $line){
            $head='-A '.$chain.' ';
            if(!str_starts_with($line,$head)||!str_ends_with($line,' -j RETURN'))continue;
            $body=substr($line,strlen($head),-strlen(' -j RETURN'));
            // Published Docker tuples are checked in DOCKER-USER before Docker's own grant.
            if($suffix==='FW'&&str_contains($body,'--ctorigdstport ')&&preg_match('/ -o (?:docker|br-)\+ /D',$body))continue;
            if(!str_contains($body,'--ctstate NEW'))throw new RuntimeException('VPN: autorizzazione non limitata a NEW.');
            $grants[$base][]='-A '.$base.' '.$direction.' '.$body.' -j ACCEPT';
        }
    }
    return $grants;
}
function iptm_wg_direct_grants4(array $S): array {
    if(!iptm_wg_direct($S))return ['INPUT'=>[],'FORWARD'=>[]];
    $b=[];foreach(iptm_wg_profiles4_plan($S) as [$id,$chain,$rules])$b[$chain]=$rules;
    $grants=iptm_wg_grants_from_guard($b,$S['wg_if'],'IPTM-WGP-');
    if(!empty($S['ssh_acc'])){
        $ssh=(int)($S['ssh_acc_port']??22);$rows=[];
        foreach($grants['INPUT'] as $rule){
            if(preg_match('/^(.* -p tcp )(?:--dport |\-m multiport --dports )([0-9,:]+) -j ACCEPT$/D',$rule,$m)){
                [$ports]=iptm_input_port_partition($m[2],[$ssh]);
                foreach(iptm_wg_port_chunks(implode(',',$ports)) as $chunk)$rows[]=$m[1].port_opt($chunk).' -j ACCEPT';
            }else $rows[]=$rule;
        }
        $grants['INPUT']=$rows;
    }
    foreach(iptm_wg_profiles4_checked($S) as $p)if(($p['discovery']??'0')==='1'){
        [$iface,$net,$local]=iptm_wg_discovery_lan($S,$p);
        $grants['INPUT'][]="-A INPUT -i $iface -s $net -d $local/32 -p udp --dport 62090:62097 -m conntrack --ctstate NEW -j ACCEPT";
    }
    $grants['INPUT']=array_values(array_unique($grants['INPUT']));
    foreach(['semantic_wg_input4'=>'INPUT','semantic_wg_forward4'=>'FORWARD'] as $flag=>$chain)
        if(($S[$flag]??0)===1)$grants[$chain]=iptm_semantic_grant_plan($grants[$chain],$chain)['rules'];
    return $grants;
}
/** Discovery is a separate, explicit grant for one directly connected private LAN.
 * Do not interpret existing local UDP ports as permission to proxy discovery. */
function iptm_wg_discovery_lan(array $S,array $p): array {
    if(($p['discovery']??'0')!=='1')return [];
    if(!iptm_wg_direct($S)||$p['ft']!=='1:65535'||$p['fu']!=='1:65535')throw new InvalidArgumentException('Discovery VPN: richiede modalità esclusiva e LAN TCP/UDP completa.');
    $configured=iptm_vpn_networks((string)($S['lan_nets']??''));$known=sys_ifaces();$matches=[];
    foreach($p['nets'] as $net){
        if(!in_array($net,$configured,true)||!preg_match('~/(?:1[6-9]|2[0-9]|30)$~D',$net)||net_of($net)!==$net||!iptm_scope_within_lan($net,'10.0.0.0/8,172.16.0.0/12,192.168.0.0/16'))continue;
        $in=iptm_ingress_for_source($net,$S);if($in===''||$in==='-i '.$S['wg_if'])continue;
        $iface=substr($in,3);$blocked=false;
        foreach(['guest_nets','iso_nets','inactive_nets'] as $key)foreach(iptm_vpn_networks((string)($S[$key]??'')) as $other)if(iptm_scope_within_lan($net,$other)||iptm_scope_within_lan($other,$net))$blocked=true;
        if($blocked)continue;
        foreach((array)($known[$iface]??[]) as $address)if(preg_match('~^([0-9.]+)/[0-9]+$~D',$address,$m)&&net_of($address)===$net)$matches[$iface.'|'.$net.'|'.$m[1]]=[$iface,$net,$m[1]];
    }
    if(count($matches)!==1)throw new InvalidArgumentException('Discovery VPN: selezionare una sola LAN privata direttamente collegata, non isolata, con IP router univoco.');
    return array_values($matches)[0];
}
function iptm_wg_discovery_destinations(array $S): array {
    $dest=[['224.0.0.251',5353],['239.255.255.250',1900],['239.255.255.250',3702]];
    foreach((array)(sys_ifaces()[$S['wg_if']]??[]) as $cidr){$ip=explode('/',$cidr)[0];if(filter_var($ip,FILTER_VALIDATE_IP,FILTER_FLAG_IPV4))foreach([1900,3702,5353] as $port)$dest[]=[$ip,$port];}
    return $dest;
}
/** Explicit Internet exceptions: one peer, one globally routable IPv4 host,
 * one protocol and one port. No CIDR/wildcard/DNS auto-learning. */
function iptm707_cloud_parse(string $raw): array {
    if(trim($raw)==='')return [];
    if(strlen($raw)>8192)throw new InvalidArgumentException('VPN cloud: dimensione eccessiva.');
    $rows=preg_split('/[;\r\n]+/',trim($raw));if(count($rows)>64)throw new InvalidArgumentException('VPN cloud: massimo 64 eccezioni.');
    $out=[];
    foreach($rows as $row){
        $parts=array_map('trim',explode('|',$row));
        if(count($parts)!==4)throw new InvalidArgumentException('VPN cloud: formato peer|IP pubblico|tcp/udp|porta.');
        [$peer,$dst,$proto,$port]=$parts;
        $flags=FILTER_FLAG_IPV4|FILTER_FLAG_NO_PRIV_RANGE|FILTER_FLAG_NO_RES_RANGE;
        if(defined('FILTER_FLAG_GLOBAL_RANGE'))$flags|=constant('FILTER_FLAG_GLOBAL_RANGE');
        if(!filter_var($peer,FILTER_VALIDATE_IP,FILTER_FLAG_IPV4)||$peer==='0.0.0.0'||!filter_var($dst,FILTER_VALIDATE_IP,$flags)||!in_array($proto,['tcp','udp'],true)||!v_ok('port',$port)||$port==='')throw new InvalidArgumentException('VPN cloud: peer, IPv4 pubblico, protocollo o porta non validi.');
        foreach(['0.0.0.0/8','100.64.0.0/10','192.0.0.0/24','192.0.2.0/24','198.18.0.0/15','198.51.100.0/24','203.0.113.0/24','224.0.0.0/3'] as $net)if(iptm_scope_within_lan($dst,$net))throw new InvalidArgumentException('VPN cloud: destinazione speciale non ammessa.');
        $key=implode('|',$parts);if(isset($out[$key]))throw new InvalidArgumentException('VPN cloud: eccezione duplicata.');
        $out[$key]=[$peer,$dst,$proto,(int)$port];
    }
    return array_values($out);
}
function iptm707_cloud_checked(array $S,array $profiles): array {
    $raw=$S['wg_cloud4']??'';if(!is_string($raw))throw new InvalidArgumentException('VPN cloud: formato non valido.');
    $rows=iptm707_cloud_parse($raw);if(!$rows)return [];
    if(!iptm_wg_direct($S))throw new InvalidArgumentException('VPN cloud: richiede modalità esclusiva IPv4.');
    $nets=[];foreach(['lan_nets','wg_net','guest_nets','iso_nets','inactive_nets'] as $key)array_push($nets,...iptm_vpn_networks((string)($S[$key]??'')));
    foreach(sys_ifaces() as $addresses)foreach((array)$addresses as $address)if(v_ok('nets',(string)$address))$nets[]=net_of($address);
    foreach($rows as [$peer,$dst,$proto,$port]){
        if(($profiles[$peer]['internet']??'0')!=='1')throw new InvalidArgumentException('VPN cloud: peer non presente o Internet disattivato: '.$peer);
        foreach($nets as $net)if($net!==''&&iptm_scope_within_lan($dst,$net))throw new InvalidArgumentException('VPN cloud: destinazione locale o direttamente connessa non ammessa.');
    }
    return $rows;
}
function iptm_wg_profiles4_checked(array $S): array {
    if(!in_array($S['wg_profiles_direct']??0,[0,1,'0','1',false,true],true)||(!empty($S['wg_profiles_direct'])&&!iptm_wg_profiles4_enabled($S)))throw new InvalidArgumentException('VPN: modalità esclusiva richiede profili attivi.');
    $raw=$S['wg_profiles4']??'';if(!is_string($raw))throw new InvalidArgumentException('Profili VPN: valore non valido.');
    $profiles=iptm_wg_profiles4_parse($raw);iptm707_cloud_checked($S,$profiles);if(!iptm_wg_profiles4_enabled($S))return [];
    if(empty($S['wg_on'])||!iptm_wg_interface_valid($S)||empty($S['spi'])||empty($S['invalid']))throw new InvalidArgumentException('Profili VPN: richiedono WireGuard, SPI e filtro INVALID attivi.');
    $peerNets=iptm_vpn_networks((string)($S['wg_net']??''));$wg=$S['wg_if'];
    foreach($profiles as $ip=>$profile){
        $in=false;foreach($peerNets as $net){if(iptm_scope_within_lan($ip,str_contains($net,'/')?$net:$net.'/32'))$in=true;}
        if(!$in||iptm_ingress_for_source($ip,$S)!=='-i '.$wg)throw new InvalidArgumentException('Profili VPN: peer fuori da wg_net o ingresso non verificato: '.$ip);
        foreach($profile['nets'] as $net){$ingress=iptm_ingress_for_source($net,$S);if($ingress===''||$ingress==='-i '.$wg)throw new InvalidArgumentException('Profili VPN: destinazione inoltrata non LAN verificata: '.$net);}
        if(($profile['discovery']??'0')==='1')iptm_wg_discovery_lan($S,$profile);
        if($profile['internet']==='1'&&(!iptm_policy_interface((string)($S['wan_if']??''))||$S['wan_if']===$wg||!in_array($S['wan_if'],iptm_internet_egress_ifaces($S),true)))throw new InvalidArgumentException('Profili VPN: WAN Internet non valida.');
    }return $profiles;
}
/** A RETURN is only a pass through this ceiling, never an ACCEPT. NEW and
 * UNTRACKED are checked before SPI; established/related flows remain intact. */
function iptm_wg_profiles4_plan(array $S): array {
    $profiles=iptm_wg_profiles4_checked($S);if(!iptm_wg_profiles4_enabled($S))return [];
    $wg=$S['wg_if'];$wan=(string)$S['wan_if'];$ci='IPTM-WGP-IN';$cf='IPTM-WGP-FW';$cr='IPTM-WGP-TO';
    $in=[];$fw=[];$to=[];$localNets=array_values(array_unique(array_merge(['0.0.0.0/8','10.0.0.0/8','100.64.0.0/10','127.0.0.0/8','169.254.0.0/16','172.16.0.0/12','192.168.0.0/16','224.0.0.0/3'],iptm_vpn_networks((string)$S['lan_nets']),iptm_vpn_networks((string)$S['wg_net']),iptm_vpn_networks((string)($S['guest_nets']??'')),iptm_vpn_networks((string)($S['iso_nets']??'')))));
    $cloud=iptm707_cloud_checked($S,$profiles);
    foreach($profiles as $ip=>$p){
        $src="-s $ip/32 -m conntrack --ctstate NEW";
        // Same global policy, fast negative verdict before the peer ceiling.
        // Explicit exception hosts retain the ordinary peer permission checks.
        if(iptm_wg_direct($S))foreach(['dot'=>853,'quic'=>443] as $kind=>$port){
            if(empty($S[$kind.'_block'])||in_array($ip,iptm_protocol_exception_hosts((string)($S[$kind.'_except4']??''),4),true))continue;
            foreach($kind==='dot'?['tcp','udp']:['udp'] as $proto)
                $fw[]="-A $cf $src -p $proto --dport $port -j REJECT --reject-with ".($proto==='tcp'?'tcp-reset':'icmp-port-unreachable');
        }
        // A denied local DoT request should fail promptly. Preserve explicit
        // local services and exceptions; this is not a new local DNS policy.
        if(iptm_wg_direct($S)&&!empty($S['dot_block'])&&!in_array($ip,iptm_protocol_exception_hosts((string)($S['dot_except4']??''),4),true)){
            foreach(['tcp'=>'lt','udp'=>'lu'] as $proto=>$key)if(!iptm_port_list_contains($p[$key],853))
                $in[]="-A $ci $src -p $proto --dport 853 -j REJECT --reject-with ".($proto==='tcp'?'tcp-reset':'icmp-port-unreachable');
        }
        if(iptm_wg_direct($S)&&!empty($S['ssh_acc'])&&iptm_port_list_contains($p['lt'],(int)$S['ssh_acc_port']))
            $in[]="-A $ci $src -p tcp --dport {$S['ssh_acc_port']} ! --syn -j DROP";
        foreach(['tcp'=>'lt','udp'=>'lu'] as $proto=>$key)foreach(iptm_wg_port_chunks($p[$key]) as $chunk)$in[]="-A $ci $src -p $proto ".port_opt($chunk).' -j RETURN';
        if(($p['discovery']??'0')==='1')foreach(iptm_wg_discovery_destinations($S) as [$dest,$port])if(!iptm_port_list_contains($p['lu'],$port))$in[]="-A $ci $src -d $dest/32 -p udp --dport $port -j RETURN";
        foreach($p['nets'] as $net){$out=substr(iptm_ingress_for_source($net,$S),3);foreach(['tcp'=>'ft','udp'=>'fu'] as $proto=>$key)foreach(iptm_wg_port_chunks($p[$key]) as $chunk)$fw[]="-A $cf $src -o $out -d $net -p $proto ".port_opt($chunk).' -j RETURN';}
        // Docker DNAT is authorized only in the bridge-specific early gate; ordinary FORWARD stays fail-closed.
        if($p['internet']==='1'){
            foreach(iptm48_egress_exclusions($localNets) as $net)$fw[]="-A $cf -s $ip/32 -d $net -j DROP";
            // Exact host exceptions remain behind the private-network ceiling
            // and early DoT/QUIC denies. Late ACCEPTs are generated by the same
            // canonical path, after ordinary blacklists and egress controls.
            foreach($cloud as [$peer,$dst,$proto,$port])if($peer===$ip){
                $ports=$p[$proto==='tcp'?'it':'iu'];
                if($ports===null||iptm_port_list_contains($ports,$port))continue;
                $fw[]="-A $cf $src -o $wan -d $dst/32 -p $proto --dport $port -j RETURN";
            }
            array_push($fw,...iptm_wg_internet_ceiling_rules($cf,$src,$wan,$p));
        }
        if($p['reverse']==='1')foreach(iptm_vpn_networks((string)$S['lan_nets']) as $net){$ingress=iptm_ingress_for_source($net,$S);if($ingress!==''&&$ingress!=='-i '.$wg)$to[]="-A $cr $ingress -s $net -d $ip/32 -m conntrack --ctstate NEW -j RETURN";}
    }
    if(!empty($S['log_drop']))foreach([&$in,&$fw,&$to] as $idx=>&$rows){$chain=[$ci,$cf,$cr][$idx];$rows[]="-A $chain -m limit --limit 5/min --limit-burst 5 -j LOG --log-prefix \"IPTM-WG-DROP: \" --log-level 4";}unset($rows);
    $in[]="-A $ci -j DROP";$fw[]="-A $cf -j DROP";$to[]="-A $cr -j DROP";
    $plan=[
        ['wg-profile-in','INPUT',["-A INPUT -i $wg -m conntrack --ctstate NEW,UNTRACKED -j $ci"]],
        ['wg-profile-fw','FORWARD',["-A FORWARD -i $wg -m conntrack --ctstate NEW,UNTRACKED -j $cf","-A FORWARD -o $wg -m conntrack --ctstate NEW,UNTRACKED -j $cr"]],
        ['wg-profile-in-body',$ci,$in],['wg-profile-fw-body',$cf,$fw],['wg-profile-to-body',$cr,$to]
    ];
    // Docker can terminate FORWARD before the ordinary peer guard. Reuse its
    // ceilings in DOCKER-USER; RETURN never authorizes or bypasses CrowdSec.
    // No implicit access to a DNAT container address is added.
    if(iptm_wg_direct($S))$plan[]=['wg-profile-docker','DOCKER-USER',iptm_wg_docker_guard_rules($wg,$S)];
    return $plan;
}

/** Return true only for an explicitly selected port (including a range). */
function iptm_port_list_contains(string $ports,int $port): bool {
    foreach(explode(',',$ports) as $part){
        if(!preg_match('/^([0-9]{1,5})(?::([0-9]{1,5}))?$/D',$part,$m))continue;
        if((int)$m[1]<=$port&&$port<=(int)($m[2]??$m[1]))return true;
    }return false;
}
/** Local addresses actually bound to trusted LAN/VPN interfaces. Never use
 * the shared WAN address or a whole CIDR as an original destination grant. */
function iptm_docker_local_addresses(array $S): array {
    if(!function_exists('sys_ifaces'))return [];
    $out=[];$wg=(string)($S['wg_if']??'');
    foreach(sys_ifaces() as $iface=>$addresses){
        if(!is_string($iface)||!iptm_policy_interface($iface))continue;
        foreach((array)$addresses as $address){
            $ip=explode('/',(string)$address,2)[0];
            if(!filter_var($ip,FILTER_VALIDATE_IP,FILTER_FLAG_IPV4))continue;
            if($iface===$wg){
                if(empty($S['wg_on'])||!iptm_wg_interface_valid($S))continue;
                $connected=false;
                foreach(iptm_vpn_networks((string)($S['wg_net']??'')) as $peerNet)
                    if(iptm_scope_within_lan($peerNet,(string)$address)){$connected=true;break;}
                if(!$connected)continue;
            }
            elseif(!iptm_scope_within_lan($ip,(string)($S['lan_nets']??''))||iptm_ingress_for_source($ip,$S)!=='-i '.$iface)continue;
            $out[$ip]=$iface;
        }
    }
    if(count($out)>16)throw new RuntimeException('Docker: troppi indirizzi locali, ridurre la configurazione prima di applicare.');
    ksort($out,SORT_STRING);return $out;
}
function iptm_docker_port_returns(string $chain,string $scope,string $proto,string $ports,array $addresses,string $dest=''): array {
    if($ports==='')return [];
    $rules=[];
    foreach(iptm_wg_port_chunks($ports) as $chunk)foreach(explode(',',$chunk) as $port){
        // Never translate a general local range into an implicit Docker API grant.
        $parts=explode(':',$port);$lo=(int)$parts[0];$hi=(int)($parts[1]??$parts[0]);
        $ranges=[[$lo,$hi]];
        if($proto==='tcp'&&$lo<=2376&&$hi>=2375){$ranges=[];if($lo<2375)$ranges[]=[$lo,2374];if($hi>2376)$ranges[]=[2377,$hi];}
        foreach($ranges as [$a,$b])foreach($addresses as $ip=>$iface){
            if($dest!==''&&!iptm_scope_within_lan($ip,str_contains($dest,'/')?$dest:$dest.'/32'))continue;
            $range=$a===$b?(string)$a:$a.':'.$b;
            $rules[]="-A $chain $scope -p $proto -m conntrack --ctstate NEW --ctdir ORIGINAL --ctorigdst $ip/32 --ctorigdstport $range -m conntrack --ctstate DNAT -j RETURN";
            if(count($rules)>2048)throw new RuntimeException('Docker: troppe autorizzazioni per le porte pubblicate.');
        }
    }
    return array_values(array_unique($rules));
}
/** Dedicated host-published service grants. Legacy is explicit and unchanged on upgrade.
 * Rows: peer IPv4 or exact verified LAN CIDR | TCP | UDP. Empty list denies new external bridge connections. */
function iptm_docker_published_parse(string $raw): array {
    if($raw==='inherit'||$raw==='')return [];
    if(strlen($raw)>8192)throw new InvalidArgumentException('Docker: elenco troppo lungo.');
    $result=[];
    foreach(preg_split('/[;\r\n]+/',trim($raw),-1,PREG_SPLIT_NO_EMPTY) as $row){
        $parts=array_map('trim',explode('|',$row));
        if(count($parts)!==3)throw new InvalidArgumentException('Docker: usare sorgente|TCP|UDP.');
        [$source,$tcp,$udp]=$parts;
        if(!preg_match('~^([0-9.]+)(?:/([0-9]{1,2}))?$~D',$source,$m)||!filter_var($m[1],FILTER_VALIDATE_IP,FILTER_FLAG_IPV4)||isset($m[2])&&((int)$m[2]<1||(int)$m[2]>32)||isset($result[$source]))throw new InvalidArgumentException('Docker: sorgente non valida o duplicata.');
        foreach([&$tcp,&$udp] as &$ports){if($ports==='-')$ports='';iptm_wg_port_chunks($ports);}unset($ports);
        if($tcp===''&&$udp==='')throw new InvalidArgumentException('Docker: rimuovere le righe senza porte.');
        $result[$source]=['tcp'=>$tcp,'udp'=>$udp];
        if(count($result)>64)throw new InvalidArgumentException('Docker: massimo 64 sorgenti.');
    }
    return $result;
}
/** Merge an already validated port list to equivalent disjoint intervals.
 * Original DNAT tuple, source and destination constraints remain unchanged. */
function iptm709_docker_intervals(string $ports): string {
    if($ports==='')return '';
    iptm_wg_port_chunks($ports);$ranges=[];
    foreach(explode(',',$ports) as $part){$b=explode(':',$part);$ranges[]=[(int)$b[0],(int)($b[1]??$b[0])];}
    usort($ranges,fn($a,$b)=>$a[0]<=>$b[0]?:$a[1]<=>$b[1]);$merged=[];
    foreach($ranges as [$lo,$hi]){$i=count($merged)-1;if($i>=0&&$lo<=$merged[$i][1]+1)$merged[$i][1]=max($merged[$i][1],$hi);else $merged[]=[$lo,$hi];}
    return implode(',',array_map(fn($r)=>$r[0]===$r[1]?(string)$r[0]:$r[0].':'.$r[1],$merged));
}
function iptm_docker_published_rules(array $S,string $chain): array {
    $raw=$S['docker_published4']??'inherit';
    if(!is_string($raw))throw new InvalidArgumentException('Docker: configurazione non valida.');
    if($raw==='inherit')return [];
    $profiles=iptm_wg_direct($S)?iptm_wg_profiles4_checked($S):[];
    $addresses=iptm_docker_local_addresses($S);$rules=[];$wg=(string)($S['wg_if']??'');
    foreach(iptm_docker_published_parse($raw) as $source=>$ports){
        if(isset($profiles[$source])){$scope="-i $wg -s $source/32";$local=$addresses;}
        else{
            $ingress=iptm_ingress_for_source($source,$S);
            if(!str_contains($source,'/')||net_of($source)!==$source||!in_array($source,iptm_vpn_networks((string)($S['lan_nets']??'')),true)||$ingress===''||$ingress==="-i $wg")throw new InvalidArgumentException('Docker: sorgente non corrisponde a un peer esclusivo o a una LAN verificata: '.$source);
            $scope="$ingress -s $source";$local=array_filter($addresses,fn($iface)=>$iface!==$wg);
        }
        foreach($ports as $proto=>$list){$compact=iptm709_docker_intervals($list);array_push($rules,...iptm_docker_port_returns($chain,$scope,$proto,strlen($compact)<=255?$compact:$list,$local));}
    }
    return array_values(array_unique($rules));
}
function iptm_docker_peer_returns(array $S,string $ip,array $p,string $chain): array {
    $addresses=iptm_docker_local_addresses($S);$rules=[];
    foreach(['tcp'=>'lt','udp'=>'lu'] as $proto=>$key)array_push($rules,...iptm_docker_port_returns($chain,"-s $ip/32",$proto,$p[$key],$addresses));
    return $rules;
}
/** Factor consecutive MAC DROP runs into compiler-owned deny-only groups.
 * No set dependency and no change of predicate order for a matching MAC. */
function iptm_docker_compact_mac(array $rules,bool $forSet=false): array {
    $out=[];$groups=[];$i=0;$n=count($rules);
    while($i<$n){
        $start=$i;$by=[];
        while($i<$n&&preg_match('/^-A IPTM-DKR-PRE -m mac --mac-source ((?:[0-9a-f]{2}:){5}[0-9a-f]{2})(.*?) -j DROP$/D',$rules[$i],$m)){
            $by[$m[1]][]=$m[2];$i++;
        }
        if($i===$start){$out[]=$rules[$i++];continue;}
        // Different per-MAC predicates are kept separate; all are terminal DROP only.
        $buckets=[];foreach($by as $mac=>$tails){$tails=array_values(array_unique($tails));$key=json_encode($tails);$buckets[$key]['tails']=$tails;$buckets[$key]['macs'][]=$mac;}
        foreach($buckets as $group){$tails=$group['tails'];$macs=$group['macs'];
            if(count($macs)<2||(!$forSet&&count($macs)*count($tails)<=count($macs)+count($tails))){foreach($macs as $mac)foreach($tails as $tail)$out[]="-A IPTM-DKR-PRE -m mac --mac-source $mac$tail -j DROP";continue;}
            $chain='IPTM-DKR-M'.substr(hash('sha256',json_encode([$tails,$macs])),0,12);
            foreach($macs as $mac)$out[]="-A IPTM-DKR-PRE -m mac --mac-source $mac -j $chain";
            $groups[$chain]=array_map(fn($tail)=>"-A $chain$tail -j DROP",$tails);
        }
    }
    return [$out,$groups];
}

/** Guard standard Docker bridges before Docker may issue a terminal ACCEPT.
 * Uses only explicit, verified LAN service grants and exclusive peer ports.
 * No destination is inferred from Internet or generic LAN forwarding grants.
 * Other container network drivers require separate policy; no new daemon. */
function iptm_docker_bridge_patterns(array $S): array {
    $raw=$S['docker_extra_bridges4']??'';
    if(!is_string($raw)||strlen($raw)>512)throw new InvalidArgumentException('Docker: elenco bridge non valido.');
    $patterns=['docker+','br-+'];if($raw==='')return $patterns;
    $reserved=array_unique(array_merge(['lo',(string)($S['wg_if']??''),(string)($S['lan_if']??''),(string)($S['wan_if']??'')],array_keys(iptm_trusted_ingress_interfaces($S)),iptm_internet_egress_ifaces($S),explode(',',(string)($S['external_ifs']??''))));
    foreach(explode(',',$raw) as $name){
        if(!preg_match('/^[A-Za-z0-9][A-Za-z0-9_.-]{0,14}$/D',$name)||in_array($name,$reserved,true))throw new InvalidArgumentException('Docker: bridge in conflitto con interfacce fidate o non valido: '.$name);
        if(str_starts_with($name,'docker')||str_starts_with($name,'br-'))continue;
        if(!is_dir('/sys/class/net/'.$name.'/bridge'))throw new InvalidArgumentException('Docker: bridge aggiuntivo non presente come bridge Linux: '.$name);
        $patterns[]=$name;
    }
    return array_values(array_unique($patterns));
}
/** Explicit opt-in local resolver access, restricted to configured bridge subnets.
 * Docker's own embedded DNS and host OUTPUT are outside this routed guard. */
function iptm705_docker_dns_local(array $S): array {
    if(empty($S['docker_dns_guard4']))return [];
    $ip=(string)($S['dns_ip']??'');$local=iptm_docker_local_addresses($S);
    if(empty($S['dns_redirect'])||!isset($local[$ip])||$local[$ip]===($S['wg_if']??'')||!iptm_internet_egress_ifaces($S))
        throw new RuntimeException('DNS Docker: richiede un resolver IPv4 locale LAN verificato e uscita Internet configurata.');
    $nets=iptm_vpn_networks((string)($S['docker_nets']??''));
    if(!$nets)throw new RuntimeException('DNS Docker: definire le reti dei container.');
    $rules=[];
    foreach(iptm_docker_bridge_patterns($S) as $bridge)foreach($nets as $net)foreach(['tcp','udp'] as $proto)
        $rules[]="-A INPUT -i $bridge -s $net -d $ip/32 -p $proto --dport 53 -m conntrack --ctstate NEW -j ACCEPT";
    if(count($rules)>128)throw new RuntimeException('DNS Docker: troppe reti o bridge.');
    return $rules;
}
function iptm_docker_policy_sections(array $S,array $sections): array {
    if(empty($S['final_drop'])&&!iptm_wg_direct($S)){if(($S['docker_published4']??'inherit')!=='inherit'||!empty($S['docker_extra_bridges4'])||!empty($S['docker_dns_guard4']))throw new InvalidArgumentException('Docker: la policy separata o i bridge aggiuntivi richiedono final_drop o VPN esclusiva.');return [];}
    $pre='IPTM-DKR-PRE';$in='IPTM-DKR-IN';$hooks=[];$checks=[];$grants=[];$addresses=iptm_docker_local_addresses($S);$localDeny=false;
    $bridges=iptm_docker_bridge_patterns($S);$dedicated=($S['docker_published4']??'inherit')!=='inherit';
    foreach($bridges as $bridge){
        foreach(['i','o'] as $dir)$hooks[]="-A DOCKER-USER -$dir $bridge -j $pre";
        $hooks[]="-A DOCKER-USER -o $bridge -m conntrack --ctstate NEW,UNTRACKED -j $in";
    }
    // Mirror known restrictions, never a generic ACCEPT, into a bridge-only preflight.
    $safeIds=['inactive-forward','invalid-forward','antispoof-core-forward','antispoof-forward','wan-rfc1918-forward','spoof-forward','bogon-forward','mac-forward','mac-only','quarantine-hook','wg-egress-guard','time-gate4','bl-jump-fw','bl-jump-fw-d','manual-fw','cs-set-fw','dot','quic','isolate','guest-fw','egress','svc-deny-fwd','svc-revoke-fwd'];
    $jumpTargets=['IPTM-BL','IPTM-BLD','IPTM-EGRESS','IPTM-GUEST-FW'];
    $dropTarget=(string)($S['drop_chain']??'');
    $checks[]="-A $pre -m conntrack --ctstate INVALID -j DROP";
    foreach($sections as $section){
        if($section['t']!=='filter')continue;
        $id=$section['id'];$c=$section['c'];
        if($c==='INPUT'&&$section['rules']&&(preg_match('/^(?:svc-(?:deny|revoke)-in-|time-gate-local-input|cust-)/D',$id)))$localDeny=true;
        if($c==='FORWARD'&&(in_array($id,$safeIds,true)||preg_match('/^iot-(?:[0-9a-f]{12}|g[1-9][0-9]*)$/D',$id))){
            foreach($section['rules'] as $rule){
                // DKR-PRE is entered only on a bridge path. An egress jump
                // constrained to two exact non-bridge interfaces cannot match.
                if($id==='egress'&&preg_match('/^-A FORWARD -i ([A-Za-z0-9_.-]+) -s \S+ -o ([A-Za-z0-9_.-]+) -j IPTM-EGRESS$/D',$rule,$interfaces)){
                    $isBridge=static function(string $iface)use($bridges):bool{foreach($bridges as $pattern)if(str_ends_with($pattern,'+')?str_starts_with($iface,substr($pattern,0,-1)):$iface===$pattern)return true;return false;};
                    if(!$isBridge($interfaces[1])&&!$isBridge($interfaces[2]))continue;
                }
                if(!preg_match('/^-A FORWARD(?: (.*?))? -j ([A-Za-z0-9_.:-]+)(?: (.*))?$/D',$rule,$m))continue;
                $target=$m[2];
                if(!in_array($target,['DROP','REJECT',...$jumpTargets],true)&&!($dropTarget!==''&&$target===$dropTarget&& !empty($S['logdrop_on'])))continue;
                $checks[]='-A '.$pre.($m[1]!==''?' '.$m[1]:'').' -j '.$target.(isset($m[3])?' '.$m[3]:'');
            }
        }
        // Pure LAN service grants only. Translate to the original destination tuple.
        if(!$dedicated&&$c==='INPUT'&&in_array($id,['apps','svc-in-a','svc-in-b'],true))foreach($section['rules'] as $rule){
            $g=iptm47_service_grant($rule);if($g===null||!$g['ports']||$g['p']===''||$g['i']===($S['wg_if']??''))continue;
            if(!iptm_scope_within_lan($g['s'],(string)($S['lan_nets']??''))||iptm_ingress_for_source($g['s'],$S)!=='-i '.$g['i'])continue;
            $local=array_filter($addresses,fn($iface)=>$iface!==($S['wg_if']??''));
            array_push($grants,...iptm_docker_port_returns($in,'-i '.$g['i'].' -s '.$g['s'],$g['p'],implode(',',$g['ports']),$local,$g['d']));
        }
    }
    // A LAN-isolated or forwarding-isolated IoT device must not reach host-published containers.
    foreach((array)($S['iot_policies']??[]) as $mac=>$flags)if(is_string($mac)&&preg_match('/^(?:[0-9a-f]{2}:){5}[0-9a-f]{2}$/D',$mac)&&is_array($flags)&&array_intersect(['lan','forward'],$flags))
        $checks[]="-A $pre -m mac --mac-source $mac -m conntrack --ctdir ORIGINAL -m conntrack --ctstate DNAT -j DROP";
    // Reuse global egress restrictions for connections initiated by containers.
    // Do not block replies to allowed published services (ctdir REPLY).
    foreach($bridges as $bridge)foreach(iptm_internet_egress_ifaces($S) as $wan){
        $scope="-i $bridge -o $wan -m conntrack --ctdir ORIGINAL";
        if(!empty($S['docker_dns_guard4']))foreach(['tcp','udp'] as $proto)$checks[]="-A $pre $scope -p $proto --dport 53 -j REJECT --reject-with ".($proto==='tcp'?'tcp-reset':'icmp-port-unreachable');
        if(in_array('dot',array_column($sections,'id'),true))foreach(['tcp','udp'] as $proto)$checks[]="-A $pre $scope -p $proto --dport 853 -j REJECT --reject-with ".($proto==='tcp'?'tcp-reset':'icmp-port-unreachable');
        if(in_array('quic',array_column($sections,'id'),true))$checks[]="-A $pre $scope -p udp --dport 443 -j REJECT --reject-with icmp-port-unreachable";
        if(in_array('egress',array_column($sections,'id'),true))$checks[]="-A $pre $scope -j IPTM-EGRESS";
    }
    [$checks,$macGroups]=iptm_docker_compact_mac($checks,!empty($S['iot_ipset_mac'])||!empty($S['_iptm47_compact_for_set']));
    // Bridge-to-bridge traffic remains subject to Docker's own isolation.
    $body=["-A $in -m conntrack --ctstate UNTRACKED -j DROP"];
    foreach($bridges as $bridge)$body[]="-A $in -i $bridge -j RETURN";
    if(!$localDeny&&!$dedicated&&iptm_wg_direct($S))foreach(iptm_wg_profiles4_checked($S) as $ip=>$p)foreach(iptm_docker_peer_returns($S,$ip,$p,$in) as $rule)$body[]=str_replace("-A $in -s ","-A $in -i {$S['wg_if']} -s ",$rule);
    if(!$localDeny)array_push($body,...($dedicated?iptm_docker_published_rules($S,$in):$grants));
    elseif($dedicated)iptm_docker_published_rules($S,$in); // validate even while grants are suspended
    if(!empty($S['log_drop']))$body[]="-A $in -m limit --limit 5/min --limit-burst 5 -j LOG --log-prefix \"IPTM-DKR-DROP: \" --log-level 4";
    $body[]="-A $in -j DROP";
    if(count($body)+count($checks)+array_sum(array_map('count',$macGroups))>3000)throw new RuntimeException('Docker: piano protezioni oltre il limite; bozza precedente conservata.');
    $result=[
        ['id'=>'docker-policy-hooks','title'=>'Docker: protezioni prima dei permessi runtime','t'=>'filter','c'=>'DOCKER-USER','an'=>'top','pr'=>-100,'rules'=>array_values(array_unique($hooks))],
        ['id'=>'docker-policy-pre','title'=>'Docker: controlli di sicurezza per bridge','t'=>'filter','c'=>$pre,'an'=>'top','pr'=>0,'rules'=>array_values(array_unique($checks))],
        ['id'=>'docker-policy-in','title'=>'Docker: porte pubblicate e sorgenti autorizzate','t'=>'filter','c'=>$in,'an'=>'top','pr'=>0,'rules'=>array_values(array_unique($body))],
    ];
    if(iptm_wg_direct($S))$result[]=['id'=>'docker-policy-wg','title'=>'Docker: selezione percorso VPN','t'=>'filter','c'=>'IPTM-DKR-WG','an'=>'top','pr'=>0,'rules'=>iptm_docker_wg_dispatch($S)];
    foreach($macGroups as $chain=>$rules)$result[]=['id'=>'docker-policy-mac-'.substr($chain,10),'title'=>'Docker: gruppo IoT condiviso','t'=>'filter','c'=>$chain,'an'=>'top','pr'=>0,'rules'=>$rules];
    return $result;
}
/** Validate the reserved Docker guard and ordering of runtime entry hooks. */
function iptm_docker_policy_integrity(string $text,array $S): string {
    if(empty($S['final_drop'])&&!iptm_wg_direct($S))return '';
    try{
        [$sections]=gen_sections($S);$expected=[];
        foreach($sections as $s)if(str_starts_with($s['id'],'docker-policy-'))$expected[$s['c']]=$s['rules'];
        if(!empty($S['iot_ipset_mac'])){
            [$clean,$plan]=iptm_mac_opt_canonical($S);$canonical=iptm46_index(ser($clean))['filter'];
            $expected['IPTM-DKR-PRE']=$canonical['IPTM-DKR-PRE']['rules']??[];
        }
        $filter=iptm46_index($text)['filter'];
        if(!empty($S['docker_dns_guard4'])){
            $actualInput=$filter['INPUT']['rules']??[];$localRules=iptm705_docker_dns_local($S);
            foreach($localRules as $rule)if(count(array_keys($actualInput,$rule,true))!==1)throw new RuntimeException('accesso DNS Docker assente o duplicato');
            $cleanDns=parse_rules(zero_skeleton());regen($cleanDns,$S);
            $canonical=iptm46_index(ser($cleanDns))['filter']['INPUT']['rules']??[];
            foreach($localRules as $rule){
                $idx=array_search($rule,$actualInput,true);$ci=array_search($rule,$canonical,true);
                if($idx===false||$ci===false)throw new RuntimeException('accesso DNS Docker non verificabile');
                $prefix=array_slice($actualInput,0,$idx);
                foreach(array_slice($canonical,0,$ci) as $before)
                    if(!preg_match('/ -j (?:ACCEPT|LOG|NFLOG|RETURN)(?: |$)/',$before)&&!in_array($before,$prefix,true))throw new RuntimeException('precedenza protezioni DNS Docker');
            }
        }
        foreach($expected as $c=>$rules)if($c!=='DOCKER-USER'&&(($filter[$c]['rules']??[])!==$rules||($filter[$c]['policy']??'')!=='-'))throw new RuntimeException('contenuto '.$c);
        // Ingress chain assumes the bridge output matcher in the only allowed callers.
        foreach($filter as $chain=>$data)foreach($data['rules'] as $rule){
            if(preg_match('/(?: -j | -g | --jump | --goto )(IPTM-DKR-[A-Za-z0-9-]+)(?: |$)/D',$rule,$m)){
                $target=$m[1];$allowed=$expected[$chain]??[];
                if($chain==='DOCKER-USER'&&$target==='IPTM-DKR-WG'&&iptm_wg_direct($S))$allowed=array_merge($allowed,iptm_wg_docker_guard_rules($S['wg_if'],$S));
                if(!in_array($rule,$allowed,true))throw new RuntimeException('riferimento esterno a '.$target);
            }
        }
        $actual=$filter['DOCKER-USER']['rules']??[];$hooks=$expected['DOCKER-USER']??[];
        // A CrowdSec jump is allowed to precede the guard only if deny-only.
        while($actual&&preg_match('/^-A DOCKER-USER -j (CROWDSEC[A-Za-z0-9_.:-]*)$/D',$actual[0],$m)&&iptm_antispoof_deny_chain($m[1],$filter))array_shift($actual);
        if(!$hooks||array_slice($actual,0,count($hooks))!==$hooks)throw new RuntimeException('precedenza DOCKER-USER');
        foreach($hooks as $hook)if(count(array_keys($actual,$hook,true))!==1)throw new RuntimeException('salto Docker duplicato');
        $forward=$filter['FORWARD']['rules']??[];$seen=false;
        foreach($forward as $rule){
            if($rule==='-A FORWARD -j DOCKER-USER')$seen=true;
            elseif(preg_match('/(?: -j | -g )DOCKER(?:-[A-Z0-9-]+)?(?: |$)/D',$rule)&&!$seen)throw new RuntimeException('Docker prima di DOCKER-USER');
        }
        return '';
    }catch(Throwable $e){return 'Docker: bozza non verificabile ('.$e->getMessage().'). Rigenerare e conservare runtime. Nessuna applicazione.';}
}

/** Only a verified shared physical uplink may skip the early peer scan.
 * Standard Docker bridge traffic is already checked by IPTM-DKR-IN. All other
 * interfaces retain the original ceiling, and FORWARD retains its own guard. */
function iptm_docker_shared_physical(array $S): string {
    $wan=(string)($S['wan_if']??'');
    if(!iptm_is_shared_wan($S)||!iptm_policy_interface($wan)||!preg_match('/^(?:bond[0-9]+|eth[0-9]+|en[a-z0-9]+)$/D',$wan)||!isset(sys_ifaces()[$wan]))return '';
    if(iptm_internet_egress_ifaces($S)!==[$wan])return '';
    foreach(iptm_vpn_networks((string)($S['lan_nets']??'')) as $net){
        $i=iptm_ingress_for_source($net,$S);
        if($i!==''&&$i!=='-i '.$wan&&$i!=='-i '.($S['wg_if']??''))return '';
    }
    return $wan;
}
function iptm_wg_docker_guard_rules(string $wg,array $S): array {
    $wan=iptm_docker_shared_physical($S);
    return [
        "-A DOCKER-USER -i $wg -m conntrack --ctstate INVALID -j DROP",
        "-A DOCKER-USER -o $wg -m conntrack --ctstate INVALID -j DROP",
        "-A DOCKER-USER -i $wg -m conntrack --ctstate NEW,UNTRACKED -j IPTM-DKR-WG",
        "-A DOCKER-USER -o $wg".($wan!==''?" ! -i $wan":'')." -m conntrack --ctstate NEW,UNTRACKED -j IPTM-WGP-TO"
    ];
}
function iptm_docker_wg_dispatch(array $S): array {
    $rules=[];foreach(iptm_docker_bridge_patterns($S) as $bridge)$rules[]='-A IPTM-DKR-WG -o '.$bridge.' -j RETURN';
    $wan=iptm_docker_shared_physical($S);
    if($wan!=='')$rules[]="-A IPTM-DKR-WG -o $wan -j RETURN";
    $rules[]='-A IPTM-DKR-WG -j IPTM-WGP-FW';
    return $rules;
}

/** The VPN must not alias a configured physical or external ingress. */
function iptm_wg_interface_valid(array $S): bool {
    $iface=(string)($S['wg_if']??'');
    return iptm_policy_interface($iface)
        && $iface!==(string)($S['wan_if']??'') && $iface!==(string)($S['lan_if']??'')
        && !in_array($iface,explode(',',(string)($S['external_ifs']??'')),true);
}
/** DNS target: an explicit IPv4 resolver on this router or a verified trusted LAN. */
function iptm_wg_dns_target(array $S): array {
    $ip=trim((string)($S['wg_dns_ip']??''));
    if($ip==='') $ip=trim((string)($S['dns_ip']??''));
    $wg=(string)($S['wg_if']??'');
    if(!filter_var($ip,FILTER_VALIDATE_IP,FILTER_FLAG_IPV4)||!iptm_wg_interface_valid($S))return [];
    $first=(int)explode('.',$ip)[0];
    if($first===0||$first===127||$first>=224||iptm_scope_within_lan($ip,'169.254.0.0/16'))return [];
    if(!empty($S['guest_on'])&&iptm_scope_within_lan($ip,(string)($S['guest_nets']??'')))return [];
    $lan=iptm_trusted_lan_nets((string)($S['lan_nets']??''));
    $ingress=iptm_scope_within_lan($ip,$lan)?iptm_ingress_for_source($ip,$S):'';
    $out=str_starts_with($ingress,'-i ')?substr($ingress,3):'';
    $known=sys_ifaces();
    $owners=[];
    foreach($known as $iface=>$addresses)foreach((array)$addresses as $addr){
        if(explode('/',(string)$addr)[0]===$ip)$owners[$iface]=true;
    }
    if($owners){
        if(count($owners)!==1)return [];
        $iface=array_key_first($owners);
        return ($iface===$wg||($out!==''&&$iface===$out&&$out!==$wg)) ? ['ip'=>$ip,'local'=>true,'out'=>''] : [];
    }
    if($out!==''&&$out!==$wg&&iptm_policy_interface($out))return ['ip'=>$ip,'local'=>false,'out'=>$out];
    return [];
}
function iptm_wg_dns_rules(array $S): array {
    if(empty($S['wg_on'])||empty($S['wg_dns']))return [];
    $target=iptm_wg_dns_target($S);$sources=iptm_vpn_networks((string)($S['wg_net']??''));
    if(!$target||!$sources)return [];
    $wg=$S['wg_if'];$ip=$target['ip'];$rules=[];
    foreach($sources as $src)foreach(['tcp','udp'] as $proto){
        if($target['local'])$rules[]="-A INPUT -i $wg -s $src -d $ip/32 -p $proto --dport 53 -j ACCEPT";
        else array_push($rules,...iptm_vpn_pair($wg,$target['out'],$src,$ip.'/32',$proto,'53'));
    }
    return $rules;
}
/** Compiler for explicitly scoped forwarding; no implicit routing or NAT. */
function iptm_vpn_pair(string $in,string $out,string $source,string $destination,string $protocol='',string $ports=''): array {
    $forward=['-A FORWARD'];$reply=['-A FORWARD'];
    if($in!==''){$forward[]="-i $in";$reply[]="-o $in";}
    if($out!==''){$forward[]="-o $out";$reply[]="-i $out";}
    if($source!==''){$forward[]="-s $source";$reply[]="-d $source";}
    if($destination!==''){$forward[]="-d $destination";array_splice($reply,count($reply)-1,0,["-s $destination"]);}
    if($protocol!==''){$forward[]="-p $protocol ".port_opt($ports);$reply[]="-p $protocol ".port_opt($ports,'sport');}
    $forward[]='-m conntrack --ctstate NEW,ESTABLISHED -j ACCEPT';
    $reply[]='-m conntrack --ctstate '.($protocol===''?'RELATED,ESTABLISHED':'ESTABLISHED').' -j ACCEPT';
    return [implode(' ',$forward),implode(' ',$reply)];
}
function iptm_wg_shared_internet_valid(array $S): bool {
    $wan=(string)($S['wan_if']??'');$lan=(string)($S['lan_if']??'');
    return !empty($S['wg_on'])&&!empty($S['wg_internet'])&&empty($S['wg_lan'])
        &&(!empty($S['single_nic'])||($wan!==''&&$wan===$lan))
        &&iptm_policy_interface($wan)&&iptm_wg_interface_valid($S)
        &&(bool)iptm_vpn_networks((string)($S['wg_net']??''))
        &&(bool)iptm_vpn_networks((string)($S['lan_nets']??''));
}
function iptm_wg_internet_rules(array $S): array {
    if(empty($S['wg_on'])||empty($S['wg_internet'])||!empty($S['wg_lan'])||!empty($S['single_nic'])||($S['wan_if']??'')===($S['lan_if']??''))return [];
    $wg=(string)($S['wg_if']??'');$wan=(string)($S['wan_if']??'');$lan=(string)($S['lan_if']??'');
    $sources=iptm_vpn_networks((string)($S['wg_net']??''));
    if(!$sources||count(array_unique([$wg,$wan,$lan]))!==3||!iptm_wg_interface_valid($S)||!iptm_policy_interface($wan)||!iptm_policy_interface($lan))return [];
    $rules=[];foreach($sources as $source)array_push($rules,...iptm_vpn_pair($wg,$wan,$source,''));
    return $rules;
}

/** Strict, source-scoped egress ceiling. Does not grant forwarding or set routes. */
function iptm_vpn_guard_scopes(mixed $raw,int $family,bool $strict=true): array {
    if(!in_array($family,[4,6],true)||!is_string($raw)||strlen($raw)>4096)throw new InvalidArgumentException('VPN: elenco sorgenti non valido.');
    if($raw==='')return [];
    $items=explode(',',$raw);if(count($items)>64)throw new InvalidArgumentException('VPN: troppe sorgenti.');
    $width=$family===4?32:128;$out=[];
    foreach($items as $item){
        $item=trim($item);
        if(!preg_match('~^([^/]+)(?:/([1-9][0-9]{0,2}))?$~D',$item,$m)||!filter_var($m[1],FILTER_VALIDATE_IP,$family===4?FILTER_FLAG_IPV4:FILTER_FLAG_IPV6))throw new InvalidArgumentException('VPN: IP/prefisso non valido.');
        $bits=isset($m[2])?(int)$m[2]:$width;
        if($bits<1||$bits>$width)throw new InvalidArgumentException('VPN: prefisso non valido.');
        $original=inet_pton($m[1]);$bin=$original;
        for($i=$bits;$i<$width;$i++){$byte=intdiv($i,8);$bin[$byte]=chr(ord($bin[$byte])&~(1<<(7-$i%8)));}
        if($strict&&$original!==$bin)throw new InvalidArgumentException('VPN: indicare un indirizzo di rete canonico, non un host con maschera più ampia.');
        $net=inet_ntop($bin).'/'.$bits;$out[$net]=$net;
    }
    return array_values($out);
}
function iptm_vpn_guard_plan(array $S,int $family,?array $V=null): array {
    $key=$family===4?'wg_egress4':'wg_egress6';
    $scopes=iptm_vpn_guard_scopes($S[$key]??'',$family);if(!$scopes)return [];
    $wg=$S['wg_if']??'';
    if(!is_string($wg)||!iptm_wg_interface_valid($S))throw new InvalidArgumentException('VPN: interfaccia tunnel non distinta.');
    if($family===4){
        $lan=iptm_trusted_lan_nets((string)($S['lan_nets']??''));
        foreach($scopes as $scope)if(!iptm_scope_within_lan($scope,$lan))throw new InvalidArgumentException('VPN: sorgente IPv4 fuori dalle reti LAN configurate.');
    }else{
        $V=$V??(is_array($S['v6']??null)?$S['v6']:[]);
        if(($V['mode']??'')!=='router'||empty($V['on'])||($V['wg_if']??$wg)!==$wg||!iptm_policy_interface((string)($V['lan_if']??''))||in_array($wg,[$V['lan_if']??'',$V['wan_if']??''],true))throw new InvalidArgumentException('VPN: configurare prima IPv6 router con lo stesso tunnel e LAN distinta.');
        $lan=iptm_vpn_guard_scopes($V['lan_prefix']??'',6,false);
        foreach($scopes as $scope){
            [$ip,$bits]=explode('/',$scope,2);$bits=(int)$bits;
            if(!(($bits>=3&&iptm_prefix_contains_host('2000::/3',$ip))||($bits>=7&&iptm_prefix_contains_host('fc00::/7',$ip))))throw new InvalidArgumentException('VPN: sorgente IPv6 non unicast globale/ULA.');
            $inside=false;foreach($lan as $net){$prefix=(int)explode('/',$net,2)[1];if($bits>=$prefix&&iptm_prefix_contains_host($net,$ip)){$inside=true;break;}}
            if(!$inside)throw new InvalidArgumentException('VPN: sorgente IPv6 fuori dai prefissi LAN configurati.');
        }
    }
    return array_map(static fn($net)=>"-A FORWARD -s $net ! -o $wg -j DROP",$scopes);
}

/** Selective Proton/WireGuard-client egress (IPv4): mark clients, MASQUERADE on the
 * client tunnel, DROP marked sources outside it. Routing (table 100, fwmark
 * 0x1001) is owned by wg-quick on DietPi; see docs/proton-vpn.md. */
function iptm_proton_enabled(array $S): bool {
    return !empty($S['proton_on']) || trim((string)($S['proton_clients']??''))!=='';
}
function iptm_proton_plan(array $S): array {
    $empty=['mangle'=>[],'nat'=>[],'forward'=>[]];
    if(!iptm_proton_enabled($S))return $empty;
    $iface=trim((string)($S['proton_if']??''));
    if(!iptm_policy_interface($iface))throw new InvalidArgumentException('Proton: interfaccia tunnel non valida.');
    foreach(['wg_if','lan_if','wan_if'] as $k)if($iface===(string)($S[$k]??''))throw new InvalidArgumentException('Proton: interfaccia tunnel indistinta da '.$k.'.');
    foreach(['external_ifs','inactive_ifs'] as $k)if(in_array($iface,explode(',',(string)($S[$k]??'')),true))throw new InvalidArgumentException('Proton: interfaccia tunnel in '.$k.'.');
    $scopes=iptm_vpn_guard_scopes($S['proton_clients']??'',4);
    if(!$scopes)throw new InvalidArgumentException('Proton: indicare almeno un client IPv4 nelle reti LAN.');
    $lan=iptm_trusted_lan_nets((string)($S['lan_nets']??''));
    foreach($scopes as $scope)if(!iptm_scope_within_lan($scope,$lan))throw new InvalidArgumentException('Proton: sorgente fuori dalle reti LAN configurate.');
    $mangle=[];$forward=[];
    foreach($scopes as $scope){
        $ingress=iptm_ingress_for_source($scope,$S);
        if($ingress==='')throw new InvalidArgumentException('Proton: ingresso LAN non verificato per '.$scope.'.');
        $mangle[]="-A PREROUTING $ingress -s $scope -j MARK --set-mark 0x1001";
        $forward[]="-A FORWARD -s $scope ! -o $iface -j DROP";
    }
    return ['mangle'=>$mangle,'nat'=>["-A POSTROUTING -o $iface -j MASQUERADE"],'forward'=>$forward];
}
function iptm_wg_forward_rules(array $S): array {
    $iface=(string)($S['wg_if']??'');
    if(empty($S['wg_on'])||!iptm_wg_interface_valid($S))return [];
    $sources=iptm_vpn_networks((string)($S['wg_net']??''));$destinations=iptm_vpn_networks((string)($S['wg_fwd_nets']??''));
    if(!$sources||!$destinations)return [];
    $protocols=[];foreach(['tcp','udp'] as $proto){$ports=(string)($S['wg_fwd_'.$proto]??'');if($ports==='')continue;if(!v_ok('ports',$ports))return [];$protocols[$proto]=$ports;}
    $rules=[];foreach($protocols as $proto=>$ports)foreach($sources as $src)foreach($destinations as $dst)array_push($rules,...iptm_vpn_pair($iface,'',$src,$dst,$proto,$ports));
    return array_values(array_unique($rules));
}
/** Compile MAC policies without host/network access. Group IDs remain compatible. */
function iptm_compile_iot_policies(array $policies,array $lan,bool $single,string $wan): array {
    $allowed=['internet','lan','dns','dot','quic','vpn','forward'];$groups=[];$warnings=[];$sections=[];
    foreach($policies as $mac=>$flags){
        if(!is_string($mac)||!preg_match('/^(?:[0-9a-f]{2}:){5}[0-9a-f]{2}$/D',$mac)||!is_array($flags))continue;
        $flags=array_values(array_unique(array_filter($flags,fn($x)=>is_string($x)&&in_array($x,$allowed,true))));
        if(!$flags)continue;sort($flags,SORT_STRING);$key=implode(',',$flags);
        $groups[$key]['flags']=$flags;$groups[$key]['macs'][]=$mac;
    }
    ksort($groups,SORT_STRING);$index=0;
    $nets=array_values(array_unique(array_filter($lan,fn($n)=>is_string($n)&&v_ok('nets',$n)&&!str_contains($n,',')&&iptm_vpn_networks($n))));
    foreach($groups as $group){
        $flags=$group['flags'];$macs=array_values(array_unique($group['macs']));sort($macs,SORT_STRING);$rules=[];
        foreach($macs as $mac){
            $base='-A FORWARD -m mac --mac-source '.$mac;
            if(in_array('forward',$flags,true)){$rules[]="$base -j DROP";continue;}
            foreach($flags as $flag){
                switch($flag){
                    case 'internet':if($single||!iptm_policy_interface($wan))$warnings[]="IoT $mac: WAN non separata o non valida; blocco Internet non generato.";else $rules[]="$base -o $wan -j DROP";break;
                    case 'lan':if(!$nets)$warnings[]="IoT $mac: nessuna subnet LAN specifica valida.";foreach($nets as $net)$rules[]="$base -m conntrack --ctdir ORIGINAL -d $net -j DROP";break;
                    case 'dns':case 'dot':$port=$flag==='dns'?53:853;foreach(['tcp','udp'] as $proto)$rules[]="$base -p $proto --dport $port -j DROP";break;
                    case 'quic':$rules[]="$base -p udp --dport 443 -j DROP";break;
                    case 'vpn':$rules[]="$base -p udp -m multiport --dports 500,4500,1194,51820 -j DROP";$rules[]="$base -p tcp --dport 1723 -j DROP";break;
                }
            }
        }
        if(!$rules)continue;$index++;$one=count($macs)===1;
        $sections[]=['id'=>$one?'iot-'.str_replace(':','',$macs[0]):'iot-g'.$index,'label'=>$one?'IoT '.$macs[0].': filtri selezionati':'IoT gruppo ('.count($macs).' MAC): '.implode(',',$flags),'rules'=>$rules];
    }
    return ['sections'=>$sections,'warnings'=>$warnings];
}
/** Only original-direction requests are restricted; router-initiated replies remain eligible for SPI. DNS/DHCP exceptions are not ACCEPTs. */
/** Local exceptions only exclude the device's isolation DROP. They never
 * authorize a service, bypass quarantine or change the FORWARD policy. */
function iptm_iot_port_list(string $raw): string {
    $raw=trim($raw);if($raw==='')return '';
    if(strlen($raw)>100||!preg_match('/^[0-9]{1,5}(?:\s*,\s*[0-9]{1,5})*$/D',$raw))throw new InvalidArgumentException('Specificare porte singole separate da virgola.');
    $ports=[];foreach(explode(',',$raw) as $p){$port=(int)trim($p);if($port<1||$port>65535)throw new InvalidArgumentException('Porta fuori intervallo.');$ports[$port]=$port;}
    if(count($ports)>12)throw new InvalidArgumentException('Massimo 12 porte aggiuntive per protocollo.');sort($ports,SORT_NUMERIC);return implode(',',$ports);
}
function iptm_iot_local_ports_normalize(array $raw,array $policies): array {
    $out=[];$seen=[];$conflicts=[];
    foreach($raw as $mac=>$entry){
        if(!is_string($mac)||!preg_match('/^(?:[a-f0-9]{2}:){5}[a-f0-9]{2}$/iD',$mac))continue;
        $mac=strtolower($mac);
        if(!in_array('lan',(array)($policies[$mac]??[]),true)||!is_array($entry))continue;
        try{
            if(!is_string($entry['tcp']??'')||!is_string($entry['udp']??''))continue;
            $tcp=iptm_iot_port_list($entry['tcp']??'');$udp=iptm_iot_port_list($entry['udp']??'');
            $current=['tcp'=>$tcp,'udp'=>$udp];
            // Ambiguous case-variant duplicates cannot widen a permission.
            if(isset($seen[$mac])&&$seen[$mac]!==$current){$conflicts[$mac]=true;unset($out[$mac]);continue;}
            $seen[$mac]=$current;
            if(!isset($conflicts[$mac])&&($tcp!==''||$udp!==''))$out[$mac]=$current;
        }catch(InvalidArgumentException $e){continue;}
    }return $out;
}
function iptm_iot_local_port_predicate(string $proto,string $extra,bool $v6=false): string {
    $base=$proto==='tcp'?[53]:($v6?[53,547,546]:[53,67]);
    $extra=iptm_iot_port_list($extra);if($extra!=='')foreach(explode(',',$extra) as $port)if(!in_array((int)$port,$base,true))$base[]=(int)$port;
    return count($base)===1?'-p '.$proto.' ! --dport '.$base[0]:'-p '.$proto.' -m multiport ! --dports '.implode(',',$base);
}
function iptm_iot_local_restrictions(array $policies,array $exceptions=[]): array {
    $exceptions=iptm_iot_local_ports_normalize($exceptions,$policies);
    $out=[];foreach($policies as $mac=>$flags){
        if(!is_string($mac)||!preg_match('/^(?:[0-9a-f]{2}:){5}[0-9a-f]{2}$/D',$mac)||!is_array($flags)||!in_array('lan',$flags,true))continue;
        $base="-A INPUT -m mac --mac-source $mac -m conntrack --ctdir ORIGINAL";
        foreach(['tcp','udp'] as $proto)$out[]=$base.' '.iptm_iot_local_port_predicate($proto,$exceptions[$mac][$proto]??'').' -j DROP';
    }return $out;
}
/** Helpers create RELATED expectations: never assign them to all destinations. */
function iptm_scoped_alg_rules(array $S,array $lan,array &$warn): array {
    $active=[];foreach(['ftp'=>['tcp',21],'tftp'=>['udp',69],'sip'=>['udp',5060]] as $id=>$spec)if(!empty($S['alg_'.$id]))$active[$id]=$spec;
    if(!$active)return [];
    $dest=iptm_vpn_networks((string)($S['alg_destinations']??''));
    // Host endpoints only: a subnet is not an explicit service endpoint.
    if(!$dest||count($dest)>32||array_filter($dest,fn($d)=>str_contains($d,'/')&&!str_ends_with($d,'/32'))){$warn[]='ALG sospesi nella bozza: indicare fino a 32 indirizzi IPv4 dei server FTP/TFTP/SIP (host o /32).';return [];}
    $rules=[];foreach($lan as $src){$in=iptm_ingress_for_source($src,$S);if($in===''||$in==='-i '.($S['wg_if']??'wg0'))continue;
        foreach($dest as $d)foreach($active as $id=>[$proto,$port])$rules[]="-A PREROUTING $in -s $src -d $d -p $proto --dport $port -j CT --helper $id";
    }
    if(!$rules)$warn[]='ALG sospesi: nessun ingresso LAN verificato.';
    return array_values(array_unique($rules));
}
function port_opt(string $p, string $f = 'dport'): string { return str_contains($p, ',') ? "-m multiport --{$f}s $p" : "--$f $p"; }
function acl_clients(string $txt, ?array $settings = null): array {
    $ok = []; $bad = [];
    foreach (preg_split('/[\s,;]+/', trim($txt), -1, PREG_SPLIT_NO_EMPTY) as $t) {
        if (preg_match('/^([0-9A-Fa-f]{2}:){5}[0-9A-Fa-f]{2}$/', $t)) $ok[] = '-m mac --mac-source ' . strtoupper($t);
        elseif (preg_match('/^@([A-Za-z][A-Za-z0-9_-]{1,24})$/', $t, $m)) {
            $nets=alias_map($settings??S_get())['nets'][$m[1]]??[];
            if ($nets && !array_filter($nets,fn($net)=>!is_string($net)||!iptm_vpn_networks($net)||str_contains($net,',')))
                $ok[]='-m set --match-set al_'.$m[1].' src';
            else $bad[]=$t;
        }
        elseif (preg_match('/^([\d.]+)-([\d.]+)$/', $t, $m) && v_ok('ip', $m[1]) && v_ok('ip', $m[2]) &&
            strcmp(inet_pton($m[1]),inet_pton($m[2]))<=0) $ok[] = '-m iprange --src-range ' . $t;
        elseif (iptm_vpn_networks($t) && strpos($t, ',') === false) $ok[] = '-s ' . $t;
        else $bad[] = $t;
    }
    return [$ok, $bad];
}

/** Optional bounded UTC calendar window; exclusive end converted to inclusive xt_time stop. */
function iptm_acl_calendar(array $policy): array {
    $basis=$policy['time_basis']??'legacy';
    if(!is_string($basis)||!in_array($basis,['legacy','utc'],true))throw new RuntimeException('ACL: base oraria non valida.');
    $parse=static function(string $key)use($policy): ?DateTimeImmutable {
        $raw=array_key_exists($key,$policy)?$policy[$key]:'';
        if(!is_string($raw))throw new RuntimeException('ACL: data non valida.');
        if($raw==='')return null;
        if(!preg_match('/^20[0-3][0-9]-[0-9]{2}-[0-9]{2}T[0-9]{2}:[0-9]{2}$/D',$raw))throw new RuntimeException('ACL: data UTC nel formato AAAA-MM-GGThh:mm.');
        $dt=DateTimeImmutable::createFromFormat('!Y-m-d\TH:i',$raw,new DateTimeZone('UTC'));
        if(!$dt||$dt->format('Y-m-d\TH:i')!==$raw||$raw>'2037-12-31T23:59')throw new RuntimeException('ACL: data UTC non valida o oltre il 2037.');
        return $dt;
    };
    $start=$parse('active_from');$end=$parse('active_until');
    if($start&&$end&&$end<=$start)throw new RuntimeException('ACL: la fine deve essere successiva all’inizio.');
    $args='';
    if($start)$args.=' --datestart '.$start->format('Y-m-d\TH:i:s');
    if($end)$args.=' --datestop '.$end->modify('-1 second')->format('Y-m-d\TH:i:s');
    return ['basis'=>$basis,'args'=>$args,'start'=>$start,'end'=>$end];
}
function iptm_acl_calendar_fragments(array $segments,array $calendar): array {
    if($calendar['args']==='')return $segments;
    return array_map(static fn(string $s):string=>($s===''?'-m time':$s).$calendar['args'],$segments);
}


/** Stable settings identity for ACL groups. Not a kernel handle or rule index. */
function iptm_acl_ids(array $rows): array {
    $known=[];
    foreach($rows as $row){
        if(!is_array($row))throw new RuntimeException('ACL: criterio non valido.');
        if(!array_key_exists('id',$row)||$row['id']==='')continue;
        $id=$row['id'];
        if(!is_string($id)||!preg_match('/^[a-f0-9]{32}$/D',$id)||isset($known[$id]))throw new RuntimeException('ACL: identificativo non valido o duplicato.');
        $known[$id]=true;
    }
    return $known;
}
function iptm_acl_assign_id(mixed $id,array $known,array &$used): string {
    if(!is_string($id))throw new RuntimeException('ACL: identificativo non valido.');
    if($id!==''){
        if(!preg_match('/^[a-f0-9]{32}$/D',$id)||!isset($known[$id])||isset($used[$id]))throw new RuntimeException('ACL: identificativo non riconosciuto o duplicato. Ricaricare la pagina.');
    }else{
        for($i=0;$i<8;$i++){
            $id=bin2hex(random_bytes(16));
            if(!isset($known[$id])&&!isset($used[$id]))break;
        }
        if(isset($known[$id])||isset($used[$id]))throw new RuntimeException('ACL: generazione identificativo non riuscita.');
    }
    $used[$id]=true;
    return $id;
}
function iptm_acl_section_id(array $row,int $index): string {
    $id=$row['id']??'';
    if(!is_string($id)||($id!==''&&!preg_match('/^[a-f0-9]{32}$/D',$id)))throw new RuntimeException('ACL: identificativo non valido.');
    return $id!==''?'acl-v1-'.$id:'acl-'.($index+1);
}

function acl_time(array $p): array {   // finestre orarie -> frammenti xt_time UTC
    $calendar=iptm_acl_calendar($p);
    $names = array_keys(DAYS); $rawDays=$p['days']??[];
    if(!is_array($rawDays)||array_filter($rawDays,fn($d)=>!is_string($d)||!in_array($d,$names,true))) throw new RuntimeException('ACL: giorni non validi.');
    $days = array_values(array_unique($rawDays)); if (!$days) $days = $names;
    $from=$p['from']??'00:00';$to=$p['to']??'24:00';
    if (!is_string($from)||!is_string($to)||!v_ok('time',$from)||!v_ok('time',$to)||$from==='24:00'||$from===$to)
        throw new RuntimeException('ACL: intervallo orario ambiguo o non valido. Per l’intera giornata usare 00:00–24:00.');
    $m = fn($s) => (int)substr($s, 0, 2) * 60 + (int)substr($s, 3, 2);
    $a = $m($from); $b = $m($to); if ($b < $a) $b += 1440;
    if (count($days) === 7 && $a === 0 && $b === 1440) return iptm_acl_calendar_fragments([''],$calendar);
    $off = $calendar['basis']==='utc'?0:intdiv((int)date('Z'), 60); $seg = [];
    foreach ($days as $d) {
        $di = array_search($d, $names, true); $s0 = $a - $off; $e0 = $b - $off;
        for ($k = (int)floor($s0 / 1440); $k <= (int)floor(($e0 - 1) / 1440); $k++) {
            $ss = max($s0, $k * 1440) - $k * 1440; $ee = min($e0, ($k + 1) * 1440) - $k * 1440;
            $seg["$ss-$ee"][$names[(($di + $k) % 7 + 7) % 7]] = 1;
        }
    }
    $o = []; $hms = fn($x) => sprintf('%02d:%02d:%02d', intdiv($x,3600),intdiv($x%3600,60),$x%60);
    foreach ($seg as $k => $wd) {
        [$ss, $ee] = array_map('intval', explode('-', $k)); $f = '-m time';
        // xt_time's stop is inclusive. Use [start,end) in the UI.
        if (!($ss === 0 && $ee >= 1440)) $f .= ' --timestart ' . $hms($ss*60) . ' --timestop ' . $hms($ee*60-1);
        if (count($wd) < 7) $f .= ' --weekdays ' . implode(',', array_filter($names, fn($n) => isset($wd[$n])));
        $o[] = $f;
    }
    return iptm_acl_calendar_fragments($o ?: [''],$calendar);
}
function acl_targets(array $p): array {
    $o = [];
    foreach ((array)($p['svc'] ?? []) as $k) {
        if (!is_string($k)||!isset(SVC[$k])) throw new RuntimeException('ACL: servizio non valido.');
        if ($k === 'all') { $o[] = ''; continue; }
        [$pp, $ports] = explode(':', SVC[$k][1], 2);
        foreach (explode(',', $pp) as $proto) $o[] = "-p $proto " . port_opt($ports);
    }
    foreach (preg_split('/[\s;]+/', trim((string)($p['custom'] ?? '')), -1, PREG_SPLIT_NO_EMPTY) as $c) {
        if (!preg_match('/^(tcp|udp):(.+)$/D', $c, $mm)||!v_ok('ports',$mm[2]))
            throw new RuntimeException('ACL: servizio personalizzato non valido.');
        $o[] = "-p {$mm[1]} " . port_opt($mm[2]);
    }
    foreach (preg_split('/\R/', trim((string)($p['urls'] ?? '')), -1, PREG_SPLIT_NO_EMPTY) as $u) {
        $u = trim($u); if($u==='')continue;
        if(!preg_match('/^[A-Za-z0-9._\/ -]{2,60}$/D',$u))throw new RuntimeException('ACL: parola chiave non valida.');
        $o[] = '-p tcp -m multiport --dports 80,443 -m string --string "' . $u . '" --algo kmp --icase';
    }
    return array_values(array_unique($o));
}
function wan_ready(array $S): bool { return !empty($S['single_nic']) ? $S['lan_nets'] !== '' : $S['wan_if'] !== ''; }
function sec_opt(string $id): string {   // sezione generata -> opzione che la produce (usato dall'import)
    foreach (['antispoof-' => 'antispoof', 'spoof-' => 'spoof_on', 'cs-' => 'crowdsec', 'spi-' => 'spi', 'invalid-' => 'invalid', 'icmp' => 'icmp_limit', 'igmp' => 'igmp_accept', 'dos' => 'dos',
        'ssh-acc' => 'ssh_acc', 'close-' => 'closeports', 'final-' => 'final_drop', 'logdrop' => 'logdrop_on', 'raw-lo-' => 'raw_lo', 'raw-drop' => 'raw_drop', 'dot' => 'dot_block',
        'mss' => 'mss', 'connlimit' => 'conn_limit', 'isolate' => 'iso_on', 'guest-' => 'guest_on', 'quic' => 'quic_block', 'lancl' => 'lan_cl', 'svcban' => 'svc_ban', 'raw-rpf' => 'rpfilter', 'badmss' => 'bad_mss', 'bw-up' => 'bw_on', 'bw-down' => 'bw_on', 'mac-only' => 'mac_only', 'udprl' => 'udp_rl', 'webrl' => 'web_rl', 'amp' => 'amp_block', 'dns-redir' => 'dns_redirect', 'nat-masq' => 'nat_masq', 'lan-tcp' => 'lan_tcp_accept', 'docker-net' => 'docker_accept', 'bcast' => 'bcast_accept', 'dhcp-in' => 'dhcp_accept', 'dhcp-out' => 'dhcp_accept', 'coap-mdns' => 'coap_accept', 'lan-out' => 'lan_out_fwd', 'cs-set' => 'cs_set_match'] as $p => $o) if (str_starts_with($id, $p)) return $o;
    return '';
}
function svc_rule(string $chain, array $r, array $AL = []): string {
    $p = $r['proto'] ?? ''; $ports = $r['ports'] ?? ''; $s = $r['src'] ?? ''; $d = $r['dst'] ?? ''; $ex = [];
    if (str_starts_with($ports, '@')) $ports = $AL['ports'][substr($ports, 1)] ?? '';
    if (str_starts_with($s, '@')) { $ex[] = '-m set --match-set al_' . substr($s, 1) . ' src'; $s = ''; }
    if (str_starts_with($d, '@')) { $ex[] = '-m set --match-set al_' . substr($d, 1) . ' dst'; $d = ''; }
    $f = ['chain' => $chain, 'i' => $r['iif'] ?? '', 'o' => $r['oif'] ?? '', 's' => $s, 'd' => $d, 'p' => $p, 'sport' => '', 'dport' => '', 'sports' => '', 'dports' => '', 'ports' => '', 'ctstate' => $r['ct'] ?? '', 'extra' => implode(' ', $ex), 'target' => ($r['act'] ?? 'ACCEPT'), 'targs' => ''];
    if ($ports !== '' && in_array($p, ['tcp', 'udp'], true)) { if (str_contains($ports, ',')) $f['dports'] = $ports; else $f['dport'] = $ports; }
    return rule_build($f);
}
/** Expand composite protocol rows into distinct IPv4 service rules.
 * This also handles old drafts regenerated from settings that predate 3.9.93.
 * The original single-protocol rule builder remains unchanged.
 */
function svc_rules(string $chain, array $rows, array $AL = []): array {
    $out = [];
    foreach ($rows as $r) {
        if (!is_array($r)) throw new RuntimeException('Riga servizio non valida.');
        // Every row is untrusted until the runtime validates its field types.
        // Silently widening a malformed rule would be worse than omitting it.
        $valid = true;
        foreach (['iif','oif','src','dst','proto','ports','ct','act'] as $field) {
            if (isset($r[$field]) && !is_string($r[$field])) { $valid = false; break; }
        }
        if (!$valid) throw new RuntimeException('Tipi dei campi servizio non validi.');
        foreach (['iif','oif'] as $field) if (!v_ok('if',(string)($r[$field]??''))) throw new RuntimeException('Interfaccia servizio non valida.');
        foreach (['src','dst'] as $field) {
            $value=(string)($r[$field]??'');
            if (str_starts_with($value,'@')) {
                $name=substr($value,1);
                if (!preg_match('/^[A-Za-z][A-Za-z0-9_-]{1,24}$/D',$name)||empty($AL['nets'][$name])) throw new RuntimeException('Alias rete servizio assente o vuoto.');
                foreach ($AL['nets'][$name] as $net) if (!v_ok('nets',$net)||$net===''||str_contains($net,',')) throw new RuntimeException('Alias rete servizio non valido.');
            } elseif (!v_ok('nets',$value)) throw new RuntimeException('CIDR servizio non valido.');
        }
        if (!v_ok('ct',(string)($r['ct']??''))||!in_array((string)($r['act']??'ACCEPT'),['ACCEPT','DROP','REJECT'],true)) throw new RuntimeException('Azione o conntrack servizio non valido.');
        foreach (svc_proto_choices((string)($r['proto'] ?? '')) as $p) {
            if (!in_array($p,['','tcp','udp','icmp','igmp'],true)) throw new RuntimeException('Protocollo servizio non valido.');
            $one = $r;
            $one['proto'] = $p;
            $source = trim((string)($one['src'] ?? ''));
            $unscoped = in_array($source, ['', '0.0.0.0/0', '0/0', '0.0.0.0'], true)
                && trim((string)($one['iif'] ?? '')) === '';
            $portText = trim((string)($one['ports'] ?? ''));
            $isAlias = str_starts_with($portText, '@');
            $effective = $isAlias ? (string)($AL['ports'][substr($portText, 1)] ?? '') : $portText;
            $accept = strtoupper((string)($one['act'] ?? 'ACCEPT')) === 'ACCEPT';
            // Never turn an unresolved or malformed port alias into an
            // unrestricted rule. This applies to FORWARD as well as INPUT,
            // and to DROP as well as ACCEPT (avoid blocking legitimate traffic).
            if ($isAlias && ($effective === '' || !v_ok('ports', $effective))) throw new RuntimeException('Alias porte assente o non valido.');
            if ($portText !== '' && (!in_array($p,['tcp','udp'],true)||!v_ok('ports',$effective))) throw new RuntimeException('Porte o protocollo servizio non validi.');
            // An unresolved alias silently becomes an unrestricted host service
            // in svc_rule(). A valid empty port list must never open all TCP/UDP.
            if ($chain === 'INPUT' && $accept && in_array($p, ['tcp','udp'], true)) {
                if ($effective === '' || !v_ok('ports', $effective)) continue;
                if ($p === 'tcp') {
                    $sensitive = false;
                    foreach (explode(',', $effective) as $entry) {
                        $bits = explode(':', $entry, 2);
                        $lo = (int)$bits[0]; $hi = (int)($bits[1] ?? $bits[0]);
                        if ($lo <= 2376 && $hi >= 2375) { $sensitive = true; break; }
                    }
                    if ($sensitive) continue; // Docker root API never auto-exposed.
                }
            }
            $sshOpen = ($effective === '');
            foreach (preg_split('/[\s,]+/', $effective, -1, PREG_SPLIT_NO_EMPTY) as $portPart) {
                if (ctype_digit($portPart) && (int)$portPart === 22) $sshOpen = true;
                if (preg_match('/^(\d+):(\d+)$/D', $portPart, $range)
                    && (int)$range[1] <= 22 && 22 <= (int)$range[2]) $sshOpen = true;
            }
            if ($chain === 'INPUT' && $p === 'tcp' && $accept && $unscoped && $sshOpen) continue;
            $sources=($accept && str_starts_with($source,'@') && empty($one['iif']))
                ? $AL['nets'][substr($source,1)] : explode(',',$source);
            $destinations=explode(',',(string)($one['dst']??''));
            // Explicit alternatives remain scoped; never replace a list with an empty match.
            if (count($sources)*count($destinations)+count($out)>16384)
                throw new RuntimeException('Espansione servizi eccessiva: ridurre le liste o usare alias. Bozza precedente conservata.');
            foreach ($sources as $src) foreach ($destinations as $dst) {
                $part=$one; $part['src']=trim($src); $part['dst']=trim($dst);
                $out[]=svc_rule($chain,$part,$AL);
            }
        }
    }
    return $out;
}
/**
 * IPTM 3.9.98: invariant for the shared bond0 WAN/LAN and for VPN/Docker.
 * Legacy keys remain in settings for safe upgrades but cannot emit hazardous rules.
 * No live changes; this function only transforms proposed settings.
 */
function iptm_unsafe_flag_keys(): array {
    return ['synproxy','raw_lo',
            'drop_frag','bad_mss','tarpit','svc_ban','mac_only'];
}
/** Only actual private IPv4/CGNAT source scopes qualify for automatic LAN trust.
 * A /0 (or a public network copied into LAN settings) must never open SSH or
 * the management UI to the whole WAN. Public routed networks need explicit
 * custom ACLs instead of implicit 'trusted LAN' privileges.
 */
function iptm_trusted_lan_nets(string $raw, array &$notes = []): string {
    $safe = [];
    foreach (preg_split('/[\s,;]+/', trim($raw), -1, PREG_SPLIT_NO_EMPTY) as $scope) {
        $parts = explode('/', $scope, 2);
        $ip = $parts[0];
        $validMask = count($parts) === 1 || preg_match('/^\d{1,2}$/D', $parts[1]);
        $mask = $validMask ? (isset($parts[1]) ? (int)$parts[1] : 32) : -1;
        if (!filter_var($ip, FILTER_VALIDATE_IP, FILTER_FLAG_IPV4) || $mask < 8 || $mask > 32) {
            $notes[] = 'Subnet LAN non attendibile o non valida esclusa dalla bozza: ' . $scope;
            continue;
        }
        $v = ip2long($ip);
        $isTrusted = false;
        foreach ([['10.0.0.0',8], ['172.16.0.0',12], ['192.168.0.0',16], ['100.64.0.0',10]] as [$base,$prefix]) {
            if ($mask < $prefix) continue;
            $bits = (0xffffffff << (32 - $prefix)) & 0xffffffff;
            if (($v & $bits) === (ip2long($base) & $bits)) { $isTrusted = true; break; }
        }
        if (!$isTrusted) {
            $notes[] = 'Rete pubblica o non attendibile esclusa dagli accessi automatici LAN: ' . $scope;
            continue;
        }
        $bits = $mask === 32 ? 0xffffffff : ((0xffffffff << (32 - $mask)) & 0xffffffff);
        $net = long2ip($v & $bits) . '/' . $mask;
        if (!in_array($net, $safe, true)) $safe[] = $net;
    }
    return implode(',', $safe);
}

/** Administrative scopes are independent of routed LANs. Legacy fallback is
 * allowed only for one unambiguous, non-guest subnet. Never guess a zone. */
function iptm_management_nets(array $S): array {
    try{[$S]=iptm47_effective_network($S);}catch(Throwable $e){return [];}
    $lan = iptm_trusted_lan_nets((string)($S['lan_nets'] ?? ''));
    $explicit = trim((string)($S['mgmt_nets'] ?? ''));
    if ($explicit === '') $explicit = trim((string)($S['ui_nets'] ?? ''));
    $raw = $explicit !== '' ? iptm_trusted_lan_nets($explicit) : $lan;
    $guest = !empty($S['guest_on']) ? iptm_trusted_lan_nets((string)($S['guest_nets'] ?? '')) : '';
    $iso = !empty($S['iso_on']) && $explicit === '' ? iptm_trusted_lan_nets((string)($S['iso_nets'] ?? '')) : '';
    $nets = [];
    foreach (array_filter(explode(',', $raw)) as $n) {
        if (!iptm_scope_within_lan($n, $lan)) continue;
        foreach (array_filter(explode(',', $guest.','.$iso)) as $other)
            if (iptm_scope_within_lan($n, $other) || iptm_scope_within_lan($other, $n)) continue 2;
        $nets[] = $n;
    }
    return $explicit === '' && count($nets) !== 1 ? [] : $nets;
}
/** Bind management grants to a positive ingress where topology identifies it.
 * Shared NICs cannot prove ingress by interface; retain CIDR match only there. */
function iptm_management_ingress(string $n, array $S): string {
    return iptm_ingress_for_source($n,$S);
}
/** Cross-field consistency checks for settings before persist/regen. */
function iptm_settings_cross_validate(array $S): array {
    try{[$S]=iptm47_effective_network($S);}catch(Throwable $e){return [$e->getMessage()];}
    $err = [];
    $lan = trim((string)($S['lan_nets'] ?? ''));
    $wan = trim((string)($S['wan_if'] ?? ''));
    $dnsIp = trim((string)($S['dns_ip'] ?? ''));
    $err=array_merge($err,iptm_ingress_map_errors($S));
    try{iptm_nat_zone_map($S);}catch(InvalidArgumentException $e){$err[]=$e->getMessage();}
    foreach([4,6] as $family)try{iptm_vpn_guard_plan($S,$family);}catch(InvalidArgumentException $e){$err[]=$e->getMessage();}
    try{iptm_proton_plan($S);}catch(InvalidArgumentException $e){$err[]=$e->getMessage();}
    try{if(isset($S['wg_profiles4'])&&!is_string($S['wg_profiles4']))throw new InvalidArgumentException('Profili VPN: valore non valido.');iptm_wg_profiles4_checked(settings_with_defaults($S));}catch(InvalidArgumentException $e){$err[]=$e->getMessage();}
    try{if(($S['docker_published4']??'inherit')!=='inherit')iptm_docker_published_rules(settings_with_defaults($S),'IPTM-DKR-IN');}catch(InvalidArgumentException|RuntimeException $e){$err[]=$e->getMessage();}
    foreach([4,6] as $family)try{iptm_host_egress_plan($S,$family);}catch(InvalidArgumentException $e){$err[]=$e->getMessage();}
    foreach(['host_egress_tcp6'=>'ports','host_egress_udp6'=>'ports','host_egress_allow6'=>'hosts6'] as $key=>$kind)if(isset($S[$key])&&(!is_string($S[$key])||!v_ok($kind,$S[$key])))$err[]=$key.' (valore non valido)';
    foreach(['dot','quic'] as $id)foreach([4,6] as $family){
        $key=$id.'_except'.$family;
        try{
            if(isset($S[$key])&&!is_string($S[$key]))throw new InvalidArgumentException('Valore non valido.');
            $hosts=iptm_protocol_exception_hosts((string)($S[$key]??''),$family);
            if($family===4&&$hosts)iptm_protocol_scope_check($hosts,array_values(array_filter(explode(',',$lan))));
        }catch(InvalidArgumentException|RuntimeException $e){$err[]=$key.' ('.$e->getMessage().')';}
    }
    if(trim((string)($S['internet_ifs']??''))!==''&&!iptm_internet_egress_ifaces($S))$err[]='internet_ifs (indicare uscite Internet valide, non tunnel WireGuard di accesso remoto)';
    if (!empty($S['dns_redirect'])) {
        if ($dnsIp === '' || !v_ok('ip', $dnsIp)) $err[] = 'Redirect DNS attivo: indica un dns_ip valido';
        if ($lan === '' || !v_ok('nets', $lan)) $err[] = 'Redirect DNS attivo: definisci le reti LAN (lan_nets)';
    }
    if (!empty($S['dot_block']) && ($lan === '' || !v_ok('nets', $lan)))
        $err[] = 'Blocco DoT attivo: definisci le reti LAN (lan_nets)';
    if (!empty($S['nat_masq'])) {
        if ($lan === '' || !v_ok('nets', $lan)) $err[] = 'NAT/Masquerade attivo: definisci almeno una rete in lan_nets';
        if (!empty($S['single_nic'])) {
            $outs = trim((string)(($S['masq_ifs'] ?? '') !== '' ? $S['masq_ifs'] : $wan));
            if ($outs === '' || !v_ok('ifs', $outs)) $err[] = 'NAT single-NIC: indica wan_if oppure masq_ifs';
        } elseif ($wan === '' && trim((string)($S['masq_ifs'] ?? '')) === '') {
            $err[] = 'NAT attivo: indica wan_if oppure masq_ifs';
        }
    }
    if (!empty($S['mss']) && $wan === '' && trim((string)($S['masq_ifs'] ?? '')) === '')
        $err[] = 'Clamp MSS attivo: serve un’interfaccia WAN/uscita';
    if (!empty($S['guest_on'])) {
        if (trim((string)($S['guest_nets'] ?? '')) === '' || !v_ok('nets', (string)$S['guest_nets']))
            $err[] = 'Rete guest attiva: definisci guest_nets';
    }
    if (!empty($S['iso_on'])) {
        if (trim((string)($S['iso_nets'] ?? '')) === '' || !v_ok('nets', (string)$S['iso_nets']))
            $err[] = 'Isolamento attivo: definisci iso_nets';
    }
    if (!empty($S['mac_only']) && trim((string)($S['mac_allow'] ?? '')) === '')
        $err[] = 'MAC-only attivo: elenca almeno un MAC in mac_allow';
    if (!empty($S['wg_on'])) {
        $p = trim((string)($S['wg_port'] ?? ''));
        if ($p === '' || !v_ok('port', $p)) $err[] = 'WireGuard attivo: porta non valida';
        if (!iptm_wg_interface_valid($S)) $err[] = 'WireGuard attivo: interfaccia non valida o coincidente con LAN/WAN/esterna';
        if (($S['wg_net']??'')!=='' && !iptm_vpn_networks((string)$S['wg_net'])) $err[]='WireGuard: subnet peer non valide (non /0)';
        if (!empty($S['wg_lan_to_vpn']) && !iptm_vpn_networks((string)($S['wg_net']??''))) $err[]='WireGuard: LAN verso VPN richiede subnet peer valide';
        if (!empty($S['wg_dns']) && !iptm_wg_dns_rules($S)) $err[]='DNS VPN: indicare reti peer valide e un resolver IPv4 sul router o su una LAN verificata';
        if (!empty($S['wg_internet']) && !iptm_wg_internet_rules($S) && !iptm_wg_shared_internet_valid($S)) $err[]='WireGuard WAN: richiede reti peer e interfacce valide, inoltro generale disattivato e reti LAN esplicite su interfaccia condivisa';
        if (!empty($S['wg_fwd_nets']) || !empty($S['wg_fwd_tcp']) || !empty($S['wg_fwd_udp'])) {
            if (!iptm_wg_forward_rules($S)) $err[]='WireGuard: specificare subnet sorgente, destinazioni IPv4 e porte valide (non /0)';
            foreach (['wg_fwd_tcp','wg_fwd_udp'] as $k) if (!v_ok('ports',(string)($S[$k]??''))) $err[]='WireGuard: porte FORWARD non valide';
        }
        foreach (['wg_local_tcp','wg_local_udp'] as $k) {
            $ports=(string)($S[$k]??'');
            if ($ports!=='' && (!v_ok('ports',$ports) || !iptm_vpn_networks((string)($S['wg_net']??'')))) $err[]='WireGuard: porte locali e subnet VPN valide obbligatorie';
        }
    }
    if (!empty($S['ssh_acc']) && trim((string)($S['ssh_nets'] ?? '')) !== '' && !v_ok('nets', (string)$S['ssh_nets']))
        $err[] = 'Accesso SSH limitato: ssh_nets non valido';
    if (!empty($S['ui_nets']) && !v_ok('nets', (string)$S['ui_nets']))
        $err[] = 'Reti UI (ui_nets) non valide';
    if (!empty($S['mgmt_nets']) && (!v_ok('nets',(string)$S['mgmt_nets']) || !iptm_management_nets($S))) $err[] = 'Reti amministrative non valide, esterne alla LAN o sovrapposte alla rete ospiti';
    return $err;
}

/** Short human summary of a settings section after save. */
function iptm_settings_section_summary(string $sec, array $S): string {
    $bits = [];
    if ($sec === 'setup') {
        $bits[] = 'WAN ' . ((string)($S['wan_if'] ?? '') !== '' ? $S['wan_if'] : '—');
        $bits[] = 'LAN ' . ((string)($S['lan_nets'] ?? '') !== '' ? $S['lan_nets'] : '—');
        $bits[] = !empty($S['nat_masq']) ? 'NAT on' : 'NAT off';
        $bits[] = !empty($S['dns_redirect']) ? ('DNS→' . (string)($S['dns_ip'] ?? '')) : 'DNS redirect off';
        if (!empty($S['single_nic'])) $bits[] = 'single-NIC';
    } elseif ($sec === 'security') {
        foreach (['spi' => 'SPI', 'antispoof' => 'anti-spoof', 'crowdsec' => 'CrowdSec', 'final_drop' => 'final-drop'] as $k => $lab)
            if (!empty($S[$k])) $bits[] = $lab;
        if (!$bits) $bits[] = 'profilo base';
    } elseif ($sec === 'access') {
        $bits[] = count((array)($S['acl'] ?? [])) . ' criteri ACL';
    }
    return $bits ? implode(' · ', $bits) : $sec;
}

function iptm_safe_settings(array $S, array &$notes = []): array {
    $S=iptm_wg_clear_generic($S);
    $S['lan_nets'] = iptm_trusted_lan_nets((string)($S['lan_nets'] ?? ''), $notes);
    // A legacy ssh_nets=/0 must not turn rate-limited SSH into WAN access.
    // SSH exceptions are managed from private LAN/VPN scopes, not public CIDR.
    $S['ssh_nets'] = iptm_trusted_lan_nets((string)($S['ssh_nets'] ?? ''), $notes);
    // Configurations may arrive from old settings.json / import, not only from
    // validated form inputs. Never interpolate untrusted interface tokens.
    foreach (['wan_if', 'lan_if', 'wg_if'] as $ifaceKey) {
        if (isset($S[$ifaceKey]) && !v_ok('if', (string)$S[$ifaceKey])) {
            $notes[] = 'Interfaccia non valida: ' . $ifaceKey . ' (nessuna regola generata per quel nome).';
            $S[$ifaceKey] = '';
        }
    }
    if (isset($S['masq_ifs']) && !v_ok('ifs', (string)$S['masq_ifs'])) {
        $notes[] = 'Interfacce NAT non valide: uscita non generata finché non vengono corrette.';
        // Empty the WAN too to avoid implicit fallback to an unintended route.
        $S['masq_ifs'] = '';
        $S['nat_masq'] = 0;
        $S['lan_out_fwd'] = 0;
    }
    if (in_array('docker', (array)($S['apps'] ?? []), true)) {
        $S['apps'] = array_values(array_diff((array)$S['apps'], ['docker']));
        $notes[] = 'API Docker 2375/2376: apertura automatica rimossa';
    }
    // A broad host-service ACCEPT would reintroduce the removed lan-tcp bypass.
    // Do not rewrite manually authored rules or active firewall state.
    $safeRows = [];
    foreach ((array)($S['svc_in'] ?? []) as $r) {
        if (!is_array($r) || empty($r['on'])) { $safeRows[] = $r; continue; }
        $protos = svc_proto_choices((string)($r['proto'] ?? ''));
        $ports = trim((string)($r['ports'] ?? ''));
        $accept = strtoupper((string)($r['act'] ?? 'ACCEPT')) === 'ACCEPT';
        $blocked = $accept && $ports === '' && (in_array('tcp', $protos, true) || in_array('udp', $protos, true)
            || ((string)($r['proto'] ?? '') === '' && trim((string)($r['iif'] ?? '')) !== 'lo')); 
        if ($accept && in_array('tcp', $protos, true) && $ports !== '') {
            foreach (preg_split('/[\s,]+/', $ports, -1, PREG_SPLIT_NO_EMPTY) as $part) {
                if (ctype_digit($part) && in_array((int)$part, [2375,2376], true)) $blocked = true;
                if (preg_match('/^(\d+):(\d+)$/D', $part, $p)
                    && (int)$p[1] <= 2376 && (int)$p[2] >= 2375) $blocked = true;
            }
        }
        if ($blocked) {
            $notes[] = 'Servizio INPUT troppo ampio o API Docker esposta: riga esclusa dalla bozza.';
            continue;
        }
        $safeRows[] = $r;
    }
    $S['svc_in'] = $safeRows;
    // A same-interface connection cannot distinguish upstream and LAN by -i.
    // raw table runs before INPUT and FORWARD; do not drop legitimate discovery
    // or client traffic before per-service firewall rules have a chance.
    $wanIf = trim((string)($S['wan_if'] ?? ''));
    $shared = !empty($S['single_nic'])
        || ($wanIf !== '' && $wanIf === trim((string)($S['lan_if'] ?? '')))
        || ($wanIf !== '' && function_exists('sys_ifaces')
            && count((array)(sys_ifaces()[$wanIf] ?? [])) > 1);
    if (!empty($S['raw_drop']) && ($shared || $wanIf === '')) {
        $S['raw_drop'] = 0;
        $notes[] = 'Filtro raw disattivato nella bozza: necessita di una WAN dedicata; il filtro INPUT/FORWARD resta in funzione.';
    }
    // Connectivity-first is deliberately opt-out. It affects only nonessential,
    // indiscriminate rate drops; application-specific explicit ACLs are retained.
    // Never silently tear down an active firewall, DNS daemon or network link.
    if (!empty($S['continuity_priority'])) {
        foreach (['dos', 'conn_limit', 'lan_cl', 'udp_rl', 'web_rl',
                  'glob_new_limit', 'lan_flood', 'portscan'] as $key) {
            if (!empty($S[$key])) {
                $notes[] = 'Continuità rete: limite generico ' . $key . ' escluso dalla bozza (può bloccare traffico lecito).';
                $S[$key] = 0;
            }
        }
        // Explicit choices such as IoT isolation, QUIC, DoT or service DROP
        // still take effect. Warn in the UI rather than secretly overriding.
        if (!empty($S['quic_block'])) $notes[] = 'QUIC: il blocco UDP 443 può interrompere videochiamate, gaming e app senza fallback TCP.';
        if (!empty($S['dot_block'])) $notes[] = 'DoT: il blocco 853 può interrompere i client configurati per DNS cifrato esterno.';
        if (!empty($S['iso_on']) || !empty($S['guest_on'])) $notes[] = 'Segmentazione: verifica che le eccezioni DNS, DHCP e gestione siano raggiungibili dalle zone previste.';
    }
    foreach (iptm_unsafe_flag_keys() as $key) {
        if (!empty($S[$key])) $notes[] = 'Protezione anti-lockout: opzione ' . $key . ' ignorata nella nuova bozza.';
        $S[$key] = 0;
    }
    // Shared-interface WAN identification is ambiguous on bond0. Unscoped WAN
    // chains can match LAN packets; disable those optional filters in such setups.
    // A WAN bridge/bond may have both LAN and upstream IPv4 addresses on one NIC.
    // Detect this even when legacy settings did not mark single_nic or lan_if.
    $wan = (string)($S['wan_if'] ?? '');
    $wanAddrs = ($wan !== '' && function_exists('sys_ifaces')) ? (sys_ifaces()[$wan] ?? []) : [];
    $sharedWan = !empty($S['single_nic']) || ($wan !== '' && $wan === (string)($S['lan_if'] ?? '')) || count($wanAddrs) > 1;
    if ($sharedWan) {
        foreach (['multicast','web_rl','blockping','ident','amp_block','log_out','portscan'] as $key) {
            if (!empty($S[$key])) $notes[] = 'WAN e LAN condividono l’interfaccia: ' . $key . ' non generata.';
            $S[$key] = 0;
        }
    }
    if (!empty($S['lan_nets']) && (!empty($S['spi']) || !empty($S['final_drop']) || !empty($S['continuity_priority']))) {
        $S['lockout_on'] = 1;
        $must = [];
        $ports = array_filter(array_map('trim', explode(',', (string)($S['mgmt_ports'] ?? ''))),
                              fn($p) => preg_match('/^[0-9]{1,5}$/D', $p) && (int)$p >= 1 && (int)$p <= 65535);
        $ports = array_values(array_diff(array_unique(array_map(fn($p) => (string)(int)$p, $ports)), $must));   // normalizza ("080" -> "80") ed evita doppioni
        $S['mgmt_ports'] = implode(',', array_merge(array_slice($ports, 0, 15 - count($must)), $must));        // multiport: max 15 porte in tutto
    }
    return $S;
}
/** Reject even forced or imported unsafe raw rules; never silently alter unknown rules. */
function iptm_reject_unsafe_rules(string $txt): string {
    $lines = explode("\n", $txt);
    $table = '';
    $section = '';
    $hasSshGuard=str_contains($txt,'# >>> IPTM:ssh-acc');
    foreach ($lines as $n => $line) {
        if (preg_match('/^\s*\*(\S+)\s*$/D',$line,$m)) { $table=$m[1]; $section=''; continue; }
        if (trim($line)==='COMMIT') { $table=$section=''; continue; }
        if (preg_match('/^\s*# >>> IPTM:([A-Za-z0-9_.-]+)/', $line, $m)) {
            $section = $m[1]; continue;
        }
        if (preg_match('/^\s*# <<< IPTM:/', $line)) { $section = ''; continue; }
        if (!preg_match('/^\s*-A\s+\S+\s+/', $line)) continue;
        // Fail closed only for IPTM-owned sections; user rules are diagnosed
        // separately and must not be rewritten without their owner's decision.
        $owned = $section !== '';
        $unsafeManaged = $owned && (
            (preg_match('/^(allow-(in|fw)$|fqa-)/',$section) && preg_match('/\s-j\s+ACCEPT\b/',$line)) ||
            (in_array($section,['lan-tcp','docker-net'],true) && preg_match('/\s-j\s+ACCEPT\b/', $line) && !preg_match('/^-A INPUT -i [A-Za-z0-9_.-]+ -s /',$line)) ||
            (str_starts_with($section, 'svc-in-') && preg_match('/^-A\s+INPUT\b.*\s-p\s+tcp\b.*\s-j\s+ACCEPT\b/', $line)
                && !preg_match('/--dports?\s+/', $line)) ||
            ($section === 'apps' && str_contains($line, 'IPTM-app:docker')
                && preg_match('/\s-j\s+ACCEPT\b/', $line)) ||
            ($section === 'raw-drop' && preg_match('/^-A\s+PREROUTING\b.*\s-j\s+DROP\b/', $line)
                && !preg_match('/\s-i\s+/', $line)) ||
            ($section === 'lockout' && preg_match('/(?:^|\s)-s\s+0\.0\.0\.0\/0\b/', $line)) ||
            ($section === 'lockout' && $hasSshGuard && preg_match('/\s-p\s+tcp\b/', $line) &&
                preg_match('/--dports?\s+([0-9,:]+)/',$line,$ports) &&
                in_array('22',explode(',',$ports[1]),true) && preg_match('/\s-j\s+ACCEPT\b/',$line)) ||
            ($section === 'svc-fwd' && preg_match('/^-A\s+FORWARD\b.*\s-o\s+wg[a-zA-Z0-9_.-]*\b/', $line) &&
                preg_match('/\s-j\s+ACCEPT\b/',$line) &&
                !preg_match('/\s(?:-s|-d|--ctstate|--dport|--dports)\s+/', $line))
        );
        $unsafe = ($unsafeManaged ||
            (str_contains($line, '--invert') && str_contains($line, '-m rpfilter') && !($section==='raw-rpf' && preg_match('/^-A PREROUTING -i [A-Za-z0-9_.-]+ -m rpfilter --loose --invert -j DROP$/D',trim($line)))) ||
            (bool)preg_match('/\s-j\s+SYNPROXY(?:\s|$)/', $line) ||
            (bool)preg_match('/\s-j\s+TARPIT(?:\s|$)/', $line) ||
            (bool)preg_match('/^-A\s+(PREROUTING|OUTPUT)\b.*\s-j\s+CT\s+--notrack\b/', $line) ||
            (preg_match('/^\s*-A\s+PREROUTING\b.*--ctstate\s+INVALID\b.*\s-j\s+DROP\b/', $line) &&
                !($table==='mangle' && $section==='mangle-invalid' && trim($line)==='-A PREROUTING -m conntrack --ctstate INVALID -j DROP')) ||
            (bool)preg_match('/^-A\s+FORWARD\s+-j\s+IPTM-WAN-FWI\s*$/', trim($line))
        );
        if ($unsafe) return 'Bozza IPv4 non applicabile: regola ad alto rischio alla riga ' . ($n+1)
            . ' (' . trim($line) . '). Eliminala o rigenera la bozza protetta. “Forza” non aggira questo controllo.';
    }
    return '';
}
/** Host OUTPUT restriction plan shared by both generators and preflight.
 * Common and per-protocol exceptions only RETURN; replies remain unaffected.
 * UNTRACKED/INVALID traffic cannot evade the port restriction by lacking a direction. */
function iptm_host_egress_plan(array $S,int $family): array {
    if(!in_array($family,[4,6],true))throw new InvalidArgumentException('Famiglia OUTPUT non valida.');
    $suffix=$family===6?'6':'';$chain=$family===6?'IPTM6-HOST-EGRESS':'IPTM-HOST-EGRESS';
    $parse=static function(string $key)use($S,$family):array{
        $raw=$S[$key]??'';
        if(!is_string($raw))throw new InvalidArgumentException('Campo OUTPUT non valido: '.$key);
        if($family===6)return array_map(static fn($ip)=>$ip.'/128',iptm_protocol_exception_hosts($raw,6));
        $nets=iptm_vpn_networks($raw);if($raw!==''&&!$nets)throw new InvalidArgumentException('Eccezioni OUTPUT non valide: '.$key);return $nets;
    };
    $common=$parse('host_egress_allow'.$suffix);$jumps=[];$body=[];
    foreach(['tcp','udp'] as $proto){
        $ports=$S['host_egress_'.$proto.$suffix]??'';
        if(!is_string($ports)||!v_ok('ports',$ports))throw new InvalidArgumentException('Porte OUTPUT non valide: '.$proto.$suffix);
        $allow=$parse('host_egress_allow_'.$proto.$suffix);
        if($ports==='')continue;
        $base='-A OUTPUT ! -o lo -p '.$proto.' '.port_opt($ports).' -m conntrack ';
        $jumps[]=$base.'--ctdir ORIGINAL -j '.$chain;
        $jumps[]=$base.'--ctstate INVALID,UNTRACKED -j '.$chain;
        foreach($allow as $net)if(!in_array($net,$common,true))$body[]='-A '.$chain.' -p '.$proto.' -d '.$net.' -j RETURN';
    }
    if(!$jumps)return [];
    $body=array_merge(array_map(static fn($net)=>'-A '.$chain.' -d '.$net.' -j RETURN',$common),$body,['-A '.$chain.' -j DROP']);
    return ['OUTPUT'=>$jumps,$chain=>$body];
}
function iptm_host_egress_integrity(string $text,array $S,int $family): string {
    try{
        $plan=iptm_host_egress_plan($S,$family);if(!$plan)return '';
        $filter=iptm46_index($text)['filter'];
        foreach($plan as $chain=>$rules){
            $actual=$filter[$chain]['rules']??[];
            if($chain==='OUTPUT'){
                if(array_slice($actual,0,count($rules))!==$rules)throw new RuntimeException('precedenza OUTPUT');
                foreach($rules as $rule)if(count(array_keys($actual,$rule,true))!==1)throw new RuntimeException('salto OUTPUT duplicato');
            }elseif(($filter[$chain]['policy']??'')!=='-'||$actual!==$rules)throw new RuntimeException('catena OUTPUT alterata');
        }
        return '';
    }catch(Throwable $e){return 'Restrizioni OUTPUT IPv'.$family.': '.$e->getMessage().'. Rigenera la bozza; nessuna applicazione.';}
}

/** A temporal ceiling for an existing IPv4 forwarding permission.
 * Matches the original conntrack tuple in both packet directions. It never grants.
 * Each line: LAN source|original destination|tcp/udp|single port|start UTC|end UTC.
 */

/** Compare only managed IPv4 DNAT rows, in generator order.
 * An overlap is not an assertion of live reachability or external rule order.
 */
function iptm_forward_overlap(array $rows,int $limit=100): array {
    if(count($rows)>512)throw new RuntimeException('Analisi inoltri: massimo 512 righe.');
    $valid=[];$position=0;$limit=max(1,min(200,$limit));
    foreach($rows as $r){
        $position++;
        if(!is_array($r))throw new RuntimeException('Analisi inoltri: riga non valida.');
        if(empty($r['on']))continue;
        foreach(['eport','tport','ip','src','proto','name'] as $k)if(!is_string($r[$k]??null))throw new RuntimeException('Analisi inoltri: campo non valido.');
        if(!in_array($r['proto'],['tcp','udp','both'],true)||$r['eport']===''||!v_ok('ports',$r['eport'])||str_contains($r['eport'],',')||!v_ok('port',$r['tport'])||!filter_var($r['ip'],FILTER_VALIDATE_IP,FILTER_FLAG_IPV4)||!v_ok('nets',$r['src'])||str_contains($r['src'],','))throw new RuntimeException('Analisi inoltri: riga non valida.');
        [$lo,$hi]=array_pad(explode(':',$r['eport'],2),2,null);
        $source=$r['src']===''?'0.0.0.0/0':$r['src'];
        [$addr,$bits]=array_pad(explode('/',$source,2),2,'32');
        $bits=(int)$bits;
        $mask=$bits===0?0:((0xffffffff<<(32-$bits))&0xffffffff);
        $start=ip2long($addr)&$mask;$end=$start|(~$mask&0xffffffff);
        $valid[]=['position'=>$position,'name'=>$r['name'],'lo'=>(int)$lo,'hi'=>(int)($hi??$lo),'start'=>$start,'end'=>$end,'proto'=>$r['proto']==='both'?['tcp','udp']:[$r['proto']],'ip'=>$r['ip'],'port'=>$r['tport']===''?null:(int)$r['tport']];
    }
    $count=0;$conflicts=0;$result=[];
    foreach($valid as $i=>$a)for($j=$i+1,$n=count($valid);$j<$n;$j++){
        $b=$valid[$j];$proto=array_intersect($a['proto'],$b['proto']);
        $lo=max($a['lo'],$b['lo']);$hi=min($a['hi'],$b['hi']);
        $span=$lo===$hi?(string)$lo:(string)$lo.'–'.(string)$hi;
        if(!$proto||$lo>$hi||max($a['start'],$b['start'])>min($a['end'],$b['end']))continue;
        $same=$a['ip']===$b['ip']&&($a['port']===$b['port']||($lo===$hi&&($a['port']??$lo)===($b['port']??$lo)));
        $covers=$a['lo']<=$b['lo']&&$a['hi']>=$b['hi']&&$a['start']<=$b['start']&&$a['end']>=$b['end']&&!array_diff($b['proto'],$a['proto']);
        $count++;if(!$same)$conflicts++;
        if(count($result)<$limit)$result[]=[
            $a['position'].($a['name']!==''?' · '.$a['name']:''),$b['position'].($b['name']!==''?' · '.$b['name']:''),
            implode(', ',$proto),$span,
            $same?'Stessa destinazione nell’intersezione':'Destinazioni diverse nell’intersezione',
            $covers?'Prima riga copre la seconda':'Sovrapposizione parziale'
        ];
    }
    return ['total'=>$count,'conflicts'=>$conflicts,'rows'=>$result,'truncated'=>$count>count($result)];
}

function iptm_time_gate4_plan(array $S): array {
    $raw=$S['time_gate4']??'';
    if(!is_string($raw)||strlen($raw)>8192)throw new RuntimeException('Limite temporale: elenco non valido.');
    if(trim($raw)==='')return [];
    $lan=iptm_trusted_lan_nets((string)($S['lan_nets']??''));
    $lines=preg_split('/\r?\n/',trim($raw));if(count($lines)>32)throw new RuntimeException('Limite temporale: massimo 32 righe.');
    $plan=['FORWARD'=>[]];$tuples=[];
    foreach($lines as $line){
        if(trim($line)==='')continue;
        $fields=array_map('trim',explode('|',$line));
        if(count($fields)!==6)throw new RuntimeException('Limite temporale: sei campi per riga.');
        [$source,$dest,$proto,$port,$start,$end]=$fields;
        $src=iptm_vpn_guard_scopes($source,4);$dst=iptm_vpn_guard_scopes($dest,4);
        if(count($src)!==1||count($dst)!==1||!iptm_scope_within_lan($src[0],$lan)||!in_array($proto,['tcp','udp'],true)||$port===''||!v_ok('port',$port)||$start===''||$end==='')throw new RuntimeException('Limite temporale: sorgente LAN, destinazione, protocollo, porta e date espliciti obbligatori.');
        // Exact hosts avoid ambiguity with overlapping independently timed subnet grants.
        if(!str_ends_with($src[0],'/32')||!str_ends_with($dst[0],'/32')||$src===$dst)throw new RuntimeException('Limite temporale: usare due host IPv4 distinti.');
        $src=explode('/',$src[0],2)[0];$dst=explode('/',$dst[0],2)[0];
        $oct=(int)explode('.',$dst)[0];
        if($oct===0||$oct===127||$oct>=224)throw new RuntimeException('Limite temporale: destinazione non unicast.');
        $cal=iptm_acl_calendar(['time_basis'=>'utc','active_from'=>$start,'active_until'=>$end]);
        $tuple=implode('|',[$src,$dst,$proto,$port]);
        if(isset($tuples[$tuple]))throw new RuntimeException('Limite temporale: tuple duplicate.');
        $tuples[$tuple]=true;$chain='IPTM-TG-'.substr(hash('sha256',$tuple),0,16);
        if(isset($plan[$chain]))throw new RuntimeException('Limite temporale: collisione identificativi.');
        $plan['FORWARD'][]="-A FORWARD -p $proto -m conntrack --ctproto $proto --ctorigsrc $src --ctorigdst $dst --ctorigdstport $port -j $chain";
        // Untracked traffic has no original tuple. Deny these exact packet
        // endpoints in both directions rather than treating them as authorized.
        $plan['FORWARD'][]="-A FORWARD -s $src -d $dst -p $proto --dport $port -m conntrack --ctstate UNTRACKED -j DROP";
        $plan['FORWARD'][]="-A FORWARD -s $dst -d $src -p $proto --sport $port -m conntrack --ctstate UNTRACKED -j DROP";
        $plan[$chain]=["-A $chain -m time".$cal['args'].' -j RETURN',"-A $chain -j DROP"];
    }
    return $plan['FORWARD']?$plan:[];
}


/** A temporal ceiling, not a grant. Local mode covers INPUT and reply OUTPUT.
 * IPv4 local: source|destination|proto|port|start|end.
 * IPv6: local/forward|source|destination|proto|port|start|end.
 */
function iptm_time_gate_extended(array $S,int $family,?array $V=null): array {
    if(!in_array($family,[4,6],true))throw new RuntimeException('Famiglia limite temporale non valida.');
    $V=$V??(is_array($S['v6']??null)?$S['v6']:[]);
    $raw=$family===4?($S['time_gate_local4']??''):($V['time_gate6']??'');
    if(!is_string($raw)||strlen($raw)>8192)throw new RuntimeException('Limite temporale: elenco non valido.');
    if(trim($raw)==='')return [];
    $lan=$family===4?iptm_trusted_lan_nets((string)($S['lan_nets']??'')):'';
    if($family===6){
        if(empty($V['on'])||!in_array($V['mode']??'', ['host','router'],true)||!iptm_policy_interface((string)($V['lan_if']??'')))throw new RuntimeException('Limite IPv6: configurare la LAN IPv6.');
        $prefixes=iptm_vpn_guard_scopes($V['lan_prefix']??'',6,false);
    }
    $lines=preg_split('/\r?\n/',trim($raw));if(count($lines)>32)throw new RuntimeException('Limite temporale: massimo 32 righe.');
    $plan=[];$tuples=[];
    foreach($lines as $line){
        if(trim($line)==='')continue;
        $f=array_map('trim',explode('|',$line));
        if(count($f)!==($family===4?6:7))throw new RuntimeException('Limite temporale: numero campi non valido.');
        $mode=$family===4?'local':array_shift($f);
        if(!in_array($mode,['local','forward'],true)||($mode==='forward'&&(($V['mode']??'')!=='router'||($V['lan_if']??'')===($V['wan_if']??''))))throw new RuntimeException('Limite temporale: modalità transito non valida.');
        [$source,$dest,$proto,$port,$start,$end]=$f;
        $src=iptm_vpn_guard_scopes($source,$family);$dst=iptm_vpn_guard_scopes($dest,$family);
        $mask=$family===4?'/32':'/128';
        if(count($src)!==1||count($dst)!==1||!str_ends_with($src[0],$mask)||!str_ends_with($dst[0],$mask)||$src===$dst||!in_array($proto,['tcp','udp'],true)||$port===''||!v_ok('port',$port)||$start===''||$end==='')throw new RuntimeException('Limite temporale: due host distinti, TCP/UDP, porta e date obbligatori.');
        $srcNet=$src[0];$src=explode('/',$srcNet,2)[0];$dst=explode('/',$dst[0],2)[0];
        if($family===4){
            if(!iptm_scope_within_lan($srcNet,$lan))throw new RuntimeException('Limite temporale: sorgente fuori LAN.');
            $oct=(int)explode('.',$dst)[0];
            if($oct===0||$oct===127||$oct>=224)throw new RuntimeException('Limite temporale: destinazione non unicast.');
        }else{
            foreach([$src,$dst] as $ip)if(!iptm_prefix_contains_host('2000::/3',$ip)&&!iptm_prefix_contains_host('fc00::/7',$ip))throw new RuntimeException('Limite IPv6: solo unicast globale/ULA.');
            $inside=false;foreach($prefixes as $net)if(iptm_prefix_contains_host($net,$src)){$inside=true;break;}
            if(!$inside)throw new RuntimeException('Limite IPv6: sorgente fuori LAN.');
        }
        $cal=iptm_acl_calendar(['time_basis'=>'utc','active_from'=>$start,'active_until'=>$end]);
        $tuple=implode('|',[$mode,$src,$dst,$proto,$port]);
        if(isset($tuples[$tuple]))throw new RuntimeException('Limite temporale: tupla duplicata.');
        $tuples[$tuple]=true;$child='IPTM-TL-'.substr(hash('sha256',$tuple),0,16);
        if(isset($plan[$child]))throw new RuntimeException('Limite temporale: collisione catene.');
        $parents=$mode==='local'?['INPUT'=>' ! -i lo','OUTPUT'=>' ! -o lo']:['FORWARD'=>''];
        foreach($parents as $parent=>$extra){
            $base="-A $parent$extra";
            $plan[$parent][]="$base -p $proto -m conntrack --ctproto $proto --ctorigsrc $src --ctorigdst $dst --ctorigdstport $port -j $child";
            if($parent!=='OUTPUT')$plan[$parent][]="$base -s $src -d $dst -p $proto --dport $port -m conntrack --ctstate UNTRACKED -j DROP";
            if($parent!=='INPUT')$plan[$parent][]="$base -s $dst -d $src -p $proto --sport $port -m conntrack --ctstate UNTRACKED -j DROP";
        }
        $plan[$child]=["-A $child -m time".$cal['args'].' -j RETURN',"-A $child -j DROP"];
    }
    return $plan;
}


/** Default-deny outbound routed access on an explicitly selected VLAN.
 * An approved MAC only returns to the ordinary policy; it is not authentication. */
function iptm_quarantine_plan(array $S,?array $links=null): array {
    $raw=$S['quarantine_vlan']??'';
    if(!is_string($raw)||strlen($raw)>4096)throw new RuntimeException('Quarantena: configurazione non valida.');
    if($raw==='')return [];
    $parts=explode('|',$raw);
    if(count($parts)!==2)throw new RuntimeException('Quarantena: formato VLAN|MAC,MAC.');
    [$iface,$macs]=array_map('trim',$parts);
    $V=is_array($S['v6']??null)?$S['v6']:[];
    if(!iptm_policy_interface($iface)||!empty($S['single_nic'])||in_array($iface,[$S['lan_if']??'', $S['wan_if']??'', $S['wg_if']??'', $V['lan_if']??'', $V['wan_if']??'', $V['wg_if']??''],true)||in_array($iface,iptm_internet_egress_ifaces($S),true))throw new RuntimeException('Quarantena: usare VLAN distinta dalle interfacce di gestione, WAN e VPN.');
    if($links===null){
        [$rc,$out]=run([BIN_IP,'-j','-d','link','show','dev',$iface],null,4.0,65536);
        if($rc!==0||!is_string($out)||strlen($out)>65536)throw new RuntimeException('Quarantena: VLAN non verificabile.');
        $links=json_decode($out,true,32,JSON_THROW_ON_ERROR);
    }
    if(!array_is_list($links)||count($links)!==1||($links[0]['ifname']??null)!==$iface||($links[0]['linkinfo']['info_kind']??null)!=='vlan'||!empty($links[0]['master']))throw new RuntimeException('Quarantena: serve VLAN esistente non slave.');
    $ids=$macs===''?[]:explode(',',$macs);
    if(count($ids)>128)throw new RuntimeException('Quarantena: massimo 128 MAC.');
    $allowed=[];
    foreach($ids as $mac){
        $mac=strtolower(trim($mac));
        if(!preg_match('/^(?:[0-9a-f]{2}:){5}[0-9a-f]{2}$/D',$mac)||$mac==='00:00:00:00:00:00'||(hexdec(substr($mac,0,2))&1)||isset($allowed[$mac]))throw new RuntimeException('Quarantena: MAC duplicato o non unicast.');
        $allowed[$mac]=true;
    }
    $chain='IPTM-QUARANTINE';
    $rules=[];
    foreach(array_keys($allowed) as $mac)$rules[]="-A $chain -m mac --mac-source $mac -j RETURN";
    $rules[]="-A $chain -j DROP";
    return ['FORWARD'=>["-A FORWARD -i $iface -j $chain"],$chain=>$rules];
}

/** Logical suspension, not ip link down. Keep the saved configuration so
 * re-enabling a NIC restores its scopes on the next explicit regeneration. */
function iptm47_effective_network(array $S): array {
    $rawIf=$S['inactive_ifs']??'';$rawNet=$S['inactive_nets']??'';
    if(!is_string($rawIf)||!is_string($rawNet)||!v_ok('ifs',$rawIf)||!v_ok('nets',$rawNet))throw new RuntimeException('Interfacce/reti sospese: formato non valido.');
    $ifs=array_values(array_unique(array_filter(explode(',',$rawIf))));
    $retired=[];foreach(iptm_vpn_networks($rawNet) as $n)$retired[]=net_of($n);
    if($rawNet!==''&&!$retired)throw new RuntimeException('Reti sospese: specificare CIDR IPv4 non universali.');
    if(!$ifs&&!$retired)return [$S,[],[]];
    if(count($ifs)>16||count($retired)>32)throw new RuntimeException('Troppe interfacce/reti sospese.');
    $primary=array_filter([(string)($S['wan_if']??''),(string)($S['lan_if']??''),(string)($S['wg_if']??'wg0'),'lo']);
    foreach($ifs as $iface)if(!iptm_policy_interface($iface)||in_array($iface,$primary,true))throw new RuntimeException('Impossibile sospendere una interfaccia primaria/VPN: '.$iface);
    $known=function_exists('sys_ifaces')?sys_ifaces():[];
    $routes=function_exists('iptm_ingress_routes')?iptm_ingress_routes():[];
    $maps=iptm_lan_ingress_pairs((string)($S['lan_ingress_map']??''));
    $lans=iptm_vpn_networks((string)($S['lan_nets']??''));
    foreach($lans as $net){
        $scope=net_of($net);$found=[];
        foreach($maps as $n=>$iface)if(iptm_scope_within_lan($scope,$n))$found[$iface]=true;
        if(!$found){foreach($known as $iface=>$addresses)foreach((array)$addresses as $address)if(iptm_scope_within_lan($scope,$address))$found[$iface]=true;
            foreach($routes as $route)if(!empty($route['direct'])&&iptm_scope_within_lan($scope,$route['net']))$found[$route['dev']]=true;}
        if($found&&!array_diff(array_keys($found),$ifs))$retired[]=$scope;
    }
    $retired=array_values(array_unique($retired));sort($retired,SORT_STRING);
    $overlap=static fn($a,$b)=>iptm_scope_within_lan(net_of($a),net_of($b))||iptm_scope_within_lan(net_of($b),net_of($a));
    $covered=static fn($n)=>$retired&&iptm_scope_within_lan(net_of($n),implode(',',$retired));
    foreach($retired as $n){
        foreach(iptm_vpn_networks((string)($S['wg_net']??'')) as $peer)if($overlap($n,$peer))throw new RuntimeException('Rete sospesa sovrapposta a WireGuard: '.$n);
        foreach($primary as $iface)foreach((array)($known[$iface]??[]) as $address)if($overlap($n,$address))throw new RuntimeException('Rete sospesa sovrapposta a un indirizzo primario: '.$n);
        foreach($lans as $lan)if($overlap($n,$lan)&&!$covered($lan))throw new RuntimeException('Rete sospesa sovrapposta parzialmente a una LAN attiva: '.$n);
    }
    foreach(['lan_nets','ssh_nets','mgmt_nets','egress_allow'] as $key){
        $parts=array_filter(explode(',',(string)($S[$key]??'')));
        $S[$key]=implode(',',array_values(array_filter($parts,fn($n)=>!v_ok('nets',$n)||!$covered($n))));
    }
    foreach(['lan_ingress_map','nat_zone_map'] as $key){
        $raw=(string)($S[$key]??'');if($raw!==''&&!iptm_lan_ingress_map_valid($raw))throw new RuntimeException('Mappa '.$key.' non valida.');
        $entries=iptm_lan_ingress_pairs($raw);$kept=[];
        foreach($entries as $net=>$iface)if(!in_array($iface,$ifs,true)&&!$covered($net))$kept[]=$net.'='.$iface;
        $S[$key]=implode(',',$kept);
        if($key==='nat_zone_map'&&$raw!==''&&!$kept)$S['nat_masq']=0;
    }
    foreach(['dot_except4','quic_except4'] as $key)if(!empty($S[$key]))$S[$key]=implode(',',array_filter(iptm_protocol_exception_hosts($S[$key],4),fn($host)=>!$covered($host)));
    foreach(['external_ifs','internet_ifs','masq_ifs'] as $key){
        $raw=(string)($S[$key]??'');if($raw!==''&&!v_ok('ifs',$raw))throw new RuntimeException('Elenco '.$key.' non valido.');
        $S[$key]=implode(',',array_diff(array_filter(explode(',',$raw)),$ifs));
        if($raw!==''&&$S[$key]===''&&$key==='masq_ifs')$S['nat_masq']=0;
        if($raw!==''&&$S[$key]===''&&$key==='internet_ifs')throw new RuntimeException('Nessuna uscita Internet residua dopo la sospensione.');
    }
    foreach(['svc_in','svc_fwd'] as $key)if(isset($S[$key])&&is_array($S[$key]))foreach($S[$key] as &$row){
        if(!is_array($row)||empty($row['on'])||strtoupper((string)($row['act']??'ACCEPT'))!=='ACCEPT')continue;
        if(in_array($row['iif']??'',$ifs,true)||in_array($row['oif']??'',$ifs,true)){$row['on']=0;continue;}
        foreach(['src','dst'] as $field)if(is_string($row[$field]??null)&&iptm_vpn_networks($row[$field])&&!str_contains($row[$field],',')&&$covered($row[$field]))$row['on']=0;
    }unset($row);
    return [$S,$ifs,$retired];
}
/** Remove only IPv4 CIDRs wholly covered by another RETURN in the same
 * unconditional destination-only exclusion block. Retain the original order
 * and notation of survivors; never merge adjacent ranges or widen coverage. */
function iptm48_egress_exclusions(array $nets): array {
    $nets=array_values(array_unique($nets)); $out=[];
    foreach($nets as $i=>$net){
        $a=str_contains($net,'/')?$net:$net.'/32'; $covered=false;
        foreach($nets as $j=>$other){
            if($i===$j)continue;
            $b=str_contains($other,'/')?$other:$other.'/32';
            if(iptm_scope_within_lan($a,$b) && (!iptm_scope_within_lan($b,$a)||$j<$i)){$covered=true;break;}
        }
        if(!$covered)$out[]=$net;
    }
    return $out;
}
/** Independent feed matching, shared log budget per direction. No match
 * aggregation, no change to feed selection, no dependency on new IPSet types. */
function iptm705_blacklist_exclusions(array $S,array $lan,?array $known=null): array {
    $technical=['127.0.0.0/8','169.254.0.0/16','224.0.0.0/4'];
    $private=['10.0.0.0/8','172.16.0.0/12','192.168.0.0/16','100.64.0.0/10'];
    if(empty($S['bl_local_only']))return [$private[0],$private[1],$private[2],$technical[0],$technical[1],$private[3],$technical[2]];
    $known=$known??sys_ifaces();if(!$known)throw new RuntimeException('Blacklist: reti connesse non verificabili; bozza conservata.');
    $ex=array_merge($technical,$lan,iptm_vpn_networks((string)($S['wg_net']??'')),iptm_vpn_networks((string)($S['guest_nets']??'')),iptm_vpn_networks((string)($S['iso_nets']??'')));
    foreach($known as $iface=>$addresses)foreach((array)$addresses as $address){
        if(!is_string($address)||!v_ok('nets',$address))continue;
        $net=net_of($address);if($net!==''&&iptm_scope_within_lan($net,implode(',',$private)))$ex[]=$net;
    }
    return iptm48_egress_exclusions($ex);
}
function iptm705_blacklist_integrity(string $text,array $S): string {
    if(empty($S['bl_local_only']))return '';
    try{
        [$sections]=gen_sections($S);$expected=[];
        foreach($sections as $section)if($section['t']==='filter'&&in_array($section['c'],['IPTM-BL','IPTM-BLD'],true))$expected[$section['c']][]=$section;
        $clean=parse_rules(zero_skeleton());regen($clean,$S);$canonical=iptm46_index(ser($clean))['filter'];$actual=iptm46_index($text)['filter'];
        foreach($expected as $chain=>$unused)if(($actual[$chain]['policy']??'')!=='-'||($actual[$chain]['rules']??[])!==($canonical[$chain]['rules']??[]))throw new RuntimeException('esclusioni o feed modificati: '.$chain);
        return '';
    }catch(Throwable $e){return 'Blacklist modalità locale: '.$e->getMessage().'. Rigenerare la bozza.';}
}
function iptm48_feed_log_plan(array $S): array {
    $plan=[];
    if(empty($S['bl_log'])||!empty($S['bl_aggregate']))return $plan;
    foreach(['src'=>['IPTM-BL','IPTM-BL-LOG-S','out'],'dst'=>['IPTM-BLD','IPTM-BL-LOG-D','in']] as $dir=>[$parent,$chain,$excluded]){
        $matches=[];
        foreach(list_sets($S) as $set=>$scope)if($scope!==$excluded)$matches[]="-A $parent -m set --match-set $set $dir -j $chain";
        if(count($matches)>2)$plan[$dir]=['parent'=>$parent,'chain'=>$chain,'matches'=>$matches,'rules'=>["-A $chain -m limit --limit 5/min --limit-burst 10 -j LOG --log-prefix \"IPTM-BL: \" --log-level 4","-A $chain -j DROP"]];
    }
    return $plan;
}
function iptm48_feed_reserved_reference(string $rule): bool {
    return preg_match('/(?:^\s*-A\s+|(?:^|\s)(?:-j|--jump|-g|--goto)\s+)(?:IPTM-BL-LOG-S|IPTM-BL-LOG-D)(?:\s|$)/D',$rule)===1;
}
/** A shared chain must be terminal and reachable only from its own feed
 * matches. Existing unoptimized drafts remain valid until regenerated. */
function iptm48_feed_log_integrity(string $text,array $S): string {
    if(!preg_match('/(?:IPTM-BL-LOG-S|IPTM-BL-LOG-D)/',$text))return '';
    try{
        $plan=iptm48_feed_log_plan($S); $tables=iptm46_index($text); $filter=$tables['filter'];
        $expected=[];foreach($plan as $entry)$expected[$entry['chain']]=$entry;
        foreach(['IPTM-BL-LOG-S','IPTM-BL-LOG-D'] as $name){
            if(!isset($filter[$name])){
                if(isset($expected[$name]))throw new RuntimeException('Catena log feed attesa assente: '.$name);
                foreach($filter as $chain=>$data)foreach($data['rules'] as $r)if(preg_match('/(?:^|\s)(?:-j|--jump|-g|--goto)\s+'.preg_quote($name,'/').'(?:\s|$)/D',$r))throw new RuntimeException('Catena log feed mancante: '.$name);
                continue;
            }
            $entry=$expected[$name]??null;
            if(!$entry||$filter[$name]['policy']!=='-'||$filter[$name]['rules']!==$entry['rules'])throw new RuntimeException('Catena log feed alterata: '.$name);
            $actual=[];
            foreach($filter as $chain=>$data)foreach($data['rules'] as $r)if(preg_match('/(?:^|\s)(?:-j|--jump|-g|--goto)\s+'.preg_quote($name,'/').'(?:\s|$)/D',$r))$actual[]=$r;
            if($actual!==$entry['matches'])throw new RuntimeException('Riferimenti log feed alterati: '.$name);
        }
        foreach($tables as $table=>$chains)if($table!=='filter')foreach($chains as $name=>$data){
            if(in_array($name,['IPTM-BL-LOG-S','IPTM-BL-LOG-D'],true))throw new RuntimeException('Catena log feed fuori filter.');
            foreach($data['rules'] as $r)if(iptm48_feed_reserved_reference($r))throw new RuntimeException('Riferimento log feed fuori filter.');
        }
        return '';
    }catch(Throwable $e){return 'Log blacklist: '.$e->getMessage().' Rigenerare la bozza.';}
}

function gen_sections(array $S): array {
    [$S,$suspendedIfs,$suspendedNets]=iptm47_effective_network($S);
    $quarantine=iptm_quarantine_plan($S);
    $nat11=iptm_nat11_plan($S);
    $extendedGate4=iptm_time_gate_extended($S,4);
    $timeGate4=iptm_time_gate4_plan($S);
    foreach([4,6] as $family)iptm_vpn_guard_plan($S,$family);
    iptm_proton_plan($S);
    // Reject malformed active service rows before default normalization can drop them.
    foreach (['svc_in','svc_fwd'] as $key) if (array_key_exists($key,$S)) {
        if (!is_array($S[$key])||count($S[$key])>2048) throw new RuntimeException('Elenco servizi non valido o troppo grande: '.$key);
        foreach ($S[$key] as $row) {
            if (!is_array($row)) throw new RuntimeException('Riga servizio non valida: '.$key);
            foreach (['on','after'] as $flag) {
                if (array_key_exists($flag,$row) && !in_array($row[$flag],[0,1,'0','1',false,true],true))
                    throw new RuntimeException('Indicatore servizio non valido: '.$key.'/'.$flag.'. Bozza precedente conservata.');
            }
            if (empty($row['on'])) continue;
            foreach (['name','iif','oif','src','dst','proto','ports','ct','act'] as $field) if (array_key_exists($field,$row)&&!is_string($row[$field])) throw new RuntimeException('Campo servizio non valido: '.$field);
        }
    }
    if (array_key_exists('acl',$S) && !is_array($S['acl'])) throw new RuntimeException('Elenco ACL non valido.');
    // Validate security-sensitive settings before default normalization can erase an explicit restriction.
    $checks=['dot_except4'=>'hosts4','dot_except6'=>'hosts6','quic_except4'=>'hosts4','quic_except6'=>'hosts6','raw_tcp'=>'ports','raw_udp'=>'ports','guest_ports'=>'ports','guest_allow'=>'nets','guest_nets'=>'nets','iso_nets'=>'nets','egress_ports'=>'ports','host_egress_tcp'=>'ports','host_egress_udp'=>'ports','host_egress_allow'=>'nets','egress_allow'=>'nets','dmz_excl'=>'ports','dmz_ip'=>'ip','spoof_nets'=>'nets','mac_allow'=>'macs','mac_block'=>'macs','ld_prefix'=>'prefix','ld_src_rate'=>'rate','ld_glob_rate'=>'lrate','log_rate'=>'lrate','ssh_acc_port'=>'port','dns_ip'=>'ip'];
    foreach($checks as $key=>$kind) if(array_key_exists($key,$S)) {
        $value=$S[$key];
        if ((!is_string($value)&&!is_int($value)) || !v_ok($kind,(string)$value))
            throw new RuntimeException('Impostazione firewall non valida: '.$key.'. Bozza precedente conservata.');
    }
    foreach(['guest_allow','egress_allow','host_egress_allow'] as $key) if (!empty($S[$key]) && !iptm_vpn_networks((string)$S[$key]))
        throw new RuntimeException('Eccezione non valida o universale: '.$key);
    if(isset($S['lan_ingress_map'])&&!is_string($S['lan_ingress_map']))throw new RuntimeException('Mappa ingressi non valida.');
    if(isset($S['internet_ifs'])&&!is_string($S['internet_ifs']))throw new RuntimeException('Uscite Internet non valide.');
    if (!empty($S['lan_ingress_map']) && ($ingressErrors=iptm_ingress_map_errors($S))) throw new RuntimeException(implode('; ',$ingressErrors).'. Bozza precedente conservata.');
    if(!empty($S['internet_ifs'])&&!iptm_internet_egress_ifaces($S))throw new RuntimeException('Uscite Internet non valide. Bozza precedente conservata.');
    foreach(['docker_dns_guard4','bl_local_only'] as $flag)if(array_key_exists($flag,$S)&&!in_array($S[$flag],[0,1,'0','1',false,true],true))throw new RuntimeException('Impostazione firewall non valida: '.$flag);
    if(isset($S['wg_profiles4'])&&!is_string($S['wg_profiles4']))throw new RuntimeException('Profili VPN: valore non valido.');
    if(array_key_exists('docker_published4',$S)&&!is_string($S['docker_published4']))throw new RuntimeException('Docker: configurazione non valida.');
    if(array_key_exists('docker_extra_bridges4',$S)&&!is_string($S['docker_extra_bridges4']))throw new RuntimeException('Docker: elenco bridge non valido.');
    iptm_nat_zone_map($S);
    iptm_host_egress_plan($S,4);iptm_host_egress_plan($S,6);
    $sec = []; $warn = []; $S = iptm_safe_settings(settings_with_defaults($S), $warn); $mgmt = iptm_management_nets($S); $lan = array_values(array_filter(explode(',', $S['lan_nets']))); $single = !empty($S['single_nic']) || ($S['wan_if']!=='' && $S['wan_if']===$S['lan_if']); $S['single_nic']=(int)$single; $ready = wan_ready($S); $wanc = [];
    if ($single) { $warn[]='Topologia a interfaccia unica: IPTM filtra solo il traffico che lo attraversa. Verificare gateway dei client e isolamento L2/VLAN.'; if(function_exists('iptm_redirect_status')){ $redirect=iptm_redirect_status($S); if($redirect['enabled']||$redirect['unknown'])$warn[]='ICMP Redirect: '.($redirect['enabled']?'attivo su '.implode(', ',$redirect['enabled']).'. ':'').($redirect['unknown']?'stato non disponibile per '.implode(', ',$redirect['unknown']).'. ':'').'Nessuna modifica automatica ai sysctl.'; } }
    if (!empty($S['iot_policies'])) $warn[]='IoT MAC: isolamento L3, non impedisce traffico diretto L2, cambio MAC o IPv6 non gestito. Verificare la bozza IPv6 e usare VLAN per isolamento effettivo.';
    // Non applica correzioni implicite: segnala combinazioni che possono
    // impedire la navigazione ai client quando il gateway conserva OUTPUT.
    if (!empty($S['final_drop']) && $lan && empty($S['lan_out_fwd']))
        $warn[] = 'Navigazione client: final_drop attivo senza lan_out_fwd. Il preflight controllerà anche eventuali regole FORWARD manuali, le risposte ESTABLISHED e ogni subnet LAN.';
    if (!empty($S['dns_redirect']) && empty($S['dhcp_accept']))
        $warn[] = 'DNS/DHCP: redirect DNS attivo con eccezione DHCP INPUT disabilitata; verificare porta UDP 67/68 per Pi-hole DHCP.';
    if (empty($S['nat_masq']) && $lan && $S['wan_if'] !== '')
        $warn[] = 'Navigazione client: NAT/MASQUERADE disabilitato. Serve un percorso di ritorno esplicito sul router a monte, altrimenti i client non navigano.';
    if(!empty($S['dot_except4'])||!empty($S['quic_except4']))$warn[]='Eccezioni DoT/QUIC per IP: usare indirizzi stabili; non costituiscono autenticazione del dispositivo. Le policy MAC e IoT restano indipendenti.';
    if (!$lan && !empty($S['apps']))
        $warn[] = 'Porte software: nessuna LAN configurata. Aperture locali sospese; le porte VPN con ambito pubblico restano esplicite.';
    $DT='DROP';
    if (!empty($S['logdrop_on']) && $S['drop_chain']!=='') {
        $candidate=$S['drop_chain'];
        if (!preg_match('/^[A-Za-z0-9_][A-Za-z0-9_.-]{0,27}$/D',$candidate) ||
            preg_match('/^(?:IPTM(?:-|$)|DOCKER|CROWDSEC)/i',$candidate) ||
            in_array(strtoupper($candidate),['INPUT','FORWARD','OUTPUT','PREROUTING','POSTROUTING','DROP','ACCEPT','REJECT','RETURN','LOG','NFQUEUE','QUEUE','MARK','CONNMARK','DNAT','SNAT','MASQUERADE','REDIRECT','CT','NOTRACK','TRACE','TCPMSS','DSCP'],true))
            throw new RuntimeException('Catena log-drop riservata o non valida.');
        $DT=$candidate;
    }
    $AL = alias_map($S);
    $add = function (string $id, string $title, string $t, string $c, string $an, int $pr, array $rules) use (&$sec) {
        $rules = array_values(array_filter($rules, fn($r) => $r !== ''));
        foreach ($rules as $r) {
            if (!is_string($r) || ($r[0] !== '#' && (!lint_rule($r) || rchain($r)!==$c)))
                throw new RuntimeException('Regola generata non valida nella sezione '.$id);
        }
        // Only exact duplicates inside one IPTM-owned generated section.
        // Never deduplicate across owners or reorder user/CrowdSec/Docker rules.
        if (!str_starts_with($id, 'cust-')) $rules = array_values(array_unique($rules));
        if ($rules) $sec[] = compact('id', 'title', 't', 'c', 'an', 'pr', 'rules');
    };
    if($suspendedIfs||$suspendedNets){
        $input=[];$forward=[];
        foreach($suspendedIfs as $iface){$input[]="-A INPUT -i $iface -j DROP";$forward[]="-A FORWARD -i $iface -j DROP";$forward[]="-A FORWARD -o $iface -j DROP";}
        foreach($suspendedNets as $net){$input[]="-A INPUT -s $net -j DROP";$input[]="-A INPUT -d $net -j DROP";$forward[]="-A FORWARD -s $net -j DROP";$forward[]="-A FORWARD -d $net -j DROP";}
        $add('inactive-input','Interfacce/reti sospese (INPUT)','filter','INPUT','top',-20,$input);
        $add('inactive-forward','Interfacce/reti sospese (FORWARD)','filter','FORWARD','top',-20,$forward);
        $warn[]='Sospensione logica IPv4: '.implode(', ',array_merge($suspendedIfs,$suspendedNets)).'. Configurazione salvata conservata; link, indirizzi e IPv6 non modificati.';
    }
    try{$wgPlan=iptm_wg_profiles4_plan($S);}catch(InvalidArgumentException $e){throw new RuntimeException($e->getMessage(),0,$e);}
    foreach($wgPlan as [$id,$chain,$rules])$add($id,'VPN IPv4: limite individuale peer','filter',$chain,'top',99,$rules);
    foreach($timeGate4 as $chain=>$rules)$add($chain==='FORWARD'?'time-gate4':'time-gate4-'.substr($chain,8),'Limite temporale transito IPv4','filter',$chain,'top',0,$rules);
    if($timeGate4)$warn[]='Limiti temporali IPv4: nessun ACCEPT aggiunto; fuori finestra vengono bloccate le tuple originali anche nei flussi stabiliti. Verificare IPv6, orologio, NAT e percorsi alternativi.';
    foreach($extendedGate4 as $chain=>$rules){
        $id=in_array($chain,['INPUT','OUTPUT'],true)?'time-gate-local-'.strtolower($chain):'time-gate-local-'.substr($chain,8);
        $add($id,'Limite temporale servizi locali IPv4','filter',$chain,'top',$chain==='OUTPUT'?-90:0,$rules);
    }
    if($extendedGate4)$warn[]='Limiti temporali locali IPv4: verificare accesso amministrativo anche dopo la scadenza. Nessun ACCEPT creato.';
    foreach($quarantine as $chain=>$rules)$add($chain==='FORWARD'?'quarantine-hook':'quarantine-chain','Quarantena preventiva VLAN','filter',$chain,'top',0,$rules);
    if($quarantine)$warn[]='Quarantena VLAN: i MAC non approvati non possono iniziare o continuare transito in uscita dalla VLAN. Non protegge INPUT o L2 e non autentica i MAC.';
    $guard4=iptm_vpn_guard_plan($S,4);
    if($guard4){$add('wg-egress-guard','VPN: limite uscita per sorgente','filter','FORWARD','top',0,$guard4);$warn[]='Limite uscita tunnel: blocca anche i flussi già stabiliti fuori dal tunnel. Non crea route o permessi. Verificare IPv6, DNS locale e indirizzi dei client.';}
    $proton=iptm_proton_plan($S);
    if($proton['mangle'])$add('proton-mark','Proton: marcatura client IPv4','mangle','PREROUTING','top',15,$proton['mangle']);
    if($proton['forward'])$add('proton-killswitch','Proton: uscita solo tunnel (kill-switch)','filter','FORWARD','top',1,$proton['forward']);
    if($proton['nat'])$add('proton-nat','Proton: NAT uscita tunnel','nat','POSTROUTING','top',90,$proton['nat']);
    if($proton['forward'])$warn[]='Proton: i client elencati escono solo da '.(string)($S['proton_if']??'').'; fuori tunnel vengono bloccati, anche verso altre LAN. Configurare su DietPi wg-quick con tabella 100 e fwmark 0x1001; IPv6 escluso in questa versione, verificare DNS dei client.';
    if(iptm_wg_profiles4_enabled($S))$warn[]=iptm_wg_direct($S)?'WireGuard: modalità esclusiva IPv4, autorizzazioni per singolo peer dopo i blocchi di sicurezza. Verificare IPv6, DNS, NAT e rotte. La revoca dopo conferma è mirata alle tuple IPv4 TCP/UDP riconosciute; non tutte le sessioni già stabilite sono interrompibili automaticamente.':'WireGuard: profili IPv4 legacy, limiti aggiuntivi alle autorizzazioni generali. Verificare IPv6; le sessioni già stabilite restano intatte.';
    if(iptm_wg_direct($S))foreach(iptm_wg_profiles4_checked($S) as $ip=>$profile){
        foreach(['dot'=>853,'quic'=>443] as $kind=>$port){
            if(empty($S[$kind.'_block'])||in_array($ip,iptm_protocol_exception_hosts((string)($S[$kind.'_except4']??''),4),true))continue;
            $keys=$kind==='dot'?['it','iu','ft','fu']:['iu','fu'];$conflict=false;
            foreach($keys as $key){if(in_array($key,['it','iu'],true)&&$profile['internet']!=='1')continue;if(in_array($key,['ft','fu'],true)&&!$profile['nets'])continue;if($profile[$key]===null||iptm_port_list_contains($profile[$key],$port))$conflict=true;}
            if($conflict)$warn[]='VPN '.$ip.': '.strtoupper($kind).' prevale sulla porta '.$port.' inoltrata selezionata (LAN/Internet). Nessuna eccezione automatica.';
        }
    }
    foreach(iptm707_cloud_checked($S,iptm_wg_profiles4_parse((string)($S['wg_profiles4']??''))) as [$peer,$dst,$proto,$port]){
        $kind=$port===853?'dot':($proto==='udp'&&$port===443?'quic':'');
        if($kind!==''&&!empty($S[$kind.'_block'])&&!in_array($peer,iptm_protocol_exception_hosts((string)($S[$kind.'_except4']??''),4),true))$warn[]='VPN cloud '.$peer.' → '.$dst.': '.strtoupper($kind).' prevale sulla porta '.$port.'; nessuna deroga automatica.';
        if($proto==='tcp'&&$port===25&&!empty($S['egress_smtp']))$warn[]='VPN cloud '.$peer.' → '.$dst.': TCP 25 resta soggetta al filtro SMTP globale; nessuna deroga automatica.';
    }
    // $W: regole "solo dal/verso il lato WAN" (segnaposto {W}). Interfacce separate -> -i/-o WAN; interfaccia unica -> catena IPTM-WAN-* con RETURN per le LAN.
    $W = function (string $id, string $title, string $t, string $c, string $an, int $pr, array $bodies, string $d = 'i') use (&$wanc, $S, $single, $add) {
        if (!$single && $S['wan_if']==='') return;
        if (!$single) { $m = $S['wan_if'] !== '' ? '-' . $d . ' ' . $S['wan_if'] : ''; $add($id, $title, $t, $c, $an, $pr, array_map(fn($b) => preg_replace('/ {2,}/', ' ', str_replace('{W}', $m, $b)), $bodies)); return; }
        $wanc["$t|$c|$d"][] = compact('id', 'title', 'an', 'pr', 'bodies');
    };
    $J = fn(...$a) => implode(' ', array_filter($a, fn($x) => $x !== '' && $x !== null));
    $needw = function (string $what) use (&$warn, $ready) { if (!$ready) { $warn[] = "$what: definisci la WAN (o LAN + «interfaccia unica») in Setup."; return false; } return true; };
    // DHCP broadcasts and renewals: precise UDP tuples on verified local segments.
    if (!empty($S['dhcp_accept'])) {
        $dhcp=iptm_dhcp4_rules($S);
        if (!$dhcp['INPUT']) $warn[]='DHCP: nessuna interfaccia LAN verificabile; nessun ACCEPT globale. Controllare LAN e associazioni VLAN.';
        else {
            $add('dhcp-in','DHCP IPv4: richieste client LAN','filter','INPUT','top',-10,array_values(array_filter($dhcp['INPUT'],fn($r)=>str_contains($r,'--sport 68 --dport 67'))));
            $add('dhcp-reply-in','DHCP IPv4: risposte al client locale','filter','INPUT','top',2,array_values(array_filter($dhcp['INPUT'],fn($r)=>str_contains($r,'--sport 67 --dport 68'))));
            $add('dhcp-out','DHCP IPv4: richieste e risposte locali','filter','OUTPUT','top',8,$dhcp['OUTPUT']);
            if(iptm_is_shared_wan($S))$warn[]='DHCP: WAN/LAN condivisa; il firewall non distingue server DHCP sullo stesso dominio L2. Verificare che esista un solo server per segmento.';
        }
    }
    // Keep the persisted key. mangle (-150) runs after conntrack (-200).
    if ($S['raw_invalid']) {
        $add('mangle-invalid', 'Scarta pacchetti INVALID dopo il tracking', 'mangle', 'PREROUTING', 'top', 19,
            ['-A PREROUTING -m conntrack --ctstate INVALID -j DROP']);
    }
    // ---------- raw
    if ($S['raw_drop'] && $S['wan_if'] !== '') {
        $wanMatch = '-i ' . $S['wan_if'];
        $r = [];
        if ($S['raw_tcp'] !== '') $r[] = '-A PREROUTING ' . $wanMatch . ' -p tcp ' . port_opt($S['raw_tcp']) . ' -j DROP';
        if ($S['raw_udp'] !== '') $r[] = '-A PREROUTING ' . $wanMatch . ' -p udp ' . port_opt($S['raw_udp']) . ' -j DROP';
        $add('raw-drop', 'Scarta traffico WAN verso porte bloccate', 'raw', 'PREROUTING', 'top', 20, $r);
    }
    // ---------- catena di log
    if ($DT !== 'DROP') {
        $add('logdrop', 'Catena ' . $DT . ' (log con limiti per sorgente)', 'filter', $DT, 'top', 10, [
            "-A $DT -m hashlimit --hashlimit-name logdrop --hashlimit-mode srcip --hashlimit-upto {$S['ld_src_rate']} --hashlimit-burst {$S['ld_src_burst']} -m limit --limit {$S['ld_glob_rate']} --limit-burst {$S['ld_glob_burst']} -j LOG --log-prefix \"{$S['ld_prefix']}\" --log-level 4",
            "-A $DT -j DROP"]);
    }
    // Optional IPv4 host egress revocation. Exceptions return to the caller,
    // never ACCEPT globally. No changes to the OUTPUT default policy.
    $hostPlan=iptm_host_egress_plan($S,4);
    if($hostPlan){
        $add('host-egress-jump','Restrizioni uscita IPv4 del router','filter','OUTPUT','top',-100,$hostPlan['OUTPUT']);
        $add('host-egress-body','Eccezioni selettive e scarto uscita router','filter','IPTM-HOST-EGRESS','top',1,$hostPlan['IPTM-HOST-EGRESS']);
        $warn[]='OUTPUT: restrizioni IPv4 del router configurate. Verificare aggiornamenti, DNS e notifiche prima della conferma.';
    }
    // ---------- anti-spoofing / SPI / blacklist
    if (!empty($S['wan_rfc1918_spoof'])) {
        $safeExt=iptm_external_spoof_ifaces($S);
        if ($safeExt) foreach (['INPUT','FORWARD'] as $chain) {
            $rules=[];
            foreach($safeExt as $ifname)foreach(['10.0.0.0/8','172.16.0.0/12','192.168.0.0/16'] as $net)
                $rules[]='-A '.$chain.' -i '.$ifname.' -s '.$net.' -j DROP';
            $add('wan-rfc1918-'.strtolower($chain),'Anti-spoof RFC1918 sulle interfacce esterne pubbliche verificate','filter',$chain,'top',0,$rules);
        }
        $requested=array_unique(array_filter(array_merge([(string)($S['wan_if']??'')],explode(',',(string)($S['external_ifs']??'')))));
        $unverified=array_values(array_diff($requested,$safeExt));
        if($unverified)$warn[]='Anti-spoof RFC1918 NON attivato su '.implode(', ',$unverified).': ingresso non verificato come esterno pubblico distinto, oppure WAN/LAN condivisa o doppio NAT.';
    }
    if ($S['antispoof']) foreach (['INPUT','FORWARD'] as $c) {
        $r=[];foreach(iptm_external_spoof_ifaces($S,false) as $iface) {
            $r[]="-A $c -i $iface -s 127.0.0.0/8 -j DROP";
            if ($S['antispoof_mc']) $r[]="-A $c -i $iface -s 224.0.0.0/4 -j DROP";
        }
        $bindings=iptm_antispoof_bindings4($S);
        foreach($bindings as $net=>$iface)$r[]="-A $c ! -i $iface -s $net -j DROP";
        if($c==='INPUT')foreach(iptm_lan_ingress_pairs((string)($S['lan_ingress_map']??'')) as $net=>$iface)
            if(!isset($bindings[$net]))$warn[]='Anti-spoofing: vincolo esclusivo non generato per '.$net.' / '.$iface.'; verificare sovrapposizioni e routing. Nessuna attestazione di origine sul segmento condiviso.';
        $add('antispoof-'.strtolower($c),"Anti-spoofing ($c)",'filter',$c,'top',3,array_values(array_unique($r)));
    }
    if ($S['spoof_on'] && in_array($S['spoof_if'],iptm_external_spoof_ifaces($S,false),true) && $S['spoof_nets'] !== '') foreach (['INPUT', 'FORWARD'] as $c) $add('spoof-' . strtolower($c), "Sorgenti spoofate su {$S['spoof_if']} ($c)", 'filter', $c, 'top', 5, ["-A $c -i {$S['spoof_if']} -s {$S['spoof_nets']} -j $DT"]);
    // ---------- CrowdSec: nessuna regola generata. Gli agganci (INPUT/FORWARD/DOCKER-USER -> CROWDSEC_CHAIN) li crea e li reinserisce il bouncer a ogni avvio:
    // salti scritti qui lo costringerebbero a fallire («Too many links») e lascerebbero INPUT senza protezione. L'app gli indica le catene (cs_sync) e lo riavvia dopo «Applica».
    // ---------- liste, GeoIP, blocco manuale. Le reti private/LAN sono SEMPRE escluse: firehol_level1 contiene i «bogons» e bloccherebbe la tua LAN
    $PRIV = iptm705_blacklist_exclusions($S,$lan); $nlr = [];
    if(!empty($S['bl_local_only']))$warn[]='Blacklist: esclusioni limitate a reti locali configurate/connesse e indirizzi tecnici. Le reti private remote possono essere bloccate dai feed bogon.';
    $NL = function (string $chain, string $flag) use (&$add, &$nlr, $lan, $PRIV) {   // catena "solo traffico non locale"
        if (isset($nlr[$chain])) return; $nlr[$chain] = 1; $ex = $PRIV; foreach ($lan as $n) if (!iptm_scope_within_lan($n,implode(',',$ex))) $ex[] = $n;
        $add($chain . '-ret', "Esclusioni LAN e reti private ($chain)", 'filter', $chain, 'top', 0, array_map(fn($n) => "-A $chain $flag $n -j RETURN", $ex));
    };
    $alw = preg_split('/[\s,;]+/', trim((string)$S['manual_allow']), -1, PREG_SPLIT_NO_EMPTY);
    if ($alw) {
        foreach ($alw as $entry) if (!iptm_vpn_networks($entry) || str_contains($entry, ',')) throw new RuntimeException('Lista bianca: IP/CIDR non valido o universale.');
        $warn[] = 'Lista bianca: esclusione dalle liste IP sorgente, non permesso INPUT/FORWARD. Restano necessari i permessi di servizio.';
    }
    $man = preg_split('/[\s,;]+/', trim($S['manual_block']), -1, PREG_SPLIT_NO_EMPTY);
    if ($man) {
        $add('manual-in', 'Blocco manuale IP (INPUT)', 'filter', 'INPUT', 'top', 3, ['-A INPUT -m set --match-set iptm_manual src -j DROP']);
        $add('manual-fw', 'Blocco manuale IP (FORWARD)', 'filter', 'FORWARD', 'top', 3, ['-A FORWARD -m set --match-set iptm_manual src -j DROP', '-A FORWARD -m set --match-set iptm_manual dst -j DROP']);
        $add('manual-out', 'Blocco manuale IP (OUTPUT)', 'filter', 'OUTPUT', 'top', 3, ['-A OUTPUT -m set --match-set iptm_manual dst -j DROP']);
    }
    $bin = []; $bout = [];
    $blg = fn($c, $set, $d) => !empty($S['bl_log']) ? ["-A $c -m set --match-set $set $d -m limit --limit 5/min --limit-burst 10 -j LOG --log-prefix \"IPTM-BL: \" --log-level 4"] : [];
    if(!empty($S['bl_aggregate'])){ $aggregate=iptm_aggregate_rule_lines($S); $bin=$aggregate['src']; $bout=$aggregate['dst']; }
    else foreach (list_sets($S) as $set => $dir) { if ($dir !== 'out') { array_push($bin, ...$blg('IPTM-BL', $set, 'src')); $bin[] = "-A IPTM-BL -m set --match-set $set src -j DROP"; } if ($dir !== 'in') { array_push($bout, ...$blg('IPTM-BLD', $set, 'dst')); $bout[] = "-A IPTM-BLD -m set --match-set $set dst -j DROP"; } }
    $feedLog=iptm48_feed_log_plan($S);
    foreach($feedLog as $dir=>$entry){
        if($dir==='src')$bin=$entry['matches'];else $bout=$entry['matches'];
        $add('bl-logdrop-'.$dir,'Blacklist: log condiviso e scarto terminale '.$dir,'filter',$entry['chain'],'top',0,$entry['rules']);
    }
    if($feedLog)$warn[]='Blacklist: log IPTM-BL condiviso per direzione (5/min, burst 10); scarto invariato, contatori dei match per lista conservati. CrowdSec indipendente.';
    if ($bin) { $NL('IPTM-BL', '-s'); if ($alw) $add('allow-feed-src','Eccezione lista IP sorgente','filter','IPTM-BL','top',1,['-A IPTM-BL -m set --match-set iptm_allow src -j RETURN']); $add('bl-sets', 'Liste IP: scarto delle sorgenti', 'filter', 'IPTM-BL', 'top', 10, $bin); $add('bl-jump-in', 'Liste IP (INPUT)', 'filter', 'INPUT', 'est', 3, ['-A INPUT -j IPTM-BL']); $add('bl-jump-fw', 'Liste IP (FORWARD)', 'filter', 'FORWARD', 'top', 2, ['-A FORWARD -j IPTM-BL']); }
    if ($bout) { $NL('IPTM-BLD', '-d'); $add('bl-sets-d', 'Liste IP: scarto delle destinazioni', 'filter', 'IPTM-BLD', 'top', 10, $bout); $add('bl-jump-fw-d', 'Liste IP (FORWARD, uscita)', 'filter', 'FORWARD', 'top', 3, ['-A FORWARD -j IPTM-BLD']); $add('bl-jump-out', 'Liste IP (OUTPUT)', 'filter', 'OUTPUT', 'top', 9, ['-A OUTPUT -j IPTM-BLD']); }
    if ($S['lockout_on'] && $lan && !$mgmt) $warn[] = 'Anti-lockout: rete amministrativa ambigua; configurare Reti amministrative prima di applicare la bozza.';
    if ($S['lockout_on'] && $mgmt && $S['mgmt_ports'] !== '') {
        $ports=array_values(array_filter(explode(',', $S['mgmt_ports'])));
        if (!empty($S['ssh_acc'])) {
            $ssh=(int)$S['ssh_acc_port'];
            $ports=array_values(array_filter($ports,fn($p)=>(int)$p!==$ssh));
            $warn[]='SSH '.$ssh.' escluso dall’anti-lockout: nuovi SYN soggetti a connlimit/recent; connessioni stabilite conservate.';
        }
        if($ports)$add('lockout', 'Anti-lockout: sole reti amministrative', 'filter','INPUT','top',7,
            array_map(fn($n)=>'-A INPUT '.trim(iptm_management_ingress($n,$S).' -s '.$n).' -p tcp '.port_opt(implode(',',$ports)).' -j ACCEPT',$mgmt));
    }
    if ($S['knock_on']) {
        $kp = array_values(array_filter(explode(',', $S['knock_ports']))); $kt = $S['knock_target']; $ks = $S['knock_nets'] !== '' ? '-s ' . $S['knock_nets'] . ' ' : '';
        if (count($kp) < 2 || $kt === '') $warn[] = 'Port knocking: servono almeno 2 porte e la porta da aprire.';
        else {
            $r = ["-A INPUT {$ks}-p tcp --dport $kt -m recent --rcheck --seconds {$S['knock_secs']} --name KNOCKOK -j ACCEPT"];
            foreach ($kp as $i => $pt) { $last = $i === count($kp) - 1; $chk = $i ? "-m recent --rcheck --seconds 15 --name KNOCK$i " : ''; $set = '-m recent --set --name ' . ($last ? 'KNOCKOK' : 'KNOCK' . ($i + 1));
                $r[] = "-A INPUT {$ks}-p tcp --dport $pt {$chk}{$set} -j DROP"; }
            $add('knock', 'Port knocking verso la porta ' . $kt, 'filter', 'INPUT', 'est', 12, $r);
        }
    }
    // A single conntrack contract for every managed filter. SPI still controls
    // the default policy for compatibility; established traffic is always safe.
    foreach (['INPUT','FORWARD'] as $c) {
        foreach (iptm_filter_core($c,4) as $phase=>$rules)
            $add($phase.'-'.strtolower($c), 'Filtro base '.$phase.' ('.$c.')','filter',$c,'top',0,$rules);
    }
    if ($S['icmp_limit'] && $needw('Limite ping WAN')) $W('icmp', 'ICMP echo dal WAN: limite per sorgente', 'filter', 'INPUT', 'est', 15, [
        "-A INPUT {W} -p icmp --icmp-type echo-request -m hashlimit --hashlimit-name icmp-echo --hashlimit-mode srcip --hashlimit-upto {$S['icmp_echo_rate']} --hashlimit-burst {$S['icmp_echo_burst']} -j ACCEPT", '-A INPUT {W} -p icmp --icmp-type echo-request -j DROP']);
    if ($S['icmp_limit']) foreach ($lan as $n)
        $pingLan[]="-A INPUT -s $n -p icmp --icmp-type echo-request -j ACCEPT";
    if (!empty($pingLan)) $add('icmp-lan','Ping LAN','filter','INPUT','est',15,$pingLan);
    if ($S['igmp_accept']) {
        $iface=(string)$S['wan_if'];
        if(iptm_policy_interface($iface)&&isset(sys_ifaces()[$iface]))$add('igmp','Accetta IGMP multicast sull’interfaccia del modem','filter','INPUT','est',16,["-A INPUT -i $iface -p igmp -m addrtype --dst-type MULTICAST -j ACCEPT"]);
        else $warn[]='IGMP: nessuna interfaccia del modem verificata; apertura globale omessa.';
    }
    // --- servizi opzionali LAN, Docker, multicast e CoAP ---
    if (!empty($S['cs_set_match']) && ($S['cs_set'] ?? '') === '') {
        // match-set classico crowdsec-blacklists (oltre al jump del bouncer)
        $add('cs-set-in', 'CrowdSec set diretto (INPUT)', 'filter', 'INPUT', 'est', 3, ['-A INPUT -m set --match-set crowdsec-blacklists src -j DROP']);
        $add('cs-set-fw', 'CrowdSec set diretto (FORWARD)', 'filter', 'FORWARD', 'top', 2, ['-A FORWARD -m set --match-set crowdsec-blacklists src -j DROP']);
        if (!empty($S['cs_docker'])) $add('cs-set-du', 'CrowdSec set su DOCKER-USER', 'filter', 'DOCKER-USER', 'top', 2, ['-A DOCKER-USER -m set --match-set crowdsec-blacklists src -j DROP']);
    }
    if (!empty($S['coap_accept']) && $lan) {
        $r = [];
        // Never expose discovery over WAN. Bind to the LAN source; if ingress
        // is known, the postprocess also pins these ACCEPTs to LAN ingress.
        foreach ($lan as $n) {
            $r[] = "-A INPUT -s $n -p udp --dport 5353 -d 224.0.0.251 -j ACCEPT";
            $r[] = "-A INPUT -s $n -p udp --dport 5683 -d 224.0.1.187 -j ACCEPT";
            $r[] = "-A INPUT -s $n -p udp --dport 5683 -d 255.255.255.255 -j ACCEPT";
        }
        $add('coap-mdns', 'mDNS e CoAP (Shelly / discovery) dalla LAN', 'filter', 'INPUT', 'est', 35, $r);
    }
    if (!empty($S['bcast_accept']) && $lan) {
        $r = [];
        foreach ($lan as $n) $r[] = "-A INPUT -s $n -p udp -d 255.255.255.255 -j ACCEPT";
        $add('bcast', 'Broadcast UDP dalla LAN', 'filter', 'INPUT', 'est', 36, $r);
    }
    if (!empty($S['docker_accept']) && trim((string)($S['docker_nets'] ?? '')) !== '') {
        $ri = [];
        if (function_exists('run') && defined('BIN_IP')) {
            [$rc,$addresses] = run([BIN_IP,'-o','-4','addr','show']);
            if ($rc===0) foreach (explode("\n",$addresses) as $row) {
                if (!preg_match('/^\d+: (docker[0-9]+|br-[0-9a-f]{12})\s+inet (\S+)/',$row,$m)) continue;
                $net=net_of($m[2]);
                if (!iptm_scope_within_lan($net,str_replace([';', ' '],',',$S['docker_nets']))) continue;
                $base="-A INPUT -i {$m[1]} -s $net";
                // No broad grant may expose the Docker control API or bypass protected SSH.
                $ports='2375,2376'.(!empty($S['ssh_acc'])?', '.(int)$S['ssh_acc_port']:'');
                $ports=str_replace(' ','',$ports);
                $ri[]="$base -p tcp -m multiport ! --dports $ports -j ACCEPT";
                $ri[]="$base ! -p tcp -j ACCEPT";
            }
        }
        if ($ri) $add('docker-net', 'Docker: accesso host da bridge verificati', 'filter', 'INPUT', 'est', 37, $ri);
        else $warn[]='Docker: nessun bridge con subnet verificata; permesso host omesso.';
    }
    if (!empty($S['lan_tcp_accept']) && $lan) {
        $r = [];
        foreach ($lan as $n) {
            $ports='2375,2376'.(!empty($S['ssh_acc'])?','.(int)$S['ssh_acc_port']:'');
            $r[] = "-A INPUT -s $n -p tcp -m multiport ! --dports $ports -j ACCEPT";
        }
        $add('lan-tcp', 'Tutto il TCP dalla LAN verso l\'host (come FIX 1 rules.v4)', 'filter', 'INPUT', 'end', 55, $r);
    }
    if (!empty($S['lan_out_fwd']) && $lan) {
        $outs=iptm_internet_egress_ifaces($S);
        $wg=(string)($S['wg_if']??'wg0');
        if(!empty($S['nat_masq'])&&in_array($wg,explode(',',(string)($S['masq_ifs']??'')),true))$warn[]='Uscita LAN generica verso WireGuard rimossa: usare una policy di transito esplicita per tunnel di uscita.';
        $physicalLan=array_values(array_filter($lan,fn($n)=>iptm_ingress_for_source($n,$S)!==''&&iptm_ingress_for_source($n,$S)!=='-i '.$wg));
        if (!$outs||!$physicalLan) {
            $warn[] = 'Permesso LAN→Internet non generato: indica una interfaccia di uscita. Non usare ACCEPT senza -o.';
        } else {
            // RETURN means continue evaluating FORWARD: never ACCEPT to a
            // configured LAN just because ingress and egress share bond0.
            $add('lan-egress-local', 'Non autorizzare LAN→LAN per errore', 'filter',
                'IPTM-LAN-EGRESS', 'top', 1,
                array_map(fn($n) => "-A IPTM-LAN-EGRESS -d $n -j RETURN", $lan));
            $add('lan-egress-out', 'Uscita verso le interfacce autorizzate', 'filter',
                'IPTM-LAN-EGRESS', 'top', 10,
                array_map(fn($o) => "-A IPTM-LAN-EGRESS -o $o -j ACCEPT", $outs));
            $add('lan-out', 'LAN verso Internet', 'filter', 'FORWARD', 'est', 40,
                array_map(fn($n) => "-A FORWARD -s $n -j IPTM-LAN-EGRESS", $physicalLan));
        }
    }

    if ($S['blockping'] && $needw('Blocco ping WAN')) $W('blockping', 'Blocca richieste anonime dal WAN (ping)', 'filter', 'INPUT', 'est', 14, ['-A INPUT {W} -p icmp --icmp-type echo-request -j DROP']);
    if ($S['ident'] && $needw('Filtro IDENT')) {
        $idact = 'DROP';
        $W('ident', 'Filtro IDENT (porta 113)', 'filter', 'INPUT', 'est', 30, ["-A INPUT {W} -p tcp --dport 113 -j $idact"]);
    }
    if ($S['multicast'] && $needw('Filtro multicast')) {
        $W('mcast-in', 'Filtra multicast dal WAN (INPUT)', 'filter', 'INPUT', 'est', 40, ['-A INPUT {W} -d 224.0.0.0/4 -j DROP', '-A INPUT {W} -p igmp -j DROP']);
        $W('mcast-fw', 'Filtra multicast dal WAN (FORWARD)', 'filter', 'FORWARD', 'est', 40, ['-A FORWARD {W} -d 224.0.0.0/4 -j DROP']);
    }
    foreach (['ssh' => ['SSH', 'ssh_limit', 'ssh_port']] as $k => [$lbl, $on, $pt]) if ($S[$on] && $needw("Limite $lbl")) {
        // WAN must not accept management SSH: drop NEW from external path.
        // LAN/WG access remains handled by ssh-acc / lockout on trusted sources.
        $W('limit-' . $k, "Blocca $lbl dal WAN", 'filter', 'INPUT', 'est', $k === 'ssh' ? 50 : 51, [
            '-A INPUT {W} -p tcp --dport ' . $S[$pt] . ' -m conntrack --ctstate NEW -j DROP',
        ]);
    }
    if ($S['dos']) $add('dos', 'Anti DoS: SYN flood per sorgente', 'filter', 'INPUT', 'est', 60, ["-A INPUT -p tcp --syn -m hashlimit --hashlimit-name {$S['dos_name']} --hashlimit-mode srcip --hashlimit-above {$S['dos_syn']}/sec --hashlimit-burst {$S['dos_burst']} -j $DT"]);
    if (!empty($S['conn_limit'])) $add('connlimit', 'Limite di connessioni simultanee per IP (INPUT)', 'filter', 'INPUT', 'est', 61, ["-A INPUT -p tcp --syn -m connlimit --connlimit-above {$S['cl_max']} --connlimit-mask 32 -j $DT"]);
    foreach (fq_parse((string)($S['fqdn_rules'] ?? '')) as $id => $q) {   // regole per nome di dominio (alias FQDN risolti dall'helper ogni 1 ora)
        if ($q['act'] === 'block') $add('fqb-' . $id, "Blocca domini «{$id}»: " . implode(', ', array_slice($q['hosts'], 0, 4)), 'filter', 'FORWARD', 'est', 8, ["-A FORWARD -m set --match-set fq_$id dst -j DROP"]);
        elseif ($bout) $add('fqa-' . $id, "Eccezione lista destinazioni «{$id}»", 'filter', 'IPTM-BLD', 'top', 1, ["-A IPTM-BLD -m set --match-set fq_$id dst -j RETURN"]);
        else $warn[]='Eccezione FQDN '.$id.': nessuna lista destinazioni attiva; non costituisce un permesso FORWARD.';
    }
    $macs2 = array_slice(array_values(array_filter(explode(',', (string)$S['mac_allow']))), 0, 40);
    if (!empty($S['mac_only']) && $macs2 && $S['lan_nets'] !== '') $add('mac-only', 'Solo i dispositivi autorizzati (MAC) dalla LAN', 'filter', 'FORWARD', 'top', 3, array_map(fn($n) => "-A FORWARD -s $n" . implode('', array_map(fn($m) => " -m mac ! --mac-source $m", $macs2)) . ' -j DROP', $lan));
    if (!empty($S['bw_on']) && $S['wan_if'] !== '' && empty($S['single_nic'])) {   // policer per host (scarta oltre la soglia; TCP si adatta)
        $add('bw-up', 'Limite di banda in uscita per host', 'mangle', 'FORWARD', 'est', 17, array_map(fn($n) => $J('-A FORWARD', "-s $n -o {$S['wan_if']}", "-m hashlimit --hashlimit-above {$S['bw_up']}kb/s --hashlimit-mode srcip --hashlimit-name bwup -j DROP"), $lan ?: ['0.0.0.0/0']));
        $add('bw-down', 'Limite di banda in ingresso per host', 'mangle', 'FORWARD', 'est', 18, array_map(fn($n) => $J('-A FORWARD', "-d $n -i {$S['wan_if']}", "-m hashlimit --hashlimit-above {$S['bw_down']}kb/s --hashlimit-mode dstip --hashlimit-name bwdown -j DROP"), $lan ?: ['0.0.0.0/0']));
    }
    $alg=iptm_scoped_alg_rules($S,$lan,$warn);
    if ($alg) $add('raw-alg', 'raw: helper ALG limitati a ingressi e server espliciti', 'raw', 'PREROUTING', 'top', 40, $alg);
    $wgValid=iptm_wg_interface_valid($S) && (string)$S['wg_port']!=='' && v_ok('port',(string)$S['wg_port']);
    if (!empty($S['wg_on']) && !$wgValid) $warn[]='WireGuard: interfaccia o porta non valida; regole VPN omesse.';
    if (!empty($S['wg_on']) && $wgValid) {
        $wgIf = $S['wg_if'];
        if ($needw('VPN WireGuard')) $W('wg-in', 'VPN WireGuard: porta UDP dal WAN', 'filter', 'INPUT', 'est', 30, ["-A INPUT {W} -p udp --dport {$S['wg_port']} -j ACCEPT"]);
        $localHandshake=[];foreach($lan as $n){$in=iptm_ingress_for_source($n,$S);if($in!==''&&$in!=='-i '.$wgIf)$localHandshake[]="-A INPUT $in -s $n -p udp --dport {$S['wg_port']} -j ACCEPT";}
        if($localHandshake)$add('wg-in-lan','VPN WireGuard: handshake dalle LAN verificate','filter','INPUT','est',30,$localHandshake);
        if(iptm_wg_direct($S)){
            foreach(iptm_wg_direct_grants4($S) as $chain=>$rules)if($rules)$add('wg-peer-grant-'.strtolower($chain),'VPN: autorizzazioni individuali esplicite','filter',$chain,'est',31,$rules);
        }else{
        if (!empty($S['wg_input'])) {
            $warn[]='WireGuard: accesso locale completo attivo per wg_net; per minimo privilegio disattivarlo e usare porte locali autorizzate.';
            $vpnSources=iptm_vpn_networks((string)($S['wg_net']??''));
            if ($vpnSources) $add('wg-rin', 'VPN: accesso esplicito al router dalle reti peer', 'filter', 'INPUT', 'est', 31, array_map(fn($n)=>"-A INPUT -i $wgIf -s $n -j ACCEPT",$vpnSources));
            else $warn[]='WireGuard: specificare le reti peer per autorizzare accesso al router.';
        }
        if (!empty($S['wg_dns'])) {
            $dnsRules=iptm_wg_dns_rules($S);
            if (!$dnsRules) $warn[]='DNS VPN: resolver o reti peer non verificabili; nessuna apertura generata.';
            foreach(['INPUT','FORWARD'] as $chain){
                $rules=array_values(array_filter($dnsRules,fn($line)=>str_starts_with($line,'-A '.$chain.' ')));
                if($rules)$add('wg-dns-'.strtolower($chain),'VPN: DNS locale TCP/UDP 53','filter',$chain,'est',26,$rules);
            }
        }
        // Optional restricted access to the router itself, not an isolation bypass.
        $wgServices = [];
        $wgNets = iptm_vpn_networks((string)($S['wg_net'] ?? ''));
        if ($wgNets) {
            foreach (['tcp','udp'] as $proto) {
                $ports = (string)($S['wg_local_'.$proto] ?? '');
                if ($ports === '' || !v_ok('ports', $ports)) continue;
                foreach ($wgNets as $net)
                    $wgServices[] = "-A INPUT -i $wgIf -s $net -p $proto " . port_opt($ports) . " -j ACCEPT";
            }
        }
        if (empty($S['wg_input']) && $wgServices) $add('wg-services', 'VPN: servizi locali autorizzati', 'filter', 'INPUT', 'est', 31, $wgServices);
        if (!empty($S['wg_lan_to_vpn'])) {
            $toPeers=[];
            foreach($lan as $net) if(iptm_ingress_for_source($net,$S)!==''&&iptm_ingress_for_source($net,$S)!=='-i '.$wgIf) foreach($wgNets as $peer)
                $toPeers[]="-A FORWARD -s $net -o $wgIf -d $peer -j ACCEPT";
            if($toPeers)$add('wg-lan-to-vpn','LAN → peer WireGuard (abilitazione esplicita)','filter','FORWARD','est',29,$toPeers);
            else $warn[]='WireGuard: LAN → VPN omesso, reti LAN o peer mancanti.';
        }
        if (empty($S['wg_lan'])) {
            if(iptm_wg_shared_internet_valid($S)){
                $add('wg-internet-local','VPN Internet: escludi reti locali','filter','IPTM-WG-INET','top',0,array_map(fn($n)=>"-A IPTM-WG-INET -d $n -j RETURN",array_values(array_unique(array_merge($lan,$wgNets,['10.0.0.0/8','172.16.0.0/12','192.168.0.0/16','169.254.0.0/16','100.64.0.0/10','127.0.0.0/8','224.0.0.0/4'])))));
                $add('wg-internet-out','VPN Internet: solo uscita WAN','filter','IPTM-WG-INET','top',10,["-A IPTM-WG-INET -o {$S['wan_if']} -j ACCEPT"]);
                $add('wg-wan','VPN: Internet esplicito su interfaccia condivisa','filter','FORWARD','est',28,array_map(fn($n)=>"-A FORWARD -i $wgIf -s $n -j IPTM-WG-INET",$wgNets));
            }
            $internet=iptm_wg_internet_rules($S);
            if ($internet) $add('wg-wan','VPN: inoltro tramite WAN dedicata','filter','FORWARD','est',28,$internet);
            $scoped=iptm_wg_forward_rules($S);
            if ($scoped) $add('wg-fwd-scoped','VPN: destinazioni e porte IPv4 autorizzate','filter','FORWARD','est',27,$scoped);
        } elseif (!empty($S['wg_fwd_nets'])) $warn[]='WireGuard: inoltro generale attivo, la lista selettiva non limita il traffico.';
        if (!empty($S['wg_lan'])) {
            $vpnRules=[]; $vpnSources=iptm_vpn_networks((string)($S['wg_net']??''));
            foreach($vpnSources as $src) {
                foreach($lan as $dst) array_push($vpnRules,...iptm_vpn_pair($wgIf,'',$src,$dst));
                if ($ready && iptm_policy_interface((string)$S['wan_if']) && $S['wan_if']!==$wgIf) array_push($vpnRules,...iptm_vpn_pair($wgIf,$S['wan_if'],$src,''));
            }
            if ($vpnRules) $add('wg-fwd','VPN: accesso completo esplicito a LAN e WAN','filter','FORWARD','est',27,$vpnRules);
            else $warn[]='WireGuard: nessuna rete peer/destinazione verificabile; inoltro generale non generato.';
        }
        } // legacy VPN general authorizations
    }
    // ---------- segmentazione (zone/VLAN come UniFi, Fortinet, pfSense)
    $iso = array_values(array_unique(array_filter(explode(',', (string)$S['iso_nets']))));
    if (!empty($S['iso_on']) && (count($iso)<2 || count($iso)>64 || array_filter($iso,fn($net)=>!iptm_vpn_networks($net)))) throw new RuntimeException('Isolamento: da 2 a 64 subnet IPv4 specifiche valide.');
    if (!empty($S['iso_on']) && count($iso) >= 2) { $r = []; foreach ($iso as $a) foreach ($iso as $b) if ($a !== $b) $r[] = "-A FORWARD -s $a -d $b -j REJECT --reject-with icmp-admin-prohibited"; $add('isolate', 'Isolamento tra le reti indicate', 'filter', 'FORWARD', 'top', 3, $r); }
    $gn = array_values(array_unique(array_filter(explode(',', (string)$S['guest_nets']))));
    if (!empty($S['guest_on']) && (!$gn || count($gn)>64 || array_filter($gn,fn($net)=>!iptm_vpn_networks($net)))) throw new RuntimeException('Guest: subnet specifiche valide obbligatorie.');
    if (!empty($S['guest_on']) && $gn) {
        $fr = []; $ir = [];
        foreach ($gn as $g) {
            $fr[] = "-A FORWARD -s $g -j IPTM-GUEST-FW";

            if ($S['guest_ports'] !== '') foreach (['udp', 'tcp'] as $pr) $ir[] = "-A INPUT -s $g -p $pr " . port_opt($S['guest_ports']) . ' -j ACCEPT';
            $ir[] = "-A INPUT -s $g -j REJECT --reject-with icmp-admin-prohibited";
        }
        $ex=iptm_vpn_networks((string)$S['guest_allow']);
        $denied=array_values(array_unique(array_merge(['10.0.0.0/8','172.16.0.0/12','192.168.0.0/16','100.64.0.0/10','169.254.0.0/16'],$lan,iptm_vpn_networks((string)$S['wg_net']))));
        $grants=[];
        foreach($ex as $dst) foreach($gn as $g) $grants[]="-A FORWARD -s $g -d $dst -j ACCEPT";
        $add('guest-exempt', 'Ospiti: eccezioni al solo isolamento', 'filter','IPTM-GUEST-FW','top',0,array_map(fn($dst)=>"-A IPTM-GUEST-FW -d $dst -j RETURN",$ex));
        $add('guest-deny', 'Ospiti: reti interne non autorizzate', 'filter','IPTM-GUEST-FW','top',10,array_map(fn($dst)=>"-A IPTM-GUEST-FW -d $dst -j REJECT --reject-with icmp-admin-prohibited",$denied));
        $add('guest-fw', 'Rete ospiti: verifica isolamento anche su flussi stabiliti', 'filter', 'FORWARD', 'top', 4, $fr);
        $add('guest-grants','Ospiti: destinazioni esplicitamente autorizzate','filter','FORWARD','top',80,$grants);
        $add('guest-in', 'Rete ospiti: al router solo i servizi indicati (INPUT)', 'filter', 'INPUT', 'top', 3, $ir);
    }
    // Per-device MAC policies. Match only packets crossing the gateway.
    // Without WAN/LAN separation, 'internet' is skipped: -o shared iface alone can
    // also match traffic for local clients and cut their connection.
    // MACs that share the exact same policy flags are emitted in one section to
    // keep rules.v4 smaller and easier to audit.
    $iot=iptm_compile_iot_policies((array)($S['iot_policies']??[]),$lan,$single,(string)($S['wan_if']??''));
    foreach($iot['warnings'] as $warning)$warn[]=$warning;
    foreach($iot['sections'] as $section)$add($section['id'],$section['label'],'filter','FORWARD','top',1,$section['rules']);
    $localIoT=iptm_iot_local_restrictions((array)($S['iot_policies']??[]),(array)($S['iot_local_ports']??[]));
    if($localIoT&&iptm_wg_direct($S))foreach(iptm_wg_profiles4_checked($S) as $p)if(($p['discovery']??'0')==='1'){$warn[]='Discovery VPN: isolamento IoT verso il gateway prioritario; verificare le eccezioni UDP per MAC (mDNS, CoAP, SSDP e porte del relay). Nessuna apertura automatica.';break;}
    if($localIoT)$add('iot-local','IoT: isolamento TCP/UDP verso router, DNS/DHCP ed eccezioni locali escluse','filter','INPUT','top',1,$localIoT);
    $macs = array_values(array_filter(explode(',', (string)$S['mac_block'])));
    if ($macs) foreach (['INPUT', 'FORWARD'] as $c) $add('mac-' . strtolower($c), "Quarantena dispositivi per MAC ($c)", 'filter', $c, 'top', 2, array_map(fn($m) => "-A $c -m mac --mac-source $m -j DROP", $macs));
    if (!empty($S['quic_block'])) {
        if (!$lan) $warn[] = 'Blocco QUIC non generato: configura prima le subnet LAN.';
        else $add('quic', 'Blocca QUIC dalla LAN', 'filter', 'FORWARD', 'est', 26,
            !empty($S['quic_except4'])?iptm_protocol_v4_blocks($S,$lan,'quic',true):iptm_protocol_v4_blocks($S,$lan,'quic'));
    }
    if (!empty($S['lan_cl'])) $add('lancl', 'Limite connessioni simultanee per client', 'filter', 'FORWARD', 'est', 16, array_map(fn($n) => $J('-A FORWARD', "-s $n", "-p tcp --syn -m connlimit --connlimit-above {$S['lan_cl_max']} --connlimit-mask 32 -j $DT"), $lan ?: ['0.0.0.0/0']));
    if (!empty($S['svc_ban']) && $S['sb_ports'] !== '' && $needw('Ban automatico servizi')) foreach (['INPUT' => 'in', 'FORWARD' => 'fwd'] as $c => $k) {   // come l'«overload table» di pfSense
        $det = "-A $c {W} -p tcp " . port_opt($S['sb_ports']) . ' -m conntrack --ctstate NEW -m recent --name IPTM-SVC' . $k;
        $W('svcban-chk-' . $k, "Ban automatico: sorgenti già bannate ($c)", 'filter', $c, 'est', 19, ["-A $c {W} -m recent --name IPTM-BAN --rcheck --seconds {$S['sb_ban']} -j DROP"]);
        $W('svcban-' . $k, "Ban automatico: troppi tentativi sui servizi indicati ($c)", 'filter', $c, 'est', 52, ["$det --update --seconds {$S['sb_secs']} --hitcount {$S['sb_hits']} -m recent --name IPTM-BAN --set -j DROP", "$det --set"]);
    }
    if (!empty($S['bad_mss'])) foreach (['INPUT', 'FORWARD'] as $c) $add('badmss-' . strtolower($c), "Scarta SYN con MSS anomalo ($c)", 'filter', $c, 'est', 11, ["-A $c -p tcp --syn -m tcpmss --mss 0:535 -j $DT"]);
    if (!empty($S['udp_rl'])) $add('udprl', 'Limite nuovi flussi UDP per sorgente (INPUT)', 'filter', 'INPUT', 'est', 62, ["-A INPUT -p udp -m conntrack --ctstate NEW -m hashlimit --hashlimit-name udpflood --hashlimit-mode srcip --hashlimit-above {$S['ul_rate']}/sec --hashlimit-burst {$S['ul_burst']} -j $DT"]);
    if (!empty($S['web_rl']) && $S['wl_ports'] !== '' && $needw('Limite connessioni web dal WAN')) foreach (['INPUT' => 'in', 'FORWARD' => 'fwd'] as $c => $k)
        $W('webrl-' . $k, "Limite nuove connessioni web dal WAN ($c)", 'filter', $c, 'est', 63, ["-A $c {W} -p tcp " . port_opt($S['wl_ports']) . " -m conntrack --ctstate NEW -m hashlimit --hashlimit-name webrl$k --hashlimit-mode srcip --hashlimit-above {$S['wl_rate']}/sec --hashlimit-burst {$S['wl_burst']} -j $DT"]);
    if (!empty($S['amp_block']) && $needw('Blocco amplificazione UDP')) $W('amp', 'Scarta risposte UDP non richieste da servizi di amplificazione (WAN)', 'filter', 'INPUT', 'est', 35, ['-A INPUT {W} -p udp -m multiport --sports 19,53,111,123,137,161,389,1900,5353,11211 -m conntrack --ctstate NEW -j DROP']);
    if (!empty($S['rpfilter'])) {
        $r=[];
        foreach (iptm_external_spoof_ifaces($S,false) as $iface) {
            if ($iface===($S['wg_if']??'wg0')) continue;
            $r[]="-A PREROUTING -i $iface -p udp --sport 68 --dport 67 -j ACCEPT";
            $r[]="-A PREROUTING -i $iface -p udp --sport 67 --dport 68 -j ACCEPT";
            $r[]="-A PREROUTING -i $iface -m rpfilter --loose --invert -j DROP";
        }
        if ($r) $add('raw-rpf','Reverse path loose: sole WAN verificate','raw','PREROUTING','top',30,$r);
        else $warn[]='rpfilter: nessuna WAN pubblica separata verificata; filtro omesso.';
    }
    if ($S['dot_block']) {
        if (!$lan) $warn[] = 'Blocco DoT non generato: configura prima le subnet LAN.';
        else {
            $r=iptm_protocol_v4_blocks($S,$lan,'dot',!empty($S['dot_except4']));
            $add('dot', 'Blocca DoT dalla LAN', 'filter', 'FORWARD', 'top', 0, $r);
        }
    }
    // ---------- protezioni aggiuntive (da pfSense/OPNsense, CIS, iptables-essentials)
    if ($S['drop_frag']) foreach (['INPUT', 'FORWARD'] as $c) $add('frag-' . strtolower($c), "Scarta frammenti IP ($c)", 'filter', $c, 'est', 9, ["-A $c -f -j DROP"]);
    if ($S['bogon_wan']) {
        if (!iptm_public_wan_verified($S)) $warn[] = 'Filtro bogon WAN sospeso: serve una WAN pubblica dedicata e verificata; escluso su LAN condivisa o doppio NAT.';
        else foreach (['INPUT', 'FORWARD'] as $c) $add('bogon-' . strtolower($c), "Scarta sorgenti private/bogon dal WAN ($c)", 'filter', $c, 'top', 4, array_map(fn($n) => "-A $c -i {$S['wan_if']} -s $n -j DROP", ['10.0.0.0/8', '127.0.0.0/8', '169.254.0.0/16', '172.16.0.0/12', '192.168.0.0/16', '224.0.0.0/3']));
    }
    if ($S['portscan']) {
        $ps_hits = max(5, min(50, (int)($S['ps_hits'] ?? 14)));
        $ps_secs = max(10, min(600, (int)($S['ps_secs'] ?? 60)));
        $ps_ban  = max(60, min(86400, (int)($S['ps_ban'] ?? 3600)));
        $NL('IPTM-PS', '-s'); $NL('IPTM-PSD', '-s');
        $add('ps-chk', 'Port scan: sorgenti già segnalate (ban ' . $ps_ban . 's)', 'filter', 'IPTM-PS', 'top', 10, ["-A IPTM-PS -m recent --name IPTM-PSCAN --rcheck --seconds $ps_ban -j DROP"]);
        $add('ps-chk-jump', 'Port scan (controllo)', 'filter', 'INPUT', 'est', 4, ['-A INPUT -j IPTM-PS']);
        $add('ps-det', 'Port scan: rilevamento su porte chiuse (≥' . $ps_hits . ' in ' . $ps_secs . 's)', 'filter', 'IPTM-PSD', 'top', 10, [
            "-A IPTM-PSD -p tcp --syn -m recent --name IPTM-PSHIT --rcheck --seconds $ps_secs --hitcount $ps_hits -m recent --name IPTM-PSCAN --set -j $DT",
            '-A IPTM-PSD -p tcp --syn -m recent --name IPTM-PSHIT --set']);
        $add('ps-det-jump', 'Port scan (rilevamento)', 'filter', 'INPUT', 'end', 85, ['-A INPUT -j IPTM-PSD']);
    }
    // Compatibility only: unsafe SYNPROXY/TARPIT are filtered by iptm_safe_settings.
    // WAN denials already use DROP; stealth must not override LAN REJECT.
    if (!empty($S['stealth'])) $warn[]='Stealth: DROP WAN già previsto; REJECT LAN invariato.';
    // Rebinding is about addresses *inside DNS answers*, not the IP destination
    // of the packet. A legacy FORWARD --sport 53 -d RFC1918 DROP rule broke
    // legitimate DNS replies to LAN clients. Never synthesize that rule.
    if (!empty($S['dns_rebind'])) {
        $warn[] = 'DNS rebinding: proteggi le risposte nel resolver Pi-hole/Unbound/DNSCrypt, NON con una regola FORWARD basata sull’IP di destinazione.';
    }
    // Limite globale di nuove connessioni verso il router (protezione da flood distribuiti)
    if (!empty($S['glob_new_limit'])) {
        $gr = max(1, (int)($S['gn_rate'] ?? 100)); $gb = max(1, (int)($S['gn_burst'] ?? 200));
        $add('glob-new', 'Limite globale nuove connessioni (INPUT)', 'filter', 'INPUT', 'est', 13, [
            "-A INPUT -p tcp --syn -m conntrack --ctstate NEW -m hashlimit --hashlimit-name globnew --hashlimit-mode dstip --hashlimit-above {$gr}/sec --hashlimit-burst $gb -j $DT"]);
    }
    if ($S['lan_flood']) $add('lanflood', 'Limite di nuove connessioni per client', 'filter', 'FORWARD', 'est', 15, ["-A FORWARD -p tcp --syn -m hashlimit --hashlimit-name lanflood --hashlimit-mode srcip --hashlimit-above {$S['lf_rate']}/sec --hashlimit-burst {$S['lf_burst']} -j $DT"]);
    if(iptm_wg_direct($S))foreach(iptm_wg_profiles4_checked($S) as $peer=>$profile){
        if($profile['internet']==='1'&&$profile['it']!==null&&iptm_port_list_contains($profile['it'],443)&&!iptm_port_list_contains($profile['it'],5222))
            $warn[]='VPN '.$peer.': TCP 5222 non selezionata per Internet; alcune app di messaggistica possono richiederla. Aggiungere solo se necessaria.';
    }
    if(iptm_wg_direct($S)&&!empty($S['egress_smtp']))foreach(iptm_wg_profiles4_checked($S) as $peer=>$profile){
        if($profile['internet']==='1'&&($profile['it']===null||iptm_port_list_contains($profile['it'],25)))$warn[]='VPN '.$peer.': TCP 25 compresa nel profilo Internet ma soggetta al filtro SMTP globale; solo le eccezioni SMTP esplicite restano valide.';
    }
    if ($S['egress_smtp'] || $S['egress_ports'] !== '') {
        $r=[];$jumps=[];
        $outs=array_values(array_unique(array_merge(iptm_internet_egress_ifaces($S),array_filter(explode(',',(string)($S['masq_ifs']!==''?$S['masq_ifs']:$S['wan_if']))))));
        if (!$lan || !$outs) throw new RuntimeException('Filtro egress: reti LAN e interfacce di uscita obbligatorie.');
        foreach($lan as $src) {
            $in=iptm_ingress_for_source($src,$S);
            if ($in==='') throw new RuntimeException('Filtro egress: ingresso LAN non verificabile: '.$src);
            foreach($outs as $out) {
                if (!iptm_policy_interface($out)) throw new RuntimeException('Filtro egress: interfaccia di uscita non valida.');
                $jumps[]="-A FORWARD $in -s $src -o $out -j IPTM-EGRESS";
            }
        }
        // In single-NIC routing the same egress interface can serve internal networks.
        $local=array_values(array_unique(array_merge($lan,iptm_vpn_networks((string)$S['guest_nets']),iptm_vpn_networks((string)$S['wg_net']))));
        $local=iptm48_egress_exclusions($local);
        $add('egress-local','Egress: reti interne non soggette al filtro Internet','filter','IPTM-EGRESS','top',0,array_map(fn($dst)=>"-A IPTM-EGRESS -d $dst -j RETURN",$local));
        if ($S['egress_ports'] !== '') foreach (['tcp', 'udp'] as $p) $r[] = "-A IPTM-EGRESS -p $p " . port_opt($S['egress_ports']) . " -j $DT";
        if ($S['egress_smtp']) {
            $exceptions=[];
            if(!empty($S['wg_on'])&&iptm_wg_interface_valid($S))foreach(iptm_vpn_networks((string)$S['wg_net']) as $peer)
                if(!iptm_wg_direct($S))$exceptions[]="-A IPTM-SMTP -i {$S['wg_if']} -s $peer -j RETURN";
            // Exclusive peer port ceilings must not imply a global SMTP exemption.
            // Only the existing explicit egress_allow list can grant that exception.
            foreach(iptm_vpn_networks((string)$S['egress_allow']) as $net) {
                $ingress=iptm_ingress_for_source($net,$S);
                if ($ingress==='') throw new RuntimeException('SMTP: ingresso eccezione non verificabile: '.$net);
                $exceptions[]="-A IPTM-SMTP $ingress -s $net -j RETURN";
            }
            $add('smtp-exempt','Eccezioni al solo filtro SMTP','filter','IPTM-SMTP','top',0,$exceptions);
            $add('smtp-deny','SMTP non autorizzato','filter','IPTM-SMTP','top',10,["-A IPTM-SMTP -j $DT"]);
            $r[]='-A IPTM-EGRESS -p tcp --dport 25 -j IPTM-SMTP';
        }
        $add('egress-ports','Filtro porte in uscita Internet','filter','IPTM-EGRESS','top',10,$r);
        $add('egress', 'Filtro in uscita LAN verso Internet (SMTP e porte indicate)', 'filter', 'FORWARD', 'est', 25, $jumps);
    }
    // ---------- servizi del router, SSH per reti, chiusura
    $expandedInput=[]; foreach((array)$S['svc_in'] as $row) {
        if(!is_array($row)) throw new RuntimeException('Riga INPUT non valida.');
        foreach(svc_proto_choices((string)($row['proto']??'')) as $proto) { $one=$row; $one['proto']=$proto; $expandedInput[]=$one; }
    }
    $safeInput=iptm_safe_router_input_rows($expandedInput,$S,$warn);
    $sin = fn($after) => svc_rules('INPUT', array_values(array_filter($safeInput, fn($r) => !empty($r['on']) && (!empty($r['after'])) === $after)), $AL);
    [$revA,$inA]=iptm_split_service_revocations($sin(false));
    [$denyA,$inA]=iptm_service_deny_partition($inA);
    $add('svc-deny-in-a','Divieti espliciti INPUT','filter','INPUT','top',40,$denyA);
    $add('svc-revoke-in-a','Revoche esplicite INPUT (primo gruppo)','filter','INPUT','top',40,$revA);
    $add('svc-in-a', 'Servizi del router (INPUT)', 'filter', 'INPUT', 'end', 40, $inA);
    $sshInMgmt=in_array((string)$S['ssh_acc_port'],
        array_map('trim',explode(',',(string)($S['mgmt_ports']??''))),true);
    if ($S['ssh_acc'] && ($S['ssh_nets'] !== '' || ($S['lockout_on'] && $sshInMgmt && $mgmt) || iptm_wg_direct($S))) {
        // The fixed conntrack skeleton already accepts return packets.
        $r = [];
        $sshTrusted=array_values(array_filter(explode(',', $S['ssh_nets'])));
        // Existing anti-lockout permitted all configured LANs to manage SSH.
        // Keep those admins reachable, but force their NEW SYN through the
        // same recent/connlimit checks instead of an unrestricted ACCEPT.
        if (!empty($S['lockout_on']) && $sshInMgmt)
            $sshTrusted=array_values(array_unique(array_merge($sshTrusted,$mgmt)));
        $sshScopes=[];
        foreach ($sshTrusted as $n) {
            if (!v_ok('nets',$n) || $n==='') continue;
            $mi=iptm_management_ingress($n,$S);
            if($mi===''){$warn[]='SSH: rete senza ingresso verificato omessa: '.$n;continue;}
            if(!empty($S['wg_on'])&&$mi==='-i '.$S['wg_if']){
                foreach(iptm_vpn_networks((string)$S['wg_net']) as $peer){
                    $a=str_contains($peer,'/')?$peer:$peer.'/32';$b=str_contains($n,'/')?$n:$n.'/32';
                    $scope=iptm_scope_within_lan($a,$b)?$a:(iptm_scope_within_lan($b,$a)?$b:'');
                    if($scope!=='')$sshScopes[$mi.' '.$scope]=[$mi,$scope];
                }
            }else $sshScopes[$mi.' '.$n]=[$mi,$n];
        }
        if(iptm_wg_direct($S)){
            // An exclusive peer's selected SSH port is sufficient to enter the protected path;
            // generic SSH networks may not supply a second or broader permit.
            foreach($sshScopes as $key=>[$mi,$n])if($mi==='-i '.$S['wg_if'])unset($sshScopes[$key]);
            foreach(iptm_wg_profiles4_checked($S) as $ip=>$profile)if(iptm_port_list_contains($profile['lt'],(int)$S['ssh_acc_port'])){
                $mi='-i '.$S['wg_if'];$n=$ip.'/32';$sshScopes[$mi.' '.$n]=[$mi,$n];
            }
        }
        foreach($sshScopes as [$mi,$n]){
            $b = "-A INPUT ".trim($mi." -s $n")." -p tcp --dport {$S['ssh_acc_port']} -m conntrack --ctstate NEW --syn";
            $r[] = "$b -m connlimit --connlimit-above {$S['ssh_conn']} --connlimit-mask 32 -j $DT";
            $r[] = "$b -m recent --name {$S['ssh_name']} --update --seconds {$S['ssh_secs']} --hitcount {$S['ssh_hits']} -j $DT";
            $r[] = "$b -m recent --name {$S['ssh_name']} --set -j ACCEPT";
        }
        // Trusted management LANs bypass connection-attempt penalties when
        // continuity is prioritized; non-trusted sources never gain new access.
        $priority = 6; // top priority, before other generated accepts; SSH is not in lockout
        $add('ssh-acc', 'SSH: controllo solo nuove connessioni', 'filter', 'INPUT', 'top', $priority, $r);
    } elseif ($S['ssh_acc']) {
        $warn[]='SSH protetto richiesto ma nessuna subnet attendibile valida: configura le reti SSH o abilita anti-lockout con LAN verificata; nessun ACCEPT SSH inventato.';
    }
    [$revB,$inB]=iptm_split_service_revocations($sin(true));
    [$denyB,$inB]=iptm_service_deny_partition($inB);
    $add('svc-deny-in-b','Divieti espliciti INPUT','filter','INPUT','top',40,$denyB);
    $add('svc-revoke-in-b','Revoche esplicite INPUT (secondo gruppo)','filter','INPUT','top',60,$revB);
    $add('svc-in-b', 'Servizi del router (INPUT, dopo SSH)', 'filter', 'INPUT', 'end', 60, $inB);
    if(array_intersect(['mysql','redis','wg_easy','webmin','cockpit','portainer'],(array)$S['apps'])){
        $warn[]=trim((string)$S['mgmt_nets'])===''?'Porte software sensibili: definire reti amministrative esplicite per limitare i profili database e gestione.':'Porte software sensibili limitate alle reti amministrative; verificare anche regole di servizio personalizzate.';
    }
    if($dockerDns=iptm705_docker_dns_local($S)){$add('docker-dns-local','Docker: accesso al resolver IPv4 locale','filter','INPUT','end',64,$dockerDns);$warn[]='DNS Docker: accesso al resolver locale e blocco DNS diretto in uscita via bridge; configurare il resolver dei container. DNS embedded/host OUTPUT e DoH non coperti.';}
    if (function_exists('apps_rules') && ($ar = apps_rules($S))) $add('apps', 'Porte software (programmi abilitati)', 'filter', 'INPUT', 'end', 65, $ar);
    if ($S['closeports'] && $S['close_range'] !== '') {
        $r=[];foreach ($lan as $n) if (($ingress=iptm_ingress_for_source($n,$S))!=='') {
            if(iptm_wg_direct($S)&&$ingress==='-i '.$S['wg_if'])continue;
            $r[]="-A INPUT $ingress -s $n -p tcp ".port_opt($S['close_range'])." -j REJECT --reject-with tcp-reset";
            $r[]="-A INPUT $ingress -s $n -p udp ".port_opt($S['close_range'])." -j REJECT --reject-with icmp-port-unreachable";
        }
        foreach (['tcp','udp'] as $proto) $r[]="-A INPUT -p $proto ".port_opt($S['close_range'])." -j $DT";
        $add('close-input','Porte chiuse: REJECT LAN, DROP altre zone','filter','INPUT','end',80,$r);
    }
    [$revF,$fwdServices]=iptm_split_service_revocations(svc_rules('FORWARD', array_values(array_filter(iptm_safe_forward_rows((array)$S['svc_fwd'],$S,$warn), fn($r) => !empty($r['on']))), $AL));
    [$denyF,$fwdServices]=iptm_service_deny_partition($fwdServices);
    $add('svc-deny-fwd','Divieti espliciti FORWARD','filter','FORWARD','top',40,$denyF);
    $add('svc-revoke-fwd','Revoche esplicite FORWARD','filter','FORWARD','top',40,$revF);
    $add('svc-fwd', 'Regole di transito (FORWARD)', 'filter', 'FORWARD', 'end', 40, $fwdServices);
    // ---------- log
    $lr = $S['log_rate'];
    if ($S['log_in'] && $needw('Log ingresso')) $W('log-in', 'Log nuove connessioni in ingresso dal WAN', 'filter', 'INPUT', 'est', 90, ["-A INPUT {W} -m conntrack --ctstate NEW -m limit --limit $lr -j LOG --log-prefix \"IPTM-IN: \" --log-level 4"]);
    if ($S['log_out'] && $needw('Log uscita')) $W('log-out', 'Log nuove connessioni verso il WAN', 'filter', 'FORWARD', 'est', 90, ["-A FORWARD {W} -m conntrack --ctstate NEW -m limit --limit $lr -j LOG --log-prefix \"IPTM-OUT: \" --log-level 4"], 'o');
    if ($S['log_drop'] && ($S['spi'] || $S['final_drop'])) foreach (['INPUT', 'FORWARD'] as $c) $add('log-drop-' . strtolower($c), "Log traffico senza corrispondenza ($c)", 'filter', $c, 'end', 90, ["-A $c -m limit --limit $lr -j LOG --log-prefix \"IPTM-UNMATCHED: \" --log-level 4"]);
    // ---------- NAT / mangle
    if ($S['nat_masq']) {
        $zoneNat=iptm_nat_zone_map($S);
        if($zoneNat){
            // Same exclusions on dedicated and shared interfaces: never NAT a declared local destination.
            $add('nat-masq-ret','NAT per zona: esclusione reti locali','nat','IPTM-MASQ','top',0,array_map(fn($n)=>'-A IPTM-MASQ -d '.$n.' -j RETURN',$lan));
            $rows=[];foreach($zoneNat as $net=>$out)$rows[]='-A IPTM-MASQ -s '.$net.' -o '.$out.' -j MASQUERADE';
            $add('nat-masq-do','NAT per zona: sorgenti e uscite esplicite','nat','IPTM-MASQ','top',10,$rows);
            $add('nat-masq','NAT: salto dalle sole zone selezionate','nat','POSTROUTING','end',10,array_map(fn($n)=>'-A POSTROUTING -s '.$n.' -j IPTM-MASQ',array_keys($zoneNat)));
            $warn[]='NAT per zona: le reti non elencate non ricevono MASQUERADE automatico; verificare le rotte di ritorno.';
        } else {
            // Generic Internet NAT is separate from site-to-site/tunnel NAT.
            // A tunnel destination requires an explicit NAT zone mapping.
            $outs=iptm_internet_egress_ifaces($S);
            $configured=trim((string)$S['masq_ifs']);
            if($configured!==''){
                $requested=array_filter(explode(',',$configured));
                $outs=array_values(array_intersect($outs,$requested));
                if(array_diff($requested,$outs))$warn[]='NAT generico: uscite non Internet/tunnel escluse. Per NAT verso un tunnel usare una mappa NAT per zona esplicita.';
            }
            $wgIf=(string)$S['wg_if'];$peers=!empty($S['wg_on'])&&iptm_wg_interface_valid($S)?iptm_vpn_networks((string)$S['wg_net']):[];
            $local=array_values(array_unique(array_merge($lan,$peers)));
            $sources=[];
            foreach($lan as $net){$in=iptm_ingress_for_source($net,$S);if($in!==''&&$in!=='-i '.$wgIf)$sources[]=$net;}
            if(iptm_wg_direct($S)){foreach(iptm_wg_profiles4_checked($S) as $ip=>$profile)if($profile['internet']==='1')$sources[]=$ip.'/32';}
            elseif($peers&&(!empty($S['wg_internet'])||!empty($S['wg_lan'])))$sources=array_merge($sources,$peers);
            $sources=array_values(array_unique($sources));
            if($sources&&$outs){
                $add('nat-masq-ret','NAT: esclusione reti locali e VPN','nat','IPTM-MASQ','top',0,array_map(fn($n)=>"-A IPTM-MASQ -d $n -j RETURN",iptm48_egress_exclusions($local)));
                $rows=[];foreach($sources as $src)foreach($outs as $out)$rows[]="-A IPTM-MASQ -s $src -o $out -j MASQUERADE";
                $add('nat-masq-do','NAT: sorgenti e uscite Internet esplicite','nat','IPTM-MASQ','top',10,$rows);
                $add('nat-masq','NAT: salto dalle reti autorizzate','nat','POSTROUTING','end',10,array_map(fn($n)=>"-A POSTROUTING -s $n -j IPTM-MASQ",$sources));
            }else $warn[]='NAT generico non generato: servono sorgenti verificate e uscita Internet dichiarata.';
        }
    }
    if ($S['mss']) $add('mss', 'Clamp MSS al PMTU', 'mangle', 'FORWARD', 'end', 10, ['-A FORWARD -p tcp --tcp-flags SYN,RST SYN -j TCPMSS --clamp-mss-to-pmtu']);
    // Priorità traffico (DSCP → tin CAKE, stile cFosSpeed)
    if (!empty($S['sqm']['on']) && empty($S['qos_engine']['interface']) && function_exists('sqm_prio_rules')) {
        $prules = sqm_prio_rules($S);
        $byc = [];
        foreach ($prules as $r) {
            if (preg_match('/^-A (OUTPUT|FORWARD) /', $r, $m)) $byc[$m[1]][] = $r;
        }
        foreach ($byc as $chain => $rs) {
            $add('sqm-prio-' . strtolower($chain), 'QoS prioritizzazione DSCP (CAKE/cFos-like) su ' . $chain, 'mangle', $chain, 'end', 20, $rs);
        }
    }
    if ($S['dns_redirect']) {
        if ($S['dns_ip'] === '' || !$lan) $warn[] = 'Redirect DNS: servono IP del DNS locale e reti LAN.';
        else { $r = []; foreach ($lan as $n) foreach (['udp', 'tcp'] as $p) $r[] = $J('-A PREROUTING', '-s ' . $n, '! -d ' . $S['dns_ip'], "-p $p --dport 53", '-j DNAT --to-destination ' . $S['dns_ip'] . ':53'); $add('dns-redir', 'Forza i client LAN a usare il DNS locale', 'nat', 'PREROUTING', 'top', 10, $r); }
    }
    foreach($nat11 as $chain=>$rules)$add('nat11-'.strtolower($chain),'Traduzione statica IPv4 1:1','nat',$chain,'top',-1000,$rules);
    if($nat11)$warn[]='NAT 1:1: indirizzi esterni instradati dal provider, nessun permesso FORWARD aggiunto. Verificare instradamento, policy e connessioni già esistenti.';
    // ---------- port forwarding / DMZ
    // Keep existing first-match order. Report overlaps instead of silently
    // rewriting intentional overrides or refusing legacy configurations.
    if(count($S['fwd'])<=512){
        $fwdAudit=iptm_forward_overlap($S['fwd']);
        if($fwdAudit['total'])$warn[]='Inoltri NAT: '.$fwdAudit['total'].' coppie sovrapposte, '.$fwdAudit['conflicts'].' con destinazioni differenti. Controllare ordine nella pagina Inoltro porte.';
    }else $warn[]='Analisi sovrapposizioni NAT non eseguita: oltre 512 righe.';
    $fn = $fa = $lb = $lm = [];
    foreach ($S['fwd'] as $r) {
        if (empty($r['on'])) continue;
        foreach (['eport','tport','ip','src','proto','name'] as $field) if (!isset($r[$field])||!is_string($r[$field])) throw new RuntimeException('Port forwarding: campo non valido '.$field);
        if (!in_array($r['proto'],['tcp','udp','both'],true)||$r['eport']===''||!v_ok('ports',$r['eport'])||str_contains($r['eport'],',')||!v_ok('port',$r['tport'])||$r['ip']===''||!v_ok('ip',$r['ip'])||!v_ok('nets',$r['src'])||str_contains($r['src'],',')||!v_ok('name',$r['name'])) throw new RuntimeException('Port forwarding: riga non valida.');
        $isr = str_contains($r['eport'], ':'); $dp = $r['tport'] !== '' ? $r['tport'] : $r['eport'];
        $to = $r['ip'] . ($r['tport'] !== '' ? ':' . $r['tport'] : ($isr ? '' : ':' . $r['eport']));
        $fn[] = '# ' . ($r['name'] ?: 'forward'); $fa[] = '# ' . ($r['name'] ?: 'forward');
        foreach ($r['proto'] === 'both' ? ['tcp', 'udp'] : [$r['proto']] as $p) {
            $s = $r['src'] !== '' ? '-s ' . $r['src'] : '';
            $fn[] = $J('-A PREROUTING {W}', $s, '-m addrtype --dst-type LOCAL', "-p $p --dport " . $r['eport'], '-j DNAT --to-destination ' . $to);
            if ($S['wan_if']!=='') $fa[] = $J('-A FORWARD', '-i '.$S['wan_if'], '-d ' . $r['ip'], $s, "-p $p --dport $dp", '-m conntrack --ctstate NEW -m conntrack --ctstate DNAT --ctorigdstport '.$r['eport'].' -j ACCEPT');
            if ($S['loopback']) foreach ($lan as $n) if (($n=iptm_hairpin_source($n,$r['src']))!=='' && ($in=iptm_ingress_for_source($n,$S))!=='') $fa[]=$J('-A FORWARD',$in,'-s '.$n,'-d '.$r['ip'],"-p $p --dport $dp",'-m conntrack --ctstate NEW -m conntrack --ctstate DNAT --ctorigdstport '.$r['eport'].' -j ACCEPT');
            if ($S['loopback'] && $lan) {
                foreach ($lan as $n) if (($n=iptm_hairpin_source($n,$r['src']))!=='') $lb[] = $J('-A PREROUTING', '-s ' . $n, '-m addrtype --dst-type LOCAL', "-p $p --dport " . $r['eport'], '-j DNAT --to-destination ' . $to);
                foreach ($lan as $n) if (($n=iptm_hairpin_source($n,$r['src']))!=='') $lm[] = $J('-A POSTROUTING', '-s ' . $n, '-d ' . $r['ip'], "-p $p --dport $dp", '-m conntrack --ctstate DNAT --ctorigdstport '.$r['eport'].' -j MASQUERADE');
            }
        }
    }
    if ($fn) { if (!$ready) $warn[] = 'Port forward: WAN non definita, DNAT WAN non generato.'; $W('fwd-nat', 'Port forwarding (DNAT)', 'nat', 'PREROUTING', 'top', 20, $fn); $add('fwd-acc', 'Port forwarding (permessi FORWARD)', 'filter', 'FORWARD', 'est', 20, $fa); }
    if ($lb) { $add('fwd-loop', 'NAT loopback (accesso dalla LAN)', 'nat', 'PREROUTING', 'top', 21, $lb); $add('fwd-loop-m', 'NAT loopback (masquerade)', 'nat', 'POSTROUTING', 'end', 20, $lm); }
    if ($S['dmz_on'] && $S['dmz_ip'] !== '' && iptm_policy_interface((string)$S['wan_if'])) {
        $ex = $S['dmz_excl']; $r = [];
        foreach (['tcp', 'udp'] as $p) $r[] = $J('-A PREROUTING {W}', '-m addrtype --dst-type LOCAL', "-p $p", $ex !== '' ? '-m multiport ! --dports ' . $ex : '', '-j DNAT --to-destination ' . $S['dmz_ip']);
        $W('dmz', 'DMZ host ' . $S['dmz_ip'], 'nat', 'PREROUTING', 'top', 90, $r);
        $add('dmz-acc', 'DMZ (permesso FORWARD)', 'filter', 'FORWARD', 'est', 90, array_map(fn($p)=>'-A FORWARD -i ' . $S['wan_if'] . ' -d ' . $S['dmz_ip'] . ' -p '.$p.' -m conntrack --ctstate NEW -m conntrack --ctstate DNAT -j ACCEPT',['tcp','udp']));
    }
    // ---------- restrizioni di accesso ai nuovi flussi (dopo la base conntrack)
    $aclTotal=0;
    if (count($S['acl'])>256) throw new RuntimeException('ACL: massimo 256 criteri.');
    iptm_acl_ids($S['acl']);
    foreach (array_values($S['acl']) as $i => $p) {
        if (!is_array($p)) throw new RuntimeException('ACL: criterio non valido.');
        if (empty($p['on'])) continue;
        foreach(['name','clients','custom','urls'] as $field)
            if(isset($p[$field])&&(!is_string($p[$field])||strlen($p[$field])>8192))throw new RuntimeException('ACL: campo non valido: '.$field);
        if (!v_ok('name',(string)($p['name']??'')))throw new RuntimeException('ACL: nome non valido.');
        $p['name']=$p['name']??'';
        [$cl,$bad] = acl_clients((string)($p['clients']??''),$S);
        if ($bad) throw new RuntimeException('ACL: client non valido: '.$bad[0]);
        if (!$cl) {
            if (!$lan) throw new RuntimeException('ACL: nessun client e nessuna LAN definita.');
            $cl = array_map(fn($n) => '-s ' . $n, $lan);
        }
        $tg=acl_targets($p);if(!$tg)throw new RuntimeException('ACL: scegliere almeno un servizio o una parola chiave.');
        $times=acl_time($p);
        if(count($cl)>128||count($tg)>64||($aclTotal+=count($cl)*count($tg)*count($times))>16384)throw new RuntimeException('ACL: espansione regole eccessiva.');
        if($times!==['']&&($p['time_basis']??'legacy')==='legacy')$warn[]='ACL temporali locali: offset UTC fissato alla compilazione; rigenerare e verificare al cambio ora legale/solare.';
        if(!empty($p['active_until']))$warn[]='ACL temporanea: alla scadenza il DROP non corrisponde più; restano le altre policy. Verificare orologio e IPv6 separatamente.';
        if(!empty($p['urls']))$warn[]='ACL parole chiave: confronto sul singolo pacchetto in chiaro; non filtra URL HTTPS né ricostruisce stream TCP.';
        $r = ['# Criterio: ' . ($p['name'] ?: 'senza nome')];
        foreach ($cl as $c) foreach ($times as $t) foreach ($tg as $f) $r[] = $J('-A FORWARD', $c, $t, $f, '-j DROP');
        $add(iptm_acl_section_id($p,$i), 'Restrizione: ' . ($p['name'] ?: 'criterio ' . ($i + 1)), 'filter', 'FORWARD', 'top', 7, $r);
    }
    // ---------- catene WAN (solo interfaccia unica)
    $cn = ['filter|INPUT|i' => 'IPTM-WAN-IN', 'filter|FORWARD|i' => 'IPTM-WAN-FWI', 'filter|FORWARD|o' => 'IPTM-WAN-FWO', 'nat|PREROUTING|i' => 'IPTM-WAN-PRE'];
    foreach ($wanc as $k => $list) {
        [$t, $c, $d] = explode('|', $k); $ch = $cn[$k] ?? null; if (!$ch || !$lan) continue;
        $add("wan-$ch-ret", "Esclusione LAN ($ch)", $t, $ch, 'top', 0, array_map(fn($n) => "-A $ch -" . ($d === 'i' ? 's' : 'd') . " $n -j RETURN", $lan));
        $min = 999; $an = $list[0]['an'];
        foreach ($list as $x) { $min = min($min, $x['pr']); $add($x['id'], $x['title'], $t, $ch, 'top', $x['pr'], array_map(fn($b) => preg_replace(['/^-A \S+ /', '/ \{W\}/', '/\{W\} ?/', '/ {2,}/'], ['-A ' . $ch . ' ', '', '', ' '], $b), $x['bodies'])); }
        if ($S['wan_if']!=='') $add("wan-$ch-jump", "Salto a $ch (solo traffico WAN)", $t, $c, $an, $min, ["-A $c -$d {$S['wan_if']} -j $ch"]);
    }
    foreach (($S['custom_opts'] ?? []) as $co) {   // opzioni create dall'utente (analisi regole manuali o inserimento diretto)
        if (empty($co['on'])) continue; $by = [];
        foreach (($co['rules'] ?? []) as $cr) {
            if (!isset(BUILTIN[$cr['t'] ?? '']) || !lint_rule((string)($cr['r'] ?? ''))) { if (!empty($co['iptm_zone_v1'])||!empty($co['iptm_mac_v1'])) throw new RuntimeException('Regola zona IoT non valida: rigenerare il piano.'); $warn[] = 'Opzione «' . ($co['name'] ?? '?') . '»: regola non valida saltata.'; continue; }
            if(iptm48_feed_reserved_reference($cr['r']))throw new RuntimeException('Catena log blacklist riservata: opzione personalizzata in conflitto.');
            $by[$cr['t'] . '|' . rchain($cr['r'])][] = $cr['r'];
        }
        foreach ($by as $k => $rs) {
            [$t, $c] = explode('|', $k, 2); $an = (in_array($co['an'] ?? 'end', ['top', 'est', 'end'], true) || preg_match('/^rk:[0-9a-f]{12}$/D', (string)($co['an'] ?? ''))) ? $co['an'] : 'end';
            $add('cust-' . preg_replace('/[^A-Za-z0-9_.-]/', '', (string)($co['id'] ?? 'x')) . '-' . $t . '-' . preg_replace('/[^A-Za-z0-9_.-]/', '', $c), 'Opzione «' . copt_clean_name((string)($co['name'] ?? '')) . '»', $t, $c, $an, (int)($co['pr'] ?? 50), $rs);
            if (!empty($co['iptm_zone_v1']) || !empty($co['iptm_mac_v1'])) {
                $sec[array_key_last($sec)]['managed_zone']=true;
                if ($t==='filter' && in_array($c,['INPUT','FORWARD'],true)) {
                    $early=[];
                    foreach($rs as $rule) {
                        $est=iptm_zone_established_rule($rule);
                        if($est!=='')$early[]=$est;
                    }
                    $add('zone-revoke-'.preg_replace('/[^A-Za-z0-9_.-]/','',(string)($co['id']??'x')).'-'.strtolower($c),'Verifica IoT delle connessioni esistenti',$t,$c,'top',0,$early);
                }
            }
        }
    }
    // A LAN INPUT grant cannot authorize a WAN packet in raw PREROUTING.
    // Preserve explicit raw filters; a conflict with legitimate WAN services
    // must be resolved by the operator, not by removing unrelated protections.
    if (!empty($S['raw_drop'])) $warn[]='raw-drop precede INPUT e DNAT: verificare le porte pubblicate sulla WAN; nessuna apertura INPUT rimuove automaticamente il blocco raw.';
    if ($DT!=='DROP') foreach($sec as $section) {
        if ($section['t']==='filter' && $section['c']===$DT && $section['id']!=='logdrop')
            throw new RuntimeException('Catena log-drop in conflitto con altra sezione: '.$section['id']);
    }
    $sec=iptm_normalize_filter_sections($sec,$S,$warn);
    $docker=iptm_docker_policy_sections($S,$sec);
    if($docker){array_push($sec,...$docker);$warn[]=(($S['docker_published4']??'inherit')==='inherit'?'Docker: compatibilità attiva; le porte locali possono essere ereditate. Passare alla policy separata nella pagina VPN.':'Docker: policy separata attiva; nessuna ereditarietà dalle porte INPUT del router.').' Nuove connessioni ai bridge standard solo con tuple DNAT autorizzate. Divieti INPUT espliciti o locali personalizzati sospendono le nuove autorizzazioni. Verificare bridge personalizzati, CrowdSec e trial.';}
    $sec=iptm_genietto_compile_compaction($sec,$S);
    return [array_values(array_filter($sec,fn($x)=>!empty($x['rules']))),array_values(array_unique($warn))];
}

/** Shared filter skeleton; IPv4/IPv6 use the same ordering and state contract. */
/** Re-evaluate the original-direction established packets against the same zone policy.
 * Incoming established replies must retain the existing SPI return path. */
function iptm_zone_established_rule(string $rule): string {
    if (!preg_match('/^-A (INPUT|FORWARD) (.+) -j (ACCEPT|DROP|REJECT|IPTM-MAC-IN|IPTM-MAC-FWD)(?: (.*))?$/D',$rule,$m))
        throw new RuntimeException('Regola IoT non riconosciuta: rigenerare il piano.');
    $match=$m[2];$target=$m[3];$args=$m[4]??'';
    if(preg_match('/--ctstate ([A-Z,]+)/',$match,$state)) {
        if($state[1]!=='NEW')throw new RuntimeException('Stato policy IoT non riconosciuto: rigenerare il piano.');
        $match=str_replace('-m conntrack --ctstate NEW','',$match);
    }
    $match=trim(preg_replace('/ +/',' ',$match));
    return '-A '.$m[1].' '.$match.' -m conntrack --ctstate ESTABLISHED --ctdir ORIGINAL -j '.$target.($args!==''?' '.$args:'');
}

function iptm_split_service_revocations(array $rules): array {
    $early=[];$normal=[];
    foreach($rules as $rule) {
        if (preg_match('/ -j (?:DROP|REJECT)(?: |$)/',$rule) &&
            preg_match('/--ctstate ([A-Z,]+)/',$rule,$m)) {
            $states=explode(',',$m[1]);
            $revoke=array_values(array_intersect($states,['ESTABLISHED','RELATED']));
            if ($revoke) {
                $early[]=str_replace('--ctstate '.$m[1],'--ctstate '.implode(',',$revoke),$rule);
                $remaining=array_values(array_diff($states,$revoke));
                if (!$remaining) continue;
                $rule=str_replace('--ctstate '.$m[1],'--ctstate '.implode(',',$remaining),$rule);
            }
        }
        $normal[]=$rule;
    }
    return [$early,$normal];
}
function iptm_service_deny_partition(array $rules): array {
    $deny=[];$other=[];
    foreach($rules as $rule) {
        if(preg_match('/ -j (?:DROP|REJECT)(?: |$)/',$rule))$deny[]=$rule;
        else $other[]=$rule;
    }
    return [$deny,$other];
}
function iptm_filter_core(string $chain,int $family): array {
    $rules=['loop'=>$chain==='INPUT'?["-A INPUT -i lo -j ACCEPT"]:[],
        'antispoof-core'=>[$family===4?"-A $chain ! -i lo -s 127.0.0.0/8 -j DROP":"-A $chain ! -i lo -s ::1/128 -j DROP"],
        'invalid'=>["-A $chain -m conntrack --ctstate INVALID -j DROP"],
        'spi'=>["-A $chain -m conntrack --ctstate RELATED,ESTABLISHED -j ACCEPT"]];
    // PMTU/control traffic can be valid without an associated connection.
    $rules['control']=$family===4?["-A $chain -p icmp --icmp-type fragmentation-needed -j ACCEPT"]:
        array_map(fn($type)=>"-A $chain -p ipv6-icmp --icmpv6-type $type -j ACCEPT",[1,2,3,4]);
    return $rules;
}
/** Semantic phases for generated filter sections; lower values run first.
 * These values retain the 6.0.38 ordering, not a proof of policy safety.
 * Child chains retain their own anchors and priorities.
 */
final class IptmFilterPhase {
    public const LOOPBACK = 0;
    public const INVALID = 10;
    public const ANTISPOOF = 15;
    public const VPN_PEER_GUARD = 15;
    public const THREAT_BLOCK = 16;
    public const DHCP = 17;
    public const RESTRICTION = 17;
    public const SERVICE_REVOKE = 18;
    public const ZONE_REVOKE = 19;
    public const SPI = 20;
    public const CONTROL = 40;
    public const EARLY_CHECK = 50;
    public const SERVICE_DENY = 54;
    public const MANAGED_ZONE = 55;
    public const LIMIT = 60;
    public const WAN_CHECK = 65;
    public const MANAGEMENT = 70;
    public const FORWARD_GRANT = 75;
    public const SERVICE_OR_CUSTOM = 80;
    public const CLOSE = 90;
    public const FINAL_LOG = 100;
}

/** Only registered generated sections may enter the phased compiler.
 * No implicit phase for an unknown future protection. Custom options are
 * handled separately by the emitter, not by this registry.
 */
function iptm_filter_phase(string $id): int {
    static $exact = [
        'loop-input' => IptmFilterPhase::LOOPBACK,
        'invalid-input' => IptmFilterPhase::INVALID,
        'invalid-forward' => IptmFilterPhase::INVALID,
        'antispoof-core-input' => IptmFilterPhase::ANTISPOOF,
        'antispoof-core-forward' => IptmFilterPhase::ANTISPOOF,
        'inactive-input' => IptmFilterPhase::ANTISPOOF,
        'inactive-forward' => IptmFilterPhase::ANTISPOOF,
        'antispoof-input' => IptmFilterPhase::ANTISPOOF,
        'antispoof-forward' => IptmFilterPhase::ANTISPOOF,
        'wan-rfc1918-input' => IptmFilterPhase::ANTISPOOF,
        'wan-rfc1918-forward' => IptmFilterPhase::ANTISPOOF,
        'spoof-input' => IptmFilterPhase::ANTISPOOF,
        'spoof-forward' => IptmFilterPhase::ANTISPOOF,
        'bogon-input' => IptmFilterPhase::ANTISPOOF,
        'bogon-forward' => IptmFilterPhase::ANTISPOOF,
        'manual-in' => IptmFilterPhase::THREAT_BLOCK,
        'manual-fw' => IptmFilterPhase::THREAT_BLOCK,
        'manual-out' => IptmFilterPhase::THREAT_BLOCK,
        'host-egress-jump' => IptmFilterPhase::RESTRICTION,
        'wg-egress-guard' => IptmFilterPhase::RESTRICTION,
        'time-gate4' => IptmFilterPhase::SERVICE_REVOKE,
        'time-gate-local-input' => IptmFilterPhase::SERVICE_REVOKE,
        'time-gate-local-output' => IptmFilterPhase::SERVICE_REVOKE,
        'bl-jump-in' => IptmFilterPhase::DHCP,
        'bl-jump-fw' => IptmFilterPhase::THREAT_BLOCK,
        'bl-jump-fw-d' => IptmFilterPhase::THREAT_BLOCK,
        'bl-jump-out' => IptmFilterPhase::DHCP,
        'cs-set-in' => IptmFilterPhase::THREAT_BLOCK,
        'cs-set-fw' => IptmFilterPhase::THREAT_BLOCK,
        'cs-set-du' => IptmFilterPhase::THREAT_BLOCK,
        'wg-profile-docker' => IptmFilterPhase::EARLY_CHECK,
        'docker-policy-hooks' => IptmFilterPhase::EARLY_CHECK,
        'mac-input' => IptmFilterPhase::THREAT_BLOCK,
        'mac-forward' => IptmFilterPhase::THREAT_BLOCK,
        'mac-only' => IptmFilterPhase::THREAT_BLOCK,
        'quarantine-hook' => IptmFilterPhase::THREAT_BLOCK,
        'iot-local' => IptmFilterPhase::THREAT_BLOCK,
        'dot' => IptmFilterPhase::RESTRICTION,
        'quic' => IptmFilterPhase::RESTRICTION,
        'isolate' => IptmFilterPhase::RESTRICTION,
        'egress' => IptmFilterPhase::RESTRICTION,
        'guest-fw' => IptmFilterPhase::RESTRICTION,
        'svc-revoke-in-a' => IptmFilterPhase::SERVICE_REVOKE,
        'svc-revoke-in-b' => IptmFilterPhase::SERVICE_REVOKE,
        'svc-revoke-fwd' => IptmFilterPhase::SERVICE_REVOKE,
        'wg-profile-in' => IptmFilterPhase::VPN_PEER_GUARD,
        'wg-profile-fw' => IptmFilterPhase::VPN_PEER_GUARD,
        'spi-input' => IptmFilterPhase::SPI,
        'spi-forward' => IptmFilterPhase::SPI,
        'control-input' => IptmFilterPhase::CONTROL,
        'control-forward' => IptmFilterPhase::CONTROL,
        'dhcp-in' => IptmFilterPhase::DHCP,
        'dhcp-reply-in' => IptmFilterPhase::DHCP,
        'dhcp-out' => IptmFilterPhase::DHCP,
        'igmp' => IptmFilterPhase::CONTROL,
        'ps-chk-jump' => IptmFilterPhase::EARLY_CHECK,
        'svc-deny-in-a' => IptmFilterPhase::SERVICE_DENY,
        'svc-deny-in-b' => IptmFilterPhase::SERVICE_DENY,
        'svc-deny-fwd' => IptmFilterPhase::SERVICE_DENY,
        'guest-in' => IptmFilterPhase::LIMIT,
        'blockping' => IptmFilterPhase::LIMIT,
        'ident' => IptmFilterPhase::LIMIT,
        'mcast-in' => IptmFilterPhase::LIMIT,
        'mcast-fw' => IptmFilterPhase::LIMIT,
        'limit-ssh' => IptmFilterPhase::LIMIT,
        'svcban-chk-in' => IptmFilterPhase::LIMIT,
        'svcban-chk-fwd' => IptmFilterPhase::LIMIT,
        'svcban-in' => IptmFilterPhase::LIMIT,
        'svcban-fwd' => IptmFilterPhase::LIMIT,
        'dos' => IptmFilterPhase::LIMIT,
        'connlimit' => IptmFilterPhase::LIMIT,
        'badmss-input' => IptmFilterPhase::LIMIT,
        'badmss-forward' => IptmFilterPhase::LIMIT,
        'frag-input' => IptmFilterPhase::LIMIT,
        'frag-forward' => IptmFilterPhase::LIMIT,
        'glob-new' => IptmFilterPhase::LIMIT,
        'lanflood' => IptmFilterPhase::LIMIT,
        'lancl' => IptmFilterPhase::LIMIT,
        'udprl' => IptmFilterPhase::LIMIT,
        'webrl-in' => IptmFilterPhase::LIMIT,
        'webrl-fwd' => IptmFilterPhase::LIMIT,
        'amp' => IptmFilterPhase::LIMIT,
        'wan-IPTM-WAN-IN-jump' => IptmFilterPhase::WAN_CHECK,
        'wan-IPTM-WAN-FWI-jump' => IptmFilterPhase::WAN_CHECK,
        'wan-IPTM-WAN-FWO-jump' => IptmFilterPhase::WAN_CHECK,
        'log-in' => IptmFilterPhase::WAN_CHECK,
        'log-out' => IptmFilterPhase::WAN_CHECK,
        'ssh-acc' => IptmFilterPhase::MANAGEMENT,
        'lockout' => IptmFilterPhase::MANAGEMENT,
        'knock' => IptmFilterPhase::MANAGEMENT,
        'svc-fwd' => IptmFilterPhase::FORWARD_GRANT,
        'guest-grants' => IptmFilterPhase::FORWARD_GRANT,
        'icmp' => IptmFilterPhase::SERVICE_OR_CUSTOM,
        'icmp-lan' => IptmFilterPhase::SERVICE_OR_CUSTOM,
        'coap-mdns' => IptmFilterPhase::SERVICE_OR_CUSTOM,
        'bcast' => IptmFilterPhase::SERVICE_OR_CUSTOM,
        'docker-net' => IptmFilterPhase::SERVICE_OR_CUSTOM,
        'lan-tcp' => IptmFilterPhase::SERVICE_OR_CUSTOM,
        'lan-out' => IptmFilterPhase::SERVICE_OR_CUSTOM,
        'wg-in' => IptmFilterPhase::SERVICE_OR_CUSTOM,
        'wg-in-lan' => IptmFilterPhase::SERVICE_OR_CUSTOM,
        'wg-peer-grant-input' => IptmFilterPhase::SERVICE_OR_CUSTOM,
        'wg-peer-grant-forward' => IptmFilterPhase::SERVICE_OR_CUSTOM,
        'wg-rin' => IptmFilterPhase::SERVICE_OR_CUSTOM,
        'wg-dns-input' => IptmFilterPhase::SERVICE_OR_CUSTOM,
        'wg-dns-forward' => IptmFilterPhase::SERVICE_OR_CUSTOM,
        'wg-services' => IptmFilterPhase::SERVICE_OR_CUSTOM,
        'wg-lan-to-vpn' => IptmFilterPhase::SERVICE_OR_CUSTOM,
        'wg-wan' => IptmFilterPhase::SERVICE_OR_CUSTOM,
        'wg-fwd-scoped' => IptmFilterPhase::SERVICE_OR_CUSTOM,
        'wg-fwd' => IptmFilterPhase::SERVICE_OR_CUSTOM,
        'svc-in-a' => IptmFilterPhase::SERVICE_OR_CUSTOM,
        'svc-in-b' => IptmFilterPhase::SERVICE_OR_CUSTOM,
        'apps' => IptmFilterPhase::SERVICE_OR_CUSTOM,
        'docker-dns-local' => IptmFilterPhase::SERVICE_OR_CUSTOM,
        'fwd-acc' => IptmFilterPhase::SERVICE_OR_CUSTOM,
        'dmz-acc' => IptmFilterPhase::SERVICE_OR_CUSTOM,
        'ps-det-jump' => IptmFilterPhase::CLOSE,
        'close-input' => IptmFilterPhase::CLOSE,
        'log-drop-input' => IptmFilterPhase::FINAL_LOG,
        'log-drop-forward' => IptmFilterPhase::FINAL_LOG,
    ];
    if (isset($exact[$id])) return $exact[$id];
    if (preg_match('/^(?:fqb-[a-z0-9]{1,12}|iot-(?:[0-9a-f]{12}|g[1-9][0-9]*))$/D', $id))
        return IptmFilterPhase::THREAT_BLOCK;
    if (preg_match('/^acl-(?:[1-9][0-9]*|v1-[a-f0-9]{32})$/D', $id)) return IptmFilterPhase::SERVICE_REVOKE;
    if (preg_match('/^zone-revoke-[A-Za-z0-9_.-]*-(?:input|forward)$/D', $id))
        return IptmFilterPhase::ZONE_REVOKE;
    throw new RuntimeException('Fase firewall non registrata: '.$id.'. Bozza precedente conservata.');
}
function iptm_new_rule(string $rule): string {
    if (preg_match('/--ctstate ([A-Z,]+)/',$rule,$m)) {
        $states=explode(',',$m[1]);
        if (!in_array('NEW',$states,true)) return $rule;
        return str_replace('--ctstate '.$m[1],'--ctstate NEW',$rule);
    }
    if (preg_match('/ -j [A-Za-z0-9_.:-]+(?: |$)/',$rule)) return preg_replace('/ -j /',' -m conntrack --ctstate NEW -j ',$rule,1);
    return $rule.' -m conntrack --ctstate NEW';
}
/** Generic grants for VPN ingress must be bounded by explicit configured peer networks. */
function iptm_bound_vpn_grant(string $rule,array $S): array {
    if(empty($S['wg_on'])||!iptm_wg_interface_valid($S)||!preg_match('/(?:^|\s)-i '.preg_quote($S['wg_if'],'/').'(?:\s|$)/',$rule)||!preg_match('/(?:^|\s)-j ACCEPT(?:\s|$)/',$rule))return [$rule];
    if(!preg_match('/(?:^|\s)-s (\S+)/',$rule,$m)||preg_match('/(?:^|\s)!\s+-s /',$rule))return [$rule]; // explicit interface-only service remains explicit
    $out=[];foreach(iptm_vpn_networks((string)($S['wg_net']??'')) as $peer){
        $a=str_contains($peer,'/')?$peer:$peer.'/32';$b=str_contains($m[1],'/')?$m[1]:$m[1].'/32';
        $intersection=iptm_scope_within_lan($a,$b)?$a:(iptm_scope_within_lan($b,$a)?$b:'');
        if($intersection!=='')$out[]=preg_replace('/(?<= )-s '.preg_quote($m[1],'/').'(?= |$)/','-s '.$intersection,$rule,1);
    }return array_values(array_unique($out));
}
/** Suppress only generated positive grants explicitly scoped to WireGuard.
 * Preserve LAN rules, explicit deny/revoke rules, custom rules and SSH tracking.
 * The verified peer guard and its late grants remain the authority. */
function iptm_wg_shadowed_generic_accept(string $id,string $chain,string $rule,array $S): bool {
    if(!iptm_wg_direct($S)||empty($S['wg_on'])||!preg_match('/ -j ACCEPT(?: |$)/',$rule))return false;
    $ids=$chain==='INPUT'?['lockout','svc-in-a','svc-in-b','apps','icmp-lan','coap-mdns','bcast','lan-tcp']:
        ($chain==='FORWARD'?['svc-fwd']:[]);
    if(!in_array($id,$ids,true))return false;
    $wg=(string)($S['wg_if']??'');
    if($wg==='')return false;
    preg_match_all('/(?:^|\s)(!\s+)?-([io])\s+(\S+)/',$rule,$matches,PREG_SET_ORDER);
    foreach($matches as $m)if($m[1]===''&&$m[3]===$wg&&($chain==='FORWARD'||$m[2]==='i'))return true;
    return false;
}
function iptm_normalize_filter_sections(array $sections,array $S,array &$warn): array {
    foreach($sections as &$section) {
        $id=$section['id'];$chain=$section['c'];$table=$section['t'];$rows=[];
        if (str_starts_with($id,'cust-')) continue; // explicit user rules are not rewritten
        $phase = $table==='filter' && in_array($chain,['INPUT','FORWARD','OUTPUT','DOCKER-USER'],true)
            ? iptm_filter_phase($id) : null;
        foreach($section['rules'] as $r) {
            if ($r[0]==='#') {$rows[]=$r;continue;}
            if ($table==='nat' && $chain==='PREROUTING' && in_array($id,['dns-redir','fwd-loop'],true)) {
                $scoped=iptm_scope_managed_rule($r,$S,$chain,false);
                if ($scoped==='' || !preg_match('/(?:^|\s)-i\s+\S+/',$scoped) || preg_match('/!\s+-i\s+/',$scoped))
                    throw new RuntimeException('NAT '.$id.': ingresso LAN non verificabile. Bozza precedente conservata.');
                $r=$scoped;
            }
            if ($phase !== null) {
                $accept=preg_match('/\s-j ACCEPT(?:\s|$)/',$r);
                // Core already handles all return packets, no duplicate grants.
                if (in_array($chain,['INPUT','FORWARD'],true) && $phase>=IptmFilterPhase::EARLY_CHECK && $accept && preg_match('/--ctstate ([A-Z,]+)/',$r,$m) && !str_contains($m[1],'NEW') && !array_diff(explode(',',$m[1]),['RELATED','ESTABLISHED'])) continue;
                if (in_array($chain,['INPUT','FORWARD'],true) && ($accept || $id==='lan-out') && $phase>=IptmFilterPhase::EARLY_CHECK && preg_match('/(?:^|\s)-s\s+(\S+)/',$r,$m) && (!preg_match('/(?:^|\s)-i\s+\S+/',$r) || preg_match('/!\s+-i\s+/',$r))) {
                    $r=iptm_scope_managed_rule($r,$S,$chain,false);
                    if ($r==='' || !preg_match('/(?:^|\s)-i\s+\S+/',$r) || preg_match('/!\s+-i\s+/',$r)) {$warn[]='Permesso '.$id.' omesso: ingresso non verificato per '.$m[1].'. Controlla Rete → WAN, LAN e NAT (associazione rete/ingresso).';continue;}
                }
                if (!(in_array($id,['dot','quic'],true)&&!empty($S[$id.'_except4'])) && in_array($id,['dot','quic','guest-in'],true) && preg_match('/(?:^|\s)-s\s+(\S+)/',$r,$m) && !preg_match('/(?:^|\s)-i\s+\S+/',$r)) {
                    $in=iptm_ingress_for_source($m[1],$S);
                    // Never turn an intended deny into an allow if topology is unknown.
                    if ($in!=='') $r=preg_replace('/^-A \S+ /','-A '.$chain.' '.$in.' ',$r,1);
                    elseif (str_contains($r,'-j REJECT')) {$r=preg_replace('/-j REJECT(?: --reject-with \S+)?$/','-j DROP',$r);$warn[]='Blocco '.$id.': ingresso non verificato per '.$m[1].'; usato DROP.';}
                }
                if ($phase>=IptmFilterPhase::EARLY_CHECK && $phase<IptmFilterPhase::FINAL_LOG && in_array($chain,['INPUT','FORWARD'],true) && !in_array($id,['bw-up','bw-down'],true)) {
                    if (!preg_match('/\s-j RETURN(?:\s|$)/',$r) &&
                        !((in_array($id,['svc-in-a','svc-in-b','svc-fwd'],true)||str_starts_with($id,'svc-deny-')) && preg_match('/--ctstate [A-Z,]+/',$r))) $r=iptm_new_rule($r);
                }
            }
            if ($r!=='') {
                if($table==='filter'&&iptm_wg_shadowed_generic_accept($id,$chain,$r,$S)){
                    $warn[]='WireGuard esclusivo: permessi generici '.$id.' non applicati al tunnel. Selezionare i servizi nel profilo individuale.';
                    continue;
                }
                if($table==='filter'&&$chain==='INPUT'&&in_array($id,['lockout','ssh-acc','svc-in-a','svc-in-b','apps','icmp-lan','coap-mdns','bcast','lan-tcp'],true)){
                    $bounded=iptm_bound_vpn_grant($r,$S);
                    if($bounded!==[$r])$warn[]='Permesso '.$id.' su WireGuard limitato ai peer configurati.';
                    array_push($rows,...$bounded);
                }else $rows[]=$r;
            }
        }
        $section['rules']=$rows;
    }
    unset($section);return $sections;
}
function ensure_table(array &$M, string $name) {
    if (tb($M, $name) >= 0) return;
    $items = []; foreach (BUILTIN[$name] ?? [] as $c) $items[] = ['t' => 'chain', 'n' => $c, 'p' => 'ACCEPT'];
    $last = -1; foreach ($M as $k => $b) if ($b['k'] === 'table') $last = $k;
    array_splice($M, $last + 1, 0, [['k' => 'table', 'name' => $name, 'items' => $items]]);
}
function anchor_index(array $items, string $ch, string $an): int {
    $ix = chain_rules($items, $ch);
    if (str_starts_with($an, 'rk:')) {   // subito dopo la regola con quella chiave (mantiene la posizione di una regola manuale convertita)
        foreach (array_reverse($ix) as $i) if (substr(md5(rkey($items[$i]['r'])), 0, 12) === substr($an, 3)) return $i + 1;
        return ins_index($items, $ch, 'smart');
    }
    if ($an === 'top') return $ix ? $ix[0] : count($items);
    if ($an === 'est') {
        foreach ($ix as $i) {
            if (!$items[$i]['on']) continue;
            // Only an unconditional established/related accept is a valid anchor.
            // Do not infer this from a rule with destination, protocol or other matches.
            $raw = $items[$i]['r'];
            if (preg_match('/^-A\s+[^\s]+\s+-m\s+conntrack\s+--ctstate\s+(?:ESTABLISHED(?:,RELATED)?|RELATED,ESTABLISHED)\s+-j\s+ACCEPT$/D', $raw)) return $i + 1;
        }
        return $ix ? $ix[0] : count($items);
    }
    return ins_index($items, $ch, 'smart');
}
function in_region(array $items, int $idx): bool {   // true se $idx cade dentro un blocco IPTM
    $open = false; for ($j = 0; $j < $idx && $j < count($items); $j++) { $x = $items[$j]; if ($x['t'] !== 'c') continue; if (str_starts_with($x['x'], '# >>> IPTM:')) $open = true; elseif (str_starts_with($x['x'], '# <<< IPTM:')) $open = false; }
    return $open;
}
function out_of_region(array $items, int $idx): int {
    if (!in_region($items, $idx)) return $idx;
    for ($j = $idx; $j < count($items); $j++) if ($items[$j]['t'] === 'c' && str_starts_with($items[$j]['x'], '# <<< IPTM:')) return $j + 1;
    return $idx;
}
function ensure_chain(array &$M, string $t, string $c) {
    $ti = tb($M, $t); if ($ti < 0) return;
    $last = 0; foreach ($M[$ti]['items'] as $i => $it) if ($it['t'] === 'chain') { if ($it['n'] === $c) return; $last = $i + 1; }
    // Never silently invent a missing built-in policy in an existing table.
    if (in_array($c, BUILTIN[$t] ?? [], true)) throw new RuntimeException('Catena integrata non dichiarata: '.$t.'/'.$c);
    array_splice($M[$ti]['items'], $last, 0, [['t' => 'chain', 'n' => $c, 'p' => '-']]);
}
/** Detect only IPTM-owned DoT/DNS blocks. Never infer protection from
 * unrelated/manual rules and never mutate either the kernel or rules.v4. */
function iptm_dns_guard_sections(array $M): array {
    $found=[];
    foreach($M as $table){
        if(($table['k']??'')!=='table')continue;
        $name=(string)($table['name']??'');$active='';$rows=[];
        foreach(($table['items']??[]) as $it){
            if(($it['t']??'')==='c' && preg_match('/^# >>> IPTM:(dot|dns-redir)(?:\s|$)/',(string)($it['x']??''),$m)){
                if($active!=='')throw new RuntimeException('Blocco DNS/DoT annidato: rigenerazione annullata.');
                $active=$m[1];$rows=[];continue;
            }
            if($active==='')continue;
            if(($it['t']??'')==='c' && trim((string)($it['x']??''))==='# <<< IPTM:'.$active){
                if(isset($found[$active]))throw new RuntimeException('Blocco DNS/DoT duplicato: operazione annullata.');
                $expectedTable=$active==='dot'?'filter':'nat';
                $expectedChain=$active==='dot'?'FORWARD':'PREROUTING';
                if($name!==$expectedTable || !$rows)throw new RuntimeException('Blocco DNS/DoT in tabella imprevista o vuoto.');
                foreach($rows as $r)if(!str_starts_with($r,'-A '.$expectedChain.' '))
                    throw new RuntimeException('Blocco DNS/DoT con catena imprevista.');
                $found[$active]=['t'=>$name,'c'=>$expectedChain,'rules'=>$rows];
                $active='';$rows=[];continue;
            }
            if(($it['t']??'')!=='rule'||empty($it['on']))throw new RuntimeException('Blocco DNS/DoT incompleto: rigenerazione annullata.');
            $rows[]=(string)$it['r'];
        }
        if($active!=='')throw new RuntimeException('Blocco DNS/DoT non chiuso: rigenerazione annullata.');
    }
    return $found;
}
/** Return protected section names which would be lost when replacing rules.v4. */
function iptm_dns_guard_losses(string $file,string $draft): array {
    $was=iptm_dns_guard_sections(parse_rules($file));
    $now=iptm_dns_guard_sections(parse_rules($draft));
    return array_values(array_diff(array_keys($was),array_keys($now)));
}
/** Validate the complete old generated rules against the configured LANs.
 * Never guess an ingress, enable a new source scope, or adopt an arbitrary DNAT. */
function iptm_dns_guard_restore_plan(array $S,string $disk): array {
    if(trim($disk)==='' || strlen($disk)>4194304)throw new RuntimeException('rules.v4 su disco non disponibile o troppo grande.');
    $blocks=iptm_dns_guard_sections(parse_rules($disk));
    if(!$blocks)throw new RuntimeException('Nessuna protezione IPTM:dot o IPTM:dns-redir da recuperare sul disco.');
    $notes=[];$S=iptm_safe_settings($S,$notes);
    $nets=array_values(array_filter(explode(',',(string)($S['lan_nets']??''))));
    if(!$nets)throw new RuntimeException('Configura prima le reti LAN nelle impostazioni; nessuna modifica eseguita.');
    $restore=[];
    foreach($blocks as $id=>$block){
        $rows=$block['rules'];$normalized=[];
        foreach($rows as $row){
            // A scoped -i (or ! -i WAN) may be present in older saved policies.
            $r=preg_replace('/^(-A (?:FORWARD|PREROUTING)) (?:(?:-i|! -i) [A-Za-z0-9_.+\-]{1,15} )/','$1 ',$row,1);
            $r=preg_replace('/ -m conntrack --ctstate NEW(?= )/','',$r);
            if ($id==='dot' && preg_match('/ -p (tcp|udp) --dport 853 -j DROP$/',$r,$dm)) $r=preg_replace('/-j DROP$/','-j REJECT --reject-with '.($dm[1]==='tcp'?'tcp-reset':'icmp-port-unreachable'),$r);
            $normalized[]=$r;
        }
        $ip='';$expected=[];
        if($id==='dns-redir'){
            foreach($normalized as $r){
                if(!preg_match('/--to-destination ((?:[0-9]{1,3}\.){3}[0-9]{1,3}):53$/D',$r,$m) ||
                   !filter_var($m[1],FILTER_VALIDATE_IP,FILTER_FLAG_IPV4) ||
                   ($ip!=='' && $ip!==$m[1]))throw new RuntimeException('DNAT DNS presente su disco ma non univoco/valido: nessuna modifica.');
                $ip=$m[1];
            }
            if(!iptm_scope_within_lan($ip,implode(',',$nets)))
                throw new RuntimeException('IP del DNS su disco esterno alle LAN configurate: verifica manuale richiesta.');
        }
        foreach($nets as $net)foreach(['udp','tcp'] as $proto){
            if($id==='dot')$expected[]='-A FORWARD -s '.$net.' -p '.$proto.' --dport 853 -j REJECT --reject-with '.($proto==='tcp'?'tcp-reset':'icmp-port-unreachable');
            else $expected[]='-A PREROUTING -s '.$net.' ! -d '.$ip.' -p '.$proto.' --dport 53 -j DNAT --to-destination '.$ip.':53';
        }
        if($id==='dot'&&!empty($S['dot_except4']))$expected=iptm_protocol_v4_blocks($S,$nets,'dot');
        sort($expected);sort($normalized);
        if($normalized!==$expected)
            throw new RuntimeException('Il blocco '.$id.' su disco non coincide con le reti/opzioni attese: recupero automatico rifiutato; usa il confronto manuale.');
        if($id==='dot')$S['dot_block']=1;
        else {$S['dns_redirect']=1;$S['dns_ip']=$ip;}
        $restore[]=$id;
    }
    return [$S,$restore];
}
/** Parse managed regions strictly before making any edits. Never remove an
 * unrelated chain merely because its name starts with IPTM-. */
function strip_regions(array &$M) {
    $next=$M;
    foreach ($next as &$b) {
        if ($b['k'] !== 'table') continue;
        $o=[]; $open=null; $owned=[]; $managedTargets=[];
        foreach ($b['items'] as $it) {
            if ($it['t']==='c' && preg_match('/^# (>>>|<<<) IPTM:([^\s]+)(?:\s.*)?$/D',trim($it['x']),$m)) {
                if ($m[1]==='>>>') {
                    if ($open!==null) throw new RuntimeException('Blocchi IPTM annidati: bozza invariata.');
                    $open=$m[2];
                } else {
                    if ($open!==$m[2]) throw new RuntimeException('Marcatori IPTM incoerenti: bozza invariata.');
                    $open=null;
                }
                continue;
            }
            if ($open!==null) {
                if ($it['t']==='chain') throw new RuntimeException('Dichiarazione catena dentro blocco IPTM.');
                if ($it['t']==='rule') {
                    $owned[rchain($it['r'])]=true;
                    $target=rule_parse($it['r'])['target']; $managedTargets[$target]=true;
                }
                continue;
            }
            $o[]=$it;
        }
        if ($open!==null) throw new RuntimeException('Blocco IPTM non chiuso: bozza invariata.');
        $referenced=[];
        foreach ($o as $it) if ($it['t']==='rule') {
            $referenced[rchain($it['r'])]=true;
            $referenced[rule_parse($it['r'])['target']]=true;
            if (preg_match('/(?:^|\s)(?:-g|--goto|--jump)\s+(\S+)/',$it['r'],$m)) $referenced[$m[1]]=true;
        }
        // Keep externally referenced chains and chains with unmanaged rules.
        $b['items']=array_values(array_filter($o,static fn($it)=>!($it['t']==='chain' && (str_starts_with($it['n'],'IPTM-') || preg_match('/^IPTM46-I-[a-f0-9]{12}$/D',$it['n'])) && (isset($owned[$it['n']])||isset($managedTargets[$it['n']])) && !isset($referenced[$it['n']]))));
    }
    unset($b); $M=$next;
}
/** Structural validation at the compiler boundary. No normalization of foreign rules. */
function iptm_validate_compile_model(array $model): void {
    $tables=[];
    foreach ($model as $block) {
        if ($block['k'] === 'text') {
            foreach ($block['lines'] as $line) { $line=trim($line); if ($line!=='' && !str_starts_with($line,'#')) throw new RuntimeException('Direttiva fuori tabella: '.$line); }
            continue;
        }
        if ($block['k'] !== 'table') throw new RuntimeException('Blocco firewall non riconosciuto');
        $name=$block['name'];
        if (isset($tables[$name]) || ($block['closed'] ?? true) === false)
            throw new RuntimeException('Tabella duplicata o senza COMMIT: '.$name);
        $tables[$name]=true; $chains=[];
        foreach ($block['items'] as $item) {
            if ($item['t']==='chain') {
                if (isset($chains[$item['n']])) throw new RuntimeException('Catena duplicata: '.$name.'/'.$item['n']);
                if (!preg_match('/^[A-Za-z0-9_.:-]{1,28}$/D',$item['n'])) throw new RuntimeException('Nome catena non valido: '.$item['n']);
                if (!in_array($item['p'],['ACCEPT','DROP','-'],true)) throw new RuntimeException('Policy catena non valida: '.$item['n']);
                $chains[$item['n']]=true;
            } elseif ($item['t']==='c') {
                $line=trim($item['x']);
                if ($line!=='' && !str_starts_with($line,'#'))
                    throw new RuntimeException('Riga non riconosciuta nella tabella '.$name.': '.$line);
            }
        }
        foreach ($block['items'] as $item) {
            if ($item['t']!=='rule' || !$item['on']) continue;
            $chain=rchain($item['r']);
            if (!preg_match('/^-A\s+[A-Za-z0-9_.:-]{1,28}(?:\s+[^\x00-\x1f]+)?$/D',$item['r'])) throw new RuntimeException('Regola attiva malformata: '.$name.'/'.$chain);
            if (!isset($chains[$chain])) throw new RuntimeException('Regola in catena non dichiarata: '.$name.'/'.$chain);
        }
    }
}
/** Compile all sections against a private copy, then publish the model in one step. */
/** Reject stale, missing or manually altered profile guard before any load,
 * including force and after optional runtime injection. */
function iptm_wg_profiles4_integrity(string $txt,array $S): string {
    if(!iptm_wg_profiles4_enabled($S))return '';
    try{
        $expected=iptm_wg_profiles4_plan($S);$model=parse_rules($txt);$clean=parse_rules(zero_skeleton());regen($clean,$S);
        $rows=static function(array $m,string $chain):array{$ti=tb($m,'filter');if($ti<0)return [];return array_values(array_map(fn($r)=>$r['r'],array_filter($m[$ti]['items'],fn($r)=>$r['t']==='rule'&&!empty($r['on'])&&rchain($r['r'])===$chain)));};
        foreach($expected as [$id,$chain,$rules]){
            $actual=$rows($model,$chain);$canonical=$rows($clean,$chain);
            if(in_array($chain,['INPUT','FORWARD','DOCKER-USER'],true)){
                $idx=array_search(end($rules),$canonical,true);if($idx===false||array_slice($actual,0,$idx+1)!==array_slice($canonical,0,$idx+1))throw new RuntimeException('precedenza guardia '.$chain);
                foreach($rules as $rule)if(count(array_keys($actual,$rule,true))!==1)throw new RuntimeException('salto duplicato '.$chain);
            }elseif($actual!==$rules)throw new RuntimeException('contenuto guardia '.$chain);
        }
        if(iptm_wg_direct($S)&&!empty($S['ssh_acc'])){
            $actual=$rows($model,'INPUT');$canonical=$rows($clean,'INPUT');$port=(int)($S['ssh_acc_port']??22);
            foreach(iptm_wg_profiles4_checked($S) as $ip=>$profile){
                if(!iptm_port_list_contains($profile['lt'],$port))continue;
                $prefix="-A INPUT -i {$S['wg_if']} -s $ip/32 -p tcp --dport $port -m conntrack --ctstate NEW --syn ";
                $checks=array_values(array_filter($canonical,fn($rule)=>str_starts_with($rule,$prefix)));
                if(count($checks)!==3)throw new RuntimeException('percorso SSH individuale non verificabile');
                $last=-1;
                foreach($checks as $rule){
                    $idx=array_search($rule,$actual,true);$ci=array_search($rule,$canonical,true);
                    if($idx===false||$ci===false||$idx<=$last||count(array_keys($actual,$rule,true))!==1)throw new RuntimeException('ordine o presenza protezioni SSH individuali');
                    foreach(array_slice($canonical,0,$ci) as $before)if(!preg_match('/ -j (?:ACCEPT|LOG|NFLOG|RETURN)(?: |$)/',$before)&&!in_array($before,array_slice($actual,0,$idx),true))throw new RuntimeException('precedenza SSH individuale');
                    $last=$idx;
                }
            }
        }
        if(iptm_wg_direct($S))foreach(iptm_wg_direct_grants4($S) as $chain=>$grants){
            $actual=$rows($model,$chain);$canonical=$rows($clean,$chain);
            foreach($grants as $grant){
                $idx=array_search($grant,$actual,true);$ci=array_search($grant,$canonical,true);
                if($idx===false||$ci===false||count(array_keys($actual,$grant,true))!==1)throw new RuntimeException('autorizzazione individuale mancante o duplicata '.$chain);
                // No generated DROP/REJECT or security-chain jump expected before this grant may move behind it.
                $prefix=array_slice($actual,0,$idx);foreach(array_slice($canonical,0,$ci) as $rule)if(!preg_match('/ -j (?:ACCEPT|LOG|NFLOG|RETURN)(?: |$)/',$rule)&&!in_array($rule,$prefix,true))throw new RuntimeException('precedenza protezioni VPN '.$chain);
            }
        }
        return '';
    }catch(Throwable $e){return 'Profili VPN IPv4: bozza non verificabile ('.$e->getMessage().'). Rigenera la bozza. Nessuna applicazione, anche con Forza.';}
}

function regen(array &$M, array $S, bool $allowDnsGuardRemoval = false): array {
    $candidate=$M;
    iptm_validate_compile_model($candidate);
    $warn=iptm_compile_model($candidate,$S,$allowDnsGuardRemoval);
    iptm_validate_compile_model($candidate);
    $M=$candidate;
    return $warn;
}
function iptm_compile_model(array &$M, array $S, bool $allowDnsGuardRemoval = false): array {
    // Rebuilding a draft must not silently erase preexisting IPTM DNS/DoT
    // protection when saved UI flags disagree. Explicit removal is separate.
    $previous=iptm_dns_guard_sections($M);
    strip_regions($M); [$secs, $warn] = gen_sections($S);
    if(!$allowDnsGuardRemoval){
        $generated=array_column($secs,'id');
        foreach($previous as $id=>$old){
            if(in_array($id,$generated,true))continue;
            // Preserve only rules which match the *current* LANs and are safe
            // to regenerate. An incompatibility requires operator review.
            $probeS=$S;
            if($id==='dot')$probeS['dot_block']=1;
            else {
                if(!preg_match('/--to-destination ((?:[0-9]{1,3}\.){3}[0-9]{1,3}):53$/',implode("\n",$old['rules']),$m))
                    throw new RuntimeException('Vecchio DNAT DNS non verificabile: nessuna regola cancellata.');
                $probeS['dns_ip']=$m[1];$probeS['dns_redirect']=1;
            }
            // Validate by the exact canonical shape; arbitrary legacy DNAT
            // must never be silently blessed as an IPTM-managed policy.
            $txt='*'.$old['t']."\n:".$old['c']." ACCEPT [0:0]\n# >>> IPTM:".$id."\n".implode("\n",$old['rules'])."\n# <<< IPTM:".$id."\nCOMMIT\n";
            try {iptm_dns_guard_restore_plan($probeS,$txt);}catch(RuntimeException $e){
                throw new RuntimeException('Protezione '.$id.' già presente ma non riallineata: '.$e->getMessage());
            }
            [$regenerated]=gen_sections($probeS);
            $restored=false;
            foreach($regenerated as $section) if($section['id']===$id) {$secs[]=$section;$restored=true;}
            if (!$restored) throw new RuntimeException('Protezione '.$id.' non rigenerabile: bozza precedente conservata.');
            $warn[]='Preservate le regole '.$id.' della bozza: impostazioni DNS non allineate. Riallinea dal file rules.v4 nella pagina Setup.';
        }
    }
    // Do not share a generated time-gate chain with unrelated manual rules.
    $tg=array_merge(iptm_time_gate4_plan($S),iptm_time_gate_extended($S,4),iptm_quarantine_plan($S));
    $ti=tb($M,'filter');
    if($tg&&$ti>=0)foreach($M[$ti]['items'] as $item){
        if($item['t']==='chain'&&!in_array($item['n'],['INPUT','OUTPUT','FORWARD'],true)&&isset($tg[$item['n']]))throw new RuntimeException('Limite temporale: catena riservata già presente.');
        if($item['t']==='rule'){
            $target=rule_parse($item['r'])['target'];
            if(!in_array($target,['INPUT','OUTPUT','FORWARD'],true)&&isset($tg[$target]))throw new RuntimeException('Limite temporale: riferimento esterno alla catena riservata.');
        }
    }
    if(!empty($S['nat11'])){
        $ni=tb($M,'nat');
        if($ni>=0)foreach($M[$ni]['items'] as $item){
            if($item['t']==='chain'&&$item['n']==='IPTM-NAT11')throw new RuntimeException('NAT 1:1: catena riservata già presente.');
            if($item['t']==='rule'&&preg_match('/(?:^|\s)(?:-j|--jump|-g|--goto)\s+IPTM-NAT11(?:\s|$)/',$item['r']))throw new RuntimeException('NAT 1:1: riferimento esterno alla catena riservata.');
        }
    }
    // After stripping previous generated regions, any remaining declaration or
    // reference to these reserved chains is foreign; never adopt it silently.
    foreach($M as $block)if($block['k']==='table')foreach($block['items'] as $item){
        if(($item['t']==='chain'&&in_array($item['n'],['IPTM-BL-LOG-S','IPTM-BL-LOG-D'],true))||($item['t']==='rule'&&iptm48_feed_reserved_reference($item['r'])))
            throw new RuntimeException('Catena log blacklist riservata in conflitto con regole manuali. Bozza precedente conservata.');
    }
    iptm_emit_sections($M, $secs);
    ensure_table($M,'filter'); $ti=tb($M,'filter');
    foreach($M[$ti]['items'] as &$it) if($it['t']==='chain') {
        if(in_array($it['n'],['INPUT','FORWARD'],true) && (!empty($S['spi'])||!empty($S['final_drop']))) $it['p']='DROP';
        // Preserve the operator's OUTPUT policy; the default skeleton is ACCEPT.
    } unset($it);
    iptm_compact_generated_iot($M,$warn,!empty($S['iot_ipset_mac'])||!empty($S['_iptm47_compact_for_set']));
    if (!empty($S['iot_ipset_mac'])) {
        $plan=iptm_mac_opt_transform($M);
        if($plan)$warn[]='IoT IPv4: '.count($plan).' gruppi MAC immutabili; preparazione e collaudo kernel obbligatori prima della prova.';
    }
    return $warn;
}

/** Compact only exact compiler-owned MAC DROP groups. The legacy expansion
 * validator must reproduce the original complete ruleset byte-for-byte (apart
 * from newly declared empty chains). On ambiguity keep the expanded model.
 * No new IPSet or kernel dependency is introduced. */
function iptm_compact_generated_iot(array &$M,array &$warn,bool $forSet=false): void {
    if(!function_exists('iptm46_iot_match')||!function_exists('iptm46_expand_compact'))return;
    $ti=tb($M,'filter');if($ti<0)return;
    $original=ser($M);if(strlen($original)>2097152)return;
    $candidate=$M;$items=$candidate[$ti]['items'];$out=[];$chains=[];$saved=0;
    for($i=0,$len=count($items);$i<$len;$i++){
        $item=$items[$i];
        if($item['t']!=='c'||!preg_match('/^# >>> IPTM:(iot-g[1-9][0-9]*|iot-local) - /D',$item['x'],$m)){$out[]=$item;continue;}
        $id=$m[1];$parent=$id==='iot-local'?'INPUT':'FORWARD';$chain='IPTM46-I-'.substr(hash('sha256',$id),0,12);
        if(str_contains($original,$chain)||isset($chains[$chain])){$out[]=$item;continue;}
        $end=$i+1;$by=[];$valid=true;
        while($end<$len){
            $row=$items[$end];if($row['t']==='c'&&$row['x']==='# <<< IPTM:'.$id)break;
            if($row['t']!=='rule'||empty($row['on'])||!str_starts_with($row['r'],'-A '.$parent.' ')||($match=iptm46_iot_match($row['r']))===null){$valid=false;break;}
            $by[$match[0]][]=$match[1];$end++;
        }
        if(!$valid||$end===$len||count($by)<2){$out[]=$item;continue;}
        $pred=reset($by);$n=count($by);$k=count($pred);
        if(!$k||($forSet?$n*$k<=1+$k:$n*$k<=$n+$k)||$n*$k>6000||count(array_unique($pred))!==$k||array_filter($by,fn($v)=>$v!==$pred)){$out[]=$item;continue;}
        $out[]=$item;foreach(array_keys($by) as $mac)$out[]=['t'=>'rule','r'=>"-A $parent -m mac --mac-source $mac -j $chain",'on'=>true];
        foreach($pred as $tail)$out[]=['t'=>'rule','r'=>'-A '.$chain.$tail.' -j DROP','on'=>true];
        $out[]=$items[$end];$i=$end;$chains[$chain]=true;$saved+=$n*$k-$n-$k;
    }
    if(!$chains)return;
    $at=0;foreach($out as $idx=>$item)if($item['t']==='chain')$at=$idx+1;
    $declarations=[];foreach(array_keys($chains) as $name)$declarations[]=['t'=>'chain','n'=>$name,'p'=>'-'];
    array_splice($out,$at,0,$declarations);$candidate[$ti]['items']=$out;
    try{
        $expanded=iptm46_expand_compact(ser($candidate));
        $comparison=parse_rules($expanded);$filter=tb($comparison,'filter');
        $comparison[$filter]['items']=array_values(array_filter($comparison[$filter]['items'],fn($row)=>!($row['t']==='chain'&&isset($chains[$row['n']]))));
        if(ser($comparison)!==$original)throw new RuntimeException('espansione differente');
        iptm_validate_compile_model($candidate);
    }catch(Throwable $e){$warn[]='IoT: compattazione non verificabile, regole estese conservate.';return;}
    $M=$candidate;$warn[]='IoT: eliminate '.$saved.' regole ripetute mediante catene condivise, equivalenza verificata staticamente.';
}

/** Conservative reduction of pure generated ACCEPTs. A wider grant may
 * replace a narrower one only within an uninterrupted run of pure accepts.
 * Earlier coverage also makes later accepts unreachable, but we keep the
 * reduction local to the same uninterrupted run for predictable provenance. */
function iptm47_service_grant(string $r): ?array {
    $r=preg_replace('/ -m comment --comment "IPTM-app:[a-z0-9_]+"$/D','',$r);
    if(!str_starts_with($r,'-A INPUT ')||!str_ends_with($r,' -j ACCEPT'))return null;
    $args=explode(' ',substr($r,strlen('-A INPUT '),-strlen(' -j ACCEPT')));
    $o=['i'=>'','s'=>'','d'=>'','p'=>'','ports'=>[]];$seen=[];$ct=false;$mp=false;
    for($i=0;$i<count($args);$i++){
        $key=$args[$i];$value=$args[++$i]??'';
        if($value===''||isset($seen[$key]))return null;
        $seen[$key]=true;
        switch($key){
            case '-i':if(!iptm_policy_interface($value))return null;$o['i']=$value;break;
            case '-s':case '-d':if(!iptm_vpn_networks($value)||str_contains($value,','))return null;$o[substr($key,1)]=$value;break;
            case '-p':if(!in_array($value,['tcp','udp'],true))return null;$o['p']=$value;break;
            case '--dport':case '--dports':
                if($o['ports']||!preg_match('/^[0-9]+(?:,[0-9]+)*$/D',$value))return null;
                $o['ports']=explode(',',$value);if(count($o['ports'])>15||array_filter($o['ports'],fn($v)=>(int)$v<1||(int)$v>65535))return null;break;
            case '-m':
                unset($seen[$key]);
                if($value==='conntrack'&&!$ct&&($args[$i+1]??'')==='--ctstate'&&($args[$i+2]??'')==='NEW'){$ct=true;$i+=2;break;}
                if($value==='multiport'&&!$mp&&($args[$i+1]??'')==='--dports'){$mp=true;break;}
                return null;
            default:return null;
        }
    }
    if(!$ct||$o['i']===''||$o['s']===''||($o['ports']&&$o['p']==='')||$mp!==isset($seen['--dports']))return null;
    return $o;
}
function iptm47_grant_covers(array $a,array $b): bool {
    $cidr=fn($n)=>str_contains($n,'/')?$n:$n.'/32';
    return $a['i']===$b['i']&&iptm_scope_within_lan($b['s'],$cidr($a['s']))&&
        ($a['d']===''||($b['d']!==''&&iptm_scope_within_lan($b['d'],$cidr($a['d']))))&&
        ($a['p']===''||$a['p']===$b['p'])&&(!$a['ports']||($b['ports']&&!array_diff($b['ports'],$a['ports'])));
}
function iptm47_dedupe_grants(array $sections): array {
    $owners=['lockout','wg-dns-input','wg-rin','wg-services','coap-mdns','svc-in-a','svc-in-b','apps','wg-in-lan'];
    $run=[];$drop=[];$prior=[];
    $flush=static function()use(&$run,&$drop){
        $n=count($run);if($n<=2048)for($i=0;$i<$n;$i++){
            [$si,$ri,$a]=$run[$i];for($j=0;$j<$n;$j++){
                if($i===$j)continue;[,, $b]=$run[$j];
                if(iptm47_grant_covers($b,$a)&&($j<$i||!iptm47_grant_covers($a,$b))){$drop[$si][$ri]=true;break;}
            }
        }$run=[];
    };
    foreach($sections as $si=>$sec)foreach($sec['rules'] as $ri=>$r){
        if(in_array($sec['id'],$owners,true)&&($parsed=iptm47_service_grant($r))!==null){
            $covered=false;foreach($prior as $old)if(iptm47_grant_covers($old,$parsed)){$covered=true;break;}
            if($covered){$drop[$si][$ri]=true;continue;}
            $run[]=[$si,$ri,$parsed];if(count($prior)<2048)$prior[]=$parsed;
        }else $flush();
    }$flush();
    foreach($drop as $si=>$rows)$sections[$si]['rules']=array_values(array_diff_key($sections[$si]['rules'],$rows));
    return array_values(array_filter($sections,fn($s)=>!empty($s['rules'])));
}
/** Compile the generated section IR, without reordering foreign rules. Validate
 * the whole plan before emitting the first section; same-priority rules keep
 * the generator's original order, which is semantically significant. */
function iptm_emit_sections(array &$model, array $sections): void {
    $groups=[]; $ids=[]; $order=['top'=>0,'est'=>1,'end'=>2];
    foreach ($sections as $index=>$section) {
        foreach (['id','title','t','c','an','pr','rules'] as $field)
            if (!array_key_exists($field,$section)) throw new RuntimeException('Sezione firewall incompleta: '.$field);
        $id=$section['id']; $table=$section['t']; $chain=$section['c']; $anchor=$section['an'];
        if (!is_string($id)||!preg_match('/^[A-Za-z0-9_.:-]+$/D',$id)
            || !is_string($table)||!preg_match('/^[A-Za-z0-9_]+$/D',$table)
            || !is_string($chain)||!preg_match('/^[A-Za-z0-9_.:-]{1,28}$/D',$chain)
            || !is_string($anchor)||(!isset($order[$anchor]) && !preg_match('/^rk:[0-9a-f]{12}$/D',$anchor)) || !is_int($section['pr'])
            || !is_string($section['title'])||preg_match('/[\x00-\x1f]/',$section['title'])
            || !is_array($section['rules'])) throw new RuntimeException('Metadati sezione firewall non validi');
        if ($table==='filter' && in_array($chain,['OUTPUT','DOCKER-USER'],true) && !str_starts_with($id,'cust-'))
            iptm_filter_phase($id); // validate without changing these chains' anchor semantics
        if ($table==='filter' && in_array($chain,['INPUT','FORWARD'],true)) {
            // Custom options retain their explicit class; generated IDs must be registered.
            if (!empty($section['managed_zone']) && !str_starts_with($id,'cust-'))
                throw new RuntimeException('Zona gestita con identificatore non valido: '.$id);
            $section['_phase']=!empty($section['managed_zone'])?IptmFilterPhase::MANAGED_ZONE:
                (str_starts_with($id,'cust-')?IptmFilterPhase::SERVICE_OR_CUSTOM:iptm_filter_phase($id));
            $anchor=$section['_phase']>=IptmFilterPhase::CLOSE?'end':'top';
        }
        $key=$table.'|'.$chain.'|'.$anchor;
        if (isset($ids[$table.'|'.$chain.'|'.$id])) throw new RuntimeException('Sezione duplicata: '.$id);
        $ids[$table.'|'.$chain.'|'.$id]=true;
        foreach ($section['rules'] as $rule) {
            if (!is_string($rule)||$rule===''||preg_match('/[\x00-\x1f]/',$rule)||($rule[0]!=='#'&&!preg_match('/^-A [A-Za-z0-9_.:-]{1,28}(?: .+)?$/D',$rule)))
                throw new RuntimeException('Regola generata non valida: '.$id);
        }
        $section['_order']=$index; $groups[$key][]=$section;
    }
    uksort($groups,static fn($a,$b)=>($order[explode('|',$a)[2]]??3)<=>($order[explode('|',$b)[2]]??3));
    $candidate=$model;
    foreach ($groups as $key=>$sections) {
        [$table,$chain,$anchor]=explode('|',$key); ensure_table($candidate,$table); ensure_chain($candidate,$table,$chain);
        $ti=tb($candidate,$table);
        if (!chain_ok($table,$candidate[$ti]['items'],$chain)) throw new RuntimeException('Catena inesistente: '.$table.'/'.$chain);
        usort($sections,static fn($a,$b)=>[$a['_phase']??0,$a['pr'],$a['_order']]<=>[$b['_phase']??0,$b['pr'],$b['_order']]);
        if($table==='filter'&&$chain==='INPUT'&&$anchor==='top')$sections=iptm47_dedupe_grants($sections);
        $block=[];
        foreach ($sections as $section) {
            $block[]=['t'=>'c','x'=>'# >>> IPTM:'.$section['id'].' - '.$section['title'].' (generato: non modificare a mano)'];
            foreach ($section['rules'] as $rule) $block[]=$rule[0]==='#'?['t'=>'c','x'=>$rule]:['t'=>'rule','r'=>$rule,'on'=>true];
            $block[]=['t'=>'c','x'=>'# <<< IPTM:'.$section['id']];
        }
        if($table==='filter' && in_array($chain,['INPUT','FORWARD'],true) && $anchor==='end') {
            $ix=chain_rules($candidate[$ti]['items'],$chain);
            $at=out_of_region($candidate[$ti]['items'],$ix?end($ix)+1:count($candidate[$ti]['items']));
        } else $at=out_of_region($candidate[$ti]['items'],anchor_index($candidate[$ti]['items'],$chain,$anchor));
        array_splice($candidate[$ti]['items'],$at,0,$block);
    }
    $model=$candidate;
}
