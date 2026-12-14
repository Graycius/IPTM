#!/usr/bin/env python3
"""Cumulative release builder. Never installs or changes the live firewall."""
import ast, hashlib, io, json, os, re, shutil, subprocess, sys, tempfile, zipfile
from pathlib import Path
ROOT=Path(__file__).resolve().parents[1]
OUT=ROOT/'dist-rc504'
OLD='6.99.50.3'; NEW='6.99.50.4'
OLD_BUILD='20261207.108.iptm-6.99.50.3'
NEW_BUILD='20261214.109.iptm-6.99.50.4'
BASE_IPTM=ROOT/'releases/IPTM_RC50.3_MAILGUARD_RSPAMD_UPDATE_DA_RC50.2.zip'
BASE_MG=ROOT/'mailguard/MailGuard_Rspamd_3.1.5_SORGENTI.zip'
BASE_NATIVE_MG=ROOT/'mailguard/IPTM_MailGuard_Rspamd_3.1.5_UPDATE_DA_2.8.4.zip'
def sha(b): return hashlib.sha256(b).hexdigest()
def need(ok,msg):
    if not ok: raise RuntimeError(msg)
def replace(s,a,b):
    need(s.count(a)==1,'Anchor absent or ambiguous: '+a[:120])
    return s.replace(a,b,1)
def readzip(path,digest):
    raw=path.read_bytes(); need(sha(raw)==digest,'Wrong base: '+str(path))
    with zipfile.ZipFile(io.BytesIO(raw)) as z:
        need(z.testzip() is None,'Bad CRC')
        names=z.namelist()
        need(len(names)==len(set(names)),'Duplicate member')
        for n in names: need(not Path(n).is_absolute() and '..' not in Path(n).parts and '\\' not in n and not n.endswith('/'),'Unsafe member '+n)
        return {n:z.read(n) for n in names}
def writezip(path,data):
    with zipfile.ZipFile(path,'w',zipfile.ZIP_DEFLATED,compresslevel=9) as z:
        for name,content in sorted(data.items()):
            i=zipfile.ZipInfo(name,date_time=(2026,12,14,0,0,0));i.create_system=3;i.external_attr=0o100644<<16;i.compress_type=zipfile.ZIP_DEFLATED
            z.writestr(i,content,compresslevel=9)
def extract(data,root):
    for n,b in data.items():
        p=root/n;p.parent.mkdir(parents=True,exist_ok=True);p.write_bytes(b)
def run(*args,**kw): subprocess.run(args,check=True,**kw)
HELPER="""/** Optional 10-field format; legacy 8-field rows retain their explicit
 * Internet authorization until the administrator chooses a restricted profile. */
function iptm_wg_internet_port_fields(array $parts,string $internet): array {
    if(count($parts)===8)return $internet==='1'?[null,null]:['',''];
    [$it,$iu]=array_slice($parts,8,2);
    if($it==='*'&&$iu==='*')return $internet==='1'?[null,null]:['',''];
    foreach(['it','iu'] as $k){
        if($$k==='-')$$k='';
        elseif($$k===''||!v_ok('ports',$$k))throw new InvalidArgumentException('VPN: porte Internet non valide.');
    }
    if($internet==='1'&&$it===''&&$iu==='')throw new InvalidArgumentException('VPN: specificare almeno una porta Internet o disattivare Internet.');
    return [$it,$iu];
}
/** Only passes the ceiling; the ordinary generator must independently grant traffic. */
function iptm_wg_internet_ceiling_rules(string $chain,string $src,string $wan,array $p): array {
    if($p['internet']!=='1')return [];
    if($p['it']===null&&$p['iu']===null)return ["-A $chain $src -o $wan -j RETURN"];
    $rules=[];
    foreach(['tcp'=>'it','udp'=>'iu'] as $proto=>$key)if($p[$key]!=='')
        $rules[]="-A $chain $src -o $wan -p $proto ".port_opt($p[$key]).' -j RETURN';
    return $rules;
}
"""
def patch_profile(s,ipv6=False):
    old="$parts=explode('|',$row);if(count($parts)!==8)throw new InvalidArgumentException("
    s=replace(s,old,"$parts=explode('|',$row);if(!in_array(count($parts),[8,10],true))throw new InvalidArgumentException(")
    s=s.replace('servono 8 campi','servono 8 o 10 campi',1)
    s=replace(s,"$out[$ip]=compact('lt','lu','nets','ft','fu','internet','reverse');","[$it,$iu]=iptm_wg_internet_port_fields($parts,$internet);\n        $out[$ip]=compact('lt','lu','nets','ft','fu','internet','reverse','it','iu');")
    if ipv6:
        s=replace(s,'$plan[$cf][]="-A $cf $src -o $wan -j RETURN";','array_push($plan[$cf],...iptm_wg_internet_ceiling_rules($cf,$src,$wan,$p));')
    else:
        s=replace(s,'$fw[]="-A $cf $src -o $wan -j RETURN";','array_push($fw,...iptm_wg_internet_ceiling_rules($cf,$src,$wan,$p));')
        s=replace(s,'function iptm_wg_profiles4_parse(string $raw): array {',HELPER+'function iptm_wg_profiles4_parse(string $raw): array {')
    return s
def patch_editor(s):
    old='IP|TCP locali|UDP locali|reti inoltrate|TCP inoltrate|UDP inoltrate|Internet 0/1|LAN verso peer 0/1;'
    s=replace(s,old,old[:-1]+'|TCP Internet|UDP Internet;')
    s=replace(s,'Vuoto con restrizioni attive blocca le nuove connessioni.','Vuoto con restrizioni attive blocca le nuove connessioni. Usare - per nessuna porta, *|* solo per compatibilità con accesso Internet completo. I vecchi profili a 8 campi non cambiano senza salvataggio esplicito.')
    anchor='        .\'<div class="ops"><button type="button" class="s" data-wg-dns'
    insert="""        .'<div class="iptm-wg-grid"><label>TCP Internet<input data-wg-field="8" maxlength="255" placeholder="80,443,465,587,993,995,5228:5230,8883"'.$disabled.'></label><label>UDP Internet<input data-wg-field="9" maxlength="255" placeholder="123,443"'.$disabled.'></label></div>'
        .'<p class="mut">Le porte Internet valgono solo con Accesso Internet attivo. Due asterischi mantengono l’accesso completo legacy; scegliere un profilo limitato per Android. Le porte e le reti locali rimangono separate.</p>'
        .'<div class="ops"><button type="button" class="s" data-wg-preset="web"'.$disabled.'>Web</button><button type="button" class="s" data-wg-preset="android"'.$disabled.'>Android</button><button type="button" class="s" data-wg-preset="iot"'.$disabled.'>Android + IoT</button></div>'
"""
    return replace(s,anchor,insert+anchor)
def patch_js(s):
    s=replace(s,"a.length!==8||!['0','1'].includes(a[6])","![8,10].includes(a.length)||!['0','1'].includes(a[6])")
    s=replace(s,"fields(card).forEach((el,i)=>{if(i>=6)el.checked=parts[i]==='1';else el.value=parts[i]==='-'?'':parts[i];});","if(parts.length===8)parts=[...parts,...(parts[6]==='1'?['*','*']:['-','-'])];\n      fields(card).forEach((el,i)=>{if(i===6||i===7)el.checked=parts[i]==='1';else el.value=parts[i]==='-'?'':parts[i];});")
    s=replace(s,"i>=6?(el.checked?'1':'0')","(i===6||i===7)?(el.checked?'1':'0')")
    s=replace(s,"append(['','','','','','','0','0'])","append(['','','','','','','0','0','80,443,465,587,993,995,5228:5230,8883','123,443'])")
    s=replace(s,"}else if(button.hasAttribute('data-wg-dns')){","""}else if(button.hasAttribute('data-wg-preset')){
        const f=fields(card), preset=button.dataset.wgPreset;
        const tcp={web:'80,443',android:'80,443,465,587,993,995,5228:5230',iot:'80,443,465,587,993,995,5228:5230,8883'};
        if(!Object.prototype.hasOwnProperty.call(tcp,preset))return;
        f[8].value=tcp[preset];f[9].value=preset==='web'?'443':'123,443';f[6].checked=true;if(enabled)enabled.checked=true;update();
      }else if(button.hasAttribute('data-wg-dns')){""")
    s=replace(s,"if(Boolean(f[3].value.trim())!==Boolean(f[4].value.trim()||f[5].value.trim()))","""const a=f[8].value.trim(),b=f[9].value.trim();
        if(/[|;\\s]/.test(a+b)||(a==='*')!==(b==='*')||(f[6].checked&&!a&&!b)){
          event.preventDefault();status.textContent='Specificare porte Internet valide o scegliere un profilo.';f[8].focus();return;
        }
        if(Boolean(f[3].value.trim())!==Boolean(f[4].value.trim()||f[5].value.trim()))""")
    return s
def iptm_build(work):
    data=readzip(BASE_IPTM,'a02115638a1ae34047cb96b98e789e2252bd6585a863798cb83ace3f5e76beec')
    m=json.loads(data.pop('native-manifest.json'))
    need(m['version']==OLD and set(m['sha256'])==set(data),'Wrong native manifest')
    need(all(sha(v)==m['sha256'][k] for k,v in data.items()),'Source manifest mismatch')
    orig=dict(data)
    for name in data:
        if name=='CHANGELOG.md':continue
        data[name]=data[name].replace(OLD_BUILD.encode(),NEW_BUILD.encode()).replace(OLD.encode(),NEW.encode())
    for name,fn in [('modules/03_rule_generation.php',patch_profile),('modules/11_firewall_transaction.php',lambda s:patch_profile(s,True)),('modules/28_system_monitoring.php',patch_editor),('assets/forms.js',patch_js)]:
        data[name]=fn(data[name].decode()).encode()
    need(b'tcp:8443,11334' in data['modules/15_apps_services.php'] or b'tcp:8443 tcp:11334' in data['modules/15_apps_services.php'],'Missing cumulative MailGuard ports')
    data['CHANGELOG.md']=('# IPTM RC50.4 (6.99.50.4)\nDirect cumulative Native Update from RC50.2; includes RC50.3 MailGuard ports. Optional per-peer TCP/UDP Internet ceilings for IPv4/IPv6; 8-field legacy profiles preserved. No new ACCEPT. No live firewall change by the builder.\n\n').encode()+data['CHANGELOG.md']
    m['version']=NEW;m['sha256']={k:sha(v) for k,v in data.items()}
    data['native-manifest.json']=json.dumps(m,sort_keys=True,indent=2).encode()+b'\n'
    native=OUT/'IPTM_RC50.4_UPDATE_DA_RC50.2.zip';writezip(native,data)
    extract(data,work)
    for f in work.rglob('*.php'):run('php','-l',str(f),stdout=subprocess.DEVNULL)
    for f in work.rglob('*.py'):compile(f.read_bytes(),str(f),'exec')
    for f in work.rglob('*.js'):run('node','--check',str(f),stdout=subprocess.DEVNULL)
    run('bash','-n',str(work/'runtime/iptm-helper'))
    sys.path.insert(0,str(work/'extensions'))
    try:
        import native_update
        native_update.parse_package(native,sha(native.read_bytes()))
    finally:sys.path.pop(0)
    test="""<?php
require $argv[1];
function ok($x,$m){if(!$x)throw new RuntimeException($m);}
$old=iptm_wg_profiles4_parse('10.19.165.2|53|53|-|-|-|1|0')['10.19.165.2'];
ok($old['it']===null && $old['iu']===null,'legacy');
$p=iptm_wg_profiles4_parse('10.19.165.2|8443,11334|53|-|-|-|1|0|80,443,465,587,993,995,5228:5230,8883|123,443')['10.19.165.2'];
$r=iptm_wg_internet_ceiling_rules('IPTM-WGP-FW','-s 10.19.165.2/32 -m conntrack --ctstate NEW','bond0',$p);
ok(count($r)===2 && str_contains($r[0],'-p tcp -m multiport --dports 80,443,465,587,993,995,5228:5230,8883 -j RETURN') && str_contains($r[1],'-p udp -m multiport --dports 123,443 -j RETURN'),'restricted IPv4');
$r=iptm_wg_internet_ceiling_rules('IPTM6-WGP-FW','-s fd00::2/128 -m conntrack --ctstate NEW','eth1',$p);
ok(count($r)===2 && str_contains($r[0],'-s fd00::2/128'),'IPv6 ceiling');
ok(iptm_wg_internet_ceiling_rules('C','-s 10.19.165.2/32','bond0',array_replace($p,['internet'=>'0']))===[],'off');
foreach(['-|-','*|443','65536|53','1:1|53','443;DROP|53'] as $bad){
  $rejected=false;try{iptm_wg_profiles4_parse('10.19.165.2|-|-|-|-|-|1|0|'.$bad);}catch(InvalidArgumentException $e){$rejected=true;}
  ok($rejected,'accepted malformed '.$bad);
}
ok(iptm_wg_internet_ceiling_rules('C','-s 10.19.165.2/32','bond0',$old)===['-A C -s 10.19.165.2/32 -o bond0 -j RETURN'],'legacy ceiling');
echo "IPTM targeted profile tests passed\\n";
"""
    tf=work/'test_profile.php';tf.write_text(test);run('php',str(tf),str(work/'modules/03_rule_generation.php'))
    print('IPTM native parser, PHP/Python/JS/Bash syntax and focused profile tests: PASS',flush=True)
LINK="""def rspamd_ui_link():
    try:
        cfg=json.loads(WEB.read_text())
        requested=REQUEST_HOST.get()
        hosts=cfg['hosts']; scheme=cfg['scheme']
        if not isinstance(hosts,list) or not all(isinstance(x,str) for x in hosts): return ''
        if requested is None and len(hosts)==1: requested=hosts[0]
        if not isinstance(requested,str) or requested not in hosts or scheme not in ('http','https'): return ''
        if not 1<=len(requested)<=300 or any(ord(c)<33 or ord(c)>126 for c in requested): return ''
        authority=urllib.parse.urlsplit('//'+requested)
        if authority.netloc!=requested or authority.path or authority.query or authority.fragment or authority.username is not None or authority.password is not None: return ''
        if authority.port is not None and not 1<=authority.port<=65535: return ''
        host=authority.hostname
        if not host or '%' in host: return ''
        if ':' in host:
            host='['+str(ipaddress.IPv6Address(host))+']'
        elif not re.fullmatch(r'[A-Za-z0-9][A-Za-z0-9.-]{0,252}',host): return ''
        return '<a class="btn" href="'+e(scheme+'://'+host+':11334/')+'" rel="noreferrer">Apri WebUI Rspamd</a>'
    except (OSError,ValueError,TypeError,KeyError,IndexError): return ''
"""
def mg_build(work):
    source=readzip(BASE_MG,'cf6a2ee4f9eb0e345e16a635953beb61948af3fe6da9564e69228cb08f950fc4')
    native=readzip(BASE_NATIVE_MG,'6c87e75c9bda64cc8c54968ee3c3a23ac1b91d21648dabd94ea785040151c10b')
    meta=json.loads(native['manifest.json'])
    need(meta['version']=='3.1.5' and meta['sha256']['mailguard.py']==sha(native['mailguard.py']) and native['mailguard.py']==source['mailguard.py'],'MailGuard base mismatch')
    extract(source,work)
    unit=work/'source_units/12_dashboard.py';s=unit.read_text()
    i=s.index('def rspamd_ui_link():');j=s.index('\nSTAT_FIELDS=',i)
    unit.write_text(s[:i]+LINK+'\n'+s[j:])
    runtime=work/'source_units/01_runtime.py';s=runtime.read_text();need('3.1.5' in s,'Version missing');runtime.write_text(s.replace('3.1.5','3.1.6'))
    for n in ('runtime_link.py','assemble.py','build_release.py','build_ssh.py'):
        f=work/n;s=f.read_text().replace('mailguard_modules315','mailguard_modules316').replace('_mg_context315','_mg_context316').replace('ABI=315','ABI=316').replace('ABI!=315','ABI!=316').replace('upgrade315.py','upgrade316.py').replace('3.1.5','3.1.6');f.write_text(s)
    u=work/'upgrade315.py';s=u.read_text().replace('mailguard_modules315','mailguard_modules316').replace('3.1.5','3.1.6').replace('2.8.4–3.1.4','2.8.4–3.1.5')
    anchor="BASES['02d8b96862a61685c32174c17503a3fc8331dfb7cec0da2bf637a54b5b883096']='3.1.4'"
    s=replace(s,anchor,anchor+'\nBASES['+repr(sha(native['mailguard.py']))+"]='3.1.5'")
    (work/'upgrade316.py').write_text(s)
    (work/'AUDIT.txt').write_text('MailGuard 3.1.6: validated request authority, IPv4/DNS and bracketed IPv6 where configured; reject userinfo, malformed port, external host and ambiguous URLs. Existing request Host allowlist, queue, scoring, credentials and database unchanged. Native fallback and SSH modular packages built from same canonical code. No throughput benchmark on real DietPi.')
    test="""import json, tempfile, unittest
from pathlib import Path
from unittest.mock import patch
import mailguard as m
class LinkTests(unittest.TestCase):
    def test_links(self):
        with tempfile.TemporaryDirectory() as td:
            p=Path(td)/'web.json'
            hosts=['192.168.1.165:8443','10.19.165.1:8443','[fd00::1]:8443','gateway.local','bad@evil.test:8443','bad.test:99999','[fe80::1%25eth0]:8443']
            p.write_text(json.dumps({'scheme':'http','hosts':hosts}))
            with patch.object(m,'WEB',p):
                for authority,expected in [(hosts[0],'192.168.1.165'),(hosts[1],'10.19.165.1'),(hosts[2],'[fd00::1]'),(hosts[3],'gateway.local')]:
                    t=m.REQUEST_HOST.set(authority)
                    try:self.assertIn('http://'+expected+':11334/',m.rspamd_ui_link())
                    finally:m.REQUEST_HOST.reset(t)
                for bad in hosts[4:]+['external.test:8443',None]:
                    t=m.REQUEST_HOST.set(bad)
                    try:self.assertEqual('',m.rspamd_ui_link())
                    finally:m.REQUEST_HOST.reset(t)
"""
    (work/'test_316.py').write_text(test)
    # The historical runtime assertion assumes an installed module bundle.
    # Check the correct invariant in both supported execution modes.
    legacy_test=work/'test_313.py'
    old=legacy_test.read_text()
    old=replace(old,"        self.assertIn('u09_scan_inbox',m.scan.__module__);self.assertIn('u15_http',m.Handler.__module__)","""        from pathlib import Path
        if Path(m.__file__).with_name('mailguard_modules316.zip').exists():
            self.assertIn('u09_scan_inbox',m.scan.__module__);self.assertIn('u15_http',m.Handler.__module__)
        else:
            self.assertEqual('mailguard',m.scan.__module__);self.assertEqual('mailguard',m.Handler.__module__)""")
    legacy_test.write_text(old)
    run(sys.executable,'assemble.py',cwd=work)
    run(sys.executable,'assemble.py','--check',cwd=work)
    run(sys.executable,'build_release.py',str(OUT),cwd=work)
    run(sys.executable,'-m','unittest','discover','-p','test_*.py',cwd=work)
    mod=work/'mailguard_modules316.zip';hidden=work/'mailguard_modules316.zip.disabled'
    mod.rename(hidden)
    try:run(sys.executable,'-m','unittest','discover','-p','test_*.py',cwd=work)
    finally:hidden.rename(mod)
    (work/'TEST_RESULTS.txt').write_text('Full unittest discovery passed in modular and fallback modes; deterministic assembly passed; native parser passed.')
    run(sys.executable,'build_ssh.py',str(OUT),cwd=work)
    run('bash',str(OUT/'MailGuard_Rspamd_3.1.6_UPDATE_SSH.run'),'--verify-only')
    print('MailGuard native, modular, fallback, full tests and SSH payload verification: PASS',flush=True)
def main():
    need(not OUT.exists(),'Remove previous build output first')
    OUT.mkdir()
    with tempfile.TemporaryDirectory() as t:
        temp=Path(t);iptm_build(temp/'iptm');mg_build(temp/'mg')
    (OUT/'SHA256SUMS.txt').write_text(''.join(sha(f.read_bytes())+'  '+f.name+'\n' for f in sorted(OUT.iterdir()) if f.is_file()))
    (OUT/'INSTALLAZIONE.txt').write_text('IPTM: partire da 6.99.50.2 (RC50.2), upload ZIP nativo RC50.4. Il formato native non contiene un vincolo di versione di origine: controllare la versione prima di caricare. Non installare RC50.3 come passaggio intermedio. Configurare VPN: disattivare accesso locale e inoltro generale, abilitare Internet esplicito, scegliere i profili individuali e le porte locali/DNS. Aggiungere i servizi MailGuard in Porte software per la LAN amministrativa e 8443,11334 nelle porte locali VPN per i peer autorizzati. Rigenerare e usare trial; non confermare se DNS, SSH o Android falliscono. Vecchi profili a 8 campi conservano la compatibilità; scegliere Android + IoT per limitarli. IPv6: mantenere guardia equivalente o IPv6 realmente disabilitato. Le app IoT con UDP/P2P proprietario possono richiedere eccezioni: nessuna garanzia universale. MailGuard: usare ZIP nativo o RUN SSH, non entrambi. Test CI non equivalgono a un test sul DietPi reale.')
if __name__=='__main__':main()
