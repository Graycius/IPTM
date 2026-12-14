#!/usr/bin/env python3
import argparse, fcntl, hashlib, importlib.util, ipaddress, json, os, re, shutil, stat, subprocess, sys
from pathlib import Path
HERE=Path(__file__).resolve().parent
APP=Path('/opt/iptm-discovery'); CONF=Path('/etc/iptm-discovery'); UNIT=Path('/etc/systemd/system/iptm-iot-discovery.service'); NAME=UNIT.name
spec=importlib.util.spec_from_file_location('relay',HERE/'relay.py');relay=importlib.util.module_from_spec(spec);spec.loader.exec_module(relay)
def run(*args,check=True):
    p=subprocess.run(args,stdin=subprocess.DEVNULL,stdout=subprocess.PIPE,stderr=subprocess.PIPE,text=True,timeout=40)
    if check and p.returncode:raise RuntimeError(' '.join(args[:3])+': '+p.stderr[-500:])
    return p

def secure_dir(p):
    st=p.lstat()
    if not stat.S_ISDIR(st.st_mode) or st.st_uid!=0 or st.st_mode&0o022:raise RuntimeError('Directory non sicura: '+str(p))

def create(p,content,mode=0o644):
    fd=os.open(p,os.O_WRONLY|os.O_CREAT|os.O_EXCL|os.O_NOFOLLOW,mode)
    with os.fdopen(fd,'wb') as f:
        f.write(content);f.flush();os.fchmod(f.fileno(),mode);os.fsync(f.fileno())

def get_addrs(iface):
    a=json.loads(run('ip','-j','-4','addr','show','dev',iface).stdout)
    if len(a)!=1 or a[0]['ifname']!=iface:raise RuntimeError('Interfaccia non rilevata: '+iface)
    return [ipaddress.IPv4Interface(f"{x['local']}/{x['prefixlen']}") for x in a[0]['addr_info'] if x['family']=='inet' and x['scope']=='global']

def detect(a):
    for name in (a.wg,a.lan):
        if not re.fullmatch(r'[A-Za-z0-9][A-Za-z0-9_.-]{0,14}',name):raise ValueError('Interfaccia non valida')
    net=ipaddress.IPv4Network(a.network,strict=True)
    la=[x for x in get_addrs(a.lan) if x.network==net]
    wa=get_addrs(a.wg)
    if len(la)!=1 or len(wa)!=1:raise RuntimeError('Serve un indirizzo IPv4 univoco sul tunnel e sulla LAN indicata')
    allowed=run('wg','show',a.wg,'allowed-ips').stdout
    peers=[]
    for line in allowed.splitlines():
        parts=line.replace(',',' ').split()
        for p in parts[1:]:
            try:n=ipaddress.ip_network(p,strict=False)
            except ValueError:continue
            if n.version==4 and n.prefixlen==32:peers.append(str(n.network_address))
    if not a.peer or any(p not in peers for p in a.peer):raise RuntimeError('Ogni peer deve essere presente in WireGuard con AllowedIPs /32 sul server')
    for p in a.peer:
        route=json.loads(run('ip','-j','-4','route','get',p).stdout)
        if not route or route[0].get('dev')!=a.wg:raise RuntimeError('Rotta peer non su '+a.wg)
    cfg={'wg':a.wg,'lan':a.lan,'network':str(net),'lan_ip':str(la[0].ip),'wg_ip':str(wa[0].ip),'peers':a.peer,'broadcast_ports':a.broadcast_port}
    relay.config(cfg)
    # The return pool must not overlap the kernel's automatic ephemeral allocation.
    lo,hi=map(int,Path('/proc/sys/net/ipv4/ip_local_port_range').read_text().split())
    if any(lo<=port<=hi for port in relay.RETURN_PORTS):raise RuntimeError('Porte 62090–62097 sovrapposte alle porte effimere del sistema; nessuna modifica automatica ai sysctl')
    # Require the dedicated active firewall grants, not a saved draft.
    for peer in cfg['peers']:
        for port,(_,group,_) in relay.STANDARD.items():
            run('iptables','-w','3','-C','INPUT','-i',cfg['wg'],'-s',peer+'/32','-m','conntrack','--ctstate','NEW','-d',group+'/32','-p','udp','--dport',str(port),'-j','ACCEPT')
        for proto in ('tcp','udp'):
            run('iptables','-w','3','-C','FORWARD','-i',cfg['wg'],'-s',peer+'/32','-m','conntrack','--ctstate','NEW','-o',cfg['lan'],'-d',cfg['network'],'-p',proto,'--dport','1:65535','-j','ACCEPT')
    run('iptables','-w','3','-C','INPUT','-i',cfg['lan'],'-s',cfg['network'],'-d',cfg['lan_ip']+'/32','-p','udp','--dport','62090:62097','-m','conntrack','--ctstate','NEW','-j','ACCEPT')
    return cfg

def owned():
    for p in (APP,CONF):secure_dir(p)
    files={APP/'relay.py',APP/'owner.json',CONF/'config.json',UNIT}
    for p in files:
        st=p.lstat()
        if not stat.S_ISREG(st.st_mode) or st.st_uid or st.st_mode&0o022:raise RuntimeError('File non protetto: '+str(p))
    marker=json.loads((APP/'owner.json').read_text())
    if marker.get('format')!='iptm-iot-discovery-1' or any(hashlib.sha256(p.read_bytes()).hexdigest()!=marker.get('sha256',{}).get(str(p)) for p in (APP/'relay.py',UNIT,CONF/'config.json')):raise RuntimeError('File modificati o installazione non riconosciuta; nessuna rimozione')
    if set(APP.iterdir())!={APP/'relay.py',APP/'owner.json'} or set(CONF.iterdir())!={CONF/'config.json'}:raise RuntimeError('Directory con file aggiuntivi: nessuna rimozione')
    if (UNIT.parent/(NAME+'.d')).exists() or (UNIT.parent/(NAME+'.d')).is_symlink():raise RuntimeError('Drop-in personalizzato: nessuna rimozione')

def install(cfg):
    for p in (APP.parent,CONF.parent,UNIT.parent):secure_dir(p)
    if any(p.exists() or p.is_symlink() for p in (APP,CONF,UNIT,UNIT.parent/(NAME+'.d'))):raise RuntimeError('Installazione o configurazione già presente: usare --remove dopo verifica')
    if run('systemctl','show',NAME,'-p','LoadState','--value',check=False).stdout.strip() not in ('not-found',''):raise RuntimeError('Unità preesistente: nessuna sovrascrittura')
    made=[];dirs=[]
    try:
        for p in (APP,CONF):p.mkdir(mode=0o755);dirs.append(p);p.chmod(0o755)
        contents={APP/'relay.py':(HERE/'relay.py').read_bytes(),CONF/'config.json':(json.dumps(cfg,indent=2)+'\n').encode(),UNIT:(HERE/NAME).read_bytes()}
        contents[APP/'owner.json']=(json.dumps({'format':'iptm-iot-discovery-1','sha256':{str(p):hashlib.sha256(b).hexdigest() for p,b in contents.items()}},indent=2)+'\n').encode()
        for p,b in contents.items():create(p,b);made.append(p)
        run('systemctl','daemon-reload');run('systemctl','start',NAME);run('systemctl','is-active',NAME);run('systemctl','enable',NAME)
    except BaseException:
        if UNIT in made:
            try:
                run('systemctl','disable','--now',NAME)
                state=run('systemctl','is-active',NAME,check=False).stdout.strip()
                if state not in ('inactive','failed'):raise RuntimeError('Arresto servizio non verificato')
            except Exception as e:raise RuntimeError('Rollback non verificabile: file conservati. '+str(e))
        for p in reversed(made):p.unlink()
        for p in reversed(dirs):p.rmdir()
        run('systemctl','daemon-reload',check=False);raise
    print('Discovery installato e attivo. Nessuna modifica a firewall, DNS, WireGuard o QoS.')

def main():
    ap=argparse.ArgumentParser();ap.add_argument('--wg',default='wg0');ap.add_argument('--lan',default='bond0');ap.add_argument('--network',required=False);ap.add_argument('--peer',action='append',default=[]);ap.add_argument('--broadcast-port',type=int,action='append',default=[]);ap.add_argument('--check',action='store_true');ap.add_argument('--remove',action='store_true');a=ap.parse_args()
    if os.geteuid()!=0:raise RuntimeError('Eseguire da root')
    secure_dir(Path('/run'));fd=os.open('/run/iptm-discovery-install.lock',os.O_CREAT|os.O_RDWR|os.O_NOFOLLOW,0o600)
    try:
        st=os.fstat(fd)
        if not stat.S_ISREG(st.st_mode) or st.st_uid or st.st_nlink!=1 or st.st_mode&0o077:raise RuntimeError('Lock non protetto')
        fcntl.flock(fd,fcntl.LOCK_EX|fcntl.LOCK_NB)
        if a.remove:
            if a.check or a.network or a.peer or a.broadcast_port:raise ValueError('Opzioni incompatibili')
            owned();run('systemctl','disable','--now',NAME)
            if run('systemctl','is-active',NAME,check=False).stdout.strip() not in ('inactive','failed'):raise RuntimeError('Arresto non verificato')
            for p in (UNIT,APP/'relay.py',APP/'owner.json',CONF/'config.json'):p.unlink()
            APP.rmdir();CONF.rmdir();run('systemctl','daemon-reload');print('Discovery rimosso; le regole IPTM restano da salvare separatamente.');return
        if not a.network:raise ValueError('Specificare --network CIDR e --peer IP')
        cfg=detect(a);print(json.dumps(cfg,indent=2))
        if a.check:print('Topologia e peer verificati; nessuna modifica.');return
        install(cfg)
    finally:os.close(fd)
if __name__=='__main__':
    try:main()
    except Exception as e:sys.exit('ERRORE: '+str(e))
