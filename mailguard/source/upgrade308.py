#!/usr/bin/python3
"""Root fixed-function installer for verified 2.8.4–3.0.7 applications. No passwords modified."""
import argparse, base64, contextlib, grp, pwd, hashlib, http.client, json, os, re, secrets, signal, socket, stat, subprocess, sys, time
from pathlib import Path
SOURCE=Path(__file__).resolve().parent
sys.path.insert(0,str(SOURCE))
import config_base as c
APP=c.APP.parent; SYSTEM=c.SYSTEM; ROOT=c.ROOT; STATE=Path('/var/lib/iptm-mailguard'); CFG=c.CFG
RED,RSP,MAIN,WEB=c.UNITS
TRUSTED={'update_worker.py':'81e54255b3ca1b72162276c5da399c99e2fe6f382b8849085e54e74fe74f0a9f','update_format.py':'9cb250c96f3e8e5322c956f6d3234d1446f05fa9cdbacb3c9ec4b7b7547b1d36'}
BASES={'f52db08b9a40bb97317194f23228874488269bbecefd7aee8e6c259909444f6e':'2.9.3','03f8ff714e0d71ea7943de13fb779e3839b7b7a8c36865e1ffddf951b42ddba2':'2.9.0','8c34301882c487fd534aebbfb6dae82568d9299025bb4de8d85f32fe1e2fcc54':'2.9.2','f36e27f719369494f065f59fffa2e667a8d6a071ef7f4feb8dc64fc5e5014bfe':'2.8.4','5463120f2e6cb08503efdad6d8886071aa2795f8d8eb7f973ee874d5e85678c5':'2.9.1'}
BASES['c5cafcbee6131307b0353d7df11cc3d64314c768ee87fa8930b2f29285543da5']='3.0.0'
BASES['ab2e0e1daebb9a9626e286dff08daceea5595144aacf899265c296f9f2da6710']='3.0.1'
BASES['563053e183611696f981f91f189b18613942395711a239e230bcdf1b2ac47300']='3.0.2'
BASES['c847e9b8cae4656594de7f1e3ef528355ccd5487c8e13254bbd1fded011c4f75']='3.0.3'
BASES['34e82b07263a7a2e6a18043d5c9f388495569dd7e0ec29831773eb98eb83cec5']='3.0.4'
BASES['c2306666d3439047197c1b1e21a6efce493a3dd7760bc6601e1a415d3b229010']='3.0.5'
BASES['18eca043efff0042f3ceafaed2b77ff8dbeb257b9b1d03f521e9afd486a121f0']='3.0.6'
BASES['0d3b91cec2a34365baab813c694e6a38a74826b222663ee6c6b926fccbceb3da']='3.0.7'
OLD_BACKUP='a2e70fd5d3a8698152abccac0d7a86ebdd162f6c421e59d8f1f3bdfcfb0ce29e'
CLASSIFIER=CFG/'local.d/classifier-bayes.conf'
OLD_CLASSIFIER=b'backend = "redis";\nautolearn = false;\n'
NEW_CLASSIFIER=OLD_CLASSIFIER+b'''# MailGuard v2.9.2: stable account pseudonym supplied by trusted IMAP connector.
# Non-connector tasks never fall back to message-supplied recipients.
per_user = 'return function(task) local h = task:get_request_header("X-MailGuard-Account"); local id = h and tostring(h) or ""; if #id == 64 and not id:find("[^0-9a-f]") then return id end; return "unscoped" end';
prefix = "MG292:%s%l%r";
cache_prefix = "mailguard_292_learned";
'''
BAYES_MARKER=Path('/etc/iptm-mailguard/bayes-per-account-v292')
WATCH='iptm-mailguard-watchdog.timer'

def sha(x): return hashlib.sha256(x).hexdigest()
def read(p): return c.read(p)
def sc(*args,check=True,timeout=140):
    p=subprocess.run(['/usr/bin/systemctl',*args],stdout=subprocess.PIPE,stderr=subprocess.STDOUT,text=True,timeout=timeout)
    if check and p.returncode: raise RuntimeError('systemctl '+args[0]+': '+p.stdout[-500:])
    return p

def redis(*args,timeout=30):
    p=subprocess.run(['/usr/bin/redis-cli','-s','/run/iptm-rspamd-redis/redis.sock','--raw',*args],stdout=subprocess.PIPE,stderr=subprocess.PIPE,timeout=timeout)
    if p.returncode: raise RuntimeError('Comando Redis dedicato non riuscito')
    return p.stdout.decode('utf-8','strict').strip()

def keys_for(ident):
    if not re.fullmatch('[a-f0-9]{64}',ident): raise ValueError('Identita test non valida')
    result=redis('--scan','--pattern','MG292:*'+ident+'*',timeout=120)
    out=set(result.splitlines()) if result else set()
    if any(not x.startswith('MG292:') or ident not in x or len(x)>512 or not re.fullmatch(r'[A-Za-z0-9_:.{}-]+',x) for x in out): raise RuntimeError('Chiavi Bayes sintetiche non riconosciute')
    return out

def learn_probe(ident,raw,password):
    class U(http.client.HTTPConnection):
        def connect(self):
            self.sock=socket.socket(socket.AF_UNIX,socket.SOCK_STREAM);self.sock.settimeout(self.timeout);self.sock.connect('/run/iptm-rspamd/controller.sock')
    with contextlib.closing(U('localhost',timeout=85)) as conn:
        conn.request('POST','/learnspam',body=raw,headers={'Content-Type':'application/octet-stream','Password':password,'Connection':'close','X-MailGuard-Account':ident,'Flags':'no_log'})
        r=conn.getresponse(); payload=r.read(1048577)
        if r.status!=200 or len(payload)>1048576: raise RuntimeError('Test apprendimento Bayes: HTTP '+str(r.status))
        try: answer=json.loads(payload)
        except ValueError: raise RuntimeError('Risposta apprendimento non valida') from None
        if not isinstance(answer,dict) or answer.get('success') is not True: raise RuntimeError('Apprendimento sintetico non confermato')

def test_isolation():
    ids=[secrets.token_hex(32),secrets.token_hex(32)]
    if any(keys_for(i) for i in ids): raise RuntimeError('Namespace test gia esistente')
    password=read(Path('/etc/iptm-mailguard/rspamd-password'))[0].decode('ascii').strip()
    if not password or any(x in password for x in '\r\n'): raise RuntimeError('Credenziale controller non valida')
    # Same synthetic message for both namespaces: detects global duplicate-learning cache.
    # Alphabetic random words ensure enough independent tokens without actual email content.
    words=[''.join(secrets.choice('abcdefghijklmnopqrstuvwxyz') for _ in range(10)) for __ in range(160)]
    raw=('From: probe@example.invalid\r\nTo: local@example.invalid\r\nSubject: MailGuard synthetic namespace test\r\nMIME-Version: 1.0\r\nContent-Type: text/plain; charset=utf-8\r\n\r\n'+' '.join(words)+'\r\n').encode()
    try:
        learn_probe(ids[0],raw,password); first=keys_for(ids[0]); second=keys_for(ids[1])
        if not first or second: raise RuntimeError('Primo namespace Bayes non verificato')
        learn_probe(ids[1],raw,password); second=keys_for(ids[1]); current=keys_for(ids[0])
        if not second or not current or first&second or not first<=current: raise RuntimeError('Separazione Bayes non verificata')
        print('Bayes: due namespace Redis distinti verificati; nessun messaggio reale usato.',flush=True)
    finally:
        # Delete only exact keys from random test namespaces; do not touch global or legacy keys.
        for ident in ids:
            for k in keys_for(ident):
                if redis('UNLINK',k) not in ('0','1'): raise RuntimeError('Pulizia chiave sintetica non confermata')

def package_installed(name):
    p=subprocess.run(['/usr/bin/dpkg-query','-W','-f=${db:Status-Status}',name],stdout=subprocess.PIPE,stderr=subprocess.DEVNULL,text=True,timeout=10)
    return p.returncode==0 and p.stdout.strip()=='installed'

def component_options(args):
    parser=argparse.ArgumentParser(description='Aggiornamento MailGuard e componenti opzionali')
    mode=parser.add_mutually_exclusive_group()
    mode.add_argument('--av-light',action='store_true',help='Installa clamscan/freshclam se mancanti e abilita fallback locale')
    mode.add_argument('--av-daemon',action='store_true',help='Installa e avvia clamd; richiede molta memoria')
    mode.add_argument('--av-off','--av-disable-light',dest='av_off',action='store_true',help='Disattiva scansione ClamAV MailGuard (default); non ferma servizi condivisi')
    parser.add_argument('--qr',action='store_true',help='Installa decoder zbarimg se mancante')
    return parser.parse_args(args)

def selected_av_mode(opts):
    return 'light' if opts.av_light else 'daemon' if opts.av_daemon else 'off'

def install_components(opts):
    packages=[]
    if opts.av_light or opts.av_daemon: packages.extend(('clamav','clamav-freshclam'))
    if opts.av_daemon: packages.extend(('clamav-daemon','clamdscan'))
    if opts.qr: packages.append('zbar-tools')
    missing=[p for p in packages if not package_installed(p)]
    if missing:
        print('Installazione APT esplicita: '+', '.join(missing),flush=True)
        subprocess.run(['/usr/bin/apt-get','--no-remove','--no-install-recommends','--no-upgrade','-y','install',*missing],check=True,timeout=1800)
        if not all(package_installed(p) for p in packages): raise RuntimeError('Installazione componenti non confermata da dpkg')
    if opts.av_daemon:
        print('Avvio clamd richiesto esplicitamente. Attenzione al consumo di memoria.',flush=True)
        sc('enable','--now','clamav-daemon.service',timeout=300)
    if opts.av_light: print('Fallback clamscan esplicito: una scansione alla volta, nessuna soglia RAM applicativa.',flush=True)
    for name in ('clamav','clamav-freshclam','clamav-daemon','clamdscan','zbar-tools'):
        print(name+': '+('installato' if package_installed(name) else 'assente'),flush=True)

# Override resource quotas only on the four positively identified dedicated units.
# Parent slices, global system settings and security/process limits are not modified.
RESOURCE_DROPIN = (b'[Service]\nCPUQuota=\nMemoryMax=infinity\nMemoryHigh=infinity\nMemorySwapMax=infinity\n'
                   b'CPUWeight=100\nIOWeight=100\nCPUAffinity=\nAllowedCPUs=\nAllowedMemoryNodes=\n'
                   b'LimitCPU=infinity\nLimitAS=infinity\nLimitRSS=infinity\nLimitDATA=infinity\nNice=0\n')

def resource_report(unit):
    keys=('CPUQuotaPerSecUSec','MemoryMax','MemoryHigh','MemorySwapMax','EffectiveMemoryMax','EffectiveMemoryHigh','AllowedCPUs','EffectiveCPUs')
    r=sc('show',unit,*sum((['-p',k] for k in keys),[]),check=False)
    print(unit+' risorse: '+r.stdout.strip().replace('\n','; '),flush=True)
    values=dict(line.split('=',1) for line in r.stdout.splitlines() if '=' in line)
    for key in ('CPUQuotaPerSecUSec','MemoryMax','MemoryHigh','MemorySwapMax','EffectiveMemoryMax','EffectiveMemoryHigh'):
        if values.get(key) not in (None,'','infinity','[not set]','18446744073709551615'):
            print('AVVISO: '+unit+' '+key+'='+values[key]+'; verificare override o slice superiore.',flush=True)

def main():
    opts=component_options(sys.argv[1:])
    if os.geteuid()!=0: raise RuntimeError('Eseguire da root')
    for p in (Path('/etc'),SYSTEM,CFG,CFG/'override.d',CFG/'local.d',Path('/etc/iptm-mailguard'),Path('/usr/local'),c.READY.parent,Path('/var/lib'),ROOT,Path('/opt'),APP,Path('/run')): c.secure_dir(p)
    locks=[]; guarded=False
    try:
        for p in (Path('/run/iptm-mailguard-install.lock'),ROOT/'lock',ROOT/'coord.lock'): locks.append(c.lock(p))
        for n,h in TRUSTED.items():
            allowed={h}
            if n=='update_worker.py': allowed.update(('46ee26a5744a4453fd70661bf006d1f8ca1e7eccb6b2dd0793796105be6a0086',sha((SOURCE/n).read_bytes())))
            if sha(read(APP/n)[0]) not in allowed: raise RuntimeError('Updater non riconosciuto: '+n)
        sys.path.insert(0,str(APP))
        from update_format import parse,code_version
        sys.path.insert(0,str(SOURCE))
        import update_worker as w
        raw=(SOURCE/'update.zip').read_bytes(); new,code=parse(raw,sha(raw),'2.8.4')
        if new!='3.0.8': raise RuntimeError('Payload non valido')
        guard={'version':new,'zip_sha':sha(raw),'worker_sha':sha((SOURCE/'update_worker.py').read_bytes()),'av_mode':selected_av_mode(opts),'qr':opts.qr}
        resume=os.path.lexists(w.ROOT_GUARD)
        if resume:
            if json.loads(w.root_file(w.ROOT_GUARD))!=guard: raise RuntimeError('Aggiornamento SSH differente pendente')
            guarded=True
        elif any(os.path.lexists(p) for p in (w.PENDING,w.MARKER,STATE/'update-request.json')): raise RuntimeError('Aggiornamento pendente')
        installed=read(APP/'mailguard.py')[0];current=code_version(installed)
        if not (current==new and sha(installed)==sha(code)) and BASES.get(sha(installed))!=current: raise RuntimeError('Richiesta versione ufficiale 2.8.4–3.0.7')
        if c.active('rspamd.service') or c.sc('is-enabled','rspamd.service',check=False).stdout.strip()!='masked': raise RuntimeError('Istanza Rspamd non isolata')
        for u in c.UNITS:
            if c.prop(u,'FragmentPath')!=str(SYSTEM/u): raise RuntimeError('Unit non dedicata: '+u)
            read(SYSTEM/u)
        if b'Description=Rspamd dedicato a MailGuard IMAP' not in read(SYSTEM/RSP)[0] or b'Description=Redis dedicato a MailGuard Rspamd' not in read(SYSTEM/RED)[0]: raise RuntimeError('Servizi dedicati non riconosciuti')
        if not resume and not all(c.active(u) for u in c.UNITS): raise RuntimeError('Servizi dedicati non tutti attivi; verificare mailguardctl status')
        install_components(opts)
        saved={}; plan={}; created=[]
        def add(p,data,mode=0o644,accepted=()):
            if not p.parent.exists(): c.secure_dir(p.parent.parent); p.parent.mkdir(mode=0o755); created.append(p.parent)
            c.secure_dir(p.parent)
            if os.path.lexists(p):
                saved[p]=read(p)
                if saved[p][0]==data: return
                if saved[p][0] not in accepted: raise RuntimeError('File personalizzato non sovrascritto: '+str(p))
                plan[p]=(data,*saved[p][1:])
            else: saved[p]=None; plan[p]=(data,mode,0)
        add(Path('/etc/iptm-mailguard/antivirus-mode-v306'),(selected_av_mode(opts)+'\n').encode(),accepted=(b'off\n',b'light\n',b'daemon\n'))
        print('Scansione ClamAV MailGuard: '+selected_av_mode(opts),flush=True)
        # ClamAV is optional. Only grant the dedicated services the existing
        # clamav socket group, never alter daemon configuration or socket mode.
        if opts.av_daemon:
            try:
                conf=Path('/etc/clamav/clamd.conf'); configured=[]
                if conf.exists():
                    raw_conf=read(conf)[0].decode('utf-8','replace')
                    configured=[Path(m[1]) for line in raw_conf.splitlines() if (m:=re.fullmatch(r'\s*LocalSocket\s+(/[^\s#]+)\s*(?:#.*)?',line))]
                candidates=configured+[Path(x) for x in ('/run/clamav/clamd.ctl','/run/clamav/clamd.sock','/run/clamav/clamd.socket','/run/clamd.scan/clamd.sock','/run/clamd/clamd.sock')]
                clam_uid=pwd.getpwnam('clamav').pw_uid; clam_gid=grp.getgrnam('clamav').gr_gid
                chosen=None
                for candidate in candidates:
                    try:
                        p=candidate.parent.resolve(strict=True)/candidate.name; info=p.lstat()
                    except FileNotFoundError: continue
                    if not stat.S_ISSOCK(info.st_mode) or info.st_uid not in (0,clam_uid): continue
                    if any(not stat.S_ISDIR(x.stat().st_mode) or x.stat().st_uid not in (0,clam_uid) or x.stat().st_mode&0o002 for x in p.parents): continue
                    chosen=p;break
                if chosen:
                    hint=Path('/etc/iptm-mailguard/clamav-socket-v303'); payload=(str(chosen)+'\n').encode()
                    add(hint,payload)
                    if info.st_gid==clam_gid:
                        for unit in (MAIN,WEB):
                            if c.prop(unit,'User')!='iptm-mailguard': raise RuntimeError('Utente MailGuard non riconosciuto')
                        for unit in (MAIN,WEB): add(SYSTEM/(unit+'.d')/'zz-mailguard-clamav-v303.conf',b'[Service]\nSupplementaryGroups=clamav\n')
                        print('ClamAV: accesso gruppo clamav per i soli servizi MailGuard.',flush=True)
                    else: print('ClamAV: socket rilevato, gruppo diverso da clamav; permessi non modificati.',flush=True)
                else: print('ClamAV: nessun socket locale sicuro attivo; clamscan puo essere scelto con --av-light.',flush=True)
            except (OSError,KeyError,RuntimeError) as exc:
                print('ClamAV: configurazione automatica non applicata: '+str(exc),flush=True)
        # Integrate the previous 2.8.4 configuration fix if it was not applied.
        for name in ('spf','dmarc'):
            p=CFG/'override.d'/(name+'.conf'); attrs=read(p); add(p,c.plan_module(attrs[0]),accepted=(b'enabled = false;\n',))
        if os.path.lexists(CFG/'override.d/whitelist.conf'): raise RuntimeError('Whitelist personalizzata non sovrascritta')
        add(CFG/'lua.local.d/99-mailguard-imap.lua',c.LUA)
        add(c.READY,c.READY_CODE,0o755)
        for u in c.UNITS: add(SYSTEM/(u+'.d')/'zz-mailguard-neutral-priority.conf',c.dropin(u))
        for u in c.UNITS: add(SYSTEM/(u+'.d')/'zzzz-mailguard-resources-v305.conf',RESOURCE_DROPIN)
        add(CLASSIFIER,NEW_CLASSIFIER,accepted=(OLD_CLASSIFIER,))
        add(BAYES_MARKER,b'v292\n')
        backup=read(APP/'scheduled_backup.py')[0]; new_backup=(SOURCE/'scheduled_backup.py').read_bytes()
        if sha(backup) not in (OLD_BACKUP,sha(new_backup)): raise RuntimeError('Backup personalizzato non sovrascritto')
        add(APP/'scheduled_backup.py',new_backup,accepted=(backup,))
        add(SYSTEM/'iptm-mailguard-backup.service.d/zz-mailguard-backup-v292.conf',(SOURCE/'zz-mailguard-backup-v292.conf').read_bytes())
        add(APP/'watchdog.py',(SOURCE/'watchdog.py').read_bytes())
        for name in ('iptm-mailguard-watchdog.service','iptm-mailguard-watchdog.timer'): add(SYSTEM/name,(SOURCE/name).read_bytes())
        # Install compatible recovery-aware worker before creating the durable root guard.
        worker=(SOURCE/'update_worker.py').read_bytes()
        if read(APP/'update_worker.py')[0]!=worker: c.atomic(APP/'update_worker.py',worker,*read(APP/'update_worker.py')[1:])
        w.atomic(w.ROOT_GUARD,json.dumps(guard,sort_keys=True).encode());guarded=True
        w.atomic(w.MARKER,b'1',0o644)
        sc('stop',WATCH,check=False);sc('stop',WEB,MAIN)
        for p,attrs in plan.items(): c.atomic(p,*attrs)
        c.configtest();sc('daemon-reload')
        for u in c.UNITS:
            if c.prop(u,'Nice')!='0': raise RuntimeError('Priorita ancora sovrascritta: '+u)
        sc('start',RED);sc('restart',RSP)
        deadline=time.monotonic()+180
        while True:
            try: c.probe();break
            except (RuntimeError,subprocess.SubprocessError,OSError) as exc:
                if time.monotonic()>=deadline: raise RuntimeError('Motore non pronto') from exc
                print('Attesa motore dedicato...',flush=True);time.sleep(3)
        if resume or BAYES_MARKER in plan or CLASSIFIER in plan: test_isolation()
        if w.PENDING.exists(): w.recover(hold_marker=True)
        installed=read(APP/'mailguard.py')[0];current=code_version(installed)
        if not (current==new and sha(installed)==sha(code)) and BASES.get(sha(installed))!=current: raise RuntimeError('Codice dopo recupero non riconosciuto')
        sc('enable',*c.UNITS)
        if current!=new: w.process({'action':'install','zip':base64.b64encode(raw).decode(),'sha256':sha(raw)},hold_marker=True)
        else: sc('start',MAIN,WEB);w.healthy(new)
        sc('enable','--now',WATCH)
        w.remove(w.ROOT_GUARD);w.remove(w.MARKER);guarded=False
        print('MailGuard Rspamd 3.0.8 installato. Password, caselle, cron e progressi invariati. Watchdog abilitato.',flush=True)
        for u in c.UNITS: resource_report(u)
        for u in (*c.UNITS,'iptm-mailguard-backup.service'):
            print(u+': '+sc('show',u,'-p','Nice','-p','CPUQuotaPerSecUSec','-p','MemoryMax',check=False).stdout.strip().replace('\n','; '))
    except BaseException:
        if guarded:
            print('Aggiornamento SSH non completato: manutenzione conservata. Rieseguire lo stesso installer per riprendere; non rimuovere i marker manualmente.',file=sys.stderr)
        raise
    finally:
        for fd in reversed(locks): os.close(fd)
if __name__=='__main__':
    def interrupted(*args): raise KeyboardInterrupt('Interrotto durante aggiornamento')
    signal.signal(signal.SIGTERM,interrupted)
    try: main()
    except (Exception,KeyboardInterrupt) as exc:
        print('ERRORE aggiornamento: '+str(exc),file=sys.stderr);sys.exit(1)
