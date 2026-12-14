#!/usr/bin/env python3
"""MailGuard 3.1.7 SSH runtime installer and offline regression verifier."""
import argparse, ast, contextlib, contextvars, datetime, hashlib, html, http.client, imaplib, io, ipaddress, json, os, re, shutil, signal, sqlite3, ssl, stat, subprocess, sys, tempfile, time, types, urllib.parse, zipfile
from pathlib import Path

VERSION = '3.1.7'
PACKAGE_URL = 'https://raw.githubusercontent.com/Graycius/IPTM/332ea6e5f33d11b5dd1ea21d0c341f91cd6f3207/mailguard/3.1.7/MailGuard_Rspamd_3.1.7_UPDATE_SSH.zip'
PACKAGE_SHA = '45a039778c3459c20ad53bacdbbc36054ae65b254f44fa4c185c693b444bda2c'
EXPECTED = {'format':'mailguard-ssh-runtime-v1','version':VERSION,'base':'3.1.6','sha256':{'mailguard.py':'f314eabea0b8820986cb53d1992d4e520c331f35d4efccbfaa9ebf4432009fcf','mailguard_modules316.zip':'fdf06941557fe096f9d35d78ece2afaf6efc71046fc1f4c288c02fd390099142'}}
BASE_CODE_SHA='2903fb32c2db3a5303dd9ec346a36d4a4944aedb9acfe169b1326ba986b1d503'
BASE_MODULE_SHA='2fa8ac2d75024e748805715009c01f72ae3bfc74fbe9e454b7a9674e35ab8118'
APP=Path('/opt/iptm-mailguard/mailguard.py')
MOD=APP.with_name('mailguard_modules316.zip')
STATE=Path('/var/lib/iptm-mailguard')
DB=STATE/'mailguard.sqlite3'
UPDATE=Path('/var/lib/iptm-mailguard-update')
WEB=Path('/etc/iptm-mailguard/web.json')
BACKUP_GUARD=Path('/run/iptm-mailguard-backup-v311.json')
CORE='iptm-mailguard.service'
PROXY='iptm-mailguard-web.service'
WATCHDOG_TIMER='iptm-mailguard-watchdog.timer'
WATCHDOG_SERVICE='iptm-mailguard-watchdog.service'
NAMES={'__init__.py','u01_runtime.py','u02_storage.py','u03_rspamd.py','u04_local_rules.py','u05_antivirus.py','u06_scoring.py','u07_oauth_transport.py','u08_imap_protocol.py','u09_scan_inbox.py','u10_scan_extra.py','u11_scheduler.py','u12_dashboard.py','u13_accounts.py','u14_security_updates.py','u15_http.py','u16_imap_pool.py','u17_quarantine.py','u18_oauth_wizard.py','u19_training.py','u20_diagnostics.py','u21_professional.py','u22_reconciliation.py','u23_entrypoint.py'}

def require(value, message):
    if not value:
        raise RuntimeError(message)

def sha(b): return hashlib.sha256(b).hexdigest()
def say(*args): print(*args, flush=True)
def cmd(*args, check=True, timeout=120):
    p=subprocess.run(args, stdout=subprocess.PIPE, stderr=subprocess.PIPE, text=True, timeout=timeout)
    if check and p.returncode:
        raise RuntimeError('Comando fallito: '+ ' '.join(args[:3])+'; '+p.stderr.strip()[:500])
    return p.stdout.strip()
def active(unit): return cmd('systemctl','is-active',unit,check=False)=='active'
def stopped(unit): return cmd('systemctl','show',unit,'-p','MainPID','--value')=='0' and cmd('systemctl','show',unit,'-p','ActiveState','--value') in ('inactive','failed')
def readzip(raw, expected, limit):
    with zipfile.ZipFile(io.BytesIO(raw)) as z:
        info=z.infolist()
        require(len(info)==len(expected) and set(i.filename for i in info)==expected, 'Inventario ZIP non valido')
        require(all(not i.is_dir() and not i.flag_bits&1 and i.file_size<=limit and i.compress_type in (zipfile.ZIP_STORED,zipfile.ZIP_DEFLATED) and stat.S_IFMT(i.external_attr>>16) in (0,stat.S_IFREG) for i in info), 'Entry ZIP non valida')
        require(sum(i.file_size for i in info)<4*1024*1024 and z.testzip() is None, 'CRC/dimensioni ZIP non validi')
        return {i.filename:z.read(i) for i in info}

def functions(sources, names):
    found={}
    for source in sources:
        tree=ast.parse(source)
        for node in ast.walk(tree):
            if isinstance(node,ast.FunctionDef) and node.name in names:
                require(node.name not in found,'Funzione non univoca: '+node.name)
                require(not node.decorator_list,'Decoratore inatteso: '+node.name)
                found[node.name]=node
    require(set(found)==set(names),'Funzioni mancanti: '+repr(set(names)-set(found)))
    return found

def regression(sources, work, mode):
    names=('copyuid','mg316_gmail_id','mg316_gmail_destination','restore_pool_key_v317','manual_paused','rspamd_ui_link','maintenance','operations_page')
    nodes=functions(sources,names)
    def ok(result):
        if result[0]!='OK': raise RuntimeError('IMAP NO')
        return result[1]
    def check_uid(data,uid):
        matches=[int(x) for v in data if isinstance(v,bytes) for x in re.findall(rb'\bUID\s+(\d+)\b',v)]
        if matches!=[uid]: raise ValueError('UID incoerente')
    state=work/('state-'+mode);state.mkdir()
    upd=work/('upd-'+mode);upd.mkdir()
    config=work/('web-'+mode+'.json')
    config.write_text(json.dumps({'scheme':'http','hosts':['192.168.1.165:8443','10.19.165.1:8443','[fd00::1]:8443']}))
    request=contextvars.ContextVar('request',default='')
    ns=dict(re=re,imaplib=imaplib,ok=ok,check_uid=check_uid,response_int=lambda c,k:c.validity,scan_pool_key=lambda a:(a['id'],a['rev'],a['host']),json=json,WEB=config,REQUEST_HOST_V317=request,urllib=urllib,ipaddress=ipaddress,e=lambda v:html.escape(str(v),quote=True),STATE=state,UPDATE_ROOT=upd,BACKUP_GUARD=work/('backup-'+mode))
    ctx=types.SimpleNamespace(**ns)
    ns['_mg_context316']=ctx
    exec(compile(ast.Module(body=list(nodes.values()),type_ignores=[]),'<regression '+mode+'>','exec'),ns)
    for k in names:setattr(ctx,k,ns[k])
    count=0
    def check(actual,expected,label):
        nonlocal count
        require(actual==expected,mode+' / '+label+' fallito: '+repr(actual))
        count+=1
    class C:
        validity=19
        def __init__(self,values=(),search=b'42',gm=123,reported_uid=42):
            self.values=values;self.search=search;self.gm=gm;self.reported_uid=reported_uid
        def response(self,key):return key,self.values
        def select(self,*args,**kwargs):return 'OK',[b'1']
        def uid(self,command,*args):
            if command=='SEARCH':return 'OK',[self.search]
            return 'OK',[('1 (UID %s X-GM-MSGID %s)'%(self.reported_uid,self.gm)).encode()]
    for values, expected in [([b'19 7 42'],(19,42)),([b'19 7:7 42:42'],(19,42)),([None,b'19 7 42',b'19 7 42'],(19,42)),([b'19 8 42'],None),([b'19 7 42',b'19 7 43'],None),([b'19 7:8 42:43'],None),([b'19 7 4294967296'],None),([None],None),([],None),([b'0 7 42'],None)]:
        check(ns['copyuid'](C(values),7),expected,'COPYUID')
    for client,msgid,validity,expected in [(C(),123,19,(19,42)),(C(search=b'42 43'),123,19,None),(C(),123,20,None),(C(gm=124),123,19,None),(C(reported_uid=43),123,19,None),(C(search=b''),123,19,None),(C(),None,19,None),(C(search=b'4294967296'),123,19,None),(C(gm=2**64),2**64,19,None)]:
        check(ns['mg316_gmail_destination'](client,msgid,validity),expected,'Gmail destination')
    before={'id':1,'rev':4,'host':'imap.example.org','username':'u','auth':'password','secret':'opaque','folder':'Spam','enabled':1,'active':1,'status':'ready'}
    fresh=dict(before,rev=5,status='Ripristino verificato: filtro precedente ripristinato')
    pool=ns['restore_pool_key_v317']
    check(pool(before,fresh,'Ripristinato',False),(1,5,before['host']),'pool verified')
    for invalid in [dict(fresh,rev=6),dict(fresh,secret='changed'),dict(fresh,host='other'),dict(fresh,status='changed'),dict(fresh,username='other'),dict(fresh,folder='Other'),dict(fresh,extra=1),dict(fresh,enabled=0,active=1)]:
        check(pool(before,invalid,'Ripristinato',False),None,'pool invalid')
    check(pool(before,fresh,'Ripristinato · UID non noto',False),None,'pool unknown UID')
    check(pool(before,fresh,'Ripristinato',True),None,'pool intent')
    check(pool(before,None,'Ripristinato',False),None,'pool deleted account')
    with sqlite3.connect(':memory:') as db:
        db.execute('CREATE TABLE engine_settings(key TEXT PRIMARY KEY,value TEXT NOT NULL)')
        check(ns['manual_paused'](db),False,'pause default')
        db.execute("INSERT INTO engine_settings VALUES('manual_paused_v317','1')")
        check(ns['manual_paused'](db),True,'pause enabled')
        db.execute("UPDATE engine_settings SET value='0'")
        check(ns['manual_paused'](db),False,'pause resume')
    for host,wanted in [('192.168.1.165:8443','http://192.168.1.165:11334/'),('10.19.165.1:8443','http://10.19.165.1:11334/'),('[fd00::1]:8443','http://[fd00::1]:11334/')]:
        request.set(host)
        check(wanted in ns['rspamd_ui_link'](),True,'request-local link')
    request.set('evil.example:8443');check(ns['rspamd_ui_link'](),'','untrusted Host')
    request.set('');check(ns['rspamd_ui_link'](),'','missing Host')
    check(ns['maintenance'](),False,'maintenance absent')
    for path in (state/'maintenance-v317',upd/'maintenance',upd/'pending.json',ns['BACKUP_GUARD']):
        path.touch()
        check(ns['maintenance'](),True,'maintenance '+path.name)
        path.unlink()
    # Exercise the actual operations-page function with a separate in-memory database.
    with sqlite3.connect(':memory:') as db:
        db.row_factory=sqlite3.Row
        db.executescript("CREATE TABLE engine_settings(key TEXT PRIMARY KEY,value TEXT NOT NULL); CREATE TABLE quarantine(state TEXT); CREATE TABLE manual_tasks(id INTEGER,batch TEXT,kind TEXT,payload TEXT,state TEXT,result TEXT,created TEXT); CREATE TABLE accounts(id INTEGER,label TEXT); INSERT INTO engine_settings VALUES('manual_paused_v317','1'); INSERT INTO quarantine VALUES('Ripristinato · UID non noto'); INSERT INTO manual_tasks VALUES(1,'test','training','{}','In attesa',NULL,'2026-01-01');")
        stubs=dict(db=lambda:contextlib.nullcontext(db),view_page_number=lambda q:1,field=lambda q,k,*a:'',OP_STATES=['In attesa','In corso','Completato','Da verificare','Annullato'],indicator=lambda *a:'',select_options=lambda *a:'',csrf=lambda:'<input name="csrf" value="test">',btn=lambda a,b:'<button value="'+a+'">'+b+'</button>',PERF_LOCK=contextlib.nullcontext(),PERF={'manual_seconds':120,'manual_count':2},console_page=lambda *a:a[2],pager=lambda *a:'')
        ns.update(stubs)
        for k,v in stubs.items():setattr(ctx,k,v)
        body=ns['operations_page']()
        check('Riprendi coda' in body and 'value="resume"' in body,True,'operations paused UI')
        check('Ripristini precedenti con UID non noto: 1' in body,True,'recovery warning')
        check('1.00 operazioni/min' in body,True,'rate')
        db.execute("UPDATE engine_settings SET value='0'")
        check('Metti in pausa la coda' in ns['operations_page'](),True,'operations resume UI')
    say(mode+':',count,'test sintetici superati')
    return count

def verify(package,work):
    raw=package.read_bytes()
    require(len(raw)<2*1024*1024 and sha(raw)==PACKAGE_SHA,'SHA-256 pacchetto non corrispondente')
    outer=readzip(raw,{'manifest.json','mailguard.py','mailguard_modules316.zip'},2*1024*1024)
    require(json.loads(outer['manifest.json'])==EXPECTED,'Manifest incompatibile')
    for k,v in EXPECTED['sha256'].items():require(sha(outer[k])==v,'Digest non valido: '+k)
    module_files=readzip(outer['mailguard_modules316.zip'],{'mailguard_modules316/'+name for name in NAMES},512*1024)
    source=outer['mailguard.py'].decode('utf-8')
    compile(source,'mailguard.py','exec')
    for k,v in module_files.items():compile(v,k,'exec')
    tree=ast.parse(source)
    versions=[n.value.value for n in ast.walk(tree) if isinstance(n,ast.Assign) and isinstance(n.value,ast.Constant) and any(isinstance(x,ast.Name) and x.id=='VERSION' for x in n.targets)]
    require(versions and set(versions)=={VERSION},'Versione sorgente non coerente')
    require(EXPECTED['sha256']['mailguard_modules316.zip'] in source,'Digest loader non coerente')
    require("_mg_context316.VERSION = '"+VERSION+"'" in module_files['mailguard_modules316/u01_runtime.py'].decode(),'Versione modulare non coerente')
    n=regression([source],work,'monolitico')+regression([v.decode('utf-8') for v in module_files.values()],work,'modulare')
    say('SHA-256, CRC, manifest, 25 sorgenti compilati:',n,'test sintetici OK')
    return {name:outer[name] for name in EXPECTED['sha256']}

def snapshot():
    with contextlib.closing(sqlite3.connect(DB.as_uri()+'?mode=ro',uri=True,timeout=5)) as c:
        return (c.execute("SELECT id FROM manual_tasks WHERE state='In corso' ORDER BY id").fetchall(),c.execute('SELECT COUNT(*) FROM move_intent').fetchone()[0],c.execute('SELECT COUNT(*) FROM learn_intent').fetchone()[0])
def conflict():
    return BACKUP_GUARD.exists() or (UPDATE/'pending.json').exists() or (STATE/'update-request.json').exists()
def regular(path):
    require(path.is_file() and not path.is_symlink(),'File non regolare: '+str(path))
def atom(path,data,meta):
    fd,tmp=tempfile.mkstemp(prefix='.mg317-',dir=path.parent)
    try:
        with os.fdopen(fd,'wb') as f:
            f.write(data);f.flush()
            os.fchmod(f.fileno(),stat.S_IMODE(meta.st_mode))
            os.fchown(f.fileno(),meta.st_uid,meta.st_gid)
            os.fsync(f.fileno())
        os.replace(tmp,path)
        d=os.open(path.parent,os.O_DIRECTORY)
        try:os.fsync(d)
        finally:os.close(d)
    finally:
        if os.path.exists(tmp):os.unlink(tmp)
def backup_db(path):
    fd=os.open(path,os.O_WRONLY|os.O_CREAT|os.O_EXCL|os.O_NOFOLLOW,0o600);os.close(fd)
    with contextlib.closing(sqlite3.connect(DB.as_uri()+'?mode=ro',uri=True,timeout=5)) as src,contextlib.closing(sqlite3.connect(str(path),timeout=5)) as dst:
        src.backup(dst)
        require(dst.execute('PRAGMA quick_check').fetchall()==[('ok',)],'Backup database non valido')
def save_private(path,data):
    with path.open('xb') as f:
        f.write(data);f.flush();os.fsync(f.fileno())
    path.chmod(0o600)
def get_http(host,port,path,scheme='http',authority=None):
    con=(http.client.HTTPSConnection if scheme=='https' else http.client.HTTPConnection)(host,port,timeout=5)
    try:
        con.request('GET',path,headers={'Host':authority or host+':'+str(port),'Connection':'close'})
        r=con.getresponse()
        return r.status,r.read(4096)
    finally:con.close()
def backend(version):
    status,body=get_http('127.0.0.1',8787,'/health-local')
    return status==200 and body.strip()==('MAILGUARD '+version).encode()
def proxy_ready():
    cfg=json.loads(WEB.read_text())
    require(cfg.get('scheme') in ('http','https'),'Schema web non riconosciuto')
    ips=set()
    for dev in json.loads(cmd('ip','-j','addr','show',timeout=10)):
        for a in dev.get('addr_info',[]):
            try:ips.add(str(ipaddress.ip_address(a['local'])))
            except (KeyError,ValueError):pass
    tested=0
    for authority in cfg.get('hosts',[]):
        try:
            u=urllib.parse.urlsplit('//'+authority)
            ip=str(ipaddress.ip_address(u.hostname))
            port=u.port
            if ip not in ips or port!=cfg.get('port'):continue
            tested+=1
            status,_=get_http(ip,port,'/',cfg['scheme'],authority)
            say('Proxy',authority,'HTTP',status)
            if status in (200,302,303):return True
        except (ValueError,TypeError,OSError,http.client.HTTPException):
            continue
    return False
def wait_health(version):
    until=time.monotonic()+35
    while time.monotonic()<until:
        try:
            if active(CORE) and active(PROXY) and backend(version) and proxy_ready():
                status,body=get_http('127.0.0.1',8787,'/health-worker-local')
                if status==200 and body.strip()==b'WORKER OK':return True
        except (OSError,ValueError,http.client.HTTPException,RuntimeError):pass
        time.sleep(2)
    return False
def stop_both():
    cmd('systemctl','stop',PROXY,timeout=120)
    cmd('systemctl','stop',CORE,timeout=120)
    require(stopped(CORE) and stopped(PROXY),'Arresto dei servizi non verificato')
def start_both():
    cmd('systemctl','start',CORE,timeout=120)
    cmd('systemctl','start',PROXY,timeout=120)
def apply(payload):
    require(os.geteuid()==0,'Eseguire da root')
    regular(APP);regular(DB);regular(WEB)
    require(not MOD.is_symlink(),'Archivio runtime non regolare')
    old={APP:APP.read_bytes(),MOD:MOD.read_bytes() if MOD.exists() else None}
    old_meta={APP:APP.stat(),MOD:MOD.stat() if MOD.exists() else APP.stat()}
    original=old[APP].decode('utf-8')
    tree=ast.parse(original)
    versions=[n.value.value for n in tree.body if isinstance(n,ast.Assign) and isinstance(n.value,ast.Constant) and any(isinstance(t,ast.Name) and t.id=='VERSION' for t in n.targets)]
    if versions==[VERSION]:
        require(sha(old[APP])==EXPECTED['sha256']['mailguard.py'] and old[MOD] is not None and sha(old[MOD])==EXPECTED['sha256']['mailguard_modules316.zip'],'3.1.7 installata ma non identica')
        if not active(PROXY):cmd('systemctl','start',PROXY)
        require(wait_health(VERSION),'Servizi 3.1.7 non sani')
        say('3.1.7 già installata e verificata');return
    require(versions==['3.1.6'],'Versione installata non supportata: '+repr(versions))
    if old[MOD] is not None:require(sha(old[MOD])==BASE_MODULE_SHA,'Archivio 3.1.6 modificato: aggiornamento rifiutato')
    if sha(old[APP])!=BASE_CODE_SHA:
        require('# MG-HOTFIX-316-R6' in original,'Sorgente 3.1.6 non ufficiale/R6')
        backups=[p for p in APP.parent.glob('mailguard.py.pre-r6-*') if p.is_file() and not p.is_symlink()]
        require(any(sha(p.read_bytes())==BASE_CODE_SHA for p in backups),'Backup originale R6 non verificabile')
    require(active(CORE),'Motore non attivo')
    require(cmd('systemctl','show',PROXY,'-p','LoadState','--value')=='loaded','Unità proxy assente')
    for directory in (STATE,UPDATE,APP.parent):require(directory.is_dir() and not directory.is_symlink(),'Directory non regolare: '+str(directory))
    pid=int(cmd('systemctl','show',CORE,'-p','MainPID','--value'))
    env=dict(x.split(b'=',1) for x in Path('/proc/%d/environ'%pid).read_bytes().split(b'\0') if b'=' in x)
    for key,path in ((b'MAILGUARD_STATE',STATE),(b'MAILGUARD_UPDATE_ROOT',UPDATE),(b'MAILGUARD_WEB',WEB)):
        require(env.get(key,os.fsencode(path))==os.fsencode(path),'Percorso runtime non standard: '+key.decode())
    require(not conflict(),'Backup/aggiornamento concorrente')
    markers=[]
    stopped_attempt=False
    changed=False
    success=False
    rollback_ok=True
    backup=None
    watchdog_on=active(WATCHDOG_TIMER)
    watchdog_stopped=False
    def release():
        for path,identity in reversed(markers):
            try:
                st=path.lstat()
                if (st.st_dev,st.st_ino)==identity:path.unlink()
            except FileNotFoundError:pass
    try:
        for path in (UPDATE/'maintenance',STATE/'maintenance-v317'):
            fd=os.open(path,os.O_WRONLY|os.O_CREAT|os.O_EXCL|os.O_NOFOLLOW,0o644)
            try:
                os.fchmod(fd,0o644)
                st=os.fstat(fd);markers.append((path,(st.st_dev,st.st_ino)))
            finally:os.close(fd)
        if watchdog_on:
            watchdog_stopped=True
            cmd('systemctl','stop',WATCHDOG_TIMER)
        if active(WATCHDOG_SERVICE):cmd('systemctl','stop',WATCHDOG_SERVICE)
        say('Manutenzione: drenaggio limitato, nessun MOVE ripetuto.')
        until=time.monotonic()+45
        while True:
            require(not conflict(),'Backup/aggiornamento concorrente')
            snap=snapshot();say('Task in corso:',[x[0] for x in snap[0]],'MOVE:',snap[1],'learn:',snap[2])
            if snap==([],0,0):break
            if time.monotonic()>=until:
                require(snap[1:]==(0,0),'Intenti ancora presenti: aggiornamento annullato senza arresto')
                break
            time.sleep(3)
        require(snapshot()[1:]==(0,0) and not conflict(),'Intento nuovo: aggiornamento annullato')
        stopped_attempt=True;stop_both()
        require(snapshot()[1:]==(0,0) and not conflict(),'Intenti dopo arresto: sorgente invariato')
        require(APP.read_bytes()==old[APP] and (MOD.read_bytes() if MOD.exists() else None)==old[MOD],'Runtime cambiato durante manutenzione')
        backup=Path('/root')/('mailguard-pre-317-'+datetime.datetime.now().strftime('%Y%m%d-%H%M%S-%f'))
        backup.mkdir(mode=0o700)
        for path,data in old.items():
            if data is not None:save_private(backup/path.name,data)
        backup_db(backup/'mailguard.sqlite3')
        save_private(backup/'metadata.json',json.dumps({str(p):{'sha256':sha(d),'mode':stat.S_IMODE(old_meta[p].st_mode),'uid':old_meta[p].st_uid,'gid':old_meta[p].st_gid} for p,d in old.items() if d is not None},indent=2).encode())
        say('Backup verificato:',backup)
        changed=True
        atom(MOD,payload[MOD.name],old_meta[MOD])
        atom(APP,payload[APP.name],old_meta[APP])
        start_both()
        require(wait_health(VERSION),'Health check motore/worker/proxy non superato')
        success=True
        say('MailGuard 3.1.7: motore, worker e proxy verificati.')
    except BaseException:
        if changed:
            try:
                stop_both()
                atom(APP,old[APP],old_meta[APP])
                if old[MOD] is None:MOD.unlink(missing_ok=True)
                else:atom(MOD,old[MOD],old_meta[MOD])
                say('Rollback dei file applicativi completato; database conservato.')
            except BaseException as e:
                rollback_ok=False
                say('ATTENZIONE: rollback non completato:',type(e).__name__,'Backup:',backup,'Manutenzione conservata.')
        raise
    finally:
        if rollback_ok:
            release()
            if stopped_attempt and not success:
                try:start_both()
                except Exception as e:say('Verificare manualmente i due servizi:',str(e))
            if watchdog_stopped:
                try:cmd('systemctl','start',WATCHDOG_TIMER)
                except Exception as e:say('ATTENZIONE: riavviare il timer watchdog:',str(e))
    say('Aggiornamento concluso. Coda e credenziali mantenute; eventuali esiti interrotti richiedono verifica.')

def main():
    parser=argparse.ArgumentParser()
    group=parser.add_mutually_exclusive_group(required=True)
    group.add_argument('--verify-only',action='store_true')
    group.add_argument('--apply',action='store_true')
    parser.add_argument('--package',type=Path)
    args=parser.parse_args()
    with tempfile.TemporaryDirectory(prefix='mailguard-317-') as td:
        work=Path(td)
        package=args.package
        if package is None:
            package=work/'update.zip'
            cmd('curl','--proto','=https','--tlsv1.2','-fLsS','--retry','3','--max-time','90',PACKAGE_URL,'-o',str(package),timeout=300)
        payload=verify(package,work)
        if args.apply:apply(payload)
        else:say('Verifica conclusa: nessuna modifica al sistema.')
def interrupted(signum,frame):raise KeyboardInterrupt
if __name__=='__main__':
    os.umask(0o077)
    signal.signal(signal.SIGTERM,interrupted)
    try:main()
    except KeyboardInterrupt:raise SystemExit('Interrotto.')
    except Exception as exc:raise SystemExit('ERRORE: '+str(exc))
