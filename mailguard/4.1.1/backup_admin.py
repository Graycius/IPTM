#!/usr/bin/env python3
"""Root-only update backup retention and code-only rollback. Never rewinds live mail DB."""
import argparse, ast, contextlib, fcntl, hashlib, inspect, json, os, pwd, re, signal, sqlite3, stat, sys, time, zipfile, io
from pathlib import Path
HERE=Path(__file__).resolve().parent
sys.path.insert(0,str(HERE if (HERE/'install_401.py').is_file() else HERE.parent/'4.0.1'))
import install_401 as m

LIMIT=3
# Exact prior published runtime, still supported for rollback.
KNOWN={
 '4.0.1':('e4804da47085f18be3c5ea37385314c321126b3037a93cb6389afe02b23dd686','4b66bc22821d9f54a985964cb463beb982cdbb64efd3311b34cc054d202763e4'),
 '4.0.2':('920bb80c3303f2b3316a3d739eaf9ab40098a4d875653690c5940fddfe7816ae','d11f9a564fa5bad481ac7ab649b5a1a4f6295e9e36cc6922686c1bc18fab7d53'),
 '4.0.3':('d68d6e463b05404da68c4f654b7751db61be4c0039565ddef90c38402f618f5c','0828333f0e7bed6f8d6bf0a3875bc7fa677643a80cb5f9c2a2eed9a69c7b87a2')}
KNOWN['4.1.0']=('af06944ebfa464ad2725b69cd4fd556cf55f0459be5169d1ed16c19ee1d52794','93294c8bdf82bb463d6d85b10dc95bad46d28e0a1a14d669882f070d93011a90')
PATTERN=re.compile(r'mailguard-pre-[0-9]{3}-([0-9]{8}-[0-9]{6}-[0-9]{6})\Z')
ENGINE=inspect.getsource(m.apply)
LOCK_PATH=Path('/run/lock/iptm-mailguard-retention.lock')
INSTALL_DIR=Path('/usr/local/lib/iptm-mailguard-backup')
LAUNCHER=Path('/usr/local/sbin/mailguard-backup')
FILES={'mailguard.py','mailguard_modules316.zip','mailguard.sqlite3','metadata.json'}

def need(ok,msg):
    if not ok: raise RuntimeError(msg)
def private(path,directory=False):
    st=path.lstat()
    need((stat.S_ISDIR(st.st_mode) if directory else stat.S_ISREG(st.st_mode)) and st.st_uid==0 and not st.st_mode&0o077 and (directory or st.st_nlink==1),'Percorso non privato o non regolare: '+str(path))
    return st
def hash_bytes(b):return hashlib.sha256(b).hexdigest()
def version(code):
    vals=[n.value.value for n in ast.parse(code).body if isinstance(n,ast.Assign) and isinstance(n.value,ast.Constant) and any(isinstance(t,ast.Name) and t.id=='VERSION' for t in n.targets)]
    need(len(vals)==1 and isinstance(vals[0],str) and re.fullmatch(r'[0-9]+\.[0-9]+\.[0-9]+',vals[0]),'Versione non valida')
    return vals[0]
def known_payload(code,modules):
    v=version(code)
    need(KNOWN.get(v)==(hash_bytes(code),hash_bytes(modules)),'Runtime non ufficiale o non compatibile: '+v)
    return v
@contextlib.contextmanager
def admin_lock():
    need(os.geteuid()==0,'Eseguire da root')
    fd=os.open(LOCK_PATH,os.O_CREAT|os.O_RDWR|os.O_NOFOLLOW|os.O_CLOEXEC,0o600)
    try:
        st=os.fstat(fd)
        need(stat.S_ISREG(st.st_mode) and st.st_uid==0 and st.st_nlink==1 and not st.st_mode&0o077,'Lock non sicuro')
        fcntl.flock(fd,fcntl.LOCK_EX|fcntl.LOCK_NB)
        yield
    finally:os.close(fd)
@contextlib.contextmanager
def cleanup_guard():
    # Coordinate with old and new installers. No data or mail mutation.
    markers=[]
    try:
        need(not m.conflict(),'Backup/aggiornamento concorrente')
        for p in (m.UPDATE/'maintenance',m.STATE/'maintenance-v317'):
            try:fd=os.open(p,os.O_CREAT|os.O_EXCL|os.O_NOFOLLOW|os.O_WRONLY,0o644)
            except FileExistsError:raise RuntimeError('Manutenzione concorrente: pulizia sospesa') from None
            try:
                os.fchmod(fd,0o644);st=os.fstat(fd);markers.append((p,st.st_dev,st.st_ino))
            finally:os.close(fd)
        need(not m.conflict(),'Backup/aggiornamento concorrente')
        yield
    finally:
        for p,dev,ino in reversed(markers):
            try:
                st=p.lstat()
                if (st.st_dev,st.st_ino)==(dev,ino):p.unlink()
            except FileNotFoundError:pass

def record(p):
    private(p,True)
    names={x.name for x in p.iterdir()}
    need(names==FILES,'Inventario copia non riconosciuto')
    for n in FILES:private(p/n)
    need((p/'metadata.json').stat().st_size<=16384,'Metadata troppo grandi')
    meta=json.loads((p/'metadata.json').read_text())
    need(set(meta)=={str(m.APP),str(m.MOD)},'Metadata non riconosciuti')
    need((p/m.APP.name).stat().st_size<2*1024*1024 and (p/m.MOD.name).stat().st_size<2*1024*1024,'Runtime troppo grande')
    code=(p/m.APP.name).read_bytes();modules=(p/m.MOD.name).read_bytes()
    for target,data in ((m.APP,code),(m.MOD,modules)):
        entry=meta[str(target)]
        need(isinstance(entry,dict) and entry.get('sha256')==hash_bytes(data),'Digest copia errato')
    db=p/'mailguard.sqlite3'
    with db.open('rb') as f:need(f.read(16)==b'SQLite format 3\x00','Copia database non valida')
    v=version(code);supported=KNOWN.get(v)==(hash_bytes(code),hash_bytes(modules))
    return (p,v,supported)
def inventory():
    private(m.BACKUP_ROOT,True)
    valid=[];ignored=[]
    for p in m.BACKUP_ROOT.iterdir():
        hit=PATTERN.fullmatch(p.name)
        if not hit:continue
        try:valid.append((hit.group(1),*record(p)))
        except (OSError,ValueError,RuntimeError,SyntaxError,KeyError,TypeError) as e:
            ignored.append((p.name,type(e).__name__))
    valid.sort(key=lambda r:(r[0],r[1].name),reverse=True)
    return valid,ignored
def verify_db(p):
    with contextlib.closing(sqlite3.connect((p/'mailguard.sqlite3').as_uri()+'?mode=ro&immutable=1',uri=True,timeout=5)) as c:
        need(c.execute('PRAGMA quick_check').fetchall()==[('ok',)],'Database backup non integro: '+p.name)
def prune():
    # Always validate all retained snapshots before deleting any old recognized copy.
    with cleanup_guard():
        valid,ignored=inventory()
        for row in valid[:LIMIT]:verify_db(row[1])
        for _,p,v,supported in valid[LIMIT:]:
            record(p)
            # Refuse nonstandard directory trees; no recursive walk of arbitrary paths.
            for n in sorted(FILES):(p/n).unlink()
            p.rmdir()
            print('Rimossa copia aggiornamento:',p.name,flush=True)
        for name,why in ignored:print('Conservata copia non riconosciuta/incompleta:',name,why,flush=True)
        print('Copie di aggiornamento riconosciute conservate:',min(len(valid),LIMIT),flush=True)
def current_payload():
    m.regular(m.APP);m.regular(m.MOD)
    code=m.APP.read_bytes();mods=m.MOD.read_bytes()
    return known_payload(code,mods),code,mods
def rollback_preflight():
    # Called after coordinated service stop, before modifying runtime or taking a snapshot.
    with contextlib.closing(sqlite3.connect(m.DB.as_uri()+'?mode=ro',uri=True,timeout=5)) as c:
        need(c.execute('SELECT COUNT(*) FROM accounts WHERE enabled!=0 OR active!=0').fetchone()==(0,),'Mettere in pausa tutte le caselle prima del rollback')
        need(c.execute("SELECT COUNT(*) FROM manual_tasks WHERE state IN ('In attesa','In corso')").fetchone()==(0,),'Terminare o annullare la coda manuale prima del rollback')
        need(c.execute('SELECT COUNT(*) FROM restore_batch_v318').fetchone()==(0,),'Lotto ripristino da verificare')
    need(m.snapshot()==([],0,0),'Intenti non risolti: rollback rifiutato')
def configure(source_version,target_version,rollback=False):
    # Reuse tested maintenance/drain/backup/health/failure recovery implementation.
    source=ENGINE.replace('4.0.1',target_version).replace('mailguard-pre-401-','mailguard-pre-411-')
    start=source.index('    require(versions in ')
    end=source.index('    require(active(CORE)',start)
    exact="    require(versions==["+repr(source_version)+"],'Versione installata non supportata: '+repr(versions))\n"
    exact+="    require(old[MOD] is not None and (sha(old[APP]),sha(old[MOD]))==RETENTION_SOURCE,'Runtime sorgente non ufficiale')\n"
    source=source[:start]+exact+source[end:]
    if rollback:
        anchor="        require(APP.read_bytes()==old[APP] and (MOD.read_bytes() if MOD.exists() else None)==old[MOD],'Runtime cambiato durante manutenzione')"
        need(source.count(anchor)==1,'Contesto preflight non riconosciuto')
        source=source.replace(anchor,anchor+'\n        RETENTION_PREFLIGHT()')
    m.VERSION=target_version
    m.RETENTION_SOURCE=KNOWN[source_version]
    m.RETENTION_PREFLIGHT=rollback_preflight
    m.EXPECTED={'sha256':dict(zip((m.APP.name,m.MOD.name),KNOWN[target_version]))}
    exec(compile(source,'<mailguard-backup-deployment>','exec'),m.__dict__)
def deploy(source_version,payload,rollback=False):
    target=known_payload(payload[m.APP.name],payload[m.MOD.name])
    configure(source_version,target,rollback)
    m.apply(payload)
    # The old engine returns after successful health or idempotent validation.
    # A cleanup error must not roll back a healthy deployment.
    try:prune()
    except Exception as e:print('AVVISO: pulizia non eseguita:',type(e).__name__,flush=True)
    publish_index('Operazione completata; motore e proxy verificati.')
def show():
    valid,ignored=inventory()
    try:current=current_payload()[0]
    except (OSError,ValueError,RuntimeError,SyntaxError):current=None
    for i,(_,p,v,supported) in enumerate(valid[:LIMIT],1):
        status='copia non supportata dal rollback automatico'
        if supported and current and tuple(map(int,v.split('.')))<tuple(map(int,current.split('.'))):status='rollback applicativo disponibile'
        elif supported:status='versione uguale o successiva (non ripristinabile come rollback)'
        print(f'{i}  {v}  {p.name}  '+status)
    if not valid:print('Nessuna copia aggiornamento riconosciuta.')
    for _,p,v,supported in valid[LIMIT:]:print('Oltre retention:',p.name,v)
    for name,why in ignored:print('Non riconosciuta, conservata:',name,why)
def rollback(number,confirm,copy_id=None):
    need(confirm,'Specificare --conferma: rollback dei soli file applicativi, non della posta')
    rows,_=inventory()
    if copy_id is None:
        need(1<=number<=min(LIMIT,len(rows)),'Numero copia non disponibile')
        _,p,target,supported=rows[number-1]
    else:
        need(isinstance(copy_id,str) and PATTERN.fullmatch(copy_id),'Identità copia non valida')
        chosen=[row for row in rows[:LIMIT] if row[1].name==copy_id]
        need(len(chosen)==1,'Copia cambiata: ricarica la pagina')
        _,p,target,supported=chosen[0]
    need(supported,'Versione non supportata dal rollback automatico')
    verify_db(p)
    record(p)
    source,_,_=current_payload()
    need(source!=target,'Versione selezionata già installata')
    need(tuple(map(int,target.split('.')))<tuple(map(int,source.split('.'))),'La copia selezionata non è una versione precedente')
    rollback_preflight()
    payload={m.APP.name:(p/m.APP.name).read_bytes(),m.MOD.name:(p/m.MOD.name).read_bytes()}
    deploy(source,payload,rollback=True)
    print('Rollback applicativo concluso. Database e posta attuali conservati; caselle lasciate in pausa.',flush=True)
def install_tools():
    # Only root-controlled, private destination; never overwrite symlinks.
    INSTALL_DIR.mkdir(mode=0o700,parents=True,exist_ok=True)
    private(INSTALL_DIR,True)
    for name in ('backup_admin.py','install_401.py'):
        src=Path(__file__).with_name(name)
        if name=='install_401.py' and not src.is_file():src=HERE.parent/'4.0.1'/name
        dst=INSTALL_DIR/name
        if dst.exists() or dst.is_symlink():private(dst)
        m.atom(dst,src.read_bytes(),type('Meta',(),{'st_mode':0o600,'st_uid':0,'st_gid':0})())
    if LAUNCHER.exists() or LAUNCHER.is_symlink():
        st=LAUNCHER.lstat()
        need(stat.S_ISREG(st.st_mode) and st.st_uid==0 and st.st_nlink==1 and not st.st_mode&0o022,'Launcher non sicuro')
        need(b'/usr/local/lib/iptm-mailguard-backup/backup_admin.py' in LAUNCHER.read_bytes(),'Launcher estraneo: non sovrascrivo')
    launcher=b'#!/bin/sh\nexec /usr/bin/python3 -I /usr/local/lib/iptm-mailguard-backup/backup_admin.py "$@"\n'
    # -I drops script directory; explicitly insert private path in admin script.
    m.atom(LAUNCHER,launcher,type('Meta',(),{'st_mode':0o755,'st_uid':0,'st_gid':0})())

def atomic_private(path,data,mode=0o600):
    if path.exists() or path.is_symlink():
        st=path.lstat()
        need(stat.S_ISREG(st.st_mode) and st.st_uid==0 and st.st_nlink==1 and not st.st_mode&0o022,'Destinazione non sicura')
    m.atom(path,data,type('Meta',(),{'st_mode':mode,'st_uid':0,'st_gid':0})())
def register_411(payload):
    # Only the root installer invokes this after deterministic verification.
    code=payload[m.APP.name];mods=payload[m.MOD.name]
    need(version(code)=='4.1.1','Versione da registrare non valida')
    KNOWN['4.1.1']=(hash_bytes(code),hash_bytes(mods))
def persist_registry():
    need('4.1.1' in KNOWN,'Runtime 4.1.1 non verificato')
    atomic_private(INSTALL_DIR/'known411.json',json.dumps({'4.1.1':list(KNOWN['4.1.1'])}).encode())
def load_registry():
    p=INSTALL_DIR/'known411.json'
    private(INSTALL_DIR,True);private(p)
    need(p.stat().st_size<=512,'Registro non valido')
    d=json.loads(p.read_text())
    need(set(d)=={'4.1.1'} and isinstance(d['4.1.1'],list) and len(d['4.1.1'])==2 and all(isinstance(x,str) and re.fullmatch('[a-f0-9]{64}',x) for x in d['4.1.1']),'Registro non valido')
    KNOWN['4.1.1']=tuple(d['4.1.1'])
def staged_payload():
    p=INSTALL_DIR/'staged.zip'
    private(p);need(p.stat().st_size<2*1024*1024,'Pacchetto predisposto troppo grande')
    with zipfile.ZipFile(p) as z:
        need(len(z.infolist())==3 and set(z.namelist())=={'manifest.json',m.APP.name,m.MOD.name},'Pacchetto predisposto non valido')
        need(all(not i.is_dir() and i.file_size<2*1024*1024 for i in z.infolist()) and sum(i.file_size for i in z.infolist())<4*1024*1024,'Dimensione non valida')
        data={k:z.read(k) for k in (m.APP.name,m.MOD.name)}
    target=known_payload(data[m.APP.name],data[m.MOD.name])
    return target,data
def publish_index(status='Inventario aggiornato.'):
    # No paths to secrets, mail, hashes, or user information in the web-readable index.
    try:
        version_now,_,_=current_payload()
        valid,ignored=inventory()
        copies=[]
        for _,p,v,supported in valid[:LIMIT]:
            size=sum((p/n).stat().st_size for n in FILES)
            copies.append({'id':p.name,'version':v,'bytes':size,'rollback':supported and tuple(map(int,v.split('.')))<tuple(map(int,version_now.split('.')))})
        staged=False
        try:
            target,_=staged_payload()
            staged=tuple(map(int,target.split('.')))>tuple(map(int,version_now.split('.')))
        except (OSError,ValueError,RuntimeError,zipfile.BadZipFile):pass
        root=m.UPDATE.lstat()
        need(stat.S_ISDIR(root.st_mode) and root.st_uid==0 and not root.st_mode&0o022,'Directory update non protetta')
        atomic_private(m.UPDATE/'backup-index-v410.json',json.dumps({'version':version_now,'copies':copies,'bytes':sum(x['bytes'] for x in copies),'ignored':len(ignored),'staged':staged,'status':status},ensure_ascii=False).encode(),0o644)
    except Exception as exc:
        print('AVVISO: inventario web non aggiornato:',type(exc).__name__,flush=True)
def take_request():
    # The unprivileged application can submit only fixed operation IDs. Pin directory
    # and descriptor, reject symlinks/hardlinks, bound before reading; consume once.
    uid=pwd.getpwnam('iptm-mailguard').pw_uid
    fd=os.open(m.STATE,os.O_RDONLY|os.O_DIRECTORY|os.O_NOFOLLOW)
    try:
        st=os.fstat(fd)
        need(st.st_uid==uid and not st.st_mode&0o077,'Directory richieste non privata')
        # Invalid non-directory entries are discarded without following them.
        # This also prevents legacy oversized uploads from blocking the worker.
        name='update-request.json'
        try:initial=os.stat(name,dir_fd=fd,follow_symlinks=False)
        except FileNotFoundError:return None
        def discard(expected):
            try:current=os.stat(name,dir_fd=fd,follow_symlinks=False)
            except FileNotFoundError:return
            if (current.st_dev,current.st_ino)==(expected.st_dev,expected.st_ino) and not stat.S_ISDIR(current.st_mode):
                os.unlink(name,dir_fd=fd);os.fsync(fd)
        if not (stat.S_ISREG(initial.st_mode) and initial.st_uid==uid and initial.st_nlink==1 and not initial.st_mode&0o077 and 1<=initial.st_size<=1024):
            discard(initial)
            raise RuntimeError('Richiesta non valida')
        try:rf=os.open(name,os.O_RDONLY|os.O_NOFOLLOW|os.O_NONBLOCK,dir_fd=fd)
        except FileNotFoundError:return None
        try:
            st=os.fstat(rf)
            need((st.st_dev,st.st_ino)==(initial.st_dev,initial.st_ino) and stat.S_ISREG(st.st_mode) and st.st_uid==uid and st.st_nlink==1 and not st.st_mode&0o077 and 1<=st.st_size<=1024,'Richiesta modificata')
            with os.fdopen(rf,'rb',closefd=False) as f:raw=f.read(1025)
            after=os.fstat(rf)
            pathst=os.stat(name,dir_fd=fd,follow_symlinks=False)
            need(len(raw)==st.st_size and (after.st_mtime_ns,after.st_ctime_ns)==(st.st_mtime_ns,st.st_ctime_ns) and (pathst.st_dev,pathst.st_ino)==(st.st_dev,st.st_ino),'Richiesta modificata')
            discard(st)
        finally:os.close(rf)
        return json.loads(raw)
    finally:os.close(fd)
def dispatch(req):
    need(isinstance(req,dict),'Richiesta non valida')
    action=req.get('action')
    if action=='rollback410' and set(req)=={'action','copy'}:
        rollback(0,True,req['copy'])
    elif action=='prune410' and set(req)=={'action'}:
        v,_,_=current_payload()
        need(m.wait_health(v),'MailGuard non sano: pulizia sospesa')
        prune()
        publish_index('Pulizia completata.')
    elif action=='install410' and set(req)=={'action'}:
        source,_,_=current_payload();target,payload=staged_payload()
        need(tuple(map(int,target.split('.')))>tuple(map(int,source.split('.'))),'Nessun aggiornamento predisposto più recente')
        deploy(source,payload)
    else:raise RuntimeError('Azione non autorizzata')
def worker():
    # Called by existing dedicated update.timer, not by an HTTP thread.
    if not (m.STATE/'update-request.json').exists():return
    with admin_lock():
        load_registry()
        if (m.UPDATE/'maintenance').exists() or (m.STATE/'maintenance-v317').exists() or m.BACKUP_GUARD.exists() or (m.UPDATE/'pending.json').exists():
            return
        try:
            req=take_request()
            if req is None:return
            dispatch(req)
        except Exception as exc:
            # Do not leak untrusted request fields into the index/log.
            safe={'Copia cambiata: ricarica la pagina','Mettere in pausa tutte le caselle prima del rollback','Terminare o annullare la coda manuale prima del rollback','Lotto ripristino da verificare','Intenti non risolti: rollback rifiutato','MailGuard non sano: pulizia sospesa','Azione non autorizzata'}
            msg=str(exc) if isinstance(exc,RuntimeError) and str(exc) in safe else type(exc).__name__
            publish_index('Operazione rifiutata o ripristinata: '+msg)
            raise RuntimeError(msg) from None

def main():
    parser=argparse.ArgumentParser(description=__doc__)
    sub=parser.add_subparsers(dest='action',required=True)
    sub.add_parser('lista');sub.add_parser('pulisci');sub.add_parser('web-worker')
    install=sub.add_parser('installa');install.add_argument('--conferma',action='store_true')
    rb=sub.add_parser('rollback');rb.add_argument('numero',type=int);rb.add_argument('--conferma',action='store_true')
    a=parser.parse_args()
    if a.action=='web-worker':worker();return
    with admin_lock():
        load_registry()
        if a.action=='lista':show();publish_index()
        elif a.action=='pulisci':
            v,_,_=current_payload()
            need(m.wait_health(v),'MailGuard non sano: pulizia sospesa')
            prune();publish_index('Pulizia completata.')
        elif a.action=='installa':
            need(a.conferma,'Conferma richiesta')
            dispatch({'action':'install410'})
        else:rollback(a.numero,a.conferma)
if __name__=='__main__':
    os.umask(0o077)
    signal.signal(signal.SIGTERM,lambda *_: (_ for _ in ()).throw(KeyboardInterrupt()))
    try:main()
    except (Exception,KeyboardInterrupt) as e:raise SystemExit('ERRORE: '+str(e))
