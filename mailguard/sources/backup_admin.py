#!/usr/bin/env python3
"""Root-only update backup retention and code-only rollback. Never rewinds live mail DB."""
import errno, argparse, ast, contextlib, datetime, fcntl, hashlib, json, os, pwd, re, shutil, signal, sqlite3, stat, sys, time, zipfile, io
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
KNOWN['4.1.1']=('511aa0a0b766e59da4941d65c2b7afa1f858880ca199133f0f33a98e4f927bb6','74ba8c0642b6f1611f9b43ebbc966ce6881e09b18c35c0a5f778660ee0001bc3')
KNOWN['4.2.0']=('49397f97f4e297e84d81d745f9a62b0efe3d2cbaf325d0334e763c5cb421667a','7e40edb43c0c4197cecb5703209c1e618cdab0c2d5b857579cfd906bdb3da629')
KNOWN['4.3.0']=('dc6fa6df0b2c0e8c5b192a5f8d526caf3c4b68b8dadf80dad388ab966db94198','5c268688f70badc23ef4a976cbfc73c803ba80a18ce0edd3e745ffe34742648d')
KNOWN['4.3.1']=('b3d6fc71925676638d4fef4ceca4e3add989057e666d8d0a0bc2667b78636cac','cc67021eac04511103326e963c0dfae8473dcddfff6583e823a5bb29f8212305')
KNOWN['4.3.2']=('baed11ae866b6428ed0eb28be4244dc430d65b59095e5bb19201b784ecd697d7','3ed06b7310cbc39ce2f5f68bae0b77b4ac39bc8d0d538a5dd0024a7e094181d4')
KNOWN['4.3.3']=('6ffb942a1cab2460e24ba69574f0d53ee478d3c1a7019b0527a33e185dae1795','27826d129729505e96983a6f0c8eee00f710493998ab770f5f5f51e1d812bbd4')
KNOWN['4.3.4']=('0843bc7d0b2bfd3eb4d9c830d5ea5c662c2992f341fa7ae19ce7e142ad269507','29983140a0477cf5091d5cea3e6233e6aa7faf3d0328a0a5443e4bed666408e1')
KNOWN['4.3.5']=('6c316359343d0845ab54530c8630e20a8b5f7ddce125c9034a7a92562f9faab0','2854495104247adf82e4515f58da654d17a1bd4f5fb7393ccef78bdf15e85293')
KNOWN['4.3.6']=('a7403d49ed7045cec88b1c5880b6fb2a78f10bcfaecf4c2d09d4bb2cac7b064f','788c0ef9e012e2b2445ff1e105ceb6d291e712746ff7128c95a0460f5dd0cd7c')
KNOWN['4.3.7']=('89a253b61ec361636b2a0eb5b5d4fd711714033bee6293bc3d959b5d3e7836cb','ee142a8138e78e512335e111adf28d54a5d5a6e8be858131ceff61fbf13c2a24')
KNOWN['4.3.8']=('ae5daaf6f1719e300720f76983fafa2cced68fdae72eebabc4003b01e9ecdc40','cdb94ce4d7ad38764d216bfc20ec8e132d9552d4cdebcfbf9f2b7d57e71a8c92')
KNOWN['4.4.0']=('ae40804feec0c3265a0cc472369dc4cc7d8c0a6cec71993c1f5499218d8d6d1d','edb59e1060d1e386edf53401f0942b3eaf6eba3da5065f60df2e58268b4f71da')
KNOWN['4.4.1']=('8b73d446a193863f7ab8d4a024dfc45e7918f9d73aa84d9692f3f050f9569e25','eedd4a0adab7bce1b312f5b5d3351288eeb2685cd169803db2126226886bb084')
KNOWN['4.4.2']=('c02f737306a1abc78980eed34c764ee96793616666f61c7a7bf6cdde38b6c2d5','e76ed1d6bcffc15e3f3f7ed9a47c146768c621b0732a2f66dc51a593c854d434')
KNOWN['4.4.3']=('315b4cffac0f7d162464e207f2c677ec86b31fa9e6a1f9d4061c0e66de3cb9ad', '626689a387236956ceed5df14b3540a856680f6ee82aa3c391e6c3114fdc24b1')
KNOWN['4.4.4']=('b8c1f17f884cdf1388f08844f73bbfe6a8381196449833154c23f5610d8426b2', 'c27daca4364e42b3c942e19c8eba7ca69f0982dde02289fbd0385e67c6b04c47')
KNOWN['4.4.5']=('a8e5fd9369442c1b3ec0810b6417a171aa2270b59438fc3487e9c6f763d0d932', 'cc9ad9366e4e5bc65fe1a4ef7bef9ff45572bd383eccd535e688b3eb8416b828')
KNOWN['4.4.6']=('8a84c1c1c3edabc75ff129b42e53ec3db650aa5c5328ce7768cdf4802f082535', 'af793118cb614c4a7096ec7256b2129ea33ca6883d87c378e0dcf06e22f05afc')
KNOWN['4.4.7']=('01df141f27de449d9bc859d71194e96dc456380a0210582b3d812640734cfaf8', '6b7408ab7faf24859391d3e866c8f933213dbbd881e636300a377ebc4518c47c')
KNOWN['4.4.8']=('ba03f20c8d3dbb4141e4a7d4bb314f9186fefd320f1220962daf6b4b4f5bc712', 'd40a0a10edea6a7059874d63a8ab5b833fa60ccdaecc9e5337a78212de8d107c')
KNOWN['4.4.9']=('a1940f10c047e507ec79f32ede5a6d6a73bbce115f0e9f6f872aa91f227386b7', '3f214a7871d6ee3b7f7c24b5b0839081a49479a434e52945cef6a221c4fa740e')
KNOWN['4.4.10']=('0174989e82011d20595122b8eec57d92b786ad0dd99742b35d1c84a9d6a14b96', 'b7bb9995e9f88f4394bfbb005a3d79b908d25a261703522a3389dbfbf0bcad0b')
KNOWN["4.4.11"]=('90a4a4f4cc0500916ea0e428439e146c56b316d218b5171040bf0fb5f7270b08', '21a24697415c2f733ae4c98aa77f01c6354ca77d987d257e2f06c9fc661fac79')
KNOWN["4.4.12"]=('61b855e55ccf4e30e0c58fae0f4b02e175cb68196a91c55a2c8db5d25685be9b', '22e0bc1c480dbb6d2204e873f0e51d6410f612ff8682127638fc2c81a7a78fb4')
KNOWN["4.4.13"]=('0c1ca8ac043d0c3a90a44412c79373f164bcde6390af326e9626bfcd5dff7b5f', '338bc2d13455f92a0316a2b8cdcfc271423a2cfe324107164eee26f14987536e')
KNOWN["4.4.14"]=('5052116f4b5f1a762be192a41556f60d5e9a453431f9150db3b7aab0aff292cc', '2a715d4523615f3b4a1c421f8808aefa4318d8c57ccdd130d831772ec003ace3')
KNOWN["4.4.15"]=('97fb53771a1770c72eef4d9feb72943b6d811e7cdafeb3c1677c1d5e78b2f565', '22a142b04c53d7b5e7f6292dd486a8087150fbb97e46e80d27ac232fa5f3ec23')
PATTERN=re.compile(r'mailguard-pre-[0-9]{3}-([0-9]{8}-[0-9]{6}-[0-9]{6})\Z')
LOCK_PATH=Path('/run/lock/iptm-mailguard-retention.lock')
SHARED_LOCK_PATH=Path('/run/iptm-software-update.lock')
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
class LockBusy(RuntimeError):
    """An identified flock contention; never retry the protected body."""


def acquire_exclusive(fd, label):
    try:
        fcntl.flock(fd,fcntl.LOCK_EX|fcntl.LOCK_NB)
    except OSError as exc:
        if exc.errno not in (errno.EAGAIN,errno.EACCES):raise
        raise LockBusy('Operazione concorrente: lock occupato '+label) from exc

@contextlib.contextmanager
def shared_update_lock(*, worker_readonly=False):
    # Same root-owned flock inode and nonblocking convention as IPTM.
    parent=SHARED_LOCK_PATH.parent
    dfd=os.open(parent,os.O_RDONLY|os.O_DIRECTORY|os.O_NOFOLLOW|os.O_CLOEXEC)
    fd=None
    try:
        p=os.fstat(dfd)
        need(p.st_uid==0 and not p.st_mode&0o022,'Directory lock condiviso non sicura')
        flags=os.O_NOFOLLOW|os.O_NONBLOCK|os.O_CLOEXEC
        try:
            fd=os.open(SHARED_LOCK_PATH.name,os.O_CREAT|os.O_RDWR|flags,0o600,dir_fd=dfd)
        except OSError as exc:
            # Only the timer may reuse the same local /run inode on a
            # read-only mount. No substitute lock and no fallback on EACCES.
            if not worker_readonly or exc.errno!=errno.EROFS:raise
            fd=os.open(SHARED_LOCK_PATH.name,os.O_RDONLY|flags,dir_fd=dfd)
            need(os.fstatvfs(fd).f_flag & os.ST_RDONLY,'Mount del lock inatteso')
        def checked():
            st=os.fstat(fd);entry=os.stat(SHARED_LOCK_PATH.name,dir_fd=dfd,follow_symlinks=False)
            need(stat.S_ISREG(st.st_mode) and st.st_uid==0 and st.st_nlink==1 and not st.st_mode&0o077 and (st.st_dev,st.st_ino)==(entry.st_dev,entry.st_ino),'Lock condiviso non sicuro')
        checked();acquire_exclusive(fd,str(SHARED_LOCK_PATH));checked()
        yield
    finally:
        if fd is not None:os.close(fd)
        os.close(dfd)

@contextlib.contextmanager
def _admin_lock_once(shared=True, *, worker_readonly=False):
    need(os.geteuid()==0,'Eseguire da root')
    fd=os.open(LOCK_PATH,os.O_CREAT|os.O_RDWR|os.O_NOFOLLOW|os.O_CLOEXEC,0o600)
    try:
        st=os.fstat(fd)
        need(stat.S_ISREG(st.st_mode) and st.st_uid==0 and st.st_nlink==1 and not st.st_mode&0o077,'Lock non sicuro')
        acquire_exclusive(fd,str(LOCK_PATH))
        with shared_update_lock(worker_readonly=worker_readonly) if shared else contextlib.nullcontext():yield
    finally:os.close(fd)
@contextlib.contextmanager
def admin_lock(shared=True, wait_seconds=0, *, worker_readonly=False):
    # Acquire both locks as one attempt. On contention release all descriptors
    # before retrying. No retry of the transaction, even if its body raises.
    if not isinstance(wait_seconds,(int,float)) or not 0<=wait_seconds<=60:
        raise ValueError('Attesa lock non valida')
    deadline=time.monotonic()+wait_seconds
    with contextlib.ExitStack() as stack:
        while True:
            try:
                stack.enter_context(_admin_lock_once(shared,worker_readonly=worker_readonly))
                break
            except LockBusy as exc:
                remaining=deadline-time.monotonic()
                if remaining<=0:raise
                time.sleep(min(0.25,remaining))
        yield

@contextlib.contextmanager
def cleanup_guard():
    # Coordinate with old and new installers. No data or mail mutation.
    markers=[]
    try:
        need(not m.conflict(),'Backup/aggiornamento concorrente')
        for p in (m.UPDATE/'maintenance',m.STATE/'maintenance-v317'):
            try:fd=os.open(p,os.O_CREAT|os.O_EXCL|os.O_NOFOLLOW|os.O_WRONLY,0o600)
            except FileExistsError:raise RuntimeError('Manutenzione concorrente: pulizia sospesa') from None
            try:
                os.fchmod(fd,0o600);st=os.fstat(fd);markers.append((p,st.st_dev,st.st_ino))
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
def choose_copies(valid,current):
    # Keep one verified runtime per version; prioritize older versions.
    # Unknown or modified runtimes are never removed by automatic retention.
    previous=[];other=[];duplicates=[];seen=set()
    for row in valid:
        _,p,v,supported=row
        if not supported:continue
        if v==current or v in seen:
            duplicates.append(row);continue
        seen.add(v)
        (previous if tuple(map(int,v.split('.')))<tuple(map(int,current.split('.'))) else other).append(row)
    ranked=previous+other
    return ranked[:LIMIT],ranked[LIMIT:]+duplicates
def prune():
    with cleanup_guard():
        valid,ignored=inventory()
        current=current_payload()[0]
        keep,remove=choose_copies(valid,current)
        # No destructive action if any selected backup is corrupt.
        for row in keep:verify_db(row[1])
        for _,p,v,supported in remove:
            record(p)
            # A corrupt or incomplete old DB is preserved for investigation.
            try:verify_db(p)
            except (RuntimeError,sqlite3.DatabaseError):continue
            for n in sorted(FILES):(p/n).unlink()
            p.rmdir()
            print('Rimossa copia aggiornamento:',p.name,flush=True)
        for name,why in ignored:print('Conservata copia non riconosciuta/incompleta:',name,why,flush=True)
        print('Versioni distinte conservate:',len(keep),flush=True)
def current_payload():
    for path in (m.APP,m.MOD):
        st=path.lstat()
        need(stat.S_ISREG(st.st_mode) and st.st_uid==0 and st.st_nlink==1 and not st.st_mode&0o022 and st.st_size<2*1024*1024,'Runtime non protetto o troppo grande')
    code=m.APP.read_bytes();mods=m.MOD.read_bytes()
    return known_payload(code,mods),code,mods
def rollback_preflight():
    # Called after coordinated service stop, before modifying runtime or taking a snapshot.
    with contextlib.closing(sqlite3.connect(m.DB.as_uri()+'?mode=ro',uri=True,timeout=5)) as c:
        need(c.execute('SELECT COUNT(*) FROM accounts WHERE enabled!=0 OR active!=0').fetchone()==(0,),'Mettere in pausa tutte le caselle prima del rollback')
        need(c.execute("SELECT COUNT(*) FROM manual_tasks WHERE state IN ('In attesa','In corso')").fetchone()==(0,),'Terminare o annullare la coda manuale prima del rollback')
        need(c.execute('SELECT COUNT(*) FROM restore_batch_v318').fetchone()==(0,),'Lotto ripristino da verificare')
    need(m.snapshot()==([],0,0),'Intenti non risolti: rollback rifiutato')
def operation_file():
    return INSTALL_DIR/'operation420.json'
def operation_status(phase,source,target,backup=None,detail=''):
    # Root-owned persistent journal; no secrets or untrusted request fields.
    atomic_private(operation_file(),json.dumps({'phase':phase,'source':source,'target':target,'backup':backup.name if backup else None,'detail':detail,'time':int(time.time())}).encode())
def check_journal():
    p=operation_file()
    if not p.exists() and not p.is_symlink():return
    private(p);need(p.stat().st_size<=4096,'Journal non valido')
    d=json.loads(p.read_text())
    need(d.get('phase') in ('complete','reverted','refused'),'Aggiornamento precedente interrotto: consultare mailguard-backup stato e verificare prima di procedere')
def preserved_trash_intents(source_version,target,rollback=False):
    """Only compatible forward upgrades may carry durable trash intents.
    Read a consistent snapshot; no changes to the database or provider."""
    with contextlib.closing(sqlite3.connect(m.DB.as_uri()+'?mode=ro',uri=True,timeout=5)) as c:
        c.execute('BEGIN')
        need(not c.execute("SELECT 1 FROM manual_tasks WHERE state='In corso' LIMIT 1").fetchone(),'Operazioni ancora in corso: aggiornamento annullato')
        learning=()
        if c.execute("SELECT 1 FROM learn_intent li WHERE NOT EXISTS(SELECT 1 FROM professional_learn_uncertain u WHERE u.account=li.account AND u.fingerprint=li.fingerprint AND u.acknowledged>0) LIMIT 1").fetchone():
            need(not rollback and source_version in ('4.3.7','4.3.8','4.4.0','4.4.1','4.4.2','4.4.3','4.4.4','4.4.5','4.4.6','4.4.7','4.4.8','4.4.9','4.4.10','4.4.11','4.4.12') and target in ('4.4.11','4.4.12','4.4.13') and tuple(map(int,source_version.split('.')))<tuple(map(int,target.split('.'))),'Apprendimenti incerti: aggiornamento annullato')
            pending=c.execute("SELECT li.*,a.id FROM learn_intent li LEFT JOIN accounts a ON a.id=li.account WHERE NOT EXISTS(SELECT 1 FROM professional_learn_uncertain u WHERE u.account=li.account AND u.fingerprint=li.fingerprint AND u.acknowledged>0) ORDER BY li.fingerprint").fetchall()
            for fp,aid,folder,validity,uid,classification,created,account in pending:
                need(account==aid and isinstance(fp,str) and re.fullmatch('[a-f0-9]{64}',fp) and isinstance(folder,str) and folder and all(type(n) is int and 1<=n<=4294967295 for n in (validity,uid)) and classification in ('ham','spam') and type(created) is int and created>0,'Evidenza apprendimento incoerente')
            learning=tuple(pending)
        count=c.execute('SELECT COUNT(*) FROM move_intent').fetchone()[0]
        if not count:return learning
        need(not rollback and source_version in ('4.3.2','4.3.3','4.3.4','4.3.5','4.3.6','4.3.7','4.3.8','4.4.0','4.4.1','4.4.2','4.4.3','4.4.4','4.4.5','4.4.6','4.4.7','4.4.8','4.4.9','4.4.10','4.4.11','4.4.12') and target in ('4.4.11','4.4.12','4.4.13') and tuple(map(int,source_version.split('.')))<tuple(map(int,target.split('.'))),'Intenti ancora presenti: aggiornamento annullato')
        rows=c.execute("SELECT mi.*,a.rev,a.enabled,a.active,e.stamp,e.target,e.target_validity,e.floor,e.size,e.fingerprint,q.id,q.state FROM move_intent mi LEFT JOIN accounts a ON a.id=mi.account LEFT JOIN professional_move_evidence e ON e.account=mi.account LEFT JOIN quarantine q ON q.account=mi.account AND q.folder=mi.folder AND q.validity=mi.validity AND q.uid=mi.uid ORDER BY mi.account").fetchall()
        need(len(rows)==count,'Registro intenti incoerente')
        bulk=[]
        for row in rows:
            aid,folder,validity,uid,kind,created,rev,enabled,active,stamp,target_folder,tv,floor,size,fp,qid,state=row
            if kind=='trash-batch':
                need(source_version in ('4.3.6','4.3.7','4.3.8','4.4.0','4.4.1','4.4.2','4.4.3','4.4.4','4.4.5','4.4.6','4.4.7','4.4.8','4.4.9','4.4.10') and enabled==0 and active==0 and rev is not None,'Lotto cestino incompatibile')
                entries=c.execute("SELECT b.*,t.kind,t.payload,t.state FROM trash_batch_v436 b JOIN manual_tasks t ON t.id=b.task WHERE b.account=? ORDER BY b.task",(aid,)).fetchall()
                need(1<=len(entries)<=20 and len(entries)==c.execute('SELECT COUNT(*) FROM trash_batch_v436 WHERE account=?',(aid,)).fetchone()[0],'Evidenze lotto incomplete')
                for e in entries:
                    ba,bs,task,bf,bv,bu,gm,bt,btv,bfloor,br,ident,tk,payload,ts=e
                    p=json.loads(payload)
                    need(bs==created and bf==folder and bv==validity and isinstance(bt,str) and bt and bt.casefold() not in (bf.casefold(),'inbox') and all(type(n) is int and 1<=n<=4294967295 for n in (bv,bu,btv,bfloor)) and isinstance(gm,str) and re.fullmatch('[1-9][0-9]{0,19}',gm) and int(gm)<2**64 and isinstance(ident,str) and re.fullmatch('[a-f0-9]{64}',ident) and tk=='training' and ts=='Da verificare' and [p.get(k) for k in ('account','folder','validity','uid','rev','action')]==[aid,bf,bv,bu,br,'junk-trash'],'Evidenza lotto o task non coerente')
                bulk.extend(entries)
                continue
            need(kind=='trash' and rev is not None and enabled==0 and active==0 and stamp==created and created>0 and isinstance(folder,str) and isinstance(target_folder,str) and target_folder and target_folder.casefold() not in (folder.casefold(),'inbox') and all(type(n) is int and 1<=n<=4294967295 for n in (validity,uid,tv,floor)) and type(size) is int and size>0 and isinstance(fp,str) and re.fullmatch('[a-f0-9]{64}',fp) and qid is not None and state=='Esito da verificare','Intento non compatibile, casella non in pausa o evidenza incompleta: aggiornamento annullato')
        need(not c.execute("SELECT 1 FROM quarantine q WHERE q.state='Esito da verificare' AND NOT EXISTS(SELECT 1 FROM move_intent mi WHERE mi.account=q.account AND mi.folder=q.folder AND mi.validity=q.validity AND mi.uid=q.uid) LIMIT 1").fetchone(),'Altri esiti incerti da verificare')
        need(not c.execute("SELECT 1 FROM restore_batch_v318 b JOIN move_intent mi ON mi.account=b.account LIMIT 1").fetchone(),'Lotto ripristino associato: aggiornamento annullato')
        return tuple(rows)+tuple(bulk)+learning

def runtime_deploy(source_version,target,payload,rollback=False):
    # Explicit, parameterized deployment engine: no inspect/exec of old installer.
    need(os.geteuid()==0,'Eseguire da root')
    check_journal()
    # Never begin another deployment with an interrupted privileged request, unless
    # it is the current web worker executing its own claimed request.
    for path in (m.APP,m.MOD,m.DB,m.WEB):m.regular(path)
    for path in (m.APP,m.MOD,m.WEB):
        st=path.lstat();need(st.st_uid==0 and not st.st_mode&0o022 and st.st_nlink==1,'File runtime non protetto: '+path.name)
    need(not m.conflict() and not (m.UPDATE/'maintenance').exists() and not (m.STATE/'maintenance-v317').exists(),'Manutenzione concorrente')
    old={m.APP:m.APP.read_bytes(),m.MOD:m.MOD.read_bytes()}
    meta={p:p.stat() for p in old}
    need(known_payload(old[m.APP],old[m.MOD])==source_version,'Runtime sorgente cambiato')
    if source_version==target:
        need(m.wait_health(target),'Runtime già installato ma non sano')
        return
    running=m.active(m.CORE)
    need(running or rollback,'Motore non attivo: usare rollback applicativo da SSH')
    for unit in (m.CORE,m.PROXY):
        need(m.cmd('systemctl','show',unit,'-p','LoadState','--value')=='loaded','Unità mancante: '+unit)
    for directory in (m.STATE,m.UPDATE,m.APP.parent):
        need(directory.is_dir() and not directory.is_symlink(),'Directory non regolare')
    if running:
        pid=int(m.cmd('systemctl','show',m.CORE,'-p','MainPID','--value'))
        env=dict(x.split(b'=',1) for x in Path('/proc/%d/environ'%pid).read_bytes().split(b'\0') if b'=' in x)
        for key,path in ((b'MAILGUARD_STATE',m.STATE),(b'MAILGUARD_UPDATE_ROOT',m.UPDATE),(b'MAILGUARD_WEB',m.WEB)):
            need(env.get(key,os.fsencode(path))==os.fsencode(path),'Percorso runtime non standard')
    # Estimate snapshot and runtime replacement requirements before service stop.
    db_bytes=m.DB.stat().st_size
    wal=m.DB.with_name(m.DB.name+'-wal')
    if wal.exists():db_bytes+=wal.stat().st_size
    need(shutil.disk_usage(m.BACKUP_ROOT).free>db_bytes+sum(map(len,old.values()))+16*1024*1024,'Spazio insufficiente per copia preventiva')
    need(shutil.disk_usage(m.APP.parent).free>sum(map(len,payload.values()))+8*1024*1024,'Spazio insufficiente per runtime')
    markers=[];stopped=False;changed=False;success=False;safe=True;backup=None
    watchdog=m.active(m.WATCHDOG_TIMER)
    proxy_running=m.active(m.PROXY)
    operation_status('preparing',source_version,target)
    try:
        for path in (m.UPDATE/'maintenance',m.STATE/'maintenance-v317'):
            fd=os.open(path,os.O_WRONLY|os.O_CREAT|os.O_EXCL|os.O_NOFOLLOW,0o600)
            try:
                os.fchmod(fd,0o600);st=os.fstat(fd);markers.append((path,st.st_dev,st.st_ino))
            finally:os.close(fd)
        if watchdog:m.cmd('systemctl','stop',m.WATCHDOG_TIMER)
        if m.active(m.WATCHDOG_SERVICE):m.cmd('systemctl','stop',m.WATCHDOG_SERVICE)
        deadline=time.monotonic()+45
        while True:
            need(not m.conflict(),'Backup/aggiornamento concorrente')
            snap=m.snapshot()
            if not snap[0]:break
            need(running and time.monotonic()<deadline,'Operazioni ancora in corso: aggiornamento annullato')
            time.sleep(3)
        preserved=preserved_trash_intents(source_version,target,rollback)
        if preserved:print('Evidenze operazioni conservate in sola lettura:',len(preserved),flush=True)
        need(not m.conflict(),'Intento nuovo')
        stopped=True;m.stop_both()
        need(preserved_trash_intents(source_version,target,rollback)==preserved and not m.conflict(),'Intenti cambiati durante arresto')
        need(all(p.read_bytes()==b for p,b in old.items()),'Runtime cambiato durante manutenzione')
        if rollback:rollback_preflight()
        backup=m.BACKUP_ROOT/('mailguard-pre-430-'+datetime.datetime.now().strftime('%Y%m%d-%H%M%S-%f'))
        backup.mkdir(mode=0o700)
        for p,b in old.items():m.save_private(backup/p.name,b)
        m.backup_db(backup/'mailguard.sqlite3')
        m.save_private(backup/'metadata.json',json.dumps({str(p):{'sha256':hash_bytes(b),'mode':stat.S_IMODE(meta[p].st_mode),'uid':meta[p].st_uid,'gid':meta[p].st_gid} for p,b in old.items()}).encode())
        for d in (backup,m.BACKUP_ROOT):
            fd=os.open(d,os.O_DIRECTORY)
            try:os.fsync(fd)
            finally:os.close(fd)
        operation_status('snapshot',source_version,target,backup)
        changed=True
        operation_status('replacing',source_version,target,backup)
        m.atom(m.MOD,payload[m.MOD.name],meta[m.MOD])
        m.atom(m.APP,payload[m.APP.name],meta[m.APP])
        operation_status('checking',source_version,target,backup)
        m.start_both()
        need(m.wait_health(target),'Health check motore/worker/proxy non superato')
        success=True
        operation_status('complete',source_version,target,backup)
    except BaseException:
        if changed:
            try:
                m.stop_both()
                for p,b in old.items():m.atom(p,b,meta[p])
            except BaseException:
                safe=False
        if safe and stopped:
            try:
                if running:
                    m.start_both();need(m.wait_health(source_version),'Health check precedente non superato')
                elif proxy_running:m.cmd('systemctl','start',m.PROXY)
            except BaseException:safe=False
        operation_status('reverted' if safe else 'needs-recovery',source_version,target,backup)
        raise
    finally:
        if safe:
            for path,dev,ino in reversed(markers):
                try:
                    st=path.lstat()
                    if (st.st_dev,st.st_ino)==(dev,ino):path.unlink()
                except FileNotFoundError:pass
            if watchdog:
                try:m.cmd('systemctl','start',m.WATCHDOG_TIMER)
                except Exception:print('AVVISO: riavviare timer watchdog',flush=True)
        else:print('ATTENZIONE: journal e manutenzione conservati; verificare da SSH',flush=True)
    need(success,'Aggiornamento non completato')
def deploy(source_version,payload,rollback=False):
    target=known_payload(payload[m.APP.name],payload[m.MOD.name])
    runtime_deploy(source_version,target,payload,rollback)
    message='Operazione completata; motore e proxy verificati.'
    try:prune()
    except Exception as e:
        message+=' Pulizia non eseguita: '+type(e).__name__
        print(message,flush=True)
    publish_index(message)
def show():
    valid,ignored=inventory()
    try:current=current_payload()[0]
    except (OSError,ValueError,RuntimeError,SyntaxError):current=None
    healthy=[]
    for row in valid:
        if not row[3]:continue
        try:verify_db(row[1]);healthy.append(row)
        except (RuntimeError,sqlite3.DatabaseError,OSError):print('Copia non integra, conservata:',row[1].name)
    keep,_=choose_copies(healthy,current) if current else (healthy[:LIMIT],[])
    for i,(_,p,v,supported) in enumerate(keep,1):
        status='copia non supportata dal rollback automatico'
        if supported and current and tuple(map(int,v.split('.')))<tuple(map(int,current.split('.'))):status='rollback applicativo disponibile'
        elif supported:status='versione uguale o successiva (non ripristinabile come rollback)'
        print(f'{i}  {v}  {p.name}  '+status)
    if not valid:print('Nessuna copia aggiornamento riconosciuta.')
    for row in valid:
        if row not in keep:print('Fuori inventario rollback, conservata se non riconosciuta:',row[1].name,row[2])
    for name,why in ignored:print('Non riconosciuta, conservata:',name,why)
def rollback(number,confirm,copy_id=None):
    need(confirm,'Specificare --conferma: rollback dei soli file applicativi, non della posta')
    rows,_=inventory()
    source,_,_=current_payload()
    healthy=[]
    for row in rows:
        if not row[3]:continue
        try:verify_db(row[1]);healthy.append(row)
        except (RuntimeError,sqlite3.DatabaseError,OSError):pass
    rows,_=choose_copies(healthy,source)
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
    for name in ('backup_admin.py','install_401.py','full_update.py'):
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
KNOWN["4.4.16"]=('019c6d47a124a18e6b6a30a9ba4d3ebd3369fb69b575b4cdf5c83bbefd2c60eb', 'e653879a4f5ab4b6737fadf5313dfa4ec0fe81eab2683c9157a3d25a9495d1e4')
KNOWN["4.4.17"]=('e364daab09b29bd0eaa9e5703fd52d0a74ca80f10e11c8159112450e78947b62', '0e22bc91b19c6ace2621cb4aef710528aef2425a2262af03516eb0385b88a063')
REGISTRY_VERSIONS=('4.4.11','4.4.12','4.4.13','4.4.14','4.4.15','4.4.16','4.4.17','4.4.18')
def register_4418(payload):
    # Only the root installer invokes this after deterministic verification.
    code=payload[m.APP.name];mods=payload[m.MOD.name]
    need(version(code)==REGISTRY_VERSIONS[-1],'Versione da registrare non valida')
    KNOWN[REGISTRY_VERSIONS[-1]]=(hash_bytes(code),hash_bytes(mods))
def persist_registry():
    need(REGISTRY_VERSIONS[-1] in KNOWN,'Runtime 4.4.18 non verificato')
    atomic_private(INSTALL_DIR/'known4411.json',json.dumps({v:list(KNOWN[v]) for v in REGISTRY_VERSIONS}).encode())
def load_registry():
    p=INSTALL_DIR/'known4411.json'
    private(INSTALL_DIR,True);private(p)
    need(p.stat().st_size<=1024,'Registro non valido')
    d=json.loads(p.read_text())
    need(type(d) is dict and set(d) in [set(REGISTRY_VERSIONS[:i]) for i in range(1,len(REGISTRY_VERSIONS)+1)],'Registro non valido')
    for v,hashes in d.items():
        need(isinstance(hashes,list) and len(hashes)==2 and all(isinstance(x,str) and re.fullmatch('[a-f0-9]{64}',x) for x in hashes),'Registro non valido')
        if v!=REGISTRY_VERSIONS[-1]:need(tuple(hashes)==KNOWN[v],'Registro storico non corrispondente')
        else:KNOWN[v]=tuple(hashes)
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
        healthy=[];corrupt=0
        for row in valid:
            if not row[3]:continue
            try:verify_db(row[1]);healthy.append(row)
            except (RuntimeError,sqlite3.DatabaseError,OSError):corrupt+=1
        keep,_=choose_copies(healthy,version_now)
        if corrupt:status+=' Copie con database non integro conservate: '+str(corrupt)+'.'
        for _,p,v,supported in keep:
            size=sum((p/n).stat().st_size for n in FILES)
            copies.append({'id':p.name,'version':v,'bytes':size,'rollback':supported and tuple(map(int,v.split('.')))<tuple(map(int,version_now.split('.')))})
        staged=False
        try:
            target,_=staged_payload()
            staged=tuple(map(int,target.split('.')))>tuple(map(int,version_now.split('.')))
        except (OSError,ValueError,RuntimeError,zipfile.BadZipFile):pass
        root=m.UPDATE.lstat()
        need(stat.S_ISDIR(root.st_mode) and root.st_uid==0 and not root.st_mode&0o022,'Directory update non protetta')
        atomic_private(m.UPDATE/'backup-index-v410.json',json.dumps({'version':version_now,'copies':copies,'bytes':sum(x['bytes'] for x in copies),'ignored':len(ignored)+corrupt+sum(1 for row in valid if not row[3]),'staged':staged,'status':status},ensure_ascii=False).encode(),0o644)
    except Exception as exc:
        print('AVVISO: inventario web non aggiornato:',type(exc).__name__,flush=True)
def worker_journal(name, *, create=False):
    """Fixed root-only state, separate from the executable directory and the application queue."""
    need(name in ('request420.json','full-job430.json','upload-v1.zip'),'Journal non previsto')
    st=m.UPDATE.lstat()
    need(stat.S_ISDIR(st.st_mode) and st.st_uid==0 and not st.st_mode&0o022,'Directory update non protetta')
    directory=m.UPDATE/'worker-private-v1'
    if create:
        try:directory.mkdir(mode=0o700)
        except FileExistsError:pass
        else:
            fd=os.open(m.UPDATE,os.O_RDONLY|os.O_DIRECTORY|os.O_NOFOLLOW|os.O_CLOEXEC)
            try:os.fsync(fd)
            finally:os.close(fd)
    try:private(directory,True)
    except FileNotFoundError:
        if create:raise
    return directory/name

def request_journals():
    return INSTALL_DIR/'request420.json',worker_journal('request420.json')

def check_requests():
    # A previous installer or a killed worker may have claimed a request.
    # An empty new directory must never hide an interrupted legacy job.
    for journal in request_journals():
        try:st=private(journal)
        except FileNotFoundError:continue
        need(st.st_size<=4096,'Journal richiesta non valido')
        data=json.loads(journal.read_text())
        need(isinstance(data,dict) and data.get('phase') in ('complete','failed'),
             'Richiesta precedente interrotta: verifica da SSH; nessuna ripetizione automatica')

def decode_request(raw,record):
    # Keep MG-ZIP-1 strict; MG-ZIP-2 records consent for an unsigned upload.
    # Neither protocol can supply a file path, a command or a trust anchor.
    if record and raw.startswith((b'MG-ZIP-1 ',b'MG-ZIP-2 ')):
        header,sep,payload=raw.partition(b'\n')
        if not (sep and re.fullmatch(rb'MG-ZIP-[12] [0-9]{1,3}\.[0-9]{1,3}\.[0-9]{1,3}',header)
                and payload.startswith(b'PK\x03\x04') and len(payload)<=8*1024**2):
            raise ValueError('Pacchetto non valido')
        return {'action':'file4414','version':header[9:].decode('ascii'),'archive':payload,
                'allow_unsigned':header.startswith(b'MG-ZIP-2 ')}
    if len(raw)>1024:raise ValueError('Richiesta troppo grande')
    if record:
        import full_update
        return full_update.feed_json(raw)
    return json.loads(raw)

def take_request(name='update-request.json',record=True):
    need((name,record) in (('update-request.json',True),('advisor-request-v441.json',False)),'Richiesta non autorizzata')
    limit=8*1024**2+32 if record else 1024
    # The unprivileged application can submit only fixed operation IDs. Pin directory
    # and descriptor, reject symlinks/hardlinks, bound before reading; consume once.
    uid=pwd.getpwnam('iptm-mailguard').pw_uid
    fd=os.open(m.STATE,os.O_RDONLY|os.O_DIRECTORY|os.O_NOFOLLOW)
    try:
        st=os.fstat(fd)
        need(st.st_uid==uid and not st.st_mode&0o077,'Directory richieste non privata')
        # Invalid non-directory entries are discarded without following them.
        # This also prevents legacy oversized uploads from blocking the worker.
        try:initial=os.stat(name,dir_fd=fd,follow_symlinks=False)
        except FileNotFoundError:return None
        def discard(expected):
            try:current=os.stat(name,dir_fd=fd,follow_symlinks=False)
            except FileNotFoundError:return
            if (current.st_dev,current.st_ino)==(expected.st_dev,expected.st_ino) and not stat.S_ISDIR(current.st_mode):
                os.unlink(name,dir_fd=fd);os.fsync(fd)
        if not (stat.S_ISREG(initial.st_mode) and initial.st_uid==uid and initial.st_nlink==1 and not initial.st_mode&0o077 and 1<=initial.st_size<=limit):
            discard(initial)
            raise RuntimeError('Richiesta non valida')
        try:rf=os.open(name,os.O_RDONLY|os.O_NOFOLLOW|os.O_NONBLOCK,dir_fd=fd)
        except FileNotFoundError:return None
        try:
            st=os.fstat(rf)
            need((st.st_dev,st.st_ino)==(initial.st_dev,initial.st_ino) and stat.S_ISREG(st.st_mode) and st.st_uid==uid and st.st_nlink==1 and not st.st_mode&0o077 and 1<=st.st_size<=limit,'Richiesta modificata')
            with os.fdopen(rf,'rb',closefd=False) as f:raw=f.read(st.st_size+1)
            after=os.fstat(rf)
            pathst=os.stat(name,dir_fd=fd,follow_symlinks=False)
            need(len(raw)==st.st_size and (after.st_mtime_ns,after.st_ctime_ns)==(st.st_mtime_ns,st.st_ctime_ns) and (pathst.st_dev,pathst.st_ino)==(st.st_dev,st.st_ino),'Richiesta modificata')
            try:data=decode_request(raw,record)
            except (ValueError,UnicodeError,RecursionError):
                discard(st)
                raise RuntimeError('Richiesta non valida') from None
            if record and not isinstance(data,dict):
                discard(st)
                raise RuntimeError('Richiesta non valida')
            if record:atomic_private(worker_journal('request420.json'),json.dumps({'phase':'claimed','sha256':hash_bytes(raw),'time':int(time.time())}).encode())
            discard(st)
        finally:os.close(rf)
        return data
    finally:os.close(fd)
def dispatch(req):
    need(isinstance(req,dict),'Richiesta non valida')
    action=req.get('action')
    if action=='file4414' and set(req)=={'action','version','archive','allow_unsigned'} and type(req['archive']) is bytes:
        import full_update
        full_update.schedule(req['version'],upload=req['archive'],allow_unsigned=req['allow_unsigned'])
    elif action=='official430' and set(req)=={'action','version','sha256','allow_unsigned'}:
        import full_update
        need(isinstance(req['sha256'],str) and re.fullmatch('[a-f0-9]{64}',req['sha256']),'Digest mancante')
        full_update.schedule(req['version'],digest=req['sha256'],allow_unsigned=req['allow_unsigned'])
    elif action=='feed-check' and set(req)=={'action'}:
        import full_update
        full_update.refresh_feed(force=True)
    elif action=='rollback410' and set(req)=={'action','copy'}:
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
ADVISOR_DIR=Path('/var/lib/iptm-advisor')
ADVISOR_LOCAL=Path('/var/lib/iptm-advisor-local')
ADVISOR_HELPER=Path('/usr/local/sbin/iptm-helper')
ADVISOR_NUMBERS=set('accounts enabled pending running uncertain_tasks uncertain_moves uncertain_learning isolated_learning review_batches failed_messages feedback_ham feedback_spam protected_messages learned_campaigns ram_available_mib'.split())
ADVISOR_FLAGS={'manual_paused','worker_healthy','maintenance'}

def advisor_validate(req,now):
    need(isinstance(req,dict) and set(req)=={'created','start','data'} and type(req['created']) is int and now-900<=req['created']<=now+10 and type(req['start']) is bool,'Richiesta Advisor non valida')
    d=req['data']
    need(isinstance(d,dict) and set(d)==ADVISOR_NUMBERS|ADVISOR_FLAGS and all(type(d[k]) is int and 0<=d[k]<=2147483647 for k in ADVISOR_NUMBERS) and all(type(d[k]) is bool for k in ADVISOR_FLAGS),'Indicatori Advisor non validi')
    return d

def advisor_read(path,limit):
    fd=os.open(path,os.O_RDONLY|os.O_NOFOLLOW|os.O_NONBLOCK|os.O_CLOEXEC)
    try:
        st=os.fstat(fd)
        need(stat.S_ISREG(st.st_mode) and st.st_uid==0 and st.st_nlink==1 and not st.st_mode&0o077 and 0<st.st_size<=limit,'File Advisor non privato')
        raw=os.read(fd,limit+1)
        need(len(raw)==st.st_size,'File Advisor cambiato')
        return raw
    finally:os.close(fd)

def advisor_ram():
    with open('/proc/meminfo','r',encoding='ascii') as f:
        for line in f:
            if line.startswith('MemAvailable:'):return int(line.split()[1])//1024
    return 0

def advisor_active(unit):
    import subprocess
    return subprocess.run(['/usr/bin/systemctl','is-active','--quiet',unit],stdin=subprocess.DEVNULL,stdout=subprocess.DEVNULL,stderr=subprocess.DEVNULL,timeout=5).returncode==0

def advisor_broker(req):
    # IPTM owns credentials, model selection, timeouts and update lock.
    # No legacy direct-port fallback, even if an older IPTM is installed.
    import subprocess
    try:
        st=ADVISOR_HELPER.lstat()
        need(stat.S_ISREG(st.st_mode) and st.st_uid==0 and st.st_nlink==1 and not st.st_mode&0o022,'Helper IPTM non sicuro')
        r=subprocess.run([str(ADVISOR_HELPER),'advisor','mailguard-diagnose'],input=json.dumps(req,separators=(',',':')).encode(),stdout=subprocess.PIPE,stderr=subprocess.DEVNULL,timeout=65)
        if r.returncode or len(r.stdout)>32768:return None
        d=json.loads(r.stdout)
        if not isinstance(d,dict) or d.get('ok') is not True or d.get('state')!='ready':return None
        answer=d.get('answer')
        return answer if isinstance(answer,str) and 0<len(answer)<=4000 else None
    except (OSError,ValueError,TypeError,RuntimeError,subprocess.SubprocessError):return None

def advisor_worker():
    # Separate read-only request; never touches update transaction journal.
    import full_update
    # IPTM acquires the shared lock itself: do not acquire it twice.
    with admin_lock(shared=False):
        if full_update.pending() or any(p.exists() for p in (m.STATE/'update-request.json',m.UPDATE/'maintenance',m.STATE/'maintenance-v317',m.BACKUP_GUARD,m.UPDATE/'pending.json')):return
        req=take_request('advisor-request-v441.json',False)
        if req is None:return
        now=int(time.time())
        d=advisor_validate(req,now)
        root=m.UPDATE.lstat()
        need(stat.S_ISDIR(root.st_mode) and root.st_uid==0 and not root.st_mode&0o022,'Directory update non protetta')
        out=m.UPDATE/'advisor-result-v441.json'
        if out.exists() or out.is_symlink():
            st=out.lstat();need(stat.S_ISREG(st.st_mode) and st.st_uid==0 and st.st_nlink==1 and not st.st_mode&0o022 and st.st_size<=8192,'Risultato Advisor non sicuro')
            old=json.loads(out.read_bytes())
            if type(old.get('created')) is int and 0<=now-old['created']<900:return
        status={'created':now,'state':'native','answer':'Protezione nativa operativa. Motore IPTM non disponibile, non pronto o RAM insufficiente.'}
        try:
            if d['pending'] or d['running'] or d['maintenance'] or not d['worker_healthy'] or advisor_ram()<256:
                status.update(state='busy',answer='Seconda opinione rinviata; Rspamd e protezione nativa continuano.')
            else:
                answer=advisor_broker(req)
                if answer:status.update(state='ready',answer=answer)
        except Exception:
            status.update(state='error',answer='Seconda opinione locale non disponibile. Nessun dato di posta o chiave pubblicato.')
        # The web reader admits at most 8192 bytes, not 8192 characters.
        # Avoid producing an unreadable response with non-ASCII text.
        raw=json.dumps(status,ensure_ascii=False).encode('utf-8')
        while len(raw)>8192 and status['answer']:
            status['answer']=status['answer'][:len(status['answer'])//2]
            raw=json.dumps(status,ensure_ascii=False).encode('utf-8')
        atomic_private(out,raw,0o644)

def worker():
    # Called by existing dedicated update.timer, not by an HTTP thread.
    import full_update
    # Handle a scheduled unit that never started, even with no new request.
    # The private journal is re-read under both locks before changing it.
    queued=(m.STATE/'update-request.json').exists()
    job=full_update.read_job() if not queued else None
    repair=bool(job and job['phase'] not in full_update.ACTIVE and not full_update.projection_current(job))
    if not queued and not repair and not full_update.expired_schedule(job):
        if (m.STATE/'advisor-request-v441.json').exists():advisor_worker()
        if (not job or job['phase'] not in full_update.ACTIVE) and (
                os.path.lexists('/etc/mailguard-update-feed.json') or (m.UPDATE/'feed-status.json').exists()):
            try:
                with admin_lock(worker_readonly=True):
                    if not full_update.pending() and not m.conflict() and not (m.STATE/'update-request.json').exists():
                        load_registry()
                        full_update.refresh_feed()
            except (OSError,ValueError,RuntimeError):
                print('Controllo feed MailGuard rinviato; nessun aggiornamento eseguito.',file=sys.stderr)
        return
    with admin_lock(worker_readonly=True):
        load_registry()
        if full_update.pending():
            if not full_update.abandon_expired_schedule():return
        full_update.repair_terminal_status(full_update.read_job())
        if not (m.STATE/'update-request.json').exists():return
        if (m.UPDATE/'maintenance').exists() or (m.STATE/'maintenance-v317').exists() or m.BACKUP_GUARD.exists() or (m.UPDATE/'pending.json').exists():
            return
        check_requests()
        check_journal()
        journal=worker_journal('request420.json',create=True)
        restricted=bool(os.statvfs(INSTALL_DIR).f_flag & os.ST_RDONLY)
        manual='Per questa operazione usare mailguard-backup da SSH'
        try:
            req=take_request()
            if req is None:return
            # The existing official updater runs in its own verified job.
            # In-process deployments must not start maintenance on an
            # immutable admin tree or attempt to change the backup store.
            if restricted and isinstance(req,dict) and req.get('action') in ('prune410','rollback410','install410'):
                raise RuntimeError(manual)
            dispatch(req)
            atomic_private(journal,json.dumps({'phase':'complete','time':int(time.time())}).encode())
        except Exception as exc:
            # Do not leak untrusted request fields into the index/log.
            safe={manual,'Copia cambiata: ricarica la pagina','Mettere in pausa tutte le caselle prima del rollback','Terminare o annullare la coda manuale prima del rollback','Lotto ripristino da verificare','Intenti non risolti: rollback rifiutato','MailGuard non sano: pulizia sospesa','Azione non autorizzata'}
            msg=str(exc) if isinstance(exc,RuntimeError) and str(exc) in safe else type(exc).__name__
            atomic_private(journal,json.dumps({'phase':'failed','time':int(time.time()),'error':msg}).encode())
            if not restricted:publish_index('Operazione rifiutata o ripristinata: '+msg)
            raise RuntimeError(msg) from None

def main():
    parser=argparse.ArgumentParser(description=__doc__)
    sub=parser.add_subparsers(dest='action',required=True)
    sub.add_parser('lista');sub.add_parser('pulisci');sub.add_parser('web-worker');sub.add_parser('stato')
    install=sub.add_parser('installa');install.add_argument('--conferma',action='store_true')
    cancel=sub.add_parser('annulla-update');cancel.add_argument('--conferma',action='store_true')
    rb=sub.add_parser('rollback');rb.add_argument('numero',type=int);rb.add_argument('--conferma',action='store_true')
    a=parser.parse_args()
    if a.action=='web-worker':
        try:worker()
        except LockBusy as exc:print(str(exc)+'; verifica rinviata.',file=sys.stderr,flush=True)
        return
    with admin_lock():
        load_registry()
        import full_update
        if a.action not in ('stato','annulla-update'):need(not full_update.pending(),'Aggiornamento web completo già in corso')
        if a.action in ('pulisci','installa','rollback'):check_requests()
        if a.action=='stato':
            for p in (operation_file(),*request_journals()):
                if p.exists():private(p);print(p.name if p.parent==INSTALL_DIR else 'worker/'+p.name,p.read_text())
            job=full_update.read_job()
            if job:print('full-job430',json.dumps({k:v for k,v in job.items() if k!='token'}))
        elif a.action=='annulla-update':
            need(a.conferma,'Conferma richiesta');full_update.cancel()
        elif a.action=='lista':show();publish_index()
        elif a.action=='pulisci':
            v,_,_=current_payload()
            need(m.wait_health(v),'MailGuard non sano: pulizia sospesa')
            prune();publish_index('Pulizia completata.')
        elif a.action=='installa':
            need(a.conferma,'Conferma richiesta')
            dispatch({'action':'install410'})
        else:rollback(a.numero,a.conferma)
if __name__=='__main__':
    sys.modules.setdefault('backup_admin',sys.modules[__name__])
    os.umask(0o077)
    signal.signal(signal.SIGTERM,lambda *_: (_ for _ in ()).throw(KeyboardInterrupt()))
    try:main()
    except (Exception,KeyboardInterrupt) as e:raise SystemExit('ERRORE: '+str(e))
