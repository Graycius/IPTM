#!/usr/bin/env python3
"""Root worker for verified full updates. The web queue cannot authorize code."""
import argparse, contextlib, hmac, io, json, os, re, secrets, signal, stat, subprocess, sys, tempfile, time, zipfile
from pathlib import Path

HERE=Path(__file__).resolve().parent
sys.path.insert(0,str(HERE))
import backup_admin as admin
m=admin.m
JOB_UNIT='iptm-mailguard-full-update'
MAX_ARCHIVE=8*1024*1024
def need(v,msg):admin.need(v,msg)
def parse_version(v):
    need(type(v) is str and re.fullmatch(r'(?:[1-9][0-9]{0,2}|0)\.(?:[1-9][0-9]{0,2}|0)\.(?:[1-9][0-9]{0,2}|0)',v),'Versione ufficiale non valida')
    return tuple(map(int,v.split('.')))
ACTIVE=('scheduled','downloading','installing')
SCHEDULE_GRACE=120
UNIT_TIMEOUT=1200
# Include preparation in the budget. Reserve time for cooperative rollback,
# reaping, the final health probe and the private journal before systemd stops us.
INSTALL_BUDGET=900
ROLLBACK_GRACE=180
def job_path(*, create=False):return admin.worker_journal('full-job430.json',create=create)
def _load_job(p):
    try:st=admin.private(p)
    except FileNotFoundError:return None
    need(st.st_size<=4096,'Journal aggiornamento completo non valido')
    d=json.loads(p.read_bytes())
    extra={'upload_bytes','upload_sha256'}
    need(isinstance(d,dict) and set(d)-extra=={'phase','version','source','token','time'} and d['phase'] in ('scheduled','downloading','installing','complete','failed') and re.fullmatch(r'[0-9a-f]{64}',d['token']),'Journal aggiornamento completo non valido')
    if 'upload_sha256' in d:
        need(p==job_path() and type(d['upload_sha256']) is str and re.fullmatch('[a-f0-9]{64}',d['upload_sha256']),'Digest journal non valido')
        need('upload_bytes' in d,'Origine journal ambigua')
    if 'upload_bytes' in d:
        need(p==job_path() and type(d['upload_bytes']) is int and 0<d['upload_bytes']<=MAX_ARCHIVE,'Dimensione del file non valida')
    need(type(d['time']) is int and d['time']>=0,'Data journal non valida')
    parse_version(d['source']);parse_version(d['version'])
    return d
def _current_job():
    # A 4.4.12/13 updater can still own the transaction installing this
    # package. Keep its token and journal in place until it finishes.
    try:admin.private(admin.INSTALL_DIR,True)
    except FileNotFoundError:pass
    rows=[]
    for path in (admin.INSTALL_DIR/'full-job430.json',job_path()):
        data=_load_job(path)
        if data:rows.append((path,data))
    active=[row for row in rows if row[1]['phase'] in ACTIVE]
    need(len(active)<=1,'Due aggiornamenti pendenti: verifica da SSH')
    if active:return active[0]
    return max(rows,key=lambda row:row[1]['time'],default=(None,None))
def read_job():return _current_job()[1]
def pending():
    d=read_job()
    return bool(d and d['phase'] in ACTIVE)
def status(d,message):
    root=m.UPDATE.lstat()
    need(stat.S_ISDIR(root.st_mode) and root.st_uid==0 and not root.st_mode&0o022,'Directory update non protetta')
    admin.atomic_private(m.UPDATE/'full-status430.json',json.dumps({'phase':d['phase'],'version':d['version'],'message':message},ensure_ascii=False).encode(),0o644)
def projection_current(d):
    try:
        p=m.UPDATE/'full-status430.json'
        st=p.lstat()
        if not stat.S_ISREG(st.st_mode) or st.st_uid!=0 or st.st_mode&0o022 or not 1<=st.st_size<=4096:return False
        public=json.loads(p.read_bytes())
        return type(public) is dict and public.get('phase')==d['phase'] and public.get('version')==d['version']
    except (OSError,ValueError):return False

def repair_terminal_status(d):
    # Only the public summary is repaired. No private token or job replay.
    if not d or d['phase'] in ACTIVE or projection_current(d):return
    message=('Aggiornamento terminato.' if d['phase']=='complete' else
             'Aggiornamento interrotto. Verifica lo stato e riprova se necessario.')
    try:status(d,message)
    except (OSError,RuntimeError):
        print('Stato web non aggiornato; consultare mailguard-backup stato.',file=sys.stderr,flush=True)

def save(d,phase,message):
    path,previous=_current_job()
    if phase=='scheduled':
        need(not previous or previous['phase'] not in ACTIVE,'Aggiornamento web completo già in corso')
        path=job_path(create=True)
    else:
        need(previous and previous['phase'] in ACTIVE and hmac.compare_digest(previous['token'],d['token']),
             'Proprietario aggiornamento cambiato')
    d=dict(d,phase=phase,time=int(time.time()))
    admin.atomic_private(path,json.dumps(d).encode())
    # The private journal is authoritative. A failed public projection
    # must not leave a durable job without a systemd unit or abort a deploy.
    try:status(d,message)
    except (OSError,RuntimeError):
        print('Stato web non aggiornato; consultare mailguard-backup stato.',file=sys.stderr,flush=True)
    return d
def allow_install(version):
    d=read_job()
    if not d or d['phase'] not in ACTIVE:return
    token=os.environ.get('MAILGUARD_FULL_JOB_TOKEN','')
    need(d['phase']=='installing' and d['version']==version and hmac.compare_digest(token,d['token']),'Aggiornamento web completo già in corso')


def upload_path():
    return admin.worker_journal('upload-v1.zip',create=True)

def clear_upload():
    path=upload_path()
    try:admin.private(path)
    except FileNotFoundError:return
    path.unlink()

def consume_upload(job):
    path=upload_path()
    st=admin.private(path)
    try:
        need(0<st.st_size<=MAX_ARCHIVE,'Dimensione archivio non valida')
        data=path.read_bytes()
        need(len(data)==st.st_size==job['upload_bytes'] and
             ('upload_sha256' not in job or hmac.compare_digest(admin.hash_bytes(data),job['upload_sha256'])),
             'Il file in coda è cambiato')
        return data
    finally:
        path.unlink()

def extract_verified(raw,version,work):
    # Only the native complete archive contract. Reject unknown future formats.
    suffix=version.replace('.','')
    runtime='MailGuard_Rspamd_'+version+'_UPDATE_SSH.zip'
    required={'INSTALLA.sh','README.md','backup_admin.py','update_worker.py','full_update.py','install_401.py','build_'+suffix+'.py','install_'+suffix+'.py',runtime}
    modules={f'src/mailguard_modules316/{n}' for n in m.NAMES}
    expected=required|modules
    with zipfile.ZipFile(io.BytesIO(raw)) as z:
        entries=z.infolist()
        need(len(entries)==len(expected) and set(x.filename for x in entries)==expected,'Formato aggiornamento completo non riconosciuto')
        need(all(x.orig_filename==x.filename and not x.is_dir() and not x.flag_bits&1 and x.compress_type in (zipfile.ZIP_STORED,zipfile.ZIP_DEFLATED) and stat.S_IFMT(x.external_attr>>16) in (0,stat.S_IFREG) and x.file_size<=2*1024*1024 for x in entries),'Voce ZIP non valida')
        need(sum(x.file_size for x in entries)<=MAX_ARCHIVE and z.testzip() is None,'ZIP non valido')
        for x in entries:
            p=work/x.filename
            p.parent.mkdir(mode=0o700,parents=True,exist_ok=True)
            with p.open('xb') as f:f.write(z.read(x))
            p.chmod(0o600)
    with zipfile.ZipFile(work/runtime) as z:
        need(len(z.infolist())==3 and set(z.namelist())=={'manifest.json','mailguard.py','mailguard_modules316.zip'},'Runtime non valido')
        need(z.getinfo('manifest.json').file_size<=16384,'Manifest troppo grande')
        manifest=json.loads(z.read('manifest.json'))
        need(type(manifest) is dict and manifest.get('version')==version,'Versione pacchetto inattesa')
    return work/('install_'+suffix+'.py')
APPROVAL=Path('/etc/iptm-mailguard-update.sha256')

def authorize(version,raw):
    """Only an administrator can pin the next archive, outside web state."""
    parse_version(version)
    expected=admin.hash_bytes(raw)+'  MailGuard_Rspamd_'+version+'_AGGIORNAMENTO_COMPLETO.zip'
    try:
        st=admin.private(APPROVAL)
        need(st.st_size<=256,'Autorizzazione non valida')
        record=APPROVAL.read_bytes()
    except OSError:
        raise RuntimeError('Autorizzazione amministrativa mancante') from None
    need(hmac.compare_digest(record,expected.encode('ascii')+b'\n'),
         'Archivio non autorizzato per questa versione')

def schedule(version,*,upload=None,sha256=None):
    need(os.geteuid()==0,'Eseguire da root')
    source=admin.current_payload()[0]
    need(parse_version(version)>parse_version(source) and parse_version(version)>=(4,3,1),'Solo aggiornamenti nativi successivi alla versione installata')
    need(not pending(),'Aggiornamento web completo già in corso')
    need(not m.conflict() and not (m.UPDATE/'maintenance').exists() and not (m.STATE/'maintenance-v317').exists(),'Manutenzione concorrente')
    d={'phase':'scheduled','version':version,'source':source,'token':secrets.token_hex(32),'time':int(time.time())}
    need(type(upload) is bytes and 0<len(upload)<=MAX_ARCHIVE and upload.startswith(b'PK\x03\x04'),'Archivio non valido')
    authorize(version,upload)
    digest=admin.hash_bytes(upload)
    if sha256 is not None:
        need(type(sha256) is str and re.fullmatch('[a-f0-9]{64}',sha256) and hmac.compare_digest(sha256,digest),'SHA-256 atteso diverso dal file')
    clear_upload()
    admin.atomic_private(upload_path(),upload)
    d['upload_bytes']=len(upload)
    d['upload_sha256']=digest
    try:
        d=save(d,'scheduled','File in coda per la verifica.')
    except BaseException:
        if upload is not None:
            with contextlib.suppress(OSError,RuntimeError):clear_upload()
        raise
    try:
        # A separate unit is needed: the installer refuses to replace an active root
        # updater. No shell or user-controlled command. The worker exits first.
        m.cmd('systemd-run','--unit='+JOB_UNIT,'--collect','--on-active=4s','--timer-property=AccuracySec=1s','--property=Type=oneshot',f'--property=TimeoutStartSec={UNIT_TIMEOUT}','--property=UMask=0077','/usr/bin/python3','-I',str(HERE/'full_update.py'),'--apply',timeout=15)
    except BaseException:
        if upload is not None:clear_upload()
        save(d,'failed','Impossibile avviare il servizio di aggiornamento completo.')
        raise
def expired_schedule(d):
    return bool(d and d['phase']=='scheduled' and time.time()-d['time']>=SCHEDULE_GRACE)

def job_stopped():
    # A missing transient unit is legitimate after --collect. Distinguish
    # a confirmed inactive unit from a failed systemctl query.
    for suffix in ('.timer','.service'):
        raw=m.cmd('systemctl','show',JOB_UNIT+suffix,'-p','LoadState','-p','ActiveState','-p','MainPID',check=False,timeout=5)
        fields=dict(line.split('=',1) for line in raw.splitlines() if '=' in line)
        if fields.get('ActiveState') not in ('inactive','failed'):return False
        if fields.get('LoadState')=='not-found' and fields.get('ActiveState')=='inactive':continue
        if fields.get('LoadState')!='loaded':return False
        if suffix=='.service' and fields.get('MainPID')!='0':return False
    return True

def abandon_expired_schedule():
    """Called under both update locks. Never replays an interrupted install."""
    d=read_job()
    if not expired_schedule(d):return False
    # is-active alone is false for an activating one-shot. Fail closed if
    # systemd cannot positively report the transient units as stopped.
    if not job_stopped():return False
    if any(p.exists() or p.is_symlink() for p in (m.UPDATE/'maintenance',m.STATE/'maintenance-v317',admin.INSTALL_DIR/'admin-txn420')):
        return False
    admin.check_journal()
    if 'upload_bytes' in d:clear_upload()
    save(d,'failed','Richiesta non avviata. Nessun aggiornamento ripetuto: invia nuovamente lo ZIP.')
    return True

def cancel():
    need(os.geteuid()==0,'Eseguire da root')
    d=read_job()
    need(d and pending(),'Nessun aggiornamento completo pendente')
    need(job_stopped(),'Unità aggiornamento ancora attiva o stato non verificabile')
    need(not (m.UPDATE/'maintenance').exists() and not (m.STATE/'maintenance-v317').exists() and not (admin.INSTALL_DIR/'admin-txn420').exists(),'Manutenzione incompleta: recupero manuale necessario')
    admin.check_journal()
    version=admin.current_payload()[0]
    need(m.wait_health(version),'Runtime non sano: recupero manuale necessario')
    if 'upload_bytes' in d:clear_upload()
    save(d,'failed','Richiesta interrotta annullata da root. Nessuna ripetizione automatica.')

def run_installer(installer,target,env,deadline):
    cmd=['/usr/bin/python3',str(installer),'--apply']
    remaining=deadline-time.monotonic()
    if remaining<=0:raise subprocess.TimeoutExpired(cmd,INSTALL_BUDGET)
    proc=subprocess.Popen(cmd,cwd=target,env=env,start_new_session=True)
    try:
        rc=proc.wait(timeout=remaining)
    except BaseException:
        # The installer handles SIGTERM and may still need its child processes
        # for rollback. Stop the entire process group only after the grace period.
        with contextlib.suppress(ProcessLookupError):proc.terminate()
        try:proc.wait(timeout=ROLLBACK_GRACE)
        except subprocess.TimeoutExpired:
            with contextlib.suppress(ProcessLookupError):os.killpg(proc.pid,signal.SIGKILL)
            proc.wait(timeout=10)
        raise
    if rc:raise subprocess.CalledProcessError(rc,cmd)

def apply():
    need(os.geteuid()==0,'Eseguire da root')
    deadline=time.monotonic()+INSTALL_BUDGET
    d=None;hold=None;owned=False
    try:
        with admin.admin_lock(wait_seconds=45):
            d=read_job()
            need(d and d['phase']=='scheduled','Nessun aggiornamento programmato; nessun replay automatico')
            owned=True
            admin.load_registry()
            need(admin.current_payload()[0]==d['source'],'Runtime cambiato')
            admin.check_journal()
            admin.check_requests()
            need(not m.conflict() and not (m.UPDATE/'maintenance').exists() and not (m.STATE/'maintenance-v317').exists(),'Manutenzione concorrente')
            need('upload_bytes' in d,'Nessun archivio caricato')
            d=save(d,'downloading','Verifico il pacchetto caricato.')
            raw=consume_upload(d)
            authorize(d['version'],raw)
            hold=tempfile.TemporaryDirectory(prefix='apply430-',dir=admin.INSTALL_DIR)
            target=Path(hold.name)
            installer=extract_verified(raw,d['version'],target)
            d=save(d,'installing','Versione verificata. Installazione e controllo del servizio in corso.')
        # Release lock before calling the cooperative installer. The root
        # journal rejects another web/SSH operation meanwhile.
        end=time.monotonic()+20
        while m.active('iptm-mailguard-update.service') and time.monotonic()<end:time.sleep(1)
        need(not m.active('iptm-mailguard-update.service'),'Updater precedente ancora attivo')
        env={'PATH':'/usr/sbin:/usr/bin:/sbin:/bin','LANG':'C.UTF-8','MAILGUARD_FULL_JOB_TOKEN':d['token']}
        run_installer(installer,target,env,deadline)
        need(admin.version(m.APP.read_bytes())==d['version'] and m.wait_health(d['version']),'Health check finale non superato')
        save(d,'complete','Aggiornamento completo terminato e servizio verificato.')
    except BaseException as exc:
        if owned and d and d.get('phase') in ('scheduled','downloading','installing'):
            # No exception details or credentials in web status; transaction
            # recovery is handled by the installer and its persistent journal.
            msg='Aggiornamento interrotto. Verifica lo stato da console prima di riprovare.'
            if isinstance(exc,subprocess.TimeoutExpired):
                msg='Tempo massimo superato. Verifica versione, servizi e journal da console. Non ripetere automaticamente.'
            elif d['phase']=='installing':
                with contextlib.suppress(Exception):
                    if admin.version(m.APP.read_bytes())==d['version']:
                        msg='Versione richiesta presente su disco; verifica servizi e timer da console. Non ripetere automaticamente.'
            if 'upload_bytes' in d:
                with contextlib.suppress(OSError,RuntimeError):clear_upload()
            save(d,'failed',msg)
        raise
    finally:
        if hold is not None:hold.cleanup()
if __name__=='__main__':
    os.umask(0o077)
    p=argparse.ArgumentParser();p.add_argument('--apply',action='store_true',required=True);p.parse_args()
    apply()
