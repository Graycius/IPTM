#!/usr/bin/env python3
"""Official full update. The web client can transport ZIP bytes but cannot
authorize them. Use official HTTPS or a protected offline release before opening a ZIP.
"""
import argparse, contextlib, hmac, io, json, os, re, secrets, ssl, stat, subprocess, sys, tempfile, time, urllib.parse, urllib.request, zipfile
from pathlib import Path
HERE=Path(__file__).resolve().parent
sys.path.insert(0,str(HERE))
import backup_admin as admin
m=admin.m
ORIGIN='https://github.com/Graycius/IPTM/releases/download/'
HOSTS={'github.com','release-assets.githubusercontent.com','objects.githubusercontent.com'}
JOB_UNIT='iptm-mailguard-full-update'
MAX_ARCHIVE=8*1024*1024
def need(v,msg):admin.need(v,msg)
def parse_version(v):
    need(type(v) is str and re.fullmatch(r'(?:[1-9][0-9]{0,2}|0)\.(?:[1-9][0-9]{0,2}|0)\.(?:[1-9][0-9]{0,2}|0)',v),'Versione ufficiale non valida')
    return tuple(map(int,v.split('.')))
ACTIVE=('scheduled','downloading','installing')
SCHEDULE_GRACE=120
def job_path(*, create=False):return admin.worker_journal('full-job430.json',create=create)
def _load_job(p):
    try:st=admin.private(p)
    except FileNotFoundError:return None
    need(st.st_size<=4096,'Journal aggiornamento completo non valido')
    d=json.loads(p.read_text())
    need(isinstance(d,dict) and set(d)-{'upload_bytes'}=={'phase','version','source','token','time'} and d['phase'] in ('scheduled','downloading','installing','complete','failed') and re.fullmatch(r'[0-9a-f]{64}',d['token']),'Journal aggiornamento completo non valido')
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
def allowed_url(url):
    p=urllib.parse.urlsplit(url)
    return p.scheme=='https' and p.hostname in HOSTS and p.port in (None,443) and p.username is None and p.password is None and not p.fragment
class Redirect(urllib.request.HTTPRedirectHandler):
    def redirect_request(self,req,fp,code,msg,headers,newurl):
        need(allowed_url(newurl),'Reindirizzamento non autorizzato')
        return super().redirect_request(req,fp,code,msg,headers,newurl)
def download(url,limit):
    need(url.startswith(ORIGIN) and allowed_url(url),'Origine non autorizzata')
    ctx=ssl.create_default_context();ctx.minimum_version=ssl.TLSVersion.TLSv1_2
    opener=urllib.request.build_opener(urllib.request.ProxyHandler({}),urllib.request.HTTPSHandler(context=ctx),Redirect())
    deadline=time.monotonic()+120
    with opener.open(urllib.request.Request(url,headers={'User-Agent':'MailGuard-Official-Updater/4.3','Accept':'application/octet-stream'}),timeout=15) as response:
        need(response.status==200 and allowed_url(response.geturl()),'Risposta download non valida')
        length=response.headers.get('Content-Length')
        if length is not None:need(length.isascii() and length.isdigit() and int(length)<=limit,'Download troppo grande')
        data=bytearray()
        while True:
            need(time.monotonic()<deadline,'Scadenza download')
            block=response.read(min(65536,limit+1-len(data)))
            if not block:break
            data.extend(block);need(len(data)<=limit,'Download troppo grande')
    need(bool(data),'Download vuoto')
    return bytes(data)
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
        need(len(data)==st.st_size==job['upload_bytes'],
             'Il file in coda è cambiato')
        return data
    finally:
        path.unlink()

def official_archive(version,upload=None):
    parse_version(version)
    base=ORIGIN+'mailguard-v'+version+'/'
    name='MailGuard_Rspamd_'+version+'_AGGIORNAMENTO_COMPLETO.zip'
    if upload is None:
        return download(base+name,MAX_ARCHIVE)
    need(type(upload) is bytes and 0<len(upload)<=MAX_ARCHIVE,'Dimensione archivio non valida')
    # A web process can queue bytes but cannot authorize Python execution as
    # root. The release itself is the reference. No separate checksum service.
    admin.private(admin.INSTALL_DIR,True)
    local=admin.INSTALL_DIR/name
    try:st=admin.private(local)
    except FileNotFoundError:
        release=download(base+name,MAX_ARCHIVE)
    else:
        need(0<st.st_size<=MAX_ARCHIVE,'Dimensione copia offline non valida')
        release=local.read_bytes()
    need(upload==release,'Il file selezionato non è il pacchetto ufficiale di questa versione')
    return upload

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
        need(all(not x.is_dir() and not x.flag_bits&1 and x.compress_type in (zipfile.ZIP_STORED,zipfile.ZIP_DEFLATED) and stat.S_IFMT(x.external_attr>>16) in (0,stat.S_IFREG) and x.file_size<=2*1024*1024 for x in entries),'Voce ZIP non valida')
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
        need(manifest.get('version')==version,'Versione pacchetto inattesa')
    return work/('install_'+suffix+'.py')
def schedule(version,*,upload=None):
    need(os.geteuid()==0,'Eseguire da root')
    source=admin.current_payload()[0]
    need(parse_version(version)>parse_version(source) and parse_version(version)>=(4,3,1),'Solo aggiornamenti ufficiali nativi successivi alla versione installata')
    need(not pending(),'Aggiornamento web completo già in corso')
    need(not m.conflict() and not (m.UPDATE/'maintenance').exists() and not (m.STATE/'maintenance-v317').exists(),'Manutenzione concorrente')
    d={'phase':'scheduled','version':version,'source':source,'token':secrets.token_hex(32),'time':int(time.time())}
    if upload is not None:
        need(type(upload) is bytes and 0<len(upload)<=MAX_ARCHIVE and upload.startswith(b'PK\x03\x04'),'Archivio non valido')
        clear_upload()
        admin.atomic_private(upload_path(),upload)
        d['upload_bytes']=len(upload)
    try:
        d=save(d,'scheduled','File in coda per la verifica.' if upload is not None else 'Aggiornamento ufficiale in coda.')
    except BaseException:
        if upload is not None:
            with contextlib.suppress(OSError,RuntimeError):clear_upload()
        raise
    try:
        # A separate unit is needed: the installer refuses to replace an active root
        # updater. No shell or user-controlled command. The worker exits first.
        m.cmd('systemd-run','--unit='+JOB_UNIT,'--collect','--on-active=4s','--timer-property=AccuracySec=1s','--property=Type=oneshot','--property=TimeoutStartSec=1200','--property=UMask=0077','/usr/bin/python3','-I',str(HERE/'full_update.py'),'--apply',timeout=15)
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
    save(d,'failed','Richiesta non avviata. Nessun aggiornamento ripetuto: invia nuovamente lo ZIP o la versione.')
    return True

def cancel():
    d=read_job()
    need(d and pending(),'Nessun aggiornamento completo pendente')
    need(job_stopped(),'Unità aggiornamento ancora attiva o stato non verificabile')
    need(not (m.UPDATE/'maintenance').exists() and not (m.STATE/'maintenance-v317').exists() and not (admin.INSTALL_DIR/'admin-txn420').exists(),'Manutenzione incompleta: recupero manuale necessario')
    admin.check_journal()
    version=admin.current_payload()[0]
    need(m.wait_health(version),'Runtime non sano: recupero manuale necessario')
    if 'upload_bytes' in d:clear_upload()
    save(d,'failed','Richiesta interrotta annullata da root. Nessuna ripetizione automatica.')

def apply():
    need(os.geteuid()==0,'Eseguire da root')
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
            local='upload_bytes' in d
            d=save(d,'downloading','Controllo il pacchetto scelto.' if local else 'Scarico e verifico il pacchetto ufficiale.')
            raw=official_archive(d['version'],consume_upload(d)) if local else official_archive(d['version'])
            hold=tempfile.TemporaryDirectory(prefix='apply430-',dir=admin.INSTALL_DIR)
            target=Path(hold.name)
            installer=extract_verified(raw,d['version'],target)
            d=save(d,'installing','Pacchetto ufficiale verificato. Installazione e health check in corso.')
        # Release lock before calling the cooperative installer. The root
        # journal rejects another web/SSH operation meanwhile.
        end=time.monotonic()+20
        while m.active('iptm-mailguard-update.service') and time.monotonic()<end:time.sleep(1)
        need(not m.active('iptm-mailguard-update.service'),'Updater precedente ancora attivo')
        env={'PATH':'/usr/sbin:/usr/bin:/sbin:/bin','LANG':'C.UTF-8','MAILGUARD_FULL_JOB_TOKEN':d['token']}
        subprocess.run(['/usr/bin/python3',str(installer),'--apply'],cwd=target,env=env,check=True)
        need(admin.version(m.APP.read_bytes())==d['version'] and m.wait_health(d['version']),'Health check finale non superato')
        save(d,'complete','Aggiornamento completo terminato e servizio verificato.')
    except BaseException:
        if owned and d and d.get('phase') in ('scheduled','downloading','installing'):
            # No exception details or credentials in web status; transaction
            # recovery is handled by the installer and its persistent journal.
            msg='Aggiornamento interrotto. Verifica lo stato da console prima di riprovare.'
            if 'upload_bytes' in d:
                if d['phase']=='downloading':
                    msg='Controlla lo ZIP completo e la versione. Serve accesso a GitHub o una copia locale predisposta da root.'
                with contextlib.suppress(OSError,RuntimeError):clear_upload()
            if d['phase']=='installing':
                with contextlib.suppress(Exception):
                    if admin.version(m.APP.read_bytes())==d['version']:
                        msg='Versione richiesta presente su disco; verifica servizi e timer da console. Non ripetere automaticamente.'
            save(d,'failed',msg)
        raise
    finally:
        if hold is not None:hold.cleanup()
if __name__=='__main__':
    os.umask(0o077)
    p=argparse.ArgumentParser();p.add_argument('--apply',action='store_true',required=True);p.parse_args()
    apply()
