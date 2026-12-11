"""Local process coordination and bounded, non-secret IPC errors."""
import contextlib, json, os, signal, subprocess, sys
from pathlib import Path
MAX_REQUEST=1024*1024
MAX_REPLY=16*1024*1024

@contextlib.contextmanager
def instance_lock(base):
    """Hold an OS-owned lock for the lifetime of the GUI; no stale PID lock."""
    base=Path(base); base.mkdir(parents=True,exist_ok=True)
    with (base/'app.lock').open('a+b') as handle:
        handle.seek(0,os.SEEK_END)
        if handle.tell()==0: handle.write(b'\0'); handle.flush()
        handle.seek(0)
        if os.name=='nt':
            import msvcrt
            try: msvcrt.locking(handle.fileno(),msvcrt.LK_NBLCK,1)
            except OSError as exc: raise RuntimeError('Universal PDF Sign è già in esecuzione.') from exc
        else:
            import fcntl
            try: fcntl.flock(handle.fileno(),fcntl.LOCK_EX|fcntl.LOCK_NB)
            except OSError as exc: raise RuntimeError('Universal PDF Sign è già in esecuzione.') from exc
        try: yield
        finally:
            handle.seek(0)
            if os.name=='nt': msvcrt.locking(handle.fileno(),msvcrt.LK_UNLCK,1)
            else: fcntl.flock(handle.fileno(),fcntl.LOCK_UN)

def read_request(stream):
    data=stream.readline(MAX_REQUEST+1)
    if len(data)>MAX_REQUEST or not data.endswith(b'\n'):
        raise ValueError('Richiesta IPC incompleta o troppo grande')
    req=json.loads(data)
    if not isinstance(req,dict) or not isinstance(req.get('command'),str):
        raise ValueError('Richiesta IPC non valida')
    return req

def error_code(exc):
    # Never serialize arbitrary exception text, paths, PINs, requests or driver output.
    return type(exc).__name__

def friendly_error(code):
    return {
        'PinIncorrect':'PIN non corretto. Nessun nuovo tentativo automatico.',
        'PinLocked':'PIN bloccato. Utilizzare la procedura ufficiale del gestore.',
        'PinExpired':'PIN scaduto. Utilizzare la procedura ufficiale del gestore.',
        'TokenNotPresent':'Token assente o rimosso.',
        'DeviceRemoved':'Dispositivo rimosso durante l’operazione.',
        'PKCS11Error':'Il middleware ha rifiutato l’operazione. Nessun nuovo tentativo automatico.',
        'PyKCS11Error':'Il middleware a 32 bit ha rifiutato l’operazione. Nessun nuovo tentativo automatico.',
        'FileExistsError':'Il file di destinazione esiste già. Nessuna sovrascrittura.',
        'PermissionError':'Accesso al file o alla cartella negato.',
        'FileNotFoundError':'File, driver o dispositivo non disponibile.',
        'PdfReadError':'PDF non leggibile o non conforme.',
        'ValueError':'Dati, documento, posizione, certificato o policy non validi.',
        'SigningError':'Firma non completata: vincoli del PDF o del dispositivo non soddisfatti.',
        'RuntimeError':'Operazione non completata dal middleware. Nessun nuovo tentativo automatico.',
        'TimeoutExpired':'Tempo scaduto. Nessun nuovo tentativo automatico.'
    }.get(code,'Operazione non completata ('+str(code)[:80]+'). Nessun nuovo tentativo automatico.')

def request(command,req,timeout=240,nested=False):
    data=json.dumps(req,ensure_ascii=True).encode()+b'\n'
    if len(data)>MAX_REQUEST: raise ValueError('Richiesta troppo grande')
    kwargs={}
    if os.name=='nt':
        kwargs['creationflags']=getattr(subprocess,'CREATE_NO_WINDOW',0)
    elif not nested: kwargs['start_new_session']=True
    with subprocess.Popen(command,stdin=subprocess.PIPE,stdout=subprocess.PIPE,stderr=subprocess.DEVNULL,**kwargs) as p:
        try:
            stdout,_=p.communicate(data,timeout=timeout)
        except subprocess.TimeoutExpired:
            if p.poll() is None:
                if os.name=='nt':
                    try:
                        exe=Path(os.environ.get('SystemRoot',r'C:\Windows'))/'System32'/'taskkill.exe'
                        subprocess.run([str(exe),'/PID',str(p.pid),'/T','/F'],stdout=subprocess.DEVNULL,stderr=subprocess.DEVNULL,timeout=8,creationflags=getattr(subprocess,'CREATE_NO_WINDOW',0))
                    except (OSError,subprocess.TimeoutExpired): pass
                elif not nested:
                    try: os.killpg(p.pid,signal.SIGKILL)
                    except ProcessLookupError: pass
                if p.poll() is None: p.kill()
            # Close read pipe instead of waiting indefinitely for a vendor descendant.
            if p.stdout: p.stdout.close()
            try: p.wait(timeout=5)
            except subprocess.TimeoutExpired: pass
            raise RuntimeError('Tempo scaduto. Controllare il dispositivo prima di riprovare.') from None
        finally:
            data=None
        if p.returncode: raise RuntimeError('Processo middleware arrestato. Nessun nuovo tentativo automatico.')
    if len(stdout)>MAX_REPLY: raise RuntimeError('Risposta middleware troppo grande')
    try: result=json.loads(stdout)
    except (ValueError,UnicodeError): raise RuntimeError('Risposta middleware non valida') from None
    if not isinstance(result,dict) or type(result.get('ok')) is not bool: raise RuntimeError('Risposta middleware non valida')
    if not result['ok']: raise RuntimeError(friendly_error(result.get('error','Unknown')))
    if 'result' not in result: raise RuntimeError('Risposta middleware incompleta')
    return result['result']

def output_plan(files,folder):
    """Reject duplicate source/output names and pre-existing destinations up front."""
    root=Path(folder).resolve(strict=True)
    if not root.is_dir(): raise ValueError('Cartella destinazione non valida')
    if not files: raise ValueError('Nessun PDF selezionato')
    seen=set(); sources=set(); plan=[]
    for source in files:
        p=Path(source).resolve(strict=True)
        if not p.is_file() or p.suffix.lower()!='.pdf': raise ValueError('Selezionare solo file PDF')
        key=str(p).casefold()
        if key in sources: raise ValueError('Documento selezionato più volte')
        sources.add(key)
        dest=root/(p.stem+'_firmato.pdf')
        key=str(dest).casefold()
        if key in seen: raise ValueError('Due documenti generano lo stesso nome di destinazione')
        seen.add(key)
        if dest.exists() or dest.is_symlink(): raise FileExistsError('Destinazione già esistente: '+str(dest))
        plan.append((str(p),str(dest)))
    if seen & sources: raise ValueError('Una destinazione coincide con un documento sorgente')
    return plan
