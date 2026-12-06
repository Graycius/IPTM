#!/usr/bin/python3
"""Independent, root-only software-update recovery for IPTM Native Update.
Only fixed runtime files and the installed web loader can be restored.
The immutable release directories, firewall and network are not modified.
"""
import argparse, hashlib, json, os, pathlib, re, stat, tempfile, time
P = pathlib.Path
ROOT = P('/usr/local/lib/iptables-manager')
STATE = P('/var/lib/iptm-update-recovery')
WEB = P('/var/www/iptm/iptables-manager.php')
TARGETS = [P('/usr/local/sbin/iptm-helper'), *(ROOT/n for n in ('iptm-maintenance.py','iptm-traffic-av.py','iptm-security.py','iptm-iot-warden.py','iptm-dns-bundle.py','iptm-crowdsec-audit.py')), WEB]
LIMIT=8*1024*1024

def syncdir(p):
    fd=os.open(p,os.O_RDONLY|os.O_DIRECTORY|os.O_NOFOLLOW)
    try: os.fsync(fd)
    finally: os.close(fd)

def directory(p,private=False):
    for q in reversed([p,*p.parents]):
        s=q.lstat()
        if not stat.S_ISDIR(s.st_mode) or s.st_uid or s.st_mode&0o022: raise ValueError('Directory non protetta: '+str(q))
    if private and p.stat().st_mode&0o077: raise ValueError('Directory non privata: '+str(p))

def read(p,limit=LIMIT,private=False):
    directory(p.parent)
    fd=os.open(p,os.O_RDONLY|os.O_NOFOLLOW|os.O_NONBLOCK)
    with os.fdopen(fd,'rb') as f:
        s=os.fstat(f.fileno())
        if not stat.S_ISREG(s.st_mode) or s.st_uid or s.st_nlink!=1 or s.st_mode&(0o077 if private else 0o022) or s.st_size>limit: raise ValueError('File non protetto: '+str(p))
        b=f.read(limit+1); e=os.fstat(f.fileno()); n=p.lstat()
        if len(b)!=s.st_size or (s.st_dev,s.st_ino,s.st_size,s.st_ctime_ns)!=(e.st_dev,e.st_ino,e.st_size,e.st_ctime_ns) or (n.st_dev,n.st_ino,n.st_ctime_ns)!=(s.st_dev,s.st_ino,s.st_ctime_ns): raise ValueError('File cambiato: '+str(p))
        return b,stat.S_IMODE(s.st_mode)

def write(p,b,mode=0o600,exclusive=False):
    directory(p.parent)
    fd,tmp=tempfile.mkstemp(prefix='.iptm-',dir=p.parent)
    try:
        with os.fdopen(fd,'wb') as f:
            os.fchmod(f.fileno(),mode); f.write(b); f.flush(); os.fsync(f.fileno())
        if exclusive: os.link(tmp,p,follow_symlinks=False); os.unlink(tmp)
        else: os.replace(tmp,p)
        syncdir(p.parent)
    finally:
        if os.path.lexists(tmp): os.unlink(tmp)

def digest(b): return hashlib.sha256(b).hexdigest()
def unique(pairs):
    d={}
    for k,v in pairs:
        if k in d: raise ValueError('Chiave JSON duplicata')
        d[k]=v
    return d

def stage(state,web,targets=TARGETS):
    directory(state,True)
    if web!=targets[-1] or os.path.lexists(state/'pending.json'): raise ValueError('Loader inatteso o aggiornamento pendente')
    if os.path.lexists(state/'snapshot'):
        # A previous committed/aborted transaction can leave an orphan snapshot.
        # Preserve evidence rather than deleting it or trusting old contents.
        directory(state/'snapshot',True)
        os.rename(state/'snapshot',state/('snapshot-retired-'+str(time.time_ns()))); syncdir(state)
    snap=state/'snapshot'; snap.mkdir(mode=0o700); syncdir(state)
    rows=[]
    for i,p in enumerate(targets):
        raw,mode=read(p)
        if mode not in (0o644,0o755): raise ValueError('Modalità runtime non prevista: '+str(p))
        name=f'{i:02}.bak'; write(snap/name,raw,exclusive=True)
        rows.append({'target':str(p),'present':True,'backup':name,'sha256':digest(raw),'mode':mode})
    write(state/'pending.json',json.dumps({'format':'iptm.update.v1','phase':'pending','files':rows},sort_keys=True).encode(),exclusive=True)

def pending(state,targets=TARGETS):
    directory(state,True)
    raw,_=read(state/'pending.json',limit=65536,private=True)
    doc=json.loads(raw,object_pairs_hook=unique)
    if set(doc)!={'format','phase','files'} or doc['format']!='iptm.update.v1' or doc['phase']!='pending' or not isinstance(doc['files'],list) or len(doc['files'])!=len(targets): raise ValueError('Journal non riconosciuto')
    directory(state/'snapshot',True); values=[]
    for i,(r,p) in enumerate(zip(doc['files'],targets)):
        if not isinstance(r,dict) or set(r)!={'target','present','backup','sha256','mode'} or r['target']!=str(p) or r['present'] is not True or r['backup']!=f'{i:02}.bak' or type(r['mode']) is not int or r['mode'] not in (0o644,0o755) or not isinstance(r['sha256'],str) or not re.fullmatch('[a-f0-9]{64}',r['sha256']): raise ValueError('Riga journal non valida')
        raw,_=read(state/'snapshot'/r['backup'],private=True)
        if digest(raw)!=r['sha256']: raise ValueError('Hash snapshot errato')
        directory(p.parent)
        if os.path.lexists(p): read(p) # refuse symlinks/foreign owners
        values.append((p,raw,r['mode']))
    return values

def finish(state,targets=TARGETS,recover=False):
    directory(state,True)
    if not os.path.lexists(state/'pending.json'):
        if recover: return
        raise ValueError('Nessuna transazione da confermare')
    values=pending(state,targets)
    if not recover:
        for p,_,mode in values:
            if read(p)[1]!=mode: raise ValueError('Runtime non presente o modalità inattesa: '+str(p))
    if recover:
        for p,raw,mode in values: write(p,raw,mode)
        for p,raw,mode in values:
            if read(p)!=(raw,mode): raise ValueError('Ripristino non verificato')
    (state/'pending.json').unlink(); syncdir(state)
    # After the durable commit, delete only known backup files. Orphans are
    # harmless and are preserved if cleanup is interrupted.
    snap=state/'snapshot'
    try:
        for i in range(len(targets)): (snap/f'{i:02}.bak').unlink()
        snap.rmdir(); syncdir(state)
    except OSError:
        pass  # commit/recovery already durable; never report it as failed

def main():
    ap=argparse.ArgumentParser(); ap.add_argument('command',choices=['update-recovery']); ap.add_argument('action',choices=['stage','commit','recover']); ap.add_argument('--state',type=P,required=True); ap.add_argument('--web',type=P); a=ap.parse_args()
    if os.geteuid() or a.state!=STATE: ap.error('Solo root e stato standard')
    if a.action=='stage': stage(a.state,a.web)
    else:
        if a.web is not None: ap.error('--web non previsto')
        finish(a.state,recover=a.action=='recover')
    print('ok')
if __name__=='__main__':
    try: main()
    except (OSError,ValueError,TypeError,KeyError) as e: raise SystemExit('IPTM recovery: '+str(e))
