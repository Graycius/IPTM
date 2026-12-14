#!/usr/bin/python3
"""Root-only disk-aware backup; SQLite read and serialization run without privileges."""
import hashlib,json,os,shutil,stat,subprocess,tempfile,time,resource
from pathlib import Path
ROOT=Path('/var/backups/iptm-mailguard'); CONFIG=Path('/etc/iptm-mailguard')
READER='''import sqlite3,tempfile,sys,os,shutil
with tempfile.TemporaryDirectory(dir='/var/lib/iptm-mailguard',prefix='.backup-reader-') as td:
 p=td+'/snapshot.sqlite3'; src=sqlite3.connect('file:/var/lib/iptm-mailguard/mailguard.sqlite3?mode=ro',uri=True); dst=sqlite3.connect(p); src.backup(dst,pages=128,sleep=.1); assert dst.execute('PRAGMA quick_check').fetchone()==('ok',); dst.close(); src.close()
 with open(p,'rb') as f: shutil.copyfileobj(f,sys.stdout.buffer)
'''
def main():
    os.umask(0o077); ROOT.mkdir(mode=0o700,exist_ok=True)
    st=ROOT.lstat()
    if not stat.S_ISDIR(st.st_mode) or st.st_uid or st.st_mode&0o077: raise RuntimeError('Directory backup non privata')
    # No fixed backup size cap: preserve free disk and fail safely before publishing.
    state=Path('/var/lib/iptm-mailguard'); reserve=128*1024*1024
    budget=min(shutil.disk_usage(ROOT).free-reserve,shutil.disk_usage(state).free-reserve)
    if ROOT.stat().st_dev==state.stat().st_dev: budget//=2
    if budget<=0: raise RuntimeError('Spazio insufficiente per backup')
    soft,hard=resource.getrlimit(resource.RLIMIT_FSIZE)
    resource.setrlimit(resource.RLIMIT_FSIZE,(budget if hard==resource.RLIM_INFINITY else min(budget,hard),hard))
    with tempfile.TemporaryDirectory(dir=ROOT,prefix='.stage-') as td:
        p=Path(td); dest=p/'mailguard.sqlite3'
        with dest.open('wb') as f:
            subprocess.run(['/usr/sbin/runuser','-u','iptm-mailguard','--','/usr/bin/python3','-I','-c',READER],stdout=f,check=True,timeout=900)
            f.flush(); os.fsync(f.fileno())
        for name in ('credentials.key','admin.json','web.json','web-ca.crt','web-ca.key','web.pem','web-sans.txt','lighttpd.conf','rspamd-password'):
            src=CONFIG/name
            if not src.exists(): continue
            st=src.lstat()
            if not stat.S_ISREG(st.st_mode) or st.st_uid or st.st_mode&0o022 or st.st_nlink!=1 or st.st_size>1024*1024: raise RuntimeError('Configurazione non protetta')
            with (p/name).open('wb') as f: f.write(src.read_bytes()); f.flush(); os.fsync(f.fileno())
        for path in (Path('/etc/rspamd/local.d/classifier-bayes.conf'),Path('/etc/rspamd/override.d/worker-controller.inc'),Path('/etc/rspamd/override.d/worker-normal.inc'),Path('/etc/rspamd/override.d/options.inc'),Path('/etc/rspamd/override.d/redis.conf'),Path('/etc/rspamd/override.d/spf.conf'),Path('/etc/rspamd/override.d/dmarc.conf'),Path('/etc/rspamd/lua.local.d/99-mailguard-imap.lua'),CONFIG/'bayes-per-account-v292'):
            if not path.exists(): continue
            st=path.lstat()
            if not stat.S_ISREG(st.st_mode) or st.st_uid or st.st_mode&0o022 or st.st_nlink!=1 or st.st_size>1024*1024: raise RuntimeError('Configurazione Rspamd non protetta')
            with (p/('rspamd-'+path.name)).open('wb') as f: f.write(path.read_bytes()); f.flush(); os.fsync(f.fileno())
        # Dedicated Redis snapshot, never connect to a system-wide Redis instance.
        budget=shutil.disk_usage(ROOT).free-128*1024*1024
        if budget<=0: raise RuntimeError('Spazio insufficiente per snapshot Redis')
        resource.setrlimit(resource.RLIMIT_FSIZE,(budget if hard==resource.RLIM_INFINITY else min(budget,hard),hard))
        proc=subprocess.run(['/usr/bin/redis-cli','-s','/run/iptm-rspamd-redis/redis.sock','--rdb',str(p/'rspamd.rdb')],stdout=subprocess.DEVNULL,stderr=subprocess.DEVNULL,timeout=900)
        if proc.returncode or not (p/'rspamd.rdb').is_file(): raise RuntimeError('Backup Redis fallito')
        with (p/'rspamd.rdb').open('rb') as f: os.fsync(f.fileno())
        # Verify the generated RDB with the installed Redis checker.
        subprocess.run(['/usr/bin/redis-check-rdb',str(p/'rspamd.rdb')],check=True,stdout=subprocess.DEVNULL,stderr=subprocess.DEVNULL,timeout=900)
        hashes={}
        for x in p.iterdir():
            with x.open('rb') as f: hashes[x.name]=hashlib.file_digest(f,'sha256').hexdigest()
        with (p/'SHA256SUMS.json').open('w') as f: json.dump(hashes,f,sort_keys=True); f.flush(); os.fsync(f.fileno())
        fd=os.open(p,os.O_DIRECTORY|os.O_RDONLY); os.fsync(fd); os.close(fd)
        final=ROOT/('backup-'+str(time.time_ns())); p.rename(final)
        fd=os.open(ROOT,os.O_DIRECTORY|os.O_RDONLY); os.fsync(fd); os.close(fd)
    backups=sorted([x for x in ROOT.glob('backup-*') if x.is_dir() and not x.is_symlink() and x.stat().st_uid==0 and x.stat().st_mode&0o077==0],reverse=True)
    for old in backups[7:]: shutil.rmtree(old)
    print('Backup root-only:',final)
if __name__=='__main__':
    if os.geteuid(): raise SystemExit('Root richiesto')
    main()
