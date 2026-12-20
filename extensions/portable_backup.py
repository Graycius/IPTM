#!/usr/bin/env python3
"""Opt-in root-owned daily encrypted portable backup onto a verified mount.
No remote credential storage or plaintext on disk. Optional conservative retention.
"""
from __future__ import annotations
import fcntl
import hashlib
import json
import os
from pathlib import Path
import re
import secrets
import stat
import subprocess
import sys
import time
from command_transport import capture, open_directory, read_regular, strict_json_loads

CONFIG=Path('/etc/iptm-portable-backup.json')
WEB=Path('/etc/iptables-manager.web.json')
MOUNT=Path('/mnt/iptm-backup')
DATA_DEFAULT='/var/lib/iptables-manager'
RULES_DEFAULT='/etc/iptables/rules.v4'
MAX=5*1024*1024
MAX_CIPHER=8*1024*1024
REMOTE_FS={'nfs','nfs4','cifs','smb3','fuse.sshfs'}
NAME=re.compile(r'iptm-portable-\d{8}T\d{6}Z-[a-f0-9]{16}\.age\Z')
# PHP canonical JSON, exactly the encoding checked by iptm_import_plan.
# The program is a fixed literal; configuration is data on stdin only.
ENCODER=r"""
try{
    $d=json_decode(stream_get_contents(STDIN),true,64,JSON_THROW_ON_ERROR);
    if(!is_array($d)||!is_array($d['settings']??null)||!is_string($d['draft_rules']??null)||!is_string($d['draft6_rules']??null)||!is_string($d['version']??null))throw new RuntimeException();
    $blocked='/(password|passwd|secret|private|api[_-]?key|^api_token$|^token$|^tg_token$|^tg_chat$|webhook|totp|virustotal|abuseipdb|greynoise|^otx$|urlscan|authorization)/i';
    $clean=function($v)use(&$clean,$blocked){
        if(is_string($v)&&preg_match('~^[a-z][a-z0-9+.-]*://[^/\s]*@~i',$v))return '';
        if(!is_array($v))return $v;
        $o=[];foreach($v as $k=>$x)if(!is_string($k)||!preg_match($blocked,$k))$o[$k]=$clean($x);
        return $o;
    };
    $p=['settings'=>$clean($d['settings']),'draft_rules'=>$d['draft_rules'],'draft6_rules'=>$d['draft6_rules']];
    $flags=JSON_UNESCAPED_SLASHES|JSON_UNESCAPED_UNICODE|JSON_THROW_ON_ERROR;
    $raw=json_encode($p,$flags);
    echo json_encode(['format'=>'iptm.config.v2','version'=>$d['version'],'created'=>gmdate('c'),'sha256'=>hash('sha256',$raw),'payload'=>$p,'notice'=>'Portable encrypted backup; users, sessions, daemon files and credentials not intentionally exported. No live rules applied.'],$flags);
}catch(Throwable $e){exit(2);}
"""

def config(raw):
    d=strict_json_loads(raw)
    if not isinstance(d,dict) or set(d) not in ({'recipient','mount_source'},{'recipient','mount_source','retain_count','min_age_days'}):
        raise ValueError('backup configuration')
    if not isinstance(d['recipient'],str) or not re.fullmatch(r'age1[023456789acdefghjklmnpqrstuvwxyz]{58}',d['recipient']):
        raise ValueError('age public recipient required')
    source=d['mount_source']
    if not isinstance(source,str) or not 1<=len(source)<=250 or not re.fullmatch(r'[A-Za-z0-9_.:/@%+-]+',source):
        raise ValueError('invalid mount source')
    if 'retain_count' in d and (type(d['retain_count']) is not int or not 7<=d['retain_count']<=365 or type(d['min_age_days']) is not int or not 1<=d['min_age_days']<=365):
        raise ValueError('invalid retention limits')
    return d

def mount_record(raw, mount, source):
    if not isinstance(raw,str) or len(raw)>1024*1024:raise ValueError('mount inventory')
    hits=[]
    for line in raw.splitlines():
        left,sep,right=line.partition(' - ')
        if not sep:raise ValueError('mountinfo malformed')
        l=left.split();r=right.split()
        if len(l)<6 or len(r)<3:raise ValueError('mountinfo malformed')
        if l[4]==str(mount):
            hits.append((l[0],r[0],r[1],l[5].split(',')))
    if len(hits)!=1 or hits[0][1] not in REMOTE_FS or hits[0][2]!=source or 'rw' not in hits[0][3]:
        raise ValueError('remote mount missing, changed or read-only')
    return hits[0][0]

def fd_mount(fd):
    raw=Path('/proc/self/fdinfo',str(fd)).read_text()
    m=re.search(r'(?m)^mnt_id:\s+(\d+)$',raw)
    if not m:raise ValueError('mount identity unavailable')
    return m[1]

def mount_id(source):
    with open('/proc/self/mountinfo','rb') as f:raw=f.read(1024*1024+1)
    return mount_record(raw.decode('ascii'),MOUNT,source)

def safe_path(v):
    if not isinstance(v,str) or not re.fullmatch(r'/[A-Za-z0-9._/-]{1,200}',v) or '..' in Path(v).parts:
        raise ValueError('invalid data path')
    return Path(v)

def protected_read(path,owner,limit,parents,private=False):
    # read_regular's parent_owners option requires a private (0700) parent.
    # /etc is legitimately 0755. Check every ancestor for ownership and lack
    # of group/other writes; the actual read still rejects symlinks.
    for p in (path.parent,*path.parent.parents):
        fd=open_directory(p)
        try:
            st=os.fstat(fd)
            if st.st_uid not in parents or st.st_mode&0o022:
                raise ValueError('unprotected backup source directory')
        finally:os.close(fd)
    return read_regular(path,owner=owner,private=private,limit=limit,allow_empty=False)

def optional_read(path,owner,limit,parents):
    try:return protected_read(path,owner,limit,parents)
    except FileNotFoundError:return None

def existing_request_gate(data,uid):
    # Do NOT create or chown a web-owned sidecar as root.
    dfd=open_directory(data)
    fd=None
    try:
        st=os.fstat(dfd)
        if st.st_uid!=uid or st.st_mode&0o077:raise ValueError('unprotected web directory')
        fd=os.open('request-transaction.lock',os.O_RDONLY|os.O_NOFOLLOW|os.O_NONBLOCK|os.O_CLOEXEC,dir_fd=dfd)
        def check():
            st=os.fstat(fd);current=os.stat('request-transaction.lock',dir_fd=dfd,follow_symlinks=False)
            if not stat.S_ISREG(st.st_mode) or st.st_uid!=uid or st.st_nlink!=1 or st.st_mode&0o077 or (st.st_dev,st.st_ino)!=(current.st_dev,current.st_ino):
                raise ValueError('unprotected request lock')
        check();fcntl.flock(fd,fcntl.LOCK_SH|fcntl.LOCK_NB);check()
        result,fd=fd,None
        return result
    finally:
        if fd is not None:os.close(fd)
        os.close(dfd)

def snapshot(version):
    import pwd
    uid=pwd.getpwnam('iptm-web' if Path('/etc/iptm-lighttpd/lighttpd.conf').is_file() else 'www-data').pw_uid
    cfg=optional_read(WEB,0,65536,{0})
    wc=strict_json_loads(cfg) if cfg is not None else {}
    if not isinstance(wc,dict):raise ValueError('web config')
    data=safe_path(wc.get('DATA_DIR',DATA_DEFAULT));rules=safe_path(wc.get('RULES_FILE',RULES_DEFAULT))
    # Do not silently export a half-written configuration transaction.
    def pending():
        for path in (data/'pending.json',data/'configuration-stage.journal',Path('/var/lib/iptm-update-recovery/pending.json')):
            if os.path.lexists(path):raise ValueError('transaction pending')
    def read_all():
        pending()
        settings=optional_read(data/'settings.json',uid,2*1024*1024,{0,uid})
        if settings is None:raise ValueError('settings not saved')
        v4=optional_read(data/'draft.rules',uid,3*1024*1024,{0,uid})
        if v4 is None:v4=protected_read(rules,0,3*1024*1024,{0})
        v6=optional_read(data/'draft6.rules',uid,2*1024*1024,{0,uid})
        if v6 is None:v6=optional_read(Path('/etc/iptables/rules.v6'),0,2*1024*1024,{0})
        if v6 is None:v6=b''
        pending()
        return settings,v4,v6
    gate=existing_request_gate(data,uid)
    try:
        first=read_all()
        if first!=read_all():raise ValueError('configuration changed during snapshot')
        if optional_read(WEB,0,65536,{0})!=cfg:raise ValueError('web config changed')
    finally:os.close(gate)
    settings=strict_json_loads(first[0])
    if not isinstance(settings,dict):raise ValueError('invalid settings')
    if not first[1].strip() or b'COMMIT' not in first[1]:raise ValueError('invalid IPv4 snapshot')
    if first[2] and b'COMMIT' not in first[2]:raise ValueError('invalid IPv6 snapshot')
    # Preserve the snapshot as data; only the real importer may validate/apply policy.
    inp=json.dumps({'version':version,'settings':settings,'draft_rules':first[1].decode('utf-8'),'draft6_rules':first[2].decode('utf-8')},ensure_ascii=False,allow_nan=False,separators=(',',':')).encode()
    if len(inp)>MAX:raise ValueError('portable data too large')
    p=capture(['/usr/bin/php','-n','-r',ENCODER],timeout=10,input_data=inp,input_limit=MAX,stdout_limit=MAX,stderr_limit=4096,text=False)
    if p.returncode or not p.stdout:raise ValueError('portable encoding failed')
    result=strict_json_loads(p.stdout)
    if not isinstance(result,dict) or result.get('format')!='iptm.config.v2':raise ValueError('portable encoding invalid')
    return p.stdout

def encrypt(raw,recipient):
    p=capture(['/usr/bin/age','--encrypt','--recipient',recipient],timeout=25,input_data=raw,input_limit=MAX,stdout_limit=MAX_CIPHER,stderr_limit=8192,text=False)
    if p.returncode or not p.stdout.startswith(b'age-encryption.org/v1\n'):raise ValueError('age encryption failed')
    return p.stdout

def publish(fd,source,cipher,expected,retention=False):
    if fd_mount(fd)!=expected or mount_id(source)!=expected:raise ValueError('remote mount changed')
    # Limit growth without automatically deleting any remote backup.
    count=0;scanned=0
    with os.scandir(fd) as entries:
        for e in entries:
            scanned+=1
            if scanned>4096:raise ValueError('remote directory scan limit')
            if NAME.fullmatch(e.name):
                count+=1
                if count>=365+int(retention):raise ValueError('remote retention limit')
    tag=secrets.token_hex(8)
    name=time.strftime('iptm-portable-%Y%m%dT%H%M%SZ-',time.gmtime())+tag+'.age'
    tmp='.iptm-backup-'+tag
    f=os.open(tmp,os.O_WRONLY|os.O_CREAT|os.O_EXCL|os.O_NOFOLLOW|os.O_CLOEXEC,0o600,dir_fd=fd)
    try:
        with os.fdopen(f,'wb') as stream:
            stream.write(cipher);stream.flush();os.fsync(stream.fileno())
        if fd_mount(fd)!=expected or mount_id(source)!=expected:raise ValueError('remote mount changed')
        # No overwrite; a target lacking hardlink/fsync support fails safely.
        os.link(tmp,name,src_dir_fd=fd,dst_dir_fd=fd,follow_symlinks=False)
        os.unlink(tmp,dir_fd=fd)
        os.fsync(fd)
        return name
    finally:
        try:os.unlink(tmp,dir_fd=fd)
        except FileNotFoundError:pass

def archive_meta(fd,name):
    """Only normal, private, single-link age objects on this mount."""
    if not NAME.fullmatch(name): raise ValueError('unexpected archive name')
    f=os.open(name,os.O_RDONLY|os.O_NOFOLLOW|os.O_NONBLOCK|os.O_CLOEXEC,dir_fd=fd)
    try:
        st=os.fstat(f)
        if not stat.S_ISREG(st.st_mode) or st.st_uid!=0 or st.st_nlink!=1 or st.st_mode&0o077 or not 32<=st.st_size<=MAX_CIPHER:
            raise ValueError('unprotected archive')
        if not os.read(f,22).startswith(b'age-encryption.org/v1\n'): raise ValueError('not an age archive')
        return st
    finally: os.close(f)

def same_object(a,b):
    return (a.st_dev,a.st_ino,a.st_size,a.st_mtime_ns,a.st_ctime_ns,a.st_mode,a.st_uid,a.st_nlink)==(b.st_dev,b.st_ino,b.st_size,b.st_mtime_ns,b.st_ctime_ns,b.st_mode,b.st_uid,b.st_nlink)

def verify_cipher(fd,name,cipher):
    st=archive_meta(fd,name)
    f=os.open(name,os.O_RDONLY|os.O_NOFOLLOW|os.O_NONBLOCK|os.O_CLOEXEC,dir_fd=fd)
    try:
        if not same_object(st,os.fstat(f)): raise ValueError('archive replaced')
        with os.fdopen(f,'rb',closefd=False) as stream: raw=stream.read(MAX_CIPHER+1)
        if not same_object(st,os.fstat(f)) or raw!=cipher: raise ValueError('published ciphertext differs')
    finally: os.close(f)
    return st

def prune_verified(fd,source,expected,new,cipher,retain_count,min_age_days,now=None):
    """Opt-in retention, only after read-back of a new object; never certify decryptability.
    Caller must hold a directory lock and own a dedicated, sole-writer mount.
    """
    import datetime
    if type(retain_count) is not int or not 7<=retain_count<=365 or type(min_age_days) is not int or not 1<=min_age_days<=365: raise ValueError('retention policy')
    st=os.fstat(fd)
    if st.st_uid!=0 or st.st_mode&0o077 or not stat.S_ISDIR(st.st_mode): raise ValueError('retention requires private root-owned mount')
    if fd_mount(fd)!=expected or mount_id(source)!=expected: raise ValueError('remote mount changed')
    newest=verify_cipher(fd,new,cipher)
    now=time.time() if now is None else now
    candidates=[]
    with os.scandir(fd) as entries:
        for i,e in enumerate(entries):
            if i>=4096: raise ValueError('remote directory scan limit')
            if not NAME.fullmatch(e.name): continue
            meta=archive_meta(fd,e.name)
            if meta.st_dev!=newest.st_dev: raise ValueError('archive device changed')
            dt=datetime.datetime.strptime(e.name[14:30],'%Y%m%dT%H%M%SZ').replace(tzinfo=datetime.timezone.utc).timestamp()
            if dt>now+300 or meta.st_mtime>now+300: raise ValueError('future backup timestamp')
            candidates.append((dt,e.name,meta))
    if len(candidates)>366 or new not in {x[1] for x in candidates}: raise ValueError('unexpected retention inventory')
    candidates.sort(key=lambda x:(x[0],x[1]),reverse=True)
    cutoff=now-min_age_days*86400
    # Keep both the newest N names and the newly published file, regardless of timestamp order.
    victims=[(name,meta) for dt,name,meta in candidates[retain_count:] if name!=new and dt<cutoff and meta.st_mtime<cutoff]
    for name,meta in victims:
        if fd_mount(fd)!=expected or mount_id(source)!=expected: raise ValueError('remote mount changed')
        if not same_object(newest,os.stat(new,dir_fd=fd,follow_symlinks=False)) or not same_object(meta,os.stat(name,dir_fd=fd,follow_symlinks=False)): raise ValueError('archive changed')
        os.unlink(name,dir_fd=fd)
        os.fsync(fd)
    return len(victims)


def main():
    if os.geteuid()!=0 or len(sys.argv)!=1:return 2
    version=Path(__file__).resolve().parent.parent.name
    if not re.fullmatch(r'\d+\.\d+\.\d+(?:\.\d+)?',version):return 2
    with open('/usr/local/sbin/iptm-helper','rb') as f:header=f.read(512)
    if not re.search(rb'^# iptm-helper v'+re.escape(version.encode())+rb'\s',header,re.M):return 0
    try:
        c=config(protected_read(CONFIG,0,4096,{0},private=True))
        mid=mount_id(c['mount_source'])
        fd=open_directory(MOUNT)
        try:
            if fd_mount(fd)!=mid:raise ValueError('remote mount changed')
            retention='retain_count' in c
            if retention:
                st=os.fstat(fd)
                if st.st_uid!=0 or st.st_mode&0o077:raise ValueError('retention requires private root-owned mount')
                fcntl.flock(fd,fcntl.LOCK_EX|fcntl.LOCK_NB)
            cipher=encrypt(snapshot(version),c['recipient'])
            name=publish(fd,c['mount_source'],cipher,mid,retention)
            if retention:
                removed=prune_verified(fd,c['mount_source'],mid,name,cipher,c['retain_count'],c['min_age_days'])
                print('IPTM retention removed '+str(removed)+' old encrypted archives; decryptability not tested.')
        finally:os.close(fd)
        print('IPTM encrypted portable backup created: '+name)
        return 0
    except (OSError,ValueError,TypeError,RuntimeError,subprocess.SubprocessError) as e:
        print('IPTM portable backup failed: '+type(e).__name__+'; no plaintext written. Verify mount, settings and age.',file=sys.stderr)
        return 1
if __name__=='__main__':sys.exit(main())
