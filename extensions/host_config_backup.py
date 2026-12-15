#!/usr/bin/env python3
"""Explicit encrypted backup of selected host configuration files, not a disk image.
Root-only create; inspect decrypted bytes on a trusted recovery client. Never restore.
"""
from __future__ import annotations
import base64, hashlib, json, os, re, secrets, stat, sys, time
from pathlib import Path
from command_transport import capture, durable_replace, open_directory, strict_json_loads
from portable_backup import protected_read, snapshot, same_object

ALLOWLIST=(
    'etc/iptables-manager.web.json','etc/iptables-manager.conf',
    'etc/iptables/rules.v4','etc/iptables/rules.v6',
    'etc/apache2/sites-available/iptm.conf','etc/sudoers.d/iptm',
    'etc/wireguard/wg0.conf','etc/pihole/pihole.toml',
    'etc/unbound/unbound.conf.d/iptm-local-recursive.conf',
    'etc/unbound/unbound.conf.d/iptm-dnscrypt-forward.conf',
    'etc/dnscrypt-proxy/dnscrypt-proxy.toml',
    'etc/crowdsec/config.yaml','etc/crowdsec/bouncers/crowdsec-firewall-bouncer.yaml',
    'etc/suricata/suricata.yaml','etc/keepalived/keepalived.conf',
    'etc/iptm-portable-backup.json','etc/iptm-observer-recovery.json',
)
LEGACY_ALLOWLIST=ALLOWLIST
ADVISOR_CONFIG='var/lib/iptm-advisor/config.json'
ALLOWLIST=LEGACY_ALLOWLIST+(ADVISOR_CONFIG,)
MAX_FILE=1024*1024; MAX_RAW=6*1024*1024; MAX_DOC=12*1024*1024; MAX_CIPHER=14*1024*1024
OUT=Path('/var/lib/iptm/host-backups')
FORMAT='iptm.host-config.v1'

def sha(raw):return hashlib.sha256(raw).hexdigest()

def scan(root=Path('/')):
    records={};total=0
    for name in ALLOWLIST:
        p=root/name
        try:
            before=p.lstat()
            if not stat.S_ISREG(before.st_mode) or before.st_uid!=0 or before.st_nlink!=1 or before.st_mode&0o7022:
                raise ValueError('unsafe file')
            raw=protected_read(p,0,MAX_FILE,{0},private=(name==ADVISOR_CONFIG))
            if name==ADVISOR_CONFIG:
                from operator_insights import aconfig
                parsed=strict_json_loads(raw)
                if not isinstance(parsed,dict):raise ValueError('invalid advisor config')
                aconfig(parsed)
            if not same_object(before,p.lstat()):raise ValueError('changed file')
            total+=len(raw)
            if total>MAX_RAW:raise OverflowError('configuration size')
            records[name]={'status':'included','mode':stat.S_IMODE(before.st_mode),'gid':before.st_gid,'size':len(raw),'sha256':sha(raw),'base64':base64.b64encode(raw).decode('ascii')}
        except FileNotFoundError:records[name]={'status':'missing'}
        except (OSError,ValueError):records[name]={'status':'refused'}
    return records

def build(version,root=Path('/'),portable=None):
    if not re.fullmatch(r'\d+\.\d+\.\d+(?:\.\d+)?',version):raise ValueError('version')
    # The portable capture takes the web request lock. This does not quiesce
    # other administrators or daemons; two equal reads are not a global transaction.
    portable=portable or (lambda:snapshot(version))
    before=scan(root);bundle=portable();after=scan(root)
    if before!=after:raise ValueError('host configuration changed')
    if not any(r['status']=='included' for r in after.values()):raise ValueError('no host configuration')
    doc={'format':FORMAT,'version':version,'created':int(time.time()),'files':after,'portable':{'sha256':sha(bundle),'base64':base64.b64encode(bundle).decode('ascii')}}
    raw=json.dumps(doc,ensure_ascii=True,allow_nan=False,separators=(',',':'),sort_keys=True).encode()
    inspect(raw)
    return raw

def decode(v,limit):
    if not isinstance(v,str) or len(v)>4*((limit+2)//3):raise ValueError('encoded limit')
    raw=base64.b64decode(v,validate=True)
    if len(raw)>limit or base64.b64encode(raw).decode('ascii')!=v:raise ValueError('encoding')
    return raw

def inspect(raw):
    if not isinstance(raw,bytes) or not 1<=len(raw)<=MAX_DOC:raise ValueError('document limit')
    d=strict_json_loads(raw)
    if not isinstance(d,dict) or set(d)!={'format','version','created','files','portable'} or d['format']!=FORMAT or not isinstance(d['version'],str) or not re.fullmatch(r'\d+\.\d+\.\d+(?:\.\d+)?',d['version']) or type(d['created']) is not int or d['created']<=0:raise ValueError('manifest')
    files=d['files'];p=d['portable']
    if not isinstance(files,dict) or set(files) not in (set(ALLOWLIST),set(LEGACY_ALLOWLIST)) or not isinstance(p,dict) or set(p)!={'sha256','base64'}:raise ValueError('inventory')
    portable=decode(p['base64'],5*1024*1024)
    if sha(portable)!=p['sha256']:raise ValueError('portable digest')
    bundle=strict_json_loads(portable)
    if not isinstance(bundle,dict) or bundle.get('format')!='iptm.config.v2' or bundle.get('version')!=d['version']:raise ValueError('portable format or version')
    result=[];total=0
    for name in ALLOWLIST:
        if name not in files:continue
        row=files[name]
        if not isinstance(row,dict):raise ValueError('file record')
        if row.get('status') in ('missing','refused') and set(row)=={'status'}:
            result.append({'path':'/'+name,'status':row['status']});continue
        if set(row)!={'status','mode','gid','size','sha256','base64'} or row['status']!='included' or type(row['mode']) is not int or not 0<=row['mode']<=0o777 or row['mode']&0o022 or type(row['gid']) is not int or not 0<=row['gid']<=4294967294 or type(row['size']) is not int or not 1<=row['size']<=MAX_FILE:raise ValueError('file metadata')
        data=decode(row['base64'],MAX_FILE);total+=len(data)
        if name==ADVISOR_CONFIG:
            from operator_insights import aconfig
            cfg=strict_json_loads(data)
            if row['mode']&0o077 or not isinstance(cfg,dict):raise ValueError('invalid advisor config')
            aconfig(cfg)
        if len(data)!=row['size'] or sha(data)!=row['sha256'] or total>MAX_RAW:raise ValueError('file digest or size')
        result.append({'path':'/'+name,**{k:row[k] for k in ('status','mode','gid','size','sha256')}})
    if not total:raise ValueError('empty inventory')
    return {'format':FORMAT,'version':d['version'],'created':d['created'],'files':result,'portable_sha256':sha(portable),'restore':'manual_review_only','complete_host_image':False}

def encrypt(raw,recipient):
    if not isinstance(recipient,str) or not re.fullmatch(r'age1[023456789acdefghjklmnpqrstuvwxyz]{58}',recipient):raise ValueError('public recipient')
    p=capture(['/usr/bin/age','--encrypt','--recipient',recipient],timeout=45,input_data=raw,input_limit=MAX_DOC,stdout_limit=MAX_CIPHER,stderr_limit=8192,text=False)
    if p.returncode or not p.stdout.startswith(b'age-encryption.org/v1\n'):raise ValueError('age encryption')
    return p.stdout

def publish(cipher,out=OUT):
    for p in (out.parent,*out.parent.parents):
        fd=open_directory(p)
        try:
            st=os.fstat(fd)
            if st.st_uid!=0 or st.st_mode&0o022:raise ValueError('output ancestor')
        finally:os.close(fd)
    try:out.mkdir(mode=0o700)
    except FileExistsError:pass
    fd=open_directory(out)
    try:
        st=os.fstat(fd)
        if st.st_uid!=0 or st.st_mode&0o077:raise ValueError('output directory')
    finally:os.close(fd)
    path=out/('iptm-host-'+time.strftime('%Y%m%dT%H%M%SZ',time.gmtime())+'-'+secrets.token_hex(8)+'.age')
    durable_replace(path,cipher,create_only=True)
    if protected_read(path,0,MAX_CIPHER,{0},private=True)!=cipher:raise ValueError('cipher readback')
    return path

def main():
    args=sys.argv[1:]
    try:
        if args==['inspect']:
            print(json.dumps(inspect(sys.stdin.buffer.read(MAX_DOC+1)),ensure_ascii=False,indent=2));return 0
        if len(args)!=2 or args[0]!='create' or os.geteuid()!=0:return 2
        version=Path(__file__).resolve().parent.parent.name
        # No web entry point, automatic restore, or default scheduling.
        if not re.fullmatch(r'\d+\.\d+\.\d+(?:\.\d+)?',version):raise ValueError('release path')
        with open('/usr/local/sbin/iptm-helper','rb') as f:header=f.read(512)
        if not re.search(rb'^# iptm-helper v'+re.escape(version.encode())+rb'\s',header,re.M):raise ValueError('inactive release')
        print(publish(encrypt(build(version),args[1])));return 0
    except (OSError,ValueError,TypeError,RuntimeError,OverflowError) as e:
        print('Host configuration backup refused: '+type(e).__name__,file=sys.stderr);return 1
if __name__=='__main__':sys.exit(main())
