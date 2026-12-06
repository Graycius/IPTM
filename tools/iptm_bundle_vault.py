#!/usr/bin/env python3
"""Offline encryption/decryption of an exported IPTM portable configuration.

Requires age from the OS package manager. Private identity stays on recovery
client. No network access or password arguments. Destination may be a mounted
remote filesystem, but the operator owns its authentication and retention.
"""
import argparse
import json
import os
import pathlib
import re
import secrets
import stat
import subprocess
import sys

AGE='/usr/bin/age'
MAX_PLAIN=5*1024*1024
MAX_CIPHER=8*1024*1024

def read_regular(path,limit):
    fd=os.open(path,os.O_RDONLY|os.O_NOFOLLOW|os.O_NONBLOCK|os.O_CLOEXEC)
    with os.fdopen(fd,'rb') as f:
        st=os.fstat(f.fileno())
        if not stat.S_ISREG(st.st_mode) or st.st_size>limit:raise ValueError('input not regular or too large')
        data=f.read(limit+1);after=os.fstat(f.fileno())
        if len(data)>limit or len(data)!=st.st_size or (st.st_mtime_ns,st.st_ctime_ns)!=(after.st_mtime_ns,after.st_ctime_ns):raise ValueError('input changed or too large')
        return data

def check_bundle(data):
    if not data or len(data)>MAX_PLAIN:raise ValueError('bundle size invalid')
    obj=json.loads(data)
    if not isinstance(obj,dict):raise ValueError('bundle must be a JSON object')
    # The application import planner performs the full semantic validation.
    return data

def atomic_new(path,data):
    p=pathlib.Path(path)
    if p.name in ('','.','..'):raise ValueError('invalid filename')
    parent=p.parent
    dfd=os.open(parent,os.O_RDONLY|os.O_DIRECTORY|os.O_NOFOLLOW|os.O_CLOEXEC)
    temp='.iptm-vault-'+secrets.token_hex(16)
    try:
        fd=os.open(temp,os.O_WRONLY|os.O_CREAT|os.O_EXCL|os.O_NOFOLLOW|os.O_CLOEXEC,0o600,dir_fd=dfd)
        with os.fdopen(fd,'wb') as f:
            f.write(data);f.flush();os.fsync(f.fileno())
        # Publish only if the destination does not exist. No unsafe fallback
        # on filesystems without atomic hard-link support.
        os.link(temp,p.name,src_dir_fd=dfd,dst_dir_fd=dfd,follow_symlinks=False)
        os.unlink(temp,dir_fd=dfd);temp=None
        os.fsync(dfd)
    finally:
        if temp is not None:
            try:os.unlink(temp,dir_fd=dfd)
            except FileNotFoundError:pass
        os.close(dfd)

def encrypt(source,destination,recipient,runner=subprocess.run):
    if not re.fullmatch(r'age1[023456789acdefghjklmnpqrstuvwxyz]{58}',recipient):
        raise ValueError('age X25519 public recipient required')
    plain=check_bundle(read_regular(source,MAX_PLAIN))
    result=runner([AGE,'--encrypt','--recipient',recipient],input=plain,stdout=subprocess.PIPE,stderr=subprocess.DEVNULL,timeout=30,check=True)
    cipher=result.stdout
    if not cipher.startswith(b'age-encryption.org/v1\n') or len(cipher)>MAX_CIPHER:raise ValueError('invalid age output')
    atomic_new(destination,cipher)

def decrypt(source,destination,identity,runner=subprocess.run):
    cipher=read_regular(source,MAX_CIPHER)
    if not cipher.startswith(b'age-encryption.org/v1\n'):raise ValueError('invalid age archive')
    identity=pathlib.Path(identity).absolute()
    st=identity.lstat()
    if not stat.S_ISREG(st.st_mode) or st.st_mode&0o077 or st.st_uid!=os.geteuid() or st.st_nlink!=1:raise ValueError('identity must be private and regular')
    result=runner([AGE,'--decrypt','--identity',str(identity)],input=cipher,stdout=subprocess.PIPE,stderr=subprocess.DEVNULL,timeout=30,check=True)
    atomic_new(destination,check_bundle(result.stdout))

def main():
    parser=argparse.ArgumentParser(description=__doc__)
    sp=parser.add_subparsers(dest='operation',required=True)
    for op,key in [('encrypt','recipient'),('decrypt','identity')]:
        p=sp.add_parser(op);p.add_argument('source');p.add_argument('destination');p.add_argument('--'+key,required=True)
    a=parser.parse_args()
    try:
        if a.operation=='encrypt':encrypt(a.source,a.destination,a.recipient)
        else:decrypt(a.source,a.destination,a.identity)
    except (OSError,ValueError,TypeError,subprocess.SubprocessError):
        print('IPTM vault: operation failed; verify source, keys and destination. Existing output is not overwritten.',file=sys.stderr)
        return 1
    print('IPTM vault: file created. Verify recovery separately.')
    return 0
if __name__=='__main__':sys.exit(main())
