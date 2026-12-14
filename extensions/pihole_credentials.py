#!/usr/bin/env python3
"""Root-only local Pi-hole v6 application-password storage, not a password API.

The web panel can SAVE/DELETE/CHECK presence but cannot retrieve the secret.
A distinct root-owned key encrypts the password on disk through GnuPG AES256.
Encryption on the same host does not defend against root compromise.
"""
from __future__ import annotations
import base64, json, os, pathlib, re, secrets, shutil, stat, subprocess, sys, tempfile

from command_transport import capture, durable_replace, open_directory, read_regular, strict_json_loads

STORE = pathlib.Path('/etc/iptables-manager-secrets')
KEY = STORE/'storage.key'
SECRET = STORE/'pihole-password.gpg'
LOCK = STORE/'pihole.lock'

class SecretError(Exception): pass

def ensure_root():
    if os.geteuid()!=0:raise SecretError('Operazione riservata a root')

def ensure_store(create=False):
    ensure_root()
    if create:
        STORE.mkdir(mode=0o700, exist_ok=True)
    try:
        fd = open_directory(STORE)
    except FileNotFoundError:
        return False
    try:
        st = os.fstat(fd)
        if st.st_uid != 0 or st.st_mode & 0o077:
            raise SecretError('Archivio segreti non protetto')
    finally:
        os.close(fd)
    return True


def open_key():
    """Check and pass the same descriptor to GnuPG; never reopen the pathname."""
    dfd = open_directory(STORE)
    try:
        fd = os.open(KEY.name, os.O_RDONLY | os.O_NOFOLLOW | os.O_NONBLOCK | os.O_CLOEXEC, dir_fd=dfd)
    finally:
        os.close(dfd)
    try:
        st = os.fstat(fd)
        if (not stat.S_ISREG(st.st_mode) or st.st_uid != 0 or st.st_nlink != 1 or
                st.st_mode & 0o077 or st.st_size != 64):
            raise SecretError('Chiave di archiviazione non valida')
        key = os.read(fd, 65)
        after = os.fstat(fd)
        if not re.fullmatch(rb'[A-Za-z0-9_-]{64}', key) or (st.st_size, st.st_mtime_ns, st.st_ctime_ns) != (after.st_size, after.st_mtime_ns, after.st_ctime_ns):
            raise SecretError('Chiave di archiviazione non valida')
        os.lseek(fd, 0, os.SEEK_SET)
        return fd
    except BaseException:
        os.close(fd)
        raise


def create_key():
    try:
        fd = open_key()
    except FileNotFoundError:
        durable_replace(KEY, base64.urlsafe_b64encode(secrets.token_bytes(48)), create_only=True)
    else:
        os.close(fd)


def gpg_crypt(mode, blob):
    program = shutil.which('gpg')
    if not program:
        raise SecretError('GnuPG richiesto per archivio cifrato')
    if mode not in ('encrypt', 'decrypt'):
        raise SecretError('Operazione crittografica non valida')
    fd = open_key()
    try:
        with tempfile.TemporaryDirectory(prefix='iptm-ph-gpg-') as home:
            base = [program, '--no-options', '--homedir', home, '--no-tty', '--batch', '--yes',
                    '--pinentry-mode', 'loopback', '--passphrase-fd', str(fd)]
            if mode == 'encrypt':
                base += ['--cipher-algo', 'AES256', '--force-mdc', '--symmetric', '--output', '-']
            else:
                base += ['--decrypt', '--output', '-']
            proc = capture(base, timeout=25, input_data=blob, pass_fds=(fd,), text=False,
                           stdout_limit=8192, stderr_limit=262144)
            if proc.returncode or not 1 <= len(proc.stdout) <= 8192:
                raise SecretError('Cifratura o decrittazione fallita')
            return proc.stdout
    finally:
        os.close(fd)


def read_encrypted():
    return read_regular(SECRET, owner=0, private=True, limit=8192, parent_owners={0})


def get_password():
    ensure_root()
    try:
        if not ensure_store():
            return ''
        try:
            encrypted = read_encrypted()
        except FileNotFoundError:
            return ''
        pw = gpg_crypt('decrypt', encrypted).decode('utf-8')
    except (OSError, ValueError, subprocess.TimeoutExpired):
        raise SecretError('Credenziale Pi-hole non leggibile o non valida') from None
    if not 1 <= len(pw) <= 256 or any(c in pw for c in ('\0', '\n', '\r')):
        raise SecretError('Password memorizzata non valida')
    return pw


def status():
    ensure_root()
    if not ensure_store():
        return {'ok': True, 'stored': False}
    try:
        read_encrypted()
    except FileNotFoundError:
        return {'ok': True, 'stored': False}
    fd = open_key()
    os.close(fd)
    return {'ok': True, 'stored': True, 'updated_at': int(SECRET.lstat().st_mtime)}

def write_password(pw):
    ensure_store(create=True)
    if not isinstance(pw,str) or not (8<=len(pw)<=256) or any(c in pw for c in ('\0','\r','\n')):
        raise SecretError('Password Pi-hole non valida (8-256 caratteri, senza newline)')
    create_key()
    encrypted=gpg_crypt('encrypt',pw.encode('utf-8'))
    durable_replace(SECRET,encrypted)
    return {'ok':True,'stored':True}

def run():
    ensure_root()
    action=sys.argv[1] if len(sys.argv)==2 else ''
    if action=='status':return status()
    if action not in ('save','clear'):raise SecretError('Uso: save|clear|status')
    ensure_store(create=True)
    from command_transport import domain_lock
    with domain_lock(LOCK):
        if action=='clear':
            if SECRET.exists() or SECRET.is_symlink():
                if SECRET.lstat().st_mode & 0o077:
                    raise SecretError('Permessi file segreto non sicuri')
                from command_transport import durable_unlink
                durable_unlink(SECRET)
            return {'ok':True,'stored':False}
        raw=sys.stdin.buffer.read(2048)
        if len(raw)>2047:raise SecretError('Input password eccessivo')
        try:
            payload = strict_json_loads(raw)
        except ValueError:
            raise SecretError('Payload password non valido') from None
        if not isinstance(payload,dict) or set(payload)!={'password'}:raise SecretError('Payload non valido')
        return write_password(payload['password'])

def coordinated_main():
    from command_transport import driver_admission
    with driver_admission('pihole_credentials',sys.argv[1:]):
        return run()

def public_status(result):
    # Explicit output allowlist; never forward secrets or arbitrary fields.
    if type(result) is not dict or result.get('ok') is not True or type(result.get('stored')) is not bool:
        raise SecretError('Risposta credenziali non valida')
    # Reconstruct only public constants, not values obtained from a secret.
    safe = {'ok': True, 'stored': True} if result['stored'] is True else {'ok': True, 'stored': False}
    if safe['stored'] and type(result.get('updated_at')) is int and result['updated_at'] >= 0:
        safe['updated_at'] = result['updated_at']
    return safe

def coordinated_status():
    # Keep the read-only public metadata path independent of secret input,
    # encryption, decryption and the save/clear dispatcher.
    from command_transport import driver_admission
    with driver_admission('pihole_credentials',['status']):
        return status()


def cli(action):
    if action == 'status':
        print(json.dumps(public_status(coordinated_status())))
    elif action == 'save':
        coordinated_main()
        print('{"ok":true,"stored":true}')
    elif action == 'clear':
        coordinated_main()
        print('{"ok":true,"stored":false}')
    else:
        raise SecretError('Azione non valida')


if __name__=='__main__':
    try:
        cli(sys.argv[1] if len(sys.argv)==2 else '')
    except (SecretError,ValueError,OSError,subprocess.TimeoutExpired):
        # No exception text or process output in the public response.
        print(json.dumps({'ok':False,'error':'Operazione credenziali Pi-hole non completata'}));sys.exit(1)
