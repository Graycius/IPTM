#!/usr/bin/env python3
"""Stream the latest completed MailGuard backup as an age-encrypted tar.

Root only; no live database access, restore, deletion or service changes.
Write stdout to a temporary file and publish it only on exit status zero.
"""
import argparse
import contextlib
import hashlib
import hmac
import io
import json
import os
from pathlib import Path
import re
import stat
import subprocess
import sys
import tarfile

ROOT = Path('/var/backups/iptm-mailguard')
MANIFEST = 'SHA256SUMS.json'
REQUIRED = {'mailguard.sqlite3', 'rspamd.rdb', 'credentials.key',
            'rspamd-password', 'admin.json', 'web.json'}
NAME = re.compile(r'[A-Za-z0-9][A-Za-z0-9_.-]{0,95}')
RECIPIENT = re.compile(r'age1[023456789acdefghjklmnpqrstuvwxyz]{58}')
DIR = os.O_DIRECTORY | os.O_RDONLY | os.O_NOFOLLOW | os.O_CLOEXEC
FILE = os.O_RDONLY | os.O_NOFOLLOW | os.O_NONBLOCK | os.O_CLOEXEC
LIMIT = 16 * 1024


class InvalidBackup(ValueError):
    pass


def require(value):
    if not value:
        raise InvalidBackup('Copia non completa, protetta o stabile')


def stamp(s):
    return (s.st_dev, s.st_ino, s.st_size, s.st_mtime_ns, s.st_ctime_ns)


def names(fd, limit):
    result = set()
    with os.scandir(fd) as entries:
        for entry in entries:
            require(len(result) < limit)
            result.add(entry.name)
    return result


def unique(pairs):
    d = dict(pairs)
    require(len(d) == len(pairs))
    return d


@contextlib.contextmanager
def backup_root():
    fd = os.open('/', DIR)
    try:
        for part in ROOT.parts[1:]:
            child = os.open(part, DIR, dir_fd=fd)
            os.close(fd)
            fd = child
            s = os.fstat(fd)
            require(s.st_uid == 0 and not s.st_mode & 0o022)
        require(not os.fstat(fd).st_mode & 0o077)
        yield fd
    finally:
        os.close(fd)


def latest(fd):
    candidates = [n for n in names(fd, 512) if re.fullmatch(r'backup-[0-9]{10,24}', n)]
    require(candidates)
    return max(candidates, key=lambda n: int(n[7:]))


def open_file(stack, fd, name, uid):
    before = os.stat(name, dir_fd=fd, follow_symlinks=False)
    require(stat.S_ISREG(before.st_mode) and before.st_uid == uid and
            before.st_nlink == 1 and not before.st_mode & 0o077)
    f = stack.enter_context(os.fdopen(os.open(name, FILE, dir_fd=fd), 'rb'))
    require(stamp(before) == stamp(os.fstat(f.fileno())))
    return f, before


class HashReader:
    def __init__(self, source):
        self.source = source
        self.digest = hashlib.sha256()

    def read(self, size):
        data = self.source.read(size)
        self.digest.update(data)
        return data


def tar_entry(name, size, mtime):
    entry = tarfile.TarInfo(name)
    entry.size = size
    entry.mtime = int(mtime)
    entry.mode = 0o600
    return entry


def archive(fd, output, uid):
    """Use only opened regular files; hash the exact bytes streamed to age."""
    with contextlib.ExitStack() as stack:
        s = os.fstat(fd)
        require(s.st_uid == uid and not s.st_mode & 0o077)
        mf, ms = open_file(stack, fd, MANIFEST, uid)
        require(0 < ms.st_size <= LIMIT)
        raw = mf.read(LIMIT + 1)
        require(len(raw) == ms.st_size)
        hashes = json.loads(raw, object_pairs_hook=unique)
        require(type(hashes) is dict and 1 <= len(hashes) <= 64 and
                REQUIRED <= hashes.keys() and MANIFEST not in hashes and
                all(NAME.fullmatch(n) and type(h) is str and
                    re.fullmatch(r'[a-f0-9]{64}', h) for n, h in hashes.items()))
        inventory = set(hashes) | {MANIFEST}
        require(names(fd, 65) == inventory)
        files = {n: open_file(stack, fd, n, uid) for n in sorted(hashes)}
        with tarfile.open(fileobj=output, mode='w|', format=tarfile.PAX_FORMAT) as tar:
            for n, (f, initial) in files.items():
                require(n not in REQUIRED or initial.st_size > 0)
                r = HashReader(f)
                tar.addfile(tar_entry(n, initial.st_size, initial.st_mtime), r)
                require(hmac.compare_digest(r.digest.hexdigest(), hashes[n]))
            tar.addfile(tar_entry(MANIFEST, len(raw), ms.st_mtime), io.BytesIO(raw))
            for n, (f, initial) in {**files, MANIFEST: (mf, ms)}.items():
                require(stamp(initial) == stamp(os.fstat(f.fileno())) ==
                        stamp(os.stat(n, dir_fd=fd, follow_symlinks=False)))
            require(names(fd, 65) == inventory)


def main():
    p = argparse.ArgumentParser(description=__doc__)
    p.add_argument('--recipient', required=True, help='Chiave pubblica age del PC di recupero')
    args = p.parse_args()
    if os.geteuid() != 0 or not RECIPIENT.fullmatch(args.recipient):
        p.error('Richiesti root e destinatario pubblico age nativo')
    os.umask(0o077)
    try:
        with backup_root() as root:
            name = latest(root)
            fd = os.open(name, DIR, dir_fd=root)
            try:
                before = os.fstat(fd)
                with subprocess.Popen(['/usr/bin/age', '--encrypt', '--recipient', args.recipient],
                                      stdin=subprocess.PIPE, stdout=sys.stdout.buffer,
                                      stderr=subprocess.DEVNULL, env={'PATH': '/usr/bin:/bin'}) as age:
                    try:
                        archive(fd, age.stdin, 0)
                        require(stamp(before) == stamp(os.stat(name, dir_fd=root, follow_symlinks=False)))
                        age.stdin.close()
                        require(age.wait(timeout=60) == 0)
                    except BaseException:
                        age.kill()
                        raise
            finally:
                os.close(fd)
    except (OSError, ValueError, tarfile.TarError, subprocess.SubprocessError):
        print('Esportazione non riuscita: scartare tutto il file parziale.', file=sys.stderr)
        return 1
    print('Copia cifrata esportata. Conservare solo se il comando termina con successo.', file=sys.stderr)
    return 0


if __name__ == '__main__':
    sys.exit(main())
