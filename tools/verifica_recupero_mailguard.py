#!/usr/bin/python3 -IB
"""Collaudo locale di una copia programmata MailGuard (Debian 13, systemd).

Il sistema in uso e la cartella di backup vengono aperti solo in lettura.
Le due prove sui dati usano unita' transitorie senza rete con utente
dinamico e file privati temporanei. Non si caricano dati nei servizi.
Non si inviano risultati e non si espongono contenuti, hash o percorsi.
Un esito positivo non prova il recupero del server o delle caselle.
"""
import contextlib
import hashlib
import hmac
import json
import os
from pathlib import Path
import re
import stat
import subprocess
import sys
import time

MIB = 1024**2
BACKUPS = Path('/var/backups/iptm-mailguard')
CONFIG = Path('/etc/iptm-mailguard')
HOST = Path('/var/lib/iptm/host-backups')
ADMIN = Path('/usr/local/lib/iptm-mailguard-backup')
UPDATE = Path('/var/lib/iptm-mailguard-update')
STATE = Path('/var/lib/iptm-mailguard')
UNIT = 'iptm-mailguard-update.service'
DROP = Path('systemd/system') / (UNIT + '.d') / '93-iptm-genietto-prova.conf'
RULE = Path('/etc/tmpfiles.d/iptm-genietto-retention.conf')
MANIFEST = 'SHA256SUMS.json'
DB = 'mailguard.sqlite3'
RDB = 'rspamd.rdb'
CONFIG_FILES = ('credentials.key', 'rspamd-password', 'admin.json', 'web.json')
ENV = {'PATH': '/usr/sbin:/usr/bin:/sbin:/bin', 'LANG': 'C.UTF-8'}
DIRFLAGS = os.O_DIRECTORY | os.O_CLOEXEC | os.O_RDONLY | os.O_NOFOLLOW
FLAGS = os.O_CLOEXEC | os.O_RDONLY | os.O_NOFOLLOW | os.O_NONBLOCK
NOT_CHECKED = 'non verificato'


class Stop(Exception):
    """Only fixed messages, never operating-system or database errors."""


def need(ok, reason):
    if not ok:
        raise Stop(reason)


@contextlib.contextmanager
def directory(path, private=True):
    # No symlink in any component. The only variable component is a validated
    # name under the pinned, root-only backup directory.
    fd = os.open('/', DIRFLAGS)
    try:
        for part in path.parts[1:]:
            new = os.open(part, DIRFLAGS, dir_fd=fd)
            os.close(fd)
            fd = new
            s = os.fstat(fd)
            need(s.st_uid == 0 and not s.st_mode & 0o022, 'percorso non protetto')
        if private:
            need(not os.fstat(fd).st_mode & 0o077, 'directory non privata')
        yield fd
    finally:
        os.close(fd)


def mark(s):
    return s.st_dev, s.st_ino, s.st_size, s.st_ctime_ns, s.st_mtime_ns


def at(fd, name):
    return os.stat(name, dir_fd=fd, follow_symlinks=False)


def checked_file(stack, fd, name, limit, private=True):
    def protected(s):
        return (stat.S_ISREG(s.st_mode) and s.st_nlink == 1 and s.st_uid == 0
                and not s.st_mode & (0o077 if private else 0o027)
                and s.st_size <= limit)
    before = at(fd, name)
    need(protected(before), 'file non regolare, troppo grande o permessi inattesi')
    f = stack.enter_context(os.fdopen(os.open(name, FLAGS, dir_fd=fd), 'rb', buffering=0))
    opened = os.fstat(f.fileno())
    need(protected(opened) and mark(before) == mark(opened), 'file cambiato in apertura')
    return f, mark(opened)


def unique(items):
    result = dict(items)
    need(len(result) == len(items), 'manifest con nomi duplicati')
    return result


def entries(fd, limit=128):
    names = set()
    with os.scandir(fd) as data:
        for item in data:
            need(len(names) < limit, 'inventario troppo grande')
            names.add(item.name)
    return names


def latest(fd):
    found = []
    for name in entries(fd, 512):
        if name.startswith('backup-'):
            need(re.fullmatch(r'backup-[0-9]{10,24}', name), 'nome copia inatteso')
            found.append((int(name[7:]), name))
        need(not name.startswith('.stage-'), 'copia in preparazione o incompleta')
    need(found, 'nessuna copia programmata')
    return max(found)[1]


def available():
    with open('/proc/meminfo', 'rb') as f:
        for row in f:
            if row.startswith(b'MemAvailable:'):
                return int(row.split()[1]) // 1024
    return 0


def stable(fd, files):
    need(entries(fd) == set(files), 'inventario cambiato durante la prova')
    for name, (f, initial) in files.items():
        need(mark(at(fd, name)) == mark(os.fstat(f.fileno())) == initial,
             'copia cambiata durante la prova')


def verify_config(digests):
    same = {}
    with directory(CONFIG, private=False) as fd, contextlib.ExitStack() as stack:
        for name in CONFIG_FILES:
            f, before = checked_file(stack, fd, name, MIB, private=False)
            need(before[2] > 0, 'configurazione vuota')
            same[name] = hmac.compare_digest(hashlib.file_digest(f, 'sha256').hexdigest(),
                                             digests[name])
            need(mark(at(fd, name)) == before, 'configurazione cambiata')
    return {'chiave_credenziali': same['credentials.key'], 'password_rspamd': same['rspamd-password'],
            'admin_e_web': same['admin.json'] and same['web.json']}


# The subprocess sees only one verified read-only snapshot descriptor on stdin.
# Never pass credentials, file names from the manifest or user-supplied SQL.
CHILD = r"""
import contextlib, json, os, shutil, sqlite3, subprocess, sys, tempfile
from pathlib import Path
def run():
    kind, length = sys.argv[1:]
    length = int(length)
    if os.getuid() == 0 or os.geteuid() == 0 or not 1 <= length <= 512*1024**2:
        return 'isolamento non confermato'
    if not os.statvfs('/usr').f_flag & os.ST_RDONLY:
        return 'isolamento non confermato'
    os.umask(0o077)
    with tempfile.TemporaryDirectory(dir='/var/tmp', prefix='.mg-prova-') as td:
        os.chdir(td)
        if shutil.disk_usage('.').free < (2 if kind == 'sqlite' else 1)*length + 128*1024**2:
            return 'spazio temporaneo insufficiente'
        path = Path(td)/'copia'
        with path.open('xb') as f:
            todo = length
            while todo:
                data = sys.stdin.buffer.read(min(256*1024, todo))
                if not data:
                    return 'copia incompleta'
                f.write(data)
                todo -= len(data)
            if sys.stdin.buffer.read(1):
                return 'copia cambiata'
        if kind == 'redis':
            if not os.path.isfile('/usr/bin/redis-check-rdb'):
                return 'strumento Redis assente'
            r = subprocess.run(['/usr/bin/redis-check-rdb', str(path)],
                stdin=subprocess.DEVNULL, stdout=subprocess.DEVNULL,
                stderr=subprocess.DEVNULL, timeout=70, env={'PATH':'/usr/bin:/bin'})
            return 'ok' if r.returncode == 0 else 'verifica RDB fallita'
        if kind != 'sqlite':
            return 'tipo inatteso'
        def prepare(c):
            c.execute('PRAGMA trusted_schema=OFF')
            c.execute('PRAGMA cache_size=-2048')
            c.execute('PRAGMA mmap_size=0')
        with contextlib.closing(sqlite3.connect(path.as_uri()+'?mode=ro&immutable=1',
                uri=True, timeout=1)) as src, contextlib.closing(sqlite3.connect('ripristino')) as dst:
            prepare(src)
            prepare(dst)
            src.backup(dst, pages=128)
            count = src.execute('PRAGMA page_count').fetchone()[0]
            if not count or count != dst.execute('PRAGMA page_count').fetchone()[0]:
                return 'numero pagine inatteso'
        # Open the restored copy from scratch before checking the schema and data.
        restored = (Path(td)/'ripristino').as_uri()+'?mode=ro&immutable=1'
        with contextlib.closing(sqlite3.connect(restored, uri=True, timeout=1)) as c:
            prepare(c)
            if c.execute('PRAGMA integrity_check(1)').fetchone() != ('ok',):
                return 'integrita SQLite fallita'
            # Same three refusal conditions for a 4.4.12 -> 4.4.14 snapshot.
            # These flags are historical. The installer must check again live.
            queries = ("SELECT 1 FROM manual_tasks WHERE state='In corso' LIMIT 1",
                       "SELECT 1 FROM move_intent LIMIT 1",
                       "SELECT 1 FROM learn_intent li WHERE NOT EXISTS (SELECT 1 FROM professional_learn_uncertain u WHERE u.account=li.account AND u.fingerprint=li.fingerprint AND u.acknowledged>0) LIMIT 1")
            try:
                return [bool(c.execute(q).fetchone()) for q in queries]
            except sqlite3.Error:
                return 'schema non confermato'
try:
    result = run()
except sqlite3.Error:
    result = 'errore SQLite'
except (OSError, subprocess.SubprocessError, ValueError):
    result = 'prova temporanea incompleta'
print(json.dumps(result))
"""
STATUSES = frozenset(('isolamento non confermato', 'spazio temporaneo insufficiente',
    'copia incompleta', 'copia cambiata', 'strumento Redis assente', 'verifica RDB fallita',
    'numero pagine inatteso', 'integrita SQLite fallita', 'schema non confermato',
    'errore SQLite', 'prova temporanea incompleta'))


def exercise(kind, fp, length):
    # DynamicUser + PrivateTmp: systemd removes the private temporary tree even
    # if a resource limit or timeout kills the process before Python cleanup.
    if available() < 256:
        return 'memoria disponibile sotto 256 MiB'
    props = ('DynamicUser=yes', 'NoNewPrivileges=yes', 'PrivateTmp=yes', 'PrivateNetwork=yes',
             'PrivateDevices=yes', 'ProtectSystem=strict', 'ProtectHome=yes', 'ProtectProc=invisible',
             'RestrictAddressFamilies=none', 'CapabilityBoundingSet=', 'UMask=0077', 'TasksMax=8',
             'Nice=15', 'CPUQuota=50%', 'IOWeight=10', 'MemoryMax=112M', 'MemorySwapMax=0',
             'LimitCORE=0', 'RuntimeMaxSec=145', 'TimeoutStopSec=5', 'TimeoutStartSec=15')
    cmd = ['/usr/bin/systemd-run', '--quiet', '--pipe', '--wait', '--collect',
           '--service-type=exec', '--expand-environment=no',
           *['--property=' + p for p in props],
           '/usr/bin/python3', '-I', '-B', '-S', '-c', CHILD, kind, str(length)]
    fp.seek(0)
    try:
        res = subprocess.run(cmd, stdin=fp, stdout=subprocess.PIPE, stderr=subprocess.DEVNULL,
                             env=ENV, timeout=180, check=True)
        data = json.loads(res.stdout)
        if kind == 'sqlite' and type(data) is list and len(data) == 3 and all(type(x) is bool for x in data):
            return dict(zip(('attivita_in_corso', 'spostamenti_pendenti', 'apprendimenti_incerti'), data))
        if type(data) is str and (data in STATUSES or (kind == 'redis' and data == 'ok')):
            return data
    except subprocess.CalledProcessError as error:
        return 'prova isolata non conclusa, codice ' + str(error.returncode)
    except subprocess.TimeoutExpired:
        return 'tempo massimo della prova isolata superato'
    except (OSError, ValueError, RecursionError):
        pass
    return 'prova isolata non conclusa'


def idle():
    for path in (Path('/run/iptm-mailguard-backup-v311.json'), ADMIN/'admin-txn420',
                 UPDATE/'pending.json', UPDATE/'maintenance', STATE/'maintenance-v317',
                 STATE/'update-request.json', Path('/var/lib/iptm-update-recovery/pending.json')):
        try:
            path.lstat()
        except FileNotFoundError:
            continue
        raise Stop('backup, manutenzione o transazione da verificare')


def backup(out):
    idle()
    with contextlib.ExitStack() as stack:
        root = stack.enter_context(directory(BACKUPS))
        name = latest(root)
        folder = stack.enter_context(directory(BACKUPS / name))
        identity = mark(os.fstat(folder))
        files = {MANIFEST: checked_file(stack, folder, MANIFEST, 16384)}
        age = int(time.time() - files[MANIFEST][1][4] / 1e9)
        need(age >= -60, 'data della copia nel futuro')
        out['eta_manifest_ore'] = max(0, age) // 3600
        hashes = json.loads(files[MANIFEST][0].read(16385), object_pairs_hook=unique)
        need(type(hashes) is dict and 1 <= len(hashes) <= 64 and
             all(re.fullmatch(r'[A-Za-z0-9][A-Za-z0-9_.-]{0,95}', n)
                 and type(v) is str and re.fullmatch(r'[a-f0-9]{64}', v) for n, v in hashes.items()),
             'manifest non valido')
        need(set(hashes) | {MANIFEST} == entries(folder) and MANIFEST not in hashes,
             'inventario diverso dal manifest')
        need({DB, RDB, *CONFIG_FILES} <= hashes.keys(), 'file essenziali mancanti')
        for key in sorted(hashes):
            files[key] = checked_file(stack, folder, key, (512 if key in (DB, RDB) else 1)*MIB)
            f, sig = files[key]
            if key in (DB, RDB, *CONFIG_FILES):
                need(sig[2] > 0, 'file essenziale vuoto')
            need(hmac.compare_digest(hashlib.file_digest(f, 'sha256').hexdigest(), hashes[key]),
                 'impronta SHA-256 non corrispondente')
        stable(folder, files)
        out['file_con_sha256_verificato'] = len(hashes)
        matched = verify_config(hashes)
        out['corrispondenza_configurazione_corrente'] = matched
        idle()
        sqlite = exercise('sqlite', files[DB][0], files[DB][1][2])
        out['ripristino_SQLite_e_integrity_check'] = 'ok' if isinstance(sqlite, dict) else sqlite
        if isinstance(sqlite, dict):
            out['al_momento_della_copia'] = sqlite
        idle()
        redis = exercise('redis', files[RDB][0], files[RDB][1][2])
        out['redis_check_rdb'] = redis
        stable(folder, files)
        need(mark(at(root, name)) == identity and latest(root) == name, 'ultima copia cambiata')
        need(verify_config(hashes) == matched, 'confronto configurazione cambiato')
        idle()
        if not isinstance(sqlite, dict) or redis != 'ok':
            raise Stop('prove di recupero parziali o fallite')
        need(all(matched.values()), 'configurazione attuale diversa dal backup')
        return 'copia verificata, ripristino SQLite isolato riuscito'


def unit(name):
    try:
        p = subprocess.run(['/usr/bin/systemctl', 'show', '-p', 'ActiveState', '--value', name],
                           env=ENV, stdin=subprocess.DEVNULL, stdout=subprocess.PIPE,
                           stderr=subprocess.DEVNULL, timeout=5, check=True)
        return p.stdout.strip() == b'active'
    except (OSError, subprocess.SubprocessError):
        return NOT_CHECKED


def iptm():
    result = {'timer_portatile_attivo': unit('iptm-portable-backup.timer'),
              'archivi_host_age_locali': NOT_CHECKED, 'decifratura_eseguita': False}
    try:
        with directory(HOST) as fd:
            num = 0
            for n in entries(fd, 2048):
                if re.fullmatch(r'iptm-host-[0-9]{8}T[0-9]{6}Z-[a-f0-9]{16}\.age', n):
                    s = at(fd, n)
                    need(stat.S_ISREG(s.st_mode) and not s.st_uid and s.st_nlink == 1
                         and s.st_size and not s.st_mode & 0o077, 'archivio host da verificare')
                    num += 1
            result['archivi_host_age_locali'] = num
    except FileNotFoundError:
        result['archivi_host_age_locali'] = 'directory assente'
    except (Stop, OSError):
        pass
    return result


def after_boot():
    try:
        with open('/proc/stat', 'rb') as f:
            boot = next(int(x.split()[1]) for x in f if x.startswith(b'btime '))
        return all(p.lstat().st_mtime < boot for p in (RULE, Path('/etc')/DROP)) and not os.path.lexists(Path('/run')/DROP)
    except (ValueError, StopIteration, OSError):
        return NOT_CHECKED


def main():
    os.umask(0o077)
    out = {'scopo': 'Prova su backup, nessuna sostituzione di dati in uso'}
    status = 1
    try:
        need(os.geteuid() == 0, 'eseguire da root')
        need(len(sys.argv) == 1, 'nessun parametro previsto')
        os.nice(10)
        out['IPTM'] = iptm()
        out['timer_backup_MailGuard_attivo'] = unit('iptm-mailguard-backup.timer')
        out['indizio_riavvio_dopo_configurazione_lock'] = after_boot()
        out['ram_disponibile_MiB'] = available()
        out['esito'] = backup(out)
        status = 0
    except Stop as exc:
        out['esito'] = str(exc)
    except FileNotFoundError:
        out['esito'] = 'percorso o file atteso assente'
    except (OSError, ValueError, TypeError, RecursionError):
        out['esito'] = 'lettura o formato non verificabile'
    print(json.dumps(out, indent=2, ensure_ascii=False))
    return status


if __name__ == '__main__':
    sys.exit(main())
