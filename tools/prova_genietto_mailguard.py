#!/usr/bin/python3 -IB
"""Prova circoscritta a Genietto su MailGuard 4.4.12 con unità legacy.

Senza argomenti controlla solo i prerequisiti. --prova salva in /run una
copia privata della richiesta scaduta e installa un drop-in *runtime* per
il solo lock locale. Il timer già attivo gestisce la richiesta. L'originale
scaduto può essere consumato. In caso di successo il drop-in resta fino a
--annulla o al riavvio. --annulla rimuove solo il nostro drop-in, non ripete
richieste. --stabilizza richiede la prova attiva e riuscita. Installa due
file in /etc per mantenere la sola eccezione verificata dopo il riavvio.
--verifica-stabile osserva la configurazione persistente senza modificarla.
--annulla-stabile rimuove i soli file gestiti, conservando la prova in /run.
Nessuna modifica a sorgenti, posta, altre autorizzazioni o timer.
"""
import contextlib
import fcntl
import grp
import hashlib
import json
import os
from pathlib import Path
import pwd
import re
import signal
import stat
import subprocess
import sys
import tempfile
import time

UNIT = 'iptm-mailguard-update.service'
TIMER = 'iptm-mailguard-update.timer'
ADMIN = Path('/usr/local/lib/iptm-mailguard-backup')
STATE = Path('/var/lib/iptm-mailguard')
UPDATE = Path('/var/lib/iptm-mailguard-update')
COORD = UPDATE / 'coord.lock'
LOCAL = Path('/run/lock/iptm-mailguard-retention.lock')
GLOBAL = Path('/run/iptm-software-update.lock')
REQUEST = STATE / 'advisor-request-v441.json'
DROP = Path('/run/systemd/system') / (UNIT + '.d') / '93-iptm-genietto-prova.conf'
BODY = f'# IPTM QA / Genietto / prova temporanea 1\n[Service]\nReadWritePaths={LOCAL}\n'.encode()
# Same name: /etc takes precedence while the verified /run trial remains available for rollback.
PERMANENT = Path('/etc/systemd/system') / DROP.parent.name / DROP.name
TMP_RULE = Path('/etc/tmpfiles.d/iptm-genietto-retention.conf')
BOOT = 'systemd-tmpfiles-setup.service'
CONF = f"""# IPTM Genietto / eccezione persistente per il singolo file di lock
[Unit]
After={BOOT}
AssertPathExists={LOCAL}
AssertPathIsSymbolicLink=!{LOCAL}
AssertPathIsDirectory=!{LOCAL}

[Service]
ReadWritePaths={LOCAL}
""".encode()
RULE = f'f {LOCAL} :0600 :0 :0 - -\n'.encode()
WORKER = Path('/opt/iptm-mailguard/update_worker.py')
HASHES = {
    ADMIN / 'backup_admin.py': '14d3d353aebc417c4d5c763a2c6ae4761ebeac4effa0c002194d88212710f1fc',
    ADMIN / 'install_401.py': '14cedcd289c76c2912bb2060c4c1c0dfe7db5d8c7adcd9f9ff75355edbaa070c',
    ADMIN / 'full_update.py': 'a7001a2673aae7ccb9d10661f1999a2fb63dd9d0d9c5547b202f8965d2331930',
    WORKER: '52728bd864ad0f5ae227cbefbca13a04d007da24d82210a131bcfcee482c09e2',
    WORKER.parent / 'mailguard.py': '61b855e55ccf4e30e0c58fae0f4b02e175cb68196a91c55a2c8db5d25685be9b',
    WORKER.parent / 'mailguard_modules316.zip': '22e0bc1c480dbb6d2204e873f0e51d6410f612ff8682127638fc2c81a7a78fb4',
}
FIELDS = ('LoadState,ActiveState,Result,ExecMainStatus,ExecMainStartTimestampMonotonic,'
          'ExecMainExitTimestampMonotonic,ProtectSystem,ProtectHome,ExecStart,'
          'ReadWritePaths,DropInPaths,NeedDaemonReload,User,Type,After')
ENV = {'LC_ALL': 'C', 'PATH': '/usr/sbin:/usr/bin:/sbin:/bin'}


class Stop(Exception):
    pass


def require(condition, reason):
    if not condition:
        raise Stop(reason)


def exists(path):
    try:
        path.lstat()
        return True
    except FileNotFoundError:
        return False


def trusted(path, sticky=False):
    for part in (*reversed(path.parents), path):
        st = part.lstat()
        require(stat.S_ISDIR(st.st_mode) and st.st_uid == 0 and
                (not st.st_mode & 0o022 or (sticky and part == path and st.st_mode & stat.S_ISVTX)),
                'directory non protetta o indiretta')


def read_file(path, limit, uid=0):
    before = path.lstat()
    require(stat.S_ISREG(before.st_mode) and before.st_nlink == 1 and before.st_uid == uid
            and not before.st_mode & (0o077 if uid else 0o022) and 0 < before.st_size <= limit,
            'tipo, proprietario, permessi o dimensione inattesi')
    fd = os.open(path, os.O_RDONLY | os.O_NOFOLLOW | os.O_NONBLOCK | os.O_CLOEXEC)
    with os.fdopen(fd, 'rb') as f:
        require(os.path.samestat(before, os.fstat(fd)), 'file sostituito')
        data = f.read(limit + 1)
        require(len(data) == before.st_size and before.st_ctime_ns == os.fstat(fd).st_ctime_ns
                and os.path.samestat(before, path.lstat()), 'file cambiato durante la lettura')
    return data, before


def ctl(*args):
    p = subprocess.run(['/usr/bin/systemctl', '--no-pager', *args], env=ENV,
                       stdin=subprocess.DEVNULL, stdout=subprocess.PIPE,
                       stderr=subprocess.DEVNULL, text=True, timeout=20)
    require(p.returncode == 0, 'systemctl non riuscito')
    return p.stdout


def show(name=UNIT):
    raw = ctl('show', '--all', '--property=' + FIELDS, name)
    props = dict(line.split('=', 1) for line in raw.splitlines() if '=' in line)
    require(props.get('LoadState') == 'loaded', 'unità non caricata')
    return props


def check_policy(props, trial, stable=False):
    require(props.get('ProtectSystem') == 'strict' and props.get('ProtectHome') == 'yes'
            and props.get('User', '') in ('', 'root', '0') and props.get('Type') == 'oneshot'
            and props.get('NeedDaemonReload') == 'no', 'profilo systemd inatteso o da ricaricare')
    command = props.get('ExecStart', '')
    require(f'/usr/bin/flock -w 30 {COORD} /usr/bin/python3 -E -s -B {WORKER}' in command,
            'comando di avvio differente')
    paths = {v.lstrip('-+') for v in props.get('ReadWritePaths', '').split()}
    expected = {str(STATE), str(UPDATE), str(WORKER.parent)}
    if trial or stable:
        expected.add(str(LOCAL))
    loaded = set(props.get('DropInPaths', '').split())
    require(paths == expected and ((str(DROP) in loaded) == trial) and ((str(PERMANENT) in loaded) == stable),
            'elenco dei percorsi abilitati diverso da quello atteso')
    if stable:
        require(BOOT in props.get('After', '').split(), 'ordine di avvio non confermato')


def held_locks(stack):
    # Identical order to the service. No creation, truncation or deletion.
    for path in (COORD, LOCAL, GLOBAL):
        trusted(path.parent, sticky=(path == LOCAL))
        fd = os.open(path, os.O_RDONLY | os.O_NONBLOCK | os.O_CLOEXEC | os.O_NOFOLLOW)
        stack.callback(os.close, fd)
        st = os.fstat(fd)
        require(stat.S_ISREG(st.st_mode) and st.st_uid == st.st_gid == 0 and st.st_nlink == 1
                and stat.S_IMODE(st.st_mode) == 0o600, 'lock inatteso')
        try:
            fcntl.flock(fd, fcntl.LOCK_EX | fcntl.LOCK_NB)
        except BlockingIOError:
            raise Stop('lock occupato, riprovare al termine delle operazioni') from None
        require(os.path.samestat(st, path.lstat()), 'lock sostituito')


def idle():
    for path in (STATE / 'update-request.json', STATE / 'maintenance-v317', UPDATE / 'maintenance',
                 UPDATE / 'pending.json', ADMIN / 'admin-txn420', Path('/var/lib/iptm-update-recovery/pending.json'),
                 Path('/run/iptm-mailguard-backup-v311.json')):
        require(not exists(path), 'presente aggiornamento, backup o manutenzione')
    for name in ('operation420.json', 'request420.json', 'full-job430.json'):
        path = ADMIN / name
        if exists(path):
            j = json.loads(read_file(path, 4096)[0])
            require(isinstance(j, dict) and j.get('phase') in ('complete', 'reverted', 'refused', 'failed'),
                    'transazione da verificare')


def preflight():
    trusted(DROP.parent.parent)
    if exists(DROP.parent):
        trusted(DROP.parent)
    require(not exists(DROP), 'file di prova già presente')
    require(show(TIMER).get('ActiveState') == 'active', 'timer non attivo')
    p = show()
    check_policy(p, False)
    require(p.get('ActiveState') == 'failed' and p.get('ExecMainStatus') == '1',
            'ultimo stato diverso da quello previsto')
    user = check_installation()
    payload, info = read_file(REQUEST, 1024, user)
    data = json.loads(payload)
    now = time.time()
    require(isinstance(data, dict) and set(data) == {'created', 'start', 'data'}
            and type(data['created']) is int and 0 < data['created'] < now - 900
            and info.st_mtime < now - 900, 'richiesta non scaduta o inattesa')
    return payload, info, int(p['ExecMainStartTimestampMonotonic'])


def check_installation():
    for path, digest in HASHES.items():
        trusted(path.parent)
        require(hashlib.sha256(read_file(path, 2**21)[0]).hexdigest() == digest,
                'strumenti diversi da MailGuard 4.4.12')
    trusted(STATE.parent)
    user = pwd.getpwnam('iptm-mailguard').pw_uid
    st = STATE.lstat()
    require(user > 0 and stat.S_ISDIR(st.st_mode) and st.st_uid == user
            and stat.S_IMODE(st.st_mode) == 0o700, 'directory di stato inattesa')
    idle()
    return user


def save_private(path, data, mode=0o600):
    fd = os.open(path, os.O_WRONLY | os.O_CREAT | os.O_EXCL | os.O_NOFOLLOW, mode)
    with os.fdopen(fd, 'wb') as f:
        f.write(data)
        f.flush()
        os.fsync(fd)


def rollback(out):
    require(not exists(PERMANENT), 'rimuovere prima la configurazione persistente con --annulla-stabile')
    trusted(DROP.parent)
    data, info = read_file(DROP, 1024)
    require(data == BODY and os.path.samestat(info, DROP.lstat()), 'file di prova estraneo, rimozione rifiutata')
    DROP.unlink()
    out['eccezione'] = 'file rimosso, ricarica da confermare'
    ctl('daemon-reload')
    props = show()
    require(str(DROP) not in props.get('DropInPaths', '').split()
            and str(LOCAL) not in props.get('ReadWritePaths', '').split(), 'verificare ricarica systemd')
    out['eccezione'] = 'rimossa'


def sample():
    # Observe the real namespace only while the unit is executing.
    group = '/system.slice/' + UNIT
    expected = '0::' + group
    try:
        pids = Path('/sys/fs/cgroup' + group + '/cgroup.procs').read_bytes().split()[:4]
    except OSError:
        return None
    for pid in pids:
        if not re.fullmatch(rb'[1-9][0-9]{0,8}', pid):
            continue
        proc = Path('/proc') / pid.decode('ascii')
        try:
            if expected not in (proc / 'cgroup').read_text().splitlines():
                continue
            if (proc / 'comm').read_text().strip() != 'flock':
                continue
            root = proc / 'root'
            flags = {}
            paths = {'locale': LOCAL, 'cartella_lock': LOCAL.parent, 'condiviso': GLOBAL,
                     'strumenti': ADMIN, 'coord': COORD, 'stato': STATE}
            for label, path in paths.items():
                if label == 'condiviso' and not exists(path):
                    path = path.parent
                    flags['condiviso_assente_controllata_directory'] = True
                target = root / path.relative_to('/')
                if not os.path.samestat(target.stat(), path.lstat()):
                    break
                flags[label] = 'ro' if os.statvfs(target).f_flag & os.ST_RDONLY else 'rw'
            if paths.keys() <= flags.keys() and expected in (proc / 'cgroup').read_text().splitlines():
                return flags
        except (OSError, UnicodeError):
            continue
    return None


def watch(start, original, out, budget=105, stable=False):
    deadline = time.monotonic() + budget
    next_check = 0
    passed = 0
    out['esiti_nuovi_cicli'] = []
    expected = dict(locale='rw', cartella_lock='ro', condiviso='ro', strumenti='ro', coord='rw', stato='rw')
    while time.monotonic() < deadline:
        if out.get('mount') != expected:
            flags = sample()
            if flags:
                if flags.pop('condiviso_assente_controllata_directory', False):
                    out['lock_condiviso'] = 'assente, verificato il mount della directory'
                out['mount'] = flags
        if time.monotonic() >= next_check:
            p = show()
            check_policy(p, not stable, stable)
            next_check = time.monotonic() + 1.5
            now = int(p.get('ExecMainStartTimestampMonotonic', '0'))
            end = int(p.get('ExecMainExitTimestampMonotonic', '0'))
            if now > start and end >= now and p.get('ActiveState') in ('failed', 'inactive'):
                start = now
                code = int(p['ExecMainStatus'])
                ok = p['Result'] == 'success' and code == 0
                out['esiti_nuovi_cicli'].append({'codice': code, 'successo': ok})
                idle()
                same = original is not None and exists(REQUEST) and os.path.samestat(original, REQUEST.lstat())
                if original is not None:
                    out['richiesta_iniziale_ancora_presente'] = same
                passed = passed + 1 if ok and not same else 0
                if passed >= 2 and out.get('mount') == expected:
                    require(show(TIMER).get('ActiveState') == 'active', 'timer non più attivo')
                    out['nuova_richiesta_presente'] = exists(REQUEST)
                    return
        time.sleep(0.13)
    raise Stop('prova non confermata nel tempo disponibile')


def trial(out):
    installed = False
    try:
        with contextlib.ExitStack() as stack:
            out['fase'] = 'controllo lock'
            held_locks(stack)
            out['fase'] = 'prerequisiti'
            payload, info, start = preflight()
            out['fase'] = 'copia in memoria temporanea'
            folder = Path(tempfile.mkdtemp(prefix='iptm-genietto-', dir='/run'))
            backup = folder / 'richiesta-scaduta.json'
            save_private(backup, payload)
            out['copia_privata_fino_al_riavvio'] = str(backup)
            out['fase'] = 'eccezione temporanea'
            DROP.parent.mkdir(mode=0o755, exist_ok=True)
            trusted(DROP.parent)
            with tempfile.TemporaryDirectory(dir=DROP.parent, prefix='.qa-') as tmp:
                stage = Path(tmp) / 'prova'
                save_private(stage, BODY)
                stage.chmod(0o644)
                current = REQUEST.lstat()
                require(os.path.samestat(info, current) and info.st_ctime_ns == current.st_ctime_ns,
                        'richiesta cambiata, interrompo')
                idle()
                os.link(stage, DROP)  # Atomic, exclusive, never replace pre-existing configuration.
                installed = True
                out['eccezione'] = 'file temporaneo installato'
            out['fase'] = 'ricarica configurazione systemd'
            ctl('daemon-reload')
            check_policy(show(), True)
        out['fase'] = 'osservazione timer'
        watch(start, info, out)
        out['fase'] = 'conclusa'
        out['eccezione'] = 'solo lock locale, fino al riavvio o ad annullamento'
        out['esito'] = 'due cicli conclusi con successo, aggiornamento software non provato'
    except BaseException:
        if installed:
            out['esito'] = 'prova interrotta'
            try:
                rollback(out)
            except BaseException as exc:
                raise Stop('annullamento da verificare, controllare il drop-in runtime') from exc
        raise


# Run the pinned worker against a private queue with synthetic counters. A pending
# operation forces the documented "busy" branch; no provider or live helpers.
FIXTURE = r"""
import json, os, pwd, sys, time
from pathlib import Path
base = Path.cwd()
sys.path.insert(0, str(base))
import backup_admin as admin
admin.INSTALL_DIR = base
admin.LOCK_PATH = base / 'run/lock/iptm-mailguard-retention.lock'
admin.SHARED_LOCK_PATH = base / 'shared.lock'
admin.ADVISOR_HELPER = base / 'no-helper'
admin.m.STATE = base / 'state'
admin.m.UPDATE = base / 'update'
admin.m.BACKUP_GUARD = base / 'backup.guard'
admin.m.STATE.mkdir(mode=0o700)
admin.m.UPDATE.mkdir(mode=0o700)
uid = pwd.getpwnam('iptm-mailguard').pw_uid
indicators = dict.fromkeys(admin.ADVISOR_NUMBERS, 0)
indicators.update(manual_paused=False, worker_healthy=True, maintenance=False, pending=1)
request = admin.m.STATE / 'advisor-request-v441.json'
request.write_text(json.dumps(dict(created=int(time.time()), start=False, data=indicators)))
request.chmod(0o600)
os.chown(request, uid, -1)
os.chown(admin.m.STATE, uid, -1)
admin.worker()
status = json.loads((admin.m.UPDATE / 'advisor-result-v441.json').read_bytes())
if request.exists() or status.get('state') != 'busy' or admin.SHARED_LOCK_PATH.exists():
    raise SystemExit(1)
"""


def isolation_test(out):
    trusted(Path('/run'))
    with tempfile.TemporaryDirectory(prefix='iptm-check-', dir='/run') as folder:
        root = Path(folder)
        rule = root / TMP_RULE.relative_to('/')
        rule.parent.mkdir(parents=True)
        save_private(rule, RULE)
        lock = root / LOCAL.relative_to('/')
        lock.parent.mkdir(parents=True)
        cmd = ['/usr/bin/systemd-tmpfiles', '--root=' + folder, '--create',
               '--prefix=' + str(LOCAL), TMP_RULE.name]
        opts = dict(env=ENV, stdin=subprocess.DEVNULL, stdout=subprocess.DEVNULL,
                    stderr=subprocess.DEVNULL, timeout=15, cwd=folder)
        require(subprocess.run(cmd, **opts).returncode == 0, 'test tmpfiles non riuscito')
        info = lock.lstat()
        require(stat.S_ISREG(info.st_mode) and info.st_uid == info.st_gid == 0 and
                stat.S_IMODE(info.st_mode) == 0o600 and info.st_nlink == 1, 'creazione lock inattesa')
        # A second invocation must not replace the inode or truncate it.
        lock.write_bytes(b'qa')
        require(subprocess.run(cmd, **opts).returncode == 0 and os.path.samestat(info, lock.lstat())
                and lock.read_bytes() == b'qa', 'ricreazione del lock non sicura')
        out['simulazione_tmpfiles'] = 'creazione e riuso verificati in una radice separata'
        for name in ('backup_admin.py', 'install_401.py', 'full_update.py'):
            path = ADMIN / name
            data = read_file(path, 2**21)[0]
            require(hashlib.sha256(data).hexdigest() == HASHES[path], 'strumenti cambiati')
            save_private(root / name, data)
        cmd = ['/usr/bin/python3', '-I', '-B', '-S', '-c', FIXTURE]
        require(subprocess.run(cmd, **opts).returncode == 0, 'test richiesta isolata non riuscito')
        out['richiesta_sintetica'] = 'consumata, risposta busy prevista, nessuna inferenza'


def recent_advisor(out):
    # Only emit an allow-listed state and age. Never return the broker's text.
    key = 'risultato_Genietto_reale'
    path = UPDATE / 'advisor-result-v441.json'
    try:
        trusted(UPDATE)
        payload, info = read_file(path, 8192)
        data = json.loads(payload)
        state, created = data['state'], data['created']
        require(state in ('ready', 'busy', 'native', 'error') and type(created) is int
                and 0 < created <= time.time() + 10, 'risultato inatteso')
        result = {'stato': state, 'eta_s': max(0, int(time.time()) - created)}
        if exists(DROP):
            when = DROP.lstat().st_mtime
            result['successivo_alla_prova'] = created >= when and info.st_mtime >= when
        out[key] = result
    except FileNotFoundError:
        out[key] = 'assente'
    except (OSError, Stop, ValueError, RecursionError, TypeError, KeyError):
        out[key] = 'non verificato'


def rspamd_metadata():
    # Stat only. The controller may contain secrets. Never open it or print usernames.
    path = Path('/etc/rspamd/override.d/worker-controller.inc')
    name = 'iptm-rspamd-io'
    try:
        parents = [p.lstat() for p in path.parents]
        require(all(stat.S_ISDIR(p.st_mode) for p in parents), 'directory indiretta')
        info = path.lstat()
        require(stat.S_ISREG(info.st_mode) and info.st_nlink == 1, 'file inatteso')
        raw = ctl('show', '--all', '--property=ActiveState,Group,SupplementaryGroups',
                  'iptm-rspamd.service')
        props = dict(s.split('=', 1) for s in raw.splitlines() if '=' in s)
        try:
            group = grp.getgrnam(name).gr_gid
        except KeyError:
            group = None
        return {
            'modo': format(stat.S_IMODE(info.st_mode), '04o'), 'proprietario_root': info.st_uid == 0,
            'gruppo_file_iptm_rspamd_io': group is not None and info.st_gid == group,
            'servizio_attivo': props.get('ActiveState') == 'active',
            'gruppo_iptm_rspamd_io_nel_servizio': group is not None and
                (props.get('Group') == name or name in props.get('SupplementaryGroups', '').split()),
            'lettura_altri_secondo_bit_unix': bool(info.st_mode & stat.S_IROTH) and
                all(p.st_mode & stat.S_IXOTH for p in parents),
            'acl_accesso_presenti': any('system.posix_acl_access' in os.listxattr(p, follow_symlinks=False)
                                        for p in (path, *path.parents)),
        }
    except (OSError, ValueError, Stop, subprocess.SubprocessError, UnicodeError):
        return 'non verificato'


def exact(path, expected):
    trusted(path.parent)
    data, st = read_file(path, 2048)
    require(data == expected and stat.S_IMODE(st.st_mode) == 0o644 and st.st_gid == 0,
            'file preesistente o modificato, nessuna sovrascrittura')
    return st


def sync_dir(folder):
    fd = os.open(folder, os.O_RDONLY | os.O_DIRECTORY | os.O_NOFOLLOW)
    try:
        os.fsync(fd)
    finally:
        os.close(fd)


def add_conf(path, body, added):
    trusted(path.parent.parent)
    if not exists(path.parent):
        path.parent.mkdir(mode=0o755)
        path.parent.chmod(0o755)
        sync_dir(path.parent.parent)
    trusted(path.parent)
    with tempfile.TemporaryDirectory(dir=path.parent, prefix='.iptm-') as d:
        stage = Path(d) / 'new'
        save_private(stage, body)
        stage.chmod(0o644)
        inode = stage.lstat()
        os.link(stage, path)
        added[path] = (body, inode)
    exact(path, body)
    sync_dir(path.parent)


def undo_files(added, out):
    # Validate the complete set before unlinking anything. The boot rule is removed last.
    for path, (content, info) in added.items():
        require(os.path.samestat(info, exact(path, content)), 'file sostituito, rimozione rifiutata')
    for path in reversed(added):
        require(os.path.samestat(added[path][1], path.lstat()), 'file cambiato')
        path.unlink()
        sync_dir(path.parent)
    if PERMANENT in added:
        ctl('daemon-reload')
        p = show()
        require(str(PERMANENT) not in p.get('DropInPaths', '').split(), 'verificare la ricarica systemd')
        out['prova_temporanea_attiva'] = str(DROP) in p.get('DropInPaths', '').split()
    out['configurazione_persistente'] = 'rimossa'


def verify_stable(out):
    exact(PERMANENT, CONF)
    exact(TMP_RULE, RULE)
    trusted(LOCAL.parent, sticky=True)
    st = LOCAL.lstat()
    require(stat.S_ISREG(st.st_mode) and st.st_uid == st.st_gid == 0 and st.st_nlink == 1
            and stat.S_IMODE(st.st_mode) == 0o600, 'lock locale inatteso')
    p = show()
    check_policy(p, False, True)
    require(show(TIMER).get('ActiveState') == 'active', 'timer non attivo')
    out['fase'] = 'osservazione timer'
    watch(int(p['ExecMainStartTimestampMonotonic']), None, out, stable=True)
    recent_advisor(out)
    out['rspamd_sola_lettura'] = rspamd_metadata()
    out['prova_temporanea_presente'] = exists(DROP)
    out['configurazione_persistente'] = 'caricata, eccezione sul solo lock locale'
    out['fase'] = 'conclusa'
    out['esito'] = 'due cicli riusciti, aggiornamento software non provato'


def persist(out):
    out['fase'] = 'verifica iniziale'
    if exists(PERMANENT) or exists(TMP_RULE):
        require(exists(PERMANENT) and exists(TMP_RULE),
                'configurazione incompleta o file preesistente, nessuna modifica')
        exact(PERMANENT, CONF)
        exact(TMP_RULE, RULE)
        out['configurazione_persistente'] = 'già presente, nessuna scrittura'
        verify_stable(out)
        return
    exact(DROP, BODY)
    check_policy(show(), True)
    check_installation()
    require(show(TIMER).get('ActiveState') == 'active' and show(BOOT).get('Result') == 'success'
            and show(BOOT).get('ActiveState') == 'active', 'timer o preparazione tmpfiles non attivi')
    out['fase'] = 'prova isolata'
    isolation_test(out)
    added = {}
    try:
        with contextlib.ExitStack() as stack:
            out['fase'] = 'controllo lock e versione'
            held_locks(stack)
            check_installation()
            exact(DROP, BODY)
            p = show()
            check_policy(p, True)
            require(p.get('Result') == 'success' and p.get('ExecMainStatus') == '0'
                    and p.get('ActiveState') == 'inactive' and 0 < int(p['ExecMainStartTimestampMonotonic'])
                    <= int(p['ExecMainExitTimestampMonotonic']), 'attendere un ciclo completato con successo')
            out['fase'] = 'installazione configurazione'
            add_conf(TMP_RULE, RULE, added)
            add_conf(PERMANENT, CONF, added)
            ctl('daemon-reload')
            check_policy(show(), False, True)
        verify_stable(out)
    except BaseException:
        if added:
            out['esito'] = 'installazione interrotta'
            try:
                undo_files(added, out)
            except BaseException as exc:
                raise Stop('annullamento da verificare, controllare i due file gestiti') from exc
        raise


def remove_stable(out):
    out['fase'] = 'annullamento configurazione persistente'
    added = {}
    for path, data in ((TMP_RULE, RULE), (PERMANENT, CONF)):
        if exists(path):
            added[path] = (data, exact(path, data))
    require(added, 'configurazione persistente non presente')
    undo_files(added, out)
    out['fase'] = 'conclusa'
    out['esito'] = 'rimossi solo i file persistenti gestiti'


def interrupt(*_):
    raise KeyboardInterrupt


def main(args):
    os.umask(0o077)
    signal.signal(signal.SIGTERM, interrupt)
    signal.signal(signal.SIGHUP, interrupt)
    out = {'esito': 'nessuna prova applicata'}
    try:
        require(os.geteuid() == 0, 'eseguire da root')
        if args == ['--stabilizza']:
            persist(out)
        elif args == ['--verifica-stabile']:
            verify_stable(out)
        elif args == ['--annulla-stabile']:
            remove_stable(out)
        elif args == ['--annulla']:
            rollback(out)
            out['esito'] = 'eccezione rimossa, nessuna richiesta ripresentata'
        elif args == ['--prova']:
            trial(out)
        else:
            require(not args, 'modalità non riconosciuta')
            preflight()
            out['esito'] = 'prerequisiti iniziali verificati, nessuna modifica'
        rc = 0
    except Stop as exc:
        out['motivo'] = str(exc)
        rc = 1
    except (Exception, KeyboardInterrupt) as exc:
        out['motivo'] = type(exc).__name__
        if isinstance(exc, OSError):
            out['errno'] = exc.errno
        rc = 1
    print(json.dumps(out, indent=2, ensure_ascii=False))
    return rc


if __name__ == '__main__':
    sys.exit(main(sys.argv[1:]))
