#!/usr/bin/python3 -IB
"""MailGuard: verifica locale e correzione esplicita dei permessi del controller.

Senza argomenti o con --verifica controlla i metadati. --applica modifica solo
gruppo e modo del file già esistente e coordina i lock ordinari di MailGuard.
Controlla la configurazione come utente effettivo del servizio. Nessun riavvio,
nessuna rotazione, nessun invio di dati e nessuna stampa di contenuti o di log.
"""
import contextlib
import fcntl
import grp
import hashlib
import json
import os
from pathlib import Path
import pwd
import signal
import stat
import subprocess
import sys
import time

CONTROLLER = Path('/etc/rspamd/override.d/worker-controller.inc')
GROUP = 'iptm-rspamd-io'
SERVICE = 'iptm-rspamd.service'
APP = 'iptm-mailguard'
UPDATE = Path('/var/lib/iptm-mailguard-update')
STATE = Path('/var/lib/iptm-mailguard')
ADMIN = Path('/usr/local/lib/iptm-mailguard-backup')
ADIR = Path('/var/lib/iptm-advisor')
GLOBAL = Path('/run/iptm-software-update.lock')
CMD = Path('/usr/bin/rspamadm')
ENV = {'LC_ALL': 'C', 'HOME': '/', 'PATH': '/usr/sbin:/usr/bin:/sbin:/bin'}
RELEASE = Path('/usr/local/lib/iptables-manager/web/releases/7.1.2/extensions')
KNOWN = {
    Path('/usr/local/sbin/iptm-helper'): '4b46de7465674461739b497bdadfbb721851bb296c846ada59e12d2499077ac4',
    RELEASE / 'operator_insights.py': '69900b7608c7c89ef33e9ab6c85725dfdcbd47814c095486887911f658c2cf5d',
    RELEASE / 'command_transport.py': '37ac2e2e5cdae6779f36ca24a06cb9dcaac9d60ccfbbb62aca43e1a30ed9eed9',
    ADMIN / 'backup_admin.py': '14d3d353aebc417c4d5c763a2c6ae4761ebeac4effa0c002194d88212710f1fc',
}
BROKER_QA = '8f6f33e414d62eaf818d98151e1d71f2545036d5fae9c14b6c21e3793233d9f4'


class Stop(Exception):
    pass


def require(ok, reason):
    if not ok:
        raise Stop(reason)


def trusted(folder, sticky=False):
    for d in (*reversed(folder.parents), folder):
        st = d.lstat()
        require(stat.S_ISDIR(st.st_mode) and not st.st_uid and
                (not st.st_mode & 0o022 or (sticky and d == folder and st.st_mode & stat.S_ISVTX)),
                'directory indiretta o non protetta')


def file_safe(st):
    return stat.S_ISREG(st.st_mode) and st.st_uid == 0 and st.st_nlink == 1 and not st.st_mode & 0o022


def show(unit, fields='LoadState,ActiveState'):
    r = subprocess.run(['/usr/bin/systemctl', 'show', '--all', '--no-pager', '--property=' + fields, unit],
                       env=ENV, stdin=subprocess.DEVNULL, stderr=subprocess.DEVNULL, stdout=subprocess.PIPE,
                       text=True, timeout=4)
    result = dict(line.split('=', 1) for line in r.stdout.splitlines() if '=' in line)
    require(not r.returncode or result.get('LoadState') == 'not-found', 'systemctl non disponibile')
    return result


def identity():
    p = show(SERVICE, 'LoadState,ActiveState,MainPID,User,Group,SupplementaryGroups,ExecStart,NeedDaemonReload')
    require(p.get('LoadState') == 'loaded' and p.get('ActiveState') == 'active'
            and p.get('NeedDaemonReload') == 'no' and p.get('User') in ('_rspamd', 'rspamd')
            and '/etc/rspamd/rspamd.conf' in p.get('ExecStart', ''), 'profilo Rspamd non riconosciuto o inattivo')
    require(p.get('Group') == GROUP or GROUP in p.get('SupplementaryGroups', '').split(),
            'gruppo di servizio diverso dal previsto')
    pid = int(p['MainPID'])
    uid = pwd.getpwnam(p['User']).pw_uid
    target = grp.getgrnam(GROUP).gr_gid
    require(pid > 1 and uid > 0 and target > 0, 'identità non valida')
    proc = Path('/proc') / str(pid)
    require(os.path.samefile(proc / 'exe', '/usr/bin/rspamd'), 'binario Rspamd inatteso')
    lines = (proc / 'status').read_text().splitlines()
    fields = {k: list(map(int, v.split())) for k, v in (x.split(':', 1) for x in lines if ':' in x)
              if k in ('Uid', 'Gid', 'Groups')}
    gid = fields['Gid'][1]
    groups = tuple(sorted(set(fields['Groups'])))
    require(set(fields['Uid']) == {uid} and set(fields['Gid']) == {gid} and gid > 0 and 0 not in groups
            and target in (gid, *groups), 'gruppi effettivi non compatibili')
    return pid, uid, gid, groups, target


def check_peer():
    peer = show('rspamd.service', 'LoadState,ActiveState,UnitFileState')
    require(peer.get('LoadState') in ('not-found', 'masked') and peer.get('ActiveState') == 'inactive',
            'verificare la seconda unità rspamd.service')
    for unit in (APP + '.service', APP + '-web.service', 'iptm-rspamd-redis.service'):
        require(show(unit).get('ActiveState') == 'active', 'servizi MailGuard da verificare')


def file_check(fd, gid):
    st = os.fstat(fd)
    require(file_safe(st) and os.path.samestat(st, CONTROLLER.lstat()), 'controller sostituito o non sicuro')
    require(not {'system.posix_acl_access', 'security.capability'}.intersection(os.listxattr(fd)),
            'ACL o capability sul controller, nessuna modifica')
    attrs = st.st_gid, stat.S_IMODE(st.st_mode)
    require(attrs in ((0, 0o644), (gid, 0o640)), 'permessi diversi da entrambi i profili supportati')
    return attrs


def as_service(ident, fd):
    # Re-open the exact same inode without reading it. Validate the Rspamd configuration
    # with the effective service identity, never as root. No log or config is returned.
    _, uid, gid, groups, _ = ident
    opts = dict(user=uid, group=gid, extra_groups=list(groups), env=ENV, cwd='/', umask=0o077,
                stdin=subprocess.DEVNULL, stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL)
    st = os.fstat(fd)
    probe = ('import os,sys; f=os.open(sys.argv[1],os.O_RDONLY|os.O_NOFOLLOW|os.O_NONBLOCK);'
             's=os.fstat(f); os.close(f); sys.exit((s.st_dev,s.st_ino)!=tuple(map(int,sys.argv[2:])))')
    r = subprocess.run(['/usr/bin/python3', '-I', '-S', '-B', '-c', probe, str(CONTROLLER),
                        str(st.st_dev), str(st.st_ino)], timeout=4, **opts)
    require(r.returncode == 0, 'controller non leggibile con i gruppi del servizio')
    r = subprocess.run([str(CMD), 'configtest'], timeout=15, **opts)
    require(r.returncode == 0, 'rspamadm configtest fallito con i gruppi del servizio')


def acquire(stack):
    # The first two locks serialize password rotation and installation. Only
    # these two may be created with mode 0600, as in the native rotation tool.
    for path, create in ((Path('/run/iptm-mailguard-install.lock'), True), (UPDATE / 'lock', True),
                         (UPDATE / 'coord.lock', False), (Path('/run/lock/iptm-mailguard-retention.lock'), False)):
        trusted(path.parent, sticky=path.parent == Path('/run/lock'))
        flags = os.O_NONBLOCK | os.O_CLOEXEC | os.O_NOFOLLOW
        fd = os.open(path, flags | (os.O_CREAT | os.O_RDWR if create else os.O_RDONLY), 0o600)
        stack.callback(os.close, fd)
        st = os.fstat(fd)
        require(file_safe(st), 'lock non protetto')
        try:
            fcntl.flock(fd, fcntl.LOCK_EX | fcntl.LOCK_NB)
        except BlockingIOError:
            raise Stop('operazione concorrente, riprovare al termine') from None
        require(os.path.samestat(st, path.lstat()), 'lock sostituito')
    for path in (UPDATE / 'pending.json', UPDATE / 'maintenance', STATE / 'maintenance-v317',
                 STATE / 'update-request.json', ADMIN / 'admin-txn420', Path('/run/iptm-mailguard-backup-v311.json')):
        try:
            path.lstat()
        except FileNotFoundError:
            continue
        raise Stop('aggiornamento, backup o manutenzione presenti')


def protect(apply, out):
    out['fase'] = 'servizio e gruppi'
    ident = identity()
    check_peer()
    gid = ident[-1]
    trusted(CONTROLLER.parent)
    require(file_safe(CONTROLLER.lstat()), 'controller non regolare o collegamento')
    fd = os.open(CONTROLLER, os.O_RDONLY | os.O_NONBLOCK | os.O_CLOEXEC | os.O_NOFOLLOW)
    with contextlib.ExitStack() as stack:
        stack.callback(os.close, fd)
        old = file_check(fd, gid)
        out['prima'] = 'root:root 0644' if old[0] == 0 else 'root:iptm-rspamd-io 0640'
        out['fase'] = 'configtest iniziale'
        as_service(ident, fd)
        out['configtest_iniziale'] = True
        if not apply or old == (gid, 0o640):
            out['esito'] = 'già conforme' if old[0] == gid else 'verifica completata, permessi da restringere'
            return
        out['fase'] = 'coordinamento MailGuard'
        acquire(stack)
        require(identity() == ident and file_check(fd, gid) == old, 'servizio o file cambiato')
        out['fase'] = 'protezione controller'
        try:
            os.fchown(fd, -1, gid)
            os.fchmod(fd, 0o640)
            os.fsync(fd)
            require(file_check(fd, gid) == (gid, 0o640), 'permessi non confermati')
            out['fase'] = 'verifica dopo la modifica'
            as_service(ident, fd)
            require(identity() == ident and file_check(fd, gid) == (gid, 0o640),
                    'stato cambiato durante il controllo')
            out.update(esito='controller protetto', dopo='root:iptm-rspamd-io 0640',
                       configtest_finale=True, stesso_processo_attivo=True)
        except BaseException:
            out['esito'] = 'controllo interrotto, verificare il ripristino'
            st = os.fstat(fd)
            require(os.path.samestat(st, CONTROLLER.lstat()) and file_safe(st) and st.st_gid in (0, gid)
                    and stat.S_IMODE(st.st_mode) in (0o640, 0o644), 'file cambiato, ripristino manuale necessario')
            os.fchmod(fd, old[1])
            os.fchown(fd, -1, old[0])
            os.fsync(fd)
            require(file_check(fd, gid) == old, 'ripristino da verificare')
            out['esito'] = 'ripristinati i permessi iniziali'
            raise


def checked_bytes(path, limit):
    trusted(path.parent)
    initial = path.lstat()
    require(file_safe(initial) and 0 < initial.st_size <= limit, 'file inatteso')
    fd = os.open(path, os.O_RDONLY | os.O_NONBLOCK | os.O_NOFOLLOW)
    with os.fdopen(fd, 'rb') as f:
        data = f.read(limit + 1)
        require(os.path.samestat(initial, os.fstat(fd)) and initial.st_ctime_ns == os.fstat(fd).st_ctime_ns
                and len(data) == initial.st_size, 'file cambiato')
        return data


def advisor():
    # Report only fixed labels, version matches and counts. No model or credential files.
    result = {}
    try:
        for line in Path('/proc/meminfo').read_text().splitlines():
            if line.startswith('MemAvailable:'):
                free = int(line.split()[1]) // 1024
                result.update(ram_disponibile_MiB=free, soglia_avvio_768_MiB=free >= 768)
        result['servizio_modello'] = show('iptm-advisor-llama.service').get('ActiveState') == 'active'
        p = show(APP + '-update.service', 'ProtectSystem,ProtectHome,ReadWritePaths,DropInPaths,Result,ExecMainStatus')
        result['ultimo_ciclo_ok'] = p.get('Result') == 'success' and p.get('ExecMainStatus') == '0'
        result['configurazione_persistente_caricata'] = (
            '/etc/systemd/system/iptm-mailguard-update.service.d/93-iptm-genietto-prova.conf'
            in p.get('DropInPaths', '').split())
        result['protect_system_strict'] = p.get('ProtectSystem') == 'strict'
        paths = {Path(s.lstrip('-+')) for s in p.get('ReadWritePaths', '').split()}
        for name, path in (('lock_condiviso', GLOBAL), ('lock_advisor', ADIR / 'control.lock')):
            info = {'in_ReadWritePaths': any(x in paths for x in (path, *path.parents))}
            try:
                trusted(path.parent)
                st = path.lstat()
                info['file'] = 'protetto' if file_safe(st) and not st.st_mode & 0o077 else 'da verificare'
            except FileNotFoundError:
                info['file'] = 'assente'
            result[name] = info
        hashes = {}
        for file, digest in KNOWN.items():
            try:
                actual = hashlib.sha256(checked_bytes(file, 2**21)).hexdigest()
                hashes[file.name] = actual == digest
                if file.name == 'operator_insights.py':
                    result['broker_con_correzione_4ac4991'] = actual == BROKER_QA
            except (Stop, OSError):
                hashes[file.name] = 'non verificato'
        result['impronte_IPTM_712_MailGuard_4412'] = hashes
        row = json.loads(checked_bytes(UPDATE / 'advisor-result-v441.json', 8192))
        if row.get('state') in ('native', 'busy', 'ready', 'error') and type(row.get('created')) is int:
            result.update(stato=row['state'], eta_s=max(0, int(time.time()) - row['created']))
    except (OSError, Stop, ValueError, TypeError, IndexError, AttributeError, RecursionError, subprocess.SubprocessError):
        result['verifica_parziale'] = True
    return result


def interrupt(*_):
    raise KeyboardInterrupt


def main(args):
    os.umask(0o077)
    for sig in (signal.SIGTERM, signal.SIGHUP):
        signal.signal(sig, interrupt)
    out = {'esito': 'nessuna modifica dei permessi'}
    try:
        require(os.geteuid() == 0, 'eseguire da root')
        require(args in ([], ['--verifica'], ['--applica']), 'selezionare --verifica oppure --applica')
        out['Genietto_sola_lettura'] = advisor()
        protect(args == ['--applica'], out)
        out['fase'] = 'conclusa'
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
