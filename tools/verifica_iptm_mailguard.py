#!/usr/bin/python3 -IB
"""Rapporto locale per IPTM e MailGuard. Eseguire con /usr/bin/python3 -I -B.

Sola lettura. Non avvia servizi, non acquisisce lock e non contatta provider.
Emette solo campi predefiniti. Non legge password, chiavi, posta o regole.
Il confronto dei permessi usa come riferimento il setup pulito della candidata.
Il rapporto non certifica il ripristino, la connettività o l'idoneità al rilascio.
"""
import datetime
import grp
import hashlib
import platform
import json
import os
from pathlib import Path
import pwd
import re
import shutil
import stat
import subprocess

MG = 'iptm-mailguard'
ADMIN = Path('/usr/local/lib/iptm-mailguard-backup')
VERSION = r'([0-9]{1,3}\.[0-9]{1,3}\.[0-9]{1,4})'
WORKER = MG + '-update.service'
UNITS = (
    'apache2.service', 'iptm-notification.timer', 'iptm-qos-watchdog.service',
    'pihole-FTL.service', 'unbound.service', 'dnscrypt-proxy.service',
    'dnscrypt-proxy.socket', 'iptm-rspamd-redis.service', 'iptm-rspamd.service',
    MG + '.service', MG + '-web.service', MG + '-update.timer', WORKER,
    MG + '-backup.timer', MG + '-backup.service',
)
UNKNOWN = 'non verificato'
# Graycius/IPTM, main 6f674f0, RC1 c7ff042 e candidata 6d6441b.
IPTM_HASH = {'7.1.0': ('ecdd8bcd36f0856956ae3d0960fe1009ff7c20336a6bb9440e6743898da38ecf',
           '47fc4cdd436a8f646c1f432309c09a822d8e26ec4b1698d6f2032e08b109998c'),
 '7.1.1': ('dc28e1f8b61e10941964816ea822510a136d7b8ca09d65a192f0723683664b81',
           '73b6c5b7ed211c3e4f6c9eb8590dd6bc6d3e259ac97a63b9e6745ab5fff77a56'),
 '7.1.2': ('37f1ea6cc6d0e010d37c6b1ec30cf09bc2010ae98d509e63725b4e2658622b0f',
           '4b46de7465674461739b497bdadfbb721851bb296c846ada59e12d2499077ac4')}
MAIL_HASH = {'4.4.12': ('61b855e55ccf4e30e0c58fae0f4b02e175cb68196a91c55a2c8db5d25685be9b',
            '22e0bc1c480dbb6d2204e873f0e51d6410f612ff8682127638fc2c81a7a78fb4'),
 '4.4.13': ('0c1ca8ac043d0c3a90a44412c79373f164bcde6390af326e9626bfcd5dff7b5f',
            '338bc2d13455f92a0316a2b8cdcfc271423a2cfe324107164eee26f14987536e'),
 '4.4.14': ('8f27f42e78b1036243e2348b9ad4463e3f3d18334205599987d2b7c3211308af',
            'cbf89502c661a1fb493646e8488b0ec8a92587b03d8c0f4ff92ab6b113274ab2')}


def metadata(path):
    p = Path(path)
    for parent in reversed(p.parents):
        if not stat.S_ISDIR(parent.lstat().st_mode):
            raise ValueError('percorso indiretto')
    return p.lstat()


def read_prefix(path, size=4096):
    before = metadata(path)
    if not stat.S_ISREG(before.st_mode) or before.st_uid != 0 or before.st_nlink != 1:
        raise ValueError('file inatteso')
    fd = os.open(path, os.O_RDONLY | os.O_NOFOLLOW | os.O_NONBLOCK)
    try:
        if not os.path.samestat(before, os.fstat(fd)):
            raise ValueError('file cambiato')
        return os.read(fd, size).decode('utf-8', 'replace')
    finally:
        os.close(fd)


def version(path, pattern):
    try:
        match = re.search(pattern, read_prefix(path), re.MULTILINE)
        return match[1] if match else UNKNOWN
    except (OSError, ValueError):
        return UNKNOWN


def program_digest(path):
    before = metadata(path)
    if (not stat.S_ISREG(before.st_mode) or before.st_uid != 0 or before.st_nlink != 1
            or before.st_mode & 0o022 or not 0 < before.st_size <= 2 * 1024 * 1024):
        raise ValueError('programma non verificabile')
    fd = os.open(path, os.O_RDONLY | os.O_NOFOLLOW | os.O_NONBLOCK)
    with os.fdopen(fd, 'rb') as program:
        if not os.path.samestat(before, os.fstat(program.fileno())):
            raise ValueError('file cambiato')
        data = program.read(before.st_size + 1)
        if len(data) != before.st_size or before.st_ctime_ns != os.fstat(program.fileno()).st_ctime_ns:
            raise ValueError('file cambiato')
    return hashlib.sha256(data).hexdigest()


def match_build(paths, known):
    try:
        actual = tuple(program_digest(path) for path in paths)
        return next((v for v, hashes in known.items() if actual == hashes), 'nessuna corrispondenza')
    except (OSError, ValueError):
        return UNKNOWN


def system():
    try:
        data = platform.freedesktop_os_release()
    except OSError:
        data = {}
    return {'Debian_13': data.get('VERSION_ID') == '13' if data.get('ID') == 'debian' else UNKNOWN,
            'amd64': os.uname().machine == 'x86_64'}


def journal():
    try:
        raw = read_prefix(ADMIN / 'operation420.json', 4097)
        if len(raw) > 4096:
            return UNKNOWN
        data = json.loads(raw)
        phases = {'preparing', 'snapshot', 'replacing', 'checking', 'complete',
                  'refused', 'reverted', 'needs-recovery'}
        if not isinstance(data, dict) or data.get('phase') not in phases:
            return UNKNOWN
        if not all(re.fullmatch(VERSION, str(data.get(k))) for k in ('source', 'target')):
            return UNKNOWN
        return {k: data[k] for k in ('phase', 'source', 'target')}
    except FileNotFoundError:
        return 'assente'
    except (OSError, ValueError, TypeError, RecursionError):
        return UNKNOWN


def permissions(path, mode, owner='root', group='root', directory=False):
    try:
        info = metadata(path)
        if directory:
            good_type = stat.S_ISDIR(info.st_mode)
        else:
            good_type = stat.S_ISREG(info.st_mode) and info.st_nlink == 1
        if not good_type:
            return 'tipo o collegamento da verificare'
        uid = pwd.getpwnam(owner).pw_uid
        gid = grp.getgrnam(group).gr_gid
        if (info.st_uid, info.st_gid) != (uid, gid):
            return 'proprietario o gruppo diverso'
        actual = stat.S_IMODE(info.st_mode)
        return 'ok' if actual == mode else f'modo {actual:04o}, atteso {mode:04o}'
    except FileNotFoundError:
        return 'assente'
    except (KeyError, OSError, ValueError):
        return UNKNOWN


def setup_comparison():
    checks = {
        'iptm.dati': ('/var/lib/iptables-manager', 0o700, 'www-data', 'www-data', True),
        'iptm.sudoers': ('/etc/sudoers.d/iptm', 0o440),
        'iptm.ripristino': ('/var/lib/iptm-update-recovery', 0o700, 'root', 'root', True),
        'mailguard.config': ('/etc/iptm-mailguard', 0o750, 'root', MG, True),
        'mailguard.stato': ('/var/lib/iptm-mailguard', 0o700, MG, MG, True),
        'mailguard.strumenti': (ADMIN, 0o700, 'root', 'root', True),
        'mailguard.proxy': ('/opt/iptm-mailguard/lighttpd.conf', 0o640, 'root', 'www-data'),
        'mailguard.accesso_iniziale_opzionale': ('/etc/iptm-mailguard/access.txt', 0o600),
        'rspamd.controller': ('/etc/rspamd/override.d/worker-controller.inc', 0o640, 'root', 'iptm-rspamd-io'),
    }
    for name in ('credentials.key', 'admin.json', 'rspamd-password', 'web.json'):
        checks['mailguard.' + name] = (Path('/etc/iptm-mailguard') / name, 0o640, 'root', MG)
    return {key: permissions(*args) for key, args in checks.items()}


def present(path):
    try:
        metadata(path)
        return True
    except FileNotFoundError:
        return False
    except (OSError, ValueError):
        return UNKNOWN


def backup():
    # Report only the age of the last manifest. Never open backup contents.
    root = Path('/var/backups/iptm-mailguard')
    try:
        if not stat.S_ISDIR(metadata(root).st_mode):
            return UNKNOWN
        newest = 0
        for item in root.iterdir():
            if not re.fullmatch(r'backup-[0-9]{10,24}', item.name):
                continue
            info = metadata(item)
            if not stat.S_ISDIR(info.st_mode) or info.st_uid or info.st_mode & 0o077:
                continue
            try:
                entry = metadata(item / 'SHA256SUMS.json')
            except FileNotFoundError:
                continue
            if stat.S_ISREG(entry.st_mode) and not entry.st_uid and entry.st_size:
                newest = max(newest, entry.st_mtime)
        if not newest:
            return 'manifest non trovato'
        age = datetime.datetime.now().timestamp() - newest
        return int(age // 3600) if age >= 0 else UNKNOWN
    except (OSError, ValueError):
        return UNKNOWN


def worker_policy(properties):
    def flag(name, options):
        value = properties.get(name)
        return value if value in options else UNKNOWN

    paths = properties.get('ReadWritePaths')
    def listed(path):
        if paths is None:
            return UNKNOWN
        return any(Path(word.lstrip('-+')) in (path, *path.parents) for word in paths.split())

    return {
        'ProtectSystem': flag('ProtectSystem', {'strict', 'full', 'yes', 'no'}),
        'ProtectHome': flag('ProtectHome', {'yes', 'no', 'read-only', 'tmpfs'}),
        'coord_lock_in_avvio': 'coord.lock' in properties['ExecStart'] if 'ExecStart' in properties else UNKNOWN,
        'ReadWritePaths_include_strumenti': listed(ADMIN),
        'ReadWritePaths_include_lock_locale': listed(Path('/run/lock/iptm-mailguard-retention.lock')),
        'ReadWritePaths_include_lock_condiviso': listed(Path('/run/iptm-software-update.lock')),
    }


def unit(name):
    fields = ['LoadState', 'ActiveState', 'SubState', 'UnitFileState', 'Result',
              'ExecMainStartTimestampMonotonic', 'ExecMainExitTimestampMonotonic', 'ExecMainStatus']
    if name == WORKER:
        fields.extend(['ProtectSystem', 'ProtectHome', 'ReadWritePaths', 'ExecStart'])
    try:
        proc = subprocess.run(['/usr/bin/systemctl', 'show', '--no-pager',
                               '--property=' + ','.join(fields), name],
                              env={'LC_ALL': 'C', 'PATH': '/usr/sbin:/usr/bin:/sbin:/bin'},
                              stdin=subprocess.DEVNULL, stdout=subprocess.PIPE,
                              stderr=subprocess.DEVNULL, text=True, timeout=3)
    except (OSError, subprocess.TimeoutExpired, UnicodeError):
        return UNKNOWN
    data = dict(line.split('=', 1) for line in proc.stdout.splitlines() if '=' in line)
    if data.get('LoadState') == 'not-found':
        return 'assente'
    if proc.returncode or data.get('LoadState') != 'loaded':
        return UNKNOWN
    fields_out = {}
    for prop in ('ActiveState', 'SubState', 'UnitFileState', 'Result'):
        value = data.get(prop, '')
        if re.fullmatch(r'[a-z0-9-]{1,32}', value):
            fields_out[prop] = value
    if name in (WORKER, MG + '-backup.service'):
        times = [data.get('ExecMain' + t + 'TimestampMonotonic', '') for t in ('Start', 'Exit')]
        if all(re.fullmatch(r'[0-9]{1,20}', t) for t in times):
            start, end = map(int, times)
            fields_out['esecuzione_conclusa_osservata'] = 0 < start <= end
            if 0 < start <= end and re.fullmatch(r'[0-9]{1,5}', data.get('ExecMainStatus', '')):
                fields_out['ExecMainStatus'] = int(data['ExecMainStatus'])
        else:
            fields_out['esecuzione_conclusa_osservata'] = UNKNOWN
    if name == WORKER:
        fields_out['configurazione'] = worker_policy(data)
    return fields_out or UNKNOWN


def resources():
    values = {}
    try:
        m = re.search(r'^MemAvailable:\s+([0-9]+) kB$', Path('/proc/meminfo').read_text(), re.M)
        if m:
            values['ram_disponibile_MiB'] = int(m[1]) // 1024
    except OSError:
        pass
    for folder in ('/var/lib', '/opt', '/root'):
        try:
            values['spazio_libero_MiB ' + folder] = shutil.disk_usage(folder).free // (1024 ** 2)
        except OSError:
            values['spazio_libero_MiB ' + folder] = UNKNOWN
    return values


def report():
    return {
        'scopo': 'Stato locale in sola lettura. Non certifica il rilascio.',
        'ora_utc': datetime.datetime.now(datetime.timezone.utc).isoformat(timespec='seconds'),
        'eseguito_da_root': os.geteuid() == 0,
        'versioni': {
            'IPTM_loader': version('/var/www/iptm/iptables-manager.php', r"^// APP_VERSION = '" + VERSION + "';"),
            'IPTM_helper': version('/usr/local/sbin/iptm-helper', r'^# iptm-helper v' + VERSION + r'\s'),
            'MailGuard': version('/opt/iptm-mailguard/mailguard.py', r'''^VERSION\s*=\s*['"]''' + VERSION + r'''['"]'''),
        },
        'piattaforma': system(),
        'corrispondenza_sha256_dei_file': {
            'IPTM_loader_e_helper': match_build(('/var/www/iptm/iptables-manager.php',
                                                 '/usr/local/sbin/iptm-helper'), IPTM_HASH),
            'MailGuard_runtime_e_moduli': match_build(('/opt/iptm-mailguard/mailguard.py',
                                                      '/opt/iptm-mailguard/mailguard_modules316.zip'), MAIL_HASH),
        },
        'ultima_transazione': journal(),
        'elementi_presenti': {
            'aggiornamento_IPTM_pendente': present('/var/lib/iptm-update-recovery/pending.json'),
            'transazione_amministrativa': present(ADMIN / 'admin-txn420'),
            'richiesta_MailGuard': present('/var/lib/iptm-mailguard/update-request.json'),
            'manutenzione': present('/var/lib/iptm-mailguard-update/maintenance'),
            'manutenzione_stato': present('/var/lib/iptm-mailguard/maintenance-v317'),
        },
        'ore_da_ultimo_manifest_backup_MailGuard': backup(),
        'permessi_rispetto_al_setup_712_4414': setup_comparison(),
        'unita': {name: unit(name) for name in UNITS},
        'risorse': resources(),
    }


if __name__ == '__main__':
    print(json.dumps(report(), indent=2, ensure_ascii=False))
