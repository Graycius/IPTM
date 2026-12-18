#!/usr/bin/python3 -IB
"""Preflight di sola lettura per IPTM e MailGuard.

Nessun aggiornamento, riavvio o comando di ripristino. Riconosce il
percorso fisso del programma di recupero senza importarlo né eseguirlo.
Non legge chiavi, indirizzi di rete o contenuto delle caselle.
"""
import ast
import json
import os
from pathlib import Path
import re
import stat
import subprocess
import sys
import time

ROOT = Path('/usr/local/lib/iptables-manager')
RECOVERY = ROOT / 'iptm-update-rescue.py'
LOADERS = (Path('/var/www/iptables-manager.php'), Path('/var/www/iptm/iptables-manager.php'))
UNKNOWN = 'non verificato'
SERVICE = 'iptm-mailguard-update.'
ENV = {'LC_ALL':'C', 'PATH':'/usr/bin:/bin'}


def read_code(path):
    try:
        for folder in reversed(path.parents):
            m = folder.lstat()
            if m.st_uid or not stat.S_ISDIR(m.st_mode) or m.st_mode & 0o022:
                return None
        fd = os.open(path, os.O_RDONLY | os.O_NONBLOCK | os.O_NOFOLLOW | os.O_CLOEXEC)
        with os.fdopen(fd, 'rb') as f:
            m = os.fstat(fd)
            if (not stat.S_ISREG(m.st_mode) or m.st_uid or m.st_nlink != 1
                    or m.st_mode & 0o022 or not 1 <= m.st_size <= 1024**2):
                return None
            raw = f.read(m.st_size + 1)
            if len(raw) != m.st_size or os.fstat(fd).st_ctime_ns != m.st_ctime_ns:
                return None
            return raw
    except OSError:
        return None


def target(code):
    if not code:
        return UNKNOWN
    try:
        assignments = {}
        for node in ast.parse(code.decode('utf-8')).body:
            if isinstance(node, ast.Assign) and len(node.targets) == 1 and isinstance(node.targets[0], ast.Name):
                assignments.setdefault(node.targets[0].id, []).append(node.value)
        (web,) = assignments.get('WEB', [])
        (rows,) = assignments.get('TARGETS', [])
        if (isinstance(rows, (ast.List, ast.Tuple)) and rows.elts and isinstance(rows.elts[-1],ast.Name)
                and rows.elts[-1].id == 'WEB' and isinstance(web, ast.Call) and len(web.args)==1
                and isinstance(web.func, ast.Name) and web.func.id in ('P','Path')
                and isinstance(web.args[0], ast.Constant)):
            for path in LOADERS:
                if web.args[0].value == str(path):
                    return str(path)
        return 'schema diverso'
    except (SyntaxError, ValueError, RecursionError, UnicodeError):
        return 'schema diverso'


def version(code, pattern):
    m = re.search(pattern, code or b'', re.M)
    return m[1].decode() if m else UNKNOWN


def backup_mount():
    try:
        result = subprocess.run(['/usr/bin/mountpoint', '-q', '/mnt/iptm-backup'],
                                env=ENV, timeout=4, stdin=subprocess.DEVNULL,
                                stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL)
        if result.returncode in (0, 32):
            return result.returncode == 0
        if not os.path.lexists('/mnt/iptm-backup'):
            return False
    except (OSError, subprocess.SubprocessError):
        pass
    return UNKNOWN


def iptm():
    found = {str(f):version(read_code(f),rb"APP_VERSION\s*=\s*'([0-9]{1,5}(?:\.[0-9]{1,5}){2,3})'")
             for f in LOADERS if os.path.lexists(f)}
    helper = version(read_code(Path('/usr/local/sbin/iptm-helper')),
                     rb'^# iptm-helper v([0-9]{1,5}(?:\.[0-9]{1,5}){2,3})\s')
    rescue = target(read_code(RECOVERY))
    match = UNKNOWN
    if len(found)==1 and rescue in map(str, LOADERS):
        match = rescue in found
    return {'loader':found,'helper':helper, 'percorso_fisso_del_recupero':rescue,
            'corrispondenza_percorsi':match,
            'programma_recupero_presente':os.path.lexists(RECOVERY),
            'unita_recupero':Path('/etc/systemd/system/iptm-update-recover.service').is_file(),
            'directory_recupero':Path('/var/lib/iptm-update-recovery').is_dir(),
            'transazione_pendente':os.path.lexists('/var/lib/iptm-update-recovery/pending.json'),
            'age':os.access('/usr/bin/age', os.X_OK), 'age_keygen':os.access('/usr/bin/age-keygen', os.X_OK),
            'config_backup_portatile':Path('/etc/iptm-portable-backup.json').is_file(),
            'destinazione_montata':backup_mount()}


def show(kind):
    fields='ActiveState,Result,ExecMainStatus,ExecMainStartTimestampMonotonic,ExecMainExitTimestampMonotonic,ProtectSystem,ReadWritePaths,DropInPaths'
    r=subprocess.run(['/usr/bin/systemctl','show','--all','--property='+fields,SERVICE+kind],env=ENV,
                     timeout=6,stdin=subprocess.DEVNULL, capture_output=True, check=True)
    return dict(row.split('=',1) for row in r.stdout.decode().splitlines() if '=' in row)


def monitor():
    out={'timer_attivo':UNKNOWN,'nuovi_cicli':[], 'due_successi_consecutivi':UNKNOWN}
    try:
        active=show('timer').get('ActiveState')=='active'
        out['timer_attivo']=active
        s=show('service')
        out['protezione_strict']=s.get('ProtectSystem')=='strict'
        out['lock_locale_in_scrittura']='/run/lock/iptm-mailguard-retention.lock' in {
            t.lstrip('+-') for t in s.get('ReadWritePaths','').split()}
        out['configurazione_persistente']=('/etc/systemd/system/iptm-mailguard-update.service.d/93-iptm-genietto-prova.conf'
                                          in s.get('DropInPaths','').split())
        if not active:
            return out
        last=max(int(s.get('ExecMainStartTimestampMonotonic') or 0),int(time.monotonic()*1e6))
        end=time.monotonic()+105
        results=out['nuovi_cicli']
        while time.monotonic()<end:
            time.sleep(1)
            s=show('service')
            begin=int(s.get('ExecMainStartTimestampMonotonic') or 0)
            stop=int(s.get('ExecMainExitTimestampMonotonic') or 0)
            if begin<=last or stop<begin or s.get('ActiveState') not in ('inactive','failed'):
                continue
            last=begin
            ok=s.get('ExecMainStatus')=='0' and s.get('Result')=='success' and s.get('ActiveState')=='inactive'
            results.append(ok)
            if len(results)>=2 and all(results[-2:]):
                out['due_successi_consecutivi']=show('timer').get('ActiveState')=='active'
                return out
        if len(results)>=2:
            out['due_successi_consecutivi']=False
    except (OSError,ValueError,subprocess.SubprocessError):
        pass
    return out


if __name__=='__main__':
    if os.geteuid() or sys.argv[1:] not in ([], ['--solo-iptm']):
        sys.exit('Esegui da root, senza opzioni o con --solo-iptm')
    report={'scopo':'Sola lettura. Non avvia il servizio e non installa software.', 'IPTM':iptm()}
    if len(sys.argv)==1:
        report['MailGuard']=monitor()
    print(json.dumps(report,ensure_ascii=False,indent=2))
