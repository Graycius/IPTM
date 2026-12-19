"""Shared generator of standalone MailGuard QA scripts (development only)."""
import argparse
import base64
import hashlib
from pathlib import Path
import re
import textwrap
import zipfile


def main(version, *, audited_digest=None):
    """Keep the original CLI and version-specific archive contract."""
    parser = argparse.ArgumentParser(
        description=f'Generate standalone MailGuard {version} QA updater from a verified archive.')
    parser.add_argument('--package', type=Path, required=True)
    parser.add_argument('--out', type=Path, required=True)
    parser.add_argument('--source-commit', required=True)
    if audited_digest is None:
        parser.add_argument('--expected-sha256', required=True)
    args = parser.parse_args()
    if not re.fullmatch(r'[0-9a-f]{40}', args.source_commit):
        raise SystemExit('Invalid source commit')
    if args.package.stat().st_size > 8 * 1024 * 1024:
        raise SystemExit('Archive too large')
    raw = args.package.read_bytes()
    digest = hashlib.sha256(raw).hexdigest()
    if audited_digest is not None:
        if digest != audited_digest:
            raise SystemExit('Unexpected audited archive digest')
    elif not re.fullmatch(r'[0-9a-f]{64}', args.expected_sha256) or digest != args.expected_sha256:
        raise SystemExit('Unexpected QA archive digest')
    compact = version.replace('.', '')
    with zipfile.ZipFile(args.package) as archive:
        names = sorted(archive.namelist())
        # Both published QA archives have this inventory. The historical
        # 4.4.13 archive is additionally pinned to an exact audited digest.
        fixed = {'INSTALLA.sh', 'README.md', 'backup_admin.py',
                 f'build_{compact}.py', 'full_update.py', 'install_401.py',
                 f'install_{compact}.py', 'update_worker.py',
                 f'MailGuard_Rspamd_{version}_UPDATE_SSH.zip'}
        modules = set(names) - fixed
        if (len(names) != 33 or len(set(names)) != 33 or not fixed.issubset(names)
                or len(modules) != 24
                or any(not re.fullmatch(r'src/mailguard_modules316/(?:__init__|u[0-9]{2}_[a-z0-9_]+)\.py', n)
                       for n in modules)
                or archive.testzip() is not None):
            raise SystemExit('Unexpected archive inventory')
    head, foot = render(names, raw, digest)
    def substitute(template):
        return (template.replace('VERSION_PLACEHOLDER', version)
                .replace('COMPACT_PLACEHOLDER', compact)
                .replace('SOURCE_COMMIT_PLACEHOLDER', args.source_commit))
    with args.out.open('x', encoding='utf-8', newline='\n') as stream:
        stream.write(substitute(head) + '\n'.join(textwrap.wrap(base64.b64encode(raw).decode(), 76))
                     + '\n' + substitute(foot))
    args.out.chmod(0o755)
    print(args.out, args.out.stat().st_size, digest)


def render(names, raw, digest):
    head=r'''#!/bin/bash
# MailGuard VERSION_PLACEHOLDER - aggiornamento autonomo, candidato QA (non release stabile).
# Sorgenti: Graycius/IPTM, commit della build SOURCE_COMMIT_PLACEHOLDER.
# Nessun download, modifica LDAP, upgrade dipendenze o cambio HTTP/HTTPS.
# Prima: bash "$0" --verify-only. Applicazione esplicita: sudo bash "$0" --apply.
# Non interrompere l'installer: il suo health check/rollback conserva lo stato.
set -euo pipefail
umask 077
export PATH=/usr/sbin:/usr/bin:/sbin:/bin
unset PYTHONPATH PYTHONHOME PYTHONSTARTUP PYTHONUSERBASE BASH_ENV ENV MAILGUARD_FULL_JOB_TOKEN
usage() {
    printf '%s\n' 'MailGuard VERSION_PLACEHOLDER - aggiornamento autonomo (candidato QA)' \
        '  bash MailGuard_VERSION_PLACEHOLDER_AGGIORNAMENTO_DIRETTO_QA.sh --verify-only' \
        '  sudo bash MailGuard_VERSION_PLACEHOLDER_AGGIORNAMENTO_DIRETTO_QA.sh --apply' \
        'La verifica non modifica MailGuard. Applicare solo dopo backup e collaudo del sistema reale.'
}
case "${1:-}" in
    --help|-h) if [ "$#" -eq 1 ]; then usage; exit 0; else usage >&2; exit 2; fi ;;
    --verify-only|--apply) if [ "$#" -ne 1 ]; then usage >&2; exit 2; fi; mode="$1" ;;
    *) usage >&2; exit 2 ;;
esac
if [ "$mode" = --apply ] && [ "$EUID" -ne 0 ]; then
    printf '%s\n' 'ERRORE: --apply richiede root.' >&2; exit 1
fi
[ -x /usr/bin/python3 ] && [ -x /usr/bin/base64 ] && [ -x /usr/bin/mktemp ] || { printf '%s\n' 'ERRORE: Python 3 e strumenti base non disponibili.' >&2; exit 1; }
work=$(/usr/bin/mktemp -d /tmp/mailguard-COMPACT_PLACEHOLDER.XXXXXXXX)
cleanup() { /usr/bin/rm -rf -- "$work"; }
trap cleanup EXIT
trap 'exit 130' INT
trap 'exit 143' TERM
printf '%s\n' 'Verifica del pacchetto incorporato...'
/usr/bin/base64 --decode > "$work/payload.zip" <<'MAILGUARD_ARCHIVE_COMPACT_PLACEHOLDER'
'''
    py='''import hashlib, hmac, json, stat, sys, zipfile
from pathlib import Path
work=Path(sys.argv[1]); raw=work/'payload.zip'; target=work/'payload'
expected='''+repr(names)+'''
def need(ok,why):
    if not ok: raise SystemExit('ERRORE: '+why)
need(raw.stat().st_size=='''+str(len(raw))+''', 'dimensione archivio incorporato')
need(hmac.compare_digest(hashlib.sha256(raw.read_bytes()).hexdigest(),'''+repr(digest)+'''), 'integrità archivio incorporato')
target.mkdir(mode=0o700)
with zipfile.ZipFile(raw) as z:
    entries=z.infolist()
    need(len(entries)==len(expected) and sorted(x.filename for x in entries)==expected,'inventario inatteso')
    need(sum(x.file_size for x in entries)<=8*1024*1024,'archivio espanso troppo grande')
    for x in entries:
        need(not x.is_dir() and not x.flag_bits&1 and x.compress_type in (zipfile.ZIP_STORED,zipfile.ZIP_DEFLATED) and stat.S_IFMT(x.external_attr>>16) in (0,stat.S_IFREG) and x.file_size<=2*1024*1024,'voce ZIP non ammessa')
    need(z.testzip() is None,'CRC non valido')
    for x in entries:
        p=target/x.filename
        p.parent.mkdir(mode=0o700,parents=True,exist_ok=True)
        with p.open('xb') as f: f.write(z.read(x))
        p.chmod(0o600)
print('Archivio VERSION_PLACEHOLDER integro, inventario verificato.')
'''
    foot=r'''MAILGUARD_ARCHIVE_COMPACT_PLACEHOLDER
/usr/bin/python3 -I -B - "$work" <<'MAILGUARD_VERIFY_COMPACT_PLACEHOLDER'
'''+py+r'''MAILGUARD_VERIFY_COMPACT_PLACEHOLDER
cd "$work/payload"
# L'installer nativo deve poter importare i moduli locali, ma non quelli
# dell'utente né percorsi Python ereditati. Conservare il suo lock e rollback.
if [ "$mode" = --apply ]; then
    printf '%s\n' 'Applicazione esplicita: avvio installer nativo (preflight, backup, health check e rollback).' '''+r'''
else
    printf '%s\n' 'Modalità sola verifica: nessuna scrittura sul sistema MailGuard.'
fi
/usr/bin/env -i PATH=/usr/sbin:/usr/bin:/sbin:/bin LANG=C.UTF-8 LC_ALL=C.UTF-8 /usr/bin/python3 -B -E -s install_COMPACT_PLACEHOLDER.py "$mode"
'''
    return head, foot
