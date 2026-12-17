from pathlib import Path
import argparse, hashlib, base64, re, textwrap, zipfile
parser=argparse.ArgumentParser(description='Generate standalone MailGuard 4.4.13 QA updater from the audited complete archive.')
parser.add_argument('--package',type=Path,required=True)
parser.add_argument('--out',type=Path,required=True)
parser.add_argument('--source-commit',required=True)
args=parser.parse_args()
if not re.fullmatch(r'[0-9a-f]{40}',args.source_commit):raise SystemExit('Invalid source commit')
p=args.package
if p.stat().st_size>8*1024*1024:raise SystemExit('Archive too large')
raw=p.read_bytes(); digest=hashlib.sha256(raw).hexdigest()
if digest!='ab29ea531e4528ff75a256b0bde6f4dd8d78a23f0e231961c355047e0903cf3d':raise SystemExit('Unexpected audited archive digest')
with zipfile.ZipFile(p) as z:
    names=sorted(z.namelist()); assert len(names)==33 and z.testzip() is None
head=r'''#!/bin/bash
# MailGuard 4.4.13 - aggiornamento autonomo, candidato QA (non release stabile).
# Sorgenti: Graycius/IPTM, commit della build SOURCE_COMMIT_PLACEHOLDER.
# Nessun download, modifica LDAP, upgrade dipendenze o cambio HTTP/HTTPS.
# Prima: bash "$0" --verify-only. Applicazione esplicita: sudo bash "$0" --apply.
# Non interrompere l'installer: il suo health check/rollback conserva lo stato.
set -euo pipefail
umask 077
export PATH=/usr/sbin:/usr/bin:/sbin:/bin
unset PYTHONPATH PYTHONHOME PYTHONSTARTUP PYTHONUSERBASE BASH_ENV ENV MAILGUARD_FULL_JOB_TOKEN
usage() {
    printf '%s\n' 'MailGuard 4.4.13 - aggiornamento autonomo (candidato QA)' \
        '  bash MailGuard_4.4.13_AGGIORNAMENTO_DIRETTO_QA.sh --verify-only' \
        '  sudo bash MailGuard_4.4.13_AGGIORNAMENTO_DIRETTO_QA.sh --apply' \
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
work=$(/usr/bin/mktemp -d /tmp/mailguard-4413.XXXXXXXX)
cleanup() { /usr/bin/rm -rf -- "$work"; }
trap cleanup EXIT
trap 'exit 130' INT
trap 'exit 143' TERM
printf '%s\n' 'Verifica del pacchetto incorporato...'
/usr/bin/base64 --decode > "$work/payload.zip" <<'MAILGUARD_ARCHIVE_4413'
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
print('Archivio 4.4.13 integro, inventario verificato.')
'''
foot=r'''MAILGUARD_ARCHIVE_4413
/usr/bin/python3 -I -B - "$work" <<'MAILGUARD_VERIFY_4413'
'''+py+r'''MAILGUARD_VERIFY_4413
cd "$work/payload"
# L'installer nativo deve poter importare i moduli locali, ma non quelli
# dell'utente né percorsi Python ereditati. Conservare il suo lock e rollback.
if [ "$mode" = --apply ]; then
    printf '%s\n' 'Applicazione esplicita: avvio installer nativo (preflight, backup, health check e rollback).' 
else
    printf '%s\n' 'Modalità sola verifica: nessuna scrittura sul sistema MailGuard.'
fi
/usr/bin/env -i PATH=/usr/sbin:/usr/bin:/sbin:/bin LANG=C.UTF-8 LC_ALL=C.UTF-8 /usr/bin/python3 -B -E -s install_4413.py "$mode"
'''
script=args.out
head=head.replace("SOURCE_COMMIT_PLACEHOLDER",args.source_commit)
with script.open("x",encoding="utf-8",newline="\n") as f:f.write(head+'\n'.join(textwrap.wrap(base64.b64encode(raw).decode(),76))+'\n'+foot)
script.chmod(0o755)
print(script,script.stat().st_size,digest)
