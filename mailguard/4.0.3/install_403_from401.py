#!/usr/bin/env python3
"""MailGuard 4.0.3 direct upgrade from 4.0.1. Reuses the 4.0.1 transactional deployment engine."""
import argparse, inspect, io, json, os, signal, sys, tempfile, zipfile
from pathlib import Path
import build_403 as builder
HERE=Path(__file__).resolve().parent
# The complete update bundle includes the unchanged 4.0.1 deployment engine.
if not (HERE/'install_401.py').is_file():
    sys.path.insert(0,str(HERE.parent/'4.0.1'))
import install_401 as deployment
VERSION='4.0.3'
BASE_CODE='920bb80c3303f2b3316a3d739eaf9ab40098a4d875653690c5940fddfe7816ae'
BASE_MODULE='d11f9a564fa5bad481ac7ab649b5a1a4f6295e9e36cc6922686c1bc18fab7d53'
BASE401_CODE='e4804da47085f18be3c5ea37385314c321126b3037a93cb6389afe02b23dd686'
BASE401_MODULE='4b66bc22821d9f54a985964cb463beb982cdbb64efd3311b34cc054d202763e4'
ORIGINAL_APPLY=inspect.getsource(deployment.apply)
def configure():
    # Keep the maintenance/drain/backup/health/rollback logic intact.
    source=ORIGINAL_APPLY.replace('4.0.1','4.0.3').replace('mailguard-pre-401-','mailguard-pre-403-')
    start=source.index('    require(versions in ')
    end=source.index('    require(active(CORE)',start)
    exact="    require(versions==['4.0.1'],'Versione installata non supportata: '+repr(versions))\n"
    exact+="    require(old[MOD] is not None and sha(old[APP])==BASE401_CODE and sha(old[MOD])==BASE401_MODULE,'Runtime 4.0.1 non identico alla base verificata')\n"
    source=source[:start]+exact+source[end:]
    deployment.BASE401_CODE=BASE401_CODE
    deployment.BASE401_MODULE=BASE401_MODULE
    deployment.VERSION=VERSION
    exec(compile(source,'<mailguard-403-deployment>','exec'),deployment.__dict__)
def prepare(base):
    runtime,source=builder.build(base)
    with zipfile.ZipFile(io.BytesIO(base)) as z:
        old=json.loads(z.read('manifest.json'))
    builder.require(old['sha256']=={'mailguard.py':BASE_CODE,'mailguard_modules316.zip':BASE_MODULE},'Base 4.0.2 non valida')
    with zipfile.ZipFile(io.BytesIO(runtime)) as z:
        manifest=json.loads(z.read('manifest.json'))
    configure()
    deployment.EXPECTED=manifest
    deployment.PACKAGE_SHA=builder.sha(runtime)
    return runtime,source,manifest
def main():
    parser=argparse.ArgumentParser(description=__doc__)
    group=parser.add_mutually_exclusive_group(required=True)
    group.add_argument('--verify-only',action='store_true')
    group.add_argument('--apply',action='store_true')
    parser.add_argument('--base-package',type=Path,default=HERE/'BASE_402.zip')
    parser.add_argument('--package',type=Path,default=HERE/'MailGuard_Rspamd_4.0.3_UPDATE_SSH.zip')
    args=parser.parse_args()
    builder.require(args.base_package.stat().st_size<2*1024*1024,'Base troppo grande')
    runtime,_,_=prepare(args.base_package.read_bytes())
    builder.require(args.package.stat().st_size<2*1024*1024 and args.package.read_bytes()==runtime,'Pacchetto fornito diverso dalla build riproducibile')
    with tempfile.TemporaryDirectory(prefix='mailguard-403-') as td:
        payload=deployment.verify(args.package,Path(td))
        if args.apply:
            deployment.apply(payload)
        else:
            print('MailGuard 4.0.3 verificata. Nessuna modifica al sistema.',flush=True)
def interrupted(signum,frame):
    raise KeyboardInterrupt
if __name__=='__main__':
    os.umask(0o077)
    signal.signal(signal.SIGTERM,interrupted)
    try:main()
    except KeyboardInterrupt:raise SystemExit('Interrotto.')
    except Exception as exc:raise SystemExit('ERRORE: '+type(exc).__name__+': '+str(exc))
