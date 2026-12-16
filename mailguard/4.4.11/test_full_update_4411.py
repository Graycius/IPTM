#!/usr/bin/env python3
"""Root-only official full update tests; real files/ZIP, simulated network/systemd."""
import hashlib, io, json, os, tempfile, types, zipfile
from pathlib import Path
from unittest.mock import patch
import backup_admin as admin
import full_update as f
m=admin.m
def check(v,msg):
    if not v:raise AssertionError(msg)
def reject(fn):
    try:fn()
    except (ValueError,RuntimeError,OSError,zipfile.BadZipFile):return
    raise AssertionError('Expected refusal')
def archive(extra=None):
    target='4.4.11'
    runtime=io.BytesIO()
    with zipfile.ZipFile(runtime,'w') as z:
        z.writestr('manifest.json',json.dumps({'version':target}))
        z.writestr('mailguard.py','VERSION="4.4.11"')
        z.writestr('mailguard_modules316.zip',b'fixture')
    files={n:b'fixture' for n in ('INSTALLA.sh','README.md','backup_admin.py','update_worker.py','full_update.py','install_401.py','build_4411.py','install_4411.py')}
    files.update({f'src/mailguard_modules316/{n}':b'fixture' for n in m.NAMES})
    files['MailGuard_Rspamd_4.4.11_UPDATE_SSH.zip']=runtime.getvalue()
    if extra:files.update(extra)
    buf=io.BytesIO()
    with zipfile.ZipFile(buf,'w',zipfile.ZIP_DEFLATED) as z:
        for k,v in files.items():z.writestr(k,v)
    return buf.getvalue()
def main():
    check(os.geteuid()==0,'root test')
    for u in ('http://github.com/x','https://github.com.evil.example/x','https://evil.example/x','https://user@github.com/x','https://github.com:444/x','file:///etc/passwd'):
        check(not f.allowed_url(u),'reject nonofficial redirect '+u)
    check(f.allowed_url('https://release-assets.githubusercontent.com/asset?token=fixture'),'official asset redirect')
    for v in ('4.4.11/../../x','4.03.1','4.4.11\n','4.4.11;sh','https://github.com'):
        reject(lambda v=v:f.parse_version(v))
    raw=archive();name='MailGuard_Rspamd_4.4.11_AGGIORNAMENTO_COMPLETO.zip'
    digest=hashlib.sha256(raw).hexdigest()
    def dl(url,limit):
        check(url.startswith(f.ORIGIN+'mailguard-v4.4.11/'),'fixed official release origin')
        return (digest+'  '+name+'\n').encode() if url.endswith('RELEASE_SHA256SUMS.txt') else raw
    with patch.object(f,'download',dl):
        check(f.official_archive('4.4.11')==raw,'official digest and archive')
    with patch.object(f,'download',lambda u,l:('0'*64+'  '+name+'\n').encode() if u.endswith('.txt') else raw):
        reject(lambda:f.official_archive('4.4.11'))
    with tempfile.TemporaryDirectory(prefix='mg430-full-test-') as td:
        root=Path(td);admin.INSTALL_DIR=root/'tools';admin.INSTALL_DIR.mkdir(mode=0o700)
        admin.LOCK_PATH=root/'lock';admin.SHARED_LOCK_PATH=root/'shared.lock';m.UPDATE=root/'update';m.UPDATE.mkdir(mode=0o755)
        m.STATE=root/'state';m.STATE.mkdir(mode=0o700);m.APP=root/'mailguard.py';m.APP.write_text('VERSION="4.3.0"')
        m.BACKUP_GUARD=root/'guard'
        path=root/'extract';path.mkdir()
        reject(lambda:f.extract_verified(archive({'../../etc/passwd':b'bad'}),'4.4.11',path))
        check(not list(path.iterdir()),'no extraction before full inventory check')
        check(f.extract_verified(raw,'4.4.11',path).name=='install_4411.py','exact archive contract')
        commands=[]
        def cmd(*args,**kwargs):commands.append(args);return ''
        def install(command,cwd,env,check):
            assert command==['/usr/bin/python3',str(cwd/'install_4411.py'),'--apply']
            assert 'MAILGUARD_FULL_JOB_TOKEN' in env
            assert f.read_job()['phase']=='installing'
            with patch.dict(os.environ,{'MAILGUARD_FULL_JOB_TOKEN':'bad'}):reject(lambda:f.allow_install('4.4.11'))
            with patch.dict(os.environ,{'MAILGUARD_FULL_JOB_TOKEN':env['MAILGUARD_FULL_JOB_TOKEN']}):f.allow_install('4.4.11')
            m.APP.write_text('VERSION="4.4.11"')
            return types.SimpleNamespace(returncode=0)
        with patch.object(admin,'current_payload',lambda:('4.3.0',b'',b'')),patch.object(admin,'load_registry',lambda:None),patch.object(admin,'check_journal',lambda:None),patch.object(m,'conflict',lambda:False),patch.object(m,'active',lambda u:False),patch.object(m,'cmd',cmd),patch.object(m,'wait_health',lambda v:True),patch.object(f,'official_archive',lambda v:raw),patch.object(f.subprocess,'run',install):
            reject(lambda:f.schedule('4.3.0'))
            f.schedule('4.4.11')
            check(f.pending() and f.read_job()['phase']=='scheduled','durable scheduled state')
            check(commands[0][0]=='systemd-run' and '--apply'==commands[0][-1],'fixed deferred unit')
            reject(lambda:f.schedule('4.4.11'))
            f.apply()
            check(f.read_job()['phase']=='complete' and not f.pending(),'complete only after installer and health')
            check(json.loads((m.UPDATE/'full-status430.json').read_text())['phase']=='complete','public status')
            reject(f.apply)
            check(f.read_job()['phase']=='complete','completed job not replayed or overwritten')
            f.schedule('4.4.11');f.cancel()
            check(f.read_job()['phase']=='failed' and not f.pending(),'guarded cancel')
    print('Official full update: URL allowlist, downgrade/invalid version, SHA mismatch, traversal, exact archive, durable job, cooperative authorization, replay and cancellation passed',flush=True)
if __name__=='__main__':main()
