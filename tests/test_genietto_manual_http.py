#!/usr/bin/env python3
"""Real PHP manual-proposal HTTP fixture; no real privileged helper.
Only two fixture-specific path constants are changed in a temporary copy.
No system files, live firewall, IPSet, APT or systemd operations.
"""
import json,os,pathlib,pwd,shutil,socket,subprocess,tempfile,time,urllib.request
ROOT=pathlib.Path(__file__).resolve().parents[1]

def main():
    with tempfile.TemporaryDirectory(prefix='iptm-browser-',dir='/tmp') as td:
        d=pathlib.Path(td);d.chmod(0o755)
        release=d/'release';release.mkdir();web=d/'web';web.mkdir();data=d/'data';data.mkdir(mode=0o700);sessions=d/'sessions';sessions.mkdir(mode=0o700)
        for name in ('modules','actions','assets'):shutil.copytree(ROOT/name,release/name)
        # The app code remains unchanged except the two paths redirected to
        # this temporary fixture. Root helper is a deny-by-default stub.
        loader=(ROOT/'loader/iptables-manager.php').read_text();old="define('IPTM_RELEASE_DIR', '/usr/local/lib/iptables-manager/web/releases/7.1.12');";assert loader.count(old)==1
        (web/'iptables-manager.php').write_text(loader.replace(old,f"define('IPTM_RELEASE_DIR', '{release}');"))
        conf=d/'web.json';bootstrap=release/'modules/00_bootstrap.php';s=bootstrap.read_text();old="const WEB_CONF = '/etc/iptables-manager.web.json';";assert s.count(old)==1;bootstrap.write_text(s.replace(old,f"const WEB_CONF = '{conf}';"))
        rules=d/'rules.v4'
        wide='-A INPUT -i bond0 -s 192.0.2.0/24 -p tcp --dport 8000:8002 -j ACCEPT'
        narrow='-A INPUT -i bond0 -s 192.0.2.2/32 -p tcp --dport 8001 -j ACCEPT'
        other='-A INPUT -i bond0 -s 192.0.2.3/32 -p tcp --dport 8002 -j ACCEPT'
        rules.write_text('\n'.join(['*filter',':INPUT DROP [0:0]',':FORWARD DROP [0:0]',':OUTPUT ACCEPT [0:0]',wide,narrow,other,'COMMIT','']))
        before=rules.read_bytes();fixture=d/'fixture-sudo';payload_file=data/'tested-fixture.txt'
        fixture.write_text('''#!/usr/bin/python3
import pathlib,sys
args=sys.argv[1:];root=pathlib.Path(__file__).parent
if args==['-n','/usr/bin/false','save']:sys.stdout.write((root/'rules.v4').read_text())
elif args==['-n','/usr/bin/false','test']:
    raw=sys.stdin.read();(root/'data'/'tested-fixture.txt').write_text(raw)
    if 'COMMIT' not in raw or '8001 -j ACCEPT' in raw or '8002 -j ACCEPT' not in raw:sys.exit(1)
elif args==['-n','/usr/bin/false','version']:print('7.1.12')
else:sys.exit(1)
''');fixture.chmod(0o755)
        conf.write_text(json.dumps({'DATA_DIR':str(data),'RULES_FILE':str(rules),'ALLOWED_NETS':['127.0.0.0/8'],'BIN_SUDO':str(fixture),'HELPER':'/usr/bin/false','BIN_IP':'/usr/bin/false'}))
        user=pwd.getpwnam('www-data');os.chown(data,user.pw_uid,user.pw_gid);os.chown(sessions,user.pw_uid,user.pw_gid)
        with socket.socket() as sock:sock.bind(('127.0.0.1',0));port=sock.getsockname()[1]
        url=f'http://127.0.0.1:{port}/iptables-manager.php';log=d/'server.log'
        with log.open('wb') as out:
            server=subprocess.Popen(['runuser','-u','www-data','--','php','-d','session.save_path='+str(sessions),'-d','display_errors=0','-S',f'127.0.0.1:{port}','-t',str(web)],stdout=out,stderr=subprocess.STDOUT,start_new_session=True)
            try:
                for _ in range(50):
                    try:
                        if urllib.request.urlopen(url+'?iptm_health=1',timeout=.5).read()==b'IPTM_HEALTH 7.1.12':break
                    except OSError:time.sleep(.1)
                else:raise RuntimeError('server not ready')
                import requests
                from bs4 import BeautifulSoup
                session=requests.Session();session.trust_env=False
                def get(u):
                    r=session.get(u,timeout=20);r.raise_for_status();return BeautifulSoup(r.text,'html.parser')
                def form_fields(form):return {e['name']:e.get('value','') for e in form.select('input[type=hidden][name]')}
                def submit(form,values):
                    r=session.post(url,data=dict(form_fields(form),**values),timeout=30,allow_redirects=True);r.raise_for_status();return BeautifulSoup(r.text,'html.parser')
                page=get(url);assert 'Prima configurazione' in page.get_text();token=(data/'setup-token.txt').read_text().strip();password='Fixture-local-only-83!'
                form=page.select_one('input[name=token]').find_parent('form');page=submit(form,{'token':token,'pw':password,'pw2':password})
                assert page.select_one('input[name=pw]') is not None, page.get_text()[:1000]
                page=submit(page.select_one('input[name=pw]').find_parent('form'),{'pw':password})
                def audit_page():return get(url+'?p=rulesaudit&genietto_audit=1')
                page=audit_page();panel=page.select_one('#genietto-manual');assert panel is not None, page.get_text()[:1000]
                form=panel.select_one('form');choices=form.select('input[name="manual_ids[]"]');assert len(choices)==2, panel.get_text()
                values={'manual_ids[]':choices[0]['value']}
                invalid=dict(form_fields(form),**values);invalid.pop('csrf',None)
                session.post(url,data=invalid,timeout=20,allow_redirects=True);assert not payload_file.exists()
                page=audit_page();form=page.select_one('#genietto-manual form');values={'manual_ids[]':form.select('input[name="manual_ids[]"]')[0]['value']}
                submit(form,dict(values,semantic_sha='0'*64));assert not payload_file.exists()
                page=audit_page();form=page.select_one('#genietto-manual form');submit(form,{'manual_ids[]':'MAN-INVENTED'});assert not payload_file.exists()
                # An unavailable audit journal must not silently permit a draft mutation.
                journal=data/'audit.log';saved_journal=data/'audit.fixture.saved'
                journal.rename(saved_journal);journal.mkdir(mode=0o700)
                page=audit_page();form=page.select_one('#genietto-manual form');choices=form.select('input[name="manual_ids[]"]');submit(form,{'manual_ids[]':choices[0]['value']})
                assert not (data/'draft.rules').exists(),'draft written without audit intent'
                journal.rmdir();saved_journal.rename(journal)
                page=audit_page();form=page.select_one('#genietto-manual form');choices=form.select('input[name="manual_ids[]"]');submit(form,{'manual_ids[]':choices[0]['value']})
                draft=data/'draft.rules';assert draft.exists(), 'no verified draft saved'
                expected=before.replace((narrow+'\n').encode(),b'');assert draft.read_bytes()==expected
                assert payload_file.read_bytes()==expected and rules.read_bytes()==before
                backups=list((data/'backups').glob('rules.v4.*'));assert any(p.read_bytes()==before for p in backups)
                print('PASS: authenticated manual proof, CSRF, stale/forged selection rejection, exact validated draft, backup, live rules unchanged')
            except Exception:
                print(log.read_text(errors='replace')[-7000:]);raise
            finally:
                import signal
                try:os.killpg(server.pid,signal.SIGTERM)
                except ProcessLookupError:pass
                try:server.wait(timeout=5)
                except subprocess.TimeoutExpired:server.kill()
if __name__=='__main__':main()
