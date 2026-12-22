#!/usr/bin/env python3
"""Real PHP HTTP fixture, never calls the real privileged helper.
Only two fixture-specific path constants are changed in a temporary copy.
No system files, live firewall, IPSet, APT or systemd operations.
"""
import json,os,pathlib,pwd,shutil,socket,subprocess,tempfile,time,urllib.request
from unittest.mock import patch
import test_genietto_stateful as t
ROOT=t.ROOT

def main():
    with tempfile.TemporaryDirectory(prefix='iptm-browser-',dir='/tmp') as td:
        d=pathlib.Path(td);d.chmod(0o755)
        release=d/'release';release.mkdir();web=d/'web';web.mkdir();data=d/'data';data.mkdir(mode=0o700);sessions=d/'sessions';sessions.mkdir(mode=0o700)
        for name in ('modules','actions','assets'):shutil.copytree(ROOT/name,release/name)
        # The app code remains unchanged except the two paths redirected to
        # this temporary fixture. Root helper is a deny-by-default stub.
        loader=(ROOT/'loader/iptables-manager.php').read_text();old="define('IPTM_RELEASE_DIR', '/usr/local/lib/iptables-manager/web/releases/7.1.10');";assert loader.count(old)==1
        (web/'iptables-manager.php').write_text(loader.replace(old,f"define('IPTM_RELEASE_DIR', '{release}');"))
        conf=d/'web.json';bootstrap=release/'modules/00_bootstrap.php';s=bootstrap.read_text();old="const WEB_CONF = '/etc/iptables-manager.web.json';";assert s.count(old)==1;bootstrap.write_text(s.replace(old,f"const WEB_CONF = '{conf}';"))
        rules=d/'rules.v4';rules.write_text(t.LIVE);before=rules.read_bytes()
        fixture=d/'fixture-sudo';result_file=data/'simulation-fixture.json';payload_file=data/'submitted-fixture.json'
        result,_=t.Stateful().run_pipeline()
        result_file.write_text(json.dumps(result));result_file.chmod(0o644)
        fixture.write_text('''#!/usr/bin/python3
import json, pathlib, sys
args=sys.argv[1:]
root=pathlib.Path(__file__).parent/'data'
if args==['-n','/usr/bin/false','advisor','status']:
    r={'ok':True,'config':{'provider':'native','model':'','host':'127.0.0.1','port':11434},'report':{'status':'complete','samples':6,'areas':['dns'],'recommendations':[]},'ai':{},'coverage':{},'local':{}}
    if (root/'submitted-fixture.json').exists():r['simulation']=json.loads((root/'simulation-fixture.json').read_text())
    print(json.dumps(r))
elif args==['-n','/usr/bin/false','advisor','simulate']:
    p=json.load(sys.stdin)
    if p.get('chain')!='CT_EXISTING' or p.get('in')!='bond0' or p.get('reply_in')!='wg0' or p.get('out')!='' or p.get('sport')!=40000 or p.get('confirm') is not True:sys.exit(1)
    (root/'submitted-fixture.json').write_text(json.dumps(p)); print('{"ok":true}')
elif args==['-n','/usr/bin/false','version']:
    print('7.1.10')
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
                        if urllib.request.urlopen(url+'?iptm_health=1',timeout=.5).read()==b'IPTM_HEALTH 7.1.10':break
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
                page=get(url+'?p=advisor');assert 'Analisi intelligente IPTM' in page.get_text(),page.get_text()[:1000]
                form=page.select_one('#ct-proto').find_parent('form');assert form.select_one('input[name=chain]')['value']=='CT_EXISTING'
                values={'src':t.A,'dst':t.B,'proto':'tcp','sport':'40000','port':'443','in':'bond0','reply_in':'wg0','confirm':'1'}
                # Reject missing CSRF, then submit the actual protected form.
                invalid=dict(form_fields(form),**values);invalid.pop('csrf',None)
                session.post(url,data=invalid,timeout=20,allow_redirects=True);assert not payload_file.exists()
                page=get(url+'?p=advisor');form=page.select_one('#ct-proto').find_parent('form');submit(form,dict(values,reply_in='wg0;bad'));assert not payload_file.exists()
                page=get(url+'?p=advisor');form=page.select_one('#ct-proto').find_parent('form');page=submit(form,values)
                page=get(url+'?p=advisor');assert 'Ultimo confronto Conntrack (solo locale)' in page.get_text(),page.get_text()[:1500]
                table=next(table for table in page.select('table') if 'Conntrack: confronto consultivo dei due versi' in table.get_text());text=table.get_text(' ',strip=True)
                assert all(x in text for x in ('Originale','Risposta','wg0','bond0','accept','drop','observed-binding')),text
                assert json.loads(payload_file.read_text())['chain']=='CT_EXISTING';assert rules.read_bytes()==before
                assert 'Fatal error' not in page.get_text()
                print('PASS: real PHP HTTP authentication, CSRF rejection, typed CT_EXISTING payload, paired result table, invalid interface rejected; rules unchanged; all privileged commands denied')
            except Exception:
                print(log.read_text(errors='replace')[-7000:]);raise
            finally:
                import signal
                try:os.killpg(server.pid,signal.SIGTERM)
                except ProcessLookupError:pass
                try:server.wait(timeout=5)
                except subprocess.TimeoutExpired:server.kill()
if __name__=='__main__':main()
