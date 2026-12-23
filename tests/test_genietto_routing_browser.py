#!/usr/bin/env python3
"""Real PHP/Chromium fixture, never calls the real privileged helper.
Only two fixture-specific path constants are changed in a temporary copy.
No system files, live firewall, IPSet, APT or systemd operations.
"""
import io,json,os,re,pathlib,pwd,shutil,socket,subprocess,tempfile,time,urllib.request
from unittest.mock import patch
from playwright.sync_api import sync_playwright
import test_genietto_routing as t
from qa_timings import report
ROOT=t.ROOT

def main():
    with tempfile.TemporaryDirectory(prefix='iptm-browser-',dir='/tmp') as td:
        output=pathlib.Path(os.environ.get('IPTM_TEST_BROWSER_OUT',td));output.mkdir(parents=True,exist_ok=True)
        d=pathlib.Path(td);d.chmod(0o755)
        release=d/'release';release.mkdir();web=d/'web';web.mkdir();data=d/'data';data.mkdir(mode=0o700);sessions=d/'sessions';sessions.mkdir(mode=0o700)
        for name in ('modules','actions','assets'):shutil.copytree(ROOT/name,release/name)
        # The app code remains unchanged except the two paths redirected to
        # this temporary fixture. Root helper is a deny-by-default stub.
        loader=(ROOT/'loader/iptables-manager.php').read_text();old="define('IPTM_RELEASE_DIR', '/usr/local/lib/iptables-manager/web/releases/7.1.12');";assert loader.count(old)==1
        (web/'iptables-manager.php').write_text(loader.replace(old,f"define('IPTM_RELEASE_DIR', '{release}');"))
        conf=d/'web.json';bootstrap=release/'modules/00_bootstrap.php';s=bootstrap.read_text();old="const WEB_CONF = '/etc/iptables-manager.web.json';";assert s.count(old)==1;bootstrap.write_text(s.replace(old,f"const WEB_CONF = '{conf}';"))
        rules=d/'rules.v4';rules.write_text(t.LIVE);before=rules.read_bytes()
        fixture=d/'fixture-sudo';result_file=data/'simulation-fixture.json';payload_file=data/'submitted-fixture.json'
        saved=[]
        def collector(args,*rest):return ('ok',t.LIVE) if args[0]=='/usr/sbin/iptables-save' else t.route_response(args,*rest)
        def worker(a,**kw):return t.op.simulate_routed_pair(a) if 'simulate_routed' in a else t.op.simulate_pair(a['rules'],a['draft'],a['simulate'],a['evidence'],a['local_ips'],a['nonether'])
        with patch.object(t.op,'bounded_output',side_effect=collector),patch.object(t.op,'read_draft',return_value=t.DRAFT),patch.object(t.op,'current_local_ips',return_value=t.IPS),patch.object(t.op,'current_nonether',return_value=['wg0']),patch.object(t.op,'sample_ipsets',return_value={}),patch.object(t.op,'isolated_sample',side_effect=worker),patch.object(t.op,'asave',side_effect=lambda n,v:saved.append(v)):
            t.op.simulate_manual(dict(t.PACKET,chain='AUTO',confirm=True))
        result_file.write_text(json.dumps(saved[0]));result_file.chmod(0o644)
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
    if p.get('chain')!='AUTO' or p.get('in')!='bond0' or p.get('out')!='' or p.get('sport')!=40000 or p.get('confirm') is not True:sys.exit(1)
    (root/'submitted-fixture.json').write_text(json.dumps(p)); print('{"ok":true}')
elif args[:3]==['-n','/usr/bin/false','self-update'] and len(args)==7 and args[4:6]==['-','--stdin']:
    data=sys.stdin.buffer.read(8388609)
    if len(data)!=int(args[6]) or len(data)>8388608:sys.exit(1)
    (root/'received-update.zip').write_bytes(data)
    sys.exit(1) # The fixture never installs or executes the package.
elif args==['-n','/usr/bin/false','version']:
    print('7.1.12')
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
                with sync_playwright() as pw:
                    browser=pw.chromium.launch(executable_path=os.environ.get('IPTM_TEST_BROWSER_EXECUTABLE') or None,headless=True,args=['--no-sandbox','--disable-dev-shm-usage'])
                    page=browser.new_page(viewport={'width':1440,'height':1000});page.set_default_timeout(12000)
                    page.goto(url);page.get_by_text('Prima configurazione',exact=True).wait_for()
                    token=(data/'setup-token.txt').read_text().strip();password='Fixture-local-only-83!'
                    page.locator('input[name=token]').fill(token);page.locator('input[name=pw]').fill(password);page.locator('input[name=pw2]').fill(password);page.get_by_role('button',name='Imposta password').click();page.locator('input[name=pw]').fill(password);page.get_by_role('button',name='Entra',exact=True).click()
                    page.goto(url+'?p=advisor',wait_until='domcontentloaded');page.get_by_role('heading',name='Analisi intelligente IPTM',exact=True).wait_for()
                    def open_advanced():
                        outer=page.locator('summary').filter(has_text='Dettagli tecnici e simulazioni (avanzati)')
                        outer.wait_for(state='visible')
                        if not outer.locator('..').evaluate('(el) => el.open'):
                            outer.click()
                    open_advanced()
                    summary=page.locator('summary').filter(has_text='Simula pacchetto e confronta bozza (senza applicare)');summary.click();panel=summary.locator('..');panel.locator('#sim-chain').select_option('AUTO');panel.locator('#sim-src').fill(t.PACKET['src']);panel.locator('#sim-dst').fill(t.PACKET['dst']);panel.locator('#sim-port').fill(str(t.PACKET['port']));panel.locator('#sim-sport').fill(str(t.PACKET['sport']));panel.locator('#sim-in').fill(t.PACKET['in']);panel.locator('input[name=confirm]').check();panel.get_by_role('button',name='Simula regole attive e bozza').click()
                    page.wait_for_load_state('domcontentloaded')
                    open_advanced()
                    page.get_by_text('Routing IPv4 consultivo:',exact=True).wait_for();table=page.get_by_role('table',name='Risultati del lookup routing (consultivi)',exact=True);assert table.count()==1;assert 'FORWARD' in table.inner_text() and 'wg0' in table.inner_text() and 'INPUT' in table.inner_text();assert 'mark=0' in table.inner_text();assert json.loads(payload_file.read_text())['chain']=='AUTO';assert rules.read_bytes()==before
                    # Check actual rendered layout on desktop and a phone-size viewport.
                    result_panel=page.locator('summary').filter(has_text='Ultima simulazione manuale (solo locale)').locator('..');result_panel.scroll_into_view_if_needed();result_panel.screenshot(path=str(output/'routing_desktop.png'));page.set_viewport_size({'width':390,'height':844});result_panel.scroll_into_view_if_needed();result_panel.screenshot(path=str(output/'routing_mobile.png'));assert page.locator('body').inner_text().find('Fatal error')<0
                    print('PASS: real PHP authentication, AUTO form submission, typed controller payload, routing result table and warnings in Chromium desktop/mobile; rules unchanged; all privileged commands denied')
                    for width,height in ((390,844),(1280,920)):
                        page.set_viewport_size(dict(width=width,height=height))
                        page.goto(url+'?p=apps',wait_until='domcontentloaded')
                        find=page.locator('#iptm-app-find')
                        assert page.locator('#iptm-app-selection input[type=search]').count()==1
                        find.fill('Bitwarden')
                        row=page.locator('tr[data-app-key="vaultwarden"]')
                        assert row.is_visible() and '8001' in row.inner_text()
                        assert '1 risultato ·' in page.locator('#iptm-app-results').inner_text()
                        assert not page.locator('.iptm-app-found').is_visible()
                        selected=row.locator('input.acb')
                        assert not selected.is_checked()
                        selected.scroll_into_view_if_needed()
                        page.screenshot(path=str(output/f'apps-first-{width}.png'))
                        selected.check()
                        find.fill('navidrome')
                        assert not row.is_visible() and selected.is_checked()
                        find.fill('8001')
                        assert row.is_visible() and selected.is_checked()
                        selected.uncheck()
                        assert not selected.is_checked()
                        page.get_by_role('button',name='Seleziona risultati visibili',exact=True).click()
                        assert selected.is_checked()
                        page.get_by_role('button',name='Deseleziona risultati visibili',exact=True).click()
                        assert not selected.is_checked()
                        page.locator('.iptm-task-help summary').focus()
                        page.keyboard.press('Enter')
                        assert page.locator('.iptm-task-help[open] p').is_visible()
                        assert page.evaluate('document.documentElement.scrollWidth <= innerWidth+1')
                        row.scroll_into_view_if_needed()
                        page.screenshot(path=str(output/f'apps-{width}.png'))
                        find.fill('no-such-software-8617')
                        assert 'Nessun risultato' in page.locator('#iptm-app-results').inner_text()
                        assert not page.locator('#iptm-app-selection table:visible').count()
                        find.fill('')
                        assert page.locator('.iptm-app-found').is_visible()
                        assert not page.locator('#iptm-app-selection details.card').evaluate('el=>el.open')
                    page.goto(url+'?p=update',wait_until='domcontentloaded')
                    assert page.locator('input[name=pkg]').count()==1
                    assert not page.locator('input[name=sha]').count()
                    import zipfile
                    payload=io.BytesIO()
                    with zipfile.ZipFile(payload,'w') as archive:
                        archive.writestr('native-manifest.json',b'{}')
                        archive.writestr('sample',bytes(range(256))*1900)
                    page.locator('input[name=pkg]').set_input_files(dict(name='fixture.zip',mimeType='application/zip',buffer=payload.getvalue()))
                    with page.expect_navigation():
                        page.locator('form:has(input[name=pkg]) button[type=submit]').click()
                    assert (data/'received-update.zip').read_bytes()==payload.getvalue()
                    assert not list((data/'update').glob('package-*.zip'))
                    assert rules.read_bytes()==before
                    print('PASS: Bitwarden selection, phone and desktop, and byte-exact IPTM upload without checksum input')
                    # First screen, keyboard help, page sizing and script errors on every route.
                    front=(release/'modules/29_render_frontend.php').read_text()
                    table=re.search(r'\$IPTM_PAGE_HANDLERS\s*=\s*\[(.*?)\];',front,re.S).group(1)
                    pages=re.findall(r"'([^']+)'\s*=>\s*'[^']+'",table)
                    assert len(pages)==60 and len(set(pages))==len(pages)
                    errors=[]
                    page.on('pageerror',lambda error:errors.append(str(error)[:160]))
                    page.route('**/*',lambda route:route.continue_() if route.request.url.startswith(url) and route.request.method=='GET' else route.abort())
                    failures=[]
                    for width,height in ((390,844),(1280,920)):
                        page.set_viewport_size(dict(width=width,height=height))
                        timings=[]
                        for name in pages:
                            errors.clear()
                            started=time.perf_counter()
                            response=page.goto(url+'?p='+name,wait_until='domcontentloaded')
                            timings.append(time.perf_counter()-started)
                            assert response.status==200 and page.locator('#iptm-page-body').count()==1,name
                            guide=page.locator('details.iptm-task-help')
                            summary=guide.locator('summary')
                            assert summary.is_visible(),name
                            summary.focus()
                            page.keyboard.press('Enter')
                            assert guide.locator('p').is_visible(),name
                            spill=page.evaluate('document.documentElement.scrollWidth-innerWidth')
                            if spill>1 or errors:
                                failures.append((name,width,spill,errors.copy()))
                                if len(failures)<=8:
                                    page.screenshot(path=str(output/f'layout-{name}-{width}.png'))
                        report(f'iptm.domcontentloaded.{width}',timings)
                        print('Checked IPTM pages:',len(pages),'at',width,flush=True)
                    assert not failures,failures
                    assert rules.read_bytes()==before
                    browser.close()
            except Exception:
                print(log.read_text(errors='replace')[-7000:]);raise
            finally:
                import signal
                try:os.killpg(server.pid,signal.SIGTERM)
                except ProcessLookupError:pass
                try:server.wait(timeout=5)
                except subprocess.TimeoutExpired:server.kill()
if __name__=='__main__':main()
