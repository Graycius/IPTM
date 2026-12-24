#!/usr/bin/env python3
"""QA on a temporary database and ephemeral loopback HTTP, never a real mailbox."""
import argparse
import hashlib
import http.cookiejar
import importlib.util
import json
import os
import secrets
import sys
import tempfile
import threading
import time
import types
import urllib.error
import urllib.parse
import urllib.request
import zipfile
from pathlib import Path
from unittest.mock import patch
from qa_timings import report
try:
    from bs4 import BeautifulSoup
except ImportError:  # optional QA dependency, installed in CI
    print('SKIP: bs4 non installato (pip install beautifulsoup4)')
    raise SystemExit(0)


def require(value, message):
    if not value:
        raise AssertionError(message)


def run(package, browser=False, output=None, expected_version='4.4.13'):
    with tempfile.TemporaryDirectory(prefix='mg4413-ui-') as td:
        root=Path(td)
        with zipfile.ZipFile(package) as z:
            require(json.loads(z.read('manifest.json'))['version']==expected_version,'candidate version')
            for name in ('mailguard.py','mailguard_modules316.zip'):
                (root/name).write_bytes(z.read(name))
        update=types.ModuleType('update_format')
        update.MAX_ZIP=262144
        update.version=lambda v:tuple(map(int,v.split('.')))
        update.parse=lambda *a:require(False,'unexpected update')
        sys.modules['update_format']=update
        env={k:str(root/n) for k,n in {'MAILGUARD_STATE':'state','MAILGUARD_UPDATE_ROOT':'update','MAILGUARD_WEB':'web.json','MAILGUARD_CONFIG':'admin.json','MAILGUARD_KEY':'key'}.items()}
        with patch.dict(os.environ,env):
            spec=importlib.util.spec_from_file_location('mg4413_ui',root/'mailguard.py')
            m=importlib.util.module_from_spec(spec);sys.modules[spec.name]=m
            spec.loader.exec_module(m)
        m.BACKUP_GUARD=root/'backup.guard'
        m.cipher=lambda:object()
        m.encrypt=lambda v:'enc:v1:'+v
        m.decrypt=lambda v:v.removeprefix('enc:v1:')
        m.av_mode=lambda:'off'
        m.bayes_isolated=lambda:False
        m.campaign_identity=lambda a:'%064x'%a['id']
        m.init()
        password=secrets.token_urlsafe(24)
        salt=secrets.token_bytes(16)
        server=m.Server(('127.0.0.1',0),m.Handler)
        host='127.0.0.1:'+str(server.server_port)
        base='http://'+host
        server.web={'scheme':'http','hosts':[host]}
        m.WEB.write_text(json.dumps(server.web))
        server.cfg={'salt':salt.hex(),'hash':hashlib.scrypt(password.encode(),salt=salt,n=16384,r=8,p=1).hex()}
        worker=threading.Thread(target=server.serve_forever,daemon=True);worker.start()
        jar=http.cookiejar.CookieJar()
        opener=urllib.request.build_opener(urllib.request.ProxyHandler({}),urllib.request.HTTPCookieProcessor(jar))
        def request(path,fields=None):
            data=None if fields is None else urllib.parse.urlencode(fields).encode()
            req=urllib.request.Request(base+path,data=data,headers={'Origin':base} if data is not None else {})
            try:
                with opener.open(req,timeout=10) as res:return res.status,BeautifulSoup(res.read(),'html.parser'),res.headers
            except urllib.error.HTTPError as err:return err.code,BeautifulSoup(err.read(),'html.parser'),err.headers
        def structure(soup,authenticated=False):
            require(soup.html and soup.html.get('lang')=='it','language')
            require(soup.select_one('meta[name=viewport]'),'viewport')
            require(len(soup.select('h1'))==1 and len(soup.select('main'))==1,'one page heading and landmark')
            if authenticated:
                require(soup.select_one('main#main') and soup.select_one('a[href="#main"]'),'skip link')
            for form in soup.select('form[method=post]'):
                require(form.select_one('input[name=csrf][value]'),'POST CSRF')
        try:
            status,login,headers=request('/')
            require(status==200,'login page');structure(login)
            require('HttpOnly' in headers.get('Set-Cookie','') and 'SameSite=Lax' in headers.get('Set-Cookie',''),'cookie protection on HTTP')
            require('HTTP non cifrato' in login.get_text(),'clear HTTP warning')
            csrf=login.select_one('input[name=csrf]')['value']
            require(request('/login',{'username':'admin','password':password,'csrf':'invalid'})[0]==403,'CSRF rejection')
            status,empty,_=request('/login',{'username':'admin','password':password,'csrf':csrf})
            require(status==200 and 'Nessuna casella configurata' in empty.get_text(),'real login and empty state');structure(empty,True)
            label='<img src=x onerror=alert(1)> Casella QA'
            with m.db() as c:
                c.execute('INSERT INTO accounts(id,label,host,username,auth,secret,client_id,client_secret,folder,threshold,online,history,enabled,active,rev) VALUES(?,?,?,?,?,?,?,?,?,?,?,?,?,?,?)',(1,label,'imap.example.org','fixture','password','','','','Spam',8,1,1,1,0,10))
            for path,title in (('/','Panoramica sicurezza'),('/advisor','Analisi intelligente'),('/operations','Operazioni multiple'),('/optimization','Ottimizzazione antispam')):
                status,soup,_=request(path)
                require(status==200 and soup.h1.get_text()==title,'page '+path);structure(soup,True)
                require(not soup.select('img[onerror]'),'escaped account label '+path)
                if path=='/':require(label in soup.get_text() and 'Simulazione' in soup.get_text(),'literal label and simulation')
                if path=='/advisor':require('Genietto condiviso' in soup.get_text() and 'Nessuna azione autorizzata' in soup.get_text(),'advisory only')
                print('PASS HTTP/HTML',path,flush=True)
            if expected_version in ('4.4.14','4.4.15','4.4.16','4.4.17','4.4.18','4.4.19','4.4.20','4.4.21','4.4.22'):
                status,home,_=request('/')
                routes={a['href'] for a in home.select('header nav a[href^="/"]') if '#' not in a['href']}
                require(len(routes)>=20,'all navigation groups present')
                for path in sorted(routes):
                    status,screen,_=request(path)
                    require(status==200,'navigation failed '+path)
                    structure(screen,True)
                    if path not in ('/','/updates'):
                        require(screen.select_one('details.mg-help summary'),'context help '+path)
                    require(screen.select_one('nav a[aria-current="page"]'),'active route '+path)
                print('PASS authenticated routes',len(routes),flush=True)
            with m.db() as c:
                require(c.execute('SELECT active FROM accounts WHERE id=1').fetchone()[0]==0,'read-only views preserve simulation')
            if browser:
                from playwright.sync_api import sync_playwright
                with sync_playwright() as pw:
                    executable=os.environ.get('MG_TEST_CHROMIUM')
                    chromium=pw.chromium.launch(executable_path=executable or None,args=['--no-sandbox','--disable-dev-shm-usage'])
                    try:
                        for width,height in ((1280,900),(390,844)):
                            context=chromium.new_context(viewport={'width':width,'height':height},reduced_motion='reduce')
                            # No third-party resource or provider requests are permitted.
                            context.route('**/*',lambda route:route.continue_() if route.request.url.startswith(base+'/') else route.abort())
                            page=context.new_page();page.set_default_timeout(10000)
                            page.goto(base+'/',wait_until='domcontentloaded')
                            page.get_by_label('Password',exact=True).fill(password)
                            page.get_by_role('button',name='Accedi',exact=True).click()
                            page.get_by_role('heading',name='Panoramica sicurezza').wait_for()
                            page.goto(base+'/advisor',wait_until='domcontentloaded')
                            page.get_by_role('heading',name='Analisi intelligente',exact=True).wait_for()
                            require(page.evaluate('document.documentElement.scrollWidth <= innerWidth+1'),'horizontal page overflow '+str(width))
                            require(page.get_by_text('Nessuna azione autorizzata',exact=False).count()>0,'advisory warning visible in DOM')
                            details=page.locator('summary').filter(has_text='Motori alternativi (facoltativi)')
                            details.focus();page.keyboard.press('Enter')
                            require(details.locator('..').evaluate('(el)=>el.open'),'keyboard disclosure')
                            if output:
                                output.mkdir(parents=True,exist_ok=True)
                                page.screenshot(path=str(output/f'advisor-{width}.png'),full_page=False)
                            if expected_version in ('4.4.14','4.4.15','4.4.16','4.4.17','4.4.18','4.4.19','4.4.20','4.4.21','4.4.22'):
                                timings=[]
                                for path in sorted(routes):
                                    started=time.perf_counter()
                                    page.goto(base+path,wait_until='domcontentloaded')
                                    timings.append(time.perf_counter()-started)
                                    require(page.evaluate('document.documentElement.scrollWidth<=innerWidth+1'),'page overflow '+path+' '+str(width))
                                    if path=='/quarantine':
                                        tabs=page.locator('.mg-quarantine-views a')
                                        require(tabs.count()==5,'quarantine shortcuts')
                                        require(tabs.evaluate_all('(links)=>links.every(a=>a.offsetWidth>=120&&a.scrollWidth<=a.clientWidth+1&&a.offsetHeight<=90)'),'readable quarantine labels '+str(width))
                                    if path=='/professional':
                                        require(page.locator('h1').inner_text()=='Centro protezione','same heading as navigation')
                                    if output and path in ('/','/training','/updates','/quarantine','/professional'):
                                        page.screenshot(path=str(output/((path[1:] or 'home')+'-'+str(width)+'.png')))
                                report(f'mailguard.domcontentloaded.{width}',timings)
                                page.goto(base+'/updates',wait_until='domcontentloaded')
                                field=page.locator('#mg-zip')
                                major, minor, patch_version=map(int,expected_version.split('.'))
                                next_version=f'{major}.{minor}.{patch_version+1}'
                                original=dict(name=f'MailGuard_Rspamd_{next_version}_AGGIORNAMENTO_COMPLETO.zip',mimeType='application/zip',buffer=b'PK\x03\x04'+b'a'*410000)
                                field.set_input_files(dict(original,name='wrong.zip'))
                                require(not field.evaluate('(input)=>input.checkValidity()'),'invalid update file blocked')
                                field.set_input_files(original)
                                require(field.evaluate('(input)=>input.checkValidity()'),'candidate ZIP selectable')
                                page.locator('#mg-file-update input[name=confirm]').check()
                                with page.expect_navigation() as reply:
                                    page.locator('#mg-file-update button').click()
                                require(reply.value.status==200,'file request accepted')
                                queued=m.STATE/'update-request.json'
                                require(queued.read_bytes()==f'MG-ZIP-1 {next_version}\n'.encode('ascii')+original['buffer'],'byte-exact upload')
                                require(not page.locator('#mg-zip').count(),'repeat while busy')
                                queued.unlink()
                            context.close();print('PASS Chromium',width,flush=True)
                    finally:chromium.close()
        finally:
            server.shutdown();server.server_close();worker.join(timeout=5)


if __name__=='__main__':
    parser=argparse.ArgumentParser(description=__doc__)
    parser.add_argument('--package',type=Path,required=True)
    parser.add_argument('--expected-version',choices=('4.4.13','4.4.14','4.4.15','4.4.16','4.4.17','4.4.18','4.4.19','4.4.20','4.4.21','4.4.22'),default='4.4.13')
    parser.add_argument('--browser',action='store_true')
    parser.add_argument('--output',type=Path)
    args=parser.parse_args();run(args.package,args.browser,args.output,args.expected_version)
