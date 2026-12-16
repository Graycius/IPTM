#!/usr/bin/env python3
"""Real Chromium, actual HTTP handler and SQLite; synthetic provider headers."""
import argparse, contextlib, hashlib, json, os, sys, tempfile, threading, zipfile
from pathlib import Path
from playwright.sync_api import sync_playwright
from cryptography.fernet import Fernet
import test_runtime_4411 as fixture
def require(v,msg):
    if not v:raise AssertionError(msg)
def main():
    parser=argparse.ArgumentParser()
    parser.add_argument('--package',type=Path,required=True)
    parser.add_argument('--axe',type=Path,required=True)
    args=parser.parse_args()
    with tempfile.TemporaryDirectory(prefix='mg443-browser-') as td:
        root=Path(td)
        with zipfile.ZipFile(args.package) as z:
            for n in ('mailguard.py','mailguard_modules316.zip'):(root/n).write_bytes(z.read(n))
        m=fixture.load(root/'mailguard.py')
        m.KEY.write_bytes(Fernet.generate_key());m.KEY.chmod(0o600)
        m.av_mode=lambda:'off';m.bayes_isolated=lambda:False;m.restricted_account=lambda a:False
        m.init()
        with m.db() as c:
            c.execute("INSERT INTO accounts(label,host,username,auth,secret,client_id,client_secret,folder,threshold,online,history,enabled,active,rev) VALUES('Test','imap.example.org','u@example.org','password',?,'','','Spam',8,1,1,0,0,10)",(m.encrypt('fixture-only'),))
            c.execute("INSERT INTO manual_learning(account,folder,validity,uid,classification,fingerprint) VALUES(1,'Spam',17,102,'ham','test')")
        m.browse_cached=lambda a,folder,page,search,refresh=False,size=None:(['INBOX','Spam'],folder or 'Spam',2,17,[(1,101,100,'<img src=x onerror=alert(1)>','Sender <sender@example.org>','15/12/2026'),(2,102,120,'Già classificata','Sender <sender@example.org>','14/12/2026')],False,0)
        server=m.Server(('127.0.0.1',0),m.Handler)
        authority='127.0.0.1:'+str(server.server_address[1]);url='http://'+authority
        server.web={'scheme':'http','port':server.server_address[1],'hosts':[authority]}
        m.WEB.write_text(json.dumps(server.web))
        salt=os.urandom(16);password='fixture-password-not-production'
        server.cfg={'salt':salt.hex(),'hash':hashlib.scrypt(password.encode(),salt=salt,n=16384,r=8,p=1).hex()}
        th=threading.Thread(target=server.serve_forever,daemon=True);th.start()
        report=[]
        try:
            with sync_playwright() as pw:
                browser=pw.chromium.launch(headless=True)
                ctx=browser.new_context(viewport={'width':1280,'height':800})
                page=ctx.new_page();errors=[];dialogs=[]
                page.on('pageerror',lambda e:errors.append(str(e)))
                page.on('dialog',lambda d:(dialogs.append(d.message),d.dismiss()))
                def audit(label):
                    page.evaluate(args.axe.read_text())
                    result=page.evaluate("async () => await axe.run(document,{runOnly:{type:'tag',values:['wcag2a','wcag2aa','wcag21a','wcag21aa','wcag22aa']}})")
                    violations=[{'id':v['id'],'impact':v['impact'],'nodes':[n['target'] for n in v['nodes']]} for v in result['violations']]
                    report.append({'page':label,'violations':violations})
                page.goto(url+'/')
                require(page.get_by_role('heading',name='Accedi al pannello').count()==1,'actual login page')
                audit('login desktop')
                page.locator('input[name=password]').fill(password)
                with page.expect_response(lambda r:r.url==url+'/login' and r.request.method=='POST') as login:
                    page.locator('form[action="/login"] button').click()
                require(login.value.status==303,'browser login POST status '+str(login.value.status))
                page.wait_for_url(url+'/',timeout=5000)
                require(page.locator('nav[aria-label="Navigazione principale"] a[href="/training"]').count()==1,'authenticated navigation: '+page.title())
                audit('dashboard desktop')
                with page.expect_response(lambda r:r.url==url+'/advisor' and r.request.method=='POST') as enabled:
                    page.get_by_role('button',name='Abilita protezione AI',exact=True).click()
                require(enabled.value.status==303,'one-click enable POST')
                page.wait_for_url(url+'/advisor')
                require(page.get_by_role('button',name='Disabilita protezione AI',exact=True).is_visible(),'protection active')
                audit('advisor desktop')
                with page.expect_response(lambda r:r.url==url+'/advisor' and r.request.method=='POST') as auto:
                    page.get_by_role('button',name='Abilita spostamento autonomo AI',exact=True).click()
                require(auto.value.status==303,'autonomous consent POST')
                require(page.get_by_role('button',name='Disabilita spostamento autonomo AI',exact=True).is_visible(),'autonomous UI enabled')
                audit('advisor autonomous desktop')

                with page.expect_response(lambda r:r.url==url+'/advisor' and r.request.method=='POST') as disabled:
                    page.get_by_role('button',name='Disabilita protezione AI',exact=True).click()
                require(disabled.value.status==303,'one-click disable POST')
                require(page.get_by_role('button',name='Abilita protezione AI',exact=True).is_visible(),'protection disabled')

                page.goto(url+'/training?id=1&folder=Spam')
                require(page.get_by_text('<img src=x onerror=alert(1)>',exact=True).count()==1,'escaped provider content')
                require(page.locator('img[src=x]').count()==0 and not dialogs,'no provider HTML execution')
                require(page.locator('input[name=item_102]').count()==0,'treated message hidden in default view')
                page.get_by_role('link',name='Mostra anche già trattati').click()
                form=page.locator('#training-selection')
                master=form.locator('[data-master]')
                one=page.locator('input[name=item_101]');two=page.locator('input[name=item_102]')
                restore=form.locator('button[value=junk-restore]')
                learn=form.locator('button[value=learn-spam]')
                require(one.is_enabled() and two.is_enabled(),'rows selectable before choosing action')
                require(restore.is_visible() and learn.is_visible(),'direct actions visible')
                require(restore.is_disabled(),'no action on empty selection')
                require(form.locator('.bulk-toolbar').bounding_box()['y']<one.bounding_box()['y'],'toolbar above first row')
                one.check()
                require(one.is_checked() and not two.is_checked() and learn.is_enabled(),'selection first')
                two.check()
                require(one.is_checked() and two.is_checked() and learn.is_disabled() and restore.is_enabled(),'mixed selection preserved; incompatible action disabled')
                require('alcune azioni non compatibili' in page.locator('#training-count').inner_text(),'visible explanation')
                master.uncheck()
                require(not one.is_checked() and not two.is_checked(),'deselect all')
                master.check()
                require(one.is_checked() and two.is_checked(),'select all explicitly selects rows')
                require('2 / 2 selezionati' in page.locator('#training-count').inner_text(),'live count')
                require(master.get_attribute('name') is None,'master cannot expand selected set server-side')
                form.locator('details summary').click()
                require(form.locator('button[value=junk-restore-white]').is_visible(),'combined actions visible')
                form.locator('details summary').click()
                require(not errors,'no JS runtime errors: '+repr(errors))
                audit('spam desktop')
                page.set_viewport_size({'width':375,'height':812})
                audit('spam mobile')
                require(page.evaluate("document.documentElement.scrollWidth <= innerWidth+1"),'no document horizontal overflow')
                page.goto(url+'/updates');audit('updates mobile')
                page.set_viewport_size({'width':1280,'height':800})
                page.goto(url+'/')
                bulk=page.locator('#bulka')
                require(bulk.is_visible(),'account actions not collapsed')
                require(page.locator('input[form=bulka][name=item_1]').is_enabled(),'account selection ready')
                bulk.locator('[data-master]').check()
                require(page.locator('input[form=bulka][name=item_1]').is_checked(),'account master works')
                require(bulk.locator('button[value=pause]').is_enabled(),'account direct action ready')
                audit('dashboard selected')
                with m.db() as c:
                    c.execute("INSERT INTO quarantine(account,folder,validity,uid,state) VALUES(1,'Spam',17,101,'Disponibile')")
                    c.execute("INSERT INTO quarantine(account,folder,validity,uid,state,trained) VALUES(1,'Spam',17,102,'Disponibile','ham')")
                page.goto(url+'/quarantine?kind=all')
                q=page.locator('#bulkq');qr=page.locator('input[form=bulkq][name^=item_]')
                require(q.is_visible() and qr.count()==1 and qr.first.is_enabled(),'quarantine defaults to unprocessed')
                q.locator('[data-master]').check()
                require(qr.first.is_checked() and q.locator('button[value=restore]').is_enabled(),'quarantine selection')
                page.get_by_role('link',name='Archivio già trattati').click()
                q=page.locator('#bulkq');qr=page.locator('input[form=bulkq][name^=item_]')
                require(qr.count()==1,'treated quarantine record in archive')
                q.locator('[data-master]').check()
                require(q.locator('button[value=restore]').is_enabled() and q.locator('button[value=learn-spam]').is_disabled(),'archive correction remains safe')
                audit('quarantine desktop')
                with m.db() as c:
                    payload=json.dumps(dict(account=1,folder='Spam',validity=17,uid=101,action='learn-ham'))
                    for state in ('Completato','Annullato','In attesa','In corso','Da verificare'):
                        c.execute('INSERT INTO manual_tasks(batch,kind,payload,state) VALUES(?,?,?,?)',('browser-fixture','training',payload,state))
                    ids={r['state']:r['id'] for r in c.execute('SELECT id,state FROM manual_tasks')}
                page.goto(url+'/operations')
                ops=page.locator('#ops449')
                for state in ('Completato','Annullato'):
                    page.locator('input[form=ops449][name=item_'+str(ids[state])+']').check()
                require(ops.locator('button[value=archive-selected]').is_enabled(),'bulk archive enabled')
                require(ops.locator('button[value=cancel-selected]').is_disabled(),'cannot cancel terminal selection')
                ops.locator('input[name=confirm]').check()
                audit('operations selected desktop')
                with page.expect_response(lambda r:r.url==url+'/operations' and r.request.method=='POST') as archived:
                    ops.locator('button[value=archive-selected]').click()
                require(archived.value.status==303,'archive HTTP action')
                page.wait_for_url(url+'/operations')
                require(page.locator('input[form=ops449][name=item_'+str(ids['Completato'])+']').count()==0,'archived item hidden')
                page.get_by_role('link',name='Archivio esiti (2)').click()
                require(page.locator('input[form=ops449][name^=item_]').count()==2,'archive accessible')
                audit('operations archive desktop')
                with m.db() as c:
                    c.execute("INSERT INTO failed_messages(account,folder,validity,uid,created) VALUES(1,'INBOX',17,200,1)")
                    c.execute("INSERT INTO failed_messages(account,folder,validity,uid,created) VALUES(1,'INBOX',17,201,2)")
                    c.execute("INSERT INTO quarantine(account,folder,validity,uid,state) VALUES(1,'Spam',17,103,'Ripristinato · UID non noto')")
                page.goto(url+'/diagnostics')
                retry=page.locator('#retryform')
                rr=page.locator('input[form=retryform][name^=item_]')
                require(retry.is_visible() and rr.count()==2,'diagnostic selection present')
                retry.locator('[data-master]').check()
                require(rr.first.is_checked() and rr.last.is_checked(),'diagnostic master selects explicit rows')
                require(retry.locator('input[name=selected]').get_attribute('value')=='1','no implicit whole-page retry')
                require(retry.locator('button[value=retry]').is_enabled(),'diagnostic action ready')
                legacy=page.locator('#legacybulk')
                require(legacy.is_visible(),'legacy selection present')
                legacy.locator('[data-master]').check()
                require(legacy.locator('input[name^=legacy_]').first.is_checked(),'historical master works')
                require(legacy.locator('button[value=legacy-review-bulk]').is_enabled(),'historical action above table')
                audit('diagnostics desktop')
                @contextlib.contextmanager
                def fixture_mailbox(a):
                    yield None
                m.browse_mailbox=fixture_mailbox
                m.folder_inventory=lambda client,junk:['INBOX','Archivio','Lavoro']
                page.goto(url+'/folders?id=1')
                folders=page.locator('form[data-bulk="folder_"]')
                require(folders.is_visible() and folders.locator('input[name^=folder_]').count()==3,'folder selection present')
                folders.locator('[data-master]').check()
                require(all(x.is_checked() for x in folders.locator('input[name^=folder_]').all()),'folder master checks every row')
                require(folders.locator('button[value=save]').is_enabled(),'save visible and available')
                audit('folders desktop')
                require(not errors,'no JS runtime errors across bulk pages: '+repr(errors))
                browser.close()
        finally:
            server.shutdown();server.server_close();th.join(5)
        print(json.dumps(report,indent=2,ensure_ascii=False),flush=True)
        args.package.with_name('ACCESSIBILITY_4411.json').write_text(json.dumps(report,indent=2,ensure_ascii=False))
        # Gate serious/critical automated issues; report every finding including minor.
        severe=[(r['page'],v['id']) for r in report for v in r['violations'] if v['impact'] in ('serious','critical')]
        require(not severe,'Axe serious/critical: '+repr(severe))
        print('Actual browser login, navigation, escaped email, CSP-bound selection, responsive layout and axe completed',flush=True)
if __name__=='__main__':main()
