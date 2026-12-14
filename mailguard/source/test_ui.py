"""Optional Playwright/Chromium layout smoke test; no network or credentials."""
import tempfile,contextlib
from pathlib import Path
from unittest.mock import patch
import mailguard as m
from playwright.sync_api import sync_playwright

def run():
    with tempfile.TemporaryDirectory() as d:
        p=Path(d)
        with patch.multiple(m,STATE=p,KEY=p/'key',UPDATE_ROOT=p/'update'):
            m.KEY.write_bytes(m.Fernet.generate_key());m.init()
            m.mutate(dict(action=['add'],label=['Casella Gmail · prova'],username=['test@example.org'],auth=['password'],host=['imap.example.org'],secret=['secret'],folder=['[Gmail]/Spam'],threshold=['8'],history=['1']))
            with m.db() as c:
                c.execute("UPDATE accounts SET cursor=87467,validity=7,status='INBOX · errore motore Rspamd: timeout'")
                c.execute("INSERT INTO scan_progress(account,folder,total,pending,checked,suspect) VALUES(1,'INBOX',10000,5000,5000,50)")
                c.execute("INSERT INTO scan_folders(account,folder,history) VALUES(1,'[Gmail]/Tutti i messaggi',1)")
                m.remember_sample(c,1,'INBOX',7,11,10,b'Subject: Test lungo senza contenuto privato\r\nFrom: test@example.org\r\n\r\nbody','INBOX',dict(base=10,adjustment=0,signals=[],symbols=['BAYES_SPAM'],mode='observe',engine='rspamd',engine_action='add header'))
            pages={'dashboard':m.page(session={}), 'quarantine':m.quarantine_page(query={'kind':['suspect']},session={}), 'optimization':m.optimization_page(), 'diagnostics':m.diagnostics_page(), 'training':m.training_page({}), 'operations':m.operations_page(), 'activity':m.activity_page(), 'updates':m.update_page(), 'wizard':m.wizard_screen({}), 'login':m.login_page(), 'professional':m.professional_home(), 'policies':m.policies_page(), 'threats':m.threats_page({}), 'reports':m.reports_page({}), 'maintenance':m.maintenance_page(), 'notifications':m.notifications_page(), 'analyzer':m.analyzer_page()}
            count=0
            with sync_playwright() as pw:
                b=pw.chromium.launch(executable_path='/usr/bin/chromium',headless=True,args=['--no-sandbox','--disable-dev-shm-usage'])
                for name,html in pages.items():
                    for width in (320,390,768,1366):
                        page=b.new_page(viewport={'width':width,'height':900});page.set_content(html.decode());
                        metrics=page.evaluate('''() => ({doc:document.documentElement.scrollWidth, vw:innerWidth, buttons:[...document.querySelectorAll('button')].filter(e=>e.getClientRects().length && e.getBoundingClientRect().height>0).map(e=>({w:e.getBoundingClientRect().width,h:e.getBoundingClientRect().height}))})''')
                        assert metrics['doc']<=width+2, (name,width,metrics)
                        assert all(x['h']>=40 for x in metrics['buttons']), (name,width,metrics)
                        if name=='dashboard' and width<600:
                            assert page.locator('.scan-table').evaluate('(e)=>getComputedStyle(e).minWidth') in ('0px','auto')
                        page.close();count+=1
                b.close()
            print('Verifiche responsive:',count)
if __name__=='__main__':run()
