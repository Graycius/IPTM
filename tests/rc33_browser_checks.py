"""Offline, repeatable browser checks with synthetic controls and real shared renderer.
Requires playwright + Chromium; no gateway, network or form submission.
"""
from pathlib import Path
import subprocess,re,os,json
from playwright.sync_api import sync_playwright
root=Path(__file__).resolve().parents[1]

def inline(html):
 html=re.sub(r'<link rel="stylesheet" href="\?iptm_asset=([a-z.]+)[^"]*">',lambda m:'<style>'+ (root/'assets'/m[1]).read_text()+'</style>',html)
 return re.sub(r'<script src="\?iptm_asset=([a-z.]+)[^"]*"></script>',lambda m:'<script>'+ (root/'assets'/m[1]).read_text().replace('</script','<\\/script')+'</script>',html)

def fixture(role):return inline(subprocess.check_output(['php',str(root/'tests/rc33_ui_fixture.php'),'rules',role],text=True))

def run():
 results=[]
 with sync_playwright() as p:
  browser=p.chromium.launch(executable_path=os.environ.get('CHROMIUM','/usr/bin/chromium'),headless=True,args=['--no-sandbox','--disable-dev-shm-usage'])
  for w in [320,375,1280]:
   for role in ['admin','viewer']:
    page=browser.new_page(viewport={'width':w,'height':900});errors=[];page.on('pageerror',lambda e:errors.append(str(e)));page.set_content(fixture(role),wait_until='load')
    def ck(name,ok):
     assert ok,(w,role,name);results.append({'width':w,'role':role,'check':name,'ok':True})
    ck('no document overflow',page.evaluate('document.documentElement.scrollWidth <= innerWidth+2'))
    field=page.locator('select[name=iface]');ck('associated label and help',field.evaluate('(e)=>e.labels.length===1 && !!document.getElementById(e.getAttribute("aria-describedby"))'))
    ck('radio group accessible name',page.locator('[role=group][aria-labelledby]').count()==1)
    ck('form data unchanged',page.evaluate('''() => {let f=document.querySelector('#iptm-page-body form');let d=new FormData(f);return d.get('action')==='settings_save'&&d.get('ip')==='192.0.2.1'&&d.get('port')==='443'&&d.get('proto')==='tcp';}'''))
    ck('readonly mutation button',page.get_by_role('button',name='Salva impostazioni').is_disabled()==(role=='viewer'))
    ck('section index present',page.locator('.iptm-section-index').count()==1)
    page.locator('.iptm-section-index summary').click();page.locator('.iptm-section-index a').last.click();ck('section index focus',page.evaluate('document.activeElement.textContent.trim()==="Operazioni disponibili"'))
    page.locator('.iptm-table-tools input').fill('Evento 17');ck('table filter',page.locator('table tbody tr:visible').count()==1)
    page.locator('.iptm-table-tools input').fill('nessuna-corrispondenza');ck('table empty feedback','Nessun risultato' in page.locator('.iptm-table-tools output').inner_text())
    page.get_by_role('button',name='Azzera filtro').click();ck('clear table filter',page.locator('table tbody tr:visible').count()==18)
    page.locator('#iptm-open-search').click();page.locator('#iptm-command-input').fill('firewall regole');ck('multiword search',page.locator('.iptm-command-result').count()>0)
    page.keyboard.press('ArrowDown');ck('keyboard selection',page.locator('#iptm-command-input').get_attribute('aria-activedescendant') is not None)
    page.keyboard.press('Escape');ck('return focus search',page.evaluate('document.activeElement.id==="iptm-open-search"'))
    if w<860:
     page.locator('#burger').click();ck('active drawer',page.locator('#side').get_attribute('aria-modal')=='true' and page.locator('#main-content').evaluate('(e)=>e.inert'))
     page.keyboard.press('Escape');ck('drawer closes and restores focus',page.locator('#burger').get_attribute('aria-expanded')=='false' and page.evaluate('document.activeElement.id==="burger"&&!document.querySelector("#main-content").inert'))
    ck('no script exceptions',not errors);page.close()
  browser.close()
 print(json.dumps(results,indent=2));print('PASS',len(results))
if __name__=='__main__':run()
