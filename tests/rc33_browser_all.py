import json,pathlib,re,concurrent.futures,sys
from playwright.sync_api import sync_playwright
root=pathlib.Path('/tmp/iptm33-render-output');src=pathlib.Path(__file__).resolve().parents[1]; results=[]
render=json.loads((root/'render-results.json').read_text())
with sync_playwright() as p:
 b=p.chromium.launch(executable_path='/usr/bin/chromium',headless=True,args=['--no-sandbox','--disable-dev-shm-usage'])
 for w in [320,375,768,1280]:
  ctx=b.new_context(viewport={'width':w,'height':900},color_scheme='light',reduced_motion='reduce')
  for item in render:
   if not item['complete'] or (w in [320,768] and item['role']=='viewer'):continue
   role=item['role'];route=item['route'];pg=ctx.new_page();err=[];pg.on('pageerror',lambda e:err.append(str(e)))
   html=(root/f'{role}-{route}.html').read_text();html=re.sub(r'<link rel="stylesheet" href="\?iptm_asset=([a-z.]+)[^"]*">',lambda m:'<style>'+ (src/'assets'/m[1]).read_text()+'</style>',html);html=re.sub(r'<script src="\?iptm_asset=([a-z.]+)[^"]*"></script>',lambda m:'<script>'+ (src/'assets'/m[1]).read_text().replace('</script','<\\/script')+'</script>',html)
   try:
    pg.set_content(html,wait_until='load',timeout=8000)
    data=pg.evaluate('''() => ({width:document.documentElement.scrollWidth, viewport:innerWidth, main:!!document.querySelector('#iptm-page-body'), h1:document.querySelector('h1')?.textContent, wide:[...document.querySelectorAll('#iptm-page-body *')].filter(e=>{let r=e.getBoundingClientRect();return r.width&&r.right>innerWidth+3&&!e.closest('.iptm-table-scroll,.iptm-rule-table-scroll,pre,[data-iptm-layout="scroll"],.iptm-stats-connections')}).slice(0,8).map(e=>[e.tagName,e.className?.baseVal||String(e.className),Math.round(e.getBoundingClientRect().right)])})''')
    data.update(route=route,role=role,screen=w,errors=err);results.append(data)
   except Exception as e:results.append(dict(route=route,role=role,screen=w,error=str(e)))
   pg.close()
  ctx.close(); (root/'browser-inline-results.json').write_text(json.dumps(results,indent=2,ensure_ascii=False));print('width',w,'n',len(results),'overflow',sum(x.get('width',0)>x.get('viewport',0)+2 for x in results),'errors',sum(bool(x.get('errors') or x.get('error')) for x in results),flush=True)
 b.close()
