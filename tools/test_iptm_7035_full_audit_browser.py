#!/usr/bin/env python3
"""Real application screenshots in an ephemeral CI runner. No live firewall.

Use the published sources, real PHP HTTP requests/authentication and Chromium.
Only simulated telemetry and synthetic accounts are used; privileged helper
commands are denied. Never execute this on a deployed gateway.
"""
import json
import os
from pathlib import Path
import re
import shutil
import signal
import subprocess
import sys
import tempfile
import time
import urllib.request
from playwright.sync_api import sync_playwright

ROOT=Path(__file__).resolve().parents[1]
OUT=Path('/tmp/iptm7035-browser')
def cmd(*args,**kw):
    return subprocess.run([str(x) for x in args],check=True,**kw)

def iptm():
    if os.environ.get('GITHUB_ACTIONS')!='true' or os.environ.get('RUNNER_ENVIRONMENT')!='github-hosted':
        raise RuntimeError('IPTM screenshots require an ephemeral GitHub-hosted CI runner')
    base=Path('/usr/local/lib/iptables-manager')
    conf=Path('/etc/iptables-manager.web.json')
    if base.exists() or conf.exists() or conf.is_symlink():raise RuntimeError('Refuse to touch an existing installation')
    with tempfile.TemporaryDirectory(prefix='iptm-docs-',dir='/tmp') as td:
        tmp=Path(td);tmp.chmod(0o755)
        data=tmp/'data';data.mkdir(mode=0o700)
        sessions=tmp/'sessions';sessions.mkdir(mode=0o700)
        web=tmp/'web';web.mkdir(mode=0o755)
        release=base/'web/releases/7.0.35'
        # Populate exactly the original web release. No installer/system services.
        cmd('sudo','install','-d','-m','0755',release)
        for name in ('modules','actions','assets','extensions','loader'):
            cmd('sudo','cp','-a',ROOT/name,release/name)
        cmd('sudo','chown','-R','root:root',base)
        shutil.copyfile(ROOT/'loader/iptables-manager.php',web/'iptables-manager.php')
        rules=tmp/'rules.v4'
        rules.write_text("*filter\n:INPUT DROP [0:0]\n:FORWARD DROP [0:0]\n:OUTPUT ACCEPT [0:0]\n-A INPUT -i lo -j ACCEPT\n# >>> IPTM:wg-peer-grant-forward - fixture\n-A FORWARD -i wg9 -s 10.77.0.2/32 -m conntrack --ctstate NEW -o bond9 -d 192.168.50.0/24 -p tcp --dport 1:65535 -j ACCEPT\n-A FORWARD -i wg9 -s 10.77.0.2/32 -m conntrack --ctstate NEW -o bond9 -p tcp --dport 1:65535 -j ACCEPT\n# <<< IPTM:wg-peer-grant-forward\nCOMMIT\n")
        # Fixed, non-privileged fixture. No command passthrough. Only a
        # read-only empty advisor status; all mutations and probes fail closed.
        probe=tmp/'fixture-sudo'
        probe.write_text("""#!/bin/sh
if [ "$#" -eq 4 ] && [ "$1" = "-n" ] && [ "$2" = "/usr/bin/false" ] && [ "$3" = "advisor" ] && [ "$4" = "status" ]; then
  cat <<'JSON'
{"ok":true,"config":{"provider":"native","model":"","host":"127.0.0.1","port":11434},"report":{"status":"complete","samples":6,"areas":["dns"],"recommendations":[{"signal":"dns_persistent","confidence":"bassa","title":"DNS persistente — esempio di test","evidence":"Tre campioni consecutivi","action":"Verificare il resolver","route":"dns"}]},"ai":{},"coverage":{},"native_memory":{"sessions":5,"history":{"dns_persistent":{"sessions":5,"observed":3,"useful":1,"not_useful":0}},"priority":{"dns_persistent":true}},"local":{}}
JSON
elif [ "$#" -eq 3 ] && [ "$1" = "-n" ] && [ "$2" = "/usr/bin/false" ] && [ "$3" = "version" ]; then
  printf '%s\\n' 7.0.35
else
  exit 1
fi
""")
        probe.chmod(0o755)
        cfg=tmp/'web.json'
        cfg.write_text(json.dumps({'DATA_DIR':str(data),'RULES_FILE':str(rules),'ALLOWED_NETS':['127.0.0.0/8'],'BIN_SUDO':str(probe),'HELPER':'/usr/bin/false'}))
        cmd('sudo','install','-m','0644',cfg,conf)
        cmd('sudo','chown','www-data:www-data',data,sessions)
        log=tmp/'server.log'
        with log.open('wb') as output:
            server=subprocess.Popen(['sudo','-n','runuser','-u','www-data','--','php','-d','session.save_path='+str(sessions),'-d','display_errors=0','-S','127.0.0.1:18780','-t',str(web)],stdout=output,stderr=subprocess.STDOUT,start_new_session=True)
            url='http://127.0.0.1:18780/iptables-manager.php'
            try:
                for _ in range(60):
                    try:
                        with urllib.request.urlopen(url+'?iptm_health=1',timeout=1) as r:
                            if r.read()==b'IPTM_HEALTH 7.0.35':break
                    except OSError:time.sleep(.2)
                else:raise RuntimeError('PHP server not ready')
                with sync_playwright() as pw:
                    browser=pw.chromium.launch(headless=True)
                    page=browser.new_page(viewport={'width':1440,'height':1000},device_scale_factor=1)
                    page.set_default_timeout(15000)
                    audit=[]
                    axe=Path(sys.argv[1]).read_text()
                    def capture(name,expected):
                        page.locator('body').wait_for()
                        body=page.locator('body').inner_text()
                        if expected not in body or 'Fatal error' in body or not body.strip():raise RuntimeError('Unexpected '+name+': '+body[:500])
                        page.screenshot(path=str(OUT/('iptm-'+name+'.png')),animations='disabled')
                        for width,height in ((1440,1000),(390,844)):
                            page.set_viewport_size({'width':width,'height':height})
                            page.evaluate(axe)
                            result=page.evaluate("""async () => await axe.run(document,{runOnly:{type:'tag',values:['wcag2a','wcag2aa','wcag21a','wcag21aa','wcag22aa']}})""")
                            audit.append({'page':name,'viewport':width,'violations':[{'id':v['id'],'impact':v['impact'],'nodes':[n['target'] for n in v['nodes']]} for v in result['violations']]})
                            if width==390:page.screenshot(path=str(OUT/('iptm-'+name+'-mobile.png')),animations='disabled')
                        page.set_viewport_size({'width':1440,'height':1000})
                    page.goto(url)
                    capture('setup','Prima configurazione')
                    token=cmd('sudo','cat',data/'setup-token.txt',stdout=subprocess.PIPE,text=True).stdout.strip()
                    page.locator('input[name=token]').fill(token)
                    pw_fixture='fixture-documentation-only-83!'
                    page.locator('input[name=pw]').fill(pw_fixture)
                    page.locator('input[name=pw2]').fill(pw_fixture)
                    page.get_by_role('button',name='Imposta password').click()
                    capture('login','Accedi a IPTM')
                    page.locator('input[name=pw]').fill(pw_fixture)
                    page.get_by_role('button',name='Entra',exact=True).click()
                    page.goto(url+'?p=rules',wait_until='domcontentloaded',timeout=60000)
                    capture('rules','Regole')
                    page.goto(url+'?p=advisor',wait_until='domcontentloaded',timeout=60000)
                    capture('advisor','Analisi intelligente IPTM')
                    assert page.get_by_text('Priorità di verifica:',exact=True).count()==1
                    page.get_by_role('link',name='Analizza e migliora il firewall').click()
                    capture('semantic','Genietto · Ridondanze semantiche IPv4')
                    panel=page.locator('#genietto-semantic')
                    box=panel.locator('input[name="semantic_flags[]"]')
                    assert box.count()==1 and box.is_checked()
                    assert box.get_attribute('value')=='semantic_wg_forward4'
                    box.focus();box.press('Space');assert not box.is_checked()
                    box.press('Space');assert box.is_checked()
                    panel.get_by_text('Regole e prova di copertura').click()
                    assert panel.get_by_text('Coperta da',exact=False).count()>=1
                    page.evaluate(axe)
                    v=panel.evaluate("""async el => (await axe.run(el,{runOnly:{type:'tag',values:['wcag2a','wcag2aa','wcag21a','wcag21aa','wcag22aa']}})).violations.map(v=>({id:v.id,impact:v.impact}))""")
                    assert not [x for x in v if x['impact'] in ('serious','critical')],v
                    before=rules.read_bytes()
                    # Fixture has no matching real topology/permissions and all
                    # privileged commands fail. A valid UI selection cannot
                    # bypass the actual preflight to reach a trial.
                    panel.get_by_role('button',name='Prepara bozza verificata').click()
                    assert page.locator('input[name=action][value=health_policy_trial]').count()==0
                    assert rules.read_bytes()==before
                    page.goto(url+'?p=rulesaudit#genietto-semantic')
                    page.locator('input[name=semantic_sha]').evaluate("(el)=>el.value='0'.repeat(64)")
                    page.locator('#genietto-semantic').get_by_role('button',name='Prepara bozza verificata').click()
                    page.get_by_text('Bozza cambiata: ripeti analisi Genietto.',exact=False).wait_for(state='visible')
                    assert page.locator('input[name=action][value=health_policy_trial]').count()==0
                    assert rules.read_bytes()==before
                    page.goto(url+'?p=rulesaudit&genietto_audit=1#genietto-full-audit',wait_until='domcontentloaded',timeout=60000)
                    capture('full-audit','Copertura effettiva')
                    page.get_by_text('Copertura effettiva e limiti',exact=True).click()
                    assert page.get_by_text('IPv4 kernel',exact=True).count()==1
                    assert 'non disponibile / non verificato' in page.locator('body').inner_text()
                    page.get_by_text('Copertura effettiva e limiti',exact=True).click()
                    assert page.locator('#genietto-semantic').count()==1 and page.locator('#genietto-review').count()==1
                    review=page.locator('#genietto-review')
                    choices=review.locator('input[name="review_groups[]"]')
                    assert choices.count()>0
                    assert all(not x.is_checked() for x in choices.all())
                    first=choices.first
                    first.focus();first.press('Space');assert first.is_checked()
                    review.get_by_role('button',name='Verifica le modifiche selezionate').click()
                    assert page.locator('input[name=action][value=health_policy_trial]').count()==0
                    assert rules.read_bytes()==before
                    page.goto(url+'?p=rulesaudit&genietto_audit=1#genietto-review')
                    review=page.locator('#genietto-review')
                    review.locator('input[name="review_groups[]"]').first.check()
                    review.locator('input[name=settings_sha]').evaluate("(el)=>el.value='0'.repeat(64)")
                    review.get_by_role('button',name='Verifica le modifiche selezionate').click()
                    page.get_by_text('Bozza o impostazioni cambiate: ripeti audit Genietto.',exact=False).wait_for(state='visible')
                    assert page.locator('input[name=action][value=health_policy_trial]').count()==0
                    assert rules.read_bytes()==before
                    (OUT/'IPTM_SEMANTIC_UI_7035.json').write_text(json.dumps({'screens':audit,'new_panel_violations':v,'preselected':True,'keyboard_toggle':True,'blocked_fixture_trial':True,'stale_hash_rejected':True,'full_audit_coverage':True,'review_not_preselected':True,'review_stale_settings_rejected':True,'rules_unchanged':True},indent=2)+'\n')
                    browser.close()
            except Exception:
                print(log.read_text(errors='replace')[-10000:],file=sys.stderr)
                raise
            finally:
                # The CI runner is ephemeral. Stop only our process group.
                subprocess.run(['sudo','kill','-TERM','--','-'+str(server.pid)],stdout=subprocess.DEVNULL,stderr=subprocess.DEVNULL)
                try:server.wait(timeout=5)
                except subprocess.TimeoutExpired:server.kill()
                cmd('sudo','rm','-f',conf)
                cmd('sudo','rm','-rf',base)
                cmd('sudo','chown','-R',f'{os.getuid()}:{os.getgid()}',data,sessions)

if __name__=='__main__':
    OUT.mkdir(parents=True,exist_ok=True)
    iptm()
