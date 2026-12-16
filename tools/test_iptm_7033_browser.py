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
OUT=Path(os.environ['IPTM_AUDIT_OUT'])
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
        release=base/'web/releases/7.0.33'
        # Populate exactly the original web release. No installer/system services.
        cmd('sudo','install','-d','-m','0755',release)
        for name in ('modules','actions','assets','extensions','loader'):
            cmd('sudo','cp','-a',ROOT/name,release/name)
        cmd('sudo','chown','-R','root:root',base)
        shutil.copyfile(ROOT/'loader/iptables-manager.php',web/'iptables-manager.php')
        rules=tmp/'rules.v4'
        rules.write_text('*filter\n:INPUT ACCEPT [0:0]\n:FORWARD ACCEPT [0:0]\n:OUTPUT ACCEPT [0:0]\n-A INPUT -i lo -j ACCEPT\n-A INPUT -m conntrack --ctstate ESTABLISHED,RELATED -j ACCEPT\nCOMMIT\n')
        # Fixed, non-privileged fixture. No command passthrough. Only a
        # read-only empty advisor status; all mutations and probes fail closed.
        probe=tmp/'fixture-sudo'
        probe.write_text("""#!/bin/sh
if [ "$#" -eq 4 ] && [ "$1" = "-n" ] && [ "$2" = "/usr/bin/false" ] && [ "$3" = "advisor" ] && [ "$4" = "status" ]; then
  cat <<'JSON'
{"ok":true,"config":{"provider":"native","model":"","host":"127.0.0.1","port":11434},"report":{},"ai":{},"coverage":{},"native_memory":{"sessions":0},"local":{}}
JSON
elif [ "$#" -eq 3 ] && [ "$1" = "-n" ] && [ "$2" = "/usr/bin/false" ] && [ "$3" = "version" ]; then
  printf '%s\\n' 7.0.33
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
                            if r.read()==b'IPTM_HEALTH 7.0.33':break
                    except OSError:time.sleep(.2)
                else:raise RuntimeError('PHP server not ready')
                with sync_playwright() as pw:
                    browser=pw.chromium.launch(headless=True)
                    page=browser.new_page(viewport={'width':1440,'height':1000},device_scale_factor=1)
                    page.set_default_timeout(15000)
                    def capture(name,expected):
                        page.locator('body').wait_for()
                        body=page.locator('body').inner_text()
                        if expected not in body or 'Fatal error' in body or not body.strip():raise RuntimeError('Unexpected '+name+': '+body[:500])
                        page.screenshot(path=str(OUT/('iptm-'+name+'.png')),animations='disabled')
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
                    audit=[]
                    axe=Path(sys.argv[1]).read_text()
                    for width,height in ((1440,1000),(390,844)):
                        page.set_viewport_size({'width':width,'height':height})
                        for name in ('resume_after_boot','auto_memory','protect_resources'):
                            control=page.locator('input[name="'+name+'"]')
                            assert control.count()==1,name
                            assert control.is_visible() and control.is_enabled(),name
                            assert not control.is_checked(),name
                            assert control.evaluate('(el) => !!el.labels && el.labels.length > 0'),name
                            control.focus()
                            page.keyboard.press('Space')
                            assert control.is_checked(),name
                            page.keyboard.press('Space')
                            assert not control.is_checked(),name
                        page.evaluate(axe)
                        results=page.evaluate("""async () => {
                            const controls=Array.from(document.querySelectorAll('input[name=resume_after_boot],input[name=auto_memory],input[name=protect_resources]'));
                            const out=[];
                            for(const el of controls){
                                const result=await axe.run(el.parentElement,{runOnly:{type:'tag',values:['wcag2a','wcag2aa','wcag21a','wcag21aa']}});
                                out.push(...result.violations.map(v=>({id:v.id,impact:v.impact,nodes:v.nodes.map(n=>n.target)})));
                            }
                            const full=await axe.run(document,{runOnly:{type:'tag',values:['wcag2a','wcag2aa','wcag21a','wcag21aa']}});
                            return {new_controls:out,page_violations:full.violations.map(v=>({id:v.id,impact:v.impact,nodes:v.nodes.map(n=>n.target)}))};
                        }""")
                        audit.append({'viewport':width,**results})
                        page.screenshot(path=str(OUT/f'iptm-advisor-{width}.png'),animations='disabled')
                    (OUT/'ACCESSIBILITY_7033.json').write_text(json.dumps(audit,indent=2)+'\n')
                    assert not any(x['new_controls'] for x in audit),audit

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
