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

ROOT=Path(__file__).resolve().parents[1]
OUT=ROOT/'docs/images/screenshots'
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
        release=base/'web/releases/7.0.34'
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
{"ok":true,"config":{"provider":"native","model":"","host":"127.0.0.1","port":11434},"report":{"status":"complete","samples":6,"areas":["dns"],"recommendations":[{"signal":"dns_persistent","confidence":"bassa","title":"DNS persistente — esempio di test","evidence":"Tre campioni consecutivi","action":"Verificare il resolver","route":"dns"}]},"ai":{},"coverage":{},"native_memory":{"sessions":5,"history":{"dns_persistent":{"sessions":5,"observed":3,"useful":1,"not_useful":0}},"priority":{"dns_persistent":true}},"local":{}}
JSON
elif [ "$#" -eq 3 ] && [ "$1" = "-n" ] && [ "$2" = "/usr/bin/false" ] && [ "$3" = "version" ]; then
  printf '%s\\n' 7.0.34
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
                            if r.read()==b'IPTM_HEALTH 7.0.34':break
                    except OSError:time.sleep(.2)
                else:raise RuntimeError('PHP server not ready')
                from playwright.sync_api import sync_playwright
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
                    (OUT/'IPTM_ACCESSIBILITY_7034.json').write_text(json.dumps(audit,indent=2)+'\n')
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

def mailguard(axe):
    # Reuse the unchanged real-browser regression, adding capture only at
    # already-verified page states. Never edit the published release files.
    src=ROOT/'mailguard/4.4.11/test_browser_4411.py'
    s=src.read_text()
    anchor="                    report.append({'page':label,'violations':violations})"
    assert s.count(anchor)==1
    s=s.replace(anchor,anchor+"\n                    page.screenshot(path=str(Path(os.environ['DOC_SHOTS'])/('mailguard-'+label.replace(' ','-')+'.png')),animations='disabled')")
    os.environ['DOC_SHOTS']=str(OUT)
    sys.path.insert(0,str(src.parent))
    sys.argv=[str(src),'--package',str(ROOT/'mailguard/4.4.11/MailGuard_Rspamd_4.4.11_UPDATE_SSH.zip'),'--axe',str(axe)]
    # Report written by the test is redirected into a private copy, so the
    # checked-in accessibility report and archives remain unchanged.
    with tempfile.TemporaryDirectory(prefix='mg-docs-') as td:
        pkg=Path(td)/'MailGuard_Rspamd_4.4.11_UPDATE_SSH.zip'
        shutil.copyfile(sys.argv[2],pkg);sys.argv[2]=str(pkg)
        exec(compile(s,str(src),'exec'),{'__file__':str(src),'__name__':'__main__'})

if __name__=='__main__':
    import argparse
    parser=argparse.ArgumentParser(description=__doc__)
    parser.add_argument('axe',type=Path)
    parser.add_argument('--source-root',type=Path,default=ROOT,
                        help='albero storico IPTM 7.0.34 + MailGuard 4.4.11 (default: root del repository)')
    a=parser.parse_args()
    ROOT=a.source_root.resolve()
    OUT=ROOT/'docs/images/screenshots'
    required=(ROOT/'mailguard/4.4.11/test_browser_4411.py',
              ROOT/'mailguard/4.4.11/MailGuard_Rspamd_4.4.11_UPDATE_SSH.zip',
              ROOT/'loader/iptables-manager.php')
    missing=[str(p) for p in required if not p.exists()]
    if missing:raise SystemExit('Source root storico incompleto; manca: '+' '.join(missing))
    loader=(ROOT/'loader/iptables-manager.php').read_text(errors='replace')
    if 'IPTM_HEALTH 7.0.34' not in loader:
        raise SystemExit("Source root non IPTM 7.0.34 (health diverso); usare --source-root con l'albero storico.")
    OUT.mkdir(parents=True,exist_ok=True)
    iptm()
    mailguard(a.axe.resolve())
    for name in ('iptm-setup','iptm-login','iptm-rules','iptm-advisor','mailguard-dashboard-desktop','mailguard-spam-desktop','mailguard-advisor-autonomous-desktop','mailguard-quarantine-desktop','mailguard-operations-selected-desktop','mailguard-operations-archive-desktop'):
        p=OUT/(name+'.png')
        assert p.is_file() and p.stat().st_size>10000 and p.read_bytes()[:8]==b'\x89PNG\r\n\x1a\n',name
    print('Real Chromium screenshots verified.')
