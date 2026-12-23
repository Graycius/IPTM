#!/usr/bin/env python3
"""GET smoke test of every registered page on a synthetic, isolated PHP instance.
No host helper, subprocess, external HTTP, real gateway or real credentials.
Requires PHP, requests, bs4 and permission to launch unprivileged PHP.
"""
import argparse, json, os, pathlib, pwd, re, shutil, signal, socket, subprocess, tempfile, time
import requests
from bs4 import BeautifulSoup
p=argparse.ArgumentParser(description=__doc__);p.add_argument('source_dir',type=pathlib.Path);p.add_argument('output',type=pathlib.Path);a=p.parse_args();root=a.source_dir.resolve()
front=(root/'modules/29_render_frontend.php').read_text();routes=re.findall(r"'([^']+)'\s*=>\s*'([^']+)'",re.search(r'\$IPTM_PAGE_HANDLERS\s*=\s*\[(.*?)\];',front,re.S).group(1))
result={'scope':'Authenticated GET with a deny-all helper, network/process restrictions, temporary data; not actual service availability or POST action coverage.','routes':[]}
with tempfile.TemporaryDirectory(prefix='iptm-pages-',dir='/tmp') as td:
 d=pathlib.Path(td);d.chmod(0o755);release=d/'release';release.mkdir();web=d/'web';web.mkdir();data=d/'data';data.mkdir(mode=0o700);sessions=d/'sessions';sessions.mkdir(mode=0o700)
 for name in ('modules','actions','assets'):shutil.copytree(root/name,release/name)
 def replace(path,old,new):
  s=path.read_text();assert s.count(old)==1,old;path.write_text(s.replace(old,new))
 loader=web/'iptables-manager.php';shutil.copyfile(root/'loader/iptables-manager.php',loader);replace(loader,"define('IPTM_RELEASE_DIR', '/usr/local/lib/iptables-manager/web/releases/7.1.12');",f"define('IPTM_RELEASE_DIR', '{release}');")
 conf=d/'web.json';replace(release/'modules/00_bootstrap.php',"const WEB_CONF = '/etc/iptables-manager.web.json';",f"const WEB_CONF = '{conf}';")
 # Only a fixture adaptation; all process requests are explicitly unavailable.
 replace(release/'modules/01_core_utilities.php','function run(array $cmd, ?string $in = null, float $timeout = 30.0, int $maxOutput = 8388608): array {','function run(array $cmd, ?string $in = null, float $timeout = 30.0, int $maxOutput = 8388608): array {\n    return [127, "", "Fixture: external operation unavailable"];')
 rules=d/'rules.v4';rules.write_text('*filter\n:INPUT ACCEPT [0:0]\n:FORWARD ACCEPT [0:0]\n:OUTPUT ACCEPT [0:0]\nCOMMIT\n');before=rules.read_bytes()
 conf.write_text(json.dumps({'DATA_DIR':str(data),'RULES_FILE':str(rules),'ALLOWED_NETS':['127.0.0.0/8'],'BIN_SUDO':'/usr/bin/false','HELPER':'/usr/bin/false','BIN_IP':'/usr/bin/false'}))
 uid=pwd.getpwnam('www-data');os.chown(data,uid.pw_uid,uid.pw_gid);os.chown(sessions,uid.pw_uid,uid.pw_gid)
 with socket.socket() as sock:sock.bind(('127.0.0.1',0));port=sock.getsockname()[1]
 base=f'http://127.0.0.1:{port}/iptables-manager.php';log=d/'server.log'
 with log.open('wb') as out:
  server=subprocess.Popen(['runuser','-u','www-data','--','php','-d','session.save_path='+str(sessions),'-d','display_errors=0','-d','log_errors=1','-d','allow_url_fopen=0','-d','open_basedir='+str(d),'-d','disable_functions=proc_open,exec,shell_exec,system,passthru,popen,pcntl_exec,curl_exec,curl_multi_exec,fsockopen,pfsockopen,stream_socket_client,socket_connect,socket_sendto,mail,gethostbyname,gethostbynamel,dns_get_record,checkdnsrr,getmxrr','-S',f'127.0.0.1:{port}','-t',str(web)],stdout=out,stderr=subprocess.STDOUT,start_new_session=True)
  try:
   s=requests.Session();s.trust_env=False
   for _ in range(50):
    try:
     if s.get(base+'?iptm_health=1',timeout=.5).text=='IPTM_HEALTH 7.1.12':break
    except requests.RequestException:time.sleep(.1)
   else:raise RuntimeError('fixture server not ready')
   def form_submit(form,values):
    data={x['name']:x.get('value','') for x in form.select('input[type=hidden][name]')};data.update(values);r=s.post(base,data=data,timeout=10);r.raise_for_status();return BeautifulSoup(r.text,'html.parser')
   response=s.get(base,timeout=10);response.raise_for_status();page=BeautifulSoup(response.text,'html.parser');token=(data/'setup-token.txt').read_text().strip();password='Fixture-only-Password-83!'
   page=form_submit(page.select_one('input[name=token]').find_parent('form'),{'token':token,'pw':password,'pw2':password});page=form_submit(page.select_one('input[name=pw]').find_parent('form'),{'pw':password})
   result['authenticated']=page.select_one('#app-layout') is not None
   assert result['authenticated'],'fixture authentication did not reach dashboard'
   for route,handler in routes:
    t=time.perf_counter();pos=log.stat().st_size
    try:
     r=s.get(base,params={'p':route},timeout=8);html=BeautifulSoup(r.text,'html.parser');body=html.select_one('#iptm-page-body');classes=body.get('class',[]) if body else [];route_match='iptm-view-'+route in classes
     guide=html.select_one('details.iptm-task-help')
     assert guide and guide.select_one('summary') and guide.select_one('p') and guide.select_one('a[href^="?p="]'), 'missing help on '+route
     logtext=log.read_text(errors='replace')[pos:];fatal=bool(re.search(r'PHP Fatal error|Uncaught (?:Error|Exception|TypeError)|PHP Parse error',logtext))
     result['routes'].append({'page':route,'status':r.status_code,'page_match':route_match,'fatal':fatal,'ms':round((time.perf_counter()-t)*1000,2),'outcome':'rendered' if r.status_code==200 and route_match and not fatal else 'not verified'})
    except requests.RequestException as e:result['routes'].append({'page':route,'outcome':'not verified','reason':type(e).__name__})
   result['fixture_rules_unchanged']=rules.read_bytes()==before
  except Exception as e:
   result['fixture_error']=str(e);result['fixture_log_tail']=log.read_text(errors='replace')[-3500:].replace(str(d),'<fixture>')
  finally:
   try:os.killpg(server.pid,signal.SIGTERM)
   except ProcessLookupError:pass
   try:server.wait(timeout=5)
   except subprocess.TimeoutExpired:server.kill()
result['rendered']=sum(r['outcome']=='rendered' for r in result['routes']);result['registered']=len(routes);a.output.write_text(json.dumps(result,ensure_ascii=False,indent=2)+'\n');print('registered',len(routes),'rendered',result['rendered'],'fixture',result.get('fixture_error'));print('not verified',[r['page'] for r in result['routes'] if r['outcome']!='rendered'])
raise SystemExit(0 if result.get('authenticated') and result.get('fixture_rules_unchanged') and result['rendered']==len(routes) else 1)
