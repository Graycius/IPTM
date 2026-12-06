import concurrent.futures, subprocess, pathlib, re, tempfile, json
r=pathlib.Path(__file__).resolve().parents[1]; root=pathlib.Path('/tmp/iptm33-render-output');root.mkdir(exist_ok=True)
s=(r/'modules/29_render_frontend.php').read_text().split('$IPTM_PAGE_HANDLERS = [',1)[1].split('];',1)[0];routes=re.findall(r"'([a-z0-9_]+)'\s*=>\s*'[^']+'",s)
print(len(routes),flush=True)
def work(pair):
 route,role=pair
 with tempfile.TemporaryDirectory(prefix='iptm33-render-') as d:
  p=pathlib.Path(d);(p/'rules.v4').write_text('*filter\n:INPUT ACCEPT [0:0]\n:FORWARD DROP [0:0]\n:OUTPUT ACCEPT [0:0]\nCOMMIT\n');(p/'settings.json').write_text('{"_schema":46}')
  cmd=['php','-d',f'open_basedir={r}:{p}','-d','disable_functions=exec,shell_exec,system,passthru,proc_open,popen,curl_exec,curl_multi_exec,fsockopen,pfsockopen,stream_socket_client','-d','allow_url_fopen=0',str(r/'tests/rc33_render_fixture.php'),route,role,d]
  try:
   x=subprocess.run(cmd,capture_output=True,timeout=12);out=x.stdout;err=x.stderr.decode(errors='replace');status=x.returncode
  except subprocess.TimeoutExpired as e:out=e.stdout or b'';err='timeout';status=124
  (root/f'{role}-{route}.html').write_bytes(out)
  return {'route':route,'role':role,'exit':status,'complete':out.endswith(b'</body></html>'),'errors':err[-2500:]}
with concurrent.futures.ThreadPoolExecutor(max_workers=8) as ex: results=list(ex.map(work,[(a,b) for a in routes for b in ['admin','viewer']]))
(root/'render-results.json').write_text(json.dumps(results,indent=2,ensure_ascii=False));print('complete',sum(x['exit']==0 and x['complete'] for x in results),'/',len(results));
for x in results:
 if x['exit']!=0 or not x['complete'] or x['errors']:print(x)
