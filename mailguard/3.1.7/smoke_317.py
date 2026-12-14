#!/usr/bin/env python3
"""Exercise the actual runtime loader and authenticated HTTP handler in isolation."""
import argparse, contextlib, http.client, importlib.util, io, json, os, pathlib, sqlite3, subprocess, sys, tempfile, threading, types, urllib.parse, zipfile
from pathlib import Path
from install_317 import require, verify, VERSION

def child(path):
    # The update parser and encryption engine are not exercised in this test.
    # Do not call main/init or connect to a real provider.
    update=types.ModuleType('update_format')
    update.parse=lambda *a: (_ for _ in ()).throw(RuntimeError('update disabled in smoke test'))
    update.MAX_ZIP=262144
    update.version=lambda v:tuple(map(int,v.split('.')))
    sys.modules['update_format']=update
    try:import cryptography.fernet
    except ImportError:
        crypto=types.ModuleType('cryptography')
        crypto.__path__=[]
        fernet=types.ModuleType('cryptography.fernet')
        fernet.Fernet=lambda *a: (_ for _ in ()).throw(RuntimeError('encryption disabled in smoke test'))
        crypto.fernet=fernet
        sys.modules['cryptography']=crypto
        sys.modules['cryptography.fernet']=fernet
    state=path.parent/'state';state.mkdir()
    upd=path.parent/'update';upd.mkdir()
    web=path.parent/'web.json'
    cfg={'hosts':['192.168.1.165:8443','10.19.165.1:8443'],'scheme':'http','port':8443}
    web.write_text(json.dumps(cfg))
    for k,v in {'MAILGUARD_STATE':state,'MAILGUARD_UPDATE_ROOT':upd,'MAILGUARD_WEB':web,'MAILGUARD_CONFIG':path.parent/'admin.json','MAILGUARD_KEY':path.parent/'key'}.items():os.environ[k]=str(v)
    spec=importlib.util.spec_from_file_location('mg317_smoke',path)
    m=importlib.util.module_from_spec(spec);sys.modules[spec.name]=m
    spec.loader.exec_module(m)
    require(m.VERSION==VERSION,'Runtime version mismatch')
    m.BACKUP_GUARD=path.parent/'backup.guard'
    with sqlite3.connect(state/'mailguard.sqlite3') as c:
        c.executescript("CREATE TABLE engine_settings(key TEXT PRIMARY KEY,value TEXT NOT NULL); CREATE TABLE quarantine(state TEXT); CREATE TABLE manual_tasks(id INTEGER,batch TEXT,kind TEXT,payload TEXT,state TEXT,result TEXT,created TEXT); CREATE TABLE accounts(id INTEGER,label TEXT); INSERT INTO manual_tasks VALUES(1,'x','training','{}','In attesa',NULL,'2026-01-01');")
    server=m.Server(('127.0.0.1',0),m.Handler)
    server.cfg={};server.web=cfg
    port=server.server_address[1]
    thread=threading.Thread(target=server.serve_forever,daemon=True);thread.start()
    count=0
    def check(v,msg):
        nonlocal count
        require(v,msg);count+=1
    def call(method,path,host,fields=None,cookie=None,origin=None):
        headers={'Host':host,'Connection':'close'}
        if cookie:headers['Cookie']=cookie
        if origin:headers['Origin']=origin;headers['Sec-Fetch-Site']='same-origin'
        body=None
        if fields is not None:
            body=urllib.parse.urlencode(fields).encode()
            headers['Content-Type']='application/x-www-form-urlencoded'
        con=http.client.HTTPConnection('127.0.0.1',port,timeout=5)
        try:
            con.request(method,path,body=body,headers=headers)
            r=con.getresponse()
            return r.status,r.read().decode('utf-8','replace')
        finally:con.close()
    host=cfg['hosts'][0];origin='http://'+host
    def paused():
        with sqlite3.connect(state/'mailguard.sqlite3') as c:return m.manual_paused(c)
    try:
        check(call('GET','/health-local','127.0.0.1:8787')==(200,'MAILGUARD '+VERSION),'backend health')
        check(call('GET','/','foreign.example:8443')[0]==403,'foreign Host accepted')
        check(call('GET','/',host)[0]==200,'login page')
        sid,session=m.new_session('ok')
        cookie='mailguard-http='+sid
        csrf=session['csrf']
        check(call('POST','/operations',host,{'action':'pause','csrf':csrf},None,origin)[0]==403 and not paused(),'unauthenticated pause')
        check(call('POST','/operations',host,{'action':'pause','csrf':'bad'},cookie,origin)[0]==403 and not paused(),'CSRF check')
        check(call('POST','/operations',host,{'action':'pause','csrf':csrf},cookie,'http://foreign.example')[0]==403 and not paused(),'origin check')
        check(call('POST','/operations',host,{'action':'pause','csrf':csrf},cookie,origin)[0]==303 and paused(),'pause endpoint')
        m.memory_available=lambda:True
        check(m.manual_step() is False,'paused worker did not stop')
        with sqlite3.connect(state/'mailguard.sqlite3') as c:check(c.execute('SELECT state FROM manual_tasks WHERE id=1').fetchone()==('In attesa',),'queue mutated while paused')
        status,body=call('GET','/operations',host,cookie=cookie)
        check(status==200 and 'Riprendi coda' in body,'authenticated operations page')
        check(call('POST','/operations',host,{'action':'resume','csrf':csrf},cookie,origin)[0]==303 and not paused(),'resume endpoint')
        m.REQUEST_HOST_V317.set(host);check('http://192.168.1.165:11334/' in m.rspamd_ui_link(),'LAN link')
        m.REQUEST_HOST_V317.set(cfg['hosts'][1]);check('http://10.19.165.1:11334/' in m.rspamd_ui_link(),'VPN link')
        (state/'maintenance-v317').touch()
        check(m.maintenance(),'readable maintenance marker')
        (state/'maintenance-v317').unlink()
        print(path.parent.name+': '+str(count)+' runtime/HTTP smoke checks OK',flush=True)
    finally:
        server.shutdown();server.server_close();thread.join(timeout=5)

def main():
    parser=argparse.ArgumentParser()
    parser.add_argument('--child',type=Path)
    parser.add_argument('--package',type=Path)
    a=parser.parse_args()
    if a.child:return child(a.child)
    package=a.package or Path(__file__).with_name('MailGuard_Rspamd_3.1.7_UPDATE_SSH.zip')
    with tempfile.TemporaryDirectory(prefix='mg317-smoke-') as td:
        root=Path(td)
        payload=verify(package,root)
        for mode in ('monolithic','modular'):
            d=root/mode;d.mkdir()
            (d/'mailguard.py').write_bytes(payload['mailguard.py'])
            if mode=='modular':(d/'mailguard_modules316.zip').write_bytes(payload['mailguard_modules316.zip'])
            subprocess.run([sys.executable,'-B',__file__,'--child',str(d/'mailguard.py')],check=True,timeout=45)
if __name__=='__main__':main()
