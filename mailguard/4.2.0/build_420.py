#!/usr/bin/env python3
"""Reproducible hardening of the exact 4.1.1 runtime; monolithic and modular."""
import argparse, ast, hashlib, io, json, textwrap, zipfile
from pathlib import Path
BASE_SHA='daaf2fb0a29caf669575cdae3c726adf92986aa6ef0688d1b345dc257c6eb548'
VERSION='4.2.0'
PREFIX='mailguard_modules316/'
def require(v,m):
    if not v: raise ValueError(m)
def sha(b): return hashlib.sha256(b).hexdigest()
def once(s,a,b):
    require(s.count(a)==1,'Contesto non univoco: '+a[:120])
    return s.replace(a,b,1)
def edit(s,name,fn):
    ns=[n for n in ast.walk(ast.parse(s)) if isinstance(n,ast.FunctionDef) and n.name==name]
    require(len(ns)==1,'Funzione non univoca: '+name)
    n=ns[0]; lines=s.splitlines(keepends=True)
    lines[n.lineno-1:n.end_lineno]=[fn(''.join(lines[n.lineno-1:n.end_lineno]),n.col_offset).rstrip()+'\n']
    return ''.join(lines)
def line(s,a,b):
    ls=s.splitlines(keepends=True); hits=[i for i,l in enumerate(ls) if l.strip()==a]
    require(len(hits)==1,'Riga non univoca: '+a[:120])
    j=hits[0]; p=ls[j][:len(ls[j])-len(ls[j].lstrip())]
    ls[j]=''.join(p+x+'\n' if x else '\n' for x in b.splitlines())
    return ''.join(ls)



def inject(s,name,code,c):
    a=next(l for l in s.splitlines() if l.strip().startswith('def '+name+'('))
    p=a[:len(a)-len(a.lstrip())]
    return once(s,a,textwrap.indent(code,p)+'\n'+a)
def patch_runtime(s,c):
    s=once(s,'def __init__(self, backup_pending=lambda: False):','def __init__(self, backup_pending=lambda: False, max_keys=None):')
    s=once(s,'self.backup_pending = backup_pending','self.backup_pending = backup_pending\n'+(' '*12 if c else ' '*8)+'self.max_keys = max_keys')
    s=once(s,'if not old and self.backup_pending():','if not old and (self.backup_pending() or (self.max_keys is not None and len(self.owners)>=self.max_keys)):')
    s=once(s,f"{c}BROWSE_LEASES = {c}AccountLeases(lambda: {c}BACKUP_GUARD.exists())",f"{c}BROWSE_LEASES = {c}AccountLeases(lambda: {c}BACKUP_GUARD.exists(), max_keys=2)")
    a=next(l for l in s.splitlines() if l.strip().startswith(c+'BROWSE_CONTEXT = '))
    p=a[:len(a)-len(a.lstrip())]
    s=once(s,a,a+'\n'+p+f"{c}BROWSE_DEADLINE = {c}contextvars.ContextVar('browse_deadline_420', default=None)")
    helpers=f"""def browse_seconds(maximum):
    end={c}BROWSE_DEADLINE.get()
    if end is None:return maximum
    remaining=end-{c}time.monotonic()
    if remaining<=0:raise TimeoutError('Scadenza consultazione IMAP')
    return min(maximum,remaining)

@{c}contextlib.contextmanager
def interactive_policy():
    if not {c}LOCK.acquire(False):
        raise {c}AccountBusy('Operazione protetta in corso: nessuna modifica eseguita; riprova')
    try:yield
    finally:{c}LOCK.release()
"""
    if c:helpers+=f"{c}browse_seconds=browse_seconds\n{c}interactive_policy=interactive_policy\n"
    return inject(s,'account_key',helpers,c)
def patch_protocol(s,c):
    s=once(s,f"15 if {c}BROWSE_CONTEXT.get() else self.COMMAND_SECONDS",f"{c}browse_seconds(15) if {c}BROWSE_CONTEXT.get() else self.COMMAND_SECONDS") if s.count(f"15 if {c}BROWSE_CONTEXT.get() else self.COMMAND_SECONDS")==1 else s.replace(f"15 if {c}BROWSE_CONTEXT.get() else self.COMMAND_SECONDS",f"{c}browse_seconds(15) if {c}BROWSE_CONTEXT.get() else self.COMMAND_SECONDS")
    # Guard all currently permitted read FETCH grammar, including bytes, and reject
    # flag-changing aliases. No new write operations permitted.
    s=once(s,"if 'BODY[' in fetch or 'RFC822)' in fetch or 'RFC822.TEXT' in fetch:","if 'BODY[' in fetch or 'RFC822.TEXT' in fetch or "+c+"re.search(r'\\bRFC822(?!\\.(?:SIZE|HEADER)\\b)',fetch):")
    # Existing literal bound additionally lowered for interactive requests.
    s=once(s,f"if self._received_literal_bytes410 > 2*{c}MAX_BYTES+65536:",f"if self._received_literal_bytes410 > (2*1024*1024 if {c}BROWSE_CONTEXT.get() else 2*{c}MAX_BYTES+65536):")
    return s
def patch_pool(s,c):
    def browse(b,i):
        b=once(b,f"{c}BROWSE_LEASES.hold(('interactive',))",f"{c}BROWSE_LEASES.hold({c}account_key(a))")
        b=line(b,f"marker={c}BROWSE_CONTEXT.set(True)",f"marker={c}BROWSE_CONTEXT.set(True)\ndeadline={c}BROWSE_DEADLINE.set({c}time.monotonic()+25)")
        return line(b,f"{c}BROWSE_CONTEXT.reset(marker)",f"{c}BROWSE_DEADLINE.reset(deadline)\n{c}BROWSE_CONTEXT.reset(marker)")
    s=edit(s,'browse_mailbox',browse)
    return once(s,f"timeout=10 if {c}BROWSE_CONTEXT.get() else 25",f"timeout={c}browse_seconds(10) if {c}BROWSE_CONTEXT.get() else 25")
def patch_accounts(s,c):
    return edit(s,'folders_page',lambda b,i:once(b,f"{c}BROWSE_LEASES.hold(('interactive',))",f"{c}BROWSE_LEASES.hold({c}account_key(a))"))
def patch_training(s,c):
    helpers=f"""# Bounded encrypted in-process cache; never contains message bodies.
{c}BROWSE_CACHE={c}collections.OrderedDict()
{c}BROWSE_CACHE_LOCK={c}threading.Lock()
{c}BROWSE_CACHE_FRESH=8
{c}BROWSE_CACHE_STALE=120

def browse_cached(a,folder,page,search,refresh=False):
    {c}manual_guard()
    key=({c}account_key(a),a['rev'],folder,page,{c}hashlib.sha256(search.encode()).hexdigest())
    now={c}time.monotonic()
    with {c}BROWSE_CACHE_LOCK:
        for old,(stamp,_) in list({c}BROWSE_CACHE.items()):
            if now-stamp>{c}BROWSE_CACHE_STALE:{c}BROWSE_CACHE.pop(old,None)
        entry={c}BROWSE_CACHE.get(key)
    def cached():
        if entry and {c}time.monotonic()-entry[0]<={c}BROWSE_CACHE_STALE:
            try:return {c}json.loads({c}decrypt(entry[1]))
            except (ValueError,TypeError):return None
        return None
    if not refresh and entry and now-entry[0]<{c}BROWSE_CACHE_FRESH:
        value=cached()
        if value is not None:return (*value,False,int(now-entry[0]))
    try:
        with {c}browse_mailbox(a) as client:
            folders={c}training_folders(client,a['folder'])
            if not folder:
                if not a['folder'] or a['folder'].upper()=='INBOX' or a['folder'] not in folders:
                    raise ValueError('Cartella Spam configurata non disponibile: rileva nuovamente la cartella dalla Panoramica')
                selected=a['folder']
            else:selected=folder
            if selected==a['folder'] and selected.upper()!='INBOX' and selected not in folders:
                raise ValueError('Cartella Spam configurata non disponibile: rileva nuovamente la cartella dalla Panoramica')
            if selected not in folders:raise ValueError('Cartella non disponibile')
            total,validity,rows={c}junk_search_headers_v402(client,selected,page,search) if search else {c}browse_headers(client,selected,page)
    except ({c}AccountBusy,OSError,{c}imaplib.IMAP4.abort):
        {c}manual_guard()
        value=cached()
        if value is not None:return (*value,True,int({c}time.monotonic()-entry[0]))
        raise
    value=(folders,selected,total,validity,rows)
    try:
        encoded={c}json.dumps(value,ensure_ascii=False,separators=(',',':'))
        if len(encoded.encode())<=65536:
            token={c}encrypt(encoded)
            with {c}BROWSE_CACHE_LOCK:
                {c}BROWSE_CACHE[key]=({c}time.monotonic(),token)
                {c}BROWSE_CACHE.move_to_end(key)
                while len({c}BROWSE_CACHE)>64:{c}BROWSE_CACHE.popitem(last=False)
    except (ValueError,TypeError,OSError):pass
    return (*value,False,0)

def training_view_for(session,request):
    nonce={c}field(request,'nonce',128)
    with {c}AUTH_LOCK:
        f=session.get('training_views420',{{}}).get(nonce)
        return f if f and f['expires']>{c}time.monotonic() else None

def remember_training_view(session,view):
    with {c}AUTH_LOCK:
        now={c}time.monotonic()
        views=session.setdefault('training_views420',{{}})
        for key,item in list(views.items()):
            if item['expires']<=now:views.pop(key,None)
        views[view['nonce']]=view
        while len(views)>8:views.pop(next(iter(views)))
        session['training_view']=view

def consume_training_view(session,request):
    nonce={c}field(request,'nonce',128)
    with {c}AUTH_LOCK:
        f=session.get('training_views420',{{}}).pop(nonce,None)
        if session.get('training_view',{{}}).get('nonce')==nonce:session.pop('training_view',None)
        if not f or f['expires']<={c}time.monotonic():raise ValueError('Pagina scaduta: riapri la cartella')
        return f
"""
    # Avoid caching a folder list/search after a changed account revision.
    if c:helpers+=f"{c}browse_cached=browse_cached\n{c}training_view_for=training_view_for\n{c}remember_training_view=remember_training_view\n{c}consume_training_view=consume_training_view\n"
    s=inject(s,'training_page',helpers,c)
    def page(b,i):
        b=line(b,"session.pop('training_view', None)","refresh420="+c+"field(query,'refresh',1,False)=='1'")
        start=b.index(' '*(i+4)+c+'manual_guard()')
        end=b.index(' '*(i+4)+"junk = folder",start)
        b=b[:start]+textwrap.indent(f"folders,folder,total,validity,rows,stale420,age420={c}browse_cached(a,folder,page_no,search,refresh420)\n", ' '*(i+4))+b[end:]
        b=line(b,"restricted = "+c+"restricted_account(a)","restricted = "+c+"restricted_account(a) or stale420\nif stale420:\n    body += '<p role=\"status\" class=\"warning\">Provider temporaneamente occupato: dati in cache, sola lettura. Ricarica per operare.</p>'\nif age420:\n    body += '<p class=\"muted\">Intestazioni acquisite '+str(age420)+' s fa.</p>'")
        b=b.replace("if restricted:\n", "if restricted and not stale420:\n",1)
        b=b.replace("session['training_view']", "view420")
        # No usable token on stale cache; no link to preview while stale.
        b=b.replace("if uid not in queued403 and 0 < size <=", "if not stale420 and uid not in queued403 and 0 < size <=")
        a="view420['junk'] = junk"
        b=line(b,a,a)
        b=line(b,"view420['spam_uids'] = [uid for uid in visible403 if trained.get(uid)=='spam' and uid not in queued403]",f"view420['spam_uids'] = [uid for uid in visible403 if trained.get(uid)=='spam' and uid not in queued403]\nif not stale420:{c}remember_training_view(session,view420)")
        a="def nav(p, label):"
        b=line(b,a,f"body += '<p><a class=\"btn secondary\" href=\"/training?'+{c}e({c}urllib.parse.urlencode({{'id':aid,'folder':folder,'page':page_no,'q':search,'refresh':'1'}}))+'\">Aggiorna dal provider</a></p>'\n"+a)
        return b
    s=edit(s,'training_page',page)
    def submit(b,i):
        b=line(b,"f = session.get('training_view')",f"f = {c}consume_training_view(session,d)")
        b=''.join(l for l in b.splitlines(keepends=True) if "session.pop('training_view'" not in l)
        # On busy error, nothing has been changed. Keep the token to allow safe retry.
        start=b.index(' '*(i+4)+"action = ")
        b=b[:start]+' '*(i+4)+'try:\n'+textwrap.indent(b[start:],'    ')+' '*(i+4)+f"except {c}AccountBusy:\n"+' '*(i+8)+f"{c}remember_training_view(session,f)\n"+' '*(i+8)+'raise\n'
        return b
    s=edit(s,'training_submit',submit)
    def junk(b,i):
        b=once(b,f"{c}BROWSE_LEASES.hold(('interactive',))",f"{c}BROWSE_LEASES.hold({c}account_key(f['account']))")
        b=once(b,f"with {c}LOCK, {c}db() as c:",f"with {c}interactive_policy(), {c}db() as c:")
        return ''.join(l for l in b.splitlines(keepends=True) if "session.pop('training_view'" not in l)
    s=edit(s,'junk_submit_v402',junk)
    def preview(b,i):
        b=line(b,"f = session.get('training_view')",f"f = {c}training_view_for(session,query)")
        b=once(b,f"{c}BROWSE_LEASES.hold(('interactive',))",f"{c}BROWSE_LEASES.hold({c}account_key(a))")
        b=line(b,"if len(sizes) != 1 or not 0 < sizes[0] <= "+c+"MAX_BYTES:","if len(sizes) != 1 or not 0 < sizes[0] <= "+c+"MAX_BYTES:")
        b=once(b,f"{c}MAX_BYTES + 1}}>)", "min(sizes[0],524288)}>)")
        b=line(b,"if len(chunks) != 1 or len(chunks[0]) != sizes[0]:",f"if {c}response_int(client,'UIDVALIDITY')!=f['validity']:\n    raise ValueError('UIDVALIDITY cambiata')\nif len(chunks) != 1 or len(chunks[0]) != min(sizes[0],524288):")
        return b.replace("Solo testo semplice, massimo 4.000 caratteri.","Solo testo semplice, massimo 4.000 caratteri. Si acquisiscono al massimo 512 KiB del messaggio; l’anteprima può essere parziale.")
    s=edit(s,'training_preview',preview)
    def recovery(b,i):
        a=f"selected={c}recovery_plan_v319(c)"
        return line(b,a,a+"\nremaining=max(0,5000-c.execute(\"SELECT COUNT(*) FROM manual_tasks WHERE state IN ('In attesa','In corso')\").fetchone()[0])\nif len(selected)>remaining:\n    raise ValueError('Coda manuale troppo grande: completa le operazioni in attesa')")
    return edit(s,'recovery_enqueue_v319',recovery)
def patch_http(s,c):
    s=once(s,f"training_page(s, {c}urllib.parse.parse_qs({c}urllib.parse.urlsplit(self.path).query, max_num_fields=4))",f"training_page(s, {c}urllib.parse.parse_qs({c}urllib.parse.urlsplit(self.path).query, max_num_fields=5))")
    s=once(s,"view402 = s.get('training_view', {})",f"view402 = {c}training_view_for(s,d) or {{}}")
    s=s.replace("Un’altra richiesta interattiva, il rinnovo OAuth o un backup sono in corso. La scansione automatica non blocca più questa pagina.","Consultazione della stessa casella, due letture già attive, rinnovo OAuth o backup. Se disponibili, vengono mostrati i dati in cache.")
    return s
def patch_scan(s,c):
    lines=s.splitlines(keepends=True)
    hits=[j for j,l in enumerate(lines[:-1]) if l.strip()=="if restored:" and lines[j+1].strip()=="action = 'Ripristinato: escluso dallo spostamento'"]
    require(len(hits)==1,'Contesto decisione non univoco')
    j=hits[0];lines[j]=lines[j].replace('if restored:','if restored and not candidate:')
    return ''.join(lines)
def patch_updates(s,c):
    # Atomic publication without replacing a concurrent request; the root worker
    # waits until the temporary hardlink is gone (handled in the root dispatcher).
    # Existing AUTH_LOCK serializes web submissions; keep atomic rename, fix comment.
    return once(s,'# link is atomic and refuses to replace another request.','# Atomic rename under AUTH_LOCK; the root worker checks the request identity.')
def zip_bytes(entries):
    buf=io.BytesIO()
    with zipfile.ZipFile(buf,'w',compression=zipfile.ZIP_STORED) as z:
        for name,value in sorted(entries.items()):
            info=zipfile.ZipInfo(name,(2026,12,15,0,0,0));info.create_system=3;info.external_attr=0o100644<<16
            z.writestr(info,value)
    return buf.getvalue()
def build(base):
    require(sha(base)==BASE_SHA,'Base 4.1.1 non ufficiale')
    with zipfile.ZipFile(io.BytesIO(base)) as z:
        require(z.testzip() is None and set(z.namelist())=={'manifest.json','mailguard.py','mailguard_modules316.zip'},'ZIP non valido')
        outer={n:z.read(n) for n in z.namelist()}
    old=json.loads(outer['manifest.json'])
    require(old['version']=='4.1.1','Versione non valida')
    for key in ('mailguard.py','mailguard_modules316.zip'):
        require(sha(outer[key])==old['sha256'][key],'Hash interno non valido')
    with zipfile.ZipFile(io.BytesIO(outer['mailguard_modules316.zip'])) as z:
        require(z.testzip() is None,'CRC moduli')
        mods={n:z.read(n).decode() for n in z.namelist()}
    main=outer['mailguard.py'].decode()
    for unit,fn in [('u01_runtime.py',patch_runtime),('u08_imap_protocol.py',patch_protocol),('u16_imap_pool.py',patch_pool),('u19_training.py',patch_training),('u13_accounts.py',patch_accounts),('u15_http.py',patch_http),('u09_scan_inbox.py',patch_scan),('u14_security_updates.py',patch_updates)]:
        mods[PREFIX+unit]=fn(mods[PREFIX+unit],'_mg_context316.')
        main=fn(main,'')
    runtime=PREFIX+'u01_runtime.py'
    mods[runtime]=once(mods[runtime],"_mg_context316.VERSION = '4.1.1'","_mg_context316.VERSION = '4.2.0'")
    main=once(main,'VERSION = "4.1.1"','VERSION = "4.2.0"')
    main=once(main,"VERSION = '4.1.1'","VERSION = '4.2.0'")
    module_zip=zip_bytes({k:v.encode() for k,v in mods.items()})
    main=once(main,old['sha256']['mailguard_modules316.zip'],sha(module_zip))
    for k,v in [('mailguard.py',main),*mods.items()]: compile(v,k,'exec')
    manifest={'format':'mailguard-ssh-runtime-v1','version':VERSION,'base':'4.1.1','sha256':{'mailguard.py':sha(main.encode()),'mailguard_modules316.zip':sha(module_zip)}}
    mb=(json.dumps(manifest,sort_keys=True,indent=2)+'\n').encode()
    return zip_bytes({'manifest.json':mb,'mailguard.py':main.encode(),'mailguard_modules316.zip':module_zip}),zip_bytes({'manifest.json':mb,'mailguard.py':main.encode(),**{k:v.encode() for k,v in mods.items()}})
def main():
    p=argparse.ArgumentParser(description=__doc__);p.add_argument('--base-package',type=Path,required=True);p.add_argument('--out',type=Path,required=True);a=p.parse_args()
    require(a.base_package.stat().st_size<2*1024*1024,'Base troppo grande')
    u,s=build(a.base_package.read_bytes());a.out.mkdir(parents=True,exist_ok=True)
    for name,data in [('MailGuard_Rspamd_4.2.0_UPDATE_SSH.zip',u),('MailGuard_Rspamd_4.2.0_SOURCE.zip',s)]:
        (a.out/name).write_bytes(data);print(sha(data),name)
if __name__=='__main__':main()
