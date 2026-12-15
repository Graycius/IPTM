#!/usr/bin/env python3
"""Reproducible hardening of the exact 4.1.0 runtime; monolithic and modular."""
import argparse, ast, hashlib, io, json, textwrap, zipfile
from pathlib import Path
BASE_SHA='f351de79a42c96b72e6c6a67a9765200ed2c09e78a7ccc99f8f718645c18595c'
VERSION='4.1.1'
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


def patch_runtime(s,c):
    a=next(l for l in s.splitlines() if l.strip().startswith(c+'TOKEN_REFRESH_LEASES = '))
    p=' '*(len(a)-len(a.lstrip()))
    return once(s,a,a+'\n'+p+f"{c}BROWSE_LEASES = {c}AccountLeases(lambda: {c}BACKUP_GUARD.exists())\n"+p+f"{c}BROWSE_CONTEXT = {c}contextvars.ContextVar('browse_readonly_411', default=False)")
def patch_protocol(s,c):
    # A dedicated socket can never send commands that change the mailbox.
    def command(b,i):
        return line(b,"self._clear_budget()",f"""if {c}BROWSE_CONTEXT.get():
    verb=name.upper()
    if verb not in ('CAPABILITY','LOGIN','AUTHENTICATE','LIST','EXAMINE','FETCH','UID','LOGOUT'):
        raise ValueError('Comando non consentito in consultazione')
    if verb=='UID' and (not args or str(args[0]).upper() not in ('SEARCH','FETCH')):
        raise ValueError('Comando UID non consentito in consultazione')
    if verb=='FETCH' or (verb=='UID' and str(args[0]).upper()=='FETCH'):
        fetch=str(args[-1]).upper()
        if 'BODY[' in fetch or 'RFC822)' in fetch or 'RFC822.TEXT' in fetch:
            raise ValueError('FETCH non PEEK in consultazione')
self._clear_budget()""") if b.count('self._clear_budget()')==1 else once(b,"self._clear_budget()\n",f"""if {c}BROWSE_CONTEXT.get():
{' '*(i+8)}verb=name.upper()
{' '*(i+8)}if verb not in ('CAPABILITY','LOGIN','AUTHENTICATE','LIST','EXAMINE','FETCH','UID','LOGOUT'):
{' '*(i+12)}raise ValueError('Comando non consentito in consultazione')
{' '*(i+8)}if verb=='UID' and (not args or str(args[0]).upper() not in ('SEARCH','FETCH')):
{' '*(i+12)}raise ValueError('Comando UID non consentito in consultazione')
{' '*(i+8)}if verb=='FETCH' or (verb=='UID' and str(args[0]).upper()=='FETCH'):
{' '*(i+12)}fetch=str(args[-1]).upper()
{' '*(i+12)}if 'BODY[' in fetch or 'RFC822)' in fetch or 'RFC822.TEXT' in fetch:
{' '*(i+16)}raise ValueError('FETCH non PEEK in consultazione')
{' '*(i+4)}self._clear_budget()
""")
    s=edit(s,'_command',command)
    # command deadline shortened only on the interactive socket; no background change.
    s=once(s,f"{c}IDLE_SECONDS + 30 if name == 'IDLE' else self.COMMAND_SECONDS",f"{c}IDLE_SECONDS + 30 if name == 'IDLE' else (15 if {c}BROWSE_CONTEXT.get() else self.COMMAND_SECONDS)")
    s=once(s,f"SocketDeadline(self.sock, self.COMMAND_SECONDS)",f"SocketDeadline(self.sock, 15 if {c}BROWSE_CONTEXT.get() else self.COMMAND_SECONDS)")
    return s
def patch_pool(s,c):
    # Separate global slot (one additional TLS socket for the entire appliance).
    p='    '
    a=next(l for l in s.splitlines() if l.strip()=="def mailbox(a, access=None):")
    p=a[:len(a)-len(a.lstrip())]
    new=f"""@{c}contextlib.contextmanager
def browse_mailbox(a):
    {c}manual_guard()
    with {c}BROWSE_LEASES.hold(('interactive',)):
        {c}manual_guard()
        # Verify current configuration before connecting, including paused accounts.
        with {c}db() as conn:
            fresh=conn.execute('SELECT * FROM accounts WHERE id=? AND rev=?',(a['id'],a['rev'])).fetchone()
        if not fresh:
            raise ValueError('Casella modificata: riapri la pagina')
        marker={c}BROWSE_CONTEXT.set(True)
        try:
            # dedicated_idle disables the shared pool and closes the socket on exit;
            # it does not enter IMAP IDLE.
            with {c}_authenticated_mailbox(fresh,dedicated_idle=True) as client:
                yield client
        finally:
            {c}BROWSE_CONTEXT.reset(marker)
"""
    # Export into the modular runtime context.
    if c:new+=f"{c}browse_mailbox = browse_mailbox\n"
    s=once(s,a,textwrap.indent(new,p)+'\n'+a)
    return once(s,f'BoundedIMAP(a[\'host\'], 993, ssl_context={c}TLS, timeout=25)',f'BoundedIMAP(a[\'host\'], 993, ssl_context={c}TLS, timeout=10 if {c}BROWSE_CONTEXT.get() else 25)')
def read_lane(b,c):
    old=f"with {c}ACCOUNT_LEASES.hold({c}account_key(a)):"
    # Keep indentation / scope (preview parsing remains tracked by reader lease).
    b=line(b,old,f"with {c}BROWSE_LEASES.hold(('interactive',)):")
    return once(b,f"with {c}mailbox(a) as client:",f"with {c}browse_mailbox(a) as client:")
def patch_training(s,c):
    for name in ('training_page','training_preview'):
        s=edit(s,name,lambda b,i:read_lane(b,c))
    # Submission preflight only reads IMAP. Actual MOVE/learning remains in the
    # original worker under account lease, revision/UID/journal checks. DB-only
    # mutations stay behind the exclusive policy barrier and SQLite transaction.
    def submit(b,i):
        b=line(b,f"with {c}ACCOUNT_LEASES.hold({c}account_key(f['account'])):",f"with {c}BROWSE_LEASES.hold(('interactive',)):")
        b=once(b,f"with {c}mailbox(a) as client:",f"with {c}browse_mailbox(a) as client:")
        a="if set(samples) != set(ids):"
        b=line(b,a,f"if {c}response_int(client,'UIDVALIDITY') != f['validity']:\n    raise ValueError('UIDVALIDITY cambiata')\n"+a)
        return b
    s=edit(s,'junk_submit_v402',submit)
    return once(s,"Legge le cartelle direttamente dal provider, anche quando il filtro è in pausa.","Legge le cartelle direttamente dal provider su una connessione separata, anche durante la scansione automatica o con il filtro in pausa.")
def patch_accounts(s,c):
    return edit(s,'folders_page',lambda b,i:read_lane(b,c))
def patch_http(s,c):
    s=once(s,f"{c}ACCOUNT_LEASES.idle() and {c}TOKEN_REFRESH_LEASES.idle()",f"{c}ACCOUNT_LEASES.idle() and {c}TOKEN_REFRESH_LEASES.idle() and {c}BROWSE_LEASES.idle()")
    # Read-only contention is now unrelated to background scans; preserve route.
    s=s.replace("Il ciclo IMAP della casella è in corso. Riprova tra poco.","Consultazione già in corso, rinnovo OAuth o backup coordinato. Riprova dalla stessa pagina.")
    a=f"self.reply(409, {c}console_page('Casella occupata', 'Consultazione già in corso, rinnovo OAuth o backup coordinato. Riprova dalla stessa pagina.', '<p><a href=\"/training\">Riapri casella</a></p>'))"
    s=once(s,a,f"self.reply(409, {c}console_page('Consultazione temporaneamente occupata', 'Un’altra richiesta interattiva, il rinnovo OAuth o un backup sono in corso. La scansione automatica non blocca più questa pagina.', '<p><a href=\"'+{c}e(self.path)+'\">Riprova la stessa cartella</a></p>'))")
    return s
def zip_bytes(entries):
    buf=io.BytesIO()
    with zipfile.ZipFile(buf,'w',compression=zipfile.ZIP_STORED) as z:
        for name,value in sorted(entries.items()):
            info=zipfile.ZipInfo(name,(2026,12,15,0,0,0));info.create_system=3;info.external_attr=0o100644<<16
            z.writestr(info,value)
    return buf.getvalue()
def build(base):
    require(sha(base)==BASE_SHA,'Base 4.1.0 non ufficiale')
    with zipfile.ZipFile(io.BytesIO(base)) as z:
        require(z.testzip() is None and set(z.namelist())=={'manifest.json','mailguard.py','mailguard_modules316.zip'},'ZIP non valido')
        outer={n:z.read(n) for n in z.namelist()}
    old=json.loads(outer['manifest.json'])
    require(old['version']=='4.1.0','Versione non valida')
    for key in ('mailguard.py','mailguard_modules316.zip'):
        require(sha(outer[key])==old['sha256'][key],'Hash interno non valido')
    with zipfile.ZipFile(io.BytesIO(outer['mailguard_modules316.zip'])) as z:
        require(z.testzip() is None,'CRC moduli')
        mods={n:z.read(n).decode() for n in z.namelist()}
    main=outer['mailguard.py'].decode()
    for unit,fn in [('u01_runtime.py',patch_runtime),('u08_imap_protocol.py',patch_protocol),('u16_imap_pool.py',patch_pool),('u19_training.py',patch_training),('u13_accounts.py',patch_accounts),('u15_http.py',patch_http)]:
        mods[PREFIX+unit]=fn(mods[PREFIX+unit],'_mg_context316.')
        main=fn(main,'')
    runtime=PREFIX+'u01_runtime.py'
    mods[runtime]=once(mods[runtime],"_mg_context316.VERSION = '4.1.0'","_mg_context316.VERSION = '4.1.1'")
    main=once(main,'VERSION = "4.1.0"','VERSION = "4.1.1"')
    main=once(main,"VERSION = '4.1.0'","VERSION = '4.1.1'")
    module_zip=zip_bytes({k:v.encode() for k,v in mods.items()})
    main=once(main,old['sha256']['mailguard_modules316.zip'],sha(module_zip))
    for k,v in [('mailguard.py',main),*mods.items()]: compile(v,k,'exec')
    manifest={'format':'mailguard-ssh-runtime-v1','version':VERSION,'base':'4.1.0','sha256':{'mailguard.py':sha(main.encode()),'mailguard_modules316.zip':sha(module_zip)}}
    mb=(json.dumps(manifest,sort_keys=True,indent=2)+'\n').encode()
    return zip_bytes({'manifest.json':mb,'mailguard.py':main.encode(),'mailguard_modules316.zip':module_zip}),zip_bytes({'manifest.json':mb,'mailguard.py':main.encode(),**{k:v.encode() for k,v in mods.items()}})
def main():
    p=argparse.ArgumentParser(description=__doc__);p.add_argument('--base-package',type=Path,required=True);p.add_argument('--out',type=Path,required=True);a=p.parse_args()
    require(a.base_package.stat().st_size<2*1024*1024,'Base troppo grande')
    u,s=build(a.base_package.read_bytes());a.out.mkdir(parents=True,exist_ok=True)
    for name,data in [('MailGuard_Rspamd_4.1.1_UPDATE_SSH.zip',u),('MailGuard_Rspamd_4.1.1_SOURCE.zip',s)]:
        (a.out/name).write_bytes(data);print(sha(data),name)
if __name__=='__main__':main()
