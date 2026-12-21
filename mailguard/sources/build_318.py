#!/usr/bin/env python3
"""Build a native 3.1.8 runtime, with exact 3.1.7 inputs and fail-closed edits."""
import ast, hashlib, io, json, re, textwrap, zipfile
from pathlib import Path
BASE_SHA='45a039778c3459c20ad53bacdbbc36054ae65b254f44fa4c185c693b444bda2c'
BASE_URL='https://raw.githubusercontent.com/Graycius/IPTM/834668bbe256b6ab0e7954ab503f3589a9669101/mailguard/3.1.7/MailGuard_Rspamd_3.1.7_UPDATE_SSH.zip'
BASE_CODE='f314eabea0b8820986cb53d1992d4e520c331f35d4efccbfaa9ebf4432009fcf'
BASE_RUNTIME='fdf06941557fe096f9d35d78ece2afaf6efc71046fc1f4c288c02fd390099142'
VERSION='3.1.8'
PENDING="SELECT * FROM manual_tasks WHERE state='In attesa' AND NOT EXISTS(SELECT 1 FROM manual_retry_v315 r WHERE r.task=manual_tasks.id AND r.next_try>?) AND NOT EXISTS(SELECT 1 FROM restore_batch_v318 b WHERE b.phase='review' AND manual_tasks.kind='quarantine' AND CASE WHEN json_valid(manual_tasks.payload) THEN json_extract(manual_tasks.payload,'$.identity[1]') END=b.account AND CASE WHEN json_valid(manual_tasks.payload) THEN json_extract(manual_tasks.payload,'$.action') END IN ('restore','restore-ham'))"
OLD_PENDING="SELECT * FROM manual_tasks WHERE state='In attesa' AND NOT EXISTS(SELECT 1 FROM manual_retry_v315 r WHERE r.task=manual_tasks.id AND r.next_try>?)"
OLD_SCHED=OLD_PENDING.replace('SELECT *','SELECT kind,payload',1)
NEW_SCHED=PENDING.replace('SELECT *','SELECT kind,payload',1)

def req(value,msg):
    if not value: raise RuntimeError(msg)
def sha(b):return hashlib.sha256(b).hexdigest()
def once(s,a,b):
    req(s.count(a)==1,'Contesto non univoco: '+a[:120])
    return s.replace(a,b,1)
def line(s,old,new,following=None):
    lines=s.splitlines(keepends=True)
    hits=[i for i,l in enumerate(lines) if l.strip()==old and (following is None or i+1<len(lines) and lines[i+1].strip()==following)]
    req(len(hits)==1,'Riga non univoca: '+old[:130])
    i=hits[0];p=lines[i][:len(lines[i])-len(lines[i].lstrip())]
    lines[i]=''.join(p+x+'\n' if x else '\n' for x in new.splitlines())
    return ''.join(lines)
def edit(s,name,fn):
    t=ast.parse(s);ns=[n for n in ast.walk(t) if isinstance(n,ast.FunctionDef) and n.name==name]
    req(len(ns)==1,'Funzione non univoca: '+name)
    n=ns[0];ls=s.splitlines(keepends=True);i=n.lineno-1;j=n.end_lineno
    ls[i:j]=[fn(''.join(ls[i:j]),n.col_offset).rstrip('\n')+'\n']
    return ''.join(ls)
def add_logic(s,c,logic):
    def patch(block,i):
        native=logic.replace('C.',c)
        names=[n.name for n in ast.parse(native).body if isinstance(n,ast.FunctionDef)]
        vars=['BATCH_V318','BATCH_LOCK_V318','BATCH_STATUS_V318','BATCH_REVIEW_V318','BATCH_LIMIT_V318','BATCH_SECONDS_V318','MANUAL_PENDING_V318']
        # Bind constants and helper functions on the real modular context.
        native='MANUAL_PENDING_V318 = '+repr(PENDING)+'\n'+native
        if c:native+='\n'+'\n'.join(c+name+' = '+name for name in vars+names)+'\n'
        block=once(block,'def manual_step():','def manual_step_one_v318():')
        block=once(block,OLD_PENDING+' ORDER BY id LIMIT 50',PENDING+' ORDER BY id LIMIT 50')
        row=next(x.strip() for x in block.splitlines() if x.strip().startswith('rows = c.execute('))
        block=line(block,row,row+'\nowner318 = '+c+'BATCH_V318.get()\nif owner318:\n    rows = [r for r in rows if r["id"] == owner318[2]]')
        # Add the exact safe failure messages without leaking arbitrary exception details.
        label='label = reason[0] if reason else str(exc) if isinstance(exc, ValueError) and str(exc) in safe_messages else type(exc).__name__'
        block=line(block,label,"safe_messages.update({'Lotto ripristino: stato casella modificato','Registro lotto non coerente','Identita lotto non valida'})\n"+label)
        return textwrap.indent(native,' '*i)+'\n'+block
    s=edit(s,'manual_step',patch)
    if c:
        anchor=c+'manual_step = manual_step\n'
        req(s.count(anchor)==2,'Binding manuale inatteso')
        head,tail=s.rsplit(anchor,1)
        s=head+c+'manual_step_one_v318 = manual_step_one_v318\n'+tail
    return s

def patch_storage(s,c):
    s=edit(s,'init',lambda b,i:b.rstrip()+'\n'+' '*(i+4)+c+'batch_init_v318()')
    def blocked(b,i):
        a=next(x.strip() for x in b.splitlines() if x.strip().startswith('return bool('))
        return line(b,a,a+' or '+c+'batch_guarded_v318(c, aid)')
    return edit(s,'move_blocked',blocked)

def patch_quarantine(s,c):
    def patch(b,i):
        a=f"if restore and {c}move_blocked(c, a['id']):"
        b=line(b,a,f"batch318 = {c}batch_guard_v318(c, a) if restore else False\n"+a)
        a=f"protection = {c}protect_exact(c, a, full) if full is not None else False"
        b=line(b,a,f"if batch318:\n    c.execute('BEGIN IMMEDIATE')\n    {c}batch_guard_v318(c, a)\n"+a)
        a='c.execute("UPDATE accounts SET enabled=0,active=0,rev=rev+1,status=\'Ripristino quarantena: filtro sospeso\' WHERE id=?", (a[\'id\'],))'
        b=line(b,a,f'if batch318:\n    c.execute("UPDATE accounts SET status=? WHERE id=?", ({c}BATCH_STATUS_V318, a["id"]))\nelse:\n    '+a)
        a=f"if dest and protection and resume and (not {c}move_blocked(c, a['id'])) and (not {c}restricted_account(a)):"
        return line(b,a,f"""if batch318:
    if dest and protection and resume and not {c}move_blocked(c, a['id']) and not {c}restricted_account(a) and not {c}batch_uncertain_v318(c, a['id']):
        if c.execute("UPDATE accounts SET status=? WHERE id=? AND rev=? AND enabled=0 AND active=0", ({c}BATCH_STATUS_V318,a['id'],a['rev'])).rowcount == 1:
            {c}batch_mark_v318(c,a['id'])
            return 'Ripristino confermato e protezione salvata; filtro sospeso fino alla fine del blocco.'
    {c}batch_review_v318(c,a['id'],{c}BATCH_V318.get()[1],'UID o protezione non confermati')
    return 'Ripristino da verificare: filtro della casella sospeso; blocco interrotto.'
"""+a)
    return edit(s,'quarantine_action',patch)

def patch_scheduler(s,c):
    def patch(b,i):
        b=once(b,OLD_SCHED+' ORDER BY id LIMIT 1',NEW_SCHED+' ORDER BY id LIMIT 1')
        a="accounts = c.execute('SELECT * FROM accounts WHERE enabled=1 ORDER BY id').fetchall()"
        b=line(b,a,"accounts = c.execute('SELECT * FROM accounts WHERE enabled=1 AND NOT EXISTS(SELECT 1 FROM restore_batch_v318 b WHERE b.account=accounts.id) ORDER BY id').fetchall()")
        return line(b,"pool_accounts = list(accounts)","pool_accounts = list(accounts)\npool_accounts.extend(c.execute(\"SELECT a.* FROM accounts a JOIN restore_batch_v318 b ON b.account=a.id WHERE b.phase='active'\").fetchall())")
    return edit(s,'worker',patch)

def patch_pool(s,c):
    def patch(b,i):
        a="if fresh['rev'] != before['rev'] + 1 or fresh['status'] not in ('Ripristino verificato: filtro precedente ripristinato', 'Ripristino quarantena: filtro sospeso'):"
        return line(b,a,f"""own318 = {c}BATCH_V318.get()
        """.rstrip()+f"""
if own318 and own318[0] == before['id']:
    if fresh['rev'] != before['rev'] or fresh['status'] != {c}BATCH_STATUS_V318 or fresh['enabled'] != 0 or fresh['active'] != 0:
        return None
elif fresh['rev'] != before['rev'] + 1 or fresh['status'] not in ('Ripristino verificato: filtro precedente ripristinato', 'Ripristino quarantena: filtro sospeso'):""")
    return edit(s,'restore_pool_key_v317',patch)

def patch_ui_page(b,i,c):
    a=f"unknown_uid = c.execute(\"SELECT COUNT(*) FROM quarantine WHERE state='Ripristinato · UID non noto'\").fetchone()[0]"
    b=line(b,a,a+"\nblocks318 = c.execute('SELECT account,phase,target,done,reason FROM restore_batch_v318 ORDER BY account').fetchall()")
    a="if unknown_uid:"
    return line(b,a,f"""if blocks318:
    body += '<section><h2>Ripristino per blocchi</h2>'
    for block318 in blocks318:
        aid318 = int(block318['account'])
        body += '<p><strong>' + {c}e(labels.get(aid318,'Casella '+str(aid318))) + '</strong> · ' + str(block318['done']) + '/' + str(block318['target']) + (' · Filtro temporaneamente sospeso' if block318['phase']=='active' else ' · Verifica necessaria') + '</p>'
        if block318['phase']=='review':
            body += '<p class="warning">' + {c}e(block318['reason']) + '</p><form method="post" action="/operations">' + {c}csrf() + '<input type="hidden" name="account" value="' + str(aid318) + '"><label><input type="checkbox" name="confirm" value="1" required> Ho verificato INBOX, Spam e Diagnostica. Il filtro rimarrà in pausa.</label>' + {c}btn('batch-release','Chiudi verifica lotto') + '</form>'
    body += '</section>'
"""+a)

def patch_ui_post(b,i,c):
    a=f"action = {c}field(d, 'action', 20)"
    # Restrict the insertion to the operations branch.
    return line(b,a,f"""action = {c}field(d, 'action', 20)
if action == 'batch-release':
    if {c}maintenance() or ({c}STATE/'update-request.json').exists() or d.get('confirm') != ['1']:
        raise ValueError('Conferma richiesta o manutenzione in corso')
    aid318 = int({c}field(d, 'account', 20))
    if not 1 <= aid318 <= 2**63-1:
        raise ValueError('Casella non valida')
    {c}batch_release_v318(aid318)
    self.reply(303, location='/operations')
    return""","if action in ('pause', 'resume'):")

def stored_zip(entries):
    stream=io.BytesIO()
    with zipfile.ZipFile(stream,'w',compression=zipfile.ZIP_STORED) as z:
        for k,v in sorted(entries.items()):
            i=zipfile.ZipInfo(k,(2026,12,14,0,0,0))
            i.compress_type=zipfile.ZIP_STORED;i.create_system=3;i.external_attr=0o100644<<16
            z.writestr(i,v,compress_type=zipfile.ZIP_STORED)
    return stream.getvalue()
def build(base, logic):
    req(sha(base)==BASE_SHA,'Digest base 3.1.7 non valido')
    with zipfile.ZipFile(io.BytesIO(base)) as z:
        req(z.testzip() is None,'Base CRC non valido')
        outer={n:z.read(n) for n in z.namelist()}
    req(sha(outer['mailguard.py'])==BASE_CODE and sha(outer['mailguard_modules316.zip'])==BASE_RUNTIME,'Digest sorgenti base non valido')
    with zipfile.ZipFile(io.BytesIO(outer['mailguard_modules316.zip'])) as z:
        mods={n:z.read(n).decode() for n in z.namelist()}
    req(len(mods)==24,'Inventario moduli')
    main=outer['mailguard.py'].decode()
    c='_mg_context316.'
    prefix='mailguard_modules316/'
    for unit,fn in [('u19_training.py',lambda s,c:add_logic(s,c,logic)),('u02_storage.py',patch_storage),('u17_quarantine.py',patch_quarantine),('u11_scheduler.py',patch_scheduler),('u16_imap_pool.py',patch_pool),('u20_diagnostics.py',lambda s,c:edit(s,'operations_page',lambda b,i:patch_ui_page(b,i,c))),('u15_http.py',lambda s,c:edit(s,'do_POST',lambda b,i:patch_ui_post(b,i,c)))]:
        mods[prefix+unit]=fn(mods[prefix+unit],c);main=fn(main,'')
    mods[prefix+'u01_runtime.py']=once(mods[prefix+'u01_runtime.py'],"_mg_context316.VERSION = '3.1.7'","_mg_context316.VERSION = '3.1.8'")
    main=once(main,'VERSION = "3.1.7"','VERSION = "3.1.8"')
    main=once(main,"VERSION = '3.1.7'","VERSION = '3.1.8'")
    module_zip=stored_zip({k:v.encode() for k,v in mods.items()})
    main=once(main,BASE_RUNTIME,sha(module_zip))
    compile(main,'mailguard.py','exec')
    for k,v in mods.items():compile(v,k,'exec')
    manifest={'format':'mailguard-ssh-runtime-v1','version':VERSION,'base':'3.1.6','sha256':{'mailguard.py':sha(main.encode()),'mailguard_modules316.zip':sha(module_zip)}}
    mb=(json.dumps(manifest,sort_keys=True,indent=2)+'\n').encode()
    runtime={'manifest.json':mb,'mailguard.py':main.encode(),'mailguard_modules316.zip':module_zip}
    source={'manifest.json':mb,'mailguard.py':main.encode(),**{k:v.encode() for k,v in mods.items()}}
    return stored_zip(runtime),stored_zip(source),manifest
