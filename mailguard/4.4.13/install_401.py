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
def build_318(base, logic):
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

LOGIC_318 = "# Restore blocks: only a manual worker may own a suspended account.\n# This template is rendered into both native runtime implementations.\nBATCH_V318 = C.contextvars.ContextVar('restore_batch_v318', default=None)\nBATCH_LOCK_V318 = C.threading.Lock()\nBATCH_STATUS_V318 = 'Ripristino lotto: filtro sospeso'\nBATCH_REVIEW_V318 = 'Ripristino lotto: verifica necessaria'\nBATCH_LIMIT_V318 = 5\nBATCH_SECONDS_V318 = 120\n\ndef batch_init_v318():\n    with C.db() as c:\n        c.execute(\"\"\"CREATE TABLE IF NOT EXISTS restore_batch_v318(\n            account INTEGER PRIMARY KEY, token TEXT NOT NULL, batch TEXT NOT NULL,\n            original_enabled INTEGER NOT NULL, original_active INTEGER NOT NULL,\n            rev INTEGER NOT NULL, phase TEXT NOT NULL CHECK(phase IN ('active','review')),\n            started INTEGER NOT NULL, target INTEGER NOT NULL, done INTEGER NOT NULL DEFAULT 0,\n            task INTEGER, verified INTEGER NOT NULL DEFAULT 0, reason TEXT NOT NULL DEFAULT '')\"\"\")\n        c.execute(\"DELETE FROM restore_batch_v318 WHERE account NOT IN (SELECT id FROM accounts)\")\n        c.execute(\"UPDATE restore_batch_v318 SET phase='review',reason='Servizio riavviato durante il lotto: verificare gli esiti' WHERE phase='active'\")\n        c.execute(\"UPDATE accounts SET status=? WHERE enabled=0 AND active=0 AND EXISTS (SELECT 1 FROM restore_batch_v318 b WHERE b.account=accounts.id AND b.rev=accounts.rev)\", (C.BATCH_REVIEW_V318,))\n\ndef batch_uncertain_v318(c, aid):\n    return bool(c.execute('SELECT 1 FROM move_intent WHERE account=?', (aid,)).fetchone()\n        or c.execute(\"SELECT 1 FROM quarantine WHERE account=? AND state='Esito da verificare' LIMIT 1\", (aid,)).fetchone()\n        or c.execute('SELECT 1 FROM learn_intent WHERE account=? LIMIT 1', (aid,)).fetchone()\n        or c.execute('SELECT 1 FROM professional_learn_uncertain WHERE account=? AND acknowledged=0 LIMIT 1', (aid,)).fetchone())\n\ndef batch_guarded_v318(c, aid):\n    if not c.execute(\"SELECT 1 FROM sqlite_master WHERE type='table' AND name='restore_batch_v318'\").fetchone():\n        return False\n    row = c.execute('SELECT token,phase FROM restore_batch_v318 WHERE account=?', (aid,)).fetchone()\n    if not row:\n        return False\n    own = C.BATCH_V318.get()\n    return not (own and own[0] == aid and own[1] == row['token'] and row['phase'] == 'active')\n\ndef batch_guard_v318(c, a):\n    own = C.BATCH_V318.get()\n    if not own:\n        return False\n    b = c.execute(\"SELECT * FROM restore_batch_v318 WHERE account=? AND token=? AND phase='active'\", own[:2]).fetchone()\n    fresh = c.execute('SELECT * FROM accounts WHERE id=?', (a['id'],)).fetchone()\n    if (not b or not fresh or own[0] != a['id'] or b['task'] != own[2]\n        or fresh['rev'] != b['rev'] or a['rev'] != b['rev']\n        or fresh['enabled'] != 0 or fresh['active'] != 0\n        or fresh['status'] != C.BATCH_STATUS_V318\n        or not C.professional_policy(c, a['id'])['resume_restore']\n        or C.restricted_account(fresh)):\n        raise ValueError('Lotto ripristino: stato casella modificato')\n    return True\n\ndef batch_mark_v318(c, aid):\n    own = C.BATCH_V318.get()\n    if not own or own[0] != aid:\n        raise ValueError('Identita lotto non valida')\n    if c.execute(\"UPDATE restore_batch_v318 SET verified=1,done=done+1 WHERE account=? AND token=? AND task=? AND phase='active' AND verified=0\", own).rowcount != 1:\n        raise ValueError('Registro lotto non coerente')\n\ndef batch_review_v318(c, aid, token, reason):\n    c.execute(\"UPDATE restore_batch_v318 SET phase='review',reason=? WHERE account=? AND token=?\", (reason, aid, token))\n    c.execute(\"UPDATE accounts SET status=? WHERE id=? AND enabled=0 AND active=0 AND rev=(SELECT rev FROM restore_batch_v318 WHERE account=? AND token=?)\", (C.BATCH_REVIEW_V318, aid, aid, token))\n\ndef batch_finish_v318(aid, token, clean):\n    with C.LOCK, C.db() as c:\n        c.execute('BEGIN IMMEDIATE')\n        b = c.execute('SELECT * FROM restore_batch_v318 WHERE account=? AND token=?', (aid, token)).fetchone()\n        a = c.execute('SELECT * FROM accounts WHERE id=?', (aid,)).fetchone()\n        if not b:\n            return False\n        if not a:\n            c.execute('DELETE FROM restore_batch_v318 WHERE account=? AND token=?', (aid, token))\n            return False\n        safe = (clean and b['phase']=='active' and a['rev']==b['rev']\n                and a['enabled']==0 and a['active']==0 and a['status']==C.BATCH_STATUS_V318\n                and C.professional_policy(c, aid)['resume_restore']\n                and not C.restricted_account(a) and not C.batch_uncertain_v318(c, aid))\n        if not safe:\n            C.batch_review_v318(c, aid, token, 'Lotto interrotto o protezione non confermata: verificare dal client')\n            return False\n        # The task result and exception have already been committed individually.\n        if c.execute(\"UPDATE accounts SET enabled=?,active=?,status='Ripristino lotto verificato: filtro precedente ripristinato' WHERE id=? AND rev=? AND enabled=0 AND active=0\", (b['original_enabled'], b['original_active'], aid, b['rev'])).rowcount != 1:\n            C.batch_review_v318(c, aid, token, 'Stato casella cambiato')\n            return False\n        c.execute('DELETE FROM restore_batch_v318 WHERE account=? AND token=?', (aid, token))\n        C.event(c, aid, None, None, 'Ripristino lotto verificato: '+str(b['done'])+' messaggi')\n        C.WAKE.set()\n        return True\n\ndef batch_release_v318(aid):\n    # Explicit administrator confirmation, not automatic recovery.\n    with C.ACCOUNT_LEASES.hold(C.account_key(aid)), C.LOCK, C.db() as c:\n        c.execute('BEGIN IMMEDIATE')\n        if not c.execute(\"SELECT 1 FROM restore_batch_v318 WHERE account=? AND phase='review'\", (aid,)).fetchone():\n            raise ValueError('Nessun lotto da verificare')\n        if C.batch_uncertain_v318(c, aid):\n            raise ValueError('Risolvere prima gli intenti incerti in Diagnostica')\n        c.execute(\"UPDATE accounts SET enabled=0,active=0,rev=rev+1,status='Lotto verificato manualmente: filtro in pausa' WHERE id=?\", (aid,))\n        c.execute(\"DELETE FROM restore_batch_v318 WHERE account=? AND phase='review'\", (aid,))\n        C.event(c, aid, None, None, 'Revisione manuale lotto: filtro lasciato in pausa')\n        C.WAKE.set()\n\ndef batch_group_v318(rows):\n    if not rows:\n        return []\n    group = []\n    first = None\n    for row in rows:\n        try:\n            p = C.json.loads(row['payload'])\n            ident, aid, folder, validity, uid = p['identity']\n            if row['kind'] != 'quarantine' or p['action'] not in ('restore','restore-ham') or type(aid) is not int or aid <= 0 or type(ident) is not int or ident <= 0:\n                break\n            key = (row['batch'], aid, p['action'], p['account_identity'], folder, validity)\n        except (ValueError,TypeError,KeyError,IndexError):\n            break\n        if first is None:\n            first = key\n        if first != key:\n            break\n        group.append((row['id'], p))\n        if len(group) >= C.BATCH_LIMIT_V318:\n            break\n    return group if len(group)>=2 else []\n\ndef batch_begin_v318(group):\n    p = group[0][1]\n    aid = p['identity'][1]\n    with C.LOCK, C.db() as c:\n        c.execute('BEGIN IMMEDIATE')\n        if C.manual_paused(c) or C.maintenance() or (C.STATE/'update-request.json').exists():\n            return None\n        a = c.execute('SELECT * FROM accounts WHERE id=?', (aid,)).fetchone()\n        if (not a or not a['enabled'] or C.restricted_account(a)\n            or not C.professional_policy(c, aid)['resume_restore']\n            or C.move_blocked(c, aid) or C.batch_uncertain_v318(c, aid)\n            or [a[k] for k in ('host','username','auth','folder')] != p['account_identity']):\n            return None\n        first = c.execute(\"SELECT batch FROM manual_tasks WHERE id=? AND state='In attesa'\", (group[0][0],)).fetchone()\n        if not first:\n            return None\n        token = C.secrets.token_hex(16)\n        rev = a['rev']+1\n        c.execute(\"INSERT INTO restore_batch_v318(account,token,batch,original_enabled,original_active,rev,phase,started,target) VALUES(?,?,?,?,?,?,'active',?,?)\",\n                  (aid, token, first['batch'], a['enabled'], a['active'], rev, int(C.time.time()), len(group)))\n        if c.execute('UPDATE accounts SET enabled=0,active=0,rev=?,status=? WHERE id=? AND rev=?', (rev,C.BATCH_STATUS_V318,aid,a['rev'])).rowcount!=1:\n            raise ValueError('Casella cambiata prima del lotto')\n        return token\n\ndef batch_run_v318(group, aid, token):\n    clean = True\n    started = C.time.monotonic()\n    worked = False\n    try:\n        for task, p in group:\n            if (C.time.monotonic()-started >= C.BATCH_SECONDS_V318 or C.maintenance()\n                or (C.STATE/'update-request.json').exists() or not C.memory_available()):\n                break\n            with C.LOCK, C.db() as c:\n                c.execute('BEGIN IMMEDIATE')\n                if C.manual_paused(c):\n                    break\n                a = c.execute('SELECT * FROM accounts WHERE id=?', (aid,)).fetchone()\n                b = c.execute(\"SELECT * FROM restore_batch_v318 WHERE account=? AND token=? AND phase='active'\", (aid,token)).fetchone()\n                if (not a or not b or a['rev']!=b['rev'] or a['enabled']!=0 or a['active']!=0\n                    or a['status']!=C.BATCH_STATUS_V318 or C.batch_uncertain_v318(c, aid)):\n                    clean=False\n                    break\n                row = c.execute(\"SELECT state,payload FROM manual_tasks WHERE id=?\", (task,)).fetchone()\n                if not row or row['state']!='In attesa' or C.json.loads(row['payload'])!=p:\n                    break\n                c.execute(\"UPDATE restore_batch_v318 SET task=?,verified=0 WHERE account=? AND token=?\", (task,aid,token))\n            marker = C.BATCH_V318.set((aid,token,task))\n            try:\n                did = C.manual_step_one_v318()\n                worked = worked or did\n            finally:\n                C.BATCH_V318.reset(marker)\n            with C.db() as c:\n                b = c.execute('SELECT phase,verified FROM restore_batch_v318 WHERE account=? AND token=?', (aid,token)).fetchone()\n                row = c.execute('SELECT state FROM manual_tasks WHERE id=?', (task,)).fetchone()\n                if did and b and b['phase']=='active' and b['verified']==1 and row and row['state']=='Completato':\n                    continue\n                # A pause/cancel before claiming this task causes no mutation.\n                if not did and b and b['phase']=='active' and b['verified']==0 and row and row['state'] in ('In attesa','Annullato') and not C.batch_uncertain_v318(c,aid):\n                    break\n                clean=False\n                break\n        return worked\n    except BaseException:\n        clean=False\n        raise\n    finally:\n        C.batch_finish_v318(aid,token,clean)\n\ndef manual_step():\n    if not C.BATCH_LOCK_V318.acquire(False):\n        return False\n    try:\n        if C.maintenance() or (C.STATE/'update-request.json').exists() or not C.memory_available():\n            return False\n        with C.db() as c:\n            if C.manual_paused(c):\n                return False\n            rows = c.execute(C.MANUAL_PENDING_V318+' ORDER BY id LIMIT 5', (int(C.time.time()),)).fetchall()\n        group = C.batch_group_v318(rows)\n        if group:\n            aid=group[0][1]['identity'][1]\n            lease=C.ACCOUNT_LEASES.hold(C.account_key(aid))\n            try:\n                lease.__enter__()\n            except C.AccountBusy:\n                return C.manual_step_one_v318()\n            try:\n                token=C.batch_begin_v318(group)\n                if token:\n                    return C.batch_run_v318(group,aid,token)\n            finally:\n                lease.__exit__(None,None,None)\n        return C.manual_step_one_v318()\n    finally:\n        C.BATCH_LOCK_V318.release()\n"

import argparse, ast, contextlib, contextvars, datetime, hashlib, html, http.client, imaplib, io, ipaddress, json, os, re, shutil, signal, sqlite3, ssl, stat, subprocess, sys, tempfile, time, types, urllib.parse, zipfile
from pathlib import Path

VERSION = '4.0.1'
PACKAGE_URL = BASE_URL
PACKAGE_SHA = None
EXPECTED = None
BASE_CODE_SHA='2903fb32c2db3a5303dd9ec346a36d4a4944aedb9acfe169b1326ba986b1d503'
BASE_MODULE_SHA='2fa8ac2d75024e748805715009c01f72ae3bfc74fbe9e454b7a9674e35ab8118'
APP=Path('/opt/iptm-mailguard/mailguard.py')
MOD=APP.with_name('mailguard_modules316.zip')
STATE=Path('/var/lib/iptm-mailguard')
DB=STATE/'mailguard.sqlite3'
UPDATE=Path('/var/lib/iptm-mailguard-update')
WEB=Path('/etc/iptm-mailguard/web.json')
BACKUP_GUARD=Path('/run/iptm-mailguard-backup-v311.json')
BACKUP_ROOT=Path('/root')
CORE='iptm-mailguard.service'
PROXY='iptm-mailguard-web.service'
WATCHDOG_TIMER='iptm-mailguard-watchdog.timer'
WATCHDOG_SERVICE='iptm-mailguard-watchdog.service'
NAMES={'__init__.py','u01_runtime.py','u02_storage.py','u03_rspamd.py','u04_local_rules.py','u05_antivirus.py','u06_scoring.py','u07_oauth_transport.py','u08_imap_protocol.py','u09_scan_inbox.py','u10_scan_extra.py','u11_scheduler.py','u12_dashboard.py','u13_accounts.py','u14_security_updates.py','u15_http.py','u16_imap_pool.py','u17_quarantine.py','u18_oauth_wizard.py','u19_training.py','u20_diagnostics.py','u21_professional.py','u22_reconciliation.py','u23_entrypoint.py'}

def require(value, message):
    if not value:
        raise RuntimeError(message)

def sha(b): return hashlib.sha256(b).hexdigest()
def say(*args): print(*args, flush=True)
def cmd(*args, check=True, timeout=120):
    p=subprocess.run(args, stdout=subprocess.PIPE, stderr=subprocess.PIPE, text=True, timeout=timeout)
    if check and p.returncode:
        raise RuntimeError('Comando fallito: '+ ' '.join(args[:3])+'; '+p.stderr.strip()[:500])
    return p.stdout.strip()
def active(unit): return cmd('systemctl','is-active',unit,check=False)=='active'
def stopped(unit): return cmd('systemctl','show',unit,'-p','MainPID','--value')=='0' and cmd('systemctl','show',unit,'-p','ActiveState','--value') in ('inactive','failed')
def readzip(raw, expected, limit):
    with zipfile.ZipFile(io.BytesIO(raw)) as z:
        info=z.infolist()
        require(len(info)==len(expected) and set(i.filename for i in info)==expected, 'Inventario ZIP non valido')
        require(all(not i.is_dir() and not i.flag_bits&1 and i.file_size<=limit and i.compress_type in (zipfile.ZIP_STORED,zipfile.ZIP_DEFLATED) and stat.S_IFMT(i.external_attr>>16) in (0,stat.S_IFREG) for i in info), 'Entry ZIP non valida')
        require(sum(i.file_size for i in info)<4*1024*1024 and z.testzip() is None, 'CRC/dimensioni ZIP non validi')
        return {i.filename:z.read(i) for i in info}

def functions(sources, names):
    found={}
    for source in sources:
        tree=ast.parse(source)
        for node in ast.walk(tree):
            if isinstance(node,ast.FunctionDef) and node.name in names:
                require(node.name not in found,'Funzione non univoca: '+node.name)
                require(not node.decorator_list,'Decoratore inatteso: '+node.name)
                found[node.name]=node
    require(set(found)==set(names),'Funzioni mancanti: '+repr(set(names)-set(found)))
    return found

def regression(sources, work, mode):
    names=('copyuid','mg316_gmail_id','mg316_gmail_destination','restore_pool_key_v317','manual_paused','rspamd_ui_link','maintenance','operations_page')
    nodes=functions(sources,names)
    def ok(result):
        if result[0]!='OK': raise RuntimeError('IMAP NO')
        return result[1]
    def check_uid(data,uid):
        matches=[int(x) for v in data if isinstance(v,bytes) for x in re.findall(rb'\bUID\s+(\d+)\b',v)]
        if matches!=[uid]: raise ValueError('UID incoerente')
    state=work/('state-'+mode);state.mkdir()
    upd=work/('upd-'+mode);upd.mkdir()
    config=work/('web-'+mode+'.json')
    config.write_text(json.dumps({'scheme':'http','hosts':['192.168.1.165:8443','10.19.165.1:8443','[fd00::1]:8443']}))
    request=contextvars.ContextVar('request',default='')
    ns=dict(re=re,imaplib=imaplib,ok=ok,check_uid=check_uid,response_int=lambda c,k:c.validity,scan_pool_key=lambda a:(a['id'],a['rev'],a['host']),json=json,WEB=config,REQUEST_HOST_V317=request,BATCH_V318=contextvars.ContextVar('batch_test',default=None),BATCH_STATUS_V318='Ripristino lotto: filtro sospeso',urllib=urllib,ipaddress=ipaddress,e=lambda v:html.escape(str(v),quote=True),STATE=state,UPDATE_ROOT=upd,BACKUP_GUARD=work/('backup-'+mode))
    ctx=types.SimpleNamespace(**ns)
    ns['_mg_context316']=ctx
    exec(compile(ast.Module(body=list(nodes.values()),type_ignores=[]),'<regression '+mode+'>','exec'),ns)
    for k in names:setattr(ctx,k,ns[k])
    count=0
    def check(actual,expected,label):
        nonlocal count
        require(actual==expected,mode+' / '+label+' fallito: '+repr(actual))
        count+=1
    class C:
        validity=19
        def __init__(self,values=(),search=b'42',gm=123,reported_uid=42):
            self.values=values;self.search=search;self.gm=gm;self.reported_uid=reported_uid
        def response(self,key):return key,self.values
        def select(self,*args,**kwargs):return 'OK',[b'1']
        def uid(self,command,*args):
            if command=='SEARCH':return 'OK',[self.search]
            return 'OK',[('1 (UID %s X-GM-MSGID %s)'%(self.reported_uid,self.gm)).encode()]
    for values, expected in [([b'19 7 42'],(19,42)),([b'19 7:7 42:42'],(19,42)),([None,b'19 7 42',b'19 7 42'],(19,42)),([b'19 8 42'],None),([b'19 7 42',b'19 7 43'],None),([b'19 7:8 42:43'],None),([b'19 7 4294967296'],None),([None],None),([],None),([b'0 7 42'],None)]:
        check(ns['copyuid'](C(values),7),expected,'COPYUID')
    for client,msgid,validity,expected in [(C(),123,19,(19,42)),(C(search=b'42 43'),123,19,None),(C(),123,20,None),(C(gm=124),123,19,None),(C(reported_uid=43),123,19,None),(C(search=b''),123,19,None),(C(),None,19,None),(C(search=b'4294967296'),123,19,None),(C(gm=2**64),2**64,19,None)]:
        check(ns['mg316_gmail_destination'](client,msgid,validity),expected,'Gmail destination')
    before={'id':1,'rev':4,'host':'imap.example.org','username':'u','auth':'password','secret':'opaque','folder':'Spam','enabled':1,'active':1,'status':'ready'}
    fresh=dict(before,rev=5,status='Ripristino verificato: filtro precedente ripristinato')
    pool=ns['restore_pool_key_v317']
    check(pool(before,fresh,'Ripristinato',False),(1,5,before['host']),'pool verified')
    for invalid in [dict(fresh,rev=6),dict(fresh,secret='changed'),dict(fresh,host='other'),dict(fresh,status='changed'),dict(fresh,username='other'),dict(fresh,folder='Other'),dict(fresh,extra=1),dict(fresh,enabled=0,active=1)]:
        check(pool(before,invalid,'Ripristinato',False),None,'pool invalid')
    check(pool(before,fresh,'Ripristinato · UID non noto',False),None,'pool unknown UID')
    check(pool(before,fresh,'Ripristinato',True),None,'pool intent')
    check(pool(before,None,'Ripristinato',False),None,'pool deleted account')
    with sqlite3.connect(':memory:') as db:
        db.execute('CREATE TABLE engine_settings(key TEXT PRIMARY KEY,value TEXT NOT NULL)')
        check(ns['manual_paused'](db),False,'pause default')
        db.execute("INSERT INTO engine_settings VALUES('manual_paused_v317','1')")
        check(ns['manual_paused'](db),True,'pause enabled')
        db.execute("UPDATE engine_settings SET value='0'")
        check(ns['manual_paused'](db),False,'pause resume')
    for host,wanted in [('192.168.1.165:8443','http://192.168.1.165:11334/'),('10.19.165.1:8443','http://10.19.165.1:11334/'),('[fd00::1]:8443','http://[fd00::1]:11334/')]:
        request.set(host)
        check(wanted in ns['rspamd_ui_link'](),True,'request-local link')
    request.set('evil.example:8443');check(ns['rspamd_ui_link'](),'','untrusted Host')
    request.set('');check(ns['rspamd_ui_link'](),'','missing Host')
    check(ns['maintenance'](),False,'maintenance absent')
    for path in (state/'maintenance-v317',upd/'maintenance',upd/'pending.json',ns['BACKUP_GUARD']):
        path.touch()
        check(ns['maintenance'](),True,'maintenance '+path.name)
        path.unlink()
    # Exercise the actual operations-page function with a separate in-memory database.
    with sqlite3.connect(':memory:') as db:
        db.row_factory=sqlite3.Row
        db.executescript("CREATE TABLE engine_settings(key TEXT PRIMARY KEY,value TEXT NOT NULL); CREATE TABLE quarantine(state TEXT); CREATE TABLE manual_tasks(id INTEGER,batch TEXT,kind TEXT,payload TEXT,state TEXT,result TEXT,created TEXT); CREATE TABLE accounts(id INTEGER,label TEXT); CREATE TABLE restore_batch_v318(account INTEGER,phase TEXT,target INTEGER,done INTEGER,reason TEXT); INSERT INTO engine_settings VALUES('manual_paused_v317','1'); INSERT INTO quarantine VALUES('Ripristinato · UID non noto'); INSERT INTO manual_tasks VALUES(1,'test','training','{}','In attesa',NULL,'2026-01-01');")
        stubs=dict(db=lambda:contextlib.nullcontext(db),view_page_number=lambda q:1,field=lambda q,k,*a:'',OP_STATES=['In attesa','In corso','Completato','Da verificare','Annullato'],indicator=lambda *a:'',select_options=lambda *a:'',csrf=lambda:'<input name="csrf" value="test">',btn=lambda a,b:'<button value="'+a+'">'+b+'</button>',PERF_LOCK=contextlib.nullcontext(),PERF={'manual_seconds':120,'manual_count':2},console_page=lambda *a:a[2],pager=lambda *a:'')
        stubs.update(recovery_stats_v319=lambda c:(0,0,0),recovery_history_v319=lambda c,rows:{},PREFLIGHT_V319='preventive',historical_unknown_v323=lambda c:(1,1),absent_history_v323=lambda c,rows:{})
        ns.update(stubs)
        for k,v in stubs.items():setattr(ctx,k,v)
        body=ns['operations_page']()
        check('Riprendi coda' in body and 'value="resume"' in body,True,'operations paused UI')
        check('Ripristini con UID ignoto ancora da verificare: 1' in body,True,'recovery warning')
        check('1.00 operazioni/min' in body,True,'rate')
        db.execute("UPDATE engine_settings SET value='0'")
        check('Metti in pausa la coda' in ns['operations_page'](),True,'operations resume UI')
    say(mode+':',count,'test sintetici superati')
    return count

def verify(package,work):
    raw=package.read_bytes()
    require(len(raw)<2*1024*1024 and sha(raw)==PACKAGE_SHA,'SHA-256 pacchetto non corrispondente')
    outer=readzip(raw,{'manifest.json','mailguard.py','mailguard_modules316.zip'},2*1024*1024)
    require(json.loads(outer['manifest.json'])==EXPECTED,'Manifest incompatibile')
    for k,v in EXPECTED['sha256'].items():require(sha(outer[k])==v,'Digest non valido: '+k)
    module_files=readzip(outer['mailguard_modules316.zip'],{'mailguard_modules316/'+name for name in NAMES},512*1024)
    source=outer['mailguard.py'].decode('utf-8')
    compile(source,'mailguard.py','exec')
    for k,v in module_files.items():compile(v,k,'exec')
    tree=ast.parse(source)
    versions=[n.value.value for n in ast.walk(tree) if isinstance(n,ast.Assign) and isinstance(n.value,ast.Constant) and any(isinstance(x,ast.Name) and x.id=='VERSION' for x in n.targets)]
    require(versions and set(versions)=={VERSION},'Versione sorgente non coerente')
    require(EXPECTED['sha256']['mailguard_modules316.zip'] in source,'Digest loader non coerente')
    require("_mg_context316.VERSION = '"+VERSION+"'" in module_files['mailguard_modules316/u01_runtime.py'].decode(),'Versione modulare non coerente')
    n=regression([source],work,'monolitico')+regression([v.decode('utf-8') for v in module_files.values()],work,'modulare')
    say('SHA-256, CRC, manifest, 25 sorgenti compilati:',n,'test sintetici OK')
    return {name:outer[name] for name in EXPECTED['sha256']}

def snapshot():
    with contextlib.closing(sqlite3.connect(DB.as_uri()+'?mode=ro',uri=True,timeout=5)) as c:
        return (c.execute("SELECT id FROM manual_tasks WHERE state='In corso' ORDER BY id").fetchall(),c.execute('SELECT COUNT(*) FROM move_intent').fetchone()[0],c.execute('SELECT COUNT(*) FROM learn_intent li WHERE NOT EXISTS(SELECT 1 FROM professional_learn_uncertain u WHERE u.account=li.account AND u.fingerprint=li.fingerprint AND u.acknowledged>0)').fetchone()[0])
def conflict():
    return BACKUP_GUARD.exists() or (UPDATE/'pending.json').exists() or (STATE/'update-request.json').exists()
def regular(path):
    require(path.is_file() and not path.is_symlink(),'File non regolare: '+str(path))
def atom(path,data,meta):
    fd,tmp=tempfile.mkstemp(prefix='.mg401-',dir=path.parent)
    try:
        with os.fdopen(fd,'wb') as f:
            f.write(data);f.flush()
            os.fchmod(f.fileno(),stat.S_IMODE(meta.st_mode))
            os.fchown(f.fileno(),meta.st_uid,meta.st_gid)
            os.fsync(f.fileno())
        os.replace(tmp,path)
        d=os.open(path.parent,os.O_DIRECTORY)
        try:os.fsync(d)
        finally:os.close(d)
    finally:
        if os.path.exists(tmp):os.unlink(tmp)
def backup_db(path):
    fd=os.open(path,os.O_WRONLY|os.O_CREAT|os.O_EXCL|os.O_NOFOLLOW,0o600);os.close(fd)
    with contextlib.closing(sqlite3.connect(DB.as_uri()+'?mode=ro',uri=True,timeout=5)) as src,contextlib.closing(sqlite3.connect(str(path),timeout=5)) as dst:
        src.backup(dst)
        require(dst.execute('PRAGMA quick_check').fetchall()==[('ok',)],'Backup database non valido')
def save_private(path,data):
    with path.open('xb') as f:
        f.write(data);f.flush();os.fsync(f.fileno())
    path.chmod(0o600)
def get_http(host,port,path,scheme='http',authority=None):
    con=(http.client.HTTPSConnection if scheme=='https' else http.client.HTTPConnection)(host,port,timeout=5)
    try:
        con.request('GET',path,headers={'Host':authority or host+':'+str(port),'Connection':'close'})
        r=con.getresponse()
        return r.status,r.read(4096)
    finally:con.close()
def backend(version):
    status,body=get_http('127.0.0.1',8787,'/health-local')
    return status==200 and body.strip()==('MAILGUARD '+version).encode()
def proxy_ready():
    cfg=json.loads(WEB.read_text())
    require(cfg.get('scheme') in ('http','https'),'Schema web non riconosciuto')
    ips=set()
    for dev in json.loads(cmd('ip','-j','addr','show',timeout=10)):
        for a in dev.get('addr_info',[]):
            try:ips.add(str(ipaddress.ip_address(a['local'])))
            except (KeyError,ValueError):pass
    tested=0
    for authority in cfg.get('hosts',[]):
        try:
            u=urllib.parse.urlsplit('//'+authority)
            ip=str(ipaddress.ip_address(u.hostname))
            port=u.port
            if ip not in ips or port!=cfg.get('port'):continue
            tested+=1
            status,_=get_http(ip,port,'/',cfg['scheme'],authority)
            say('Proxy',authority,'HTTP',status)
            if status in (200,302,303):return True
        except (ValueError,TypeError,OSError,http.client.HTTPException):
            continue
    return False
def wait_health(version):
    until=time.monotonic()+35
    while time.monotonic()<until:
        try:
            if active(CORE) and active(PROXY) and backend(version) and proxy_ready():
                status,body=get_http('127.0.0.1',8787,'/health-worker-local')
                if status==200 and body.strip()==b'WORKER OK':return True
        except (OSError,ValueError,http.client.HTTPException,RuntimeError):pass
        time.sleep(2)
    return False
def stop_both():
    cmd('systemctl','stop',PROXY,timeout=120)
    cmd('systemctl','stop',CORE,timeout=120)
    require(stopped(CORE) and stopped(PROXY),'Arresto dei servizi non verificato')
def start_both():
    cmd('systemctl','start',CORE,timeout=120)
    cmd('systemctl','start',PROXY,timeout=120)
def apply(payload):
    require(os.geteuid()==0,'Eseguire da root')
    regular(APP);regular(DB);regular(WEB)
    require(not (UPDATE/'maintenance').exists() and not (STATE/'maintenance-v317').exists() and not conflict(),'Manutenzione o aggiornamento concorrente')
    require(not MOD.is_symlink(),'Archivio runtime non regolare')
    old={APP:APP.read_bytes(),MOD:MOD.read_bytes() if MOD.exists() else None}
    old_meta={APP:APP.stat(),MOD:MOD.stat() if MOD.exists() else APP.stat()}
    original=old[APP].decode('utf-8')
    tree=ast.parse(original)
    versions=[n.value.value for n in tree.body if isinstance(n,ast.Assign) and isinstance(n.value,ast.Constant) and any(isinstance(t,ast.Name) and t.id=='VERSION' for t in n.targets)]
    if versions==[VERSION]:
        require(sha(old[APP])==EXPECTED['sha256']['mailguard.py'] and old[MOD] is not None and sha(old[MOD])==EXPECTED['sha256']['mailguard_modules316.zip'],'4.0.1 installata ma non identica')
        if not active(PROXY):cmd('systemctl','start',PROXY)
        require(wait_health(VERSION),'Servizi 4.0.1 non sani')
        say('4.0.1 già installata e verificata');return
    require(versions in (['3.1.6'],['3.1.7'],['3.1.8'],['3.1.9'],['3.2.0'],['3.2.1'],['3.2.2'],['3.2.3'],['3.2.4'],['4.0.0']),'Versione installata non supportata: '+repr(versions))
    if versions==['4.0.0']:
        require(BASE400_MANIFEST and old[MOD] is not None and sha(old[APP])==BASE400_MANIFEST['sha256']['mailguard.py'] and sha(old[MOD])==BASE400_MANIFEST['sha256']['mailguard_modules316.zip'],'4.0.0 installata non coincide con base verificata')
    elif versions==['3.2.4']:
        require(BASE324_MANIFEST and old[MOD] is not None and sha(old[APP])==BASE324_MANIFEST['sha256']['mailguard.py'] and sha(old[MOD])==BASE324_MANIFEST['sha256']['mailguard_modules316.zip'],'3.2.4 installata non coincide con base verificata')
    elif versions==['3.2.3']:
        require(BASE323_MANIFEST and old[MOD] is not None and sha(old[APP])==BASE323_MANIFEST['sha256']['mailguard.py'] and sha(old[MOD])==BASE323_MANIFEST['sha256']['mailguard_modules316.zip'],'3.2.3 installata non coincide con base verificata')
    elif versions==['3.2.2']:
        require(BASE322_MANIFEST and old[MOD] is not None and sha(old[APP])==BASE322_MANIFEST['sha256']['mailguard.py'] and sha(old[MOD])==BASE322_MANIFEST['sha256']['mailguard_modules316.zip'],'3.2.2 installata non coincide con base verificata')
    elif versions==['3.2.1']:
        require(BASE321_MANIFEST and old[MOD] is not None and sha(old[APP])==BASE321_MANIFEST['sha256']['mailguard.py'] and sha(old[MOD])==BASE321_MANIFEST['sha256']['mailguard_modules316.zip'],'3.2.1 installata non coincide con base verificata')
    elif versions==['3.2.0']:
        require(BASE320_MANIFEST and old[MOD] is not None and sha(old[APP])==BASE320_MANIFEST['sha256']['mailguard.py'] and sha(old[MOD])==BASE320_MANIFEST['sha256']['mailguard_modules316.zip'],'3.2.0 installata non coincide con base verificata')
    elif versions==['3.1.9']:
        require(BASE319_MANIFEST and old[MOD] is not None and sha(old[APP])==BASE319_MANIFEST['sha256']['mailguard.py'] and sha(old[MOD])==BASE319_MANIFEST['sha256']['mailguard_modules316.zip'],'3.1.9 installata non coincide con base verificata')
    elif versions==['3.1.8']:
        require(BASE318_MANIFEST and old[MOD] is not None and sha(old[APP])==BASE318_MANIFEST['sha256']['mailguard.py'] and sha(old[MOD])==BASE318_MANIFEST['sha256']['mailguard_modules316.zip'],'3.1.8 installata non coincide con base verificata')
    elif versions==['3.1.7']:
        require(sha(old[APP])==BASE_CODE and old[MOD] is not None and sha(old[MOD])==BASE_RUNTIME,'3.1.7 installata non coincide con base verificata')
    else:
        if old[MOD] is not None:require(sha(old[MOD])==BASE_MODULE_SHA,'Archivio 3.1.6 modificato: aggiornamento rifiutato')
        if sha(old[APP])!=BASE_CODE_SHA:
            require('# MG-HOTFIX-316-R6' in original,'Sorgente 3.1.6 non ufficiale/R6')
            backups=[p for p in APP.parent.glob('mailguard.py.pre-r6-*') if p.is_file() and not p.is_symlink()]
            require(any(sha(p.read_bytes())==BASE_CODE_SHA for p in backups),'Backup originale R6 non verificabile')
    require(active(CORE),'Motore non attivo')
    require(cmd('systemctl','show',PROXY,'-p','LoadState','--value')=='loaded','Unità proxy assente')
    for directory in (STATE,UPDATE,APP.parent):require(directory.is_dir() and not directory.is_symlink(),'Directory non regolare: '+str(directory))
    pid=int(cmd('systemctl','show',CORE,'-p','MainPID','--value'))
    env=dict(x.split(b'=',1) for x in Path('/proc/%d/environ'%pid).read_bytes().split(b'\0') if b'=' in x)
    for key,path in ((b'MAILGUARD_STATE',STATE),(b'MAILGUARD_UPDATE_ROOT',UPDATE),(b'MAILGUARD_WEB',WEB)):
        require(env.get(key,os.fsencode(path))==os.fsencode(path),'Percorso runtime non standard: '+key.decode())
    require(not conflict(),'Backup/aggiornamento concorrente')
    markers=[]
    stopped_attempt=False
    changed=False
    success=False
    rollback_ok=True
    backup=None
    watchdog_on=active(WATCHDOG_TIMER)
    watchdog_stopped=False
    def release():
        for path,identity in reversed(markers):
            try:
                st=path.lstat()
                if (st.st_dev,st.st_ino)==identity:path.unlink()
            except FileNotFoundError:pass
    try:
        for path in (UPDATE/'maintenance',STATE/'maintenance-v317'):
            fd=os.open(path,os.O_WRONLY|os.O_CREAT|os.O_EXCL|os.O_NOFOLLOW,0o644)
            try:
                os.fchmod(fd,0o644)
                st=os.fstat(fd);markers.append((path,(st.st_dev,st.st_ino)))
            finally:os.close(fd)
        if watchdog_on:
            watchdog_stopped=True
            cmd('systemctl','stop',WATCHDOG_TIMER)
        if active(WATCHDOG_SERVICE):cmd('systemctl','stop',WATCHDOG_SERVICE)
        say('Manutenzione: drenaggio limitato, nessun MOVE ripetuto.')
        until=time.monotonic()+45
        while True:
            require(not conflict(),'Backup/aggiornamento concorrente')
            snap=snapshot();say('Task in corso:',[x[0] for x in snap[0]],'MOVE:',snap[1],'learn:',snap[2])
            if snap==([],0,0):break
            if time.monotonic()>=until:
                require(snap[1:]==(0,0),'Intenti ancora presenti: aggiornamento annullato senza arresto')
                break
            time.sleep(3)
        require(snapshot()[1:]==(0,0) and not conflict(),'Intento nuovo: aggiornamento annullato')
        stopped_attempt=True;stop_both()
        require(snapshot()[1:]==(0,0) and not conflict(),'Intenti dopo arresto: sorgente invariato')
        require(APP.read_bytes()==old[APP] and (MOD.read_bytes() if MOD.exists() else None)==old[MOD],'Runtime cambiato durante manutenzione')
        backup=BACKUP_ROOT/('mailguard-pre-401-'+datetime.datetime.now().strftime('%Y%m%d-%H%M%S-%f'))
        backup.mkdir(mode=0o700)
        for path,data in old.items():
            if data is not None:save_private(backup/path.name,data)
        backup_db(backup/'mailguard.sqlite3')
        save_private(backup/'metadata.json',json.dumps({str(p):{'sha256':sha(d),'mode':stat.S_IMODE(old_meta[p].st_mode),'uid':old_meta[p].st_uid,'gid':old_meta[p].st_gid} for p,d in old.items() if d is not None},indent=2).encode())
        say('Backup verificato:',backup)
        changed=True
        atom(MOD,payload[MOD.name],old_meta[MOD])
        atom(APP,payload[APP.name],old_meta[APP])
        start_both()
        require(wait_health(VERSION),'Health check motore/worker/proxy non superato')
        success=True
        say('MailGuard 4.0.1: motore, worker e proxy verificati.')
    except BaseException:
        if changed:
            try:
                stop_both()
                atom(APP,old[APP],old_meta[APP])
                if old[MOD] is None:MOD.unlink(missing_ok=True)
                else:atom(MOD,old[MOD],old_meta[MOD])
                say('Rollback dei file applicativi completato; database conservato.')
            except BaseException as e:
                rollback_ok=False
                say('ATTENZIONE: rollback non completato:',type(e).__name__,'Backup:',backup,'Manutenzione conservata.')
        raise
    finally:
        if rollback_ok:
            if stopped_attempt and not success:
                try:
                    start_both()
                    require(wait_health(versions[0]),'Health check della versione precedente non superato')
                    say('Versione precedente e proxy verificati dopo rollback')
                except Exception as e:
                    rollback_ok=False
                    say('ATTENZIONE: ripristino servizi non verificato; manutenzione conservata:',str(e),'Backup:',backup)
            if rollback_ok:release()
            if watchdog_stopped and rollback_ok:
                try:cmd('systemctl','start',WATCHDOG_TIMER)
                except Exception as e:say('ATTENZIONE: riavviare il timer watchdog:',str(e))
    say('Aggiornamento concluso. Coda e credenziali mantenute; eventuali esiti interrotti richiedono verifica.')


BASE318_UPDATE='fadd9d968b3bb7b8b0f4d5e344f45bac86ee15181c740e892eb1b7c1b6066aa4'
BASE318_SOURCE='00ad26ffe3a2e67403cae5b977679e4f549d05ef0ab1cafec107b7544e280841'
BASE318_MANIFEST=None
QUEUE_ALLOWED_319="""NOT EXISTS (SELECT 1 FROM accounts a WHERE a.id=CASE WHEN json_valid(manual_tasks.payload) THEN CASE WHEN manual_tasks.kind='quarantine' THEN json_extract(manual_tasks.payload,'$.identity[1]') ELSE json_extract(manual_tasks.payload,'$.account') END END AND (EXISTS(SELECT 1 FROM move_intent mi WHERE mi.account=a.id) OR EXISTS(SELECT 1 FROM quarantine q WHERE q.account=a.id AND q.state='Esito da verificare') OR EXISTS(SELECT 1 FROM learn_intent li WHERE li.account=a.id) OR EXISTS(SELECT 1 FROM professional_learn_uncertain lu WHERE lu.account=a.id AND lu.acknowledged=0) OR EXISTS(SELECT 1 FROM restore_batch_v318 b WHERE b.account=a.id AND b.phase='review')))"""
PENDING319="SELECT * FROM manual_tasks WHERE state='In attesa' AND NOT EXISTS(SELECT 1 FROM manual_retry_v315 r WHERE r.task=manual_tasks.id AND r.next_try>?) AND "+QUEUE_ALLOWED_319
def patch_recovery_training(s,c):
    def patch(b,i):
        native='QUEUE_ALLOWED_V319 = '+repr(QUEUE_ALLOWED_319)+'\n'+LOGIC_319.replace('C.',c)
        names=[n.name for n in ast.parse(native).body if isinstance(n,ast.FunctionDef)]
        if c:native+='\n'+'\n'.join(c+x+' = '+x for x in ['QUEUE_ALLOWED_V319','PREFLIGHT_V319']+names)+'\n'
        return textwrap.indent(native,' '*i)+'\n'+b
    s=edit(s,'batch_init_v318',patch)
    a='c.execute("DELETE FROM restore_batch_v318 WHERE account NOT IN (SELECT id FROM accounts)")'
    s=edit(s,'batch_init_v318',lambda b,i:line(b,a,c+'recovery_init_v319(c)\n'+a))
    s=once(s,'MANUAL_PENDING_V318 = '+repr(PENDING),'MANUAL_PENDING_V318 = '+repr(PENDING319))
    s=edit(s,'manual_step_one_v318',lambda b,i:once(b,PENDING+' ORDER BY id LIMIT 50',PENDING319+' ORDER BY id LIMIT 50'))
    def claim(b,i):
        a=f'if {c}manual_paused(c) or {c}maintenance() or ({c}STATE / \'update-request.json\').exists():'
        return line(b,a,'if '+c+'queue_blocked_v319(c, aid):\n    continue\n'+a)
    return edit(s,'manual_step_one_v318',claim)
def patch_recovery_sched(s,c):
    return edit(s,'worker',lambda b,i:once(b,NEW_SCHED+' ORDER BY id LIMIT 1',PENDING319.replace('SELECT *','SELECT kind,payload',1)+' ORDER BY id LIMIT 1'))
def recovery_page_only(b,i,c):
    a="blocks318 = c.execute('SELECT account,phase,target,done,reason FROM restore_batch_v318 ORDER BY account').fetchall()"
    b=line(b,a,a+'\nwaiting319, eligible319, recovered319 = '+c+'recovery_stats_v319(c)')
    a="labels = {r['id']: r['label'] for r in c.execute('SELECT id,label FROM accounts')}"
    b=line(b,a,a+'\nrecovery319 = '+c+'recovery_history_v319(c, rows)')
    a="if blocks318:"
    b=line(b,a,f"""body += '<section><h2>Recupero operazioni</h2><p>In attesa di verifica casella: ' + str(waiting319) + ' · Esiti preventivi da valutare: ' + str(eligible319) + ' · Esiti storici gia riaccodati: ' + str(recovered319) + '</p>'
if eligible319 and paused:
    body += '<form method="post" action="/operations">' + {c}csrf() + '<p>Valuta fino a 200 identita distinte. Gli esiti originali restano nel registro; i nuovi task rimangono in pausa.</p><label><input type="checkbox" name="confirm" value="1" required> Confermo il recupero dei soli rifiuti preventivi verificabili; per i messaggi gia appresi come ham esegui il solo ripristino.</label>' + {c}btn('recover-preflight','Valuta e riaccoda') + '</form>'
elif eligible319:
    body += '<p>Mettere in pausa la coda per valutare il recupero.</p>'
body += '</section>'
"""+a)
    a="cls = 'state-good' if r['state'] == 'Completato' else 'state-warn' if r['state'] == 'Da verificare' else 'state-muted'"
    b=line(b,a,a+f"""
display319 = r['state']
if r['state']=='Da verificare' and r['result']=={c}PREFLIGHT_V319:
    display319 = 'Mai eseguita · riaccodata #'+str(recovery319[r['id']]) if r['id'] in recovery319 else 'Mai eseguita · da valutare'""")
    return once(b,c+"e(r['state']) + '</span>",c+"e(display319) + '</span>")
def recovery_post_only(b,i,c):
    a="if action == 'batch-release':"
    return line(b,a,f"""if action == 'recover-preflight':
    if d.get('confirm') != ['1']:
        raise ValueError('Conferma richiesta')
    n319 = {c}recovery_enqueue_v319()
    self.reply(200, {c}operations_page('Recupero: '+str(n319)+' nuove operazioni in attesa. Coda mantenuta in pausa.'))
    return
"""+a)
def build_319(base,logic):
    global VERSION,BASE318_MANIFEST
    oldversion=VERSION
    VERSION='3.1.8'
    try:old_update,old_source,BASE318_MANIFEST=build_318(base,logic)
    finally:VERSION=oldversion
    req(sha(old_update)==BASE318_UPDATE and sha(old_source)==BASE318_SOURCE,'Base 3.1.8 non riproducibile')
    with zipfile.ZipFile(io.BytesIO(old_update)) as z:
        outer={n:z.read(n) for n in z.namelist()}
    with zipfile.ZipFile(io.BytesIO(outer['mailguard_modules316.zip'])) as z:
        mods={n:z.read(n).decode() for n in z.namelist()}
    main=outer['mailguard.py'].decode()
    c='_mg_context316.';prefix='mailguard_modules316/'
    for unit,fn in [('u19_training.py',patch_recovery_training),('u11_scheduler.py',patch_recovery_sched),('u20_diagnostics.py',lambda s,c:edit(s,'operations_page',lambda b,i:recovery_page_only(b,i,c))),('u15_http.py',lambda s,c:edit(s,'do_POST',lambda b,i:recovery_post_only(b,i,c)))]:
        mods[prefix+unit]=fn(mods[prefix+unit],c);main=fn(main,'')
    mods[prefix+'u01_runtime.py']=once(mods[prefix+'u01_runtime.py'],c+"VERSION = '3.1.8'",c+"VERSION = '3.1.9'")
    main=once(main,'VERSION = "3.1.8"','VERSION = "3.1.9"')
    main=once(main,"VERSION = '3.1.8'","VERSION = '3.1.9'")
    module_zip=stored_zip({k:v.encode() for k,v in mods.items()})
    main=once(main,BASE318_MANIFEST['sha256']['mailguard_modules316.zip'],sha(module_zip))
    compile(main,'mailguard.py','exec')
    for k,v in mods.items():compile(v,k,'exec')
    manifest={'format':'mailguard-ssh-runtime-v1','version':VERSION,'base':'3.1.6','sha256':{'mailguard.py':sha(main.encode()),'mailguard_modules316.zip':sha(module_zip)}}
    mb=(json.dumps(manifest,sort_keys=True,indent=2)+'\n').encode()
    runtime={'manifest.json':mb,'mailguard.py':main.encode(),'mailguard_modules316.zip':module_zip}
    source={'manifest.json':mb,'mailguard.py':main.encode(),**{k:v.encode() for k,v in mods.items()}}
    return stored_zip(runtime),stored_zip(source),manifest

LOGIC_319 = "PREFLIGHT_V319 = 'Operazione non completata (Esiste uno spostamento incerto nella casella; verifica dal client); verifica stato e identità. Nessuna ripetizione di azioni incerte.'\n\ndef queue_blocked_v319(c, aid):\n    return bool(C.batch_uncertain_v318(c, aid) or c.execute(\"SELECT 1 FROM restore_batch_v318 WHERE account=? AND phase='review'\", (aid,)).fetchone())\n\ndef recovery_init_v319(c):\n    c.execute(\"CREATE TABLE IF NOT EXISTS recovery_v319(original INTEGER PRIMARY KEY,replacement INTEGER NOT NULL,created INTEGER NOT NULL,action TEXT NOT NULL)\")\n\ndef recovery_stats_v319(c):\n    waiting=c.execute(\"SELECT COUNT(*) FROM manual_tasks WHERE state='In attesa' AND NOT (\"+C.QUEUE_ALLOWED_V319+\")\").fetchone()[0]\n    eligible=c.execute(\"SELECT COUNT(*) FROM manual_tasks t WHERE t.state='Da verificare' AND t.result=? AND NOT EXISTS(SELECT 1 FROM recovery_v319 r WHERE r.original=t.id)\",(C.PREFLIGHT_V319,)).fetchone()[0]\n    return waiting,eligible,c.execute('SELECT COUNT(*) FROM recovery_v319').fetchone()[0]\n\ndef recovery_history_v319(c, rows):\n    ids=[r['id'] for r in rows]\n    if not ids:return {}\n    return {r[0]:r[1] for r in c.execute('SELECT original,replacement FROM recovery_v319 WHERE original IN ('+','.join('?' for _ in ids)+')',ids)}\n\ndef recovery_key_v319(row):\n    p=C.json.loads(row['payload'])\n    if row['kind']=='quarantine':\n        ident,aid,folder,validity,uid=p['identity']\n        if type(ident) is not int or ident<=0:raise ValueError('Identita')\n    elif row['kind'] in ('training','retry'):\n        aid,folder,validity,uid=(p[k] for k in ('account','folder','validity','uid'))\n    else:raise ValueError('Tipo')\n    if type(aid) is not int or not 1<=aid<=2**63-1 or not isinstance(folder,str) or not folder or type(validity) is not int or not 1<=validity<=4294967295 or type(uid) is not int or not 1<=uid<=4294967295:\n        raise ValueError('Identita')\n    return (aid,folder,validity,uid),p\n\ndef recovery_plan_v319(c):\n    rows=c.execute('SELECT id,batch,kind,payload,state,result FROM manual_tasks ORDER BY id LIMIT 20001').fetchall()\n    if len(rows)>20000:raise ValueError('Registro troppo grande per recupero automatico')\n    history={}\n    for r in rows:\n        try:k,p=C.recovery_key_v319(r)\n        except (ValueError,TypeError,KeyError,IndexError):\n            if r['state']!='Annullato':raise ValueError('Registro con identita non valida: verifica necessaria')\n            continue\n        history.setdefault(k,[]).append((r,p))\n    mapped={r[0] for r in c.execute('SELECT original FROM recovery_v319')}\n    selected=[]\n    for k, entries in history.items():\n        candidates=[(r,p) for r,p in entries if r['state']=='Da verificare' and r['result']==C.PREFLIGHT_V319 and r['id'] not in mapped and r['kind']=='quarantine' and p.get('action') in ('restore','restore-ham')]\n        if not candidates:continue\n        if any(r['state']!='Annullato' and (r['state']!='Da verificare' or r['result']!=C.PREFLIGHT_V319 or r['id'] in mapped or r['kind']!='quarantine') for r,p in entries):continue\n        r,p=candidates[0]\n        if any(x.get('action')!=p['action'] or x.get('identity')!=p['identity'] or x.get('account_identity')!=p.get('account_identity') for rr,x in entries if rr['state']!='Annullato'):continue\n        aid,folder,validity,uid=k\n        if C.queue_blocked_v319(c,aid):continue\n        q=c.execute('SELECT * FROM quarantine WHERE id=?',(p['identity'][0],)).fetchone()\n        a=c.execute('SELECT * FROM accounts WHERE id=?',(aid,)).fetchone()\n        if not q or not a or not a['enabled'] or C.restricted_account(a):continue\n        if [q[x] for x in ('id','account','folder','validity','uid')]!=p['identity'] or q['state']!='Disponibile' or q['folder']!=a['folder']:continue\n        if [a[x] for x in ('host','username','auth','folder')]!=p.get('account_identity'):continue\n        learned=c.execute('SELECT classification FROM manual_learning WHERE account=? AND folder=? AND validity=? AND uid=?',k).fetchone()\n        action=p['action']\n        if q['trained'] not in (None,'ham') or (learned and learned[0]!='ham'):continue\n        if action=='restore-ham' and (q['trained']=='ham' or learned):\n            if not learned or learned[0]!='ham':continue\n            action='restore'\n        selected.append((k,[rr['id'] for rr,_ in candidates],dict(p,action=action,revision=a['rev'])))\n    selected.sort(key=lambda x:(x[0][0],x[0][1],x[0][2],x[2]['action'],x[1][0]))\n    return selected[:200]\n\ndef recovery_enqueue_v319():\n    C.manual_guard()\n    with C.db() as c:\n        c.execute('BEGIN IMMEDIATE')\n        C.manual_guard()\n        if not C.manual_paused(c):raise ValueError('Mettere in pausa la coda prima del recupero')\n        if c.execute(\"SELECT 1 FROM manual_tasks WHERE state='In corso' LIMIT 1\").fetchone() or c.execute(\"SELECT 1 FROM restore_batch_v318 WHERE phase='active' LIMIT 1\").fetchone():\n            raise ValueError('Attendere la fine del blocco in corso')\n        selected=C.recovery_plan_v319(c)\n        batches={}\n        for k,oldids,p in selected:\n            group=(k[0],k[1],k[2],p['action'])\n            batch,n=batches.get(group,(None,50))\n            if n>=50:batch,n=C.secrets.token_hex(12),0\n            batches[group]=(batch,n+1)\n            cur=c.execute(\"INSERT INTO manual_tasks(batch,kind,payload,state) VALUES(?,'quarantine',?,'In attesa')\",(batch,C.json.dumps(p,separators=(',',':'))))\n            for old in oldids:c.execute('INSERT INTO recovery_v319 VALUES(?,?,?,?)',(old,cur.lastrowid,int(C.time.time()),p['action']))\n        return len(selected)\n"


BASE319_UPDATE='7cb3aca115974514f2ee4d58c4fefbde2703df7be960af3628bc32781ace0a8d'
BASE319_SOURCE='b146558030a6bcab604037e3d8b8e60e696899f7bc04ceb72706176713babadd'
BASE319_MANIFEST=None

def inject320(s,c,name,template):
    def patch(b,i):
        native=template.replace('C.',c)
        names=[n.name for n in ast.parse(native).body if isinstance(n,ast.FunctionDef)]
        if c:native+='\n'+'\n'.join(c+x+' = '+x for x in names)+'\n'
        return textwrap.indent(native,' '*i)+'\n'+b
    return edit(s,name,patch)

def patch_runtime320(s,c):
    s=inject320(s,c,'batch_limit',RESOURCES_320)
    return edit(s,'batch_limit',lambda b,i:line(b,'return '+c+'MAX_BATCH','return min('+c+'MAX_BATCH, '+c+"resource_profile_v320()['batch'])"))

def patch_extra320(s,c):
    s=edit(s,'memory_available',lambda b,i:' '*i+'def memory_available():\n'+' '*(i+4)+'return '+c+"resource_profile_v320()['workers']>0\n")
    # Cache hits must still match the current scoring epoch at commit.
    a="c.execute(\"UPDATE scan_folders SET cursor=?,checked=checked+?,suspect=suspect+?,partial=partial+?,status='Analisi in corso' WHERE account=? AND folder=?\", (uid, int(not partial), int(score >= a['threshold']), int(partial), aid, name))"
    # scan_extra contains a nested helper and a decorator; edit by exact line.
    s=line(s,a,"if hit is not None:\n    c.execute('BEGIN IMMEDIATE')\n    epoch320 = c.execute(\"SELECT value FROM engine_settings WHERE key='score_epoch_v290'\").fetchone()\n    if not epoch320 or int(epoch320[0]) != gepoch:\n        return\n"+a)
    return s

def patch_sched320(s,c):
    s=edit(s,'dispatch_due',lambda b,i:line(b,'slots = max(0, '+c+'ACCOUNT_WORKERS - len(pending))',"slots = max(0, min("+c+"ACCOUNT_WORKERS, "+c+"resource_profile_v320()['workers']) - len(pending))"))
    # Avoid initiating expensive background rounds under severe pressure.
    a=f"if {c}maintenance() or ({c}STATE / 'update-request.json').exists():"
    s=edit(s,'account_round',lambda b,i:line(b,a,f"if not {c}memory_available():\n    return\n"+a))
    return edit(s,'idle_schedule',lambda b,i:line(b,'if len(pending) >= '+c+'IDLE_WORKERS:',"if len(pending) >= min("+c+"IDLE_WORKERS, "+c+"resource_profile_v320()['workers']):"))

def patch_cache320(s,c):
    def write(b,i):
        b=once(b,'def cache_write(a, fingerprint, epoch, result):','def cache_write(a, fingerprint, epoch, result, ttl=None):')
        b=once(b,"now + "+c+"CACHE_TTL","now + min(1800, max(1, int(ttl if ttl is not None else "+c+"CACHE_TTL)))")
        return line(b,"now = int("+c+"time.time())","if 'INCOMPLETE' in details.get('signals', ()):\n    return\nnow = int("+c+"time.time())")
    s=edit(s,'cache_write',write)
    s=edit(s,'evaluate_message',lambda b,i:once(b,'while len('+c+'SCORE_CACHE) > 1024:',"while len("+c+"SCORE_CACHE) > (1024 if "+c+"available_kib() >= 524288 else 128):"))
    def cleanup(b,i):
        return b.rstrip()+"\n"+textwrap.indent("if "+c+"available_kib()<524288:\n    with "+c+"SCORE_CACHE_LOCK:\n        while len("+c+"SCORE_CACHE)>128:\n            "+c+"SCORE_CACHE.popitem(last=False)\n",' '*(i+4))
    return edit(s,'cache_maintenance',cleanup)

def patch_protocol320(s,c):
    def lookup(b,i):
        a=next(x.strip() for x in b.splitlines() if x.strip().startswith('if not metadata or'))
        return line(b,a,"if str(a['host']).lower() != 'imap.gmail.com' or not metadata or len(metadata)!=2 or type(metadata[1]) is not int or not 0<metadata[1]<2**64:\n    return (None,None,None)\n"+a)
    s=edit(s,'gmail_cache_lookup',lookup)
    def store(b,i):
        b=once(b,'if key is None:',"if key is None or str(a['host']).lower() != 'imap.gmail.com' or "+c+"restricted_account(a) or "+c+"clamav_present() or "+c+"temporary_rules_present(a['id']):")
        return once(b,c+'cache_write(a, key, epoch, result)',c+'cache_write(a, key, epoch, result, ttl=1800)')
    return edit(s,'gmail_cache_store',store)
def patch_av320(s,c):
    return edit(s,'prepare_av_batch',lambda b,i:line(b,f"if {c}av_mode() != 'light' or {c}restricted_account(a) or len(raw) > {c}AV_BATCH_BYTES:",f"if not {c}resource_profile_v320()['prefetch']:\n    return ({{}},None)\nif {c}av_mode() != 'light' or {c}restricted_account(a) or len(raw) > {c}AV_BATCH_BYTES:"))
def patch_inbox320(s,c):
    a=f"if not item and (not prefetched) and (not av_retry) and batch_fetch_supported and ({c}av_mode() != 'light'):"
    s=line(s,a,a[:-1]+" and "+c+"resource_profile_v320()['prefetch']:")
    a=f"if candidate and row['active']:"
    s=line(s,a,a+f"""
    gm320 = None
    if str(a['host']).lower()=='imap.gmail.com' and b'X-GM-EXT-1' in caps:
        meta320=gm.get(uid)
        gm320=meta320[1] if meta320 and meta320[0]==len(preview) else {c}mg316_gmail_id(client,uid)""")
    # Insert only in automatic MOVE after COPYUID verification.
    a="if dest and dest[0] != junk_validity:"
    lines=s.splitlines(keepends=True)
    matches=[i for i,l in enumerate(lines) if l.strip()==a]
    req(len(matches)==1,'Automatic MOVE context')
    i=matches[0];req(lines[i+1].strip()=='dest = None','Automatic MOVE validity')
    p=lines[i][:len(lines[i])-len(lines[i].lstrip())]
    lines[i+2:i+2]=[p+"if dest is None and gm320 is not None:\n",p+"    dest = "+c+"gmail_spam_destination_v320(client,gm320,row['folder'],junk_validity,validity)\n"]
    return ''.join(lines)

def patch_training320(s,c):
    s=inject320(s,c,'recovery_init_v319',LEGACY_320)
    a='c.execute("CREATE TABLE IF NOT EXISTS recovery_v319(original INTEGER PRIMARY KEY,replacement INTEGER NOT NULL,created INTEGER NOT NULL,action TEXT NOT NULL)")'
    s=edit(s,'recovery_init_v319',lambda b,i:line(b,a,a+'\n'+c+'legacy_init_v320(c)'))
    # A user-requested restore is permitted on a previously paused mailbox.
    # Do NOT re-enable it: restore exactly the captured flags.
    s=edit(s,'batch_begin_v318',lambda b,i:once(b,"if (not a or not a['enabled'] or "+c+"restricted_account(a)","if (not a or (not a['enabled'] and a['active']) or "+c+"restricted_account(a)"))
    s=edit(s,'recovery_plan_v319',lambda b,i:once(b,"if not q or not a or not a['enabled'] or "+c+"restricted_account(a):","if not q or not a or (not a['enabled'] and a['active']) or "+c+"restricted_account(a):"))
    a="UPDATE accounts SET enabled=?,active=?,status='Ripristino lotto verificato: filtro precedente ripristinato' WHERE id=? AND rev=? AND enabled=0 AND active=0"
    def finish(b,i):
        b=once(b,a,"UPDATE accounts SET enabled=?,active=?,status=? WHERE id=? AND rev=? AND enabled=0 AND active=0")
        return once(b,"(b['original_enabled'], b['original_active'], aid, b['rev'])","(b['original_enabled'], b['original_active'], "+c+"restore_status_v320(b['original_enabled'],b['original_active'],True), aid, b['rev'])")
    return edit(s,'batch_finish_v318',finish)
def patch_quarantine320(s,c):
    def patch(b,i):
        b=once(b,"UPDATE accounts SET enabled=?,active=?,status='Ripristino verificato: filtro precedente ripristinato' WHERE id=?","UPDATE accounts SET enabled=?,active=?,status=? WHERE id=?")
        b=once(b,"(a['enabled'], a['active'], a['id'])","(a['enabled'], a['active'], "+c+"restore_status_v320(a['enabled'],a['active']), a['id'])")
        return once(b,"return 'Ripristino confermato e protezione salvata; stato precedente del filtro ripristinato.'","return 'Ripristino confermato e protezione salvata; '+ "+c+"restore_status_v320(a['enabled'],a['active'])+'.'")
    return edit(s,'quarantine_action',patch)
def patch_pool320(s,c):
    s=inject320(s,c,'mg316_gmail_destination',GMAIL_320)
    def patch(b,i):
        a="elif fresh['rev'] != before['rev'] + 1 or fresh['status'] not in ('Ripristino verificato: filtro precedente ripristinato', 'Ripristino quarantena: filtro sospeso'):"
        return line(b,a,a[:-2]+", 'Ripristino verificato: filtro gia in pausa, resta in pausa', 'Ripristino verificato: simulazione ripristinata', 'Ripristino verificato: filtro attivo ripristinato'):")
    return edit(s,'restore_pool_key_v317',patch)
def patch_accounts320(s,c):
    def patch(b,i):
        a="if r['pending'] == 0:"
        return line(b,a,"if not a['enabled']:\n    return 'In pausa · stima sospesa' + suffix\nif r['pending'] == 0:")
    return edit(s,'folder_summary',patch)
def patch_diag320(s,c):
    def action(b,i):
        a="if action == 'reconcile-move':"
        return line(b,a,f"""if action == 'legacy-review':
    if d.get('confirm') != ['1']:
        raise ValueError('Conferma richiesta')
    ident=int({c}field(d,'id',20))
    if not 1<=ident<=2**63-1:
        raise ValueError('Identita non valida')
    return {c}legacy_review_v320(ident,{c}field(d,'intent',64))
"""+a)
    s=edit(s,'diagnostic_action',action)
    def page(b,i):
        a="body += '<h3>Recovery automatico connessioni</h3><p>Ripresa dalla posizione salvata; nessun cambio DNS o credenziali, nessuna ripetizione di MOVE incerti. I retry usano attese progressive. I conteggi precedenti restano disponibili.</p>'"
        b=line(b,a,f"""profile320={c}resource_profile_v320()
body += '<p>Profilo adattivo: '+str(profile320['workers'])+' worker scansione · lotto '+str(profile320['batch'])+' · prefetch '+('attivo' if profile320['prefetch'] else 'ridotto')+' · swap sistema '+str(profile320['swap_used']//1024)+' MiB · pressione memoria full avg10 '+format(profile320['pressure'],'.2f')+'%.</p>'
"""+a)
        a="body += '<h3>Apprendimenti incerti: '"
        # Insert a separate historical review panel before the final return.
        ret=next(l.strip() for l in b.splitlines() if l.strip().startswith('result = ') and 'Diagnostica' in l)
        return line(b,ret,"body += "+c+"legacy_panel_v320(live)\n"+ret)
    return edit(s,'diagnostics_page',page)
def build_320(base,logic):
    global VERSION,BASE319_MANIFEST
    oldversion=VERSION
    VERSION='3.1.9'
    try:old_update,old_source,BASE319_MANIFEST=build_319(base,logic)
    finally:VERSION=oldversion
    req(sha(old_update)==BASE319_UPDATE and sha(old_source)==BASE319_SOURCE,'Base 3.1.9 non riproducibile')
    with zipfile.ZipFile(io.BytesIO(old_update)) as z:
        outer={n:z.read(n) for n in z.namelist()}
    with zipfile.ZipFile(io.BytesIO(outer['mailguard_modules316.zip'])) as z:
        mods={n:z.read(n).decode() for n in z.namelist()}
    main=outer['mailguard.py'].decode()
    c='_mg_context316.';prefix='mailguard_modules316/'
    for unit,fn in [('u01_runtime.py',patch_runtime320),('u10_scan_extra.py',patch_extra320),('u11_scheduler.py',patch_sched320),('u04_local_rules.py',patch_cache320),('u08_imap_protocol.py',patch_protocol320),('u05_antivirus.py',patch_av320),('u09_scan_inbox.py',patch_inbox320),('u19_training.py',patch_training320),('u17_quarantine.py',patch_quarantine320),('u16_imap_pool.py',patch_pool320),('u13_accounts.py',patch_accounts320),('u20_diagnostics.py',patch_diag320)]:
        mods[prefix+unit]=fn(mods[prefix+unit],c);main=fn(main,'')
    mods[prefix+'u01_runtime.py']=once(mods[prefix+'u01_runtime.py'],c+"VERSION = '3.1.9'",c+"VERSION = '3.2.0'")
    main=once(main,'VERSION = "3.1.9"','VERSION = "3.2.0"')
    main=once(main,"VERSION = '3.1.9'","VERSION = '3.2.0'")
    module_zip=stored_zip({k:v.encode() for k,v in mods.items()})
    main=once(main,BASE319_MANIFEST['sha256']['mailguard_modules316.zip'],sha(module_zip))
    compile(main,'mailguard.py','exec')
    for k,v in mods.items():compile(v,k,'exec')
    manifest={'format':'mailguard-ssh-runtime-v1','version':VERSION,'base':'3.1.6','sha256':{'mailguard.py':sha(main.encode()),'mailguard_modules316.zip':sha(module_zip)}}
    mb=(json.dumps(manifest,sort_keys=True,indent=2)+'\n').encode()
    runtime={'manifest.json':mb,'mailguard.py':main.encode(),'mailguard_modules316.zip':module_zip}
    source={'manifest.json':mb,'mailguard.py':main.encode(),**{k:v.encode() for k,v in mods.items()}}
    return stored_zip(runtime),stored_zip(source),manifest

RESOURCES_320 = "def resource_profile_v320():\n    # Bound new background work, never kill an in-flight IMAP mutation.\n    available=C.available_kib()\n    total=0\n    swap_used=0\n    pressure=0.0\n    try:\n        values={}\n        for line in C.Path('/proc/meminfo').read_text().splitlines():\n            k,v=line.split(':',1)\n            if k in ('MemTotal','SwapTotal','SwapFree'):\n                values[k]=int(v.split()[0])\n        total=values.get('MemTotal',0)\n        swap_used=max(0,values.get('SwapTotal',0)-values.get('SwapFree',0))\n    except (OSError,ValueError,IndexError):\n        pass\n    try:\n        full=next(l for l in C.Path('/proc/pressure/memory').read_text().splitlines() if l.startswith('full '))\n        pressure=float(next(x.split('=',1)[1] for x in full.split() if x.startswith('avg10=')))\n        if not C.math.isfinite(pressure):pressure=0.0\n    except (OSError,ValueError,IndexError,StopIteration):\n        pass\n    used,limit=C.cgroup_usage()\n    if used is not None and limit is not None:\n        available=min(available,max(0,(limit-used)//1024))\n    workers,batch,prefetch=C.resource_limits_v320(available,total,pressure)\n    return {'available':available,'swap_used':swap_used,'pressure':pressure,'workers':workers,'batch':batch,'prefetch':prefetch}\n\ndef resource_limits_v320(available,total,pressure):\n    if available<131072:\n        return (0,1,False)\n    if available<524288 or pressure>=2:\n        return (1,8,False)\n    if available<1048576 or total<=3145728:\n        return (2,24,available>=786432 and pressure<1)\n    return (4,64,True)\n\ndef restore_status_v320(enabled,active,block=False):\n    return ('Ripristino lotto verificato' if block else 'Ripristino verificato')+(': filtro gia in pausa, resta in pausa' if not enabled else ': simulazione ripristinata' if not active else ': filtro attivo ripristinato')\n"
LEGACY_320 = "def legacy_init_v320(c):\n    c.execute(\"CREATE TABLE IF NOT EXISTS legacy_review_v320(id INTEGER PRIMARY KEY,account INTEGER NOT NULL,folder TEXT NOT NULL,validity INTEGER NOT NULL,uid INTEGER NOT NULL,reviewed INTEGER NOT NULL)\")\ndef legacy_stamp_v320(q):\n    return C.hashlib.sha256(C.json.dumps([q[k] for k in ('id','account','folder','validity','uid','state')],separators=(',',':')).encode()).hexdigest()\ndef legacy_review_v320(ident,stamp):\n    C.manual_guard()\n    with C.LOCK,C.db() as c:\n        c.execute('BEGIN IMMEDIATE')\n        C.manual_guard()\n        q=c.execute(\"SELECT * FROM quarantine WHERE id=? AND state='Ripristinato · UID non noto'\",(ident,)).fetchone()\n        if not q or not C.hmac.compare_digest(C.legacy_stamp_v320(q),stamp):\n            raise ValueError('Messaggio cambiato: ricaricare Diagnostica')\n        c.execute('INSERT OR IGNORE INTO legacy_review_v320 VALUES(?,?,?,?,?,?)',(ident,q['account'],q['folder'],q['validity'],q['uid'],int(C.time.time())))\n        C.event(c,q['account'],q['uid'],None,'Storico UID ignoto: verifica dichiarata nel client; destinazione non certificata')\n    return 'Verifica manuale registrata. Nessun MOVE, apprendimento, associazione UID o cambio filtro.'\ndef legacy_panel_v320(live=False):\n    with C.db() as c:\n        base=\" FROM quarantine q JOIN accounts a ON a.id=q.account LEFT JOIN quarantine_metadata m ON m.id=q.id LEFT JOIN legacy_review_v320 r ON r.id=q.id AND r.account=q.account AND r.folder=q.folder AND r.validity=q.validity AND r.uid=q.uid WHERE q.state='Ripristinato · UID non noto'\"\n        total=c.execute('SELECT COUNT(*)'+base).fetchone()[0]\n        rows=c.execute('SELECT q.*,a.label,m.title,m.sender'+base+' AND r.id IS NULL ORDER BY q.id LIMIT 20').fetchall()\n        remaining=c.execute('SELECT COUNT(*)'+base+' AND r.id IS NULL').fetchone()[0]\n    body='<section><h2>Ripristini storici con UID ignoto</h2><p>Registrati: '+str(total)+' · Da controllare nel client: '+str(remaining)+'. La verifica manuale non certifica un UID di destinazione e non modifica il filtro. Nessuna ricerca per oggetto autorizza uno spostamento.</p>'\n    for q in rows:\n        try:title=C.decrypt(q['title']);sender=C.decrypt(q['sender'])\n        except Exception:title=sender=''\n        body+='<p><strong>'+C.e(q['label'])+'</strong> · '+C.e(q['folder'])+' · UID origine '+C.e(q['uid'])+' · '+C.e(title or 'Oggetto non disponibile')+' · '+C.e(sender or 'Mittente non disponibile')+'</p>'\n        if not live:\n            body+='<form method=\"post\" action=\"/diagnostics\">'+C.csrf()+'<input type=\"hidden\" name=\"id\" value=\"'+str(q['id'])+'\"><input type=\"hidden\" name=\"intent\" value=\"'+C.legacy_stamp_v320(q)+'\"><label><input type=\"checkbox\" name=\"confirm\" value=\"1\" required> Ho controllato il messaggio nel client; registro soltanto la verifica manuale.</label>'+C.btn('legacy-review','Registra verifica')+'</form>'\n    return body+'</section>'\n"
GMAIL_320 = "def gmail_spam_destination_v320(client,msgid,folder,target_validity,inbox_validity):\n    if type(msgid) is not int or not 0<msgid<2**64:\n        return None\n    try:\n        C.ok(client.select(C.quote(folder),readonly=True))\n        if C.response_int(client,'UIDVALIDITY')!=target_validity:\n            return None\n        data=C.ok(client.uid('SEARCH',None,'X-GM-MSGID',str(msgid)))\n        if len(data)!=1 or not isinstance(data[0],bytes) or not C.re.fullmatch(rb'[1-9][0-9]{0,9}',data[0].strip()):\n            return None\n        uid=int(data[0])\n        if not 1<=uid<=4294967295 or C.mg316_gmail_id(client,uid)!=msgid:\n            return None\n        return (target_validity,uid)\n    except C.imaplib.IMAP4.abort:\n        raise\n    except (ValueError,RuntimeError,OSError,C.imaplib.IMAP4.error):\n        return None\n    finally:\n        # The scan owns an INBOX read/write session. Never continue in Spam.\n        C.ok(client.select('INBOX',readonly=False))\n        if C.response_int(client,'UIDVALIDITY')!=inbox_validity:\n            raise ValueError('UIDVALIDITY INBOX cambiata dopo MOVE')\n"


BASE320_UPDATE='385d78276f1b48d64d3ceed49d6b8b580d663ab67897ec8c9df0b467b1665f94'
BASE320_SOURCE='17b9db0f31fad41dcae434a5968fae6cda4a781b5bb324219e312d48d8405638'
BASE320_MANIFEST=None
def patch_legacy321(s,c):
    def patch(b,i):
        native='LEGACY_SCRIPT_V321 = '+repr(SCRIPT_321)+'\n'+LEGACY_321.replace('C.',c)
        names=[n.name for n in ast.parse(native).body if isinstance(n,ast.FunctionDef)]
        if c:native+='\n'+'\n'.join(c+x+' = '+x for x in ['LEGACY_SCRIPT_V321']+names)+'\n'
        return textwrap.indent(native,' '*i)
    s=edit(s,'legacy_panel_v320',patch)
    if c:
        anchor=c+'legacy_panel_v320 = legacy_panel_v320\n'
        req(s.count(anchor)==2,'Binding pannello storico inatteso')
        head,tail=s.rsplit(anchor,1)
        s=head+tail
    # Retain original single-message endpoint but delegate to atomic bulk implementation.
    return edit(s,'legacy_review_v320',lambda b,i:' '*i+'def legacy_review_v320(ident,stamp):\n'+' '*(i+4)+c+'legacy_review_many_v321([(ident,stamp)])\n'+' '*(i+4)+"return 'Verifica manuale registrata. Nessun MOVE, apprendimento, associazione UID o cambio filtro.'\n")
def patch_diag321(s,c):
    return edit(s,'diagnostic_action',lambda b,i:line(b,"if action == 'legacy-review':","if action == 'legacy-review-bulk':\n    return "+c+"legacy_bulk_action_v321(d)\nif action == 'legacy-review':"))
def patch_form321(s,c):
    def patch(b,i):
        b=once(b,'def parse_form(body):','def parse_form(body,max_fields=64):')
        return once(b,'max_num_fields=64','max_num_fields=max_fields')
    return edit(s,'parse_form',patch)
def patch_http321(s,c):
    import base64
    key=base64.b64encode(hashlib.sha256(SCRIPT_321.encode()).digest()).decode()
    old="script-src 'sha256-QzjGcEYpNb51eEB1vFJMMuOHpsh8HHxbVQ+ZQHR38R0=';"
    s=once(s,old,old[:-1]+" 'sha256-"+key+"';")
    a='d = '+c+'parse_form(body)'
    return line(s,a,"d = "+c+"parse_form(body,103 if self.path=='/diagnostics' else 64)\nif len(d)>64 and (self.path!='/diagnostics' or d.get('action')!=['legacy-review-bulk']):\n    raise ValueError('Troppi campi')")
def build_321(base,logic):
    global VERSION,BASE320_MANIFEST
    oldversion=VERSION
    VERSION='3.2.0'
    try:old_update,old_source,BASE320_MANIFEST=build_320(base,logic)
    finally:VERSION=oldversion
    req(sha(old_update)==BASE320_UPDATE and sha(old_source)==BASE320_SOURCE,'Base 3.2.0 non riproducibile')
    with zipfile.ZipFile(io.BytesIO(old_update)) as z:
        outer={n:z.read(n) for n in z.namelist()}
    with zipfile.ZipFile(io.BytesIO(outer['mailguard_modules316.zip'])) as z:
        mods={n:z.read(n).decode() for n in z.namelist()}
    main=outer['mailguard.py'].decode()
    c='_mg_context316.';prefix='mailguard_modules316/'
    for unit,fn in [('u01_runtime.py',patch_form321),('u19_training.py',patch_legacy321),('u20_diagnostics.py',patch_diag321),('u15_http.py',patch_http321)]:
        mods[prefix+unit]=fn(mods[prefix+unit],c);main=fn(main,'')
    mods[prefix+'u01_runtime.py']=once(mods[prefix+'u01_runtime.py'],c+"VERSION = '3.2.0'",c+"VERSION = '3.2.1'")
    main=once(main,'VERSION = "3.2.0"','VERSION = "3.2.1"')
    main=once(main,"VERSION = '3.2.0'","VERSION = '3.2.1'")
    module_zip=stored_zip({k:v.encode() for k,v in mods.items()})
    main=once(main,BASE320_MANIFEST['sha256']['mailguard_modules316.zip'],sha(module_zip))
    compile(main,'mailguard.py','exec')
    for k,v in mods.items():compile(v,k,'exec')
    manifest={'format':'mailguard-ssh-runtime-v1','version':VERSION,'base':'3.1.6','sha256':{'mailguard.py':sha(main.encode()),'mailguard_modules316.zip':sha(module_zip)}}
    mb=(json.dumps(manifest,sort_keys=True,indent=2)+'\n').encode()
    runtime={'manifest.json':mb,'mailguard.py':main.encode(),'mailguard_modules316.zip':module_zip}
    source={'manifest.json':mb,'mailguard.py':main.encode(),**{k:v.encode() for k,v in mods.items()}}
    return stored_zip(runtime),stored_zip(source),manifest

SCRIPT_321 = "(()=>{const f=document.getElementById('legacybulk'),all=document.getElementById('legacyall'),n=document.getElementById('legacycount');if(!f||!all||!n)return;const a=Array.from(f.querySelectorAll('input[name^=legacy_]'));const b=f.querySelector('button[type=submit]')||f.querySelector('button');function sync(){const k=a.filter(x=>x.checked).length;all.checked=k===a.length&&a.length>0;all.indeterminate=k>0&&k<a.length;n.textContent=k+' / '+a.length+' selezionati';if(b)b.disabled=k===0;}all.addEventListener('change',()=>{a.forEach(x=>x.checked=all.checked);sync();});a.forEach(x=>x.addEventListener('change',sync));sync();})();"
LEGACY_321 = "def legacy_review_many_v321(items):\n    C.manual_guard()\n    if not 1<=len(items)<=100 or len({i for i,_ in items})!=len(items):\n        raise ValueError('Selezionare da 1 a 100 messaggi distinti')\n    with C.LOCK,C.db() as c:\n        c.execute('BEGIN IMMEDIATE')\n        C.manual_guard()\n        rows=[]\n        for ident,stamp in items:\n            if type(ident) is not int or not 1<=ident<=2**63-1 or not isinstance(stamp,str) or not C.re.fullmatch('[0-9a-f]{64}',stamp):\n                raise ValueError('Identita non valida')\n            q=c.execute(\"SELECT * FROM quarantine WHERE id=? AND state='Ripristinato · UID non noto'\",(ident,)).fetchone()\n            if not q or not C.hmac.compare_digest(C.legacy_stamp_v320(q),stamp):\n                raise ValueError('Messaggio cambiato: ricaricare Diagnostica')\n            rows.append(q)\n        count=0\n        for q in rows:\n            cur=c.execute('INSERT OR IGNORE INTO legacy_review_v320 VALUES(?,?,?,?,?,?)',(q['id'],q['account'],q['folder'],q['validity'],q['uid'],int(C.time.time())))\n            if cur.rowcount:\n                C.event(c,q['account'],q['uid'],None,'Storico UID ignoto: verifica dichiarata nel client; destinazione non certificata')\n                count+=1\n        return count\ndef legacy_bulk_action_v321(d):\n    if d.get('confirm')!=['1']:\n        raise ValueError('Conferma richiesta')\n    items=[]\n    for key,value in d.items():\n        if key in ('csrf','action','confirm'):continue\n        if not C.re.fullmatch(r'legacy_[1-9][0-9]{0,18}',key) or not isinstance(value,list) or len(value)!=1:\n            raise ValueError('Selezione non valida')\n        items.append((int(key[7:]),value[0]))\n    return str(C.legacy_review_many_v321(items))+' verifiche manuali registrate. Nessun MOVE, apprendimento, associazione UID o cambio filtro.'\ndef legacy_panel_v320(live=False):\n    with C.db() as c:\n        base=\" FROM quarantine q JOIN accounts a ON a.id=q.account LEFT JOIN quarantine_metadata m ON m.id=q.id LEFT JOIN legacy_review_v320 r ON r.id=q.id AND r.account=q.account AND r.folder=q.folder AND r.validity=q.validity AND r.uid=q.uid WHERE q.state='Ripristinato · UID non noto'\"\n        total=c.execute('SELECT COUNT(*)'+base).fetchone()[0]\n        rows=c.execute('SELECT q.*,a.label,m.title,m.sender'+base+' AND r.id IS NULL ORDER BY q.id LIMIT 100').fetchall()\n        remaining=c.execute('SELECT COUNT(*)'+base+' AND r.id IS NULL').fetchone()[0]\n    body='<section><h2>Ripristini storici con UID ignoto</h2><p>Registrati: '+str(total)+' · Da controllare nel client: '+str(remaining)+' · Verificati: '+str(total-remaining)+'.</p><p class=\"muted tiny\">La conferma registra soltanto il controllo nel client; non certifica un UID di destinazione e non modifica il filtro.</p>'\n    if not rows:return body+'<p>Nessun messaggio da verificare.</p></section>'\n    if not live:\n        body+='<form id=\"legacybulk\" method=\"post\" action=\"/diagnostics\">'+C.csrf()\n        body+='<div class=\"qbulk\"><label><input id=\"legacyall\" type=\"checkbox\"> Seleziona tutti i messaggi visualizzati</label> <span id=\"legacycount\" role=\"status\" aria-live=\"polite\">0 / '+str(len(rows))+' selezionati</span></div>'\n    body+='<div class=\"scroll\" role=\"region\" aria-label=\"Ripristini storici\" tabindex=\"0\"><table class=\"qtable\"><thead><tr>'+('' if live else '<th scope=\"col\">Seleziona</th>')+'<th scope=\"col\">Casella</th><th scope=\"col\">Mittente</th><th scope=\"col\">Oggetto</th><th scope=\"col\">Cartella origine</th><th scope=\"col\">UIDVALIDITY / UID</th></tr></thead><tbody>'\n    for q in rows:\n        try:title=C.decrypt(q['title'])\n        except Exception:title=''\n        try:sender=C.decrypt(q['sender'])\n        except Exception:sender=''\n        selection='' if live else '<td><input type=\"checkbox\" name=\"legacy_'+str(q['id'])+'\" value=\"'+C.legacy_stamp_v320(q)+'\" aria-label=\"Seleziona UID '+C.e(q['uid'])+'\"></td>'\n        body+='<tr>'+selection+'<td>'+C.e(q['label'])+'</td><td>'+C.e(sender or 'Non disponibile')+'</td><td class=\"qsubject\">'+C.e(title or 'Oggetto non disponibile')+'</td><td>'+C.e(q['folder'])+'</td><td>'+C.e(q['validity'])+' / '+C.e(q['uid'])+'</td></tr>'\n    body+='</tbody></table></div>'\n    if remaining>len(rows):body+='<p>Visualizzati '+str(len(rows))+' di '+str(remaining)+' da controllare. I successivi compariranno dopo la registrazione delle verifiche.</p>'\n    if not live:\n        body+='<label><input type=\"checkbox\" name=\"confirm\" value=\"1\" required> Ho verificato nel client tutti i messaggi selezionati.</label>'+C.btn('legacy-review-bulk','Registra verifiche selezionate')+'</form>'\n        body+='<script>'+C.LEGACY_SCRIPT_V321+'</script>'\n    return body+'</section>'\n"


BASE321_UPDATE='83f07e8ae2463d3b830a8e221117fa9679d362f08b9cca6ee0e4c5d585d9c5a7'
BASE321_SOURCE='e90aef0868f8486b28def27e6cbccf0fcb5800fec74056fa358450e4c45b75f0'
BASE321_MANIFEST=None
LEARN_PENDING_322="SELECT 1 FROM learn_intent li WHERE li.account=? AND NOT EXISTS(SELECT 1 FROM professional_learn_uncertain u WHERE u.account=li.account AND u.fingerprint=li.fingerprint AND u.acknowledged>0) LIMIT 1"
QUEUE_ALLOWED_322=QUEUE_ALLOWED_319.replace("EXISTS(SELECT 1 FROM learn_intent li WHERE li.account=a.id)","EXISTS(SELECT 1 FROM learn_intent li WHERE li.account=a.id AND NOT EXISTS(SELECT 1 FROM professional_learn_uncertain u WHERE u.account=li.account AND u.fingerprint=li.fingerprint AND u.acknowledged>0))")
PENDING322=PENDING319.replace(QUEUE_ALLOWED_319,QUEUE_ALLOWED_322)

def patch_storage322(s,c):
    helper="""def learning_blocked_v322(c,aid):
    return bool(c.execute("""+repr(LEARN_PENDING_322)+""",(aid,)).fetchone() or c.execute('SELECT 1 FROM professional_learn_uncertain WHERE account=? AND acknowledged<=0 LIMIT 1',(aid,)).fetchone())
"""
    s=inject320(s,c,'move_blocked',helper)
    def patch(b,i):
        a=next(x.strip() for x in b.splitlines() if x.strip().startswith('return bool('))
        return line(b,a,a+' or '+c+'learning_blocked_v322(c, aid)')
    s=edit(s,'move_blocked',patch)
    def indexes(b,i):
        a=c+'batch_init_v318()'
        return line(b,a,a+"\nwith "+c+"db() as c:\n    c.execute('CREATE INDEX IF NOT EXISTS mg_learn_pending_account_v322 ON learn_intent(account,fingerprint)')\n    c.execute('CREATE INDEX IF NOT EXISTS mg_recovery_replacement_v322 ON recovery_v319(replacement)')")
    return edit(s,'init',indexes)

def patch_training322(s,c):
    def uncertain(b,i):
        return once(b,"c.execute('SELECT 1 FROM learn_intent WHERE account=? LIMIT 1', (aid,)).fetchone()",c+"learning_blocked_v322(c, aid)")
    s=edit(s,'batch_uncertain_v318',uncertain)
    s=once(s,'QUEUE_ALLOWED_V319 = '+repr(QUEUE_ALLOWED_319),'QUEUE_ALLOWED_V319 = '+repr(QUEUE_ALLOWED_322))
    s=once(s,'MANUAL_PENDING_V318 = '+repr(PENDING319),'MANUAL_PENDING_V318 = '+repr(PENDING322))
    s=edit(s,'manual_step_one_v318',lambda b,i:once(b,PENDING319+' ORDER BY id LIMIT 50',PENDING322+' ORDER BY id LIMIT 50'))
    def payload(b,i):
        a="p = "+c+"json.loads(row['payload'])"
        return line(b,a,a+"\nkey322, p = "+c+"recovery_key_v319(row)\nallowed322 = {'quarantine': ('restore','restore-ham','learn-spam','learn-ham','move-spam','report-spam'), 'training': ('learn-spam','learn-ham','report-spam','retry'), 'retry': ('retry',)}\nif not isinstance(p,dict) or p.get('action') not in allowed322.get(row['kind'],()):\n    raise ValueError('Azione non valida')")
    s=edit(s,'manual_step_one_v318',payload)
    def recover(b,i):
        a='if '+c+'queue_blocked_v319(c,aid):continue'
        return line(b,a,a+"\nif c.execute('SELECT 1 FROM learn_intent WHERE account=? AND folder=? AND validity=? AND uid=? LIMIT 1',k).fetchone() or c.execute('SELECT 1 FROM professional_learn_uncertain WHERE account=? AND folder=? AND validity=? AND uid=? LIMIT 1',k).fetchone():continue")
    s=edit(s,'recovery_plan_v319',recover)
    def history(b,i):
        old="DELETE FROM manual_tasks WHERE state IN ('Completato','Annullato') AND id NOT IN (SELECT id FROM manual_tasks WHERE state IN ('Completato','Annullato') ORDER BY id DESC LIMIT 500)"
        new=old+" AND NOT EXISTS(SELECT 1 FROM recovery_v319 r WHERE r.replacement=manual_tasks.id OR r.original=manual_tasks.id)"
        return once(b,old,new)
    s=edit(s,'manual_enqueue',history)
    def legacy(b,i):
        old='INSERT OR IGNORE INTO legacy_review_v320 VALUES(?,?,?,?,?,?)'
        new="INSERT INTO legacy_review_v320 VALUES(?,?,?,?,?,?) ON CONFLICT(id) DO UPDATE SET account=excluded.account,folder=excluded.folder,validity=excluded.validity,uid=excluded.uid,reviewed=excluded.reviewed WHERE legacy_review_v320.account!=excluded.account OR legacy_review_v320.folder!=excluded.folder OR legacy_review_v320.validity!=excluded.validity OR legacy_review_v320.uid!=excluded.uid"
        return once(b,old,new)
    return edit(s,'legacy_review_many_v321',legacy)
def patch_scheduler322(s,c):
    return edit(s,'worker',lambda b,i:once(b,PENDING319.replace('SELECT *','SELECT kind,payload',1)+' ORDER BY id LIMIT 1',PENDING322.replace('SELECT *','SELECT kind,payload',1)+' ORDER BY id LIMIT 1'))
def patch_pool322(s,c):
    old="bool(db317.execute('SELECT 1 FROM learn_intent WHERE account=? LIMIT 1', (restore_before['id'],)).fetchone()) or bool(db317.execute('SELECT 1 FROM professional_learn_uncertain WHERE account=? LIMIT 1', (restore_before['id'],)).fetchone())"
    return once(s,old,c+"learning_blocked_v322(db317, restore_before['id'])")
def patch_policy322(s,c):
    def policy(b,i):
        a="signals = set(details.get('signals', []))"
        b=line(b,a,"if not isinstance(details.get('signals', []),(list,tuple,set)) or not isinstance(details.get('symbols', []),(list,tuple,set)) or any(not isinstance(x,str) for x in details.get('signals', [])) or any(not isinstance(x,str) for x in details.get('symbols', [])):\n    return (False, 'Analisi non confermata')\n"+a)
        a="if policy['require_av'] and details.get('antivirus') != 'clean':"
        return line(b,a,"if 'INCOMPLETE' in signals:\n    return (False, 'Analisi locale incompleta: nessun MOVE automatico')\n"+a)
    return edit(s,'policy_decision',policy)
def patch_diag322(s,c):
    def page(b,i):
        b=once(b,"def diagnostics_page(live=False, page=1):","def diagnostics_page(live=False, page=1, message=''):")
        return once(b,"'Stato del servizio, motore e recupero errori.', body)","'Stato del servizio, motore e recupero errori.', body, message)")
    return edit(s,'diagnostics_page',page)
def patch_http322(s,c):
    s=edit(s,'valid_origin',lambda b,i:once(b,"if origin not in (None, 'null') and origin != expected:","if origin is not None and origin != expected:"))
    s=edit(s,'do_GET',lambda b,i:once(b,c+"diagnostics_page(q.get('live') == ['1'], "+c+"diagnostic_page_number(q))",c+"diagnostics_page(q.get('live') == ['1'], "+c+"diagnostic_page_number(q), s.pop('diagnostics_notice',''))"))
    return edit(s,'do_POST',lambda b,i:line(b,"result = "+c+"diagnostic_action(d)","result = "+c+"diagnostic_action(d)\nif d.get('action') != ['reconcile-move']:\n    s['diagnostics_notice'] = result or ''"))
def patch_accounts322(s,c):
    def mutate(b,i):
        a="if action in ('resume', 'rescan', 'activate', 'activate_history'):"
        return line(b,a,"if action in ('resume','rescan','activate','activate_history') and "+c+"queue_blocked_v319(c,i):\n    raise ValueError('Casella con operazioni incerte: completare Diagnostica prima di modificare lo stato')\n"+a)
    s=edit(s,'mutate',mutate)
    def credentials(b,i):
        a="c.execute(\"UPDATE accounts SET secret=?,active=0,enabled=1,rev=rev+1,status='Credenziali aggiornate: simulazione' WHERE id=?\", ("+c+"encrypt(secret), i))"
        return line(b,a,"blocked322="+c+"queue_blocked_v319(c,i)\nc.execute(\"UPDATE accounts SET secret=?,active=0,enabled=?,rev=rev+1,status=? WHERE id=?\", ("+c+"encrypt(secret),int(not blocked322),'Credenziali aggiornate: verifica necessaria, filtro in pausa' if blocked322 else 'Credenziali aggiornate: simulazione',i))")
    s=edit(s,'mutate',credentials)
    def folders(b,i):
        a="c.execute(\"UPDATE accounts SET enabled=1,active=0,rev=rev+1,status='Cartelle salvate · simulazione' WHERE id=?\", (aid,))"
        return line(b,a,"blocked322="+c+"queue_blocked_v319(c,aid)\nc.execute(\"UPDATE accounts SET enabled=?,active=0,rev=rev+1,status=? WHERE id=?\", (int(not blocked322),'Cartelle salvate: verifica necessaria, filtro in pausa' if blocked322 else 'Cartelle salvate · simulazione',aid))")
    return edit(s,'folders_save',folders)
def build_322(base,logic):
    global VERSION,BASE321_MANIFEST
    oldversion=VERSION
    VERSION='3.2.1'
    try:old_update,old_source,BASE321_MANIFEST=build_321(base,logic)
    finally:VERSION=oldversion
    req(sha(old_update)==BASE321_UPDATE and sha(old_source)==BASE321_SOURCE,'Base 3.2.1 non riproducibile')
    with zipfile.ZipFile(io.BytesIO(old_update)) as z:
        outer={n:z.read(n) for n in z.namelist()}
    with zipfile.ZipFile(io.BytesIO(outer['mailguard_modules316.zip'])) as z:
        mods={n:z.read(n).decode() for n in z.namelist()}
    main=outer['mailguard.py'].decode()
    c='_mg_context316.';prefix='mailguard_modules316/'
    for unit,fn in [('u02_storage.py',patch_storage322),('u19_training.py',patch_training322),('u11_scheduler.py',patch_scheduler322),('u16_imap_pool.py',patch_pool322),('u21_professional.py',patch_policy322),('u20_diagnostics.py',patch_diag322),('u15_http.py',patch_http322),('u13_accounts.py',patch_accounts322)]:
        mods[prefix+unit]=fn(mods[prefix+unit],c);main=fn(main,'')
    mods[prefix+'u01_runtime.py']=once(mods[prefix+'u01_runtime.py'],c+"VERSION = '3.2.1'",c+"VERSION = '3.2.2'")
    main=once(main,'VERSION = "3.2.1"','VERSION = "3.2.2"')
    main=once(main,"VERSION = '3.2.1'","VERSION = '3.2.2'")
    module_zip=stored_zip({k:v.encode() for k,v in mods.items()})
    main=once(main,BASE321_MANIFEST['sha256']['mailguard_modules316.zip'],sha(module_zip))
    compile(main,'mailguard.py','exec')
    for k,v in mods.items():compile(v,k,'exec')
    manifest={'format':'mailguard-ssh-runtime-v1','version':VERSION,'base':'3.1.6','sha256':{'mailguard.py':sha(main.encode()),'mailguard_modules316.zip':sha(module_zip)}}
    mb=(json.dumps(manifest,sort_keys=True,indent=2)+'\n').encode()
    runtime={'manifest.json':mb,'mailguard.py':main.encode(),'mailguard_modules316.zip':module_zip}
    source={'manifest.json':mb,'mailguard.py':main.encode(),**{k:v.encode() for k,v in mods.items()}}
    return stored_zip(runtime),stored_zip(source),manifest



BASE322_UPDATE='b8e2301c1b0fa83a3056e094798ed9acb97b85ddde3a10fcf73ea7aff4e02698'
BASE322_SOURCE='7bd151011e4b3fb06109cb6357b271e594141b1e8e399f5ef038537e6c2472bf'
BASE322_MANIFEST=None
def patch_protocol323(s,c):
    def patch(b,i):
        native=REFS_323.replace('C.',c)
        names=[n.name for n in ast.parse(native).body if isinstance(n,ast.FunctionDef)]
        if c:native+='\n'+'\n'.join(c+x+' = '+x for x in ['ABSENT_V323','STALE_V323']+names)+'\n'
        return textwrap.indent(native,' '*i)+'\n'+b
    return edit(s,'check_uid',patch)
def patch_training323(s,c):
    def train(b,i):
        b=line(b,c+'check_uid(meta, uid)',c+'checked_fetch_v323(client,meta,a,folder,validity,uid)')
        return line(b,c+'check_uid(parts, uid)',c+'checked_fetch_v323(client,parts,a,folder,validity,uid)')
    s=edit(s,'train_one',train)
    def step(b,i):
        a=next(x.strip() for x in b.splitlines() if x.strip().startswith('safe_messages.update('))
        return line(b,a,a+'\nsafe_messages.add('+c+'ABSENT_V323)')
    return edit(s,'manual_step_one_v318',step)
def patch_quarantine323(s,c):
    def action(b,i):
        b=line(b,c+"check_uid(meta, q['uid'])",c+"checked_fetch_v323(client,meta,a,q['folder'],q['validity'],q['uid'])")
        return line(b,c+"check_uid(parts, q['uid'])",c+"checked_fetch_v323(client,parts,a,q['folder'],q['validity'],q['uid'])")
    s=edit(s,'quarantine_action',action)
    s=edit(s,'move_selected_spam',lambda b,i:line(b,c+"check_uid(parts, q['uid'])",c+"checked_fetch_v323(client,parts,a,q['folder'],q['validity'],q['uid'])"))
    # Reappearance may be accepted only by the existing verified sampling path.
    def sample(b,i):
        a="c.execute('INSERT OR IGNORE INTO quarantine(account,folder,validity,uid,score,state) VALUES(?,?,?,?,?,?)', (account, folder, validity, uid, score, state))"
        return line(b,a,"if state in ('INBOX','Disponibile'):\n    c.execute(\"UPDATE quarantine SET state=?,score=? WHERE account=? AND folder=? AND validity=? AND uid=? AND state='Non presente (sincronizzato)'\",(state,score,account,folder,validity,uid))\n"+a)
    return edit(s,'remember_sample',sample)
def patch_storage323(s,c):
    a=c+'batch_init_v318()'
    return edit(s,'init',lambda b,i:line(b,a,a+'\nwith '+c+'db() as c:\n    '+c+'reference_init_v323(c)'))
def patch_scheduler323(s,c):
    a=c+"junk_sync_step(a['id'])"
    return edit(s,'account_round',lambda b,i:line(b,a,a+'\n'+c+"reference_periodic_v323(a['id'])"))
def patch_diag323(s,c):
    def ops(b,i):
        a="unknown_uid = c.execute(\"SELECT COUNT(*) FROM quarantine WHERE state='Ripristinato · UID non noto'\").fetchone()[0]"
        b=line(b,a,'unknown_total323, unknown_uid = '+c+'historical_unknown_v323(c)')
        a='recovery319 = '+c+'recovery_history_v319(c, rows)'
        b=line(b,a,a+'\nabsent323 = '+c+'absent_history_v323(c,rows)')
        b=once(b,"Ripristini precedenti con UID non noto: ","Ripristini con UID ignoto ancora da verificare: ")
        b=line(b,'if unknown_uid:',"if unknown_total323 and not unknown_uid:\n    body += '<p role=\"status\">Tutti i ripristini storici con UID ignoto sono stati verificati manualmente. Destinazione non certificata.</p>'\nif unknown_uid:")
        a="display319 = r['state']"
        b=line(b,a,a+"\nif r['id'] in absent323:\n    display319 = 'UID assente · storico'")
        return b
    s=edit(s,'operations_page',ops)
    s=edit(s,'diagnostic_action',lambda b,i:line(b,"if action == 'legacy-review-bulk':","if action == 'check-local-refs':\n    aid=int("+c+"field(d,'id',20))\n    if not 1<=aid<=2**63-1:raise ValueError('Casella non valida')\n    return "+c+"reference_sweep_v323(aid,True)\nif action == 'legacy-review-bulk':"))
    return edit(s,'diagnostics_page',lambda b,i:line(b,'body += '+c+'legacy_panel_v320(live)','body += '+c+'reference_panel_v323(live)\nbody += '+c+'legacy_panel_v320(live)'))
def build_323(base,logic):
    global VERSION,BASE322_MANIFEST
    oldversion=VERSION
    VERSION='3.2.2'
    try:old_update,old_source,BASE322_MANIFEST=build_322(base,logic)
    finally:VERSION=oldversion
    req(sha(old_update)==BASE322_UPDATE and sha(old_source)==BASE322_SOURCE,'Base 3.2.2 non riproducibile')
    with zipfile.ZipFile(io.BytesIO(old_update)) as z:
        outer={n:z.read(n) for n in z.namelist()}
    with zipfile.ZipFile(io.BytesIO(outer['mailguard_modules316.zip'])) as z:
        mods={n:z.read(n).decode() for n in z.namelist()}
    main=outer['mailguard.py'].decode()
    c='_mg_context316.';prefix='mailguard_modules316/'
    for unit,fn in [('u08_imap_protocol.py',patch_protocol323),('u19_training.py',patch_training323),('u17_quarantine.py',patch_quarantine323),('u02_storage.py',patch_storage323),('u11_scheduler.py',patch_scheduler323),('u20_diagnostics.py',patch_diag323)]:
        mods[prefix+unit]=fn(mods[prefix+unit],c);main=fn(main,'')
    mods[prefix+'u01_runtime.py']=once(mods[prefix+'u01_runtime.py'],c+"VERSION = '3.2.2'",c+"VERSION = '3.2.3'")
    main=once(main,'VERSION = "3.2.2"','VERSION = "3.2.3"')
    main=once(main,"VERSION = '3.2.2'","VERSION = '3.2.3'")
    module_zip=stored_zip({k:v.encode() for k,v in mods.items()})
    main=once(main,BASE322_MANIFEST['sha256']['mailguard_modules316.zip'],sha(module_zip))
    compile(main,'mailguard.py','exec')
    for k,v in mods.items():compile(v,k,'exec')
    manifest={'format':'mailguard-ssh-runtime-v1','version':VERSION,'base':'3.1.6','sha256':{'mailguard.py':sha(main.encode()),'mailguard_modules316.zip':sha(module_zip)}}
    mb=(json.dumps(manifest,sort_keys=True,indent=2)+'\n').encode()
    runtime={'manifest.json':mb,'mailguard.py':main.encode(),'mailguard_modules316.zip':module_zip}
    source={'manifest.json':mb,'mailguard.py':main.encode(),**{k:v.encode() for k,v in mods.items()}}
    return stored_zip(runtime),stored_zip(source),manifest

REFS_323 = "ABSENT_V323 = 'UID non presente nella cartella originale'\nSTALE_V323 = 'Non presente (sincronizzato)'\ndef reference_search_v323(client, validity, uids):\n    if not uids or len(uids)>50 or len(set(uids))!=len(uids) or any(type(uid) is not int or not 1<=uid<=4294967295 for uid in uids):\n        raise ValueError('Identita UID non valida')\n    if C.response_int(client,'UIDVALIDITY')!=validity:\n        raise ValueError('UIDVALIDITY cambiata')\n    data=C.ok(client.uid('SEARCH',None,'UID',','.join(map(str,uids))))\n    if len(data)!=1 or not isinstance(data[0],bytes) or len(data[0])>550:\n        raise ValueError('Risposta SEARCH non valida')\n    tokens=data[0].split()\n    if any(not C.re.fullmatch(rb'[1-9][0-9]{0,9}',x) for x in tokens):\n        raise ValueError('Risposta SEARCH non valida')\n    present=set(map(int,tokens))\n    if len(tokens)!=len(present) or not present.issubset(set(uids)):\n        raise ValueError('Risposta SEARCH non valida')\n    if C.response_int(client,'UIDVALIDITY')!=validity:\n        raise ValueError('UIDVALIDITY cambiata')\n    return present\n\ndef mark_absent_v323(c,a,folder,validity,uids):\n    fresh=c.execute('SELECT rev,host,username,auth,folder FROM accounts WHERE id=?',(a['id'],)).fetchone()\n    if not fresh or list(fresh)!=[a[k] for k in ('rev','host','username','auth','folder')] or C.queue_blocked_v319(c,a['id']):\n        return 0\n    count=0\n    for uid in uids:\n        if c.execute('SELECT 1 FROM learn_intent WHERE account=? AND folder=? AND validity=? AND uid=?',(a['id'],folder,validity,uid)).fetchone() or c.execute('SELECT 1 FROM professional_learn_uncertain WHERE account=? AND folder=? AND validity=? AND uid=?',(a['id'],folder,validity,uid)).fetchone():\n            continue\n        cur=c.execute(\"UPDATE quarantine SET state=? WHERE account=? AND folder=? AND validity=? AND uid=? AND state IN ('INBOX','Disponibile')\",(C.STALE_V323,a['id'],folder,validity,uid))\n        count+=cur.rowcount\n    if count:C.event(c,a['id'],None,None,'Riferimenti locali: '+str(count)+' UID assenti confermati via IMAP, nessuna modifica alla posta')\n    return count\n\ndef checked_fetch_v323(client,data,a,folder,validity,uid):\n    try:\n        C.check_uid(data,uid)\n    except ValueError:\n        # A malformed FETCH is not evidence that a message has disappeared.\n        # Only a successful exact UID SEARCH under unchanged UIDVALIDITY is.\n        if C.reference_search_v323(client,validity,[uid]):\n            raise\n        with C.db() as c:\n            c.execute('BEGIN IMMEDIATE')\n            C.mark_absent_v323(c,a,folder,validity,[uid])\n        raise ValueError(C.ABSENT_V323) from None\n\ndef reference_init_v323(c):\n    c.execute(\"CREATE TABLE IF NOT EXISTS reference_sweep_v323(account INTEGER PRIMARY KEY, rev INTEGER NOT NULL, cursor INTEGER NOT NULL, next_try INTEGER NOT NULL)\")\n    c.execute(\"DELETE FROM reference_sweep_v323 WHERE account NOT IN (SELECT id FROM accounts)\")\n\ndef reference_sweep_v323(aid, forced=False):\n    if C.maintenance() or (C.STATE/'update-request.json').exists() or not C.memory_available():\n        return 'Verifica rinviata: manutenzione o risorse insufficienti'\n    # A single read-only SELECT and bounded SEARCH per cycle. The account lease\n    # excludes concurrent local MOVE, training and scan operations.\n    with C.ACCOUNT_LEASES.hold(C.account_key(aid)):\n        with C.db() as c:\n            a=c.execute('SELECT * FROM accounts WHERE id=?',(aid,)).fetchone()\n            if not a or C.restricted_account(a) or C.queue_blocked_v319(c,aid):\n                return 'Casella non disponibile o con operazioni incerte'\n            if not forced and not a['enabled']:\n                return 'Casella in pausa'\n            now=int(C.time.time())\n            old=c.execute('SELECT rev,cursor,next_try FROM reference_sweep_v323 WHERE account=?',(aid,)).fetchone()\n            cursor=old['cursor'] if old and old['rev']==a['rev'] else 0\n            if not forced and old and old['next_try']>now:\n                return 'Verifica non ancora prevista'\n            rows=c.execute(\"SELECT id,folder,validity,uid FROM quarantine WHERE account=? AND id>? AND state IN ('INBOX','Disponibile') ORDER BY id LIMIT 50\",(aid,cursor)).fetchall()\n            if not rows and cursor:\n                cursor=0\n                rows=c.execute(\"SELECT id,folder,validity,uid FROM quarantine WHERE account=? AND state IN ('INBOX','Disponibile') ORDER BY id LIMIT 50\",(aid,)).fetchall()\n            # Reserve next attempt before remote access, including on failure.\n            c.execute('INSERT OR REPLACE INTO reference_sweep_v323 VALUES(?,?,?,?)',(aid,a['rev'],cursor,now+600))\n        if not rows:\n            return 'Nessun riferimento disponibile da controllare'\n        folder,validity=rows[0]['folder'],rows[0]['validity']\n        group=[]\n        for row in rows:\n            if row['folder']!=folder or row['validity']!=validity:break\n            group.append(row)\n        with C.mailbox(a) as client:\n            C.ok(client.select(C.quote(folder),readonly=True))\n            if C.response_int(client,'UIDVALIDITY')!=validity:\n                # A changed namespace is not proof of absence of a particular message.\n                present=None\n            else:\n                present=C.reference_search_v323(client,validity,[q['uid'] for q in group])\n        with C.db() as c:\n            c.execute('BEGIN IMMEDIATE')\n            fresh=c.execute('SELECT rev FROM accounts WHERE id=?',(aid,)).fetchone()\n            if not fresh or fresh[0]!=a['rev'] or C.queue_blocked_v319(c,aid) or C.maintenance():\n                return 'Configurazione cambiata: nessun riferimento modificato'\n            count=C.mark_absent_v323(c,a,folder,validity,[q['uid'] for q in group if q['uid'] not in present]) if present is not None else 0\n            c.execute('UPDATE reference_sweep_v323 SET cursor=? WHERE account=? AND rev=?',(group[-1]['id'],aid,a['rev']))\n        if present is None:return 'UIDVALIDITY cambiata: riferimenti conservati per verifica manuale'\n        return 'Riferimenti controllati: '+str(len(group))+'; UID assenti confermati: '+str(count)+'. Nessuna modifica alla posta.'\n\ndef reference_periodic_v323(aid):\n    try:C.reference_sweep_v323(aid)\n    except (C.AccountBusy,C.imaplib.IMAP4.error,OSError,RuntimeError,ValueError,C.sqlite3.Error) as exc:\n        C.LOG.info('Verifica riferimenti casella %s: %s',aid,type(exc).__name__)\n\ndef reference_panel_v323(live=False):\n    with C.db() as c:\n        rows=c.execute(\"SELECT a.id,a.label,COUNT(q.id) AS total FROM accounts a LEFT JOIN quarantine q ON q.account=a.id AND q.state IN ('INBOX','Disponibile') GROUP BY a.id ORDER BY a.id\").fetchall()\n        absent=c.execute('SELECT COUNT(*) FROM quarantine WHERE state=?',(C.STALE_V323,)).fetchone()[0]\n    body='<section><h2>Riferimenti IMAP locali</h2><p>Non presenti nella cartella originale: '+str(absent)+'. Lo storico viene conservato. Verifica automatica a gruppi di massimo 50 UID, ogni 10 minuti per casella attiva. Nessun MOVE o apprendimento.</p>'\n    if not live and rows:\n        body+='<form method=\"post\" action=\"/diagnostics\">'+C.csrf()+'<label>Casella<select name=\"id\">'\n        for a in rows:body+='<option value=\"'+str(a['id'])+'\">'+C.e(a['label'])+' · '+str(a['total'])+' riferimenti</option>'\n        body+='</select></label>'+C.btn('check-local-refs','Verifica prossimi riferimenti')+'</form><p class=\"muted\">Disponibile anche con filtro in pausa; ripetere per il gruppo successivo. Nessuna eliminazione di email.</p>'\n    return body+'</section>'\n\ndef historical_unknown_v323(c):\n    return tuple(c.execute(\"\"\"SELECT COUNT(*),COUNT(CASE WHEN NOT EXISTS(SELECT 1 FROM legacy_review_v320 r WHERE r.id=q.id AND r.account=q.account AND r.folder=q.folder AND r.validity=q.validity AND r.uid=q.uid) THEN 1 END) FROM quarantine q WHERE q.state='Ripristinato · UID non noto'\"\"\").fetchone())\n\ndef absent_history_v323(c,rows):\n    result={}\n    for r in rows:\n        if r['state']!='Da verificare' or not (r['result'] or '').startswith('Operazione non completata (UID FETCH incoerente)'):\n            continue\n        try:k,p=C.recovery_key_v319(r)\n        except (ValueError,TypeError,KeyError,IndexError):continue\n        if p.get('action') not in ('learn-spam','learn-ham'):continue\n        if c.execute('SELECT 1 FROM quarantine WHERE account=? AND folder=? AND validity=? AND uid=? AND state=?',(*k,C.STALE_V323)).fetchone():\n            result[r['id']]=True\n    return result\n"


BASE323_UPDATE='5f19450909e590f1c1a590ba9ce951ac745fc2c50306ad87546aa628db0d17c9'
BASE323_SOURCE='af46766acb0c8cf769a93c1a61ec24e639193f932586d03e87af9e42f8ddece4'
BASE323_MANIFEST=None

def patch_email324(s,c):
    s=inject320(s,c,'oauth_action',EMAIL_324)
    for name in ('oauth_action','wizard_address'):
        def patch(b,i):
            a=next(l.strip() for l in b.splitlines() if 'fullmatch' in l and 's@' in l)
            var="f['username']" if name=='oauth_action' else 'value'
            old=c+"re.fullmatch('[^\\s@]+@[^\\s@]+', "+var+")"
            # Exact source strings are obtained from the verified runtime.
            hit=re.search(r"(?:_mg_context316\.)?re\.fullmatch\('[^']*', (?:f\['username'\]|value)\)",a)
            req(hit is not None,'Contesto email non valido')
            return line(b,a,a[:hit.start()]+c+'valid_email_address_v324('+var+')'+a[hit.end():])
        s=edit(s,name,patch)
    return s

def patch_http324(s,c):
    native=REDIRECT_324.replace('C.',c)
    if c:native+='\n'+c+'safe_location_v324 = safe_location_v324\n'+c+'safe_session_cookie_v324 = safe_session_cookie_v324\n'
    a=next(l.strip() for l in s.splitlines() if l.strip().startswith('class Handler('))
    s=line(s,a,native+'\n'+a)
    def patch(b,i):
        return line(b,'self.send_response(code)',"if location is not None: location = "+c+"safe_location_v324(location)\nif cookie is not None: cookie = "+c+"safe_session_cookie_v324(cookie)\nself.send_response(code)")
    s=edit(s,'reply',patch)
    return once(s,"self.send_header('Location', location)","self.send_header('Location', "+c+"urllib.parse.quote(location, safe='/?=&%+'))")

def build_324(base,logic):
    global VERSION,BASE323_MANIFEST
    oldversion=VERSION
    VERSION='3.2.3'
    try:old_update,old_source,BASE323_MANIFEST=build_323(base,logic)
    finally:VERSION=oldversion
    req(sha(old_update)==BASE323_UPDATE and sha(old_source)==BASE323_SOURCE,'Base 3.2.3 non riproducibile')
    with zipfile.ZipFile(io.BytesIO(old_update)) as z:
        outer={n:z.read(n) for n in z.namelist()}
    with zipfile.ZipFile(io.BytesIO(outer['mailguard_modules316.zip'])) as z:
        mods={n:z.read(n).decode() for n in z.namelist()}
    main=outer['mailguard.py'].decode()
    c='_mg_context316.';prefix='mailguard_modules316/'
    for unit,fn in [('u18_oauth_wizard.py',patch_email324),('u15_http.py',patch_http324)]:
        mods[prefix+unit]=fn(mods[prefix+unit],c);main=fn(main,'')
    mods[prefix+'u01_runtime.py']=once(mods[prefix+'u01_runtime.py'],c+"VERSION = '3.2.3'",c+"VERSION = '3.2.4'")
    main=once(main,'VERSION = "3.2.3"','VERSION = "3.2.4"')
    main=once(main,"VERSION = '3.2.3'","VERSION = '3.2.4'")
    module_zip=stored_zip({k:v.encode() for k,v in mods.items()})
    main=once(main,BASE323_MANIFEST['sha256']['mailguard_modules316.zip'],sha(module_zip))
    compile(main,'mailguard.py','exec')
    for k,v in mods.items():compile(v,k,'exec')
    manifest={'format':'mailguard-ssh-runtime-v1','version':VERSION,'base':'3.1.6','sha256':{'mailguard.py':sha(main.encode()),'mailguard_modules316.zip':sha(module_zip)}}
    mb=(json.dumps(manifest,sort_keys=True,indent=2)+'\n').encode()
    runtime={'manifest.json':mb,'mailguard.py':main.encode(),'mailguard_modules316.zip':module_zip}
    source={'manifest.json':mb,'mailguard.py':main.encode(),**{k:v.encode() for k,v in mods.items()}}
    return stored_zip(runtime),stored_zip(source),manifest

EMAIL_324 = "def valid_email_address_v324(value):\n    # The original grammar accepts exactly one @, non-empty sides and no\n    # whitespace. Bound the total length and scan once; no backtracking.\n    return (isinstance(value,str) and 3<=len(value)<=254 and value.count('@')==1\n            and not value.startswith('@') and not value.endswith('@')\n            and not any(ch.isspace() or ord(ch)<32 or ord(ch)==127 for ch in value))\n"
REDIRECT_324 = "def safe_location_v324(value):\n    if not isinstance(value,str) or not 1<=len(value)<=2048 or not value.isascii():\n        raise ValueError('Destinazione HTTP non valida')\n    if any(ord(ch)<33 or ord(ch)==127 or ch in '\\\\#' for ch in value):\n        raise ValueError('Destinazione HTTP non valida')\n    path,sep,query=value.partition('?')\n    if path not in ('/','/folders','/optimization','/operations','/policies','/maintenance','/analyzer','/notifications','/antivirus','/diagnostics','/quarantine'):\n        raise ValueError('Destinazione HTTP non valida')\n    # Re-encode the query rather than putting raw request text in a header.\n    return path+('?' + C.urllib.parse.urlencode(C.urllib.parse.parse_qsl(query,keep_blank_values=True,max_num_fields=16)) if sep else '')\n\ndef safe_session_cookie_v324(value):\n    if not isinstance(value,str) or len(value)>256 or any(ch not in 'ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789-_' for ch in value):\n        raise ValueError('Cookie non valido')\n    return value\n"


BASE324_UPDATE='60cb80334b6df0540cc193e9bbf7e8a6552d99dadf8e6735308494b705ca897a'
BASE324_SOURCE='d91cde5049ff39a876c2ff8417863d1fc624eee6b73f2094d9651271ac52037a'
BASE324_MANIFEST=None

def patch_resources400(s,c):
    s=inject320(s,c,'resource_profile_v320',RESOURCE_400)
    def profile(b,i):
        a='workers,batch,prefetch='+c+'resource_limits_v320(available,total,pressure)'
        b=line(b,a,"cpu="+c+"psi_v400('cpu','some')\nio="+c+"psi_v400('io','full')\nworkers,batch,prefetch,reason="+c+"resource_limits_v400(available,total,pressure,cpu,io)")
        return once(b,"'prefetch':prefetch}","'prefetch':prefetch,'cpu_psi':cpu,'io_psi':io,'reason':reason}")
    return edit(s,'resource_profile_v320',profile)

def patch_diag400(s,c):
    def patch(b,i):
        a=next(l.strip() for l in b.splitlines() if "Profilo adattivo:" in l)
        return line(b,a,a+"\nbody += '<p>Coordinamento risorse host: '+ "+c+"e(profile320['reason'])+' · CPU PSI some avg10 '+('non disponibile' if profile320['cpu_psi'] is None else format(profile320['cpu_psi'],'.2f')+'%')+' · I/O PSI full avg10 '+('non disponibile' if profile320['io_psi'] is None else format(profile320['io_psi'],'.2f')+'%')+'. Non interrompe operazioni IMAP in corso e non modifica altri servizi.</p>'")
    return edit(s,'diagnostics_page',patch)

def build_400(base,logic):
    global VERSION,BASE324_MANIFEST
    oldversion=VERSION
    VERSION='3.2.4'
    try:old_update,old_source,BASE324_MANIFEST=build_324(base,logic)
    finally:VERSION=oldversion
    req(sha(old_update)==BASE324_UPDATE and sha(old_source)==BASE324_SOURCE,'Base 3.2.4 non riproducibile')
    with zipfile.ZipFile(io.BytesIO(old_update)) as z:
        outer={n:z.read(n) for n in z.namelist()}
    with zipfile.ZipFile(io.BytesIO(outer['mailguard_modules316.zip'])) as z:
        mods={n:z.read(n).decode() for n in z.namelist()}
    main=outer['mailguard.py'].decode()
    c='_mg_context316.';prefix='mailguard_modules316/'
    for unit,fn in [('u01_runtime.py',patch_resources400),('u20_diagnostics.py',patch_diag400)]:
        mods[prefix+unit]=fn(mods[prefix+unit],c);main=fn(main,'')
    mods[prefix+'u01_runtime.py']=once(mods[prefix+'u01_runtime.py'],c+"VERSION = '3.2.4'",c+"VERSION = '4.0.0'")
    main=once(main,'VERSION = "3.2.4"','VERSION = "4.0.0"')
    main=once(main,"VERSION = '3.2.4'","VERSION = '4.0.0'")
    module_zip=stored_zip({k:v.encode() for k,v in mods.items()})
    main=once(main,BASE324_MANIFEST['sha256']['mailguard_modules316.zip'],sha(module_zip))
    compile(main,'mailguard.py','exec')
    for k,v in mods.items():compile(v,k,'exec')
    manifest={'format':'mailguard-ssh-runtime-v1','version':VERSION,'base':'3.1.6','sha256':{'mailguard.py':sha(main.encode()),'mailguard_modules316.zip':sha(module_zip)}}
    mb=(json.dumps(manifest,sort_keys=True,indent=2)+'\n').encode()
    runtime={'manifest.json':mb,'mailguard.py':main.encode(),'mailguard_modules316.zip':module_zip}
    source={'manifest.json':mb,'mailguard.py':main.encode(),**{k:v.encode() for k,v in mods.items()}}
    return stored_zip(runtime),stored_zip(source),manifest

RESOURCE_400 = "def psi_v400(kind,mode):\n    if (kind,mode) not in (('cpu','some'),('io','full'),('memory','full')):\n        return None\n    try:\n        with (C.Path('/proc/pressure')/kind).open() as f:\n            data=f.read(4096)\n        row=next(l for l in data.splitlines() if l.startswith(mode+' '))\n        value=float(next(v[6:] for v in row.split() if v.startswith('avg10=')))\n        return value if C.math.isfinite(value) and 0<=value<=100 else None\n    except (OSError,ValueError,StopIteration):\n        return None\n\ndef resource_limits_v400(available,total,pressure,cpu,io):\n    workers,batch,prefetch=C.resource_limits_v320(available,total,pressure)\n    reasons=[]\n    if workers==0:reasons.append('RAM insufficiente')\n    elif available<524288 or pressure>=2:reasons.append('Pressione memoria')\n    elif total<=3145728:reasons.append('Profilo host leggero')\n    if cpu is not None and cpu>=25:\n        workers=min(workers,1);batch=min(batch,8);prefetch=False\n        reasons.append('Contesa CPU')\n    if io is not None and io>=5:\n        workers=min(workers,1);batch=min(batch,8);prefetch=False\n        reasons.append('Attesa I/O')\n    return workers,batch,prefetch,', '.join(reasons) or 'Risorse disponibili'\n"


BASE400_UPDATE='4f8198fa6821c6c93ab8427380b092f49b065a295ab850e22f30fddb88446267'
BASE400_SOURCE='4215e2a635761090e4a7931b1cf37ee1dd9ba2d705715704eafcdab71499e1a1'
BASE400_MANIFEST=None

def remove_resource_function401(s,c,name):
    s=edit(s,name,lambda b,i:'')
    if c:s=line(s,c+name+' = '+name,'')
    return s

def patch_runtime401(s,c):
    for name in ('resource_profile_v320','resource_limits_v320','resource_limits_v400','psi_v400'):
        s=remove_resource_function401(s,c,name)
    s=line(s,c+'MAX_BATCH = 64',c+'MAX_BATCH = 24')
    s=line(s,c+'ACCOUNT_WORKERS = 4',c+'ACCOUNT_WORKERS = 2')
    return edit(s,'batch_limit',lambda b,i:line(b,'return min('+c+'MAX_BATCH, '+c+"resource_profile_v320()['batch'])",'return '+c+'MAX_BATCH'))

def patch_memory401(s,c):
    def patch(b,i):
        native="""def memory_available():
    # Binary emergency admission guard only. No variable worker count, batch
    # size, cache size or prefetch policy based on resource pressure.
    if C.available_kib()<131072:
        return False
    used,limit=C.cgroup_usage()
    return limit is None or (used is not None and limit-used>=128*1024*1024)
"""
        return textwrap.indent(native.replace('C.',c),' '*i)
    return edit(s,'memory_available',patch)

def patch_scheduler401(s,c):
    s=line(s,c+'IDLE_WORKERS = 4',c+'IDLE_WORKERS = 2')
    s=edit(s,'dispatch_due',lambda b,i:line(b,'slots = max(0, min('+c+'ACCOUNT_WORKERS, '+c+"resource_profile_v320()['workers']) - len(pending))",'slots = max(0, '+c+'ACCOUNT_WORKERS - len(pending))'))
    return edit(s,'idle_schedule',lambda b,i:line(b,'if len(pending) >= min('+c+'IDLE_WORKERS, '+c+"resource_profile_v320()['workers']):",'if len(pending) >= '+c+'IDLE_WORKERS:'))

def patch_cache401(s,c):
    s=edit(s,'evaluate_message',lambda b,i:once(b,'while len('+c+'SCORE_CACHE) > (1024 if '+c+'available_kib() >= 524288 else 128):','while len('+c+'SCORE_CACHE) > 128:'))
    def cleanup(b,i):
        lines=b.splitlines(keepends=True)
        hits=[j for j,l in enumerate(lines) if l.strip()=='if '+c+'available_kib()<524288:']
        req(len(hits)==1,'Contesto cache dinamica')
        j=hits[0];pad=' '*(i+4)
        req(all(not l.strip() or l.startswith(pad+'    ') for l in lines[j+1:]),'Contesto cache finale')
        return ''.join(lines[:j]+[l[4:] if l.strip() else l for l in lines[j+1:]])
    return edit(s,'cache_maintenance',cleanup)

def patch_av401(s,c):
    def patch(b,i):
        old='if not '+c+"resource_profile_v320()['prefetch']:"
        lines=b.splitlines(keepends=True)
        indexes=[j for j,l in enumerate(lines) if l.strip()==old]
        req(len(indexes)==1,'Contesto prefetch AV')
        j=indexes[0]
        req(lines[j+1].strip()=='return ({},None)','Contesto prefetch AV non valido')
        del lines[j:j+2]
        return ''.join(lines)
    return edit(s,'prepare_av_batch',patch)

def patch_inbox401(s,c):
    a="if not item and (not prefetched) and (not av_retry) and batch_fetch_supported and ("+c+"av_mode() != 'light')"
    return line(s,a+" and "+c+"resource_profile_v320()['prefetch']:",a+':')

def patch_diag401(s,c):
    def patch(b,i):
        lines=b.splitlines(keepends=True)
        kept=[l for l in lines if not (l.strip().startswith('profile320=') or "Profilo adattivo:" in l or "Coordinamento risorse host:" in l)]
        req(len(lines)-len(kept)==3,'Contesto diagnostica risorse')
        b=''.join(kept)
        a=next(l.strip() for l in b.splitlines() if 'Recovery automatico connessioni' in l)
        return line(b,a,"body += '<p>Configurazione fissa: 2 worker di scansione, 2 slot IDLE, lotti fino a 24 UID, cache in memoria di 128 voci. Prefetch soggetto ai limiti di dimensione e sicurezza preesistenti. Solo protezione di emergenza RAM a 128 MiB; nessuna regolazione automatica da CPU, swap, PSI o I/O.</p>'\n"+a)
    return edit(s,'diagnostics_page',patch)

def build_401(base,logic):
    global VERSION,BASE400_MANIFEST
    oldversion=VERSION
    VERSION='4.0.0'
    try:old_update,old_source,BASE400_MANIFEST=build_400(base,logic)
    finally:VERSION=oldversion
    req(sha(old_update)==BASE400_UPDATE and sha(old_source)==BASE400_SOURCE,'Base 4.0.0 non riproducibile')
    with zipfile.ZipFile(io.BytesIO(old_update)) as z:
        outer={n:z.read(n) for n in z.namelist()}
    with zipfile.ZipFile(io.BytesIO(outer['mailguard_modules316.zip'])) as z:
        mods={n:z.read(n).decode() for n in z.namelist()}
    main=outer['mailguard.py'].decode()
    c='_mg_context316.';prefix='mailguard_modules316/'
    for unit,fn in [('u01_runtime.py',patch_runtime401),('u04_local_rules.py',patch_cache401),('u05_antivirus.py',patch_av401),('u09_scan_inbox.py',patch_inbox401),('u10_scan_extra.py',patch_memory401),('u11_scheduler.py',patch_scheduler401),('u20_diagnostics.py',patch_diag401)]:
        mods[prefix+unit]=fn(mods[prefix+unit],c);main=fn(main,'')
    mods[prefix+'u01_runtime.py']=once(mods[prefix+'u01_runtime.py'],c+"VERSION = '4.0.0'",c+"VERSION = '4.0.1'")
    main=once(main,'VERSION = "4.0.0"','VERSION = "4.0.1"')
    main=once(main,"VERSION = '4.0.0'","VERSION = '4.0.1'")
    module_zip=stored_zip({k:v.encode() for k,v in mods.items()})
    main=once(main,BASE400_MANIFEST['sha256']['mailguard_modules316.zip'],sha(module_zip))
    for k,v in [('mailguard.py',main),*mods.items()]:
        tree=ast.parse(v)
        compile(v,k,'exec')
        for n in ast.walk(tree):
            req(not (isinstance(n,(ast.Name,ast.Attribute,ast.FunctionDef)) and (getattr(n,'id',getattr(n,'attr',getattr(n,'name',''))) in ('resource_profile_v320','resource_limits_v320','resource_limits_v400','psi_v400'))),'Regolazione adattiva residua: '+k)
    manifest={'format':'mailguard-ssh-runtime-v1','version':VERSION,'base':'3.1.6','sha256':{'mailguard.py':sha(main.encode()),'mailguard_modules316.zip':sha(module_zip)}}
    mb=(json.dumps(manifest,sort_keys=True,indent=2)+'\n').encode()
    runtime={'manifest.json':mb,'mailguard.py':main.encode(),'mailguard_modules316.zip':module_zip}
    source={'manifest.json':mb,'mailguard.py':main.encode(),**{k:v.encode() for k,v in mods.items()}}
    return stored_zip(runtime),stored_zip(source),manifest

def main():
    global EXPECTED, PACKAGE_SHA
    parser=argparse.ArgumentParser()
    group=parser.add_mutually_exclusive_group(required=True)
    group.add_argument('--verify-only',action='store_true')
    group.add_argument('--build-only',action='store_true')
    group.add_argument('--apply',action='store_true')
    parser.add_argument('--base-package',type=Path)
    parser.add_argument('--package',type=Path,help='Optional prebuilt 4.0.1 ZIP; must equal reproducible build')
    parser.add_argument('--out',type=Path)
    args=parser.parse_args()
    require(not args.build_only or args.out is not None,'--build-only richiede --out')
    with tempfile.TemporaryDirectory(prefix='mailguard-318-') as td:
        work=Path(td)
        base=args.base_package
        if base is None:
            base=work/'base317.zip'
            cmd('curl','--proto','=https','--tlsv1.2','-fLsS','--retry','3','--max-time','90',BASE_URL,'-o',str(base),timeout=300)
        require(base.stat().st_size<2*1024*1024,'Dimensione base non valida')
        update,source,EXPECTED=build_401(base.read_bytes(),LOGIC_318)
        PACKAGE_SHA=sha(update)
        require(PACKAGE_SHA=='820dc40796f2a4a937ac759fce8a8d19138c0b03cc12d9896b355684f984c316' and sha(source)=='6560bb3c9e54ec64ac6af70ae5e8c0c358a626d1842024a058a05c19a1d905f3','Build diversa dai pacchetti collaudati: aggiornamento rifiutato')
        package=work/'update318.zip'
        package.write_bytes(update)
        if args.package:
            require(args.package.stat().st_size<2*1024*1024 and sha(args.package.read_bytes())==PACKAGE_SHA,'ZIP fornito diverso dalla build verificata')
        payload=verify(package,work)
        say('SHA-256 aggiornamento:',PACKAGE_SHA)
        say('SHA-256 sorgenti:',sha(source))
        if args.out:
            args.out.mkdir(parents=True,exist_ok=True)
            un='MailGuard_Rspamd_4.0.1_UPDATE_SSH.zip';sn='MailGuard_Rspamd_4.0.1_SOURCE.zip'
            (args.out/un).write_bytes(update);(args.out/sn).write_bytes(source)
            (args.out/'SHA256SUMS.txt').write_text(PACKAGE_SHA+'  '+un+'\n'+sha(source)+'  '+sn+'\n')
        if args.apply:apply(payload)
        else:say('Verifica conclusa: nessuna modifica al sistema.')
def interrupted(signum,frame):raise KeyboardInterrupt
if __name__=='__main__':
    os.umask(0o077)
    signal.signal(signal.SIGTERM,interrupted)
    try:main()
    except KeyboardInterrupt:raise SystemExit('Interrotto.')
    except Exception as exc:raise SystemExit('ERRORE: '+type(exc).__name__+': '+str(exc))
