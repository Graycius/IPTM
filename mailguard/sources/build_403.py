#!/usr/bin/env python3
"""Reproducible hardening of the exact 4.0.2 runtime; monolithic and modular."""
import argparse, ast, hashlib, io, json, textwrap, zipfile
from pathlib import Path
BASE_SHA='5dcee5cbdc85e3c0f41dbf0abc490efcc596a3eaab7fadafe2632601f093dc82'
VERSION='4.0.3'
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
def patch_protocol(s,c):
    def response(b,i):
        b=line(b,'typ, data = client.response(key)',f"""if key == 'UIDVALIDITY' and isinstance(client, {c}imaplib.IMAP4):
    # imaplib.response() removes the entry; SELECT clears the map.
    if client.state != 'SELECTED':
        raise ValueError('Cartella IMAP non selezionata')
    data = client.untagged_responses.get('UIDVALIDITY')
else:
    _, data = client.response(key)""")
        return line(b,'if n < 1:',"if not 1 <= n <= 4294967295 or any(not isinstance(x,bytes) or x != data[0] for x in data):")
    s=edit(s,'response_int',response)
    # Reject long/malformed integers before conversion, including hostile IMAP servers.
    s=edit(s,'response_int',lambda b,i:once(b,"fullmatch(b'[0-9]+'","fullmatch(b'[0-9]{1,10}'"))
    return s
def patch_policy(s,c):
    def decision(b,i):
        a="if protected:\n"+' '*(i+8)+"return (False, 'Falso positivo protetto')"
        b=once(b,a,"# A restored false positive never overrides an authorized confirmed malware action.")
        anchor="if 'INCOMPLETE' in signals:"
        b=line(b,anchor,"if protected:\n    # Keep the existing protection for ordinary spam; explicit phishing policy may override it.\n    phishing = any(k.startswith('PHISHING') for k in symbols) or ('HTML_PASSWORD' in signals and bool(signals & {'LINK_MISMATCH','LOOKALIKE_PROTECTED','DECEPTIVE_SUBDOMAIN','QR_RISK'}))\n    if not ('INCOMPLETE' not in signals and policy['phishing'] is not None and phishing and score >= float(policy['phishing']) and (not policy['require_av'] or details.get('antivirus') == 'clean')):\n        return (False, 'Falso positivo protetto')\n"+anchor)
        return b
    return edit(s,'policy_decision',decision)
ACCOUNT_EXPR="CASE WHEN json_valid(payload) THEN CASE WHEN kind='quarantine' THEN json_extract(payload,'$.identity[1]') ELSE json_extract(payload,'$.account') END END"
def patch_storage(s,c):
    def init(b,i):
        a=next(l.strip() for l in b.splitlines() if 'CREATE INDEX IF NOT EXISTS mg_recovery_replacement_v322' in l)
        return line(b,a,a+'\n'+f'c.execute({("CREATE INDEX IF NOT EXISTS mg_pending_account_v403 ON manual_tasks("+ACCOUNT_EXPR+",state,id) WHERE state IN ('In attesa','In corso')")!r})')
    return edit(s,'init',init)
def patch_training(s,c):
    def search(b,i):
        # Literal UTF-8 search: one literal per command. UTF8=ACCEPT requires no CHARSET.
        a=f"raw={c}ok(client.uid('SEARCH','CHARSET','UTF-8','OR','FROM',encoded,'SUBJECT',encoded))"
        b=line(b,a,f"""if getattr(client,'utf8_enabled',False):
    raw={c}ok(client.uid('SEARCH',None,'OR','FROM',encoded,'SUBJECT',encoded))
else:
    merged=set()
    for field403 in ('FROM','SUBJECT'):
        client.literal=query.encode('utf-8')
        try:
            part403={c}ok(client.uid('SEARCH','CHARSET','UTF-8',field403))
        finally:
            client.literal=None
        if len(part403)!=1 or not isinstance(part403[0],bytes) or len(part403[0])>600000:
            raise ValueError('Risposta SEARCH oltre limite')
        tokens403=part403[0].split()
        if len(tokens403)>50000 or any(not {c}re.fullmatch(rb'[1-9][0-9]{{0,9}}',x) or int(x)>4294967295 for x in tokens403) or len(set(tokens403))!=len(tokens403):
            raise ValueError('Risposta SEARCH non valida')
        merged.update(tokens403)
        if len(merged)>50000:
            raise ValueError('Troppi risultati: restringi la ricerca')
    raw=[b' '.join(merged)]""")
        a="return len(uids),validity,sorted(result,key=lambda r:r[1],reverse=True)"
        return line(b,a,f"if {c}response_int(client,'UIDVALIDITY')!=validity:\n    raise ValueError('UIDVALIDITY cambiata')\n"+a)
    s=edit(s,'junk_search_headers_v402',search)
    def pending(b,i):
        b=once(b,'def manual_pending(c):','def manual_pending(c, aid=None):')
        a=next(l.strip() for l in b.splitlines() if l.strip().startswith('for r in c.execute('))
        q="SELECT batch,kind,payload,state FROM manual_tasks WHERE state IN ('In attesa','In corso')"
        return line(b,a,f"query={q!r}\nargs=()\nif aid is not None:\n    query += {(' AND '+ACCOUNT_EXPR+'=?')!r}\n    args=(aid,)\nfor r in c.execute(query+' ORDER BY id',args):")
    s=edit(s,'manual_pending',pending)
    def rules(b,i):
        b=once(b,f"{c}manual_pending(c)",f"{c}manual_pending(c,a['id'])")
        # Prevent duplicate/no-op edits from resetting the inbox lanes or invalidating tasks.
        b=line(b,"remove = action.startswith('junk-un')","remove = action.startswith('junk-un')\nbefore = c.total_changes")
        a=f"{c}policy_update(c, a, True)"
        return line(b,a,f"if c.total_changes != before:\n    {c}policy_update(c, a, True)")
    s=edit(s,'junk_rules_v402',rules)
    def enqueue(b,i):
        a=f'pending = {c}manual_pending(c)'
        b=line(b,a,f"accounts403={{{c}manual_identity(kind,item)[0] for item in items}}\npending = {c}manual_pending(c,next(iter(accounts403)) if len(accounts403)==1 else None)\nif len(pending)>5000:\n    raise ValueError('Coda manuale troppo grande: completa le operazioni in attesa')")
        a="if kind == 'quarantine':"
        return line(b,a,"if kind != 'quarantine' and item.get('rev') != a['rev']:\n    raise ValueError('Casella modificata: riapri la pagina')\n"+a)
    s=edit(s,'manual_enqueue',enqueue)
    def submit(b,i):
        a=f"ids = {c}selected_items(d, f['visible'])"
        b=line(b,a,f"""allowed=list(f['visible'])
if action == 'junk-restore-ham':
    allowed=[uid for uid in allowed if uid in f['uids']]
elif action == 'junk-trash':
    allowed=[uid for uid in allowed if uid in f.get('trash_uids', [])]
elif action == 'junk-spam-black':
    allowed=[uid for uid in allowed if uid in f['uids'] or uid in f.get('spam_uids',[])]
elif action == 'junk-restore-white':
    allowed=[uid for uid in allowed if uid in f['uids'] or uid in f.get('ham_uids',[])]
ids = {c}selected_items(d, allowed)""")
        # No downgrade to a different classification in an action explicitly requesting ham.
        b=line(b,"operation=('restore-ham' if trained is None and uid in f['uids'] else 'restore') if want_ham else 'learn-spam'",
            "if want_ham and trained == 'spam':\n    raise ValueError('Messaggio già classificato spam: usa Solo ripristino e verifica Bayes')\noperation=('restore-ham' if trained is None and uid in f['uids'] else 'restore') if want_ham else 'learn-spam'")
        # Register and enqueue in the same transaction for every operation, not just combined.
        old=f"stats = {{}}\n{' '*(i+8)}batch = {c}manual_enqueue('training' if action == 'junk-trash' else 'quarantine', items, stats)"
        # insertion before exiting the database context, after list branch (returns).
        a="if combined:"
        # select the final occurrence, since there is an earlier combined branch
        ls=b.splitlines(keepends=True); hits=[j for j,l in enumerate(ls) if l.strip()==a]
        require(len(hits)==2,'Contesto combined')
        j=hits[-1]; p=ls[j][:len(ls[j])-len(ls[j].lstrip())]
        ls[j]=p+"    if not combined:\n"+p+"        stats={}\n"+p+f"        batch={c}manual_enqueue('training' if action == 'junk-trash' else 'quarantine', items, stats,connection=c)\n"+ls[j]
        b=''.join(ls)
        b=once(b,old,f"{c}WAKE.set()")
        return b
    s=edit(s,'junk_submit_v402',submit)
    def trash(b,i):
        b=line(b,f'with {c}LOCK:',f'with {c}ACCOUNT_LEASES.hold({c}account_key(aid)):')
        ls=b.splitlines(keepends=True); hits=[j for j,l in enumerate(ls) if l.strip()=="c.execute('BEGIN IMMEDIATE')"]
        require(len(hits)==2,'Contesto trash')
        start=hits[0]-1; require(ls[start].strip()==f'with {c}db() as c:', 'Contesto lock')
        p=ls[start][:len(ls[start])-len(ls[start].lstrip())]
        # Only the durable intent, MOVE and its completion need the policy barrier.
        ls[start:]=[p+f'with {c}LOCK.shared():\n']+['    '+l if l.strip() else l for l in ls[start:]]
        b=''.join(ls)
        a="if not dest or dest[0] != tv or dest[1] < floor or "+c+"exact_uid_search(client, uid, uid, 1):"
        b=line(b,a,f"if {c}response_int(client,'UIDVALIDITY') != validity:\n    raise ValueError('UIDVALIDITY cambiata')\n"+a)
        return b
    s=edit(s,'junk_trash_v402',trash)
    def page(b,i):
        a="trained = {r[0]: r[1] for r in c.execute('SELECT uid,trained FROM quarantine WHERE account=? AND folder=? AND validity=? AND trained IS NOT NULL', (aid, folder, validity))}"
        b=line(b,a,"visible403=[r[1] for r in rows]\nmarks403=','.join('?' for _ in visible403) or 'NULL'\n"+a.replace("AND trained IS NOT NULL', (aid, folder, validity)","AND trained IS NOT NULL AND uid IN ('+marks403+')', (aid, folder, validity,*visible403)"))
        a="trained.update({r[0]: r[1] for r in c.execute('SELECT uid,classification FROM manual_learning WHERE account=? AND folder=? AND validity=?', (aid, folder, validity))})"
        b=line(b,a,a.replace("AND validity=?', (aid, folder, validity)","AND validity=? AND uid IN ('+marks403+')', (aid, folder, validity,*visible403)")+
            f"\nqueued403={{{'key[3]'} for key in {c}manual_pending(c,aid) if key[1]==folder and key[2]==validity}}\nlist403={{'trusted':set(),'blocked':set()}}\nfor rule403 in c.execute('SELECT kind,value FROM professional_lists WHERE account=? AND expires>?',(aid,int({c}time.time()))):\n    list403[rule403['kind']].add({c}decrypt(rule403['value']))")
        b=line(b,"enabled = not restricted and 0 < size <= "+c+"MAX_BYTES and (uid not in trained)","enabled = not restricted and 0 < size <= "+c+"MAX_BYTES and uid not in trained and uid not in queued403")
        a=next(l.strip() for l in b.splitlines() if l.strip().startswith("body += '<tr><td>'"))
        b=line(b,a,f"""state403 = 'In coda' if uid in queued403 else trained.get(uid, 'Da classificare' if enabled else 'Non addestrabile')
try:
    addresses403={c}getaddresses([sender])
    if len(addresses403)==1:
        addr403={c}normalized_sender(addresses403[0][1])
        dom403=addr403.rsplit('@',1)[-1]
        hits403={{kind for kind,values in list403.items() if addr403 in values or dom403 in values}}
        state403 += ' · ' + ('Blacklist' if 'blocked' in hits403 else 'Whitelist' if 'trusted' in hits403 else 'Nessuna regola')
except (ValueError,TypeError,UnicodeError):
    pass
"""+a.replace('(junk and not restricted)','(junk and not restricted and uid not in queued403)').replace("trained.get(uid, 'Da classificare' if enabled else 'Non addestrabile')","state403"))
        a="session['training_view']['q'] = search"
        b=line(b,a,a+f"\nsession['training_view']['visible'] = [r[1] for r in rows if r[1] not in queued403]\nsession['training_view']['trash_uids'] = [r[1] for r in rows if 0 < r[2] <= {c}MAX_BYTES and r[1] not in queued403]\nsession['training_view']['ham_uids'] = [uid for uid in visible403 if trained.get(uid)=='ham' and uid not in queued403]\nsession['training_view']['spam_uids'] = [uid for uid in visible403 if trained.get(uid)=='spam' and uid not in queued403]")
        # Replace long button clusters with a single native, keyboard-accessible selector.
        ls=b.splitlines(keepends=True)
        j=next(j for j,l in enumerate(ls) if l.strip()=="if eligible or (junk and not restricted and rows):")
        k=next(k for k in range(j,len(ls)) if ls[k].strip().startswith('def nav('))
        p=ls[j][:len(ls[j])-len(ls[j].lstrip())]
        new=f"""if eligible or (junk and not restricted and session['training_view']['visible']):
    actions403=[('learn-spam','Impara spam'),('learn-ham','Impara non spam')] if eligible else []
    if folder=='INBOX' and eligible:
        actions403.append(('report-spam','Segnala spam e sposta'))
    if junk:
        actions403 += [('junk-restore','Ripristina in INBOX'),('junk-restore-ham','Ripristina e addestra non spam'),('junk-restore-white','Ripristina + whitelist'),('junk-spam-black','Impara spam + blacklist'),('junk-white','Whitelist mittente'),('junk-black','Blacklist mittente'),('junk-unwhite','Rimuovi dalla whitelist'),('junk-unblack','Rimuovi dalla blacklist'),('junk-white-domain','Whitelist dominio'),('junk-black-domain','Blacklist dominio'),('junk-unwhite-domain','Rimuovi dominio whitelist'),('junk-unblack-domain','Rimuovi dominio blacklist'),('junk-trash','Sposta nel cestino')]
    body += '<label><input type="checkbox" name="all" value="1"> Tutti i messaggi compatibili di questa pagina (oppure seleziona singolarmente)</label><label>Azione<select name="action" required><option value="">Scegli un’azione</option>' + ''.join('<option value="'+{c}e(value)+'">'+{c}e(label)+'</option>' for value,label in actions403) + '</select></label><p class="muted">Il cestino non elimina definitivamente. Le regole valgono per la casella; la blacklist prevale sui conflitti di lista. Le operazioni già in coda sono escluse.</p><label><input type="checkbox" name="confirm" value="1" required> Confermo l’azione scelta</label><button type="submit">Applica ai selezionati</button>'
else:
    body += '<p>Nessun messaggio disponibile per questa operazione.</p>'

"""
        ls[j:k]=[textwrap.indent(new,p)]
        b=''.join(ls)
        ls=b.splitlines(keepends=True); j=next(j for j,l in enumerate(ls) if l.strip()=="if junk and not restricted and rows:")
        k=next(k for k in range(j,len(ls)) if ls[k].strip().startswith("body += '</form><div"))
        del ls[j:k]; return ''.join(ls)
    s=edit(s,'training_page',page)
    def worker(b,i):
        a=next(l.strip() for l in b.splitlines() if l.strip().startswith('safe_messages.add('))
        return line(b,a,a+"\nsafe_messages.update({'Cestino IMAP non identificabile in modo univoco','Cestino IMAP non valido','Messaggio troppo grande per spostamento verificabile','Evidenza MOVE non registrata','Cartella IMAP non selezionata'})")
    return edit(s,'manual_step_one_v318',worker)
def patch_http(s,c):
    return edit(s,'do_POST',lambda b,i:line(b,"if result402 == 'lists':","if result402 == 'lists' or view402.get('junk'):"))
def zip_bytes(entries):
    buf=io.BytesIO()
    with zipfile.ZipFile(buf,'w',compression=zipfile.ZIP_STORED) as z:
        for name,value in sorted(entries.items()):
            info=zipfile.ZipInfo(name,(2026,12,15,0,0,0));info.create_system=3;info.external_attr=0o100644<<16
            z.writestr(info,value)
    return buf.getvalue()
def build(base):
    require(sha(base)==BASE_SHA,'Base 4.0.2 non ufficiale')
    with zipfile.ZipFile(io.BytesIO(base)) as z:
        require(z.testzip() is None and set(z.namelist())=={'manifest.json','mailguard.py','mailguard_modules316.zip'},'ZIP non valido')
        outer={n:z.read(n) for n in z.namelist()}
    old=json.loads(outer['manifest.json'])
    require(old['version']=='4.0.2','Versione non valida')
    for key in ('mailguard.py','mailguard_modules316.zip'):
        require(sha(outer[key])==old['sha256'][key],'Hash interno non valido')
    with zipfile.ZipFile(io.BytesIO(outer['mailguard_modules316.zip'])) as z:
        require(z.testzip() is None,'CRC moduli')
        mods={n:z.read(n).decode() for n in z.namelist()}
    main=outer['mailguard.py'].decode()
    for unit,fn in [('u08_imap_protocol.py',patch_protocol),('u21_professional.py',patch_policy),('u02_storage.py',patch_storage),('u19_training.py',patch_training),('u15_http.py',patch_http)]:
        mods[PREFIX+unit]=fn(mods[PREFIX+unit],'_mg_context316.')
        main=fn(main,'')
    runtime=PREFIX+'u01_runtime.py'
    mods[runtime]=once(mods[runtime],"_mg_context316.VERSION = '4.0.2'","_mg_context316.VERSION = '4.0.3'")
    main=once(main,'VERSION = "4.0.2"','VERSION = "4.0.3"')
    main=once(main,"VERSION = '4.0.2'","VERSION = '4.0.3'")
    module_zip=zip_bytes({k:v.encode() for k,v in mods.items()})
    main=once(main,old['sha256']['mailguard_modules316.zip'],sha(module_zip))
    for k,v in [('mailguard.py',main),*mods.items()]: compile(v,k,'exec')
    manifest={'format':'mailguard-ssh-runtime-v1','version':VERSION,'base':'4.0.2','sha256':{'mailguard.py':sha(main.encode()),'mailguard_modules316.zip':sha(module_zip)}}
    mb=(json.dumps(manifest,sort_keys=True,indent=2)+'\n').encode()
    return zip_bytes({'manifest.json':mb,'mailguard.py':main.encode(),'mailguard_modules316.zip':module_zip}),zip_bytes({'manifest.json':mb,'mailguard.py':main.encode(),**{k:v.encode() for k,v in mods.items()}})
def main():
    p=argparse.ArgumentParser(description=__doc__);p.add_argument('--base-package',type=Path,required=True);p.add_argument('--out',type=Path,required=True);a=p.parse_args()
    require(a.base_package.stat().st_size<2*1024*1024,'Base troppo grande')
    u,s=build(a.base_package.read_bytes());a.out.mkdir(parents=True,exist_ok=True)
    for name,data in [('MailGuard_Rspamd_4.0.3_UPDATE_SSH.zip',u),('MailGuard_Rspamd_4.0.3_SOURCE.zip',s)]:
        (a.out/name).write_bytes(data);print(sha(data),name)
if __name__=='__main__':main()
