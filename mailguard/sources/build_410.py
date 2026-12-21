#!/usr/bin/env python3
"""Reproducible hardening of the exact 4.0.3 runtime; monolithic and modular."""
import argparse, ast, hashlib, io, json, textwrap, zipfile
from pathlib import Path
BASE_SHA='444e27cf0f7bf5bcb38e8e04c4870d4857e341e1159f95e6d35f9496d7b9f63d'
VERSION='4.1.0'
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
    def browse(b,i):
        a="return (total, validity, sorted(result, reverse=True))"
        return line(b,a,f"if {c}response_int(client,'UIDVALIDITY') != validity:\n    raise ValueError('UIDVALIDITY cambiata')\n"+a)
    # Browse is in training, not protocol. Bound total received literal bytes per command.
    def command(b,i):
        return line(b,'self._clear_budget()', 'self._clear_budget()\nself._received_literal_bytes410=0') if b.count('self._clear_budget()')==1 else b.replace('self._clear_budget()\n', 'self._clear_budget()\n'+' '*(i+4)+'self._received_literal_bytes410=0\n',1)
    s=edit(s,'_command',command)
    def read(b,i):
        return line(b,'return super().read(size)',f"""self._received_literal_bytes410=getattr(self,'_received_literal_bytes410',0)+size
if self._received_literal_bytes410 > 2*{c}MAX_BYTES+65536:
    raise ValueError('Risposta IMAP complessiva oltre limite')
return super().read(size)""")
    return edit(s,'read',read)
def patch_dashboard(s,c):
    def nav(b,i):
        b=once(b,"('/', 'Panoramica'), ('/professional', 'Professional'), ('/#accounts', 'Caselle'), ('/quarantine', 'Quarantena'), ('/training', 'Addestramento'), ('/activity', 'Attività'), ('/operations', 'Operazioni'), ('/diagnostics', 'Diagnostica')","('/', 'Panoramica'), ('/#accounts', 'Caselle'), ('/training', 'Spam e addestramento'), ('/quarantine', 'Quarantena'), ('/operations', 'Operazioni')")
        return once(b,"advanced = (('/policies',","advanced = (('/professional', 'Centro protezione'), ('/activity', 'Attività'), ('/diagnostics', 'Diagnostica'), ('/policies',")
    s=edit(s,'console_nav',nav)
    s=once(s,'SECURITY CENTER · ','Protezione posta · ')
    s=once(s,'Fino a quattro caselle elaborate contemporaneamente; scansioni Rspamd concorrenti, apprendimento del connettore esclusivo. Lotto di 64 messaggi, pausa 1 s se in arretrato. Il budget per cartella è 40 s tra messaggi; un comando già in corso può superarlo. Nessuna soglia minima di RAM imposta da MailGuard.','Due worker di scansione, due slot IDLE, lotti fino a 24 UID. Apprendimento Rspamd esclusivo. Protezione di emergenza RAM a 128 MiB; nessuna gestione adattiva delle risorse. Il budget per cartella è 40 s tra messaggi; un comando già in corso può superarlo.')
    s=once(s,'>Sfoglia e addestra</a>','>Apri Spam e addestramento</a>')
    s=once(s,'Gli altri si recuperano dal client di posta.','Per consultare tutta la cartella Spam del provider, usa Spam e addestramento.')
    return s
def patch_quarantine(s,c):
    s=once(s,"'Addestramento antispam': '/training'","'Addestramento antispam': '/training', 'Spam e addestramento': '/training'")
    def page(b,i):
        a=next(l.strip() for l in b.splitlines() if l.strip().startswith("return "+c+"console_page('Quarantena e ripristino'"))
        return line(b,a,a.replace("body, message","'<section><p>Questa pagina mostra il registro locale, non tutta la cartella remota. <a class=\"btn\" href=\"/training\">Apri Spam del provider</a></p></section>'+body, message") if "body, message" in a else a)
    return edit(s,'quarantine_page',page)
def patch_http(s,c):
    # Explicit same-origin route allowlist. No externally supplied paths.
    s=once(s,"'/analyzer','/notifications','/antivirus','/diagnostics','/quarantine')","'/analyzer','/notifications','/antivirus','/diagnostics','/quarantine','/training','/updates','/professional','/threats','/reports','/oauth','/security','/wizard','/activity')")
    def get(b,i):
        a=f"self.reply(200, {c}training_preview(s, {c}urllib.parse.parse_qs({c}urllib.parse.urlsplit(self.path).query, max_num_fields=1)))"
        b=line(b,a,a.replace('max_num_fields=1','max_num_fields=2'))
        a=f"self.reply(400, {c}console_page('Addestramento', 'Impossibile leggere la casella. Verifica IMAP, memoria e autorizzazioni.', '<p><a href=\"/training\">Riprova</a></p>'))"
        # Context-specific messages, whitelist only. No raw IMAP exception content.
        old="except Exception:\n"+' '*(i+12)+a
        new="except Exception as exc:\n"+' '*(i+12)+f"safe410 = {{'Cartella Spam configurata non disponibile: rileva nuovamente la cartella dalla Panoramica','Cartella non disponibile','Aggiornamento in corso','Risorse temporaneamente non disponibili, riprovare','UIDVALIDITY cambiata','Troppi risultati o UID non validi: restringi la ricerca','Risposta SEARCH oltre limite','Troppe cartelle IMAP visibili'}}\n"+' '*(i+12)+f"message410 = str(exc) if isinstance(exc,ValueError) and str(exc) in safe410 else 'Impossibile leggere la casella. Controlla IMAP, credenziali e memoria; riprova.'\n"+' '*(i+12)+f"self.reply(400, {c}console_page('Spam e addestramento', message410, '<p><a href=\"/training\">Scegli casella</a> · <a href=\"/#accounts\">Configurazione caselle</a></p>'))"
        return once(b,old,new)
    s=edit(s,'do_GET',get)
    def post(b,i):
        a=f"self.reply(200, {c}update_page('Richiesta acquisita. Il servizio si riavvierà dopo la verifica.'))"
        b=line(b,a,f"self.reply(200, {c}update_page('Richiesta acquisita. Controlla lo stato prima di ripetere l’azione.'))")
        a="if result402 == 'lists' or view402.get('junk'):"
        b=line(b,a,"if result402 == 'lists' or view402.get('junk'):")
        return b
    return edit(s,'do_POST',post)
def patch_professional(s,c):
    # Explicit blacklist must not be overridden by historical false-positive protection.
    def decision(b,i):
        a='if protected:'
        return line(b,a,"if 'EXPLICIT_BLOCK' in signals and 'INCOMPLETE' not in signals and (not policy['require_av'] or details.get('antivirus')=='clean'):\n    return (True,'Blacklist operativa')\n"+a)
    return edit(s,'policy_decision',decision)
def patch_training(s,c):
    def browse(b,i):
        a="return (total, validity, sorted(result, reverse=True))"
        return line(b,a,f"if {c}response_int(client,'UIDVALIDITY')!=validity:\n    raise ValueError('UIDVALIDITY cambiata')\n"+a)
    s=edit(s,'browse_headers',browse)
    def page(b,i):
        b=once(b,'SELECT id,label,username FROM accounts ORDER BY label,id','SELECT id,label,username,folder FROM accounts ORDER BY label,id')
        a="if not a:"
        # Initial page: one click to configured remote Spam or INBOX, no network until clicked.
        b=line(b,a,a+f"""
    body += '<div class="toolbar" aria-label="Accesso diretto alle cartelle">'
    for account410 in accounts:
        if account410['folder'] and account410['folder'].upper()!='INBOX':
            url410={c}urllib.parse.urlencode({{'id':account410['id'],'folder':account410['folder']}})
            body += '<a class="btn" href="/training?'+{c}e(url410)+'">Apri Spam del provider · '+{c}e(account410['label'])+'</a>'
        body += '<a class="btn secondary" href="/training?id='+str(account410['id'])+'&amp;folder=INBOX">INBOX · '+{c}e(account410['label'])+'</a>'
    body += '</div><p><a href="/quarantine">Registro quarantena locale</a> · <a href="/policies">Whitelist e blacklist</a></p>'""")
        a="folder = folder or (a['folder'] if a['folder'] in folders else 'INBOX')"
        b=line(b,a,"if not folder:\n    if not a['folder'] or a['folder'].upper()=='INBOX' or a['folder'] not in folders:\n        raise ValueError('Cartella Spam configurata non disponibile: rileva nuovamente la cartella dalla Panoramica')\n    folder=a['folder']\nif folder==a['folder'] and folder.upper()!='INBOX' and folder not in folders:\n    raise ValueError('Cartella Spam configurata non disponibile: rileva nuovamente la cartella dalla Panoramica')")
        a="junk = folder == a['folder'] and folder.upper() != 'INBOX'"
        b=line(b,a,a+f"\nbody += '<div class=\"toolbar\"><a class=\"btn\" href=\"/training?id='+str(aid)+'&amp;folder=INBOX\">INBOX</a> <a class=\"btn secondary\" href=\"/quarantine?account='+str(aid)+'\">Quarantena locale</a> <a href=\"/policies\">Liste e politiche</a></div>'")
        # Show accurate list status: operational link required; no false whitelist exemption claim.
        b=once(b,"SELECT kind,value FROM professional_lists WHERE account=? AND expires>?","SELECT p.kind,p.value FROM professional_lists p JOIN operational_lists o ON o.account=p.account AND o.rule=p.id WHERE p.account=? AND p.expires>?")
        b=once(b,"'Whitelist' if 'trusted' in hits403","'Whitelist registrata (autenticazione da verificare)' if 'trusted' in hits403")
        b=once(b,"trained.get(uid, 'Da classificare' if enabled else 'Non addestrabile')","{'spam':'Addestrato spam','ham':'Addestrato non spam'}.get(trained.get(uid),'Da classificare' if enabled else 'Non addestrabile')")
        # Separate preview identity from mutable session; include nonce, keep queued message preview disabled.
        b=once(b,"/training/preview?uid=' + str(uid) + '\">Anteprima testo</a>' if 0 < size <=",f"/training/preview?uid=' + str(uid) + '&amp;nonce=' + {c}e(nonce) + '\">Anteprima testo</a>' if uid not in queued403 and 0 < size <=")
        b=once(b,"aria-label=\"Seleziona UID ' + str(uid) + '\"","aria-label=\"Seleziona messaggio ' + "+c+"e((title or str(uid))[:120]) + '\"")
        # Native selector remains accessible. Only show actions applicable to >=1 message.
        a=next(l.strip() for l in b.splitlines() if l.strip().startswith("body += '<label><input type=\"checkbox\" name=\"all\""))
        b=line(b,a,"view410=session['training_view']\nif junk:\n    conditions410={'junk-restore-ham':bool(view410['uids']),'junk-restore-white':bool(view410['uids'] or view410['ham_uids']),'junk-spam-black':bool(view410['uids'] or view410['spam_uids']),'junk-trash':bool(view410['trash_uids'])}\n    actions403=[pair for pair in actions403 if conditions410.get(pair[0],True)]\n"+a.replace('Le operazioni già in coda sono escluse.','Le operazioni già in coda sono escluse. Le regole di dominio valgono per tutti i mittenti del dominio esatto. La whitelist è subordinata all’autenticazione e alla politica antivirus.').replace("Scegli un’azione","Scegli un’azione"))
        b=b.replace("class=\"scroll\" tabindex=\"0\" role=\"region\" aria-label=\"Dati tabellari scorrevoli\"><table>","class=\"scroll\" tabindex=\"0\" role=\"region\" aria-label=\"Messaggi della cartella\"><table class=\"qtable\">",1)
        return b.replace("'Addestramento antispam',","'Spam e addestramento',")
    s=edit(s,'training_page',page)
    def preview(b,i):
        a="if not f or f['expires'] < "+c+"time.monotonic() or uid not in f['visible']:"
        b=line(b,a,"if not f or f['expires'] < "+c+"time.monotonic() or uid not in f['visible'] or "+c+"field(query,'nonce',128)!=f['nonce']:")
        return b
    s=edit(s,'training_preview',preview)
    def selected(b,i):
        # All means compatible rows; individual incompatible selections fail closed.
        return line(b,"if d.get('all') == ['1']:","if d.get('all') == ['1']:")
    s=edit(s,'selected_items',selected)
    def enqueue(b,i):
        a="if len(pending)>5000:"
        b=line(b,a,"if c.execute(\"SELECT COUNT(*) FROM manual_tasks WHERE state IN ('In attesa','In corso')\").fetchone()[0]+len(items)>5000:")
        return b
    s=edit(s,'manual_enqueue',enqueue)
    def rules(b,i):
        a=next(l.strip() for l in b.splitlines() if l.strip().startswith("c.execute('INSERT INTO professional_lists"))
        return line(b,a,a.replace("DO UPDATE SET value=excluded.value,expires=excluded.expires","DO UPDATE SET value=excluded.value,expires=excluded.expires WHERE professional_lists.expires!=excluded.expires"))
    s=edit(s,'junk_rules_v402',rules)
    return s
def patch_updates(s,c):
    # Shared root-owned inventory for SSH and web. The web service never reads private backups.
    def page(b,i):
        new=f"""def update_page(message=''):
    body='<section><h2>Versione installata · '+{c}e({c}VERSION)+'</h2><p>Un solo inventario: ultime tre copie riconosciute. I backup ordinari dei dati sono separati. Il rollback non modifica il database corrente o la posta remota.</p>'
    try:
        index={c}UPDATE_ROOT/'backup-index-v410.json'
        st=index.lstat()
        if not {c}stat.S_ISREG(st.st_mode) or st.st_uid!=0 or st.st_mode&0o022 or not 1<=st.st_size<=16384:
            raise ValueError('Inventario non sicuro')
        data={c}json.loads(index.read_text())
        if not isinstance(data,dict) or data.get('version')!={c}VERSION or not isinstance(data.get('copies'),list) or len(data['copies'])>3:
            raise ValueError('Inventario non valido')
        body+='<p role="status">'+{c}e(str(data.get('status',''))[:300])+'</p><p>Spazio copie riconosciute: '+{c}e(round(int(data.get('bytes',0))/1048576,1))+' MiB.</p><table><thead><tr><th>Versione</th><th>Copia</th><th>Dimensione</th><th>Azione</th></tr></thead><tbody>'
        for row in data['copies']:
            ident=str(row['id'])
            if not {c}re.fullmatch(r'mailguard-pre-[0-9]{{3}}-[0-9]{{8}}-[0-9]{{6}}-[0-9]{{6}}',ident):
                raise ValueError('Identità copia non valida')
            body+='<tr><td>'+{c}e(row['version'])+'</td><td>'+{c}e(ident)+'</td><td>'+{c}e(round(int(row['bytes'])/1048576,1))+' MiB</td><td>'
            if row.get('rollback') is True:
                body+='<form method="post" action="/updates">'+{c}csrf()+'<input type="hidden" name="copy" value="'+{c}e(ident)+'"><label><input type="checkbox" name="confirm" value="1" required> Caselle in pausa, coda vuota; confermo</label><button name="action" value="rollback410">Ripristina</button></form>'
            else:body+='Non disponibile'
            body+='</td></tr>'
        body+='</tbody></table><p>Copie non riconosciute, conservate: '+{c}e(int(data.get('ignored',0)))+'.</p>'
        body+='<form method="post" action="/updates">'+{c}csrf()+'<label><input type="checkbox" name="confirm" value="1" required> Confermo la pulizia delle copie oltre le ultime tre</label><button name="action" value="prune410">Pulisci copie</button></form>'
        if data.get('staged') is True:
            body+='<form method="post" action="/updates">'+{c}csrf()+'<label><input type="checkbox" name="confirm" value="1" required> Confermo il pacchetto ufficiale predisposto da root</label><button name="action" value="install410">Installa aggiornamento predisposto</button></form>'
    except (OSError,ValueError,TypeError,KeyError,OverflowError):
        body+='<p class="warning">Inventario non disponibile. Da SSH esegui mailguard-backup lista per verificare il servizio.</p>'
    if ({c}STATE/'update-request.json').exists() or {c}maintenance():
        body+='<p role="status">Operazione in attesa o in corso. Ricarica la pagina dopo il completamento.</p>'
    body+='<p>Per i pacchetti completi offline usa INSTALLA.sh da SSH. Non vengono eseguiti ZIP arbitrari con privilegi root. <a href="/">Torna alla panoramica</a></p></section>'
    return {c}console_page('Aggiornamenti software','Aggiornamenti e copie di ripristino',body,message)
"""
        return textwrap.indent(new,' '*i)
    s=edit(s,'update_page',page)
    def enqueue(b,i):
        new=f"""def enqueue_update(d, package=None):
    if package is not None or set(d)-{{'csrf','action','copy','confirm'}} or d.get('confirm')!=['1']:
        raise ValueError('Usa un pacchetto ufficiale predisposto da root; conferma richiesta')
    action={c}field(d,'action',20)
    if action not in ('rollback410','prune410','install410'):
        raise ValueError('Azione non disponibile: usa INSTALLA.sh da SSH')
    request={{'action':action}}
    if action=='rollback410':
        ident={c}field(d,'copy',100)
        if not {c}re.fullmatch(r'mailguard-pre-[0-9]{{3}}-[0-9]{{8}}-[0-9]{{6}}-[0-9]{{6}}',ident):
            raise ValueError('Copia non valida')
        request['copy']=ident
    elif 'copy' in d:raise ValueError('Campo inatteso')
    with {c}AUTH_LOCK:
        target={c}STATE/'update-request.json'
        if {c}maintenance() or target.exists():
            raise ValueError('Operazione già in corso')
        fd,name={c}tempfile.mkstemp(prefix='.backup410-',dir={c}STATE)
        try:
            with {c}os.fdopen(fd,'w') as f:
                {c}json.dump(request,f);f.flush();{c}os.fsync(f.fileno())
            # link is atomic and refuses to replace another request.
            try:{c}os.link(name,target)
            except FileExistsError:raise ValueError('Operazione già in corso') from None
        finally:
            {c}os.unlink(name)
"""
        # use os.replace under AUTH_LOCK instead of link, to avoid temporary hardlink race with root service.
        new=new.replace("try:"+c+"os.link(name,target)\n            except FileExistsError:raise ValueError('Operazione già in corso') from None",c+"os.replace(name,target)\n            dfd="+c+"os.open("+c+"STATE,"+c+"os.O_RDONLY|"+c+"os.O_DIRECTORY)\n            try:"+c+"os.fsync(dfd)\n            finally:"+c+"os.close(dfd)").replace(c+"os.unlink(name)\n", "with "+c+"contextlib.suppress(FileNotFoundError):"+c+"os.unlink(name)\n")
        return textwrap.indent(new,' '*i)
    return edit(s,'enqueue_update',enqueue)
def zip_bytes(entries):
    buf=io.BytesIO()
    with zipfile.ZipFile(buf,'w',compression=zipfile.ZIP_STORED) as z:
        for name,value in sorted(entries.items()):
            info=zipfile.ZipInfo(name,(2026,12,15,0,0,0));info.create_system=3;info.external_attr=0o100644<<16
            z.writestr(info,value)
    return buf.getvalue()
def build(base):
    require(sha(base)==BASE_SHA,'Base 4.0.3 non ufficiale')
    with zipfile.ZipFile(io.BytesIO(base)) as z:
        require(z.testzip() is None and set(z.namelist())=={'manifest.json','mailguard.py','mailguard_modules316.zip'},'ZIP non valido')
        outer={n:z.read(n) for n in z.namelist()}
    old=json.loads(outer['manifest.json'])
    require(old['version']=='4.0.3','Versione non valida')
    for key in ('mailguard.py','mailguard_modules316.zip'):
        require(sha(outer[key])==old['sha256'][key],'Hash interno non valido')
    with zipfile.ZipFile(io.BytesIO(outer['mailguard_modules316.zip'])) as z:
        require(z.testzip() is None,'CRC moduli')
        mods={n:z.read(n).decode() for n in z.namelist()}
    main=outer['mailguard.py'].decode()
    for unit,fn in [('u08_imap_protocol.py',patch_protocol),('u12_dashboard.py',patch_dashboard),('u17_quarantine.py',patch_quarantine),('u19_training.py',patch_training),('u15_http.py',patch_http),('u14_security_updates.py',patch_updates),('u21_professional.py',patch_professional)]:
        mods[PREFIX+unit]=fn(mods[PREFIX+unit],'_mg_context316.')
        main=fn(main,'')
    runtime=PREFIX+'u01_runtime.py'
    mods[runtime]=once(mods[runtime],"_mg_context316.VERSION = '4.0.3'","_mg_context316.VERSION = '4.1.0'")
    main=once(main,'VERSION = "4.0.3"','VERSION = "4.1.0"')
    main=once(main,"VERSION = '4.0.3'","VERSION = '4.1.0'")
    module_zip=zip_bytes({k:v.encode() for k,v in mods.items()})
    main=once(main,old['sha256']['mailguard_modules316.zip'],sha(module_zip))
    for k,v in [('mailguard.py',main),*mods.items()]: compile(v,k,'exec')
    manifest={'format':'mailguard-ssh-runtime-v1','version':VERSION,'base':'4.0.3','sha256':{'mailguard.py':sha(main.encode()),'mailguard_modules316.zip':sha(module_zip)}}
    mb=(json.dumps(manifest,sort_keys=True,indent=2)+'\n').encode()
    return zip_bytes({'manifest.json':mb,'mailguard.py':main.encode(),'mailguard_modules316.zip':module_zip}),zip_bytes({'manifest.json':mb,'mailguard.py':main.encode(),**{k:v.encode() for k,v in mods.items()}})
def main():
    p=argparse.ArgumentParser(description=__doc__);p.add_argument('--base-package',type=Path,required=True);p.add_argument('--out',type=Path,required=True);a=p.parse_args()
    require(a.base_package.stat().st_size<2*1024*1024,'Base troppo grande')
    u,s=build(a.base_package.read_bytes());a.out.mkdir(parents=True,exist_ok=True)
    for name,data in [('MailGuard_Rspamd_4.1.0_UPDATE_SSH.zip',u),('MailGuard_Rspamd_4.1.0_SOURCE.zip',s)]:
        (a.out/name).write_bytes(data);print(sha(data),name)
if __name__=='__main__':main()
