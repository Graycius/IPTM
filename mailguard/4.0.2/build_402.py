#!/usr/bin/env python3
"""Build a candidate on the exact official 4.0.1 archive. No live changes."""
import argparse, ast, hashlib, io, json, textwrap, zipfile
from pathlib import Path
BASE_SHA = '820dc40796f2a4a937ac759fce8a8d19138c0b03cc12d9896b355684f984c316'
VERSION = '4.0.2'
PREFIX = 'mailguard_modules316/'
def require(condition,message):
    if not condition: raise ValueError(message)
def sha(data): return hashlib.sha256(data).hexdigest()
def once(source, old, new):
    require(source.count(old)==1,'Contesto non univoco: '+old[:140])
    return source.replace(old,new,1)
def edit(source,name,fn):
    nodes=[n for n in ast.walk(ast.parse(source)) if isinstance(n,ast.FunctionDef) and n.name==name]
    require(len(nodes)==1,'Funzione non univoca: '+name)
    n=nodes[0]; lines=source.splitlines(keepends=True)
    lines[n.lineno-1:n.end_lineno]=[fn(''.join(lines[n.lineno-1:n.end_lineno]),n.col_offset).rstrip('\n')+'\n']
    return ''.join(lines)
def line(source,old,new):
    lines=source.splitlines(keepends=True)
    hits=[j for j,l in enumerate(lines) if l.strip()==old]
    require(len(hits)==1,'Riga non univoca: '+old[:140])
    j=hits[0]; indent=lines[j][:len(lines[j])-len(lines[j].lstrip())]
    lines[j]=''.join(indent+x+'\n' if x else '\n' for x in new.splitlines())
    return ''.join(lines)
def add_logic(source,c):
    native=Path(__file__).with_name('junk_logic.py').read_text(encoding='utf-8').replace('C.',c)
    names=[n.name for n in ast.parse(native).body if isinstance(n,ast.FunctionDef)]
    if c: native+='\n'+'\n'.join(c+name+' = '+name for name in names)+'\n'
    return edit(source,'training_page',lambda b,i:textwrap.indent(native,' '*i)+'\n'+b)
def patch_training(source,c):
    source=add_logic(source,c)
    def page(b,i):
        b=line(b,'query = query or {}',f"query = query or {{}}\nmessage = session.pop('junk_notice_v402', '') or message\nsearch = ({c}field(query, 'q', 120, False) or '').strip()")
        b=line(b,"folder = folder or 'INBOX'","folder = folder or (a['folder'] if a['folder'] in folders else 'INBOX')")
        a=f"total, validity, rows = {c}browse_headers(client, folder, page_no)"
        b=line(b,a,f"total, validity, rows = {c}junk_search_headers_v402(client, folder, page_no, search) if search else {c}browse_headers(client, folder, page_no)")
        b=once(b,'<button>Sfoglia</button>', '<label>Cerca nella cartella (mittente, oggetto, dominio o data AAAA-MM-GG)<input name="q" maxlength="120" value="\' + '+c+'e(search) + \'"></label><button>Sfoglia</button>')
        b=once(b,"{'id': aid, 'folder': folder, 'page': p}", "{'id': aid, 'folder': folder, 'page': p, **({'q': search} if search else {})}")
        anchor=next(l.strip() for l in b.splitlines() if l.strip().startswith("body += '<form method=\"get\" action=\"/training\""))
        b=line(b,anchor,f"junk = folder == a['folder'] and folder.upper() != 'INBOX'\nif a['folder'] in folders and a['folder'].upper() != 'INBOX':\n    body += '<p><a class=\"btn\" href=\"/training?' + {c}e({c}urllib.parse.urlencode({{'id':aid,'folder':a['folder']}})) + '\">Apri Spam del provider</a></p>'\n"+anchor)
        b=once(b,"</label>' if enabled else","</label>' if (enabled or (junk and not restricted)) else")
        a=next(l.strip() for l in b.splitlines() if l.strip().startswith("session['training_view'] = "))
        b=line(b,a,a+"\nsession['training_view']['junk'] = junk\nsession['training_view']['q'] = search")
        b=line(b,'if eligible:', 'if eligible or (junk and not restricted and rows):')
        b=once(b,'Tutti i messaggi addestrabili di questa pagina','Tutti i messaggi compatibili di questa pagina')
        anchor=next(l.strip() for l in b.splitlines() if l.strip().startswith("body += '</form><div class=\"toolbar\""))
        groups=[
            ('Recupero',[('junk-restore','Ripristina in INBOX'),('junk-restore-ham','Ripristina e addestra non spam'),('junk-restore-white','Ripristina + whitelist')]),
            ('Mittenti',[('junk-white','Whitelist mittente'),('junk-black','Blacklist mittente'),('junk-unwhite','Rimuovi dalla whitelist'),('junk-unblack','Rimuovi dalla blacklist'),('junk-spam-black','Impara spam + blacklist')]),
            ('Domini',[('junk-white-domain','Whitelist dominio'),('junk-black-domain','Blacklist dominio'),('junk-unwhite-domain','Rimuovi dominio whitelist'),('junk-unblack-domain','Rimuovi dominio blacklist')]),
            ('Rimozione',[('junk-trash','Sposta nel cestino')])]
        code="if junk and not restricted and rows:\n    body += '<div class=\"qbulk\"><p>Le regole si applicano alla sola casella. Il cestino è reversibile. La whitelist richiede un mittente autenticato e non esclude l’antivirus. Per modificare le liste, attendi il completamento dei lotti della casella.</p>'\n"
        for label,buttons in groups:
            code+="    body += "+repr('<h3>'+label+'</h3><div class="toolbar">')+" + "+' + '.join(c+'btn('+repr(a)+', '+repr(l)+')' for a,l in buttons)+" + '</div>'\n"
        code+="    body += '</div>'\n"
        b=line(b,anchor,code+anchor)
        b=once(b,'I messaggi oltre 25 MiB sono esclusi.','I messaggi oltre 25 MiB sono esclusi dall’addestramento e dallo spostamento verificato nel cestino; il solo ripristino resta disponibile nei limiti del provider.')
        return b
    source=edit(source,'training_page',page)
    def preview(b,i):
        a=next(l.strip() for l in b.splitlines() if l.strip().startswith("back = '/training?'"))
        return line(b,a,a+f"\nif f.get('q'):\n    back += '&' + {c}urllib.parse.urlencode({{'q':f['q']}})")
    source=edit(source,'training_preview',preview)
    def enqueue(b,i):
        b=once(b,'def manual_enqueue(kind, items, stats=None):','def manual_enqueue(kind, items, stats=None, connection=None):')
        b=line(b,f"with {c}db() as c:",f"with ({c}db() if connection is None else {c}contextlib.nullcontext(connection)) as c:")
        b=line(b,"c.execute('BEGIN IMMEDIATE')","if connection is None:\n    c.execute('BEGIN IMMEDIATE')")
        return line(b,c+'WAKE.set()',"if connection is None:\n    "+c+'WAKE.set()')
    source=edit(source,'manual_enqueue',enqueue)
    def submit(b,i):
        a=f"action = {c}field(d, 'action', 20)"
        return line(b,a,a+f"\nif action in {c}junk_actions_v402():\n    return {c}junk_submit_v402(session, d, f, action)")
    source=edit(source,'training_submit',submit)
    def worker(b,i):
        return once(b,"'training': ('learn-spam','learn-ham','report-spam','retry')","'training': ('learn-spam','learn-ham','report-spam','retry','junk-trash')")
    source=edit(source,'manual_step_one_v318',worker)
    def train(b,i):
        old=c+'manual_guard()\n'+' '*(i+4)+"aid = p['account']"
        new=c+'manual_guard()\n'+' '*(i+4)+"if p.get('action') == 'junk-trash':\n"+' '*(i+8)+f"return {c}junk_trash_v402(p)\n"+' '*(i+4)+"aid = p['account']"
        return once(b,old,new)
    return edit(source,'train_one',train)
def patch_http(source,c):
    def post(b,i):
        old=f"{c}training_submit(s, d)"
        new=f"view402 = s.get('training_view', {{}})\nresult402 = {c}training_submit(s, d)\nif result402 == 'lists':\n    self.reply(303, location='/training?' + {c}urllib.parse.urlencode({{'id':view402['account'],'folder':view402['folder'],'page':view402['page'],**({{'q':view402['q']}} if view402.get('q') else {{}})}}))\n    return"
        return line(b,old,new)
    source=edit(source,'do_POST',post)
    def get(b,i):
        anchor=next(l.strip() for l in b.splitlines() if 'training_page(s' in l and 'max_num_fields=3' in l)
        return line(b,anchor,anchor.replace('max_num_fields=3','max_num_fields=4'))
    return edit(source,'do_GET',get)
def patch_reconciliation(source,c):
    def rec(b,i):
        b=line(b,"expected = 'INBOX' if intent['kind'] == 'restore' else a['folder']", "expected = evidence['target'] if intent['kind'] == 'trash' else ('INBOX' if intent['kind'] == 'restore' else a['folder'])")
        b=line(b,"if expected != 'INBOX':",f"if intent['kind'] == 'trash':\n    if {c}junk_trash_folder_v402(client) != expected:\n        raise ValueError('Destinazione modificata')\n    {c}ok(client.select({c}quote(expected), readonly=True))\n    if {c}response_int(client, 'UIDVALIDITY') != evidence['target_validity']:\n        return 'UIDVALIDITY destinazione cambiata: esito non dimostrabile.'\nelif expected != 'INBOX':")
        anchor=next(l.strip() for l in b.splitlines() if l.strip().startswith("source = c.execute('SELECT score,trained,id FROM quarantine"))
        lines=b.splitlines(keepends=True); hits=[j for j,l in enumerate(lines) if l.strip()==anchor]
        require(len(hits)==1 and lines[hits[0]-1].strip()=='else:', 'Contesto riconciliazione')
        j=hits[0]-1; p=lines[j][:len(lines[j])-len(lines[j].lstrip())]
        lines[j]=p+"elif intent['kind'] == 'trash':\n"+p+"    c.execute(\"UPDATE quarantine SET state='Nel cestino · riconciliato' WHERE account=? AND folder=? AND validity=? AND uid=?\", (aid, intent['folder'], intent['validity'], intent['uid']))\n"+p+'else:\n'
        return ''.join(lines)
    return edit(source,'reconcile_move',rec)
def zip_bytes(entries):
    buffer=io.BytesIO()
    with zipfile.ZipFile(buffer,'w',compression=zipfile.ZIP_STORED) as z:
        for name,value in sorted(entries.items()):
            info=zipfile.ZipInfo(name,(2026,12,15,0,0,0));info.create_system=3;info.external_attr=0o100644<<16
            z.writestr(info,value)
    return buffer.getvalue()
def build(base):
    require(sha(base)==BASE_SHA,'ZIP 4.0.1 non identico alla base pubblicata')
    with zipfile.ZipFile(io.BytesIO(base)) as z:
        require(z.testzip() is None,'CRC non valido')
        require(set(z.namelist())=={'manifest.json','mailguard.py','mailguard_modules316.zip'},'Inventario inatteso')
        outer={n:z.read(n) for n in z.namelist()}
    old=json.loads(outer['manifest.json'])
    require(old['version']=='4.0.1','Versione non valida')
    for key in ('mailguard.py','mailguard_modules316.zip'):
        require(sha(outer[key])==old['sha256'][key],'Hash interno non valido')
    with zipfile.ZipFile(io.BytesIO(outer['mailguard_modules316.zip'])) as z:
        require(z.testzip() is None,'CRC moduli')
        mods={n:z.read(n).decode() for n in z.namelist()}
    main=outer['mailguard.py'].decode()
    for unit,fn in [('u19_training.py',patch_training),('u15_http.py',patch_http),('u22_reconciliation.py',patch_reconciliation)]:
        mods[PREFIX+unit]=fn(mods[PREFIX+unit],'_mg_context316.')
        main=fn(main,'')
    runtime=PREFIX+'u01_runtime.py'
    mods[runtime]=once(mods[runtime],"_mg_context316.VERSION = '4.0.1'","_mg_context316.VERSION = '4.0.2'")
    main=once(main,'VERSION = "4.0.1"','VERSION = "4.0.2"')
    main=once(main,"VERSION = '4.0.1'","VERSION = '4.0.2'")
    module_zip=zip_bytes({k:v.encode() for k,v in mods.items()})
    main=once(main,old['sha256']['mailguard_modules316.zip'],sha(module_zip))
    for k,v in [('mailguard.py',main),*mods.items()]: compile(v,k,'exec')
    manifest={'format':'mailguard-ssh-runtime-v1','version':VERSION,'base':'4.0.1','sha256':{'mailguard.py':sha(main.encode()),'mailguard_modules316.zip':sha(module_zip)}}
    mb=(json.dumps(manifest,sort_keys=True,indent=2)+'\n').encode()
    return zip_bytes({'manifest.json':mb,'mailguard.py':main.encode(),'mailguard_modules316.zip':module_zip}),zip_bytes({'manifest.json':mb,'mailguard.py':main.encode(),**{k:v.encode() for k,v in mods.items()}})
def main():
    parser=argparse.ArgumentParser(description=__doc__)
    parser.add_argument('--base-package',type=Path,required=True)
    parser.add_argument('--out',type=Path,required=True)
    args=parser.parse_args()
    require(args.base_package.stat().st_size<2*1024*1024,'ZIP base troppo grande')
    update,source=build(args.base_package.read_bytes())
    args.out.mkdir(parents=True,exist_ok=True)
    for name,data in [('MailGuard_4.0.2_CANDIDATE_RUNTIME.zip',update),('MailGuard_4.0.2_CANDIDATE_SOURCE.zip',source)]:
        (args.out/name).write_bytes(data)
        print(sha(data),name)
if __name__=='__main__':main()
