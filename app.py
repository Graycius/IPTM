import json,os,queue,subprocess,sys,threading,tkinter as tk
from pathlib import Path
from tkinter import ttk,filedialog,messagebox,simpledialog
import middleware as mw
import driver_manager as dm
import card_detection as cd
import preview as pv
from scroll_ui import ScrollArea,fit_window,with_scroll
import webbrowser
import runtime_guard as rg
def worker(req):
    cmd=[str(Path(sys.executable).parent.parent/'UniversalMiddleware'/'UniversalMiddleware.exe')] if getattr(sys,'frozen',False) else [sys.executable,str(Path(__file__).with_name('worker.py'))]
    return rg.request(cmd,req,timeout=240)
class App:
    def __init__(self,root):
        self.root=root; root.title('Universal PDF Sign 0.9.0'); fit_window(root,1100,800)
        self.files=[]; self.rows=[]; self.roots=[]; self.buttons=[]; self.busy=False; self.batch_active=False; self.q=queue.Queue(); self.card_state=None; self.card_inventory={'readers':[]}; self.card_status=tk.StringVar(value='Ricerca lettori PC/SC…'); self.card_job=False; self.card_q=queue.Queue()
        self.status=tk.StringVar(value='Ricerca automatica dei middleware installati.')
        style=ttk.Style(root)
        if 'vista' in style.theme_names(): style.theme_use('vista')
        style.configure('TButton',padding=(10,6)); style.configure('Treeview',rowheight=27); style.configure('TNotebook.Tab',padding=(15,9))
        style.configure('Primary.TButton',font=('Segoe UI',11,'bold'),padding=(16,9))
        self.profile=tk.StringVar(value='B-B'); self.tsa=tk.StringVar(); self.online=tk.BooleanVar(); self.protected=tk.BooleanVar(); self.visible=tk.BooleanVar(value=True)
        self.scroll=ScrollArea(root,padding=16); self.scroll.pack(fill='both',expand=True)
        outer=self.scroll.content
        ttk.Label(outer,text='Universal PDF Sign',font=('Segoe UI',22,'bold')).pack(anchor='w')
        ttk.Label(outer,text='Firma locale • PKCS#11 • ATe Difesa • Anteprima tecnica non certificata').pack(anchor='w')
        tabs=ttk.Notebook(outer); tabs.pack(fill='both',expand=True,pady=10)
        sign=ttk.Frame(tabs,padding=12); dev=ttk.Frame(tabs,padding=12); val=ttk.Frame(tabs,padding=12)
        for f,n in [(sign,'Firma PDF'),(dev,'Dispositivi e driver'),(val,'Verifica e fiducia')]: tabs.add(f,text=n)
        ttk.Label(sign,text='1. Scegli i documenti',font=('Segoe UI',12,'bold')).pack(anchor='w')
        self.btn(sign,'Aggiungi documenti PDF…',self.pick).pack(anchor='w',pady=3)
        doc_frame,self.docs=with_scroll(sign,tk.Listbox,height=4); doc_frame.pack(fill='x',pady=5)
        self.btn(sign,'Apri PDF selezionato',self.preview).pack(anchor='w')
        ttk.Label(sign,text='2. Scegli il certificato di firma',font=('Segoe UI',12,'bold')).pack(anchor='w',pady=(10,0))
        tree_frame,self.tree=with_scroll(sign,ttk.Treeview,columns=('token','provider','owner','issuer','expiry'),show='headings',selectmode='browse',height=6)
        for c,n,w in [('token','Dispositivo',160),('provider','Middleware',150),('owner','Titolare',230),('issuer','Emittente',230),('expiry','Scadenza',100)]: self.tree.heading(c,text=n); self.tree.column(c,width=w)
        tree_frame.pack(fill='both',expand=True,pady=6); self.btn(sign,'Rileva certificati',self.scan).pack(anchor='w')
        ttk.Label(sign,text='3. Imposta la firma',font=('Segoe UI',12,'bold')).pack(anchor='w',pady=(8,0))
        opts=ttk.Frame(sign); opts.pack(fill='x',pady=5); opts.columnconfigure(1,weight=1)
        ttk.Label(opts,text='Profilo').grid(row=0,column=0,sticky='w'); ttk.Combobox(opts,textvariable=self.profile,values=('B-B','B-T','B-LT','B-LTA'),state='readonly',width=12).grid(row=0,column=1,sticky='w')
        ttk.Label(opts,text='TSA HTTP/HTTPS').grid(row=1,column=0,sticky='w'); ttk.Entry(opts,textvariable=self.tsa).grid(row=1,column=1,sticky='ew')
        ttk.Checkbutton(opts,text='Firma visibile',variable=self.visible).grid(row=2,column=0,sticky='w')
        ttk.Label(opts,text='Scegli una pagina qualsiasi e posiziona la firma sull’anteprima PDF.').grid(row=2,column=1,sticky='w')
        ttk.Checkbutton(sign,text='PIN su lettore (se supportato)',variable=self.protected).pack(anchor='w')
        ttk.Label(sign,text='Un PIN e una conferma per documento. Originali mai sovrascritti.').pack(anchor='w')
        self.btn(sign,'4. Continua e firma…',self.start_sign).pack(anchor='e',pady=8)
        self.buttons[-1].configure(style='Primary.TButton')
        ttk.Label(dev,text='Autorizzare solo DLL ufficiali e verificate.').pack(anchor='w')
        ttk.Label(dev,textvariable=self.card_status,wraplength=950).pack(anchor='w',pady=4)
        bar=ttk.Frame(dev); bar.pack(fill='x')
        for n,f in [('Importa tutti i driver',self.auto_import),('Registra DLL',self.add),('Rimuovi driver',self.remove),('Rileva certificati',self.scan)]: self.btn(bar,n,f).pack(side='left',padx=3)
        bar2=ttk.Frame(dev); bar2.pack(fill='x',pady=4)
        self.btn(bar2,'Middleware inclusi offline',self.install_bundled).pack(side='left',padx=3)
        self.btn(bar2,'Driver mancanti / siti ufficiali',self.portals).pack(side='left',padx=3)
        self.btn(bar2,'Installa pacchetto ufficiale locale',self.install_local).pack(side='left',padx=3)
        log_frame,self.log=with_scroll(dev,tk.Text,state='disabled',wrap='word',height=12,width=70); log_frame.pack(fill='both',expand=True,pady=8)
        self.btn(val,'Seleziona ancore PEM/DER (fiducia manuale)',self.pick_roots).pack(anchor='w')
        self.rootlabel=ttk.Label(val,text='Nessuna ancora selezionata'); self.rootlabel.pack(anchor='w')
        ttk.Checkbutton(val,text='Autorizzo rete per revoca e validazione (LT/LTA)',variable=self.online).pack(anchor='w')
        self.btn(val,'Verifica PDF…',self.start_verify).pack(anchor='w')
        report_frame,self.report=with_scroll(val,tk.Text,state='disabled',wrap='word',height=12,width=70); report_frame.pack(fill='both',expand=True,pady=8)
        ttk.Label(outer,textvariable=self.status,wraplength=950).pack(anchor='w')
        root.after(100,self.poll); root.protocol('WM_DELETE_WINDOW',self.close); self.refresh()
        if len(sys.argv)>1 and Path(sys.argv[1]).is_file() and Path(sys.argv[1]).suffix.lower()=='.pdf': self.set_files([sys.argv[1]])
        root.after(350,self.auto_import)
        root.after(1000,self.watch_cards)
    def btn(self,p,n,f):
        b=ttk.Button(p,text=n,command=f); self.buttons.append(b); return b
    def write(self,w,t):
        w.configure(state='normal'); w.delete('1.0','end'); w.insert('1.0',t); w.configure(state='disabled')
    def refresh(self,extra=''):
        try: s='\n\n'.join(x['name']+'\n'+x['path']+'\nSHA256: '+x['sha256'] for x in mw.approved())
        except Exception as e: s=str(e)
        self.write(self.log,s+'\n\n'+extra)
    def close(self):
        if self.busy or self.batch_active: messagebox.showwarning('Operazione in corso','Attendere il termine dell’operazione.'); return
        self.root.destroy()
    def set_buttons(self):
        for b in self.buttons: b.configure(state='disabled' if self.busy or self.batch_active else 'normal')
    def finish_batch(self,summary):
        self.batch_active=False; self.set_buttons(); self.status.set(summary)
    def run(self,fn,done):
        if self.busy: return
        self.busy=True
        self.set_buttons()
        self.status.set('Operazione in corso')
        def task():
            try: self.q.put((done,fn(),None))
            except Exception as e: self.q.put((done,None,str(e)))
        threading.Thread(target=task,daemon=True).start()
    def poll(self):
        try: done,r,e=self.q.get_nowait()
        except queue.Empty: pass
        else:
            self.busy=False
            self.set_buttons()
            self.status.set('Pronto' if not e else 'Operazione non riuscita')
            if e:
                if self.batch_active: self.finish_batch('Firma interrotta; i PDF già completati sono conservati.')
                messagebox.showerror('Universal PDF Sign',e,parent=self.root)
            else:
                try: done(r)
                except Exception as ex:
                    if self.batch_active: self.finish_batch('Firma interrotta.')
                    messagebox.showerror('Universal PDF Sign',str(ex),parent=self.root)
        self.root.after(100,self.poll)
    def dialog_select(self,rows,title,callback):
        if not rows: messagebox.showinfo(title,'Nessun elemento'); return
        d=tk.Toplevel(self.root); d.title(title); fit_window(d,850,400); d.transient(self.root); d.grab_set()
        area=ScrollArea(d,padding=10); area.pack(fill='both',expand=True)
        frame,lb=with_scroll(area.content,tk.Listbox,height=9,width=55); frame.pack(fill='both',expand=True,pady=5)
        for x in rows: lb.insert('end',x.get('name','')+'  '+x['path'])
        def ok():
            if lb.curselection():
                row=rows[lb.curselection()[0]]; d.destroy(); callback(row['path'])
        ttk.Button(area.content,text='Seleziona',command=ok).pack(pady=5)
    def auto_import(self):
        def done(rows):
            lines=[]
            for r in rows:
                state='Già registrato' if r['registered'] else ('Importabile' if r['eligible'] else 'Firma non verificata')
                lines.append(r['name']+' | '+str(r['bits'])+' bit | '+state+'\n'+r['path']+'\n'+r['signer'])
            self.refresh('\n\n'.join(lines) or 'Nessun middleware noto rilevato. Usare i siti ufficiali o OpenSC.')
            new=[r for r in rows if r['eligible'] and not r['registered']]
            if not new:
                self.status.set('Nessun nuovo driver verificato; disponibili '+str(len(mw.approved()))+' driver registrati')
                if mw.approved(): self.scan()
                return
            d=tk.Toplevel(self.root); d.title('Importazione automatica middleware'); fit_window(d,960,490); d.transient(self.root); d.grab_set()
            area=ScrollArea(d,padding=12); area.pack(fill='both',expand=True); body=area.content
            ttk.Label(body,text='Autorizzare in blocco i driver firmati rilevati? Controllare nomi e firmatari.').pack(anchor='w',padx=12,pady=8)
            frame,log=with_scroll(body,tk.Text,wrap='word',height=10,width=60); frame.pack(fill='both',expand=True,padx=12)
            log.insert('1.0','\n\n'.join(x['name']+'\n'+x['path']+'\nFirmatario: '+x['signer'] for x in new)); log.configure(state='disabled')
            bar=ttk.Frame(body); bar.pack(fill='x',padx=12,pady=10)
            def accept():
                d.destroy()
                def imported(result):
                    added,skipped=result
                    self.refresh('Importati: '+str(len(added))+'\n'+'\n'.join(skipped))
                    self.scan()
                self.run(lambda:dm.import_batch(new),imported)
            ttk.Button(bar,text='Importa tutti i driver verificati',command=accept).pack(side='right')
            ttk.Button(bar,text='Non importare',command=d.destroy).pack(side='right',padx=8)
        self.run(dm.inspect_candidates,done)
    def portals(self):
        d=tk.Toplevel(self.root); d.title('Middleware ufficiali'); fit_window(d,650,420); d.transient(self.root)
        area=ScrollArea(d,padding=10); area.pack(fill='both',expand=True); body=area.content
        ttk.Label(body,text='Installare il pacchetto ufficiale del modello; poi Importa tutti i driver.',wraplength=610).pack(anchor='w',padx=10,pady=10)
        for name,url in dm.PORTALS.items():
            ttk.Button(body,text=name,command=lambda u=url:webbrowser.open(u)).pack(fill='x',padx=12,pady=3)
    def install_bundled(self):
        try: rows=dm.bundled_packages()
        except Exception as e: messagebox.showerror('Pacchetti inclusi',str(e)); return
        if not rows: messagebox.showinfo('Pacchetti inclusi','Nessun pacchetto offline disponibile.'); return
        def select(p):
            row=next(x for x in rows if x['path']==p)
            self.confirm_installer(p,row['sha256'])
        self.dialog_select(rows,'Middleware inclusi (installare solo quello necessario)',select)
    def install_local(self):
        p=filedialog.askopenfilename(filetypes=[('Installer ufficiale','*.msi *.exe')])
        if p: self.confirm_installer(p)
    def confirm_installer(self,p,expected=None):
        def ready(row):
            if not messagebox.askyesno('Installer ufficiale','Firmatario: '+row['signer']+'\nSHA256: '+row['sha256']+'\n'+row['path']+'\nInstallare questo pacchetto?'): return
            def done(code):
                if code is None: messagebox.showinfo('Installer','Completare il setup del produttore, poi Importa tutti i driver.')
                elif code in (1641,3010): messagebox.showinfo('Installer','Riavvio richiesto dal produttore.')
                else: self.auto_import()
            self.run(lambda:dm.install_verified(row),done)
        self.run(lambda:dm.verify_installer(p,expected),ready)
    def watch_cards(self):
        # Poll off UI thread, never authenticate. Pause while signing or dialogs are active.
        self.root.after(2000,self.watch_cards)
        if self.busy or self.batch_active or self.root.grab_current() is not None: return
        try: inventory=self.card_q.get_nowait()
        except queue.Empty: pass
        else: self.card_update(inventory)
        if self.busy or self.card_job: return
        self.card_job=True
        def task():
            try: self.card_q.put(cd.readers())
            except Exception: self.card_q.put({'readers':[],'note':'PC/SC non disponibile'})
        threading.Thread(target=task,daemon=True).start()
    def card_update(self,inv):
        self.card_job=False
        signature=tuple((r['reader'],r['present'],r['atr']) for r in inv['readers'])
        changed=signature!=self.card_state
        self.card_state=signature; self.card_inventory=inv
        self.card_status.set('\n'.join(r['reader']+(' — Carta presente | ATR '+r['atr'] if r['present'] else ' — vuoto') for r in inv['readers']) or inv['note'])
        if changed and not self.busy and not self.batch_active and self.root.grab_current() is None:
            self.clear()
            if mw.approved(): self.scan()
    def install_opensc(self):
        if not messagebox.askyesno('OpenSC','Scaricare il pacchetto ufficiale OpenSC x64 0.27.1? Verranno verificati checksum e firma Authenticode. L’installazione richiede consenso e può richiedere privilegi amministrativi.'): return
        def ready(result):
            path,signer=result
            if not messagebox.askyesno('OpenSC','Pacchetto verificato.\nFirmatario: '+signer+'\nAvviare il programma di installazione ufficiale?'):
                Path(path).unlink(missing_ok=True); return
            def install():
                try: return dm.launch_msi(path)
                finally: Path(path).unlink(missing_ok=True)
            def installed(code):
                if code in (1641,3010): messagebox.showinfo('OpenSC','Riavvio richiesto dal produttore.')
                self.auto_import()
            self.run(install,installed)
        self.run(dm.download_opensc,ready)
    def add(self):
        p=filedialog.askopenfilename(filetypes=[('Modulo PKCS#11','*.dll')])
        if p: self.approve(p)
    def approve(self,p):
        if not messagebox.askyesno('Driver','Verificare origine e firma Authenticode. Il driver esegue codice con i vostri privilegi.\n\n'+p+'\n\nAutorizzare?'): return
        try: mw.approve(p); self.refresh(); self.clear()
        except Exception as e: messagebox.showerror('Driver',str(e))
    def remove(self):
        def do(p):
            if messagebox.askyesno('Rimuovi','Rimuovere il driver dal registro?'): mw.remove(p); self.refresh(); self.clear()
        self.dialog_select(mw.approved(),'Driver registrati',do)
    def clear(self): self.rows=[]; self.tree.delete(*self.tree.get_children())
    def scan(self):
        if self.busy or self.batch_active: return
        self.clear()
        def task():
            rows=[]; notes=[]
            for p in mw.approved():
                try:
                    for t in worker({'command':'scan','module':p['path']}):
                        if t['note']: notes.append(p['name']+': '+t['note'])
                        for c in t['certs']:
                            if c['eligible']: rows.append({'module':p['path'],'provider':p['name'],'bits':mw.pe_bits(p['path']),'reader':t.get('reader',''),'token':t['token'],'cert':c})
                            else: notes.append(p['name']+': '+', '.join(c['reasons']))
                except Exception as e: notes.append(p['name']+': '+str(e))
            return cd.recommend(rows,cd.readers()),notes
        def done(r):
            self.rows,notes=r
            for i,x in enumerate(self.rows):
                c=x['cert']; t=x['token']; self.tree.insert('', 'end',iid=str(i),values=(x['matched_reader'] or t['model'] or t['label'],x['provider']+' ('+str(x['bits'])+' bit)',c['subject'],c['issuer'],c['expires'][:10]))
            if len(self.rows)==1: self.tree.selection_set('0'); self.tree.focus('0')
            self.refresh('\n'.join(notes) or ('Carta rilevata ma nessun certificato di firma leggibile: verificare driver ufficiale e compatibilità.' if not self.rows else 'Middleware individuati tramite certificati realmente enumerati; x86 e x64 supportati.'))
            self.status.set(str(len(self.rows))+' opzioni di firma; scegliere il driver se più di uno. Qualifica non attestata')
        self.run(task,done)
    def set_files(self,files):
        self.files=list(files); self.docs.delete(0,'end')
        for f in self.files: self.docs.insert('end',f)
    def pick(self):
        p=filedialog.askopenfilenames(filetypes=[('PDF','*.pdf')])
        if p: self.set_files(p)
    def preview(self):
        s=self.docs.curselection()
        if s and os.name=='nt': os.startfile(self.files[s[0]])
    def pick_roots(self):
        p=filedialog.askopenfilenames(filetypes=[('Certificati','*.pem *.cer *.crt *.der'),('Tutti','*.*')])
        if p and messagebox.askyesno('Fiducia manuale','Autorizzare questi certificati come ancore di fiducia? Non equivale alla lista eIDAS.'):
            self.roots=list(p); self.rootlabel.configure(text=str(len(p))+' file di fiducia selezionati')
    def start_sign(self):
        if self.busy or self.batch_active: return
        if not self.files or not self.tree.selection():
            messagebox.showwarning('Firma','Selezionare PDF e certificato.',parent=self.root); return
        r=self.rows[int(self.tree.selection()[0])]
        profile=self.profile.get(); tsa=self.tsa.get().strip(); roots=list(self.roots); online=self.online.get()
        visible=self.visible.get(); protected=self.protected.get()
        self.batch_active=True; self.set_buttons()
        try:
            from pdf_engine import tsa_url
            if profile!='B-B':
                tsa_url(tsa)
                if not messagebox.askyesno('Marca temporale','Il servizio TSA riceverà l’impronta della firma, non il documento. '+('HTTP non cifra il traffico; la risposta sarà verificata crittograficamente. ' if tsa.lower().startswith('http://') else '')+'Autorizzare la richiesta di rete?',parent=self.root):
                    self.finish_batch('Firma annullata'); return
            if profile in ('B-LT','B-LTA') and (not roots or not online):
                raise ValueError('LT/LTA richiede ancore di fiducia e autorizzazione alla rete')
            folder=filedialog.askdirectory(title='Cartella PDF firmati',parent=self.root)
            if not folder: self.finish_batch('Firma annullata'); return
            plan=rg.output_plan(list(self.files),folder)
        except Exception as e:
            self.finish_batch('Firma non avviata'); messagebox.showerror('Firma',str(e),parent=self.root); return
        completed=[]
        def stop(reason):
            self.finish_batch(f'{reason} — {len(completed)}/{len(plan)} PDF salvati')
        def next_file(i=0):
            if i>=len(plan):
                stop('Firma completata'); messagebox.showinfo('Firma',f'{len(completed)} PDF firmati e verificati. Originali conservati.',parent=self.root); return
            src,dest=plan[i]
            try:
                from pdf_engine import MAX_PDF
                if Path(dest).exists() or Path(dest).is_symlink(): raise FileExistsError('Destinazione esistente: '+dest)
                if Path(src).stat().st_size>MAX_PDF: raise ValueError('PDF troppo grande')
                digest=mw.sha256(src)
                pos=pv.select_position(self.root,src,digest) if visible else None
                if visible and pos is None: stop('Firma annullata'); return
                req=dict(r,command='preflight',source=src,dest=dest,sha256=digest,profile=profile,tsa=tsa,protected=protected,position=pos,roots=roots,online=online)
            except Exception as e:
                stop('Firma interrotta'); messagebox.showerror('Firma',str(e),parent=self.root); return
            def ready(result):
                warning=result.get('pin_warning','')
                if not messagebox.askyesno('Conferma firma',f'{i+1}/{len(plan)}\n{src}\nSHA256: {digest}\nCertificato: {r["cert"]["subject"]}\nProfilo: {profile}\nPosizione: {"pagina "+str(pos[0]+1) if pos else "invisibile"}\n{warning}\nQualifica non attestata. Firmare?',parent=self.root):
                    stop('Firma annullata'); return
                pin=None if protected else simpledialog.askstring('PIN firma','PIN (un solo tentativo):',show='*',parent=self.root)
                if not protected and not pin: stop('Firma annullata'); return
                req.update(command='sign',pin=pin)
                def task():
                    try: return worker(req)
                    finally: req.pop('pin',None)
                def done(result):
                    completed.append(result['path'])
                    self.status.set('Salvato: '+result['path'])
                    next_file(i+1)
                self.run(task,done)
            self.run(lambda:worker(req),ready)
        next_file()
    def start_verify(self):
        p=filedialog.askopenfilename(filetypes=[('PDF','*.pdf')])
        if not p: return
        roots=list(self.roots); online=self.online.get()
        def done(rows):
            parts=[p,'Verifica tecnica, non rapporto qualificato.']
            if not rows: parts.append('Nessuna firma incorporata.')
            for r in rows: parts.append(r['field']+'\n'+(r['error'] if 'error' in r else f"Integrità: {r['intact']} | Firma: {r['valid']} | Fiducia: {('non conclusiva' if r['trusted'] is None else 'attendibile' if r['trusted'] else 'non attendibile')} | DocMDP: {r['docmdp_ok']}")+'\n'+r['details'])
            self.write(self.report,'\n\n'.join(parts))
        self.run(lambda:worker({'command':'verify','source':p,'roots':roots,'online':online}),done)
if __name__=='__main__':
    root=tk.Tk(); root.withdraw()
    try:
        with rg.instance_lock(mw.BASE):
            App(root); root.deiconify(); root.mainloop()
    except RuntimeError as exc:
        messagebox.showerror('Universal PDF Sign',str(exc),parent=root)
        try: root.destroy()
        except tk.TclError: pass
