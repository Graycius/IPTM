"""Real Tk smoke tests, run under a virtual X display in CI."""
import hashlib,io,tempfile,unittest,tkinter as tk
from pathlib import Path
from unittest.mock import patch
from tkinter import ttk
from reportlab.pdfgen import canvas
from scroll_ui import ScrollArea
from app import App
import preview

def walk(w):
    yield w
    for ch in w.winfo_children(): yield from walk(ch)

class ScrollUI(unittest.TestCase):
    def setUp(self):
        self.root=tk.Tk(); self.root.geometry('640x420')
    def tearDown(self):
        self.root.destroy()
    def layout(self):
        self.root.update_idletasks(); self.root.update(); self.root.update_idletasks()
    def test_scroll_and_focus(self):
        area=ScrollArea(self.root); area.pack(fill='both',expand=True)
        for i in range(35): ttk.Label(area.content,text='Row '+str(i),width=110).pack()
        end=ttk.Button(area.content,text='Final'); end.pack()
        self.layout()
        self.assertLess(area.canvas.yview()[1],1.0); self.assertLess(area.canvas.xview()[1],1.0)
        area.canvas.yview_moveto(1); self.layout()
        self.assertAlmostEqual(area.canvas.yview()[1],1)
        self.assertLessEqual(end.winfo_rooty()+end.winfo_height(),area.canvas.winfo_rooty()+area.canvas.winfo_height()+1)
        area.canvas.yview_moveto(0); self.layout()
        area.reveal(end); self.layout()
        self.assertGreater(area.canvas.yview()[0],0)
    def test_main_small_window(self):
        with patch.object(App,'auto_import'),patch.object(App,'watch_cards'):
            app=App(self.root)
            self.root.geometry('640x420'); self.layout()
            self.assertLess(app.scroll.canvas.yview()[1],1)
            btn=next(b for b in app.buttons if 'Continua e firma' in b.cget('text'))
            app.scroll.canvas.yview_moveto(1); app.scroll.canvas.xview_moveto(1); self.layout()
            top=app.scroll.canvas.winfo_rooty(); bottom=top+app.scroll.canvas.winfo_height()
            self.assertGreaterEqual(btn.winfo_rooty(),top-1)
            self.assertLessEqual(btn.winfo_rooty()+btn.winfo_height(),bottom+1)
    def test_preview_small_window(self):
        with tempfile.TemporaryDirectory() as tmp:
            src=Path(tmp)/'three.pdf'
            c=canvas.Canvas(str(src),pagesize=(300,400))
            for i in range(3): c.drawString(20,250,str(i)); c.showPage()
            c.save()
            errors=[]
            def operate():
                dialogs=[w for w in self.root.winfo_children() if isinstance(w,tk.Toplevel)]
                if not dialogs:
                    self.root.after(40,operate); return
                d=dialogs[0]
                try:
                    d.geometry('600x360'); self.layout()
                    area=next(w for w in walk(d) if isinstance(w,ScrollArea))
                    self.assertLess(area.canvas.yview()[1],1)
                    buttons={w.cget('text'):w for w in walk(d) if isinstance(w,ttk.Button)}
                    buttons['Ultima'].invoke(); self.layout()
                    buttons['In basso a destra'].invoke(); self.layout()
                    area.canvas.yview_moveto(1); self.layout()
                    b=buttons['Conferma posizione']
                    self.assertEqual(str(b.cget('state')),'normal')
                    self.assertLessEqual(b.winfo_rooty()+b.winfo_height(),area.canvas.winfo_rooty()+area.canvas.winfo_height()+1)
                    b.invoke()
                except Exception as e:
                    errors.append(e); d.destroy()
            self.root.after(120,operate)
            pos=preview.select_position(self.root,src,hashlib.sha256(src.read_bytes()).hexdigest())
            if errors: raise errors[0]
            self.assertIsNotNone(pos); self.assertEqual(pos[0],2)

if __name__=='__main__': unittest.main(verbosity=2)
