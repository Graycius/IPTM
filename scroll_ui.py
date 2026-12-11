"""Window sizing and scrollable Tk content, independent of the signing engine."""
import os
import tkinter as tk
from tkinter import ttk

def work_size(window):
    """Use the Windows work area (excludes taskbar), with safe Tk fallback."""
    width,height=window.winfo_screenwidth(),window.winfo_screenheight()
    if os.name=='nt':
        try:
            import ctypes
            from ctypes import wintypes
            rect=wintypes.RECT()
            if ctypes.windll.user32.SystemParametersInfoW(0x0030,0,ctypes.byref(rect),0):
                width=min(width,rect.right-rect.left)
                height=min(height,rect.bottom-rect.top)
        except (OSError,AttributeError,ValueError): pass
    return max(120,width),max(120,height)

def fit_window(window,width,height):
    sw,sh=work_size(window)
    w=max(100,min(width,sw-32)); h=max(100,min(height,sh-72))
    window.minsize(min(360,w),min(260,h))
    window.geometry(f'{w}x{h}')
    return w,h

class ScrollArea(ttk.Frame):
    """Keep full requested content size; scroll instead of clipping controls."""
    def __init__(self,parent,padding=0):
        super().__init__(parent)
        self.columnconfigure(0,weight=1); self.rowconfigure(0,weight=1)
        self.canvas=tk.Canvas(self,highlightthickness=0,borderwidth=0,takefocus=0)
        self.canvas.configure(background=ttk.Style(self).lookup('TFrame','background') or '#f0f0f0')
        self.vbar=ttk.Scrollbar(self,orient='vertical',command=self.canvas.yview)
        self.hbar=ttk.Scrollbar(self,orient='horizontal',command=self.canvas.xview)
        self.canvas.configure(yscrollcommand=self.vbar.set,xscrollcommand=self.hbar.set)
        self.canvas.grid(row=0,column=0,sticky='nsew')
        self.vbar.grid(row=0,column=1,sticky='ns')
        self.hbar.grid(row=1,column=0,sticky='ew')
        self.content=ttk.Frame(self.canvas,padding=padding)
        self.item=self.canvas.create_window(0,0,window=self.content,anchor='nw')
        self._pending=None
        self.canvas.bind('<Configure>',self.schedule,add='+')
        self.content.bind('<Configure>',self.schedule,add='+')
        top=self.winfo_toplevel()
        # Toplevel-local bindings: a modal dialog never scrolls its parent.
        self._bindings=[]
        for seq,callback in (('<MouseWheel>',self.wheel),('<Shift-MouseWheel>',self.horizontal_wheel),('<Button-4>',self.wheel),('<Button-5>',self.wheel),('<FocusIn>',self.focus_visible)):
            try: self._bindings.append((seq,top.bind(seq,callback,add='+')))
            except tk.TclError: pass
        self.bind('<Destroy>',self.cleanup,add='+')
        self.schedule()

    def schedule(self,event=None):
        if self._pending is None:
            self._pending=self.after_idle(self.refresh)

    def refresh(self):
        self._pending=None
        if not self.winfo_exists(): return
        cw=max(1,self.canvas.winfo_width()); ch=max(1,self.canvas.winfo_height())
        w=max(cw,self.content.winfo_reqwidth()); h=max(ch,self.content.winfo_reqheight())
        if int(float(self.canvas.itemcget(self.item,'width') or 0))!=w or int(float(self.canvas.itemcget(self.item,'height') or 0))!=h:
            self.canvas.itemconfigure(self.item,width=w,height=h)
        self.canvas.configure(scrollregion=(0,0,w,h))

    def owns(self,widget):
        while widget is not None:
            if widget is self.content or widget is self.canvas: return True
            widget=getattr(widget,'master',None)
        return False

    def _units(self,event):
        if getattr(event,'num',None)==4: return -3
        if getattr(event,'num',None)==5: return 3
        delta=getattr(event,'delta',0)
        return (-max(1,abs(delta)//120)*3 if delta>0 else max(1,abs(delta)//120)*3) if delta else 0

    def wheel(self,event):
        if not self.owns(event.widget): return
        if event.widget.winfo_class() in ('Text','Listbox','Treeview','TCombobox','TSpinbox','Spinbox'):
            return  # native widget scrolling / value selection is not intercepted
        self.canvas.yview_scroll(self._units(event),'units')
        return 'break'

    def horizontal_wheel(self,event):
        if not self.owns(event.widget): return
        self.canvas.xview_scroll(self._units(event),'units')
        return 'break'

    def focus_visible(self,event):
        widget=event.widget
        if not self.owns(widget) or widget is self.content or widget is self.canvas: return
        self.after_idle(lambda:self.reveal(widget))

    def reveal(self,widget):
        try:
            if not widget.winfo_exists() or not widget.winfo_ismapped(): return
            region=list(map(float,self.canvas.cget('scrollregion').split()))
            if len(region)!=4: return
            for axis,view,move,origin,size,worigin,wsize in (
                (0,self.canvas.xview,self.canvas.xview_moveto,self.canvas.winfo_rootx(),self.canvas.winfo_width(),widget.winfo_rootx(),widget.winfo_width()),
                (1,self.canvas.yview,self.canvas.yview_moveto,self.canvas.winfo_rooty(),self.canvas.winfo_height(),widget.winfo_rooty(),widget.winfo_height())):
                total=region[axis+2]-region[axis]
                if total<=size or wsize>size: continue
                start=view()[0]*total; relative=worigin-origin
                if relative<0: move(max(0,(start+relative-4)/total))
                elif relative+wsize>size: move(max(0,(start+relative+wsize-size+4)/total))
        except (tk.TclError,ValueError): pass

    def cleanup(self,event):
        if event.widget is not self: return
        if self._pending is not None:
            try: self.after_cancel(self._pending)
            except tk.TclError: pass
        top=self.winfo_toplevel()
        for seq,ident in self._bindings:
            try: top.unbind(seq,ident)
            except tk.TclError: pass

def with_scroll(parent,widget_type,**kwargs):
    """A native vertically scrollable text/list widget and its containing frame."""
    frame=ttk.Frame(parent)
    frame.columnconfigure(0,weight=1); frame.rowconfigure(0,weight=1)
    widget=widget_type(frame,**kwargs)
    v=ttk.Scrollbar(frame,orient='vertical',command=widget.yview)
    widget.configure(yscrollcommand=v.set)
    widget.grid(row=0,column=0,sticky='nsew'); v.grid(row=0,column=1,sticky='ns')
    if kwargs.get('wrap')=='none' or widget_type is tk.Listbox or widget_type is ttk.Treeview:
        h=ttk.Scrollbar(frame,orient='horizontal',command=widget.xview)
        widget.configure(xscrollcommand=h.set); h.grid(row=1,column=0,sticky='ew')
    return frame,widget
