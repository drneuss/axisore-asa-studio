"""Read-only event explorer with explicit recovery and exclusive exports."""
import tkinter as tk
from tkinter import ttk,filedialog,messagebox,simpledialog
from pathlib import Path
import threading,queue,json
from . import asa_events as events,asa,asa_v2

class EventExplorer:
    def __init__(self,root,archive=None,guard=None):
        self.root=root;self.archive=archive;self.guard=guard;self.rows=[];self.visible=[];self.q=queue.Queue();self.busy=False;self.warnings=[];self.reverse=False;self.sortkey='timestamp'
        root.title('ASA Event Explorer 1.0');root.geometry('1100x650');root.minsize(700,430)
        top=ttk.Frame(root,padding=6);top.pack(fill='x');self.buttons=[]
        for label,fn in [('Open archive',self.open),('Read / verify',self.refresh),('Export filtered JSONL',self.export),('Warnings',self.show_warnings)]:
            b=ttk.Button(top,text=label,command=fn);b.pack(side='left',padx=3);self.buttons.append(b)
        self.recover=tk.BooleanVar();ttk.Checkbutton(top,text='Explicit recovery',variable=self.recover).pack(side='left',padx=5)
        self.status=tk.StringVar(value='Select an ASA archive.');ttk.Label(root,textvariable=self.status,wraplength=950,padding=5).pack(fill='x')
        filters=ttk.Frame(root,padding=6);filters.pack(fill='x');self.filters={}
        for idx,(name,values,width) in enumerate([('query',None,30),('severity',('',)+events.SEVERITIES,12),('outcome',('',)+events.OUTCOMES,12),('application',None,22),('start',None,12),('end',None,12)]):
            var=tk.StringVar();self.filters[name]=var;row=idx//3;col=(idx%3)*2;ttk.Label(filters,text={'start':'From (YYYY-MM-DD)','end':'To (YYYY-MM-DD)'}.get(name,name.title())).grid(row=row,column=col,sticky='w',padx=3,pady=2)
            widget=ttk.Combobox(filters,textvariable=var,values=values,state='readonly',width=width) if values else ttk.Entry(filters,textvariable=var,width=width);widget.grid(row=row,column=col+1,sticky='ew',padx=3);var.trace_add('write',lambda *_:self.render())
        for c in (1,3,5):filters.columnconfigure(c,weight=1)
        ttk.Button(filters,text='Clear filters',command=lambda:[v.set('') for v in self.filters.values()]).grid(row=2,column=0,columnspan=2,sticky='w',padx=3)
        panes=ttk.Panedwindow(root,orient='vertical');panes.pack(fill='both',expand=True,padx=6,pady=4);box=ttk.Frame(panes);panes.add(box,weight=3);box.columnconfigure(0,weight=1);box.rowconfigure(0,weight=1)
        self.cols=('timestamp','application','action','severity','outcome','state','event_id');self.table=ttk.Treeview(box,columns=self.cols,show='headings',selectmode='extended');self.table.grid(row=0,column=0,sticky='nsew')
        for c,w in zip(self.cols,(205,180,230,95,95,150,180)):
            self.table.heading(c,text=c.replace('_',' ').title(),command=lambda k=c:self.sort(k));self.table.column(c,width=w,minwidth=70)
        sy=ttk.Scrollbar(box,command=self.table.yview);sy.grid(row=0,column=1,sticky='ns');sx=ttk.Scrollbar(box,orient='horizontal',command=self.table.xview);sx.grid(row=1,column=0,sticky='ew');self.table.configure(yscrollcommand=sy.set,xscrollcommand=sx.set)
        self.detail=tk.Text(panes,wrap='word',height=8);panes.add(self.detail,weight=1);self.detail.configure(state='disabled');self.table.bind('<<TreeviewSelect>>',self.selected);self.table.bind('<Control-a>',lambda e:self.table.selection_set(self.table.get_children()));self.table.bind('<Control-c>',self.copy);self.table.bind('<Button-3>',self.context)
        self.menu=tk.Menu(root,tearoff=False);self.menu.add_command(label='Copy selected events',command=self.copy);self.menu.add_command(label='Export filtered events',command=self.export)
        self.poll_id=root.after(100,self.poll);root.bind('<Destroy>',self.destroy,add='+');root.protocol('WM_DELETE_WINDOW',root.destroy)
        if archive:self.refresh()
    def destroy(self,e):
        if e.widget==self.root:
            try:self.root.after_cancel(self.poll_id)
            except tk.TclError:pass
    def context(self,e):
        row=self.table.identify_row(e.y)
        if row and row not in self.table.selection():self.table.selection_set(row)
        self.menu.tk_popup(e.x_root,e.y_root)
    def job(self,label,fn,done):
        if self.busy:return
        self.busy=True;self.status.set(label)
        for b in self.buttons:b.configure(state='disabled')
        def run():
            try:
                if self.guard:
                    with self.guard:r=fn()
                else:r=fn()
                self.q.put((done,r,None))
            except Exception as e:self.q.put((done,None,str(e)))
        threading.Thread(target=run,daemon=True).start()
    def poll(self):
        try:
            done,r,error=self.q.get_nowait();self.busy=False
            for b in self.buttons:b.configure(state='normal')
            if error:self.status.set('Failed: '+error);messagebox.showerror('ASA events',error,parent=self.root)
            else:done(r)
        except queue.Empty:pass
        self.poll_id=self.root.after(100,self.poll)
    def open(self):
        p=filedialog.askopenfilename(parent=self.root,filetypes=[('ASA archive','*.asa'),('All files','*')]);
        if not p:return
        use=messagebox.askyesnocancel('ASA events','Use a key file? No = archive password.',parent=self.root)
        if use is None:return
        if use:
            k=filedialog.askopenfilename(parent=self.root,title='Select key file');
            if not k:return
            wrapped=Path(k).read_bytes()[:5]==b'ASAK1';pw=simpledialog.askstring('ASA','Recovery-key password',show='*',parent=self.root) if wrapped else None
            if wrapped and pw is None:return
            op=lambda:asa_v2.open_archive(p,key=asa.unwrap_key(k,pw) if wrapped else asa.key_bytes(k))
        else:
            pw=simpledialog.askstring('ASA','Archive password',show='*',parent=self.root)
            if pw is None:return
            op=lambda:asa_v2.open_archive(p,password=pw)
        def loaded(a):self.archive=a;self.rows=[];self.warnings=[];self.refresh()
        self.job('Opening archive…',op,loaded)
    def refresh(self):
        if not self.archive:return
        recover=self.recover.get();a=self.archive
        def read():
            rows,warnings=events.read_events(a,recover=recover)
            for cp in Path(str(a.path)+'.checkpoints').glob('*.checkpoint'):
                try:
                    if not a.verify_checkpoint(cp):warnings.append('Checkpoint mismatch: '+str(cp))
                except Exception as e:warnings.append('Checkpoint unreadable: '+str(cp)+': '+str(e))
            return rows,warnings
        self.job('Reading and authenticating records…',read,self.loaded)
    def loaded(self,r):self.rows,self.warnings=r;self.render()
    def sort(self,key):self.reverse=not self.reverse if key==self.sortkey else False;self.sortkey=key;self.render()
    def render(self):
        if not hasattr(self,'table'):return
        selected={self.visible[int(i)]['event']['event_id'] for i in self.table.selection() if i.isdigit() and int(i)<len(self.visible)};pos=self.table.yview();self.visible=events.filter_events(self.rows,**{k:v.get() for k,v in self.filters.items()});self.visible.sort(key=lambda r:str(r.get(self.sortkey,r['event'].get(self.sortkey,''))),reverse=self.reverse);self.table.delete(*self.table.get_children());sel=[]
        for i,r in enumerate(self.visible):
            e=r['event'];self.table.insert('','end',iid=str(i),values=tuple(r.get(c,e.get(c,'')) for c in self.cols))
            if e['event_id'] in selected:sel.append(str(i))
        if sel:self.table.selection_set(sel)
        if pos:self.table.yview_moveto(pos[0])
        self.status.set(f'{len(self.visible)} / {len(self.rows)} event occurrences; {len(self.warnings)} warnings. '+('Review warnings; completeness not certified.' if self.warnings else 'Authenticated records read; available local checkpoints checked.'))
    def selected(self,e=None):
        ids=self.table.selection();s='\n\n'.join(json.dumps(self.visible[int(i)],ensure_ascii=False,indent=2) for i in ids if int(i)<len(self.visible));self.detail.configure(state='normal');self.detail.delete('1.0','end');self.detail.insert('1.0',s);self.detail.configure(state='disabled')
    def copy(self,e=None):
        s='\n'.join(json.dumps(self.visible[int(i)],ensure_ascii=False) for i in self.table.selection());self.root.clipboard_clear();self.root.clipboard_append(s)
    def show_warnings(self):
        win=tk.Toplevel(self.root);win.title('Integrity and recovery findings');t=tk.Text(win,wrap='word');t.pack(fill='both',expand=True);t.insert('1.0','\n'.join(self.warnings) or 'No findings reported.');t.configure(state='disabled')
    def export(self):
        if not self.visible:return
        p=filedialog.asksaveasfilename(parent=self.root,defaultextension='.jsonl',title='Export decrypted events (new file only)')
        if not p:return
        rows=list(self.visible);self.job('Exporting plaintext copy…',lambda:events.export(rows,p),lambda p:self.status.set('Exported '+str(p)))
