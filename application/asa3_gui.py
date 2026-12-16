"""Desktop interface for the v3 engine. Read-only operations do not mutate archives."""
import tkinter as tk
from tkinter import ttk,filedialog,messagebox,simpledialog
from pathlib import Path
import json,threading,queue,uuid
from . import asa_v31 as v,asa,asa_v3_events

class Explorer:
    def __init__(self,root):
        self.root=root;self.a=None;self.rows={};self.q=queue.Queue();self.busy=False;self.controls=[];self.closed=False;self.lookahead=v.DEFAULT_LOOKAHEAD
        root.title('Axisore Sealed Archive 3.1.0');root.geometry('1050x650');root.minsize(800,500);root.protocol('WM_DELETE_WINDOW',self.close)
        for actions in [[('New v3.1',self.new),('Open v3 / v3.1',self.open),('Append files',self.append),('Append folder',self.folder),('Browse',self.browse),('Verify fully',self.verify)],[('Extract selected',self.extract),('Record details',self.details),('Append index',self.index),('Create checkpoint',self.checkpoint),('Check checkpoint',self.check_cp)],[('Export recovery kit',self.recovery),('Export damage',self.damage),('Event view',self.events),('Recovery lookahead',self.resync_depth)]]:
            bar=ttk.Frame(root);bar.pack(fill='x',padx=4,pady=2)
            for label,fn in actions:
                b=ttk.Button(bar,text=label,command=lambda fn=fn:self.call(fn));b.pack(side='left',padx=2);self.controls.append(b)
        row=ttk.Frame(root);row.pack(fill='x',padx=5,pady=3)
        ttk.Label(row,text='Search metadata:').pack(side='left');self.query=tk.StringVar();e=ttk.Entry(row,textvariable=self.query);e.pack(side='left',fill='x',expand=True);self.query.trace_add('write',lambda *_:self.render())
        self.status=tk.StringVar(value='Open or create a v3 archive. Legacy launchers support v1/v2.');ttk.Label(root,textvariable=self.status,wraplength=900).pack(fill='x',padx=5)
        p=ttk.Frame(root);p.pack(fill='both',expand=True,padx=5,pady=5);p.columnconfigure(0,weight=1);p.rowconfigure(0,weight=1)
        self.table=ttk.Treeview(p,columns=('filename','bytes','date','centre','state'),show='headings',selectmode='extended');self.table.grid(row=0,column=0,sticky='nsew')
        for c in self.table['columns']:
            self.table.heading(c,text=c.title(),command=lambda c=c:self.sort(c));self.table.column(c,width=170,minwidth=70)
        sb=ttk.Scrollbar(p,command=self.table.yview);sb.grid(row=0,column=1,sticky='ns');self.table.configure(yscrollcommand=sb.set);self.table.bind('<Control-a>',lambda _:self.table.selection_set(self.table.get_children()));self.table.bind('<Double-1>',lambda _:self.call(self.details));self.table.bind('<Control-c>',lambda _:self.copy())
        hs=ttk.Scrollbar(p,orient='horizontal',command=self.table.xview);hs.grid(row=1,column=0,sticky='ew');self.table.configure(xscrollcommand=hs.set)
        self.poll_timer=self.root.after(80,self.poll)
    def call(self,fn):
        if self.busy:return
        try:fn()
        except Exception as e:messagebox.showerror('ASA',str(e),parent=self.root)
    def close(self):
        if self.busy:messagebox.showinfo('ASA','An operation is running. Close after completion.',parent=self.root);return
        self.closed=True
        if self.poll_timer is not None:self.root.after_cancel(self.poll_timer);self.poll_timer=None
        self.root.destroy()
    def job(self,label,fn,done=None):
        self.busy=True;self.status.set(label)
        for b in self.controls:b.configure(state='disabled')
        def run():
            try:self.q.put((True,fn(),done))
            except Exception as e:self.q.put((False,str(e),None))
        threading.Thread(target=run,daemon=True).start()
    def poll(self):
        self.poll_timer=None
        if self.closed:return
        try:
            ok,data,done=self.q.get_nowait();self.busy=False
            for b in self.controls:b.configure(state='normal')
            if ok:
                self.status.set('Completed.');
                if done:done(data)
            else:self.status.set('Failed: '+data);messagebox.showerror('ASA',data,parent=self.root)
        except queue.Empty:pass
        if not self.closed:self.poll_timer=self.root.after(80,self.poll)
    def require(self):
        if self.a is None:raise ValueError('Open an archive first')
        return self.a
    def password(self,title):return simpledialog.askstring('ASA',title,show='*',parent=self.root)
    def new(self):
        p=filedialog.asksaveasfilename(defaultextension='.asa',parent=self.root)
        if not p:return
        pw=self.password('New archive password')
        if pw is None:return
        if not pw or pw!=self.password('Repeat password'):raise ValueError('Passwords differ or empty')
        parity=simpledialog.askinteger('Redundancy','Parity shards (0, 1, 2 or 4; default 2)',initialvalue=2,minvalue=0,maxvalue=4,parent=self.root)
        if parity is None:return
        interval=simpledialog.askinteger('Index interval','Completed files per index (1–32)',initialvalue=32,minvalue=1,maxvalue=32,parent=self.root)
        if interval is None:return
        self.job('Creating archive…',lambda:v.create(p,password=pw,parity=parity,index_interval=interval),self.loaded)
    def open(self):
        p=filedialog.askopenfilename(parent=self.root)
        if not p:return
        mode=messagebox.askyesnocancel('Credential','Use a key or recovery kit?\nYes: select file\nNo: password',parent=self.root)
        if mode is None:return
        kw={}
        if mode:
            k=filedialog.askopenfilename(parent=self.root,title='Select 32-byte key or recovery kit')
            if not k:return
            if Path(k).stat().st_size==32:kw['key']=asa.key_bytes(k)
            else:
                pw=self.password('Recovery kit password')
                if pw is None:return
                kw.update(recovery=k,password=pw)
        else:
            pw=self.password('Archive password')
            if pw is None:return
            kw['password']=pw
        self.job('Opening archive…',lambda:v.Archive(p,lookahead=self.lookahead,**kw),self.loaded)
    def loaded(self,a):
        self.a=a;self.rows={};self.root.title('Axisore Sealed Archive 3.1.0 — format '+getattr(a,'format_revision','3.0'));self.browse()
    def resync_depth(self):
        n=simpledialog.askinteger('Recovery lookahead','Maximum logical slot gap to search (1–4096). Higher values can be slow.',initialvalue=self.lookahead,minvalue=1,maxvalue=4096,parent=self.root)
        if n is None:return
        self.lookahead=n
        if self.a is not None and getattr(self.a,'marked',False):
            self.a.lookahead=n;self.a._cache_stat=None;self.browse()
    def browse(self):
        a=self.require();self.job('Reading encrypted catalogue…',a.fast_catalog,self.show)
    def show(self,s):
        self.rows=s['files'];self.render();self.status.set(f'{len(self.rows)} catalogue records | parity {self.a.parity}/8 | {len(s.get("issues",[]))} reported issues | browse is not verification')
    def render(self):
        if not hasattr(self,'table'):return
        selected=set(self.table.selection());self.table.delete(*self.table.get_children());q=self.query.get().casefold()
        for rid,e in self.rows.items():
            if q not in json.dumps(e,ensure_ascii=False).casefold():continue
            m=e.get('file',{});c=m.get('custom',{});self.table.insert('','end',iid=rid,values=(m.get('filename',''),e.get('bytes',''),c.get('logical_date',m.get('date','')),c.get('centre',''),e.get('state','Catalogue only')))
        self.table.selection_set([i for i in selected if self.table.exists(i)])
    def sort(self,c):
        for n,i in enumerate(sorted(self.table.get_children(),key=lambda i:self.table.set(i,c))):self.table.move(i,'',n)
    def copy(self):
        self.root.clipboard_clear();self.root.clipboard_append('\n'.join('\t'.join(map(str,self.table.item(i,'values'))) for i in self.table.selection()))
    def details(self):
        ids=self.table.selection()
        if ids:messagebox.showinfo('Record details',json.dumps(self.rows[ids[0]],indent=2,ensure_ascii=False),parent=self.root)
    def append(self):
        self.require();files=filedialog.askopenfilenames(parent=self.root)
        if files:self.add_paths([(Path(p),{}) for p in files])
    def folder(self):
        self.require();p=filedialog.askdirectory(parent=self.root)
        if p:
            base=Path(p);files=[(f,{'relative_path':str(f.relative_to(base))}) for f in base.rglob('*') if f.is_file() and not f.is_symlink()];self.add_paths(files)
    def add_paths(self,files):
        a=self.require();raw=simpledialog.askstring('Metadata','Optional JSON object',initialvalue='{}',parent=self.root)
        if raw is None:return
        meta=json.loads(raw)
        if not isinstance(meta,dict):raise ValueError('Metadata must be an object')
        if any(f.resolve()==a.path.resolve() or f.resolve()==Path(str(a.path)+'.lock').resolve() for f,_ in files):raise ValueError('Cannot append the active archive or its lock')
        def run():
            with a.writer() as w:
                for f,m in files:w.file(f,{**meta,**m})
            return a.fast_catalog()
        self.job('Appending files…',run,self.show)
    def verify(self):
        a=self.require()
        def done(s):
            self.rows={rid:dict(x.get('expected',{}),file=x['meta'],state='Verified' if s['verification'][rid]['complete'] else 'Incomplete') for rid,x in s['files'].items()};self.render();self.status.set(f'Verification: {sum(x["complete"] for x in s["verification"].values())}/{len(self.rows)} files complete; {len(s["issues"])} issues; {len(s["damage"])} recovered damaged blocks');messagebox.showinfo('Verification', '\n'.join(s['issues'])[:8000] or 'No structural issues reported.',parent=self.root)
        self.job('Verifying complete contents…',a.verify,done)
    def extract(self):
        a=self.require();ids=self.table.selection()
        if not ids:return
        d=filedialog.askdirectory(parent=self.root)
        if not d:return
        partial=messagebox.askyesno('Recovery','Allow partial recovery for incomplete records?',parent=self.root)
        def run():
            for rid in ids:
                name=Path(self.rows[rid].get('file',{}).get('filename','file')).name.replace('\\','_').replace(':','_');a.extract(rid,Path(d)/(uuid.uuid4().hex+'_'+name),allow_partial=partial)
        self.job('Extracting…',run)
    def index(self):
        a=self.require()
        def run():
            with a.writer() as w:w.write_index()
            return a.fast_catalog()
        self.job('Appending index…',run,self.show)
    def checkpoint(self):
        a=self.require();p=filedialog.asksaveasfilename(parent=self.root,defaultextension='.checkpoint')
        if p:self.job('Creating checkpoint…',lambda:a.checkpoint(p))
    def check_cp(self):
        a=self.require();p=filedialog.askopenfilename(parent=self.root)
        if p:self.job('Checking checkpoint…',lambda:a.verify_checkpoint(p),lambda ok:messagebox.showinfo('Checkpoint','Verified' if ok else 'Mismatch',parent=self.root))
    def recovery(self):
        a=self.require();p=filedialog.asksaveasfilename(parent=self.root,defaultextension='.recovery')
        if not p:return
        pw=self.password('Recovery kit password')
        if pw and pw==self.password('Repeat recovery kit password'):self.job('Creating recovery kit…',lambda:a.export_recovery(p,pw))
    def damage(self):
        a=self.require();p=filedialog.askdirectory(parent=self.root)
        if p:self.job('Exporting damaged bytes…',lambda:a.export_raw_damage(Path(p)/('damage-'+uuid.uuid4().hex)))
    def events(self):
        a=self.require()
        def done(result):
            rows,warnings=result;t=tk.Toplevel(self.root);t.title('ASA events');box=tk.Text(t,wrap='word');box.pack(fill='both',expand=True);box.insert('1.0',json.dumps({'events':rows,'warnings':warnings},ensure_ascii=False,indent=2));box.configure(state='disabled')
        self.job('Reading events…',lambda:asa_v3_events.read_events(a),done)
