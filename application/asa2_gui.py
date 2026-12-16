"""Version-aware standalone explorer. V1 archives are never converted in place."""
import tkinter as tk
from tkinter import ttk,filedialog,messagebox,simpledialog
from pathlib import Path
import json,threading,queue,uuid,os,sqlite3,datetime,traceback
from . import asa,asa_v2 as v2
from .asa_gui import Explorer as V1Explorer,asa_safe_name

def version(a):return getattr(a,'version',1)
def snapshot_ok(s):
    return not s['chain_errors'] and not any(not x.get('recovered',True) for x in s.get('damage',[])) and all(any(a<=lo and hi<=b for a,b in s.get('covered_gaps',[])) for lo,hi in s['gaps'])

def event_rows(a):
    rows=[]
    def cb(o,seq):
        if o.get('kind')=='events':rows.extend(o['rows'])
    s=a.scan(cb)
    if not snapshot_ok(s):raise ValueError('Archive is damaged or incomplete; cannot certify an entire event ledger')
    return rows

def export_events(a,path):
    rows=event_rows(a)
    with Path(path).open('x',encoding='utf-8') as f:
        for row in rows:f.write(json.dumps(row,ensure_ascii=False)+'\n')
        f.flush();os.fsync(f.fileno())
    return path

def rebuild_db(a,path):
    rows=event_rows(a);p=Path(path);asa.exclusive(p,b'');db=sqlite3.connect(p)
    try:
        db.execute('CREATE TABLE events(seq INTEGER PRIMARY KEY AUTOINCREMENT,event_id TEXT UNIQUE NOT NULL,ts TEXT NOT NULL,kind TEXT NOT NULL,entity TEXT NOT NULL,session TEXT NOT NULL,collection TEXT NOT NULL,payload TEXT NOT NULL)')
        db.executemany('INSERT INTO events(seq,event_id,ts,kind,entity,session,collection,payload) VALUES(?,?,?,?,?,?,?,?)',[tuple(r[k] for k in ('seq','event_id','ts','kind','entity','session','collection','payload')) for r in rows]);db.commit();db.executescript("CREATE TRIGGER events_no_update BEFORE UPDATE ON events BEGIN SELECT RAISE(ABORT,'Immutable event'); END;CREATE TRIGGER events_no_delete BEFORE DELETE ON events BEGIN SELECT RAISE(ABORT,'Immutable event'); END;")
        if db.execute('PRAGMA integrity_check').fetchone()[0]!='ok':raise IOError('Rebuilt database failed integrity check')
    finally:db.close()
    return p

class Explorer(V1Explorer):
    def __init__(self,root,archive=None,readonly=False):
        self.root=root;self.a=archive;self.readonly=readonly;self.q=queue.Queue();self.busy=False;self.state=None;self.poll_id=None;self.quick=False;self.rows={};self.sort_col=None;self.sort_reverse=False;self.cancel_event=threading.Event()
        self.logpath=Path(__file__).resolve().parents[1]/'logs'/('gui-'+uuid.uuid4().hex+'.txt');self.logpath.parent.mkdir(exist_ok=True)
        root.title('Axisore Sealed Archive 2.0.1 — ASA formats 1 & 2');root.geometry('1100x710');root.minsize(760,500)
        menu=tk.Menu(root);fm=tk.Menu(menu,tearoff=False);menu.add_cascade(label='File',menu=fm);root.configure(menu=menu)
        if not readonly:
            for t,fn in [('New ASA v2 archive',self.new),('Open archive',self.open),('Append files',self.add),('Append folder',self.add_folder)]:fm.add_command(label=t,command=fn)
        fm.add_separator();fm.add_command(label='Exit',command=self.close)
        tools=tk.Menu(menu,tearoff=False);menu.add_cascade(label='Tools',menu=tools)
        for t,fn in [('Recovery key',self.recovery_key),('External checkpoint',self.checkpoint),('Check checkpoint',self.check_cp),('Append index checkpoint',self.write_index),('Browse forwards (metadata only)',self.browse_forward),('Export raw damaged ranges',self.export_gaps),('Open standard event explorer',self.standard_event_explorer),('Export event ledger',self.export_events),('Rebuild Banknote DB',self.rebuild)]:tools.add_command(label=t,command=fn)
        top=ttk.Frame(root,padding=4);top.pack(fill='x');self.buttons=[]
        def row(parent,items):
            f=ttk.Frame(parent);f.pack(fill='x',pady=2)
            for t,fn in items:
                b=ttk.Button(f,text=t,command=fn);b.pack(side='left',padx=2);self.buttons.append(b)
            return f
        if not readonly:row(top,[('New v2 archive',self.new),('Open archive',self.open),('Append files',self.add),('Append folder',self.add_folder)])
        row(top,[('Browse quickly',self.browse),('Verify fully',self.refresh),('Extract selected',self.extract),('Record details',self.details),('Cancel job',self.cancel)])
        settings=ttk.Frame(top);settings.pack(fill='x',pady=3);ttk.Label(settings,text='Redundancy for new frames:').pack(side='left');self.parity=tk.StringVar(value='25% (2 of 8)');ttk.Combobox(settings,state='readonly',width=19,textvariable=self.parity,values=['None','12.5% (1 of 8)','25% (2 of 8)','50% (4 of 8)']).pack(side='left',padx=3);self.damaged=tk.BooleanVar(value=False);ttk.Checkbutton(settings,text='Permit explicit append to damaged archive',variable=self.damaged).pack(side='left',padx=8)
        indexbar=ttk.Frame(top);indexbar.pack(fill='x',pady=2);ttk.Label(indexbar,text='Append index every (completed files):').pack(side='left');self.index_interval=tk.StringVar(value='32');ttk.Combobox(indexbar,state='readonly',width=5,textvariable=self.index_interval,values=[str(i) for i in range(1,33)]).pack(side='left',padx=4)
        searchbar=ttk.Frame(top);searchbar.pack(fill='x');ttk.Label(searchbar,text='Search names, dates, centres, tags, metadata:').pack(side='left');self.query=tk.StringVar();e=ttk.Entry(searchbar,textvariable=self.query);e.pack(side='left',fill='x',expand=True,padx=4);ttk.Button(searchbar,text='Clear',command=lambda:self.query.set('')).pack(side='left');self.query.trace_add('write',lambda *_:self.render());root.bind('<Control-f>',lambda ev:e.focus_set())
        self.info=tk.StringVar(value='Open or create an archive.');ttk.Label(root,textvariable=self.info,wraplength=700,padding=6).pack(fill='x')
        box=ttk.Frame(root);box.pack(fill='both',expand=True,padx=6);box.columnconfigure(0,weight=1);box.rowconfigure(0,weight=1)
        self.table=ttk.Treeview(box,columns=('path','bytes','state','date','centre','time'),show='headings',selectmode='extended');self.table.grid(row=0,column=0,sticky='nsew')
        for c,w in [('path',260),('bytes',95),('state',135),('date',100),('centre',150),('time',190)]:self.table.heading(c,text=c.title(),command=lambda c=c:self.sort(c));self.table.column(c,width=w,stretch=(c=='path'),minwidth=65)
        scroll=ttk.Scrollbar(box,command=self.table.yview);scroll.grid(row=0,column=1,sticky='ns');horizontal=ttk.Scrollbar(box,orient='horizontal',command=self.table.xview);horizontal.grid(row=1,column=0,sticky='ew');self.table.configure(yscrollcommand=scroll.set,xscrollcommand=horizontal.set);self.table.bind('<Control-a>',lambda ev:self.table.selection_set(self.table.get_children()));self.table.bind('<Control-c>',self.copy);self.table.bind('<Double-1>',lambda e:self.details())
        self.log=tk.Text(root,height=7,wrap='word');self.log.pack(fill='x',padx=6,pady=6);self.log.configure(state='disabled');self.poll_id=root.after(100,self.poll);root.bind('<Destroy>',self.destroyed,add='+');root.protocol('WM_DELETE_WINDOW',self.close)
        if archive:self.browse()
    def note(self,s):
        super().note(s)
        with self.logpath.open('a',encoding='utf-8') as f:f.write(datetime.datetime.now(datetime.timezone.utc).isoformat()+' '+str(s)+'\n')
    def sort(self,c):
        self.sort_reverse=not self.sort_reverse if self.sort_col==c else False;self.sort_col=c
        for j,i in enumerate(sorted(self.table.get_children(),key=lambda i:int(self.table.set(i,c)) if c=='bytes' else self.table.set(i,c).casefold(),reverse=self.sort_reverse)):self.table.move(i,'',j)
    def job(self,label,fn,done=None):
        if self.busy:return
        self.cancel_event.clear();super().job(label,fn,done)
    def cancel(self):
        if self.busy:self.cancel_event.set();self.note('Cancellation requested. V2 appends stop between chunks; extraction stops between files; verification may finish first.')
    def loaded(self,a):self.a=a;self.state=None;self.rows={};self.render();self.browse()
    def new(self):
        if self.busy:return
        p=filedialog.asksaveasfilename(parent=self.root,defaultextension='.asa',filetypes=[('ASA archive','*.asa')]);
        if not p:return
        pw=self.password('Archive password (keep a separate recovery key):')
        if not pw:return
        if pw!=self.password('Repeat archive password:'):messagebox.showerror('ASA','Passwords differ',parent=self.root);return
        def fn():
            if Path(str(p)+'.checkpoints').exists():raise ValueError('Existing checkpoint history. Select a new path.')
            k=v2.create(p,password=pw);return v2.Archive(p,key=k)
        self.job('Creating v2 archive…',fn,self.loaded)
    def open(self):
        if self.busy:return
        p=filedialog.askopenfilename(parent=self.root,filetypes=[('ASA archive','*.asa'),('All files','*')]);
        if not p:return
        mode=messagebox.askyesnocancel('ASA','Open using a key file?\nYes: key/recovery key file\nNo: archive password',parent=self.root)
        if mode is None:return
        if mode:
            k=filedialog.askopenfilename(parent=self.root,title='Select key or wrapped recovery key')
            if not k:return
            with Path(k).open('rb') as f:wrapped=f.read(5)==b'ASAK1'
            pw=self.password('Recovery-key password:') if wrapped else None
            if wrapped and pw is None:return
            fn=lambda:v2.open_archive(p,key=asa.unwrap_key(k,pw) if wrapped else asa.key_bytes(k))
        else:
            pw=self.password('Archive password:')
            if pw is None:return
            fn=lambda:v2.open_archive(p,password=pw)
        self.job('Opening archive…',fn,self.loaded)
    def browse(self):
        if not self.a or self.busy:return
        if version(self.a)==1:self.refresh();return
        self.job('Reading authenticated metadata backwards…',self.a.fast_catalog,self.show_quick)
    def browse_forward(self):
        if not self.a or self.busy:return
        if version(self.a)==1:self.refresh();return
        self.job('Reading metadata forwards…',self.a.forward_catalog,self.show_quick)
    def show_quick(self,s):
        self.quick=True;self.state=None;self.rows=s['files'];self.render();self.info.set(f'{self.a.path.name} | ASA v2 | {len(self.rows)} completed entries | metadata only, payloads NOT verified | {s["indexes"]} index checkpoints');
        for x in s['issues']:self.note(x)
        self.note('Quick catalog excludes unfinished records. Use Verify fully for recovery and integrity checking.')
    def refresh(self):
        if self.a and not self.busy:self.job('Verifying complete archive…',self.a.scan,self.show)
    def show(self,s):
        self.quick=False;self.state=s;self.rows=s['files'];self.render();d=s.get('damage',[]);h=s.get('header_damage',[]);partial=sum(not r['complete'] for r in self.rows.values());self.info.set(f'{self.a.path.name} | ASA v{version(self.a)} | {len(self.rows)} files ({partial} partial) | {len(s["chain_errors"])} chain errors | {len(s["gaps"])} gaps | {len(d)} damaged frames | {len(h)} damaged global headers')
        self.note('Verified payloads; independently recoverable files are distinguished from archive-wide integrity.');self.note('Head: '+s['head'])
        for label,x in [('Gap ranges',s['gaps']),('Chain errors',s['chain_errors']),('Frame damage',d),('Global header damage',h)]:
            if x:self.note(label+': '+str(x))
    def render(self):
        if not hasattr(self,'table'):return
        term=self.query.get().casefold().strip();selected=set(self.table.selection());y=self.table.yview()[0] if self.table.get_children() else 0;self.table.delete(*self.table.get_children())
        for rid,r in self.rows.items():
            m=r['meta'];text=json.dumps(m,ensure_ascii=False,sort_keys=True).casefold()
            if term and not all(t in text for t in term.split()):continue
            st='Not verified' if r['complete'] is None else ('Complete' if r['complete'] else 'Partial')
            self.table.insert('','end',iid=rid,values=(m.get('relative_path',m.get('filename','unnamed')),r['bytes'],st,m.get('collection_date',m.get('date','')),m.get('centre',''),m.get('time','')))
        if self.sort_col:
            c=self.sort_col
            for j,i in enumerate(sorted(self.table.get_children(),key=lambda i:int(self.table.set(i,c)) if c=='bytes' else self.table.set(i,c).casefold(),reverse=self.sort_reverse)):self.table.move(i,'',j)
        self.table.selection_set([i for i in selected if self.table.exists(i)]);self.table.yview_moveto(y)
    def details(self):
        ids=self.table.selection()
        if not ids:return
        t=tk.Toplevel(self.root);t.title('Archived metadata');t.geometry('700x480');f=ttk.Frame(t);f.pack(fill='both',expand=True);box=tk.Text(f,wrap='word');box.pack(side='left',fill='both',expand=True);scroll=ttk.Scrollbar(f,command=box.yview);scroll.pack(side='right',fill='y');box.configure(yscrollcommand=scroll.set);box.insert('1.0',json.dumps({i:self.rows[i] for i in ids},indent=2,ensure_ascii=False));box.configure(state='disabled')
    def metadata(self):
        # One explicit batch metadata form; per-file source name/path remains distinct.
        t=tk.Toplevel(self.root);t.title('Metadata for this append');t.transient(self.root);t.grab_set();t.resizable(True,True);result=[];v={}
        for i,(key,label) in enumerate([('collection_date','Logical date'),('centre','Centre / collection'),('tags','Tags (comma-separated)'),('comments','Comments'),('record_type','Record type (optional)')]):
            ttk.Label(t,text=label).grid(row=i,column=0,sticky='w',padx=8,pady=4);v[key]=tk.StringVar();ttk.Entry(t,textvariable=v[key],width=50).grid(row=i,column=1,sticky='ew',padx=8,pady=4)
        ttk.Label(t,text='Additional custom JSON object (optional)').grid(row=5,column=0,columnspan=2,sticky='w',padx=8);text=tk.Text(t,height=5,width=60);text.grid(row=6,column=0,columnspan=2,sticky='nsew',padx=8,pady=4);t.columnconfigure(1,weight=1);t.rowconfigure(6,weight=1)
        def ok():
            try:
                raw=text.get('1.0','end').strip();m=json.loads(raw) if raw else {}
                if not isinstance(m,dict):raise ValueError('Custom JSON must be an object')
                for key,var in v.items():
                    if var.get().strip():m[key]=[s.strip() for s in var.get().split(',') if s.strip()] if key=='tags' else var.get().strip()
                if len(asa.enc(m))>14000:raise ValueError('Metadata is too large')
                result.append(m);t.destroy()
            except Exception as e:messagebox.showerror('Metadata',str(e),parent=t)
        ttk.Button(t,text='Append',command=ok).grid(row=7,column=0,pady=8);ttk.Button(t,text='Cancel',command=t.destroy).grid(row=7,column=1,pady=8);self.root.wait_window(t);return result[0] if result else None
    def append(self,paths):
        if not paths or not self.a or self.busy:return
        m=self.metadata()
        if m is None:return
        parity={'None':0,'12.5% (1 of 8)':1,'25% (2 of 8)':2,'50% (4 of 8)':4}[self.parity.get()];damaged=self.damaged.get();interval=int(self.index_interval.get());a=self.a;cpdir=Path(str(a.path)+'.checkpoints')
        if damaged and not messagebox.askyesno('Damaged archive','Allow a new append despite existing damage? Old bytes will remain untouched; this does not certify damaged history.',parent=self.root):return
        def run():
            with (a.writer(parity=parity,allow_damaged=damaged,index_interval=interval,checkpoints=tuple(cpdir.glob('*.checkpoint'))) if version(a)==2 else a.writer()) as w:
                if version(a)==1:
                    for cp in cpdir.glob('*.checkpoint'):
                        if not a.verify_checkpoint(cp,w.state):raise ValueError('Checkpoint mismatch: '+cp.name)
                    w.record_gaps()
                for p,rel in paths:
                    if self.cancel_event.is_set():break
                    if p.resolve() in (a.path.resolve(),Path(str(a.path)+'.lock').resolve()) or p.resolve().is_relative_to(cpdir.resolve()):continue
                    try:
                        if version(a)==2:w.file(p,{**m,'relative_path':rel,'source_path':str(p)},cancel=self.cancel_event.is_set)
                        else:w.file(p,{**m,'relative_path':rel,'source_path':str(p)})
                    except InterruptedError:break
            a.checkpoint(cpdir/(uuid.uuid4().hex+'.checkpoint'))
            return a.fast_catalog() if version(a)==2 else a.scan()
        self.job('Appending files…',run,self.show_quick if version(a)==2 else self.show)
    def export_gaps(self):
        if not self.a or self.busy:return
        if version(self.a)!=2:messagebox.showinfo('ASA','Raw damaged-range export is available for v2.',parent=self.root);return
        p=filedialog.askdirectory(parent=self.root)
        if p:self.job('Exporting raw damaged bytes…',lambda:self.a.export_gaps(Path(p)/('ASA_gaps_'+uuid.uuid4().hex)))
    def write_index(self):
        if not self.a or self.busy or self.readonly:return
        if version(self.a)!=2:messagebox.showinfo('ASA','Index checkpoints are a v2 feature.',parent=self.root);return
        def run():
            with self.a.writer(checkpoints=tuple(Path(str(self.a.path)+'.checkpoints').glob('*.checkpoint'))) as w:w.write_index()
            return self.a.fast_catalog()
        self.job('Appending index…',run,self.show_quick)
    def extract(self):
        if not self.a or self.busy:return
        ids=list(self.table.selection())
        if not ids:return
        dest=filedialog.askdirectory(parent=self.root)
        if not dest:return
        # Explicit permission for recovery; full verification is performed before writing.
        recovery=messagebox.askyesno('Recovery','Allow extraction of independently authenticated files and partial fragments if the archive is damaged?\nNo: require intact history and complete selected files.',parent=self.root)
        a=self.a
        def run():
            s=a.scan();count=0
            if not recovery and (not snapshot_ok(s) or s.get('damage') or s.get('header_damage')):raise ValueError('Archive-wide verification found damage; enable explicit recovery to proceed')
            for rid in ids:
                if self.cancel_event.is_set():break
                if rid not in s['files']:raise ValueError('Record is indexed but payload cannot be recovered: '+rid)
                r=s['files'][rid];m=r['meta'];name=asa_safe_name(m.get('filename','file'));p=Path(dest)/('ASA_'+rid+'_'+uuid.uuid4().hex)/name
                a.extract(rid,p,allow_partial=recovery,allow_broken_chain=recovery);count+=1
            return f'Extracted {count} selected records (partial v2 records are separate chunk directories with manifests)'
        self.job('Verifying and extracting…',run)
    def standard_event_explorer(self):
        if not self.a:return
        from .asa_event_gui import EventExplorer
        EventExplorer(tk.Toplevel(self.root),self.a)
    def export_events(self):
        if not self.a or self.busy:return
        p=filedialog.asksaveasfilename(parent=self.root,defaultextension='.jsonl')
        if p:self.job('Exporting ledger…',lambda:export_events(self.a,p))
    def rebuild(self):
        if not self.a or self.busy:return
        p=filedialog.asksaveasfilename(parent=self.root,defaultextension='.sqlite3')
        if p:self.job('Reconstructing independent database…',lambda:rebuild_db(self.a,p))
