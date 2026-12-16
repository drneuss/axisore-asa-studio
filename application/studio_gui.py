"""One desktop workspace for all ASA generations. Long operations run in a worker."""
import tkinter as tk
from tkinter import ttk, filedialog as fd, simpledialog as sd, messagebox as mb
from pathlib import Path
import json, threading, queue, uuid, traceback, datetime, os, sys, subprocess
from . import studio_core as core, asa, asa_events

ROOT=Path(__file__).resolve().parents[1]
class Studio:
    def __init__(self,root):
        self.root=root;self.a=None;self.rows={};self.events=[];self.warnings=[];self.findings={};self.full=False;self.busy=False;self.q=queue.Queue();self.stop=threading.Event();self.sorts={};self.controls=[];self.lookahead=64;self.keypath=None;self.pending_keypath=None;self.event_loaded=False
        self.logpath=ROOT/'logs'/('studio-'+uuid.uuid4().hex+'.log');self.logpath.parent.mkdir(exist_ok=True)
        root.title('Axisore ASA Studio 0.1.0');root.geometry('1200x780');root.minsize(820,550);root.protocol('WM_DELETE_WINDOW',self.close)
        self.status=tk.StringVar(value='Create or open an archive. No existing archive is converted.');self.identity=tk.StringVar(value='No archive open');self.parity=tk.StringVar(value='2');self.interval=tk.StringVar(value='32');self.damaged=tk.BooleanVar(value=False);self.search=tk.StringVar();self.event_recover=tk.BooleanVar(value=False)
        menu=tk.Menu(root);root.configure(menu=menu)
        groups=[('File',[('New archive…',self.new),('Open archive…',self.open),('Close archive',self.close_archive),('Generate raw key…',self.generate_key),('Append files…',self.add),('Append folder…',self.folder),('Extract selected…',self.extract),('Extract all…',lambda:self.extract(True)),('Exit',self.close)]),('Catalogue',[('Quick reverse catalogue',self.browse),('Forward catalogue (v2)',lambda:self.browse('forward')),('Completion links only (v2)',lambda:self.browse('links')),('Full verification',lambda:self.browse('verify')),('Append index',self.index),('Record details',self.details),('Preview / open selected',self.preview),('Export catalogue JSON',self.export_catalogue),('Export verification report',self.report)]),('Recovery',[('Export recovery key / kit',self.recovery),('Create external checkpoint',self.checkpoint),('Verify external checkpoint',self.check_cp),('Check all sidecar checkpoints',self.all_cp),('Export raw damaged ranges',self.damage),('Recover selected records',lambda:self.extract(recover=True)),('Resynchronisation lookahead',self.depth)]),('Events',[('Read standard event history',self.read_events),('Record standard event',self.new_event),('Import standard event JSON / JSONL',self.import_events),('Import native event rows (v1/v2)',self.native_import),('Export filtered standard events',self.event_export),('Export exact native ledger (v1/v2)',self.native_export),('Rebuild native Banknote database (v1/v2)',self.rebuild)]),('Help',[('About and format support',self.about),('Open documentation folder',lambda:self.open_external(ROOT/'documentation')),('Open session log',lambda:self.open_external(self.logpath))])]
        for name,items in groups:
            m=tk.Menu(menu,tearoff=False);menu.add_cascade(label=name,menu=m)
            for title,fn in items:m.add_command(label=title,command=lambda f=fn:self.call(f))
        top=ttk.Frame(root,padding=5);top.pack(fill='x')
        for actions in [[('New',self.new),('Open',self.open),('Append files',self.add),('Append folder',self.folder),('Extract selected',self.extract),('Preview',self.preview)],[('Browse',self.browse),('Verify fully',lambda:self.browse('verify')),('Record details',self.details),('Append index',self.index),('Recovery key / kit',self.recovery),('Export damage',self.damage)]]:
            bar=ttk.Frame(top);bar.pack(fill='x',pady=2)
            for title,fn in actions:self.button(bar,title,fn)
        settings=ttk.Frame(top);settings.pack(fill='x',pady=4)
        ttk.Label(settings,text='Parity shards (v2 append / new v3):').pack(side='left');ttk.Combobox(settings,textvariable=self.parity,values=['0','1','2','4'],state='readonly',width=4).pack(side='left',padx=4)
        ttk.Label(settings,text='Index interval:').pack(side='left');ttk.Spinbox(settings,textvariable=self.interval,from_=1,to=32,width=5).pack(side='left',padx=4)
        ttk.Checkbutton(settings,text='Explicit damaged-history append',variable=self.damaged).pack(side='left',padx=8)
        ttk.Label(top,textvariable=self.identity,wraplength=1100).pack(fill='x')
        self.tabs=ttk.Notebook(root);self.tabs.pack(fill='both',expand=True,padx=5)
        self.files_tab=ttk.Frame(self.tabs);self.events_tab=ttk.Frame(self.tabs);self.diagnostics=ttk.Frame(self.tabs)
        self.tabs.add(self.files_tab,text='Archive catalogue');self.tabs.add(self.events_tab,text='Events');self.tabs.add(self.diagnostics,text='Diagnostics / verification')
        row=ttk.Frame(self.files_tab,padding=4);row.pack(fill='x');ttk.Label(row,text='Search all metadata:').pack(side='left');self.entry=ttk.Entry(row,textvariable=self.search);self.entry.pack(side='left',fill='x',expand=True,padx=5);ttk.Button(row,text='Clear',command=lambda:self.search.set('')).pack(side='left');self.search.trace_add('write',lambda *_:self.render_files())
        self.table=self.tree(self.files_tab,('name','bytes','status','date','collection','tags'),(310,90,125,160,150,180))
        self.table.bind('<Double-1>',lambda _:self.call(self.details));self.context(self.table,[('Details',self.details),('Preview',self.preview),('Extract',self.extract),('Recover',lambda:self.extract(recover=True))])
        erow=ttk.Frame(self.events_tab,padding=4);erow.pack(fill='x')
        for title,fn in [('Read events',self.read_events),('New event',self.new_event),('Import',self.import_events),('Export filtered',self.event_export),('Details',self.event_details),('Warnings',self.event_warnings)]:self.button(erow,title,fn)
        ttk.Checkbutton(erow,text='Recover partial v1/v2 history',variable=self.event_recover).pack(side='left')
        self.filters={};fr=ttk.Frame(self.events_tab,padding=4);fr.pack(fill='x')
        for n,(key,label) in enumerate([('query','Search'),('severity','Severity'),('outcome','Outcome'),('application','Application'),('start','From YYYY-MM-DD'),('end','To YYYY-MM-DD')]):
            self.filters[key]=tk.StringVar();ttk.Label(fr,text=label).grid(row=n//3*2,column=n%3,sticky='w');en=ttk.Entry(fr,textvariable=self.filters[key]);en.grid(row=n//3*2+1,column=n%3,sticky='ew',padx=3);fr.columnconfigure(n%3,weight=1);self.filters[key].trace_add('write',lambda *_:self.render_events())
        self.etable=self.tree(self.events_tab,('timestamp','application','action','severity','outcome','state','message'),(175,130,150,80,90,120,250));self.etable.bind('<Double-1>',lambda _:self.event_details());self.context(self.etable,[('Details',self.event_details),('Export filtered',self.event_export)])
        self.diag=tk.Text(self.diagnostics,wrap='word',state='disabled');self.diag.pack(side='left',fill='both',expand=True);scroll=ttk.Scrollbar(self.diagnostics,command=self.diag.yview);scroll.pack(side='right',fill='y');self.diag.configure(yscrollcommand=scroll.set)
        bottom=ttk.Frame(root,padding=5);bottom.pack(fill='x');ttk.Label(bottom,textvariable=self.status,wraplength=820).pack(side='left',fill='x',expand=True);self.progress=ttk.Progressbar(bottom,mode='indeterminate',length=100);self.progress.pack(side='left',padx=5);ttk.Button(bottom,text='Cancel job',command=self.cancel).pack(side='right')
        root.bind('<Control-o>',lambda _:self.call(self.open));root.bind('<Control-n>',lambda _:self.call(self.new));root.bind('<Control-f>',lambda _: (self.tabs.select(self.files_tab),self.entry.focus_set()));root.bind('<F5>',lambda _:self.call(self.browse));self.timer=root.after(80,self.poll)
        self.note('Session started. Reference ASA engines retained unchanged.')
    def button(self,parent,title,fn):
        b=ttk.Button(parent,text=title,command=lambda:self.call(fn));b.pack(side='left',padx=2);self.controls.append(b)
    def tree(self,parent,cols,widths):
        p=ttk.Frame(parent);p.pack(fill='both',expand=True);p.rowconfigure(0,weight=1);p.columnconfigure(0,weight=1);t=ttk.Treeview(p,columns=cols,show='headings',selectmode='extended');t.grid(row=0,column=0,sticky='nsew')
        for c,w in zip(cols,widths):t.heading(c,text=c.title(),command=lambda c=c:self.sort(t,c));t.column(c,width=w,minwidth=55)
        sy=ttk.Scrollbar(p,command=t.yview);sy.grid(row=0,column=1,sticky='ns');sx=ttk.Scrollbar(p,orient='horizontal',command=t.xview);sx.grid(row=1,column=0,sticky='ew');t.configure(yscrollcommand=sy.set,xscrollcommand=sx.set)
        t.bind('<Control-a>',lambda _: (t.selection_set(t.get_children()),'break')[-1]);t.bind('<Control-c>',lambda _:self.copy(t));return t
    def context(self,t,items):
        menu=tk.Menu(t,tearoff=False)
        for title,fn in items:menu.add_command(label=title,command=lambda f=fn:self.call(f))
        menu.add_command(label='Copy rows',command=lambda:self.copy(t));menu.add_command(label='Select all',command=lambda:t.selection_set(t.get_children()))
        def show(e):
            i=t.identify_row(e.y)
            if i and i not in t.selection():t.selection_set(i)
            menu.tk_popup(e.x_root,e.y_root)
        t.bind('<Button-3>',show)
    def copy(self,t):self.root.clipboard_clear();self.root.clipboard_append('\n'.join('\t'.join(map(str,t.item(i,'values'))) for i in t.selection()));return 'break'
    def sort(self,t,c,toggle=True):
        old,rev=self.sorts.get(t,(None,False));rev=not rev if toggle and c==old else (rev if not toggle else False);self.sorts[t]=(c,rev)
        def key(i):
            s=t.set(i,c);return int(s or 0) if c=='bytes' else s.casefold()
        for n,i in enumerate(sorted(t.get_children(),key=key,reverse=rev)):t.move(i,'',n)
    def render(self,t,items):
        sel=t.selection();y=t.yview()[0] if t.get_children() else 0;x=t.xview()[0] if t.get_children() else 0
        existing=set(t.get_children());keep=set()
        for i,vals in items:
            keep.add(i)
            if i in existing:t.item(i,values=vals)
            else:t.insert('','end',iid=i,values=vals)
        if existing-keep:t.delete(*(existing-keep))
        if t in self.sorts:self.sort(t,self.sorts[t][0],False)
        t.selection_set([i for i in sel if i in keep]);t.yview_moveto(y);t.xview_moveto(x)
    def render_files(self):
        if not hasattr(self,'table'):return
        terms=self.search.get().casefold().split();items=[]
        for rid,r in self.rows.items():
            m=r['meta'];c=m.get('custom',m)
            if not all(t in core.json_bytes(m).decode().casefold() for t in terms):continue
            items.append((rid,(c.get('relative_path',m.get('filename','')),r['bytes'],r['status'],c.get('collection_date',c.get('logical_date',m.get('time',m.get('date','')))),c.get('centre',''),str(c.get('tags','')))))
        self.render(self.table,items)
    def render_events(self):
        if not hasattr(self,'etable'):return
        self.filtered=asa_events.filter_events(self.events,**{k:v.get().strip() for k,v in self.filters.items()});items=[]
        # Stable occurrence identity, including repeated event IDs.
        lookup={id(r):i for i,r in enumerate(self.events)}
        for r in self.filtered:
            e=r['event'];items.append((str(lookup[id(r)]),(e['timestamp'],e['application'],e['action'],e['severity'],e['outcome'],r['state'],e.get('message',''))))
        self.render(self.etable,items)
    def note(self,s):
        stamp=datetime.datetime.now(datetime.timezone.utc).isoformat();line=f'{stamp} {s}\n'
        with self.logpath.open('a',encoding='utf-8') as f:f.write(line)
        self.diag.configure(state='normal');self.diag.insert('end',line);self.diag.see('end');self.diag.configure(state='disabled')
    def call(self,fn):
        if self.busy:return
        try:fn()
        except Exception as e:self.note(traceback.format_exc());mb.showerror('ASA Studio',str(e),parent=self.root)
    def job(self,label,fn,done=None):
        if self.busy:return
        self.busy=True;self.stop.clear();self.status.set(label);self.note(label);self.progress.start(12)
        for b in self.controls:b.configure(state='disabled')
        def run():
            try:self.q.put(('done',fn(),done))
            except Exception:self.q.put(('error',traceback.format_exc(),None))
        threading.Thread(target=run,daemon=True).start()
    def emit(self,s):self.q.put(('progress',s,None))
    def poll(self):
        try:
            while True:
                typ,data,done=self.q.get_nowait()
                if typ=='progress':self.status.set(data);continue
                self.busy=False;self.progress.stop()
                for b in self.controls:b.configure(state='normal')
                if typ=='error':self.note(data);self.status.set('Failed — see diagnostics. Previously written bytes retained.');mb.showerror('ASA Studio',data.splitlines()[-1],parent=self.root)
                else:
                    self.status.set('Completed.');self.note('Operation returned successfully.')
                    if done:self.call(lambda:done(data))
        except queue.Empty:pass
        self.timer=self.root.after(80,self.poll)
    def cancel(self):
        if self.busy:self.stop.set();self.status.set('Cancellation requested — at next supported boundary.');self.note('Cancellation requested; verification and current legacy/v3 file may finish first.')
    def close(self):
        if self.busy:mb.showinfo('ASA Studio','Operation running. Request cancellation or close after completion.',parent=self.root);return
        self.root.after_cancel(self.timer);self.root.destroy()
    def require(self):
        if self.a is None:raise ValueError('Open an archive first')
        return self.a
    def close_archive(self):self.a=None;self.keypath=None;self.rows={};self.events=[];self.warnings=[];self.event_loaded=False;self.findings={};self.full=False;self.render_files();self.render_events();self.identity.set('No archive open')
    def ask_choice(self,title,label,values,default):
        t=tk.Toplevel(self.root);t.title(title);t.transient(self.root);t.grab_set();v=tk.StringVar(value=default);result=[];ttk.Label(t,text=label,padding=8).pack();ttk.Combobox(t,values=values,state='readonly',textvariable=v,width=32).pack(padx=8,pady=5);ttk.Button(t,text='OK',command=lambda:(result.append(v.get()),t.destroy())).pack(pady=5);self.root.wait_window(t);return result[0] if result else None
    def password(self,title,repeat=False):
        pw=sd.askstring('Credentials',title,show='*',parent=self.root)
        if pw is None:return None
        if not pw:raise ValueError('Empty passwords not permitted')
        if repeat and pw!=sd.askstring('Credentials','Repeat password',show='*',parent=self.root):raise ValueError('Passwords differ')
        return pw
    def generate_key(self):
        p=fd.asksaveasfilename(parent=self.root,defaultextension='.key')
        if p:self.job('Generating raw credential…',lambda:asa.new_key(p),lambda x:self.status.set('Key saved: '+str(x)))
    def credentials(self,new=False):
        choices=['Password','Existing raw key','Generate new raw key'] if new else ['Password','Raw or wrapped legacy key','Encrypted v3 recovery kit']
        mode=self.ask_choice('Credentials','Credential type',choices,'Password');self.pending_keypath=None
        if mode is None:return None
        if mode=='Password':
            pw=self.password('New archive password' if new else 'Archive password',new);return {'password':pw} if pw is not None else None
        if mode=='Generate new raw key':
            p=fd.asksaveasfilename(parent=self.root,defaultextension='.key')
            if not p:return None
            asa.new_key(p);self.pending_keypath=Path(p);return {'key':asa.key_bytes(p)}
        p=fd.askopenfilename(parent=self.root,title='Select credential file')
        if not p:return None
        self.pending_keypath=Path(p)
        if mode=='Encrypted v3 recovery kit':
            pw=self.password('Recovery kit password');return {'recovery':p,'password':pw} if pw is not None else None
        with open(p,'rb') as f:wrapped=f.read(5)==b'ASAK1'
        if wrapped and not new:
            pw=self.password('Wrapped key password');return {'key':asa.unwrap_key(p,pw)} if pw is not None else None
        return {'key':asa.key_bytes(p)}
    def settings(self,confirm=True):
        p=int(self.parity.get());i=int(self.interval.get());d=self.damaged.get()
        if p not in (0,1,2,4) or not 1<=i<=32:raise ValueError('Invalid parity/index interval')
        if d and confirm and not mb.askyesno('Damaged history','Explicitly permit append to damaged history where supported? Existing bytes remain. This does not certify old history.',parent=self.root):return None
        return dict(parity=p,interval=i,damaged=d)
    def new(self):
        fmt=self.ask_choice('New archive','Select ASA format (2 uses engine 2.0.1)',core.FORMATS,'3.1')
        if not fmt:return
        p=fd.asksaveasfilename(parent=self.root,defaultextension='.asa',filetypes=[('ASA archive','*.asa'),('All files','*')])
        if not p:return
        if Path(p).exists():raise FileExistsError('Existing files cannot be overwritten')
        kw=self.credentials(True)
        if kw is None:return
        opts=self.settings(False);opts.pop('damaged');self.job('Creating ASA '+fmt+'…',lambda:core.new(p,fmt,**kw,**opts),self.loaded)
    def open(self):
        p=fd.askopenfilename(parent=self.root,filetypes=[('ASA archive','*.asa'),('All files','*')])
        if not p:return
        fmt=self.ask_choice('Open archive','Auto-detect or force known format for recovery',['Auto',*core.FORMATS],'Auto')
        if not fmt:return
        kw=self.credentials()
        if kw is None:return
        self.job('Authenticating archive…',lambda:core.open_archive(p,fmt,self.lookahead,**kw),self.loaded)
    def loaded(self,a):
        self.a=a;self.keypath=self.pending_keypath;self.rows={};self.events=[];self.warnings=[];self.event_loaded=False;self.findings={};self.full=False;self.render_files();self.render_events();self.damaged.set(False)
        if core.version(a).startswith('3'):self.parity.set(str(a.parity));self.interval.set(str(a.interval))
        self.identity.set(f'{a.path} | ASA {core.version(a)}'+(f' | {a.parity}/8 parity (fixed)' if core.version(a).startswith('3') else ''));self.browse()
    def browse(self,mode='quick'):
        a=self.require()
        if mode in ('forward','links') and core.version(a)!='2':raise ValueError('Explicit forward/link-only metadata catalogue is a v2 feature; use full verification for other formats')
        self.job('Full verification…' if mode=='verify' else 'Reading catalogue…',lambda:core.catalogue(a,mode),self.catalogued)
    def catalogued(self,result):
        self.rows,self.findings,self.full=result;self.render_files();self.status.set(f'{len(self.rows)} records | '+('Payload verification performed; see findings' if self.full else 'Metadata only — payloads not verified'));self.note(core.json_bytes(self.findings).decode())
    def editor(self,title,initial):
        t=tk.Toplevel(self.root);t.title(title);t.geometry('720x480');t.transient(self.root);t.grab_set();result=[];box=tk.Text(t,wrap='word');box.pack(fill='both',expand=True,padx=5,pady=5);box.insert('1.0',initial);bar=ttk.Frame(t);bar.pack(fill='x');ttk.Button(bar,text='OK',command=lambda:(result.append(box.get('1.0','end-1c')),t.destroy())).pack(side='left');ttk.Button(bar,text='Cancel',command=t.destroy).pack(side='left');self.root.wait_window(t);return result[0] if result else None
    def show_text(self,title,data):
        t=tk.Toplevel(self.root);t.title(title);t.geometry('820x540');box=tk.Text(t,wrap='word');box.pack(side='left',fill='both',expand=True);s=ttk.Scrollbar(t,command=box.yview);s.pack(side='right',fill='y');box.configure(yscrollcommand=s.set);box.insert('1.0',data);box.configure(state='disabled')
    def metadata(self):
        raw=self.editor('Append metadata — optional JSON (remove unused fields)',json.dumps({'collection_date':'','centre':'','tags':[],'comments':''},indent=2))
        if raw is None:return None
        m=json.loads(raw or '{}');
        if not isinstance(m,dict):raise ValueError('Metadata must be a JSON object')
        return {k:v for k,v in m.items() if v not in ('',[],None)}
    def add(self):
        self.require();ps=fd.askopenfilenames(parent=self.root)
        if ps:self.append([(Path(p),Path(p).name) for p in ps])
    def folder(self):
        self.require();p=fd.askdirectory(parent=self.root)
        if p:
            base=Path(p);self.append([(f,str(f.relative_to(base))) for f in base.rglob('*') if f.is_file() and not f.is_symlink()])
    def append(self,paths):
        a=self.require();m=self.metadata()
        if m is None:return
        if self.keypath and any(p.resolve()==self.keypath.resolve() for p,_ in paths):raise ValueError('Input includes selected credential file')
        opts=self.settings()
        if opts is None:return
        self.job('Appending files…',lambda:core.append_files(a,paths,m,**opts,cancel=self.stop.is_set,progress=self.emit),lambda result:(self.note(str(result)),self.invalidate_events(),self.browse()))
    def invalidate_events(self):
        self.events=[];self.warnings=[];self.event_loaded=False;self.render_events()
    def index(self):
        a=self.require();opts=self.settings()
        if opts is not None:self.job('Appending index…',lambda:core.index(a,**opts),lambda _:self.browse())
    def details(self):
        ids=self.table.selection()
        if ids:self.show_text('Archived record details',core.json_bytes({i:self.rows[i] for i in ids}).decode())
    def extract(self,all_files=False,recover=False):
        a=self.require();ids=list(self.rows if all_files else self.table.selection())
        if not ids:return
        d=fd.askdirectory(parent=self.root,title='Destination (new unique extraction directory will be created)')
        if not d:return
        if recover and not mb.askyesno('Recovery','Export surviving authenticated fragments and/or independently recoverable files? Partial records are not complete files.',parent=self.root):return
        out=Path(d)/('ASA-extract-'+uuid.uuid4().hex);self.job('Extracting selected records…',lambda:core.extract(a,ids,out,recover,self.stop.is_set,self.emit),lambda r:self.status.set(f'{len(r)} record outputs retained in {out}'))
    def preview(self):
        a=self.require();ids=self.table.selection()
        if len(ids)!=1:raise ValueError('Select one record for preview')
        if not mb.askyesno('Preview','A verified plaintext copy will be retained in the local previews folder and opened externally. Continue?',parent=self.root):return
        out=ROOT/'previews'/uuid.uuid4().hex;self.job('Preparing verified preview…',lambda:core.extract(a,list(ids),out),lambda r:self.open_external(Path(r[0]['path'])))
    def open_external(self,path):
        if os.name=='nt':os.startfile(str(path))
        else:subprocess.Popen(['xdg-open',str(path)])
    def export_catalogue(self):
        self.require();p=fd.asksaveasfilename(parent=self.root,defaultextension='.json')
        if p:self.job('Exporting catalogue…',lambda:asa.exclusive(p,core.json_bytes({'format':core.version(self.a),'verified':self.full,'records':self.rows,'findings':self.findings})))
    def report(self):
        a=self.require();p=fd.asksaveasfilename(parent=self.root,defaultextension='.json')
        if p:self.job('Verifying and writing report…',lambda:asa.exclusive(p,core.json_bytes(core.catalogue(a,'verify'))))
    def recovery(self):
        a=self.require();p=fd.asksaveasfilename(parent=self.root,defaultextension='.asakey' if core.version(a) in ('1','2') else '.asarecovery')
        if p:
            pw=self.password('Password for recovery material',True)
            if pw:self.job('Exporting encrypted recovery material…',lambda:core.recovery(a,p,pw))
    def checkpoint(self):
        a=self.require();p=fd.asksaveasfilename(parent=self.root,defaultextension='.checkpoint')
        if p:self.job('Creating checkpoint…',lambda:a.checkpoint(p))
    def check_cp(self):
        a=self.require();p=fd.askopenfilename(parent=self.root)
        if p:self.job('Authenticating checkpoint…',lambda:a.verify_checkpoint(p),lambda ok:mb.showinfo('Checkpoint','PASS' if ok else 'FAIL — prefix/head mismatch or invalid checkpoint',parent=self.root))
    def all_cp(self):
        a=self.require();self.job('Checking sidecar checkpoints…',lambda:{str(p):a.verify_checkpoint(p) for p in core.checkpoints(a)},lambda r:self.show_text('Checkpoint results',core.json_bytes(r).decode()))
    def depth(self):
        n=sd.askinteger('Resynchronisation','Logical slot lookahead (1–4096)',initialvalue=self.lookahead,minvalue=1,maxvalue=4096,parent=self.root)
        if n:
            self.lookahead=n
            if getattr(self.a,'marked',False):self.a.lookahead=n;self.a._cache_stat=None;self.browse()
    def damage(self):
        a=self.require();p=fd.askdirectory(parent=self.root)
        if p:self.job('Exporting raw damaged ranges…',lambda:core.damage(a,Path(p)/('damage-'+uuid.uuid4().hex)),lambda r:self.status.set(str(r)))
    def read_events(self):
        a=self.require();recover=self.event_recover.get();self.job('Reading event history…',lambda:core.events(a,recover),self.event_result)
    def after_event_append(self):
        a=self.require();recover=self.event_recover.get();self.job('Refreshing catalogue and event history…',lambda:(core.catalogue(a),core.events(a,recover)),lambda r:(self.catalogued(r[0]),self.event_result(r[1])))
    def event_result(self,r):self.events,self.warnings=r;self.event_loaded=True;self.render_events();self.tabs.select(self.events_tab);self.status.set(f'{len(self.events)} event occurrences; {len(self.warnings)} findings');self.note(core.json_bytes(self.warnings).decode())
    def event_details(self):
        self.show_text('Event details',core.json_bytes([self.events[int(i)] for i in self.etable.selection()]).decode())
    def event_warnings(self):self.show_text('Event findings',core.json_bytes(self.warnings).decode())
    def event_export(self):
        if not self.event_loaded:raise ValueError('Read events first')
        p=fd.asksaveasfilename(parent=self.root,defaultextension='.jsonl');rows=list(self.filtered)
        if p:self.job('Exporting filtered events…',lambda:asa_events.export(rows,p))
    def new_event(self):
        self.require();raw=self.editor('Standard event (JSON)',json.dumps({'application':'ASA Studio','action':'','severity':'info','outcome':'recorded','message':'','metadata':{}},indent=2))
        if raw is not None:self.submit_events([json.loads(raw)],1)
    def read_input(self):
        p=fd.askopenfilename(parent=self.root,filetypes=[('JSON or JSONL','*.json *.jsonl'),('All files','*')])
        if not p:return None
        raw=Path(p).read_text(encoding='utf-8-sig')
        try:obj=json.loads(raw);return obj if isinstance(obj,list) else [obj]
        except json.JSONDecodeError:return [json.loads(line) for line in raw.splitlines() if line.strip()]
    def import_events(self):
        self.require();items=self.read_input()
        if items:
            n=sd.askinteger('Batch size','Events per batch (1 = immediate)',initialvalue=64,minvalue=1,maxvalue=1024,parent=self.root)
            if n:self.submit_events(items,n)
    def submit_events(self,items,n):
        a=self.require();opts=self.settings()
        if opts is not None:self.job('Appending standard events…',lambda:core.append_events(a,items,batch_size=n,**opts),lambda _:self.after_event_append())
    def native_import(self):
        a=self.require();rows=self.read_input();opts=self.settings() if rows else None
        if opts is not None:self.job('Appending exact native event rows…',lambda:core.native_events(a,rows,**opts),lambda _:self.after_event_append())
    def native_export(self):
        a=self.require()
        if core.version(a) not in ('1','2'):raise ValueError('Native ledger only exists in ASA v1/v2')
        p=fd.asksaveasfilename(parent=self.root,defaultextension='.jsonl')
        if p:self.job('Exporting native event rows…',lambda:core.export_events(a,p))
    def rebuild(self):
        a=self.require()
        if core.version(a) not in ('1','2'):raise ValueError('Native Banknote reconstruction is ASA v1/v2 only')
        p=fd.asksaveasfilename(parent=self.root,defaultextension='.sqlite3')
        if p:self.job('Rebuilding separate database…',lambda:core.rebuild_db(a,p))
    def about(self):self.show_text('ASA Studio 0.1.0','Axisore Precision Solutions\nASA Studio — initial unified release\n\nFormats 1, 2 (2.0.1), 3.0 and 3.1. No conversion or destructive archive editing.\nSee documentation/Studio_Manual.txt and Studio_Acceptance.txt for feature applicability, tests and limitations.\nReference engines and original packages retained.')
