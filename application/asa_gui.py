"""General-purpose ASA explorer, also used by the Banknote Recorder."""
import tkinter as tk
from tkinter import ttk,filedialog,messagebox,simpledialog
from pathlib import Path
import json,threading,queue,uuid,os,sqlite3
from . import asa

class Explorer:
    def __init__(self,root,archive=None,readonly=False):
        self.root=root;self.a=archive;self.readonly=readonly;self.q=queue.Queue();self.busy=False;self.state=None;self.poll_id=None
        root.title('Axisore Sealed Archive — ASA 1');root.geometry('1000x660');root.minsize(700,420)
        top=ttk.Frame(root,padding=6);top.pack(fill='x');self.buttons=[]
        def button(t,fn):
            b=ttk.Button(top,text=t,command=fn);b.pack(side='left',padx=2);self.buttons.append(b)
        if not readonly:button('New archive',self.new);button('Open archive',self.open);button('Append files',self.add);button('Append folder',self.add_folder)
        button('Verify / refresh',self.refresh);button('Extract selected',self.extract);button('Recovery key',self.recovery_key);button('Checkpoint',self.checkpoint);button('Check checkpoint',self.check_cp)
        row=ttk.Frame(root,padding=6);row.pack(fill='x');ttk.Button(row,text='Export event ledger',command=self.export_events).pack(side='left');ttk.Button(row,text='Rebuild Banknote DB',command=self.rebuild).pack(side='left',padx=4);self.info=tk.StringVar(value='Open or create an archive.');ttk.Label(row,textvariable=self.info,wraplength=720).pack(side='left',padx=8,fill='x',expand=True)
        box=ttk.Frame(root);box.pack(fill='both',expand=True,padx=6);self.table=ttk.Treeview(box,columns=('path','bytes','state','time'),show='headings',selectmode='extended');self.table.pack(side='left',fill='both',expand=True)
        for c,w in [('path',430),('bytes',100),('state',115),('time',220)]:self.table.heading(c,text=c.title(),command=lambda c=c:self.sort(c));self.table.column(c,width=w,stretch=(c=='path'))
        scroll=ttk.Scrollbar(box,command=self.table.yview);scroll.pack(side='right',fill='y');self.table.configure(yscrollcommand=scroll.set);self.table.bind('<Control-a>',lambda e:self.table.selection_set(self.table.get_children()));self.table.bind('<Control-c>',self.copy);self.log=tk.Text(root,height=7,wrap='word');self.log.pack(fill='x',padx=6,pady=6);self.log.configure(state='disabled');self.poll_id=root.after(100,self.poll);root.bind('<Destroy>',self.destroyed,add='+');root.protocol('WM_DELETE_WINDOW',self.close)
        if archive:self.refresh()
    def destroyed(self,e):
        if e.widget is self.root and self.poll_id is not None:
            try:self.root.after_cancel(self.poll_id)
            except tk.TclError:pass
            self.poll_id=None
    def close(self):
        if self.busy:messagebox.showinfo('ASA','An operation is still running.',parent=self.root);return
        self.root.destroy()
    def copy(self,e=None):
        text='\n'.join('\t'.join(map(str,self.table.item(i,'values'))) for i in self.table.selection());self.root.clipboard_clear();self.root.clipboard_append(text)
    def sort(self,c):
        for j,i in enumerate(sorted(self.table.get_children(),key=lambda i:int(self.table.set(i,c)) if c=='bytes' else self.table.set(i,c).casefold())):self.table.move(i,'',j)
    def note(self,s):self.log.configure(state='normal');self.log.insert('end',str(s)+'\n');self.log.see('end');self.log.configure(state='disabled')
    def job(self,label,fn,done=None):
        if self.busy:return
        self.busy=True;self.info.set(label)
        def run():
            try:self.q.put((True,fn(),done))
            except Exception as e:self.q.put((False,repr(e),None))
        threading.Thread(target=run,daemon=True).start()
    def poll(self):
        try:
            while True:
                ok,value,done=self.q.get_nowait();self.busy=False
                if ok:
                    self.note('Completed: '+str(value)[:300] if not isinstance(value,dict) else 'Verification completed');self.info.set('Ready')
                    if done:done(value)
                else:self.info.set('Operation failed — original data retained');self.note(value);messagebox.showerror('ASA',value,parent=self.root)
        except queue.Empty:pass
        self.poll_id=self.root.after(100,self.poll)
    def password(self,prompt):return simpledialog.askstring('ASA',prompt,show='*',parent=self.root)
    def new(self):
        if self.busy:return
        p=filedialog.asksaveasfilename(parent=self.root,defaultextension='.asa',filetypes=[('ASA archive','*.asa')]);
        if not p:return
        pw=self.password('Archive password (keep a separate recovery key):')
        if not pw:return
        if pw!=self.password('Repeat archive password:'):messagebox.showerror('ASA','Passwords differ',parent=self.root);return
        def fn():
            if Path(str(p)+'.checkpoints').exists():raise ValueError('Existing checkpoint history for this path. Restore the old archive or select a new name.')
            asa.create(p,password=pw);return asa.Archive(p,password=pw)
        self.job('Creating archive',fn,self.loaded)
    def open(self):
        if self.busy:return
        p=filedialog.askopenfilename(parent=self.root,filetypes=[('ASA archive','*.asa'),('All files','*')]);
        if not p:return
        mode=messagebox.askyesnocancel('ASA','Open using a key file?\nYes: key/recovery key file\nNo: archive password',parent=self.root)
        if mode is None:return
        if mode:
            k=filedialog.askopenfilename(parent=self.root,title='Select .key or wrapped recovery key');
            if not k:return
            pw=self.password('Recovery-key password:') if Path(k).read_bytes()[:5]==b'ASAK1' else None
            if Path(k).read_bytes()[:5]==b'ASAK1' and pw is None:return
            fn=lambda:asa.Archive(p,key=asa.unwrap_key(k,pw) if pw is not None else asa.key_bytes(k))
        else:
            pw=self.password('Archive password:')
            if pw is None:return
            fn=lambda:asa.Archive(p,password=pw)
        self.job('Opening archive',fn,self.loaded)
    def loaded(self,a):self.a=a;self.refresh()
    def refresh(self):
        if self.a:self.job('Verifying archive…',self.a.scan,self.show)
    def show(self,s):
        self.state=s;selected=set(self.table.selection());self.table.delete(*self.table.get_children())
        for rid,v in s['files'].items():
            meta=v['meta'];self.table.insert('','end',iid=rid,values=(meta.get('relative_path',meta['filename']),v['bytes'],'Complete' if v['complete'] else 'Partial',meta.get('time','')))
        self.table.selection_set([i for i in selected if self.table.exists(i)]);self.info.set(f"{self.a.path.name}: {len(s['files'])} files; {len(s['event_ids'])} events; {len(s['gaps'])} damaged byte ranges; {len(s['chain_errors'])} chain errors")
        self.note(f"Authenticated head: {s['head']} — frame {s['seq']}")
        if s['gaps']:self.note('Damaged/unparsed byte ranges: '+str(s['gaps']))
        if s['chain_errors']:self.note('Chain errors: '+str(s['chain_errors']))
    def add(self):
        if not self.a or self.busy:return
        paths=filedialog.askopenfilenames(parent=self.root);self.append([(Path(p),Path(p).name) for p in paths])
    def add_folder(self):
        if not self.a or self.busy:return
        p=filedialog.askdirectory(parent=self.root)
        if p:
            root=Path(p);self.append([(f,root.name+'/'+f.relative_to(root).as_posix()) for f in root.rglob('*') if f.is_file() and not f.is_symlink() and f.resolve().is_relative_to(root.resolve())])
    def append(self,paths):
        if not paths:return
        def run():
            with self.a.writer() as w:
                cpdir=Path(str(self.a.path)+'.checkpoints')
                for cp in cpdir.glob('*.checkpoint'):
                    if not self.a.verify_checkpoint(cp,w.state):raise ValueError('Checkpoint verification failed: '+cp.name)
                w.record_gaps()
                for p,rel in paths:
                    if p.resolve()==self.a.path.resolve() or p.resolve()==Path(str(self.a.path)+'.lock').resolve():continue
                    w.file(p,{'relative_path':rel,'source_path':str(p)})
            self.a.checkpoint(cpdir/(uuid.uuid4().hex+'.checkpoint'))
            return self.a.scan()
        self.job('Appending files…',run,self.show)
    def extract(self):
        if not self.a or not self.state or self.busy:return
        ids=list(self.table.selection());
        if not ids:return
        broken=bool(self.state['chain_errors'])
        if broken and not messagebox.askyesno('Damaged archive','The chain is damaged. Recover only selected entries from the authenticated prefix? Later records cannot be certified.',parent=self.root):return
        partial=any(not self.state['files'][i]['complete'] for i in ids)
        if partial and not messagebox.askyesno('Partial recovery','Some records are incomplete. Extract authenticated chunks as partial files?',parent=self.root):return
        dest=filedialog.askdirectory(parent=self.root)
        if not dest:return
        def fn():
            for rid in ids:
                meta=self.state['files'][rid]['meta'];name=asa_safe_name(meta['filename']);base=Path(dest)/('ASA_'+rid);p=base/(name or 'file')
                if p.exists():p=Path(dest)/('ASA_'+rid+'_'+uuid.uuid4().hex)/(name or 'file')
                self.a.extract(rid,p,allow_partial=partial,allow_broken_chain=broken)
            return f'Extracted {len(ids)} file(s)'
        self.job('Extracting selected records…',fn)
    def recovery_key(self):
        if not self.a or self.busy:return
        p=filedialog.asksaveasfilename(parent=self.root,defaultextension='.asakey')
        if not p:return
        pw=self.password('Password for exported recovery key:')
        if not pw or pw!=self.password('Repeat recovery password:'):return
        self.job('Exporting wrapped recovery key…',lambda:asa.wrap_key(self.a.key,pw,p))
    def checkpoint(self):
        if not self.a or self.busy:return
        p=filedialog.asksaveasfilename(parent=self.root,defaultextension='.checkpoint')
        if p:self.job('Creating checkpoint…',lambda:self.a.checkpoint(p))
    def check_cp(self):
        if not self.a or self.busy:return
        p=filedialog.askopenfilename(parent=self.root)
        if p:self.job('Checking checkpoint…',lambda:self.a.verify_checkpoint(p),lambda ok:messagebox.showinfo('Checkpoint','Matches authenticated history' if ok else 'FAILED — archive or checkpoint differs',parent=self.root))
    def export_events(self):
        if not self.a or self.busy:return
        p=filedialog.asksaveasfilename(parent=self.root,defaultextension='.jsonl')
        if p:self.job('Exporting ledger…',lambda:export_events(self.a,p))
    def rebuild(self):
        if not self.a or self.busy:return
        p=filedialog.asksaveasfilename(parent=self.root,defaultextension='.sqlite3')
        if p:self.job('Reconstructing independent database…',lambda:rebuild_db(self.a,p))

def export_events(a,path):
    if a.scan()['chain_errors']:raise ValueError('Broken chain; cannot export ledger as complete')
    with Path(path).open('x',encoding='utf-8') as f:
        def cb(obj,s):
            if obj.get('kind')=='events':
                for row in obj['rows']:f.write(json.dumps(row,ensure_ascii=False)+'\n')
        a.scan(cb);f.flush();os.fsync(f.fileno())
    return path

def rebuild_db(a,path):
    if a.scan()['chain_errors']:raise ValueError('Broken chain; cannot rebuild ledger')
    p=Path(path)
    with p.open('xb'):pass
    db=sqlite3.connect(p)
    try:
        db.execute('CREATE TABLE events(seq INTEGER PRIMARY KEY AUTOINCREMENT,event_id TEXT UNIQUE NOT NULL,ts TEXT NOT NULL,kind TEXT NOT NULL,entity TEXT NOT NULL,session TEXT NOT NULL,collection TEXT NOT NULL,payload TEXT NOT NULL)')
        def cb(obj,s):
            if obj.get('kind')=='events':
                for r in obj['rows']:db.execute('INSERT INTO events(seq,event_id,ts,kind,entity,session,collection,payload) VALUES(?,?,?,?,?,?,?,?)',tuple(r[k] for k in ('seq','event_id','ts','kind','entity','session','collection','payload')))
        a.scan(cb);db.commit();db.executescript("CREATE TRIGGER events_no_update BEFORE UPDATE ON events BEGIN SELECT RAISE(ABORT,'Immutable event'); END;CREATE TRIGGER events_no_delete BEFORE DELETE ON events BEGIN SELECT RAISE(ABORT,'Immutable event'); END;");assert db.execute('PRAGMA integrity_check').fetchone()[0]=='ok'
    finally:db.close()
    return p


def asa_safe_name(name):
    import re
    name=re.sub(r'[<>:"/\\|?*\x00-\x1f]', '_',str(name)).strip(' .')[:180].rstrip(' .') or 'file'
    if name.split('.')[0].upper() in {'CON','PRN','AUX','NUL','CONIN$','CONOUT$'}|{f'{p}{i}' for p in ('COM','LPT') for i in '123456789¹²³'}:name='_'+name
    return name
