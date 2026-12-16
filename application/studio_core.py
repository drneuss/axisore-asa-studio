"""Unified ASA facade. Reference engines are unchanged; no in-place migration."""
from pathlib import Path
import contextlib, uuid, json, io, os, hashlib
from . import asa, asa_v2, asa_v3, asa_v31, asa_events, asa_v3_events
from .asa2_gui import export_events, rebuild_db
from .asa_gui import asa_safe_name

FORMATS=('1','2','3.0','3.1')
def version(a):
    return getattr(a,'format_revision','3.0' if getattr(a,'version',1)==3 else str(getattr(a,'version',1)))
def json_bytes(o):
    return json.dumps(o,ensure_ascii=False,indent=2,default=lambda x: sorted(x) if isinstance(x,set) else str(x)).encode('utf-8')
def new(path,fmt,*,password=None,key=None,parity=2,interval=32):
    path=Path(path)
    if Path(str(path)+'.checkpoints').exists():raise ValueError('Existing checkpoint history; choose another archive name')
    if fmt in ('1','2'):
        engine=asa if fmt=='1' else asa_v2
        k=engine.create(path,password=password,key=key);return engine.Archive(path,key=k)
    if fmt not in FORMATS:raise ValueError('Unknown format')
    return (asa_v3 if fmt=='3.0' else asa_v31).create(path,password=password,key=key,parity=parity,index_interval=interval)
def open_archive(path,fmt='Auto',lookahead=64,**cred):
    if cred.get('recovery'):
        a=asa_v31.Archive(path,lookahead=lookahead,**cred)
        if fmt not in ('Auto','3.x',version(a)):raise ValueError('Recovery kit format does not match selection')
        return a
    if fmt=='Auto':
        try:fmt=str(asa_v2.format_version(path))
        except ValueError:fmt='3.x'
    if fmt in ('1','2'):return (asa if fmt=='1' else asa_v2).Archive(path,**cred)
    a=asa_v31.Archive(path,lookahead=lookahead,**cred)
    if fmt in ('3.0','3.1') and version(a)!=fmt:raise ValueError('Authenticated format does not match selection')
    return a

def checkpoints(a):return tuple(sorted(Path(str(a.path)+'.checkpoints').glob('*.checkpoint')))
def auto_checkpoint(a):return a.checkpoint(Path(str(a.path)+'.checkpoints')/(uuid.uuid4().hex+'.checkpoint'))
@contextlib.contextmanager
def writer(a,parity=2,interval=32,damaged=False):
    fmt=version(a);cps=checkpoints(a)
    if fmt=='1':
        with a.writer() as w:
            for cp in cps:
                if not a.verify_checkpoint(cp,w.state):raise ValueError('Checkpoint mismatch: '+str(cp))
            w.record_gaps();yield w
    else:
        kw=dict(allow_damaged=damaged,index_interval=interval,checkpoints=cps)
        if fmt=='2':kw['parity']=parity
        with a.writer(**kw) as w:yield w

def append_files(a,paths,metadata,*,parity=2,interval=32,damaged=False,cancel=lambda:False,progress=lambda x:None):
    paths=list(paths);cpdir=Path(str(a.path)+'.checkpoints').resolve();live=a.path.resolve();lock=Path(str(a.path)+'.lock').resolve()
    for p,rel in paths:
        p=Path(p);r=p.resolve()
        if r in (live,lock) or r.is_relative_to(cpdir) or (p.exists() and os.path.samefile(p,live)):raise ValueError('Input includes live archive or checkpoint/lock: '+str(p))
    completed=[]
    with writer(a,parity,interval,damaged) as w:
        for n,(p,rel) in enumerate(paths):
            if cancel():break
            p=Path(p);progress(f'Appending {n+1}/{len(paths)}: {p.name}')
            m={**metadata,'relative_path':rel,'source_path':str(p.absolute())}
            try:
                r=w.file(p,m,cancel=cancel) if version(a)=='2' else w.file(p,m)
            except InterruptedError:break
            completed.append(r[0] if isinstance(r,tuple) else r)
    auto_checkpoint(a)
    return {'completed':completed,'requested':len(paths),'cancelled':cancel()}

def index(a,**kw):
    if version(a)=='1':raise ValueError('ASA v1 has no index records')
    with writer(a,**kw) as w:w.write_index()
    auto_checkpoint(a)

def catalogue(a,mode='quick'):
    fmt=version(a);full=mode=='verify' or fmt=='1'
    if fmt in ('1','2'):
        s=a.scan() if full else (a.forward_catalog() if mode=='forward' else a.fast_catalog(use_indexes=mode!='links'))
        rows={rid:{'meta':r['meta'],'bytes':r.get('bytes',0),'status':('Complete' if r['complete'] else 'Partial') if full else 'Catalogue only','raw':r} for rid,r in s['files'].items()}
    else:
        s=a.verify() if full else a.fast_catalog()
        if full:rows={rid:{'meta':r['meta'],'bytes':r.get('expected',{}).get('bytes',s['verification'][rid]['bytes_verified']) if r.get('expected') else s['verification'][rid]['bytes_verified'],'status':'Complete' if s['verification'][rid]['complete'] else 'Partial','raw':r} for rid,r in s['files'].items()}
        else:rows={rid:{'meta':r.get('file',{}),'bytes':r.get('bytes',0),'status':'Catalogue only','raw':r} for rid,r in s['files'].items()}
    findings={k:v for k,v in s.items() if k not in ('files','blocks','hashes','verification','event_ids')}
    if fmt.startswith('3'):findings['bootstrap_damage']=list(getattr(a,'bootstrap_damage',[]))
    if full:findings['external_checkpoints']={str(p):a.verify_checkpoint(p) for p in checkpoints(a)}
    return rows,findings,full

def strict_findings(a,s):
    return any(s.get(k) for k in ('chain_errors','gaps','damage','header_damage','bootstrap_damage','issues','invalid','tail','raw_ranges')) or bool(getattr(a,'bootstrap_damage',[]))

def extract(a,ids,dest,partial=False,cancel=lambda:False,progress=lambda x:None,tree=True):
    fmt=version(a);s=a.scan();result=[];dest=Path(dest);dest.mkdir(parents=True,exist_ok=False)
    if not partial and (strict_findings(a,s) or (fmt in ('1','2') and any(not x['complete'] for x in s['files'].values())) or any(not a.verify_checkpoint(cp) for cp in checkpoints(a))):raise ValueError('Archive integrity findings; explicit recovery required')
    for n,rid in enumerate(ids):
        if cancel():break
        r=s['files'][rid];m=r['meta'];c=m.get('custom',m);name=asa_safe_name(m.get('filename','file'));progress(f'Extracting {n+1}/{len(ids)}: {name}')
        # Each record has its own collision-free directory, with optional retained path.
        rel=str(c.get('relative_path','')).replace('\\','/');parts=[asa_safe_name(x) for x in rel.split('/')[:-1] if x not in ('','.','..')] if tree else []
        out=dest/('record-'+uuid.uuid4().hex)/Path(*parts)/name
        if fmt=='1' and not r['complete'] and partial:
            out=out.with_name(out.name+'.partial');out.mkdir(parents=True);manifest=[]
            def cb(o,seq):
                if o.get('id')==rid and o.get('kind')=='file.chunk':
                    b=asa.chunk_bytes(o);i=o['index'];p=out/f'chunk-{i:012d}-{seq}.bin';asa.exclusive(p,b);manifest.append({'file':p.name,'offset':i*asa.CHUNK,'length':len(b),'sha256':hashlib.sha256(b).hexdigest()})
            a.scan(cb);asa.exclusive(out/'recovery.json',json_bytes({'metadata':m,'chunks':manifest}))
        elif fmt in ('1','2'):out=a.extract(rid,out,allow_partial=partial,allow_broken_chain=partial)
        else:out=a.extract(rid,out,allow_partial=partial)
        result.append({'id':rid,'path':str(out),'partial':Path(out).is_dir()})
    asa.exclusive(dest/'extraction-manifest.json',json_bytes(result));return result

def damage(a,dest):
    fmt=version(a)
    if fmt=='2':return a.export_gaps(dest)
    if fmt!='1':return a.export_raw_damage(dest)
    s=a.scan();dest=Path(dest);dest.mkdir(parents=True,exist_ok=False);manifest=[]
    with a.path.open('rb') as f:
        for i,(lo,hi) in enumerate(s['gaps']):
            p=dest/f'range-{i:08d}.bin';f.seek(lo);left=hi-lo;h=hashlib.sha256()
            with p.open('xb') as out:
                while left:
                    b=f.read(min(left,1024*1024))
                    if not b:raise IOError('Unexpected EOF')
                    out.write(b);h.update(b);left-=len(b)
                out.flush();os.fsync(out.fileno())
            manifest.append(dict(file=p.name,offset=lo,length=hi-lo,sha256=h.hexdigest()))
    asa.exclusive(dest/'manifest.json',json_bytes({'ranges':manifest,'chain_errors':s['chain_errors']}));return dest

def recovery(a,path,password):
    return asa.wrap_key(a.key,password,path) if version(a) in ('1','2') else a.export_recovery(path,password)

def events(a,recover=False):
    if version(a) in ('1','2'):return asa_events.read_events(a,recover=recover)
    ev,warnings=asa_v3_events.read_events(a);seen={};rows=[]
    for e in ev:
        eid=e['event_id'];raw=asa_events.encode(e)
        if eid in seen:warnings.append(('Repeated' if seen[eid]==raw else 'Conflicting')+' event ID: '+eid)
        seen[eid]=raw;rows.append({'event':e,'state':'committed batch','source':'ASA v3 event reader'})
    return rows,warnings

def append_events(a,items,*,batch_size=64,parity=2,interval=32,damaged=False):
    if version(a)=='1':raise ValueError('ASA v1 supports native event rows only; use Native event import')
    if not 1<=batch_size<=1024:raise ValueError('Batch size 1–1024')
    es=[asa_events.validate(x) if 'schema' in x else asa_events.event(**x) for x in items];groups=[];group=[];size=0
    for e in es:
        n=len(asa_events.encode(e))+1
        if group and (len(group)>=batch_size or size+n>asa_events.MAX_BATCH):groups.append(group);group=[];size=0
        group.append(e);size+=n
    if group:groups.append(group)
    if not groups:raise ValueError('No events')
    with writer(a,parity,interval,damaged) as w:
        for group in groups:
            if version(a)=='2':asa_events.append_batch(w,group)
            else:
                data=b''.join(asa_events.encode(e)+b'\n' for e in group)
                w.stream(io.BytesIO(data),'events-'+uuid.uuid4().hex+'.jsonl',{'record_type':asa_events.RECORD,'event_count':len(group)})
    auto_checkpoint(a);return len(es)

def native_events(a,rows,**kw):
    if version(a) not in ('1','2'):raise ValueError('Native Banknote frames only supported in formats 1 and 2')
    if not isinstance(rows,list) or not rows or any(not isinstance(r,dict) or not isinstance(r.get('event_id'),str) for r in rows):raise ValueError('Expected nonempty array of native event rows with event_id')
    with writer(a,**kw) as w:w.events(rows)
    auto_checkpoint(a);return len(rows)
