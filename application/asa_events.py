"""ASA Event Logging 1.0. Generic events are bounded JSONL logical files in ASA2.
Banknote native event frames retain exact historical rows and a standard projection.
No writes to an archive occur while reading. Passwords/keys are supplied by callers.
"""
from pathlib import Path
import datetime as dt, json, uuid, threading, hashlib, base64, zlib, os
from . import asa, asa_v2 as v2
SCHEMA='asa.event/1.0'; RECORD='asa.event.batch/1.0'; MAX_BATCH=1024*1024; MAX_EVENT=256*1024
SEVERITIES=('debug','info','notice','warning','error','critical','unknown')
OUTCOMES=('attempt','success','failure','cancelled','pending','recorded','unknown')
def now():return dt.datetime.now(dt.timezone.utc).isoformat(timespec='microseconds')
def encode(o):return json.dumps(o,ensure_ascii=False,allow_nan=False,sort_keys=True,separators=(',',':')).encode('utf-8')
def validate(e):
    if not isinstance(e,dict) or e.get('schema')!=SCHEMA:raise ValueError('Unsupported event schema')
    for k in ('event_id','timestamp','application','action','severity','outcome'):
        if not isinstance(e.get(k),str) or not e[k].strip():raise ValueError('Missing/invalid '+k)
    t=dt.datetime.fromisoformat(e['timestamp'].replace('Z','+00:00'))
    if t.utcoffset() is None:raise ValueError('Timestamp must include UTC offset')
    if e['severity'] not in SEVERITIES or e['outcome'] not in OUTCOMES:raise ValueError('Invalid severity or outcome')
    for k in ('operation_id','actor','entity_type','entity_id','message'):
        if k in e and not isinstance(e[k],str):raise ValueError('Invalid '+k)
    if not isinstance(e.get('metadata',{}),dict):raise ValueError('metadata must be an object')
    raw=encode(e)
    if len(raw)+1>MAX_EVENT:raise ValueError('Event exceeds 256 KiB; archive large evidence separately')
    return e

def event(application,action,*,event_id=None,timestamp=None,severity='info',outcome='recorded',operation_id='',actor='',entity_type='',entity_id='',message='',before=None,after=None,metadata=None):
    return validate(dict(schema=SCHEMA,event_id=event_id or uuid.uuid4().hex,timestamp=timestamp or now(),application=application,action=action,severity=severity,outcome=outcome,operation_id=operation_id,actor=actor,entity_type=entity_type,entity_id=entity_id,message=message,before=before,after=after,metadata={} if metadata is None else metadata))

def banknote_event(row,context=None):
    p=json.loads(row['payload']);d=p.get('details',{});kind=row['kind'];ctx=dict(context or {})
    # Do not infer a successful operation from mere existence of a historical record.
    result='recorded';severity='info';last=kind.split('.')[-1].lower()
    if last in ('failed','failure','error') or last.endswith('_failed'):result='failure';severity='error'
    elif last in ('started','requested','attempt') or last.endswith(('_started','_requested')):result='attempt'
    elif last in ('cancelled','canceled') or last.endswith(('_cancelled','_canceled')):result='cancelled'
    elif isinstance(d,dict) and d.get('error'):result='failure';severity='error'
    ctx.update(source_sequence=row['seq'],session_id=row['session'],collection_id=row['collection'],details=d)
    op=d.get('operation_id','') if isinstance(d,dict) else ''
    return event('Axisore Banknote Recorder',kind,event_id=str(row['event_id']),timestamp=row['ts'],severity=severity,outcome=result,operation_id=str(op or ''),entity_type=kind.split('.')[0],entity_id=str(row['entity']),before=p.get('before'),after=p.get('after'),metadata=ctx)

def append_banknote(w,row,context,**extra):
    """Same native event kind/rows as v0.2.6 for exact SQLite reconstruction."""
    # Legacy rows may be larger than the standard generic limit; always preserve original.
    frame={'kind':'events','rows':[row],**context,'event_kind':row['kind'],'logical_date':context.get('collection_date',''),**extra,'event_standard':SCHEMA}
    try:
        standard=banknote_event(row,context)
        if len(v2.enc({**frame,'standard_events':[standard]}))+4096<v2.MAX:frame['standard_events']=[standard]
        else:frame['standard_projection']='oversize-native-row'
    except (ValueError,TypeError,KeyError):frame['standard_projection']='native-row-only'
    return w.append(frame)

def append_batch(w,events):
    """Write one ordinary indexed logical file; no plaintext staging files."""
    ev=[validate(e) for e in events];data=b''.join(encode(e)+b'\n' for e in ev)
    if not ev or len(data)>MAX_BATCH:raise ValueError('Empty or oversized batch')
    rid=uuid.uuid4().hex;times=[e['timestamp'] for e in ev];apps=sorted({e['application'] for e in ev});m=dict(kind='file.start',id=rid,filename='events-'+rid+'.jsonl',time=v2.stamp(),source_size=len(data),record_type=RECORD,event_schema=SCHEMA,event_count=len(ev),first_timestamp=times[0],last_timestamp=times[-1],applications=apps[:10],previous_record_offset=w.last_logical,previous_completed_record_offset=w.completed[0] if w.completed else 0,previous_completed_file_offset=w.last_file_completion)
    if len(v2.enc(m))>16000:raise ValueError('Batch metadata too large')
    start=w.append(m);packed=zlib.compress(data,3);use=len(packed)<len(data)
    w.append(dict(kind='file.chunk',id=rid,index=0,encoding='zlib' if use else 'raw',data=base64.b64encode(packed if use else data).decode('ascii')))
    sha=hashlib.sha256(data).hexdigest();off=w.append(dict(kind='file.end',id=rid,meta=m,start=start,bytes=len(data),chunks=1,sha256=sha));w.flush();w.pending.append(dict(offset=off,meta=m,bytes=len(data),sha256=sha,start=start,chunks=1))
    if len(w.pending)>=w.interval:w.write_index()
    return rid

class Logger:
    """Immediate = return after fsync and checkpoint; batch = explicit volatile buffer.
    A failed flush retains pending events in memory. Retry IDs identify possible duplicates.
    Separate processes serialise through ASA's existing advisory writer lock.
    """
    def __init__(self,archive,application,*,mode='immediate',batch_size=64,parity=2,index_interval=32,checkpoints=True):
        if getattr(archive,'version',1)!=2:raise ValueError('New standard logging requires ASA v2')
        if mode not in ('immediate','batch') or not 1<=batch_size<=1024:raise ValueError('Invalid mode or batch size')
        self.archive=archive;self.application=application;self.mode=mode;self.batch_size=batch_size;self.parity=parity;self.interval=index_interval;self.checkpoints=checkpoints;self.pending=[];self.lock=threading.RLock();self.closed=False
    def log(self,action,**kw):return self.submit(event(self.application,action,**kw))
    def submit(self,e):
        # Copy input before queuing; mutation by caller cannot change a queued event.
        e=json.loads(encode(validate(e)))
        with self.lock:
            if self.closed:raise RuntimeError('Logger closed')
            if self.pending and sum(len(encode(x))+1 for x in self.pending)+len(encode(e))+1>MAX_BATCH:self.flush()
            self.pending.append(e)
            if self.mode=='immediate' or len(self.pending)>=self.batch_size:self.flush()
        return e['event_id']
    def flush(self):
        with self.lock:
            if not self.pending:return None
            cp=Path(str(self.archive.path)+'.checkpoints');existing=tuple(cp.glob('*.checkpoint'))
            with self.archive.writer(parity=self.parity,index_interval=self.interval,checkpoints=existing) as w:rid=append_batch(w,self.pending)
            # Record is already committed. A checkpoint failure must not cause a silent reappend.
            self.pending=[]
            if self.checkpoints:self.archive.checkpoint(cp/(uuid.uuid4().hex+'.checkpoint'))
            return rid
    def close(self):
        with self.lock:self.flush();self.closed=True
    def __enter__(self):return self
    def __exit__(self,*exc):self.close()

def read_events(a,*,recover=False):
    """Return event occurrences + warnings. Explicit recovery may return authenticated partials.
    Standard file payloads are accessed by offsets, not extracted to disk.
    """
    records=[];warnings=[]
    def add(e,state,source):
        try:validate(e);records.append(dict(event=e,state=state,source=source))
        except (ValueError,TypeError,KeyError) as ex:warnings.append('Invalid standard event at '+str(source)+': '+str(ex))
    def native(o,seq):
        if o.get('kind')!='events':return
        standard={e.get('event_id'):e for e in o.get('standard_events',[]) if isinstance(e,dict)}
        for row in o['rows']:
            try:
                e=standard.get(str(row['event_id']))
                if e is None:
                    ctx={k:o[k] for k in ('collection_date','centre','centre_id','centre_at_entry') if k in o};e=banknote_event(row,ctx)
                add(e,'committed' if str(row['event_id']) in standard else 'legacy projection',seq)
            except (ValueError,KeyError,TypeError) as ex:warnings.append('Native event cannot be projected at '+str(seq)+': '+str(ex))
    state=a.scan(native)
    bad=bool(state['chain_errors'] or state['gaps'] or state.get('damage') or state.get('header_damage') or any(not x['complete'] for x in state['files'].values()))
    if bad:warnings.append('Archive has integrity/recovery findings; results are not certification of complete history.')
    if state['chain_errors'] and not recover:raise ValueError('Broken archive chain; enable explicit recovery to view surviving events')
    if getattr(a,'version',1)==2:
        with a.path.open('rb') as f:
            for rid,item in sorted(state['files'].items(),key=lambda kv:kv[1].get('start',0)):
                if item['meta'].get('record_type')!=RECORD:continue
                if not item['complete'] and not recover:warnings.append('Incomplete batch skipped: '+rid);continue
                for i,off in item['offsets']:
                    try:
                        if i!=0:raise ValueError('Unexpected batch chunk index')
                        d=a.frame_at(f,off);o,_=a.payload(f,d);data=v2.chunk_bytes(o)
                        if len(data)>MAX_BATCH:raise ValueError('Batch exceeds limit')
                        lines=data.splitlines(keepends=True)
                        for line in lines:
                            if not line.endswith(b'\n'):warnings.append('Incomplete event line in '+rid);continue
                            try:add(json.loads(line),'committed' if item['complete'] else 'recovered / uncommitted',rid)
                            except (ValueError,TypeError) as ex:warnings.append('Invalid JSON line in '+rid+': '+str(ex))
                        if item['complete'] and len(lines)!=item['meta'].get('event_count'):warnings.append('Batch count mismatch: '+rid)
                    except Exception as ex:warnings.append('Unreadable batch '+rid+': '+str(ex))
    seen={}
    for item in records:
        e=item['event'];eid=e['event_id'];raw=encode(e)
        if eid in seen:warnings.append(('Repeated event ID: ' if seen[eid]==raw else 'Conflicting event ID: ')+eid)
        seen[eid]=raw
    return records,warnings

def filter_events(rows,query='',severity='',outcome='',application='',start='',end=''):
    query=query.casefold();out=[]
    for r in rows:
        e=r['event'];day=e['timestamp'][:10]
        if (severity and e['severity']!=severity) or (outcome and e['outcome']!=outcome) or (application and application.casefold() not in e['application'].casefold()) or (start and day<start) or (end and day>end):continue
        if query and query not in encode(r).decode('utf-8').casefold():continue
        out.append(r)
    return out

def export(rows,path):
    p=Path(path);p.parent.mkdir(parents=True,exist_ok=True)
    with p.open('xb') as f:
        for r in rows:f.write(encode(r)+b'\n')
        f.flush();os.fsync(f.fileno())
    return p
