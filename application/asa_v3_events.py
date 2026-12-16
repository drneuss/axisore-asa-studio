"""ASA Event Standard 1.0, v3 adapter. Legacy v2 API is retained unchanged."""
import io,json,uuid,threading
from . import asa_events as standard,asa_v3 as v3

class Logger:
    def __init__(self,archive,application,*,mode='immediate',batch_size=64):
        if mode not in ('immediate','batch') or not 1<=batch_size<=1024:raise ValueError('Invalid logging mode')
        self.archive=archive;self.application=application;self.mode=mode;self.batch_size=batch_size;self.pending=[];self.lock=threading.RLock();self.closed=False
    def log(self,action,**kw):return self.submit(standard.event(self.application,action,**kw))
    def submit(self,event):
        e=json.loads(standard.encode(standard.validate(event)))
        with self.lock:
            if self.closed:raise RuntimeError('Logger closed')
            if self.pending and sum(len(standard.encode(x))+1 for x in self.pending)+len(standard.encode(e))+1>standard.MAX_BATCH:self.flush()
            self.pending.append(e)
            if self.mode=='immediate' or len(self.pending)>=self.batch_size:self.flush()
        return e['event_id']
    def flush(self):
        with self.lock:
            if not self.pending:return
            data=b''.join(standard.encode(e)+b'\n' for e in self.pending);rid=uuid.uuid4().hex
            with self.archive.writer() as w:
                rid=w.stream(io.BytesIO(data),'events-'+rid+'.jsonl',{'record_type':standard.RECORD,'event_count':len(self.pending)})
            self.pending=[];return rid
    def close(self):
        with self.lock:self.flush();self.closed=True
    def __enter__(self):return self
    def __exit__(self,*exc):self.close()

def read_events(a):
    state=a.scan();result=[];warnings=list(state['issues'])
    with a.path.open('rb') as f:
        for rid,r in state['files'].items():
            if r['meta'].get('custom',{}).get('record_type')!=standard.RECORD:continue
            e=r.get('expected');data=b''
            if not e or set(r['chunks'])!=set(range(e['count'])) or e['bytes']>standard.MAX_BATCH:
                warnings.append('Incomplete event batch '+rid);continue
            for i in range(e['count']):
                m,b,_,_=a.read_block(f,r['chunks'][i]);data+=v3.decode_chunk(m,b)
            if len(data)!=e['bytes'] or v3.sha(data).hex()!=e['sha256']:
                warnings.append('Event batch digest mismatch '+rid);continue
            for line in data.splitlines():result.append(standard.validate(json.loads(line)))
    return result,warnings
