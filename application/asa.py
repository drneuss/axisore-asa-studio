"""ASA format 1: encrypted, framed, append-only records. No delete or rewrite API."""
import os, json, hashlib, hmac, struct, uuid, datetime, base64, pathlib, contextlib, zlib
from cryptography.hazmat.primitives.ciphers.aead import AESGCM
from cryptography.hazmat.primitives.kdf.scrypt import Scrypt
from cryptography.exceptions import InvalidTag
P=pathlib.Path
MAGIC=b'AXISORE-ASA1\r\n\x1a\n'; FRAME=b'\x89ASA1\r\n\x1a\x00FRAME\xff!'
HEADER=struct.Struct('>16s16s16sB32s'); FH=struct.Struct('>16sIQ32s12s')
MAX=2*1024*1024; CHUNK=1024*1024; ZERO=b'\0'*32
# Magic lengths are part of the format, not inferred from struct padding.
assert len(MAGIC)==16 and len(FRAME)==16

def stamp():return datetime.datetime.now(datetime.timezone.utc).isoformat()
def enc(v):return json.dumps(v,ensure_ascii=False,sort_keys=True,separators=(',',':')).encode('utf-8')
def hashb(v):return hashlib.sha256(v).digest()
def chunk_bytes(obj):
    data=base64.b64decode(obj['data'],validate=True)
    if obj.get('encoding')=='zlib':
        d=zlib.decompressobj();data=d.decompress(data,CHUNK+1)
        if not d.eof or d.unused_data or d.unconsumed_tail:raise ValueError('Invalid compressed chunk')
    if len(data)>CHUNK:raise ValueError('Oversize decoded chunk')
    return data
def derive(password,salt):return Scrypt(salt=salt,length=32,n=2**17,r=8,p=1).derive(password.encode('utf-8'))
def exclusive(path,data):
    path=P(path);path.parent.mkdir(parents=True,exist_ok=True)
    fd=os.open(path,os.O_WRONLY|os.O_CREAT|os.O_EXCL,0o600)
    with os.fdopen(fd,'wb') as f:f.write(data);f.flush();os.fsync(f.fileno())
    return path

def new_key(path):return exclusive(path,os.urandom(32))
def key_bytes(path):
    b=P(path).read_bytes()
    if len(b)!=32:raise ValueError('Expected a 32-byte ASA key file')
    return b

def wrap_key(key,password,dest):
    if not password:raise ValueError('Password required')
    salt=os.urandom(16);nonce=os.urandom(12);data=AESGCM(derive(password,salt)).encrypt(nonce,key,b'ASA recovery key v1')
    return exclusive(dest,b'ASAK1'+salt+nonce+data)
def unwrap_key(path,password):
    b=P(path).read_bytes()
    if len(b)!=81 or b[:5]!=b'ASAK1':raise ValueError('Not an ASA wrapped recovery key')
    return AESGCM(derive(password,b[5:21])).decrypt(b[21:33],b[33:],b'ASA recovery key v1')

@contextlib.contextmanager
def writer_lock(path):
    # Persistent sidecar; never removed. OS releases advisory lock on process exit.
    p=P(str(path)+'.lock');p.parent.mkdir(parents=True,exist_ok=True)
    with p.open('a+b') as f:
        f.seek(0,2)
        if not f.tell():f.write(b'\0');f.flush()
        f.seek(0)
        if os.name=='nt':
            import msvcrt;msvcrt.locking(f.fileno(),msvcrt.LK_NBLCK,1)
            try:yield
            finally:f.seek(0);msvcrt.locking(f.fileno(),msvcrt.LK_UNLCK,1)
        else:
            import fcntl;fcntl.flock(f,fcntl.LOCK_EX|fcntl.LOCK_NB)
            try:yield
            finally:fcntl.flock(f,fcntl.LOCK_UN)

def create(path,key=None,password=None):
    salt=os.urandom(16);ident=os.urandom(16);mode=int(password is not None)
    if mode:
        if not password:raise ValueError('Empty password not permitted')
        key=derive(password,salt)
    if not isinstance(key,bytes) or len(key)!=32:raise ValueError('32-byte key required')
    pre=struct.pack('>16s16s16sB',MAGIC,ident,salt,mode)
    exclusive(path,pre+hmac.digest(key,b'ASA header v1'+pre,'sha256'))
    return key

class Archive:
    def __init__(self,path,key=None,password=None):
        self.path=P(path)
        with self.path.open('rb') as f:self.header=f.read(HEADER.size)
        if len(self.header)!=HEADER.size:raise ValueError('Incomplete archive header')
        magic,self.ident,salt,mode,tag=HEADER.unpack(self.header)
        if magic!=MAGIC or mode not in (0,1):raise ValueError('Unsupported ASA format')
        self.key=derive(password,salt) if mode and password is not None else key
        if not isinstance(self.key,bytes) or len(self.key)!=32 or not hmac.compare_digest(tag,hmac.digest(self.key,b'ASA header v1'+self.header[:-32],'sha256')):raise ValueError('Wrong key/password or altered header')
        self.aes=AESGCM(self.key);self.header_hash=hashb(self.header)
    def _find(self,f,start,end):
        f.seek(start);carry=b'';pos=start
        while pos<end:
            block=f.read(min(CHUNK,end-pos))
            if not block:break
            s=carry+block;i=s.find(FRAME)
            if i>=0:return pos-len(carry)+i
            carry=s[-(len(FRAME)-1):];pos+=len(block)
        return None
    def scan(self,callback=None):
        """Read authenticated frames in order; detect gaps, broken chain, partial tail."""
        seq=0;prev=ZERO;gaps=[];chain_errors=[];end_good=HEADER.size;files={};event_ids=set();covered=[];hashes={0:ZERO.hex()}
        with self.path.open('rb') as f:
            f.seek(0,2);end=f.tell();pos=HEADER.size
            while pos<end:
                f.seek(pos)
                candidate=pos if f.read(len(FRAME))==FRAME else self._find(f,pos,end)
                if candidate is None:
                    gaps.append((pos,end));break
                if candidate>pos:gaps.append((pos,candidate))
                f.seek(candidate);raw=f.read(FH.size)
                try:
                    if len(raw)!=FH.size:raise ValueError('partial header')
                    magic,n,s,prior,nonce=FH.unpack(raw)
                    if not 16<=n<=MAX or candidate+FH.size+n>end:raise ValueError('partial or invalid frame length')
                    cipher=f.read(n);plain=self.aes.decrypt(nonce,cipher,self.header_hash+raw);obj=json.loads(plain)
                    if not isinstance(obj,dict):raise ValueError('invalid payload')
                except (InvalidTag,ValueError,UnicodeError,struct.error):
                    gaps.append((candidate,candidate+1));pos=candidate+1;continue
                if s!=seq+1 or prior!=prev:
                    chain_errors.append({'offset':candidate,'seq':s,'expected':seq+1});pos=candidate+FH.size+n;continue
                seq=s;prev=hashb(raw+cipher);hashes[seq]=prev.hex();pos=end_good=candidate+FH.size+n
                kind=obj.get('kind');rid=obj.get('id')
                if kind=='file.start':files[rid]={'meta':obj,'chunks':0,'bytes':0,'complete':False,'digest':hashlib.sha256()}
                elif kind=='file.chunk' and rid in files:
                    item=files[rid];data=chunk_bytes(obj)
                    if item['complete'] or obj['index']!=item['chunks']:chain_errors.append({'seq':s,'error':'invalid chunk ordering'})
                    item['chunks']+=1;item['bytes']+=len(data);item['digest'].update(data)
                elif kind=='file.end' and rid in files:
                    item=files[rid];item['complete']=item['bytes']==obj['bytes'] and item['chunks']==obj['chunks'] and item['digest'].hexdigest()==obj['sha256'];item['sha256']=obj['sha256']
                    if not item['complete']:chain_errors.append({'seq':s,'error':'file digest mismatch'})
                elif kind=='events':event_ids.update(str(r['event_id']) for r in obj['rows'])
                elif kind=='archive.recovery':
                    for g in obj['ranges']:
                        lo,hi=g['start'],g['end'];ok=HEADER.size<=lo<hi<=candidate
                        if ok:
                            at=f.tell();f.seek(lo);d=hashlib.sha256();left=hi-lo
                            while left:
                                b=f.read(min(CHUNK,left))
                                if not b:break
                                d.update(b);left-=len(b)
                            f.seek(at);ok=not left and d.hexdigest()==g['sha256']
                        if not ok:chain_errors.append({'seq':s,'error':'Previously recorded damaged bytes changed'})
                        else:covered.append((lo,hi))
                if callback:callback(obj,s)
        for item in files.values():item.pop('digest')
        return {'seq':seq,'head':prev.hex(),'end_good':end_good,'size':end,'gaps':gaps,'covered_gaps':covered,'chain_errors':chain_errors,'files':files,'event_ids':event_ids,'hashes':hashes,'archive_id':self.ident.hex()}
    @contextlib.contextmanager
    def writer(self):
        with writer_lock(self.path):
            state=self.scan()
            if state['chain_errors']:raise ValueError('Authenticated chain failure; preserve archive and investigate before appending')
            with self.path.open('ab') as f:
                w=Writer(self,f,state)
                yield w
                w.flush()
    def checkpoint(self,dest):
        state=self.scan();body={k:state[k] for k in ('archive_id','seq','head','size')};body['time']=stamp();body['hmac']=hmac.digest(self.key,b'ASA checkpoint v1'+enc(body),'sha256').hex();return exclusive(dest,enc(body))
    def verify_checkpoint(self,path,state=None):
        body=json.loads(P(path).read_bytes());tag=body.pop('hmac');state=state or self.scan()
        return hmac.compare_digest(tag,hmac.digest(self.key,b'ASA checkpoint v1'+enc(body),'sha256').hex()) and body['archive_id']==self.ident.hex() and state['size']>=body['size'] and state['hashes'].get(body['seq'])==body['head']
    def extract(self,rid,dest,allow_partial=False,allow_broken_chain=False):
        state=self.scan();item=state['files'][rid]
        if state['chain_errors'] and not allow_broken_chain:raise ValueError('Archive chain invalid')
        if not item['complete'] and not allow_partial:raise ValueError('Incomplete file; explicit partial recovery required')
        dest=P(dest);dest.parent.mkdir(parents=True,exist_ok=True);dig=hashlib.sha256()
        with dest.open('xb') as f:
            def callback(obj,s):
                if obj.get('kind')=='file.chunk' and obj.get('id')==rid:
                    data=chunk_bytes(obj);f.write(data);dig.update(data)
            self.scan(callback);f.flush();os.fsync(f.fileno())
        if item['complete'] and dig.hexdigest()!=item['sha256']:raise IOError('Extracted digest mismatch; output retained')
        return dest

class Writer:
    def __init__(self,a,f,state):self.a=a;self.f=f;self.state=state;self.seq=state['seq'];self.prev=bytes.fromhex(state['head'])
    def flush(self):self.f.flush();os.fsync(self.f.fileno())
    def append(self,obj):
        data=enc(obj);n=len(data)+16
        if n>MAX:raise ValueError('Record exceeds ASA frame size')
        nonce=os.urandom(12);seq=self.seq+1;raw=FH.pack(FRAME,n,seq,self.prev,nonce);cipher=self.a.aes.encrypt(nonce,data,self.a.header_hash+raw)
        self.f.write(raw+cipher);self.seq=seq;self.prev=hashb(raw+cipher)
    def record_gaps(self):
        ranges=[]
        with self.a.path.open('rb') as f:
            for lo,hi in self.state['gaps']:
                if any(a<=lo and hi<=b for a,b in self.state['covered_gaps']):continue
                f.seek(lo);d=hashlib.sha256();left=hi-lo
                while left:
                    b=f.read(min(CHUNK,left))
                    if not b:raise IOError('Cannot read damaged byte range')
                    d.update(b);left-=len(b)
                ranges.append({'start':lo,'end':hi,'sha256':d.hexdigest()})
        if ranges:self.append({'kind':'archive.recovery','time':stamp(),'ranges':ranges});self.flush()
    def file(self,path,meta=None):
        path=P(path);rid=uuid.uuid4().hex;meta=dict(meta or {});meta.update(kind='file.start',id=rid,filename=path.name,time=stamp());self.append(meta);d=hashlib.sha256();n=0;size=0
        try:
            with path.open('rb') as f:
                while True:
                    block=f.read(CHUNK)
                    if not block:break
                    compressed=zlib.compress(block,level=3);packed=compressed if len(compressed)<len(block) else block
                    self.append({'kind':'file.chunk','id':rid,'index':n,'encoding':'zlib' if packed is compressed else 'raw','data':base64.b64encode(packed).decode('ascii')});d.update(block);size+=len(block);n+=1
            self.append({'kind':'file.end','id':rid,'sha256':d.hexdigest(),'bytes':size,'chunks':n});self.flush();return rid,d.hexdigest(),size
        except BaseException:self.flush();raise
    def events(self,rows):
        for row in rows:
            self.append({'kind':'events','rows':[dict(row)]})
        self.flush()
