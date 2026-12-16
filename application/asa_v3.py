"""ASA3 reference engine. All format identifiers and structural metadata are encrypted.
Fixed physical geometry is public; no claim of deniability or media immutability.
"""
import contextlib, datetime, hashlib, hmac, json, os, struct, uuid, zlib
from pathlib import Path
from cryptography.hazmat.primitives.ciphers.aead import AESGCM
from cryptography.hazmat.primitives.kdf.hkdf import HKDF
from cryptography.hazmat.primitives import hashes
from cryptography.exceptions import InvalidTag
from . import asa, asa_rs

VERSION=3
BOOT=4096; COPIES=3; BASE=BOOT*COPIES
K=8; SHARD=8192; PLAIN=K*SHARD; WIRE=SHARD+28
CHUNK=48*1024; MAX_META=12000
MAGIC=b'AXISORE-ASA3\0'; BMAGIC=b'ASA3BLOCK\0'
PROFILES=(0,1,2,4)

def enc(o):return json.dumps(o,sort_keys=True,separators=(',',':'),ensure_ascii=False,allow_nan=False).encode('utf-8')
def stamp():return datetime.datetime.now(datetime.timezone.utc).isoformat()
def sha(b):return hashlib.sha256(b).digest()
def hk(key,salt,info):return HKDF(algorithm=hashes.SHA256(),length=32,salt=salt,info=info).derive(key)
def credential(password,key,salt):
    if (password is None)==(key is None):raise ValueError('Supply exactly one password or 32-byte external key')
    if password is not None:
        if not password:raise ValueError('Empty password')
        return asa.derive(password,salt)
    if not isinstance(key,bytes) or len(key)!=32:raise ValueError('Expected 32-byte external key')
    return hk(key,salt,b'ASA3 bootstrap credential')
def seal(aes,p,aad):
    n=os.urandom(12);return n+aes.encrypt(n,p,aad)
def unseal(aes,b,aad):return aes.decrypt(b[:12],b[12:],aad)
def pack_boot(obj,password,key,i):
    salt=os.urandom(16);p=enc(obj);raw=MAGIC+struct.pack('>I',len(p))+p
    raw+=os.urandom(BOOT-16-28-len(raw))
    return salt+seal(AESGCM(credential(password,key,salt)),raw,b'ASA3 bootstrap'+bytes([i]))
def create(path,*,password=None,key=None,parity=2,index_interval=32):
    if parity not in PROFILES or not 1<=index_interval<=32:raise ValueError('Invalid profile/interval')
    obj={'version':3,'id':uuid.uuid4().hex,'master':os.urandom(32).hex(),'parity':parity,'index_interval':index_interval}
    blocks=b''.join(pack_boot(obj,password,key,i) for i in range(COPIES))
    asa.exclusive(path,blocks)
    return Archive(path,password=password,key=key)

def digest_range(f,lo,hi):
    h=hashlib.sha256();f.seek(lo)
    while lo<hi:
        b=f.read(min(1024*1024,hi-lo))
        if not b:raise IOError('Unexpected EOF')
        h.update(b);lo+=len(b)
    return h.hexdigest()

def read_exact(f,n):
    b=f.read(n)
    if len(b)!=n:raise ValueError('Incomplete physical block')
    return b

def pointers(xs):return list(xs[:4])

class Archive:
    version=3
    accepted_versions=(3,)
    def __init__(self,path,*,password=None,key=None,recovery=None):
        self.path=Path(path);good=[];self.bootstrap_damage=[]
        with self.path.open('rb') as f:
            for i in range(COPIES if recovery is None else 0):
                b=f.read(BOOT)
                try:
                    if len(b)!=BOOT:raise ValueError('Short bootstrap')
                    p=unseal(AESGCM(credential(password,key,b[:16])),b[16:],b'ASA3 bootstrap'+bytes([i]))
                    if not p.startswith(MAGIC):raise ValueError('Invalid encrypted identifier')
                    n=struct.unpack_from('>I',p,len(MAGIC))[0];o=json.loads(p[len(MAGIC)+4:len(MAGIC)+4+n])
                    if o['version'] not in self.accepted_versions or o['parity'] not in PROFILES or not 1<=o['index_interval']<=32 or len(bytes.fromhex(o['id']))!=16 or len(bytes.fromhex(o['master']))!=32:raise ValueError('Invalid bootstrap')
                    good.append(o)
                except (InvalidTag,ValueError,KeyError,TypeError):self.bootstrap_damage.append(i)
        if recovery is not None:
            b=Path(recovery).read_bytes()
            try:p=unseal(AESGCM(credential(password,None,b[:16])),b[16:],b'ASA3 recovery kit')
            except InvalidTag as e:raise ValueError('Invalid recovery kit or password') from e
            kit=json.loads(p)
            o=kit['bootstrap']
            if o['version'] not in self.accepted_versions:raise ValueError('Unsupported bootstrap version')
            with self.path.open('rb') as f:raw=f.read(BASE)
            if len(raw)!=BASE:raise ValueError('Archive bootstrap area incomplete')
            if not any(sha(raw[i*BOOT:(i+1)*BOOT]).hex()==h for i,h in enumerate(kit['bootstrap_hashes'])):
                raise ValueError('Recovery kit does not match a surviving bootstrap copy')
            good.append(o);self.bootstrap_damage=[i for i,h in enumerate(kit['bootstrap_hashes']) if sha(raw[i*BOOT:(i+1)*BOOT]).hex()!=h]
        if not good:raise ValueError('No authentic bootstrap: incorrect credential or damaged archive')
        if any(o!=good[0] for o in good):raise ValueError('Conflicting authentic bootstraps')
        o=good[0];self._bootstrap=o;self.ident=bytes.fromhex(o['id']);master=bytes.fromhex(o['master']);self.parity=o['parity'];self.interval=o['index_interval'];self.stride=(K+self.parity)*WIRE
        self.aes=AESGCM(hk(master,self.ident,b'ASA3 shards'));self.mac=hk(master,self.ident,b'ASA3 block MAC');self.cpkey=hk(master,self.ident,b'ASA3 checkpoints')
    def export_recovery(self,dest,password):
        with self.path.open('rb') as f:raw=f.read(BASE)
        if len(raw)!=BASE:raise ValueError('Incomplete bootstrap area')
        o={'bootstrap':self._bootstrap,'bootstrap_hashes':[sha(raw[i*BOOT:(i+1)*BOOT]).hex() for i in range(COPIES)]}
        salt=os.urandom(16);b=salt+seal(AESGCM(credential(password,None,salt)),enc(o),b'ASA3 recovery kit')
        return asa.exclusive(dest,b)
    def aad(self,slot,shard):return b'ASA3 shard'+self.ident+struct.pack('>QB',slot,shard)
    def offset(self,slot):return BASE+slot*self.stride
    def slots(self):return max(0,(self.path.stat().st_size-BASE)//self.stride)
    def encode_block(self,slot,meta,data=b''):
        m=enc(meta)
        if len(m)>MAX_META or len(data)>CHUNK:raise ValueError('Metadata/payload too large')
        # Duplicate logical descriptor (hash, lengths, physical slot), all inside AEAD.
        d=BMAGIC+struct.pack('>QII',slot,len(m),len(data))+sha(m+data)
        content=d+m+data;content+=os.urandom(PLAIN-32-len(d)-len(content));content+=d
        content+=hmac.digest(self.mac,content,'sha256')
        assert len(content)==PLAIN
        ss=asa_rs.encode(content,K,self.parity)
        return b''.join(seal(self.aes,s,self.aad(slot,i)) for i,s in enumerate(ss))
    def read_block(self,f,slot):
        if not isinstance(slot,int) or slot<0:raise ValueError('Invalid slot')
        f.seek(self.offset(slot));raw=read_exact(f,self.stride);shards=[];bad=[]
        for i in range(K+self.parity):
            try:shards.append(unseal(self.aes,raw[i*WIRE:(i+1)*WIRE],self.aad(slot,i)))
            except InvalidTag:bad.append(i);shards.append(None)
        try:p=b''.join(asa_rs.recover(shards,K,self.parity))
        except ValueError as e:raise ValueError('Too many damaged shards: '+str(bad)) from e
        if not hmac.compare_digest(p[-32:],hmac.digest(self.mac,p[:-32],'sha256')):raise ValueError('Recovered block authentication failed')
        ds=len(BMAGIC)+16+32;d=p[:ds]
        if not d.startswith(BMAGIC) or d!=p[-32-ds:-32]:raise ValueError('Encrypted descriptors disagree')
        q,n,k=struct.unpack_from('>QII',d,len(BMAGIC))
        if q!=slot or n>MAX_META or k>CHUNK or ds+n+k>PLAIN-32-ds:raise ValueError('Invalid encrypted bounds')
        m=p[ds:ds+n];data=p[ds+n:ds+n+k]
        if sha(m+data)!=d[-32:]:raise ValueError('Descriptor digest mismatch')
        return json.loads(m),data,sha(p).hex(),bad
    def scan(self):
        """Full physical sweep; no repair in place. Distinguish damage from valid files."""
        blocks={};issues=[];damage=[];prev=None;prev_hash=None;invalid=[]
        with self.path.open('rb') as f:
            n=self.slots()
            for s in range(n):
                try:m,d,h,bad=self.read_block(f,s)
                except (ValueError,KeyError,TypeError) as e:invalid.append(s);issues.append(f'Unreadable slot {s}: {e}');continue
                if bad:damage.append({'slot':s,'shards':bad,'recovered':True})
                blocks[s]=dict(meta=m,hash=h)
                prev=s;prev_hash=h
            tail=self.path.stat().st_size-self.offset(n)
            if tail:issues.append(f'Incomplete trailing slot: {tail} bytes')
            if self.bootstrap_damage:issues.append(f'Damaged bootstrap copies: {self.bootstrap_damage}')
        gaps=[]
        with self.path.open('rb') as f:
            for s,b in blocks.items():
                m=b['meta']
                if m.get('kind')!='gap':continue
                lo=m['offset'];slot=(lo-BASE)//self.stride
                if lo!=self.offset(slot) or not 0<=slot<s or not 0<m['length']<self.stride:issues.append(f'Invalid gap declaration at {s}');continue
                if digest_range(f,lo,lo+self.stride)!=m['sha256']:issues.append(f'Gap digest mismatch at {s}');continue
                if slot in invalid:invalid.remove(slot)
                gaps.append(slot)
        for slot in gaps:blocks.pop(slot,None)
        prev=None;prev_hash=None
        for s,b in blocks.items():
            m=b['meta']
            if m.get('previous_slot')!=prev or m.get('previous_hash')!=prev_hash:issues.append(f'Chain discontinuity at slot {s}')
            prev=s;prev_hash=b['hash']
        files={};indexes=[]
        for s,b in blocks.items():
            m=b['meta'];kind=m.get('kind');rid=m.get('id')
            if kind=='start':files.setdefault(rid,{'meta':m['file'],'start':s,'chunks':{},'end':None})
            elif kind=='chunk':files.setdefault(rid,{'meta':{},'start':None,'chunks':{},'end':None})['chunks'][m['index']]=s
            elif kind=='end':
                v=files.setdefault(rid,{'chunks':{}});v.update(meta=m['file'],start=m['start'],end=s,expected=m)
            elif kind=='index':
                indexes.append(s)
                for e in m['entries']:
                    v=files.setdefault(e['id'],{'chunks':{}})
                    if v.get('end') is None:v.update(meta=e['file'],start=e['start'],end=e['end'],expected=e)
        return dict(blocks=blocks,files=files,issues=issues,damage=damage,invalid=invalid,indexes=indexes,tail=tail,last=prev,last_hash=prev_hash,gaps=gaps)
    def fast_catalog(self):
        """Reverse completion traversal. On disconnected pointers use a physical sweep.
        Quick catalog is not integrity verification; it reports metadata, not payload validity.
        """
        entries={};issues=[];seen=set();todo=[];idx=set();last=None
        with self.path.open('rb') as f:
            for s in range(self.slots()-1,-1,-1):
                try:m,_,_,_=self.read_block(f,s);last=s;break
                except ValueError:issues.append(f'Unreadable trailing slot {s}')
            if last is not None:
                todo=([last] if m['kind'] in ('end','index') else [])+m.get('completed',[])
            while todo:
                s=todo.pop(0)
                if s in seen:continue
                seen.add(s)
                try:m,_,_,_=self.read_block(f,s)
                except ValueError as e:issues.append(f'Broken catalog link {s}: {e}');continue
                if m['kind']=='end':entries.setdefault(m['id'],dict(m,end=s))
                elif m['kind']=='index':
                    idx.add(s)
                    for e in m['entries']:entries.setdefault(e['id'],e)
                    if m.get('previous_index') is not None:todo.append(m['previous_index'])
                else:issues.append(f'Unexpected catalog record {s}')
                todo+=m.get('completed',[])
        if issues:
            state=self.scan()
            entries={rid:e for rid,e in entries.items() if rid in state['files'] and state['files'][rid].get('expected')}
            for rid,v in state['files'].items():
                if v.get('expected'):entries.setdefault(rid,dict(v['expected'],end=v['end']))
            issues+=state['issues'];idx.update(state['indexes'])
        return {'files':entries,'issues':issues,'indexes':len(idx)}
    @contextlib.contextmanager
    def writer(self,*,allow_damaged=False,index_interval=None,checkpoints=()):
        with asa.writer_lock(self.path):
            for cp in checkpoints:
                if not self.verify_checkpoint(cp):raise ValueError('Checkpoint mismatch')
            s=self.scan()
            # An interrupted tail is permissible. Any unreadable complete block or chain break requires explicit acknowledgement.
            if (s['invalid'] or any('Chain discontinuity' in x or 'Gap digest mismatch' in x for x in s['issues'])) and not allow_damaged:raise ValueError('Damaged history: explicit recovery append required')
            with self.path.open('ab') as f:
                w=Writer(self,f,s,index_interval or self.interval)
                if s['tail']:
                    lo=self.offset(self.slots());hi=self.path.stat().st_size
                    f.write(os.urandom(self.stride-s['tail']));w.flush();w.slot+=1
                    with self.path.open('rb') as inp:dig=digest_range(inp,lo,lo+self.stride)
                    w.append('gap',{'offset':lo,'length':hi-lo,'sha256':dig})
                try:yield w
                finally:w.flush()
    def checkpoint(self,dest):
        with asa.writer_lock(self.path):
            with self.path.open('rb') as f:
                n=os.fstat(f.fileno()).st_size;o={'id':self.ident.hex(),'size':n,'sha256':digest_range(f,0,n),'time':stamp()}
            # External checkpoint also encrypted; separate retention needed to detect rollback.
            b=seal(AESGCM(self.cpkey),enc(o),b'ASA3 external checkpoint')
            return asa.exclusive(dest,b)
    def verify_checkpoint(self,path):
        try:
            o=json.loads(unseal(AESGCM(self.cpkey),Path(path).read_bytes(),b'ASA3 external checkpoint'))
            with self.path.open('rb') as f:return o['id']==self.ident.hex() and BASE<=o['size']<=os.fstat(f.fileno()).st_size and digest_range(f,0,o['size'])==o['sha256']
        except (InvalidTag,ValueError,KeyError,OSError):return False
    def verify(self):
        s=self.scan();results={}
        with self.path.open('rb') as f:
            for rid,v in s['files'].items():
                e=v.get('expected');h=hashlib.sha256();n=0;ok=bool(e and set(v['chunks'])==set(range(e['count'])))
                if ok:
                    for i in range(e['count']):
                        m,b,_,_=self.read_block(f,v['chunks'][i]);b=decode_chunk(m,b);h.update(b);n+=len(b)
                    ok=n==e['bytes'] and h.hexdigest()==e['sha256']
                results[rid]={'complete':ok,'bytes_verified':n}
        s['verification']=results;return s
    def export_raw_damage(self,dest):
        s=self.scan();dest=Path(dest);dest.mkdir(parents=True,exist_ok=False);items=[]
        ranges=[(i*BOOT,BOOT,'bootstrap') for i in self.bootstrap_damage]
        ranges += [(self.offset(i),self.stride,'unreadable or interrupted slot') for i in sorted(set(s['invalid']+s['gaps']))]
        ranges += [(self.offset(d['slot'])+i*WIRE,WIRE,'damaged shard') for d in s['damage'] for i in d['shards']]
        if s['tail']:ranges.append((self.offset(self.slots()),s['tail'],'incomplete tail'))
        with self.path.open('rb') as f:
            for j,(off,n,reason) in enumerate(ranges):
                f.seek(off);b=read_exact(f,n);name=f'range-{j:08d}.bin';asa.exclusive(dest/name,b);items.append({'file':name,'offset':off,'length':n,'reason':reason,'sha256':sha(b).hex()})
        asa.exclusive(dest/'manifest.json',enc(items));return dest
    def extract(self,rid,dest,*,allow_partial=False):
        s=self.scan();v=s['files'][rid];e=v.get('expected');dest=Path(dest)
        complete=bool(e and set(v['chunks'])==set(range(e['count'])))
        with self.path.open('rb') as f:
            if complete:
                h=hashlib.sha256();n=0
                for i in range(e['count']):
                    m,b,_,_=self.read_block(f,v['chunks'][i]);b=decode_chunk(m,b);h.update(b);n+=len(b)
                complete=(n==e['bytes'] and h.hexdigest()==e['sha256'])
            if not complete:
                if not allow_partial:raise ValueError('Incomplete or inconsistent file; request partial recovery')
                dest=dest.with_name(dest.name+'.partial');dest.mkdir(parents=True,exist_ok=False);manifest=[]
                for i,slot in sorted(v['chunks'].items()):
                    m,b,_,_=self.read_block(f,slot);b=decode_chunk(m,b);name=f'chunk-{i:012d}.bin';asa.exclusive(dest/name,b);manifest.append({'offset':i*CHUNK,'file':name,'sha256':sha(b).hex(),'length':len(b)})
                asa.exclusive(dest/'recovery.json',enc({'metadata':v['meta'],'chunks':manifest,'expected':e}));return dest
            dest.parent.mkdir(parents=True,exist_ok=True)
            with dest.open('xb') as out:
                for i in range(e['count']):
                    m,b,_,_=self.read_block(f,v['chunks'][i]);out.write(decode_chunk(m,b))
                out.flush();os.fsync(out.fileno())
        return dest

def decode_chunk(m,b):
    if m['encoding']=='zlib':
        z=zlib.decompressobj();b=z.decompress(b,CHUNK+1)
        if not z.eof or z.unused_data or z.unconsumed_tail:raise ValueError('Bad compressed chunk')
    elif m['encoding']!='raw':raise ValueError('Unknown compression')
    if len(b)!=m['length'] or len(b)>CHUNK:raise ValueError('Chunk length mismatch')
    return b

class Writer:
    def __init__(self,a,f,s,interval):
        if not 1<=interval<=32:raise ValueError('Index interval 1..32')
        self.a=a;self.f=f;self.slot=a.slots();self.prev=s['last'];self.hash=s['last_hash'];self.back=sorted(s['blocks'],reverse=True)[:4];self.completed=[i for i in sorted(s['blocks'],reverse=True) if s['blocks'][i]['meta']['kind'] in ('end','index')][:4];self.index=s['indexes'][-1] if s['indexes'] else None;self.interval=interval
        self.pending=[dict(v['expected'],end=v['end']) for v in s['files'].values() if v.get('expected') and (self.index is None or v['end']>self.index)]
    def flush(self):self.f.flush();os.fsync(self.f.fileno())
    def append(self,kind,meta,data=b''):
        m=dict(meta,kind=kind,previous_slot=self.prev,previous_hash=self.hash,back=pointers(self.back),completed=pointers(self.completed),time=stamp())
        raw=self.a.encode_block(self.slot,m,data);s=self.slot;self.f.write(raw);self.flush()
        # Decode own encoded bytes from disk before recording success.
        with self.a.path.open('rb') as inp:_,_,h,bad=self.a.read_block(inp,s)
        if bad:raise IOError('New block has damaged shards')
        self.prev=s;self.hash=h;self.back=[s]+self.back[:3];self.slot+=1
        if kind in ('end','index'):self.completed=[s]+self.completed[:3]
        return s
    def stream(self,source,filename,metadata=None):
        rid=uuid.uuid4().hex;file={'filename':str(filename),'custom':dict(metadata or {}),'date':stamp()}
        # Leave enough space for duplicate metadata in completion and index records.
        if len(enc(file))>3000:raise ValueError('File metadata exceeds 3000 bytes')
        start=self.append('start',{'id':rid,'file':file});h=hashlib.sha256();n=0;i=0
        while True:
            b=source.read(CHUNK)
            if not b:break
            h.update(b);n+=len(b);z=zlib.compress(b,3);use=len(z)<len(b)
            self.append('chunk',{'id':rid,'index':i,'length':len(b),'encoding':'zlib' if use else 'raw'},z if use else b);i+=1
        e={'id':rid,'file':file,'start':start,'count':i,'bytes':n,'sha256':h.hexdigest()};end=self.append('end',e);self.pending.append(dict(e,end=end))
        if len(self.pending)>=self.interval:self.write_index()
        return rid
    def file(self,path,metadata=None):
        p=Path(path)
        if p.resolve()==self.a.path.resolve() or p.resolve()==Path(str(self.a.path)+'.lock').resolve():raise ValueError('Cannot archive active archive or lock')
        m=dict(metadata or {});m.setdefault('source_path',str(p));m.setdefault('source_mtime_ns',p.stat().st_mtime_ns)
        with p.open('rb') as f:return self.stream(f,p.name,m)
    def write_index(self):
        # Bounded entries; multiple records if large metadata. Empty checkpoint is legal.
        group=[]
        for e in self.pending:
            if group and len(enc(group+[e]))>9000:
                self.index=self.append('index',{'entries':group,'previous_index':self.index});group=[]
            group.append(e)
        self.index=self.append('index',{'entries':group,'previous_index':self.index});self.pending=[];return self.index
