"""ASA 3.1: key-dependent per-shard resynchronisation, legacy v3 read/write.
No public marker, no in-place recovery. Experimental reference implementation.
"""
import contextlib, hashlib, hmac, json, mmap, os, struct, uuid
from pathlib import Path
from cryptography.hazmat.primitives.ciphers.aead import AESGCM
from cryptography.exceptions import InvalidTag
from . import asa_v3 as old, asa, asa_rs
from .asa_v3 import BOOT,COPIES,BASE,K,SHARD,PLAIN,WIRE,CHUNK,MAX_META,PROFILES,sha,hk,enc,stamp,read_exact,digest_range,decode_chunk

MARK=16
COMMIT=(254,255)
DEFAULT_LOOKAHEAD=64
WINDOW=1024*1024

def create(path,*,password=None,key=None,parity=2,index_interval=32):
    if parity not in PROFILES or not 1<=index_interval<=32:raise ValueError('Invalid profile/interval')
    obj={'version':31,'id':uuid.uuid4().hex,'master':os.urandom(32).hex(),'parity':parity,'index_interval':index_interval}
    asa.exclusive(path,b''.join(old.pack_boot(obj,password,key,i) for i in range(COPIES)))
    return Archive(path,password=password,key=key)

class Archive(old.Archive):
    accepted_versions=(3,31)
    def __init__(self,path,*,password=None,key=None,recovery=None,lookahead=DEFAULT_LOOKAHEAD):
        if not isinstance(lookahead,int) or not 1<=lookahead<=4096:raise ValueError('Lookahead must be 1..4096 logical slots')
        super().__init__(path,password=password,key=key,recovery=recovery)
        self.marked=self._bootstrap['version']==31
        self.format_revision='3.1' if self.marked else '3.0'
        self.lookahead=lookahead;self._cached=None;self._cache_stat=None
        if self.marked:
            self.marker_key=hk(bytes.fromhex(self._bootstrap['master']),self.ident,b'ASA3.1 resynchronisation markers')
            self.stride=(K+self.parity)*(WIRE+MARK)+2*MARK
            self.order=tuple(range(K+self.parity))+COMMIT
    def marker(self,s,i):
        return hmac.digest(self.marker_key,struct.pack('>QB',s,i),'sha256')[:MARK]
    def encode_block(self,s,meta,data=b''):
        raw=super().encode_block(s,meta,data)
        if not self.marked:return raw
        return b''.join(self.marker(s,i)+raw[i*WIRE:(i+1)*WIRE] for i in range(K+self.parity))+b''.join(self.marker(s,i) for i in COMMIT)
    def _candidates(self,s,j,n):
        for q in range(s,s+n+1):
            for k in range(j if q==s else 0,len(self.order)):
                i=self.order[k];yield q,k,self.marker(q,i)
    def _find(self,mm,s,j,lo):
        # Search in physical windows; prioritise nearby logical slots, but choose
        # earliest physical match within each window. No public repeated sentinel.
        candidates=list(self._candidates(s,j,self.lookahead))
        while lo+MARK<=len(mm):
            hi=min(len(mm),lo+WINDOW+MARK-1);best=None
            for q,k,m in candidates:
                p=mm.find(m,lo,hi if best is None else min(hi,best[0]+MARK-1))
                if p>=0 and (best is None or p<best[0]):best=(p,q,k)
            if best:return best
            if hi==len(mm):break
            lo+=WINDOW
        return None
    def _discover(self):
        st=self.path.stat();sig=(st.st_size,st.st_mtime_ns,st.st_ctime_ns)
        if self._cache_stat==sig and self._cached is not None:return self._cached
        loc={};anomalies=[];s=0;j=0;pos=BASE;last_marker=BASE-MARK
        with self.path.open('rb') as f,mmap.mmap(f.fileno(),0,access=mmap.ACCESS_READ) as mm:
            while last_marker+MARK+MARK<=len(mm):
                i=self.order[j];expected=self.marker(s,i)
                if pos+MARK<=len(mm) and mm[pos:pos+MARK]==expected:
                    found=(pos,s,j)
                else:
                    found=self._find(mm,s,j,max(BASE,last_marker+MARK))
                if found is None:break
                p,q,k=found;i=self.order[k]
                if (p,q,k)!=(pos,s,j):anomalies.append({'expected_slot':s,'expected_shard':self.order[j],'expected_offset':pos,'found_slot':q,'found_shard':i,'found_offset':p})
                loc.setdefault(q,{})[i]=p
                last_marker=p;pos=p+MARK+(WIRE if i not in COMMIT else 0)
                s,j=q,k+1
                if j==len(self.order):s+=1;j=0
        self._cached=(loc,anomalies,st.st_size);self._cache_stat=sig
        return self._cached
    def slots(self):
        if not self.marked:return super().slots()
        loc,_,_=self._discover();return max(loc,default=-1)+1
    def read_block(self,f,slot):
        if not self.marked:return super().read_block(f,slot)
        if not isinstance(slot,int) or slot<0:raise ValueError('Invalid slot')
        loc,_,size=self._discover();positions=loc.get(slot,{})
        def marker_valid(i):
            if i not in positions:return False
            f.seek(positions[i]);return f.read(MARK)==self.marker(slot,i)
        if not any(marker_valid(i) for i in COMMIT):raise ValueError('No surviving commit marker')
        shards=[];bad=[]
        for i in range(K+self.parity):
            try:
                if not marker_valid(i):raise ValueError('Missing or invalid shard marker')
                p=positions[i]+MARK
                if p+WIRE>size:raise ValueError('Incomplete shard')
                f.seek(p);raw=read_exact(f,WIRE)
                shards.append(old.unseal(self.aes,raw,self.aad(slot,i)))
            except (InvalidTag,KeyError,ValueError):shards.append(None);bad.append(i)
        try:plain=b''.join(asa_rs.recover(shards,K,self.parity))
        except ValueError as e:raise ValueError('Too many missing or damaged shards: '+str(bad)) from e
        if not hmac.compare_digest(plain[-32:],hmac.digest(self.mac,plain[:-32],'sha256')):raise ValueError('Recovered block authentication failed')
        ds=len(old.BMAGIC)+16+32;d=plain[:ds]
        if not d.startswith(old.BMAGIC) or d!=plain[-32-ds:-32]:raise ValueError('Encrypted descriptors disagree')
        q,n,k=struct.unpack_from('>QII',d,len(old.BMAGIC))
        if q!=slot or n>MAX_META or k>CHUNK or ds+n+k>PLAIN-32-ds:raise ValueError('Invalid encrypted bounds')
        m=plain[ds:ds+n];data=plain[ds+n:ds+n+k]
        if sha(m+data)!=d[-32:]:raise ValueError('Descriptor digest mismatch')
        return json.loads(m),data,sha(plain).hex(),bad
    def scan(self):
        if not self.marked:return super().scan()
        loc,shifts,size=self._discover();blocks={};issues=[];damage=[];invalid=[];gaps=[];raw_ranges=[]
        committed=[s for s,p in loc.items() if any(i in p for i in COMMIT)]
        last_commit=max(committed,default=-1)
        tail_start=max((p[i]+MARK for p in loc.values() for i in COMMIT if i in p),default=BASE)
        tail=max(0,size-tail_start)
        with self.path.open('rb') as f:
            for s in range(max(loc,default=-1)+1):
                try:m,d,h,bad=self.read_block(f,s)
                except (ValueError,KeyError,TypeError) as e:invalid.append(s);issues.append(f'Unreadable slot {s}: {e}');continue
                if bad:damage.append({'slot':s,'shards':bad,'recovered':True})
                blocks[s]={'meta':m,'hash':h}
            for s,b in blocks.items():
                m=b['meta']
                if m.get('kind')!='resync_gap':continue
                lo=m['offset'];n=m['length'];aborted=m['aborted_slots']
                if not BASE<=lo or not 0<n<=size or not all(isinstance(q,int) and 0<=q<s and q not in blocks for q in aborted):issues.append(f'Invalid gap declaration at {s}');continue
                # The raw interval must precede this authenticated declaration.
                # Try the original offset and offsets relative to surviving
                # markers in the declaration; a prior byte shift can move a
                # preserved interrupted range without changing its digest.
                candidates=[lo]+[p-(i*(WIRE+MARK) if i not in COMMIT else (K+self.parity)*(WIRE+MARK)+(i-254)*MARK)-n for i,p in loc[s].items()]
                found=None
                for x in dict.fromkeys(candidates):
                    if BASE<=x and x+n<=min(loc[s].values()) and digest_range(f,x,x+n)==m['sha256']:
                        found=x;break
                if found is None:issues.append(f'Gap digest mismatch at {s}');continue
                gaps.extend(aborted);raw_ranges.append((found,n,'declared interrupted bytes'))
        invalid=[q for q in invalid if q not in gaps]
        issues=[x for x in issues if not any(x.startswith(f'Unreadable slot {q}:') for q in gaps)]
        # Every unexpected physical transition is visible even if recovery succeeds.
        for shift in shifts:
            lo=min(shift['expected_offset'],shift['found_offset']);hi=max(shift['expected_offset'],shift['found_offset'])
            # Raw bytes around the transition (not a claim that every byte is corrupt).
            lo=max(BASE,min(lo,size));hi=min(size,max(hi,lo+MARK))
            if hi>lo:raw_ranges.append((lo,hi-lo,'resynchronisation transition'))
            issues.append(f"Physical resynchronisation: expected slot {shift['expected_slot']} shard {shift['expected_shard']} at {shift['expected_offset']}, found slot {shift['found_slot']} shard {shift['found_shard']} at {shift['found_offset']}")
        if tail:issues.append(f'Incomplete or unrecognised trailing bytes: {tail}')
        if self.bootstrap_damage:issues.append(f'Damaged bootstrap copies: {self.bootstrap_damage}')
        prev=None;prev_hash=None;files={};indexes=[]
        for s,b in blocks.items():
            m=b['meta'];kind=m.get('kind');rid=m.get('id')
            if m.get('previous_slot')!=prev or m.get('previous_hash')!=prev_hash:issues.append(f'Chain discontinuity at slot {s}')
            prev=s;prev_hash=b['hash']
            if kind=='start':files.setdefault(rid,{'meta':m['file'],'start':s,'chunks':{},'end':None})
            elif kind=='chunk':files.setdefault(rid,{'meta':{},'start':None,'chunks':{},'end':None})['chunks'][m['index']]=s
            elif kind=='end':files.setdefault(rid,{'chunks':{}}).update(meta=m['file'],start=m['start'],end=s,expected=m)
            elif kind=='index':
                indexes.append(s)
                for e in m['entries']:
                    v=files.setdefault(e['id'],{'chunks':{}})
                    if v.get('end') is None:v.update(meta=e['file'],start=e['start'],end=e['end'],expected=e)
        for s in invalid:
            p=loc.get(s,{})
            if p:
                lo=min(p.values());hi=max(x+MARK+(WIRE if i not in COMMIT else 0) for i,x in p.items());hi=min(size,hi)
                if hi>lo:raw_ranges.append((lo,hi-lo,'unreadable block'))
        for d in damage:
            for i in d['shards']:
                p=loc[d['slot']].get(i)
                if p is not None:raw_ranges.append((p,min(MARK+WIRE,size-p),'damaged shard'))
        if tail:raw_ranges.append((tail_start,tail,'unrecognised trailing bytes'))
        return dict(blocks=blocks,files=files,issues=issues,damage=damage,invalid=invalid,indexes=indexes,tail=tail,last=prev,last_hash=prev_hash,gaps=gaps,shifts=shifts,raw_ranges=raw_ranges,last_commit=last_commit,tail_start=tail_start)
    def fast_catalog(self):
        if not self.marked:return super().fast_catalog()
        _,shifts,_=self._discover()
        if shifts:
            s=self.scan();return {'files':{rid:dict(v['expected'],end=v['end']) for rid,v in s['files'].items() if v.get('expected')},'issues':s['issues'],'indexes':len(s['indexes'])}
        r=super().fast_catalog()
        loc,_,size=self._discover();last=max((p[i]+MARK for p in loc.values() for i in COMMIT if i in p),default=BASE)
        if size>last:r['issues'].append(f'Incomplete or unrecognised trailing bytes: {size-last}')
        return r
    @contextlib.contextmanager
    def writer(self,*,allow_damaged=False,index_interval=None,checkpoints=()):
        if not self.marked:
            with super().writer(allow_damaged=allow_damaged,index_interval=index_interval,checkpoints=checkpoints) as w:yield w
            return
        with asa.writer_lock(self.path):
            for cp in checkpoints:
                if not self.verify_checkpoint(cp):raise ValueError('Checkpoint mismatch')
            s=self.scan()
            aborted=[q for q in s['invalid'] if q>s['last_commit']]
            if s['tail']>=self.stride:raise ValueError('Unresolved trailing region at least one slot long; increase recovery lookahead or use a separate recovery archive. Append refused to avoid reusing undiscovered slot IDs.')
            if (any(q<=s['last_commit'] for q in s['invalid']) or any('Chain discontinuity' in x or 'Gap digest mismatch' in x for x in s['issues'])) and not allow_damaged:raise ValueError('Damaged history: explicit recovery append required')
            with self.path.open('ab') as f:
                w=MarkedWriter(self,f,s,index_interval or self.interval)
                if s['tail']:
                    lo=s['tail_start'];n=s['tail']
                    with self.path.open('rb') as inp:dig=digest_range(inp,lo,lo+n)
                    w.append('resync_gap',{'offset':lo,'length':n,'sha256':dig,'aborted_slots':aborted})
                try:yield w
                finally:w.flush()
    def export_raw_damage(self,dest):
        if not self.marked:return super().export_raw_damage(dest)
        s=self.scan();dest=Path(dest);dest.mkdir(parents=True,exist_ok=False);items=[]
        ranges=[(i*BOOT,BOOT,'bootstrap') for i in self.bootstrap_damage]+s['raw_ranges']
        with self.path.open('rb') as f:
            for j,(off,n,reason) in enumerate(ranges):
                f.seek(off);name=f'range-{j:08d}.bin';h=hashlib.sha256();remaining=n
                with (dest/name).open('xb') as out:
                    while remaining:
                        b=read_exact(f,min(remaining,1024*1024));h.update(b);out.write(b);remaining-=len(b)
                    out.flush();os.fsync(out.fileno())
                items.append({'file':name,'offset':off,'length':n,'reason':reason,'sha256':h.hexdigest()})
        asa.exclusive(dest/'manifest.json',enc(items));return dest


class MarkedWriter(old.Writer):
    def append(self,kind,meta,data=b''):
        # A known clean append can extend the in-memory marker map; on any
        # uncertain transition (e.g. partial write) rediscover from original bytes.
        a=self.a;loc,shifts,size=a._discover();s=self.slot
        last=max(loc,default=-1);p=loc.get(last,{})
        contiguous=(size==BASE if last==-1 else p.get(255,-MARK)+MARK==size)
        m=dict(meta,kind=kind,previous_slot=self.prev,previous_hash=self.hash,back=old.pointers(self.back),completed=old.pointers(self.completed),time=stamp())
        raw=a.encode_block(s,m,data);self.f.write(raw);self.flush()
        st=a.path.stat()
        if contiguous and s==last+1 and st.st_size==size+len(raw):
            n=K+a.parity;loc[s]={i:size+i*(WIRE+MARK) for i in range(n)}
            loc[s][254]=size+n*(WIRE+MARK);loc[s][255]=loc[s][254]+MARK
            a._cached=(loc,shifts,st.st_size);a._cache_stat=(st.st_size,st.st_mtime_ns,st.st_ctime_ns)
        else:a._cache_stat=None
        with a.path.open('rb') as inp:
            inp.seek(size)
            if read_exact(inp,len(raw))!=raw:raise IOError('New encoded bytes failed read-back verification')
            _,_,h,bad=a.read_block(inp,s)
        if bad:raise IOError('New block has damaged shards')
        self.prev=s;self.hash=h;self.back=[s]+self.back[:3];self.slot+=1
        if kind in ('end','index'):self.completed=[s]+self.completed[:3]
        return s
