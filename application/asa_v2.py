"""ASA v2 — redundant authenticated frame descriptors; never modifies archive bytes."""
import os,struct,json,hashlib,hmac,uuid,contextlib,base64,zlib,pathlib
from cryptography.hazmat.primitives.ciphers.aead import AESGCM
from cryptography.hazmat.primitives.kdf.hkdf import HKDF
from cryptography.hazmat.primitives import hashes
from . import asa as v1
from . import asa_rs as rs
P=pathlib.Path; CHUNK=v1.CHUNK; MAX=v1.MAX; ZERO=bytes(32)
MAGIC=b'AXISORE-ASA2\r\n\x1a\n'; START=b'\x89ASA2\r\n\x1a\x00HEAD!\xff!'; END=b'\x89ASA2\r\n\x1a\x00TAIL!\xff!'
assert len(MAGIC)==len(START)==len(END)==16
GLOBAL=v1.HEADER; BASE=2*GLOBAL.size
# start, sequence, cipher length, k, parity, completed, nonce, previous hash,
# four preceding frame starts, four preceding logical completion starts,
# most recent index start. 12 SHA-256 shard hashes, 32-byte HMAC.
CORE=struct.Struct('>QQIBBB12s32s4Q4QQ'); DESC=CORE.size+12*32+32; WRAP=16+DESC
enc=v1.enc; hashb=v1.hashb; stamp=v1.stamp

def create(path,key=None,password=None):
    salt=os.urandom(16);mode=int(password is not None)
    if mode:
        if not password:raise ValueError('Empty password')
        key=v1.derive(password,salt)
    if not isinstance(key,bytes) or len(key)!=32:raise ValueError('32-byte key required')
    pre=struct.pack('>16s16s16sB',MAGIC,os.urandom(16),salt,mode)
    h=pre+hmac.digest(key,b'ASA header v2'+pre,'sha256');v1.exclusive(path,h+h);return key

def format_version(path):
    with P(path).open('rb') as f:b=f.read(BASE)
    if b[:16]==MAGIC or b[GLOBAL.size:GLOBAL.size+16]==MAGIC:return 2
    if b[:16]==v1.MAGIC:return 1
    raise ValueError('Unknown or damaged ASA header')

def open_archive(path,**kw):return Archive(path,**kw) if format_version(path)==2 else v1.Archive(path,**kw)

def digest_range(f,lo,hi):
    f.seek(lo);d=hashlib.sha256()
    while lo<hi:
        b=f.read(min(CHUNK,hi-lo))
        if not b:raise IOError('Unexpected end of file')
        d.update(b);lo+=len(b)
    return d.hexdigest()

def chunk_bytes(o):
    if o.get('encoding') not in ('raw','zlib'):raise ValueError('Unsupported chunk encoding')
    return v1.chunk_bytes(o)

def padptr(items):return tuple((list(items)+[0]*4)[:4])

class Archive:
    version=2
    def __init__(self,path,key=None,password=None):
        self.path=P(path);self.header_damage=[];valid=[];keys={}
        with self.path.open('rb') as f:
            for i in range(2):
                h=f.read(GLOBAL.size)
                try:
                    magic,ident,salt,mode,tag=GLOBAL.unpack(h)
                    if magic!=MAGIC or mode not in (0,1):raise ValueError('magic/mode')
                    if mode and password is not None:
                        if salt not in keys:keys[salt]=v1.derive(password,salt)
                        k=keys[salt]
                    else:k=key
                    if not isinstance(k,bytes) or len(k)!=32 or not hmac.compare_digest(tag,hmac.digest(k,b'ASA header v2'+h[:-32],'sha256')):raise ValueError('key/tag')
                    valid.append((h,k,ident))
                except (ValueError,struct.error):self.header_damage.append(i)
        if not valid:raise ValueError('Wrong key/password or both global headers damaged')
        if len(valid)==2 and valid[0]!=valid[1]:raise ValueError('Conflicting authenticated global headers')
        self.header,self.key,self.ident=valid[0];self.hh=hashb(self.header);self.aes=AESGCM(HKDF(algorithm=hashes.SHA256(),length=32,salt=self.ident,info=b'ASA2 frame encryption').derive(self.key));self.mac=HKDF(algorithm=hashes.SHA256(),length=32,salt=self.ident,info=b'ASA2 descriptor authentication').derive(self.key);self.cpkey=HKDF(algorithm=hashes.SHA256(),length=32,salt=self.ident,info=b'ASA2 checkpoint authentication').derive(self.key)
    def descriptor(self,raw):
        if len(raw)!=DESC or not hmac.compare_digest(raw[-32:],hmac.digest(self.mac,b'ASA2 descriptor'+self.hh+raw[:-32],'sha256')):raise ValueError('Descriptor authentication failed')
        q=CORE.unpack(raw[:CORE.size]);start,seq,n,k,r,complete,nonce,prev=q[:8];fp=q[8:12];rp=q[12:16];idx=q[16]
        if start<BASE or not seq or not 16<=n<=MAX or (k,r) not in [(1,0),(8,1),(8,2),(8,4)] or complete not in (0,1):raise ValueError('Descriptor bounds')
        for p in (*fp,*rp,idx):
            if p and not BASE<=p<start:raise ValueError('Invalid backward offset')
        size=(n+k-1)//k;foot=start+WRAP+(k+r)*size
        return dict(raw=raw,start=start,seq=seq,n=n,k=k,r=r,complete=complete,nonce=nonce,prev=prev,fp=fp,rp=rp,idx=idx,size=size,foot=foot,end=foot+WRAP,hash=hashb(raw))
    def at(self,f,off,footer=False):
        f.seek(off);m=f.read(16)
        if m!=(END if footer else START):raise ValueError('Missing frame marker')
        d=self.descriptor(f.read(DESC))
        if off!=(d['foot'] if footer else d['start']):raise ValueError('Offset mismatch')
        return d
    def markers(self,f,lo,hi,reverse=False):
        # Bounded buffer, overlapping blocks; returns both marker types.
        if reverse:
            end=hi
            while end>lo:
                start=max(lo,end-CHUNK);f.seek(start);b=f.read(min(hi-start,end-start+15));hits=[]
                for marker in (START,END):
                    pos=b.find(marker)
                    while pos>=0:
                        if start+pos<end:hits.append((start+pos,marker==END))
                        pos=b.find(marker,pos+1)
                yield from sorted(hits,reverse=True);end=start
        else:
            start=lo
            while start<hi:
                end=min(hi,start+CHUNK);f.seek(start);b=f.read(min(hi-start,end-start+15));hits=[]
                for marker in (START,END):
                    pos=b.find(marker)
                    while pos>=0:
                        if start+pos<end:hits.append((start+pos,marker==END))
                        pos=b.find(marker,pos+1)
                yield from sorted(hits);start=end
    def find(self,f,lo,hi,reverse=False):
        for off,footer in self.markers(f,lo,hi,reverse):
            try:
                d=self.at(f,off,footer)
                if d['start']>=lo and d['end']<=hi:return d
            except (ValueError,struct.error):pass
        return None
    def payload(self,f,d):
        f.seek(d['start']+WRAP);shards=[];bad=[]
        for i in range(d['k']+d['r']):
            b=f.read(d['size']);expected=d['raw'][CORE.size+32*i:CORE.size+32*(i+1)]
            if len(b)!=d['size'] or hashb(b)!=expected:bad.append(i);b=None
            shards.append(b)
        if bad:data=rs.recover(shards,d['k'],d['r'])
        else:data=shards[:d['k']]
        for i,b in enumerate(data):
            if hashb(b)!=d['raw'][CORE.size+32*i:CORE.size+32*(i+1)]:raise ValueError('Reed–Solomon reconstruction failed digest check')
        obj=json.loads(self.aes.decrypt(d['nonce'],b''.join(data)[:d['n']],self.hh+d['raw'][:CORE.size]))
        if not isinstance(obj,dict):raise ValueError('Invalid payload')
        return obj,bad
    def physical_frames(self,f,end):
        pos=BASE
        while pos<end:
            try:
                d=self.at(f,pos)
                if d['end']>end:raise ValueError('Interrupted frame')
            except (ValueError,struct.error):d=self.find(f,pos,end)
            if not d:break
            if d['start']<pos:raise ValueError('Overlapping frames')
            # A valid start descriptor alone must not swallow a later resumed
            # frame that begins inside an interrupted body/footer. Look for
            # independently authenticated overlapping candidates if the footer
            # is missing. The original interrupted bytes remain a gap.
            while d:
                try:
                    if self.at(f,d['foot'],True)['raw']!=d['raw']:raise ValueError('Footer mismatch')
                    break
                except ValueError:
                    limit=min(end,d['end']+2*MAX+2*WRAP)
                    q=self.find(f,d['start']+1,limit)
                    if q is not None and q['start']<d['end']:d=q;continue
                    break
            yield d;pos=d['end']
    def scan(self,callback=None):
        files={};events=set();gaps=[];covered=[];errors=[];damage=[];hashes={0:ZERO.hex()};prev=ZERO;seq=0;pos=BASE;frames=[];completed=[];index=0;pending_index=[];last_logical=0;last_file_completion=0
        with self.path.open('rb') as f:
            end=os.fstat(f.fileno()).st_size
            for d in self.physical_frames(f,end):
                start=d['start']
                if start>pos:gaps.append((pos,start))
                if d['seq']!=seq+1 or d['prev']!=prev:errors.append({'offset':start,'error':'broken frame chain'})
                if d['fp']!=padptr(frames) or d['rp']!=padptr(completed) or d['idx']!=index:errors.append({'offset':start,'error':'backward pointer discontinuity'})
                for footer,off in [(False,start),(True,d['foot'])]:
                    try:
                        if self.at(f,off,footer)['raw']!=d['raw']:raise ValueError('Descriptor mismatch')
                    except ValueError:damage.append({'offset':off,'error':'damaged footer' if footer else 'damaged header','raw_ranges':[(off,off+WRAP)]})
                seq=d['seq'];prev=d['hash'];hashes[seq]=prev.hex();pos=d['end'];frames=[start]+frames[:3]
                if d['complete']:completed=[start]+completed[:3]
                try:
                    o,bad=self.payload(f,d)
                    if bad:damage.append({'offset':start,'shards':bad,'recovered':True,'raw_ranges':[(start+WRAP+i*d['size'],start+WRAP+(i+1)*d['size']) for i in bad]})
                except Exception as e:
                    damage.append({'offset':start,'error':str(e),'recovered':False,'raw_ranges':[(start+WRAP,d['foot'])]});continue
                kind=o.get('kind');rid=o.get('id')
                if kind not in ('file.chunk','file.end'):last_logical=start
                if kind=='file.end':last_file_completion=start
                try:
                    if kind=='file.start':
                        if rid in files:raise ValueError('Duplicate logical ID')
                        files[rid]={'meta':o,'chunks':0,'bytes':0,'complete':False,'digest':hashlib.sha256(),'offsets':[],'start':start,'ordered':True}
                    elif kind=='file.chunk':
                        if rid not in files:files[rid]={'meta':{'filename':'recovered-'+str(rid),'id':rid},'chunks':0,'bytes':0,'complete':False,'digest':hashlib.sha256(),'offsets':[],'start':0,'ordered':True}
                        item=files[rid];b=chunk_bytes(o)
                        if o['index']!=item['chunks'] or item['complete']:item['ordered']=False
                        item['chunks']+=1;item['bytes']+=len(b);item['digest'].update(b);item['offsets'].append((o['index'],start))
                    elif kind=='file.end':
                        if rid not in files:files[rid]={'meta':o['meta'],'chunks':0,'bytes':0,'complete':False,'digest':hashlib.sha256(),'offsets':[],'start':o['start'],'ordered':True}
                        item=files[rid];item['meta']=o['meta'];item['end']=start;item['expected_bytes']=o['bytes'];item['expected_chunks']=o['chunks'];item['sha256']=o['sha256'];item['complete']=item['ordered'] and item['bytes']==o['bytes'] and item['chunks']==o['chunks'] and item['digest'].hexdigest()==o['sha256'];pending_index.append({'offset':start,'meta':o['meta'],'bytes':o['bytes'],'sha256':o['sha256'],'start':o['start'],'chunks':o['chunks']})
                    elif kind=='events':events.update(str(r['event_id']) for r in o['rows'])
                    elif kind=='index':
                        index=start;pending_index=[]
                        for entry in o['entries']:
                            m=entry['meta'];rr=m['id'];n=entry['bytes'];sha=entry['sha256']
                            if rr not in files:files[rr]={'meta':m,'chunks':0,'bytes':0,'complete':False,'digest':hashlib.sha256(),'offsets':[],'start':entry.get('start',0),'ordered':True}
                            item=files[rr]
                            if 'end' not in item:
                                item.update(meta=m,end=entry['offset'],expected_bytes=n,expected_chunks=entry.get('chunks',(n+CHUNK-1)//CHUNK),sha256=sha)
                                item['complete']=item['ordered'] and item['bytes']==n and item['chunks']==item['expected_chunks'] and item['digest'].hexdigest()==sha
                                damage.append({'offset':entry['offset'],'error':'Completion metadata recovered from index','recovered':True})
                    elif kind=='archive.recovery':
                        for g in o['ranges']:
                            lo,hi=g['start'],g['end']
                            if BASE<=lo<hi<=start and digest_range(f,lo,hi)==g['sha256']:covered.append((lo,hi))
                            else:errors.append({'offset':start,'error':'Recorded damaged bytes altered'})
                    if callback:callback(o,seq)
                except (ValueError,KeyError,TypeError) as e:errors.append({'offset':start,'error':'Invalid authenticated logical record: '+str(e)})
            if pos<end:gaps.append((pos,end))
            for lo,hi in gaps:
                for off,isfoot in self.markers(f,lo,hi):
                    if isfoot:continue
                    try:
                        d=self.at(f,off)
                        if d['foot']>hi:continue  # entire stored body must be present
                        o,bad=self.payload(f,d)
                        rid=o.get('id');kind=o.get('kind')
                        if kind not in ('file.start','file.chunk','file.end') or not rid:continue
                        if rid not in files:files[rid]={'meta':{'filename':'recovered-'+str(rid),'id':rid},'chunks':0,'bytes':0,'complete':False,'digest':hashlib.sha256(),'offsets':[],'start':0,'ordered':False}
                        item=files[rid]
                        if item['complete']:continue
                        if kind=='file.start':item['meta']=o;item['start']=off
                        elif kind=='file.end':
                            item.update(meta=o['meta'],expected_bytes=o['bytes'],expected_chunks=o['chunks'],sha256=o['sha256'])
                        elif o['index'] not in [i for i,_ in item['offsets']]:
                            b=chunk_bytes(o);item['offsets'].append((o['index'],off));item['offsets'].sort();item['bytes']+=len(b);item['chunks']+=1
                        item['uncommitted_recovery']=True
                        damage.append({'offset':off,'error':'Authenticated payload from interrupted frame; not committed','recovered':True})
                    except (ValueError,KeyError,TypeError,struct.error):pass
                    except Exception:pass  # no unauthenticated plaintext is accepted
        for v in files.values():v.pop('digest');v.pop('ordered')
        return dict(files=files,event_ids=events,gaps=gaps,covered_gaps=covered,chain_errors=errors,damage=damage,header_damage=self.header_damage,hashes=hashes,seq=seq,head=prev.hex(),end_good=pos,size=end,archive_id=self.ident.hex(),frames=frames,completed=completed,index=index,pending_index=pending_index,last_logical=last_logical,last_file_completion=last_file_completion)
    def forward_catalog(self):
        """Metadata-only structural sweep. Read bodies only for completion/index frames.
        Useful after a broken reverse chain. It does not certify payloads."""
        entries={};issues=[];count=0;pos=BASE;prev=ZERO;seq=0
        with self.path.open('rb') as f:
            end=os.fstat(f.fileno()).st_size
            for d in self.physical_frames(f,end):
                if d['start']!=pos:issues.append(f'Unparsed range {pos}..{d["start"]}')
                if d['seq']!=seq+1 or d['prev']!=prev:issues.append(f'Frame chain discontinuity at {d["start"]}')
                seq=d['seq'];prev=d['hash'];pos=d['end']
                if not d['complete']:continue
                try:
                    o,bad=self.payload(f,d)
                    if bad:issues.append(f'Reconstructed metadata at {d["start"]}')
                    if o.get('kind')=='file.end':entries[o['id']]={'meta':o['meta'],'bytes':o['bytes'],'complete':None,'end':d['start']}
                    elif o.get('kind')=='index':
                        count+=1
                        for x in o['entries']:
                            m=x['meta'];entries.setdefault(m['id'],{'meta':m,'bytes':x['bytes'],'complete':None,'end':x['offset']})
                except Exception as e:issues.append(f'Cannot read completion {d["start"]}: {e}')
            if pos<end:issues.append(f'Unparsed tail {pos}..{end}')
        return {'files':entries,'issues':issues,'indexes':count}
    def fast_catalog(self,use_indexes=True):
        """Metadata-only reverse traversal. Never an integrity certification."""
        entries={};issues=[];index_count=0
        with self.path.open('rb') as f:
            end=os.fstat(f.fileno()).st_size
            try:last=self.at(f,end-WRAP,True)
            except (ValueError,OSError):last=self.find(f,BASE,end,True)
            if not last:return {'files':{},'issues':['No completed frame found'] if end>BASE else [],'indexes':0}
            if last['end']<end:issues.append('Unparsed tail; run full verification')
            todo=([last['start']] if last['complete'] else [])+list(last['rp'])+[last['idx']];seen=set();fallbacks={}
            while todo:
                off=todo.pop(0)
                if not off or off in seen:continue
                seen.add(off)
                try:
                    try:d=self.at(f,off)
                    except ValueError:
                        # A footer may survive an erased header; scan forward until matching one.
                        d=None
                        for p,isfoot in self.markers(f,off,min(end,off+2*MAX+2*WRAP)):
                            if isfoot:
                                try:q=self.at(f,p,True)
                                except ValueError:continue
                                if q['start']==off:d=q;break
                        if d is None:raise ValueError('Both descriptors unavailable')
                    todo=list(d['rp'])+todo+[d['idx']]
                    o,bad=self.payload(f,d)
                    if bad:issues.append(f'Reconstructed metadata at {off}')
                    if o.get('kind')=='file.end':entries.setdefault(o['id'],{'meta':o['meta'],'bytes':o['bytes'],'complete':None,'end':off})
                    elif o.get('kind')=='index':
                        index_count+=1
                        # Index metadata is redundant and can describe a record with lost descriptors.
                        for x in o['entries']:
                            m=x['meta'];entries.setdefault(m['id'],{'meta':m,'bytes':x['bytes'],'complete':None,'end':x['offset']})
                        if use_indexes and o.get('complete_index',False):
                            prior=o['previous_index']
                            if prior!=d['idx']:raise ValueError('Index pointer mismatch')
                            if prior:
                                fallbacks[prior]=list(todo);todo=[prior]+[p for p in todo if p and p<prior]
                            else:todo=[]
                except Exception as e:
                    issues.append(f'Cannot traverse completion {off}: {e}');todo=fallbacks.get(off,[])+todo
        if issues:
            # A run of more than four lost completion descriptors can disconnect
            # the reverse chain. Recover older catalog entries by a structural
            # sweep, still without decrypting/decompressing ordinary file chunks.
            fallback=self.forward_catalog()
            for rid,r in fallback['files'].items():entries.setdefault(rid,r)
            issues.append('Reverse navigation encountered damage; forward metadata fallback used')
            issues.extend(fallback['issues']);index_count=max(index_count,fallback['indexes'])
        return {'files':entries,'issues':issues,'indexes':index_count}
    @contextlib.contextmanager
    def writer(self,parity=2,allow_damaged=False,index_interval=32,checkpoints=()):
        with v1.writer_lock(self.path):
            s=self.scan()
            for cp in checkpoints:
                if not self.verify_checkpoint(cp,s):raise ValueError('Checkpoint mismatch: '+str(cp))
            if (s['chain_errors'] or any(not x.get('recovered',True) for x in s['damage'])) and not allow_damaged:raise ValueError('Committed history damaged; explicit recovery append required')
            with self.path.open('ab') as f:
                w=Writer(self,f,s,parity,index_interval)
                try:
                    w.record_gaps();yield w
                finally:w.flush()
    def checkpoint(self,dest):
        with v1.writer_lock(self.path):
            with self.path.open('rb') as f:
                n=os.fstat(f.fileno()).st_size;body={'archive_id':self.ident.hex(),'size':n,'sha256':digest_range(f,0,n),'time':stamp()}
            body['hmac']=hmac.digest(self.cpkey,b'ASA checkpoint v2'+enc(body),'sha256').hex();return v1.exclusive(dest,enc(body))
    def verify_checkpoint(self,path,state=None):
        body=json.loads(P(path).read_bytes());tag=body.pop('hmac')
        if not hmac.compare_digest(tag,hmac.digest(self.cpkey,b'ASA checkpoint v2'+enc(body),'sha256').hex()) or body['archive_id']!=self.ident.hex():return False
        with self.path.open('rb') as f:return os.fstat(f.fileno()).st_size>=body['size']>=BASE and digest_range(f,0,body['size'])==body['sha256']
    def extract(self,rid,dest,allow_partial=False,allow_broken_chain=False):
        s=self.scan();v=s['files'][rid];dest=P(dest)
        if s['chain_errors'] and not allow_broken_chain:raise ValueError('Broken chain; explicit recovery required')
        if not v['complete'] and not allow_partial:raise ValueError('Incomplete record; explicit partial recovery required')
        if not v['complete']:
            dest=dest.with_name(dest.name+'.partial');dest.mkdir(parents=True,exist_ok=False);manifest=[]
            with self.path.open('rb') as f:
                for i,off in v['offsets']:
                    d=self.frame_at(f,off);o,_=self.payload(f,d);b=chunk_bytes(o);name=f'chunk-{i:012d}-{off}.bin';v1.exclusive(dest/name,b);manifest.append({'index':i,'file_offset':i*CHUNK,'length':len(b),'file':name,'sha256':hashb(b).hex()})
            v1.exclusive(dest/'recovery.json',enc({'record':v['meta'],'expected_bytes':v.get('expected_bytes'),'chunks':manifest}));return dest
        dest.parent.mkdir(parents=True,exist_ok=True);dig=hashlib.sha256()
        with self.path.open('rb') as f,dest.open('xb') as out:
            for i,off in v['offsets']:
                d=self.frame_at(f,off);o,_=self.payload(f,d);b=chunk_bytes(o);out.write(b);dig.update(b)
            out.flush();os.fsync(out.fileno())
        if dig.hexdigest()!=v['sha256']:raise IOError('Extracted digest mismatch; retained')
        return dest
    def export_gaps(self,destination):
        s=self.scan();out=P(destination);out.mkdir(parents=True,exist_ok=False);rows=[]
        ranges=set(tuple(r) for r in s['gaps'])
        ranges.update((i*GLOBAL.size,(i+1)*GLOBAL.size) for i in s['header_damage'])
        for d in s['damage']:ranges.update(tuple(r) for r in d.get('raw_ranges',[]))
        with self.path.open('rb') as f:
            for lo,hi in sorted(ranges):
                hi=min(hi,s['size'])
                if hi<=lo:continue
                name=f'gap-{lo:016x}-{hi:016x}.bin';dig=hashlib.sha256();f.seek(lo);remaining=hi-lo
                with (out/name).open('xb') as g:
                    while remaining:
                        b=f.read(min(CHUNK,remaining))
                        if not b:raise IOError('Unexpected end of gap')
                        g.write(b);dig.update(b);remaining-=len(b)
                    g.flush();os.fsync(g.fileno())
                rows.append({'start':lo,'end':hi,'filename':name,'sha256':dig.hexdigest()})
        v1.exclusive(out/'gaps.json',enc({'archive_id':self.ident.hex(),'ranges':rows,'note':'Raw bytes, not necessarily decryptable'}));return out
    def frame_at(self,f,off):
        try:return self.at(f,off)
        except ValueError:
            for p,isfoot in self.markers(f,off,min(os.fstat(f.fileno()).st_size,off+2*MAX+2*WRAP)):
                if isfoot:
                    try:d=self.at(f,p,True)
                    except ValueError:continue
                    if d['start']==off:return d
            raise ValueError('Missing descriptors')

class Writer:
    def __init__(self,a,f,s,parity,index_interval):
        if parity not in (0,1,2,4):raise ValueError('Parity must be 0, 1, 2 or 4')
        self.a=a;self.f=f;self.state=s;self.seq=s['seq'];self.prev=bytes.fromhex(s['head']);self.frames=s['frames'];self.completed=s['completed'];self.index=s['index'];self.pending=list(s['pending_index']);self.parity=parity;self.interval=min(32,max(1,index_interval));self.last_logical=s.get('last_logical',0);self.last_file_completion=s.get('last_file_completion',0)
    def flush(self):self.f.flush();os.fsync(self.f.fileno())
    def append(self,o,complete=None):
        o=dict(o);kind=o.get('kind')
        # Compatible extension: older ASA2 readers ignore these JSON fields.
        # The authenticated binary descriptor still provides frame pointers.
        if kind not in ('file.chunk','file.end'):
            o.setdefault('id',uuid.uuid4().hex);o.setdefault('time',stamp());o.setdefault('record_type',kind)
            o['previous_record_offset']=self.last_logical
            o['previous_completed_record_offset']=self.completed[0] if self.completed else 0
            o['previous_completed_file_offset']=self.last_file_completion
        data=enc(o);n=len(data)+16
        if n>MAX:raise ValueError('Frame too large')
        start=self.f.tell();seq=self.seq+1;k=8 if self.parity else 1;r=self.parity;nonce=os.urandom(12);complete=int(o.get('kind') not in ('file.start','file.chunk')) if complete is None else int(complete)
        core=CORE.pack(start,seq,n,k,r,complete,nonce,self.prev,*padptr(self.frames),*padptr(self.completed),self.index)
        cipher=self.a.aes.encrypt(nonce,data,self.a.hh+core);ss=rs.encode(cipher,k,r);pre=core+b''.join(hashb(s) for s in ss)+ZERO*(12-len(ss));desc=pre+hmac.digest(self.a.mac,b'ASA2 descriptor'+self.a.hh+pre,'sha256');self.f.write(START+desc);self.f.write(b''.join(ss));self.f.write(END+desc);self.seq=seq;self.prev=hashb(desc);self.frames=[start]+self.frames[:3]
        if complete:self.completed=[start]+self.completed[:3]
        if kind=='index':self.index=start
        if kind not in ('file.chunk','file.end'):self.last_logical=start
        if kind=='file.end':self.last_file_completion=start
        return start
    def record_gaps(self):
        ranges=[]
        with self.a.path.open('rb') as f:
            for lo,hi in self.state['gaps']:
                if not any(a<=lo and hi<=b for a,b in self.state['covered_gaps']):ranges.append({'start':lo,'end':hi,'sha256':digest_range(f,lo,hi)})
        if ranges:self.append({'kind':'archive.recovery','time':stamp(),'ranges':ranges});self.flush()
    def file(self,path,meta=None,cancel=None):
        path=P(path)
        if path.resolve() in (self.a.path.resolve(),P(str(self.a.path)+'.lock').resolve()):raise ValueError('Cannot archive the live container or lock')
        rid=uuid.uuid4().hex;m=dict(meta or {});st=path.stat();m.update(kind='file.start',id=rid,filename=path.name,time=stamp(),source_size=st.st_size,source_mtime_ns=st.st_mtime_ns);
        m.setdefault('record_type','file');m.setdefault('source_path',str(path.absolute()))
        m.update(previous_record_offset=self.last_logical,previous_completed_record_offset=self.completed[0] if self.completed else 0,previous_completed_file_offset=self.last_file_completion)
        if len(enc(m))>16000:raise ValueError('Metadata exceeds 16 KB')
        start=self.append(m);d=hashlib.sha256();i=0;n=0
        with path.open('rb') as f:
            while b:=f.read(CHUNK):
                if cancel and cancel():
                    self.flush();raise InterruptedError('Append cancelled; authenticated chunks retained')
                packed=zlib.compress(b,3);use=len(packed)<len(b);self.append({'kind':'file.chunk','id':rid,'index':i,'encoding':'zlib' if use else 'raw','data':base64.b64encode(packed if use else b).decode('ascii')});d.update(b);i+=1;n+=len(b)
        sha=d.hexdigest();off=self.append({'kind':'file.end','id':rid,'meta':m,'start':start,'bytes':n,'chunks':i,'sha256':sha});self.flush();self.pending.append({'offset':off,'meta':m,'bytes':n,'sha256':sha,'start':start,'chunks':i})
        if len(self.pending)>=self.interval:self.write_index()
        return rid,sha,n
    def write_index(self):
        if not self.pending:
            self.append({'kind':'index','time':stamp(),'previous_index':self.index,'entries':[],'complete_index':True});self.flush();return
        all_covered=len(self.pending)<=32
        while self.pending:
            group=self.pending[:32];self.append({'kind':'index','time':stamp(),'previous_index':self.index,'entries':group,'complete_index':all_covered});self.pending=self.pending[len(group):];self.flush()
    def events(self,rows):
        for row in rows:self.append({'kind':'events','rows':[dict(row)]})
        self.flush()
