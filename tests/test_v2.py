import sys,unittest,os,uuid,itertools,json,hashlib
from pathlib import Path
BASE=Path(__file__).resolve().parents[1];sys.path.insert(0,str(BASE))
from application import asa_v2 as a,asa,asa_rs as rs
class V2(unittest.TestCase):
    def setUp(self):
        self.root=BASE/'tests'/'runs'/uuid.uuid4().hex;self.root.mkdir(parents=True);self.p=self.root/'x.asa';self.key=os.urandom(32);a.create(self.p,key=self.key);self.x=a.Archive(self.p,key=self.key);self.f=self.root/'note.bmp';self.data=os.urandom(a.CHUNK+17);asa.exclusive(self.f,self.data)
    def add(self,**kw):
        with self.x.writer(**kw) as w:return w.file(self.f,{'centre':'DemoA','collection_date':'2026-12-12','custom':{'tag':['one','two'],'privacy_probe':'ASA private metadata sentinel 683f2242d2a54b65ad236ffdb186b2ca'}})[0]
    def clone(self,positions):
        b=bytearray(self.p.read_bytes())
        for pos in positions:b[pos]^=91
        p=self.root/(uuid.uuid4().hex+'.asa');asa.exclusive(p,b);return a.Archive(p,key=self.key)
    def frame(self,off):
        with self.p.open('rb') as f:return self.x.at(f,off)
    def test_roundtrip(self):
        before=self.p.read_bytes();r=self.add();self.assertTrue(self.p.read_bytes().startswith(before));old=self.p.read_bytes();r2=self.add();self.assertTrue(self.p.read_bytes().startswith(old));s=self.x.scan();self.assertFalse(s['damage'] or s['gaps'] or s['chain_errors']);self.assertTrue(s['files'][r]['complete']);self.assertEqual(len(s['files']),2);self.assertFalse(b'ASA private metadata sentinel 683f2242d2a54b65ad236ffdb186b2ca' in self.p.read_bytes());out=self.root/'output';self.x.extract(r,out);self.assertEqual(out.read_bytes(),self.data);self.assertEqual(set(self.x.fast_catalog()['files']),{r,r2});self.assertIsNone(self.x.fast_catalog()['files'][r]['complete']);
        with self.assertRaises(FileExistsError):self.x.extract(r,out)
    def test_rs_all_two_erasures(self):
        b=os.urandom(1234);s=rs.encode(b,8,2)
        for i,j in itertools.combinations(range(10),2):
            t=list(s);t[i]=t[j]=None;self.assertEqual(b''.join(rs.recover(t,8,2))[:len(b)],b)
    def test_rs_four_erasures(self):
        b=os.urandom(333);s=rs.encode(b,8,4)
        for indexes in [(0,1,2,3),(0,4,8,11),(8,9,10,11)]:
            t=list(s)
            for i in indexes:t[i]=None
            self.assertEqual(b''.join(rs.recover(t,8,4))[:len(b)],b)
    def test_corrupt_two_shards(self):
        r=self.add();d=self.frame(self.x.scan()['files'][r]['offsets'][0][1]);b=self.clone([d['start']+a.WRAP+3,d['start']+a.WRAP+d['size']+5]);s=b.scan();self.assertTrue(s['damage']);self.assertTrue(s['files'][r]['complete']);out=self.root/'recover';b.extract(r,out);self.assertEqual(out.read_bytes(),self.data)
    def test_corruption_beyond_redundancy(self):
        r=self.add();r2=self.add();d=self.frame(self.x.scan()['files'][r]['offsets'][0][1]);b=self.clone([d['start']+a.WRAP+d['size']*i+7 for i in range(3)]);s=b.scan();self.assertFalse(s['files'][r]['complete']);self.assertTrue(s['files'][r2]['complete']);partial=b.extract(r,self.root/'recover',True);self.assertEqual(json.loads((partial/'recovery.json').read_text())['chunks'][0]['index'],1);b.extract(r2,self.root/'good');self.assertEqual((self.root/'good').read_bytes(),self.data)
    def test_redundant_descriptors(self):
        r=self.add();d=self.frame(self.x.scan()['files'][r]['end']);b=self.clone([0,d['start'],d['foot']-2]);s=b.scan();self.assertEqual(s['header_damage'],[0]);self.assertTrue(s['files'][r]['complete']);self.assertIn(r,b.fast_catalog()['files']);b2=self.clone([d['foot']]);self.assertTrue(b2.scan()['files'][r]['complete']);self.assertIn(r,b2.fast_catalog()['files'])
    def test_redundant_metadata(self):
        r=self.add();s=self.x.scan();d=self.frame(s['files'][r]['start']);b=self.clone([d['start'],d['foot']]);s=b.scan();self.assertTrue(s['chain_errors']);self.assertEqual(s['files'][r]['meta']['centre'],'DemoA');self.assertTrue(s['files'][r]['complete']);b.extract(r,self.root/'recovered',allow_broken_chain=True);self.assertEqual((self.root/'recovered').read_bytes(),self.data)
    def test_skip_destroyed_completion(self):
        ids=[self.add(index_interval=2) for _ in range(4)];s=self.x.scan();d=self.frame(s['files'][ids[2]]['end']);b=self.clone([d['start'],d['foot']]);q=b.fast_catalog();self.assertIn(ids[0],q['files']);self.assertIn(ids[3],q['files']);self.assertIn(ids[2],q['files']);self.assertTrue(b.fast_catalog(use_indexes=False)['issues']);self.assertTrue(b.scan()['chain_errors']);self.assertTrue(b.scan()['files'][ids[2]]['complete'])
    def test_tail_and_checkpoint(self):
        r=self.add();cp=self.root/'cp';self.x.checkpoint(cp);old=self.p.read_bytes();
        with self.p.open('ab') as f:f.write(a.START+b'partial')
        interrupted=self.p.read_bytes();self.assertTrue(self.x.scan()['gaps']);self.assertTrue(self.x.verify_checkpoint(cp));r2=self.add();s=self.x.scan();self.assertTrue(self.p.read_bytes().startswith(interrupted));self.assertFalse(s['chain_errors']);self.assertTrue(s['covered_gaps']);self.assertIn(r2,self.x.fast_catalog()['files']);b=self.clone([len(old)+17]);self.assertTrue(b.scan()['chain_errors']);cp2=self.root/'cp2';self.x.checkpoint(cp2);p=self.root/'truncated';asa.exclusive(p,old);self.assertFalse(a.Archive(p,key=self.key).verify_checkpoint(cp2))
    def test_partial_record_and_no_parity(self):
        import base64
        with self.x.writer(parity=0) as w:
            w.append({'kind':'file.start','id':'unfinished','filename':'x'});w.append({'kind':'file.chunk','id':'unfinished','index':0,'encoding':'raw','data':base64.b64encode(b'partial').decode()})
        s=self.x.scan();self.assertFalse(s['files']['unfinished']['complete']);p=self.x.extract('unfinished',self.root/'partial',True);self.assertEqual(next(p.glob('*.bin')).read_bytes(),b'partial');self.add(parity=0);self.assertFalse(self.x.scan()['chain_errors'])
    def test_backward_skips_payload(self):
        r=self.add();original=self.x.payload;seen=[]
        def instrument(f,d):
            o,bad=original(f,d);seen.append(o['kind']);return o,bad
        self.x.payload=instrument;self.x.fast_catalog();self.assertNotIn('file.chunk',seen)
    def test_legacy(self):
        p=self.root/'v1.asa';asa.create(p,key=self.key);x=a.open_archive(p,key=self.key);self.assertIsInstance(x,asa.Archive)
        with x.writer() as w:r,*_=w.file(self.f)
        x.extract(r,self.root/'legacy-out');self.assertEqual((self.root/'legacy-out').read_bytes(),self.data)
    def test_key_and_password(self):
        p=self.root/'pw.asa';k=a.create(p,password='correct password');x=a.open_archive(p,password='correct password');self.assertEqual(k,x.key)
        with self.assertRaises(ValueError):a.open_archive(p,password='wrong')
        key=self.root/'wrapped';asa.wrap_key(k,'backup',key);self.assertEqual(a.open_archive(p,key=asa.unwrap_key(key,'backup')).key,k)
    def test_lock(self):
        with self.x.writer():
            with self.assertRaises(OSError):
                with self.x.writer():pass
    def test_checkpoint_rejection_before_recovery_write(self):
        self.add();cp=self.root/'cp';self.x.checkpoint(cp)
        with self.p.open('ab') as f:f.write(b'partial-tail')
        d=self.clone([a.BASE+a.WRAP+1]);before=d.path.read_bytes()
        with self.assertRaises(ValueError):
            with d.writer(allow_damaged=True,checkpoints=[cp]):pass
        self.assertEqual(before,d.path.read_bytes())
    def test_index_acceleration_and_fallback(self):
        f=self.root/'small';asa.exclusive(f,b'123');ids=[]
        with self.x.writer(index_interval=4) as w:
            for i in range(12):ids.append(w.file(f,{'date':str(i)})[0])
        original=self.x.payload;counts=[]
        def instrument(f,d):
            o,bad=original(f,d);counts.append(o['kind']);return o,bad
        self.x.payload=instrument;q=self.x.fast_catalog();self.assertEqual(set(q['files']),set(ids));self.assertNotIn('file.end',counts);self.assertEqual(counts.count('index'),3)
        self.x.payload=original;s=self.x.scan();last=self.frame(s['index']);prev=self.frame(last['idx']);b=self.clone([prev['start'],prev['foot']]);q=b.fast_catalog();self.assertEqual(set(q['files']),set(ids));self.assertTrue(q['issues'])
    def test_events_and_cancel(self):
        from application.asa2_gui import export_events,rebuild_db
        import sqlite3
        row=dict(seq=1,event_id='one',ts='time',kind='centre.create',entity='c',session='',collection='',payload='{}')
        with self.x.writer() as w:w.events([row])
        p=self.root/'ledger';export_events(self.x,p);self.assertEqual(json.loads(p.read_text()),row);db=self.root/'new.sqlite3';rebuild_db(self.x,db)
        with sqlite3.connect(db) as c:self.assertEqual(c.execute('select event_id from events').fetchone()[0],'one')
        count=[0]
        def cancel():count[0]+=1;return count[0]>1
        with self.assertRaises(InterruptedError):
            with self.x.writer() as w:w.file(self.f,cancel=cancel)
        item=next(iter(self.x.scan()['files'].values()));self.assertFalse(item['complete']);self.assertEqual(item['bytes'],a.CHUNK)
    def test_explicit_append_after_unrecoverable_history(self):
        r=self.add();d=self.frame(self.x.scan()['files'][r]['offsets'][0][1]);b=self.clone([d['start']+a.WRAP+d['size']*i+7 for i in range(3)]);prior=b.path.read_bytes()
        with self.assertRaises(ValueError):
            with b.writer():pass
        with b.writer(allow_damaged=True) as w:r2=w.file(self.f)[0]
        self.assertTrue(b.path.read_bytes().startswith(prior));self.assertTrue(b.scan()['files'][r2]['complete']);self.assertFalse(b.scan()['files'][r]['complete'])
    def test_real_interrupted_frame_resync(self):
        self.add();original=self.p.read_bytes();branch=self.root/'branch.asa';asa.exclusive(branch,original);z=a.Archive(branch,key=self.key)
        with z.writer() as w:r=w.file(self.f)[0]
        s=z.scan();off=s['files'][r]['offsets'][0][1];start=s['files'][r]['start']
        with branch.open('rb') as f:d=z.at(f,off)
        data=branch.read_bytes();
        for cut in (off+30,off+a.WRAP+100,d['foot']+10):
            p=self.root/('interrupted-'+str(cut));asa.exclusive(p,data[:cut]);x=a.Archive(p,key=self.key)
            prior=p.read_bytes();s=x.scan();self.assertTrue(s['gaps'])
            if cut>d['foot']:
                self.assertEqual(s['files'][r]['bytes'],a.CHUNK);self.assertTrue(s['files'][r]['uncommitted_recovery'])
            with x.writer() as w:new=w.file(self.f)[0]
            s=x.scan();self.assertFalse(s['chain_errors']);self.assertTrue(s['files'][new]['complete']);self.assertTrue(p.read_bytes().startswith(prior));self.assertTrue(s['covered_gaps'])
            if cut>d['foot']:
                out=x.extract(r,self.root/('salvaged-'+str(cut)),True);self.assertEqual(next(out.glob('*.bin')).read_bytes(),self.data[:a.CHUNK])
            gapout=x.export_gaps(self.root/('raw-'+str(cut)));self.assertTrue((gapout/'gaps.json').is_file())
if __name__=='__main__':unittest.main(verbosity=2)
