import io, os, tempfile, unittest, uuid
from pathlib import Path
from application import asa_v31 as v, asa_v3 as old, asa_v3_events as events

class Resync(unittest.TestCase):
    def setUp(self):
        self.d=Path(tempfile.mkdtemp(prefix='asa31-test-',dir=Path(__file__).parent));self.key=os.urandom(32);self.a=v.create(self.d/'source.asa',key=self.key,index_interval=2)
    def append(self,a=None,data=None,name='one.bin'):
        a=a or self.a;data=data if data is not None else os.urandom(80000)
        with a.writer() as w:rid=w.stream(io.BytesIO(data),name,{'centre':'PRIVATE-CENTRE-REF','logical_date':'2026-12-12'})
        return rid,data
    def copy(self,b,lookahead=64):
        p=self.d/(uuid.uuid4().hex+'.asa');p.write_bytes(b);return v.Archive(p,key=self.key,lookahead=lookahead)
    def check(self,a,r,d):
        prefix=a.path.read_bytes();self.assertEqual(a.extract(r,self.d/(uuid.uuid4().hex+'.out')).read_bytes(),d);self.assertEqual(a.path.read_bytes(),prefix)
    def sample(self):
        r,d=self.append();r2,d2=self.append(data=b'next',name='two.bin');return r,d,r2,d2,self.a.path.read_bytes()
    def test_insert_one(self):
        r,d,r2,d2,b=self.sample();p=self.a.offset(1)+v.MARK+123;x=self.copy(b[:p]+b'\x91'+b[p:]);self.check(x,r,d);self.check(x,r2,d2);self.assertTrue(x.scan()['shifts']);self.assertTrue(x.scan()['damage']);self.assertTrue(x.fast_catalog()['issues'])
    def test_delete_one(self):
        r,d,r2,d2,b=self.sample();p=self.a.offset(1)+v.MARK+123;x=self.copy(b[:p]+b[p+1:]);self.check(x,r,d);self.check(x,r2,d2);self.assertTrue(x.scan()['shifts'])
    def test_two_shifts_same_block(self):
        r,d,r2,d2,b=self.sample();p=self.a.offset(1)+v.MARK+200;q=p+3*(v.WIRE+v.MARK);x=self.copy(b[:p]+b'insert'*7+b[p:q]+b[q+31:]);self.check(x,r,d);self.check(x,r2,d2);self.assertEqual(x.scan()['damage'][0]['shards'],[0,3])
    def test_shift_across_blocks(self):
        r,d,r2,d2,b=self.sample();p=self.a.offset(1)+25;q=self.a.offset(3)+70;x=self.copy(b[:p]+b'X'*77+b[p:q]+b[q+101:]);self.check(x,r,d);self.check(x,r2,d2)
    def test_insert_large(self):
        r,d,r2,d2,b=self.sample();p=self.a.offset(1);x=self.copy(b[:p]+os.urandom(2*1024*1024+3)+b[p:]);self.check(x,r,d);self.check(x,r2,d2)
    def test_destroy_two_markers(self):
        r,d,r2,d2,b=self.sample();q=bytearray(b);p=self.a.offset(1);q[p:p+v.MARK]=b'\x00'*v.MARK;p+=3*(v.WIRE+v.MARK);q[p:p+v.MARK]=b'\x00'*v.MARK;x=self.copy(q);self.check(x,r,d);self.assertEqual(x.scan()['damage'][0]['shards'],[0,3])
    def test_destroy_one_commit(self):
        r,d,r2,d2,b=self.sample();p=self.a.offset(1)+self.a.stride-2*v.MARK;x=self.copy(b[:p]+b[p+v.MARK:]);self.check(x,r,d);self.check(x,r2,d2)
    def test_delete_whole_slot(self):
        r,d,r2,d2,b=self.sample();p=self.a.offset(1);x=self.copy(b[:p]+b[p+self.a.stride:]);self.assertIn(1,x.scan()['invalid']);self.check(x,r2,d2);out=x.extract(r,self.d/'partial',allow_partial=True);self.assertTrue((out/'chunk-000000000001.bin').exists());self.assertFalse((out/'chunk-000000000000.bin').exists())
    def test_zero_parity(self):
        a=v.create(self.d/'zero.asa',key=self.key,parity=0);r,d=self.append(a);r2,d2=self.append(a,b'other');b=a.path.read_bytes();p=a.offset(1)+30;x=self.copy(b[:p]+b[p+1:]);self.assertIn(1,x.scan()['invalid']);self.check(x,r2,d2)
    def test_interrupted_append(self):
        r,d=self.append();s=self.a.slots();raw=self.a.encode_block(s,{'kind':'end','id':'NOT-COMMITTED','file':{},'start':s,'count':0,'bytes':0,'sha256':v.sha(b'').hex()})
        # All shard bytes but no commit marker: not a completed record.
        with self.a.path.open('ab') as f:f.write(raw[:-2*v.MARK])
        prefix=self.a.path.read_bytes();self.assertNotIn('NOT-COMMITTED',self.a.scan()['files']);r2,d2=self.append(data=b'new');self.assertTrue(self.a.path.read_bytes().startswith(prefix));self.assertFalse(self.a.scan()['invalid']);self.assertIn(s,self.a.scan()['gaps']);self.assertNotIn('NOT-COMMITTED',self.a.scan()['files']);self.check(self.a,r,d);self.check(self.a,r2,d2);self.append(data=b'third')
    def test_tiny_interrupted_marker(self):
        r,d=self.append();raw=self.a.encode_block(self.a.slots(),{'kind':'start','id':'aborted','file':{}})
        with self.a.path.open('ab') as f:f.write(raw[:7])
        prefix=self.a.path.read_bytes();r2,d2=self.append(data=b'new');self.assertTrue(self.a.path.read_bytes().startswith(prefix));self.check(self.a,r2,d2)
    def test_explicit_damaged_append(self):
        r,d,r2,d2,b=self.sample();p=self.a.offset(1);x=self.copy(b[:p]+b[p+self.a.stride:]);prefix=x.path.read_bytes()
        with self.assertRaises(ValueError):
            with x.writer():pass
        with x.writer(allow_damaged=True) as w:r3=w.stream(io.BytesIO(b'after'),'after')
        self.assertTrue(x.path.read_bytes().startswith(prefix));self.check(x,r3,b'after');self.check(x,r2,d2)
    def test_lookahead_refuses_unresolved(self):
        r,d,r2,d2,b=self.sample();p=self.a.offset(1);x=self.copy(b[:p]+b[p+2*self.a.stride:],lookahead=1);self.assertGreaterEqual(x.scan()['tail'],x.stride)
        with self.assertRaises(ValueError):
            with x.writer(allow_damaged=True):pass
        y=v.Archive(x.path,key=self.key,lookahead=4);self.check(y,r2,d2)
    def test_checkpoint_and_raw_damage(self):
        r,d,r2,d2,b=self.sample();cp=self.a.checkpoint(self.d/'checkpoint');p=self.a.offset(1)+50;x=self.copy(b[:p]+b'insert'+b[p:]);self.assertFalse(x.verify_checkpoint(cp));out=x.export_raw_damage(self.d/'raw');self.assertTrue((out/'manifest.json').exists());self.assertTrue(list(out.glob('range-*.bin')))
    def test_unique_markers_and_legacy(self):
        r,d=self.append();loc,_,_=self.a._discover();markers=[self.a.marker(s,i) for s,x in loc.items() for i in x];self.assertEqual(len(markers),len(set(markers)));self.assertNotIn(old.MAGIC,self.a.path.read_bytes());self.assertNotIn(b'PRIVATE-CENTRE-REF',self.a.path.read_bytes())
        with self.assertRaises(ValueError):old.Archive(self.a.path,key=self.key)
        a=old.create(self.d/'legacy.asa',key=self.key);r,d=self.append(a);prefix=a.path.read_bytes();x=v.Archive(a.path,key=self.key);self.assertEqual(x.format_revision,'3.0');self.check(x,r,d);r2,d2=self.append(x,b'other');self.assertTrue(a.path.read_bytes().startswith(prefix));self.check(x,r2,d2);self.assertEqual(len(old.Archive(a.path,key=self.key).fast_catalog()['files']),2)
    def test_event_and_kit(self):
        with events.Logger(self.a,'test') as log:log.log('example',outcome='success')
        b=self.a.path.read_bytes();p=self.a.offset(1)+30;x=self.copy(b[:p]+b'\x01'+b[p:]);rows,warnings=events.read_events(x);self.assertEqual(rows[0]['action'],'example');self.assertTrue(warnings)
        kit=self.a.export_recovery(self.d/'kit','test kit password');y=v.Archive(x.path,recovery=kit,password='test kit password');self.assertEqual(events.read_events(y)[0][0]['action'],'example')
    def test_reopen_shift_then_append(self):
        r,d,r2,d2,b=self.sample();p=self.a.offset(1)+30;x=self.copy(b[:p]+b'insert'+b[p:]);prefix=x.path.read_bytes();r3,d3=self.append(x,b'new');self.assertTrue(x.path.read_bytes().startswith(prefix));y=v.Archive(x.path,key=self.key);self.check(y,r,d);self.check(y,r2,d2);self.check(y,r3,d3)

    def test_prior_shift_preserves_declared_gap(self):
        r,d=self.append();raw=self.a.encode_block(self.a.slots(),{'kind':'start','id':'aborted','file':{}})
        with self.a.path.open('ab') as f:f.write(raw[:1000])
        r2,d2=self.append(data=b'after');b=self.a.path.read_bytes();p=self.a.offset(1)+50;x=self.copy(b[:p]+b'X'*15+b[p:]);s=x.scan();self.assertFalse(any('Gap digest mismatch' in i for i in s['issues']));self.assertTrue(s['gaps']);self.check(x,r,d);self.check(x,r2,d2)
    def test_both_commit_markers_lost(self):
        r,d,r2,d2,b=self.sample();p=self.a.offset(1)+self.a.stride-2*v.MARK;x=self.copy(b[:p]+b[p+2*v.MARK:]);self.assertIn(1,x.scan()['invalid']);self.check(x,r2,d2)
    def test_legacy_reference_archive(self):
        root=Path(__file__).parent/'reference';a=v.Archive(root/'v3_sample.asa',key=(root/'v3_sample.asa.key').read_bytes());self.assertEqual(a.format_revision,'3.0');self.assertTrue(all(x['complete'] for x in a.verify()['verification'].values()))

if __name__=='__main__':unittest.main()
