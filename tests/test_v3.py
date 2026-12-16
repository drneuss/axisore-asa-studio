import io,os,tempfile,unittest,uuid
from pathlib import Path
from application import asa_v3 as v, asa_v2
class V3(unittest.TestCase):
    def setUp(self):
        self.root=Path(tempfile.mkdtemp(prefix='asa3-test-',dir=Path(__file__).parent));self.key=os.urandom(32);self.p=self.root/'test.asa';self.a=v.create(self.p,key=self.key,index_interval=2)
    def add(self,b,name='file.bin'):
        with self.a.writer() as w:return w.stream(io.BytesIO(b),name,{'centre':'PRIVATE-CENTRE-ORIGINAL','logical_date':'2026-12-12'})
    def corrupt_copy(self,off,n):
        p=self.root/(uuid.uuid4().hex+'.asa');b=bytearray(self.p.read_bytes());b[off:off+n]=b'\0'*n;p.write_bytes(b);return v.Archive(p,key=self.key)
    def test_roundtrip_and_prefix(self):
        b=os.urandom(150000);rid=self.add(b);prefix=self.p.read_bytes();self.add(b'other');self.assertTrue(self.p.read_bytes().startswith(prefix));self.assertEqual(self.a.extract(rid,self.root/'out').read_bytes(),b);self.assertEqual(len(self.a.fast_catalog()['files']),2)
    def test_metadata_and_wrong_key(self):
        self.add(b'PRIVATE-PAYLOAD-ORIGINAL');b=self.p.read_bytes();self.assertNotIn(b'PRIVATE-CENTRE-ORIGINAL',b);self.assertNotIn(b'PRIVATE-PAYLOAD-ORIGINAL',b);self.assertNotIn(v.MAGIC,b);self.assertNotIn(v.BMAGIC,b)
        with self.assertRaises(ValueError):v.Archive(self.p,key=os.urandom(32))
    def test_bootstrap(self):
        r=self.add(b'foo');a=self.corrupt_copy(0,2*v.BOOT);self.assertEqual(a.bootstrap_damage,[0,1]);self.assertEqual(a.extract(r,self.root/'out').read_bytes(),b'foo')
    def test_parity(self):
        b=os.urandom(10000);r=self.add(b);a=self.corrupt_copy(self.a.offset(1),2*v.WIRE);self.assertEqual(a.extract(r,self.root/'out').read_bytes(),b);self.assertTrue(a.scan()['damage'])
    def test_excess_damage(self):
        r=self.add(os.urandom(80000));a=self.corrupt_copy(self.a.offset(1),3*v.WIRE);self.assertTrue(a.scan()['invalid']);d=a.extract(r,self.root/'out',allow_partial=True);self.assertTrue((d/'recovery.json').exists());self.assertTrue((d/'chunk-000000000001.bin').exists());self.assertFalse((d/'chunk-000000000000.bin').exists())
    def test_index_recovery(self):
        r=self.add(b'first');self.add(b'second');a=self.corrupt_copy(self.a.offset(2),self.a.stride);self.assertEqual(a.extract(r,self.root/'out').read_bytes(),b'first');self.assertEqual(len(a.fast_catalog()['files']),2)
    def test_interruption(self):
        r=self.add(b'old');prefix=self.p.read_bytes()+os.urandom(12345)
        with self.p.open('ab') as f:f.write(prefix[-12345:])
        self.add(b'new');self.assertTrue(self.p.read_bytes().startswith(prefix));self.add(b'again');s=self.a.scan();self.assertFalse(s['invalid']);self.assertTrue(s['gaps']);self.assertEqual(self.a.extract(r,self.root/'out').read_bytes(),b'old')
    def test_checkpoint(self):
        self.add(b'old');cp=self.a.checkpoint(self.root/'cp');self.add(b'new');self.assertTrue(self.a.verify_checkpoint(cp));a=self.corrupt_copy(self.a.offset(1),1);self.assertFalse(a.verify_checkpoint(cp))
    def test_password(self):
        p=self.root/'password.asa';a=v.create(p,password='test password');self.assertEqual(a.version,3)
        with self.assertRaises(ValueError):v.Archive(p,password='bad')
    def test_profiles(self):
        for parity in (0,1,4):
            a=v.create(self.root/(str(parity)+'.asa'),key=self.key,parity=parity)
            with a.writer() as w:r=w.stream(io.BytesIO(b'file'),str(parity))
            self.assertEqual(a.extract(r,self.root/(str(parity)+'.out')).read_bytes(),b'file')
    def test_legacy(self):
        p=self.root/'legacy.asa';asa_v2.create(p,key=self.key);a=asa_v2.Archive(p,key=self.key)
        src=self.root/'legacy.txt';src.write_text('legacy')
        with a.writer() as w:w.file(src)
        self.assertEqual(len(a.fast_catalog()['files']),1)
    def test_event_and_recovery_kit(self):
        from application import asa_v3_events as ev
        rid=self.add(b'ordinary')
        with ev.Logger(self.a,'test',mode='batch') as logger:
            logger.log('scan.start',outcome='attempt');logger.log('scan.complete',outcome='success')
        events,warnings=ev.read_events(self.a);self.assertEqual([e['action'] for e in events],['scan.start','scan.complete']);self.assertFalse(warnings)
        kit=self.a.export_recovery(self.root/'kit','recover password');a=v.Archive(self.p,recovery=kit,password='recover password');self.assertEqual(a.extract(rid,self.root/'out').read_bytes(),b'ordinary')
        self.assertTrue(all(x['complete'] for x in a.verify()['verification'].values()))
    def test_raw_damage(self):
        self.add(b'payload');a=self.corrupt_copy(self.a.offset(1),v.WIRE);d=a.export_raw_damage(self.root/'damage');self.assertTrue((d/'manifest.json').exists());self.assertEqual((d/'range-00000000.bin').stat().st_size,v.WIRE)
    def test_truncated_parity_not_committed(self):
        self.add(b'old');slot=self.a.slots();raw=self.a.encode_block(slot,{'kind':'end','id':'uncommitted','file':{},'start':slot,'count':0,'bytes':0,'sha256':v.sha(b'').hex()})
        with self.p.open('ab') as f:f.write(raw[:8*v.WIRE])
        self.add(b'new');self.assertNotIn('uncommitted',self.a.scan()['files']);self.add(b'next')
    def test_no_clobber(self):
        r=self.add(b'foo');p=self.root/'out';p.write_bytes(b'original')
        with self.assertRaises(FileExistsError):self.a.extract(r,p)
        self.assertEqual(p.read_bytes(),b'original')
        with self.a.writer() as w:
            with self.assertRaises(ValueError):w.file(self.p)
if __name__=='__main__':unittest.main()
