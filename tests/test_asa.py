import sys,unittest,uuid,os,sqlite3,json,shutil
from pathlib import Path
BASE=Path(__file__).resolve().parents[1];sys.path.insert(0,str(BASE))
from application import asa
from application.asa_gui import export_events,rebuild_db

class ASA(unittest.TestCase):
    def setUp(self):
        self.root=BASE/'tests'/'runs'/uuid.uuid4().hex;self.root.mkdir(parents=True);self.path=self.root/'a.asa';self.key=os.urandom(32);asa.create(self.path,key=self.key);self.a=asa.Archive(self.path,key=self.key)
    def test_multichunk_append_prefix_extract_and_collision(self):
        a=self.a;f=self.root/'a.bin';data=os.urandom(asa.CHUNK+7)+b'Z'*asa.CHUNK;f.write_bytes(data);before=self.path.read_bytes()
        with a.writer() as w:rid,*_=w.file(f,{'relative_path':'foo/a.bin'})
        after=self.path.read_bytes();self.assertTrue(after.startswith(before));self.assertNotIn(b'foo/a.bin',after)
        with a.writer() as w:other,*_=w.file(f)
        self.assertTrue(self.path.read_bytes().startswith(after));self.assertNotEqual(rid,other);s=a.scan();self.assertFalse(s['gaps']);self.assertEqual(len(s['files']),2);self.assertEqual(s['files'][rid]['bytes'],len(data));out=self.root/'out';a.extract(rid,out);self.assertEqual(out.read_bytes(),data)
        with self.assertRaises(FileExistsError):a.extract(other,out)
    def test_password_recovery_key(self):
        p=self.root/'password.asa';key=asa.create(p,password='test-long-password');a=asa.Archive(p,password='test-long-password');self.assertEqual(a.key,key)
        with self.assertRaises(ValueError):asa.Archive(p,password='wrong')
        k=self.root/'recovery.asakey';asa.wrap_key(key,'recovery-pass',k);self.assertEqual(asa.unwrap_key(k,'recovery-pass'),key);self.assertEqual(asa.Archive(p,key=asa.unwrap_key(k,'recovery-pass')).key,key)
        with self.assertRaises(Exception):asa.unwrap_key(k,'wrong')
    def test_crash_partial_tail_resynchronises_and_is_retained(self):
        a=self.a;f=self.root/'broken.bmp';f.write_bytes(b'broken raw bytes');
        with a.writer() as w:rid,*_=w.file(f)
        checkpoint=self.root/'checkpoint';a.checkpoint(checkpoint);original=self.path.read_bytes();
        # Simulate interrupted frame physically appended; no truncate operation.
        with self.path.open('ab') as out:out.write(asa.FRAME+b'\x00\x00\x01\x00'+b'partial')
        damaged=self.path.read_bytes();self.assertTrue(a.scan()['gaps']);self.assertTrue(a.verify_checkpoint(checkpoint));
        with a.writer() as w:w.record_gaps();rid2,*_=w.file(f)
        self.assertTrue(self.path.read_bytes().startswith(damaged));s=a.scan();self.assertFalse(s['chain_errors']);self.assertTrue(s['covered_gaps']);self.assertEqual(len(s['files']),2);a.extract(rid2,self.root/'recovered');self.assertEqual((self.root/'recovered').read_bytes(),f.read_bytes())
        # Changing the previously recorded bad tail is now detectable.
        clone=self.root/'tampered.asa';b=bytearray(self.path.read_bytes());b[len(original)+len(asa.FRAME)+5]^=1;clone.write_bytes(b);self.assertTrue(asa.Archive(clone,key=self.key).scan()['chain_errors'])
    def test_truncation_and_tamper(self):
        f=self.root/'f';f.write_bytes(b'hello')
        with self.a.writer() as w:w.file(f)
        prefix=self.path.read_bytes()
        with self.a.writer() as w:w.file(f)
        cp=self.root/'cp';self.a.checkpoint(cp);old=self.root/'old.asa';old.write_bytes(prefix);self.assertFalse(asa.Archive(old,key=self.key).verify_checkpoint(cp))
        bad=self.root/'bad.asa';b=bytearray(self.path.read_bytes());b[asa.HEADER.size+asa.FH.size+5]^=3;bad.write_bytes(b);a=asa.Archive(bad,key=self.key);self.assertTrue(a.scan()['chain_errors']);
        with self.assertRaises(ValueError):
            with a.writer():pass
    def test_partial_authenticated_chunks_and_lock(self):
        import base64
        with self.a.writer() as w:
            w.append({'kind':'file.start','id':'partial','filename':'raw.bin'});w.append({'kind':'file.chunk','id':'partial','index':0,'encoding':'raw','data':base64.b64encode(b'partial').decode()});w.flush()
            with self.assertRaises(OSError):
                with self.a.writer():pass
        self.assertFalse(self.a.scan()['files']['partial']['complete'])
        with self.assertRaises(ValueError):self.a.extract('partial',self.root/'out')
        self.a.extract('partial',self.root/'out',True);self.assertEqual((self.root/'out').read_bytes(),b'partial')
    def test_events_and_db_reconstruction(self):
        row=dict(seq=1,event_id='one',ts='time',kind='centre.create',entity='c',session='',collection='',payload='{"after":{"name":"DemoA"}}')
        with self.a.writer() as w:w.events([row])
        p=self.root/'ledger.jsonl';export_events(self.a,p);self.assertEqual(json.loads(p.read_text()),row);dbpath=self.root/'new.sqlite3';rebuild_db(self.a,dbpath);db=sqlite3.connect(dbpath);self.assertEqual(db.execute('select event_id from events').fetchone()[0],'one');
        with self.assertRaises(sqlite3.DatabaseError):db.execute('delete from events')
        db.close()
if __name__=='__main__':unittest.main(verbosity=2)
