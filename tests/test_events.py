import sys,unittest,uuid,json,hashlib,threading,os,time,subprocess
from pathlib import Path
ROOT=Path(__file__).resolve().parents[1];sys.path.insert(0,str(ROOT))
from application import asa,asa_v2 as v2,asa_events as e,asa2_gui
class TestEvents(unittest.TestCase):
    def setUp(self):
        self.dir=ROOT/'tests'/'runs'/('events-'+uuid.uuid4().hex);self.dir.mkdir(parents=True);self.p=self.dir/'test.asa';self.key=b'e'*32;v2.create(self.p,key=self.key);self.a=v2.Archive(self.p,key=self.key)
    def test_immediate_batch_and_metadata(self):
        log=e.Logger(self.a,'Example',index_interval=1);id=log.log('create',before=None,after={'n':5},operation_id='unique-correlation-test',outcome='success');prefix=self.p.read_bytes();log.close();self.assertTrue(any(self.p.parent.glob('test.asa.checkpoints/*.checkpoint')))
        log=e.Logger(self.a,'Example',mode='batch',batch_size=3);log.log('change',before=5,after=6,operation_id='unique-correlation-test');self.assertEqual(len(e.read_events(self.a)[0]),1);log.log('view');log.log('close');log.close();self.assertTrue(self.p.read_bytes().startswith(prefix));rows,w=e.read_events(self.a);self.assertEqual(w,[]);self.assertEqual(len(rows),4);self.assertEqual(rows[0]['event']['event_id'],id);self.assertEqual(len(e.filter_events(rows,query='unique-correlation-test')),2);self.assertEqual(len(e.filter_events(rows,outcome='success')),1);self.assertGreaterEqual(self.a.fast_catalog()['indexes'],1)
        self.assertNotIn(b'"action":"create"',self.p.read_bytes())
        path=e.export(rows,self.dir/'events.jsonl');self.assertEqual(len(path.read_bytes().splitlines()),4)
        with self.assertRaises(FileExistsError):e.export(rows,path)
    def test_mixed_file_and_event_compatibility(self):
        src=self.dir/'file.txt';src.write_bytes(b'payload');
        with self.a.writer() as w:rid,sha,n=w.file(src);e.append_batch(w,[e.event('A','test')])
        self.assertEqual(len(self.a.scan()['files']),2);self.assertEqual(self.a.extract(rid,self.dir/'copy.txt').read_bytes(),b'payload');self.assertEqual(len(e.read_events(self.a)[0]),1)
    def test_invalid_events(self):
        for kw in ({'timestamp':'2026-01-01T00:00:00'},{'outcome':'yes'},{'severity':'wow'},{'metadata':[]},{'message':'x'*e.MAX_EVENT},{'after':float('nan')}):
            with self.assertRaises((ValueError,TypeError)):e.event('A','test',**kw)
    def test_partial_batch_and_recovery(self):
        with self.a.writer() as w:
            rid=e.append_batch(w,[e.event('A','survives')]);w.flush()
        with self.p.open('rb') as f:frames=list(self.a.physical_frames(f,self.p.stat().st_size))
        # Create independent simulated interrupted archive, preserving test original.
        partial=self.dir/'partial.asa';partial.write_bytes(self.p.read_bytes()[:frames[-1]['start']]);ar=v2.Archive(partial,key=self.key);before=partial.read_bytes();self.assertEqual(e.read_events(ar)[0],[]);r,ws=e.read_events(ar,recover=True);self.assertEqual(len(r),1);self.assertIn('uncommitted',r[0]['state']);self.assertTrue(ws)
        with e.Logger(ar,'A') as log:log.log('after crash')
        self.assertTrue(partial.read_bytes().startswith(before));r,ws=e.read_events(ar,recover=True);self.assertEqual(len(r),2)
    def test_retry_and_conflict(self):
        item=e.event('A','test');log=e.Logger(self.a,'A');log.submit(item);log.submit(item);log.submit({**item,'action':'different'});log.close();r,w=e.read_events(self.a);self.assertEqual(len(r),3);self.assertTrue(any('Repeated' in s for s in w));self.assertTrue(any('Conflicting' in s for s in w))
    def test_banknote_native_compatibility(self):
        row=dict(seq=1,event_id='bank1',ts='2026-12-12T10:00:00+05:30',kind='centre.rename',entity='c',session='s',collection='col',payload=json.dumps({'before':{'name':'A'},'after':{'name':'B'},'details':{}}))
        with self.a.writer() as w:e.append_banknote(w,row,{'centre':'B','collection_date':'2026-12-12'})
        r,w=e.read_events(self.a);self.assertEqual(w,[]);self.assertEqual(r[0]['state'],'committed');self.assertEqual(r[0]['event']['before'],{'name':'A'});self.assertEqual(asa2_gui.event_rows(self.a),[row]);old=self.dir/'old.asa';asa.create(old,key=self.key);ar=asa.Archive(old,key=self.key)
        with ar.writer() as w:w.events([row])
        r,w=e.read_events(ar);self.assertEqual(r[0]['state'],'legacy projection')
    def test_failed_flush_keeps_pending(self):
        log=e.Logger(self.a,'A',mode='batch',batch_size=10);log.log('pending');cp=self.dir/'test.asa.checkpoints';cp.mkdir();(cp/'bad.checkpoint').write_text('{}');before=self.p.read_bytes()
        with self.assertRaises(Exception):log.flush()
        self.assertEqual(len(log.pending),1);self.assertEqual(self.p.read_bytes(),before)
    def test_threaded_same_logger(self):
        log=e.Logger(self.a,'A',mode='batch',batch_size=7);threads=[threading.Thread(target=lambda:[log.log('thread') for _ in range(5)]) for i in range(4)];[t.start() for t in threads];[t.join() for t in threads];log.close();r,w=e.read_events(self.a);self.assertEqual(len(r),20);self.assertFalse(w)
    def test_cli(self):
        key=self.dir/'key';asa.exclusive(key,self.key);js=self.dir/'input.json';js.write_text('[{"action":"cli","outcome":"success"}]');cmd=[sys.executable,'-B',str(ROOT/'Axisore_ASA_Events.py'),'--archive',str(self.p),'--key',str(key)];p=subprocess.run(cmd+['--append',str(js)],capture_output=True,text=True);self.assertEqual(p.returncode,0,p.stderr);p=subprocess.run(cmd+['--list','--verify'],capture_output=True,text=True);self.assertEqual(p.returncode,0,p.stderr);self.assertEqual(json.loads(p.stdout)['event']['action'],'cli')
if __name__=='__main__':unittest.main(verbosity=2)
